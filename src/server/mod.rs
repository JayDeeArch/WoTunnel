pub mod backup;
pub mod control;
pub mod forward;
pub mod https_proxy;
pub mod stats;
pub mod store;
pub mod udp;
pub mod web;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::config::ServerConfig;
use crate::proto::Rule;
use crate::server::control::{ClientAuthRecord, SessionRegistry};
use crate::server::forward::ForwardManager;
use crate::server::https_proxy::{
    HttpsProxyManager, run_http_redirect_loop, run_https_accept_loop,
};
use crate::server::stats::ServerStats;
use crate::server::store::{ForwardRow, HttpsRouteRow, Store};
use crate::server::web::auth::{
    LoginRateLimiter, SessionStore, generate_random_password, hash_password,
};
use crate::server::web::{AppState, build_app};
use crate::transport::tls_yamux::{load_or_generate_https_proxy_tls, load_or_generate_server_tls};

pub struct RunningServer {
    pub control_addr: SocketAddr,
    pub web_addr: SocketAddr,
    pub https_proxy_addr: Option<SocketAddr>,
    pub http_redirect_addr: Option<SocketAddr>,
    pub spki_fingerprint: String,
    pub generated_admin_password: Option<String>,
    pub store: Arc<Store>,
    pub registry: Arc<SessionRegistry>,
    pub forward_manager: Arc<ForwardManager>,
    pub https_proxy: Arc<HttpsProxyManager>,
    pub stats: Arc<ServerStats>,
    pub app_state: Arc<AppState>,
    pub shutdown: CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
    web_task: tokio::task::JoinHandle<()>,
    https_task: Option<tokio::task::JoinHandle<()>>,
    http_redirect_task: Option<tokio::task::JoinHandle<()>>,
}

pub fn build_rules_by_client(
    forwards: &[ForwardRow],
    https_routes: &[HttpsRouteRow],
) -> HashMap<String, Vec<Rule>> {
    let mut grouped: HashMap<String, Vec<Rule>> = HashMap::new();
    for f in forwards {
        if f.enabled {
            grouped
                .entry(f.client_id.clone())
                .or_default()
                .push(f.to_wire_rule());
        }
    }
    for r in https_routes {
        if r.enabled {
            grouped
                .entry(r.client_id.clone())
                .or_default()
                .push(r.to_wire_rule());
        }
    }
    grouped
}

pub async fn sync_all_client_rules(registry: &SessionRegistry, store: &Store) {
    let forwards = match store.list_forwards().await {
        Ok(rows) => rows,
        Err(err) => {
            error!(%err, "could not load forwarding rules; retaining active rules");
            return;
        }
    };
    let https_routes = match store.list_https_routes().await {
        Ok(rows) => rows,
        Err(err) => {
            error!(%err, "could not load HTTPS routes; retaining active rules");
            return;
        }
    };
    let grouped = build_rules_by_client(&forwards, &https_routes);

    let existing_keys: Vec<String> = registry
        .rules_by_client
        .iter()
        .map(|e| e.key().clone())
        .collect();
    for k in existing_keys {
        if !grouped.contains_key(&k) {
            registry.set_client_rules(&k, Vec::new());
        }
    }
    for (cid, rules) in grouped {
        registry.set_client_rules(&cid, rules);
    }
}

impl RunningServer {
    pub async fn start(cfg: ServerConfig, shutdown: CancellationToken) -> anyhow::Result<Self> {
        backup::ensure_complete(&cfg.server.data_dir)?;
        let tls_mat = load_or_generate_server_tls(&cfg.tls, &cfg.server.data_dir)?;
        let db_path = cfg.server.data_dir.join("portlink.db");
        let store = Store::open(&db_path)?;

        // Seed any static clients, forwards, and HTTPS routes declared in server.toml.
        store
            .seed_static_config(
                &cfg.clients,
                &cfg.forwards,
                cfg.limits.max_conns_per_rule_default,
            )
            .await?;
        store
            .seed_static_https_routes(
                &cfg.https_routes,
                cfg.https_proxy.max_conns_per_route_default,
            )
            .await?;

        let mut generated_admin_password = None;
        if !store.admin_exists().await? {
            let pw = match std::env::var("PORTLINK_ADMIN_PASSWORD") {
                Ok(v) if !v.trim().is_empty() => v,
                _ => {
                    let gen_pw = generate_random_password();
                    generated_admin_password = Some(gen_pw.clone());
                    gen_pw
                }
            };
            let hash = hash_password(pw).await?;
            store.create_admin_user("admin".into(), hash).await?;
        }

        let control_listener = TcpListener::bind(cfg.server.control_bind).await?;
        let control_addr = control_listener.local_addr()?;

        let web_listener = TcpListener::bind(cfg.web.bind).await?;
        let web_addr = web_listener.local_addr()?;

        let stats = Arc::new(ServerStats::default());
        let clients = store.list_clients().await?;
        let forwards = store.list_forwards().await?;
        let https_routes = store.list_https_routes().await?;

        let auth_records: Vec<ClientAuthRecord> =
            clients.iter().map(ClientAuthRecord::from).collect();

        let rules_by_client = build_rules_by_client(&forwards, &https_routes);

        let registry = SessionRegistry::with_records(
            auth_records,
            rules_by_client.into_iter().collect(),
            stats.clone(),
            cfg.limits.max_preauth_conns,
            cfg.limits.max_mux_streams_per_client,
            Some(store.clone()),
        );

        let forward_manager = ForwardManager::new(
            registry.clone(),
            stats.clone(),
            cfg.limits.max_conns_per_rule_default,
            cfg.limits.max_udp_flows_per_rule,
        );
        forward_manager.start_from_store(&forwards, &shutdown).await;

        let https_proxy = HttpsProxyManager::new(
            registry.clone(),
            stats.clone(),
            cfg.https_proxy.max_conns_per_route_default,
        );
        https_proxy.load_from_store(&https_routes);
        sync_all_client_rules(&registry, &store).await;

        let mut https_proxy_addr = None;
        let mut http_redirect_addr = None;
        let mut https_task = None;
        let mut http_redirect_task = None;

        if cfg.https_proxy.enabled {
            let https_tls =
                load_or_generate_https_proxy_tls(&cfg.https_proxy, &cfg.server.data_dir)?;
            let https_listener = TcpListener::bind(cfg.https_proxy.https_bind).await?;
            let bound_https = https_listener.local_addr()?;
            https_proxy_addr = Some(bound_https);
            https_task = Some(tokio::spawn(run_https_accept_loop(
                https_listener,
                https_tls,
                https_proxy.clone(),
                shutdown.clone(),
            )));

            if let Some(http_bind) = cfg.https_proxy.http_bind {
                let http_listener = TcpListener::bind(http_bind).await?;
                let bound_http = http_listener.local_addr()?;
                http_redirect_addr = Some(bound_http);
                http_redirect_task = Some(tokio::spawn(run_http_redirect_loop(
                    http_listener,
                    bound_https.port(),
                    shutdown.clone(),
                )));
            }
        }

        let ready = Arc::new(AtomicBool::new(true));
        let app_state = Arc::new(AppState {
            config: Arc::new(cfg.clone()),
            store: store.clone(),
            registry: registry.clone(),
            forward_manager: forward_manager.clone(),
            https_proxy: https_proxy.clone(),
            stats: stats.clone(),
            sessions: Arc::new(SessionStore::default()),
            login_limiter: Arc::new(LoginRateLimiter::default()),
            spki_fingerprint: tls_mat.spki_fingerprint.clone(),
            control_addr,
            https_proxy_addr,
            http_redirect_addr,
            shutdown: shutdown.clone(),
            ready: ready.clone(),
        });

        let app = build_app(app_state.clone());
        let web_shutdown = shutdown.clone();
        let web_task = tokio::spawn(async move {
            let make_svc = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(web_listener, make_svc)
                .with_graceful_shutdown(async move {
                    web_shutdown.cancelled().await;
                })
                .await
            {
                error!(error = %e, "web server exited with error");
            }
        });

        let accept_registry = registry.clone();
        let accept_tls = tls_mat.tls_config.clone();
        let accept_shutdown = shutdown.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown.cancelled() => break,
                    res = control_listener.accept() => {
                        match res {
                            Ok((tcp, _)) => {
                                let reg = accept_registry.clone();
                                let tls = accept_tls.clone();
                                let sd = accept_shutdown.clone();
                                tokio::spawn(reg.handle_control_connection(tcp, tls, sd));
                            }
                            Err(e) => {
                                error!(error = %e, "control accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        info!(
            %control_addr,
            %web_addr,
            ?https_proxy_addr,
            ?http_redirect_addr,
            fingerprint = %tls_mat.spki_fingerprint,
            "portlink server started"
        );

        Ok(Self {
            control_addr,
            web_addr,
            https_proxy_addr,
            http_redirect_addr,
            spki_fingerprint: tls_mat.spki_fingerprint,
            generated_admin_password,
            store,
            registry,
            forward_manager,
            https_proxy,
            stats,
            app_state,
            shutdown,
            accept_task,
            web_task,
            https_task,
            http_redirect_task,
        })
    }

    pub async fn shutdown_and_wait(self, grace: Duration) {
        self.app_state.ready.store(false, Ordering::Relaxed);
        self.registry
            .kick_all(crate::proto::KickReason::ServerShutdown)
            .await;
        self.shutdown.cancel();
        self.forward_manager.stop_all();
        let _ = tokio::time::timeout(grace, self.accept_task).await;
        let _ = tokio::time::timeout(grace, self.web_task).await;
        if let Some(t) = self.https_task {
            let _ = tokio::time::timeout(grace, t).await;
        }
        if let Some(t) = self.http_redirect_task {
            let _ = tokio::time::timeout(grace, t).await;
        }
        let _ = self.store.checkpoint_wal().await;
    }
}
