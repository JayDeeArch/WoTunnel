pub mod control;
pub mod forward;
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
use crate::server::stats::ServerStats;
use crate::server::store::Store;
use crate::server::web::auth::{
    LoginRateLimiter, SessionStore, generate_random_password, hash_password,
};
use crate::server::web::{AppState, build_app};
use crate::transport::tls_yamux::load_or_generate_server_tls;

pub struct RunningServer {
    pub control_addr: SocketAddr,
    pub web_addr: SocketAddr,
    pub spki_fingerprint: String,
    pub generated_admin_password: Option<String>,
    pub store: Arc<Store>,
    pub registry: Arc<SessionRegistry>,
    pub forward_manager: Arc<ForwardManager>,
    pub stats: Arc<ServerStats>,
    pub app_state: Arc<AppState>,
    pub shutdown: CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
    web_task: tokio::task::JoinHandle<()>,
}

impl RunningServer {
    pub async fn start(cfg: ServerConfig, shutdown: CancellationToken) -> anyhow::Result<Self> {
        let tls_mat = load_or_generate_server_tls(&cfg.tls, &cfg.server.data_dir)?;
        let db_path = cfg.server.data_dir.join("portlink.db");
        let store = Store::open(&db_path)?;

        // Seed any static clients/forwards declared in server.toml.
        store
            .seed_static_config(
                &cfg.clients,
                &cfg.forwards,
                cfg.limits.max_conns_per_rule_default,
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

        let auth_records: Vec<ClientAuthRecord> =
            clients.iter().map(ClientAuthRecord::from).collect();

        let mut rules_by_client: HashMap<String, Vec<Rule>> = HashMap::new();
        for f in &forwards {
            if f.enabled {
                rules_by_client
                    .entry(f.client_id.clone())
                    .or_default()
                    .push(f.to_wire_rule());
            }
        }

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

        let ready = Arc::new(AtomicBool::new(true));
        let app_state = Arc::new(AppState {
            config: Arc::new(cfg.clone()),
            store: store.clone(),
            registry: registry.clone(),
            forward_manager: forward_manager.clone(),
            stats: stats.clone(),
            sessions: Arc::new(SessionStore::default()),
            login_limiter: Arc::new(LoginRateLimiter::default()),
            spki_fingerprint: tls_mat.spki_fingerprint.clone(),
            control_addr,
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
            fingerprint = %tls_mat.spki_fingerprint,
            "portlink server started"
        );

        Ok(Self {
            control_addr,
            web_addr,
            spki_fingerprint: tls_mat.spki_fingerprint,
            generated_admin_password,
            store,
            registry,
            forward_manager,
            stats,
            app_state,
            shutdown,
            accept_task,
            web_task,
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
        let _ = self.store.checkpoint_wal().await;
    }
}
