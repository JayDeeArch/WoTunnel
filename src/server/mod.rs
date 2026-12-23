pub mod backup;
pub mod control;
pub mod forward;
pub mod https_proxy;
pub mod preview;
pub mod stats;
pub mod store;
pub mod udp;
pub mod web;

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout_at};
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
    critical_failed: Arc<AtomicBool>,
    accept_task: JoinHandle<()>,
    web_task: JoinHandle<()>,
    https_task: Option<JoinHandle<()>>,
    http_redirect_task: Option<JoinHandle<()>>,
}

/// A critical listener exit must never leave the process reporting readiness.
struct CriticalTaskGuard {
    name: &'static str,
    ready: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    shutdown: CancellationToken,
}

impl Drop for CriticalTaskGuard {
    fn drop(&mut self) {
        if !self.shutdown.is_cancelled() {
            error!(
                task = self.name,
                "critical listener exited unexpectedly; shutting down"
            );
            self.failed.store(true, Ordering::Release);
            self.ready.store(false, Ordering::Release);
            self.shutdown.cancel();
        }
    }
}

fn spawn_critical(
    name: &'static str,
    future: impl Future<Output = ()> + Send + 'static,
    ready: &Arc<AtomicBool>,
    failed: &Arc<AtomicBool>,
    shutdown: &CancellationToken,
) -> JoinHandle<()> {
    // Capture the guard before spawning so it also observes abortion
    // before the task has first been polled, and unwinding on panic.
    let guard = CriticalTaskGuard {
        name,
        ready: ready.clone(),
        failed: failed.clone(),
        shutdown: shutdown.clone(),
    };
    tokio::spawn(async move {
        let _guard = guard;
        future.await;
    })
}

async fn wait_task(name: &str, mut task: JoinHandle<()>, deadline: Instant) {
    match timeout_at(deadline, &mut task).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => error!(task = name, %err, "background task failed"),
        Err(_) => {
            error!(task = name, "shutdown deadline exceeded; aborting task");
            task.abort();
        }
    }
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

        // Bind every critical listener before starting any background worker.
        // On startup failure the local listeners drop without leaking tasks.
        let https_setup = if cfg.https_proxy.enabled {
            let tls = load_or_generate_https_proxy_tls(&cfg.https_proxy, &cfg.server.data_dir)?;
            let https = TcpListener::bind(cfg.https_proxy.https_bind).await?;
            let https_addr = https.local_addr()?;
            let redirect = if let Some(bind) = cfg.https_proxy.http_bind {
                let listener = TcpListener::bind(bind).await?;
                let addr = listener.local_addr()?;
                Some((listener, addr))
            } else {
                None
            };
            Some((tls, https, https_addr, redirect))
        } else {
            None
        };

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

        let ready = Arc::new(AtomicBool::new(true));
        let critical_failed = Arc::new(AtomicBool::new(false));
        let mut https_proxy_addr = None;
        let mut http_redirect_addr = None;
        let mut https_task = None;
        let mut http_redirect_task = None;

        if let Some((tls, listener, bound_https, redirect)) = https_setup {
            https_proxy_addr = Some(bound_https);
            https_task = Some(spawn_critical(
                "HTTPS proxy",
                run_https_accept_loop(listener, tls, https_proxy.clone(), shutdown.clone()),
                &ready,
                &critical_failed,
                &shutdown,
            ));

            if let Some((listener, bound_http)) = redirect {
                http_redirect_addr = Some(bound_http);
                http_redirect_task = Some(spawn_critical(
                    "HTTP redirect",
                    run_http_redirect_loop(listener, bound_https.port(), shutdown.clone()),
                    &ready,
                    &critical_failed,
                    &shutdown,
                ));
            }
        }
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
        let web_task = spawn_critical(
            "web",
            async move {
                let make_svc = app.into_make_service_with_connect_info::<SocketAddr>();
                if let Err(e) = axum::serve(web_listener, make_svc)
                    .with_graceful_shutdown(async move {
                        web_shutdown.cancelled().await;
                    })
                    .await
                {
                    error!(error = %e, "web server exited with error");
                }
            },
            &ready,
            &critical_failed,
            &shutdown,
        );

        let accept_registry = registry.clone();
        let accept_tls = tls_mat.tls_config.clone();
        let accept_shutdown = shutdown.clone();
        let accept_task = spawn_critical(
            "control",
            async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = accept_shutdown.cancelled() => break,
                        Some(result) = connections.join_next(), if !connections.is_empty() => {
                            if let Err(err) = result {
                                error!(%err, "control connection task failed");
                            }
                        }
                        res = control_listener.accept() => {
                            match res {
                                Ok((tcp, _)) => {
                                    let reg = accept_registry.clone();
                                    let tls = accept_tls.clone();
                                    let sd = accept_shutdown.clone();
                                    connections.spawn(reg.handle_control_connection(tcp, tls, sd));
                                }
                                Err(e) => {
                                    error!(error = %e, "control accept error");
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
                drop(control_listener);
                while let Some(result) = connections.join_next().await {
                    if let Err(err) = result {
                        error!(%err, "control connection task failed during shutdown");
                    }
                }
            },
            &ready,
            &critical_failed,
            &shutdown,
        );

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
            critical_failed,
            accept_task,
            web_task,
            https_task,
            http_redirect_task,
        })
    }

    pub fn critical_failure(&self) -> bool {
        self.critical_failed.load(Ordering::Acquire)
    }

    pub async fn shutdown_and_wait(self, grace: Duration) {
        let deadline = Instant::now() + grace;
        self.app_state.ready.store(false, Ordering::Release);
        if timeout_at(
            deadline,
            self.registry
                .kick_all(crate::proto::KickReason::ServerShutdown),
        )
        .await
        .is_err()
        {
            error!("shutdown deadline exceeded while disconnecting clients");
        }
        self.shutdown.cancel();
        let forward_tasks = self.forward_manager.stop_all_and_take_tasks();

        // All waits share one absolute deadline, even when a task hangs.
        wait_task("control", self.accept_task, deadline).await;
        wait_task("web", self.web_task, deadline).await;
        if let Some(task) = self.https_task {
            wait_task("HTTPS proxy", task, deadline).await;
        }
        if let Some(task) = self.http_redirect_task {
            wait_task("HTTP redirect", task, deadline).await;
        }
        for task in forward_tasks {
            wait_task("forward listener", task, deadline).await;
        }
        match timeout_at(deadline, self.store.checkpoint_wal()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => error!(%err, "WAL checkpoint failed during shutdown"),
            Err(_) => error!("shutdown deadline exceeded before WAL checkpoint completed"),
        }
    }
}

#[cfg(test)]
mod supervision_tests {
    use super::*;

    #[tokio::test]
    async fn unexpected_listener_exit_cancels_and_clears_readiness() {
        let ready = Arc::new(AtomicBool::new(true));
        let failed = Arc::new(AtomicBool::new(false));
        let shutdown = CancellationToken::new();
        let task = spawn_critical("test", async {}, &ready, &failed, &shutdown);
        task.await.unwrap();
        assert!(shutdown.is_cancelled());
        assert!(!ready.load(Ordering::Acquire));
        assert!(failed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn critical_panic_is_reported() {
        let ready = Arc::new(AtomicBool::new(true));
        let failed = Arc::new(AtomicBool::new(false));
        let shutdown = CancellationToken::new();
        let task = spawn_critical(
            "test",
            async { panic!("simulated worker failure") },
            &ready,
            &failed,
            &shutdown,
        );
        assert!(task.await.unwrap_err().is_panic());
        assert!(shutdown.is_cancelled());
        assert!(!ready.load(Ordering::Acquire));
        assert!(failed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn expected_shutdown_does_not_report_failure() {
        let ready = Arc::new(AtomicBool::new(true));
        let failed = Arc::new(AtomicBool::new(false));
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = spawn_critical(
            "test",
            async move { cancel.cancelled().await },
            &ready,
            &failed,
            &shutdown,
        );
        shutdown.cancel();
        task.await.unwrap();
        assert!(!failed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn hung_tasks_share_one_shutdown_deadline_and_are_aborted() {
        let marker = Arc::new(());
        let make_task = || {
            let marker = marker.clone();
            tokio::spawn(async move {
                let _marker = marker;
                std::future::pending::<()>().await;
            })
        };
        let first = make_task();
        let second = make_task();
        let deadline = Instant::now() + Duration::from_millis(25);
        wait_task("first", first, deadline).await;
        wait_task("second", second, deadline).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&marker) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
