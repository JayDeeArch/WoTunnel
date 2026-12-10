pub mod control;
pub mod forward;
pub mod stats;
pub mod udp;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::config::ServerConfig;
use crate::proto::Rule;
use crate::server::control::SessionRegistry;
use crate::server::forward::ForwardManager;
use crate::server::stats::ServerStats;
use crate::transport::tls_yamux::load_or_generate_server_tls;

pub struct RunningServer {
    pub control_addr: SocketAddr,
    pub spki_fingerprint: String,
    pub registry: Arc<SessionRegistry>,
    pub forward_manager: Arc<ForwardManager>,
    pub stats: Arc<ServerStats>,
    pub shutdown: CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
}

impl RunningServer {
    pub async fn start(cfg: ServerConfig, shutdown: CancellationToken) -> anyhow::Result<Self> {
        let tls_mat = load_or_generate_server_tls(&cfg.tls, &cfg.server.data_dir)?;
        let control_listener = TcpListener::bind(cfg.server.control_bind).await?;
        let control_addr = control_listener.local_addr()?;

        let stats = Arc::new(ServerStats::default());

        let mut rules_by_client: HashMap<String, Vec<Rule>> = HashMap::new();
        for f in &cfg.forwards {
            if !f.enabled {
                continue;
            }
            let max_conns = f.max_conns.unwrap_or(cfg.limits.max_conns_per_rule_default);
            let udp_idle_secs = f.udp_idle_secs.unwrap_or(60);
            rules_by_client
                .entry(f.client_id.clone())
                .or_default()
                .push(f.to_wire_rule(max_conns, udp_idle_secs));
        }

        let registry = SessionRegistry::new(
            &cfg.clients,
            rules_by_client.into_iter().collect(),
            stats.clone(),
            cfg.limits.max_preauth_conns,
            cfg.limits.max_mux_streams_per_client,
        );

        let forward_manager = ForwardManager::new(
            registry.clone(),
            stats.clone(),
            cfg.limits.max_conns_per_rule_default,
            cfg.limits.max_udp_flows_per_rule,
        );
        forward_manager
            .start_static(&cfg.forwards, &shutdown)
            .await?;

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
            fingerprint = %tls_mat.spki_fingerprint,
            "portlink server started"
        );

        Ok(Self {
            control_addr,
            spki_fingerprint: tls_mat.spki_fingerprint,
            registry,
            forward_manager,
            stats,
            shutdown,
            accept_task,
        })
    }

    pub async fn shutdown_and_wait(self, grace: Duration) {
        self.registry
            .kick_all(crate::proto::KickReason::ServerShutdown)
            .await;
        self.shutdown.cancel();
        self.forward_manager.stop_all();
        let _ = tokio::time::timeout(grace, self.accept_task).await;
    }
}
