use dashmap::DashMap;
use ipnet::IpNet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use crate::common::canonicalize_addr;
use crate::common::cidr::source_ip_allowed;
use crate::common::counting_io::CountingIo;
use crate::common::sockets::{close_with_rst, configure_tcp_nodelay};
use crate::config::StaticForwardConfig;
use crate::proto::codec::{PrefixedStream, data_header_framed, recv_msg_required, send_msg};
use crate::proto::{DATA_OPEN_TIMEOUT_SECS, OpenRequest, OpenResponse, ProxyProtocol};
use crate::server::control::SessionRegistry;
use crate::server::stats::{RuleStats, ServerStats};
use crate::server::udp::{UdpAcceptCtx, run_udp_accept_loop};

pub struct ActiveForward {
    pub config: StaticForwardConfig,
    pub local_tcp_addr: Option<SocketAddr>,
    pub local_udp_addr: Option<SocketAddr>,
    cancel: CancellationToken,
}

pub struct ForwardManager {
    forwards: DashMap<String, ActiveForward>,
    registry: Arc<SessionRegistry>,
    stats: Arc<ServerStats>,
    default_max_conns: u32,
    default_max_udp_flows: u32,
}

impl ForwardManager {
    pub fn new(
        registry: Arc<SessionRegistry>,
        stats: Arc<ServerStats>,
        default_max_conns: u32,
        default_max_udp_flows: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            forwards: DashMap::new(),
            registry,
            stats,
            default_max_conns,
            default_max_udp_flows,
        })
    }

    pub async fn start_static(
        self: &Arc<Self>,
        configs: &[StaticForwardConfig],
        shutdown: &CancellationToken,
    ) -> anyhow::Result<()> {
        for fwd in configs {
            if !fwd.enabled {
                continue;
            }
            self.bind_and_spawn(fwd.clone(), shutdown).await?;
        }
        Ok(())
    }

    pub async fn bind_and_spawn(
        self: &Arc<Self>,
        fwd: StaticForwardConfig,
        shutdown: &CancellationToken,
    ) -> anyhow::Result<()> {
        let cancel = shutdown.child_token();
        let mut local_tcp_addr = None;
        let mut local_udp_addr = None;
        let rule_stats = self.stats.rule(&fwd.id);

        if fwd.proto.includes_tcp() {
            let bind_addr = SocketAddr::new(fwd.bind_addr, fwd.public_port);
            let listener = TcpListener::bind(bind_addr).await?;
            let bound_addr = listener.local_addr()?;
            local_tcp_addr = Some(bound_addr);

            let max_conns = fwd.max_conns.unwrap_or(self.default_max_conns).max(1) as usize;
            let sem = Arc::new(Semaphore::new(max_conns));

            info!(
                rule_id = %fwd.id,
                client_id = %fwd.client_id,
                listen = %bound_addr,
                target = %format!("{}:{}", fwd.target_host, fwd.target_port),
                "bound public TCP listener"
            );

            let ctx = TcpAcceptCtx {
                rule_id: fwd.id.clone(),
                client_id: fwd.client_id.clone(),
                proxy_protocol: fwd.proxy_protocol,
                allow_cidrs: fwd.allow_cidrs.clone(),
                registry: self.registry.clone(),
                stats: rule_stats.clone(),
                sem,
                cancel: cancel.clone(),
            };
            tokio::spawn(run_tcp_accept_loop(listener, ctx));
        }

        if fwd.proto.includes_udp() {
            let bind_addr = SocketAddr::new(fwd.bind_addr, fwd.public_port);
            let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            let bound_addr = udp_sock.local_addr()?;
            local_udp_addr = Some(bound_addr);

            info!(
                rule_id = %fwd.id,
                client_id = %fwd.client_id,
                listen = %bound_addr,
                target = %format!("{}:{}", fwd.target_host, fwd.target_port),
                "bound public UDP listener"
            );

            let ctx = UdpAcceptCtx {
                rule_id: fwd.id.clone(),
                client_id: fwd.client_id.clone(),
                allow_cidrs: fwd.allow_cidrs.clone(),
                udp_idle_secs: u64::from(fwd.udp_idle_secs.unwrap_or(60)),
                max_udp_flows: self.default_max_udp_flows.max(1) as usize,
                registry: self.registry.clone(),
                stats: rule_stats,
                cancel: cancel.clone(),
            };
            tokio::spawn(run_udp_accept_loop(udp_sock, ctx));
        }

        self.forwards.insert(
            fwd.id.clone(),
            ActiveForward {
                config: fwd,
                local_tcp_addr,
                local_udp_addr,
                cancel,
            },
        );
        Ok(())
    }

    pub fn tcp_addr(&self, rule_id: &str) -> Option<SocketAddr> {
        self.forwards
            .get(rule_id)
            .and_then(|entry| entry.local_tcp_addr)
    }

    pub fn udp_addr(&self, rule_id: &str) -> Option<SocketAddr> {
        self.forwards
            .get(rule_id)
            .and_then(|entry| entry.local_udp_addr)
    }

    pub fn stop_all(&self) {
        for entry in self.forwards.iter() {
            entry.cancel.cancel();
        }
        self.forwards.clear();
    }
}

struct TcpAcceptCtx {
    rule_id: String,
    client_id: String,
    proxy_protocol: ProxyProtocol,
    allow_cidrs: Vec<IpNet>,
    registry: Arc<SessionRegistry>,
    stats: Arc<RuleStats>,
    sem: Arc<Semaphore>,
    cancel: CancellationToken,
}

async fn run_tcp_accept_loop(listener: TcpListener, ctx: TcpAcceptCtx) {
    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                debug!(rule_id = %ctx.rule_id, "TCP accept loop cancelled");
                break;
            }
            accepted = listener.accept() => {
                let (visitor, peer_raw) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!(rule_id = %ctx.rule_id, error = %e, "TCP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                configure_tcp_nodelay(&visitor);
                let peer = canonicalize_addr(peer_raw);

                // 1. Source CIDR allowlist check before touching client or connection permits.
                if !source_ip_allowed(&ctx.allow_cidrs, peer.ip()) {
                    ctx.stats.total_conns_acl_denied.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    close_with_rst(visitor);
                    continue;
                }

                // 2. Client online check.
                let Some(session) = ctx.registry.get_session(&ctx.client_id) else {
                    ctx.stats.total_conns_offline.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    close_with_rst(visitor);
                    continue;
                };

                // 3. Per-rule max_conns permit.
                let Ok(permit) = ctx.sem.clone().try_acquire_owned() else {
                    ctx.stats.total_conns_max_conns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    close_with_rst(visitor);
                    continue;
                };

                let local = visitor
                    .local_addr()
                    .map(canonicalize_addr)
                    .unwrap_or(peer);

                let rule_id = ctx.rule_id.clone();
                let proxy_protocol = ctx.proxy_protocol;
                let stats = ctx.stats.clone();
                let cancel = ctx.cancel.child_token();

                tokio::spawn(async move {
                    let _permit = permit;
                    handle_visitor_tcp(visitor, peer, local, rule_id, proxy_protocol, session, stats, cancel).await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_visitor_tcp(
    visitor: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    rule_id: String,
    proxy_protocol: ProxyProtocol,
    session: Arc<crate::server::control::SessionHandle>,
    stats: Arc<RuleStats>,
    cancel: CancellationToken,
) {
    let open_res = tokio::time::timeout(Duration::from_secs(DATA_OPEN_TIMEOUT_SECS), async {
        let stream = session.mux.open_stream().await?;
        let mut framed = data_header_framed(stream);
        let req = OpenRequest::Tcp {
            rule_id: rule_id.clone(),
            peer,
            local,
            proxy_protocol,
        };
        send_msg(&mut framed, &req).await?;
        let resp: OpenResponse = recv_msg_required(&mut framed).await?;
        Ok::<_, anyhow::Error>((framed, resp))
    })
    .await;

    let (framed, resp) = match open_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            debug!(%rule_id, %peer, error = %e, "failed opening mux stream");
            stats
                .total_conns_open_err
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            close_with_rst(visitor);
            return;
        }
        Err(_) => {
            debug!(%rule_id, %peer, "timed out waiting for client OpenResponse");
            stats
                .total_conns_open_err
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            close_with_rst(visitor);
            return;
        }
    };

    match resp {
        OpenResponse::Ok => {}
        OpenResponse::Err { code } => {
            debug!(%rule_id, %peer, ?code, "client rejected TCP stream open");
            stats
                .total_conns_open_err
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            close_with_rst(visitor);
            return;
        }
    }

    stats
        .total_conns_ok
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _active_guard = ServerStats::active_conn_guard(stats.clone());

    let mut tunnel = PrefixedStream::from_framed(framed);
    let mut counted_visitor = CountingIo::new(visitor, stats.bytes.clone());

    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = session.cancel.cancelled() => {}
        res = tokio::io::copy_bidirectional(&mut counted_visitor, &mut tunnel) => {
            if let Err(e) = res {
                debug!(%rule_id, %peer, error = %e, "TCP relay ended with I/O error");
            }
        }
    }
}
