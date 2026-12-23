use bytes::Bytes;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error};

use crate::common::canonicalize_addr;
use crate::common::cidr::source_ip_allowed;
use crate::proto::codec::{
    PrefixedStream, data_header_framed, recv_msg_required, send_msg, udp_datagram_framed,
};
use crate::proto::{DATA_OPEN_TIMEOUT_SECS, MAX_UDP_PAYLOAD, OpenRequest, OpenResponse};
use crate::server::control::{SessionHandle, SessionRegistry};
use crate::server::stats::RuleStats;

const FLOW_CHANNEL_CAP: usize = 64;

pub struct UdpAcceptCtx {
    pub rule_id: String,
    pub client_id: String,
    pub allow_cidrs: Vec<IpNet>,
    pub udp_idle_secs: u64,
    pub max_udp_flows: usize,
    pub registry: Arc<SessionRegistry>,
    pub stats: Arc<RuleStats>,
    pub cancel: CancellationToken,
}

struct UdpFlowEntry {
    tx: mpsc::Sender<Bytes>,
    last_activity_secs: AtomicU64,
    cancel: CancellationToken,
}

struct FlowCounterGuard {
    stats: Arc<RuleStats>,
}

impl FlowCounterGuard {
    fn new(stats: Arc<RuleStats>) -> Self {
        stats.active_udp_flows.fetch_add(1, Ordering::Relaxed);
        stats.total_udp_flows.fetch_add(1, Ordering::Relaxed);
        Self { stats }
    }
}

impl Drop for FlowCounterGuard {
    fn drop(&mut self) {
        self.stats.active_udp_flows.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn run_udp_accept_loop(socket: Arc<UdpSocket>, ctx: UdpAcceptCtx) {
    let flows: Arc<DashMap<SocketAddr, Arc<UdpFlowEntry>>> = Arc::new(DashMap::new());
    let epoch = Instant::now();

    let idle_secs = ctx.udp_idle_secs.max(1);
    let sweep_period = Duration::from_secs(idle_secs.min(5));
    let mut tick = tokio::time::interval(sweep_period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tasks = JoinSet::new();

    let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
    loop {
        let (len, raw_peer) = tokio::select! {
            _ = ctx.cancel.cancelled() => {
                debug!(rule_id = %ctx.rule_id, "UDP accept loop cancelled");
                break;
            }
            _ = tick.tick() => {
                let now = epoch.elapsed().as_secs();
                let mut expired: Vec<(SocketAddr, Arc<UdpFlowEntry>)> = Vec::new();
                for item in flows.iter() {
                    let last = item.value().last_activity_secs.load(Ordering::Relaxed);
                    if now.saturating_sub(last) >= idle_secs {
                        expired.push((*item.key(), item.value().clone()));
                    }
                }
                for (key, entry) in expired {
                    if flows
                        .remove_if(&key, |_, current| Arc::ptr_eq(current, &entry))
                        .is_some()
                    {
                        entry.cancel.cancel();
                    }
                }
                continue;
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = result {
                    error!(rule_id = %ctx.rule_id, %err, "UDP flow task failed");
                }
                continue;
            }
            res = socket.recv_from(&mut buf) => {
                match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        // On Windows, a local UDP send_to unreachable can trigger WSAECONNRESET on recv_from.
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                        ) {
                            continue;
                        }
                        error!(rule_id = %ctx.rule_id, error = %e, "UDP recv_from error");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                }
            }
        };

        let canonical_peer = canonicalize_addr(raw_peer);
        if !source_ip_allowed(&ctx.allow_cidrs, canonical_peer.ip()) {
            ctx.stats
                .udp_packets_dropped_acl
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let payload = Bytes::copy_from_slice(&buf[..len]);
        let now_secs = epoch.elapsed().as_secs();

        if let Some(existing) = flows.get(&canonical_peer).map(|e| e.value().clone()) {
            existing
                .last_activity_secs
                .store(now_secs, Ordering::Relaxed);
            if existing.tx.try_send(payload).is_err() {
                ctx.stats
                    .udp_packets_dropped_channel_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }

        // Miss: verify client online & flow cap before creating a new flow.
        let Some(session) = ctx.registry.get_session(&ctx.client_id) else {
            continue;
        };

        if ctx.stats.active_udp_flows.load(Ordering::Relaxed) as usize >= ctx.max_udp_flows {
            ctx.stats
                .udp_packets_dropped_flow_cap
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let (tx, rx) = mpsc::channel(FLOW_CHANNEL_CAP);
        let flow_cancel = ctx.cancel.child_token();
        let new_entry = Arc::new(UdpFlowEntry {
            tx,
            last_activity_secs: AtomicU64::new(now_secs),
            cancel: flow_cancel.clone(),
        });

        let inserted = match flows.entry(canonical_peer) {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                // Another task (if any) beat us; reuse existing.
                let entry = occ.get().clone();
                entry.last_activity_secs.store(now_secs, Ordering::Relaxed);
                if entry.tx.try_send(payload).is_err() {
                    ctx.stats
                        .udp_packets_dropped_channel_full
                        .fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                let _ = new_entry.tx.try_send(payload);
                vac.insert(new_entry.clone());
                true
            }
        };

        if inserted {
            let task_flows = flows.clone();
            let flow_ctx = UdpFlowTaskCtx {
                rule_id: ctx.rule_id.clone(),
                canonical_peer,
                raw_peer,
                entry: new_entry.clone(),
                rx,
                socket: socket.clone(),
                session,
                stats: ctx.stats.clone(),
                epoch,
                cancel: flow_cancel,
            };
            tasks.spawn(async move {
                let _guard = FlowCounterGuard::new(flow_ctx.stats.clone());
                let cancel = flow_ctx.cancel.clone();
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = run_udp_flow_task(flow_ctx) => {}
                }
                task_flows.remove_if(&canonical_peer, |_, cur| Arc::ptr_eq(cur, &new_entry));
            });
        }
    }

    for item in flows.iter() {
        item.value().cancel.cancel();
    }
    flows.clear();
    drop(socket);
    while let Some(result) = tasks.join_next().await {
        if let Err(err) = result {
            error!(rule_id = %ctx.rule_id, %err, "UDP flow task failed during shutdown");
        }
    }
}

struct UdpFlowTaskCtx {
    rule_id: String,
    canonical_peer: SocketAddr,
    raw_peer: SocketAddr,
    entry: Arc<UdpFlowEntry>,
    rx: mpsc::Receiver<Bytes>,
    socket: Arc<UdpSocket>,
    session: Arc<SessionHandle>,
    stats: Arc<RuleStats>,
    epoch: Instant,
    cancel: CancellationToken,
}

async fn run_udp_flow_task(mut ctx: UdpFlowTaskCtx) {
    let open_res = tokio::time::timeout(Duration::from_secs(DATA_OPEN_TIMEOUT_SECS), async {
        let stream = ctx.session.mux.open_stream().await?;
        let mut framed = data_header_framed(stream);
        let req = OpenRequest::Udp {
            rule_id: ctx.rule_id.clone(),
            peer: ctx.canonical_peer,
        };
        send_msg(&mut framed, &req).await?;
        let resp: OpenResponse = recv_msg_required(&mut framed).await?;
        Ok::<_, anyhow::Error>((framed, resp))
    })
    .await;

    let (framed, resp) = match open_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            debug!(
                rule_id = %ctx.rule_id,
                peer = %ctx.canonical_peer,
                error = %e,
                "failed opening UDP mux stream"
            );
            ctx.stats
                .total_conns_open_err
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        Err(_) => {
            debug!(
                rule_id = %ctx.rule_id,
                peer = %ctx.canonical_peer,
                "UDP OpenResponse timed out"
            );
            ctx.stats
                .total_conns_open_err
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    if let OpenResponse::Err { code } = resp {
        debug!(
            rule_id = %ctx.rule_id,
            peer = %ctx.canonical_peer,
            ?code,
            "client rejected UDP flow"
        );
        ctx.stats
            .total_conns_open_err
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let mut dgram_stream = udp_datagram_framed(PrefixedStream::from_framed(framed));

    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => break,
            _ = ctx.session.cancel.cancelled() => break,
            maybe_pkt = ctx.rx.recv() => {
                let Some(pkt) = maybe_pkt else {
                    break;
                };
                let len = pkt.len();
                if let Err(e) = dgram_stream.send(pkt).await {
                    debug!(
                        rule_id = %ctx.rule_id,
                        peer = %ctx.canonical_peer,
                        error = %e,
                        "UDP mux write error"
                    );
                    break;
                }
                ctx.stats.bytes.record_rx(len);
            }
            inbound = dgram_stream.next() => {
                match inbound {
                    Some(Ok(bytes)) => {
                        ctx.entry
                            .last_activity_secs
                            .store(ctx.epoch.elapsed().as_secs(), Ordering::Relaxed);
                        if let Err(e) = ctx.socket.send_to(&bytes, ctx.raw_peer).await {
                            debug!(
                                rule_id = %ctx.rule_id,
                                peer = %ctx.canonical_peer,
                                error = %e,
                                "UDP public send_to error"
                            );
                        } else {
                            ctx.stats.bytes.record_tx(bytes.len());
                        }
                    }
                    Some(Err(e)) => {
                        debug!(
                            rule_id = %ctx.rule_id,
                            peer = %ctx.canonical_peer,
                            error = %e,
                            "UDP mux read error"
                        );
                        break;
                    }
                    None => break,
                }
            }
        }
    }
}
