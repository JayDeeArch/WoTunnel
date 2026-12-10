use dashmap::DashMap;
use rand::RngCore;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::common::{canonicalize_ip, sockets, unix_timestamp_ms, unix_timestamp_secs};
use crate::config::{StaticClientConfig, hash_token, parse_client_token};
use crate::proto::codec::{control_framed, recv_msg, send_msg, set_control_postauth};
use crate::proto::{
    ControlMsg, HEARTBEAT_INTERVAL_SECS, HEARTBEAT_TIMEOUT_SECS, HelloErrCode, KickReason,
    PROTO_VER, Rule, RuleClientState,
};
use crate::server::stats::ServerStats;
use crate::transport::MuxSession;
use crate::transport::tls_yamux::accept_tls_yamux;

const PREAUTH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ClientAuthRecord {
    pub id: String,
    pub name: String,
    pub token_hash: [u8; 32],
    pub enabled: bool,
}

impl From<&StaticClientConfig> for ClientAuthRecord {
    fn from(c: &StaticClientConfig) -> Self {
        Self {
            id: c.id.clone(),
            name: c.name.clone(),
            token_hash: hash_token(c.token.expose()),
            enabled: c.enabled,
        }
    }
}

#[derive(Debug, Clone)]
struct AuthFailureState {
    failures: u32,
    blocked_until: Instant,
}

pub struct SessionHandle {
    pub session_id: String,
    pub client_id: String,
    pub mux: Arc<dyn MuxSession>,
    pub cmd_tx: mpsc::Sender<ControlMsg>,
    pub cancel: CancellationToken,
    pub rule_states: DashMap<String, RuleClientState>,
}

pub struct SessionRegistry {
    pub sessions: DashMap<String, Arc<SessionHandle>>,
    pub auth_records: DashMap<String, ClientAuthRecord>,
    pub rules_by_client: DashMap<String, Vec<Rule>>,
    pub stats: Arc<ServerStats>,
    pub generation: AtomicU64,
    preauth_sem: Arc<Semaphore>,
    max_mux_streams: usize,
    auth_failures: DashMap<IpAddr, AuthFailureState>,
}

impl SessionRegistry {
    pub fn new(
        clients: &[StaticClientConfig],
        rules_by_client: Vec<(String, Vec<Rule>)>,
        stats: Arc<ServerStats>,
        max_preauth_conns: usize,
        max_mux_streams: usize,
    ) -> Arc<Self> {
        let auth_records = DashMap::new();
        for c in clients {
            auth_records.insert(c.id.clone(), ClientAuthRecord::from(c));
        }

        let rules_map = DashMap::new();
        for (cid, rules) in rules_by_client {
            rules_map.insert(cid, rules);
        }

        Arc::new(Self {
            sessions: DashMap::new(),
            auth_records,
            rules_by_client: rules_map,
            stats,
            generation: AtomicU64::new(1),
            preauth_sem: Arc::new(Semaphore::new(max_preauth_conns.max(1))),
            max_mux_streams,
            auth_failures: DashMap::new(),
        })
    }

    pub fn get_session(&self, client_id: &str) -> Option<Arc<SessionHandle>> {
        self.sessions.get(client_id).map(|e| e.value().clone())
    }

    pub async fn kick_all(&self, reason: KickReason) {
        let handles: Vec<Arc<SessionHandle>> =
            self.sessions.iter().map(|e| e.value().clone()).collect();
        for handle in handles {
            let _ = handle.cmd_tx.send(ControlMsg::Kick { reason }).await;
            handle.cancel.cancel();
            let _ = handle.mux.close().await;
        }
    }

    fn is_ip_throttled(&self, ip: IpAddr) -> bool {
        if let Some(entry) = self.auth_failures.get(&ip) {
            return Instant::now() < entry.blocked_until;
        }
        false
    }

    fn record_auth_failure(&self, ip: IpAddr) {
        let mut entry = self.auth_failures.entry(ip).or_insert(AuthFailureState {
            failures: 0,
            blocked_until: Instant::now(),
        });
        entry.failures = entry.failures.saturating_add(1);
        let shift = (entry.failures.saturating_sub(1)).min(6);
        let secs = (1u64 << shift).min(60);
        entry.blocked_until = Instant::now() + Duration::from_secs(secs);
    }

    fn clear_auth_failure(&self, ip: IpAddr) {
        self.auth_failures.remove(&ip);
    }

    pub async fn handle_control_connection(
        self: Arc<Self>,
        tcp: TcpStream,
        tls_config: Arc<rustls::ServerConfig>,
        shutdown: CancellationToken,
    ) {
        let Ok(peer_raw) = tcp.peer_addr() else {
            return;
        };
        let peer_ip = canonicalize_ip(peer_raw.ip());
        if self.is_ip_throttled(peer_ip) {
            debug!(%peer_ip, "dropping throttled pre-auth control connection");
            sockets::close_with_rst(tcp);
            return;
        }

        let Ok(preauth_permit) = self.preauth_sem.clone().try_acquire_owned() else {
            warn!(%peer_ip, "pre-auth connection limit reached; dropping connection");
            sockets::close_with_rst(tcp);
            return;
        };

        sockets::configure_tcp_nodelay(&tcp);
        sockets::configure_tcp_keepalive(&tcp);

        let handshake = tokio::time::timeout(PREAUTH_TIMEOUT, async {
            let mux: Arc<dyn MuxSession> =
                accept_tls_yamux(tcp, tls_config, self.max_mux_streams).await?;
            let control_stream = mux
                .accept_stream()
                .await?
                .ok_or_else(|| anyhow::anyhow!("control stream closed before Hello"))?;
            let mut framed = control_framed(control_stream);
            let hello = recv_msg::<_, ControlMsg>(&mut framed).await?;
            Ok::<_, anyhow::Error>((mux, framed, hello))
        })
        .await;

        let (mux, mut framed, hello_opt) = match handshake {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                debug!(%peer_ip, error = %e, "pre-auth handshake failed");
                return;
            }
            Err(_) => {
                debug!(%peer_ip, "pre-auth handshake timed out");
                return;
            }
        };

        let Some(ControlMsg::Hello {
            proto_ver,
            min_proto_ver,
            token,
            client_version,
            os,
            arch,
            capabilities: _,
        }) = hello_opt
        else {
            debug!(%peer_ip, "expected Hello as first control message");
            let _ = mux.close().await;
            return;
        };

        if min_proto_ver > PROTO_VER || proto_ver < PROTO_VER {
            let _ = send_msg(
                &mut framed,
                &ControlMsg::HelloErr {
                    code: HelloErrCode::UnsupportedProto,
                    message: format!("server requires protocol v{PROTO_VER}"),
                },
            )
            .await;
            let _ = mux.close().await;
            return;
        }

        let auth_result = self.authenticate_token(&token);
        let record = match auth_result {
            Ok(rec) => {
                self.clear_auth_failure(peer_ip);
                rec
            }
            Err((code, msg)) => {
                self.record_auth_failure(peer_ip);
                warn!(%peer_ip, ?code, "client authentication failed");
                let _ = send_msg(&mut framed, &ControlMsg::HelloErr { code, message: msg }).await;
                let _ = mux.close().await;
                return;
            }
        };

        // Pre-auth phase finished cleanly; release pre-auth slot before entering session loop.
        drop(preauth_permit);

        let session_id = new_session_id();
        set_control_postauth(&mut framed);

        let hello_ok = ControlMsg::HelloOk {
            session_id: session_id.clone(),
            client_id: record.id.clone(),
            server_proto_ver: PROTO_VER,
            heartbeat_secs: HEARTBEAT_INTERVAL_SECS,
            server_time_unix: unix_timestamp_secs(),
        };
        if let Err(e) = send_msg(&mut framed, &hello_ok).await {
            debug!(client_id = %record.id, error = %e, "failed to send HelloOk");
            let _ = mux.close().await;
            return;
        }

        let rules = self
            .rules_by_client
            .get(&record.id)
            .map(|r| r.clone())
            .unwrap_or_default();
        let generation = self.generation.load(Ordering::Relaxed);
        if let Err(e) = send_msg(&mut framed, &ControlMsg::SyncRules { generation, rules }).await {
            debug!(client_id = %record.id, error = %e, "failed to send SyncRules");
            let _ = mux.close().await;
            return;
        }

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ControlMsg>(64);
        let session_cancel = shutdown.child_token();
        let handle = Arc::new(SessionHandle {
            session_id: session_id.clone(),
            client_id: record.id.clone(),
            mux: mux.clone(),
            cmd_tx,
            cancel: session_cancel.clone(),
            rule_states: DashMap::new(),
        });

        // Atomically replace any stale session for the same client_id.
        if let Some(old) = self.sessions.insert(record.id.clone(), handle.clone()) {
            warn!(client_id = %record.id, old_session = %old.session_id, new_session = %session_id, "replacing existing client session");
            let _ = old.cmd_tx.try_send(ControlMsg::Kick {
                reason: KickReason::ReplacedByNewSession,
            });
            old.cancel.cancel();
            let old_mux = old.mux.clone();
            tokio::spawn(async move {
                let _ = old_mux.close().await;
            });
        }

        let c_stats = self.stats.client(&record.id);
        c_stats.online.store(true, Ordering::Relaxed);
        c_stats
            .last_seen_unix
            .store(unix_timestamp_secs(), Ordering::Relaxed);

        info!(
            client_id = %record.id,
            client_name = %record.name,
            %session_id,
            %peer_ip,
            %client_version,
            %os,
            %arch,
            "client session established"
        );

        let mut ping_seq: u64 = 0;
        let mut ping_tick =
            tokio::time::interval(Duration::from_secs(u64::from(HEARTBEAT_INTERVAL_SECS)));
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_tick.tick().await; // consume initial immediate tick

        let mut last_rx = tokio::time::Instant::now();
        let timeout_dur = Duration::from_secs(HEARTBEAT_TIMEOUT_SECS);
        let mut watchdog = tokio::time::interval(Duration::from_secs(5));
        watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = session_cancel.cancelled() => {
                    debug!(client_id = %record.id, %session_id, "session cancelled");
                    break;
                }
                msg_res = recv_msg::<_, ControlMsg>(&mut framed) => {
                    match msg_res {
                        Ok(Some(msg)) => {
                            last_rx = tokio::time::Instant::now();
                            match msg {
                                ControlMsg::Ping { seq, sent_at_ms } => {
                                    if send_msg(&mut framed, &ControlMsg::Pong { seq, echoed_at_ms: sent_at_ms }).await.is_err() {
                                        break;
                                    }
                                }
                                ControlMsg::Pong { seq: _, echoed_at_ms } => {
                                    let rtt = unix_timestamp_ms().saturating_sub(echoed_at_ms);
                                    c_stats.last_rtt_ms.store(rtt, Ordering::Relaxed);
                                }
                                ControlMsg::RuleStatus { rule_id, state } => {
                                    debug!(client_id = %record.id, %rule_id, ?state, "updated rule status");
                                    handle.rule_states.insert(rule_id, state);
                                }
                                _ => {}
                            }
                        }
                        Ok(None) => {
                            info!(client_id = %record.id, %session_id, "control stream closed by client");
                            break;
                        }
                        Err(e) => {
                            debug!(client_id = %record.id, %session_id, error = %e, "control stream read error");
                            break;
                        }
                    }
                }
                Some(cmd) = cmd_rx.recv() => {
                    let is_kick = matches!(cmd, ControlMsg::Kick { .. });
                    if let Err(e) = send_msg(&mut framed, &cmd).await {
                        debug!(client_id = %record.id, error = %e, "failed to send control command");
                        break;
                    }
                    if is_kick {
                        break;
                    }
                }
                _ = ping_tick.tick() => {
                    ping_seq = ping_seq.wrapping_add(1);
                    let ping = ControlMsg::Ping {
                        seq: ping_seq,
                        sent_at_ms: unix_timestamp_ms(),
                    };
                    if send_msg(&mut framed, &ping).await.is_err() {
                        break;
                    }
                }
                _ = watchdog.tick() => {
                    if last_rx.elapsed() >= timeout_dur {
                        warn!(client_id = %record.id, %session_id, "client heartbeat timed out");
                        break;
                    }
                }
            }
        }

        // Only remove if we are still the active session for this client_id.
        let removed_self = self
            .sessions
            .remove_if(&record.id, |_, current| current.session_id == session_id)
            .is_some();
        if removed_self {
            c_stats.online.store(false, Ordering::Relaxed);
            c_stats
                .last_seen_unix
                .store(unix_timestamp_secs(), Ordering::Relaxed);
        }

        let _ = mux.close().await;
        info!(client_id = %record.id, %session_id, "client session ended");
    }

    fn authenticate_token(
        &self,
        raw_token: &str,
    ) -> Result<ClientAuthRecord, (HelloErrCode, String)> {
        let parsed = parse_client_token(raw_token)
            .map_err(|_| (HelloErrCode::AuthFailed, "invalid credentials".to_owned()))?;
        let rec = self
            .auth_records
            .get(parsed.client_id)
            .map(|r| r.value().clone())
            .ok_or_else(|| (HelloErrCode::AuthFailed, "invalid credentials".to_owned()))?;

        let candidate_hash = hash_token(raw_token);
        if candidate_hash.ct_eq(&rec.token_hash).unwrap_u8() != 1 {
            return Err((HelloErrCode::AuthFailed, "invalid credentials".to_owned()));
        }
        if !rec.enabled {
            return Err((
                HelloErrCode::ClientDisabled,
                "client is disabled".to_owned(),
            ));
        }
        Ok(rec)
    }
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("ses_{}", hex::encode(bytes))
}
