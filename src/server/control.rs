use dashmap::DashMap;
use rand::RngCore;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::common::{canonicalize_ip, sockets, unix_timestamp_ms, unix_timestamp_secs};
use crate::config::{StaticClientConfig, hash_token, parse_client_token};
use crate::proto::codec::{control_framed, recv_msg, send_msg, set_control_postauth};
use crate::proto::{
    ControlMsg, DiscoveredService, HEARTBEAT_INTERVAL_SECS, HEARTBEAT_TIMEOUT_SECS, HelloErrCode,
    KickReason, MAX_DISCOVERED_SERVICES, PROTO_VER, Rule, RuleClientState, capabilities,
};
use crate::server::stats::ServerStats;
use crate::server::store::{ClientRow, Store};
use crate::transport::MuxSession;
use crate::transport::tls_yamux::accept_tls_yamux;

const PREAUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_AUTH_FAILURE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    ClientStatus { client_id: String, online: bool },
    RuleChanged { rule_id: String },
    ClientChanged { client_id: String },
    ClientDiscoveryUpdated { client_id: String },
}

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

impl From<&ClientRow> for ClientAuthRecord {
    fn from(c: &ClientRow) -> Self {
        Self {
            id: c.id.clone(),
            name: c.name.clone(),
            token_hash: c.token_hash,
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
    pub discovered_services: std::sync::RwLock<Vec<DiscoveredService>>,
    pub discovery_updated_at: AtomicI64,
    pub discovery_supported: bool,
    pub peer_ip: IpAddr,
    pub client_version: String,
    pub os: String,
}

impl SessionHandle {
    pub fn discovered_services_snapshot(&self) -> Vec<DiscoveredService> {
        self.discovered_services
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_discovered_services(&self, services: Vec<DiscoveredService>, updated_at: i64) {
        if let Ok(mut guard) = self.discovered_services.write() {
            *guard = services;
        }
        self.discovery_updated_at
            .store(updated_at, Ordering::Relaxed);
    }

    pub fn discovery_updated_at(&self) -> Option<i64> {
        let ts = self.discovery_updated_at.load(Ordering::Relaxed);
        (ts > 0).then_some(ts)
    }
}

pub struct SessionRegistry {
    pub sessions: DashMap<String, Arc<SessionHandle>>,
    pub auth_records: DashMap<String, ClientAuthRecord>,
    pub rules_by_client: DashMap<String, Vec<Rule>>,
    pub dismissed_propositions: DashMap<String, HashSet<String>>,
    pub stats: Arc<ServerStats>,
    pub generation: AtomicU64,
    pub events: broadcast::Sender<ServerEvent>,
    store: Option<Arc<Store>>,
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
        let records: Vec<ClientAuthRecord> = clients.iter().map(ClientAuthRecord::from).collect();
        Self::with_records(
            records,
            rules_by_client,
            stats,
            max_preauth_conns,
            max_mux_streams,
            None,
        )
    }

    pub fn with_records(
        records: Vec<ClientAuthRecord>,
        rules_by_client: Vec<(String, Vec<Rule>)>,
        stats: Arc<ServerStats>,
        max_preauth_conns: usize,
        max_mux_streams: usize,
        store: Option<Arc<Store>>,
    ) -> Arc<Self> {
        let auth_records = DashMap::new();
        for r in records {
            auth_records.insert(r.id.clone(), r);
        }

        let rules_map = DashMap::new();
        for (cid, rules) in rules_by_client {
            rules_map.insert(cid, rules);
        }

        let (events, _) = broadcast::channel(256);

        Arc::new(Self {
            sessions: DashMap::new(),
            auth_records,
            rules_by_client: rules_map,
            dismissed_propositions: DashMap::new(),
            stats,
            generation: AtomicU64::new(1),
            events,
            store,
            preauth_sem: Arc::new(Semaphore::new(max_preauth_conns.max(1))),
            max_mux_streams,
            auth_failures: DashMap::new(),
        })
    }

    pub fn emit(&self, event: ServerEvent) {
        let _ = self.events.send(event);
    }

    pub fn get_session(&self, client_id: &str) -> Option<Arc<SessionHandle>> {
        self.sessions.get(client_id).map(|e| e.value().clone())
    }

    pub fn dismiss_proposition(&self, client_id: &str, key: String) {
        let mut entry = self
            .dismissed_propositions
            .entry(client_id.to_owned())
            .or_default();
        if entry.len() < MAX_DISCOVERED_SERVICES * 2 {
            entry.insert(key);
        }
        drop(entry);
        self.emit(ServerEvent::ClientDiscoveryUpdated {
            client_id: client_id.to_owned(),
        });
    }

    pub fn undismiss_proposition(&self, client_id: &str, key: &str) {
        if let Some(mut entry) = self.dismissed_propositions.get_mut(client_id) {
            entry.remove(key);
        }
    }

    pub fn reset_dismissed_propositions(&self, client_id: &str) {
        self.dismissed_propositions.remove(client_id);
        self.emit(ServerEvent::ClientDiscoveryUpdated {
            client_id: client_id.to_owned(),
        });
    }

    pub fn dismissed_keys(&self, client_id: &str) -> HashSet<String> {
        self.dismissed_propositions
            .get(client_id)
            .map(|e| e.value().clone())
            .unwrap_or_default()
    }

    pub fn upsert_client_auth(&self, record: ClientAuthRecord) {
        let client_id = record.id.clone();
        let enabled = record.enabled;
        self.auth_records.insert(client_id.clone(), record);
        if !enabled {
            self.kick_client(&client_id, KickReason::ClientDisabled);
        }
        self.emit(ServerEvent::ClientChanged { client_id });
    }

    pub fn rotate_client_token(&self, client_id: &str, new_hash: [u8; 32]) {
        if let Some(mut rec) = self.auth_records.get_mut(client_id) {
            rec.token_hash = new_hash;
        }
        self.kick_client(client_id, KickReason::TokenRevoked);
        self.emit(ServerEvent::ClientChanged {
            client_id: client_id.to_owned(),
        });
    }

    pub fn remove_client(&self, client_id: &str) {
        self.auth_records.remove(client_id);
        self.rules_by_client.remove(client_id);
        self.dismissed_propositions.remove(client_id);
        self.kick_client(client_id, KickReason::TokenRevoked);
        self.emit(ServerEvent::ClientChanged {
            client_id: client_id.to_owned(),
        });
    }

    pub fn kick_client(&self, client_id: &str, reason: KickReason) {
        if let Some((_, handle)) = self.sessions.remove(client_id) {
            let c_stats = self.stats.client(client_id);
            c_stats.online.store(false, Ordering::Relaxed);
            c_stats
                .last_seen_unix
                .store(unix_timestamp_secs(), Ordering::Relaxed);
            tokio::spawn(async move {
                let _ = handle.cmd_tx.send(ControlMsg::Kick { reason }).await;
                handle.cancel.cancel();
                let _ = handle.mux.close().await;
            });
            self.emit(ServerEvent::ClientStatus {
                client_id: client_id.to_owned(),
                online: false,
            });
        }
    }

    pub fn set_client_rules(&self, client_id: &str, rules: Vec<Rule>) {
        self.rules_by_client.insert(client_id.to_owned(), rules);
    }

    pub async fn push_rule_added(&self, client_id: &str, rule: Rule) {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(session) = self.get_session(client_id) {
            let _ = session
                .cmd_tx
                .send(ControlMsg::RuleAdded { generation, rule })
                .await;
        }
    }

    pub async fn push_rule_updated(&self, client_id: &str, rule: Rule) {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(session) = self.get_session(client_id) {
            let _ = session
                .cmd_tx
                .send(ControlMsg::RuleUpdated { generation, rule })
                .await;
        }
    }

    pub async fn push_rule_removed(&self, client_id: &str, rule_id: &str) {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(session) = self.get_session(client_id) {
            session.rule_states.remove(rule_id);
            let _ = session
                .cmd_tx
                .send(ControlMsg::RuleRemoved {
                    generation,
                    rule_id: rule_id.to_owned(),
                })
                .await;
        }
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
        if !self.auth_failures.contains_key(&ip)
            && self.auth_failures.len() >= MAX_AUTH_FAILURE_ENTRIES
            && let Some(oldest) = self
                .auth_failures
                .iter()
                .min_by_key(|entry| entry.value().blocked_until)
                .map(|entry| *entry.key())
        {
            self.auth_failures.remove(&oldest);
        }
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
            capabilities: client_caps,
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
        let discovery_supported = (client_caps & capabilities::LOCAL_DISCOVERY) != 0;
        let handle = Arc::new(SessionHandle {
            session_id: session_id.clone(),
            client_id: record.id.clone(),
            mux: mux.clone(),
            cmd_tx,
            cancel: session_cancel.clone(),
            rule_states: DashMap::new(),
            discovered_services: std::sync::RwLock::new(Vec::new()),
            discovery_updated_at: AtomicI64::new(0),
            discovery_supported,
            peer_ip,
            client_version: client_version.clone(),
            os: os.clone(),
        });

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

        let now = unix_timestamp_secs();
        let c_stats = self.stats.client(&record.id);
        c_stats.online.store(true, Ordering::Relaxed);
        c_stats.last_seen_unix.store(now, Ordering::Relaxed);
        if let Some(store) = &self.store {
            let store = store.clone();
            let cid = record.id.clone();
            let ip_s = Some(peer_ip.to_string());
            let ver_s = Some(client_version.clone());
            tokio::spawn(async move {
                let _ = store.update_client_presence(cid, now, ip_s, ver_s).await;
            });
        }
        self.emit(ServerEvent::ClientStatus {
            client_id: record.id.clone(),
            online: true,
        });

        info!(
            client_id = %record.id,
            client_name = %record.name,
            %session_id,
            %peer_ip,
            %client_version,
            %os,
            %arch,
            discovery_supported,
            "client session established"
        );

        let mut ping_seq: u64 = 0;
        let mut ping_tick =
            tokio::time::interval(Duration::from_secs(u64::from(HEARTBEAT_INTERVAL_SECS)));
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_tick.tick().await;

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
                                    handle.rule_states.insert(rule_id.clone(), state);
                                    self.emit(ServerEvent::RuleChanged { rule_id });
                                }
                                ControlMsg::DiscoveredServices { services } => {
                                    let sanitized = sanitize_discovered_services(services);
                                    debug!(
                                        client_id = %record.id,
                                        count = sanitized.len(),
                                        "received local service discovery propositions"
                                    );
                                    handle.set_discovered_services(sanitized, unix_timestamp_secs());
                                    self.emit(ServerEvent::ClientDiscoveryUpdated {
                                        client_id: record.id.clone(),
                                    });
                                }
                                _ => {}
                            }
                        }
                        Ok(None) => {
                            info!(client_id = %record.id, %session_id, "control stream closed by client");
                            break;
                        }
                        Err(e) => {
                            debug!(client_id = %record.id, %session_id, error = %e, "control stream error");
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

        let removed_self = self
            .sessions
            .remove_if(&record.id, |_, current| current.session_id == session_id)
            .is_some();
        if removed_self {
            let end_ts = unix_timestamp_secs();
            c_stats.online.store(false, Ordering::Relaxed);
            c_stats.last_seen_unix.store(end_ts, Ordering::Relaxed);
            if let Some(store) = &self.store {
                let store = store.clone();
                let cid = record.id.clone();
                tokio::spawn(async move {
                    let _ = store.update_client_presence(cid, end_ts, None, None).await;
                });
            }
            self.emit(ServerEvent::ClientStatus {
                client_id: record.id.clone(),
                online: false,
            });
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

fn sanitize_discovered_services(services: Vec<DiscoveredService>) -> Vec<DiscoveredService> {
    let mut out = Vec::with_capacity(services.len().min(MAX_DISCOVERED_SERVICES));
    let mut seen = HashSet::new();
    for svc in services {
        if out.len() >= MAX_DISCOVERED_SERVICES {
            break;
        }
        let target_host = truncate_clean(&svc.target_host, 128);
        if svc.target_port == 0 || target_host.is_empty() {
            continue;
        }
        let bind_addr = truncate_clean(&svc.bind_addr, 128);
        let suggested_name = truncate_clean(&svc.suggested_name, 64);
        let process_name = svc
            .process_name
            .as_deref()
            .map(|s| truncate_clean(s, 64))
            .filter(|s| !s.is_empty());
        let key = crate::proto::proposition_key(svc.proto, &target_host, svc.target_port);
        if !seen.insert(key) {
            continue;
        }
        out.push(DiscoveredService {
            proto: svc.proto,
            bind_addr: if bind_addr.is_empty() {
                target_host.clone()
            } else {
                bind_addr
            },
            target_host,
            target_port: svc.target_port,
            suggested_public_port: if svc.suggested_public_port == 0 {
                svc.target_port
            } else {
                svc.suggested_public_port
            },
            suggested_name: if suggested_name.is_empty() {
                format!("{}-{}", svc.proto.as_str(), svc.target_port)
            } else {
                suggested_name
            },
            process_name,
            pid: svc.pid,
        });
    }
    out
}

fn truncate_clean(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("ses_{}", hex::encode(bytes))
}
