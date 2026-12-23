use dashmap::DashMap;
use futures_util::FutureExt;
use ipnet::IpNet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::common::cidr::source_ip_allowed;
use crate::common::counting_io::CountingIo;
use crate::common::sockets::{close_with_rst, configure_tcp_nodelay};
use crate::common::{canonicalize_addr, unix_timestamp_secs};
use crate::config::{PortPolicy, StaticForwardConfig, ips_conflict};
use crate::proto::codec::{PrefixedStream, data_header_framed, recv_msg_required, send_msg};
use crate::proto::{
    DATA_OPEN_TIMEOUT_SECS, DEFAULT_UDP_IDLE_SECS, OpenRequest, OpenResponse, Proto, ProxyProtocol,
    Rule,
};
use crate::server::control::{ServerEvent, SessionRegistry};
use crate::server::stats::{RuleStats, ServerStats};
use crate::server::store::{ForwardRow, Store, StoreError};
use crate::server::udp::{UdpAcceptCtx, run_udp_accept_loop};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleRuntimeState {
    Active,
    Disabled,
    BindError(String),
}

#[derive(Debug, Clone)]
pub struct ForwardSpec {
    pub id: String,
    pub client_id: String,
    pub name: String,
    pub proto: Proto,
    pub bind_addr: IpAddr,
    pub public_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub proxy_protocol: ProxyProtocol,
    pub allow_cidrs: Vec<IpNet>,
    pub max_conns: u32,
    pub udp_idle_secs: u32,
    pub unbind_when_offline: bool,
    pub enabled: bool,
}

impl From<&ForwardRow> for ForwardSpec {
    fn from(r: &ForwardRow) -> Self {
        Self {
            id: r.id.clone(),
            client_id: r.client_id.clone(),
            name: r.name.clone(),
            proto: r.proto,
            bind_addr: r.bind_addr,
            public_port: r.public_port,
            target_host: r.target_host.clone(),
            target_port: r.target_port,
            proxy_protocol: r.proxy_protocol,
            allow_cidrs: r.allow_cidrs.clone(),
            max_conns: r.max_conns,
            udp_idle_secs: r.udp_idle_secs,
            unbind_when_offline: r.unbind_when_offline,
            enabled: r.enabled,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ForwardInput {
    pub client_id: String,
    pub name: String,
    pub proto: Proto,
    pub bind_addr: IpAddr,
    pub public_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub proxy_protocol: ProxyProtocol,
    pub allow_cidrs: Vec<IpNet>,
    pub max_conns: Option<u32>,
    pub udp_idle_secs: Option<u32>,
    pub unbind_when_offline: bool,
    pub enabled: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ManageError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("port policy denied: {0}")]
    Policy(String),
    #[error("listener conflict: {0}")]
    Conflict(String),
    #[error("bind failed: {0}")]
    Bind(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("database error: {0}")]
    Store(#[from] StoreError),
}

pub struct ActiveForward {
    pub spec: ForwardSpec,
    pub local_tcp_addr: Option<SocketAddr>,
    pub local_udp_addr: Option<SocketAddr>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

struct BoundSockets {
    tcp: Option<TcpListener>,
    udp: Option<Arc<UdpSocket>>,
}

pub struct ForwardManager {
    forwards: DashMap<String, ActiveForward>,
    runtime_states: DashMap<String, RuleRuntimeState>,
    registry: Arc<SessionRegistry>,
    stats: Arc<ServerStats>,
    default_max_conns: u32,
    default_max_udp_flows: u32,
    manage_lock: Mutex<()>,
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
            runtime_states: DashMap::new(),
            registry,
            stats,
            default_max_conns,
            default_max_udp_flows,
            manage_lock: Mutex::new(()),
        })
    }

    pub async fn start_static(
        self: &Arc<Self>,
        configs: &[StaticForwardConfig],
        shutdown: &CancellationToken,
    ) -> anyhow::Result<()> {
        for fwd in configs {
            if !fwd.enabled {
                self.runtime_states
                    .insert(fwd.id.clone(), RuleRuntimeState::Disabled);
                continue;
            }
            let spec = ForwardSpec {
                id: fwd.id.clone(),
                client_id: fwd.client_id.clone(),
                name: if fwd.name.is_empty() {
                    fwd.id.clone()
                } else {
                    fwd.name.clone()
                },
                proto: fwd.proto,
                bind_addr: fwd.bind_addr,
                public_port: fwd.public_port,
                target_host: fwd.target_host.clone(),
                target_port: fwd.target_port,
                proxy_protocol: fwd.proxy_protocol,
                allow_cidrs: fwd.allow_cidrs.clone(),
                max_conns: fwd.max_conns.unwrap_or(self.default_max_conns),
                udp_idle_secs: fwd.udp_idle_secs.unwrap_or(DEFAULT_UDP_IDLE_SECS),
                unbind_when_offline: fwd.unbind_when_offline,
                enabled: fwd.enabled,
            };
            let sockets = Self::bind_sockets(&spec)
                .await
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            self.spawn_bound(spec, sockets, shutdown);
        }
        Ok(())
    }

    /// Reconcile all forwards stored in SQLite on startup. Bind failures are recorded
    /// as `RuleRuntimeState::BindError` instead of crashing the server.
    pub async fn start_from_store(
        self: &Arc<Self>,
        rows: &[ForwardRow],
        shutdown: &CancellationToken,
    ) {
        for row in rows {
            if !row.enabled {
                self.runtime_states
                    .insert(row.id.clone(), RuleRuntimeState::Disabled);
                continue;
            }
            let spec = ForwardSpec::from(row);
            match Self::bind_sockets(&spec).await {
                Ok(sockets) => {
                    self.spawn_bound(spec, sockets, shutdown);
                }
                Err(e) => {
                    warn!(rule_id = %row.id, error = %e, "startup bind failed; marking rule BindError");
                    self.runtime_states
                        .insert(row.id.clone(), RuleRuntimeState::BindError(e.to_string()));
                }
            }
        }
        self.sync_registry_rules_from_rows(rows);
    }

    pub async fn add_forward_live(
        self: &Arc<Self>,
        store: &Store,
        policy: &PortPolicy,
        input: ForwardInput,
        actor: &str,
        shutdown: &CancellationToken,
    ) -> Result<ForwardRow, ManageError> {
        let _guard = self.manage_lock.lock().await;
        Self::validate_input(&input, policy)?;
        if store.get_client(&input.client_id).await?.is_none() {
            return Err(ManageError::NotFound(format!(
                "client '{}'",
                input.client_id
            )));
        }

        let id = format!("fwd_{}", ulid::Ulid::new());
        let row = self.build_forward_row(id.clone(), &id, unix_timestamp_secs(), input);

        let existing = store.list_forwards().await?;
        if row.enabled {
            Self::check_overlap(&existing, &row, None)?;
        }

        let spec = ForwardSpec::from(&row);
        let bound = if row.enabled {
            Some(Self::bind_sockets(&spec).await?)
        } else {
            None
        };

        // Bind-before-commit: if SQLite write fails, `bound` drops cleanly.
        let inserted = store.insert_forward(row.clone(), actor.to_owned()).await?;

        if let Some(sockets) = bound {
            self.spawn_bound(spec, sockets, shutdown);
        } else {
            self.runtime_states
                .insert(inserted.id.clone(), RuleRuntimeState::Disabled);
        }

        crate::server::sync_all_client_rules(&self.registry, store).await;
        if inserted.enabled {
            self.registry
                .push_rule_added(&inserted.client_id, inserted.to_wire_rule())
                .await;
        }
        self.registry.emit(ServerEvent::RuleChanged {
            rule_id: inserted.id.clone(),
        });
        Ok(inserted)
    }

    pub async fn update_forward_live(
        self: &Arc<Self>,
        store: &Store,
        policy: &PortPolicy,
        id: &str,
        input: ForwardInput,
        actor: &str,
        shutdown: &CancellationToken,
    ) -> Result<ForwardRow, ManageError> {
        let _guard = self.manage_lock.lock().await;
        Self::validate_input(&input, policy)?;
        let old = store
            .get_forward(id)
            .await?
            .ok_or_else(|| ManageError::NotFound(format!("forward '{id}'")))?;
        if store.get_client(&input.client_id).await?.is_none() {
            return Err(ManageError::NotFound(format!(
                "client '{}'",
                input.client_id
            )));
        }

        let new_row = self.build_forward_row(old.id.clone(), &old.name, old.created_at, input);

        let existing = store.list_forwards().await?;
        if new_row.enabled {
            Self::check_overlap(&existing, &new_row, Some(id))?;
        }

        // Stop old listener first so the same port/proto can be rebound cleanly.
        self.stop_single(id);
        // Yield briefly to let cancelled accept tasks drop sockets.
        tokio::task::yield_now().await;

        let spec = ForwardSpec::from(&new_row);
        let bound = if new_row.enabled {
            match Self::bind_sockets(&spec).await {
                Ok(b) => Some(b),
                Err(bind_err) => {
                    self.restore_previous_listener(&old, shutdown).await;
                    return Err(bind_err);
                }
            }
        } else {
            None
        };

        let updated = match store
            .update_forward(new_row.clone(), actor.to_owned())
            .await
        {
            Ok(r) => r,
            Err(e) => {
                drop(bound);
                self.restore_previous_listener(&old, shutdown).await;
                return Err(e.into());
            }
        };

        if let Some(sockets) = bound {
            self.spawn_bound(spec, sockets, shutdown);
        } else {
            self.runtime_states
                .insert(updated.id.clone(), RuleRuntimeState::Disabled);
        }

        crate::server::sync_all_client_rules(&self.registry, store).await;

        if old.client_id != updated.client_id {
            if old.enabled {
                self.registry
                    .push_rule_removed(&old.client_id, &old.id)
                    .await;
            }
            if updated.enabled {
                self.registry
                    .push_rule_added(&updated.client_id, updated.to_wire_rule())
                    .await;
            }
        } else if updated.enabled && !old.enabled {
            self.registry
                .push_rule_added(&updated.client_id, updated.to_wire_rule())
                .await;
        } else if !updated.enabled && old.enabled {
            self.registry
                .push_rule_removed(&updated.client_id, &updated.id)
                .await;
        } else if updated.enabled {
            self.registry
                .push_rule_updated(&updated.client_id, updated.to_wire_rule())
                .await;
        }

        self.registry.emit(ServerEvent::RuleChanged {
            rule_id: updated.id.clone(),
        });
        Ok(updated)
    }

    fn build_forward_row(
        &self,
        id: String,
        fallback_name: &str,
        created_at: i64,
        input: ForwardInput,
    ) -> ForwardRow {
        let name = if input.name.trim().is_empty() {
            fallback_name.to_owned()
        } else {
            input.name.trim().to_owned()
        };
        ForwardRow {
            id,
            client_id: input.client_id,
            name,
            proto: input.proto,
            bind_addr: input.bind_addr,
            public_port: input.public_port,
            target_host: input.target_host.trim().to_owned(),
            target_port: input.target_port,
            proxy_protocol: input.proxy_protocol,
            allow_cidrs: input.allow_cidrs,
            max_conns: input.max_conns.unwrap_or(self.default_max_conns).max(1),
            udp_idle_secs: input.udp_idle_secs.unwrap_or(DEFAULT_UDP_IDLE_SECS).max(1),
            unbind_when_offline: input.unbind_when_offline,
            enabled: input.enabled,
            created_at,
        }
    }

    async fn restore_previous_listener(
        self: &Arc<Self>,
        old: &ForwardRow,
        shutdown: &CancellationToken,
    ) {
        if old.enabled {
            let old_spec = ForwardSpec::from(old);
            if let Ok(old_sockets) = Self::bind_sockets(&old_spec).await {
                self.spawn_bound(old_spec, old_sockets, shutdown);
            }
        }
    }

    pub async fn toggle_forward_live(
        self: &Arc<Self>,
        store: &Store,
        policy: &PortPolicy,
        id: &str,
        enabled: bool,
        actor: &str,
        shutdown: &CancellationToken,
    ) -> Result<ForwardRow, ManageError> {
        let row = store
            .get_forward(id)
            .await?
            .ok_or_else(|| ManageError::NotFound(format!("forward '{id}'")))?;
        let input = ForwardInput {
            client_id: row.client_id,
            name: row.name,
            proto: row.proto,
            bind_addr: row.bind_addr,
            public_port: row.public_port,
            target_host: row.target_host,
            target_port: row.target_port,
            proxy_protocol: row.proxy_protocol,
            allow_cidrs: row.allow_cidrs,
            max_conns: Some(row.max_conns),
            udp_idle_secs: Some(row.udp_idle_secs),
            unbind_when_offline: row.unbind_when_offline,
            enabled,
        };
        self.update_forward_live(store, policy, id, input, actor, shutdown)
            .await
    }

    pub async fn delete_forward_live(
        self: &Arc<Self>,
        store: &Store,
        id: &str,
        actor: &str,
    ) -> Result<(), ManageError> {
        let _guard = self.manage_lock.lock().await;
        let old = store
            .get_forward(id)
            .await?
            .ok_or_else(|| ManageError::NotFound(format!("forward '{id}'")))?;

        self.stop_single(id);
        self.runtime_states.remove(id);
        store
            .delete_forward(id.to_owned(), actor.to_owned())
            .await?;

        crate::server::sync_all_client_rules(&self.registry, store).await;
        if old.enabled {
            self.registry
                .push_rule_removed(&old.client_id, &old.id)
                .await;
        }
        self.registry
            .emit(ServerEvent::RuleChanged { rule_id: old.id });
        Ok(())
    }

    pub async fn unbind_client_forwards(&self, client_id: &str) {
        let _guard = self.manage_lock.lock().await;
        let ids: Vec<String> = self
            .forwards
            .iter()
            .filter(|e| e.spec.client_id == client_id)
            .map(|e| e.key().clone())
            .collect();
        for id in ids {
            self.stop_single(&id);
            self.runtime_states.remove(&id);
        }
    }

    pub fn runtime_state(&self, rule_id: &str) -> RuleRuntimeState {
        if self.forwards.get(rule_id).is_some_and(|entry| {
            !entry.cancel.is_cancelled() && entry.tasks.iter().any(JoinHandle::is_finished)
        }) {
            return RuleRuntimeState::BindError("listener task exited unexpectedly".into());
        }
        self.runtime_states
            .get(rule_id)
            .map(|e| e.value().clone())
            .unwrap_or(RuleRuntimeState::Disabled)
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

    /// Disabled rules and client sessions being offline are not listener failures.
    pub fn listeners_healthy(&self) -> bool {
        !self
            .runtime_states
            .iter()
            .any(|entry| matches!(entry.value(), RuleRuntimeState::BindError(_)))
            && !self.forwards.iter().any(|entry| {
                !entry.cancel.is_cancelled() && entry.tasks.iter().any(JoinHandle::is_finished)
            })
    }

    pub fn stop_all(&self) {
        drop(self.stop_all_and_take_tasks());
    }

    pub(crate) fn stop_all_and_take_tasks(&self) -> Vec<JoinHandle<()>> {
        let ids: Vec<_> = self
            .forwards
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        let mut tasks = Vec::new();
        for id in ids {
            if let Some((_, entry)) = self.forwards.remove(&id) {
                entry.cancel.cancel();
                tasks.extend(entry.tasks);
            }
        }
        tasks
    }

    fn stop_single(&self, id: &str) {
        if let Some((_, active)) = self.forwards.remove(id) {
            active.cancel.cancel();
        }
    }

    fn sync_registry_rules_from_rows(&self, rows: &[ForwardRow]) {
        let mut grouped: std::collections::HashMap<String, Vec<Rule>> =
            std::collections::HashMap::new();
        for r in rows {
            if r.enabled {
                grouped
                    .entry(r.client_id.clone())
                    .or_default()
                    .push(r.to_wire_rule());
            }
        }
        let existing_keys: Vec<String> = self
            .registry
            .rules_by_client
            .iter()
            .map(|e| e.key().clone())
            .collect();
        for k in existing_keys {
            if !grouped.contains_key(&k) {
                self.registry.set_client_rules(&k, Vec::new());
            }
        }
        for (cid, rules) in grouped {
            self.registry.set_client_rules(&cid, rules);
        }
    }

    fn validate_input(input: &ForwardInput, policy: &PortPolicy) -> Result<(), ManageError> {
        if input.target_host.trim().is_empty() || input.target_port == 0 {
            return Err(ManageError::Validation(
                "target_host and target_port must be valid".into(),
            ));
        }
        if !policy.is_allowed(input.public_port) {
            return Err(ManageError::Policy(format!(
                "port {} is not permitted by server port policy",
                input.public_port
            )));
        }
        Ok(())
    }

    fn check_overlap(
        existing: &[ForwardRow],
        candidate: &ForwardRow,
        exclude_id: Option<&str>,
    ) -> Result<(), ManageError> {
        for other in existing {
            if Some(other.id.as_str()) == exclude_id || !other.enabled {
                continue;
            }
            if other.public_port == candidate.public_port
                && other.proto.overlaps(candidate.proto)
                && ips_conflict(other.bind_addr, candidate.bind_addr)
            {
                return Err(ManageError::Conflict(format!(
                    "conflicts with rule '{}' ({}:{} {})",
                    other.name, other.bind_addr, other.public_port, other.proto
                )));
            }
        }
        Ok(())
    }

    async fn bind_sockets(spec: &ForwardSpec) -> Result<BoundSockets, ManageError> {
        let addr = SocketAddr::new(spec.bind_addr, spec.public_port);
        let tcp = if spec.proto.includes_tcp() {
            Some(
                TcpListener::bind(addr)
                    .await
                    .map_err(|e| ManageError::Bind(format!("TCP {addr}: {e}")))?,
            )
        } else {
            None
        };
        let udp = if spec.proto.includes_udp() {
            Some(Arc::new(UdpSocket::bind(addr).await.map_err(|e| {
                ManageError::Bind(format!("UDP {addr}: {e}"))
            })?))
        } else {
            None
        };
        Ok(BoundSockets { tcp, udp })
    }

    fn spawn_bound(
        self: &Arc<Self>,
        spec: ForwardSpec,
        sockets: BoundSockets,
        shutdown: &CancellationToken,
    ) {
        let cancel = shutdown.child_token();
        let rule_stats = self.stats.rule(&spec.id);
        let mut local_tcp_addr = None;
        let mut local_udp_addr = None;
        let mut tasks = Vec::new();

        if let Some(listener) = sockets.tcp {
            local_tcp_addr = listener.local_addr().ok();
            let sem = Arc::new(Semaphore::new(spec.max_conns.max(1) as usize));
            info!(
                rule_id = %spec.id,
                client_id = %spec.client_id,
                listen = ?local_tcp_addr,
                target = %format!("{}:{}", spec.target_host, spec.target_port),
                "bound public TCP listener"
            );
            let ctx = TcpAcceptCtx {
                rule_id: spec.id.clone(),
                client_id: spec.client_id.clone(),
                proxy_protocol: spec.proxy_protocol,
                allow_cidrs: spec.allow_cidrs.clone(),
                registry: self.registry.clone(),
                stats: rule_stats.clone(),
                sem,
                cancel: cancel.clone(),
            };
            tasks.push(spawn_listener(
                &spec.id,
                "TCP",
                cancel.clone(),
                run_tcp_accept_loop(listener, ctx),
            ));
        }

        if let Some(udp_sock) = sockets.udp {
            local_udp_addr = udp_sock.local_addr().ok();
            info!(
                rule_id = %spec.id,
                client_id = %spec.client_id,
                listen = ?local_udp_addr,
                target = %format!("{}:{}", spec.target_host, spec.target_port),
                "bound public UDP listener"
            );
            let ctx = UdpAcceptCtx {
                rule_id: spec.id.clone(),
                client_id: spec.client_id.clone(),
                allow_cidrs: spec.allow_cidrs.clone(),
                udp_idle_secs: u64::from(spec.udp_idle_secs.max(1)),
                max_udp_flows: self.default_max_udp_flows.max(1) as usize,
                registry: self.registry.clone(),
                stats: rule_stats,
                cancel: cancel.clone(),
            };
            tasks.push(spawn_listener(
                &spec.id,
                "UDP",
                cancel.clone(),
                run_udp_accept_loop(udp_sock, ctx),
            ));
        }

        self.runtime_states
            .insert(spec.id.clone(), RuleRuntimeState::Active);
        self.forwards.insert(
            spec.id.clone(),
            ActiveForward {
                spec,
                local_tcp_addr,
                local_udp_addr,
                cancel,
                tasks,
            },
        );
    }
}

fn spawn_listener(
    rule_id: &str,
    protocol: &'static str,
    cancel: CancellationToken,
    future: impl Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    let rule_id = rule_id.to_owned();
    tokio::spawn(async move {
        if AssertUnwindSafe(future).catch_unwind().await.is_err() {
            error!(%rule_id, %protocol, "forward listener panicked");
        } else if !cancel.is_cancelled() {
            error!(%rule_id, %protocol, "forward listener exited unexpectedly");
        }
    })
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
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                debug!(rule_id = %ctx.rule_id, "TCP accept loop cancelled");
                break;
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(err) = result {
                    error!(rule_id = %ctx.rule_id, %err, "forward connection task failed");
                }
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

                if !source_ip_allowed(&ctx.allow_cidrs, peer.ip()) {
                    ctx.stats.total_conns_acl_denied.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    close_with_rst(visitor);
                    continue;
                }

                let Some(session) = ctx.registry.get_session(&ctx.client_id) else {
                    ctx.stats.total_conns_offline.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    close_with_rst(visitor);
                    continue;
                };

                let Ok(permit) = ctx.sem.clone().try_acquire_owned() else {
                    ctx.stats.total_conns_max_conns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    close_with_rst(visitor);
                    continue;
                };

                let local = visitor
                    .local_addr()
                    .map(canonicalize_addr)
                    .unwrap_or(peer);

                let visitor_ctx = VisitorTcpCtx {
                    visitor,
                    peer,
                    local,
                    rule_id: ctx.rule_id.clone(),
                    proxy_protocol: ctx.proxy_protocol,
                    session,
                    stats: ctx.stats.clone(),
                    cancel: ctx.cancel.child_token(),
                };

                connections.spawn(async move {
                    let _permit = permit;
                    handle_visitor_tcp(visitor_ctx).await;
                });
            }
        }
    }
    drop(listener);
    while let Some(result) = connections.join_next().await {
        if let Err(err) = result {
            error!(rule_id = %ctx.rule_id, %err, "forward connection task failed during shutdown");
        }
    }
}

struct VisitorTcpCtx {
    visitor: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    rule_id: String,
    proxy_protocol: ProxyProtocol,
    session: Arc<crate::server::control::SessionHandle>,
    stats: Arc<RuleStats>,
    cancel: CancellationToken,
}

async fn handle_visitor_tcp(ctx: VisitorTcpCtx) {
    let VisitorTcpCtx {
        visitor,
        peer,
        local,
        rule_id,
        proxy_protocol,
        session,
        stats,
        cancel,
    } = ctx;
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

#[cfg(test)]
mod health_tests {
    use super::*;

    #[tokio::test]
    async fn forward_listener_health_tracks_liveness_not_client_online_status() {
        let stats = Arc::new(ServerStats::default());
        let registry = SessionRegistry::new(&[], Vec::new(), stats.clone(), 16, 16);
        let manager = ForwardManager::new(registry, stats, 16, 16);
        let shutdown = CancellationToken::new();
        let spec = ForwardSpec {
            id: "health-test".into(),
            client_id: "offline".into(),
            name: "test".into(),
            proto: Proto::Tcp,
            bind_addr: "127.0.0.1".parse().unwrap(),
            public_port: 0,
            target_host: "127.0.0.1".into(),
            target_port: 1,
            proxy_protocol: ProxyProtocol::Off,
            allow_cidrs: Vec::new(),
            max_conns: 16,
            udp_idle_secs: 30,
            unbind_when_offline: false,
            enabled: true,
        };
        let bound = ForwardManager::bind_sockets(&spec).await.unwrap();
        manager.spawn_bound(spec, bound, &shutdown);
        assert!(manager.listeners_healthy());
        assert_eq!(
            manager.runtime_state("health-test"),
            RuleRuntimeState::Active
        );

        manager.forwards.get("health-test").unwrap().tasks[0].abort();
        tokio::time::timeout(Duration::from_secs(1), async {
            while manager.listeners_healthy() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            manager.runtime_state("health-test"),
            RuleRuntimeState::BindError(_)
        ));
        manager.stop_single("health-test");
        manager
            .runtime_states
            .insert("health-test".into(), RuleRuntimeState::Disabled);
        assert!(manager.listeners_healthy());
    }
}
