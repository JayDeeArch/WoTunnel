use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;

use crate::config::{PortPolicy, ips_conflict};
use crate::proto::{Proto, ProxyProtocol, RuleClientState};
use crate::server::forward::RuleRuntimeState;
use crate::server::store::ForwardRow;
use crate::server::web::AppState;

/// Shared shell state passed to every Askama page template extending `base.html`.
#[derive(Clone, Serialize)]
pub struct ShellContext {
    pub logged_in: bool,
    pub active_nav: &'static str,
    pub csrf_token: String,
    pub username: String,
    pub clients_online: usize,
    pub clients_total: usize,
    pub forwards_active: usize,
    pub forwards_total: usize,
    pub https_routes_active: usize,
    pub https_routes_total: usize,
    pub https_proxy_enabled: bool,
    pub control_port: u16,
    pub uptime_human: String,
    pub version: &'static str,
}

impl ShellContext {
    pub fn unauthenticated(active_nav: &'static str, st: &AppState) -> Self {
        Self {
            logged_in: false,
            active_nav,
            csrf_token: String::new(),
            username: String::new(),
            clients_online: 0,
            clients_total: 0,
            forwards_active: 0,
            forwards_total: 0,
            https_routes_active: 0,
            https_routes_total: 0,
            https_proxy_enabled: st.https_proxy_addr.is_some(),
            control_port: st.control_addr.port(),
            uptime_human: format_duration(st.sessions.uptime_secs()),
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

#[derive(Clone, Serialize)]
pub struct DashboardSnapshot {
    pub clients_online: usize,
    pub clients_total: usize,
    pub forwards_active: usize,
    pub forwards_total: usize,
    pub https_routes_active: usize,
    pub https_routes_total: usize,
    pub propositions_total: usize,
    pub active_tcp_conns: u64,
    pub active_udp_flows: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub uptime_secs: u64,
    pub active_sessions: usize,
    pub https_proxy_enabled: bool,
}

#[derive(Deserialize, Serialize)]
pub struct PortSettingsDto {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct PropositionView {
    pub key: String,
    pub client_id: String,
    pub proto: Proto,
    pub bind_addr: String,
    pub target_host: String,
    pub target_port: u16,
    pub proposed_public_port: u16,
    pub suggested_name: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub pid_label: String,
    pub already_forwarded: bool,
    pub existing_forward_id: Option<String>,
    pub existing_public_port: Option<u16>,
}

#[derive(Clone, Serialize)]
pub struct ClientView {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub online: bool,
    pub rtt_ms: u64,
    pub version: String,
    pub os: String,
    pub last_ip: String,
    pub last_seen_human: String,
    pub forwards_count: usize,
    pub https_routes_count: usize,
    pub discovery_supported: bool,
    pub discovery_updated_at: Option<i64>,
    pub discovery_updated_human: String,
    pub propositions_count: usize,
    pub dismissed_propositions_count: usize,
    pub propositions: Vec<PropositionView>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_human: String,
    pub tx_human: String,
}

#[derive(Clone, Serialize)]
pub struct ForwardView {
    pub id: String,
    pub client_id: String,
    pub name: String,
    pub client_name: String,
    pub proto: Proto,
    pub bind_addr: IpAddr,
    pub public_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub proxy_protocol: ProxyProtocol,
    pub allow_cidrs_csv: String,
    pub allow_cidrs_count: usize,
    pub max_conns: u32,
    pub udp_idle_secs: u32,
    pub unbind_when_offline: bool,
    pub status: String,
    pub status_kind: &'static str,
    pub active_conns: u64,
    pub active_udp_flows: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_human: String,
    pub tx_human: String,
    pub enabled: bool,
}

#[derive(Clone, Serialize)]
pub struct HttpsRouteView {
    pub id: String,
    pub client_id: String,
    pub name: String,
    pub client_name: String,
    pub hostname: String,
    pub target_host: String,
    pub target_port: u16,
    pub allow_cidrs_csv: String,
    pub allow_cidrs_count: usize,
    pub preserve_host: bool,
    pub max_conns: u32,
    pub status: String,
    pub status_kind: &'static str,
    pub active_conns: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_human: String,
    pub tx_human: String,
    pub enabled: bool,
}

#[derive(Clone, Serialize)]
pub struct AuditView {
    pub ts: i64,
    pub ts_human: String,
    pub actor: String,
    pub action: String,
    pub action_category: &'static str,
    pub target_id: String,
    pub detail_json: String,
}

#[derive(Clone, Serialize)]
pub struct ServerInfoView {
    pub control_addr: String,
    pub https_proxy_addr: String,
    pub http_redirect_addr: String,
    pub spki_fingerprint: String,
    pub https_proxy_enabled: bool,
    pub behind_tls_proxy: bool,
    pub uptime_secs: u64,
    pub uptime_human: String,
    pub version: &'static str,
}

#[derive(Clone, Serialize)]
pub struct ConsoleSnapshot {
    pub dashboard: DashboardSnapshot,
    pub server: ServerInfoView,
    pub clients: Vec<ClientView>,
    pub forwards: Vec<ForwardView>,
    pub https_routes: Vec<HttpsRouteView>,
}

pub fn build_server_info(st: &AppState) -> ServerInfoView {
    let uptime_secs = st.sessions.uptime_secs();
    ServerInfoView {
        control_addr: st.control_addr.to_string(),
        https_proxy_addr: st
            .https_proxy_addr
            .map(|a| a.to_string())
            .unwrap_or_default(),
        http_redirect_addr: st
            .http_redirect_addr
            .map(|a| a.to_string())
            .unwrap_or_default(),
        spki_fingerprint: st.spki_fingerprint.clone(),
        https_proxy_enabled: st.https_proxy_addr.is_some(),
        behind_tls_proxy: st.config.web.behind_tls_proxy,
        uptime_secs,
        uptime_human: format_duration(uptime_secs),
        version: env!("CARGO_PKG_VERSION"),
    }
}

pub fn build_shell_context(
    st: &AppState,
    active_nav: &'static str,
    username: String,
    csrf_token: String,
    snap: &DashboardSnapshot,
) -> ShellContext {
    ShellContext {
        logged_in: true,
        active_nav,
        csrf_token,
        username,
        clients_online: snap.clients_online,
        clients_total: snap.clients_total,
        forwards_active: snap.forwards_active,
        forwards_total: snap.forwards_total,
        https_routes_active: snap.https_routes_active,
        https_routes_total: snap.https_routes_total,
        https_proxy_enabled: snap.https_proxy_enabled,
        control_port: st.control_addr.port(),
        uptime_human: format_duration(snap.uptime_secs),
        version: env!("CARGO_PKG_VERSION"),
    }
}

pub async fn compute_dashboard_snapshot(st: &AppState) -> DashboardSnapshot {
    let clients = st.store.list_clients().await.unwrap_or_default();
    let forwards = st.store.list_forwards().await.unwrap_or_default();
    let https_routes = st.store.list_https_routes().await.unwrap_or_default();

    let clients_total = clients.len();
    let clients_online = clients
        .iter()
        .filter(|c| st.stats.client(&c.id).online.load(Ordering::Relaxed))
        .count();

    let forwards_total = forwards.len();
    let mut forwards_active = 0usize;
    let mut active_tcp_conns = 0u64;
    let mut active_udp_flows = 0u64;
    let mut total_rx_bytes = 0u64;
    let mut total_tx_bytes = 0u64;
    for f in &forwards {
        if compute_rule_status(st, &f.id, &f.client_id, f.enabled) == "Active" {
            forwards_active += 1;
        }
        let rs = st.stats.rule(&f.id);
        active_tcp_conns += rs.active_conns.load(Ordering::Relaxed);
        active_udp_flows += rs.active_udp_flows.load(Ordering::Relaxed);
        let (rx, tx) = rs.bytes.snapshot();
        total_rx_bytes += rx;
        total_tx_bytes += tx;
    }

    let https_routes_total = https_routes.len();
    let mut https_routes_active = 0usize;
    for r in &https_routes {
        if compute_https_route_status(st, &r.id, &r.client_id, r.enabled) == "Active" {
            https_routes_active += 1;
        }
        let rs = st.stats.rule(&r.id);
        active_tcp_conns += rs.active_conns.load(Ordering::Relaxed);
        let (rx, tx) = rs.bytes.snapshot();
        total_rx_bytes += rx;
        total_tx_bytes += tx;
    }

    let policy = effective_port_policy(st).await.ok();
    let propositions_total: usize = clients
        .iter()
        .map(|c| {
            let (_, avail, _) = compute_client_propositions(st, &c.id, &forwards, policy.as_ref());
            avail
        })
        .sum();

    DashboardSnapshot {
        clients_online,
        clients_total,
        forwards_active,
        forwards_total,
        https_routes_active,
        https_routes_total,
        propositions_total,
        active_tcp_conns,
        active_udp_flows,
        total_rx_bytes,
        total_tx_bytes,
        uptime_secs: st.sessions.uptime_secs(),
        active_sessions: st.sessions.active_count(),
        https_proxy_enabled: st.https_proxy_addr.is_some(),
    }
}

pub async fn compute_console_snapshot(st: &AppState) -> ConsoleSnapshot {
    let client_rows = st.store.list_clients().await.unwrap_or_default();
    let forward_rows = st.store.list_forwards().await.unwrap_or_default();
    let https_rows = st.store.list_https_routes().await.unwrap_or_default();
    let policy = effective_port_policy(st).await.ok();

    let mut per_client_props: HashMap<String, (Vec<PropositionView>, usize, usize)> =
        HashMap::with_capacity(client_rows.len());
    let mut propositions_total = 0usize;
    for c in &client_rows {
        let computed = compute_client_propositions(st, &c.id, &forward_rows, policy.as_ref());
        propositions_total += computed.1;
        per_client_props.insert(c.id.clone(), computed);
    }

    let client_names: HashMap<String, String> = client_rows
        .iter()
        .map(|c| (c.id.clone(), c.name.clone()))
        .collect();

    let mut per_client_fwds: HashMap<String, usize> = HashMap::new();
    let mut per_client_https: HashMap<String, usize> = HashMap::new();
    let mut per_client_bytes: HashMap<String, (u64, u64)> = HashMap::new();

    let mut forwards_active = 0usize;
    let mut active_tcp_conns = 0u64;
    let mut active_udp_flows = 0u64;
    let mut total_rx_bytes = 0u64;
    let mut total_tx_bytes = 0u64;

    let forwards: Vec<ForwardView> = forward_rows
        .into_iter()
        .map(|f| {
            let status = compute_rule_status(st, &f.id, &f.client_id, f.enabled);
            if status == "Active" {
                forwards_active += 1;
            }
            let status_kind = classify_status(&status);
            let rs = st.stats.rule(&f.id);
            let rule_tcp = rs.active_conns.load(Ordering::Relaxed);
            let rule_udp = rs.active_udp_flows.load(Ordering::Relaxed);
            let (rx_bytes, tx_bytes) = rs.bytes.snapshot();

            active_tcp_conns += rule_tcp;
            active_udp_flows += rule_udp;
            total_rx_bytes += rx_bytes;
            total_tx_bytes += tx_bytes;

            *per_client_fwds.entry(f.client_id.clone()).or_default() += 1;
            let entry = per_client_bytes.entry(f.client_id.clone()).or_default();
            entry.0 += rx_bytes;
            entry.1 += tx_bytes;

            let client_name = client_names
                .get(&f.client_id)
                .cloned()
                .unwrap_or_else(|| f.client_id.clone());
            let allow_cidrs_count = f.allow_cidrs.len();
            let allow_cidrs_csv = f
                .allow_cidrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");

            ForwardView {
                id: f.id,
                client_id: f.client_id,
                name: f.name,
                client_name,
                proto: f.proto,
                bind_addr: f.bind_addr,
                public_port: f.public_port,
                target_host: f.target_host,
                target_port: f.target_port,
                proxy_protocol: f.proxy_protocol,
                allow_cidrs_csv,
                allow_cidrs_count,
                max_conns: f.max_conns,
                udp_idle_secs: f.udp_idle_secs,
                unbind_when_offline: f.unbind_when_offline,
                status,
                status_kind,
                active_conns: rule_tcp,
                active_udp_flows: rule_udp,
                rx_bytes,
                tx_bytes,
                rx_human: format_bytes(rx_bytes),
                tx_human: format_bytes(tx_bytes),
                enabled: f.enabled,
            }
        })
        .collect();

    let mut https_routes_active = 0usize;
    let https_routes: Vec<HttpsRouteView> = https_rows
        .into_iter()
        .map(|r| {
            let status = compute_https_route_status(st, &r.id, &r.client_id, r.enabled);
            if status == "Active" {
                https_routes_active += 1;
            }
            let status_kind = classify_status(&status);
            let rs = st.stats.rule(&r.id);
            let route_tcp = rs.active_conns.load(Ordering::Relaxed);
            let (rx_bytes, tx_bytes) = rs.bytes.snapshot();

            active_tcp_conns += route_tcp;
            total_rx_bytes += rx_bytes;
            total_tx_bytes += tx_bytes;

            *per_client_https.entry(r.client_id.clone()).or_default() += 1;
            let entry = per_client_bytes.entry(r.client_id.clone()).or_default();
            entry.0 += rx_bytes;
            entry.1 += tx_bytes;

            let client_name = client_names
                .get(&r.client_id)
                .cloned()
                .unwrap_or_else(|| r.client_id.clone());
            let allow_cidrs_count = r.allow_cidrs.len();
            let allow_cidrs_csv = r
                .allow_cidrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");

            HttpsRouteView {
                id: r.id,
                client_id: r.client_id,
                name: r.name,
                client_name,
                hostname: r.hostname,
                target_host: r.target_host,
                target_port: r.target_port,
                allow_cidrs_csv,
                allow_cidrs_count,
                preserve_host: r.preserve_host,
                max_conns: r.max_conns,
                status,
                status_kind,
                active_conns: route_tcp,
                rx_bytes,
                tx_bytes,
                rx_human: format_bytes(rx_bytes),
                tx_human: format_bytes(tx_bytes),
                enabled: r.enabled,
            }
        })
        .collect();

    let mut clients_online = 0usize;
    let clients: Vec<ClientView> = client_rows
        .into_iter()
        .map(|c| {
            let cs = st.stats.client(&c.id);
            let online = cs.online.load(Ordering::Relaxed);
            if online {
                clients_online += 1;
            }
            let session = st.registry.get_session(&c.id);
            let session_os = session
                .as_ref()
                .map(|s| s.os.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "—".into());
            let discovery_supported = session.as_ref().is_some_and(|s| s.discovery_supported);
            let discovery_updated_at = session.as_ref().and_then(|s| s.discovery_updated_at());
            let discovery_updated_human = discovery_updated_at
                .map(format_utc_timestamp)
                .unwrap_or_else(|| "—".into());
            let (propositions, propositions_count, dismissed_propositions_count) = per_client_props
                .remove(&c.id)
                .unwrap_or_else(|| (Vec::new(), 0, 0));
            let last_seen_human = c
                .last_seen_at
                .map(format_utc_timestamp)
                .unwrap_or_else(|| "Never".into());
            let forwards_count = per_client_fwds.get(&c.id).copied().unwrap_or(0);
            let https_routes_count = per_client_https.get(&c.id).copied().unwrap_or(0);
            let (rx_bytes, tx_bytes) = per_client_bytes.get(&c.id).copied().unwrap_or((0, 0));

            ClientView {
                id: c.id,
                name: c.name,
                enabled: c.enabled,
                online,
                rtt_ms: cs.last_rtt_ms.load(Ordering::Relaxed),
                version: c.version.unwrap_or_else(|| "—".into()),
                os: session_os,
                last_ip: c.last_ip.unwrap_or_else(|| "—".into()),
                last_seen_human,
                forwards_count,
                https_routes_count,
                discovery_supported,
                discovery_updated_at,
                discovery_updated_human,
                propositions_count,
                dismissed_propositions_count,
                propositions,
                rx_bytes,
                tx_bytes,
                rx_human: format_bytes(rx_bytes),
                tx_human: format_bytes(tx_bytes),
            }
        })
        .collect();

    let dashboard = DashboardSnapshot {
        clients_online,
        clients_total: clients.len(),
        forwards_active,
        forwards_total: forwards.len(),
        https_routes_active,
        https_routes_total: https_routes.len(),
        propositions_total,
        active_tcp_conns,
        active_udp_flows,
        total_rx_bytes,
        total_tx_bytes,
        uptime_secs: st.sessions.uptime_secs(),
        active_sessions: st.sessions.active_count(),
        https_proxy_enabled: st.https_proxy_addr.is_some(),
    };

    ConsoleSnapshot {
        dashboard,
        server: build_server_info(st),
        clients,
        forwards,
        https_routes,
    }
}

pub fn compute_client_propositions(
    st: &AppState,
    client_id: &str,
    all_forwards: &[ForwardRow],
    policy: Option<&PortPolicy>,
) -> (Vec<PropositionView>, usize, usize) {
    let Some(session) = st.registry.get_session(client_id) else {
        return (Vec::new(), 0, 0);
    };
    let discovered = session.discovered_services_snapshot();
    if discovered.is_empty() {
        return (Vec::new(), 0, 0);
    }

    let dismissed = st.registry.dismissed_keys(client_id);
    let mut dismissed_count = 0usize;
    let mut available_count = 0usize;
    let mut reserved_in_batch: Vec<(u16, Proto)> = Vec::new();
    let default_bind = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    let mut out = Vec::with_capacity(discovered.len());
    for svc in discovered {
        let key = svc.proposition_key();
        if dismissed.contains(&key) {
            dismissed_count += 1;
            continue;
        }

        let existing = all_forwards.iter().find(|f| {
            f.client_id == client_id
                && f.target_port == svc.target_port
                && f.proto.overlaps(svc.proto)
                && hosts_match_local(&f.target_host, &svc.target_host)
        });

        let (already_forwarded, existing_forward_id, existing_public_port, proposed_public_port) =
            if let Some(f) = existing {
                (true, Some(f.id.clone()), Some(f.public_port), f.public_port)
            } else {
                available_count += 1;
                let picked = pick_available_public_port(
                    svc.suggested_public_port,
                    svc.proto,
                    default_bind,
                    all_forwards,
                    &reserved_in_batch,
                    policy,
                )
                .unwrap_or(svc.suggested_public_port);
                reserved_in_batch.push((picked, svc.proto));
                (false, None, None, picked)
            };

        let pid_label = svc.pid.map(|p| format!("PID {p}")).unwrap_or_default();
        out.push(PropositionView {
            key,
            client_id: client_id.to_owned(),
            proto: svc.proto,
            bind_addr: svc.bind_addr,
            target_host: svc.target_host,
            target_port: svc.target_port,
            proposed_public_port,
            suggested_name: svc.suggested_name,
            process_name: svc.process_name.unwrap_or_default(),
            pid: svc.pid,
            pid_label,
            already_forwarded,
            existing_forward_id,
            existing_public_port,
        });
    }

    (out, available_count, dismissed_count)
}

pub fn pick_available_public_port(
    preferred: u16,
    proto: Proto,
    bind_addr: IpAddr,
    existing_forwards: &[ForwardRow],
    reserved_in_batch: &[(u16, Proto)],
    policy: Option<&PortPolicy>,
) -> Option<u16> {
    if is_public_port_available(
        preferred,
        proto,
        bind_addr,
        existing_forwards,
        reserved_in_batch,
        policy,
    ) {
        return Some(preferred);
    }
    let start = preferred.max(1024);
    for port in start..=u16::MAX {
        if is_public_port_available(
            port,
            proto,
            bind_addr,
            existing_forwards,
            reserved_in_batch,
            policy,
        ) {
            return Some(port);
        }
    }
    for port in 1024..start {
        if is_public_port_available(
            port,
            proto,
            bind_addr,
            existing_forwards,
            reserved_in_batch,
            policy,
        ) {
            return Some(port);
        }
    }
    None
}

fn is_public_port_available(
    port: u16,
    proto: Proto,
    bind_addr: IpAddr,
    existing_forwards: &[ForwardRow],
    reserved_in_batch: &[(u16, Proto)],
    policy: Option<&PortPolicy>,
) -> bool {
    if port == 0 {
        return false;
    }
    if let Some(p) = policy
        && !p.is_allowed(port)
    {
        return false;
    }
    if existing_forwards.iter().any(|f| {
        f.enabled
            && f.public_port == port
            && f.proto.overlaps(proto)
            && ips_conflict(f.bind_addr, bind_addr)
    }) {
        return false;
    }
    if reserved_in_batch
        .iter()
        .any(|&(rp, rproto)| rp == port && rproto.overlaps(proto))
    {
        return false;
    }
    true
}

fn hosts_match_local(a: &str, b: &str) -> bool {
    let na = a.trim().to_ascii_lowercase();
    let nb = b.trim().to_ascii_lowercase();
    if na == nb {
        return true;
    }
    let is_loop =
        |s: &str| s == "localhost" || s.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    is_loop(&na) && is_loop(&nb)
}

pub fn compute_rule_status(st: &AppState, rule_id: &str, client_id: &str, enabled: bool) -> String {
    if !enabled {
        return "Disabled".into();
    }
    match st.forward_manager.runtime_state(rule_id) {
        RuleRuntimeState::Disabled => "Disabled".into(),
        RuleRuntimeState::BindError(err) => format!("BindError: {err}"),
        RuleRuntimeState::Active => {
            if let Some(session) = st.registry.get_session(client_id) {
                match session.rule_states.get(rule_id).map(|e| e.value().clone()) {
                    Some(RuleClientState::Rejected { reason }) => {
                        format!("ClientRejected: {reason}")
                    }
                    _ => "Active".into(),
                }
            } else {
                "ClientOffline".into()
            }
        }
    }
}

pub fn compute_https_route_status(
    st: &AppState,
    route_id: &str,
    client_id: &str,
    enabled: bool,
) -> String {
    if !enabled {
        return "Disabled".into();
    }
    if st.https_proxy_addr.is_none() {
        return "ProxyDisabled".into();
    }
    if !st.https_proxy.is_route_loaded(route_id) {
        return "Disabled".into();
    }
    if let Some(session) = st.registry.get_session(client_id) {
        match session.rule_states.get(route_id).map(|e| e.value().clone()) {
            Some(RuleClientState::Rejected { reason }) => format!("ClientRejected: {reason}"),
            _ => "Active".into(),
        }
    } else {
        "ClientOffline".into()
    }
}

pub async fn effective_port_specs(st: &AppState) -> (Vec<String>, Vec<String>) {
    if let Ok(Some(raw)) = st.store.get_setting("ports").await
        && let Ok(dto) = serde_json::from_str::<PortSettingsDto>(&raw)
    {
        return (dto.allow, dto.deny);
    }
    (st.config.ports.allow.clone(), st.config.ports.deny.clone())
}

pub fn runtime_reserved_ports(st: &AppState) -> Vec<u16> {
    let mut ports = vec![st.control_addr.port(), st.config.web.bind.port()];
    if let Some(addr) = st.https_proxy_addr {
        ports.push(addr.port());
    }
    if let Some(addr) = st.http_redirect_addr {
        ports.push(addr.port());
    }
    ports
}

pub async fn effective_port_policy(st: &AppState) -> Result<PortPolicy, String> {
    let (allow, deny) = effective_port_specs(st).await;
    PortPolicy::from_specs(&allow, &deny, runtime_reserved_ports(st)).map_err(|e| e.to_string())
}

pub fn render_client_toml(server_addr: &str, token: &str, fingerprint: &str) -> String {
    format!(
        "[client]\nserver = \"{server_addr}\"\ntoken = \"{token}\"\nserver_fingerprint = \"{fingerprint}\"\nworker_threads = 2\n"
    )
}

pub fn classify_audit_action(action: &str) -> &'static str {
    if action.starts_with("client.") {
        "client"
    } else if action.starts_with("forward.") {
        "forward"
    } else if action.starts_with("https_route.") {
        "https_route"
    } else if action.starts_with("admin.") {
        "admin"
    } else if action.starts_with("settings.") {
        "settings"
    } else {
        "other"
    }
}

fn classify_status(status: &str) -> &'static str {
    match status {
        "Active" => "ok",
        "Disabled" | "ProxyDisabled" => "muted",
        "ClientOffline" => "warn",
        _ => "err",
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else if (bytes as f64) < GIB {
        format!("{:.2} MiB", bytes as f64 / MIB)
    } else if (bytes as f64) < TIB {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.2} TiB", bytes as f64 / TIB)
    }
}

pub fn format_duration(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem_secs = secs % 60;

    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {rem_secs}s")
    } else {
        format!("{rem_secs}s")
    }
}

/// Format a Unix epoch timestamp (seconds) as `YYYY-MM-DD HH:MM:SS UTC`
/// using Howard Hinnant's civil-from-days algorithm without external date crates.
pub fn format_utc_timestamp(ts: i64) -> String {
    if ts < 0 {
        return ts.to_string();
    }
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_human_readable_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.00 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GiB");
    }

    #[test]
    fn formats_human_readable_durations() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(125), "2m 5s");
        assert_eq!(format_duration(7_380), "2h 3m");
        assert_eq!(format_duration(90_000), "1d 1h");
    }

    #[test]
    fn formats_utc_timestamps_accurately() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            format_utc_timestamp(1_700_000_000),
            "2023-11-14 22:13:20 UTC"
        );
        assert_eq!(
            format_utc_timestamp(1_709_164_800),
            "2024-02-29 00:00:00 UTC"
        );
    }
}
