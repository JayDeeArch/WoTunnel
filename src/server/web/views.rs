use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use crate::config::PortPolicy;
use crate::proto::{Proto, ProxyProtocol, RuleClientState};
use crate::server::forward::RuleRuntimeState;
use crate::server::web::AppState;

#[derive(Serialize)]
pub struct DashboardSnapshot {
    pub clients_online: usize,
    pub clients_total: usize,
    pub forwards_active: usize,
    pub forwards_total: usize,
    pub https_routes_active: usize,
    pub https_routes_total: usize,
    pub active_tcp_conns: u64,
    pub active_udp_flows: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
}

#[derive(Deserialize, Serialize)]
pub struct PortSettingsDto {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

pub struct ClientView {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub online: bool,
    pub rtt_ms: u64,
    pub version: String,
    pub last_ip: String,
    pub last_seen_human: String,
}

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
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_human: String,
    pub tx_human: String,
    pub enabled: bool,
}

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
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_human: String,
    pub tx_human: String,
    pub enabled: bool,
}

pub struct AuditView {
    pub ts: i64,
    pub ts_human: String,
    pub actor: String,
    pub action: String,
    pub action_category: &'static str,
    pub target_id: String,
    pub detail_json: String,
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

    DashboardSnapshot {
        clients_online,
        clients_total,
        forwards_active,
        forwards_total,
        https_routes_active,
        https_routes_total,
        active_tcp_conns,
        active_udp_flows,
        total_rx_bytes,
        total_tx_bytes,
    }
}

pub async fn build_client_views(st: &AppState) -> Vec<ClientView> {
    let rows = st.store.list_clients().await.unwrap_or_default();
    rows.into_iter()
        .map(|c| {
            let cs = st.stats.client(&c.id);
            let online = cs.online.load(Ordering::Relaxed);
            let last_seen_human = c
                .last_seen_at
                .map(format_utc_timestamp)
                .unwrap_or_else(|| "Never".into());
            ClientView {
                id: c.id,
                name: c.name,
                enabled: c.enabled,
                online,
                rtt_ms: cs.last_rtt_ms.load(Ordering::Relaxed),
                version: c.version.unwrap_or_else(|| "—".into()),
                last_ip: c.last_ip.unwrap_or_else(|| "—".into()),
                last_seen_human,
            }
        })
        .collect()
}

pub async fn build_forward_views(st: &AppState) -> Vec<ForwardView> {
    let clients = st.store.list_clients().await.unwrap_or_default();
    let client_names: HashMap<String, String> =
        clients.into_iter().map(|c| (c.id, c.name)).collect();
    let forwards = st.store.list_forwards().await.unwrap_or_default();
    forwards
        .into_iter()
        .map(|f| {
            let status = compute_rule_status(st, &f.id, &f.client_id, f.enabled);
            let status_kind = classify_status(&status);
            let (rx_bytes, tx_bytes) = st.stats.rule(&f.id).bytes.snapshot();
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
                rx_bytes,
                tx_bytes,
                rx_human: format_bytes(rx_bytes),
                tx_human: format_bytes(tx_bytes),
                enabled: f.enabled,
            }
        })
        .collect()
}

pub async fn build_https_route_views(st: &AppState) -> Vec<HttpsRouteView> {
    let clients = st.store.list_clients().await.unwrap_or_default();
    let client_names: HashMap<String, String> =
        clients.into_iter().map(|c| (c.id, c.name)).collect();
    let routes = st.store.list_https_routes().await.unwrap_or_default();
    routes
        .into_iter()
        .map(|r| {
            let status = compute_https_route_status(st, &r.id, &r.client_id, r.enabled);
            let status_kind = classify_status(&status);
            let (rx_bytes, tx_bytes) = st.stats.rule(&r.id).bytes.snapshot();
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
                rx_bytes,
                tx_bytes,
                rx_human: format_bytes(rx_bytes),
                tx_human: format_bytes(tx_bytes),
                enabled: r.enabled,
            }
        })
        .collect()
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
