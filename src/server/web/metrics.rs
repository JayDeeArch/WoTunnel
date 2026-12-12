use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::server::forward::RuleRuntimeState;
use crate::server::web::AppState;

pub async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

pub async fn readyz(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    if st.ready.load(Ordering::Relaxed) && st.store.admin_exists().await.is_ok() {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not_ready" })),
        )
    }
}

pub async fn metrics(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    use std::fmt::Write;
    let mut out = String::with_capacity(2048);

    let clients = st.store.list_clients().await.unwrap_or_default();
    let forwards = st.store.list_forwards().await.unwrap_or_default();

    let _ = writeln!(out, "# TYPE portlink_client_online gauge");
    let _ = writeln!(out, "# TYPE portlink_client_rtt_seconds gauge");
    for c in &clients {
        let cs = st.stats.client(&c.id);
        let online = u8::from(cs.online.load(Ordering::Relaxed));
        let rtt_s = cs.last_rtt_ms.load(Ordering::Relaxed) as f64 / 1000.0;
        let _ = writeln!(
            out,
            "portlink_client_online{{client_id=\"{}\"}} {online}",
            c.id
        );
        let _ = writeln!(
            out,
            "portlink_client_rtt_seconds{{client_id=\"{}\"}} {rtt_s:.6}",
            c.id
        );
    }

    let _ = writeln!(out, "# TYPE portlink_active_connections gauge");
    let _ = writeln!(out, "# TYPE portlink_connections_total counter");
    let _ = writeln!(out, "# TYPE portlink_udp_flows_active gauge");
    let _ = writeln!(out, "# TYPE portlink_udp_packets_dropped_total counter");
    let _ = writeln!(out, "# TYPE portlink_bytes_total counter");
    let _ = writeln!(out, "# TYPE portlink_rule_state gauge");

    for f in &forwards {
        let rs = st.stats.rule(&f.id);
        let active_tcp = rs.active_conns.load(Ordering::Relaxed);
        let active_udp = rs.active_udp_flows.load(Ordering::Relaxed);
        let (rx, tx) = rs.bytes.snapshot();
        let _ = writeln!(
            out,
            "portlink_active_connections{{rule_id=\"{}\"}} {active_tcp}",
            f.id
        );
        let _ = writeln!(
            out,
            "portlink_connections_total{{rule_id=\"{}\",status=\"ok\"}} {}",
            f.id,
            rs.total_conns_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_connections_total{{rule_id=\"{}\",status=\"offline\"}} {}",
            f.id,
            rs.total_conns_offline.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_connections_total{{rule_id=\"{}\",status=\"acl_denied\"}} {}",
            f.id,
            rs.total_conns_acl_denied.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_connections_total{{rule_id=\"{}\",status=\"max_conns\"}} {}",
            f.id,
            rs.total_conns_max_conns.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_connections_total{{rule_id=\"{}\",status=\"open_err\"}} {}",
            f.id,
            rs.total_conns_open_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_udp_flows_active{{rule_id=\"{}\"}} {active_udp}",
            f.id
        );
        let _ = writeln!(
            out,
            "portlink_udp_packets_dropped_total{{rule_id=\"{}\",reason=\"channel_full\"}} {}",
            f.id,
            rs.udp_packets_dropped_channel_full.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_udp_packets_dropped_total{{rule_id=\"{}\",reason=\"flow_cap\"}} {}",
            f.id,
            rs.udp_packets_dropped_flow_cap.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_udp_packets_dropped_total{{rule_id=\"{}\",reason=\"acl_denied\"}} {}",
            f.id,
            rs.udp_packets_dropped_acl.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "portlink_bytes_total{{rule_id=\"{}\",proto=\"{}\",dir=\"rx\"}} {rx}",
            f.id, f.proto
        );
        let _ = writeln!(
            out,
            "portlink_bytes_total{{rule_id=\"{}\",proto=\"{}\",dir=\"tx\"}} {tx}",
            f.id, f.proto
        );

        let rt_label = match st.forward_manager.runtime_state(&f.id) {
            RuleRuntimeState::Active => "active",
            RuleRuntimeState::Disabled => "disabled",
            RuleRuntimeState::BindError(_) => "bind_error",
        };
        let _ = writeln!(
            out,
            "portlink_rule_state{{rule_id=\"{}\",state=\"{rt_label}\"}} 1",
            f.id
        );
    }

    let https_routes = st.store.list_https_routes().await.unwrap_or_default();
    if !https_routes.is_empty() {
        let _ = writeln!(out, "# TYPE portlink_https_route_active_connections gauge");
        let _ = writeln!(out, "# TYPE portlink_https_route_connections_total counter");
        let _ = writeln!(out, "# TYPE portlink_https_route_bytes_total counter");
        for r in &https_routes {
            let rs = st.stats.rule(&r.id);
            let active = rs.active_conns.load(Ordering::Relaxed);
            let (rx, tx) = rs.bytes.snapshot();
            let _ = writeln!(
                out,
                "portlink_https_route_active_connections{{route_id=\"{}\"}} {active}",
                r.id
            );
            let _ = writeln!(
                out,
                "portlink_https_route_connections_total{{route_id=\"{}\",status=\"ok\"}} {}",
                r.id,
                rs.total_conns_ok.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "portlink_https_route_connections_total{{route_id=\"{}\",status=\"offline\"}} {}",
                r.id,
                rs.total_conns_offline.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "portlink_https_route_connections_total{{route_id=\"{}\",status=\"acl_denied\"}} {}",
                r.id,
                rs.total_conns_acl_denied.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "portlink_https_route_bytes_total{{route_id=\"{}\",dir=\"rx\"}} {rx}",
                r.id
            );
            let _ = writeln!(
                out,
                "portlink_https_route_bytes_total{{route_id=\"{}\",dir=\"tx\"}} {tx}",
                r.id
            );
        }
    }

    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        out,
    )
}
