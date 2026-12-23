use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tracing::error;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

use crate::server::forward::RuleRuntimeState;
use crate::server::web::AppState;

pub async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

pub async fn readyz(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let healthy = || {
        st.ready.load(Ordering::Acquire)
            && !st.shutdown.is_cancelled()
            && st.forward_manager.listeners_healthy()
    };
    let admin_exists = if healthy() {
        match tokio::time::timeout(PROBE_TIMEOUT, st.store.admin_exists()).await {
            Ok(Ok(exists)) => exists,
            Ok(Err(err)) => {
                error!(%err, "readiness database probe failed");
                false
            }
            Err(_) => {
                error!("readiness database probe timed out");
                false
            }
        }
    } else {
        false
    };
    if admin_exists && healthy() {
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

    // A failed scrape must never masquerade as an empty database or reset
    // counters. Collect all required rows first, with one bounded wait.
    let rows = tokio::time::timeout(PROBE_TIMEOUT, async {
        Ok::<_, crate::server::store::StoreError>((
            st.store.list_clients().await?,
            st.store.list_forwards().await?,
            st.store.list_https_routes().await?,
        ))
    })
    .await;
    let (clients, forwards, https_routes) = match rows {
        Ok(Ok(rows)) => rows,
        Ok(Err(err)) => {
            error!(%err, "metrics database query failed");
            return (StatusCode::SERVICE_UNAVAILABLE, "metrics unavailable\n").into_response();
        }
        Err(_) => {
            error!("metrics database query timed out");
            return (StatusCode::SERVICE_UNAVAILABLE, "metrics unavailable\n").into_response();
        }
    };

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
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        out,
    )
        .into_response()
}
