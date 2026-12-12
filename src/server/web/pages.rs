use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use std::sync::Arc;

use crate::server::web::AppState;
use crate::server::web::auth::authenticate_page;
use crate::server::web::views::{
    AuditView, ClientView, ForwardView, HttpsRouteView, build_client_views, build_forward_views,
    build_https_route_views, classify_audit_action, compute_dashboard_snapshot,
    effective_port_specs, format_bytes, format_utc_timestamp,
};

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: &'static str,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    clients_online: usize,
    clients_total: usize,
    forwards_active: usize,
    forwards_total: usize,
    https_routes_active: usize,
    https_routes_total: usize,
    active_tcp_conns: u64,
    active_udp_flows: u64,
    total_rx_human: String,
    total_tx_human: String,
    control_addr: String,
    https_proxy_addr: String,
    spki_fingerprint: String,
    clients: Vec<ClientView>,
    forwards: Vec<ForwardView>,
}

#[derive(Template)]
#[template(path = "clients.html")]
struct ClientsTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    clients: Vec<ClientView>,
}

#[derive(Template)]
#[template(path = "forwards.html")]
struct ForwardsTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    clients: Vec<ClientView>,
    forwards: Vec<ForwardView>,
}

#[derive(Template)]
#[template(path = "https.html")]
struct HttpsTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    proxy_enabled: bool,
    https_bind: String,
    http_bind: String,
    clients: Vec<ClientView>,
    routes: Vec<HttpsRouteView>,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    entries: Vec<AuditView>,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    ports_allow: String,
    ports_deny: String,
    control_port: u16,
    web_port: u16,
    behind_tls_proxy: bool,
    trusted_proxies: String,
}

fn render_html<T: Template>(tpl: T) -> Response {
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("template render error: {e}"),
        )
            .into_response(),
    }
}

pub async fn page_login(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if authenticate_page(&st, &headers).is_ok() {
        return Redirect::to("/").into_response();
    }
    render_html(LoginTemplate {
        logged_in: false,
        active_nav: "login",
        csrf_token: "",
    })
}

pub async fn page_dashboard(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    let snap = compute_dashboard_snapshot(&st).await;
    let clients = build_client_views(&st).await;
    let forwards = build_forward_views(&st).await;
    render_html(DashboardTemplate {
        logged_in: true,
        active_nav: "dashboard",
        csrf_token: session.csrf_token,
        clients_online: snap.clients_online,
        clients_total: snap.clients_total,
        forwards_active: snap.forwards_active,
        forwards_total: snap.forwards_total,
        https_routes_active: snap.https_routes_active,
        https_routes_total: snap.https_routes_total,
        active_tcp_conns: snap.active_tcp_conns,
        active_udp_flows: snap.active_udp_flows,
        total_rx_human: format_bytes(snap.total_rx_bytes),
        total_tx_human: format_bytes(snap.total_tx_bytes),
        control_addr: st.control_addr.to_string(),
        https_proxy_addr: st
            .https_proxy_addr
            .map(|a| a.to_string())
            .unwrap_or_default(),
        spki_fingerprint: st.spki_fingerprint.clone(),
        clients,
        forwards,
    })
}

pub async fn page_clients(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    render_html(ClientsTemplate {
        logged_in: true,
        active_nav: "clients",
        csrf_token: session.csrf_token,
        clients: build_client_views(&st).await,
    })
}

pub async fn page_forwards(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    render_html(ForwardsTemplate {
        logged_in: true,
        active_nav: "forwards",
        csrf_token: session.csrf_token,
        clients: build_client_views(&st).await,
        forwards: build_forward_views(&st).await,
    })
}

pub async fn page_https(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    render_html(HttpsTemplate {
        logged_in: true,
        active_nav: "https",
        csrf_token: session.csrf_token,
        proxy_enabled: st.https_proxy_addr.is_some(),
        https_bind: st
            .https_proxy_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| st.config.https_proxy.https_bind.to_string()),
        http_bind: st
            .http_redirect_addr
            .map(|a| a.to_string())
            .unwrap_or_default(),
        clients: build_client_views(&st).await,
        routes: build_https_route_views(&st).await,
    })
}

pub async fn page_audit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    let rows = st.store.list_audit(200).await.unwrap_or_default();
    let entries = rows
        .into_iter()
        .map(|r| AuditView {
            ts: r.ts,
            ts_human: format_utc_timestamp(r.ts),
            actor: r.actor,
            action_category: classify_audit_action(&r.action),
            action: r.action,
            target_id: r.target_id.unwrap_or_default(),
            detail_json: r.detail_json,
        })
        .collect();
    render_html(AuditTemplate {
        logged_in: true,
        active_nav: "audit",
        csrf_token: session.csrf_token,
        entries,
    })
}

pub async fn page_settings(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    let (allow, deny) = effective_port_specs(&st).await;
    let trusted_proxies = st
        .config
        .web
        .trusted_proxies
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    render_html(SettingsTemplate {
        logged_in: true,
        active_nav: "settings",
        csrf_token: session.csrf_token,
        ports_allow: allow.join(", "),
        ports_deny: deny.join(", "),
        control_port: st.control_addr.port(),
        web_port: st.config.web.bind.port(),
        behind_tls_proxy: st.config.web.behind_tls_proxy,
        trusted_proxies,
    })
}
