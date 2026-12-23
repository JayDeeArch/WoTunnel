use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use std::sync::Arc;

use crate::server::store::AuditQuery;
use crate::server::web::AppState;
use crate::server::web::auth::{PageSession, authenticate_page};
use crate::server::web::error::WebError;
use crate::server::web::views::{
    AuditView, ClientView, ForwardView, HttpsRouteView, ShellContext, build_shell_context,
    classify_audit_action, compute_console_snapshot, compute_dashboard_snapshot,
    effective_port_specs, format_bytes, format_utc_timestamp,
};

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    shell: ShellContext,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    shell: ShellContext,
    active_tcp_conns: u64,
    active_udp_flows: u64,
    total_rx_human: String,
    total_tx_human: String,
    control_addr: String,
    https_proxy_addr: String,
    spki_fingerprint: String,
    clients: Vec<ClientView>,
    forwards: Vec<ForwardView>,
    https_routes: Vec<HttpsRouteView>,
}

#[derive(Template)]
#[template(path = "clients.html")]
struct ClientsTemplate {
    shell: ShellContext,
    control_addr: String,
    clients: Vec<ClientView>,
    propositions_total: usize,
}

#[derive(Template)]
#[template(path = "client_detail.html")]
struct ClientDetailTemplate {
    shell: ShellContext,
    control_addr: String,
    client: ClientView,
    forwards: Vec<ForwardView>,
    https_routes: Vec<HttpsRouteView>,
}

#[derive(Template)]
#[template(path = "forwards.html")]
struct ForwardsTemplate {
    shell: ShellContext,
    clients: Vec<ClientView>,
    forwards: Vec<ForwardView>,
}

#[derive(Template)]
#[template(path = "https.html")]
struct HttpsTemplate {
    shell: ShellContext,
    proxy_enabled: bool,
    https_bind: String,
    http_bind: String,
    clients: Vec<ClientView>,
    routes: Vec<HttpsRouteView>,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTemplate {
    shell: ShellContext,
    entries: Vec<AuditView>,
    search: String,
    before: String,
    next_before: String,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    shell: ShellContext,
    ports_allow: String,
    ports_deny: String,
    control_port: u16,
    web_port: u16,
    behind_tls_proxy: bool,
    trusted_proxies: String,
    active_sessions: usize,
    spki_fingerprint: String,
}

#[derive(Template)]
#[template(path = "not_found.html")]
struct NotFoundTemplate {
    shell: ShellContext,
}

fn render_html<T: Template>(tpl: T) -> Response {
    render_html_with_status(StatusCode::OK, tpl)
}

fn render_html_with_status<T: Template>(status: StatusCode, tpl: T) -> Response {
    match tpl.render() {
        Ok(html) => (status, Html(html)).into_response(),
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
        shell: ShellContext::unauthenticated("login", &st),
    })
}

pub async fn page_dashboard(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
) -> Response {
    let snap = compute_console_snapshot(&st).await;
    let shell = build_shell_context(
        &st,
        "dashboard",
        session.username,
        session.csrf_token,
        &snap.dashboard,
    );
    render_html(DashboardTemplate {
        shell,
        active_tcp_conns: snap.dashboard.active_tcp_conns,
        active_udp_flows: snap.dashboard.active_udp_flows,
        total_rx_human: format_bytes(snap.dashboard.total_rx_bytes),
        total_tx_human: format_bytes(snap.dashboard.total_tx_bytes),
        control_addr: snap.server.control_addr,
        https_proxy_addr: snap.server.https_proxy_addr,
        spki_fingerprint: snap.server.spki_fingerprint,
        clients: snap.clients,
        forwards: snap.forwards,
        https_routes: snap.https_routes,
    })
}

pub async fn page_clients(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
) -> Response {
    let snap = compute_console_snapshot(&st).await;
    let shell = build_shell_context(
        &st,
        "clients",
        session.username,
        session.csrf_token,
        &snap.dashboard,
    );
    render_html(ClientsTemplate {
        shell,
        control_addr: snap.server.control_addr,
        clients: snap.clients,
        propositions_total: snap.dashboard.propositions_total,
    })
}

pub async fn page_client_detail(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
    Path(id): Path<String>,
) -> Response {
    let snap = compute_console_snapshot(&st).await;
    let shell = build_shell_context(
        &st,
        "clients",
        session.username,
        session.csrf_token,
        &snap.dashboard,
    );
    let Some(client) = snap.clients.into_iter().find(|c| c.id == id) else {
        return render_html_with_status(StatusCode::NOT_FOUND, NotFoundTemplate { shell });
    };
    let forwards = snap
        .forwards
        .into_iter()
        .filter(|f| f.client_id == client.id)
        .collect();
    let https_routes = snap
        .https_routes
        .into_iter()
        .filter(|r| r.client_id == client.id)
        .collect();
    render_html(ClientDetailTemplate {
        shell,
        control_addr: snap.server.control_addr,
        client,
        forwards,
        https_routes,
    })
}

pub async fn page_forwards(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
) -> Response {
    let snap = compute_console_snapshot(&st).await;
    let shell = build_shell_context(
        &st,
        "forwards",
        session.username,
        session.csrf_token,
        &snap.dashboard,
    );
    render_html(ForwardsTemplate {
        shell,
        clients: snap.clients,
        forwards: snap.forwards,
    })
}

pub async fn page_https(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
) -> Response {
    let snap = compute_console_snapshot(&st).await;
    let shell = build_shell_context(
        &st,
        "https",
        session.username,
        session.csrf_token,
        &snap.dashboard,
    );
    let https_bind = st
        .https_proxy_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| st.config.https_proxy.https_bind.to_string());
    render_html(HttpsTemplate {
        shell,
        proxy_enabled: snap.server.https_proxy_enabled,
        https_bind,
        http_bind: snap.server.http_redirect_addr,
        clients: snap.clients,
        routes: snap.https_routes,
    })
}

pub async fn page_audit(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
    Query(mut query): Query<AuditQuery>,
) -> Response {
    let dash = compute_dashboard_snapshot(&st).await;
    let shell = build_shell_context(&st, "audit", session.username, session.csrf_token, &dash);
    query.limit = Some(100);
    let search = query.search.clone().unwrap_or_default();
    let before = query.before.map(|id| id.to_string()).unwrap_or_default();
    let page = match st.store.audit_page(query).await {
        Ok(page) => page,
        Err(err) => return WebError::from(err).into_response(),
    };
    let next_before = page
        .next_before
        .map(|id| id.to_string())
        .unwrap_or_default();
    let entries = page
        .entries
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
        shell,
        entries,
        search,
        before,
        next_before,
    })
}

pub async fn page_settings(
    State(st): State<Arc<AppState>>,
    PageSession(session): PageSession,
) -> Response {
    let dash = compute_dashboard_snapshot(&st).await;
    let shell = build_shell_context(&st, "settings", session.username, session.csrf_token, &dash);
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
        shell,
        ports_allow: allow.join(", "),
        ports_deny: deny.join(", "),
        control_port: st.control_addr.port(),
        web_port: st.config.web.bind.port(),
        behind_tls_proxy: st.config.web.behind_tls_proxy,
        trusted_proxies,
        active_sessions: dash.active_sessions,
        spki_fingerprint: st.spki_fingerprint.clone(),
    })
}

pub async fn page_not_found(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let shell = match authenticate_page(&st, &headers) {
        Ok(session) => {
            let dash = compute_dashboard_snapshot(&st).await;
            build_shell_context(
                &st,
                "not_found",
                session.username,
                session.csrf_token,
                &dash,
            )
        }
        Err(_) => ShellContext::unauthenticated("not_found", &st),
    };
    render_html_with_status(StatusCode::NOT_FOUND, NotFoundTemplate { shell })
}
