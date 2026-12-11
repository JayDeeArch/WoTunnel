use askama::Template;
use axum::extract::DefaultBodyLimit;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

use crate::common::canonicalize_ip;
use crate::config::{PortPolicy, ServerConfig, hash_token};
use crate::proto::{Proto, ProxyProtocol, RuleClientState};
use crate::server::control::ClientAuthRecord;
use crate::server::forward::{ForwardInput, ManageError, RuleRuntimeState};
use crate::server::store::StoreError;
use crate::server::web::AppState;
use crate::server::web::auth::{
    AdminSession, SESSION_COOKIE_NAME, check_csrf, extract_cookie, hash_password, verify_password,
};

// ============================================================================
// Askama templates
// ============================================================================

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
    active_tcp_conns: u64,
    active_udp_flows: u64,
    total_rx_bytes: u64,
    total_tx_bytes: u64,
    control_addr: String,
    spki_fingerprint: String,
}

struct ClientView {
    id: String,
    name: String,
    enabled: bool,
    online: bool,
    rtt_ms: u64,
    version: String,
    last_ip: String,
}

#[derive(Template)]
#[template(path = "clients.html")]
struct ClientsTemplate {
    logged_in: bool,
    active_nav: &'static str,
    csrf_token: String,
    clients: Vec<ClientView>,
}

struct ForwardView {
    id: String,
    name: String,
    client_name: String,
    proto: Proto,
    bind_addr: IpAddr,
    public_port: u16,
    target_host: String,
    target_port: u16,
    status: String,
    rx_bytes: u64,
    tx_bytes: u64,
    enabled: bool,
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

struct AuditView {
    ts: i64,
    actor: String,
    action: String,
    target_id: String,
    detail_json: String,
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
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/login", get(page_login))
        .route("/", get(page_dashboard))
        .route("/clients", get(page_clients))
        .route("/forwards", get(page_forwards))
        .route("/audit", get(page_audit))
        .route("/settings", get(page_settings))
        .route("/api/v1/auth/login", post(api_login))
        .route("/api/v1/auth/logout", post(api_logout))
        .route("/api/v1/auth/password", post(api_change_password))
        .route("/api/v1/dashboard", get(api_dashboard))
        .route(
            "/api/v1/clients",
            get(api_list_clients).post(api_create_client),
        )
        .route(
            "/api/v1/clients/{id}",
            patch(api_update_client).delete(api_delete_client),
        )
        .route("/api/v1/clients/{id}/rotate-token", post(api_rotate_token))
        .route(
            "/api/v1/forwards",
            get(api_list_forwards).post(api_create_forward),
        )
        .route(
            "/api/v1/forwards/{id}",
            patch(api_update_forward).delete(api_delete_forward),
        )
        .route("/api/v1/forwards/{id}/toggle", post(api_toggle_forward))
        .route("/api/v1/audit", get(api_audit))
        .route(
            "/api/v1/settings",
            get(api_get_settings).patch(api_update_settings),
        )
        .route("/api/v1/events", get(api_events))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: Request<axum::body::Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// ============================================================================
// Health & Prometheus metrics
// ============================================================================

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn readyz(State(st): State<Arc<AppState>>) -> impl IntoResponse {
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

async fn metrics(State(st): State<Arc<AppState>>) -> impl IntoResponse {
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

    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        out,
    )
}

// ============================================================================
// Auth helpers
// ============================================================================

fn authenticate_page(st: &AppState, headers: &HeaderMap) -> Result<AdminSession, Redirect> {
    let sid = extract_cookie(headers, SESSION_COOKIE_NAME).ok_or_else(|| Redirect::to("/login"))?;
    st.sessions
        .get_and_touch(&sid)
        .ok_or_else(|| Redirect::to("/login"))
}

fn authenticate_api(
    st: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<AdminSession, (StatusCode, Json<serde_json::Value>)> {
    let sid = extract_cookie(headers, SESSION_COOKIE_NAME).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "authentication required" })),
        )
    })?;
    let session = st.sessions.get_and_touch(&sid).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "session expired" })),
        )
    })?;
    if require_csrf && !check_csrf(headers, &session) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "invalid or missing CSRF token" })),
        ));
    }
    Ok(session)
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

async fn page_login(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if authenticate_page(&st, &headers).is_ok() {
        return Redirect::to("/").into_response();
    }
    render_html(LoginTemplate {
        logged_in: false,
        active_nav: "login",
        csrf_token: "",
    })
}

async fn page_dashboard(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    let snap = compute_dashboard_snapshot(&st).await;
    render_html(DashboardTemplate {
        logged_in: true,
        active_nav: "dashboard",
        csrf_token: session.csrf_token,
        clients_online: snap.clients_online,
        clients_total: snap.clients_total,
        active_tcp_conns: snap.active_tcp_conns,
        active_udp_flows: snap.active_udp_flows,
        total_rx_bytes: snap.total_rx_bytes,
        total_tx_bytes: snap.total_tx_bytes,
        control_addr: st.control_addr.to_string(),
        spki_fingerprint: st.spki_fingerprint.clone(),
    })
}

async fn page_clients(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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

async fn page_forwards(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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

async fn page_audit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    let rows = st.store.list_audit(200).await.unwrap_or_default();
    let entries = rows
        .into_iter()
        .map(|r| AuditView {
            ts: r.ts,
            actor: r.actor,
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

async fn page_settings(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match authenticate_page(&st, &headers) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    let (allow, deny) = effective_port_specs(&st).await;
    render_html(SettingsTemplate {
        logged_in: true,
        active_nav: "settings",
        csrf_token: session.csrf_token,
        ports_allow: allow.join(", "),
        ports_deny: deny.join(", "),
    })
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn api_login(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = canonicalize_ip(addr.ip());
    if !st.login_limiter.check_allowed(ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "too many failed attempts; try again shortly" })),
        )
            .into_response();
    }

    if req.username.is_empty()
        || req.username.len() > 128
        || req.password.is_empty()
        || req.password.len() > 1024
    {
        st.login_limiter.record_failure(ip);
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid username or password" })),
        )
            .into_response();
    }

    let user_opt = match st.store.get_admin_user(&req.username).await {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let valid = match user_opt {
        Some(u) => verify_password(req.password, u.password_hash).await,
        None => false,
    };

    if !valid {
        st.login_limiter.record_failure(ip);
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid username or password" })),
        )
            .into_response();
    }

    st.login_limiter.clear(ip);
    let session = st.sessions.create(&req.username);
    let secure_attr = if st.config.web.behind_tls_proxy {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800{}",
        SESSION_COOKIE_NAME, session.id, secure_attr
    );

    let mut resp = Json(serde_json::json!({
        "ok": true,
        "csrf_token": session.csrf_token,
    }))
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn api_logout(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Ok(session) = authenticate_api(&st, &headers, true) {
        st.sessions.remove(&session.id);
    }
    let secure_attr = if st.config.web.behind_tls_proxy {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        SESSION_COOKIE_NAME, secure_attr
    );
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

async fn api_change_password(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if req.new_password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "new password must be at least 8 characters" })),
        )
            .into_response();
    }
    let Some(user) = st
        .store
        .get_admin_user(&session.username)
        .await
        .ok()
        .flatten()
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "user not found" })),
        )
            .into_response();
    };
    if !verify_password(req.current_password, user.password_hash).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "current password is incorrect" })),
        )
            .into_response();
    }
    let new_hash = match hash_password(req.new_password).await {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    if let Err(e) = st
        .store
        .update_admin_password(session.username.clone(), new_hash, session.username)
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    st.sessions.invalidate_all();
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Serialize)]
struct DashboardSnapshot {
    clients_online: usize,
    clients_total: usize,
    active_tcp_conns: u64,
    active_udp_flows: u64,
    total_rx_bytes: u64,
    total_tx_bytes: u64,
}

async fn api_dashboard(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    Json(compute_dashboard_snapshot(&st).await).into_response()
}

#[derive(Serialize)]
struct ClientApiDto {
    id: String,
    name: String,
    enabled: bool,
    online: bool,
    rtt_ms: u64,
    last_seen_at: Option<i64>,
    last_ip: Option<String>,
    version: Option<String>,
}

async fn api_list_clients(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    let rows = match st.store.list_clients().await {
        Ok(r) => r,
        Err(e) => return map_store_err(e),
    };
    let out: Vec<ClientApiDto> = rows
        .into_iter()
        .map(|c| {
            let cs = st.stats.client(&c.id);
            ClientApiDto {
                id: c.id,
                name: c.name,
                enabled: c.enabled,
                online: cs.online.load(Ordering::Relaxed),
                rtt_ms: cs.last_rtt_ms.load(Ordering::Relaxed),
                last_seen_at: c.last_seen_at,
                last_ip: c.last_ip,
                version: c.version,
            }
        })
        .collect();
    Json(out).into_response()
}

#[derive(Deserialize)]
struct CreateClientReq {
    name: String,
}

async fn api_create_client(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateClientReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let (row, raw_token) = match st.store.create_client(req.name, session.username).await {
        Ok(pair) => pair,
        Err(e) => return map_store_err(e),
    };
    st.registry.upsert_client_auth(ClientAuthRecord::from(&row));

    let client_toml = render_client_toml(
        &st.control_addr.to_string(),
        &raw_token,
        &st.spki_fingerprint,
    );
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": row.id,
            "name": row.name,
            "token": raw_token,
            "client_toml": client_toml,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct UpdateClientReq {
    name: Option<String>,
    enabled: Option<bool>,
}

async fn api_update_client(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateClientReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let row = match st
        .store
        .update_client(id, req.name, req.enabled, session.username)
        .await
    {
        Ok(r) => r,
        Err(e) => return map_store_err(e),
    };
    st.registry.upsert_client_auth(ClientAuthRecord::from(&row));
    Json(serde_json::json!({ "id": row.id, "name": row.name, "enabled": row.enabled }))
        .into_response()
}

async fn api_rotate_token(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let (row, raw_token) = match st.store.rotate_client_token(id, session.username).await {
        Ok(pair) => pair,
        Err(e) => return map_store_err(e),
    };
    st.registry.rotate_client_token(&row.id, row.token_hash);
    let client_toml = render_client_toml(
        &st.control_addr.to_string(),
        &raw_token,
        &st.spki_fingerprint,
    );
    Json(serde_json::json!({
        "id": row.id,
        "token": raw_token,
        "client_toml": client_toml,
    }))
    .into_response()
}

async fn api_delete_client(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    st.forward_manager.unbind_client_forwards(&id).await;
    if let Err(e) = st.store.delete_client(id.clone(), session.username).await {
        return map_store_err(e);
    }
    st.registry.remove_client(&id);
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Serialize)]
struct ForwardApiDto {
    id: String,
    client_id: String,
    name: String,
    proto: Proto,
    bind_addr: IpAddr,
    public_port: u16,
    target_host: String,
    target_port: u16,
    proxy_protocol: ProxyProtocol,
    allow_cidrs: Vec<IpNet>,
    max_conns: u32,
    udp_idle_secs: u32,
    unbind_when_offline: bool,
    enabled: bool,
    status: String,
    rx_bytes: u64,
    tx_bytes: u64,
}

async fn api_list_forwards(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    let rows = match st.store.list_forwards().await {
        Ok(r) => r,
        Err(e) => return map_store_err(e),
    };
    let out: Vec<ForwardApiDto> = rows
        .into_iter()
        .map(|f| {
            let status = compute_rule_status(&st, &f.id, &f.client_id, f.enabled);
            let (rx_bytes, tx_bytes) = st.stats.rule(&f.id).bytes.snapshot();
            ForwardApiDto {
                id: f.id,
                client_id: f.client_id,
                name: f.name,
                proto: f.proto,
                bind_addr: f.bind_addr,
                public_port: f.public_port,
                target_host: f.target_host,
                target_port: f.target_port,
                proxy_protocol: f.proxy_protocol,
                allow_cidrs: f.allow_cidrs,
                max_conns: f.max_conns,
                udp_idle_secs: f.udp_idle_secs,
                unbind_when_offline: f.unbind_when_offline,
                enabled: f.enabled,
                status,
                rx_bytes,
                tx_bytes,
            }
        })
        .collect();
    Json(out).into_response()
}

#[derive(Deserialize)]
struct ForwardReq {
    client_id: String,
    #[serde(default)]
    name: String,
    proto: Proto,
    #[serde(default = "default_bind_ip")]
    bind_addr: IpAddr,
    public_port: u16,
    target_host: String,
    target_port: u16,
    #[serde(default)]
    proxy_protocol: ProxyProtocol,
    #[serde(default)]
    allow_cidrs: Vec<IpNet>,
    max_conns: Option<u32>,
    udp_idle_secs: Option<u32>,
    #[serde(default)]
    unbind_when_offline: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_bind_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

fn default_true() -> bool {
    true
}

impl From<ForwardReq> for ForwardInput {
    fn from(r: ForwardReq) -> Self {
        Self {
            client_id: r.client_id,
            name: r.name,
            proto: r.proto,
            bind_addr: r.bind_addr,
            public_port: r.public_port,
            target_host: r.target_host,
            target_port: r.target_port,
            proxy_protocol: r.proxy_protocol,
            allow_cidrs: r.allow_cidrs,
            max_conns: r.max_conns,
            udp_idle_secs: r.udp_idle_secs,
            unbind_when_offline: r.unbind_when_offline,
            enabled: r.enabled,
        }
    }
}

async fn api_create_forward(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ForwardReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let policy = match effective_port_policy(&st).await {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };
    match st
        .forward_manager
        .add_forward_live(
            &st.store,
            &policy,
            req.into(),
            &session.username,
            &st.shutdown,
        )
        .await
    {
        Ok(row) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "id": row.id, "public_port": row.public_port })),
        )
            .into_response(),
        Err(e) => map_manage_err(e),
    }
}

async fn api_update_forward(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ForwardReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let policy = match effective_port_policy(&st).await {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };
    match st
        .forward_manager
        .update_forward_live(
            &st.store,
            &policy,
            &id,
            req.into(),
            &session.username,
            &st.shutdown,
        )
        .await
    {
        Ok(row) => {
            Json(serde_json::json!({ "id": row.id, "enabled": row.enabled })).into_response()
        }
        Err(e) => map_manage_err(e),
    }
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: bool,
}

async fn api_toggle_forward(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ToggleReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let policy = match effective_port_policy(&st).await {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };
    match st
        .forward_manager
        .toggle_forward_live(
            &st.store,
            &policy,
            &id,
            req.enabled,
            &session.username,
            &st.shutdown,
        )
        .await
    {
        Ok(row) => {
            Json(serde_json::json!({ "id": row.id, "enabled": row.enabled })).into_response()
        }
        Err(e) => map_manage_err(e),
    }
}

async fn api_delete_forward(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st
        .forward_manager
        .delete_forward_live(&st.store, &id, &session.username)
        .await
    {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => map_manage_err(e),
    }
}

async fn api_audit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    match st.store.list_audit(200).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize, Serialize)]
struct PortSettingsDto {
    allow: Vec<String>,
    deny: Vec<String>,
}

async fn api_get_settings(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    let (allow, deny) = effective_port_specs(&st).await;
    Json(PortSettingsDto { allow, deny }).into_response()
}

async fn api_update_settings(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PortSettingsDto>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = PortPolicy::from_specs(
        &req.allow,
        &req.deny,
        [st.control_addr.port(), st.config.web.bind.port()],
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let json = serde_json::to_string(&req).unwrap_or_else(|_| "{}".into());
    if let Err(e) = st
        .store
        .set_setting("ports".into(), json, session.username)
        .await
    {
        return map_store_err(e);
    }
    Json(req).into_response()
}

async fn api_events(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }

    let rx = st.registry.events.subscribe();
    let event_stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let json = serde_json::to_string(&ev).unwrap_or_default();
            Some(Ok::<Event, Infallible>(
                Event::default().event("event").data(json),
            ))
        }
        Err(_) => None,
    });

    let tick_st = st.clone();
    let tick_stream =
        tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(Duration::from_secs(2)))
            .then(move |_| {
                let st = tick_st.clone();
                async move {
                    let snap = compute_dashboard_snapshot(&st).await;
                    let json = serde_json::to_string(&snap).unwrap_or_default();
                    Ok::<Event, Infallible>(Event::default().event("stats").data(json))
                }
            });

    let merged = tokio_stream::StreamExt::merge(event_stream, tick_stream);
    Sse::new(merged)
        .keep_alive(KeepAlive::default())
        .into_response()
}

// ============================================================================
// Internal view builders & error mappers
// ============================================================================

async fn compute_dashboard_snapshot(st: &AppState) -> DashboardSnapshot {
    let clients = st.store.list_clients().await.unwrap_or_default();
    let forwards = st.store.list_forwards().await.unwrap_or_default();

    let clients_total = clients.len();
    let clients_online = clients
        .iter()
        .filter(|c| st.stats.client(&c.id).online.load(Ordering::Relaxed))
        .count();

    let mut active_tcp_conns = 0u64;
    let mut active_udp_flows = 0u64;
    let mut total_rx_bytes = 0u64;
    let mut total_tx_bytes = 0u64;
    for f in &forwards {
        let rs = st.stats.rule(&f.id);
        active_tcp_conns += rs.active_conns.load(Ordering::Relaxed);
        active_udp_flows += rs.active_udp_flows.load(Ordering::Relaxed);
        let (rx, tx) = rs.bytes.snapshot();
        total_rx_bytes += rx;
        total_tx_bytes += tx;
    }

    DashboardSnapshot {
        clients_online,
        clients_total,
        active_tcp_conns,
        active_udp_flows,
        total_rx_bytes,
        total_tx_bytes,
    }
}

async fn build_client_views(st: &AppState) -> Vec<ClientView> {
    let rows = st.store.list_clients().await.unwrap_or_default();
    rows.into_iter()
        .map(|c| {
            let cs = st.stats.client(&c.id);
            let online = cs.online.load(Ordering::Relaxed);
            ClientView {
                id: c.id,
                name: c.name,
                enabled: c.enabled,
                online,
                rtt_ms: cs.last_rtt_ms.load(Ordering::Relaxed),
                version: c.version.unwrap_or_else(|| "—".into()),
                last_ip: c.last_ip.unwrap_or_else(|| "—".into()),
            }
        })
        .collect()
}

async fn build_forward_views(st: &AppState) -> Vec<ForwardView> {
    let clients = st.store.list_clients().await.unwrap_or_default();
    let client_names: HashMap<String, String> =
        clients.into_iter().map(|c| (c.id, c.name)).collect();
    let forwards = st.store.list_forwards().await.unwrap_or_default();
    forwards
        .into_iter()
        .map(|f| {
            let status = compute_rule_status(st, &f.id, &f.client_id, f.enabled);
            let (rx_bytes, tx_bytes) = st.stats.rule(&f.id).bytes.snapshot();
            let client_name = client_names
                .get(&f.client_id)
                .cloned()
                .unwrap_or_else(|| f.client_id.clone());
            ForwardView {
                id: f.id,
                name: f.name,
                client_name,
                proto: f.proto,
                bind_addr: f.bind_addr,
                public_port: f.public_port,
                target_host: f.target_host,
                target_port: f.target_port,
                status,
                rx_bytes,
                tx_bytes,
                enabled: f.enabled,
            }
        })
        .collect()
}

fn compute_rule_status(st: &AppState, rule_id: &str, client_id: &str, enabled: bool) -> String {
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

async fn effective_port_specs(st: &AppState) -> (Vec<String>, Vec<String>) {
    if let Ok(Some(raw)) = st.store.get_setting("ports").await
        && let Ok(dto) = serde_json::from_str::<PortSettingsDto>(&raw)
    {
        return (dto.allow, dto.deny);
    }
    (st.config.ports.allow.clone(), st.config.ports.deny.clone())
}

async fn effective_port_policy(st: &AppState) -> Result<PortPolicy, String> {
    let (allow, deny) = effective_port_specs(st).await;
    PortPolicy::from_specs(
        &allow,
        &deny,
        [st.control_addr.port(), st.config.web.bind.port()],
    )
    .map_err(|e| e.to_string())
}

fn render_client_toml(server_addr: &str, token: &str, fingerprint: &str) -> String {
    format!(
        "[client]\nserver = \"{server_addr}\"\ntoken = \"{token}\"\nserver_fingerprint = \"{fingerprint}\"\nworker_threads = 2\n"
    )
}

fn map_store_err(e: StoreError) -> Response {
    let (code, msg) = match e {
        StoreError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        StoreError::Conflict(m) => (StatusCode::CONFLICT, m),
        other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    };
    (code, Json(serde_json::json!({ "error": msg }))).into_response()
}

fn map_manage_err(e: ManageError) -> Response {
    let (code, msg) = match e {
        ManageError::Validation(m) | ManageError::Policy(m) => (StatusCode::BAD_REQUEST, m),
        ManageError::Conflict(m) | ManageError::Bind(m) => (StatusCode::CONFLICT, m),
        ManageError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        ManageError::Store(se) => return map_store_err(se),
    };
    (code, Json(serde_json::json!({ "error": msg }))).into_response()
}

// Keep ServerConfig / hash_token imported cleanly when needed
#[allow(dead_code)]
fn _ensure_imports(_: &ServerConfig) {
    let _ = hash_token("");
}
