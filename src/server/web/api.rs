use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

use crate::config::PortPolicy;
use crate::proto::{Proto, ProxyProtocol};
use crate::server::control::ClientAuthRecord;
use crate::server::forward::{ForwardInput, ManageError};
use crate::server::https_proxy::HttpsRouteInput;
use crate::server::store::StoreError;
use crate::server::web::AppState;
use crate::server::web::auth::{
    authenticate_api, build_session_cookie, extract_client_ip, hash_password, verify_password,
};
use crate::server::web::views::{
    PortSettingsDto, compute_dashboard_snapshot, compute_https_route_status, compute_rule_status,
    effective_port_policy, effective_port_specs, render_client_toml, runtime_reserved_ports,
};

const SESSION_COOKIE_MAX_AGE_SECS: u64 = 7 * 24 * 3600;

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
}

pub async fn api_login(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = extract_client_ip(
        addr.ip(),
        &headers,
        st.config.web.behind_tls_proxy,
        &st.config.web.trusted_proxies,
    );
    if !st.login_limiter.check_allowed(ip) {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts; try again shortly",
        );
    }

    if req.username.is_empty()
        || req.username.len() > 128
        || req.password.is_empty()
        || req.password.len() > 1024
    {
        st.login_limiter.record_failure(ip);
        return json_error(StatusCode::UNAUTHORIZED, "invalid username or password");
    }

    let user_opt = match st.store.get_admin_user(&req.username).await {
        Ok(u) => u,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let valid = match user_opt {
        Some(u) => verify_password(req.password, u.password_hash).await,
        None => false,
    };

    if !valid {
        st.login_limiter.record_failure(ip);
        return json_error(StatusCode::UNAUTHORIZED, "invalid username or password");
    }

    st.login_limiter.clear(ip);
    let session = st.sessions.create(&req.username);
    let cookie = build_session_cookie(
        &session.id,
        SESSION_COOKIE_MAX_AGE_SECS,
        st.config.web.behind_tls_proxy,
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

pub async fn api_logout(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Ok(session) = authenticate_api(&st, &headers, true) {
        st.sessions.remove(&session.id);
    }
    let cookie = build_session_cookie("", 0, st.config.web.behind_tls_proxy);
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

pub async fn api_change_password(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if req.new_password.len() < 8 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "new password must be at least 8 characters",
        );
    }
    let Some(user) = st
        .store
        .get_admin_user(&session.username)
        .await
        .ok()
        .flatten()
    else {
        return json_error(StatusCode::UNAUTHORIZED, "user not found");
    };
    if !verify_password(req.current_password, user.password_hash).await {
        return json_error(StatusCode::UNAUTHORIZED, "current password is incorrect");
    }
    let new_hash = match hash_password(req.new_password).await {
        Ok(h) => h,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = st
        .store
        .update_admin_password(session.username.clone(), new_hash, session.username)
        .await
    {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    st.sessions.invalidate_all();
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn api_dashboard(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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

pub async fn api_list_clients(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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
pub struct CreateClientReq {
    name: String,
}

pub async fn api_create_client(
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
pub struct UpdateClientReq {
    name: Option<String>,
    enabled: Option<bool>,
}

pub async fn api_update_client(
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

pub async fn api_rotate_token(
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

pub async fn api_delete_client(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    st.forward_manager.unbind_client_forwards(&id).await;
    st.https_proxy.remove_client_routes(&id).await;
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

pub async fn api_list_forwards(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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
pub struct ForwardReq {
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

pub async fn api_create_forward(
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
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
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

pub async fn api_update_forward(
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
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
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
pub struct ToggleReq {
    enabled: bool,
}

pub async fn api_toggle_forward(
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
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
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

pub async fn api_delete_forward(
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

// ============================================================================
// HTTPS Reverse Proxy Routes API
// ============================================================================

#[derive(Serialize)]
struct HttpsRouteApiDto {
    id: String,
    client_id: String,
    name: String,
    hostname: String,
    target_host: String,
    target_port: u16,
    allow_cidrs: Vec<IpNet>,
    preserve_host: bool,
    max_conns: u32,
    enabled: bool,
    status: String,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Deserialize)]
pub struct HttpsRouteReq {
    client_id: String,
    #[serde(default)]
    name: String,
    hostname: String,
    target_host: String,
    target_port: u16,
    #[serde(default)]
    allow_cidrs: Vec<IpNet>,
    #[serde(default = "default_true")]
    preserve_host: bool,
    max_conns: Option<u32>,
    #[serde(default = "default_true")]
    enabled: bool,
}

impl From<HttpsRouteReq> for HttpsRouteInput {
    fn from(r: HttpsRouteReq) -> Self {
        Self {
            client_id: r.client_id,
            name: r.name,
            hostname: r.hostname,
            target_host: r.target_host,
            target_port: r.target_port,
            allow_cidrs: r.allow_cidrs,
            preserve_host: r.preserve_host,
            max_conns: r.max_conns,
            enabled: r.enabled,
        }
    }
}

pub async fn api_list_https_routes(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    let rows = match st.store.list_https_routes().await {
        Ok(r) => r,
        Err(e) => return map_store_err(e),
    };
    let out: Vec<HttpsRouteApiDto> = rows
        .into_iter()
        .map(|r| {
            let status = compute_https_route_status(&st, &r.id, &r.client_id, r.enabled);
            let (rx_bytes, tx_bytes) = st.stats.rule(&r.id).bytes.snapshot();
            HttpsRouteApiDto {
                id: r.id,
                client_id: r.client_id,
                name: r.name,
                hostname: r.hostname,
                target_host: r.target_host,
                target_port: r.target_port,
                allow_cidrs: r.allow_cidrs,
                preserve_host: r.preserve_host,
                max_conns: r.max_conns,
                enabled: r.enabled,
                status,
                rx_bytes,
                tx_bytes,
            }
        })
        .collect();
    Json(out).into_response()
}

pub async fn api_create_https_route(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<HttpsRouteReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st
        .https_proxy
        .add_route_live(&st.store, req.into(), &session.username)
        .await
    {
        Ok(row) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "id": row.id, "hostname": row.hostname })),
        )
            .into_response(),
        Err(e) => map_manage_err(e),
    }
}

pub async fn api_update_https_route(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<HttpsRouteReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st
        .https_proxy
        .update_route_live(&st.store, &id, req.into(), &session.username)
        .await
    {
        Ok(row) => Json(serde_json::json!({
            "id": row.id,
            "hostname": row.hostname,
            "enabled": row.enabled,
        }))
        .into_response(),
        Err(e) => map_manage_err(e),
    }
}

pub async fn api_toggle_https_route(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ToggleReq>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st
        .https_proxy
        .toggle_route_live(&st.store, &id, req.enabled, &session.username)
        .await
    {
        Ok(row) => {
            Json(serde_json::json!({ "id": row.id, "enabled": row.enabled })).into_response()
        }
        Err(e) => map_manage_err(e),
    }
}

pub async fn api_delete_https_route(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st
        .https_proxy
        .delete_route_live(&st.store, &id, &session.username)
        .await
    {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => map_manage_err(e),
    }
}

pub async fn api_audit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    match st.store.list_audit(200).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => map_store_err(e),
    }
}

pub async fn api_get_settings(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(e) = authenticate_api(&st, &headers, false) {
        return e.into_response();
    }
    let (allow, deny) = effective_port_specs(&st).await;
    Json(PortSettingsDto { allow, deny }).into_response()
}

pub async fn api_update_settings(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PortSettingsDto>,
) -> Response {
    let session = match authenticate_api(&st, &headers, true) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = PortPolicy::from_specs(&req.allow, &req.deny, runtime_reserved_ports(&st)) {
        return json_error(StatusCode::BAD_REQUEST, e.to_string());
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

pub async fn api_events(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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
    let mut resp = Sse::new(merged)
        .keep_alive(KeepAlive::default())
        .into_response();
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

fn json_error(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

fn map_store_err(e: StoreError) -> Response {
    let (code, msg) = match e {
        StoreError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        StoreError::Conflict(m) => (StatusCode::CONFLICT, m),
        other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    };
    json_error(code, msg)
}

fn map_manage_err(e: ManageError) -> Response {
    let (code, msg) = match e {
        ManageError::Validation(m) | ManageError::Policy(m) => (StatusCode::BAD_REQUEST, m),
        ManageError::Conflict(m) | ManageError::Bind(m) => (StatusCode::CONFLICT, m),
        ManageError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        ManageError::Store(se) => return map_store_err(se),
    };
    json_error(code, msg)
}
