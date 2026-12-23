use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::{BroadcastStream, WatchStream};

use crate::config::PortPolicy;
use crate::proto::{Proto, ProxyProtocol, proposition_key};
use crate::server::control::{ClientAuthRecord, ServerEvent};
use crate::server::forward::ForwardInput;
use crate::server::https_proxy::HttpsRouteInput;
use crate::server::store::AuditQuery;
use crate::server::web::AppState;
use crate::server::web::auth::{
    AuthSession, CsrfSession, SessionStore, authenticate_api, build_session_cookie,
    extract_client_ip, hash_password, verify_password,
};
use crate::server::web::error::WebError;
use crate::server::web::views::{
    PortSettingsDto, compute_client_propositions, compute_console_snapshot,
    compute_dashboard_snapshot, compute_https_route_status, compute_rule_status,
    effective_port_policy, effective_port_specs, format_utc_timestamp, pick_available_public_port,
    render_client_toml, runtime_reserved_ports,
};

const SESSION_COOKIE_MAX_AGE_SECS: u64 = 7 * 24 * 3600;

// ============================================================================
// Authentication & Session Endpoints
// ============================================================================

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
) -> Result<Response, WebError> {
    let ip = extract_client_ip(
        addr.ip(),
        &headers,
        st.config.web.behind_tls_proxy,
        &st.config.web.trusted_proxies,
    );
    if !st.login_limiter.check_allowed(ip) {
        return Err(WebError::too_many_requests(
            "too many failed attempts; try again shortly",
        ));
    }

    if req.username.is_empty()
        || req.username.len() > 128
        || req.password.is_empty()
        || req.password.len() > 1024
    {
        st.login_limiter.record_failure(ip);
        return Err(WebError::unauthorized("invalid username or password"));
    }

    let user_opt = st.store.get_admin_user(&req.username).await?;
    let valid = match user_opt {
        Some(u) => verify_password(req.password, u.password_hash).await,
        None => false,
    };

    if !valid {
        st.login_limiter.record_failure(ip);
        return Err(WebError::unauthorized("invalid username or password"));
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
        "username": session.username,
        "csrf_token": session.csrf_token,
    }))
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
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

pub async fn api_me(
    State(st): State<Arc<AppState>>,
    AuthSession(session): AuthSession,
) -> Response {
    Json(serde_json::json!({
        "username": session.username,
        "csrf_token": session.csrf_token,
        "active_sessions": st.sessions.active_count(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

pub async fn api_change_password(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Json(req): Json<ChangePasswordReq>,
) -> Result<Response, WebError> {
    if req.new_password.len() < 8 || req.new_password.len() > 1024 {
        return Err(WebError::bad_request(
            "new password must be between 8 and 1024 characters",
        ));
    }
    let Some(user) = st.store.get_admin_user(&session.username).await? else {
        return Err(WebError::unauthorized("user not found"));
    };
    if !verify_password(req.current_password, user.password_hash).await {
        return Err(WebError::unauthorized("current password is incorrect"));
    }
    let new_hash = hash_password(req.new_password)
        .await
        .map_err(|e| WebError::internal(e.to_string()))?;
    st.store
        .update_admin_password(session.username.clone(), new_hash, session.username)
        .await?;
    st.sessions.invalidate_all();
    let cookie = build_session_cookie("", 0, st.config.web.behind_tls_proxy);
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
}

// ============================================================================
// Dashboard & Live Console Snapshot Endpoints
// ============================================================================

pub async fn api_dashboard(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
) -> Response {
    Json(compute_dashboard_snapshot(&st).await).into_response()
}

pub async fn api_snapshot(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
) -> Response {
    Json(compute_console_snapshot(&st).await).into_response()
}

// ============================================================================
// Clients API
// ============================================================================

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
    propositions_count: usize,
}

pub async fn api_list_clients(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
) -> Result<Response, WebError> {
    let rows = st.store.list_clients().await?;
    let forwards = st.store.list_forwards().await?;
    let policy = effective_port_policy(&st).await.ok();
    let out: Vec<ClientApiDto> = rows
        .into_iter()
        .map(|c| {
            let cs = st.stats.client(&c.id);
            let (_, propositions_count, _) =
                compute_client_propositions(&st, &c.id, &forwards, policy.as_ref());
            ClientApiDto {
                id: c.id,
                name: c.name,
                enabled: c.enabled,
                online: cs.online.load(Ordering::Relaxed),
                rtt_ms: cs.last_rtt_ms.load(Ordering::Relaxed),
                last_seen_at: c.last_seen_at,
                last_ip: c.last_ip,
                version: c.version,
                propositions_count,
            }
        })
        .collect();
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct CreateClientReq {
    name: String,
}

pub async fn api_create_client(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Json(req): Json<CreateClientReq>,
) -> Result<Response, WebError> {
    let (row, raw_token) = st.store.create_client(req.name, session.username).await?;
    st.registry.upsert_client_auth(ClientAuthRecord::from(&row));

    let client_toml = render_client_toml(
        &st.control_addr.to_string(),
        &raw_token,
        &st.spki_fingerprint,
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": row.id,
            "name": row.name,
            "token": raw_token,
            "client_toml": client_toml,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct UpdateClientReq {
    name: Option<String>,
    enabled: Option<bool>,
}

pub async fn api_update_client(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<UpdateClientReq>,
) -> Result<Response, WebError> {
    let row = st
        .store
        .update_client(id, req.name, req.enabled, session.username)
        .await?;
    st.registry.upsert_client_auth(ClientAuthRecord::from(&row));
    Ok(Json(serde_json::json!({
        "id": row.id,
        "name": row.name,
        "enabled": row.enabled,
    }))
    .into_response())
}

pub async fn api_rotate_token(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
) -> Result<Response, WebError> {
    let (row, raw_token) = st.store.rotate_client_token(id, session.username).await?;
    st.registry.rotate_client_token(&row.id, row.token_hash);
    let client_toml = render_client_toml(
        &st.control_addr.to_string(),
        &raw_token,
        &st.spki_fingerprint,
    );
    Ok(Json(serde_json::json!({
        "id": row.id,
        "token": raw_token,
        "client_toml": client_toml,
    }))
    .into_response())
}

pub async fn api_delete_client(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
) -> Result<Response, WebError> {
    st.forward_manager.unbind_client_forwards(&id).await;
    st.https_proxy.remove_client_routes(&id).await;
    st.store.delete_client(id.clone(), session.username).await?;
    st.registry.remove_client(&id);
    Ok(Json(serde_json::json!({ "ok": true })).into_response())
}

pub async fn api_client_propositions(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
    Path(id): Path<String>,
) -> Result<Response, WebError> {
    let Some(client) = st.store.get_client(&id).await? else {
        return Err(WebError::not_found(format!("client '{id}' not found")));
    };
    let forwards = st.store.list_forwards().await?;
    let policy = effective_port_policy(&st).await.ok();
    let session = st.registry.get_session(&id);
    let online = session.is_some();
    let discovery_supported = session.as_ref().is_some_and(|s| s.discovery_supported);
    let updated_at = session.as_ref().and_then(|s| s.discovery_updated_at());
    let updated_human = updated_at
        .map(format_utc_timestamp)
        .unwrap_or_else(|| "—".into());
    let (propositions, available_count, dismissed_count) =
        compute_client_propositions(&st, &id, &forwards, policy.as_ref());

    Ok(Json(serde_json::json!({
        "client_id": client.id,
        "client_name": client.name,
        "online": online,
        "discovery_supported": discovery_supported,
        "updated_at": updated_at,
        "updated_human": updated_human,
        "available_count": available_count,
        "dismissed_count": dismissed_count,
        "propositions": propositions,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct AcceptPropositionReq {
    proto: Proto,
    target_host: String,
    target_port: u16,
    #[serde(default)]
    name: Option<String>,
    #[serde(default = "default_bind_ip")]
    bind_addr: IpAddr,
    public_port: Option<u16>,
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

pub async fn api_accept_proposition(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<AcceptPropositionReq>,
) -> Result<Response, WebError> {
    if st.store.get_client(&id).await?.is_none() {
        return Err(WebError::not_found(format!("client '{id}' not found")));
    }
    let target_host = req.target_host.trim().to_owned();
    if req.target_port == 0 || target_host.is_empty() {
        return Err(WebError::bad_request(
            "target_host and target_port must be valid",
        ));
    }

    let policy = effective_port_policy(&st)
        .await
        .map_err(WebError::internal)?;
    let forwards = st.store.list_forwards().await?;
    let public_port = match req.public_port {
        Some(p) => p,
        None => {
            let preferred = if req.target_port >= 1024 {
                req.target_port
            } else {
                10_000u16.saturating_add(req.target_port)
            };
            pick_available_public_port(
                preferred,
                req.proto,
                req.bind_addr,
                &forwards,
                &[],
                Some(&policy),
            )
            .ok_or_else(|| {
                WebError::bad_request(
                    "no available public port matches the current server port policy",
                )
            })?
        }
    };

    let name = req
        .name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}-{}", req.proto.as_str(), req.target_port));

    let input = ForwardInput {
        client_id: id.clone(),
        name,
        proto: req.proto,
        bind_addr: req.bind_addr,
        public_port,
        target_host: target_host.clone(),
        target_port: req.target_port,
        proxy_protocol: req.proxy_protocol,
        allow_cidrs: req.allow_cidrs,
        max_conns: req.max_conns,
        udp_idle_secs: req.udp_idle_secs,
        unbind_when_offline: req.unbind_when_offline,
        enabled: req.enabled,
    };

    let row = st
        .forward_manager
        .add_forward_live(&st.store, &policy, input, &session.username, &st.shutdown)
        .await?;
    let key = proposition_key(req.proto, &target_host, req.target_port);
    st.registry.undismiss_proposition(&id, &key);

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": row.id,
            "name": row.name,
            "proto": row.proto,
            "bind_addr": row.bind_addr,
            "public_port": row.public_port,
            "target_host": row.target_host,
            "target_port": row.target_port,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DismissPropositionReq {
    #[serde(default)]
    reset: bool,
    proto: Option<Proto>,
    target_host: Option<String>,
    target_port: Option<u16>,
}

pub async fn api_dismiss_proposition(
    State(st): State<Arc<AppState>>,
    CsrfSession(_session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<DismissPropositionReq>,
) -> Result<Response, WebError> {
    if st.store.get_client(&id).await?.is_none() {
        return Err(WebError::not_found(format!("client '{id}' not found")));
    }
    if req.reset {
        st.registry.reset_dismissed_propositions(&id);
        return Ok(Json(serde_json::json!({ "ok": true, "reset": true })).into_response());
    }
    let (Some(proto), Some(host), Some(port)) = (req.proto, req.target_host, req.target_port)
    else {
        return Err(WebError::bad_request(
            "proto, target_host, and target_port are required unless reset is true",
        ));
    };
    if port == 0 || host.trim().is_empty() {
        return Err(WebError::bad_request(
            "target_host and target_port must be valid",
        ));
    }
    let key = proposition_key(proto, &host, port);
    st.registry.dismiss_proposition(&id, key);
    Ok(Json(serde_json::json!({ "ok": true })).into_response())
}

// ============================================================================
// TCP / UDP Forward Rules API
// ============================================================================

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

pub async fn api_list_forwards(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
) -> Result<Response, WebError> {
    let rows = st.store.list_forwards().await?;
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
    Ok(Json(out).into_response())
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
    CsrfSession(session): CsrfSession,
    Json(req): Json<ForwardReq>,
) -> Result<Response, WebError> {
    let policy = effective_port_policy(&st)
        .await
        .map_err(WebError::internal)?;
    let row = st
        .forward_manager
        .add_forward_live(
            &st.store,
            &policy,
            req.into(),
            &session.username,
            &st.shutdown,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": row.id, "public_port": row.public_port })),
    )
        .into_response())
}

pub async fn api_update_forward(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<ForwardReq>,
) -> Result<Response, WebError> {
    let policy = effective_port_policy(&st)
        .await
        .map_err(WebError::internal)?;
    let row = st
        .forward_manager
        .update_forward_live(
            &st.store,
            &policy,
            &id,
            req.into(),
            &session.username,
            &st.shutdown,
        )
        .await?;
    Ok(Json(serde_json::json!({ "id": row.id, "enabled": row.enabled })).into_response())
}

#[derive(Deserialize)]
pub struct ToggleReq {
    enabled: bool,
}

pub async fn api_toggle_forward(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<ToggleReq>,
) -> Result<Response, WebError> {
    let policy = effective_port_policy(&st)
        .await
        .map_err(WebError::internal)?;
    let row = st
        .forward_manager
        .toggle_forward_live(
            &st.store,
            &policy,
            &id,
            req.enabled,
            &session.username,
            &st.shutdown,
        )
        .await?;
    Ok(Json(serde_json::json!({ "id": row.id, "enabled": row.enabled })).into_response())
}

pub async fn api_delete_forward(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
) -> Result<Response, WebError> {
    st.forward_manager
        .delete_forward_live(&st.store, &id, &session.username)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })).into_response())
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
    AuthSession(_session): AuthSession,
) -> Result<Response, WebError> {
    let rows = st.store.list_https_routes().await?;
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
    Ok(Json(out).into_response())
}

pub async fn api_create_https_route(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Json(req): Json<HttpsRouteReq>,
) -> Result<Response, WebError> {
    let row = st
        .https_proxy
        .add_route_live(&st.store, req.into(), &session.username)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": row.id, "hostname": row.hostname })),
    )
        .into_response())
}

pub async fn api_update_https_route(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<HttpsRouteReq>,
) -> Result<Response, WebError> {
    let row = st
        .https_proxy
        .update_route_live(&st.store, &id, req.into(), &session.username)
        .await?;
    Ok(Json(serde_json::json!({
        "id": row.id,
        "hostname": row.hostname,
        "enabled": row.enabled,
    }))
    .into_response())
}

pub async fn api_toggle_https_route(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
    Json(req): Json<ToggleReq>,
) -> Result<Response, WebError> {
    let row = st
        .https_proxy
        .toggle_route_live(&st.store, &id, req.enabled, &session.username)
        .await?;
    Ok(Json(serde_json::json!({ "id": row.id, "enabled": row.enabled })).into_response())
}

pub async fn api_delete_https_route(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Path(id): Path<String>,
) -> Result<Response, WebError> {
    st.https_proxy
        .delete_route_live(&st.store, &id, &session.username)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })).into_response())
}

// ============================================================================
// Audit & Settings API
// ============================================================================

pub async fn api_audit(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
) -> Result<Response, WebError> {
    let rows = st.store.list_audit(200).await?;
    Ok(Json(rows).into_response())
}

pub async fn api_audit_page(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
    Query(query): Query<AuditQuery>,
) -> Result<Response, WebError> {
    Ok(Json(st.store.audit_page(query).await?).into_response())
}

pub async fn api_audit_export(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
    Query(query): Query<AuditQuery>,
) -> Result<Response, WebError> {
    let mut response = Json(st.store.audit_page(query).await?).into_response();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=portlink-audit.json"),
    );
    Ok(response)
}

#[derive(Deserialize)]
pub struct AuditPruneReq {
    keep_days: u32,
    confirm: bool,
}

pub async fn api_audit_prune(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Json(req): Json<AuditPruneReq>,
) -> Result<Response, WebError> {
    if !req.confirm {
        return Err(WebError::bad_request("explicit confirmation required"));
    }
    let deleted = st
        .store
        .prune_audit(req.keep_days, session.username)
        .await?;
    Ok(Json(serde_json::json!({ "deleted": deleted })).into_response())
}

pub async fn api_get_settings(
    State(st): State<Arc<AppState>>,
    AuthSession(_session): AuthSession,
) -> Response {
    let (allow, deny) = effective_port_specs(&st).await;
    Json(PortSettingsDto { allow, deny }).into_response()
}

pub async fn api_update_settings(
    State(st): State<Arc<AppState>>,
    CsrfSession(session): CsrfSession,
    Json(req): Json<PortSettingsDto>,
) -> Result<Response, WebError> {
    PortPolicy::from_specs(&req.allow, &req.deny, runtime_reserved_ports(&st))
        .map_err(|e| WebError::bad_request(e.to_string()))?;
    let json = serde_json::to_string(&req).unwrap_or_else(|_| "{}".into());
    st.store
        .set_setting("ports".into(), json, session.username)
        .await?;
    Ok(Json(req).into_response())
}

// ============================================================================
// Server-Sent Events (Real-Time Telemetry Stream)
// ============================================================================

pub type DashboardSnapshots = watch::Sender<Option<Arc<str>>>;

/// One producer per web router, with no database work when no SSE client
/// is connected. Receivers each get the latest snapshot without a queue.
pub fn spawn_dashboard_snapshots(st: Arc<AppState>) -> DashboardSnapshots {
    let (sender, receiver) = watch::channel(None);
    drop(receiver);
    let task_sender = sender.clone();
    tokio::spawn(async move {
        let shutdown = st.shutdown.clone();
        run_dashboard_ticks(task_sender, shutdown, Duration::from_secs(2), || async {
            let snap = compute_dashboard_snapshot(&st).await;
            serde_json::to_string(&snap).unwrap_or_default()
        })
        .await;
    });
    sender
}

async fn run_dashboard_ticks<F, Fut>(
    sender: DashboardSnapshots,
    shutdown: tokio_util::sync::CancellationToken,
    period: Duration,
    mut compute: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = String>,
{
    let mut ticks = tokio::time::interval(period);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = ticks.tick() => {
                if sender.receiver_count() == 0 {
                    sender.send_replace(None);
                    continue;
                }
                let json = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    json = compute() => json,
                };
                sender.send_replace(Some(Arc::from(json)));
            }
        }
    }
}

fn encode_registry_event(msg: Result<ServerEvent, BroadcastStreamRecvError>) -> Event {
    match msg {
        Ok(ev) => {
            let json = serde_json::to_string(&ev).unwrap_or_default();
            Event::default().event("event").data(json)
        }
        // The channel cannot replay the lost messages. Ask the client to
        // reload the complete current snapshot rather than applying a gap.
        Err(BroadcastStreamRecvError::Lagged(_)) => Event::default().event("resync").data("{}"),
    }
}

fn guard_sse_session<S>(
    stream: S,
    sessions: Arc<SessionStore>,
    session_id: String,
    shutdown: tokio_util::sync::CancellationToken,
) -> impl futures_util::Stream<Item = Result<Event, Infallible>>
where
    S: futures_util::Stream<Item = Result<Event, Infallible>> + Unpin,
{
    let mut checks = tokio::time::interval(Duration::from_secs(2));
    checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    futures_util::stream::unfold(
        (stream, sessions, session_id, shutdown, checks, false),
        |(mut stream, sessions, session_id, shutdown, mut checks, done)| async move {
            if done {
                return None;
            }
            loop {
                // Check while idle, and again immediately before yielding any
                // telemetry. Never refresh the session merely for a stream.
                if !sessions.is_active(&session_id) {
                    let expired = Event::default().event("session-expired").data("{}");
                    return Some((
                        Ok(expired),
                        (stream, sessions, session_id, shutdown, checks, true),
                    ));
                }
                let next = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return None,
                    _ = checks.tick() => continue,
                    next = stream.next() => next?,
                };
                if !sessions.is_active(&session_id) {
                    continue;
                }
                return Some((
                    next,
                    (stream, sessions, session_id, shutdown, checks, false),
                ));
            }
        },
    )
}

pub async fn api_events(
    State(st): State<Arc<AppState>>,
    Extension(snapshots): Extension<DashboardSnapshots>,
    AuthSession(session): AuthSession,
) -> Response {
    let rx = st.registry.events.subscribe();
    let event_stream =
        BroadcastStream::new(rx).map(|msg| Ok::<Event, Infallible>(encode_registry_event(msg)));

    let tick_stream = WatchStream::new(snapshots.subscribe()).filter_map(|json| {
        json.map(|json| {
            Ok::<Event, Infallible>(Event::default().event("stats").data(json.as_ref()))
        })
    });

    let merged = tokio_stream::StreamExt::merge(event_stream, tick_stream);
    let guarded = guard_sse_session(merged, st.sessions.clone(), session.id, st.shutdown.clone());
    let mut resp = Sse::new(guarded)
        .keep_alive(KeepAlive::default())
        .into_response();
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

#[cfg(test)]
mod pl6_dashboard_tick_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn two_receivers_share_one_dashboard_compute() {
        let (sender, mut first) = watch::channel(None);
        let mut second = sender.subscribe();
        let count = Arc::new(AtomicUsize::new(0));
        let count_task = count.clone();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_dashboard_ticks(
            sender,
            shutdown.clone(),
            Duration::from_secs(60),
            move || {
                count_task.fetch_add(1, Ordering::SeqCst);
                std::future::ready("snapshot".to_owned())
            },
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            first.changed().await.unwrap();
            second.changed().await.unwrap();
        })
        .await
        .unwrap();
        let first = first.borrow().clone().unwrap();
        let second = second.borrow().clone().unwrap();
        assert_eq!(first.as_ref(), "snapshot");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(count.load(Ordering::SeqCst), 1);
        shutdown.cancel();
        task.await.unwrap();
    }
}

#[cfg(test)]
mod pl6b_stream_tests {
    use super::*;

    #[tokio::test]
    async fn lagged_registry_receiver_emits_resync_then_current_events() {
        let (sender, receiver) = tokio::sync::broadcast::channel(2);
        for id in ["first", "second", "third"] {
            sender
                .send(ServerEvent::RuleChanged { rule_id: id.into() })
                .unwrap();
        }
        drop(sender);
        let stream = BroadcastStream::new(receiver)
            .map(|msg| Ok::<Event, Infallible>(encode_registry_event(msg)));
        let response = Sse::new(stream).into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.starts_with("event: resync\ndata: {}\n\n"), "{body}");
        assert!(body.contains("event: event"));
        assert!(body.contains("third"));
        assert!(!body.contains("first"));
    }
}
