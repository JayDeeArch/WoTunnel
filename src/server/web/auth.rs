use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Redirect;
use dashmap::DashMap;
use ipnet::IpNet;
use rand::RngCore;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use crate::common::canonicalize_ip;
use crate::common::cidr::net_contains;
use crate::server::web::AppState;
use crate::server::web::error::WebError;

const MAX_SESSIONS: usize = 64;
const MAX_LOGIN_RATE_ENTRIES: usize = 4096;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const SESSION_IDLE_TTL: Duration = Duration::from_secs(12 * 3600);
const SESSION_MAX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const SESSION_COOKIE_NAME: &str = "portlink_session";

#[derive(Debug, Clone)]
pub struct AdminSession {
    pub id: String,
    pub username: String,
    pub csrf_token: String,
    pub created_at: Instant,
    pub last_seen: Instant,
}

pub struct SessionStore {
    sessions: DashMap<String, AdminSession>,
    started_at: Instant,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self {
            sessions: DashMap::new(),
            started_at: Instant::now(),
        }
    }
}

impl SessionStore {
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn active_count(&self) -> usize {
        self.prune_expired();
        self.sessions.len()
    }

    pub fn create(&self, username: &str) -> AdminSession {
        self.prune_expired();
        if self.sessions.len() >= MAX_SESSIONS
            && let Some(oldest_id) = self
                .sessions
                .iter()
                .min_by_key(|e| e.value().last_seen)
                .map(|e| e.key().clone())
        {
            self.sessions.remove(&oldest_id);
        }
        let mut sid_bytes = [0u8; 32];
        let mut csrf_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        rand::thread_rng().fill_bytes(&mut csrf_bytes);

        let now = Instant::now();
        let session = AdminSession {
            id: hex::encode(sid_bytes),
            username: username.to_owned(),
            csrf_token: hex::encode(csrf_bytes),
            created_at: now,
            last_seen: now,
        };
        self.sessions.insert(session.id.clone(), session.clone());
        session
    }

    pub fn get_and_touch(&self, session_id: &str) -> Option<AdminSession> {
        let now = Instant::now();
        let mut entry = self.sessions.get_mut(session_id)?;
        if now.duration_since(entry.last_seen) > SESSION_IDLE_TTL
            || now.duration_since(entry.created_at) > SESSION_MAX_TTL
        {
            drop(entry);
            self.sessions.remove(session_id);
            return None;
        }
        entry.last_seen = now;
        Some(entry.clone())
    }

    /// Check an existing stream's session without extending its idle lifetime.
    pub fn is_active(&self, session_id: &str) -> bool {
        let now = Instant::now();
        self.sessions.get(session_id).is_some_and(|entry| {
            now.duration_since(entry.last_seen) <= SESSION_IDLE_TTL
                && now.duration_since(entry.created_at) <= SESSION_MAX_TTL
        })
    }

    pub fn remove(&self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    pub fn invalidate_all(&self) {
        self.sessions.clear();
    }

    fn prune_expired(&self) {
        let now = Instant::now();
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|e| {
                now.duration_since(e.value().last_seen) > SESSION_IDLE_TTL
                    || now.duration_since(e.value().created_at) > SESSION_MAX_TTL
            })
            .map(|e| e.key().clone())
            .collect();
        for id in expired {
            self.sessions.remove(&id);
        }
    }
}

/// Axum extractor for authenticated read-only API requests (validates session cookie).
pub struct AuthSession(pub AdminSession);

impl FromRequestParts<Arc<AppState>> for AuthSession {
    type Rejection = WebError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let sid = extract_cookie(&parts.headers, SESSION_COOKIE_NAME)
            .ok_or_else(|| WebError::unauthorized("authentication required"))?;
        let session = state
            .sessions
            .get_and_touch(&sid)
            .ok_or_else(|| WebError::unauthorized("session expired"))?;
        Ok(Self(session))
    }
}

/// Axum extractor for authenticated mutating API requests (validates session + CSRF token).
pub struct CsrfSession(pub AdminSession);

impl FromRequestParts<Arc<AppState>> for CsrfSession {
    type Rejection = WebError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let AuthSession(session) = AuthSession::from_request_parts(parts, state).await?;
        if !check_csrf(&parts.headers, &session) {
            return Err(WebError::forbidden("invalid or missing CSRF token"));
        }
        Ok(Self(session))
    }
}

/// Axum extractor for authenticated server-rendered HTML pages (redirects to `/login`).
pub struct PageSession(pub AdminSession);

impl FromRequestParts<Arc<AppState>> for PageSession {
    type Rejection = Redirect;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        authenticate_page(state, &parts.headers).map(Self)
    }
}

#[derive(Debug, Clone, Copy)]
struct LoginBucket {
    failures: u32,
    window_started: Instant,
    blocked_until: Instant,
}

#[derive(Default)]
pub struct LoginRateLimiter {
    attempts: DashMap<IpAddr, LoginBucket>,
}

impl LoginRateLimiter {
    pub fn check_allowed(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        self.attempts.get(&ip).is_none_or(|entry| {
            let bucket = *entry.value();
            now.duration_since(bucket.window_started) >= LOGIN_FAILURE_WINDOW
                || now >= bucket.blocked_until
        })
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        if !self.attempts.contains_key(&ip)
            && self.attempts.len() >= MAX_LOGIN_RATE_ENTRIES
            && let Some(oldest) = self
                .attempts
                .iter()
                .min_by_key(|entry| entry.value().window_started)
                .map(|entry| *entry.key())
        {
            self.attempts.remove(&oldest);
        }
        let mut entry = self.attempts.entry(ip).or_insert(LoginBucket {
            failures: 0,
            window_started: now,
            blocked_until: now,
        });
        if now.duration_since(entry.window_started) >= LOGIN_FAILURE_WINDOW {
            entry.failures = 0;
            entry.window_started = now;
            entry.blocked_until = now;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= 5 {
            let shift = (entry.failures - 5).min(7);
            let secs = (2u64 << shift).min(300);
            entry.blocked_until = now + Duration::from_secs(secs);
        }
    }

    pub fn clear(&self, ip: IpAddr) {
        self.attempts.remove(&ip);
    }
}

pub async fn hash_password(password: String) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || {
        let mut salt_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_bytes);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| anyhow::anyhow!("salt encode error: {e}"))?;
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow::anyhow!("argon2 hash error: {e}"))?
            .to_string();
        Ok(hash)
    })
    .await?
}

pub async fn verify_password(password: String, phc_hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        let Ok(parsed) = PasswordHash::new(&phc_hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

pub fn generate_random_password() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 15];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_hdr = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

pub fn check_csrf(headers: &HeaderMap, session: &AdminSession) -> bool {
    let Some(hdr_tok) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let a = hdr_tok.as_bytes();
    let b = session.csrf_token.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Resolve the real client IP for rate limiting when running behind a trusted
/// HTTPS reverse proxy (e.g. Caddy or Nginx). Forwarded headers are strictly
/// ignored unless `behind_tls_proxy` is enabled AND `peer_ip` matches a trusted
/// proxy CIDR (defaulting to loopback if `trusted_proxies` is empty).
pub fn extract_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    behind_tls_proxy: bool,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer = canonicalize_ip(peer_ip);
    if !behind_tls_proxy || !is_trusted_proxy(peer, trusted_proxies) {
        return peer;
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        for raw_hop in xff.rsplit(',') {
            if let Ok(parsed) = raw_hop.trim().parse::<IpAddr>() {
                let candidate = canonicalize_ip(parsed);
                if !is_trusted_proxy(candidate, trusted_proxies) {
                    return candidate;
                }
            }
        }
    }

    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Ok(parsed) = real_ip.trim().parse::<IpAddr>()
    {
        return canonicalize_ip(parsed);
    }

    peer
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    if trusted_proxies.is_empty() {
        return ip.is_loopback();
    }
    trusted_proxies.iter().any(|net| net_contains(net, ip))
}

pub fn authenticate_page(st: &AppState, headers: &HeaderMap) -> Result<AdminSession, Redirect> {
    let sid = extract_cookie(headers, SESSION_COOKIE_NAME).ok_or_else(|| Redirect::to("/login"))?;
    st.sessions
        .get_and_touch(&sid)
        .ok_or_else(|| Redirect::to("/login"))
}

pub fn authenticate_api(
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

pub fn build_session_cookie(value: &str, max_age_secs: u64, behind_tls_proxy: bool) -> String {
    let secure_attr = if behind_tls_proxy { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure_attr}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::Ipv4Addr;

    #[test]
    fn sse_session_checks_do_not_touch_and_reject_expired_sessions() {
        let store = SessionStore::default();
        let session = store.create("admin");
        {
            let mut entry = store.sessions.get_mut(&session.id).unwrap();
            entry.last_seen -= Duration::from_secs(60);
        }
        let last_seen = store.sessions.get(&session.id).unwrap().last_seen;
        assert!(store.is_active(&session.id));
        assert_eq!(
            store.sessions.get(&session.id).unwrap().last_seen,
            last_seen
        );

        store.sessions.get_mut(&session.id).unwrap().last_seen =
            Instant::now() - SESSION_IDLE_TTL - Duration::from_secs(1);
        assert!(!store.is_active(&session.id));

        let session = store.create("admin");
        store.sessions.get_mut(&session.id).unwrap().created_at =
            Instant::now() - SESSION_MAX_TTL - Duration::from_secs(1);
        assert!(!store.is_active(&session.id));

        let session = store.create("admin");
        store.invalidate_all();
        assert!(!store.is_active(&session.id));
    }

    #[test]
    fn cookie_extraction_and_csrf_verification() {
        let store = SessionStore::default();
        let session = store.create("admin");
        assert_eq!(store.active_count(), 1);

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("foo=bar; {SESSION_COOKIE_NAME}={}", session.id))
                .unwrap(),
        );
        assert_eq!(
            extract_cookie(&headers, SESSION_COOKIE_NAME).as_deref(),
            Some(session.id.as_str())
        );

        assert!(!check_csrf(&headers, &session));
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        assert!(check_csrf(&headers, &session));

        headers.insert("x-csrf-token", HeaderValue::from_static("wrong"));
        assert!(!check_csrf(&headers, &session));
    }

    #[test]
    fn login_rate_limiter_blocks_after_threshold_and_clears() {
        let limiter = LoginRateLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..4 {
            assert!(limiter.check_allowed(ip));
            limiter.record_failure(ip);
        }
        assert!(limiter.check_allowed(ip));
        limiter.record_failure(ip);
        assert!(!limiter.check_allowed(ip));
        limiter.clear(ip);
        assert!(limiter.check_allowed(ip));
    }

    #[test]
    fn session_cookie_sets_secure_only_behind_tls_proxy() {
        let plain = build_session_cookie("abc", 60, false);
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Strict"));
        assert!(!plain.contains("; Secure"));

        let tls = build_session_cookie("abc", 60, true);
        assert!(tls.contains("; Secure"));
    }

    #[test]
    fn extract_client_ip_respects_trusted_proxies_and_blocks_spoofing() {
        let trusted = vec!["127.0.0.0/8".parse().unwrap()];
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let untrusted_peer: IpAddr = "198.51.100.22".parse().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.55, 127.0.0.1"),
        );

        assert_eq!(
            extract_client_ip(loopback, &headers, false, &trusted),
            loopback
        );
        assert_eq!(
            extract_client_ip(untrusted_peer, &headers, true, &trusted),
            untrusted_peer
        );
        assert_eq!(
            extract_client_ip(loopback, &headers, true, &trusted),
            "203.0.113.55".parse::<IpAddr>().unwrap()
        );
    }
}
