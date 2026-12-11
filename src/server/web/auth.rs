use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::http::HeaderMap;
use dashmap::DashMap;
use rand::RngCore;
use std::net::IpAddr;
use std::time::{Duration, Instant};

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

#[derive(Default)]
pub struct SessionStore {
    sessions: DashMap<String, AdminSession>,
}

impl SessionStore {
    pub fn create(&self, username: &str) -> AdminSession {
        self.prune_expired();
        if self.sessions.len() >= MAX_SESSIONS {
            // Evict oldest session by last_seen
            if let Some(oldest_id) = self
                .sessions
                .iter()
                .min_by_key(|e| e.value().last_seen)
                .map(|e| e.key().clone())
            {
                self.sessions.remove(&oldest_id);
            }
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
        if !self.attempts.contains_key(&ip) && self.attempts.len() >= MAX_LOGIN_RATE_ENTRIES {
            if let Some(oldest) = self
                .attempts
                .iter()
                .min_by_key(|entry| entry.value().window_started)
                .map(|entry| *entry.key())
            {
                self.attempts.remove(&oldest);
            }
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
    if let Some(hdr_tok) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok())
        && hdr_tok == session.csrf_token
    {
        return true;
    }
    false
}
