pub mod api;
pub mod assets;
pub mod auth;
pub mod error;
pub mod metrics;
pub mod pages;
pub mod routes;
pub mod views;

use axum::Router;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio_util::sync::CancellationToken;

use crate::config::ServerConfig;
use crate::server::control::SessionRegistry;
use crate::server::forward::ForwardManager;
use crate::server::https_proxy::HttpsProxyManager;
use crate::server::stats::ServerStats;
use crate::server::store::Store;
use crate::server::web::auth::{LoginRateLimiter, SessionStore};

pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: Arc<Store>,
    pub registry: Arc<SessionRegistry>,
    pub forward_manager: Arc<ForwardManager>,
    pub https_proxy: Arc<HttpsProxyManager>,
    pub stats: Arc<ServerStats>,
    pub sessions: Arc<SessionStore>,
    pub login_limiter: Arc<LoginRateLimiter>,
    pub spki_fingerprint: String,
    pub control_addr: SocketAddr,
    pub https_proxy_addr: Option<SocketAddr>,
    pub http_redirect_addr: Option<SocketAddr>,
    pub shutdown: CancellationToken,
    pub ready: Arc<AtomicBool>,
}

pub fn build_app(state: Arc<AppState>) -> Router {
    routes::build_router(state)
}
