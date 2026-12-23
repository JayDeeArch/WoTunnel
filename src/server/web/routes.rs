use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Extension, Router};
use std::sync::Arc;

use crate::server::web::error::WebError;
use crate::server::web::{AppState, api, assets, metrics, pages};

pub fn build_router(state: Arc<AppState>) -> Router {
    let snapshots = api::spawn_dashboard_snapshots(state.clone());
    Router::new()
        .merge(ops_router())
        .merge(assets_router())
        .merge(pages_router())
        .nest("/api/v1", api_router().layer(Extension(snapshots)))
        .fallback(fallback_handler)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

fn ops_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/healthz", get(metrics::healthz))
        .route("/readyz", get(metrics::readyz))
        .route("/metrics", get(metrics::metrics))
}

fn assets_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/assets/app.css", get(assets::app_css))
        .route("/assets/app.js", get(assets::app_js))
        .route("/assets/favicon.svg", get(assets::favicon_svg))
}

fn pages_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/login", get(pages::page_login))
        .route("/", get(pages::page_dashboard))
        .route("/clients", get(pages::page_clients))
        .route("/clients/{id}", get(pages::page_client_detail))
        .route("/forwards", get(pages::page_forwards))
        .route("/https", get(pages::page_https))
        .route("/audit", get(pages::page_audit))
        .route("/settings", get(pages::page_settings))
}

fn api_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/login", post(api::api_login))
        .route("/auth/logout", post(api::api_logout))
        .route("/auth/me", get(api::api_me))
        .route("/auth/password", post(api::api_change_password))
        .route("/dashboard", get(api::api_dashboard))
        .route("/snapshot", get(api::api_snapshot))
        .route(
            "/clients",
            get(api::api_list_clients).post(api::api_create_client),
        )
        .route(
            "/clients/{id}",
            patch(api::api_update_client).delete(api::api_delete_client),
        )
        .route("/clients/{id}/rotate-token", post(api::api_rotate_token))
        .route(
            "/clients/{id}/propositions",
            get(api::api_client_propositions),
        )
        .route(
            "/clients/{id}/propositions/accept",
            post(api::api_accept_proposition),
        )
        .route(
            "/clients/{id}/propositions/dismiss",
            post(api::api_dismiss_proposition),
        )
        .route(
            "/forwards",
            get(api::api_list_forwards).post(api::api_create_forward),
        )
        .route(
            "/forwards/{id}",
            patch(api::api_update_forward).delete(api::api_delete_forward),
        )
        .route("/forwards/{id}/toggle", post(api::api_toggle_forward))
        .route(
            "/https-routes",
            get(api::api_list_https_routes).post(api::api_create_https_route),
        )
        .route(
            "/https-routes/{id}",
            patch(api::api_update_https_route).delete(api::api_delete_https_route),
        )
        .route(
            "/https-routes/{id}/toggle",
            post(api::api_toggle_https_route),
        )
        .route("/audit", get(api::api_audit))
        .route("/audit/page", get(api::api_audit_page))
        .route("/audit/export", get(api::api_audit_export))
        .route("/audit/prune", post(api::api_audit_prune))
        .route(
            "/settings",
            get(api::api_get_settings).patch(api::api_update_settings),
        )
        .route("/events", get(api::api_events))
        .fallback(api_not_found)
}

async fn api_not_found(uri: Uri) -> WebError {
    WebError::not_found(format!("unknown endpoint: /api/v1{}", uri.path()))
}

async fn fallback_handler(
    State(st): State<Arc<AppState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if uri.path().starts_with("/api/") {
        return WebError::not_found(format!("unknown endpoint: {}", uri.path())).into_response();
    }
    pages::page_not_found(State(st), headers).await
}

async fn security_headers(
    State(st): State<Arc<AppState>>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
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
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if st.config.web.behind_tls_proxy {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}
