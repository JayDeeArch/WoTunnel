use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, Request, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, patch, post};
use std::sync::Arc;

use crate::server::web::{AppState, api, assets, metrics, pages};

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(metrics::healthz))
        .route("/readyz", get(metrics::readyz))
        .route("/metrics", get(metrics::metrics))
        .route("/assets/app.css", get(assets::app_css))
        .route("/assets/app.js", get(assets::app_js))
        .route("/login", get(pages::page_login))
        .route("/", get(pages::page_dashboard))
        .route("/clients", get(pages::page_clients))
        .route("/forwards", get(pages::page_forwards))
        .route("/https", get(pages::page_https))
        .route("/audit", get(pages::page_audit))
        .route("/settings", get(pages::page_settings))
        .route("/api/v1/auth/login", post(api::api_login))
        .route("/api/v1/auth/logout", post(api::api_logout))
        .route("/api/v1/auth/password", post(api::api_change_password))
        .route("/api/v1/dashboard", get(api::api_dashboard))
        .route(
            "/api/v1/clients",
            get(api::api_list_clients).post(api::api_create_client),
        )
        .route(
            "/api/v1/clients/{id}",
            patch(api::api_update_client).delete(api::api_delete_client),
        )
        .route(
            "/api/v1/clients/{id}/rotate-token",
            post(api::api_rotate_token),
        )
        .route(
            "/api/v1/forwards",
            get(api::api_list_forwards).post(api::api_create_forward),
        )
        .route(
            "/api/v1/forwards/{id}",
            patch(api::api_update_forward).delete(api::api_delete_forward),
        )
        .route(
            "/api/v1/forwards/{id}/toggle",
            post(api::api_toggle_forward),
        )
        .route(
            "/api/v1/https-routes",
            get(api::api_list_https_routes).post(api::api_create_https_route),
        )
        .route(
            "/api/v1/https-routes/{id}",
            patch(api::api_update_https_route).delete(api::api_delete_https_route),
        )
        .route(
            "/api/v1/https-routes/{id}/toggle",
            post(api::api_toggle_https_route),
        )
        .route("/api/v1/audit", get(api::api_audit))
        .route(
            "/api/v1/settings",
            get(api::api_get_settings).patch(api::api_update_settings),
        )
        .route("/api/v1/events", get(api::api_events))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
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
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if st.config.web.behind_tls_proxy {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}
