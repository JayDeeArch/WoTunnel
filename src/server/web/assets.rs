use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const APP_CSS: &str = include_str!("../../../static/app.css");
const APP_JS: &str = include_str!("../../../static/app.js");

const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#22d3ee"/><stop offset="100%" stop-color="#818cf8"/></linearGradient></defs><rect width="32" height="32" rx="8" fill="#060b16"/><rect x="1" y="1" width="30" height="30" rx="7" fill="none" stroke="url(#g)" stroke-width="1.6"/><path d="M8 16h16M18 10l6 6-6 6M14 22l-6-6 6-6" stroke="url(#g)" stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

static CSS_ETAG: OnceLock<String> = OnceLock::new();
static JS_ETAG: OnceLock<String> = OnceLock::new();
static ICON_ETAG: OnceLock<String> = OnceLock::new();

fn compute_etag(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    format!("\"{}\"", hex::encode(&digest[..12]))
}

fn etag_matches(inm: &str, etag: &str) -> bool {
    inm.split(',').any(|raw| {
        let tag = raw.trim();
        tag == "*" || tag.trim_start_matches("W/") == etag
    })
}

fn serve_embedded(
    headers: &HeaderMap,
    content_type: &'static str,
    body: &'static str,
    etag: &str,
) -> Response {
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && etag_matches(inm, etag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(val) = HeaderValue::from_str(etag) {
            resp.headers_mut().insert(header::ETAG, val);
        }
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300, must-revalidate"),
        );
        return resp;
    }

    let mut resp = (
        [(header::CONTENT_TYPE, HeaderValue::from_static(content_type))],
        body,
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(etag) {
        resp.headers_mut().insert(header::ETAG, val);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, must-revalidate"),
    );
    resp
}

pub async fn app_css(headers: HeaderMap) -> Response {
    let etag = CSS_ETAG.get_or_init(|| compute_etag(APP_CSS));
    serve_embedded(&headers, "text/css; charset=utf-8", APP_CSS, etag)
}

pub async fn app_js(headers: HeaderMap) -> Response {
    let etag = JS_ETAG.get_or_init(|| compute_etag(APP_JS));
    serve_embedded(
        &headers,
        "application/javascript; charset=utf-8",
        APP_JS,
        etag,
    )
}

pub async fn favicon_svg(headers: HeaderMap) -> Response {
    let etag = ICON_ETAG.get_or_init(|| compute_etag(FAVICON_SVG));
    serve_embedded(&headers, "image/svg+xml; charset=utf-8", FAVICON_SVG, etag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_returns_not_modified_when_matching() {
        let etag = compute_etag("body {}");
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_NONE_MATCH, HeaderValue::from_str(&etag).unwrap());
        let resp = serve_embedded(&headers, "text/css; charset=utf-8", "body {}", &etag);
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
        assert!(resp.headers().contains_key(header::CACHE_CONTROL));
    }
}
