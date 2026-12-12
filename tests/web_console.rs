#![cfg(feature = "server")]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use portlink::config::ServerConfig;
use portlink::server::RunningServer;

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    json_body: Option<&str>,
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body_bytes = json_body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));

    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let mut body = String::new();
    reader.read_to_string(&mut body).await.unwrap();
    HttpResp {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn web_assets_etag_fallbacks_snapshot_and_password_change() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.web.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.server.data_dir = tmp.path().to_path_buf();

    let server_sd = CancellationToken::new();
    let server = RunningServer::start(cfg, server_sd.clone()).await.unwrap();
    let admin_pw = server.generated_admin_password.clone().unwrap();

    // 1. Embedded favicon.svg & conditional 304 caching
    let icon = http_req(
        server.web_addr,
        "GET",
        "/assets/favicon.svg",
        &[],
        None,
    )
    .await;
    assert_eq!(icon.status, 200);
    assert!(icon.headers["content-type"].starts_with("image/svg+xml"));
    assert!(icon.body.contains("<svg"));
    let icon_etag = icon.headers["etag"].clone();
    let expected_cc = "public, max-age=300, must-revalidate";
    assert_eq!(icon.headers["cache-control"], expected_cc);

    let icon_304 = http_req(
        server.web_addr,
        "GET",
        "/assets/favicon.svg",
        &[("If-None-Match", &icon_etag)],
        None,
    )
    .await;
    assert_eq!(icon_304.status, 304);
    assert!(icon_304.body.is_empty());
    assert_eq!(icon_304.headers["etag"], icon_etag);
    assert_eq!(icon_304.headers["cache-control"], expected_cc);

    let weak_inm = format!("W/{icon_etag}");
    let icon_weak_304 = http_req(
        server.web_addr,
        "GET",
        "/assets/favicon.svg",
        &[("If-None-Match", &weak_inm)],
        None,
    )
    .await;
    assert_eq!(icon_weak_304.status, 304);

    // 2. Unauthenticated 401 snapshot & JSON/HTML 404 fallbacks
    let unauth_snap = http_req(
        server.web_addr,
        "GET",
        "/api/v1/snapshot",
        &[],
        None,
    )
    .await;
    assert_eq!(unauth_snap.status, 401);
    let unauth_json: serde_json::Value = serde_json::from_str(&unauth_snap.body).unwrap();
    assert_eq!(unauth_json["code"], "unauthorized");

    let api_v1_404 = http_req(
        server.web_addr,
        "GET",
        "/api/v1/does-not-exist",
        &[],
        None,
    )
    .await;
    assert_eq!(api_v1_404.status, 404);
    let api_v1_json: serde_json::Value = serde_json::from_str(&api_v1_404.body).unwrap();
    assert_eq!(api_v1_json["code"], "not_found");

    let api_404 = http_req(server.web_addr, "GET", "/api/unknown", &[], None).await;
    assert_eq!(api_404.status, 404);
    let api_json: serde_json::Value = serde_json::from_str(&api_404.body).unwrap();
    assert_eq!(api_json["code"], "not_found");

    let page_404_anon = http_req(server.web_addr, "GET", "/no-such-page", &[], None).await;
    assert_eq!(page_404_anon.status, 404);
    assert!(page_404_anon.body.contains("Route Not Mapped"));
    assert!(page_404_anon.body.contains("/login"));

    // 3. Authenticate and verify /api/v1/snapshot and authenticated 404 page
    let login_body = serde_json::json!({ "username": "admin", "password": admin_pw }).to_string();
    let login = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(&login_body),
    )
    .await;
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let login_json: serde_json::Value = serde_json::from_str(&login.body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();

    let snap = http_req(
        server.web_addr,
        "GET",
        "/api/v1/snapshot",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(snap.status, 200);
    let snap_json: serde_json::Value = serde_json::from_str(&snap.body).unwrap();
    assert_eq!(snap_json["server"]["spki_fingerprint"], server.spki_fingerprint);
    assert!(snap_json["dashboard"]["clients_total"].is_u64());
    assert!(snap_json["clients"].is_array());
    assert!(snap_json["forwards"].is_array());
    assert!(snap_json["https_routes"].is_array());

    let page_404_auth = http_req(
        server.web_addr,
        "GET",
        "/no-such-page",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(page_404_auth.status, 404);
    assert!(page_404_auth.body.contains("Return to Mission Control"));

    // 4. Password change rejects >1024 chars, clears cookie, and invalidates sessions
    let too_long_pw = "a".repeat(1025);
    let bad_pw_body = serde_json::json!({
        "current_password": admin_pw,
        "new_password": too_long_pw,
    })
    .to_string();
    let bad_pw = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/password",
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf)],
        Some(&bad_pw_body),
    )
    .await;
    assert_eq!(bad_pw.status, 400);

    let new_pw = "NewStrongPassword!2026";
    let ok_pw_body = serde_json::json!({
        "current_password": admin_pw,
        "new_password": new_pw,
    })
    .to_string();
    let ok_pw = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/password",
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf)],
        Some(&ok_pw_body),
    )
    .await;
    assert_eq!(ok_pw.status, 200);
    assert!(ok_pw.headers["set-cookie"].contains("Max-Age=0"));

    let stale_me = http_req(
        server.web_addr,
        "GET",
        "/api/v1/auth/me",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(stale_me.status, 401);

    let relogin_body = serde_json::json!({ "username": "admin", "password": new_pw }).to_string();
    let relogin = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(&relogin_body),
    )
    .await;
    assert_eq!(relogin.status, 200);

    server.shutdown_and_wait(Duration::from_secs(2)).await;
}
