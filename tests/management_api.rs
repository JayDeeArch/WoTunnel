#![cfg(all(feature = "server", feature = "client"))]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use portlink::client::session::run_client;
use portlink::config::{AclConfig, ClientConfig, ClientCoreConfig, SecretString, ServerConfig};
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
    cookie: Option<&str>,
    csrf: Option<&str>,
    json_body: Option<&str>,
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body_bytes = json_body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if let Some(tok) = csrf {
        req.push_str(&format!("X-CSRF-Token: {tok}\r\n"));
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
async fn web_auth_live_rule_lifecycle_and_token_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.bind = "127.0.0.1:0".parse().unwrap();
    cfg.server.data_dir = tmp.path().to_path_buf();

    let server_sd = CancellationToken::new();
    let server = RunningServer::start(cfg, server_sd.clone()).await.unwrap();
    let admin_pw = server.generated_admin_password.clone().unwrap();

    // 1. Health & unauthenticated checks
    let hz = http_req(server.web_addr, "GET", "/healthz", None, None, None).await;
    assert_eq!(hz.status, 200);
    let rz = http_req(server.web_addr, "GET", "/readyz", None, None, None).await;
    assert_eq!(rz.status, 200);
    let unauth = http_req(server.web_addr, "GET", "/api/v1/clients", None, None, None).await;
    assert_eq!(unauth.status, 401);

    // 2. Login
    let login_body = serde_json::json!({ "username": "admin", "password": admin_pw }).to_string();
    let login = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/login",
        None,
        None,
        Some(&login_body),
    )
    .await;
    assert_eq!(login.status, 200);
    let set_cookie = login.headers.get("set-cookie").unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let login_json: serde_json::Value = serde_json::from_str(&login.body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();

    // 3. CSRF required on mutations
    let no_csrf = http_req(
        server.web_addr,
        "POST",
        "/api/v1/clients",
        Some(&cookie),
        None,
        Some(r#"{"name":"home"}"#),
    )
    .await;
    assert_eq!(no_csrf.status, 403);

    // 4. Create client via API
    let created_c = http_req(
        server.web_addr,
        "POST",
        "/api/v1/clients",
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"name":"home"}"#),
    )
    .await;
    assert_eq!(created_c.status, 201);
    let c_json: serde_json::Value = serde_json::from_str(&created_c.body).unwrap();
    let client_id = c_json["id"].as_str().unwrap().to_owned();
    let client_token = c_json["token"].as_str().unwrap().to_owned();

    // 5. Connect client live
    let client_cfg = ClientConfig {
        client: ClientCoreConfig {
            server: server.control_addr.to_string(),
            token: SecretString::new(&client_token),
            server_fingerprint: Some(server.spki_fingerprint.clone()),
            worker_threads: 2,
            dial_timeout_secs: 5,
            exit_on_revoke: true,
            ..Default::default()
        },
        acl: AclConfig::default(),
    };
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));

    for _ in 0..80 {
        if server.registry.get_session(&client_id).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(server.registry.get_session(&client_id).is_some());

    // 6. Start a local target echo server & add a forward rule LIVE via API
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _target_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = target.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"live-ok").await;
                let _ = s.shutdown().await;
            });
        }
    });

    let free_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let fwd_body = serde_json::json!({
        "client_id": client_id,
        "name": "live-echo",
        "proto": "tcp",
        "bind_addr": "127.0.0.1",
        "public_port": free_port,
        "target_host": "127.0.0.1",
        "target_port": target_port,
        "proxy_protocol": "off",
        "allow_cidrs": [],
        "enabled": true
    })
    .to_string();

    let created_f = http_req(
        server.web_addr,
        "POST",
        "/api/v1/forwards",
        Some(&cookie),
        Some(&csrf),
        Some(&fwd_body),
    )
    .await;
    assert_eq!(created_f.status, 201);
    let f_json: serde_json::Value = serde_json::from_str(&created_f.body).unwrap();
    let fwd_id = f_json["id"].as_str().unwrap().to_owned();

    // Give client a brief moment to receive RuleAdded
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut visitor = TcpStream::connect(("127.0.0.1", free_port)).await.unwrap();
    let mut out = String::new();
    visitor.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "live-ok");

    // 7. Conflicting Both rule on same port rejected with 409
    let conflict_body = serde_json::json!({
        "client_id": client_id,
        "name": "conflict",
        "proto": "both",
        "bind_addr": "127.0.0.1",
        "public_port": free_port,
        "target_host": "127.0.0.1",
        "target_port": target_port
    })
    .to_string();
    let conflict = http_req(
        server.web_addr,
        "POST",
        "/api/v1/forwards",
        Some(&cookie),
        Some(&csrf),
        Some(&conflict_body),
    )
    .await;
    assert_eq!(conflict.status, 409);

    // 8. Prometheus /metrics, static assets, strict CSP, and HTML pages render cleanly
    let met = http_req(server.web_addr, "GET", "/metrics", None, None, None).await;
    assert_eq!(met.status, 200);
    assert!(met.body.contains("portlink_client_online"));
    assert!(met.body.contains("portlink_bytes_total"));

    let css = http_req(server.web_addr, "GET", "/assets/app.css", None, None, None).await;
    assert_eq!(css.status, 200);
    assert!(css.headers["content-type"].starts_with("text/css"));
    assert!(css.body.contains("--accent"));

    let js = http_req(server.web_addr, "GET", "/assets/app.js", None, None, None).await;
    assert_eq!(js.status, 200);
    assert!(js.headers["content-type"].starts_with("application/javascript"));

    let dash = http_req(server.web_addr, "GET", "/", Some(&cookie), None, None).await;
    assert_eq!(dash.status, 200);
    assert!(dash.body.contains("PortLink"));
    let csp = dash.headers.get("content-security-policy").unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));

    for page in ["/clients", "/forwards", "/audit", "/settings"] {
        let resp = http_req(server.web_addr, "GET", page, Some(&cookie), None, None).await;
        assert_eq!(resp.status, 200, "page {page} failed");
        assert!(resp.body.contains("/assets/app.css"));
        assert!(resp.body.contains("/assets/app.js"));
    }

    // 8b. Update forward rule metadata via PATCH and port settings via PATCH
    let update_fwd_body = serde_json::json!({
        "client_id": client_id,
        "name": "live-echo-renamed",
        "proto": "tcp",
        "bind_addr": "127.0.0.1",
        "public_port": free_port,
        "target_host": "127.0.0.1",
        "target_port": target_port,
        "proxy_protocol": "off",
        "allow_cidrs": ["127.0.0.1/32"],
        "enabled": true
    })
    .to_string();
    let updated_f = http_req(
        server.web_addr,
        "PATCH",
        &format!("/api/v1/forwards/{fwd_id}"),
        Some(&cookie),
        Some(&csrf),
        Some(&update_fwd_body),
    )
    .await;
    assert_eq!(updated_f.status, 200);

    let update_settings = http_req(
        server.web_addr,
        "PATCH",
        "/api/v1/settings",
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"allow":["1024-65535","443"],"deny":["7000","7001"]}"#),
    )
    .await;
    assert_eq!(update_settings.status, 200);

    // 9. Toggle disable unbinds port immediately
    let tog = http_req(
        server.web_addr,
        "POST",
        &format!("/api/v1/forwards/{fwd_id}/toggle"),
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"enabled":false}"#),
    )
    .await;
    assert_eq!(tog.status, 200);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(("127.0.0.1", free_port)).await.is_err());

    // 10. Rotate token kicks connected client
    let rot = http_req(
        server.web_addr,
        "POST",
        &format!("/api/v1/clients/{client_id}/rotate-token"),
        Some(&cookie),
        Some(&csrf),
        Some("{}"),
    )
    .await;
    assert_eq!(rot.status, 200);
    for _ in 0..80 {
        if server.registry.get_session(&client_id).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(server.registry.get_session(&client_id).is_none());

    // 11. Audit log contains actions
    let audit = http_req(
        server.web_addr,
        "GET",
        "/api/v1/audit",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(audit.status, 200);
    assert!(audit.body.contains("client.create"));
    assert!(audit.body.contains("forward.create"));
    assert!(audit.body.contains("client.rotate_token"));

    let page = http_req(
        server.web_addr,
        "GET",
        "/api/v1/audit/page?search=client&limit=1",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(page.status, 200);
    let parsed: serde_json::Value = serde_json::from_str(&page.body).unwrap();
    assert_eq!(parsed["entries"].as_array().unwrap().len(), 1);
    assert!(parsed["next_before"].is_number());
    let export = http_req(
        server.web_addr,
        "GET",
        "/api/v1/audit/export?search=client",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(export.status, 200);
    assert!(export.headers["content-disposition"].contains("attachment"));
    let unauth_export = http_req(
        server.web_addr,
        "GET",
        "/api/v1/audit/export",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(unauth_export.status, 401);
    let prune = http_req(
        server.web_addr,
        "POST",
        "/api/v1/audit/prune",
        Some(&cookie),
        None,
        Some(r#"{"keep_days":90,"confirm":true}"#),
    )
    .await;
    assert_eq!(prune.status, 403);
    let prune = http_req(
        server.web_addr,
        "POST",
        "/api/v1/audit/prune",
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"keep_days":90,"confirm":false}"#),
    )
    .await;
    assert_eq!(prune.status, 400);

    client_sd.cancel();
    let _ = client_task.await;
    server.shutdown_and_wait(Duration::from_secs(2)).await;
}
