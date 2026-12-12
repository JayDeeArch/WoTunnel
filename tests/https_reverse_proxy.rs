#![cfg(all(feature = "server", feature = "client"))]

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use portlink::client::session::run_client;
use portlink::config::{AclConfig, ClientConfig, ClientCoreConfig, SecretString, ServerConfig};
use portlink::server::RunningServer;
use portlink::transport::tls_yamux::{
    build_client_tls_config, format_spki_fingerprint, spki_sha256,
};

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
    let (status, headers) = read_status_and_headers(&mut reader).await;
    let mut body = String::new();
    reader.read_to_string(&mut body).await.unwrap();
    HttpResp {
        status,
        headers,
        body,
    }
}

async fn read_status_and_headers<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> (u16, HashMap<String, String>) {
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
    (status, headers)
}

async fn https_get(addr: SocketAddr, host: &str, path: &str, fp: &str) -> HttpResp {
    let tls_cfg = build_client_tls_config(Some(fp)).unwrap();
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();

    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut reader = BufReader::new(tls);
    let (status, headers) = read_status_and_headers(&mut reader).await;
    let mut body = String::new();
    reader.read_to_string(&mut body).await.unwrap();
    HttpResp {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn https_reverse_proxy_and_behind_tls_proxy_hardening() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.behind_tls_proxy = true;
    cfg.https_proxy.enabled = true;
    cfg.https_proxy.https_bind = "127.0.0.1:0".parse().unwrap();
    cfg.https_proxy.http_bind = Some("127.0.0.1:0".parse().unwrap());
    cfg.server.data_dir = tmp.path().to_path_buf();

    let server_sd = CancellationToken::new();
    let server = RunningServer::start(cfg, server_sd.clone()).await.unwrap();
    let admin_pw = server.generated_admin_password.clone().unwrap();
    let https_addr = server.https_proxy_addr.unwrap();
    let http_redirect_addr = server.http_redirect_addr.unwrap();

    // Compute SPKI fingerprint of the auto-generated HTTPS proxy certificate
    let https_cert = CertificateDer::pem_file_iter(tmp.path().join("https_cert.pem"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let https_fp = format_spki_fingerprint(&spki_sha256(https_cert.as_ref()).unwrap());

    // 1. Verify HSTS header when behind_tls_proxy = true
    let login_page = http_req(server.web_addr, "GET", "/login", &[], None).await;
    assert_eq!(login_page.status, 200);
    assert!(
        login_page
            .headers
            .get("strict-transport-security")
            .is_some_and(|v| v.contains("max-age="))
    );

    // 2. Verify trusted X-Forwarded-For per-IP login rate limiting
    let bad_login = r#"{"username":"admin","password":"wrong-password"}"#;
    for _ in 0..5 {
        let r = http_req(
            server.web_addr,
            "POST",
            "/api/v1/auth/login",
            &[("X-Forwarded-For", "203.0.113.99")],
            Some(bad_login),
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let blocked = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/login",
        &[("X-Forwarded-For", "203.0.113.99")],
        Some(bad_login),
    )
    .await;
    assert_eq!(blocked.status, 429);

    // Different client IP behind the same loopback proxy must still be able to log in
    let good_login = serde_json::json!({ "username": "admin", "password": admin_pw }).to_string();
    let login = http_req(
        server.web_addr,
        "POST",
        "/api/v1/auth/login",
        &[("X-Forwarded-For", "198.51.100.77")],
        Some(&good_login),
    )
    .await;
    assert_eq!(login.status, 200);
    let set_cookie = login.headers.get("set-cookie").unwrap();
    assert!(set_cookie.contains("; Secure"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let csrf = serde_json::from_str::<serde_json::Value>(&login.body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Verify X-Accel-Buffering: no on /api/v1/events SSE endpoint
    {
        let mut sse_stream = TcpStream::connect(server.web_addr).await.unwrap();
        let req = format!(
            "GET /api/v1/events HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\n\r\n",
            server.web_addr
        );
        sse_stream.write_all(req.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(sse_stream);
        let (status, hdrs) = read_status_and_headers(&mut reader).await;
        assert_eq!(status, 200);
        assert_eq!(
            hdrs.get("x-accel-buffering").map(String::as_str),
            Some("no")
        );
    }

    // 4. Create and connect client
    let created_c = http_req(
        server.web_addr,
        "POST",
        "/api/v1/clients",
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf)],
        Some(r#"{"name":"web-node"}"#),
    )
    .await;
    assert_eq!(created_c.status, 201);
    let c_json: serde_json::Value = serde_json::from_str(&created_c.body).unwrap();
    let client_id = c_json["id"].as_str().unwrap().to_owned();
    let client_token = c_json["token"].as_str().unwrap().to_owned();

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

    // 5. Start local HTTP/1.1 backend that echoes back the raw HTTP request head
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _target_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = target.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = String::from_utf8_lossy(&buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });

    // 6. Add exact and wildcard HTTPS routes live via REST API
    let exact_req = serde_json::json!({
        "client_id": client_id,
        "name": "api-site",
        "hostname": "api.example.test",
        "target_host": "127.0.0.1",
        "target_port": target_port,
        "allow_cidrs": [],
        "preserve_host": true,
        "enabled": true
    })
    .to_string();
    let created_exact = http_req(
        server.web_addr,
        "POST",
        "/api/v1/https-routes",
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf)],
        Some(&exact_req),
    )
    .await;
    assert_eq!(created_exact.status, 201);
    let exact_id = serde_json::from_str::<serde_json::Value>(&created_exact.body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let wc_req = serde_json::json!({
        "client_id": client_id,
        "name": "wildcard-site",
        "hostname": "*.example.test",
        "target_host": "127.0.0.1",
        "target_port": target_port,
        "allow_cidrs": [],
        "preserve_host": false,
        "enabled": true
    })
    .to_string();
    let created_wc = http_req(
        server.web_addr,
        "POST",
        "/api/v1/https-routes",
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf)],
        Some(&wc_req),
    )
    .await;
    assert_eq!(created_wc.status, 201);

    // Give client a moment to receive RuleAdded
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 7. Verify /https UI page renders cleanly
    let https_page = http_req(
        server.web_addr,
        "GET",
        "/https",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(https_page.status, 200);
    assert!(https_page.body.contains("api.example.test"));

    // 8. Exact hostname HTTPS reverse proxy request
    let resp = https_get(https_addr, "api.example.test", "/ping?ok=1", &https_fp).await;
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("GET /ping?ok=1 HTTP/1.1"));
    assert!(resp.body.contains("Host: api.example.test"));
    assert!(resp.body.contains("X-Forwarded-Proto: https"));
    assert!(resp.body.contains("X-Forwarded-For: 127.0.0.1"));
    assert!(resp.body.contains("X-Real-IP: 127.0.0.1"));
    assert!(resp.body.contains("X-Forwarded-Host: api.example.test"));

    // 9. Wildcard route with preserve_host = false rewrites Host to target
    let wc_resp = https_get(https_addr, "blog.example.test", "/posts", &https_fp).await;
    assert_eq!(wc_resp.status, 200);
    assert!(
        wc_resp
            .body
            .contains(&format!("Host: 127.0.0.1:{target_port}"))
    );
    assert!(wc_resp.body.contains("X-Forwarded-Host: blog.example.test"));

    // 10. Unknown host returns 404
    let miss = https_get(https_addr, "unknown.invalid", "/", &https_fp).await;
    assert_eq!(miss.status, 404);

    // 11. HTTP -> HTTPS 308 redirect listener
    let mut redir_stream = TcpStream::connect(http_redirect_addr).await.unwrap();
    redir_stream
        .write_all(
            b"GET /hello?a=1 HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut redir_reader = BufReader::new(redir_stream);
    let (redir_status, redir_hdrs) = read_status_and_headers(&mut redir_reader).await;
    assert_eq!(redir_status, 308);
    assert_eq!(
        redir_hdrs.get("location").map(String::as_str),
        Some(format!("https://api.example.test:{}/hello?a=1", https_addr.port()).as_str())
    );

    // 12. CIDR restriction returns 403 Forbidden
    let patch_req = serde_json::json!({
        "client_id": client_id,
        "name": "api-site",
        "hostname": "api.example.test",
        "target_host": "127.0.0.1",
        "target_port": target_port,
        "allow_cidrs": ["203.0.113.8/32"],
        "preserve_host": true,
        "enabled": true
    })
    .to_string();
    let patched = http_req(
        server.web_addr,
        "PATCH",
        &format!("/api/v1/https-routes/{exact_id}"),
        &[("Cookie", &cookie), ("X-CSRF-Token", &csrf)],
        Some(&patch_req),
    )
    .await;
    assert_eq!(patched.status, 200);
    let denied = https_get(https_addr, "api.example.test", "/secret", &https_fp).await;
    assert_eq!(denied.status, 403);

    // 13. Prometheus metrics & audit log include HTTPS routes
    let metrics = http_req(server.web_addr, "GET", "/metrics", &[], None).await;
    assert_eq!(metrics.status, 200);
    assert!(metrics.body.contains("portlink_https_route_bytes_total"));

    let audit = http_req(
        server.web_addr,
        "GET",
        "/api/v1/audit",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(audit.status, 200);
    assert!(audit.body.contains("https_route.create"));

    client_sd.cancel();
    let _ = client_task.await;
    server.shutdown_and_wait(Duration::from_secs(2)).await;
}
