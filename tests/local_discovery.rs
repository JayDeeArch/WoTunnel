#![cfg(all(feature = "server", feature = "client"))]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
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
async fn client_local_discovery_sends_propositions_to_client_section_and_accepts_live() {
    let tmp = tempfile::tempdir().unwrap();
    let lo = Ipv4Addr::LOCALHOST.to_string();
    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.web.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.server.data_dir = tmp.path().to_path_buf();

    let server_sd = CancellationToken::new();
    let server = RunningServer::start(cfg, server_sd.clone()).await.unwrap();
    let admin_pw = server.generated_admin_password.clone().unwrap();

    // 1. Login as admin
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
    let cookie = login.headers["set-cookie"]
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let login_json: serde_json::Value = serde_json::from_str(&login.body).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_owned();

    // 2. Register a client node
    let created_c = http_req(
        server.web_addr,
        "POST",
        "/api/v1/clients",
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"name":"local-dev-node"}"#),
    )
    .await;
    assert_eq!(created_c.status, 201);
    let c_json: serde_json::Value = serde_json::from_str(&created_c.body).unwrap();
    let client_id = c_json["id"].as_str().unwrap().to_owned();
    let client_token = c_json["token"].as_str().unwrap().to_owned();

    // 3. Start a local TCP service on loopback before connecting the client
    let local_svc = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_port = local_svc.local_addr().unwrap().port();
    let _svc_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = local_svc.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"discovered-local-ok").await;
                let _ = s.shutdown().await;
            });
        }
    });

    // 4. Connect client with automatic local discovery enabled
    let client_cfg = ClientConfig {
        client: ClientCoreConfig {
            server: server.control_addr.to_string(),
            token: SecretString::new(&client_token),
            server_fingerprint: Some(server.spki_fingerprint.clone()),
            worker_threads: 2,
            dial_timeout_secs: 5,
            exit_on_revoke: true,
            discovery_enabled: true,
            discovery_interval_secs: 1,
            discovery_include_udp: true,
            ..Default::default()
        },
        acl: AclConfig::default(),
    };
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));

    // 5. Wait until the webserver receives the client's local service proposition
    let props_url = format!("/api/v1/clients/{client_id}/propositions");
    let mut found_prop: Option<serde_json::Value> = None;
    for _ in 0..80 {
        let resp = http_req(
            server.web_addr,
            "GET",
            &props_url,
            Some(&cookie),
            None,
            None,
        )
        .await;
        assert_eq!(resp.status, 200);
        let json: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        if let Some(arr) = json["propositions"].as_array()
            && let Some(p) = arr.iter().find(|p| {
                p["target_port"].as_u64() == Some(u64::from(local_port))
                    && p["target_host"].as_str() == Some(lo.as_str())
            })
        {
            assert_eq!(json["discovery_supported"], true);
            assert_eq!(json["online"], true);
            found_prop = Some(p.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let prop = found_prop.expect("client should report locally listening TCP service proposition");
    assert_eq!(prop["already_forwarded"], false);

    // 6. Verify dedicated client connection page and /clients page render propositions section
    let detail_page = http_req(
        server.web_addr,
        "GET",
        &format!("/clients/{client_id}"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(detail_page.status, 200);
    assert!(detail_page.body.contains("Port Forwarding Propositions"));
    assert!(detail_page.body.contains(&format!("{lo}:{local_port}")));

    let clients_page = http_req(
        server.web_addr,
        "GET",
        "/clients",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(clients_page.status, 200);
    assert!(clients_page.body.contains("clients-propositions-section"));
    assert!(clients_page.body.contains(&format!("/clients/{client_id}")));

    // 7. Dismiss proposition and verify it is hidden, then restore dismissed propositions
    let dismiss_body = serde_json::json!({
        "proto": prop["proto"],
        "target_host": prop["target_host"],
        "target_port": prop["target_port"],
    })
    .to_string();
    let dismiss_resp = http_req(
        server.web_addr,
        "POST",
        &format!("/api/v1/clients/{client_id}/propositions/dismiss"),
        Some(&cookie),
        Some(&csrf),
        Some(&dismiss_body),
    )
    .await;
    assert_eq!(dismiss_resp.status, 200);

    let after_dismiss = http_req(
        server.web_addr,
        "GET",
        &props_url,
        Some(&cookie),
        None,
        None,
    )
    .await;
    let after_dismiss_json: serde_json::Value = serde_json::from_str(&after_dismiss.body).unwrap();
    assert!(after_dismiss_json["dismissed_count"].as_u64().unwrap() >= 1);
    assert!(
        !after_dismiss_json["propositions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["target_port"].as_u64() == Some(u64::from(local_port)))
    );

    let reset_resp = http_req(
        server.web_addr,
        "POST",
        &format!("/api/v1/clients/{client_id}/propositions/dismiss"),
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"reset":true}"#),
    )
    .await;
    assert_eq!(reset_resp.status, 200);

    // 8. Accept the proposition live and verify end-to-end forwarding works!
    let free_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let accept_body = serde_json::json!({
        "name": prop["suggested_name"],
        "proto": prop["proto"],
        "bind_addr": lo,
        "public_port": free_port,
        "target_host": prop["target_host"],
        "target_port": prop["target_port"],
        "allow_cidrs": ["127.0.0.0/8"],
    })
    .to_string();
    let accept_resp = http_req(
        server.web_addr,
        "POST",
        &format!("/api/v1/clients/{client_id}/propositions/accept"),
        Some(&cookie),
        Some(&csrf),
        Some(&accept_body),
    )
    .await;
    assert_eq!(accept_resp.status, 201);

    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut visitor = TcpStream::connect((Ipv4Addr::LOCALHOST, free_port))
        .await
        .unwrap();
    let mut out = String::new();
    visitor.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "discovered-local-ok");

    // 9. Verify the proposition now reports already_forwarded = true
    let final_props = http_req(
        server.web_addr,
        "GET",
        &props_url,
        Some(&cookie),
        None,
        None,
    )
    .await;
    let final_json: serde_json::Value = serde_json::from_str(&final_props.body).unwrap();
    let updated_prop = final_json["propositions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["target_port"].as_u64() == Some(u64::from(local_port)))
        .expect("forwarded service should remain listed as already_forwarded");
    assert_eq!(updated_prop["already_forwarded"], true);
    assert_eq!(
        updated_prop["existing_public_port"].as_u64(),
        Some(u64::from(free_port))
    );

    client_sd.cancel();
    let _ = client_task.await;
    server.shutdown_and_wait(Duration::from_secs(2)).await;
}
