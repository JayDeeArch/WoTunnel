#![cfg(all(feature = "server", feature = "client"))]

use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use portlink::client::session::run_client;
use portlink::config::{
    AclConfig, ClientConfig, ClientCoreConfig, SecretString, ServerConfig, StaticClientConfig,
    StaticForwardConfig, generate_client_token,
};
use portlink::proto::{Proto, ProxyProtocol};
use portlink::server::RunningServer;

struct TestHarness {
    server: RunningServer,
    token: String,
    _tmp: tempfile::TempDir,
}

async fn start_test_server(forwards: Vec<StaticForwardConfig>) -> TestHarness {
    let tmp = tempfile::tempdir().unwrap();
    let token = generate_client_token("client1").unwrap();

    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.bind = "127.0.0.1:0".parse().unwrap();
    cfg.server.data_dir = tmp.path().to_path_buf();
    cfg.clients.push(StaticClientConfig {
        id: "client1".into(),
        name: "home".into(),
        token: SecretString::new(token.clone()),
        enabled: true,
    });
    cfg.forwards = forwards;
    cfg.validate().unwrap();

    let shutdown = CancellationToken::new();
    let server = RunningServer::start(cfg, shutdown).await.unwrap();
    TestHarness {
        server,
        token,
        _tmp: tmp,
    }
}

fn make_client_config(control_addr: SocketAddr, token: &str, fingerprint: &str) -> ClientConfig {
    ClientConfig {
        client: ClientCoreConfig {
            server: control_addr.to_string(),
            token: SecretString::new(token),
            server_fingerprint: Some(fingerprint.to_owned()),
            worker_threads: 2,
            dial_timeout_secs: 5,
            exit_on_revoke: true,
            ..Default::default()
        },
        acl: AclConfig::default(),
    }
}

async fn wait_until_online(server: &RunningServer, client_id: &str) {
    for _ in 0..100 {
        if server.registry.get_session(client_id).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("client '{client_id}' did not come online in time");
}

#[tokio::test]
async fn tcp_large_transfer_and_half_close() {
    // Target echo server that reads until client EOF, echoes SHA-256 + payload back, then closes.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();

    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let digest = Sha256::digest(&buf);
        // Send digest + original payload AFTER reading client EOF (tests half-close propagation!).
        sock.write_all(&digest).await.unwrap();
        sock.write_all(&buf).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let fwd = StaticForwardConfig {
        id: "fwd_echo".into(),
        client_id: "client1".into(),
        name: "echo".into(),
        proto: Proto::Tcp,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: 0, // ephemeral port bypassed in static validate? Wait: let's pick an unused port
        target_host: "127.0.0.1".into(),
        target_port,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: Some(64),
        udp_idle_secs: None,
        unbind_when_offline: false,
        enabled: true,
    };

    // Reserve an ephemeral port by binding then dropping before starting server.
    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut fwd = fwd;
    fwd.public_port = free_port;

    let harness = start_test_server(vec![fwd]).await;
    let public_addr = harness.server.forward_manager.tcp_addr("fwd_echo").unwrap();

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_shutdown = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_shutdown.clone()));

    wait_until_online(&harness.server, "client1").await;

    let payload: Vec<u8> = (0..(2 * 1024 * 1024))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let expected_hash = Sha256::digest(&payload);

    let mut visitor = TcpStream::connect(public_addr).await.unwrap();
    visitor.write_all(&payload).await.unwrap();
    // Half-close write side while keeping read side open!
    visitor.shutdown().await.unwrap();

    let mut resp = Vec::new();
    visitor.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp.len(), 32 + payload.len());
    assert_eq!(&resp[..32], expected_hash.as_slice());
    assert_eq!(&resp[32..], payload.as_slice());

    target_task.await.unwrap();
    client_shutdown.cancel();
    let _ = client_task.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn tcp_immediate_banner_and_proxy_protocol_v2() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();

    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        // Read PROXY v2 IPv4 header (28 bytes)
        let mut hdr = [0u8; 28];
        sock.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(hdr[12], 0x21);
        assert_eq!(hdr[13], 0x11);
        // Immediately write banner before client writes anything
        sock.write_all(b"SSH-2.0-PortLinkTest\r\n").await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let fwd = StaticForwardConfig {
        id: "fwd_ssh".into(),
        client_id: "client1".into(),
        name: "ssh".into(),
        proto: Proto::Tcp,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: free_port,
        target_host: "127.0.0.1".into(),
        target_port,
        proxy_protocol: ProxyProtocol::V2,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: None,
        unbind_when_offline: false,
        enabled: true,
    };

    let harness = start_test_server(vec![fwd]).await;
    let public_addr = harness.server.forward_manager.tcp_addr("fwd_ssh").unwrap();

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_shutdown = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_shutdown.clone()));
    wait_until_online(&harness.server, "client1").await;

    let mut visitor = TcpStream::connect(public_addr).await.unwrap();
    let mut banner = String::new();
    visitor.read_to_string(&mut banner).await.unwrap();
    assert_eq!(banner, "SSH-2.0-PortLinkTest\r\n");

    target_task.await.unwrap();
    client_shutdown.cancel();
    let _ = client_task.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn tcp_offline_acl_denial_and_duplicate_session_replacement() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let _target_task = tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = target_listener.accept().await {
                tokio::spawn(async move {
                    let _ = s.write_all(b"ok").await;
                });
            }
        }
    });

    let p1 = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let p2 = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let fwd_ok = StaticForwardConfig {
        id: "fwd_ok".into(),
        client_id: "client1".into(),
        name: "ok".into(),
        proto: Proto::Tcp,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: p1,
        target_host: "127.0.0.1".into(),
        target_port,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: None,
        unbind_when_offline: false,
        enabled: true,
    };

    // Denied by client target ACL (169.254.169.254 is blocked by default)
    let fwd_acl_bad = StaticForwardConfig {
        id: "fwd_bad_acl".into(),
        client_id: "client1".into(),
        name: "bad-acl".into(),
        proto: Proto::Tcp,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: p2,
        target_host: "169.254.169.254".into(),
        target_port: 80,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: None,
        unbind_when_offline: false,
        enabled: true,
    };

    let harness = start_test_server(vec![fwd_ok, fwd_acl_bad]).await;
    let addr_ok = harness.server.forward_manager.tcp_addr("fwd_ok").unwrap();
    let addr_bad = harness
        .server
        .forward_manager
        .tcp_addr("fwd_bad_acl")
        .unwrap();

    // 1. Offline visitor receives immediate error/EOF
    let mut offline_v = TcpStream::connect(addr_ok).await.unwrap();
    let mut tmp_buf = [0u8; 16];
    let res = tokio::time::timeout(Duration::from_secs(2), offline_v.read(&mut tmp_buf))
        .await
        .unwrap();
    assert!(matches!(res, Ok(0) | Err(_)));

    // 2. Start first client
    let cfg1 = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let sd1 = CancellationToken::new();
    let c1 = tokio::spawn(run_client(cfg1, sd1.clone()));
    wait_until_online(&harness.server, "client1").await;
    let ses1 = harness
        .server
        .registry
        .get_session("client1")
        .unwrap()
        .session_id
        .clone();

    // 3. ACL-denied rule rejects connection
    let mut bad_v = TcpStream::connect(addr_bad).await.unwrap();
    let mut b = [0u8; 8];
    let bad_read = bad_v.read(&mut b).await;
    assert!(matches!(bad_read, Ok(0) | Err(_)));

    // 4. Duplicate login replaces session 1 seamlessly
    let cfg2 = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let sd2 = CancellationToken::new();
    let c2 = tokio::spawn(run_client(cfg2, sd2.clone()));

    let mut replaced = false;
    for _ in 0..100 {
        if let Some(s) = harness.server.registry.get_session("client1")
            && s.session_id != ses1
        {
            replaced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(replaced, "session was not replaced by newer login");

    // Forwarding works through replacement session
    let mut v2 = TcpStream::connect(addr_ok).await.unwrap();
    let mut out = Vec::new();
    v2.read_to_end(&mut out).await.unwrap();
    assert_eq!(&out, b"ok");

    sd1.cancel();
    sd2.cancel();
    let _ = c1.await;
    let _ = c2.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}
