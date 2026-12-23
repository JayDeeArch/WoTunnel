#![cfg(all(feature = "server", feature = "client"))]

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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

async fn start_test_server(
    forwards: Vec<StaticForwardConfig>,
    max_udp_flows_per_rule: u32,
) -> TestHarness {
    let tmp = tempfile::tempdir().unwrap();
    let token = generate_client_token("client1").unwrap();

    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.bind = "127.0.0.1:0".parse().unwrap();
    cfg.server.data_dir = tmp.path().to_path_buf();
    cfg.limits.max_udp_flows_per_rule = max_udp_flows_per_rule;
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

async fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().port()
}

#[tokio::test]
async fn udp_echo_multiple_peers_and_early_burst() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();

    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = target.recv_from(&mut buf).await else {
                break;
            };
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    let pub_port = free_udp_port().await;
    let fwd = StaticForwardConfig {
        id: "fwd_udp".into(),
        client_id: "client1".into(),
        name: "udp-echo".into(),
        proto: Proto::Udp,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: pub_port,
        target_host: "127.0.0.1".into(),
        target_port,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: Some(30),
        unbind_when_offline: false,
        enabled: true,
    };

    let harness = start_test_server(vec![fwd], 64).await;
    let public_addr = harness.server.forward_manager.udp_addr("fwd_udp").unwrap();

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));
    wait_until_online(&harness.server, "client1").await;

    let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Send an immediate 5-packet burst from peer A before OpenOk completes.
    for i in 0..5 {
        let msg = format!("burst-{i}");
        peer_a.send_to(msg.as_bytes(), public_addr).await.unwrap();
    }
    peer_b.send_to(b"hello-b", public_addr).await.unwrap();

    let mut received_a = Vec::new();
    let mut buf = [0u8; 1024];
    for _ in 0..5 {
        let (n, from) = tokio::time::timeout(Duration::from_secs(3), peer_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, public_addr);
        received_a.push(String::from_utf8(buf[..n].to_vec()).unwrap());
    }
    assert_eq!(
        received_a,
        vec!["burst-0", "burst-1", "burst-2", "burst-3", "burst-4"]
    );

    let (nb, from_b) = tokio::time::timeout(Duration::from_secs(3), peer_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from_b, public_addr);
    assert_eq!(&buf[..nb], b"hello-b");

    // Shut down while the two real UDP flows are still active. The server
    // must release the listener and reap both flow tasks within its grace.
    let rule_stats = harness.server.stats.rule("fwd_udp");
    assert_eq!(rule_stats.active_udp_flows.load(Ordering::Relaxed), 2);
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
    assert_eq!(rule_stats.active_udp_flows.load(Ordering::Relaxed), 0);
    let rebound = UdpSocket::bind(public_addr).await.unwrap();
    assert_eq!(rebound.local_addr().unwrap(), public_addr);
    target_task.abort();
    client_sd.cancel();
    let _ = client_task.await;
}

#[tokio::test]
async fn udp_flow_cap_and_idle_expiry() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = target.recv_from(&mut buf).await {
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    let pub_port = free_udp_port().await;
    let fwd = StaticForwardConfig {
        id: "fwd_cap".into(),
        client_id: "client1".into(),
        name: "udp-cap".into(),
        proto: Proto::Udp,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: pub_port,
        target_host: "127.0.0.1".into(),
        target_port,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: Some(1),
        unbind_when_offline: false,
        enabled: true,
    };

    // Cap at 2 concurrent UDP flows
    let harness = start_test_server(vec![fwd], 2).await;
    let public_addr = harness.server.forward_manager.udp_addr("fwd_cap").unwrap();

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));
    wait_until_online(&harness.server, "client1").await;

    let p1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut buf = [0u8; 128];
    p1.send_to(b"one", public_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"one");

    p2.send_to(b"two", public_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"two");

    // 3rd flow exceeds cap of 2 and must be dropped
    p3.send_to(b"three", public_addr).await.unwrap();
    let p3_res = tokio::time::timeout(Duration::from_millis(250), p3.recv_from(&mut buf)).await;
    assert!(p3_res.is_err());

    let rule_stats = harness.server.stats.rule("fwd_cap");
    assert_eq!(rule_stats.active_udp_flows.load(Ordering::Relaxed), 2);
    assert!(
        rule_stats
            .udp_packets_dropped_flow_cap
            .load(Ordering::Relaxed)
            >= 1
    );

    // Wait for 1s idle timeout + 1s sweeper tick to expire both flows
    let mut expired = false;
    for _ in 0..40 {
        if rule_stats.active_udp_flows.load(Ordering::Relaxed) == 0 {
            expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(expired, "UDP flows did not expire after idle timeout");

    // After expiry, p3 can now establish a new flow
    p3.send_to(b"three-after", public_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p3.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"three-after");

    target_task.abort();
    client_sd.cancel();
    let _ = client_task.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn proto_both_forwards_tcp_and_udp_on_same_port() {
    let tcp_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_target.local_addr().unwrap().port();
    let udp_target = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();

    let tcp_task = tokio::spawn(async move {
        let (mut s, _) = tcp_target.accept().await.unwrap();
        let _ = s.write_all(b"tcp-both").await;
        let _ = s.shutdown().await;
    });
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = udp_target.recv_from(&mut buf).await {
            let _ = udp_target.send_to(&buf[..n], peer).await;
        }
    });

    // Find a port free for both TCP and UDP
    let pub_port = {
        let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
        t.local_addr().unwrap().port()
    };

    let fwd = StaticForwardConfig {
        id: "fwd_both".into(),
        client_id: "client1".into(),
        name: "both".into(),
        proto: Proto::Both,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: pub_port,
        target_host: "127.0.0.1".into(),
        target_port: port,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: Some(30),
        unbind_when_offline: false,
        enabled: true,
    };

    let harness = start_test_server(vec![fwd], 16).await;
    let tcp_addr = harness.server.forward_manager.tcp_addr("fwd_both").unwrap();
    let udp_addr = harness.server.forward_manager.udp_addr("fwd_both").unwrap();
    assert_eq!(tcp_addr, udp_addr);

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));
    wait_until_online(&harness.server, "client1").await;

    let mut ts = TcpStream::connect(tcp_addr).await.unwrap();
    let mut tout = String::new();
    ts.read_to_string(&mut tout).await.unwrap();
    assert_eq!(tout, "tcp-both");

    let us = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    us.send_to(b"udp-both", udp_addr).await.unwrap();
    let mut ubuf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), us.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ubuf[..n], b"udp-both");

    tcp_task.await.unwrap();
    udp_task.await.unwrap();
    client_sd.cancel();
    let _ = client_task.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}
