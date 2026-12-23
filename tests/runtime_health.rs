#![cfg(all(feature = "server", target_os = "linux"))]

use portlink::config::ServerConfig;
use portlink::server::RunningServer;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

async fn get(address: SocketAddr, path: &str) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        reply
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn readiness_requires_admin_and_metrics_never_hide_query_failures() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.server.data_dir = dir.path().to_owned();
    cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.bind = "127.0.0.1:0".parse().unwrap();
    let server = RunningServer::start(cfg, CancellationToken::new())
        .await
        .unwrap();
    let address = server.web_addr;
    assert!(get(address, "/healthz").await.starts_with("HTTP/1.1 200"));
    assert!(get(address, "/readyz").await.starts_with("HTTP/1.1 200"));
    let initial = get(address, "/metrics").await;
    assert!(initial.starts_with("HTTP/1.1 200"));
    assert!(initial.contains("# TYPE portlink_client_online gauge"));

    let db = rusqlite::Connection::open(dir.path().join("portlink.db")).unwrap();
    db.execute("DELETE FROM admin_users", []).unwrap();
    assert!(get(address, "/readyz").await.starts_with("HTTP/1.1 503"));
    assert!(get(address, "/healthz").await.starts_with("HTTP/1.1 200"));
    server
        .store
        .create_admin_user("admin".into(), "test-hash".into())
        .await
        .unwrap();
    assert!(get(address, "/readyz").await.starts_with("HTTP/1.1 200"));

    for table in ["clients", "forwards", "https_routes"] {
        db.execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_broken"))
            .unwrap();
        let metrics = get(address, "/metrics").await;
        assert!(
            metrics.starts_with("HTTP/1.1 503"),
            "unexpected response for {table}: {metrics}"
        );
        assert!(!metrics.contains("# TYPE"));
        db.execute_batch(&format!("ALTER TABLE {table}_broken RENAME TO {table}"))
            .unwrap();
        assert!(get(address, "/metrics").await.starts_with("HTTP/1.1 200"));
    }

    server.shutdown_and_wait(Duration::from_secs(2)).await;
}
