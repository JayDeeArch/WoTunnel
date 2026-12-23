#![cfg(feature = "server")]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use portlink::config::ServerConfig;
use portlink::server::RunningServer;
use portlink::server::web::auth::SESSION_COOKIE_NAME;

#[tokio::test]
async fn sse_closes_existing_connection_after_session_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.web.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.server.data_dir = dir.path().to_path_buf();
    let shutdown = CancellationToken::new();
    let server = RunningServer::start(cfg, shutdown).await.unwrap();
    let session = server.app_state.sessions.create("admin");
    let mut socket = TcpStream::connect(server.web_addr).await.unwrap();
    let request = format!(
        "GET /api/v1/events HTTP/1.1\r\nHost: {}\r\nCookie: {}={}\r\nConnection: close\r\n\r\n",
        server.web_addr, SESSION_COOKIE_NAME, session.id
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(socket);
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line.contains("event: stats") {
                break;
            }
        }
        // Drain this first stats message so only post-revocation events remain.
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\n" {
                break;
            }
        }
        server.app_state.sessions.remove(&session.id);
        let mut tail = String::new();
        reader.read_to_string(&mut tail).await.unwrap();
        assert!(tail.contains("event: session-expired"), "{tail}");
        assert!(!tail.contains("event: stats"), "{tail}");
    })
    .await
    .expect("an invalid session must close a live SSE response");
    server.shutdown_and_wait(Duration::from_secs(2)).await;
}
