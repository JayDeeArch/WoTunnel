use std::time::Duration;
use tokio::net::TcpStream;

use crate::client::acl::TargetAcl;
use crate::client::session::extract_host;
use crate::config::ClientConfig;
use crate::proto::codec::{control_framed, recv_msg_required, send_msg};
use crate::proto::{ControlMsg, MIN_PROTO_VER, PROTO_VER, capabilities};
use crate::transport::MuxSession;
use crate::transport::tls_yamux::{build_client_tls_config, connect_tls_yamux};

pub async fn run_client_check(
    cfg: &ClientConfig,
    target_override: Option<&str>,
) -> anyhow::Result<()> {
    println!("1. Config & token format: OK");

    let tls_config = build_client_tls_config(cfg.client.server_fingerprint.as_deref())?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&cfg.client.server),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP connect to {} timed out", cfg.client.server))??;
    println!("2. TCP connect ({}): OK", cfg.client.server);

    let host = extract_host(&cfg.client.server);
    let mux = connect_tls_yamux(tcp, &host, tls_config, 16).await?;
    println!("3. TLS 1.3 + SPKI verification + yamux: OK");

    let stream = mux.open_stream().await?;
    let mut framed = control_framed(stream);
    send_msg(
        &mut framed,
        &ControlMsg::Hello {
            proto_ver: PROTO_VER,
            min_proto_ver: MIN_PROTO_VER,
            token: cfg.client.token.expose().to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            capabilities: capabilities::PROXY_PROTO,
        },
    )
    .await?;

    match recv_msg_required::<_, ControlMsg>(&mut framed).await? {
        ControlMsg::HelloOk {
            client_id,
            session_id,
            server_proto_ver,
            ..
        } => {
            println!(
                "4. Authentication: OK (client_id={client_id}, session_id={session_id}, proto=v{server_proto_ver})"
            );
        }
        ControlMsg::HelloErr { code, message } => {
            let _ = mux.close().await;
            anyhow::bail!("authentication failed ({code:?}): {message}");
        }
        other => {
            let _ = mux.close().await;
            anyhow::bail!("unexpected response from server: {other:?}");
        }
    }
    let _ = mux.close().await;

    if let Some(target) = target_override {
        let (thost, tport_str) = target
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("--target must be HOST:PORT, got '{target}'"))?;
        let tport: u16 = tport_str.parse()?;
        let acl = TargetAcl::from_config(&cfg.acl);
        let addrs = acl.resolve_and_filter(thost, tport).await?;
        let dial_timeout = Duration::from_secs(cfg.client.dial_timeout_secs);
        tokio::time::timeout(dial_timeout, TcpStream::connect(addrs.as_slice())).await??;
        println!("5. Target ACL & TCP dial ({target}): OK");
    }

    Ok(())
}
