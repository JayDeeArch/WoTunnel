use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::debug;

use crate::client::acl::TargetAcl;
use crate::client::{resolve_rule_target, send_open_err};
use crate::common::proxy_proto::encode_proxy_header;
use crate::common::sockets::configure_tcp_nodelay;
use crate::proto::codec::{PrefixedStream, send_msg};
use crate::proto::{OpenErrCode, OpenResponse, ProxyProtocol, Rule};
use crate::transport::MuxStream;

pub async fn handle_tcp_open(
    mut framed: Framed<MuxStream, LengthDelimitedCodec>,
    rule: Rule,
    peer: SocketAddr,
    local: SocketAddr,
    proxy_protocol: ProxyProtocol,
    acl: Arc<TargetAcl>,
    dial_timeout: Duration,
) {
    if !rule.proto.includes_tcp() {
        send_open_err(&mut framed, OpenErrCode::RuleNotFound).await;
        return;
    }

    let Some(addrs) = resolve_rule_target(&mut framed, &rule, &acl).await else {
        return;
    };

    let dial_res = tokio::time::timeout(dial_timeout, TcpStream::connect(addrs.as_slice())).await;
    let mut target = match dial_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            debug!(rule_id = %rule.id, error = %e, "target TCP connect failed");
            send_open_err(&mut framed, OpenErrCode::Refused).await;
            return;
        }
        Err(_) => {
            debug!(rule_id = %rule.id, "target TCP connect timed out");
            send_open_err(&mut framed, OpenErrCode::Timeout).await;
            return;
        }
    };

    configure_tcp_nodelay(&target);

    if proxy_protocol != ProxyProtocol::Off {
        let hdr = encode_proxy_header(proxy_protocol, peer, local);
        if let Err(e) = target.write_all(&hdr).await {
            debug!(rule_id = %rule.id, error = %e, "failed writing PROXY header");
            send_open_err(&mut framed, OpenErrCode::Refused).await;
            return;
        }
    }

    if let Err(e) = send_msg(&mut framed, &OpenResponse::Ok).await {
        debug!(rule_id = %rule.id, error = %e, "failed sending OpenOk");
        return;
    }

    let mut tunnel = PrefixedStream::from_framed(framed);
    if let Err(e) = tokio::io::copy_bidirectional(&mut tunnel, &mut target).await {
        debug!(rule_id = %rule.id, error = %e, "client TCP relay ended");
    }
}
