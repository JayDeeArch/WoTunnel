use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::debug;

use crate::client::acl::{AclResolveError, TargetAcl};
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
        let _ = send_msg(
            &mut framed,
            &OpenResponse::Err {
                code: OpenErrCode::RuleNotFound,
            },
        )
        .await;
        return;
    }

    let addrs = match acl
        .resolve_and_filter(&rule.target_host, rule.target_port)
        .await
    {
        Ok(addrs) => addrs,
        Err(AclResolveError::DeniedByAcl { .. }) => {
            debug!(rule_id = %rule.id, target = %rule.target_host, "target denied by ACL");
            let _ = send_msg(
                &mut framed,
                &OpenResponse::Err {
                    code: OpenErrCode::DeniedByAcl,
                },
            )
            .await;
            return;
        }
        Err(AclResolveError::DnsFailed { .. }) => {
            debug!(rule_id = %rule.id, target = %rule.target_host, "target DNS resolution failed");
            let _ = send_msg(
                &mut framed,
                &OpenResponse::Err {
                    code: OpenErrCode::DnsFailed,
                },
            )
            .await;
            return;
        }
    };

    let dial_res = tokio::time::timeout(dial_timeout, TcpStream::connect(addrs.as_slice())).await;
    let mut target = match dial_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            debug!(rule_id = %rule.id, error = %e, "target TCP connect failed");
            let _ = send_msg(
                &mut framed,
                &OpenResponse::Err {
                    code: OpenErrCode::Refused,
                },
            )
            .await;
            return;
        }
        Err(_) => {
            debug!(rule_id = %rule.id, "target TCP connect timed out");
            let _ = send_msg(
                &mut framed,
                &OpenResponse::Err {
                    code: OpenErrCode::Timeout,
                },
            )
            .await;
            return;
        }
    };

    configure_tcp_nodelay(&target);

    if proxy_protocol != ProxyProtocol::Off {
        let hdr = encode_proxy_header(proxy_protocol, peer, local);
        if let Err(e) = target.write_all(&hdr).await {
            debug!(rule_id = %rule.id, error = %e, "failed writing PROXY header");
            let _ = send_msg(
                &mut framed,
                &OpenResponse::Err {
                    code: OpenErrCode::Refused,
                },
            )
            .await;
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
