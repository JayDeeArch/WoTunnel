use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::debug;

use crate::client::acl::{AclResolveError, TargetAcl};
use crate::proto::codec::{PrefixedStream, send_msg, udp_datagram_framed};
use crate::proto::{MAX_UDP_PAYLOAD, OpenErrCode, OpenResponse, Rule};
use crate::transport::MuxStream;

pub async fn handle_udp_open(
    mut framed: Framed<MuxStream, LengthDelimitedCodec>,
    rule: Rule,
    acl: Arc<TargetAcl>,
) {
    if !rule.proto.includes_udp() {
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

    let target_addr = addrs[0];
    let bind_addr: SocketAddr = match target_addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            debug!(rule_id = %rule.id, error = %e, "failed binding ephemeral client UDP socket");
            let _ = send_msg(
                &mut framed,
                &OpenResponse::Err {
                    code: OpenErrCode::Refused,
                },
            )
            .await;
            return;
        }
    };

    if let Err(e) = sock.connect(target_addr).await {
        debug!(rule_id = %rule.id, %target_addr, error = %e, "failed connecting client UDP socket");
        let _ = send_msg(
            &mut framed,
            &OpenResponse::Err {
                code: OpenErrCode::Refused,
            },
        )
        .await;
        return;
    }

    if let Err(e) = send_msg(&mut framed, &OpenResponse::Ok).await {
        debug!(rule_id = %rule.id, error = %e, "failed sending UDP OpenOk");
        return;
    }

    let mut dgram_stream = udp_datagram_framed(PrefixedStream::from_framed(framed));
    let mut recv_buf = vec![0u8; MAX_UDP_PAYLOAD];
    let safety_idle = Duration::from_secs(u64::from(rule.udp_idle_secs).max(5) + 15);

    loop {
        tokio::select! {
            _ = tokio::time::sleep(safety_idle) => {
                debug!(rule_id = %rule.id, "client UDP flow hit safety idle timeout");
                break;
            }
            inbound = dgram_stream.next() => {
                match inbound {
                    Some(Ok(bytes)) => {
                        if let Err(e) = sock.send(&bytes).await {
                            debug!(rule_id = %rule.id, error = %e, "client UDP send error");
                        }
                    }
                    Some(Err(e)) => {
                        debug!(rule_id = %rule.id, error = %e, "client UDP mux read error");
                        break;
                    }
                    None => break,
                }
            }
            res = sock.recv(&mut recv_buf) => {
                match res {
                    Ok(n) => {
                        let pkt = Bytes::copy_from_slice(&recv_buf[..n]);
                        if let Err(e) = dgram_stream.send(pkt).await {
                            debug!(rule_id = %rule.id, error = %e, "client UDP mux write error");
                            break;
                        }
                    }
                    Err(e) => {
                        // Ignore transient ICMP Port Unreachable errors (WSAECONNRESET / ECONNREFUSED).
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                        ) {
                            debug!(rule_id = %rule.id, error = %e, "transient UDP ICMP unreachable ignored");
                            continue;
                        }
                        debug!(rule_id = %rule.id, error = %e, "client UDP recv error");
                        break;
                    }
                }
            }
        }
    }
}
