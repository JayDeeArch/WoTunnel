pub mod acl;
pub mod check;
pub mod discovery;
pub mod session;
pub mod tcp;
pub mod udp;

use std::net::SocketAddr;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::debug;

use crate::client::acl::{AclResolveError, TargetAcl};
use crate::proto::codec::send_msg;
use crate::proto::{OpenErrCode, OpenResponse, Rule};
use crate::transport::MuxStream;

pub(crate) async fn send_open_err(
    framed: &mut Framed<MuxStream, LengthDelimitedCodec>,
    code: OpenErrCode,
) {
    let _ = send_msg(framed, &OpenResponse::Err { code }).await;
}

pub(crate) async fn resolve_rule_target(
    framed: &mut Framed<MuxStream, LengthDelimitedCodec>,
    rule: &Rule,
    acl: &TargetAcl,
) -> Option<Vec<SocketAddr>> {
    match acl
        .resolve_and_filter(&rule.target_host, rule.target_port)
        .await
    {
        Ok(addrs) => Some(addrs),
        Err(AclResolveError::DeniedByAcl { .. }) => {
            debug!(rule_id = %rule.id, target = %rule.target_host, "target denied by ACL");
            send_open_err(framed, OpenErrCode::DeniedByAcl).await;
            None
        }
        Err(AclResolveError::DnsFailed { .. }) => {
            debug!(
                rule_id = %rule.id,
                target = %rule.target_host,
                "target DNS resolution failed"
            );
            send_open_err(framed, OpenErrCode::DnsFailed).await;
            None
        }
    }
}
