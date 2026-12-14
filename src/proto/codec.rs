use bytes::{Buf, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use serde::{Serialize, de::DeserializeOwned};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::proto::{DATA_HEADER_MAX_FRAME, MAX_UDP_PAYLOAD, POSTAUTH_MAX_FRAME, PREAUTH_MAX_FRAME};

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("wire serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("unexpected EOF while reading framed message")]
    UnexpectedEof,
}

pub fn control_framed<S>(stream: S) -> Framed<S, LengthDelimitedCodec>
where
    S: AsyncRead + AsyncWrite,
{
    LengthDelimitedCodec::builder()
        .big_endian()
        .length_field_length(4)
        .max_frame_length(PREAUTH_MAX_FRAME)
        .new_framed(stream)
}

pub fn set_control_postauth<S>(framed: &mut Framed<S, LengthDelimitedCodec>) {
    framed.codec_mut().set_max_frame_length(POSTAUTH_MAX_FRAME);
}

pub fn data_header_framed<S>(stream: S) -> Framed<S, LengthDelimitedCodec>
where
    S: AsyncRead + AsyncWrite,
{
    LengthDelimitedCodec::builder()
        .big_endian()
        .length_field_length(2)
        .max_frame_length(DATA_HEADER_MAX_FRAME)
        .new_framed(stream)
}

pub fn udp_datagram_framed<S>(stream: S) -> Framed<S, LengthDelimitedCodec>
where
    S: AsyncRead + AsyncWrite,
{
    LengthDelimitedCodec::builder()
        .big_endian()
        .length_field_length(2)
        .max_frame_length(MAX_UDP_PAYLOAD)
        .new_framed(stream)
}

pub async fn send_msg<S, M>(
    framed: &mut Framed<S, LengthDelimitedCodec>,
    msg: &M,
) -> Result<(), CodecError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    M: Serialize,
{
    let raw = postcard::to_stdvec(msg)?;
    framed.send(Bytes::from(raw)).await?;
    Ok(())
}

pub async fn recv_msg<S, M>(
    framed: &mut Framed<S, LengthDelimitedCodec>,
) -> Result<Option<M>, CodecError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    M: DeserializeOwned,
{
    match framed.next().await {
        Some(Ok(bytes)) => {
            let decoded = postcard::from_bytes(&bytes)?;
            Ok(Some(decoded))
        }
        Some(Err(err)) => Err(CodecError::Io(err)),
        None => Ok(None),
    }
}

pub async fn recv_msg_required<S, M>(
    framed: &mut Framed<S, LengthDelimitedCodec>,
) -> Result<M, CodecError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    M: DeserializeOwned,
{
    recv_msg(framed).await?.ok_or(CodecError::UnexpectedEof)
}

/// Stream wrapper created from `Framed::into_parts()` so any read-ahead bytes
/// buffered during header decoding are replayed before delegating to the inner stream.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: BytesMut,
}

impl<S> PrefixedStream<S> {
    pub fn from_framed(framed: Framed<S, LengthDelimitedCodec>) -> Self {
        let parts = framed.into_parts();
        Self {
            inner: parts.io,
            prefix: parts.read_buf,
        }
    }

    pub fn into_inner(self) -> (S, BytesMut) {
        (self.inner, self.prefix)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{
        ControlMsg, OpenErrCode, OpenRequest, OpenResponse, Proto, ProxyProtocol, Rule,
    };
    use proptest::prelude::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn control_msg_roundtrip_and_postauth_resize() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut client = control_framed(a);
        let mut server = control_framed(b);

        let hello = ControlMsg::Hello {
            proto_ver: 1,
            min_proto_ver: 1,
            token: "plk_01JXYZ_secret".into(),
            client_version: "0.1.0".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            capabilities: 1,
        };
        send_msg(&mut client, &hello).await.unwrap();
        let got: ControlMsg = recv_msg_required(&mut server).await.unwrap();
        assert_eq!(got, hello);

        set_control_postauth(&mut server);
        let rules: Vec<Rule> = (0..500)
            .map(|i| Rule {
                id: format!("fwd_{i:04}"),
                proto: Proto::Both,
                target_host: "192.168.1.50".into(),
                target_port: 8000 + (i as u16),
                proxy_protocol: ProxyProtocol::V2,
                udp_idle_secs: 60,
                max_conns: 1024,
            })
            .collect();
        let sync = ControlMsg::SyncRules {
            generation: 7,
            rules,
        };
        send_msg(&mut server, &sync).await.unwrap();
        set_control_postauth(&mut client);
        let got_sync: ControlMsg = recv_msg_required(&mut client).await.unwrap();
        assert_eq!(got_sync, sync);

        let disc = ControlMsg::DiscoveredServices {
            services: vec![crate::proto::DiscoveredService {
                proto: Proto::Tcp,
                bind_addr: std::net::Ipv4Addr::UNSPECIFIED.to_string(),
                target_host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                target_port: 8080,
                suggested_public_port: 8080,
                suggested_name: "nginx-8080".into(),
                process_name: Some("nginx".into()),
                pid: Some(4242),
            }],
        };
        send_msg(&mut client, &disc).await.unwrap();
        let got_disc: ControlMsg = recv_msg_required(&mut server).await.unwrap();
        assert_eq!(got_disc, disc);
    }

    #[tokio::test]
    async fn preauth_rejects_oversized_frame() {
        let (mut a, b) = tokio::io::duplex(128 * 1024);
        let mut server = control_framed(b);

        let oversized_len = (PREAUTH_MAX_FRAME as u32) + 1;
        a.write_u32(oversized_len).await.unwrap();
        a.write_all(&[0u8; 64]).await.unwrap();

        let err = recv_msg::<_, ControlMsg>(&mut server).await.unwrap_err();
        assert!(matches!(err, CodecError::Io(_)));
    }

    #[tokio::test]
    async fn prefixed_stream_preserves_pipelined_banner() {
        let (mut server_end, client_end) = tokio::io::duplex(4096);

        // Server writes OpenResponse::Ok followed immediately by an SSH banner in the same flight.
        let mut framed_writer = data_header_framed(&mut server_end);
        send_msg(&mut framed_writer, &OpenResponse::Ok)
            .await
            .unwrap();
        drop(framed_writer);
        server_end
            .write_all(b"SSH-2.0-OpenSSH_9.6\r\n")
            .await
            .unwrap();
        server_end.shutdown().await.unwrap();

        let mut framed_reader = data_header_framed(client_end);
        let resp: OpenResponse = recv_msg_required(&mut framed_reader).await.unwrap();
        assert_eq!(resp, OpenResponse::Ok);

        let mut stream = PrefixedStream::from_framed(framed_reader);
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "SSH-2.0-OpenSSH_9.6\r\n");
    }

    #[tokio::test]
    async fn data_header_roundtrip_error() {
        let (a, b) = tokio::io::duplex(1024);
        let mut w = data_header_framed(a);
        let mut r = data_header_framed(b);

        let req = OpenRequest::Tcp {
            rule_id: "fwd_1".into(),
            peer: "203.0.113.10:54321".parse().unwrap(),
            local: "198.51.100.1:8080".parse().unwrap(),
            proxy_protocol: ProxyProtocol::V1,
        };
        send_msg(&mut w, &req).await.unwrap();
        assert_eq!(
            recv_msg_required::<_, OpenRequest>(&mut r).await.unwrap(),
            req
        );

        let resp = OpenResponse::Err {
            code: OpenErrCode::DeniedByAcl,
        };
        send_msg(&mut r, &resp).await.unwrap();
        assert_eq!(
            recv_msg_required::<_, OpenResponse>(&mut w).await.unwrap(),
            resp
        );
    }

    proptest! {
        #[test]
        fn malformed_control_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = postcard::from_bytes::<ControlMsg>(&data);
            let _ = postcard::from_bytes::<OpenRequest>(&data);
            let _ = postcard::from_bytes::<OpenResponse>(&data);
        }
    }
}
