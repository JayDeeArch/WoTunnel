pub mod tls_yamux;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

pub type MuxStream = Box<dyn AsyncStream>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("multiplexer error: {0}")]
    Mux(String),
    #[error("session closed")]
    Closed,
}

pub trait MuxSession: Send + Sync {
    fn open_stream(&self) -> BoxFuture<'_, Result<MuxStream, TransportError>>;
    fn accept_stream(&self) -> BoxFuture<'_, Result<Option<MuxStream>, TransportError>>;
    fn close(&self) -> BoxFuture<'_, Result<(), TransportError>>;
    fn peer_addr(&self) -> SocketAddr;
}
