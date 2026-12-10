use socket2::{SockRef, TcpKeepalive};
use std::time::Duration;
use tokio::net::TcpStream;

pub fn configure_tcp_nodelay(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

pub fn configure_tcp_keepalive(stream: &TcpStream) {
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let ka = ka.with_retries(3);

    let sock = SockRef::from(stream);
    let _ = sock.set_tcp_keepalive(&ka);
}

pub fn close_with_rst(stream: TcpStream) {
    let sock = SockRef::from(&stream);
    let _ = sock.set_linger(Some(Duration::ZERO));
    drop(stream);
}
