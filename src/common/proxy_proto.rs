use std::net::{IpAddr, SocketAddr};

use crate::common::canonicalize_addr;
use crate::proto::ProxyProtocol;

const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

pub fn encode_proxy_header(
    version: ProxyProtocol,
    peer: SocketAddr,
    local: SocketAddr,
) -> Vec<u8> {
    match version {
        ProxyProtocol::Off => Vec::new(),
        ProxyProtocol::V1 => encode_v1(peer, local),
        ProxyProtocol::V2 => encode_v2(peer, local),
    }
}

fn encode_v1(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let peer = canonicalize_addr(peer);
    let local = canonicalize_addr(local);
    match (peer.ip(), local.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            src,
            dst,
            peer.port(),
            local.port()
        )
        .into_bytes(),
        (IpAddr::V6(src), IpAddr::V6(dst)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            src,
            dst,
            peer.port(),
            local.port()
        )
        .into_bytes(),
        (IpAddr::V4(src4), IpAddr::V6(dst6)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            src4.to_ipv6_mapped(),
            dst6,
            peer.port(),
            local.port()
        )
        .into_bytes(),
        (IpAddr::V6(src6), IpAddr::V4(dst4)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            src6,
            dst4.to_ipv6_mapped(),
            peer.port(),
            local.port()
        )
        .into_bytes(),
    }
}

fn encode_v2(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let peer = canonicalize_addr(peer);
    let local = canonicalize_addr(local);
    let mut buf = Vec::with_capacity(52);
    buf.extend_from_slice(&V2_SIG);
    buf.push(0x21); // version 2 + PROXY command

    match (peer.ip(), local.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            buf.push(0x11); // AF_INET + STREAM
            buf.extend_from_slice(&12u16.to_be_bytes());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());
            buf.extend_from_slice(&peer.port().to_be_bytes());
            buf.extend_from_slice(&local.port().to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            buf.push(0x21); // AF_INET6 + STREAM
            buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());
            buf.extend_from_slice(&peer.port().to_be_bytes());
            buf.extend_from_slice(&local.port().to_be_bytes());
        }
        (IpAddr::V4(src), IpAddr::V6(dst)) => {
            buf.push(0x21);
            buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&src.to_ipv6_mapped().octets());
            buf.extend_from_slice(&dst.octets());
            buf.extend_from_slice(&peer.port().to_be_bytes());
            buf.extend_from_slice(&local.port().to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V4(dst)) => {
            buf.push(0x21);
            buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.to_ipv6_mapped().octets());
            buf.extend_from_slice(&peer.port().to_be_bytes());
            buf.extend_from_slice(&local.port().to_be_bytes());
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_v1_formats_v4_and_canonicalizes_mapped() {
        let peer: SocketAddr = "[::ffff:203.0.113.5]:51234".parse().unwrap();
        let local: SocketAddr = "198.51.100.2:8080".parse().unwrap();
        let hdr = encode_proxy_header(ProxyProtocol::V1, peer, local);
        assert_eq!(
            String::from_utf8(hdr).unwrap(),
            "PROXY TCP4 203.0.113.5 198.51.100.2 51234 8080\r\n"
        );
    }

    #[test]
    fn proxy_v2_encodes_v4_and_v6() {
        let peer: SocketAddr = "203.0.113.5:51234".parse().unwrap();
        let local: SocketAddr = "198.51.100.2:8080".parse().unwrap();
        let v4 = encode_proxy_header(ProxyProtocol::V2, peer, local);
        assert_eq!(v4.len(), 16 + 12);
        assert_eq!(&v4[..12], &V2_SIG);
        assert_eq!(v4[12], 0x21);
        assert_eq!(v4[13], 0x11);
        assert_eq!(&v4[14..16], &12u16.to_be_bytes());

        let peer6: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let local6: SocketAddr = "[2001:db8::2]:80".parse().unwrap();
        let v6 = encode_proxy_header(ProxyProtocol::V2, peer6, local6);
        assert_eq!(v6.len(), 16 + 36);
        assert_eq!(v6[13], 0x21);
        assert_eq!(&v6[14..16], &36u16.to_be_bytes());
    }
}
