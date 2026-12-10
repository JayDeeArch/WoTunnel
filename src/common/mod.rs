pub mod backoff;
pub mod cidr;
pub mod counting_io;
pub mod proxy_proto;
pub mod sockets;

use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

/// Convert IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4 so
/// CIDR allowlists, client ACLs, and PROXY protocol headers match consistently
/// on dual-stack sockets.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonicalize_ip(addr.ip()), addr.port())
}

pub fn unix_timestamp_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn unix_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6() {
        let mapped: SocketAddr = "[::ffff:192.0.2.10]:443".parse().unwrap();
        assert_eq!(
            canonicalize_addr(mapped),
            "192.0.2.10:443".parse::<SocketAddr>().unwrap()
        );
        let real_v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(canonicalize_ip(real_v6), real_v6);
    }
}
