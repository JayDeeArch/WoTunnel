use ipnet::IpNet;
use std::net::IpAddr;

use crate::common::canonicalize_ip;

/// Check whether `ip` passes a rule's source CIDR allowlist.
/// An empty allowlist allows all sources.
pub fn source_ip_allowed(allow_cidrs: &[IpNet], ip: IpAddr) -> bool {
    if allow_cidrs.is_empty() {
        return true;
    }
    let ip = canonicalize_ip(ip);
    allow_cidrs.iter().any(|net| net_contains(net, ip))
}

pub fn net_contains(net: &IpNet, ip: IpAddr) -> bool {
    let ip = canonicalize_ip(ip);
    let normalized = match net {
        IpNet::V6(v6) => {
            if let Some(v4) = v6.addr().to_ipv4_mapped() {
                let prefix = v6.prefix_len().saturating_sub(96);
                match ipnet::Ipv4Net::new(v4, prefix) {
                    Ok(n) => IpNet::V4(n),
                    Err(_) => *net,
                }
            } else {
                *net
            }
        }
        v4 => *v4,
    };
    normalized.contains(&ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_allowlist_canonicalizes_v4_mapped() {
        let cidrs: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(source_ip_allowed(
            &cidrs,
            "::ffff:10.1.2.3".parse().unwrap()
        ));
        assert!(!source_ip_allowed(
            &cidrs,
            "::ffff:192.168.1.1".parse().unwrap()
        ));
        assert!(source_ip_allowed(&[], "1.2.3.4".parse().unwrap()));
    }
}
