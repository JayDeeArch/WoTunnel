use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

use crate::common::canonicalize_ip;
use crate::common::cidr::net_contains;
use crate::config::AclConfig;

#[derive(Debug, Clone)]
pub struct TargetAcl {
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
}

#[derive(Debug, thiserror::Error)]
pub enum AclResolveError {
    #[error("DNS resolution failed for {host}:{port}: {message}")]
    DnsFailed {
        host: String,
        port: u16,
        message: String,
    },
    #[error("all resolved addresses for {host}:{port} were denied by client target ACL")]
    DeniedByAcl { host: String, port: u16 },
}

impl TargetAcl {
    pub fn from_config(cfg: &AclConfig) -> Self {
        Self {
            allow: cfg.allow_targets.clone(),
            deny: cfg.deny_targets.clone(),
        }
    }

    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        if self.deny.iter().any(|net| net_contains(net, ip)) {
            return false;
        }
        self.allow.iter().any(|net| net_contains(net, ip))
    }

    /// Resolve `host:port` once, filter all resulting addresses against the ACL,
    /// and return only permitted `SocketAddr`s so callers never re-resolve a hostname.
    pub async fn resolve_and_filter(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, AclResolveError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ip = canonicalize_ip(ip);
            if self.is_ip_allowed(ip) {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            return Err(AclResolveError::DeniedByAcl {
                host: host.to_owned(),
                port,
            });
        }

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| AclResolveError::DnsFailed {
                host: host.to_owned(),
                port,
                message: e.to_string(),
            })?
            .map(|addr| SocketAddr::new(canonicalize_ip(addr.ip()), addr.port()))
            .collect();

        if resolved.is_empty() {
            return Err(AclResolveError::DnsFailed {
                host: host.to_owned(),
                port,
                message: "DNS returned zero addresses".into(),
            });
        }

        let allowed: Vec<SocketAddr> = resolved
            .into_iter()
            .filter(|addr| self.is_ip_allowed(addr.ip()))
            .collect();

        if allowed.is_empty() {
            return Err(AclResolveError::DeniedByAcl {
                host: host.to_owned(),
                port,
            });
        }

        Ok(allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_acl_allows_lan_and_blocks_public_and_metadata() {
        let acl = TargetAcl::from_config(&AclConfig::default());
        assert!(acl.is_ip_allowed("127.0.0.1".parse().unwrap()));
        assert!(acl.is_ip_allowed("::1".parse().unwrap()));
        assert!(acl.is_ip_allowed("192.168.1.50".parse().unwrap()));
        assert!(acl.is_ip_allowed("10.0.0.5".parse().unwrap()));
        assert!(acl.is_ip_allowed("172.16.5.4".parse().unwrap()));
        assert!(acl.is_ip_allowed("::ffff:127.0.0.1".parse().unwrap()));

        // Cloud metadata & link-local blocked
        assert!(!acl.is_ip_allowed("169.254.169.254".parse().unwrap()));
        assert!(!acl.is_ip_allowed("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!acl.is_ip_allowed("fe80::1".parse().unwrap()));

        // Arbitrary public IP blocked
        assert!(!acl.is_ip_allowed("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn deny_overrides_broad_allow() {
        let cfg = AclConfig {
            allow_targets: vec!["0.0.0.0/0".parse().unwrap()],
            deny_targets: vec!["169.254.0.0/16".parse().unwrap()],
        };
        let acl = TargetAcl::from_config(&cfg);
        assert!(acl.is_ip_allowed("8.8.8.8".parse().unwrap()));
        assert!(!acl.is_ip_allowed("169.254.169.254".parse().unwrap()));
    }
}
