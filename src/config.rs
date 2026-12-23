use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::proto::{Proto, ProxyProtocol};

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    #[default]
    SelfSigned,
    Files,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToken<'a> {
    pub client_id: &'a str,
    pub secret: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("token must start with 'plk_'")]
    MissingPrefix,
    #[error("token must have format 'plk_<client_id>_<secret>'")]
    InvalidStructure,
    #[error("client_id must be non-empty ASCII alphanumeric")]
    InvalidClientId,
    #[error("token secret is empty or contains invalid characters")]
    InvalidSecret,
}

pub fn parse_client_token(token: &str) -> Result<ParsedToken<'_>, TokenError> {
    let rest = token
        .strip_prefix("plk_")
        .ok_or(TokenError::MissingPrefix)?;
    let (client_id, secret) = rest.split_once('_').ok_or(TokenError::InvalidStructure)?;
    if client_id.is_empty() || !client_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TokenError::InvalidClientId);
    }
    if secret.len() < 16
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TokenError::InvalidSecret);
    }
    Ok(ParsedToken { client_id, secret })
}

pub fn hash_token(raw_token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hasher.finalize().into()
}

pub fn generate_client_token(client_id: &str) -> Result<String, TokenError> {
    use base64::Engine;
    use rand::RngCore;
    if client_id.is_empty() || !client_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TokenError::InvalidClientId);
    }
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(format!("plk_{client_id}_{secret}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn parse(spec: &str) -> Result<Self, ConfigError> {
        let s = spec.trim();
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| ConfigError::InvalidPortRange(spec.to_owned()))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| ConfigError::InvalidPortRange(spec.to_owned()))?;
            if start == 0 || start > end {
                return Err(ConfigError::InvalidPortRange(spec.to_owned()));
            }
            Ok(Self { start, end })
        } else {
            let port: u16 = s
                .parse()
                .map_err(|_| ConfigError::InvalidPortRange(spec.to_owned()))?;
            if port == 0 {
                return Err(ConfigError::InvalidPortRange(spec.to_owned()));
            }
            Ok(Self {
                start: port,
                end: port,
            })
        }
    }

    pub fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[derive(Debug, Clone)]
pub struct PortPolicy {
    allow: Vec<PortRange>,
    deny: Vec<PortRange>,
    reserved: HashSet<u16>,
}

impl PortPolicy {
    pub fn from_specs(
        allow_specs: &[String],
        deny_specs: &[String],
        reserved_ports: impl IntoIterator<Item = u16>,
    ) -> Result<Self, ConfigError> {
        let allow = allow_specs
            .iter()
            .map(|s| PortRange::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny_specs
            .iter()
            .map(|s| PortRange::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            allow,
            deny,
            reserved: reserved_ports.into_iter().collect(),
        })
    }

    pub fn is_allowed(&self, port: u16) -> bool {
        if port == 0 || self.reserved.contains(&port) {
            return false;
        }
        if self.deny.iter().any(|r| r.contains(port)) {
            return false;
        }
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|r| r.contains(port))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse TOML config {path}: {source}")]
    ParseToml {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("invalid port range '{0}'")]
    InvalidPortRange(String),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

// ============================================================================
// Server config
// ============================================================================

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    pub server: ServerCoreConfig,
    pub tls: TlsConfig,
    pub web: WebConfig,
    pub https_proxy: HttpsProxyConfig,
    pub ports: PortsConfig,
    pub limits: LimitsConfig,
    pub clients: Vec<StaticClientConfig>,
    pub forwards: Vec<StaticForwardConfig>,
    pub https_routes: Vec<StaticHttpsRouteConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerCoreConfig {
    pub control_bind: SocketAddr,
    pub data_dir: PathBuf,
    pub worker_threads: usize,
    pub shutdown_grace_secs: u64,
    pub log_format: LogFormat,
}

impl Default for ServerCoreConfig {
    fn default() -> Self {
        Self {
            control_bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 7000)),
            data_dir: PathBuf::from("data"),
            worker_threads: 0,
            shutdown_grace_secs: 5,
            log_format: LogFormat::Pretty,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TlsConfig {
    pub mode: TlsMode,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            mode: TlsMode::SelfSigned,
            cert_path: None,
            key_path: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WebConfig {
    pub bind: SocketAddr,
    pub behind_tls_proxy: bool,
    pub trusted_proxies: Vec<IpNet>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7001)),
            behind_tls_proxy: false,
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpsProxyConfig {
    pub enabled: bool,
    pub https_bind: SocketAddr,
    pub http_bind: Option<SocketAddr>,
    pub tls: TlsConfig,
    pub self_signed_hosts: Vec<String>,
    pub max_conns_per_route_default: u32,
}

impl Default for HttpsProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            https_bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 443)),
            http_bind: Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 80))),
            tls: TlsConfig::default(),
            self_signed_hosts: vec!["localhost".into()],
            max_conns_per_route_default: 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct PortsConfig {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            allow: vec!["1024-65535".into(), "80".into(), "443".into()],
            deny: vec!["7000".into(), "7001".into()],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub max_conns_per_rule_default: u32,
    pub max_udp_flows_per_rule: u32,
    pub max_mux_streams_per_client: usize,
    pub max_preauth_conns: usize,
    pub dial_timeout_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_conns_per_rule_default: 2048,
            max_udp_flows_per_rule: 4096,
            max_mux_streams_per_client: 8192,
            max_preauth_conns: 128,
            dial_timeout_secs: 8,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StaticClientConfig {
    pub id: String,
    pub name: String,
    pub token: SecretString,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StaticForwardConfig {
    pub id: String,
    pub client_id: String,
    #[serde(default)]
    pub name: String,
    pub proto: Proto,
    #[serde(default = "default_bind_ip")]
    pub bind_addr: IpAddr,
    pub public_port: u16,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub proxy_protocol: ProxyProtocol,
    #[serde(default)]
    pub allow_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub max_conns: Option<u32>,
    #[serde(default)]
    pub udp_idle_secs: Option<u32>,
    #[serde(default)]
    pub unbind_when_offline: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StaticHttpsRouteConfig {
    pub id: String,
    pub client_id: String,
    #[serde(default)]
    pub name: String,
    pub hostname: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub allow_cidrs: Vec<IpNet>,
    #[serde(default = "default_true")]
    pub preserve_host: bool,
    #[serde(default)]
    pub max_conns: Option<u32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl StaticForwardConfig {
    pub fn to_wire_rule(
        &self,
        default_max_conns: u32,
        default_udp_idle_secs: u32,
    ) -> crate::proto::Rule {
        crate::proto::Rule {
            id: self.id.clone(),
            proto: self.proto,
            target_host: self.target_host.clone(),
            target_port: self.target_port,
            proxy_protocol: self.proxy_protocol,
            udp_idle_secs: self.udp_idle_secs.unwrap_or(default_udp_idle_secs),
            max_conns: self.max_conns.unwrap_or(default_max_conns),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_bind_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

/// Normalize and validate an HTTPS reverse proxy hostname (exact host such as
/// `app.example.com` or single-label wildcard such as `*.example.com`).
pub fn normalize_and_validate_hostname(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("hostname must be 1..=253 characters".into());
    }

    let (is_wildcard, base) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed.as_str()),
    };

    let labels: Vec<&str> = base.split('.').collect();
    if is_wildcard && labels.len() < 2 {
        return Err("wildcard hostname must include a parent domain (e.g. '*.example.com')".into());
    }

    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in hostname '{raw}'"));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(format!(
                "hostname label '{label}' cannot start or end with '-'"
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(format!("hostname '{raw}' contains invalid characters"));
        }
    }

    Ok(trimmed)
}

impl ServerConfig {
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        Self::load_with_strict(path, false)
    }

    pub fn load_with_strict(path: Option<&Path>, strict: bool) -> Result<Self, ConfigError> {
        let mut cfg = match path {
            Some(p) => load_toml_file(p, strict)?,
            None => Self::default(),
        };
        cfg.apply_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env(&mut self) -> Result<(), ConfigError> {
        if let Ok(v) = std::env::var("PORTLINK_CONTROL_BIND") {
            self.server.control_bind = v
                .parse()
                .map_err(|e| ConfigError::Validation(format!("PORTLINK_CONTROL_BIND: {e}")))?;
        }
        if let Ok(v) = std::env::var("PORTLINK_DATA_DIR") {
            self.server.data_dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("PORTLINK_WEB_BIND") {
            self.web.bind = v
                .parse()
                .map_err(|e| ConfigError::Validation(format!("PORTLINK_WEB_BIND: {e}")))?;
        }
        if let Ok(v) = std::env::var("PORTLINK_BEHIND_TLS_PROXY") {
            self.web.behind_tls_proxy = match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => {
                    return Err(ConfigError::Validation(format!(
                        "PORTLINK_BEHIND_TLS_PROXY must be boolean, got '{v}'"
                    )));
                }
            };
        }
        if let Some(threads) = parse_env_usize("PORTLINK_WORKER_THREADS")? {
            self.server.worker_threads = threads;
        }
        if let Some(fmt) = parse_env_log_format("PORTLINK_LOG_FORMAT")? {
            self.server.log_format = fmt;
        }
        Ok(())
    }

    pub fn reserved_ports(&self) -> Vec<u16> {
        let mut ports = vec![self.server.control_bind.port(), self.web.bind.port()];
        if self.https_proxy.enabled {
            ports.push(self.https_proxy.https_bind.port());
            if let Some(http_bind) = self.https_proxy.http_bind {
                ports.push(http_bind.port());
            }
        }
        ports
    }

    pub fn port_policy(&self) -> Result<PortPolicy, ConfigError> {
        PortPolicy::from_specs(&self.ports.allow, &self.ports.deny, self.reserved_ports())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut listeners = vec![
            ("server.control_bind", self.server.control_bind),
            ("web.bind", self.web.bind),
        ];
        if self.https_proxy.enabled {
            listeners.push(("https_proxy.https_bind", self.https_proxy.https_bind));
            if let Some(bind) = self.https_proxy.http_bind {
                listeners.push(("https_proxy.http_bind", bind));
            }
        }
        for (index, (name, bind)) in listeners.iter().enumerate() {
            for (other_name, other_bind) in &listeners[..index] {
                // Port zero requests separate ephemeral ports from the OS.
                if bind.port() != 0
                    && bind.port() == other_bind.port()
                    && ips_conflict(bind.ip(), other_bind.ip())
                {
                    return Err(ConfigError::Validation(format!(
                        "{name} ({bind}) conflicts with {other_name} ({other_bind})"
                    )));
                }
            }
        }
        if self.tls.mode == TlsMode::Files
            && (self.tls.cert_path.is_none() || self.tls.key_path.is_none())
        {
            return Err(ConfigError::Validation(
                "tls.cert_path and tls.key_path are required when tls.mode = 'files'".into(),
            ));
        }

        if self.https_proxy.enabled
            && self.https_proxy.tls.mode == TlsMode::Files
            && (self.https_proxy.tls.cert_path.is_none() || self.https_proxy.tls.key_path.is_none())
        {
            return Err(ConfigError::Validation(
                "https_proxy.tls.cert_path and https_proxy.tls.key_path are required when https_proxy.tls.mode = 'files'".into(),
            ));
        }

        let policy = self.port_policy()?;

        let mut client_ids = HashSet::new();
        for c in &self.clients {
            if c.id.is_empty() || !c.id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(ConfigError::Validation(format!(
                    "client id '{}' must be non-empty ASCII alphanumeric",
                    c.id
                )));
            }
            if !client_ids.insert(&c.id) {
                return Err(ConfigError::Validation(format!(
                    "duplicate static client id '{}'",
                    c.id
                )));
            }
            let parsed = parse_client_token(c.token.expose()).map_err(|e| {
                ConfigError::Validation(format!("invalid token for client '{}': {e}", c.id))
            })?;
            if parsed.client_id != c.id {
                return Err(ConfigError::Validation(format!(
                    "token client_id '{}' does not match client.id '{}'",
                    parsed.client_id, c.id
                )));
            }
        }

        let mut rule_ids = HashSet::new();
        let mut active_bindings: Vec<(IpAddr, u16, Proto)> = Vec::new();
        for f in &self.forwards {
            if f.id.is_empty() {
                return Err(ConfigError::Validation("forward id cannot be empty".into()));
            }
            if !rule_ids.insert(&f.id) {
                return Err(ConfigError::Validation(format!(
                    "duplicate forward id '{}'",
                    f.id
                )));
            }
            if !client_ids.contains(&f.client_id) {
                return Err(ConfigError::Validation(format!(
                    "forward '{}' references unknown client '{}'",
                    f.id, f.client_id
                )));
            }
            if !policy.is_allowed(f.public_port) {
                return Err(ConfigError::Validation(format!(
                    "forward '{}' port {} is denied by port policy",
                    f.id, f.public_port
                )));
            }
            if f.target_port == 0 || f.target_host.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "forward '{}' has invalid target {}:{}",
                    f.id, f.target_host, f.target_port
                )));
            }
            if f.enabled {
                for &(ip, port, proto) in &active_bindings {
                    if port == f.public_port
                        && proto.overlaps(f.proto)
                        && ips_conflict(ip, f.bind_addr)
                    {
                        return Err(ConfigError::Validation(format!(
                            "forward '{}' ({}:{} {}) conflicts with an existing listener",
                            f.id, f.bind_addr, f.public_port, f.proto
                        )));
                    }
                }
                active_bindings.push((f.bind_addr, f.public_port, f.proto));
            }
        }

        let mut route_hostnames = HashSet::new();
        for r in &self.https_routes {
            if r.id.is_empty() {
                return Err(ConfigError::Validation(
                    "https_route id cannot be empty".into(),
                ));
            }
            if !rule_ids.insert(&r.id) {
                return Err(ConfigError::Validation(format!(
                    "duplicate rule/route id '{}'",
                    r.id
                )));
            }
            if !client_ids.contains(&r.client_id) {
                return Err(ConfigError::Validation(format!(
                    "https_route '{}' references unknown client '{}'",
                    r.id, r.client_id
                )));
            }
            let normalized = normalize_and_validate_hostname(&r.hostname)
                .map_err(|e| ConfigError::Validation(format!("https_route '{}': {e}", r.id)))?;
            if !route_hostnames.insert(normalized.clone()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate https_route hostname '{normalized}'"
                )));
            }
            if r.target_port == 0 || r.target_host.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "https_route '{}' has invalid target {}:{}",
                    r.id, r.target_host, r.target_port
                )));
            }
        }
        Ok(())
    }
}

pub fn ips_conflict(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.is_unspecified() || vb.is_unspecified(),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.is_unspecified() || vb.is_unspecified(),
        (IpAddr::V6(v6), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

// ============================================================================
// Client config
// ============================================================================

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientConfig {
    pub client: ClientCoreConfig,
    pub acl: AclConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientCoreConfig {
    pub server: String,
    pub token: SecretString,
    pub server_fingerprint: Option<String>,
    pub worker_threads: usize,
    pub dial_timeout_secs: u64,
    pub exit_on_revoke: bool,
    pub log_format: LogFormat,
    /// Automatically discover locally running listening services on this client
    /// machine and send port-forwarding propositions to the server.
    /// Strictly inspects local OS socket tables; never scans other network devices.
    pub discovery_enabled: bool,
    /// Interval in seconds between local service discovery checks.
    pub discovery_interval_secs: u64,
    /// Include locally listening UDP services in discovery propositions.
    pub discovery_include_udp: bool,
}

impl Default for ClientCoreConfig {
    fn default() -> Self {
        Self {
            server: SocketAddr::from((Ipv4Addr::LOCALHOST, 7000)).to_string(),
            token: SecretString::default(),
            server_fingerprint: None,
            worker_threads: 2,
            dial_timeout_secs: 8,
            exit_on_revoke: false,
            log_format: LogFormat::Pretty,
            discovery_enabled: true,
            discovery_interval_secs: 15,
            discovery_include_udp: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AclConfig {
    pub allow_targets: Vec<IpNet>,
    pub deny_targets: Vec<IpNet>,
}

impl Default for AclConfig {
    fn default() -> Self {
        Self {
            allow_targets: vec![
                "127.0.0.0/8".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap(),
                "172.16.0.0/12".parse().unwrap(),
                "192.168.0.0/16".parse().unwrap(),
                "fc00::/7".parse().unwrap(),
            ],
            deny_targets: vec![
                "169.254.0.0/16".parse().unwrap(),
                "fe80::/10".parse().unwrap(),
            ],
        }
    }
}

impl ClientConfig {
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        Self::load_with_strict(path, false)
    }

    pub fn load_with_strict(path: Option<&Path>, strict: bool) -> Result<Self, ConfigError> {
        let mut cfg = match path {
            Some(p) => load_toml_file(p, strict)?,
            None => Self::default(),
        };
        cfg.apply_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env(&mut self) -> Result<(), ConfigError> {
        if let Ok(v) = std::env::var("PORTLINK_SERVER") {
            self.client.server = v;
        }
        if let Ok(v) = std::env::var("PORTLINK_TOKEN") {
            self.client.token = SecretString::new(v);
        }
        if let Ok(v) = std::env::var("PORTLINK_SERVER_FINGERPRINT") {
            self.client.server_fingerprint = if v.trim().is_empty() { None } else { Some(v) };
        }
        if let Some(threads) = parse_env_usize("PORTLINK_WORKER_THREADS")? {
            self.client.worker_threads = threads;
        }
        if let Some(fmt) = parse_env_log_format("PORTLINK_LOG_FORMAT")? {
            self.client.log_format = fmt;
        }
        if let Ok(v) = std::env::var("PORTLINK_DISCOVERY_ENABLED") {
            match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => self.client.discovery_enabled = true,
                "false" | "0" | "no" | "off" => self.client.discovery_enabled = false,
                _ => {
                    return Err(ConfigError::Validation(format!(
                        "PORTLINK_DISCOVERY_ENABLED must be a boolean, got '{v}'"
                    )));
                }
            }
        }
        if let Some(secs) = parse_env_usize("PORTLINK_DISCOVERY_INTERVAL_SECS")? {
            self.client.discovery_interval_secs = secs as u64;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.client.server.trim().is_empty() {
            return Err(ConfigError::Validation(
                "client.server cannot be empty".into(),
            ));
        }
        parse_client_token(self.client.token.expose())
            .map_err(|e| ConfigError::Validation(format!("client.token: {e}")))?;
        if let Some(fp) = &self.client.server_fingerprint {
            parse_spki_fingerprint(fp).map_err(ConfigError::Validation)?;
        }
        if self.client.dial_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "client.dial_timeout_secs must be > 0".into(),
            ));
        }
        if self.client.discovery_enabled && self.client.discovery_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "client.discovery_interval_secs must be > 0 when discovery is enabled".into(),
            ));
        }
        Ok(())
    }
}

fn load_toml_file<T: serde::de::DeserializeOwned + Serialize>(
    path: &Path,
    strict: bool,
) -> Result<T, ConfigError> {
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let parse_error = |source| ConfigError::ParseToml {
        path: path.to_path_buf(),
        source: Box::new(source),
    };
    let config: T = toml::from_str(&raw).map_err(parse_error)?;
    let raw: toml::Value = toml::from_str(&raw).map_err(parse_error)?;
    // Both config types serialize every supported TOML field (including
    // populated optional fields). Comparing the parsed input with that
    // representation avoids maintaining a second field-name schema.
    let known = toml::Value::try_from(&config)
        .map_err(|_| ConfigError::Validation("could not inspect configuration keys".into()))?;
    let mut unknown = Vec::new();
    collect_unknown_keys(&raw, &known, "", &mut unknown);
    if !unknown.is_empty() {
        let message = format!(
            "unknown TOML keys in {}: {}",
            path.display(),
            unknown.join(", ")
        );
        if strict {
            return Err(ConfigError::Validation(message));
        }
        // Configs are loaded before tracing is initialized; never log values.
        eprintln!("warning: {message}");
    }
    Ok(config)
}

fn collect_unknown_keys(
    raw: &toml::Value,
    known: &toml::Value,
    prefix: &str,
    unknown: &mut Vec<String>,
) {
    match (raw, known) {
        (toml::Value::Table(raw), toml::Value::Table(known)) => {
            for (key, value) in raw {
                // Debug quoting also escapes control characters in unknown names.
                let key_path = if prefix.is_empty() {
                    format!("{key:?}")
                } else {
                    format!("{prefix}.{key:?}")
                };
                if let Some(known_value) = known.get(key) {
                    collect_unknown_keys(value, known_value, &key_path, unknown);
                } else {
                    unknown.push(key_path);
                }
            }
        }
        (toml::Value::Array(raw), toml::Value::Array(known)) => {
            for (index, (value, known_value)) in raw.iter().zip(known).enumerate() {
                collect_unknown_keys(value, known_value, &format!("{prefix}[{index}]"), unknown);
            }
        }
        _ => {}
    }
}

fn parse_env_usize(name: &str) -> Result<Option<usize>, ConfigError> {
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .map(Some)
            .map_err(|e| ConfigError::Validation(format!("{name}: {e}"))),
        Err(_) => Ok(None),
    }
}

fn parse_env_log_format(name: &str) -> Result<Option<LogFormat>, ConfigError> {
    match std::env::var(name) {
        Ok(v) => match v.to_ascii_lowercase().as_str() {
            "pretty" => Ok(Some(LogFormat::Pretty)),
            "json" => Ok(Some(LogFormat::Json)),
            _ => Err(ConfigError::Validation(format!(
                "{name} must be 'pretty' or 'json', got '{v}'"
            ))),
        },
        Err(_) => Ok(None),
    }
}

pub fn parse_spki_fingerprint(fp: &str) -> Result<[u8; 32], String> {
    let hex_part = fp
        .trim()
        .strip_prefix("sha256:")
        .ok_or_else(|| "fingerprint must start with 'sha256:'".to_owned())?;
    let bytes = hex::decode(hex_part).map_err(|e| format!("invalid hex fingerprint: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "sha256 fingerprint must be 32 bytes (64 hex chars)".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_display() {
        let s = SecretString::new("plk_abc_1234567890abcdef");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(format!("{s:?}"), "SecretString(***)");
        assert_eq!(s.expose(), "plk_abc_1234567890abcdef");
    }

    #[test]
    fn token_generation_and_parsing() {
        let tok = generate_client_token("01JXYZ99").unwrap();
        let parsed = parse_client_token(&tok).unwrap();
        assert_eq!(parsed.client_id, "01JXYZ99");
        assert!(parsed.secret.len() >= 32);

        assert!(parse_client_token("bad_01_secret1234567890").is_err());
        assert!(parse_client_token("plk__secret1234567890abcdef").is_err());
        assert!(parse_client_token("plk_bad!id_secret1234567890abcdef").is_err());
        assert!(parse_client_token("plk_abc_short").is_err());
        assert_eq!(
            parse_client_token("plk_has_underscore_secret12345678")
                .unwrap()
                .client_id,
            "has"
        );
    }

    #[test]
    fn port_policy_enforces_reserved_and_deny_over_allow() {
        let policy = PortPolicy::from_specs(
            &["80".into(), "1024-65535".into()],
            &["8080".into()],
            [7000, 7001],
        )
        .unwrap();
        assert!(policy.is_allowed(80));
        assert!(policy.is_allowed(9000));
        assert!(!policy.is_allowed(22));
        assert!(!policy.is_allowed(8080));
        assert!(!policy.is_allowed(7000));
        assert!(!policy.is_allowed(7001));
    }

    #[test]
    fn forward_overlap_detects_both_and_wildcard_conflicts() {
        let tok = generate_client_token("home1").unwrap();
        let mut cfg = ServerConfig::default();
        cfg.clients.push(StaticClientConfig {
            id: "home1".into(),
            name: "home".into(),
            token: SecretString::new(tok),
            enabled: true,
        });
        cfg.forwards.push(StaticForwardConfig {
            id: "r1".into(),
            client_id: "home1".into(),
            name: "web".into(),
            proto: Proto::Both,
            bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            public_port: 8080,
            target_host: Ipv4Addr::LOCALHOST.to_string(),
            target_port: 80,
            proxy_protocol: ProxyProtocol::Off,
            allow_cidrs: vec![],
            max_conns: None,
            udp_idle_secs: None,
            unbind_when_offline: false,
            enabled: true,
        });
        cfg.forwards.push(StaticForwardConfig {
            id: "r2".into(),
            client_id: "home1".into(),
            name: "tcp-dup".into(),
            proto: Proto::Tcp,
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            public_port: 8080,
            target_host: Ipv4Addr::LOCALHOST.to_string(),
            target_port: 81,
            proxy_protocol: ProxyProtocol::Off,
            allow_cidrs: vec![],
            max_conns: None,
            udp_idle_secs: None,
            unbind_when_offline: false,
            enabled: true,
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn hostname_validation_handles_exact_wildcard_and_rejects_invalid() {
        assert_eq!(
            normalize_and_validate_hostname("App.Example.COM.").unwrap(),
            "app.example.com"
        );
        assert_eq!(
            normalize_and_validate_hostname("*.example.com").unwrap(),
            "*.example.com"
        );
        assert!(normalize_and_validate_hostname("").is_err());
        assert!(normalize_and_validate_hostname("*.com").is_err());
        assert!(normalize_and_validate_hostname("-bad.example.com").is_err());
        assert!(normalize_and_validate_hostname("bad:443").is_err());
        assert!(normalize_and_validate_hostname("bad/path").is_err());
    }

    #[test]
    fn server_validation_detects_conflicting_listeners() {
        let mut cfg = ServerConfig::default();
        cfg.web.bind = "127.0.0.1:7000".parse().unwrap();
        assert!(cfg.validate().is_err());

        cfg.web.bind = "127.0.0.1:7001".parse().unwrap();
        cfg.https_proxy.enabled = true;
        cfg.https_proxy.https_bind = "127.0.0.1:7001".parse().unwrap();
        assert!(cfg.validate().is_err());

        cfg.https_proxy.https_bind = "0.0.0.0:443".parse().unwrap();
        cfg.https_proxy.http_bind = Some("127.0.0.1:443".parse().unwrap());
        assert!(cfg.validate().is_err());

        cfg.https_proxy.http_bind = None;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn distinct_interfaces_and_ephemeral_ports_are_not_conflicts() {
        let mut cfg = ServerConfig::default();
        cfg.server.control_bind = "127.0.0.1:7000".parse().unwrap();
        cfg.web.bind = "127.0.0.2:7000".parse().unwrap();
        assert!(cfg.validate().is_ok());

        cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
        cfg.web.bind = "127.0.0.1:0".parse().unwrap();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn https_proxy_reserves_ports_when_enabled() {
        let mut cfg = ServerConfig::default();
        assert!(cfg.port_policy().unwrap().is_allowed(443));
        cfg.https_proxy.enabled = true;
        assert!(!cfg.port_policy().unwrap().is_allowed(443));
        assert!(!cfg.port_policy().unwrap().is_allowed(80));
    }
}
