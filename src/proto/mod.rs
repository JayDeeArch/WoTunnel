pub mod codec;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;

pub const PROTO_VER: u16 = 1;
pub const MIN_PROTO_VER: u16 = 1;

pub const PREAUTH_MAX_FRAME: usize = 64 * 1024;
pub const POSTAUTH_MAX_FRAME: usize = 2 * 1024 * 1024;
pub const DATA_HEADER_MAX_FRAME: usize = 4 * 1024;
pub const MAX_UDP_PAYLOAD: usize = 65_507;

pub const HEARTBEAT_INTERVAL_SECS: u16 = 15;
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 45;
pub const DATA_OPEN_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_UDP_IDLE_SECS: u32 = 60;

pub const MAX_DISCOVERED_SERVICES: usize = 256;

pub mod capabilities {
    pub const PROXY_PROTO: u32 = 1 << 0;
    pub const QUIC_DATAGRAMS: u32 = 1 << 1;
    pub const LOCAL_DISCOVERY: u32 = 1 << 2;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Both,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Both => "both",
        }
    }

    pub fn includes_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    pub fn includes_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }

    pub fn overlaps(self, other: Self) -> bool {
        (self.includes_tcp() && other.includes_tcp())
            || (self.includes_udp() && other.includes_udp())
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[default]
    Off,
    V1,
    V2,
}

impl ProxyProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }
}

impl fmt::Display for ProxyProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub proto: Proto,
    pub target_host: String,
    pub target_port: u16,
    pub proxy_protocol: ProxyProtocol,
    pub udp_idle_secs: u32,
    pub max_conns: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleClientState {
    Active,
    Rejected { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelloErrCode {
    AuthFailed,
    ClientDisabled,
    UnsupportedProto,
    TooManySessions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KickReason {
    ReplacedByNewSession,
    TokenRevoked,
    ClientDisabled,
    ServerShutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiscoveredService {
    pub proto: Proto,
    pub bind_addr: String,
    pub target_host: String,
    pub target_port: u16,
    pub suggested_public_port: u16,
    pub suggested_name: String,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
}

impl DiscoveredService {
    pub fn proposition_key(&self) -> String {
        proposition_key(self.proto, &self.target_host, self.target_port)
    }
}

pub fn proposition_key(proto: Proto, target_host: &str, target_port: u16) -> String {
    format!("{}:{}:{}", proto.as_str(), target_host.trim(), target_port)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMsg {
    Hello {
        proto_ver: u16,
        min_proto_ver: u16,
        token: String,
        client_version: String,
        os: String,
        arch: String,
        capabilities: u32,
    },
    HelloOk {
        session_id: String,
        client_id: String,
        server_proto_ver: u16,
        heartbeat_secs: u16,
        server_time_unix: i64,
    },
    HelloErr {
        code: HelloErrCode,
        message: String,
    },
    SyncRules {
        generation: u64,
        rules: Vec<Rule>,
    },
    RuleAdded {
        generation: u64,
        rule: Rule,
    },
    RuleUpdated {
        generation: u64,
        rule: Rule,
    },
    RuleRemoved {
        generation: u64,
        rule_id: String,
    },
    RuleStatus {
        rule_id: String,
        state: RuleClientState,
    },
    Ping {
        seq: u64,
        sent_at_ms: u64,
    },
    Pong {
        seq: u64,
        echoed_at_ms: u64,
    },
    Kick {
        reason: KickReason,
    },
    DiscoveredServices {
        services: Vec<DiscoveredService>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenErrCode {
    Refused,
    Timeout,
    DnsFailed,
    DeniedByAcl,
    RuleNotFound,
    TooManyStreams,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenRequest {
    Tcp {
        rule_id: String,
        peer: SocketAddr,
        local: SocketAddr,
        proxy_protocol: ProxyProtocol,
    },
    Udp {
        rule_id: String,
        peer: SocketAddr,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenResponse {
    Ok,
    Err { code: OpenErrCode },
}
