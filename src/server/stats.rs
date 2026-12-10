use dashmap::DashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use crate::common::counting_io::ByteCounters;

#[derive(Debug, Default)]
pub struct RuleStats {
    pub bytes: Arc<ByteCounters>,
    pub active_conns: AtomicU64,
    pub total_conns_ok: AtomicU64,
    pub total_conns_offline: AtomicU64,
    pub total_conns_acl_denied: AtomicU64,
    pub total_conns_max_conns: AtomicU64,
    pub total_conns_open_err: AtomicU64,
    pub active_udp_flows: AtomicU64,
    pub total_udp_flows: AtomicU64,
    pub udp_packets_dropped_channel_full: AtomicU64,
    pub udp_packets_dropped_flow_cap: AtomicU64,
    pub udp_packets_dropped_acl: AtomicU64,
}

impl RuleStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            bytes: Arc::new(ByteCounters::default()),
            ..Self::default()
        })
    }
}

#[derive(Debug, Default)]
pub struct ClientStats {
    pub online: AtomicBool,
    pub last_rtt_ms: AtomicU64,
    pub last_seen_unix: AtomicI64,
}

#[derive(Debug, Default)]
pub struct ServerStats {
    pub rules: DashMap<String, Arc<RuleStats>>,
    pub clients: DashMap<String, Arc<ClientStats>>,
}

impl ServerStats {
    pub fn rule(&self, rule_id: &str) -> Arc<RuleStats> {
        self.rules.entry(rule_id.to_owned()).or_default().clone()
    }

    pub fn client(&self, client_id: &str) -> Arc<ClientStats> {
        self.clients
            .entry(client_id.to_owned())
            .or_insert_with(|| Arc::new(ClientStats::default()))
            .clone()
    }

    pub fn active_conn_guard(stats: Arc<RuleStats>) -> ActiveConnGuard {
        stats.active_conns.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard { stats }
    }
}

pub struct ActiveConnGuard {
    stats: Arc<RuleStats>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.stats.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}
