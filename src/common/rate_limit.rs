use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::common::cidr::canonical_ip;

/// Lightweight per-IP token bucket rate limiter with periodic eviction to keep
/// memory bounded even under spoofed/random source IP floods.
pub struct IpRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_entries: usize,
    buckets: DashMap<IpAddr, Bucket>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

impl IpRateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64, max_entries: usize) -> Self {
        Self {
            capacity,
            refill_per_sec,
            max_entries,
            buckets: DashMap::new(),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        let now = Instant::now();

        if self.buckets.len() > self.max_entries {
            self.prune(now);
        }

        let mut entry = self.buckets.entry(ip).or_insert(Bucket {
            tokens: self.capacity,
            last_refill: now,
        });

        let elapsed = now.saturating_duration_since(entry.last_refill).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        entry.last_refill = now;

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn prune(&self, now: Instant) {
        let stale = Duration::from_secs(60);
        self.buckets
            .retain(|_, b| now.saturating_duration_since(b.last_refill) < stale);
    }
}
