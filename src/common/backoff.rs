use rand::Rng;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    current: Duration,
}

impl Backoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            current: base,
        }
    }

    pub fn next_delay(&mut self) -> Duration {
        let cap = self.current.min(self.max);
        let cap_ms = cap.as_millis().max(1) as u64;
        // Equal jitter: [cap/2, cap]
        let half = cap_ms / 2;
        let jittered = half + rand::thread_rng().gen_range(0..=cap_ms.saturating_sub(half));
        self.current = self.current.saturating_mul(2).min(self.max);
        Duration::from_millis(jittered)
    }

    pub fn reset(&mut self) {
        self.current = self.base;
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(Duration::from_secs(1), Duration::from_secs(60))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(8));
        for _ in 0..10 {
            let d = b.next_delay();
            assert!(d <= Duration::from_secs(8));
        }
        b.reset();
        let d = b.next_delay();
        assert!(d <= Duration::from_secs(1));
    }
}
