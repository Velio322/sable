use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_BUCKETS: usize = 50_000;
const PRUNE_INTERVAL_SECS: u64 = 30;

#[derive(Debug, Clone)]
struct Bucket {
    count: u32,
    reset_at: Instant,
}

#[derive(Debug, Clone)]
pub struct RateLimitOutcome {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
}

#[derive(Debug)]
pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
    window: Duration,
    max_requests: u32,
    epoch: Instant,
    last_prune_secs: AtomicU64,
}

impl RateLimiter {
    pub fn new(window: Duration, max_requests: u32) -> Self {
        Self {
            buckets: DashMap::new(),
            window: window.max(Duration::from_millis(1)),
            max_requests: max_requests.max(1),
            epoch: Instant::now(),
            last_prune_secs: AtomicU64::new(0),
        }
    }

    pub fn check(&self, key: &str) -> RateLimitOutcome {
        let now = Instant::now();
        let elapsed_secs = now.saturating_duration_since(self.epoch).as_secs();

        if self.buckets.len() >= MAX_BUCKETS {
            let last = self.last_prune_secs.load(Ordering::Relaxed);
            if elapsed_secs.saturating_sub(last) >= PRUNE_INTERVAL_SECS
                && self
                    .last_prune_secs
                    .compare_exchange(last, elapsed_secs, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            {
                self.buckets.retain(|_, b| b.reset_at > now);
            }
            if self.buckets.len() >= MAX_BUCKETS && !self.buckets.contains_key(key) {
                return RateLimitOutcome {
                    allowed: false,
                    limit: self.max_requests,
                    remaining: 0,
                    reset_secs: self.window.as_secs().max(1),
                };
            }
        }

        let mut entry = self.buckets.entry(key.to_string()).or_insert_with(|| Bucket {
            count: 0,
            reset_at: now + self.window,
        });

        if now >= entry.reset_at {
            entry.count = 0;
            entry.reset_at = now + self.window;
        }

        entry.count = entry.count.saturating_add(1);
        let allowed = entry.count <= self.max_requests;
        let remaining = self.max_requests.saturating_sub(entry.count);
        let reset_secs = entry
            .reset_at
            .saturating_duration_since(now)
            .as_secs()
            .max(1);

        RateLimitOutcome {
            allowed,
            limit: self.max_requests,
            remaining,
            reset_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_caps_bucket_growth_under_flood() {
        let rl = RateLimiter::new(Duration::from_secs(60), 2);
        for i in 0..MAX_BUCKETS {
            let res = rl.check(&format!("ip-{i}"));
            assert!(res.allowed);
        }
        // New uncached key is rejected once table is saturated
        let overflow = rl.check("ip-overflow");
        assert!(!overflow.allowed);
        // Existing cached key still follows normal quota
        let existing = rl.check("ip-0");
        assert!(existing.allowed);
        assert!(!rl.check("ip-0").allowed);
    }
}
