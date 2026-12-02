//! Read/write isolated adaptive token-bucket rate limiter.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::error::{P115Error, Result};
use crate::guard::{Clock, GuardPolicy, OperationKind};

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    rate_per_sec: f64,
    capacity: f64,
    last_refill: Duration,
}

impl TokenBucket {
    fn new(rate_per_sec: f64, capacity: u32, now: Duration) -> Self {
        let cap = f64::from(capacity);
        Self {
            tokens: cap,
            rate_per_sec,
            capacity: cap,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let elapsed = now.saturating_sub(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn try_consume(&mut self, now: Duration) -> std::result::Result<(), Duration> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - self.tokens;
            let wait_secs = (deficit / self.rate_per_sec).max(0.001);
            Err(Duration::from_secs_f64(wait_secs))
        }
    }

    fn reconfigure(&mut self, rate_per_sec: f64, capacity: u32, now: Duration) {
        self.refill(now);
        self.rate_per_sec = rate_per_sec;
        self.capacity = f64::from(capacity);
        self.tokens = self.tokens.min(self.capacity);
    }
}

/// Adaptive read/write-separated rate limiter protecting upstream 115 endpoints.
pub struct AdaptiveRateLimiter {
    read: Mutex<TokenBucket>,
    write: Mutex<TokenBucket>,
    clock: Arc<dyn Clock>,
}

impl AdaptiveRateLimiter {
    /// Creates an [`AdaptiveRateLimiter`] configured from `policy`.
    pub fn new(policy: &GuardPolicy, clock: Arc<dyn Clock>) -> Result<Self> {
        policy.validate()?;
        let now = clock.now_monotonic();
        Ok(Self {
            read: Mutex::new(TokenBucket::new(
                policy.read_qps,
                policy.burst_capacity,
                now,
            )),
            write: Mutex::new(TokenBucket::new(
                policy.write_qps,
                policy.burst_capacity.clamp(1, 2),
                now,
            )),
            clock,
        })
    }

    /// Attempts to consume a token immediately, or returns the wait duration needed.
    pub fn try_acquire(&self, kind: OperationKind) -> std::result::Result<(), Duration> {
        let now = self.clock.now_monotonic();
        let bucket = match kind {
            OperationKind::Read => &self.read,
            OperationKind::Write => &self.write,
        };
        let Ok(mut guard) = bucket.lock() else {
            return Ok(());
        };
        guard.try_consume(now)
    }

    /// Waits asynchronously until a token for `kind` is available and consumes it.
    pub async fn acquire(&self, kind: OperationKind) {
        loop {
            match self.try_acquire(kind) {
                Ok(()) => return,
                Err(wait) => tokio::time::sleep(wait).await,
            }
        }
    }

    /// Updates token-bucket rates and burst capacities dynamically.
    pub fn update_policy(&self, policy: &GuardPolicy) -> Result<()> {
        policy.validate()?;
        let now = self.clock.now_monotonic();
        {
            let mut read = self
                .read
                .lock()
                .map_err(|_| P115Error::Transport("read limiter lock poisoned".to_owned()))?;
            read.reconfigure(policy.read_qps, policy.burst_capacity, now);
        }
        {
            let mut write = self
                .write
                .lock()
                .map_err(|_| P115Error::Transport("write limiter lock poisoned".to_owned()))?;
            write.reconfigure(policy.write_qps, policy.burst_capacity.clamp(1, 2), now);
        }
        Ok(())
    }
}
