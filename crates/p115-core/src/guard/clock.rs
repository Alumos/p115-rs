//! Monotonic and wall-clock time abstraction for deterministic guard testing.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Time source abstraction used by rate limiters, circuit breakers, and caches.
pub trait Clock: Send + Sync {
    /// Returns elapsed monotonic time relative to clock initialization.
    fn now_monotonic(&self) -> Duration;

    /// Returns current Unix epoch timestamp in seconds.
    fn now_epoch_sec(&self) -> i64;
}

/// Production wall + monotonic clock backed by `std::time`.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// Creates a new [`SystemClock`] anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_monotonic(&self) -> Duration {
        self.origin.elapsed()
    }

    fn now_epoch_sec(&self) -> i64 {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        i64::try_from(secs).unwrap_or(i64::MAX)
    }
}

/// Deterministic clock for fast, race-free unit and integration tests.
#[derive(Debug)]
pub struct ManualClock {
    monotonic_ms: AtomicU64,
    epoch_sec: AtomicI64,
}

impl ManualClock {
    /// Initializes a [`ManualClock`] at the given Unix epoch seconds.
    #[must_use]
    pub const fn new(initial_epoch_sec: i64) -> Self {
        Self {
            monotonic_ms: AtomicU64::new(0),
            epoch_sec: AtomicI64::new(initial_epoch_sec),
        }
    }

    /// Advances both monotonic and wall-clock timestamps by `delta`.
    pub fn advance(&self, delta: Duration) {
        let add_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        self.monotonic_ms.fetch_add(add_ms, Ordering::SeqCst);
        let add_secs = i64::try_from(delta.as_secs()).unwrap_or(i64::MAX);
        self.epoch_sec.fetch_add(add_secs, Ordering::SeqCst);
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new(1_700_000_000)
    }
}

impl Clock for ManualClock {
    fn now_monotonic(&self) -> Duration {
        Duration::from_millis(self.monotonic_ms.load(Ordering::SeqCst))
    }

    fn now_epoch_sec(&self) -> i64 {
        self.epoch_sec.load(Ordering::SeqCst)
    }
}
