//! Risk-control policies, guard state machine events, and observer traits.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::{P115Error, Result};

/// Operation classification controlling which adaptive rate-limiter bucket is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// Read-only metadata, directory listing, life polling, and 302 link resolution.
    Read,
    /// Mutating operations (mkdir, move, rename, share receive, upload, delete).
    Write,
}

/// Rate-limiting and risk-control circuit breaker policy aligned with `DOC-01B` & `DOC-03`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GuardPolicy {
    pub read_qps: f64,
    pub write_qps: f64,
    pub burst_capacity: u32,
    pub life_poll_interval_sec: u64,
    pub singleflight_ttl_ms: u64,
    pub url_cache_ttl_sec: u64,
    pub trip_429_in_5m: u32,
    pub trip_403_in_5m: u32,
    pub trip_on_911: bool,
    pub open_cooldown_sec: u64,
    pub half_open_max_probes: u32,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            read_qps: 1.5,
            write_qps: 0.4,
            burst_capacity: 3,
            life_poll_interval_sec: 15,
            singleflight_ttl_ms: 1500,
            url_cache_ttl_sec: 900,
            trip_429_in_5m: 3,
            trip_403_in_5m: 2,
            trip_on_911: true,
            open_cooldown_sec: 86_400,
            half_open_max_probes: 2,
        }
    }
}

impl GuardPolicy {
    /// Validates policy bounds so rate limiters and circuit breakers remain well-defined.
    pub fn validate(&self) -> Result<()> {
        if !self.read_qps.is_finite() || self.read_qps <= 0.0 {
            return Err(P115Error::InvalidInput(
                "read_qps must be finite and > 0".to_owned(),
            ));
        }
        if !self.write_qps.is_finite() || self.write_qps <= 0.0 {
            return Err(P115Error::InvalidInput(
                "write_qps must be finite and > 0".to_owned(),
            ));
        }
        if self.burst_capacity == 0 {
            return Err(P115Error::InvalidInput(
                "burst_capacity must be >= 1".to_owned(),
            ));
        }
        if self.half_open_max_probes == 0 {
            return Err(P115Error::InvalidInput(
                "half_open_max_probes must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Circuit-breaker operational state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardState {
    Closed,
    Open,
    HalfOpen,
}

/// Asynchronous state-transition notification emitted by the guard pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardEvent {
    pub previous: GuardState,
    pub current: GuardState,
    pub reason: String,
    pub occurred_at_epoch_sec: i64,
}

/// Observer hook implemented by host applications (e.g., Meridian) to persist
/// or broadcast circuit-breaker state transitions.
#[async_trait]
pub trait GuardObserver: Send + Sync {
    async fn on_state_changed(&self, event: GuardEvent);
}

/// Default no-op [`GuardObserver`] used when no external telemetry sink is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopGuardObserver;

#[async_trait]
impl GuardObserver for NoopGuardObserver {
    async fn on_state_changed(&self, _event: GuardEvent) {}
}
