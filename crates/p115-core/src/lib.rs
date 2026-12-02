//! Core domain primitives, error definitions, client identity enums, and
//! anti-risk-control guard contracts for `p115-rs`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unified error type returned across `p115-rs` crates.
#[derive(Debug, Error)]
pub enum P115Error {
    /// Upstream rate-limit or risk-control circuit breaker is currently open.
    #[error("p115 risk-control circuit is open until epoch_sec={reopen_at_epoch_sec:?}: {reason}")]
    CircuitOpen {
        reopen_at_epoch_sec: Option<i64>,
        reason: String,
    },

    /// Upstream returned HTTP 429 or 403 risk-control signal.
    #[error("p115 rate limited or forbidden (status={status})")]
    RateLimited { status: u16 },

    /// Upstream requested interactive verification (errno 911).
    #[error("p115 captcha verification required (errno=911)")]
    CaptchaRequired,

    /// Session cookie or OAuth credential expired and cannot self-heal.
    #[error("p115 session expired or invalid (code={code:?})")]
    SessionExpired { code: Option<i64> },

    /// Invalid input argument or protocol payload.
    #[error("invalid argument: {0}")]
    InvalidInput(String),

    /// Cryptographic or pickcode encoding/decoding error.
    #[error("cipher error: {0}")]
    Cipher(String),

    /// Transport or upstream API failure.
    #[error("transport error: {0}")]
    Transport(String),
}

/// Supported 115 login endpoints (`ssoent` client codes) for multi-session isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientApp {
    Web,
    Ios,
    Ios115,
    Android,
    Android115,
    Ipad,
    Ipad115,
    Tv,
    AppleTv,
    QAndroid,
    QIos,
    QIpad,
    OsWindows,
    OsMac,
    OsLinux,
    WechatMini,
    AlipayMini,
    Harmony,
}

impl ClientApp {
    /// Returns the 115 `ssoent` identifier corresponding to this client app.
    #[must_use]
    pub const fn ssoent(self) -> &'static str {
        match self {
            Self::Web => "A1",
            Self::Ios => "D1",
            Self::Ios115 => "D3",
            Self::Android => "F1",
            Self::Android115 => "F3",
            Self::Ipad => "H1",
            Self::Ipad115 => "H3",
            Self::Tv => "I1",
            Self::AppleTv => "I2",
            Self::QAndroid => "M1",
            Self::QIos => "N1",
            Self::QIpad => "O1",
            Self::OsWindows => "P1",
            Self::OsMac => "P2",
            Self::OsLinux => "P3",
            Self::WechatMini => "R1",
            Self::AlipayMini => "R2",
            Self::Harmony => "S1",
        }
    }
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

/// Observer hook implemented by host applications (e.g., Meridian) to persist or broadcast guard transitions.
#[async_trait]
pub trait GuardObserver: Send + Sync {
    async fn on_state_changed(&self, event: GuardEvent);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_app_and_guard_defaults_match_spec() {
        assert_eq!(ClientApp::Web.ssoent(), "A1");
        assert_eq!(ClientApp::AppleTv.ssoent(), "I2");
        assert_eq!(GuardPolicy::default().open_cooldown_sec, 86_400);
    }
}
