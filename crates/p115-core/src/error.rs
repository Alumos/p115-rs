//! Unified error definitions across `p115-rs`.

use thiserror::Error;

/// Convenience result alias using [`P115Error`].
pub type Result<T> = std::result::Result<T, P115Error>;

/// Unified, cloneable error type returned across `p115-rs` crates.
///
/// Cloning support ensures [`crate::guard::Singleflight`] can fan out the exact
/// error reason to all waiting callers without lossy stringification.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum P115Error {
    /// Upstream rate-limit or risk-control circuit breaker is currently open.
    #[error("p115 risk-control circuit is open until epoch_sec={reopen_at_epoch_sec:?}: {reason}")]
    CircuitOpen {
        reopen_at_epoch_sec: Option<i64>,
        reason: String,
    },

    /// Upstream returned HTTP 429 or 403 risk-control signal.
    #[error(
        "p115 rate limited or forbidden (status={status}, retry_after_sec={retry_after_sec:?})"
    )]
    RateLimited {
        status: u16,
        retry_after_sec: Option<u64>,
    },

    /// Upstream requested interactive verification (`errno=911`).
    #[error("p115 captcha verification required (errno=911)")]
    CaptchaRequired,

    /// Session cookie or OAuth credential expired and cannot self-heal.
    #[error("p115 session expired or invalid (code={code:?}): {message}")]
    SessionExpired { code: Option<i64>, message: String },

    /// Upstream returned a structured non-zero business API error.
    #[error("p115 api error (code={code}): {message}")]
    ApiError { code: i64, message: String },

    /// Requested directory does not exist or upstream silently fell back to root (`cid=0`).
    #[error("p115 directory not found or fell back to root (cid={cid})")]
    DirectoryNotFound { cid: u64 },

    /// Attempted to move files or directories into the root directory (`cid=0`).
    #[error("moving entries into 115 root directory (cid=0) is forbidden by safety guardrail")]
    RootMoveForbidden,

    /// Invalid input argument or protocol payload.
    #[error("invalid argument: {0}")]
    InvalidInput(String),

    /// Cryptographic or pickcode encoding/decoding error.
    #[error("cipher error: {0}")]
    Cipher(String),

    /// Transport or upstream HTTP failure.
    #[error("transport error: {0}")]
    Transport(String),
}

impl P115Error {
    /// Returns `true` when the error represents a transient condition safe to retry.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport(_) | Self::RateLimited { status: 429, .. }
        )
    }

    /// Returns `true` when the error indicates upstream risk-control pressure.
    #[must_use]
    pub const fn is_risk_signal(&self) -> bool {
        matches!(
            self,
            Self::CircuitOpen { .. } | Self::RateLimited { .. } | Self::CaptchaRequired
        )
    }
}
