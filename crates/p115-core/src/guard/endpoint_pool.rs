//! Multi-endpoint health scoring and cooldown failover pool.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::error::{P115Error, Result};
use crate::guard::Clock;

const BASE_COOLDOWN_SEC: u64 = 15;
const MAX_COOLDOWN_SEC: u64 = 300;
const HEALTHY_THRESHOLD: f32 = 80.0;

/// Logical 115 endpoint families for multi-origin rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointClass {
    WebApi,
    ProApi,
    PassportApi,
    CloudDownload,
}

#[derive(Debug)]
struct EndpointHealth {
    url: String,
    score: f32,
    consecutive_failures: u32,
    cooldown_until: Option<Duration>,
}

#[derive(Debug)]
struct PoolInner {
    endpoints: Vec<EndpointHealth>,
    rr_cursor: usize,
}

/// Health-aware multi-domain selector with exponential cooldown backoff.
pub struct EndpointPool {
    inner: Mutex<PoolInner>,
    clock: Arc<dyn Clock>,
}

impl EndpointPool {
    /// Creates an [`EndpointPool`] populated with curated HTTPS defaults for `class`.
    #[must_use]
    pub fn for_class(class: EndpointClass, clock: Arc<dyn Clock>) -> Self {
        let urls: Vec<String> = match class {
            EndpointClass::WebApi => vec![
                "https://webapi.115.com".to_owned(),
                "https://115cdn.com/webapi".to_owned(),
                "https://115vod.com/webapi".to_owned(),
            ],
            EndpointClass::ProApi => vec!["https://proapi.115.com".to_owned()],
            EndpointClass::PassportApi => vec![
                "https://qrcodeapi.115.com".to_owned(),
                "https://passportapi.115.com".to_owned(),
                "https://hnqrcodeapi.115.com".to_owned(),
                "https://hnpassportapi.115.com".to_owned(),
            ],
            EndpointClass::CloudDownload => vec![
                "https://clouddownload.115.com".to_owned(),
                "https://lixian.115.com".to_owned(),
            ],
        };

        Self {
            inner: Mutex::new(PoolInner {
                endpoints: urls
                    .into_iter()
                    .map(|url| EndpointHealth {
                        url,
                        score: 100.0,
                        consecutive_failures: 0,
                        cooldown_until: None,
                    })
                    .collect(),
                rr_cursor: 0,
            }),
            clock,
        }
    }

    /// Creates an [`EndpointPool`] from custom base URLs (must be non-empty).
    pub fn new(urls: Vec<String>, clock: Arc<dyn Clock>) -> Result<Self> {
        let cleaned: Vec<EndpointHealth> = urls
            .into_iter()
            .map(|u| u.trim_end_matches('/').to_owned())
            .filter(|u| !u.is_empty())
            .map(|url| EndpointHealth {
                url,
                score: 100.0,
                consecutive_failures: 0,
                cooldown_until: None,
            })
            .collect();

        if cleaned.is_empty() {
            return Err(P115Error::InvalidInput(
                "endpoint pool requires at least one non-empty URL".to_owned(),
            ));
        }

        Ok(Self {
            inner: Mutex::new(PoolInner {
                endpoints: cleaned,
                rr_cursor: 0,
            }),
            clock,
        })
    }

    /// Selects an available endpoint, round-robining across healthy endpoints and recovering cooled peers.
    #[must_use]
    pub fn select(&self) -> String {
        let now = self.clock.now_monotonic();
        let Ok(mut inner) = self.inner.lock() else {
            return String::new();
        };

        let len = inner.endpoints.len();
        let mut healthy_idx: Option<usize> = None;
        let mut best_idx: Option<usize> = None;
        let mut best_score = f32::NEG_INFINITY;

        for offset in 0..len {
            let idx = (inner.rr_cursor + offset) % len;
            let ep = &mut inner.endpoints[idx];
            if let Some(until) = ep.cooldown_until
                && now >= until
            {
                ep.cooldown_until = None;
                ep.score = ep.score.max(HEALTHY_THRESHOLD);
            }

            if ep.cooldown_until.is_none() {
                if ep.score >= HEALTHY_THRESHOLD && healthy_idx.is_none() {
                    healthy_idx = Some(idx);
                }
                if ep.score > best_score {
                    best_score = ep.score;
                    best_idx = Some(idx);
                }
            }
        }

        let chosen = healthy_idx.or(best_idx).unwrap_or_else(|| {
            inner
                .endpoints
                .iter()
                .enumerate()
                .min_by_key(|(_, ep)| ep.cooldown_until.unwrap_or(Duration::ZERO))
                .map_or(0, |(idx, _)| idx)
        });

        inner.rr_cursor = (chosen + 1) % len;
        inner.endpoints[chosen].url.clone()
    }

    /// Restores health score and clears failure cooldown for `base_url`.
    pub fn report_success(&self, base_url: &str) {
        let normalized = base_url.trim_end_matches('/');
        if let Ok(mut inner) = self.inner.lock()
            && let Some(ep) = inner.endpoints.iter_mut().find(|e| e.url == normalized)
        {
            ep.consecutive_failures = 0;
            ep.cooldown_until = None;
            ep.score = (ep.score + 30.0).clamp(HEALTHY_THRESHOLD, 100.0);
        }
    }

    /// Penalizes `base_url` and places it in exponential cooldown backoff.
    pub fn report_failure(&self, base_url: &str, is_risk_signal: bool) {
        let now = self.clock.now_monotonic();
        let normalized = base_url.trim_end_matches('/');
        if let Ok(mut inner) = self.inner.lock()
            && let Some(ep) = inner.endpoints.iter_mut().find(|e| e.url == normalized)
        {
            ep.consecutive_failures = ep.consecutive_failures.saturating_add(1);
            let penalty = if is_risk_signal { 45.0 } else { 25.0 };
            ep.score = (ep.score - penalty).max(5.0);
            let shift = ep.consecutive_failures.saturating_sub(1).min(5);
            let backoff = BASE_COOLDOWN_SEC
                .saturating_mul(1_u64 << shift)
                .min(MAX_COOLDOWN_SEC);
            ep.cooldown_until = Some(now + Duration::from_secs(backoff));
        }
    }
}
