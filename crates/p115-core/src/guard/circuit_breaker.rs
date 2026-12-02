//! 24-hour risk-control circuit breaker with 5-minute 429/403 sliding windows and `errno=911` instant trip.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::error::{P115Error, Result};
use crate::guard::{Clock, GuardEvent, GuardObserver, GuardPolicy, GuardState};

const SLIDING_WINDOW: Duration = Duration::from_mins(5);

/// Request execution permit issued by [`CircuitBreaker::before_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbePermit {
    /// Normal request executed while [`GuardState::Closed`].
    Normal,
    /// Controlled probe executed while [`GuardState::HalfOpen`].
    HalfOpenProbe,
}

#[derive(Debug)]
struct BreakerInner {
    policy: GuardPolicy,
    state: GuardState,
    opened_at_mono: Option<Duration>,
    reopen_at_epoch_sec: Option<i64>,
    open_reason: String,
    active_probes: u32,
    probe_successes: u32,
    win_429: VecDeque<Duration>,
    win_403: VecDeque<Duration>,
}

impl BreakerInner {
    fn prune_windows(&mut self, now: Duration) {
        let cutoff = now.saturating_sub(SLIDING_WINDOW);
        while self.win_429.front().is_some_and(|&t| t < cutoff) {
            self.win_429.pop_front();
        }
        while self.win_403.front().is_some_and(|&t| t < cutoff) {
            self.win_403.pop_front();
        }
    }

    fn trip_open(&mut self, now: Duration, epoch_sec: i64, reason: String) -> Option<GuardEvent> {
        let prev = self.state;
        self.state = GuardState::Open;
        self.opened_at_mono = Some(now);
        let cooldown = i64::try_from(self.policy.open_cooldown_sec).unwrap_or(i64::MAX);
        self.reopen_at_epoch_sec = Some(epoch_sec.saturating_add(cooldown));
        self.open_reason.clone_from(&reason);
        self.active_probes = 0;
        self.probe_successes = 0;

        if prev == GuardState::Open {
            None
        } else {
            Some(GuardEvent {
                previous: prev,
                current: GuardState::Open,
                reason,
                occurred_at_epoch_sec: epoch_sec,
            })
        }
    }

    fn release_probe(&mut self, permit: ProbePermit) {
        if permit == ProbePermit::HalfOpenProbe {
            self.active_probes = self.active_probes.saturating_sub(1);
        }
    }
}

/// Deterministic three-state risk-control circuit breaker (`Closed` / `Open` / `HalfOpen`).
pub struct CircuitBreaker {
    inner: Mutex<BreakerInner>,
    clock: Arc<dyn Clock>,
    observer: Arc<dyn GuardObserver>,
}

impl CircuitBreaker {
    /// Creates a new [`CircuitBreaker`] in [`GuardState::Closed`].
    #[must_use]
    pub fn new(
        policy: GuardPolicy,
        clock: Arc<dyn Clock>,
        observer: Arc<dyn GuardObserver>,
    ) -> Self {
        Self {
            inner: Mutex::new(BreakerInner {
                policy,
                state: GuardState::Closed,
                opened_at_mono: None,
                reopen_at_epoch_sec: None,
                open_reason: String::new(),
                active_probes: 0,
                probe_successes: 0,
                win_429: VecDeque::new(),
                win_403: VecDeque::new(),
            }),
            clock,
            observer,
        }
    }

    /// Returns the current circuit-breaker state without advancing cooldown timers.
    #[must_use]
    pub fn state(&self) -> GuardState {
        self.inner
            .lock()
            .map_or(GuardState::Open, |guard| guard.state)
    }

    /// Returns a gate permit if a request is allowed to hit upstream, or [`P115Error::CircuitOpen`].
    pub async fn before_request(&self) -> Result<ProbePermit> {
        let now = self.clock.now_monotonic();
        let epoch_sec = self.clock.now_epoch_sec();

        let (result, event) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| P115Error::Transport("circuit breaker lock poisoned".to_owned()))?;

            let mut maybe_event = None;
            if inner.state == GuardState::Open {
                let cooldown = Duration::from_secs(inner.policy.open_cooldown_sec);
                let elapsed = inner
                    .opened_at_mono
                    .map_or(Duration::ZERO, |opened| now.saturating_sub(opened));
                if elapsed >= cooldown {
                    inner.state = GuardState::HalfOpen;
                    inner.opened_at_mono = None;
                    inner.reopen_at_epoch_sec = None;
                    inner.active_probes = 0;
                    inner.probe_successes = 0;
                    maybe_event = Some(GuardEvent {
                        previous: GuardState::Open,
                        current: GuardState::HalfOpen,
                        reason: "cooldown expired, entering half-open probe window".to_owned(),
                        occurred_at_epoch_sec: epoch_sec,
                    });
                }
            }

            let res = match inner.state {
                GuardState::Closed => Ok(ProbePermit::Normal),
                GuardState::Open => Err(P115Error::CircuitOpen {
                    reopen_at_epoch_sec: inner.reopen_at_epoch_sec,
                    reason: inner.open_reason.clone(),
                }),
                GuardState::HalfOpen => {
                    let used = inner.active_probes.saturating_add(inner.probe_successes);
                    if used < inner.policy.half_open_max_probes {
                        inner.active_probes = inner.active_probes.saturating_add(1);
                        Ok(ProbePermit::HalfOpenProbe)
                    } else {
                        Err(P115Error::CircuitOpen {
                            reopen_at_epoch_sec: None,
                            reason: "half-open probe concurrency limit reached".to_owned(),
                        })
                    }
                }
            };

            (res, maybe_event)
        };

        if let Some(evt) = event {
            self.observer.on_state_changed(evt).await;
        }
        result
    }

    /// Records a healthy upstream response; closes the circuit once enough half-open probes succeed.
    pub async fn record_success(&self, permit: ProbePermit) {
        let epoch_sec = self.clock.now_epoch_sec();
        let event = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            inner.release_probe(permit);
            if inner.state == GuardState::HalfOpen && permit == ProbePermit::HalfOpenProbe {
                inner.probe_successes = inner.probe_successes.saturating_add(1);
                if inner.probe_successes >= inner.policy.half_open_max_probes {
                    inner.state = GuardState::Closed;
                    inner.opened_at_mono = None;
                    inner.reopen_at_epoch_sec = None;
                    inner.open_reason.clear();
                    inner.active_probes = 0;
                    inner.probe_successes = 0;
                    inner.win_429.clear();
                    inner.win_403.clear();
                    Some(GuardEvent {
                        previous: GuardState::HalfOpen,
                        current: GuardState::Closed,
                        reason: "half-open probes succeeded, circuit recovered".to_owned(),
                        occurred_at_epoch_sec: epoch_sec,
                    })
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(evt) = event {
            self.observer.on_state_changed(evt).await;
        }
    }

    /// Evaluates an upstream HTTP status (`429` / `403`) against sliding windows and half-open probe rules.
    pub async fn record_http_status(&self, status: u16, permit: ProbePermit) {
        let now = self.clock.now_monotonic();
        let epoch_sec = self.clock.now_epoch_sec();

        let event = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            inner.release_probe(permit);

            match status {
                429 | 403 => {
                    if inner.state == GuardState::HalfOpen {
                        inner.trip_open(
                            now,
                            epoch_sec,
                            format!("half-open probe received HTTP {status}"),
                        )
                    } else if inner.state == GuardState::Closed {
                        inner.prune_windows(now);
                        if status == 429 {
                            inner.win_429.push_back(now);
                            let count = u32::try_from(inner.win_429.len()).unwrap_or(u32::MAX);
                            let limit = inner.policy.trip_429_in_5m;
                            if limit > 0 && count >= limit {
                                inner.trip_open(
                                    now,
                                    epoch_sec,
                                    format!("HTTP 429 threshold reached ({count}/{limit} in 5m)"),
                                )
                            } else {
                                None
                            }
                        } else {
                            inner.win_403.push_back(now);
                            let count = u32::try_from(inner.win_403.len()).unwrap_or(u32::MAX);
                            let limit = inner.policy.trip_403_in_5m;
                            if limit > 0 && count >= limit {
                                inner.trip_open(
                                    now,
                                    epoch_sec,
                                    format!("HTTP 403 threshold reached ({count}/{limit} in 5m)"),
                                )
                            } else {
                                None
                            }
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };

        if let Some(evt) = event {
            self.observer.on_state_changed(evt).await;
        }
    }

    /// Records a 115 captcha challenge (`errno=911`), immediately tripping to [`GuardState::Open`] if configured.
    pub async fn record_errno_911(&self, permit: ProbePermit) {
        let now = self.clock.now_monotonic();
        let epoch_sec = self.clock.now_epoch_sec();

        let event = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            inner.release_probe(permit);
            if inner.policy.trip_on_911 || inner.state == GuardState::HalfOpen {
                inner.trip_open(
                    now,
                    epoch_sec,
                    "upstream triggered interactive captcha (errno=911)".to_owned(),
                )
            } else {
                None
            }
        };

        if let Some(evt) = event {
            self.observer.on_state_changed(evt).await;
        }
    }

    /// Releases a half-open probe slot when a request fails locally before receiving an HTTP status.
    pub fn record_transport_abort(&self, permit: ProbePermit) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.release_probe(permit);
        }
    }

    /// Manually trips the circuit breaker into [`GuardState::Open`].
    pub async fn trip_manual(&self, reason: impl Into<String>) {
        let now = self.clock.now_monotonic();
        let epoch_sec = self.clock.now_epoch_sec();
        let reason = reason.into();

        let event = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            inner.trip_open(now, epoch_sec, reason)
        };

        if let Some(evt) = event {
            self.observer.on_state_changed(evt).await;
        }
    }

    /// Resets an [`GuardState::Open`] (or [`GuardState::Closed`]) breaker into [`GuardState::HalfOpen`] for probing.
    pub async fn reset_to_half_open(&self) {
        let epoch_sec = self.clock.now_epoch_sec();
        let event = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            let prev = inner.state;
            if prev == GuardState::HalfOpen {
                None
            } else {
                inner.state = GuardState::HalfOpen;
                inner.opened_at_mono = None;
                inner.reopen_at_epoch_sec = None;
                inner.active_probes = 0;
                inner.probe_successes = 0;
                inner.win_429.clear();
                inner.win_403.clear();
                Some(GuardEvent {
                    previous: prev,
                    current: GuardState::HalfOpen,
                    reason: "manual reset to half-open".to_owned(),
                    occurred_at_epoch_sec: epoch_sec,
                })
            }
        };

        if let Some(evt) = event {
            self.observer.on_state_changed(evt).await;
        }
    }

    /// Updates the active [`GuardPolicy`] after validation.
    pub fn update_policy(&self, policy: GuardPolicy) -> Result<()> {
        policy.validate()?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| P115Error::Transport("circuit breaker lock poisoned".to_owned()))?;
        inner.policy = policy;
        Ok(())
    }
}
