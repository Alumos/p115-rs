//! Singleflight request coalescing with optional positive-result micro-TTL caching.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::watch;

use crate::error::{P115Error, Result};
use crate::guard::Clock;

enum Slot<V> {
    InFlight {
        id: u64,
        rx: watch::Receiver<Option<Result<V>>>,
    },
    Cached {
        value: V,
        expires_at: Duration,
    },
}

struct LeaderGuard<'a, V: Clone + Send + Sync> {
    slots: &'a DashMap<String, Slot<V>>,
    key: String,
    id: u64,
    tx: watch::Sender<Option<Result<V>>>,
    completed: bool,
}

impl<V: Clone + Send + Sync> LeaderGuard<'_, V> {
    fn finish_ok(mut self, value: &V, expires_at: Option<Duration>) {
        self.completed = true;
        if let Some(exp) = expires_at {
            if let Some(mut entry) = self.slots.get_mut(&self.key)
                && matches!(&*entry, Slot::InFlight { id, .. } if *id == self.id)
            {
                *entry = Slot::Cached {
                    value: value.clone(),
                    expires_at: exp,
                };
            }
        } else {
            self.slots.remove_if(
                &self.key,
                |_, slot| matches!(slot, Slot::InFlight { id, .. } if *id == self.id),
            );
        }
        let _ = self.tx.send(Some(Ok(value.clone())));
    }

    fn finish_err(mut self, err: &P115Error) {
        self.completed = true;
        self.slots.remove_if(
            &self.key,
            |_, slot| matches!(slot, Slot::InFlight { id, .. } if *id == self.id),
        );
        let _ = self.tx.send(Some(Err(err.clone())));
    }
}

impl<V: Clone + Send + Sync> Drop for LeaderGuard<'_, V> {
    fn drop(&mut self) {
        if !self.completed {
            self.slots.remove_if(
                &self.key,
                |_, slot| matches!(slot, Slot::InFlight { id, .. } if *id == self.id),
            );
            let _ = self.tx.send(Some(Err(P115Error::Transport(
                "singleflight leader cancelled before completion".to_owned(),
            ))));
        }
    }
}

/// Coalesces concurrent identical requests into a single upstream execution.
///
/// Positive results can optionally be retained for a short micro-TTL to absorb
/// sequential burst requests; errors are never cached.
pub struct Singleflight<V> {
    slots: DashMap<String, Slot<V>>,
    clock: Arc<dyn Clock>,
    ttl: Duration,
    next_id: AtomicU64,
}

impl<V: Clone + Send + Sync> Singleflight<V> {
    /// Creates a new [`Singleflight`] group with the given positive-result `ttl`.
    #[must_use]
    pub fn new(ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        Self {
            slots: DashMap::new(),
            clock,
            ttl,
            next_id: AtomicU64::new(1),
        }
    }

    /// Executes `work` at most once for concurrent callers sharing `key`.
    pub async fn execute<F, Fut>(&self, key: impl Into<String>, work: F) -> Result<V>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V>>,
    {
        enum Role<V> {
            Leader(u64, watch::Sender<Option<Result<V>>>),
            Follower(watch::Receiver<Option<Result<V>>>),
            CachedHit(V),
        }

        let key = key.into();
        let now = self.clock.now_monotonic();

        let role = match self.slots.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(mut occupied) => match occupied.get() {
                Slot::InFlight { rx, .. } => Role::Follower(rx.clone()),
                Slot::Cached { value, expires_at } if now < *expires_at => {
                    Role::CachedHit(value.clone())
                }
                Slot::Cached { .. } => {
                    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = watch::channel(None);
                    occupied.insert(Slot::InFlight { id, rx });
                    Role::Leader(id, tx)
                }
            },
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = watch::channel(None);
                vacant.insert(Slot::InFlight { id, rx });
                Role::Leader(id, tx)
            }
        };

        match role {
            Role::CachedHit(val) => Ok(val),
            Role::Follower(mut rx) => {
                let waited = rx.wait_for(Option::is_some).await.map_err(|_| {
                    P115Error::Transport("singleflight channel closed unexpectedly".to_owned())
                })?;
                waited.as_ref().cloned().unwrap_or_else(|| {
                    Err(P115Error::Transport(
                        "singleflight produced empty result".to_owned(),
                    ))
                })
            }
            Role::Leader(id, tx) => {
                let guard = LeaderGuard {
                    slots: &self.slots,
                    key,
                    id,
                    tx,
                    completed: false,
                };
                let outcome = work().await;
                match &outcome {
                    Ok(val) => {
                        let expires_at = if self.ttl.is_zero() {
                            None
                        } else {
                            Some(self.clock.now_monotonic() + self.ttl)
                        };
                        guard.finish_ok(val, expires_at);
                    }
                    Err(err) => {
                        guard.finish_err(err);
                    }
                }
                outcome
            }
        }
    }

    /// Evicts any cached value associated with `key`.
    pub fn invalidate(&self, key: &str) {
        self.slots
            .remove_if(key, |_, slot| matches!(slot, Slot::Cached { .. }));
    }

    /// Clears all cached values (leaving any active in-flight slots intact).
    pub fn clear_cached(&self) {
        self.slots
            .retain(|_, slot| matches!(slot, Slot::InFlight { .. }));
    }
}
