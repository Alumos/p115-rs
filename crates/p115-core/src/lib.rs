//! Core domain primitives, error definitions, 18-endpoint client identifiers,
//! and anti-risk-control guard contracts for `p115-rs`.

pub mod client_app;
pub mod error;
pub mod guard;

pub use client_app::ClientApp;
pub use error::{P115Error, Result};
pub use guard::{
    AdaptiveRateLimiter, CircuitBreaker, Clock, EndpointClass, EndpointPool, GuardEvent,
    GuardObserver, GuardPolicy, GuardState, ManualClock, NoopGuardObserver, OperationKind,
    ProbePermit, Singleflight, SystemClock,
};

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;

    use super::*;

    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<GuardEvent>>,
    }

    impl RecordingObserver {
        fn snapshot(&self) -> Vec<GuardEvent> {
            self.events
                .lock()
                .map_or_else(|_| Vec::new(), |g| g.clone())
        }
    }

    #[async_trait]
    impl GuardObserver for RecordingObserver {
        async fn on_state_changed(&self, event: GuardEvent) {
            if let Ok(mut guard) = self.events.lock() {
                guard.push(event);
            }
        }
    }

    #[test]
    fn client_app_all_18_ssoent_round_trip() {
        let mut seen = HashSet::new();
        assert_eq!(ClientApp::all().len(), 18);
        for &app in ClientApp::all() {
            let code = app.ssoent();
            assert!(seen.insert(code), "duplicate ssoent: {code}");
            assert_eq!(ClientApp::from_ssoent(code), Some(app));
            assert_eq!(
                ClientApp::from_ssoent(&code.to_ascii_lowercase()),
                Some(app)
            );
        }
        assert_eq!(ClientApp::Web.ssoent(), "A1");
        assert_eq!(ClientApp::AppleTv.ssoent(), "I2");
        assert_eq!(ClientApp::Harmony.ssoent(), "S1");
        assert_eq!(ClientApp::from_ssoent("ZZ"), None);
    }

    #[tokio::test]
    async fn singleflight_coalesces_50_concurrent_requests_and_respects_ttl() {
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let sf = Arc::new(Singleflight::new(
            Duration::from_millis(1_500),
            clock.clone(),
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(50));
        let mut handles = Vec::with_capacity(50);

        for _ in 0..50 {
            let sf = Arc::clone(&sf);
            let calls = Arc::clone(&calls);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                sf.execute("downurl:abc", move || async move {
                    let seq = calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(format!("https://cdn.115.example/ok-{seq}"))
                })
                .await
            }));
        }

        for handle in handles {
            let res = handle.await.expect("task panicked");
            assert_eq!(
                res.expect("singleflight ok"),
                "https://cdn.115.example/ok-0"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Within micro-TTL: cached hit without invoking closure.
        clock.advance(Duration::from_secs(1));
        let hit = sf
            .execute("downurl:abc", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok("new".to_owned())
            })
            .await
            .expect("cached hit");
        assert_eq!(hit, "https://cdn.115.example/ok-0");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Past micro-TTL: triggers fresh upstream execution.
        clock.advance(Duration::from_millis(600));
        let fresh = sf
            .execute("downurl:abc", || async {
                let seq = calls.fetch_add(1, Ordering::SeqCst);
                Ok(format!("https://cdn.115.example/ok-{seq}"))
            })
            .await
            .expect("fresh execution");
        assert_eq!(fresh, "https://cdn.115.example/ok-1");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn singleflight_never_caches_errors_and_wakes_on_cancel() {
        let clock = Arc::new(ManualClock::default());
        let sf = Arc::new(Singleflight::new(Duration::from_secs(10), clock));
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Failing call must not be cached.
        let err = sf
            .execute("k1", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<String, _>(P115Error::RateLimited {
                    status: 429,
                    retry_after_sec: Some(5),
                })
            })
            .await
            .expect_err("must propagate error");
        assert!(matches!(err, P115Error::RateLimited { status: 429, .. }));

        let ok = sf
            .execute("k1", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok("recovered".to_owned())
            })
            .await
            .expect("retry after error should run");
        assert_eq!(ok, "recovered");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 2. Leader aborted mid-flight must wake followers cleanly instead of hanging.
        let sf_leader = Arc::clone(&sf);
        let started = Arc::new(tokio::sync::Notify::new());
        let started_notify = Arc::clone(&started);
        let leader = tokio::spawn(async move {
            let _ = sf_leader
                .execute("k-cancel", || async move {
                    started_notify.notify_one();
                    std::future::pending::<Result<String>>().await
                })
                .await;
        });
        started.notified().await;

        let sf_follower = Arc::clone(&sf);
        let follower = tokio::spawn(async move {
            sf_follower
                .execute("k-cancel", || async { Ok("unexpected".to_owned()) })
                .await
        });
        tokio::task::yield_now().await;
        leader.abort();
        let _ = leader.await;

        let follower_res = follower.await.expect("follower task finished");
        assert!(follower_res.is_err());
    }

    #[tokio::test]
    async fn circuit_breaker_sliding_windows_911_and_half_open_recovery() {
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let observer = Arc::new(RecordingObserver::default());
        let policy = GuardPolicy {
            trip_429_in_5m: 3,
            trip_403_in_5m: 2,
            trip_on_911: true,
            open_cooldown_sec: 86_400,
            half_open_max_probes: 2,
            ..GuardPolicy::default()
        };
        let cb = CircuitBreaker::new(policy, clock.clone(), observer.clone());

        // Two 429s spread > 5m apart must prune the old one and stay Closed.
        let p = cb.before_request().await.expect("closed");
        cb.record_http_status(429, p).await;
        clock.advance(Duration::from_secs(301));
        let p = cb.before_request().await.expect("still closed");
        cb.record_http_status(429, p).await;
        assert_eq!(cb.state(), GuardState::Closed);

        // Two more 429s within 5m reach 3/3 -> Open.
        let p = cb.before_request().await.expect("closed");
        cb.record_http_status(429, p).await;
        assert_eq!(cb.state(), GuardState::Closed);
        let p = cb.before_request().await.expect("closed");
        cb.record_http_status(429, p).await;
        assert_eq!(cb.state(), GuardState::Open);
        assert!(matches!(
            cb.before_request().await,
            Err(P115Error::CircuitOpen { .. })
        ));

        // Cooldown expires after 24h -> transitions Open -> HalfOpen.
        clock.advance(Duration::from_hours(24));
        let p1 = cb.before_request().await.expect("probe 1 allowed");
        assert_eq!(cb.state(), GuardState::HalfOpen);
        let p2 = cb.before_request().await.expect("probe 2 allowed");
        assert!(matches!(
            cb.before_request().await,
            Err(P115Error::CircuitOpen { .. })
        ));

        // First probe failure immediately re-trips Open.
        cb.record_http_status(403, p1).await;
        cb.record_transport_abort(p2);
        assert_eq!(cb.state(), GuardState::Open);

        // Manual reset -> HalfOpen -> 2 successful probes -> Closed.
        cb.reset_to_half_open().await;
        assert_eq!(cb.state(), GuardState::HalfOpen);
        let p1 = cb.before_request().await.expect("probe 1");
        let p2 = cb.before_request().await.expect("probe 2");
        cb.record_success(p1).await;
        assert_eq!(cb.state(), GuardState::HalfOpen);
        cb.record_success(p2).await;
        assert_eq!(cb.state(), GuardState::Closed);

        // Errno 911 trips instantly.
        let p = cb.before_request().await.expect("closed");
        cb.record_errno_911(p).await;
        assert_eq!(cb.state(), GuardState::Open);

        let events = observer.snapshot();
        assert!(events.len() >= 5);
        assert_eq!(events[0].previous, GuardState::Closed);
        assert_eq!(events[0].current, GuardState::Open);
    }

    #[test]
    fn adaptive_rate_limiter_isolates_read_and_write_buckets() {
        let clock = Arc::new(ManualClock::default());
        let policy = GuardPolicy {
            read_qps: 2.0,
            write_qps: 0.5,
            burst_capacity: 3,
            ..GuardPolicy::default()
        };
        let limiter = AdaptiveRateLimiter::new(&policy, clock.clone()).expect("valid policy");

        // Drain 3 read burst tokens.
        assert!(limiter.try_acquire(OperationKind::Read).is_ok());
        assert!(limiter.try_acquire(OperationKind::Read).is_ok());
        assert!(limiter.try_acquire(OperationKind::Read).is_ok());
        assert!(limiter.try_acquire(OperationKind::Read).is_err());

        // Write bucket remains independent with min(burst, 2) = 2 tokens.
        assert!(limiter.try_acquire(OperationKind::Write).is_ok());
        assert!(limiter.try_acquire(OperationKind::Write).is_ok());
        let write_wait = limiter
            .try_acquire(OperationKind::Write)
            .expect_err("write bucket empty");
        assert!(write_wait >= Duration::from_secs(1));

        // Advance 500ms: 1 read token refilled (2.0 * 0.5), write still needs 2s total.
        clock.advance(Duration::from_millis(500));
        assert!(limiter.try_acquire(OperationKind::Read).is_ok());
        assert!(limiter.try_acquire(OperationKind::Write).is_err());

        // Advance another 1500ms -> write token refilled (0.5 * 2.0 = 1.0).
        clock.advance(Duration::from_millis(1_500));
        assert!(limiter.try_acquire(OperationKind::Write).is_ok());
    }

    #[test]
    fn endpoint_pool_rotates_and_recovers_after_cooldown() {
        let clock = Arc::new(ManualClock::default());
        let pool = EndpointPool::for_class(EndpointClass::WebApi, clock.clone());

        let u1 = pool.select();
        let u2 = pool.select();
        let u3 = pool.select();
        assert_ne!(u1, u2);
        assert_ne!(u2, u3);

        // Fail u1 once -> should avoid u1 for the 15s cooldown.
        pool.report_failure(&u1, true);
        for _ in 0..4 {
            assert_ne!(pool.select(), u1);
        }

        // After cooldown + success, u1 is eligible again.
        clock.advance(Duration::from_secs(16));
        pool.report_success(&u1);
        let picked: Vec<String> = (0..6).map(|_| pool.select()).collect();
        assert!(picked.contains(&u1));
    }
}
