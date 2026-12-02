//! Wiremock integration tests verifying `DOC-03` §6 anti-risk-control & protocol contracts.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use p115_client::{Credentials, P115Client, QrPollState};
use p115_core::{
    ClientApp, GuardEvent, GuardObserver, GuardPolicy, GuardState, ManualClock, P115Error,
};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<GuardEvent>>,
}

impl RecordingObserver {
    fn events(&self) -> Vec<GuardEvent> {
        self.events
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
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

#[tokio::test]
async fn singleflight_50_concurrent_download_url_hits_mock_once() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/app/chrome/downurl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(25))
                .set_body_json(json!({
                    "state": true,
                    "data": {
                        "4242": {
                            "file_name": "4K.HDR.mkv",
                            "file_size": 8_589_934_592_u64,
                            "pick_code": "ecjq9ichcb40lzlvx",
                            "url": { "url": "https://cdn.115.example/stream/4242" }
                        }
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=88_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for _ in 0..50 {
        let client = client.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            client.download_url("ecjq9ichcb40lzlvx", "Infuse/8.0").await
        }));
    }

    for handle in handles {
        let direct = handle.await.expect("task joined").expect("download_url ok");
        assert_eq!(direct.file_id, 4242);
        assert_eq!(direct.url, "https://cdn.115.example/stream/4242");
        assert_eq!(direct.user_agent, "Infuse/8.0");
    }
}

#[tokio::test]
async fn http_429_trips_circuit_under_1s_and_blocks_further_requests() {
    let server = MockServer::start().await;
    let observer = Arc::new(RecordingObserver::default());
    let policy = GuardPolicy {
        read_qps: 100.0,
        write_qps: 100.0,
        burst_capacity: 10,
        trip_429_in_5m: 3,
        ..GuardPolicy::default()
    };

    Mock::given(method("GET"))
        .and(path("/files"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "60")
                .set_body_string("rate limited"),
        )
        .expect(3)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .guard_policy(policy)
        .guard_observer(observer.clone())
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let started = Instant::now();
    for attempt in 0..3 {
        let err = client
            .fs_files(u64::try_from(attempt).unwrap_or(0), 0, 10)
            .await
            .expect_err("429 should return RateLimited");
        assert!(matches!(
            err,
            P115Error::RateLimited {
                status: 429,
                retry_after_sec: Some(60)
            }
        ));
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(client.guard_state(), GuardState::Open);

    // Subsequent calls MUST fail locally with CircuitOpen and zero HTTP calls.
    let blocked = client
        .fs_files(999, 0, 10)
        .await
        .expect_err("circuit open must reject");
    assert!(matches!(blocked, P115Error::CircuitOpen { .. }));

    let events = observer.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].previous, GuardState::Closed);
    assert_eq!(events[0].current, GuardState::Open);
}

#[tokio::test]
async fn http_403_and_errno_911_trip_circuit_under_1s() {
    // 1. Continuous 403 x 2 -> Open under 1s
    let server_403 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .respond_with(ResponseTemplate::new(403))
        .expect(2)
        .mount(&server_403)
        .await;

    let client_403 = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .guard_policy(GuardPolicy {
            read_qps: 100.0,
            burst_capacity: 10,
            trip_403_in_5m: 2,
            ..GuardPolicy::default()
        })
        .mock_all_domains(server_403.uri())
        .build()
        .expect("client");

    let t0 = Instant::now();
    for cid in [10_u64, 11] {
        let err = client_403.fs_files(cid, 0, 10).await.expect_err("403");
        assert!(matches!(err, P115Error::RateLimited { status: 403, .. }));
    }
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(client_403.guard_state(), GuardState::Open);

    // 2. Single errno=911 -> CaptchaRequired + instant Open
    let server_911 = MockServer::start().await;
    let observer = Arc::new(RecordingObserver::default());
    Mock::given(method("GET"))
        .and(path("/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": false,
            "errno": 911,
            "error": "please verify captcha"
        })))
        .expect(1)
        .mount(&server_911)
        .await;

    let client_911 = P115Client::builder(Credentials::Cookie("UID=2_A1_1; CID=c; SEID=s".into()))
        .guard_observer(observer.clone())
        .mock_all_domains(server_911.uri())
        .build()
        .expect("client");

    let t1 = Instant::now();
    let err = client_911
        .fs_files(0, 0, 10)
        .await
        .expect_err("911 must trip");
    assert!(matches!(err, P115Error::CaptchaRequired));
    assert!(t1.elapsed() < Duration::from_secs(1));
    assert_eq!(client_911.guard_state(), GuardState::Open);
    assert!(matches!(
        client_911.fs_files(1, 0, 10).await,
        Err(P115Error::CircuitOpen { .. })
    ));
    assert_eq!(observer.events().len(), 1);
}

#[tokio::test]
async fn session_expired_405_and_errno_99() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("cid", "1"))
        .respond_with(ResponseTemplate::new(405))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("cid", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": false,
            "errno": 99,
            "error": "login expired"
        })))
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    assert!(matches!(
        client.fs_files(1, 0, 10).await,
        Err(P115Error::SessionExpired {
            code: Some(405),
            ..
        })
    ));
    assert!(matches!(
        client.fs_files(2, 0, 10).await,
        Err(P115Error::SessionExpired { code: Some(99), .. })
    ));
}

#[tokio::test]
async fn qr_login_three_step_flow_for_apple_tv() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/1.0/apple_tv/1.0/token/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": {
                "uid": "qr-uid-1",
                "time": 1_700_000_000,
                "sign": "abc-sign",
                "qrcode": "https://115.com/scan/dg-qr-uid-1"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get/status/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": { "status": 0 }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get/status/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": { "status": 1 }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get/status/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": { "status": 2 }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/app/1.0/apple_tv/1.0/login/qrcode/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": {
                "user_id": 555_666,
                "user_name": "MeridianUser",
                "cookie": {
                    "UID": "555666_I2_1700000000",
                    "CID": "cid-tv",
                    "SEID": "seid-tv",
                    "KID": "kid-tv"
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let clock = Arc::new(ManualClock::default());
    let client = P115Client::builder(Credentials::Anonymous)
        .clock(clock)
        .guard_policy(GuardPolicy {
            read_qps: 50.0,
            write_qps: 50.0,
            burst_capacity: 10,
            ..GuardPolicy::default()
        })
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let session = client.qr_start(ClientApp::AppleTv).await.expect("qr_start");
    assert_eq!(session.uid, "qr-uid-1");
    assert_eq!(
        client.qr_poll(&session).await.expect("waiting"),
        QrPollState::Waiting
    );
    assert_eq!(
        client.qr_poll(&session).await.expect("scanned"),
        QrPollState::Scanned
    );

    let confirmed = client.qr_poll(&session).await.expect("confirmed");
    match confirmed {
        QrPollState::Confirmed(res) => {
            assert_eq!(res.user_id, 555_666);
            assert_eq!(res.user_name, "MeridianUser");
            assert_eq!(
                res.credentials.cookie_header(),
                Some("UID=555666_I2_1700000000; CID=cid-tv; SEID=seid-tv; KID=kid-tv")
            );
        }
        other => panic!("expected Confirmed, got {other:?}"),
    }
}

#[tokio::test]
async fn fs_share_and_mkdir_apis_parse_mixed_json_types() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "count": "2",
            "data": [
                { "cid": "10", "pid": "0", "n": "Anime", "te": "1700000001" },
                { "fid": 20, "cid": 10, "n": "Ep01.mkv", "s": "4294967296", "pc": "pc20", "sha": "AABB" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/files/add"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "cid": "333"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/share/snap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "count": 1,
                "list": [
                    { "fid": "777", "pid": "0", "n": "ZeroByte.mkv", "s": 1234 }
                ]
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/share/receive"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "errno": 0
        })))
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let page = client.fs_files(0, 0, 50).await.expect("fs_files");
    assert_eq!(page.count, 2);
    assert!(page.items[0].is_dir);
    assert_eq!(page.items[1].size_bytes, 4_294_967_296);

    let new_cid = client.fs_mkdir(0, "NewFolder").await.expect("fs_mkdir");
    assert_eq!(new_cid, 333);

    let snap = client
        .share_snap("sw111", Some("pass"), 0, 0, 20)
        .await
        .expect("share_snap");
    assert_eq!(snap.items.len(), 1);
    assert_eq!(snap.items[0].name, "ZeroByte.mkv");

    client
        .share_receive("sw111", Some("pass"), &[777], new_cid)
        .await
        .expect("share_receive");
}
