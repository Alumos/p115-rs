//! Wiremock integration tests verifying `DOC-03` §6 anti-risk-control & protocol contracts.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use p115_client::{Credentials, P115Client, QrPollState, ShareExpiry};
use p115_core::{
    ClientApp, GuardEvent, GuardObserver, GuardPolicy, GuardState, ManualClock, P115Error,
};
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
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
        .and(path("/api/1.0/web/1.0/token/"))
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
                "shareinfo": { "share_title": "零字节测试分享", "expire_time": "1765900000" },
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
    assert_eq!(snap.title.as_deref(), Some("零字节测试分享"));
    assert_eq!(snap.expiry, ShareExpiry::At(1_765_900_000));

    client
        .share_receive("sw111", Some("pass"), &[777], new_cid)
        .await
        .expect("share_receive");
}

#[tokio::test]
async fn fs_files_rejects_root_fallback_on_mismatched_item_parent() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("cid", "9999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "count": 2,
            "data": [
                { "cid": "55", "pid": "0", "n": "PersonalDocs" },
                { "fid": "88", "cid": "0", "n": "PrivateTax.pdf", "s": 1024 }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let err = client
        .fs_files(9999, 0, 50)
        .await
        .expect_err("root fallback must be rejected");
    assert_eq!(err, P115Error::DirectoryNotFound { cid: 9999 });
}

#[tokio::test]
async fn fs_files_rejects_root_fallback_on_mismatched_response_cid() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("cid", "9999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "cid": "0",
            "count": 0,
            "data": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let err = client
        .fs_files(9999, 0, 50)
        .await
        .expect_err("top-level cid=0 mismatch must be rejected");
    assert_eq!(err, P115Error::DirectoryNotFound { cid: 9999 });
}

#[tokio::test]
async fn fs_files_truncates_items_when_offset_reaches_or_exceeds_count() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("cid", "100"))
        .and(query_param("offset", "10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "cid": "100",
            "count": 10,
            "data": [
                { "fid": "201", "cid": "100", "n": "StalePage1.mkv", "s": 4096 },
                { "fid": "202", "cid": "100", "n": "StalePage2.mkv", "s": 4096 }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let page = client.fs_files(100, 10, 50).await.expect("truncated ok");
    assert_eq!(page.count, 10);
    assert!(page.items.is_empty());
}

#[tokio::test]
async fn fs_move_forbids_root_target_zero() {
    let server = MockServer::start().await;

    // Zero HTTP requests must hit the upstream server when target_cid == 0.
    Mock::given(method("POST"))
        .and(path("/files/move"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let err = client
        .fs_move(&[42], 0)
        .await
        .expect_err("move to root cid 0 must be forbidden");
    assert_eq!(err, P115Error::RootMoveForbidden);
}

#[test]
fn qrcode_api_endpoint_pool_never_rotates_to_hnpassportapi() {
    let clock = Arc::new(ManualClock::default());
    let pool = p115_core::EndpointPool::for_class(p115_core::EndpointClass::QrCodeApi, clock);
    for _ in 0..8 {
        assert_eq!(pool.select(), "https://qrcodeapi.115.com");
    }
}

#[tokio::test]
async fn openapi_pkce_qr_flow_refresh_and_user_info_work_cleanly() {
    let server = MockServer::start().await;
    mount_openapi_mocks(&server).await;

    let anon = P115Client::builder(Credentials::Anonymous)
        .mock_all_domains(server.uri())
        .build()
        .expect("anon client");

    let session = anon
        .openapi_qr_start("100195125")
        .await
        .expect("openapi_qr_start");
    assert_eq!(session.uid, "open-uid-1");
    assert_eq!(session.code_verifier.len(), 64);

    let poll = anon
        .openapi_qr_poll(&session)
        .await
        .expect("openapi_qr_poll");
    let p115_client::OpenApiQrPollState::Confirmed(token) = poll else {
        panic!("expected Confirmed, got {poll:?}");
    };
    assert_eq!(token.access_token, "open-access-1");

    let refreshed = anon
        .openapi_refresh_token(&token.refresh_token)
        .await
        .expect("refresh");
    assert_eq!(refreshed.access_token, "open-access-2");

    let authed = P115Client::builder(Credentials::OpenApi {
        access_token: refreshed.access_token,
        refresh_token: Some(refreshed.refresh_token),
    })
    .mock_all_domains(server.uri())
    .build()
    .expect("authed client");
    let info = authed.user_info_open().await.expect("user_info_open");
    assert_eq!(info.user_id, 998_877);
    assert_eq!(info.user_name, "OpenApiTester");
    assert!(info.is_vip);
}

async fn mount_openapi_mocks(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/open/authDeviceCode"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "code": 0,
            "data": {
                "uid": "open-uid-1",
                "time": 1_700_000_000_i64,
                "sign": "open-sign-1",
                "qrcode": "https://115.com/scan/open-uid-1"
            }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get/status/"))
        .and(query_param("uid", "open-uid-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": { "status": 2 }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/open/deviceCodeToToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "code": 0,
            "data": {
                "access_token": "open-access-1",
                "refresh_token": "open-refresh-1",
                "expires_in": 7200
            }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/open/refreshToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "code": 0,
            "data": {
                "access_token": "open-access-2",
                "refresh_token": "open-refresh-2",
                "expires_in": 7200
            }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/open/user/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "code": 0,
            "data": {
                "user_id": 998_877,
                "user_name": "OpenApiTester",
                "vip_info": { "is_vip": 1 }
            }
        })))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn qr_poll_uses_long_poll_min_timeout_over_short_default() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/1.0/web/1.0/token/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": 1,
            "data": {
                "uid": "qr-longpoll-1",
                "time": 1_700_000_000_i64,
                "sign": "qr-sign-longpoll",
                "qrcode": "https://115.com/scan/qr-longpoll-1"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get/status/"))
        .and(query_param("uid", "qr-longpoll-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
                .set_body_json(json!({
                    "state": 1,
                    "code": 0,
                    "message": "",
                    "data": {}
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Anonymous)
        .timeout(Duration::from_millis(120))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let session = client.qr_start(ClientApp::AppleTv).await.expect("qr_start");
    let poll = client
        .qr_poll(&session)
        .await
        .expect("qr_poll must wait past 120ms default timeout");
    assert_eq!(poll, QrPollState::Waiting);
}

#[tokio::test]
#[ignore = "live 115 qrcodeapi long-poll smoke test"]
async fn live_qrcodeapi_start_and_long_poll_waiting() {
    let client = P115Client::new(Credentials::Anonymous).expect("anonymous client");
    let session = client
        .qr_start(ClientApp::AppleTv)
        .await
        .expect("live qr_start");
    let poll = client
        .qr_poll(&session)
        .await
        .expect("live qr_poll must complete ~30s long-poll without 404 or timeout");
    assert!(matches!(poll, QrPollState::Waiting | QrPollState::Expired));
}

#[tokio::test]
async fn cookie_fs_copy_space_info_and_breadcrumbs_work_with_root_zero_guard() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("cid", "200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "cid": "200",
            "count": 1,
            "path": [
                { "cid": 0, "name": "根目录" },
                { "cid": "200", "name": "影视库" }
            ],
            "data": [
                { "fid": "999", "cid": "200", "n": "Movie.mkv", "s": "1048576", "pc": "pc1" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/files/index_info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "space_info": {
                    "all_total": { "size": 1_099_511_627_776_u64 },
                    "all_use": { "size": "274877906944" },
                    "all_remain": { "size": 824_633_720_832_u64 }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/files/copy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_I2_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let page = client.fs_files(200, 0, 50).await.expect("fs_files");
    assert_eq!(page.path.len(), 2);
    assert_eq!(page.path[1].cid, 200);
    assert_eq!(page.path[1].name, "影视库");

    let space = client.space_info().await.expect("space_info");
    assert_eq!(space.total_bytes, 1_099_511_627_776);
    assert_eq!(space.used_bytes, 274_877_906_944);
    assert_eq!(space.remain_bytes, 824_633_720_832);

    let err = client
        .fs_copy(&[999], 0)
        .await
        .expect_err("copy to root 0 must fail");
    assert_eq!(err, P115Error::RootMoveForbidden);
    client.fs_copy(&[999], 300).await.expect("fs_copy");
}

#[tokio::test]
async fn openapi_fs_crud_copy_and_space_info_dispatch_to_proapi() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/open/ufile/files"))
        .and(query_param("cid", "10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "count": 2,
            "path": [{ "cid": 0, "name": "" }, { "cid": 10, "name": "剧集" }],
            "data": [
                { "fid": "20", "pid": "10", "fc": "0", "fn": "Season 01", "upt": 1_700_000_000 },
                { "fid": "21", "pid": "10", "fc": "1", "fn": "ep01.mkv", "fs": 2048, "pc": "pc21", "sha1": "AABB" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/open/user/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "user_id": 777,
                "user_name": "OpenCloud",
                "vip_info": { "is_vip": 1 },
                "rt_space_info": {
                    "all_total": { "size": 500_000_u64 },
                    "all_use": { "size": 125_000_u64 },
                    "all_remain": { "size": 375_000_u64 }
                }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/open/folder/add"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "state": true, "data": { "file_id": "444" } })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/open/ufile/copy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/open/ufile/move"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/open/ufile/update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/open/ufile/delete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::OpenApi {
        access_token: "open-tok".into(),
        refresh_token: Some("open-ref".into()),
    })
    .mock_all_domains(server.uri())
    .build()
    .expect("openapi client");

    let page = client.fs_files(10, 0, 50).await.expect("open fs_files");
    assert_eq!(page.items.len(), 2);
    assert!(page.items[0].is_dir);
    assert_eq!(page.items[1].size_bytes, 2048);
    assert_eq!(page.path[1].name, "剧集");

    let user = client.user_info().await.expect("open user_info");
    assert_eq!(user.user_id, 777);
    let space = client.space_info().await.expect("open space_info");
    assert_eq!(space.remain_bytes, 375_000);

    let new_id = client.fs_mkdir(10, "Season 02").await.expect("open mkdir");
    assert_eq!(new_id, 444);
    client.fs_copy(&[21], 444).await.expect("open copy");
    client.fs_move(&[21], 444).await.expect("open move");
    client
        .fs_rename(21, "ep01-new.mkv")
        .await
        .expect("open rename");
    client.fs_delete(&[21]).await.expect("open delete");
}

#[tokio::test]
async fn openapi_download_url_dispatches_to_proapi_with_user_agent() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/open/ufile/downurl"))
        .and(header("authorization", "Bearer open-tok"))
        .and(header("user-agent", "MeridianProbe/1.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "21": {
                    "file_name": "ep01.mkv",
                    "file_size": 2048,
                    "pick_code": "pc21open",
                    "url": { "url": "https://cdn.example/open/ep01.mkv" }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::OpenApi {
        access_token: "open-tok".into(),
        refresh_token: Some("open-ref".into()),
    })
    .mock_all_domains(server.uri())
    .build()
    .expect("openapi client");

    let direct = client
        .download_url("pc21open", "MeridianProbe/1.0")
        .await
        .expect("open download_url");
    assert_eq!(direct.url, "https://cdn.example/open/ep01.mkv");
    assert_eq!(direct.user_agent, "MeridianProbe/1.0");
    assert_eq!(direct.file_id, 21);
}

#[tokio::test]
async fn share_download_url_resolves_without_receive() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/os_windows/2.0/share/downurl"))
        .and(query_param("share_code", "sw111"))
        .and(query_param("file_id", "777"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "fid": "777",
                "fn": "Movie.mkv",
                "fs": "4096",
                "url": { "url": "https://cdnfhnfile.115cdn.net/abc/Movie.mkv?t=1" }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/os_windows/2.0/share/downurl"))
        .and(query_param("file_id", "888"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": { "fid": "888", "fn": "Season 1", "fs": "0", "url": false }
        })))
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let direct = client
        .share_download_url("sw111", Some("pass"), 777, "Infuse/7.0")
        .await
        .expect("share direct url");
    assert_eq!(direct.file_id, 777);
    assert_eq!(direct.file_name, "Movie.mkv");
    assert_eq!(direct.file_size, 4096);
    assert!(direct.url.starts_with("https://"));
    assert_eq!(direct.user_agent, "Infuse/7.0");

    let err = client
        .share_download_url("sw111", Some("pass"), 888, "Infuse/7.0")
        .await
        .expect_err("directories have no direct url");
    assert!(matches!(err, P115Error::ApiError { code: 50015, .. }));
}

#[tokio::test]
async fn offline_download_openapi_add_list_delete() {
    use wiremock::matchers::body_string_contains;
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/open/offline/add_task_urls"))
        .and(body_string_contains("wp_path_id=4242"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": [
                { "state": true, "code": 0, "message": "", "info_hash": "ABCDEF", "url": "magnet:?xt=urn:btih:abcdef" },
                { "state": false, "code": 10008, "message": "任务已存在", "info_hash": "123456", "url": "magnet:?xt=urn:btih:123456" },
                { "state": false, "code": 10004, "message": "链接无效", "info_hash": "", "url": "bogus://x" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/open/offline/get_task_list"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "page": 1, "page_count": 1, "count": 2,
                "tasks": [
                    { "info_hash": "abcdef", "name": "Show.S01", "size": "1073741824", "status": 2,
                      "percentDone": 100, "file_id": "9001", "wp_path_id": "4242",
                      "url": "magnet:?xt=urn:btih:abcdef", "add_time": 1_700_000_000_i64, "last_update": 1_700_000_100_i64 },
                    { "info_hash": "123456", "name": "Movie", "size": 0, "status": 1,
                      "percentDone": "37.5", "file_id": "", "wp_path_id": 4242 }
                ]
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/open/offline/del_task"))
        .and(body_string_contains("info_hash=abcdef"))
        .and(body_string_contains("del_source_file=0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::OpenApi {
        access_token: "tok".into(),
        refresh_token: None,
    })
    .mock_all_domains(server.uri())
    .build()
    .expect("client");

    let added = client
        .offline_add_urls(
            &[
                "magnet:?xt=urn:btih:abcdef".to_owned(),
                " magnet:?xt=urn:btih:123456 ".to_owned(),
                "bogus://x".to_owned(),
            ],
            4242,
        )
        .await
        .expect("offline_add_urls");
    assert_eq!(added.len(), 3);
    assert!(added[0].accepted);
    assert_eq!(added[0].info_hash.as_deref(), Some("abcdef"));
    assert!(added[1].accepted, "an existing task counts as accepted");
    assert!(!added[2].accepted);
    assert_eq!(added[2].message.as_deref(), Some("链接无效"));
    assert_eq!(added[2].info_hash, None);

    let page = client.offline_tasks(1).await.expect("offline_tasks");
    assert_eq!(page.count, 2);
    assert_eq!(page.tasks[0].status, p115_client::OfflineTaskStatus::Done);
    assert_eq!(page.tasks[0].file_id, Some(9001));
    assert_eq!(page.tasks[0].size_bytes, 1_073_741_824);
    assert_eq!(
        page.tasks[1].status,
        p115_client::OfflineTaskStatus::Downloading
    );
    assert!((page.tasks[1].percent_done - 37.5).abs() < f64::EPSILON);
    assert_eq!(page.tasks[1].file_id, None);
    assert_eq!(page.tasks[1].save_cid, Some(4242));

    client
        .offline_delete(&["abcdef".to_owned()], false)
        .await
        .expect("offline_delete");
}

#[tokio::test]
async fn offline_download_cookie_routes_use_clouddownload() {
    use wiremock::matchers::body_string_contains;
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/lixianssp/"))
        .and(body_string_contains("data="))
        .and(header(
            "user-agent",
            "Mozilla/5.0 115disk/36.2.28 115Browser/36.2.28 115wangpan_android/36.2.28",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": { "result": [ { "state": true, "info_hash": "FEED", "url": "magnet:?xt=urn:btih:feed" } ] }
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/web/"))
        .and(query_param("ac", "task_lists"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "page": 2, "count": 31,
            "tasks": [ { "info_hash": "feed", "name": "Doc", "size": 10, "status": -1, "percentDone": 0 } ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/web/"))
        .and(body_string_contains("ac=task_del"))
        .and(body_string_contains("hash%5B0%5D=feed"))
        .and(body_string_contains("flag=1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/lixianssp/"))
        .and(body_string_contains("data="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": false, "errcode": 10010, "error_msg": "离线配额已用完"
        })))
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    let added = client
        .offline_add_urls(&["magnet:?xt=urn:btih:feed".to_owned()], 0)
        .await
        .expect("offline_add_urls");
    assert_eq!(added[0].info_hash.as_deref(), Some("feed"));
    assert!(added[0].accepted);

    let page = client.offline_tasks(2).await.expect("offline_tasks");
    assert_eq!(page.page, 2);
    assert_eq!(page.page_count, 2);
    assert_eq!(page.tasks[0].status, p115_client::OfflineTaskStatus::Failed);

    client
        .offline_delete(&["feed".to_owned()], true)
        .await
        .expect("offline_delete");

    let err = client
        .offline_add_urls(&["magnet:?xt=urn:btih:feed".to_owned()], 0)
        .await
        .expect_err("quota error");
    assert!(
        matches!(err, P115Error::ApiError { code: 10010, .. }),
        "{err:?}"
    );

    let empty = client.offline_add_urls(&["  ".to_owned()], 0).await;
    assert!(matches!(empty, Err(P115Error::InvalidInput(_))));
}

#[tokio::test]
async fn recycle_bin_openapi_list_restore_delete() {
    use wiremock::matchers::body_string;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/open/rb/list"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true, "code": 0,
            "data": {
                "offset": 0, "limit": 32, "count": "2", "rb_pass": 1,
                "11": { "id": "11", "file_name": "old.mkv", "type": "1", "file_size": "42",
                        "dtime": "1700000000", "cid": "7", "parent_name": "Movies", "pick_code": "pc" },
                "12": { "id": "12", "file_name": "Season 1", "type": "2", "file_size": "",
                        "dtime": "1700000100", "cid": "8", "parent_name": "TV" }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/open/rb/revert"))
        .and(body_string("tid=11%2C12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true,
            "data": {
                "11": { "state": true, "error": "", "errno": 0 },
                "12": { "state": false, "error": "原目录不存在", "errno": 1 }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/open/rb/del"))
        .and(body_string("tid=11"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "state": true, "data": ["11"] })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::OpenApi {
        access_token: "tok".into(),
        refresh_token: None,
    })
    .mock_all_domains(server.uri())
    .build()
    .expect("client");

    let page = client.recycle_list(0, 32).await.expect("list");
    assert_eq!(page.count, 2);
    assert!(page.password_required);
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        [12, 11]
    );
    assert!(page.entries[0].is_dir);
    assert_eq!(page.entries[1].size_bytes, 42);
    assert_eq!(page.entries[1].parent_name.as_deref(), Some("Movies"));

    let refused = client.recycle_restore(&[11, 12]).await.expect("restore");
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].id, refused[0].message.as_str()),
        (12, "原目录不存在")
    );
    client.recycle_delete(&[11], None).await.expect("delete");
}

/// A missing `tid` empties the whole bin, so deleting nothing must never reach 115.
#[tokio::test]
async fn recycle_bin_cookie_never_clears_by_accident() {
    use wiremock::matchers::body_string;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/rb/secret_del"))
        .and(body_string("password=123456"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": true })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rb"))
        .and(query_param("aid", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true, "count": 5, "rb_pass": 0,
            "data": [{ "id": "21", "file_name": "a.srt", "type": 1, "file_size": 3, "dtime": "1700000000" }]
        })))
        .mount(&server)
        .await;
    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");

    assert!(client.recycle_delete(&[], Some("123456")).await.is_err());
    assert!(client.recycle_restore(&[]).await.is_err());
    let page = client.recycle_list(0, 1).await.expect("list");
    assert_eq!((page.count, page.entries.len()), (5, 1));
    assert!(!page.password_required);
    client.recycle_clear(Some("123456")).await.expect("clear");
}

#[tokio::test]
async fn cookie_upload_init_signs_with_uploadinfo_and_sends_ec115_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/files/uploadinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": true, "user_id": 12345, "userkey": "ABCDEF0123"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/4.0/initupload.php"))
        .and(wiremock::matchers::query_param_contains("k_ec", ""))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0_u8; 32]))
        .expect(2)
        .mount(&server)
        .await;

    let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
        .mock_all_domains(server.uri())
        .build()
        .expect("client");
    let req = p115_client::UploadInitRequest {
        file_name: "movie.mkv".to_owned(),
        file_size: 2_000_000,
        target_cid: 42,
        file_sha1: "0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
        pre_sha1: String::new(),
        sign_key: None,
        sign_val: None,
        pick_code: None,
    };
    // The mock cannot speak ec115, so the reply fails to decrypt; uploadinfo is still read once.
    for _ in 0..2 {
        assert!(matches!(
            client.upload_init(&req).await,
            Err(P115Error::Cipher(_))
        ));
    }
    let requests = server.received_requests().await.expect("recorded");
    let upload = requests
        .iter()
        .find(|r| r.url.path() == "/4.0/initupload.php")
        .expect("initupload sent");
    assert!(!String::from_utf8_lossy(&upload.body).contains("userkey="));
    assert!(
        upload
            .headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ua| ua.contains("115wangpan_android"))
    );
}
