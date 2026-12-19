//! High-level asynchronous [`P115Client`] and [`P115ClientBuilder`].

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p115_cipher::PickCode;
use p115_cipher::m115;
use p115_core::{
    ClientApp, Clock, EndpointPool, GuardObserver, GuardPolicy, GuardState, OperationKind,
    P115Error, Result, SystemClock,
};
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::credentials::Credentials;
use crate::models::{
    DirectUrl, FsBreadcrumb, FsFilePage, FsNode, LifeEvent, LifePage, OfflineAddResult,
    OfflineTask, OfflineTaskPage, OfflineTaskStatus, OpenApiQrPollState, OpenApiQrSession,
    OpenApiTokenResult, OssUploadTicket, QrLoginResult, QrPollState, QrSession, RawFsItem,
    RawOpenFsItem, RawShareItem, RecycleEntry, RecyclePage, RecycleRestoreFailure, ShareExpiry,
    ShareNode, SharePage, SpaceInfo, UploadInitOutcome, UploadInitRequest, UploadStsToken,
    UserInfo, value_to_bool, value_to_i64, value_to_u64, value_to_u64_lossy,
};
use crate::transport::{
    ApiDomain, GuardedTransport, RequestSpec, TokenRefreshObserver, default_observer,
};

/// App version the cookie cloud-download (`/lixianssp/`) endpoint expects.
const CLOUD_DOWNLOAD_APP_VERSION: &str = "36.2.28";
/// App version signed into cookie upload (`initupload.php`) requests.
const UPLOAD_APP_VERSION: &str = "36.2.28";
/// Salt of the cookie upload request token.
const UPLOAD_TOKEN_SALT: &str = "Qclm8MGWUv59TnrR0XPg";
/// Page size for cookie-account cloud download task lists.
const OFFLINE_PAGE_SIZE: u32 = 30;
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
/// Minimum per-request timeout for `qrcodeapi.115.com/get/status/` (~30s HTTP long-poll).
const QR_LONG_POLL_MIN_TIMEOUT: Duration = Duration::from_secs(40);

/// Builder for configuring [`P115Client`] with custom policies, clocks, observers, and endpoint overrides.
pub struct P115ClientBuilder {
    credentials: Credentials,
    policy: GuardPolicy,
    observer: Arc<dyn GuardObserver>,
    token_refresh_observer: Option<Arc<dyn TokenRefreshObserver>>,
    clock: Arc<dyn Clock>,
    timeout: Duration,
    user_agent: String,
    overrides: HashMap<ApiDomain, Vec<String>>,
}

impl P115ClientBuilder {
    /// Creates a new builder with `DOC-01B` default [`GuardPolicy`], [`SystemClock`], and 15s timeout.
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            policy: GuardPolicy::default(),
            observer: default_observer(),
            token_refresh_observer: None,
            clock: Arc::new(SystemClock::new()),
            timeout: Duration::from_secs(15),
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            overrides: HashMap::new(),
        }
    }

    /// Overrides the anti-risk-control [`GuardPolicy`].
    #[must_use]
    pub fn guard_policy(mut self, policy: GuardPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Attaches a [`GuardObserver`] for state-transition notifications.
    #[must_use]
    pub fn guard_observer(mut self, observer: Arc<dyn GuardObserver>) -> Self {
        self.observer = observer;
        self
    }

    /// Receives new `OpenAPI` credentials when the current authorization is refreshed.
    #[must_use]
    pub fn token_refresh_observer(mut self, observer: Arc<dyn TokenRefreshObserver>) -> Self {
        self.token_refresh_observer = Some(observer);
        self
    }

    /// Injects a custom [`Clock`] (e.g., [`p115_core::ManualClock`] for tests).
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the per-request HTTP timeout.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the default `User-Agent` header for non-override calls.
    #[must_use]
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Overrides the base URL pool for a specific [`ApiDomain`] (primarily for Wiremock tests or proxies).
    #[must_use]
    pub fn base_url_override(mut self, domain: ApiDomain, url: impl Into<String>) -> Self {
        self.overrides.insert(domain, vec![url.into()]);
        self
    }

    /// Overrides all [`ApiDomain`] pools with a single base URL (ideal for mock server tests).
    #[must_use]
    pub fn mock_all_domains(mut self, base_url: impl Into<String>) -> Self {
        let url = base_url.into();
        for domain in [
            ApiDomain::WebApi,
            ApiDomain::ProApi,
            ApiDomain::QrCodeApi,
            ApiDomain::PassportApi,
            ApiDomain::CloudDownload,
            ApiDomain::LifeApi,
            ApiDomain::MyApi,
            ApiDomain::UploadApi,
        ] {
            self.overrides.insert(domain, vec![url.clone()]);
        }
        self
    }

    /// Builds and validates the [`P115Client`].
    pub fn build(mut self) -> Result<P115Client> {
        let mut take_pool = |domain: ApiDomain| -> Result<Option<EndpointPool>> {
            match self.overrides.remove(&domain) {
                Some(urls) => Ok(Some(EndpointPool::new(urls, Arc::clone(&self.clock))?)),
                None => Ok(None),
            }
        };

        let web_pool = take_pool(ApiDomain::WebApi)?;
        let pro_pool = take_pool(ApiDomain::ProApi)?;
        let qrcode_pool = take_pool(ApiDomain::QrCodeApi)?;
        let passport_pool = take_pool(ApiDomain::PassportApi)?;
        let cloud_pool = take_pool(ApiDomain::CloudDownload)?;
        let life_pool = take_pool(ApiDomain::LifeApi)?;
        let my_pool = take_pool(ApiDomain::MyApi)?;
        let upload_pool = take_pool(ApiDomain::UploadApi)?;

        let transport = GuardedTransport::new(
            self.credentials,
            &self.policy,
            &self.clock,
            &self.observer,
            self.token_refresh_observer,
            self.timeout,
            self.user_agent,
            web_pool,
            pro_pool,
            qrcode_pool,
            passport_pool,
            cloud_pool,
            life_pool,
            my_pool,
            upload_pool,
        )?;

        Ok(P115Client {
            transport: Arc::new(transport),
            upload_identity: Arc::default(),
        })
    }
}

/// Primary asynchronous client for 115 Cloud APIs backed by the 7-stage guard moat.
#[derive(Clone)]
pub struct P115Client {
    transport: Arc<GuardedTransport>,
    /// `(user_id, userkey)` for cookie uploads, fetched once.
    upload_identity: Arc<tokio::sync::OnceCell<(String, String)>>,
}

impl P115Client {
    /// Returns a [`P115ClientBuilder`] configured with `credentials`.
    #[must_use]
    pub fn builder(credentials: Credentials) -> P115ClientBuilder {
        P115ClientBuilder::new(credentials)
    }

    /// Creates a client using default [`GuardPolicy`] settings.
    pub fn new(credentials: Credentials) -> Result<Self> {
        Self::builder(credentials).build()
    }

    /// Returns a snapshot of the current credentials.
    #[must_use]
    pub fn credentials(&self) -> Credentials {
        self.transport.credentials()
    }

    #[must_use]
    fn is_openapi(&self) -> bool {
        self.transport.is_openapi()
    }

    /// Returns the current circuit-breaker state.
    #[must_use]
    pub fn guard_state(&self) -> GuardState {
        self.transport.guard_state()
    }

    /// Resets the circuit breaker to [`GuardState::HalfOpen`] for controlled probing.
    pub async fn reset_guard_to_half_open(&self) {
        self.transport.reset_guard_to_half_open().await;
    }

    /// Manually trips the circuit breaker to [`GuardState::Open`].
    pub async fn trip_guard_manual(&self, reason: impl Into<String>) {
        self.transport.trip_guard_manual(reason).await;
    }

    /// Starts a 115 QR login session scoped to `app` (preventing session eviction across devices).
    pub async fn qr_start(&self, app: ClientApp) -> Result<QrSession> {
        // 115 issues scannable QR tokens reliably from `/api/1.0/web/1.0/token/`;
        // the target `app` (`apple_tv`, `os_mac`, etc.) is bound during cookie exchange.
        const QR_TOKEN_PATH: &str = "/api/1.0/web/1.0/token/";
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::QrCodeApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: QR_TOKEN_PATH,
                query: &[],
                form: None,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: false,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp.body.get("data").ok_or_else(|| {
            P115Error::Transport("missing `data` in qr_start response".to_owned())
        })?;

        let uid = data
            .get("uid")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `data.uid` in qr_start".to_owned()))?
            .to_owned();
        let time = data
            .get("time")
            .and_then(value_to_i64)
            .ok_or_else(|| P115Error::Transport("missing `data.time` in qr_start".to_owned()))?;
        let sign = data
            .get("sign")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `data.sign` in qr_start".to_owned()))?
            .to_owned();
        let qrcode_url = data
            .get("qrcode")
            .and_then(Value::as_str)
            .map_or_else(|| format!("https://115.com/scan/dg-{uid}"), str::to_owned);

        Ok(QrSession {
            uid,
            time,
            sign,
            qrcode_url,
            app,
        })
    }

    /// Polls QR scan status and automatically exchanges confirmed scans for Cookie credentials.
    pub async fn qr_poll(&self, session: &QrSession) -> Result<QrPollState> {
        let query = vec![
            ("uid".to_owned(), session.uid.clone()),
            ("time".to_owned(), session.time.to_string()),
            ("sign".to_owned(), session.sign.clone()),
        ];
        let resp = self
            .transport
            .execute_with_min_timeout(
                RequestSpec {
                    domain: ApiDomain::QrCodeApi,
                    kind: OperationKind::Read,
                    method: Method::GET,
                    path: "/get/status/",
                    query: &query,
                    form: None,
                    user_agent_override: None,
                    coalesce_key: None,
                    include_auth: false,
                    enforce_api_state: false,
                    raw: None,
                },
                QR_LONG_POLL_MIN_TIMEOUT,
            )
            .await?;

        let state_code = resp.body.get("state").and_then(value_to_i64).unwrap_or(0);
        if state_code == 0 {
            return Ok(QrPollState::Expired);
        }

        let status_code = resp
            .body
            .get("data")
            .and_then(|d| d.get("status"))
            .and_then(value_to_i64)
            .unwrap_or(0);

        match status_code {
            0 => Ok(QrPollState::Waiting),
            1 => Ok(QrPollState::Scanned),
            2 => {
                let result = self.exchange_qr_login(session).await?;
                Ok(QrPollState::Confirmed(result))
            }
            -1 => Ok(QrPollState::Expired),
            -2 => Ok(QrPollState::Cancelled),
            other => Err(P115Error::ApiError {
                code: other,
                message: format!("unexpected QR poll status {other}"),
            }),
        }
    }

    async fn exchange_qr_login(&self, session: &QrSession) -> Result<QrLoginResult> {
        let (endpoint_app, ua_override) = match session.app {
            ClientApp::Ios => ("ios", Some("UPhone/1.0.0")),
            ClientApp::QIos => ("ios", Some("OfficePhone/1.0.0")),
            ClientApp::Ipad => ("ios", Some("UPad/1.0.0")),
            ClientApp::QIpad => ("ios", Some("OfficePad/1.0.0")),
            other => (other.as_str(), None),
        };
        let path = format!("/app/1.0/{endpoint_app}/1.0/login/qrcode/");
        let form = vec![("account".to_owned(), session.uid.clone())];

        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::QrCodeApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: &path,
                query: &[],
                form: Some(&form),
                user_agent_override: ua_override,
                coalesce_key: None,
                include_auth: false,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp.body.get("data").ok_or_else(|| {
            P115Error::Transport("missing `data` in QR login confirmation".to_owned())
        })?;
        let cookie_obj = data.get("cookie").ok_or_else(|| {
            P115Error::Transport("missing `data.cookie` in QR login confirmation".to_owned())
        })?;

        let uid = cookie_obj
            .get("UID")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `UID` cookie".to_owned()))?;
        let cid = cookie_obj
            .get("CID")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `CID` cookie".to_owned()))?;
        let seid = cookie_obj
            .get("SEID")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `SEID` cookie".to_owned()))?;
        let kid = cookie_obj.get("KID").and_then(Value::as_str);

        let user_id = data
            .get("user_id")
            .and_then(value_to_u64)
            .or_else(|| uid.split('_').next().and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(0);
        let user_name = data
            .get("user_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        Ok(QrLoginResult {
            user_id,
            user_name,
            credentials: Credentials::from_cookie_parts(uid, cid, seid, kid),
        })
    }

    /// Starts a 115 `OpenAPI` PKCE QR authorization session for `client_id` (`AppID`).
    pub async fn openapi_qr_start(&self, client_id: &str) -> Result<OpenApiQrSession> {
        let trimmed_id = client_id.trim();
        if trimmed_id.is_empty() {
            return Err(P115Error::InvalidInput(
                "client_id (AppID) cannot be empty".to_owned(),
            ));
        }

        let mut entropy = [0u8; 32];
        rand::fill(&mut entropy);
        let mut code_verifier = String::with_capacity(64);
        for b in entropy {
            let _ = write!(code_verifier, "{b:02x}");
        }
        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = STANDARD.encode(digest);

        let form = vec![
            ("client_id".to_owned(), trimmed_id.to_owned()),
            ("code_challenge".to_owned(), code_challenge),
            ("code_challenge_method".to_owned(), "sha256".to_owned()),
        ];

        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::QrCodeApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/open/authDeviceCode",
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: false,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp.body.get("data").ok_or_else(|| {
            P115Error::Transport("missing `data` in openapi_qr_start response".to_owned())
        })?;

        let uid = data
            .get("uid")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `data.uid` in OpenAPI QR".to_owned()))?
            .to_owned();
        let time = data
            .get("time")
            .and_then(value_to_i64)
            .ok_or_else(|| P115Error::Transport("missing `data.time` in OpenAPI QR".to_owned()))?;
        let sign = data
            .get("sign")
            .and_then(Value::as_str)
            .ok_or_else(|| P115Error::Transport("missing `data.sign` in OpenAPI QR".to_owned()))?
            .to_owned();
        let qrcode_url = data
            .get("qrcode")
            .and_then(Value::as_str)
            .map_or_else(|| format!("https://115.com/scan/dg-{uid}"), str::to_owned);

        Ok(OpenApiQrSession {
            uid,
            time,
            sign,
            qrcode_url,
            client_id: trimmed_id.to_owned(),
            code_verifier,
        })
    }

    /// Polls an `OpenAPI` PKCE QR authorization session and exchanges confirmed scans for OAuth tokens.
    pub async fn openapi_qr_poll(&self, session: &OpenApiQrSession) -> Result<OpenApiQrPollState> {
        let query = vec![
            ("uid".to_owned(), session.uid.clone()),
            ("time".to_owned(), session.time.to_string()),
            ("sign".to_owned(), session.sign.clone()),
        ];
        let resp = self
            .transport
            .execute_with_min_timeout(
                RequestSpec {
                    domain: ApiDomain::QrCodeApi,
                    kind: OperationKind::Read,
                    method: Method::GET,
                    path: "/get/status/",
                    query: &query,
                    form: None,
                    user_agent_override: None,
                    coalesce_key: None,
                    include_auth: false,
                    enforce_api_state: false,
                    raw: None,
                },
                QR_LONG_POLL_MIN_TIMEOUT,
            )
            .await?;

        let state_code = resp.body.get("state").and_then(value_to_i64).unwrap_or(0);
        if state_code == 0 {
            return Ok(OpenApiQrPollState::Expired);
        }

        let status_code = resp
            .body
            .get("data")
            .and_then(|d| d.get("status"))
            .and_then(value_to_i64)
            .unwrap_or(0);

        match status_code {
            0 => Ok(OpenApiQrPollState::Waiting),
            1 => Ok(OpenApiQrPollState::Scanned),
            2 => {
                let token = self.exchange_openapi_token(session).await?;
                Ok(OpenApiQrPollState::Confirmed(token))
            }
            -1 => Ok(OpenApiQrPollState::Expired),
            -2 => Ok(OpenApiQrPollState::Cancelled),
            other => Err(P115Error::ApiError {
                code: other,
                message: format!("unexpected OpenAPI QR poll status {other}"),
            }),
        }
    }

    async fn exchange_openapi_token(
        &self,
        session: &OpenApiQrSession,
    ) -> Result<OpenApiTokenResult> {
        let form = vec![
            ("uid".to_owned(), session.uid.clone()),
            ("code_verifier".to_owned(), session.code_verifier.clone()),
        ];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::QrCodeApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/open/deviceCodeToToken",
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: false,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        parse_openapi_token_response(&resp.body)
    }

    /// Refreshes an expired 115 `OpenAPI` `access_token` using `refresh_token`.
    pub async fn openapi_refresh_token(&self, refresh_token: &str) -> Result<OpenApiTokenResult> {
        let form = vec![("refresh_token".to_owned(), refresh_token.trim().to_owned())];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::QrCodeApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/open/refreshToken",
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: false,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        parse_openapi_token_response(&resp.body)
    }

    /// Queries the authenticated user's profile via 115 `OpenAPI` (`/open/user/info`).
    pub async fn user_info_open(&self) -> Result<UserInfo> {
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::ProApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/open/user/info",
                query: &[],
                form: None,
                user_agent_override: None,
                coalesce_key: Some("open_user_info".to_owned()),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp.body.get("data").ok_or_else(|| {
            P115Error::Transport("missing `data` in OpenAPI user_info response".to_owned())
        })?;
        let user_id = data.get("user_id").and_then(value_to_u64).ok_or_else(|| {
            P115Error::Transport("missing `user_id` in OpenAPI user_info".to_owned())
        })?;
        let user_name = data
            .get("user_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let is_vip = data
            .get("vip_info")
            .and_then(|v| v.get("is_vip"))
            .and_then(value_to_bool)
            .unwrap_or(false);

        Ok(UserInfo {
            user_id,
            user_name,
            is_vip,
        })
    }

    /// Queries the current authenticated user's basic info and VIP status.
    /// Automatically dispatches to `OpenAPI` when configured with [`Credentials::OpenApi`].
    pub async fn user_info(&self) -> Result<UserInfo> {
        if self.is_openapi() {
            return self.user_info_open().await;
        }
        let query = vec![
            ("ct".to_owned(), "ajax".to_owned()),
            ("ac".to_owned(), "get_user_aq".to_owned()),
        ];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::MyApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: Some("user_info".to_owned()),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp
            .body
            .get("data")
            .ok_or_else(|| P115Error::Transport("missing `data` in user_info".to_owned()))?;

        let user_id = data
            .get("uid")
            .or_else(|| data.get("user_id"))
            .and_then(value_to_u64)
            .or_else(|| self.credentials().user_id())
            .unwrap_or(0);
        let user_name = data
            .get("user_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let is_vip = data
            .get("vip")
            .or_else(|| data.get("is_vip"))
            .and_then(value_to_bool)
            .unwrap_or(false);

        Ok(UserInfo {
            user_id,
            user_name,
            is_vip,
        })
    }

    /// Queries total, used, and remaining cloud storage space for the authenticated account.
    pub async fn space_info(&self) -> Result<SpaceInfo> {
        if self.is_openapi() {
            let resp = self
                .transport
                .execute(RequestSpec {
                    domain: ApiDomain::ProApi,
                    kind: OperationKind::Read,
                    method: Method::GET,
                    path: "/open/user/info",
                    query: &[],
                    form: None,
                    user_agent_override: None,
                    coalesce_key: Some("open_user_info".to_owned()),
                    include_auth: true,
                    enforce_api_state: true,
                    raw: None,
                })
                .await?;
            let space_obj = resp
                .body
                .get("data")
                .and_then(|d| d.get("rt_space_info").or_else(|| d.get("space_info")));
            return parse_space_info(space_obj);
        }

        let query = vec![("count_space_nums".to_owned(), "0".to_owned())];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/files/index_info",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: Some("space_info".to_owned()),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let space_obj = resp
            .body
            .get("data")
            .and_then(|d| d.get("space_info").or_else(|| d.get("rt_space_info")));
        parse_space_info(space_obj)
    }

    /// Lists a single page of files/directories under `cid` (`limit` clamped to `1..=1150`).
    pub async fn fs_files(&self, cid: u64, offset: u64, limit: u32) -> Result<FsFilePage> {
        let effective_limit = limit.clamp(1, 1150);
        let query = vec![
            ("aid".to_owned(), "1".to_owned()),
            ("cid".to_owned(), cid.to_string()),
            ("offset".to_owned(), offset.to_string()),
            ("limit".to_owned(), effective_limit.to_string()),
            ("show_dir".to_owned(), "1".to_owned()),
            ("count_folders".to_owned(), "1".to_owned()),
            ("fc_mix".to_owned(), "0".to_owned()),
        ];

        let (domain, path, coalesce) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/ufile/files",
                format!("open_fs_files:{cid}:{offset}:{effective_limit}"),
            )
        } else {
            (
                ApiDomain::WebApi,
                "/files",
                format!("fs_files:{cid}:{offset}:{effective_limit}"),
            )
        };

        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Read,
                method: Method::GET,
                path,
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: Some(coalesce),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let count = resp.body.get("count").and_then(value_to_u64).unwrap_or(0);
        if cid != 0
            && let Some(resp_cid) = resp.body.get("cid").and_then(value_to_u64)
            && resp_cid != cid
        {
            return Err(P115Error::DirectoryNotFound { cid });
        }

        let mut items: Vec<FsNode> = if self.is_openapi() {
            let raw_items: Vec<RawOpenFsItem> = resp
                .body
                .get("data")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| {
                    P115Error::Transport(format!("failed parsing OpenAPI fs_files `data`: {e}"))
                })?
                .unwrap_or_default();
            raw_items
                .into_iter()
                .filter_map(|raw| raw.into_fs_node(cid))
                .collect()
        } else {
            let raw_items: Vec<RawFsItem> = resp
                .body
                .get("data")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| P115Error::Transport(format!("failed parsing fs_files `data`: {e}")))?
                .unwrap_or_default();
            raw_items
                .into_iter()
                .filter_map(|raw| raw.into_fs_node(cid))
                .collect()
        };

        // Guardrail 1: Detect silent fallback to root (`cid=0`) when querying a deleted/missing CID.
        if cid != 0 && items.iter().any(|node| node.parent_id != cid) {
            return Err(P115Error::DirectoryNotFound { cid });
        }

        // Guardrail 2: Truncate paginated results once `offset` reaches or exceeds `count`.
        if offset >= count {
            items.clear();
        }

        let path_breadcrumbs = parse_fs_breadcrumbs(&resp.body, cid);

        Ok(FsFilePage {
            cid,
            offset,
            limit: effective_limit,
            count,
            path: path_breadcrumbs,
            items,
        })
    }

    /// Fetches metadata for a single file or directory ID.
    pub async fn fs_file(&self, file_id: u64) -> Result<FsNode> {
        let query = vec![("file_id".to_owned(), file_id.to_string())];
        let (domain, path) = if self.is_openapi() {
            (ApiDomain::ProApi, "/open/folder/get_info")
        } else {
            (ApiDomain::WebApi, "/files/get_info")
        };
        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Read,
                method: Method::GET,
                path,
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: Some(format!("fs_file:{file_id}")),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let item_val = resp
            .body
            .get("data")
            .and_then(|d| d.as_array().and_then(|arr| arr.first()).or(Some(d)))
            .cloned()
            .ok_or_else(|| P115Error::Transport("missing `data` in fs_file".to_owned()))?;

        if let Some(node) = parse_open_folder_info(&item_val) {
            return Ok(node);
        }

        let raw: RawFsItem = serde_json::from_value(item_val)
            .map_err(|e| P115Error::Transport(format!("failed parsing fs_file item: {e}")))?;

        raw.into_fs_node(0)
            .ok_or_else(|| P115Error::Transport("fs_file entry missing file/dir ID".to_owned()))
    }

    /// Creates a directory named `name` inside `parent_id` and returns the new `cid`.
    pub async fn fs_mkdir(&self, parent_id: u64, name: &str) -> Result<u64> {
        let (domain, path, form) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/folder/add",
                vec![
                    ("pid".to_owned(), parent_id.to_string()),
                    ("file_name".to_owned(), name.to_owned()),
                ],
            )
        } else {
            (
                ApiDomain::WebApi,
                "/files/add",
                vec![
                    ("pid".to_owned(), parent_id.to_string()),
                    ("cname".to_owned(), name.to_owned()),
                ],
            )
        };
        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Write,
                method: Method::POST,
                path,
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        resp.body
            .get("cid")
            .or_else(|| {
                resp.body
                    .get("data")
                    .and_then(|d| d.get("cid").or_else(|| d.get("file_id")))
            })
            .and_then(value_to_u64)
            .ok_or_else(|| P115Error::Transport("missing `cid` in fs_mkdir response".to_owned()))
    }

    /// Moves `file_ids` into `target_cid`.
    pub async fn fs_move(&self, file_ids: &[u64], target_cid: u64) -> Result<()> {
        if file_ids.is_empty() {
            return Err(P115Error::InvalidInput(
                "fs_move requires at least one file ID".to_owned(),
            ));
        }
        // Guardrail 3: Reject automated moves targeting root directory `0`.
        if target_cid == 0 {
            return Err(P115Error::RootMoveForbidden);
        }
        let (domain, path, form) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/ufile/move",
                vec![
                    ("to_cid".to_owned(), target_cid.to_string()),
                    ("file_ids".to_owned(), join_u64_csv(file_ids)),
                ],
            )
        } else {
            let mut form = vec![("pid".to_owned(), target_cid.to_string())];
            for (idx, fid) in file_ids.iter().enumerate() {
                form.push((format!("fid[{idx}]"), fid.to_string()));
            }
            (ApiDomain::WebApi, "/files/move", form)
        };
        self.transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Write,
                method: Method::POST,
                path,
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(())
    }

    /// Copies `file_ids` into `target_cid`.
    pub async fn fs_copy(&self, file_ids: &[u64], target_cid: u64) -> Result<()> {
        if file_ids.is_empty() {
            return Err(P115Error::InvalidInput(
                "fs_copy requires at least one file ID".to_owned(),
            ));
        }
        // Guardrail 3: Reject automated copies targeting root directory `0`.
        if target_cid == 0 {
            return Err(P115Error::RootMoveForbidden);
        }
        let (domain, path, form) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/ufile/copy",
                vec![
                    ("pid".to_owned(), target_cid.to_string()),
                    ("file_id".to_owned(), join_u64_csv(file_ids)),
                    ("nodupli".to_owned(), "0".to_owned()),
                ],
            )
        } else {
            let mut form = vec![("pid".to_owned(), target_cid.to_string())];
            for (idx, fid) in file_ids.iter().enumerate() {
                form.push((format!("fid[{idx}]"), fid.to_string()));
            }
            (ApiDomain::WebApi, "/files/copy", form)
        };
        self.transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Write,
                method: Method::POST,
                path,
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(())
    }

    /// Renames `file_id` to `new_name`.
    pub async fn fs_rename(&self, file_id: u64, new_name: &str) -> Result<()> {
        let (domain, path, form) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/ufile/update",
                vec![
                    ("file_id".to_owned(), file_id.to_string()),
                    ("file_name".to_owned(), new_name.to_owned()),
                ],
            )
        } else {
            (
                ApiDomain::WebApi,
                "/files/batch_rename",
                vec![(format!("files_new_name[{file_id}]"), new_name.to_owned())],
            )
        };
        self.transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Write,
                method: Method::POST,
                path,
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(())
    }

    /// Moves `file_ids` to the recycle bin (`/rb/delete` or `OpenAPI` `/open/ufile/delete`).
    pub async fn fs_delete(&self, file_ids: &[u64]) -> Result<()> {
        if file_ids.is_empty() {
            return Err(P115Error::InvalidInput(
                "fs_delete requires at least one file ID".to_owned(),
            ));
        }
        let (domain, path, form) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/ufile/delete",
                vec![("file_ids".to_owned(), join_u64_csv(file_ids))],
            )
        } else {
            let form: Vec<(String, String)> = file_ids
                .iter()
                .enumerate()
                .map(|(idx, fid)| (format!("fid[{idx}]"), fid.to_string()))
                .collect();
            (ApiDomain::WebApi, "/rb/delete", form)
        };
        self.transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Write,
                method: Method::POST,
                path,
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(())
    }

    /// Resolves a CDN direct download URL bound to `user_agent`.
    ///
    /// Cookie credentials call `/app/chrome/downurl` with clean-room [`m115`] encryption, while
    /// `OpenAPI` credentials dispatch to `/open/ufile/downurl`. Concurrent requests sharing
    /// `(account, pickcode, user_agent)` are coalesced via Singleflight.
    pub async fn download_url(&self, pickcode: &str, user_agent: &str) -> Result<DirectUrl> {
        let pc = PickCode::parse(pickcode)?;
        if self.is_openapi() {
            return self.download_url_open(pc.as_str(), user_agent).await;
        }
        let req_payload = json!({ "pickcode": pc.as_str() }).to_string();
        let key = m115::generate_key();
        let encrypted_data = m115::encode(req_payload.as_bytes(), key)?;
        let form = vec![("data".to_owned(), encrypted_data)];
        let coalesce = format!("downurl:{}:{user_agent}", pc.as_str());

        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::ProApi,
                kind: OperationKind::Read,
                method: Method::POST,
                path: "/app/chrome/downurl",
                query: &[],
                form: Some(&form),
                user_agent_override: Some(user_agent),
                coalesce_key: Some(coalesce),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data_field = resp
            .body
            .get("data")
            .ok_or_else(|| P115Error::Transport("missing `data` in downurl response".to_owned()))?;

        let decoded_map: Value = match data_field {
            Value::String(b64) => {
                let plain = m115::decode(b64, key)?;
                serde_json::from_slice(&plain).map_err(|e| {
                    P115Error::Cipher(format!("invalid JSON inside decrypted m115 payload: {e}"))
                })?
            }
            Value::Object(_) => data_field.clone(),
            _ => {
                return Err(P115Error::Transport(
                    "unexpected `data` type in downurl response".to_owned(),
                ));
            }
        };

        parse_downurl_entry_map(&decoded_map, pc.as_str(), user_agent, resp.set_cookies)
    }

    async fn download_url_open(&self, pickcode: &str, user_agent: &str) -> Result<DirectUrl> {
        let form = vec![("pick_code".to_owned(), pickcode.to_owned())];
        let coalesce = format!("open_downurl:{pickcode}:{user_agent}");

        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::ProApi,
                kind: OperationKind::Read,
                method: Method::POST,
                path: "/open/ufile/downurl",
                query: &[],
                form: Some(&form),
                user_agent_override: Some(user_agent),
                coalesce_key: Some(coalesce),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data_field = resp.body.get("data").ok_or_else(|| {
            P115Error::Transport("missing `data` in OpenAPI downurl response".to_owned())
        })?;
        parse_downurl_entry_map(data_field, pickcode, user_agent, resp.set_cookies)
    }

    /// Reads a directory snapshot page of a 115 share link (used for 0-byte share STRM indexing).
    pub async fn share_snap(
        &self,
        share_code: &str,
        receive_code: Option<&str>,
        cid: u64,
        offset: u64,
        limit: u32,
    ) -> Result<SharePage> {
        if self.is_openapi() {
            return Err(P115Error::InvalidInput(
                "115 分享接口需要扫码或 Cookie 登录的账号，OpenAPI 授权账号暂不支持".to_owned(),
            ));
        }
        let effective_limit = limit.clamp(1, 1000);
        let query = vec![
            ("share_code".to_owned(), share_code.to_owned()),
            (
                "receive_code".to_owned(),
                receive_code.unwrap_or("").to_owned(),
            ),
            ("cid".to_owned(), cid.to_string()),
            ("offset".to_owned(), offset.to_string()),
            ("limit".to_owned(), effective_limit.to_string()),
        ];
        // The receive code is part of the key: a request with a wrong code must not be
        // answered from a just-finished request that used the right one, or vice versa.
        let coalesce = format!(
            "share_snap:{share_code}:{}:{cid}:{offset}:{effective_limit}",
            receive_code.unwrap_or("")
        );
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/share/snap",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: Some(coalesce),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp
            .body
            .get("data")
            .ok_or_else(|| P115Error::Transport("missing `data` in share_snap".to_owned()))?;

        let count = data.get("count").and_then(value_to_u64).unwrap_or(0);
        let raw_items: Vec<RawShareItem> = data
            .get("list")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| P115Error::Transport(format!("failed parsing share_snap `list`: {e}")))?
            .unwrap_or_default();

        let items: Vec<ShareNode> = raw_items
            .into_iter()
            .filter_map(|raw| raw.into_share_node(cid))
            .collect();

        let title = data
            .get("shareinfo")
            .and_then(|info| info.get("share_title"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        let expiry = data
            .get("shareinfo")
            .map(ShareExpiry::from_share_info)
            .unwrap_or_default();

        Ok(SharePage {
            share_code: share_code.to_owned(),
            title,
            expiry,
            cid,
            offset,
            limit: effective_limit,
            count,
            items,
        })
    }

    /// Saves selected `file_ids` from a share link into `target_cid`.
    pub async fn share_receive(
        &self,
        share_code: &str,
        receive_code: Option<&str>,
        file_ids: &[u64],
        target_cid: u64,
    ) -> Result<()> {
        if self.is_openapi() {
            return Err(P115Error::InvalidInput(
                "115 分享接口需要扫码或 Cookie 登录的账号，OpenAPI 授权账号暂不支持".to_owned(),
            ));
        }
        if file_ids.is_empty() {
            return Err(P115Error::InvalidInput(
                "share_receive requires at least one file ID".to_owned(),
            ));
        }
        let joined_ids = file_ids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let form = vec![
            ("share_code".to_owned(), share_code.to_owned()),
            (
                "receive_code".to_owned(),
                receive_code.unwrap_or("").to_owned(),
            ),
            ("file_id".to_owned(), joined_ids),
            ("cid".to_owned(), target_cid.to_string()),
        ];

        self.transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/share/receive",
                query: &[],
                form: Some(&form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(())
    }

    /// Resolves a CDN direct URL for one file inside a share link **without** saving it to the drive.
    ///
    /// Uses the desktop `GET proapi.115.com/os_windows/2.0/share/downurl` endpoint, which does not
    /// trigger a transfer. The returned URL is pinned to `user_agent` like [`Self::download_url`].
    pub async fn share_download_url(
        &self,
        share_code: &str,
        receive_code: Option<&str>,
        file_id: u64,
        user_agent: &str,
    ) -> Result<DirectUrl> {
        if self.is_openapi() {
            return Err(P115Error::InvalidInput(
                "115 分享接口需要扫码或 Cookie 登录的账号，OpenAPI 授权账号暂不支持".to_owned(),
            ));
        }
        let query = vec![
            ("share_code".to_owned(), share_code.to_owned()),
            (
                "receive_code".to_owned(),
                receive_code.unwrap_or("").to_owned(),
            ),
            ("file_id".to_owned(), file_id.to_string()),
        ];
        let coalesce = format!(
            "share_downurl:{share_code}:{}:{file_id}:{user_agent}",
            receive_code.unwrap_or("")
        );
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::ProApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/os_windows/2.0/share/downurl",
                query: &query,
                form: None,
                user_agent_override: Some(user_agent),
                coalesce_key: Some(coalesce),
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        let data = resp
            .body
            .get("data")
            .filter(|d| d.is_object())
            .ok_or_else(|| P115Error::ApiError {
                code: 50015,
                message: "分享文件不存在、是目录或者不支持此操作".to_owned(),
            })?;
        let url = data
            .get("url")
            .and_then(|u| u.get("url").or(Some(u)))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| P115Error::ApiError {
                code: 50015,
                message: "分享中的目标是目录或暂时无法获取直链".to_owned(),
            })?
            .to_owned();

        Ok(DirectUrl {
            file_id: data.get("fid").and_then(value_to_u64).unwrap_or(file_id),
            file_name: data
                .get("fn")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            file_size: data.get("fs").and_then(value_to_u64).unwrap_or(0),
            pickcode: String::new(),
            url,
            user_agent: user_agent.to_owned(),
            cookies: resp.set_cookies,
        })
    }

    /// Queries incremental 115 life-activity events starting from `start_cursor` (`life_list`).
    pub async fn life_list(&self, start_cursor: i64) -> Result<LifePage> {
        let query = vec![("start".to_owned(), start_cursor.to_string())];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::LifeApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/api/1.0/web/1.0/life/life_list",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        parse_life_page(resp.body.get("data"))
    }

    /// Queries detailed file behavior events by `event_type` (`/behavior/detail`).
    pub async fn life_behavior_detail(
        &self,
        event_type: &str,
        offset: u64,
        limit: u32,
    ) -> Result<LifePage> {
        let query = vec![
            ("type".to_owned(), event_type.to_owned()),
            ("offset".to_owned(), offset.to_string()),
            ("limit".to_owned(), limit.clamp(1, 1000).to_string()),
        ];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/behavior/detail",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;

        parse_life_page(resp.body.get("data"))
    }

    /// Submits magnet / ed2k / HTTP(S) / FTP links as cloud download (离线下载) tasks
    /// saving into `save_cid` (`0` keeps 115's default folder).
    ///
    /// Each link gets its own result: one rejected link does not fail the others.
    pub async fn offline_add_urls(
        &self,
        urls: &[String],
        save_cid: u64,
    ) -> Result<Vec<OfflineAddResult>> {
        let urls: Vec<&str> = urls
            .iter()
            .map(|u| u.trim())
            .filter(|u| !u.is_empty())
            .collect();
        if urls.is_empty() {
            return Err(P115Error::InvalidInput(
                "offline_add_urls requires at least one link".to_owned(),
            ));
        }

        let body = if self.is_openapi() {
            let mut form = vec![("urls".to_owned(), urls.join("\n"))];
            if save_cid != 0 {
                form.push(("wp_path_id".to_owned(), save_cid.to_string()));
            }
            self.transport
                .execute(RequestSpec {
                    domain: ApiDomain::ProApi,
                    kind: OperationKind::Write,
                    method: Method::POST,
                    path: "/open/offline/add_task_urls",
                    query: &[],
                    form: Some(&form),
                    user_agent_override: None,
                    coalesce_key: None,
                    include_auth: true,
                    enforce_api_state: false,
                    raw: None,
                })
                .await?
                .body
        } else {
            let mut payload = serde_json::Map::new();
            for (idx, url) in urls.iter().enumerate() {
                payload.insert(format!("url[{idx}]"), Value::String((*url).to_owned()));
            }
            if save_cid != 0 {
                payload.insert("wp_path_id".to_owned(), Value::String(save_cid.to_string()));
            }
            payload.insert("ac".to_owned(), Value::String("add_task_urls".to_owned()));
            payload.insert(
                "app_ver".to_owned(),
                Value::String(CLOUD_DOWNLOAD_APP_VERSION.to_owned()),
            );
            let key = m115::generate_key();
            let encrypted = m115::encode(Value::Object(payload).to_string().as_bytes(), key)?;
            let form = vec![("data".to_owned(), encrypted)];
            let v = CLOUD_DOWNLOAD_APP_VERSION;
            let user_agent =
                format!("Mozilla/5.0 115disk/{v} 115Browser/{v} 115wangpan_android/{v}");
            let mut body = self
                .transport
                .execute(RequestSpec {
                    domain: ApiDomain::CloudDownload,
                    kind: OperationKind::Write,
                    method: Method::POST,
                    path: "/lixianssp/",
                    query: &[],
                    form: Some(&form),
                    user_agent_override: Some(&user_agent),
                    coalesce_key: None,
                    include_auth: true,
                    enforce_api_state: false,
                    raw: None,
                })
                .await?
                .body;
            if let Some(Value::String(b64)) = body.get("data")
                && let Ok(plain) = m115::decode(b64, key)
                && let Ok(decoded) = serde_json::from_slice::<Value>(&plain)
            {
                body["data"] = decoded;
            }
            body
        };

        parse_offline_add(&body, &urls)
    }

    /// Lists cloud download tasks, newest first. `page` starts at 1.
    pub async fn offline_tasks(&self, page: u32) -> Result<OfflineTaskPage> {
        let page = page.max(1);
        let (domain, path, query) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/offline/get_task_list",
                vec![("page".to_owned(), page.to_string())],
            )
        } else {
            (
                ApiDomain::CloudDownload,
                "/web/",
                vec![
                    ("ac".to_owned(), "task_lists".to_owned()),
                    ("page".to_owned(), page.to_string()),
                    ("page_size".to_owned(), OFFLINE_PAGE_SIZE.to_string()),
                ],
            )
        };
        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Read,
                method: Method::GET,
                path,
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(parse_offline_page(&resp.body, page))
    }

    /// Removes cloud download tasks; with `delete_files` also the files they produced.
    pub async fn offline_delete(&self, info_hashes: &[String], delete_files: bool) -> Result<()> {
        if info_hashes.is_empty() {
            return Err(P115Error::InvalidInput(
                "offline_delete requires at least one info_hash".to_owned(),
            ));
        }
        let flag = if delete_files { "1" } else { "0" };
        let mut requests: Vec<FormRequest<'_>> = Vec::new();
        if self.is_openapi() {
            for hash in info_hashes {
                requests.push((
                    ApiDomain::ProApi,
                    "/open/offline/del_task",
                    vec![
                        ("info_hash".to_owned(), hash.clone()),
                        ("del_source_file".to_owned(), flag.to_owned()),
                    ],
                ));
            }
        } else {
            let mut form = vec![
                ("ac".to_owned(), "task_del".to_owned()),
                ("flag".to_owned(), flag.to_owned()),
            ];
            for (idx, hash) in info_hashes.iter().enumerate() {
                form.push((format!("hash[{idx}]"), hash.clone()));
            }
            requests.push((ApiDomain::CloudDownload, "/web/", form));
        }
        for (domain, path, form) in requests {
            self.transport
                .execute(RequestSpec {
                    domain,
                    kind: OperationKind::Write,
                    method: Method::POST,
                    path,
                    query: &[],
                    form: Some(&form),
                    user_agent_override: None,
                    coalesce_key: None,
                    include_auth: true,
                    enforce_api_state: true,
                    raw: None,
                })
                .await?;
        }
        Ok(())
    }

    /// Lists the recycle bin, newest deletion first (`/rb` or `OpenAPI` `/open/rb/list`).
    pub async fn recycle_list(&self, offset: u64, limit: u32) -> Result<RecyclePage> {
        let mut query = vec![
            ("offset".to_owned(), offset.to_string()),
            ("limit".to_owned(), limit.max(1).to_string()),
        ];
        let (domain, path) = if self.is_openapi() {
            (ApiDomain::ProApi, "/open/rb/list")
        } else {
            query.push(("aid".to_owned(), "7".to_owned()));
            query.push(("cid".to_owned(), "0".to_owned()));
            (ApiDomain::WebApi, "/rb")
        };
        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Read,
                method: Method::GET,
                path,
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(parse_recycle_page(&resp.body))
    }

    /// Restores recycle bin entries to where they were deleted from.
    ///
    /// 115 answers per entry, so a successful call can still return refused ones. Do not run
    /// restores concurrently on one account.
    pub async fn recycle_restore(&self, ids: &[u64]) -> Result<Vec<RecycleRestoreFailure>> {
        require_recycle_ids(ids)?;
        let (domain, path, form) = if self.is_openapi() {
            (
                ApiDomain::ProApi,
                "/open/rb/revert",
                vec![("tid".to_owned(), join_u64_csv(ids))],
            )
        } else {
            let form = ids
                .iter()
                .enumerate()
                .map(|(idx, id)| (format!("rid[{idx}]"), id.to_string()))
                .collect();
            (ApiDomain::WebApi, "/rb/revert", form)
        };
        let body = self.recycle_write(domain, path, &form).await?;
        Ok(parse_recycle_restore(&body))
    }

    /// Permanently deletes recycle bin entries. This cannot be undone.
    ///
    /// `password` is the account's 6-digit security key, needed when
    /// [`RecyclePage::password_required`] is set.
    pub async fn recycle_delete(&self, ids: &[u64], password: Option<&str>) -> Result<()> {
        require_recycle_ids(ids)?;
        self.recycle_purge(Some(ids), password).await
    }

    /// Permanently deletes everything in the recycle bin. This cannot be undone.
    pub async fn recycle_clear(&self, password: Option<&str>) -> Result<()> {
        self.recycle_purge(None, password).await
    }

    /// 115 empties the whole bin when `tid` is missing, so `None` is only passed by `recycle_clear`.
    async fn recycle_purge(&self, ids: Option<&[u64]>, password: Option<&str>) -> Result<()> {
        let mut form = Vec::new();
        if let Some(ids) = ids {
            form.push(("tid".to_owned(), join_u64_csv(ids)));
        }
        if let Some(password) = password.map(str::trim).filter(|p| !p.is_empty()) {
            form.push(("password".to_owned(), password.to_owned()));
        }
        let (domain, path) = if self.is_openapi() {
            (ApiDomain::ProApi, "/open/rb/del")
        } else {
            (ApiDomain::WebApi, "/rb/secret_del")
        };
        self.recycle_write(domain, path, &form).await?;
        Ok(())
    }

    async fn recycle_write(
        &self,
        domain: ApiDomain,
        path: &str,
        form: &[(String, String)],
    ) -> Result<Value> {
        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind: OperationKind::Write,
                method: Method::POST,
                path,
                query: &[],
                form: Some(form),
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        Ok(resp.body)
    }

    /// Returns temporary OSS credentials from the official `OpenAPI` upload endpoint.
    pub async fn upload_get_token(&self) -> Result<UploadStsToken> {
        let data = self
            .upload_api(Method::GET, "/open/upload/get_token", None)
            .await?;
        let data = match data.as_array().map(Vec::as_slice) {
            Some([entry]) => entry,
            _ => &data,
        };
        Ok(UploadStsToken {
            endpoint: upload_field(data, &["endpoint"])?,
            access_key_id: upload_field(data, &["AccessKeyId", "AccessKeyID"])?,
            access_key_secret: upload_field(data, &["AccessKeySecret"])?,
            security_token: upload_field(data, &["SecurityToken"])?,
            expiration: first_str(data, &["expiration", "Expiration"]).map(str::to_owned),
        })
    }

    /// Initializes an `OpenAPI` upload; 115 may deduplicate it or request a file range hash.
    pub async fn upload_init(&self, req: &UploadInitRequest) -> Result<UploadInitOutcome> {
        let target = upload_target(req.target_cid)?;
        if req.file_name.trim().is_empty() {
            return Err(P115Error::InvalidInput(
                "missing upload file name".to_owned(),
            ));
        }
        let sha1 = upload_sha1(&req.file_sha1)?;
        if !self.is_openapi() {
            return self.upload_init_cookie(req, &target, sha1).await;
        }
        let mut form = vec![
            ("file_name".to_owned(), req.file_name.clone()),
            ("file_size".to_owned(), req.file_size.to_string()),
            ("target".to_owned(), target.clone()),
            ("fileid".to_owned(), sha1.clone()),
            ("preid".to_owned(), upload_sha1(&req.pre_sha1)?),
            ("topupload".to_owned(), "0".to_owned()),
        ];
        for (key, value) in [
            ("sign_key", &req.sign_key),
            ("sign_val", &req.sign_val),
            ("pick_code", &req.pick_code),
        ] {
            if let Some(value) = value {
                form.push((key.to_owned(), value.clone()));
            }
        }
        let data = self
            .upload_api(Method::POST, "/open/upload/init", Some(&form))
            .await?;
        match first_i64(&data, &["status"]) {
            Some(2) => Ok(UploadInitOutcome::InstantSuccess {
                pickcode: first_str(&data, &["pick_code"]).map(str::to_owned),
                file_id: data.get("file_id").and_then(value_to_u64),
                file_name: req.file_name.clone(),
                sha1,
                size_bytes: req.file_size,
            }),
            Some(7) => range_challenge(&data, req.file_size),
            Some(1) => Ok(UploadInitOutcome::OssUpload(upload_ticket(&data, &target)?)),
            _ => Err(P115Error::Transport(
                "unexpected OpenAPI upload status".to_owned(),
            )),
        }
    }

    /// Cookie upload init (`uplb.115.com/4.0/initupload.php`): only instant uploads are
    /// supported, so a file 115 does not already hold is an error rather than an OSS ticket.
    async fn upload_init_cookie(
        &self,
        req: &UploadInitRequest,
        target: &str,
        sha1: String,
    ) -> Result<UploadInitOutcome> {
        let (user_id, user_key) = self.cookie_upload_identity().await?;
        let timestamp = u32::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
        )
        .unwrap_or(u32::MAX);
        let form = cookie_upload_form(&CookieUploadFields {
            user_id: &user_id,
            user_key: &user_key,
            sha1: &sha1,
            file_name: &req.file_name,
            file_size: req.file_size,
            target,
            sign_key: req.sign_key.as_deref().unwrap_or(""),
            sign_val: req.sign_val.as_deref().unwrap_or(""),
            timestamp,
        });
        let cipher = p115_cipher::EcdhCipher::new()?;
        let query = [("k_ec".to_owned(), cipher.encode_token(timestamp))];
        let decode = |bytes: &[u8]| cipher.decrypt(bytes);
        let raw = crate::transport::RawExchange {
            content_type: "application/x-www-form-urlencoded",
            body: cipher.encrypt(form.as_bytes()),
            decode: &decode,
        };
        let user_agent = format!(
            "Mozilla/5.0 115disk/{UPLOAD_APP_VERSION} 115Browser/{UPLOAD_APP_VERSION} 115wangpan_android/{UPLOAD_APP_VERSION}"
        );
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::UploadApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/4.0/initupload.php",
                query: &query,
                form: None,
                user_agent_override: Some(&user_agent),
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: false,
                raw: Some(&raw),
            })
            .await?;
        parse_cookie_upload_init(&resp.body, req, sha1)
    }

    /// Reads (once) the user id and upload key cookie uploads are signed with.
    async fn cookie_upload_identity(&self) -> Result<(String, String)> {
        self.upload_identity
            .get_or_try_init(|| async {
                let resp = self
                    .transport
                    .execute(RequestSpec {
                        domain: ApiDomain::WebApi,
                        kind: OperationKind::Read,
                        method: Method::GET,
                        path: "/files/uploadinfo",
                        query: &[],
                        form: None,
                        user_agent_override: None,
                        coalesce_key: Some("uploadinfo".to_owned()),
                        include_auth: true,
                        enforce_api_state: true,
                        raw: None,
                    })
                    .await?;
                let user_id = resp
                    .body
                    .get("user_id")
                    .and_then(value_to_u64)
                    .filter(|id| *id > 0)
                    .ok_or_else(|| {
                        P115Error::Transport("missing user_id in uploadinfo".to_owned())
                    })?;
                let user_key = first_str(&resp.body, &["userkey"]).ok_or_else(|| {
                    P115Error::Transport("missing userkey in uploadinfo".to_owned())
                })?;
                Ok((user_id.to_string(), user_key.to_owned()))
            })
            .await
            .cloned()
    }

    /// Gets the OSS ticket for an existing `OpenAPI` upload (does not resume transfer itself).
    pub async fn upload_resume(
        &self,
        target_cid: u64,
        file_sha1: &str,
        file_size: u64,
        pickcode: &str,
    ) -> Result<OssUploadTicket> {
        let target = upload_target(target_cid)?;
        if pickcode.trim().is_empty() {
            return Err(P115Error::InvalidInput(
                "missing upload pick_code".to_owned(),
            ));
        }
        let form = [
            ("target".to_owned(), target.clone()),
            ("fileid".to_owned(), upload_sha1(file_sha1)?),
            ("file_size".to_owned(), file_size.to_string()),
            ("pick_code".to_owned(), pickcode.to_owned()),
        ];
        let data = self
            .upload_api(Method::POST, "/open/upload/resume", Some(&form))
            .await?;
        upload_ticket(&data, &target)
    }

    async fn upload_api(
        &self,
        method: Method,
        path: &str,
        form: Option<&[(String, String)]>,
    ) -> Result<Value> {
        if !self.is_openapi() {
            return Err(P115Error::InvalidInput(
                "115 文件上传仅支持官方 OpenAPI 授权账号".to_owned(),
            ));
        }
        let kind = if method == Method::GET {
            OperationKind::Read
        } else {
            OperationKind::Write
        };
        let mut response = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::ProApi,
                kind,
                method,
                path,
                query: &[],
                form,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: true,
                raw: None,
            })
            .await?;
        response
            .body
            .as_object_mut()
            .and_then(|body| body.remove("data"))
            .ok_or_else(|| P115Error::Transport("missing OpenAPI upload data".to_owned()))
    }

    /// Escape-hatch request through the full 7-stage guarded pipeline for uncovered 115 endpoints.
    pub async fn raw_request(
        &self,
        domain: ApiDomain,
        kind: OperationKind,
        method: Method,
        path: &str,
        query: &[(String, String)],
        form: Option<&[(String, String)]>,
    ) -> Result<Value> {
        let resp = self
            .transport
            .execute(RequestSpec {
                domain,
                kind,
                method,
                path,
                query,
                form,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: true,
                enforce_api_state: false,
                raw: None,
            })
            .await?;
        Ok(resp.body)
    }
}

fn upload_target(cid: u64) -> Result<String> {
    if cid == 0 {
        return Err(P115Error::RootMoveForbidden);
    }
    Ok(format!("U_1_{cid}"))
}

fn upload_sha1(value: &str) -> Result<String> {
    if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(P115Error::InvalidInput("invalid upload SHA-1".to_owned()));
    }
    Ok(value.to_ascii_uppercase())
}

fn range_challenge(data: &Value, file_size: u64) -> Result<UploadInitOutcome> {
    let (start, end_inclusive) = first_str(data, &["sign_check"])
        .and_then(|range| range.split_once('-'))
        .and_then(|(start, end)| Some((start.parse::<u64>().ok()?, end.parse::<u64>().ok()?)))
        .filter(|&(start, end)| start <= end && end < file_size)
        .ok_or_else(|| P115Error::Transport("invalid upload sign_check range".to_owned()))?;
    Ok(UploadInitOutcome::RangeChallenge {
        sign_key: upload_field(data, &["sign_key"])?,
        start,
        end_inclusive,
    })
}

struct CookieUploadFields<'a> {
    user_id: &'a str,
    user_key: &'a str,
    sha1: &'a str,
    file_name: &'a str,
    file_size: u64,
    target: &'a str,
    sign_key: &'a str,
    sign_val: &'a str,
    timestamp: u32,
}

/// Builds the signed, sorted `initupload.php` form (before ec115 encryption). Empty fields are
/// left out, as the server expects.
fn cookie_upload_form(f: &CookieUploadFields<'_>) -> String {
    use p115_cipher::{md5_hex_lower, sha1_hex_upper};
    let inner = sha1_hex_upper(format!("{}{}{}0", f.user_id, f.sha1, f.target).as_bytes())
        .to_ascii_lowercase();
    let sig = sha1_hex_upper(format!("{}{inner}000000", f.user_key).as_bytes());
    let token = md5_hex_lower(
        format!(
            "{UPLOAD_TOKEN_SALT}{}{}{}{}{}{}{}{UPLOAD_APP_VERSION}",
            f.sha1,
            f.file_size,
            f.sign_key,
            f.sign_val,
            f.user_id,
            f.timestamp,
            md5_hex_lower(f.user_id.as_bytes()),
        )
        .as_bytes(),
    );
    let size = f.file_size.to_string();
    let t = f.timestamp.to_string();
    let mut fields = [
        ("appversion", UPLOAD_APP_VERSION),
        ("fileid", f.sha1),
        ("filename", f.file_name),
        ("filesize", size.as_str()),
        ("sig", sig.as_str()),
        ("sign_key", f.sign_key),
        ("sign_val", f.sign_val),
        ("t", t.as_str()),
        ("target", f.target),
        ("token", token.as_str()),
        ("topupload", "true"),
        ("userid", f.user_id),
        ("userkey", f.user_key),
    ];
    fields.sort_unstable_by_key(|(key, _)| *key);
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in fields {
        if !value.is_empty() {
            out.append_pair(key, value);
        }
    }
    out.finish()
}

fn parse_cookie_upload_init(
    body: &Value,
    req: &UploadInitRequest,
    sha1: String,
) -> Result<UploadInitOutcome> {
    let data = match body.get("data") {
        Some(inner @ Value::Object(_)) if inner.get("status").is_some() => inner,
        _ => body,
    };
    match first_i64(data, &["status"]) {
        Some(2) => Ok(UploadInitOutcome::InstantSuccess {
            pickcode: first_str(data, &["pickcode", "pick_code"]).map(str::to_owned),
            file_id: data
                .get("file_id")
                .or_else(|| data.get("fid"))
                .and_then(value_to_u64),
            file_name: req.file_name.clone(),
            sha1,
            size_bytes: req.file_size,
        }),
        Some(7) => range_challenge(data, req.file_size),
        Some(1) => Err(P115Error::ApiError {
            code: 1,
            message: "115 上没有这个文件可供秒传".to_owned(),
        }),
        _ => Err(P115Error::ApiError {
            code: first_i64(data, &["statuscode", "errno", "code"]).unwrap_or(-1),
            message: first_str(data, &["statusmsg", "error", "message", "msg"])
                .unwrap_or("115 秒传初始化失败")
                .to_owned(),
        }),
    }
}

fn upload_field(data: &Value, keys: &[&str]) -> Result<String> {
    first_str(data, keys)
        .map(str::to_owned)
        .ok_or_else(|| P115Error::Transport(format!("missing OpenAPI upload field {}", keys[0])))
}

fn upload_ticket(data: &Value, target: &str) -> Result<OssUploadTicket> {
    let callback = match data.get("callback") {
        None | Some(Value::Null) => None,
        Some(Value::Array(entries)) if entries.is_empty() => None,
        Some(value) => Some(
            serde_json::from_value(value.clone())
                .map_err(|_| P115Error::Transport("invalid OSS callback".to_owned()))?,
        ),
    };
    if first_str(data, &["target"]).is_some_and(|actual| actual != target) {
        return Err(P115Error::Transport(
            "OpenAPI upload target did not match requested directory".to_owned(),
        ));
    }
    Ok(OssUploadTicket {
        bucket: upload_field(data, &["bucket"])?,
        object: upload_field(data, &["object"])?,
        pickcode: first_str(data, &["pick_code"]).map(str::to_owned),
        callback,
        target: target.to_owned(),
    })
}

/// Domain, path and form of one write request.
type FormRequest<'a> = (ApiDomain, &'a str, Vec<(String, String)>);

/// 115 rejects a link already in the task list with this code.
const OFFLINE_TASK_EXISTS: i64 = 10008;

fn first_str<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| val.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
}

fn first_i64(val: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|k| val.get(*k).and_then(value_to_i64))
}

fn parse_offline_add(body: &Value, urls: &[&str]) -> Result<Vec<OfflineAddResult>> {
    let state = body.get("state").and_then(value_to_bool);
    let error_keys = ["error_msg", "message", "error", "msg", "errmsg"];
    let data = body.get("data").unwrap_or(&Value::Null);
    let items: Vec<&Value> = match data {
        Value::Array(list) => list.iter().collect(),
        Value::Object(obj) => match obj.get("result").or_else(|| obj.get("list")) {
            Some(Value::Array(list)) => list.iter().collect(),
            _ if obj.contains_key("info_hash") => vec![data],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };

    if items.is_empty() {
        if state == Some(false) {
            let code = first_i64(body, &["errcode", "errno", "code"]).unwrap_or(0);
            let message =
                first_str(body, &error_keys).unwrap_or("115 refused the cloud download links");
            if code != OFFLINE_TASK_EXISTS {
                return Err(P115Error::ApiError {
                    code,
                    message: message.to_owned(),
                });
            }
        }
        return Ok(urls
            .iter()
            .map(|u| OfflineAddResult {
                url: (*u).to_owned(),
                info_hash: None,
                accepted: true,
                message: None,
            })
            .collect());
    }

    Ok(items
        .into_iter()
        .enumerate()
        .map(|(idx, item)| {
            let code = first_i64(item, &["errcode", "errno", "code"]).unwrap_or(0);
            let ok = item
                .get("state")
                .and_then(value_to_bool)
                .unwrap_or(code == 0);
            OfflineAddResult {
                url: first_str(item, &["url"])
                    .or_else(|| urls.get(idx).copied())
                    .unwrap_or_default()
                    .to_owned(),
                info_hash: first_str(item, &["info_hash"]).map(str::to_ascii_lowercase),
                accepted: ok || code == OFFLINE_TASK_EXISTS,
                message: first_str(item, &error_keys).map(str::to_owned),
            }
        })
        .collect())
}

fn parse_offline_task(item: &Value) -> Option<OfflineTask> {
    let info_hash = first_str(item, &["info_hash"])?.to_ascii_lowercase();
    let percent = item
        .get("percentDone")
        .or_else(|| item.get("percent_done"))
        .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()))
        .unwrap_or(0.0);
    Some(OfflineTask {
        name: first_str(item, &["name"]).unwrap_or_default().to_owned(),
        size_bytes: item.get("size").and_then(value_to_u64_lossy).unwrap_or(0),
        status: OfflineTaskStatus::from_code(first_i64(item, &["status"]).unwrap_or(0)),
        percent_done: percent.clamp(0.0, 100.0),
        file_id: item
            .get("file_id")
            .and_then(value_to_u64)
            .filter(|id| *id != 0),
        save_cid: item.get("wp_path_id").and_then(value_to_u64),
        url: first_str(item, &["url"]).map(str::to_owned),
        added_at: first_i64(item, &["add_time"]),
        updated_at: first_i64(item, &["last_update"]),
        info_hash,
    })
}

fn parse_offline_page(body: &Value, requested_page: u32) -> OfflineTaskPage {
    let root = match body.get("data") {
        Some(data @ Value::Object(_)) => data,
        _ => body,
    };
    let tasks: Vec<OfflineTask> = root
        .get("tasks")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(parse_offline_task).collect())
        .unwrap_or_default();
    let count = root
        .get("count")
        .and_then(value_to_u64)
        .unwrap_or(tasks.len() as u64);
    let page_count = root
        .get("page_count")
        .and_then(value_to_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or_else(|| {
            u32::try_from(count.div_ceil(u64::from(OFFLINE_PAGE_SIZE))).unwrap_or(u32::MAX)
        });
    let page = root
        .get("page")
        .and_then(value_to_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(requested_page);
    OfflineTaskPage {
        tasks,
        page,
        page_count,
        count,
    }
}

fn require_recycle_ids(ids: &[u64]) -> Result<()> {
    if ids.is_empty() || ids.contains(&0) {
        return Err(P115Error::InvalidInput(
            "recycle bin operation requires non-zero entry IDs".to_owned(),
        ));
    }
    Ok(())
}

/// Cookie replies carry a `data` array; `OpenAPI` replies key entries by ID next to the counters.
fn parse_recycle_page(body: &Value) -> RecyclePage {
    let data = body.get("data").unwrap_or(&Value::Null);
    let meta = if data.is_object() { data } else { body };
    let mut entries: Vec<RecycleEntry> = match data {
        Value::Array(list) => list.iter().filter_map(parse_recycle_entry).collect(),
        Value::Object(map) => map.values().filter_map(parse_recycle_entry).collect(),
        _ => Vec::new(),
    };
    entries.sort_by_key(|entry| std::cmp::Reverse((entry.deleted_at, entry.id)));
    RecyclePage {
        count: meta
            .get("count")
            .and_then(value_to_u64)
            .unwrap_or(entries.len() as u64),
        password_required: meta.get("rb_pass").and_then(value_to_bool) == Some(true),
        entries,
    }
}

fn parse_recycle_entry(item: &Value) -> Option<RecycleEntry> {
    Some(RecycleEntry {
        id: item.get("id").and_then(value_to_u64)?,
        name: first_str(item, &["file_name", "name"])?.to_owned(),
        is_dir: first_i64(item, &["type"]) == Some(2),
        size_bytes: item
            .get("file_size")
            .and_then(value_to_u64_lossy)
            .unwrap_or(0),
        deleted_at: first_i64(item, &["dtime"]),
        parent_cid: item.get("cid").and_then(value_to_u64),
        parent_name: first_str(item, &["parent_name"]).map(str::to_owned),
        pickcode: first_str(item, &["pick_code"]).map(str::to_owned),
    })
}

fn parse_recycle_restore(body: &Value) -> Vec<RecycleRestoreFailure> {
    let Some(results) = body
        .get("data")
        .filter(|data| data.is_object())
        .unwrap_or(body)
        .as_object()
    else {
        return Vec::new();
    };
    results
        .iter()
        .filter_map(|(key, result)| {
            let id = key.parse().ok()?;
            let refused = result.get("state").and_then(value_to_bool) == Some(false);
            refused.then(|| RecycleRestoreFailure {
                id,
                message: first_str(result, &["error", "message"])
                    .unwrap_or("115 refused to restore this entry")
                    .to_owned(),
            })
        })
        .collect()
}

fn parse_life_page(data_opt: Option<&Value>) -> Result<LifePage> {
    let data = data_opt
        .ok_or_else(|| P115Error::Transport("missing `data` in life event response".to_owned()))?;

    let next_cursor = data
        .get("next_time")
        .or_else(|| data.get("last_time"))
        .or_else(|| data.get("cursor"))
        .and_then(value_to_i64);
    let has_more = data
        .get("has_more")
        .and_then(value_to_bool)
        .unwrap_or(false);

    let list = data
        .get("list")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| LifeEvent {
                    id: item
                        .get("id")
                        .and_then(|v| {
                            v.as_str()
                                .map(str::to_owned)
                                .or_else(|| value_to_i64(v).map(|n| n.to_string()))
                        })
                        .unwrap_or_default(),
                    event_type: item
                        .get("type")
                        .and_then(value_to_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    file_id: item.get("file_id").and_then(value_to_u64),
                    parent_id: item
                        .get("parent_id")
                        .or_else(|| item.get("cid"))
                        .and_then(value_to_u64),
                    file_name: item
                        .get("file_name")
                        .or_else(|| item.get("n"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    pickcode: item
                        .get("pick_code")
                        .or_else(|| item.get("pickcode"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    sha1: item
                        .get("sha1")
                        .or_else(|| item.get("sha"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    size_bytes: item
                        .get("file_size")
                        .or_else(|| item.get("s"))
                        .and_then(value_to_u64)
                        .unwrap_or(0),
                    created_at: item
                        .get("create_time")
                        .or_else(|| item.get("update_time"))
                        .and_then(value_to_i64)
                        .unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(LifePage {
        events: list,
        next_cursor,
        has_more,
    })
}

pub(crate) fn parse_openapi_token_response(body: &Value) -> Result<OpenApiTokenResult> {
    let data = body.get("data").ok_or_else(|| {
        P115Error::Transport("missing `data` in OpenAPI token response".to_owned())
    })?;
    let access_token = data
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| P115Error::Transport("missing `access_token` in OpenAPI token".to_owned()))?
        .to_owned();
    let refresh_token = data
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| P115Error::Transport("missing `refresh_token` in OpenAPI token".to_owned()))?
        .to_owned();
    let expires_in_sec = data
        .get("expires_in")
        .and_then(value_to_u64)
        .unwrap_or(7_200);

    Ok(OpenApiTokenResult {
        access_token,
        refresh_token,
        expires_in_sec,
    })
}

fn join_u64_csv(ids: &[u64]) -> String {
    ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
}

fn parse_fs_breadcrumbs(body: &Value, cid: u64) -> Vec<FsBreadcrumb> {
    let mut crumbs = Vec::new();
    if let Some(arr) = body.get("path").and_then(Value::as_array) {
        for entry in arr {
            let entry_cid = entry
                .get("cid")
                .or_else(|| entry.get("file_id"))
                .and_then(value_to_u64);
            let Some(id) = entry_cid else {
                continue;
            };
            let raw_name = entry
                .get("name")
                .or_else(|| entry.get("file_name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let name = if id == 0 {
                "根目录".to_owned()
            } else if raw_name.is_empty() {
                format!("目录 {id}")
            } else {
                raw_name.to_owned()
            };
            crumbs.push(FsBreadcrumb { cid: id, name });
        }
    }

    if crumbs.is_empty() {
        crumbs.push(FsBreadcrumb {
            cid: 0,
            name: "根目录".to_owned(),
        });
        if cid != 0 {
            crumbs.push(FsBreadcrumb {
                cid,
                name: format!("目录 {cid}"),
            });
        }
    } else if crumbs[0].cid != 0 {
        crumbs.insert(
            0,
            FsBreadcrumb {
                cid: 0,
                name: "根目录".to_owned(),
            },
        );
    }

    crumbs
}

fn extract_space_size(space_obj: &Value, key: &str) -> Option<u64> {
    let entry = space_obj.get(key)?;
    entry
        .get("size")
        .and_then(value_to_u64_lossy)
        .or_else(|| value_to_u64_lossy(entry))
}

fn parse_space_info(space_obj: Option<&Value>) -> Result<SpaceInfo> {
    let space = space_obj.ok_or_else(|| {
        P115Error::Transport("missing `space_info` in 115 space response".to_owned())
    })?;
    let total_bytes = extract_space_size(space, "all_total").unwrap_or(0);
    let used_bytes = extract_space_size(space, "all_use").unwrap_or(0);
    let remain_bytes = extract_space_size(space, "all_remain")
        .unwrap_or_else(|| total_bytes.saturating_sub(used_bytes));
    Ok(SpaceInfo {
        total_bytes,
        used_bytes,
        remain_bytes,
    })
}

fn parse_open_folder_info(val: &Value) -> Option<FsNode> {
    let file_name = val
        .get("file_name")
        .or_else(|| val.get("category_name"))
        .and_then(Value::as_str)?;
    let id = val
        .get("file_id")
        .or_else(|| val.get("category_id"))
        .and_then(value_to_u64)?;
    let parent_id = val
        .get("parent_id")
        .or_else(|| val.get("pid"))
        .and_then(value_to_u64)
        .unwrap_or(0);
    let sha1 = val
        .get("sha1")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let is_dir = val
        .get("file_category")
        .and_then(value_to_u64)
        .map_or_else(|| sha1.is_none(), |fc| fc == 0);
    let size_bytes = val
        .get("size_byte")
        .or_else(|| val.get("size"))
        .and_then(value_to_u64_lossy)
        .unwrap_or(0);
    let pickcode = val
        .get("pick_code")
        .or_else(|| val.get("pickcode"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mtime = val
        .get("utime")
        .or_else(|| val.get("ptime"))
        .and_then(value_to_i64);

    Some(FsNode {
        id,
        parent_id,
        name: file_name.to_owned(),
        is_dir,
        size_bytes,
        pickcode,
        sha1,
        mtime,
    })
}

fn parse_downurl_entry_map(
    map_val: &Value,
    fallback_pickcode: &str,
    user_agent: &str,
    cookies: Vec<String>,
) -> Result<DirectUrl> {
    let obj = map_val
        .as_object()
        .ok_or_else(|| P115Error::Transport("downurl payload is not a JSON object".to_owned()))?;
    let (fid_str, entry) = obj
        .iter()
        .next()
        .ok_or_else(|| P115Error::Transport("downurl returned empty file map".to_owned()))?;

    let file_id = fid_str.parse::<u64>().unwrap_or(0);
    let file_name = entry
        .get("file_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let file_size = entry
        .get("file_size")
        .and_then(value_to_u64_lossy)
        .unwrap_or(0);
    let entry_pickcode = entry
        .get("pick_code")
        .or_else(|| entry.get("pickcode"))
        .and_then(Value::as_str)
        .unwrap_or(fallback_pickcode)
        .to_owned();
    let url = entry
        .get("url")
        .and_then(|u| u.get("url").or(Some(u)))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| P115Error::Transport("missing CDN `url` in downurl entry".to_owned()))?
        .to_owned();

    Ok(DirectUrl {
        file_id,
        file_name,
        file_size,
        pickcode: entry_pickcode,
        url,
        user_agent: user_agent.to_owned(),
        cookies,
    })
}

#[cfg(test)]
mod upload_auth_tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{body_string, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn oauth() -> Credentials {
        Credentials::OpenApi {
            access_token: "old".into(),
            refresh_token: Some("refresh".into()),
        }
    }

    #[derive(Default)]
    struct Observer(AtomicUsize);

    #[async_trait]
    impl TokenRefreshObserver for Observer {
        async fn on_token_refreshed(&self, token: &OpenApiTokenResult) {
            assert_eq!(token.refresh_token, "rotated");
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn concurrent_expired_requests_rotate_once() {
        let server = MockServer::start().await;
        for path_name in ["/open/test-a", "/open/test-b"] {
            Mock::given(path(path_name))
                .and(header("authorization", "Bearer old"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(60))
                        .set_body_json(json!({"state": false, "errno": 40_140_125})),
                )
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(path(path_name))
                .and(header("authorization", "Bearer new"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state": true})))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/open/refreshToken"))
            .and(body_string("refresh_token=refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"state": true, "data": {"access_token": "new", "refresh_token": "rotated"}}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        let observer = Arc::new(Observer::default());
        let client = P115Client::builder(oauth())
            .mock_all_domains(server.uri())
            .token_refresh_observer(observer.clone())
            .build()
            .unwrap();
        let (a, b) = tokio::join!(
            client.raw_request(
                ApiDomain::ProApi,
                OperationKind::Read,
                Method::GET,
                "/open/test-a",
                &[],
                None
            ),
            client.raw_request(
                ApiDomain::ProApi,
                OperationKind::Read,
                Method::GET,
                "/open/test-b",
                &[],
                None
            ),
        );
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(observer.0.load(Ordering::Relaxed), 1);
        assert_eq!(client.credentials().bearer_token(), Some("new"));
    }

    #[tokio::test]
    async fn terminal_resource_errors_and_http_401_do_not_refresh() {
        let server = MockServer::start().await;
        for (path_name, status, code) in [
            ("/open/mismatch", 200, 40_140_126),
            ("/open/malformed", 200, 40_140_123),
            ("/open/revoked", 200, 40_140_137),
            ("/open/http-401", 401, 401),
        ] {
            Mock::given(path(path_name))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(json!({"state": false, "errno": code})),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(path("/open/refreshToken"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let client = P115Client::builder(oauth())
            .mock_all_domains(server.uri())
            .build()
            .unwrap();
        for (p, code) in [
            ("/open/mismatch", 40_140_126),
            ("/open/malformed", 40_140_123),
            ("/open/revoked", 40_140_137),
            ("/open/http-401", 401),
        ] {
            assert!(
                matches!(client.raw_request(ApiDomain::ProApi, OperationKind::Read, Method::GET, p, &[], None).await,
                Err(P115Error::SessionExpired {code: Some(actual), ..}) if code == actual)
            );
        }
    }

    #[tokio::test]
    async fn revoked_refresh_grant_is_not_retried() {
        let server = MockServer::start().await;
        Mock::given(path("/open/user/info"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"state": false, "errno": 40_140_125})),
            )
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path("/open/refreshToken"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"state": false, "errno": 40_140_137})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = P115Client::builder(oauth())
            .mock_all_domains(server.uri())
            .build()
            .unwrap();
        assert!(matches!(
            client.user_info().await,
            Err(P115Error::SessionExpired {
                code: Some(40_140_137),
                ..
            })
        ));
        assert!(client.credentials().refresh_token().is_none());
        assert!(matches!(
            client.user_info().await,
            Err(P115Error::SessionExpired {
                code: Some(40_140_125),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn upload_refuses_root_and_non_openapi_credentials() {
        let client = P115Client::new(Credentials::Cookie("UID=1_A1_2".to_owned())).unwrap();
        let request = UploadInitRequest {
            file_name: "test".into(),
            file_size: 1,
            target_cid: 0,
            file_sha1: "a".repeat(40),
            pre_sha1: "b".repeat(40),
            sign_key: None,
            sign_val: None,
            pick_code: None,
        };
        assert!(matches!(
            client.upload_init(&request).await,
            Err(P115Error::RootMoveForbidden)
        ));
        // Cookie accounts may only instant-upload; real transfers need OpenAPI credentials.
        assert!(matches!(
            client.upload_get_token().await,
            Err(P115Error::InvalidInput(_))
        ));
    }
}

#[cfg(test)]
mod cookie_upload_tests {
    use super::*;

    fn request() -> UploadInitRequest {
        UploadInitRequest {
            file_name: "a b.mkv".to_owned(),
            file_size: 1_048_576,
            target_cid: 999,
            file_sha1: "0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
            pre_sha1: String::new(),
            sign_key: None,
            sign_val: None,
            pick_code: None,
        }
    }

    #[test]
    fn cookie_upload_form_is_signed_sorted_and_skips_empty_fields() {
        let form = cookie_upload_form(&CookieUploadFields {
            user_id: "12345",
            user_key: "ABCDEF0123",
            sha1: "0123456789ABCDEF0123456789ABCDEF01234567",
            file_name: "a b.mkv",
            file_size: 1_048_576,
            target: "U_1_999",
            sign_key: "",
            sign_val: "",
            timestamp: 1_700_000_000,
        });
        assert_eq!(
            form,
            "appversion=36.2.28&fileid=0123456789ABCDEF0123456789ABCDEF01234567\
             &filename=a+b.mkv&filesize=1048576&sig=FC139EE693A31FC93305597A41309DE035F692EC\
             &t=1700000000&target=U_1_999&token=beb30459899b2438e8ec720e02214c60\
             &topupload=true&userid=12345&userkey=ABCDEF0123"
        );
    }

    #[test]
    fn cookie_upload_init_parses_instant_challenge_and_miss() {
        let req = request();
        let sha1 = req.file_sha1.clone();
        let done = parse_cookie_upload_init(
            &json!({"status": 2, "statuscode": 0, "pickcode": "abcdefgh1234"}),
            &req,
            sha1.clone(),
        )
        .expect("instant");
        assert!(matches!(
            done,
            UploadInitOutcome::InstantSuccess { pickcode: Some(ref pc), .. } if pc == "abcdefgh1234"
        ));

        let challenge = parse_cookie_upload_init(
            &json!({"status": 7, "sign_key": "k", "sign_check": "100-199"}),
            &req,
            sha1.clone(),
        )
        .expect("challenge");
        assert!(matches!(
            challenge,
            UploadInitOutcome::RangeChallenge { ref sign_key, start: 100, end_inclusive: 199 } if sign_key == "k"
        ));

        assert!(matches!(
            parse_cookie_upload_init(&json!({"status": 1}), &req, sha1.clone()),
            Err(P115Error::ApiError { code: 1, .. })
        ));
        assert!(matches!(
            parse_cookie_upload_init(
                &json!({"status": 0, "statuscode": 701, "statusmsg": "空间不足"}),
                &req,
                sha1
            ),
            Err(P115Error::ApiError { code: 701, ref message }) if message == "空间不足"
        ));
    }
}
