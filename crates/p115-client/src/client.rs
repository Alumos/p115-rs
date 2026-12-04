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
    DirectUrl, FsBreadcrumb, FsFilePage, FsNode, LifeEvent, LifePage, OpenApiQrPollState,
    OpenApiQrSession, OpenApiTokenResult, QrLoginResult, QrPollState, QrSession, RawFsItem,
    RawOpenFsItem, RawShareItem, ShareNode, SharePage, SpaceInfo, UserInfo, value_to_bool,
    value_to_i64, value_to_u64, value_to_u64_lossy,
};
use crate::transport::{ApiDomain, GuardedTransport, RequestSpec, default_observer};

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
/// Minimum per-request timeout for `qrcodeapi.115.com/get/status/` (~30s HTTP long-poll).
const QR_LONG_POLL_MIN_TIMEOUT: Duration = Duration::from_secs(40);

/// Builder for configuring [`P115Client`] with custom policies, clocks, observers, and endpoint overrides.
pub struct P115ClientBuilder {
    credentials: Credentials,
    policy: GuardPolicy,
    observer: Arc<dyn GuardObserver>,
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

        let transport = GuardedTransport::new(
            self.credentials,
            &self.policy,
            &self.clock,
            &self.observer,
            self.timeout,
            self.user_agent,
            web_pool,
            pro_pool,
            qrcode_pool,
            passport_pool,
            cloud_pool,
            life_pool,
            my_pool,
        )?;

        Ok(P115Client {
            transport: Arc::new(transport),
        })
    }
}

/// Primary asynchronous client for 115 Cloud APIs backed by the 7-stage guard moat.
#[derive(Clone)]
pub struct P115Client {
    transport: Arc<GuardedTransport>,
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

    /// Returns a reference to the configured credentials.
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        self.transport.credentials()
    }

    #[must_use]
    fn is_openapi(&self) -> bool {
        matches!(self.transport.credentials(), Credentials::OpenApi { .. })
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
        let coalesce = format!("share_snap:{share_code}:{cid}:{offset}:{effective_limit}");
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

        Ok(SharePage {
            share_code: share_code.to_owned(),
            title,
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
        let coalesce = format!("share_downurl:{share_code}:{file_id}:{user_agent}");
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
            })
            .await?;

        parse_life_page(resp.body.get("data"))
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
            })
            .await?;
        Ok(resp.body)
    }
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

fn parse_openapi_token_response(body: &Value) -> Result<OpenApiTokenResult> {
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
