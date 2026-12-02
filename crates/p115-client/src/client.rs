//! High-level asynchronous [`P115Client`] and [`P115ClientBuilder`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use p115_cipher::PickCode;
use p115_cipher::m115;
use p115_core::{
    ClientApp, Clock, EndpointPool, GuardObserver, GuardPolicy, GuardState, OperationKind,
    P115Error, Result, SystemClock,
};
use reqwest::Method;
use serde_json::{Value, json};

use crate::credentials::Credentials;
use crate::models::{
    DirectUrl, FsFilePage, FsNode, LifeEvent, LifePage, QrLoginResult, QrPollState, QrSession,
    RawFsItem, RawShareItem, ShareNode, SharePage, UserInfo, value_to_bool, value_to_i64,
    value_to_u64,
};
use crate::transport::{ApiDomain, GuardedTransport, RequestSpec, default_observer};

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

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
        let path = format!("/api/1.0/{}/1.0/token/", app.as_str());
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::PassportApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: &path,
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
            .execute(RequestSpec {
                domain: ApiDomain::PassportApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/get/status/",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: None,
                include_auth: false,
                enforce_api_state: false,
            })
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
                domain: ApiDomain::PassportApi,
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

    /// Queries the current authenticated user's basic info and VIP status.
    pub async fn user_info(&self) -> Result<UserInfo> {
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
        ];
        let coalesce = format!("fs_files:{cid}:{offset}:{effective_limit}");
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/files",
                query: &query,
                form: None,
                user_agent_override: None,
                coalesce_key: Some(coalesce),
                include_auth: true,
                enforce_api_state: true,
            })
            .await?;

        let count = resp.body.get("count").and_then(value_to_u64).unwrap_or(0);
        let raw_items: Vec<RawFsItem> = resp
            .body
            .get("data")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| P115Error::Transport(format!("failed parsing fs_files `data`: {e}")))?
            .unwrap_or_default();

        let items = raw_items
            .into_iter()
            .filter_map(|raw| raw.into_fs_node(cid))
            .collect();

        Ok(FsFilePage {
            cid,
            offset,
            limit: effective_limit,
            count,
            items,
        })
    }

    /// Fetches metadata for a single file or directory ID.
    pub async fn fs_file(&self, file_id: u64) -> Result<FsNode> {
        let query = vec![("file_id".to_owned(), file_id.to_string())];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Read,
                method: Method::GET,
                path: "/files/get_info",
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

        let raw: RawFsItem = serde_json::from_value(item_val)
            .map_err(|e| P115Error::Transport(format!("failed parsing fs_file item: {e}")))?;

        raw.into_fs_node(0)
            .ok_or_else(|| P115Error::Transport("fs_file entry missing file/dir ID".to_owned()))
    }

    /// Creates a directory named `name` inside `parent_id` and returns the new `cid`.
    pub async fn fs_mkdir(&self, parent_id: u64, name: &str) -> Result<u64> {
        let form = vec![
            ("pid".to_owned(), parent_id.to_string()),
            ("cname".to_owned(), name.to_owned()),
        ];
        let resp = self
            .transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/files/add",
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
            .or_else(|| resp.body.get("data").and_then(|d| d.get("cid")))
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
        let mut form = vec![("pid".to_owned(), target_cid.to_string())];
        for (idx, fid) in file_ids.iter().enumerate() {
            form.push((format!("fid[{idx}]"), fid.to_string()));
        }
        self.transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/files/move",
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
        let form = vec![(format!("files_new_name[{file_id}]"), new_name.to_owned())];
        self.transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/files/batch_rename",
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

    /// Moves `file_ids` to the recycle bin (`/rb/delete`).
    pub async fn fs_delete(&self, file_ids: &[u64]) -> Result<()> {
        if file_ids.is_empty() {
            return Err(P115Error::InvalidInput(
                "fs_delete requires at least one file ID".to_owned(),
            ));
        }
        let form: Vec<(String, String)> = file_ids
            .iter()
            .enumerate()
            .map(|(idx, fid)| (format!("fid[{idx}]"), fid.to_string()))
            .collect();
        self.transport
            .execute(RequestSpec {
                domain: ApiDomain::WebApi,
                kind: OperationKind::Write,
                method: Method::POST,
                path: "/rb/delete",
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

    /// Resolves a CDN direct download URL bound to `user_agent` via `/app/chrome/downurl`.
    ///
    /// Encrypted requests and responses use the clean-room [`m115`] RSA-1024 + dual-XOR cipher.
    /// Concurrent requests sharing `(account, pickcode, user_agent)` are coalesced via Singleflight.
    pub async fn download_url(&self, pickcode: &str, user_agent: &str) -> Result<DirectUrl> {
        let pc = PickCode::parse(pickcode)?;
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

        let obj = decoded_map.as_object().ok_or_else(|| {
            P115Error::Transport("downurl decrypted payload is not a JSON object".to_owned())
        })?;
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
        let file_size = entry.get("file_size").and_then(value_to_u64).unwrap_or(0);
        let entry_pickcode = entry
            .get("pick_code")
            .or_else(|| entry.get("pickcode"))
            .and_then(Value::as_str)
            .unwrap_or(pc.as_str())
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
            cookies: resp.set_cookies,
        })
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

        Ok(SharePage {
            share_code: share_code.to_owned(),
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
