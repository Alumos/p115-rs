//! 7-stage guarded HTTP transport pipeline protecting 115 Cloud endpoints.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use p115_core::{
    AdaptiveRateLimiter, CircuitBreaker, Clock, EndpointClass, EndpointPool, GuardEvent,
    GuardObserver, GuardPolicy, GuardState, OperationKind, P115Error, Result, Singleflight,
};
use reqwest::Method;
use reqwest::header::{COOKIE, HeaderMap, HeaderName, HeaderValue, SET_COOKIE, USER_AGENT};
use serde_json::Value;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

use crate::client::parse_openapi_token_response;
use crate::credentials::Credentials;
use crate::models::{OpenApiTokenResult, value_to_bool, value_to_i64};

/// Logical 115 API host families routed through independent health-scored pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiDomain {
    WebApi,
    ProApi,
    QrCodeApi,
    PassportApi,
    CloudDownload,
    LifeApi,
    MyApi,
    /// `uplb.115.com`, the cookie upload scheduler.
    UploadApi,
}

#[derive(Debug, Clone)]
pub(crate) struct TransportResponse {
    pub body: Value,
    pub set_cookies: Vec<String>,
}

pub(crate) struct RequestSpec<'a> {
    pub domain: ApiDomain,
    pub kind: OperationKind,
    pub method: Method,
    pub path: &'a str,
    pub query: &'a [(String, String)],
    pub form: Option<&'a [(String, String)]>,
    pub user_agent_override: Option<&'a str>,
    pub coalesce_key: Option<String>,
    pub include_auth: bool,
    pub enforce_api_state: bool,
    /// Sends `body` as-is and passes the response bytes through `decode` before JSON parsing
    /// (ec115-encrypted endpoints); `form` is ignored when set.
    pub raw: Option<&'a RawExchange<'a>>,
}

/// An opaque request body with its response decoder.
pub(crate) struct RawExchange<'a> {
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub decode: &'a (dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync),
}

/// Receives rotated tokens for the same `OpenAPI` grant before the failed request is retried.
#[async_trait]
pub trait TokenRefreshObserver: Send + Sync {
    async fn on_token_refreshed(&self, token: &OpenApiTokenResult);
}

const OPENAPI_ACCESS_EXPIRED: i64 = 40_140_125;
const REFRESH_PATH: &str = "/open/refreshToken";

const fn terminal_refresh_code(code: i64) -> bool {
    matches!(
        code,
        40_140_114 | 40_140_115 | 40_140_116 | 40_140_119 | 40_140_120 | 40_140_137
    )
}

pub(crate) struct GuardedTransport {
    http: reqwest::Client,
    default_timeout: Duration,
    credentials: RwLock<Credentials>,
    refresh_lock: Mutex<()>,
    token_refresh_observer: Option<Arc<dyn TokenRefreshObserver>>,
    default_user_agent: String,
    singleflight: Singleflight<TransportResponse>,
    circuit_breaker: CircuitBreaker,
    rate_limiter: AdaptiveRateLimiter,
    web_pool: EndpointPool,
    pro_pool: EndpointPool,
    qrcode_pool: EndpointPool,
    passport_pool: EndpointPool,
    cloud_pool: EndpointPool,
    life_pool: EndpointPool,
    my_pool: EndpointPool,
    upload_pool: EndpointPool,
}

impl GuardedTransport {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        credentials: Credentials,
        policy: &GuardPolicy,
        clock: &Arc<dyn Clock>,
        observer: &Arc<dyn GuardObserver>,
        token_refresh_observer: Option<Arc<dyn TokenRefreshObserver>>,
        timeout: Duration,
        default_user_agent: String,
        web_pool: Option<EndpointPool>,
        pro_pool: Option<EndpointPool>,
        qrcode_pool: Option<EndpointPool>,
        passport_pool: Option<EndpointPool>,
        cloud_pool: Option<EndpointPool>,
        life_pool: Option<EndpointPool>,
        my_pool: Option<EndpointPool>,
        upload_pool: Option<EndpointPool>,
    ) -> Result<Self> {
        policy.validate()?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| P115Error::Transport(format!("failed to build reqwest client: {e}")))?;

        let singleflight = Singleflight::new(
            Duration::from_millis(policy.singleflight_ttl_ms),
            Arc::clone(clock),
        );
        let circuit_breaker =
            CircuitBreaker::new(policy.clone(), Arc::clone(clock), Arc::clone(observer));
        let rate_limiter = AdaptiveRateLimiter::new(policy, Arc::clone(clock))?;

        Ok(Self {
            http,
            default_timeout: timeout,
            credentials: RwLock::new(credentials),
            refresh_lock: Mutex::new(()),
            token_refresh_observer,
            default_user_agent,
            singleflight,
            circuit_breaker,
            rate_limiter,
            web_pool: web_pool.unwrap_or_else(|| {
                EndpointPool::for_class(EndpointClass::WebApi, Arc::clone(clock))
            }),
            pro_pool: pro_pool.unwrap_or_else(|| {
                EndpointPool::for_class(EndpointClass::ProApi, Arc::clone(clock))
            }),
            qrcode_pool: qrcode_pool.unwrap_or_else(|| {
                EndpointPool::for_class(EndpointClass::QrCodeApi, Arc::clone(clock))
            }),
            passport_pool: passport_pool.unwrap_or_else(|| {
                EndpointPool::for_class(EndpointClass::PassportApi, Arc::clone(clock))
            }),
            cloud_pool: cloud_pool.unwrap_or_else(|| {
                EndpointPool::for_class(EndpointClass::CloudDownload, Arc::clone(clock))
            }),
            life_pool: life_pool.unwrap_or_else(|| {
                EndpointPool::new(vec!["https://life.115.com".to_owned()], Arc::clone(clock))
                    .expect("static life URL is valid")
            }),
            my_pool: my_pool.unwrap_or_else(|| {
                EndpointPool::new(vec!["https://my.115.com".to_owned()], Arc::clone(clock))
                    .expect("static my URL is valid")
            }),
            upload_pool: upload_pool.unwrap_or_else(|| {
                EndpointPool::new(vec!["https://uplb.115.com".to_owned()], Arc::clone(clock))
                    .expect("static upload URL is valid")
            }),
        })
    }

    pub(crate) fn credentials(&self) -> Credentials {
        self.credentials
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn is_openapi(&self) -> bool {
        matches!(
            *self
                .credentials
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Credentials::OpenApi { .. }
        )
    }

    fn set_credentials(&self, credentials: Credentials) {
        *self
            .credentials
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = credentials;
    }

    pub(crate) fn guard_state(&self) -> GuardState {
        self.circuit_breaker.state()
    }

    pub(crate) async fn reset_guard_to_half_open(&self) {
        self.circuit_breaker.reset_to_half_open().await;
    }

    pub(crate) async fn trip_guard_manual(&self, reason: impl Into<String>) {
        self.circuit_breaker.trip_manual(reason).await;
    }

    pub(crate) async fn execute(&self, spec: RequestSpec<'_>) -> Result<TransportResponse> {
        self.execute_inner(spec, None).await
    }

    /// Executes a request while guaranteeing at least `min_timeout` for long-polling endpoints.
    pub(crate) async fn execute_with_min_timeout(
        &self,
        spec: RequestSpec<'_>,
        min_timeout: Duration,
    ) -> Result<TransportResponse> {
        self.execute_inner(spec, Some(min_timeout)).await
    }

    async fn execute_inner(
        &self,
        spec: RequestSpec<'_>,
        min_timeout: Option<Duration>,
    ) -> Result<TransportResponse> {
        if spec.kind == OperationKind::Read
            && let Some(raw_key) = spec.coalesce_key.as_ref()
        {
            let scoped_key = format!("{}|{}", self.credentials().account_cache_tag(), raw_key);
            return self
                .singleflight
                .execute(scoped_key, || self.execute_uncached(&spec, min_timeout))
                .await;
        }
        self.execute_uncached(&spec, min_timeout).await
    }

    async fn execute_uncached(
        &self,
        spec: &RequestSpec<'_>,
        min_timeout: Option<Duration>,
    ) -> Result<TransportResponse> {
        let initial = self.credentials();
        let result = self.execute_once(spec, min_timeout, &initial).await;
        if !spec.include_auth
            || !matches!(
                result,
                Err(P115Error::SessionExpired {
                    code: Some(OPENAPI_ACCESS_EXPIRED),
                    ..
                })
            )
            || initial.refresh_token().is_none()
        {
            return result;
        }

        let guard = self.refresh_lock.lock().await;
        let current = self.credentials();
        let refreshed = if current.bearer_token() != initial.bearer_token() {
            current
        } else if let Some(refresh_token) = current.refresh_token() {
            self.rotate_openapi_credentials(&current, refresh_token)
                .await?
        } else {
            return result;
        };
        drop(guard);
        self.execute_once(spec, min_timeout, &refreshed).await
    }

    async fn rotate_openapi_credentials(
        &self,
        current: &Credentials,
        refresh_token: &str,
    ) -> Result<Credentials> {
        let data = [("refresh_token".to_owned(), refresh_token.to_owned())];
        let spec = RequestSpec {
            domain: ApiDomain::QrCodeApi,
            kind: OperationKind::Write,
            method: Method::POST,
            path: REFRESH_PATH,
            query: &[],
            form: Some(&data),
            user_agent_override: None,
            coalesce_key: None,
            include_auth: false,
            enforce_api_state: true,
            raw: None,
        };
        let response = match self
            .execute_once(&spec, None, &Credentials::Anonymous)
            .await
        {
            Ok(response) => response,
            Err(err) => {
                if let P115Error::SessionExpired {
                    code: Some(code), ..
                } = err
                    && terminal_refresh_code(code)
                    && let Some(access_token) = current.bearer_token()
                {
                    self.set_credentials(Credentials::OpenApi {
                        access_token: access_token.to_owned(),
                        refresh_token: None,
                    });
                }
                return Err(err);
            }
        };
        let token = parse_openapi_token_response(&response.body)?;
        let new = Credentials::OpenApi {
            access_token: token.access_token.clone(),
            refresh_token: Some(token.refresh_token.clone()),
        };
        self.set_credentials(new.clone());
        if let Some(observer) = &self.token_refresh_observer {
            observer.on_token_refreshed(&token).await;
        }
        Ok(new)
    }

    async fn execute_once(
        &self,
        spec: &RequestSpec<'_>,
        min_timeout: Option<Duration>,
        credentials: &Credentials,
    ) -> Result<TransportResponse> {
        // Stage 2: Circuit-breaker gate
        let permit = self.circuit_breaker.before_request().await?;

        // Stage 3: Read/write adaptive rate limiter
        self.rate_limiter.acquire(spec.kind).await;

        // Stage 4: Multi-endpoint health pool selection
        let pool = self.pool_for(spec.domain);
        let base_url = pool.select();
        let url = build_url(&base_url, spec.path, spec.query)?;

        // Stage 5: Reqwest execution over rustls
        let headers = match self.build_headers(spec, credentials) {
            Ok(h) => h,
            Err(err) => {
                self.circuit_breaker.record_transport_abort(permit);
                return Err(err);
            }
        };

        let mut req = self.http.request(spec.method.clone(), url).headers(headers);
        if let Some(min) = min_timeout {
            req = req.timeout(self.default_timeout.max(min));
        }
        if let Some(raw) = spec.raw {
            req = req
                .header(reqwest::header::CONTENT_TYPE, raw.content_type)
                .body(raw.body.clone());
        } else if let Some(form) = spec.form {
            req = req.form(form);
        }

        debug!(domain = ?spec.domain, path = spec.path, kind = ?spec.kind, "dispatching 115 HTTP request");
        let resp = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                self.circuit_breaker.record_transport_abort(permit);
                pool.report_failure(&base_url, false);
                return Err(P115Error::Transport(format!("HTTP request failed: {err}")));
            }
        };

        let openapi = (spec.include_auth && credentials.bearer_token().is_some())
            || (spec.domain == ApiDomain::QrCodeApi && spec.path == REFRESH_PATH);
        self.classify_response(resp, spec, pool, &base_url, permit, openapi)
            .await
    }

    fn build_headers(
        &self,
        spec: &RequestSpec<'_>,
        credentials: &Credentials,
    ) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        let ua = spec
            .user_agent_override
            .unwrap_or(self.default_user_agent.as_str());
        if !ua.is_empty()
            && let Ok(val) = HeaderValue::from_str(ua)
        {
            headers.insert(USER_AGENT, val);
        }

        if spec.include_auth {
            match credentials {
                Credentials::Cookie(cookie) => {
                    let val = HeaderValue::from_str(cookie).map_err(|e| {
                        P115Error::InvalidInput(format!("invalid Cookie header characters: {e}"))
                    })?;
                    headers.insert(COOKIE, val);
                }
                Credentials::OpenApi { access_token, .. } => {
                    let val =
                        HeaderValue::from_str(&format!("Bearer {access_token}")).map_err(|e| {
                            P115Error::InvalidInput(format!("invalid Bearer token header: {e}"))
                        })?;
                    headers.insert(HeaderName::from_static("authorization"), val);
                }
                Credentials::Anonymous => {}
            }
        }
        Ok(headers)
    }

    #[expect(clippy::too_many_lines)]
    async fn classify_response(
        &self,
        resp: reqwest::Response,
        spec: &RequestSpec<'_>,
        pool: &EndpointPool,
        base_url: &str,
        permit: p115_core::ProbePermit,
        openapi: bool,
    ) -> Result<TransportResponse> {
        // Stage 6 & 7: Risk classification + feedback + GuardObserver event emission
        let status = resp.status();
        let status_code = status.as_u16();
        let retry_after_sec = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let set_cookies: Vec<String> = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();

        if status_code == 429 || status_code == 403 {
            warn!(status = status_code, endpoint = %base_url, "115 risk-control HTTP signal received");
            self.circuit_breaker
                .record_http_status(status_code, permit)
                .await;
            pool.report_failure(base_url, true);
            return Err(P115Error::RateLimited {
                status: status_code,
                retry_after_sec,
            });
        }

        if matches!(status_code, 401 | 405) {
            self.circuit_breaker.record_transport_abort(permit);
            return Err(P115Error::SessionExpired {
                code: Some(i64::from(status_code)),
                message: format!("upstream rejected session with HTTP {status_code}"),
            });
        }

        if !status.is_success() {
            self.circuit_breaker.record_transport_abort(permit);
            pool.report_failure(base_url, false);
            return Err(P115Error::Transport(format!(
                "unexpected HTTP status {status_code} from {base_url}"
            )));
        }

        let body_bytes = match resp.bytes().await {
            Ok(bytes) => bytes,
            Err(err) => {
                self.circuit_breaker.record_transport_abort(permit);
                pool.report_failure(base_url, false);
                return Err(P115Error::Transport(format!(
                    "failed reading response body: {err}"
                )));
            }
        };

        let decoded = match spec.raw {
            Some(raw) => match (raw.decode)(&body_bytes) {
                Ok(plain) => Some(plain),
                Err(err) => {
                    self.circuit_breaker.record_transport_abort(permit);
                    pool.report_failure(base_url, false);
                    return Err(err);
                }
            },
            None => None,
        };
        let body_bytes = decoded.as_deref().unwrap_or(&body_bytes);
        let body: Value = match serde_json::from_slice(body_bytes) {
            Ok(json) => json,
            Err(err) => {
                self.circuit_breaker.record_transport_abort(permit);
                pool.report_failure(base_url, false);
                return Err(P115Error::Transport(format!(
                    "invalid JSON response from 115 API: {err}"
                )));
            }
        };

        let errno = body
            .get("errno")
            .or_else(|| body.get("errNo"))
            .or_else(|| body.get("code"))
            .and_then(value_to_i64)
            .unwrap_or(0);

        if errno == 911 {
            warn!(endpoint = %base_url, "115 returned errno=911 captcha challenge");
            self.circuit_breaker.record_errno_911(permit).await;
            pool.report_failure(base_url, true);
            return Err(P115Error::CaptchaRequired);
        }

        if openapi
            && (terminal_refresh_code(errno)
                || matches!(
                    errno,
                    40_140_123 | 40_140_124 | OPENAPI_ACCESS_EXPIRED | 40_140_126
                ))
        {
            self.circuit_breaker.record_transport_abort(permit);
            return Err(P115Error::SessionExpired {
                code: Some(errno),
                message: "115 rejected the OpenAPI token".to_owned(),
            });
        }

        if matches!(errno, 99 | 990_001 | 990_002 | 405) {
            self.circuit_breaker.record_transport_abort(permit);
            return Err(P115Error::SessionExpired {
                code: Some(errno),
                message: extract_error_message(&body),
            });
        }

        if spec.enforce_api_state {
            let state_ok = body
                .get("state")
                .and_then(value_to_bool)
                .unwrap_or(errno == 0);
            if errno != 0 || !state_ok {
                self.circuit_breaker.record_transport_abort(permit);
                return Err(P115Error::ApiError {
                    code: errno,
                    message: extract_error_message(&body),
                });
            }
        }

        self.circuit_breaker.record_success(permit).await;
        pool.report_success(base_url);
        Ok(TransportResponse { body, set_cookies })
    }

    fn pool_for(&self, domain: ApiDomain) -> &EndpointPool {
        match domain {
            ApiDomain::WebApi => &self.web_pool,
            ApiDomain::ProApi => &self.pro_pool,
            ApiDomain::QrCodeApi => &self.qrcode_pool,
            ApiDomain::PassportApi => &self.passport_pool,
            ApiDomain::CloudDownload => &self.cloud_pool,
            ApiDomain::LifeApi => &self.life_pool,
            ApiDomain::MyApi => &self.my_pool,
            ApiDomain::UploadApi => &self.upload_pool,
        }
    }
}

fn build_url(base_url: &str, path: &str, query: &[(String, String)]) -> Result<Url> {
    let base_trimmed = base_url.trim_end_matches('/');
    let path_trimmed = path.trim_start_matches('/');
    let combined = if path_trimmed.is_empty() {
        base_trimmed.to_owned()
    } else {
        format!("{base_trimmed}/{path_trimmed}")
    };
    let mut url = Url::parse(&combined)
        .map_err(|e| P115Error::InvalidInput(format!("invalid URL `{combined}`: {e}")))?;
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    Ok(url)
}

fn extract_error_message(body: &Value) -> String {
    for field in ["error", "message", "msg"] {
        if let Some(msg) = body.get(field).and_then(Value::as_str)
            && !msg.trim().is_empty()
        {
            return msg.to_owned();
        }
    }
    "115 API returned an unspecified error".to_owned()
}

pub(crate) fn default_observer() -> Arc<dyn GuardObserver> {
    Arc::new(p115_core::NoopGuardObserver)
}

#[allow(dead_code)]
fn _assert_guard_event_sync() {
    fn assert_send<T: Send + Sync>() {}
    assert_send::<GuardEvent>();
}
