//! Lightweight User-Agent-keyed 302 direct-link resolver primitives built atop
//! `p115-client`, `p115-cipher`, and `p115-core`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use dashmap::DashMap;
use p115_cipher::PickCode;
use p115_client::{DirectUrl, P115Client};
use p115_core::{Clock, P115Error, Result, SystemClock};

/// User-Agent-partitioned cache key aligned with `DOC-02` (`mrd:302:{acct_id}:{pickcode}:{ua_hash}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub account_id: String,
    pub pickcode: String,
    pub ua_hash: u64,
}

impl CacheKey {
    /// Builds a normalized cache key binding `pickcode` to a hashed `user_agent`.
    #[must_use]
    pub fn new(account_id: impl Into<String>, pickcode: &PickCode, user_agent: &str) -> Self {
        Self {
            account_id: account_id.into(),
            pickcode: pickcode.as_str().to_owned(),
            ua_hash: fnv1a_64(user_agent.as_bytes()),
        }
    }

    /// Formats a Redis/Valkey-compatible cache key (`mrd:302:{acct}:{pickcode}:{ua_hash_hex}`).
    #[must_use]
    pub fn to_redis_key(&self) -> String {
        format!(
            "mrd:302:{}:{}:{:016x}",
            self.account_id, self.pickcode, self.ua_hash
        )
    }
}

/// Pluggable cache backend trait for 302 direct links (e.g., Moka/Valkey in Meridian).
#[async_trait]
pub trait DirectUrlCache: Send + Sync {
    async fn get(&self, key: &CacheKey) -> Option<DirectUrl>;
    async fn insert(&self, key: CacheKey, value: DirectUrl, ttl: Duration);
    async fn invalidate_account(&self, account_id: &str);
}

#[derive(Debug, Clone)]
struct CachedEntry {
    value: DirectUrl,
    expires_at: Duration,
}

/// Built-in in-process [`DirectUrlCache`] backed by `DashMap` and a [`Clock`].
pub struct InMemoryDirectUrlCache {
    entries: DashMap<CacheKey, CachedEntry>,
    clock: Arc<dyn Clock>,
    inserts: AtomicUsize,
}

/// Expired entries are dropped every this many inserts: most links are fetched once (a probe,
/// a single playback) and would otherwise stay in the map forever.
const SWEEP_EVERY_INSERTS: usize = 64;

impl InMemoryDirectUrlCache {
    /// Creates a new in-memory cache using [`SystemClock`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock::new()))
    }

    /// Creates a new in-memory cache using an explicit [`Clock`].
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            entries: DashMap::new(),
            clock,
            inserts: AtomicUsize::new(0),
        }
    }
}

impl Default for InMemoryDirectUrlCache {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DirectUrlCache for InMemoryDirectUrlCache {
    async fn get(&self, key: &CacheKey) -> Option<DirectUrl> {
        let now = self.clock.now_monotonic();
        if let Some(entry) = self.entries.get(key) {
            if now < entry.expires_at {
                return Some(entry.value.clone());
            }
            drop(entry);
            self.entries.remove(key);
        }
        None
    }

    async fn insert(&self, key: CacheKey, value: DirectUrl, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = self.clock.now_monotonic();
        if self.inserts.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY_INSERTS
            == SWEEP_EVERY_INSERTS - 1
        {
            self.entries.retain(|_, entry| now < entry.expires_at);
        }
        self.entries.insert(
            key,
            CachedEntry {
                value,
                expires_at: now + ttl,
            },
        );
    }

    async fn invalidate_account(&self, account_id: &str) {
        self.entries.retain(|k, _| k.account_id != account_id);
    }
}

/// User-Agent-aware 302 direct-link resolver wrapping [`P115Client`] and [`DirectUrlCache`].
#[derive(Clone)]
pub struct DirectLinkResolver {
    account_id: String,
    client: P115Client,
    cache: Arc<dyn DirectUrlCache>,
    ttl: Duration,
}

impl DirectLinkResolver {
    /// Creates a resolver bound to `account_id`, caching hits for `ttl`.
    #[must_use]
    pub fn new(
        account_id: impl Into<String>,
        client: P115Client,
        cache: Arc<dyn DirectUrlCache>,
        ttl: Duration,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            client,
            cache,
            ttl,
        }
    }

    /// Resolves a direct CDN URL for `pickcode` and `user_agent`, consulting the cache first.
    ///
    /// If resolution triggers a risk-control circuit trip (`CircuitOpen` / `CaptchaRequired`),
    /// all cached links for `account_id` are invalidated immediately.
    pub async fn resolve(&self, pickcode: &str, user_agent: &str) -> Result<DirectUrl> {
        let pc = PickCode::parse(pickcode)?;
        let key = CacheKey::new(self.account_id.clone(), &pc, user_agent);
        if let Some(hit) = self.cache.get(&key).await {
            return Ok(hit);
        }

        match self.client.download_url(pc.as_str(), user_agent).await {
            Ok(direct) => {
                self.cache.insert(key, direct.clone(), self.ttl).await;
                Ok(direct)
            }
            Err(err @ (P115Error::CircuitOpen { .. } | P115Error::CaptchaRequired)) => {
                self.cache.invalidate_account(&self.account_id).await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use p115_client::Credentials;
    use p115_core::ManualClock;
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn cache_drops_expired_links_that_are_never_fetched_again() {
        let clock = Arc::new(ManualClock::default());
        let cache = InMemoryDirectUrlCache::with_clock(clock.clone());
        let link = |n: usize| DirectUrl {
            file_id: n as u64,
            file_name: format!("{n}.mkv"),
            file_size: 1,
            pickcode: format!("pc{n}"),
            url: format!("https://cdn.example/{n}"),
            user_agent: "probe".to_owned(),
            cookies: Vec::new(),
        };
        let key = |n: usize| CacheKey {
            account_id: "1".to_owned(),
            pickcode: format!("pc{n}"),
            ua_hash: 0,
        };
        for n in 0..SWEEP_EVERY_INSERTS {
            cache.insert(key(n), link(n), Duration::from_mins(15)).await;
        }
        assert_eq!(cache.entries.len(), SWEEP_EVERY_INSERTS);
        clock.advance(Duration::from_mins(16));
        for n in 0..SWEEP_EVERY_INSERTS {
            cache
                .insert(key(1000 + n), link(n), Duration::from_mins(15))
                .await;
        }
        assert_eq!(
            cache.entries.len(),
            SWEEP_EVERY_INSERTS,
            "expired links swept"
        );
        assert!(cache.get(&key(1000)).await.is_some());
    }

    #[tokio::test]
    async fn resolver_caches_by_user_agent_and_expires_on_clock() {
        let server = MockServer::start().await;
        let clock = Arc::new(ManualClock::default());

        Mock::given(method("POST"))
            .and(path("/app/chrome/downurl"))
            .and(header("user-agent", "Infuse/8.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "9001": {
                        "file_name": "Movie.mkv",
                        "file_size": 1_000_000,
                        "pick_code": "ecjq9ichcb40lzlvx",
                        "url": { "url": "https://cdn.example/infuse" }
                    }
                }
            })))
            .expect(2)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/app/chrome/downurl"))
            .and(header("user-agent", "Safari/18.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "9001": {
                        "file_name": "Movie.mkv",
                        "file_size": 1_000_000,
                        "pick_code": "ecjq9ichcb40lzlvx",
                        "url": { "url": "https://cdn.example/safari" }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
            .clock(clock.clone())
            .mock_all_domains(server.uri())
            .build()
            .expect("client");

        let cache = Arc::new(InMemoryDirectUrlCache::with_clock(clock.clone()));
        let resolver = DirectLinkResolver::new("acct-1", client, cache, Duration::from_mins(15));

        // 1. First Infuse call hits upstream; second Infuse call hits cache.
        let r1 = resolver
            .resolve("ecjq9ichcb40lzlvx", "Infuse/8.0")
            .await
            .expect("resolve infuse");
        assert_eq!(r1.url, "https://cdn.example/infuse");
        let r2 = resolver
            .resolve("ecjq9ichcb40lzlvx", "Infuse/8.0")
            .await
            .expect("cached infuse");
        assert_eq!(r2.url, "https://cdn.example/infuse");

        // 2. Different User-Agent gets distinct cached entry without cross-UA pollution.
        let r3 = resolver
            .resolve("ecjq9ichcb40lzlvx", "Safari/18.0")
            .await
            .expect("resolve safari");
        assert_eq!(r3.url, "https://cdn.example/safari");

        // 3. Advance past 15m TTL -> Infuse re-fetches upstream once (expect(2)).
        clock.advance(Duration::from_mins(16));
        let r4 = resolver
            .resolve("ecjq9ichcb40lzlvx", "Infuse/8.0")
            .await
            .expect("refetch after ttl");
        assert_eq!(r4.url, "https://cdn.example/infuse");
    }

    #[tokio::test]
    async fn resolver_invalidates_account_cache_on_911_trip() {
        let server = MockServer::start().await;
        let clock = Arc::new(ManualClock::default());

        Mock::given(method("POST"))
            .and(path("/app/chrome/downurl"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "9001": {
                        "file_name": "Good.mkv",
                        "file_size": 100,
                        "pick_code": "pcgood1",
                        "url": { "url": "https://cdn.example/good" }
                    }
                }
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/app/chrome/downurl"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": false,
                "errno": 911,
                "error": "captcha required"
            })))
            .mount(&server)
            .await;

        let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
            .clock(clock.clone())
            .mock_all_domains(server.uri())
            .build()
            .expect("client");

        let cache = Arc::new(InMemoryDirectUrlCache::with_clock(clock));
        let resolver =
            DirectLinkResolver::new("acct-1", client, cache.clone(), Duration::from_mins(15));

        let good = resolver
            .resolve("pcgood1", "Infuse/8.0")
            .await
            .expect("initial good");
        assert_eq!(good.url, "https://cdn.example/good");

        let err = resolver
            .resolve("pcbad911", "Infuse/8.0")
            .await
            .expect_err("911 must fail");
        assert!(matches!(err, P115Error::CaptchaRequired));

        // Account cache must have been evicted immediately on risk trip.
        let pc = PickCode::parse("pcgood1").expect("pc");
        let cached_after_trip = cache.get(&CacheKey::new("acct-1", &pc, "Infuse/8.0")).await;
        assert!(cached_after_trip.is_none());
    }
}
