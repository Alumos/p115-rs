//! Async 115 Cloud HTTP client (`P115Client`) and OAuth `OpenAPI` client stubs
//! backed by `reqwest` (`rustls`) and the `p115-core` guard pipeline.

use serde::{Deserialize, Serialize};

/// Authentication credentials accepted by [`P115Client`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Credentials {
    /// Web or App session cookie string (`UID=...; CID=...; SEID=...`).
    Cookie(String),
    /// Official 115 `OpenAPI` PKCE `OAuth2` token pair.
    OpenApi {
        access_token: String,
        refresh_token: Option<String>,
    },
}

/// Primary asynchronous client handle for 115 Cloud APIs (skeleton for M1).
#[derive(Debug, Clone)]
pub struct P115Client {
    credentials: Credentials,
}

impl P115Client {
    /// Creates a minimal client wrapper holding the provided credentials.
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self { credentials }
    }

    /// Returns a reference to the configured credentials.
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }
}
