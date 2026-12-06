//! Authentication credentials with automatic secret redaction in `Debug` output.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Authentication credentials accepted by [`crate::P115Client`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Credentials {
    /// Web or App session cookie string (`UID=...; CID=...; SEID=...`).
    Cookie(String),
    /// Official 115 `OpenAPI` PKCE `OAuth2` token pair.
    OpenApi {
        access_token: String,
        refresh_token: Option<String>,
    },
    /// Unauthenticated session (used for pre-login QR code flows).
    Anonymous,
}

impl Credentials {
    /// Builds a normalized 115 cookie credential from constituent session tokens.
    #[must_use]
    pub fn from_cookie_parts(uid: &str, cid: &str, seid: &str, kid: Option<&str>) -> Self {
        let mut cookie = format!("UID={uid}; CID={cid}; SEID={seid}");
        if let Some(kid_val) = kid.filter(|s| !s.is_empty()) {
            cookie.push_str("; KID=");
            cookie.push_str(kid_val);
        }
        Self::Cookie(cookie)
    }

    /// Returns the raw Cookie header value if using Cookie authentication.
    #[must_use]
    pub fn cookie_header(&self) -> Option<&str> {
        match self {
            Self::Cookie(raw) => Some(raw.as_str()),
            Self::OpenApi { .. } | Self::Anonymous => None,
        }
    }

    /// Returns the OAuth Bearer token if using `OpenAPI` authentication.
    #[must_use]
    pub fn bearer_token(&self) -> Option<&str> {
        match self {
            Self::OpenApi { access_token, .. } => Some(access_token.as_str()),
            Self::Cookie(_) | Self::Anonymous => None,
        }
    }

    /// The optional refresh token belonging to the current `OpenAPI` authorization.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        match self {
            Self::OpenApi { refresh_token, .. } => refresh_token.as_deref(),
            _ => None,
        }
    }

    /// Extracts the numeric 115 user ID from `UID=<id>_...` in Cookie credentials, if present.
    #[must_use]
    pub fn user_id(&self) -> Option<u64> {
        let cookie = self.cookie_header()?;
        for part in cookie.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed
                .strip_prefix("UID=")
                .or_else(|| trimmed.strip_prefix("uid="))
            {
                let digits = val.split('_').next().unwrap_or(val).trim();
                if let Ok(id) = digits.parse::<u64>() {
                    return Some(id);
                }
            }
        }
        None
    }

    /// Returns a stable, non-secret account tag suitable for Singleflight scoping and logs.
    #[must_use]
    pub fn account_cache_tag(&self) -> String {
        if let Some(uid) = self.user_id() {
            return format!("uid:{uid}");
        }
        match self {
            Self::Cookie(raw) => format!("cookie:{:016x}", fnv1a_64(raw.as_bytes())),
            Self::OpenApi { access_token, .. } => {
                format!("oauth:{:016x}", fnv1a_64(access_token.as_bytes()))
            }
            Self::Anonymous => "anon".to_owned(),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cookie(_) => f
                .debug_tuple("Cookie")
                .field(&format!("<redacted:{}>", self.account_cache_tag()))
                .finish(),
            Self::OpenApi { refresh_token, .. } => f
                .debug_struct("OpenApi")
                .field("access_token", &"<redacted>")
                .field(
                    "refresh_token",
                    &refresh_token.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
            Self::Anonymous => f.write_str("Anonymous"),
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
    use super::*;

    #[test]
    fn cookie_parses_uid_and_redacts_debug() {
        let creds = Credentials::from_cookie_parts(
            "1234567_A1_1700000000",
            "cid-secret",
            "seid-secret",
            Some("kid-secret"),
        );
        assert_eq!(creds.user_id(), Some(1_234_567));
        assert_eq!(creds.account_cache_tag(), "uid:1234567");
        let debug_str = format!("{creds:?}");
        assert!(!debug_str.contains("cid-secret"));
        assert!(!debug_str.contains("seid-secret"));
        assert!(debug_str.contains("uid:1234567"));
    }
}
