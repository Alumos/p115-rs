//! Strongly-typed 115 API data models with tolerant mixed-type JSON deserializers.

use p115_core::ClientApp;
use serde::{Deserialize, Deserializer};

use crate::credentials::Credentials;

/// QR login session returned by [`crate::P115Client::qr_start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrSession {
    pub uid: String,
    pub time: i64,
    pub sign: String,
    pub qrcode_url: String,
    pub app: ClientApp,
}

/// Authenticated session details returned after QR confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrLoginResult {
    pub user_id: u64,
    pub user_name: String,
    pub credentials: Credentials,
}

/// Polling state returned by [`crate::P115Client::qr_poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrPollState {
    Waiting,
    Scanned,
    Confirmed(QrLoginResult),
    Cancelled,
    Expired,
}

/// Authenticated user profile summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub user_id: u64,
    pub user_name: String,
    pub is_vip: bool,
}

/// File or directory entry returned by [`crate::P115Client::fs_files`] and [`crate::P115Client::fs_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsNode {
    pub id: u64,
    pub parent_id: u64,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub pickcode: Option<String>,
    pub sha1: Option<String>,
    pub mtime: Option<i64>,
}

/// Paginated directory listing returned by [`crate::P115Client::fs_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsFilePage {
    pub cid: u64,
    pub offset: u64,
    pub limit: u32,
    pub count: u64,
    pub items: Vec<FsNode>,
}

/// Resolved direct CDN download URL paired with the `User-Agent` bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectUrl {
    pub file_id: u64,
    pub file_name: String,
    pub file_size: u64,
    pub pickcode: String,
    pub url: String,
    pub user_agent: String,
    pub cookies: Vec<String>,
}

/// Entry inside a 115 share directory snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareNode {
    pub id: u64,
    pub parent_id: u64,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub sha1: Option<String>,
}

/// Paginated share directory listing returned by [`crate::P115Client::share_snap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharePage {
    pub share_code: String,
    pub cid: u64,
    pub offset: u64,
    pub limit: u32,
    pub count: u64,
    pub items: Vec<ShareNode>,
}

/// Incremental file/activity event returned by `life_list` / `life_behavior_detail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifeEvent {
    pub id: String,
    pub event_type: u32,
    pub file_id: Option<u64>,
    pub parent_id: Option<u64>,
    pub file_name: Option<String>,
    pub pickcode: Option<String>,
    pub sha1: Option<String>,
    pub size_bytes: u64,
    pub created_at: i64,
}

/// Paginated life-event cursor page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifePage {
    pub events: Vec<LifeEvent>,
    pub next_cursor: Option<i64>,
    pub has_more: bool,
}

// ---------- Wire deserialization helpers ----------

#[derive(Debug, Deserialize)]
pub(crate) struct RawFsItem {
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub fid: Option<u64>,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub cid: Option<u64>,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub pid: Option<u64>,
    #[serde(default)]
    pub n: String,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub s: Option<u64>,
    #[serde(default)]
    pub pc: Option<String>,
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default, deserialize_with = "opt_i64_from_any")]
    pub tp: Option<i64>,
    #[serde(default, deserialize_with = "opt_i64_from_any")]
    pub te: Option<i64>,
}

impl RawFsItem {
    pub(crate) fn into_fs_node(self, fallback_cid: u64) -> Option<FsNode> {
        let (id, parent_id, is_dir) = match (self.fid, self.cid) {
            (Some(fid), pid) => (fid, pid.or(self.pid).unwrap_or(fallback_cid), false),
            (None, Some(cid)) => (cid, self.pid.unwrap_or(fallback_cid), true),
            (None, None) => return None,
        };
        Some(FsNode {
            id,
            parent_id,
            name: self.n,
            is_dir,
            size_bytes: self.s.unwrap_or(0),
            pickcode: self.pc.filter(|s| !s.is_empty()),
            sha1: self.sha.filter(|s| !s.is_empty()),
            mtime: self.te.or(self.tp),
        })
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawShareItem {
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub fid: Option<u64>,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub cid: Option<u64>,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub pid: Option<u64>,
    #[serde(default)]
    pub n: String,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub s: Option<u64>,
    #[serde(default)]
    pub sha: Option<String>,
}

impl RawShareItem {
    pub(crate) fn into_share_node(self, fallback_cid: u64) -> Option<ShareNode> {
        let (id, parent_id, is_dir) = match (self.fid, self.cid) {
            (Some(fid), pid) => (fid, pid.or(self.pid).unwrap_or(fallback_cid), false),
            (None, Some(cid)) => (cid, self.pid.unwrap_or(fallback_cid), true),
            (None, None) => return None,
        };
        Some(ShareNode {
            id,
            parent_id,
            name: self.n,
            is_dir,
            size_bytes: self.s.unwrap_or(0),
            sha1: self.sha.filter(|s| !s.is_empty()),
        })
    }
}

pub(crate) fn value_to_u64(val: &serde_json::Value) -> Option<u64> {
    match val {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

pub(crate) fn value_to_i64(val: &serde_json::Value) -> Option<i64> {
    match val {
        serde_json::Value::Number(n) => n.as_i64(),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<i64>().ok()
            }
        }
        _ => None,
    }
}

pub(crate) fn value_to_bool(val: &serde_json::Value) -> Option<bool> {
    match val {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => Some(n.as_i64().unwrap_or(0) != 0),
        serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" => Some(true),
            "0" | "false" | "" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn opt_u64_from_any<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(val.as_ref().and_then(value_to_u64))
}

pub(crate) fn opt_i64_from_any<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(val.as_ref().and_then(value_to_i64))
}
