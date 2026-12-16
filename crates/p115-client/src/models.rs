//! Strongly-typed 115 API data models with tolerant mixed-type JSON deserializers.

use std::fmt;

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

/// `OpenAPI` PKCE QR authorization session returned by [`crate::P115Client::openapi_qr_start`].
#[derive(Clone, PartialEq, Eq)]
pub struct OpenApiQrSession {
    pub uid: String,
    pub time: i64,
    pub sign: String,
    pub qrcode_url: String,
    pub client_id: String,
    pub code_verifier: String,
}

impl fmt::Debug for OpenApiQrSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenApiQrSession")
            .field("uid", &self.uid)
            .field("time", &self.time)
            .field("client_id", &self.client_id)
            .field("code_verifier", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// `OAuth2` token pair issued by 115 `OpenAPI` (`/open/deviceCodeToToken` or `/open/refreshToken`).
#[derive(Clone, PartialEq, Eq)]
pub struct OpenApiTokenResult {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_sec: u64,
}

impl fmt::Debug for OpenApiTokenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenApiTokenResult")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_in_sec", &self.expires_in_sec)
            .finish()
    }
}

/// Polling state returned by [`crate::P115Client::openapi_qr_poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenApiQrPollState {
    Waiting,
    Scanned,
    Confirmed(OpenApiTokenResult),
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

/// OSS callback configuration supplied by 115, passed through to OSS on completion.
#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct UploadCallback {
    pub callback: String,
    pub callback_var: String,
}

impl fmt::Debug for UploadCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadCallback").finish_non_exhaustive()
    }
}

/// Temporary OSS credentials scoped to a 115 `OpenAPI` upload.
#[derive(Clone)]
pub struct UploadStsToken {
    pub endpoint: String,
    pub access_key_id: String,
    pub access_key_secret: String,
    pub security_token: String,
    pub expiration: Option<String>,
}

impl fmt::Debug for UploadStsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadStsToken")
            .field("expiration", &self.expiration)
            .finish_non_exhaustive()
    }
}

/// Metadata for initializing an upload into an explicit non-root 115 directory.
#[derive(Debug, Clone)]
pub struct UploadInitRequest {
    pub file_name: String,
    pub file_size: u64,
    pub target_cid: u64,
    pub file_sha1: String,
    pub pre_sha1: String,
    pub sign_key: Option<String>,
    pub sign_val: Option<String>,
    pub pick_code: Option<String>,
}

/// The object and optional callback assigned to an upload by 115.
#[derive(Debug, Clone)]
pub struct OssUploadTicket {
    pub bucket: String,
    pub object: String,
    pub pickcode: Option<String>,
    pub callback: Option<UploadCallback>,
    pub target: String,
}

/// The next step requested by 115 after upload initialization.
#[derive(Debug, Clone)]
pub enum UploadInitOutcome {
    InstantSuccess {
        pickcode: Option<String>,
        file_id: Option<u64>,
        file_name: String,
        sha1: String,
        size_bytes: u64,
    },
    RangeChallenge {
        sign_key: String,
        start: u64,
        end_inclusive: u64,
    },
    OssUpload(OssUploadTicket),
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

/// Breadcrumb ancestor component returned inside [`FsFilePage::path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsBreadcrumb {
    pub cid: u64,
    pub name: String,
}

/// Paginated directory listing returned by [`crate::P115Client::fs_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsFilePage {
    pub cid: u64,
    pub offset: u64,
    pub limit: u32,
    pub count: u64,
    pub path: Vec<FsBreadcrumb>,
    pub items: Vec<FsNode>,
}

/// Cloud storage quota summary for an authenticated 115 account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub remain_bytes: u64,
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

/// How long a share stays open, from `data.shareinfo` of `share/snap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShareExpiry {
    /// 115 did not say.
    #[default]
    Unknown,
    /// "长期": the share has no end date.
    Never,
    /// Closes at this Unix time (seconds).
    At(i64),
}

impl ShareExpiry {
    /// Reads `expire_time` (`-1` = no end date), falling back to a `share_duration` of `-1`.
    pub(crate) fn from_share_info(info: &serde_json::Value) -> Self {
        let field = |key: &str| info.get(key).and_then(value_to_i64);
        match field("expire_time") {
            Some(-1) => Self::Never,
            Some(at) if at > 0 => Self::At(at),
            _ if field("share_duration") == Some(-1) => Self::Never,
            _ => Self::Unknown,
        }
    }
}

/// Paginated share directory listing returned by [`crate::P115Client::share_snap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharePage {
    pub share_code: String,
    /// Share title from `data.shareinfo.share_title` when 115 provides it.
    pub title: Option<String>,
    /// When the share closes, from `data.shareinfo.expire_time`.
    pub expiry: ShareExpiry,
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
pub(crate) struct RawOpenFsItem {
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub fid: Option<u64>,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub pid: Option<u64>,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub fc: Option<u64>,
    #[serde(default, rename = "fn")]
    pub name: String,
    #[serde(default, deserialize_with = "opt_u64_from_any")]
    pub fs: Option<u64>,
    #[serde(default)]
    pub pc: Option<String>,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default, deserialize_with = "opt_i64_from_any")]
    pub upt: Option<i64>,
    #[serde(default, deserialize_with = "opt_i64_from_any")]
    pub uppt: Option<i64>,
}

impl RawOpenFsItem {
    pub(crate) fn into_fs_node(self, fallback_cid: u64) -> Option<FsNode> {
        let id = self.fid?;
        let is_dir = self.fc == Some(0)
            || (self.fc.is_none() && self.sha1.as_deref().unwrap_or("").is_empty());
        Some(FsNode {
            id,
            parent_id: self.pid.unwrap_or(fallback_cid),
            name: self.name,
            is_dir,
            size_bytes: self.fs.unwrap_or(0),
            pickcode: self.pc.filter(|s| !s.is_empty()),
            sha1: self.sha1.filter(|s| !s.is_empty()),
            mtime: self.upt.or(self.uppt),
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

/// State of a 115 cloud download (离线下载) task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineTaskStatus {
    Failed,
    Waiting,
    Downloading,
    Done,
}

impl OfflineTaskStatus {
    /// Maps 115's `status` code: `-1` failed, `0` queued, `1` downloading, `2` done.
    #[must_use]
    pub fn from_code(code: i64) -> Self {
        match code {
            2 => Self::Done,
            1 => Self::Downloading,
            c if c < 0 => Self::Failed,
            _ => Self::Waiting,
        }
    }
}

/// One cloud download task, from [`crate::P115Client::offline_tasks`].
#[derive(Debug, Clone, PartialEq)]
pub struct OfflineTask {
    pub info_hash: String,
    pub name: String,
    pub size_bytes: u64,
    pub status: OfflineTaskStatus,
    /// Progress, 0–100.
    pub percent_done: f64,
    /// File or folder the task produced, once 115 created it.
    pub file_id: Option<u64>,
    /// Folder the task saves into.
    pub save_cid: Option<u64>,
    pub url: Option<String>,
    pub added_at: Option<i64>,
    pub updated_at: Option<i64>,
}

/// One page of cloud download tasks, newest first.
#[derive(Debug, Clone, PartialEq)]
pub struct OfflineTaskPage {
    pub tasks: Vec<OfflineTask>,
    pub page: u32,
    pub page_count: u32,
    pub count: u64,
}

/// One file or folder in the recycle bin, from [`crate::P115Client::recycle_list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleEntry {
    /// Recycle bin ID; differs from the file ID the entry had before deletion.
    pub id: u64,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    /// Unix seconds.
    pub deleted_at: Option<i64>,
    /// Folder the entry was deleted from.
    pub parent_cid: Option<u64>,
    pub parent_name: Option<String>,
    pub pickcode: Option<String>,
}

/// One page of the recycle bin, newest deletion first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecyclePage {
    pub entries: Vec<RecycleEntry>,
    /// Total entries in the recycle bin, not counting files inside deleted folders.
    pub count: u64,
    /// The account asks for its 6-digit security key before deleting for good.
    pub password_required: bool,
}

/// An entry 115 refused to restore, with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleRestoreFailure {
    pub id: u64,
    pub message: String,
}

/// Outcome of submitting one link with [`crate::P115Client::offline_add_urls`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineAddResult {
    pub url: String,
    pub info_hash: Option<String>,
    /// Accepted, or already present in the task list.
    pub accepted: bool,
    pub message: Option<String>,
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

#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn value_to_u64_lossy(val: &serde_json::Value) -> Option<u64> {
    value_to_u64(val).or_else(|| match val {
        serde_json::Value::Number(n) => n
            .as_f64()
            .filter(|&f| f.is_finite() && f >= 0.0)
            .map(|f| f.round() as u64),
        serde_json::Value::String(s) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|&f| f.is_finite() && f >= 0.0)
            .map(|f| f.round() as u64),
        _ => None,
    })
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::ShareExpiry;

    #[test]
    fn share_expiry_reads_every_shape_115_sends() {
        let read = |info| ShareExpiry::from_share_info(&info);
        assert_eq!(read(json!({ "expire_time": -1 })), ShareExpiry::Never);
        assert_eq!(read(json!({ "expire_time": "-1" })), ShareExpiry::Never);
        assert_eq!(
            read(json!({ "expire_time": 1_765_900_000, "share_duration": 7 })),
            ShareExpiry::At(1_765_900_000)
        );
        assert_eq!(read(json!({ "share_duration": -1 })), ShareExpiry::Never);
        assert_eq!(read(json!({ "expire_time": 0 })), ShareExpiry::Unknown);
        assert_eq!(read(json!({})), ShareExpiry::Unknown);
    }
}
