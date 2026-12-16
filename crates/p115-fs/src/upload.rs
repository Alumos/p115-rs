//! Official 115 `OpenAPI` upload: try deduplication before transferring bytes to OSS.

use std::fs::File;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use p115_cipher::{FileDigest, compute_file_digest, oss_v1_authorization, sign_check_range};
use p115_client::{
    OssUploadTicket, P115Client, UploadInitOutcome, UploadInitRequest, UploadStsToken,
};
use p115_core::{P115Error, Result};
use reqwest::{Method, Response, StatusCode};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use url::{Host, Url};

use crate::checkpoint::{Checkpoint, CheckpointFile};

/// Controls the size and timeout of requests sent to OSS.
#[derive(Debug, Clone)]
pub struct UploadOptions {
    pub file_name: Option<String>,
    pub multipart_threshold_bytes: u64,
    pub part_size_bytes: u64,
    pub part_timeout: Duration,
    pub max_part_retries: u32,
    /// Keeps unfinished multipart uploads resumable across restarts. Use one directory per account:
    /// a checkpoint is only valid for the account that started the upload.
    pub checkpoint_dir: Option<PathBuf>,
    /// Trusted caller only. Overrides the provider's OSS endpoint; never take this from an end-user request.
    pub oss_endpoint_override: Option<String>,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            file_name: None,
            multipart_threshold_bytes: 16 * 1024 * 1024,
            part_size_bytes: 10 * 1024 * 1024,
            part_timeout: Duration::from_mins(10),
            max_part_retries: 3,
            checkpoint_dir: None,
            oss_endpoint_override: None,
        }
    }
}

/// Current phase of an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadStage {
    Hashing,
    Initializing,
    Uploading,
    Completing,
    InstantDone,
    Done,
}

/// Progress as acknowledged by OSS; deduplicated uploads send zero file bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadProgress {
    pub stage: UploadStage,
    pub bytes_sent: u64,
    pub total_bytes: u64,
}

/// Confirmed outcome of one file upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadResult {
    pub file_name: String,
    pub size_bytes: u64,
    pub sha1: String,
    pub pickcode: Option<String>,
    pub file_id: Option<u64>,
    pub instant_uploaded: bool,
}

/// Uploads a non-empty regular file to an explicit 115 directory via `OpenAPI`.
///
/// With [`UploadOptions::checkpoint_dir`] set, calling this again with the same file and target
/// after an interruption sends only the parts OSS does not have yet. Dropping the future is a
/// safe way to pause.
#[allow(clippy::too_many_lines)]
pub async fn upload_file<F>(
    client: &P115Client,
    local_path: &Path,
    target_cid: u64,
    options: UploadOptions,
    mut on_progress: F,
) -> Result<UploadResult>
where
    F: FnMut(UploadProgress) + Send,
{
    if target_cid == 0 {
        return Err(P115Error::RootMoveForbidden);
    }
    if client.credentials().bearer_token().is_none() {
        return Err(P115Error::InvalidInput(
            "115 文件上传仅支持官方 OpenAPI 授权账号".to_owned(),
        ));
    }
    let name = options
        .file_name
        .as_deref()
        .or_else(|| local_path.file_name()?.to_str())
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| P115Error::InvalidInput("missing upload file name".to_owned()))?;
    if !tokio::fs::metadata(local_path)
        .await
        .map_err(file_error)?
        .is_file()
    {
        return Err(P115Error::InvalidInput(
            "upload requires a regular file".to_owned(),
        ));
    }
    let mut file = tokio::fs::File::open(local_path)
        .await
        .map_err(file_error)?;
    let meta = file.metadata().await.map_err(file_error)?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(P115Error::InvalidInput(
            "upload requires a non-empty regular file".to_owned(),
        ));
    }
    let mut notify = |stage, bytes_sent| {
        on_progress(UploadProgress {
            stage,
            bytes_sent,
            total_bytes: meta.len(),
        });
    };
    notify(UploadStage::Hashing, 0);
    let (digest, std_file) = hash_file(file.into_std().await).await?;
    if digest.size != meta.len() {
        return Err(file_changed());
    }
    let checkpoint = options
        .checkpoint_dir
        .as_deref()
        .map(|dir| CheckpointFile::new(dir, &digest.quick_id, digest.size, target_cid));
    notify(UploadStage::Initializing, 0);
    if let Some(saved_at) = &checkpoint
        && let Some((mut oss, started, pickcode)) =
            reopen_transfer(client, saved_at, &digest, target_cid, &options).await?
    {
        let mut file = tokio::fs::File::from_std(std_file);
        let confirmed = oss
            .multipart(
                client,
                &mut file,
                digest.size,
                started,
                &options,
                checkpoint.as_ref(),
                &mut notify,
            )
            .await?;
        notify(UploadStage::Done, digest.size);
        return Ok(uploaded(name, digest, confirmed, pickcode));
    }

    let mut req = UploadInitRequest {
        file_name: name.to_owned(),
        file_size: digest.size,
        target_cid,
        file_sha1: digest.quick_id.clone(),
        pre_sha1: digest.pre_id.clone(),
        sign_key: None,
        sign_val: None,
        pick_code: None,
    };
    let mut outcome = client.upload_init(&req).await?;
    let std_file = if let UploadInitOutcome::RangeChallenge {
        sign_key,
        start,
        end_inclusive,
    } = outcome
    {
        let (hash, file) = hash_range(std_file, start, end_inclusive).await?;
        req.sign_key = Some(sign_key);
        req.sign_val = Some(hash);
        outcome = client.upload_init(&req).await?;
        file
    } else {
        std_file
    };
    let ticket = match outcome {
        UploadInitOutcome::InstantSuccess {
            pickcode,
            file_id,
            file_name,
            sha1,
            size_bytes,
        } => {
            notify(UploadStage::InstantDone, 0);
            return Ok(UploadResult {
                file_name,
                size_bytes,
                sha1,
                pickcode,
                file_id,
                instant_uploaded: true,
            });
        }
        UploadInitOutcome::OssUpload(ticket) => ticket,
        UploadInitOutcome::RangeChallenge { .. } => {
            return Err(protocol("115 repeated upload range challenge"));
        }
    };
    file = tokio::fs::File::from_std(std_file);
    file.seek(SeekFrom::Start(0)).await.map_err(file_error)?;
    let mut oss = OssTransfer::new(client, &ticket, &options).await?;
    let confirmed = if digest.size <= options.multipart_threshold_bytes {
        notify(UploadStage::Uploading, 0);
        oss.put(&mut file, &digest).await?
    } else {
        let started = oss.initiate(digest.size, &options).await?;
        if let Some(saved_at) = &checkpoint
            && let Some(pickcode) = &ticket.pickcode
        {
            // Without a checkpoint the upload still works, it just cannot be resumed.
            let _ = saved_at.save(&Checkpoint {
                bucket: ticket.bucket.clone(),
                object: ticket.object.clone(),
                pickcode: pickcode.clone(),
                upload_id: started.upload_id.clone(),
                part_size: started.part_size,
            });
        }
        oss.multipart(
            client,
            &mut file,
            digest.size,
            started,
            &options,
            checkpoint.as_ref(),
            &mut notify,
        )
        .await?
    };
    notify(UploadStage::Done, digest.size);
    Ok(uploaded(name, digest, confirmed, ticket.pickcode))
}

fn uploaded(
    name: &str,
    digest: FileDigest,
    (pickcode, file_id): (Option<String>, Option<u64>),
    ticket_pickcode: Option<String>,
) -> UploadResult {
    UploadResult {
        file_name: name.to_owned(),
        size_bytes: digest.size,
        sha1: digest.quick_id,
        pickcode: pickcode.or(ticket_pickcode),
        file_id,
        instant_uploaded: false,
    }
}

/// Reopens the transfer a checkpoint describes. `None` means the upload must start over.
async fn reopen_transfer(
    client: &P115Client,
    saved_at: &CheckpointFile,
    digest: &FileDigest,
    target_cid: u64,
    options: &UploadOptions,
) -> Result<Option<(OssTransfer, MultipartState, Option<String>)>> {
    let Some(saved) = saved_at.load() else {
        return Ok(None);
    };
    let ticket = match client
        .upload_resume(target_cid, &digest.quick_id, digest.size, &saved.pickcode)
        .await
    {
        Ok(ticket) if ticket.bucket == saved.bucket && ticket.object == saved.object => ticket,
        Err(err) if err.is_risk_signal() || matches!(err, P115Error::SessionExpired { .. }) => {
            return Err(err);
        }
        // A real network failure fails the following upload_init too, which keeps the checkpoint.
        Err(P115Error::Transport(_)) => return Ok(None),
        Ok(_) | Err(_) => {
            saved_at.clear();
            return Ok(None);
        }
    };
    let oss = OssTransfer::new(client, &ticket, options).await?;
    match oss
        .stored_parts(&saved.upload_id, saved.part_size, digest.size)
        .await
    {
        Ok(etags) => Ok(Some((
            oss,
            MultipartState {
                upload_id: saved.upload_id,
                part_size: saved.part_size,
                etags,
            },
            Some(saved.pickcode),
        ))),
        Err(P115Error::ApiError {
            code: 400..=499, ..
        }) => {
            saved_at.clear();
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

async fn hash_file(mut file: File) -> Result<(FileDigest, File)> {
    tokio::task::spawn_blocking(move || compute_file_digest(&mut file).map(|digest| (digest, file)))
        .await
        .map_err(|_| protocol("upload hashing task failed"))?
        .map_err(file_error)
}

async fn hash_range(mut file: File, start: u64, end: u64) -> Result<(String, File)> {
    tokio::task::spawn_blocking(move || {
        sign_check_range(&mut file, start, end).map(|hash| (hash, file))
    })
    .await
    .map_err(|_| protocol("upload range hashing task failed"))?
    .map_err(file_error)
}

#[expect(clippy::needless_pass_by_value)]
fn file_error(err: io::Error) -> P115Error {
    P115Error::InvalidInput(format!("cannot read local upload file: {}", err.kind()))
}

fn file_changed() -> P115Error {
    P115Error::InvalidInput("local file size changed during upload".to_owned())
}

fn protocol(message: &str) -> P115Error {
    P115Error::Transport(message.to_owned())
}

fn build_oss_object_url(
    endpoint: &str,
    bucket: &str,
    object: &str,
    allow_override: bool,
) -> Result<Url> {
    let invalid =
        || P115Error::InvalidInput("invalid OSS upload endpoint, bucket or object".to_owned());
    let object = object.trim_start_matches('/');
    if !(3..=63).contains(&bucket.len())
        || bucket.starts_with('-')
        || bucket.ends_with('-')
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || object.is_empty()
        || object.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err(invalid());
    }
    let mut url = Url::parse(endpoint).map_err(|_| invalid())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.scheme(), "http" | "https")
    {
        return Err(invalid());
    }
    let bucket_prefix = format!("{bucket}.");
    let host = url.host_str().ok_or_else(invalid)?;
    let service = host.strip_prefix(&bucket_prefix).unwrap_or(host);
    if !allow_override
        && (url.scheme() != "https"
            || url.port().is_some()
            || url.path() != "/"
            || !matches!(url.host(), Some(Host::Domain(_)))
            || !service.strip_suffix(".aliyuncs.com").is_some_and(|region| {
                region.strip_prefix("oss-").is_some_and(|r| {
                    !r.is_empty()
                        && r.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
            }))
    {
        return Err(invalid());
    }
    let path_style =
        matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) || host == "localhost";
    if !path_style && !host.starts_with(&bucket_prefix) {
        let new_host = format!("{bucket_prefix}{host}");
        url.set_host(Some(&new_host)).map_err(|_| invalid())?;
    }
    let mut segments = url.path_segments_mut().map_err(|()| invalid())?;
    segments.pop_if_empty();
    if path_style {
        segments.push(bucket);
    }
    segments.extend(object.split('/'));
    drop(segments);
    Ok(url)
}

fn format_http_gmt_date(now: SystemTime) -> String {
    let seconds = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = i64::try_from(seconds / 86_400).unwrap_or_default();
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = (mp + 2) % 12;
    let year = yoe + 400 * era + i64::from(month < 2);
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let weekdays = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let weekday = weekdays[usize::try_from(days % 7).unwrap_or_default()];
    let month = months[usize::try_from(month).unwrap_or_default()];
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{weekday}, {day:02} {month} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let (_, after) = xml.split_once(&format!("<{tag}>"))?;
    let (value, _) = after.split_once(&format!("</{tag}>"))?;
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

/// An open multipart upload and the `ETag`s of its leading parts that OSS already has.
struct MultipartState {
    upload_id: String,
    part_size: u64,
    etags: Vec<String>,
}

struct OssTransfer {
    http: reqwest::Client,
    token: UploadStsToken,
    refreshed_at: Instant,
    url: Url,
    resource: String,
    callback: Option<(String, String)>,
}

#[derive(Default)]
struct OssRequest<'a> {
    query: &'a [(&'a str, &'a str)],
    /// Parameters OSS leaves out of the V1 signature.
    unsigned_query: &'a [(&'a str, &'a str)],
    content_type: &'a str,
    md5: &'a str,
    body: Bytes,
    callback: bool,
}

impl OssTransfer {
    async fn new(
        client: &P115Client,
        ticket: &OssUploadTicket,
        options: &UploadOptions,
    ) -> Result<Self> {
        let token = client.upload_get_token().await?;
        let endpoint = options
            .oss_endpoint_override
            .as_deref()
            .unwrap_or(&token.endpoint);
        let url = build_oss_object_url(
            endpoint,
            &ticket.bucket,
            &ticket.object,
            options.oss_endpoint_override.is_some(),
        )?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(30))
            .timeout(options.part_timeout)
            .build()
            .map_err(|_| protocol("failed to initialize OSS HTTP client"))?;
        Ok(Self {
            http,
            token,
            refreshed_at: Instant::now(),
            url,
            resource: format!(
                "/{}/{}",
                ticket.bucket,
                ticket.object.trim_start_matches('/')
            ),
            callback: ticket.callback.as_ref().map(|c| {
                (
                    STANDARD.encode(&c.callback),
                    STANDARD.encode(&c.callback_var),
                )
            }),
        })
    }

    async fn send(&self, method: Method, spec: OssRequest<'_>) -> Result<Response> {
        let date = format_http_gmt_date(SystemTime::now());
        let mut headers = vec![("x-oss-security-token", self.token.security_token.as_str())];
        if spec.callback
            && let Some((callback, vars)) = &self.callback
        {
            headers.push(("x-oss-callback", callback));
            headers.push(("x-oss-callback-var", vars));
        }
        let mut url = self.url.clone();
        let mut resource = self.resource.clone();
        for (idx, &(name, value)) in spec.query.iter().enumerate() {
            resource.push(if idx == 0 { '?' } else { '&' });
            resource.push_str(name);
            if value.is_empty() {
                url.set_query(Some(name)); // InitiateMultipartUpload has one bare subresource.
            } else {
                url.query_pairs_mut().append_pair(name, value);
                resource.push('=');
                resource.push_str(value);
            }
        }
        for (name, value) in spec.unsigned_query {
            url.query_pairs_mut().append_pair(name, value);
        }
        let auth = oss_v1_authorization(
            &self.token.access_key_id,
            &self.token.access_key_secret,
            method.as_str(),
            spec.md5,
            spec.content_type,
            &date,
            &headers,
            &resource,
        );
        let mut request = self
            .http
            .request(method, url)
            .header("Date", date)
            .header("Authorization", auth);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if !spec.md5.is_empty() {
            request = request.header("Content-MD5", spec.md5);
        }
        if !spec.content_type.is_empty() {
            request = request.header("Content-Type", spec.content_type);
        }
        let response = request.body(spec.body).send().await.map_err(|err| {
            if err.is_builder() {
                P115Error::InvalidInput("invalid OSS request metadata".to_owned())
            } else {
                protocol("OSS network request failed")
            }
        })?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if matches!(
            status,
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
        ) {
            return Err(P115Error::RateLimited {
                status: status.as_u16(),
                retry_after_sec: None,
            });
        }
        Err(P115Error::ApiError {
            code: i64::from(status.as_u16()),
            message: "OSS rejected the upload request".to_owned(),
        })
    }

    async fn put(
        &self,
        file: &mut tokio::fs::File,
        digest: &FileDigest,
    ) -> Result<(Option<String>, Option<u64>)> {
        let body = read_part(file, digest.size).await?;
        check_file_end(file).await?;
        let response = self
            .send(
                Method::PUT,
                OssRequest {
                    content_type: "application/octet-stream",
                    md5: &digest.md5_base64,
                    body,
                    callback: true,
                    ..OssRequest::default()
                },
            )
            .await?;
        parse_callback(response, self.callback.is_some()).await
    }

    async fn initiate(&self, size: u64, options: &UploadOptions) -> Result<MultipartState> {
        let xml = self
            .send(
                Method::POST,
                OssRequest {
                    query: &[("uploads", "")],
                    ..OssRequest::default()
                },
            )
            .await?
            .text()
            .await
            .map_err(|_| protocol("could not read OSS initiation response"))?;
        let upload_id = extract_xml_tag(&xml, "UploadId")
            .filter(|id| {
                id.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
            })
            .ok_or_else(|| protocol("missing or invalid OSS upload ID"))?;
        Ok(MultipartState {
            upload_id: upload_id.to_owned(),
            part_size: options
                .part_size_bytes
                .max(100 * 1024)
                .max(size.div_ceil(10_000)),
            etags: Vec::new(),
        })
    }

    /// Lists the unbroken run of complete parts OSS holds, starting at part 1.
    async fn stored_parts(
        &self,
        upload_id: &str,
        part_size: u64,
        size: u64,
    ) -> Result<Vec<String>> {
        let mut etags: Vec<String> = Vec::new();
        let mut marker = String::from("0");
        loop {
            let xml = self
                .send(
                    Method::GET,
                    OssRequest {
                        query: &[("uploadId", upload_id)],
                        unsigned_query: &[("part-number-marker", &marker)],
                        ..OssRequest::default()
                    },
                )
                .await?
                .text()
                .await
                .map_err(|_| protocol("could not read OSS part list"))?;
            for part in xml
                .split("<Part>")
                .skip(1)
                .filter_map(|p| p.split("</Part>").next())
            {
                let sent = etags.len() as u64 * part_size;
                let expected = part_size.min(size.saturating_sub(sent));
                let number = extract_xml_tag(part, "PartNumber").and_then(|n| n.parse().ok());
                let stored = extract_xml_tag(part, "Size").and_then(|n| n.parse().ok());
                let etag = extract_xml_tag(part, "ETag")
                    .map(|tag| tag.replace("&quot;", "\""))
                    .filter(|tag| is_valid_etag(tag));
                let (Some(etag), true) = (
                    etag,
                    expected > 0
                        && number == Some(etags.len() as u64 + 1)
                        && stored == Some(expected),
                ) else {
                    return Ok(etags);
                };
                etags.push(etag);
            }
            let next = extract_xml_tag(&xml, "NextPartNumberMarker").unwrap_or_default();
            if extract_xml_tag(&xml, "IsTruncated") != Some("true")
                || next.is_empty()
                || next == marker
            {
                return Ok(etags);
            }
            next.clone_into(&mut marker);
        }
    }

    /// Sends the missing parts and completes the upload.
    #[expect(clippy::too_many_arguments)]
    async fn multipart<F>(
        &mut self,
        client: &P115Client,
        file: &mut tokio::fs::File,
        size: u64,
        state: MultipartState,
        options: &UploadOptions,
        checkpoint: Option<&CheckpointFile>,
        notify: &mut F,
    ) -> Result<(Option<String>, Option<u64>)>
    where
        F: FnMut(UploadStage, u64) + Send,
    {
        let upload_id = state.upload_id.clone();
        let result = self
            .send_parts(client, file, size, state, options, notify)
            .await;
        let keep = match &result {
            Ok(_) => false,
            Err(P115Error::Transport(_) | P115Error::ApiError { code: 500.., .. }) => {
                checkpoint.is_some()
            }
            Err(
                P115Error::SessionExpired { .. }
                | P115Error::ApiError {
                    code: 401 | 403 | 429,
                    ..
                },
            ) => true,
            Err(err) => err.is_risk_signal(),
        };
        if keep {
            return result;
        }
        if let Some(checkpoint) = checkpoint {
            checkpoint.clear();
        }
        if result.is_err() {
            let _ = self
                .send(
                    Method::DELETE,
                    OssRequest {
                        query: &[("uploadId", &upload_id)],
                        ..OssRequest::default()
                    },
                )
                .await;
        }
        result
    }

    async fn send_parts<F>(
        &mut self,
        client: &P115Client,
        file: &mut tokio::fs::File,
        size: u64,
        state: MultipartState,
        options: &UploadOptions,
        notify: &mut F,
    ) -> Result<(Option<String>, Option<u64>)>
    where
        F: FnMut(UploadStage, u64) + Send,
    {
        use std::fmt::Write as _;
        let MultipartState {
            upload_id,
            part_size,
            mut etags,
        } = state;
        let mut sent = size.min(etags.len() as u64 * part_size);
        file.seek(SeekFrom::Start(sent)).await.map_err(file_error)?;
        notify(UploadStage::Uploading, sent);
        for n in (etags.len() as u64 + 1)..=size.div_ceil(part_size) {
            self.refresh_if_needed(client, options).await?;
            let length = part_size.min(size - sent);
            let body = read_part(file, length).await?;
            let data = body.clone();
            let md5 = tokio::task::spawn_blocking(move || {
                compute_file_digest(data.as_ref()).map(|d| d.md5_base64)
            })
            .await
            .map_err(|_| protocol("OSS part checksum task failed"))?
            .map_err(file_error)?;
            etags.push(
                self.send_part(n, &upload_id, &md5, body, options.max_part_retries)
                    .await?,
            );
            sent += length;
            notify(UploadStage::Uploading, sent);
        }
        check_file_end(file).await?;
        self.refresh_if_needed(client, options).await?;
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (idx, etag) in etags.iter().enumerate() {
            let _ = write!(
                xml,
                "<Part><PartNumber>{}</PartNumber><ETag>{etag}</ETag></Part>",
                idx + 1
            );
        }
        xml.push_str("</CompleteMultipartUpload>");
        notify(UploadStage::Completing, sent);
        let response = self
            .send(
                Method::POST,
                OssRequest {
                    query: &[("uploadId", &upload_id)],
                    content_type: "application/xml",
                    body: Bytes::from(xml),
                    callback: true,
                    ..OssRequest::default()
                },
            )
            .await?;
        parse_callback(response, self.callback.is_some()).await
    }

    async fn refresh_if_needed(
        &mut self,
        client: &P115Client,
        options: &UploadOptions,
    ) -> Result<()> {
        if self.refreshed_at.elapsed() >= Duration::from_mins(45) {
            let token = client.upload_get_token().await?;
            if options.oss_endpoint_override.is_none() && token.endpoint != self.token.endpoint {
                return Err(protocol("OSS endpoint changed during multipart upload"));
            }
            self.token = token;
            self.refreshed_at = Instant::now();
        }
        Ok(())
    }

    async fn send_part(
        &self,
        n: u64,
        upload_id: &str,
        md5: &str,
        body: Bytes,
        retries: u32,
    ) -> Result<String> {
        let number = n.to_string();
        let mut attempt = 0;
        loop {
            match self
                .send(
                    Method::PUT,
                    OssRequest {
                        query: &[("partNumber", &number), ("uploadId", upload_id)],
                        content_type: "application/octet-stream",
                        md5,
                        body: body.clone(),
                        ..OssRequest::default()
                    },
                )
                .await
            {
                Ok(response) => {
                    return response
                        .headers()
                        .get("ETag")
                        .and_then(|tag| tag.to_str().ok())
                        .filter(|tag| is_valid_etag(tag))
                        .map(str::to_owned)
                        .ok_or_else(|| protocol("missing or invalid OSS part ETag"));
                }
                Err(err)
                    if attempt < retries
                        && matches!(
                            err,
                            P115Error::Transport(_)
                                | P115Error::ApiError {
                                    code: 500..=599,
                                    ..
                                }
                        ) =>
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                }
                Err(err) => return Err(err),
            }
        }
    }
}

fn is_valid_etag(tag: &str) -> bool {
    !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'"' | b'-'))
}

async fn read_part(file: &mut tokio::fs::File, size: u64) -> Result<Bytes> {
    let size = usize::try_from(size)
        .map_err(|_| P115Error::InvalidInput("OSS part size does not fit memory".to_owned()))?;
    let mut part = Vec::new();
    part.try_reserve_exact(size)
        .map_err(|_| P115Error::InvalidInput("OSS part exceeds available memory".to_owned()))?;
    part.resize(size, 0);
    file.read_exact(&mut part).await.map_err(file_error)?;
    Ok(Bytes::from(part))
}

async fn check_file_end(file: &mut tokio::fs::File) -> Result<()> {
    if file.read(&mut [0]).await.map_err(file_error)? != 0 {
        return Err(file_changed());
    }
    Ok(())
}

async fn parse_callback(
    response: Response,
    required: bool,
) -> Result<(Option<String>, Option<u64>)> {
    if !required {
        return Ok((None, None));
    }
    let value: Value = response
        .json()
        .await
        .map_err(|_| protocol("invalid 115 upload callback response"))?;
    let code = value
        .get("errno")
        .or_else(|| value.get("code"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or_default();
    if code == 911 {
        return Err(P115Error::CaptchaRequired);
    }
    if code != 0 || !(value["state"] == true || value["state"] == 1) {
        return Err(protocol("115 did not confirm the OSS upload callback"));
    }
    let data = value.get("data").unwrap_or(&value);
    let file_id = data
        .get("file_id")
        .and_then(|id| id.as_u64().or_else(|| id.as_str()?.parse().ok()));
    let pickcode = data
        .get("pick_code")
        .or_else(|| data.get("pickcode"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok((pickcode, file_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p115_cipher::sha1_hex_upper;
    use p115_client::Credentials;
    use serde_json::json;
    use wiremock::matchers::{
        body_string_contains, header, header_exists, method, path, query_param,
    };
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct Input(std::path::PathBuf);

    impl Input {
        fn new(data: &[u8]) -> Self {
            use std::io::Write as _;
            let mut attempt = 0_u32;
            loop {
                let path = std::env::temp_dir().join(format!(
                    "p115-upload-{}-{}-{attempt}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                ));
                let mut file = match File::create_new(&path) {
                    Ok(file) => file,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        attempt += 1;
                        continue;
                    }
                    Err(err) => panic!("test file: {err}"),
                };
                file.write_all(data).unwrap();
                return Self(path);
            }
        }
    }

    impl Drop for Input {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn client(server: &MockServer) -> P115Client {
        P115Client::builder(Credentials::OpenApi {
            access_token: "mock".into(),
            refresh_token: None,
        })
        .mock_all_domains(server.uri())
        .build()
        .unwrap()
    }

    fn envelope(data: &Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({"state":true,"data":data}))
    }

    fn opts(server: &MockServer) -> UploadOptions {
        UploadOptions {
            oss_endpoint_override: Some(server.uri()),
            max_part_retries: 0,
            ..UploadOptions::default()
        }
    }

    async fn mock_oss_ticket(server: &MockServer) {
        Mock::given(method("POST")).and(path("/open/upload/init"))
            .respond_with(envelope(&json!({"status":1,"bucket":"test-bucket","object":"object","pick_code":"ticket-pc","callback":{"callback":"{}","callback_var":"{}"}})))
            .expect(1).mount(server).await;
        Mock::given(method("GET")).and(path("/open/upload/get_token"))
            .respond_with(envelope(&json!([{"endpoint":"https://oss-cn-shenzhen.aliyuncs.com","AccessKeyId":"mock-key","AccessKeySecret":"mock-secret","SecurityToken":"mock-sts"}])))
            .expect(1).mount(server).await;
    }

    #[test]
    fn oss_endpoint_and_date_are_canonical() {
        let expected = "https://abc.oss-cn-shenzhen.aliyuncs.com/dir/test%20x";
        for endpoint in [
            "https://oss-cn-shenzhen.aliyuncs.com",
            "https://abc.oss-cn-shenzhen.aliyuncs.com",
        ] {
            assert_eq!(
                build_oss_object_url(endpoint, "abc", "dir/test x", false)
                    .unwrap()
                    .as_str(),
                expected
            );
        }
        for endpoint in [
            "http://oss-cn-shenzhen.aliyuncs.com",
            "https://evil.example.com",
            "https://127.0.0.1",
            "https://user@oss-cn-shenzhen.aliyuncs.com",
            "https://oss-cn-shenzhen.aliyuncs.com.evil.example",
            "https://another.oss-cn-shenzhen.aliyuncs.com",
            "https://oss-cn-shenzhen.aliyuncs.com/?next=x",
        ] {
            assert!(
                build_oss_object_url(endpoint, "abc", "object", false).is_err(),
                "{endpoint}"
            );
        }
        assert_eq!(
            format_http_gmt_date(SystemTime::UNIX_EPOCH),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
        assert_eq!(
            format_http_gmt_date(SystemTime::UNIX_EPOCH + Duration::from_hours(474_768)),
            "Thu, 29 Feb 2024 00:00:00 GMT"
        );
    }

    #[tokio::test]
    async fn instant_upload_sends_no_file_bytes() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/open/upload/init"))
            .and(body_string_contains("target=U_1_123"))
            .respond_with(envelope(
                &json!({"status":2,"file_id":"9","pick_code":"instant"}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/open/upload/get_token"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let input = Input::new(b"test");
        let mut progress = Vec::new();
        let output = upload_file(&client(&server), &input.0, 123, opts(&server), |p| {
            progress.push(p);
        })
        .await
        .unwrap();
        assert!(output.instant_uploaded);
        assert_eq!(output.file_id, Some(9));
        assert!(progress.iter().all(|p| p.bytes_sent == 0));
        assert_eq!(progress.last().unwrap().stage, UploadStage::InstantDone);
    }

    #[tokio::test]
    async fn secondary_range_enables_instant_upload() {
        let server = MockServer::start().await;
        let hash = sha1_hex_upper(b"est");
        Mock::given(path("/open/upload/init"))
            .and(body_string_contains("sign_key=key"))
            .and(body_string_contains(format!("sign_val={hash}")))
            .respond_with(envelope(&json!({"status":2})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/open/upload/init"))
            .respond_with(envelope(
                &json!({"status":7,"sign_key":"key","sign_check":"1-3"}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        let input = Input::new(b"test");
        let output = upload_file(&client(&server), &input.0, 123, opts(&server), |_| {})
            .await
            .unwrap();
        assert!(output.instant_uploaded);
    }

    #[tokio::test]
    async fn single_put_signs_bytes_and_confirms_callback() {
        let server = MockServer::start().await;
        mock_oss_ticket(&server).await;
        Mock::given(method("PUT"))
            .and(path("/test-bucket/object"))
            .and(header_exists("Authorization"))
            .and(header("Content-MD5", "CY9rzUYh03PK3k6DJie09g=="))
            .and(header("x-oss-security-token", "mock-sts"))
            .and(header("x-oss-callback", "e30="))
            .and(header("x-oss-callback-var", "e30="))
            .respond_with(envelope(&json!({"file_id":"11","pick_code":"confirmed"})))
            .expect(1)
            .mount(&server)
            .await;
        let input = Input::new(b"test");
        let output = upload_file(&client(&server), &input.0, 123, opts(&server), |_| {})
            .await
            .unwrap();
        assert!(!output.instant_uploaded);
        assert_eq!(output.file_id, Some(11));
        assert_eq!(output.pickcode.as_deref(), Some("confirmed"));
    }

    #[tokio::test]
    async fn oss_redirect_is_not_followed() {
        let server = MockServer::start().await;
        mock_oss_ticket(&server).await;
        Mock::given(method("PUT"))
            .and(path("/test-bucket/object"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/redirected", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/redirected"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let input = Input::new(b"test");
        assert!(matches!(
            upload_file(&client(&server), &input.0, 123, opts(&server), |_| {}).await,
            Err(P115Error::ApiError { code: 302, .. })
        ));
    }

    async fn mock_multipart(server: &MockServer) -> UploadOptions {
        mock_oss_ticket(server).await;
        Mock::given(method("POST")).and(path("/test-bucket/object")).and(query_param("uploads", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string("<InitiateMultipartUploadResult><UploadId>mock-upload</UploadId></InitiateMultipartUploadResult>"))
            .expect(1).mount(server).await;
        UploadOptions {
            multipart_threshold_bytes: 1,
            part_size_bytes: 102_400,
            ..opts(server)
        }
    }

    #[tokio::test]
    async fn multipart_orders_parts_and_confirms_callback() {
        let server = MockServer::start().await;
        let options = mock_multipart(&server).await;
        for number in ["1", "2", "3"] {
            Mock::given(method("PUT"))
                .and(path("/test-bucket/object"))
                .and(query_param("partNumber", number))
                .and(query_param("uploadId", "mock-upload"))
                .and(header_exists("Content-MD5"))
                .respond_with(
                    ResponseTemplate::new(200).insert_header("ETag", format!("\"etag-{number}\"")),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/test-bucket/object"))
            .and(query_param("uploadId", "mock-upload"))
            .and(header("x-oss-callback", "e30="))
            .and(body_string_contains(
                "<PartNumber>3</PartNumber><ETag>\"etag-3\"</ETag>",
            ))
            .respond_with(envelope(&json!({"file_id":13})))
            .expect(1)
            .mount(&server)
            .await;
        let input = Input::new(&vec![1; 204_801]);
        let mut progress = Vec::new();
        let result = upload_file(&client(&server), &input.0, 123, options, |p| {
            progress.push(p);
        })
        .await
        .unwrap();
        assert_eq!(result.file_id, Some(13));
        assert_eq!(progress.last().unwrap().bytes_sent, 204_801);
    }

    #[tokio::test]
    async fn multipart_failure_aborts_unfinished_upload() {
        let server = MockServer::start().await;
        let options = mock_multipart(&server).await;
        let object = "/test-bucket/object";
        Mock::given(method("PUT"))
            .and(path(object))
            .and(query_param("partNumber", "1"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(object))
            .and(query_param("uploadId", "mock-upload"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let input = Input::new(b"test");
        assert!(
            upload_file(&client(&server), &input.0, 123, options, |_| {})
                .await
                .is_err()
        );
    }

    async fn mock_resume(server: &MockServer, parts: ResponseTemplate) {
        Mock::given(method("POST")).and(path("/open/upload/resume"))
            .and(body_string_contains("pick_code=ticket-pc"))
            .respond_with(envelope(&json!({"bucket":"test-bucket","object":"object","pick_code":"ticket-pc","callback":{"callback":"{}","callback_var":"{}"}})))
            .expect(1).mount(server).await;
        Mock::given(method("GET"))
            .and(path("/test-bucket/object"))
            .and(query_param("uploadId", "mock-upload"))
            .respond_with(parts)
            .expect(1)
            .mount(server)
            .await;
    }

    async fn mock_part(server: &MockServer, number: &str, hits: u64) {
        Mock::given(method("PUT"))
            .and(path("/test-bucket/object"))
            .and(query_param("partNumber", number))
            .respond_with(
                ResponseTemplate::new(200).insert_header("ETag", format!("\"etag-{number}\"")),
            )
            .expect(hits)
            .mount(server)
            .await;
    }

    async fn mock_sts(server: &MockServer) {
        Mock::given(method("GET")).and(path("/open/upload/get_token"))
            .respond_with(envelope(&json!([{"endpoint":"https://oss-cn-shenzhen.aliyuncs.com","AccessKeyId":"mock-key","AccessKeySecret":"mock-secret","SecurityToken":"mock-sts"}])))
            .mount(server).await;
    }

    struct CheckpointDir(PathBuf);

    impl CheckpointDir {
        fn new() -> Self {
            let file = Input::new(b"");
            Self(file.0.with_extension("checkpoints"))
        }

        fn files(&self) -> usize {
            std::fs::read_dir(&self.0).map_or(0, Iterator::count)
        }
    }

    impl Drop for CheckpointDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Runs an upload that loses the connection on part 2 and leaves a checkpoint behind.
    async fn interrupted_upload(input: &Input, dir: &CheckpointDir) {
        let server = MockServer::start().await;
        let options = UploadOptions {
            checkpoint_dir: Some(dir.0.clone()),
            ..mock_multipart(&server).await
        };
        mock_part(&server, "1", 1).await;
        Mock::given(method("PUT"))
            .and(query_param("partNumber", "2"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        assert!(
            upload_file(&client(&server), &input.0, 123, options, |_| {})
                .await
                .is_err()
        );
        assert_eq!(dir.files(), 1);
    }

    #[tokio::test]
    async fn resumed_upload_sends_only_missing_parts() {
        let (input, dir) = (Input::new(&vec![1; 204_801]), CheckpointDir::new());
        interrupted_upload(&input, &dir).await;

        let server = MockServer::start().await;
        mock_sts(&server).await;
        mock_resume(&server, ResponseTemplate::new(200).set_body_string(
            "<ListPartsResult><IsTruncated>false</IsTruncated><Part><PartNumber>1</PartNumber><ETag>&quot;etag-1&quot;</ETag><Size>102400</Size></Part></ListPartsResult>",
        )).await;
        Mock::given(path("/open/upload/init"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        mock_part(&server, "1", 0).await;
        mock_part(&server, "2", 1).await;
        mock_part(&server, "3", 1).await;
        Mock::given(method("POST"))
            .and(path("/test-bucket/object"))
            .and(body_string_contains(
                "<PartNumber>1</PartNumber><ETag>\"etag-1\"</ETag>",
            ))
            .and(body_string_contains("<PartNumber>3</PartNumber>"))
            .respond_with(envelope(&json!({"file_id":13})))
            .expect(1)
            .mount(&server)
            .await;
        let options = UploadOptions {
            checkpoint_dir: Some(dir.0.clone()),
            multipart_threshold_bytes: 1,
            ..opts(&server)
        };
        let mut sent = Vec::new();
        let result = upload_file(&client(&server), &input.0, 123, options, |p| {
            if p.stage == UploadStage::Uploading {
                sent.push(p.bytes_sent);
            }
        })
        .await
        .unwrap();
        assert_eq!(result.file_id, Some(13));
        assert_eq!(result.pickcode.as_deref(), Some("ticket-pc"));
        assert_eq!(sent, [102_400, 204_800, 204_801]);
        assert_eq!(dir.files(), 0);
    }

    #[tokio::test]
    async fn expired_multipart_upload_starts_over() {
        let (input, dir) = (Input::new(&vec![1; 204_801]), CheckpointDir::new());
        interrupted_upload(&input, &dir).await;

        let server = MockServer::start().await;
        mock_sts(&server).await;
        mock_resume(&server, ResponseTemplate::new(404)).await;
        Mock::given(path("/open/upload/init"))
            .respond_with(envelope(&json!({"status":2,"file_id":"9"})))
            .expect(1)
            .mount(&server)
            .await;
        let options = UploadOptions {
            checkpoint_dir: Some(dir.0.clone()),
            ..opts(&server)
        };
        let result = upload_file(&client(&server), &input.0, 123, options, |_| {})
            .await
            .unwrap();
        assert!(result.instant_uploaded);
        assert_eq!(dir.files(), 0);
    }
}
