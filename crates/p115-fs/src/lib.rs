//! Asynchronous directory pagination streams, `life_list` incremental cursor
//! streams, and zero-byte share tree walkers for `p115-rs`.

mod checkpoint;
pub mod upload;
pub use upload::{UploadOptions, UploadProgress, UploadResult, UploadStage, upload_file};

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use p115_client::{FsFilePage, FsNode, LifeEvent, LifePage, P115Client, ShareNode, SharePage};
use p115_core::Result;

type PageFuture<T> = Pin<Box<dyn Future<Output = Result<T>> + Send>>;

/// Creates an asynchronous stream iterating all direct entries inside `cid`.
#[must_use]
pub fn iter_dir(client: P115Client, cid: u64, page_size: u32) -> DirStream {
    DirStream::new(client, cid, page_size)
}

/// Creates a BFS stream traversing a 115 share directory tree starting from `root_cid`.
///
/// Yields `(relative_path, ShareNode)` pairs suitable for zero-byte share STRM indexing.
#[must_use]
pub fn iter_share_tree(
    client: P115Client,
    share_code: impl Into<String>,
    receive_code: Option<String>,
    root_cid: u64,
    page_size: u32,
) -> ShareTreeStream {
    ShareTreeStream::new(client, share_code, receive_code, root_cid, page_size)
}

/// Creates a cursor-tracked incremental stream over 115 `life_list` events.
#[must_use]
pub fn iter_life_events(client: P115Client, start_cursor: i64) -> LifeCursorStream {
    LifeCursorStream::new(client, start_cursor)
}

/// Paginated `Stream` yielding [`FsNode`] entries for a 115 directory.
pub struct DirStream {
    client: P115Client,
    cid: u64,
    page_size: u32,
    next_offset: u64,
    total_count: Option<u64>,
    buffer: VecDeque<FsNode>,
    in_flight: Option<PageFuture<FsFilePage>>,
    exhausted: bool,
}

impl DirStream {
    /// Creates a new directory stream for `cid`.
    #[must_use]
    pub fn new(client: P115Client, cid: u64, page_size: u32) -> Self {
        Self {
            client,
            cid,
            page_size: page_size.clamp(1, 1150),
            next_offset: 0,
            total_count: None,
            buffer: VecDeque::new(),
            in_flight: None,
            exhausted: false,
        }
    }

    /// Convenience helper returning the next directory entry without needing `StreamExt`.
    pub async fn next_item(&mut self) -> Option<Result<FsNode>> {
        poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

impl Stream for DirStream {
    type Item = Result<FsNode>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        loop {
            if let Some(node) = this.buffer.pop_front() {
                return Poll::Ready(Some(Ok(node)));
            }
            if this.exhausted {
                return Poll::Ready(None);
            }

            if let Some(fut) = this.in_flight.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        this.in_flight = None;
                        this.exhausted = true;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Ok(page)) => {
                        this.in_flight = None;
                        if page.items.is_empty() {
                            this.exhausted = true;
                            return Poll::Ready(None);
                        }
                        let fetched_len = u64::try_from(page.items.len()).unwrap_or(u64::MAX);
                        this.next_offset = this.next_offset.saturating_add(fetched_len);
                        this.total_count = Some(page.count);
                        this.buffer.extend(page.items);
                        if this.next_offset >= page.count {
                            this.exhausted = true;
                        }
                        continue;
                    }
                }
            }

            if this
                .total_count
                .is_some_and(|total| this.next_offset >= total)
            {
                this.exhausted = true;
                return Poll::Ready(None);
            }

            let client = this.client.clone();
            let cid = this.cid;
            let offset = this.next_offset;
            let limit = this.page_size;
            this.in_flight = Some(Box::pin(async move {
                client.fs_files(cid, offset, limit).await
            }));
        }
    }
}

/// BFS `Stream` yielding `(relative_path, ShareNode)` entries across a 115 share tree.
pub struct ShareTreeStream {
    client: P115Client,
    share_code: String,
    receive_code: Option<String>,
    page_size: u32,
    pending_dirs: VecDeque<(u64, String)>,
    current_dir: Option<(u64, String, u64)>,
    buffer: VecDeque<(String, ShareNode)>,
    in_flight: Option<PageFuture<SharePage>>,
    exhausted: bool,
}

impl ShareTreeStream {
    /// Creates a BFS stream over a 115 share rooted at `root_cid`.
    #[must_use]
    pub fn new(
        client: P115Client,
        share_code: impl Into<String>,
        receive_code: Option<String>,
        root_cid: u64,
        page_size: u32,
    ) -> Self {
        let mut pending_dirs = VecDeque::new();
        pending_dirs.push_back((root_cid, String::new()));
        Self {
            client,
            share_code: share_code.into(),
            receive_code,
            page_size: page_size.clamp(1, 1000),
            pending_dirs,
            current_dir: None,
            buffer: VecDeque::new(),
            in_flight: None,
            exhausted: false,
        }
    }

    /// Convenience helper returning the next `(relative_path, ShareNode)` entry.
    pub async fn next_item(&mut self) -> Option<Result<(String, ShareNode)>> {
        poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

impl Stream for ShareTreeStream {
    type Item = Result<(String, ShareNode)>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        loop {
            if let Some(item) = this.buffer.pop_front() {
                return Poll::Ready(Some(Ok(item)));
            }
            if this.exhausted {
                return Poll::Ready(None);
            }

            if let Some(fut) = this.in_flight.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        this.in_flight = None;
                        this.exhausted = true;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Ok(page)) => {
                        this.in_flight = None;
                        let Some((dir_cid, prefix, offset)) = this.current_dir.take() else {
                            this.exhausted = true;
                            return Poll::Ready(None);
                        };
                        let fetched = u64::try_from(page.items.len()).unwrap_or(u64::MAX);
                        let next_offset = offset.saturating_add(fetched);

                        for node in page.items {
                            let rel_path = if prefix.is_empty() {
                                node.name.clone()
                            } else {
                                format!("{prefix}/{}", node.name)
                            };
                            if node.is_dir {
                                this.pending_dirs.push_back((node.id, rel_path.clone()));
                            }
                            this.buffer.push_back((rel_path, node));
                        }

                        if fetched > 0 && next_offset < page.count {
                            this.current_dir = Some((dir_cid, prefix, next_offset));
                        }
                        continue;
                    }
                }
            }

            let target = this.current_dir.clone().or_else(|| {
                this.pending_dirs
                    .pop_front()
                    .map(|(cid, prefix)| (cid, prefix, 0))
            });

            let Some((cid, prefix, offset)) = target else {
                this.exhausted = true;
                return Poll::Ready(None);
            };
            this.current_dir = Some((cid, prefix, offset));

            let client = this.client.clone();
            let share_code = this.share_code.clone();
            let receive_code = this.receive_code.clone();
            let limit = this.page_size;
            this.in_flight = Some(Box::pin(async move {
                client
                    .share_snap(&share_code, receive_code.as_deref(), cid, offset, limit)
                    .await
            }));
        }
    }
}

/// Cursor-tracked `Stream` over 115 `life_list` incremental activity events.
pub struct LifeCursorStream {
    client: P115Client,
    cursor: i64,
    buffer: VecDeque<LifeEvent>,
    in_flight: Option<PageFuture<LifePage>>,
    has_more: bool,
    started: bool,
}

impl LifeCursorStream {
    /// Creates a new life-event cursor stream starting from `start_cursor`.
    #[must_use]
    pub fn new(client: P115Client, start_cursor: i64) -> Self {
        Self {
            client,
            cursor: start_cursor,
            buffer: VecDeque::new(),
            in_flight: None,
            has_more: true,
            started: false,
        }
    }

    /// Returns the latest persisted checkpoint cursor after yielding pages.
    #[must_use]
    pub const fn cursor(&self) -> i64 {
        self.cursor
    }

    /// Convenience helper returning the next life event.
    pub async fn next_item(&mut self) -> Option<Result<LifeEvent>> {
        poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

impl Stream for LifeCursorStream {
    type Item = Result<LifeEvent>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        loop {
            if let Some(evt) = this.buffer.pop_front() {
                return Poll::Ready(Some(Ok(evt)));
            }
            if this.started && !this.has_more {
                return Poll::Ready(None);
            }

            if let Some(fut) = this.in_flight.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        this.in_flight = None;
                        this.has_more = false;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Ok(page)) => {
                        this.in_flight = None;
                        this.started = true;
                        if let Some(next_cur) = page.next_cursor {
                            this.cursor = next_cur;
                        }
                        this.has_more = page.has_more && !page.events.is_empty();
                        if page.events.is_empty() {
                            return Poll::Ready(None);
                        }
                        this.buffer.extend(page.events);
                        continue;
                    }
                }
            }

            let client = this.client.clone();
            let cursor = this.cursor;
            this.in_flight = Some(Box::pin(async move { client.life_list(cursor).await }));
        }
    }
}

#[cfg(test)]
mod tests {
    use p115_client::Credentials;
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn dir_stream_paginates_multiple_pages() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/files"))
            .and(query_param("offset", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "count": 3,
                "data": [
                    { "cid": "101", "pid": "10", "n": "Season 01" },
                    { "fid": "201", "cid": "10", "n": "Ep01.mkv", "s": "1048576", "pc": "abc1" }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/files"))
            .and(query_param("offset", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "count": 3,
                "data": [
                    { "fid": 202, "cid": 10, "n": "Ep02.mkv", "s": 2_097_152, "pc": "abc2" }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
            .mock_all_domains(server.uri())
            .build()
            .expect("client");

        let mut stream = iter_dir(client, 10, 2);
        let mut names = Vec::new();
        while let Some(item) = stream.next_item().await {
            names.push(item.expect("node ok").name);
        }
        assert_eq!(names, vec!["Season 01", "Ep01.mkv", "Ep02.mkv"]);
    }

    #[tokio::test]
    async fn share_tree_stream_walks_nested_zero_byte_folders() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/share/snap"))
            .and(query_param("cid", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "count": 1,
                    "list": [
                        { "cid": "500", "pid": "0", "n": "Movies" }
                    ]
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/share/snap"))
            .and(query_param("cid", "500"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "count": 1,
                    "list": [
                        { "fid": "999", "pid": "500", "n": "Demo.mkv", "s": 42_000, "sha": "AABB" }
                    ]
                }
            })))
            .mount(&server)
            .await;

        let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
            .mock_all_domains(server.uri())
            .build()
            .expect("client");

        let mut stream = iter_share_tree(client, "sw123", Some("abcd".to_owned()), 0, 50);
        let mut collected = Vec::new();
        while let Some(item) = stream.next_item().await {
            let (rel_path, node) = item.expect("share node");
            collected.push((rel_path, node.is_dir));
        }
        assert_eq!(
            collected,
            vec![
                ("Movies".to_owned(), true),
                ("Movies/Demo.mkv".to_owned(), false)
            ]
        );
    }

    #[tokio::test]
    async fn life_cursor_stream_advances_checkpoint() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/api/1.0/web/1.0/life/life_list"))
            .and(query_param("start", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "next_time": 250,
                    "has_more": true,
                    "list": [
                        { "id": "e1", "type": 1, "file_id": 77, "file_name": "Added.mkv", "create_time": 120 }
                    ]
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/1.0/web/1.0/life/life_list"))
            .and(query_param("start", "250"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "state": true,
                "data": {
                    "next_time": 250,
                    "has_more": false,
                    "list": []
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = P115Client::builder(Credentials::Cookie("UID=1_A1_1; CID=c; SEID=s".into()))
            .mock_all_domains(server.uri())
            .build()
            .expect("client");

        let mut stream = iter_life_events(client, 100);
        let first = stream.next_item().await.expect("has item").expect("ok");
        assert_eq!(first.file_name.as_deref(), Some("Added.mkv"));
        assert!(stream.next_item().await.is_none());
        assert_eq!(stream.cursor(), 250);
    }
}
