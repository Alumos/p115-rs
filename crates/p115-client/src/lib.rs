//! Async 115 Cloud HTTP client (`P115Client`) backed by `reqwest` (`rustls`),
//! `p115-cipher`, and the 7-stage `p115-core` anti-risk-control guard pipeline.

pub mod client;
pub mod credentials;
pub mod models;
pub mod share_link;
pub mod transport;

pub use client::{P115Client, P115ClientBuilder};
pub use credentials::Credentials;
pub use models::{
    DirectUrl, FsBreadcrumb, FsFilePage, FsNode, LifeEvent, LifePage, OfflineAddResult,
    OfflineTask, OfflineTaskPage, OfflineTaskStatus, OpenApiQrPollState, OpenApiQrSession,
    OpenApiTokenResult, OssUploadTicket, QrLoginResult, QrPollState, QrSession, RecycleEntry,
    RecyclePage, RecycleRestoreFailure, ShareExpiry, ShareNode, SharePage, SpaceInfo,
    UploadCallback, UploadInitOutcome, UploadInitRequest, UploadStsToken, UserInfo,
};
pub use share_link::{ShareLink, parse_share_link};
pub use transport::{ApiDomain, TokenRefreshObserver};
