//! Async 115 Cloud HTTP client (`P115Client`) backed by `reqwest` (`rustls`),
//! `p115-cipher`, and the 7-stage `p115-core` anti-risk-control guard pipeline.

pub mod client;
pub mod credentials;
pub mod models;
pub mod transport;

pub use client::{P115Client, P115ClientBuilder};
pub use credentials::Credentials;
pub use models::{
    DirectUrl, FsFilePage, FsNode, LifeEvent, LifePage, QrLoginResult, QrPollState, QrSession,
    ShareNode, SharePage, UserInfo,
};
pub use transport::ApiDomain;
