//! Clean-room (`MIT OR Apache-2.0`) cryptographic, digest, and Base-36 `pickcode`
//! primitives for 115 Cloud protocols.
//!
//! All algorithms in this crate are clean-room implementations with `#![forbid(unsafe_code)]`
//! and zero GPL dependencies.

pub mod digest;
pub mod ec115;
pub mod m115;
pub mod oss;
pub mod pickcode;

pub use digest::{
    FileDigest, PRE_HASH_SIZE, compute_file_digest, md5_hex_lower, sha1_hex_upper, sign_check_range,
};
pub use ec115::EcdhCipher;
pub use m115::M115Key;
pub use oss::{hmac_sha1, oss_v1_authorization};
pub use pickcode::{PickCode, base36_decode, base36_encode, is_valid_pickcode};
