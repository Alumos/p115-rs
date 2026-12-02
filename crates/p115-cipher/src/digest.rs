//! Streaming upload and instant-upload (`pre_id` / `quick_id` / range sign) digests.

use std::io::{self, Read, Seek, SeekFrom};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crc32fast::Hasher as Crc32Hasher;
use md5::{Digest as _, Md5};
use sha1::Sha1;

/// Byte prefix size (`128 KiB`) hashed for 115's `preid` instant-upload check.
pub const PRE_HASH_SIZE: usize = 128 * 1024;

const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Single-pass file hash summary required by 115 upload / OSS initialization APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest {
    pub size: u64,
    /// Uppercase SHA-1 hex digest of the first `min(size, 128 KiB)` bytes.
    pub pre_id: String,
    /// Uppercase SHA-1 hex digest of the entire stream.
    pub quick_id: String,
    /// Standard Base64-encoded MD5 digest (for `Content-MD5` headers).
    pub md5_base64: String,
    /// Lowercase hex-encoded MD5 digest.
    pub md5_hex: String,
    /// IEEE CRC-32 checksum.
    pub crc32: u32,
}

/// Computes all 115 upload digests in a single streaming pass.
pub fn compute_file_digest<R: Read>(mut reader: R) -> io::Result<FileDigest> {
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut crc = Crc32Hasher::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut total: u64 = 0;
    let mut pre_id: Option<String> = None;

    loop {
        let read_limit = if pre_id.is_none() {
            let remaining_pre =
                PRE_HASH_SIZE.saturating_sub(usize::try_from(total).unwrap_or(PRE_HASH_SIZE));
            remaining_pre.min(buf.len())
        } else {
            buf.len()
        };

        let n = reader.read(&mut buf[..read_limit])?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha1.update(chunk);
        md5.update(chunk);
        crc.update(chunk);
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));

        if pre_id.is_none() && total >= u64::try_from(PRE_HASH_SIZE).unwrap_or(u64::MAX) {
            pre_id = Some(encode_upper_hex(&sha1.clone().finalize()));
        }
    }

    let full_sha1 = encode_upper_hex(&sha1.finalize());
    let pre_id = pre_id.unwrap_or_else(|| full_sha1.clone());
    let md5_raw = md5.finalize();

    Ok(FileDigest {
        size: total,
        pre_id,
        quick_id: full_sha1,
        md5_base64: STANDARD.encode(md5_raw),
        md5_hex: encode_lower_hex(&md5_raw),
        crc32: crc.finalize(),
    })
}

/// Computes uppercase SHA-1 hex over an inclusive byte range `[start..=end_inclusive]`.
///
/// Used when 115 `upload_init` returns a secondary `sign_check` challenge.
pub fn sign_check_range<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end_inclusive: u64,
) -> io::Result<String> {
    if end_inclusive < start {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sign_check range end must be >= start",
        ));
    }

    reader.seek(SeekFrom::Start(start))?;
    let mut remaining = end_inclusive - start + 1;
    let mut sha1 = Sha1::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];

    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(u64::try_from(buf.len()).unwrap_or(u64::MAX)))
            .unwrap_or(buf.len());
        let n = reader.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended before requested sign_check range completed",
            ));
        }
        sha1.update(&buf[..n]);
        remaining -= u64::try_from(n).unwrap_or(remaining);
    }

    Ok(encode_upper_hex(&sha1.finalize()))
}

/// Computes uppercase SHA-1 hex of an in-memory slice.
#[must_use]
pub fn sha1_hex_upper(data: &[u8]) -> String {
    let digest = Sha1::digest(data);
    encode_upper_hex(&digest)
}

/// Computes lowercase MD5 hex of an in-memory slice.
#[must_use]
pub fn md5_hex_lower(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    encode_lower_hex(&digest)
}

fn encode_upper_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn small_stream_sets_pre_id_equal_to_quick_id() {
        let data = b"meridian-p115-small-payload";
        let d = compute_file_digest(Cursor::new(data)).expect("digest ok");
        assert_eq!(d.size, u64::try_from(data.len()).unwrap_or(0));
        assert_eq!(d.pre_id, d.quick_id);
        assert_eq!(d.pre_id, sha1_hex_upper(data));
        assert_eq!(d.md5_hex, md5_hex_lower(data));
    }

    #[test]
    fn large_stream_splits_128k_pre_id_and_range_sign_check() {
        let mut payload = vec![0x11u8; PRE_HASH_SIZE];
        payload.extend_from_slice(b"tail-bytes-beyond-128k");

        let mut cursor = Cursor::new(&payload);
        let d = compute_file_digest(&mut cursor).expect("digest ok");
        assert_eq!(d.size, u64::try_from(payload.len()).unwrap_or(0));
        assert_ne!(d.pre_id, d.quick_id);
        assert_eq!(d.pre_id, sha1_hex_upper(&payload[..PRE_HASH_SIZE]));
        assert_eq!(d.quick_id, sha1_hex_upper(&payload));

        let range_sig = sign_check_range(
            &mut cursor,
            u64::try_from(PRE_HASH_SIZE).unwrap_or(0),
            u64::try_from(payload.len() - 1).unwrap_or(0),
        )
        .expect("range sign ok");
        assert_eq!(range_sig, sha1_hex_upper(b"tail-bytes-beyond-128k"));
    }
}
