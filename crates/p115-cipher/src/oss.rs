//! Alibaba Cloud OSS V1 request signatures for temporary upload credentials.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha1::{Digest as _, Sha1};

/// Computes the RFC 2104 HMAC-SHA1 digest.
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let digest;
    let key = if key.len() > 64 {
        digest = Sha1::digest(key);
        digest.as_slice()
    } else {
        key
    };
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (index, byte) in key.iter().enumerate() {
        inner[index] ^= byte;
        outer[index] ^= byte;
    }
    let inner_digest = Sha1::new()
        .chain_update(inner)
        .chain_update(data)
        .finalize();
    Sha1::new()
        .chain_update(outer)
        .chain_update(inner_digest)
        .finalize()
        .into()
}

/// Signs an OSS V1 request. The resource includes the bucket and any signed subresources.
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn oss_v1_authorization(
    access_key_id: &str,
    access_key_secret: &str,
    verb: &str,
    content_md5: &str,
    content_type: &str,
    date: &str,
    oss_headers: &[(&str, &str)],
    canonicalized_resource: &str,
) -> String {
    let mut headers = BTreeMap::<String, Vec<&str>>::new();
    for (name, value) in oss_headers {
        let name = name.to_ascii_lowercase();
        if name.starts_with("x-oss-") {
            headers.entry(name).or_default().push(value.trim());
        }
    }
    let mut signed = format!("{verb}\n{content_md5}\n{content_type}\n{date}\n");
    for (name, values) in headers {
        let _ = writeln!(signed, "{name}:{}", values.join(","));
    }
    signed.push_str(canonicalized_resource);
    let signature = STANDARD.encode(hmac_sha1(access_key_secret.as_bytes(), signed.as_bytes()));
    format!("OSS {access_key_id}:{signature}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_2202() {
        for (key, data, expected) in [
            (
                &[0x0b; 20][..],
                &b"Hi There"[..],
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                &b"Jefe"[..],
                &b"what do ya want for nothing?"[..],
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                &[0xaa; 20][..],
                &[0xdd; 50][..],
                "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            ),
        ] {
            let actual = hmac_sha1(key, data)
                .iter()
                .fold(String::new(), |mut hex, byte| {
                    let _ = write!(hex, "{byte:02x}");
                    hex
                });
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn signs_sorted_and_normalized_oss_headers() {
        assert_eq!(
            oss_v1_authorization(
                "ak",
                "secret",
                "PUT",
                "md5",
                "application/octet-stream",
                "Thu, 01 Jan 1970 00:00:00 GMT",
                &[
                    ("X-Oss-Security-Token", " sts "),
                    ("x-oss-callback-var", "var"),
                    ("x-oss-callback", "callback"),
                    ("unrelated", "ignored")
                ],
                "/bucket/object",
            ),
            "OSS ak:KKHz1L4agRfp47qkszblZ8Q1pcM=",
        );
    }
}
