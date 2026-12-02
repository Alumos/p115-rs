//! Clean-room Base-36 (`0-9`, `a-z`) encoding and validated [`PickCode`] identifiers.

use std::fmt;

use p115_core::{P115Error, Result};

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const MAX_PICKCODE_LEN: usize = 32;

/// Encodes a `u64` integer into its lowercase Base-36 string representation.
#[must_use]
pub fn base36_encode(mut value: u64) -> String {
    if value == 0 {
        return "0".to_owned();
    }
    let mut buf = [0u8; 16];
    let mut pos = buf.len();
    while value > 0 {
        let rem = usize::try_from(value % 36).unwrap_or(0);
        value /= 36;
        pos -= 1;
        buf[pos] = BASE36_ALPHABET[rem];
    }
    let slice = &buf[pos..];
    String::from_utf8(slice.to_vec()).unwrap_or_default()
}

/// Decodes a Base-36 string (case-insensitive) into a `u64` with overflow checks.
pub fn base36_decode(input: &str) -> Result<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(P115Error::InvalidInput(
            "base36 input cannot be empty".to_owned(),
        ));
    }

    let mut acc: u64 = 0;
    for byte in trimmed.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'z' => u64::from(byte - b'a') + 10,
            b'A'..=b'Z' => u64::from(byte - b'A') + 10,
            _ => {
                return Err(P115Error::InvalidInput(format!(
                    "invalid base36 character byte 0x{byte:02x} in `{trimmed}`"
                )));
            }
        };
        acc = acc
            .checked_mul(36)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(|| {
                P115Error::InvalidInput(format!("base36 value `{trimmed}` overflows u64"))
            })?;
    }
    Ok(acc)
}

/// Returns `true` if `input` is a syntactically valid lowercase/uppercase Base-36 pickcode.
#[must_use]
pub fn is_valid_pickcode(input: &str) -> bool {
    let trimmed = input.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_PICKCODE_LEN
        && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Validated, normalized lowercase 115 `pickcode` token.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PickCode(String);

impl PickCode {
    /// Parses and normalizes a raw `pickcode` string to lowercase ASCII alphanumeric form.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if !is_valid_pickcode(trimmed) {
            return Err(P115Error::InvalidInput(format!(
                "invalid 115 pickcode `{raw}`"
            )));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the normalized lowercase pickcode string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PickCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base36_roundtrip_and_overflow_checks() {
        for val in [
            0_u64,
            1,
            35,
            36,
            123_456_789,
            2_691_590_992_858_971_545,
            u64::MAX,
        ] {
            let enc = base36_encode(val);
            let dec = base36_decode(&enc).expect("roundtrip decode");
            assert_eq!(dec, val);
            assert_eq!(base36_decode(&enc.to_ascii_uppercase()).expect("case"), val);
        }
        assert!(base36_decode("").is_err());
        assert!(base36_decode("abc-123").is_err());
        assert!(base36_decode("zzzzzzzzzzzzzz").is_err());
    }

    #[test]
    fn pickcode_normalizes_case_and_rejects_bad_chars() {
        let pc = PickCode::parse(" EcJq9IchCb40LzLvX ").expect("valid");
        assert_eq!(pc.as_str(), "ecjq9ichcb40lzlvx");
        assert!(PickCode::parse("").is_err());
        assert!(PickCode::parse("bad/code").is_err());
    }
}
