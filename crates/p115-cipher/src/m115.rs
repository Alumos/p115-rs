//! Clean-room 115 `m115` hybrid RSA-1024 + dual-XOR transport cipher.
//!
//! Used by 115 web/app endpoints (e.g. `proapi.115.com/app/chrome/downurl`).
//! Modular exponentiation uses constant-size stack arithmetic via `crypto-bigint`.

use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Odd, U64, U1024};
use p115_core::{P115Error, Result};
use rand::RngExt as _;

/// 16-byte ephemeral symmetric seed prepended to `m115` requests and responses.
pub type M115Key = [u8; 16];

const RSA_KEY_BYTES: usize = 128;
const RSA_MAX_PLAINTEXT_BLOCK: usize = RSA_KEY_BYTES - 11;

const RSA_MODULUS_HEX: &str = "\
8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b86021\
36477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad633\
8c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f1\
0a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683";

const RSA_PUBLIC_EXPONENT: U64 = U64::from_u32(0x10001);

static M115_RSA_PARAMS: LazyLock<FixedMontyParams<16>> = LazyLock::new(|| {
    let modulus = U1024::from_be_hex(RSA_MODULUS_HEX);
    let odd = Odd::new(modulus).expect("115 RSA modulus is guaranteed odd");
    FixedMontyParams::new(odd)
});

#[rustfmt::skip]
const XOR_KEY_SEED: [u8; 144] = [
    0xf0, 0xe5, 0x69, 0xae, 0xbf, 0xdc, 0xbf, 0x8a,
    0x1a, 0x45, 0xe8, 0xbe, 0x7d, 0xa6, 0x73, 0xb8,
    0xde, 0x8f, 0xe7, 0xc4, 0x45, 0xda, 0x86, 0xc4,
    0x9b, 0x64, 0x8b, 0x14, 0x6a, 0xb4, 0xf1, 0xaa,
    0x38, 0x01, 0x35, 0x9e, 0x26, 0x69, 0x2c, 0x86,
    0x00, 0x6b, 0x4f, 0xa5, 0x36, 0x34, 0x62, 0xa6,
    0x2a, 0x96, 0x68, 0x18, 0xf2, 0x4a, 0xfd, 0xbd,
    0x6b, 0x97, 0x8f, 0x4d, 0x8f, 0x89, 0x13, 0xb7,
    0x6c, 0x8e, 0x93, 0xed, 0x0e, 0x0d, 0x48, 0x3e,
    0xd7, 0x2f, 0x88, 0xd8, 0xfe, 0xfe, 0x7e, 0x86,
    0x50, 0x95, 0x4f, 0xd1, 0xeb, 0x83, 0x26, 0x34,
    0xdb, 0x66, 0x7b, 0x9c, 0x7e, 0x9d, 0x7a, 0x81,
    0x32, 0xea, 0xb6, 0x33, 0xde, 0x3a, 0xa9, 0x59,
    0x34, 0x66, 0x3b, 0xaa, 0xba, 0x81, 0x60, 0x48,
    0xb9, 0xd5, 0x81, 0x9c, 0xf8, 0x6c, 0x84, 0x77,
    0xff, 0x54, 0x78, 0x26, 0x5f, 0xbe, 0xe8, 0x1e,
    0x36, 0x9f, 0x34, 0x80, 0x5c, 0x45, 0x2c, 0x9b,
    0x76, 0xd5, 0x1b, 0x8f, 0xcc, 0xc3, 0xb8, 0xf5,
];

const XOR_CLIENT_KEY: [u8; 12] = [
    0x78, 0x06, 0xad, 0x4c, 0x33, 0x86, 0x5d, 0x18, 0x4c, 0x01, 0x3f, 0x46,
];

/// Generates a cryptographically random 16-byte [`M115Key`].
#[must_use]
pub fn generate_key() -> M115Key {
    let mut key = [0u8; 16];
    rand::rng().fill(&mut key);
    key
}

/// Derives a `size`-byte XOR key from `seed` using 115's seed schedule.
pub fn xor_derive_key(seed: &[u8], size: usize) -> Result<Vec<u8>> {
    if seed.len() < size {
        return Err(P115Error::Cipher(format!(
            "seed length {} smaller than requested key size {size}",
            seed.len()
        )));
    }
    if size.saturating_mul(size) > XOR_KEY_SEED.len() {
        return Err(P115Error::Cipher(format!(
            "derived key size {size} exceeds XOR seed table capacity"
        )));
    }

    let mut out = Vec::with_capacity(size);
    for (i, &seed_byte) in seed.iter().enumerate().take(size) {
        let idx_fwd = size * i;
        let idx_rev = size * (size - i - 1);
        let derived = seed_byte.wrapping_add(XOR_KEY_SEED[idx_fwd]) ^ XOR_KEY_SEED[idx_rev];
        out.push(derived);
    }
    Ok(out)
}

/// Applies 115's mod-4-prefixed cyclic XOR transformation in place.
pub fn xor_transform(data: &mut [u8], key: &[u8]) {
    if key.is_empty() || data.is_empty() {
        return;
    }
    let prefix = data.len() % 4;
    for (idx, byte) in data[..prefix].iter_mut().enumerate() {
        *byte ^= key[idx % key.len()];
    }
    for (idx, byte) in data[prefix..].iter_mut().enumerate() {
        *byte ^= key[idx % key.len()];
    }
}

/// Encrypts `input` with `key` into a Base64 `m115` payload string.
pub fn encode(input: &[u8], key: M115Key) -> Result<String> {
    encode_with_params(input, key, &M115_RSA_PARAMS, &RSA_PUBLIC_EXPONENT)
}

/// Decrypts a Base64 `m115` response payload using the request's `key`.
pub fn decode(input_b64: &str, key: M115Key) -> Result<Vec<u8>> {
    decode_with_params(input_b64, key, &M115_RSA_PARAMS, &RSA_PUBLIC_EXPONENT)
}

pub(crate) fn encode_with_params<const EXP_LIMBS: usize>(
    input: &[u8],
    key: M115Key,
    params: &FixedMontyParams<16>,
    exp: &crypto_bigint::Uint<EXP_LIMBS>,
) -> Result<String> {
    let derived = xor_derive_key(&key, 4)?;
    let mut packet = Vec::with_capacity(16 + input.len());
    packet.extend_from_slice(&key);
    packet.extend_from_slice(input);

    let payload = &mut packet[16..];
    xor_transform(payload, &derived);
    payload.reverse();
    xor_transform(payload, &XOR_CLIENT_KEY);

    let mut encrypted =
        Vec::with_capacity(packet.len().div_ceil(RSA_MAX_PLAINTEXT_BLOCK) * RSA_KEY_BYTES);
    let mut rng = rand::rng();

    for chunk in packet.chunks(RSA_MAX_PLAINTEXT_BLOCK) {
        let mut block = [0u8; RSA_KEY_BYTES];
        let pad_len = RSA_KEY_BYTES - chunk.len() - 3;
        block[0] = 0x00;
        block[1] = 0x02;
        for byte in &mut block[2..2 + pad_len] {
            let mut r = 0u8;
            while r == 0 {
                rng.fill(std::slice::from_mut(&mut r));
            }
            *byte = r;
        }
        block[2 + pad_len] = 0x00;
        block[3 + pad_len..].copy_from_slice(chunk);

        let plain = U1024::from_be_slice(&block);
        let cipher = FixedMontyForm::new(&plain, params)
            .pow_vartime(exp)
            .retrieve();
        encrypted.extend_from_slice(&cipher.to_be_bytes());
    }

    Ok(STANDARD.encode(encrypted))
}

pub(crate) fn decode_with_params<const EXP_LIMBS: usize>(
    input_b64: &str,
    key: M115Key,
    params: &FixedMontyParams<16>,
    exp: &crypto_bigint::Uint<EXP_LIMBS>,
) -> Result<Vec<u8>> {
    let raw = STANDARD
        .decode(input_b64.trim())
        .map_err(|e| P115Error::Cipher(format!("invalid m115 base64 payload: {e}")))?;

    if raw.is_empty() || raw.len() % RSA_KEY_BYTES != 0 {
        return Err(P115Error::Cipher(format!(
            "invalid m115 ciphertext length {} (must be non-empty multiple of {RSA_KEY_BYTES})",
            raw.len()
        )));
    }

    let mut decrypted = Vec::with_capacity(raw.len());
    for chunk in raw.chunks_exact(RSA_KEY_BYTES) {
        let ct = U1024::from_be_slice(chunk);
        let pt = FixedMontyForm::new(&ct, params).pow_vartime(exp).retrieve();
        let block = pt.to_be_bytes();
        // PKCS#1 v1.5 block: 0x00 || 0x01/0x02 || non-zero padding || 0x00 || payload
        if block[0] != 0x00 || (block[1] != 0x01 && block[1] != 0x02) {
            return Err(P115Error::Cipher(
                "invalid PKCS#1 v1.5 header in m115 RSA block".to_owned(),
            ));
        }
        let Some(sep_rel) = block[2..].iter().position(|&b| b == 0x00) else {
            return Err(P115Error::Cipher(
                "missing PKCS#1 v1.5 separator byte in m115 RSA block".to_owned(),
            ));
        };
        let msg_start = 2 + sep_rel + 1;
        decrypted.extend_from_slice(&block[msg_start..]);
    }

    if decrypted.len() < 16 {
        return Err(P115Error::Cipher(
            "decrypted m115 payload shorter than 16-byte seed header".to_owned(),
        ));
    }

    let server_key = xor_derive_key(&decrypted[..16], 12)?;
    let client_key = xor_derive_key(&key, 4)?;
    let mut output = decrypted.split_off(16);

    xor_transform(&mut output, &server_key);
    output.reverse();
    xor_transform(&mut output, &client_key);

    Ok(output)
}

#[cfg(test)]
mod tests {
    use crypto_bigint::U1024;

    use super::*;

    const TEST_MODULUS_HEX: &str = "\
a800000000000000000000000000000000000000000000000000000000000000\
00000000000000000000000000000000000000000000000000000000000002a5\
2000000000000000000000000000000000000000000000000000000000000000\
0000000000000000000000000000000000000000000000000000000000002c97";

    const TEST_PRIVATE_EXP_HEX: &str = "\
407bb784487bb784487bb784487bb784487bb784487bb784487bb784487bb784\
487bb784487bb784487bb784487bb784487bb784487bb784487bb784487bb887\
8f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd\
0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f42f0bd0f4300b1";

    #[test]
    fn xor_derive_and_transform_are_self_inverse() {
        let key: M115Key = *b"0123456789abcdef";
        let derived_4 = xor_derive_key(&key, 4).expect("4-byte key");
        assert_eq!(derived_4.len(), 4);
        let derived_12 = xor_derive_key(&key, 12).expect("12-byte key");
        assert_eq!(derived_12.len(), 12);

        for len in [0usize, 1, 3, 4, 5, 17, 130] {
            let original: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i % 251).unwrap_or(0))
                .collect();
            let mut buf = original.clone();
            xor_transform(&mut buf, &derived_12);
            if len > 0 {
                assert_ne!(buf, original);
            }
            xor_transform(&mut buf, &derived_12);
            assert_eq!(buf, original);
        }
    }

    #[test]
    fn rsa_public_encode_produces_valid_128_byte_blocks() {
        let key: M115Key = [0x42; 16];
        let payload = br#"{"pickcode":"ecjq9ichcb40lzlvx"}"#;
        let encoded = encode(payload, key).expect("encode succeeds");
        let raw = STANDARD.decode(&encoded).expect("valid base64");
        assert_eq!(raw.len(), 128);

        // Multi-block payload (> 117 bytes with 16-byte header) produces 2 blocks = 256 bytes.
        let long_payload = vec![b'A'; 150];
        let encoded_long = encode(&long_payload, key).expect("multi-block encode");
        let raw_long = STANDARD.decode(&encoded_long).expect("valid base64");
        assert_eq!(raw_long.len(), 256);
    }

    #[test]
    fn decode_rejects_malformed_inputs_gracefully() {
        let key: M115Key = [0x11; 16];
        assert!(decode("not-base64!!!", key).is_err());
        assert!(decode(&STANDARD.encode([0u8; 32]), key).is_err());
        assert!(xor_derive_key(&[1, 2], 4).is_err());
        assert!(xor_derive_key(&[0u8; 16], 13).is_err());
    }

    #[test]
    fn full_roundtrip_with_verified_rsa_pair() {
        let modulus = U1024::from_be_hex(TEST_MODULUS_HEX);
        let params = FixedMontyParams::new(Odd::new(modulus).expect("odd modulus"));
        let priv_exp = U1024::from_be_hex(TEST_PRIVATE_EXP_HEX);

        let client_key: M115Key = *b"meridian-testkey";
        let request_plain = br#"{"pickcode":"ecjq9ichcb40lzlvx","extra":"roundtrip-check"}"#;

        // 1. Client encrypts with test public key, simulated server decrypts with private key d.
        let req_b64 = encode_with_params(request_plain, client_key, &params, &RSA_PUBLIC_EXPONENT)
            .expect("client encode ok");
        let server_recovered = decode_server_side_request(&req_b64, &params, &priv_exp);
        assert_eq!(server_recovered, request_plain);

        // 2. Simulated server signs/encrypts response using private exponent d; client decodes with e.
        let server_seed: M115Key = *b"server-seed-2026";
        let response_plain = br#"{"state":true,"data":{"file_name":"Demo.mkv"}}"#;
        let resp_b64 = encode_server_side_response(
            response_plain,
            client_key,
            server_seed,
            &params,
            &priv_exp,
        );
        let client_recovered =
            decode_with_params(&resp_b64, client_key, &params, &RSA_PUBLIC_EXPONENT)
                .expect("client decode ok");
        assert_eq!(client_recovered, response_plain);
    }

    fn decode_server_side_request(
        input_b64: &str,
        params: &FixedMontyParams<16>,
        priv_exp: &U1024,
    ) -> Vec<u8> {
        let raw = STANDARD.decode(input_b64).expect("valid b64");
        let mut plain_blocks = Vec::new();
        for chunk in raw.chunks_exact(RSA_KEY_BYTES) {
            let ct = U1024::from_be_slice(chunk);
            let pt = FixedMontyForm::new(&ct, params)
                .pow_vartime(priv_exp)
                .retrieve();
            let block = pt.to_be_bytes();
            let sep = block[2..].iter().position(|&b| b == 0).expect("sep");
            plain_blocks.extend_from_slice(&block[3 + sep..]);
        }
        let client_seed = &plain_blocks[..16];
        let derived = xor_derive_key(client_seed, 4).expect("4-byte key");
        let mut msg = plain_blocks[16..].to_vec();
        xor_transform(&mut msg, &XOR_CLIENT_KEY);
        msg.reverse();
        xor_transform(&mut msg, &derived);
        msg
    }

    fn encode_server_side_response(
        plaintext: &[u8],
        client_key: M115Key,
        server_seed: M115Key,
        params: &FixedMontyParams<16>,
        priv_exp: &U1024,
    ) -> String {
        let client_derived = xor_derive_key(&client_key, 4).expect("4-byte");
        let server_derived = xor_derive_key(&server_seed, 12).expect("12-byte");

        let mut packet = Vec::with_capacity(16 + plaintext.len());
        packet.extend_from_slice(&server_seed);
        packet.extend_from_slice(plaintext);

        let body = &mut packet[16..];
        xor_transform(body, &client_derived);
        body.reverse();
        xor_transform(body, &server_derived);

        let mut out = Vec::new();
        for chunk in packet.chunks(RSA_MAX_PLAINTEXT_BLOCK) {
            let mut block = [0u8; RSA_KEY_BYTES];
            let pad_len = RSA_KEY_BYTES - chunk.len() - 3;
            block[0] = 0x00;
            block[1] = 0x01;
            block[2..2 + pad_len].fill(0xFF);
            block[2 + pad_len] = 0x00;
            block[3 + pad_len..].copy_from_slice(chunk);

            let msg = U1024::from_be_slice(&block);
            let ct = FixedMontyForm::new(&msg, params)
                .pow_vartime(priv_exp)
                .retrieve();
            out.extend_from_slice(&ct.to_be_bytes());
        }
        STANDARD.encode(out)
    }
}
