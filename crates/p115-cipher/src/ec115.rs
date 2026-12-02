//! Clean-room 115 `ec115` P-224 ECDH + AES-128-CBC + LZ4 + CRC32 token cipher.

use aes::cipher::block_padding::{NoPadding, Pkcs7};
use aes::cipher::{BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crc32fast::Hasher;
use p115_core::{P115Error, Result};
use p224::ecdh::EphemeralSecret;
use p224::{EncodedPoint, PublicKey};
use rand::RngExt as _;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

const P224_COORD_LEN: usize = 28;
const MAX_LZ4_DECOMPRESS_LEN: usize = 16 * 1024 * 1024;
const INITIAL_LZ4_OUT_LEN: usize = 8 * 1024;

#[rustfmt::skip]
const REMOTE_PUBKEY_XY: [u8; 56] = [
    0x57, 0xA2, 0x92, 0x57, 0xCD, 0x23, 0x20, 0xE5,
    0xD6, 0xD1, 0x43, 0x32, 0x2F, 0xA4, 0xBB, 0x8A,
    0x3C, 0xF9, 0xD3, 0xCC, 0x62, 0x3E, 0xF5, 0xED,
    0xAC, 0x62, 0xB7, 0x67, 0x8A, 0x89, 0xC9, 0x1A,
    0x83, 0xBA, 0x80, 0x0D, 0x61, 0x29, 0xF5, 0x22,
    0xD0, 0x34, 0xC8, 0x95, 0xDD, 0x24, 0x65, 0x24,
    0x3A, 0xDD, 0xC2, 0x50, 0x95, 0x3B, 0xEE, 0xBA,
];

const CRC_SALT: &[u8] = b"^j>WD3Kr?J2gLFjD4W2y@";

/// Ephemeral P-224 ECDH + AES-128-CBC cipher context for 115 app/download APIs.
#[derive(Debug, Clone)]
pub struct EcdhCipher {
    key: [u8; 16],
    iv: [u8; 16],
    pub_key_wire: [u8; 30],
}

impl EcdhCipher {
    /// Generates an ephemeral P-224 keypair and performs ECDH against 115's public point.
    pub fn new() -> Result<Self> {
        let mut remote_sec1 = [0u8; 57];
        remote_sec1[0] = 0x04;
        remote_sec1[1..].copy_from_slice(&REMOTE_PUBKEY_XY);
        let remote_pub = PublicKey::from_sec1_bytes(&remote_sec1)
            .map_err(|e| P115Error::Cipher(format!("invalid 115 P-224 remote public key: {e}")))?;

        let mut rng = p224::elliptic_curve::rand_core::OsRng;
        let secret = EphemeralSecret::random(&mut rng);
        let compressed = EncodedPoint::from(secret.public_key()).compress();
        let compressed_bytes = compressed.as_bytes();
        if compressed_bytes.len() != P224_COORD_LEN + 1 {
            return Err(P115Error::Cipher(format!(
                "unexpected compressed P-224 public key length {}",
                compressed_bytes.len()
            )));
        }

        let mut pub_key_wire = [0u8; 30];
        pub_key_wire[0] = 29;
        pub_key_wire[1..].copy_from_slice(compressed_bytes);

        let shared = secret.diffie_hellman(&remote_pub);
        let raw_secret = shared.raw_secret_bytes();
        if raw_secret.len() != P224_COORD_LEN {
            return Err(P115Error::Cipher(format!(
                "unexpected P-224 shared secret length {}",
                raw_secret.len()
            )));
        }

        let mut key = [0u8; 16];
        let mut iv = [0u8; 16];
        key.copy_from_slice(&raw_secret[..16]);
        iv.copy_from_slice(&raw_secret[raw_secret.len() - 16..]);

        Ok(Self {
            key,
            iv,
            pub_key_wire,
        })
    }

    /// Constructs an [`EcdhCipher`] from explicit session material (primarily for tests).
    #[must_use]
    pub const fn from_parts(key: [u8; 16], iv: [u8; 16], pub_key_wire: [u8; 30]) -> Self {
        Self {
            key,
            iv,
            pub_key_wire,
        }
    }

    /// Returns the 30-byte length-prefixed compressed P-224 public key header.
    #[must_use]
    pub const fn public_key_wire(&self) -> &[u8; 30] {
        &self.pub_key_wire
    }

    /// Returns the derived 16-byte AES-128 key.
    #[must_use]
    pub const fn aes_key(&self) -> &[u8; 16] {
        &self.key
    }

    /// Returns the derived 16-byte CBC initialization vector.
    #[must_use]
    pub const fn aes_iv(&self) -> &[u8; 16] {
        &self.iv
    }

    /// Encrypts `plaintext` with AES-128-CBC + PKCS#7 padding.
    #[must_use]
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        Aes128CbcEnc::new(&self.key.into(), &self.iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext)
    }

    /// Decrypts a raw 115 AES-128-CBC + 2-byte length-prefixed LZ4 block payload.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let aligned_len = ciphertext.len() - (ciphertext.len() % 16);
        if aligned_len < 16 {
            return Err(P115Error::Cipher(format!(
                "ec115 ciphertext too short ({} bytes)",
                ciphertext.len()
            )));
        }

        let mut decrypted = ciphertext[..aligned_len].to_vec();
        let plain_len = Aes128CbcDec::new(&self.key.into(), &self.iv.into())
            .decrypt_padded::<NoPadding>(&mut decrypted)
            .map_err(|e| P115Error::Cipher(format!("AES-128-CBC decrypt failed: {e}")))?
            .len();
        decrypted.truncate(plain_len);

        if decrypted.len() < 2 {
            return Err(P115Error::Cipher(
                "decrypted ec115 payload missing 2-byte LZ4 length header".to_owned(),
            ));
        }

        let lz4_len = usize::from(u16::from_le_bytes([decrypted[0], decrypted[1]]));
        let lz4_end = 2 + lz4_len;
        if lz4_len == 0 || lz4_end > decrypted.len() {
            return Err(P115Error::Cipher(format!(
                "invalid ec115 LZ4 block length {lz4_len} for decrypted buffer of {} bytes",
                decrypted.len()
            )));
        }

        let compressed = &decrypted[2..lz4_end];
        let mut out_cap = INITIAL_LZ4_OUT_LEN.max(lz4_len.saturating_mul(4));
        loop {
            let mut out = vec![0u8; out_cap];
            match lz4_flex::block::decompress_into(compressed, &mut out) {
                Ok(written) => {
                    out.truncate(written);
                    return Ok(out);
                }
                Err(lz4_flex::block::DecompressError::OutputTooSmall { .. }) => {
                    if out_cap >= MAX_LZ4_DECOMPRESS_LEN {
                        return Err(P115Error::Cipher(
                            "ec115 LZ4 payload exceeds maximum 16 MiB bound".to_owned(),
                        ));
                    }
                    out_cap = (out_cap * 2).min(MAX_LZ4_DECOMPRESS_LEN);
                }
                Err(err) => {
                    return Err(P115Error::Cipher(format!(
                        "ec115 LZ4 decompression failed: {err}"
                    )));
                }
            }
        }
    }

    /// Encodes the 48-byte `k_ec` request token for `timestamp` using fresh random nonces.
    #[must_use]
    pub fn encode_token(&self, timestamp: u32) -> String {
        let mut nonces = [0u8; 2];
        rand::rng().fill(&mut nonces);
        self.encode_token_with_nonces(timestamp, nonces[0], nonces[1])
    }

    /// Deterministic token encoder accepting explicit `(r1, r2)` obfuscation bytes.
    #[must_use]
    pub fn encode_token_with_nonces(&self, timestamp: u32, r1: u8, r2: u8) -> String {
        let mut buf = Vec::with_capacity(48);
        let ts_le = timestamp.to_le_bytes();

        for &b in &self.pub_key_wire[..15] {
            buf.push(b ^ r1);
        }
        buf.extend_from_slice(&[r1, 0x73 ^ r1, r1, r1, r1]);
        for &b in &ts_le {
            buf.push(r1 ^ b);
        }

        for &b in &self.pub_key_wire[15..] {
            buf.push(b ^ r2);
        }
        buf.extend_from_slice(&[r2, 0x01 ^ r2, r2, r2, r2]);

        let mut crc = Hasher::new();
        crc.update(CRC_SALT);
        crc.update(&buf);
        buf.extend_from_slice(&crc.finalize().to_le_bytes());

        debug_assert_eq!(buf.len(), 48);
        STANDARD.encode(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_ecdh_handshake_produces_valid_wire_keys_and_token() {
        let cipher = EcdhCipher::new().expect("P-224 handshake succeeds");
        assert_eq!(cipher.public_key_wire()[0], 29);
        assert!(matches!(cipher.public_key_wire()[1], 0x02 | 0x03));

        let token_b64 = cipher.encode_token_with_nonces(1_700_000_123, 0x5A, 0xC3);
        let decoded = STANDARD.decode(&token_b64).expect("valid token base64");
        assert_eq!(decoded.len(), 48);

        // Verify trailing 4-byte little-endian CRC32-IEEE matches CRC_SALT || body.
        let mut crc = Hasher::new();
        crc.update(CRC_SALT);
        crc.update(&decoded[..44]);
        assert_eq!(&decoded[44..48], &crc.finalize().to_le_bytes());

        // Verify timestamp obfuscated inside bytes [20..24] decodes back cleanly.
        let ts_bytes = [
            decoded[20] ^ 0x5A,
            decoded[21] ^ 0x5A,
            decoded[22] ^ 0x5A,
            decoded[23] ^ 0x5A,
        ];
        assert_eq!(u32::from_le_bytes(ts_bytes), 1_700_000_123);
    }

    #[test]
    fn aes_cbc_encrypt_and_lz4_framed_decrypt_round_trip() {
        let key = [0x13; 16];
        let iv = [0x27; 16];
        let pub_wire = [0x02; 30];
        let cipher = EcdhCipher::from_parts(key, iv, pub_wire);

        // 1. Standard request encryption (PKCS#7 padded AES-128-CBC).
        let req_plain = br#"{"pickcode":"abc123def","ts":1700000123}"#;
        let req_ct = cipher.encrypt(req_plain);
        assert_eq!(req_ct.len() % 16, 0);
        let mut verify_dec = req_ct.clone();
        let recovered_req = Aes128CbcDec::new(&key.into(), &iv.into())
            .decrypt_padded::<Pkcs7>(&mut verify_dec)
            .expect("valid PKCS#7");
        assert_eq!(recovered_req, req_plain);

        // 2. Response decryption: [u16_le lz4_len][lz4_block] padded to 16 bytes -> AES-128-CBC.
        let resp_plain = br#"{"state":true,"data":{"url":"https://cdn.115.example/video.mkv"}}"#;
        let compressed = lz4_flex::block::compress(resp_plain);
        let lz4_len = u16::try_from(compressed.len()).expect("fits u16");
        let mut server_frame = Vec::with_capacity(2 + compressed.len() + 16);
        server_frame.extend_from_slice(&lz4_len.to_le_bytes());
        server_frame.extend_from_slice(&compressed);
        while server_frame.len() % 16 != 0 {
            server_frame.push(0);
        }
        let server_ct = Aes128CbcEnc::new(&key.into(), &iv.into())
            .encrypt_padded_vec::<NoPadding>(&server_frame);

        let decrypted = cipher.decrypt(&server_ct).expect("ec115 decrypt ok");
        assert_eq!(decrypted, resp_plain);
    }

    #[test]
    fn decrypt_rejects_short_or_corrupt_frames() {
        let cipher = EcdhCipher::from_parts([0xAA; 16], [0xBB; 16], [0x03; 30]);
        assert!(cipher.decrypt(&[1, 2, 3]).is_err());

        // Valid 16-byte CBC block encoding impossible lz4_len=0xFFFF.
        let mut bad_frame = [0u8; 16];
        bad_frame[0] = 0xFF;
        bad_frame[1] = 0xFF;
        let ct = Aes128CbcEnc::new(&[0xAA; 16].into(), &[0xBB; 16].into())
            .encrypt_padded_vec::<NoPadding>(&bad_frame);
        assert!(cipher.decrypt(&ct).is_err());
    }
}
