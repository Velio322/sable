use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
pub const DIR_CLIENT_TO_SERVER: u8 = 0x01;
pub const DIR_SERVER_TO_CLIENT: u8 = 0x02;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64 key")]
    InvalidKeyEncoding,
    #[error("key must be 32 bytes")]
    InvalidKeyLength,
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD authentication failed")]
    DecryptFailed,
    #[error("nonce counter exhausted")]
    NonceExhausted,
}

/// Generates a URL-safe base64 X25519 `(private_key, public_key)` pair.
pub fn generate_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.to_bytes()),
    )
}

/// Derives the URL-safe base64 X25519 public key from a private key.
pub fn public_from_private(priv_b64: &str) -> Result<String, CryptoError> {
    let bytes = decode_key32(priv_b64)?;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(URL_SAFE_NO_PAD.encode(public.to_bytes()))
}

pub fn decode_key32(raw_b64: &str) -> Result<[u8; 32], CryptoError> {
    let trimmed = raw_b64.trim();
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .map_err(|_| CryptoError::InvalidKeyEncoding)?;
    if decoded.len() != 32 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn x25519_shared(secret_bytes: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let sk = StaticSecret::from(*secret_bytes);
    let pk = PublicKey::from(*peer_public);
    sk.diffie_hellman(&pk).to_bytes()
}

pub fn ephemeral_x25519() -> ([u8; 32], [u8; 32]) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let sk = StaticSecret::from(raw);
    let pk = PublicKey::from(&sk);
    (sk.to_bytes(), pk.to_bytes())
}

/// Deterministic 16-byte authentication token derived from a client's secret/password.
pub fn user_token(secret: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"sable-user-v1:");
    hasher.update(secret.trim().as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn hmac32(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key accepts any size");
    for p in parts {
        mac.update(p);
    }
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn derive_hello_key(shared: &[u8; 32], client_eph_pk: &[u8; 32]) -> [u8; 32] {
    hmac32(shared, &[b"sable-hello-v1", client_eph_pk])
}

pub fn derive_session_key(
    shared: &[u8; 32],
    session_id: &[u8; 16],
    token: &[u8; 16],
) -> [u8; 32] {
    hmac32(shared, &[b"sable-session-v1", session_id, token])
}

pub fn derive_resume_key(session_key: &[u8; 32], carrier_id: u32) -> [u8; 32] {
    hmac32(session_key, &[b"sable-resume-v1", &carrier_id.to_be_bytes()])
}

pub fn derive_frame_key(session_key: &[u8; 32], carrier_id: u32, dir: u8) -> [u8; 32] {
    hmac32(
        session_key,
        &[b"sable-frame-v1", &carrier_id.to_be_bytes(), &[dir]],
    )
}

pub fn make_frame_nonce(dir: u8, counter: u64) -> Result<[u8; 12], CryptoError> {
    if counter == u64::MAX {
        return Err(CryptoError::NonceExhausted);
    }
    let mut nonce = [0u8; 12];
    nonce[0] = dir;
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    Ok(nonce)
}

pub fn seal_aead(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)
}

pub fn open_aead(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

pub fn unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn timestamp_within_window(ts: u64) -> bool {
    let now = unix_timestamp_secs();
    now.abs_diff(ts) <= MAX_CLOCK_SKEW_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_and_aead_roundtrip_and_tamper_rejected() {
        let (srv_sk_b64, srv_pk_b64) = generate_keypair();
        assert_eq!(public_from_private(&srv_sk_b64).unwrap(), srv_pk_b64);

        let srv_sk = decode_key32(&srv_sk_b64).unwrap();
        let srv_pk = decode_key32(&srv_pk_b64).unwrap();
        let (cli_sk, cli_pk) = ephemeral_x25519();

        let shared_cli = x25519_shared(&cli_sk, &srv_pk);
        let shared_srv = x25519_shared(&srv_sk, &cli_pk);
        assert_eq!(shared_cli, shared_srv);

        let key = derive_hello_key(&shared_cli, &cli_pk);
        let nonce = make_frame_nonce(DIR_CLIENT_TO_SERVER, 1).unwrap();
        let ct = seal_aead(&key, &nonce, b"aad", b"hello-sable").unwrap();
        let pt = open_aead(&key, &nonce, b"aad", &ct).unwrap();
        assert_eq!(pt, b"hello-sable");
        assert!(open_aead(&key, &nonce, b"wrong", &ct).is_err());
    }
}
