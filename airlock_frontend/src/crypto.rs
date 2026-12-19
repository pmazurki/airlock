use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

/// HKDF info strings — must match `airlock_core::crypto` exactly.
pub const PRF_KWK_INFO: &[u8] = b"airlock/prf-kwk/v1";
pub const RECOVERY_KWK_INFO: &[u8] = b"airlock/recovery-kwk/v1";

/// Stable PRF eval salt = SHA-256("airlock-prf-eval-v1").
pub fn prf_eval_salt() -> [u8; 32] {
    Sha256::digest(b"airlock-prf-eval-v1").into()
}

/// Fill a buffer with cryptographically random bytes via window.crypto.getRandomValues.
pub fn fill_random(buf: &mut [u8]) -> Result<(), JsValue> {
    getrandom::getrandom(buf).map_err(|e| JsValue::from_str(&format!("getrandom failed: {e}")))
}

/// Derive a 32-byte key-wrapping key via HKDF-SHA256.
/// Identical algorithm to `airlock_core::crypto::hkdf_kwk`.
pub fn hkdf_kwk(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .expect("HKDF expand 32B always valid");
    okm
}

/// AES-256-GCM seal. Returns (iv[12], ciphertext_with_tag).
pub fn aes_gcm_seal(key: &[u8; 32], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), JsValue> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32B key");
    let mut iv = [0u8; 12];
    fill_random(&mut iv)?;
    let ct = cipher
        .encrypt(aes_gcm::Nonce::from_slice(&iv), plaintext)
        .map_err(|_| JsValue::from_str("AES-GCM encryption failed"))?;
    Ok((iv, ct))
}

/// AES-256-GCM open. Returns `Err` on tag mismatch.
pub fn aes_gcm_open(key: &[u8; 32], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32B key");
    cipher
        .decrypt(aes_gcm::Nonce::from_slice(iv), ciphertext)
        .map_err(|_| JsValue::from_str("AES-GCM decryption failed (tag mismatch)"))
}
