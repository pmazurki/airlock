use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::AirlockError;

pub const CHACHA20_KEY_SIZE: usize = 32;

/// HKDF info strings — must match WASM frontend exactly.
pub const PRF_KWK_INFO: &[u8] = b"airlock/prf-kwk/v1";
pub const RECOVERY_KWK_INFO: &[u8] = b"airlock/recovery-kwk/v1";

/// Stable PRF eval salt = SHA-256("airlock-prf-eval-v1").
/// Passed as `prf.eval.first` in WebAuthn options — deterministic per credential.
pub fn prf_eval_salt() -> [u8; 32] {
    Sha256::digest(b"airlock-prf-eval-v1").into()
}

/// Derive a 32-byte key-wrapping key via HKDF-SHA256.
/// `ikm`: PRF output or recovery code bytes.
/// `salt`: per-wrap random 32 bytes (stored in `wrapped_deks.hkdf_salt`).
/// `info`: domain constant (`PRF_KWK_INFO` or `RECOVERY_KWK_INFO`).
pub fn hkdf_kwk(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("HKDF expand 32B always valid");
    okm
}

/// Cryptographically random 32 bytes (HKDF salt, DEK, recovery code seed).
pub fn random_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Cryptographically random 12-byte AES-GCM IV.
pub fn random_iv_12() -> [u8; 12] {
    let mut buf = [0u8; 12];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// AES-256-GCM seal. Returns (iv[12], ciphertext_with_16B_tag).
pub fn aes_gcm_seal(key: &[u8; 32], plaintext: &[u8]) -> anyhow::Result<([u8; 12], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32B key");
    let iv = random_iv_12();
    let ct = cipher
        .encrypt(aes_gcm::Nonce::from_slice(&iv), plaintext)
        .map_err(|_| anyhow::anyhow!("AES-GCM encryption failed"))?;
    Ok((iv, ct))
}

/// AES-256-GCM open. Returns `Err` on authentication-tag mismatch.
pub fn aes_gcm_open(key: &[u8; 32], iv: &[u8], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32B key");
    cipher
        .decrypt(aes_gcm::Nonce::from_slice(iv), ciphertext)
        .map_err(|_| anyhow::anyhow!("AES-GCM decryption failed (tag mismatch)"))
}

/// Derive a XChaCha20 key from an administrator password and database-provided salt.
pub fn derive_chacha20_key(
    password: &str,
    salt: &[u8],
) -> Result<[u8; CHACHA20_KEY_SIZE], AirlockError> {
    let params = Params::new(19 * 1024, 2, 1, Some(CHACHA20_KEY_SIZE))
        .map_err(|err| AirlockError::KeyDerivationError(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; CHACHA20_KEY_SIZE];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|err| AirlockError::KeyDerivationError(err.to_string()))?;
    Ok(key)
}

/// Convenience helper that zeroizes the derived key after use.
pub fn derive_and_zeroize<F, T>(password: &str, salt: &[u8], mut f: F) -> Result<T, AirlockError>
where
    F: FnMut(&[u8; CHACHA20_KEY_SIZE]) -> Result<T, AirlockError>,
{
    let mut key = derive_chacha20_key(password, salt)?;
    let result = f(&key)?;
    key.zeroize();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Canonical test vectors — must produce identical output in WASM frontend tests.
    const TV_IKM: [u8; 32] = [0xAAu8; 32];
    const TV_SALT: [u8; 32] = [0xBBu8; 32];

    #[test]
    fn test_hkdf_kwk_deterministic() {
        let a = hkdf_kwk(&TV_IKM, &TV_SALT, PRF_KWK_INFO);
        let b = hkdf_kwk(&TV_IKM, &TV_SALT, PRF_KWK_INFO);
        assert_eq!(a, b, "HKDF must be deterministic");
        assert_ne!(a, [0u8; 32], "output must be non-zero");
    }

    #[test]
    fn test_hkdf_kwk_info_distinguishes() {
        let prf = hkdf_kwk(&TV_IKM, &TV_SALT, PRF_KWK_INFO);
        let rec = hkdf_kwk(&TV_IKM, &TV_SALT, RECOVERY_KWK_INFO);
        assert_ne!(prf, rec, "different info → different key");
    }

    #[test]
    fn test_hkdf_kwk_salt_distinguishes() {
        let other_salt = [0xCCu8; 32];
        let a = hkdf_kwk(&TV_IKM, &TV_SALT, PRF_KWK_INFO);
        let b = hkdf_kwk(&TV_IKM, &other_salt, PRF_KWK_INFO);
        assert_ne!(a, b, "different salt → different key");
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let key = [0x03u8; 32];
        let plaintext = b"super-secret-value";
        let (iv, ct) = aes_gcm_seal(&key, plaintext).unwrap();
        let pt = aes_gcm_open(&key, &iv, &ct).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn test_aes_gcm_wrong_key_rejects() {
        let key = [0x03u8; 32];
        let bad_key = [0x04u8; 32];
        let (iv, ct) = aes_gcm_seal(&key, b"test").unwrap();
        assert!(aes_gcm_open(&bad_key, &iv, &ct).is_err());
    }

    #[test]
    fn test_aes_gcm_tamper_rejects() {
        let key = [0x05u8; 32];
        let (iv, mut ct) = aes_gcm_seal(&key, b"test").unwrap();
        ct[0] ^= 0xFF;
        assert!(aes_gcm_open(&key, &iv, &ct).is_err());
    }

    #[test]
    fn test_prf_eval_salt_stable() {
        let a = prf_eval_salt();
        let b = prf_eval_salt();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn test_dek_wrap_unwrap_via_hkdf() {
        // Simulate full PRF wrap: derive KWK from PRF output, wrap DEK, unwrap DEK.
        let prf_output = TV_IKM;
        let hkdf_salt = TV_SALT;
        let dek = [0x07u8; 32];

        let kwk = hkdf_kwk(&prf_output, &hkdf_salt, PRF_KWK_INFO);
        let (iv, wrapped) = aes_gcm_seal(&kwk, &dek).unwrap();
        let unwrapped = aes_gcm_open(&kwk, &iv, &wrapped).unwrap();
        assert_eq!(unwrapped.as_slice(), &dek);
    }
}
