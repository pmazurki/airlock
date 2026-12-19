use airlock_core::{crypto::derive_chacha20_key, DecryptedSecret, SecretType};
use chacha20poly1305::{aead::Aead, Key, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

#[test]
fn decrypted_secret_zeroizes_content() {
    let mut secret = DecryptedSecret {
        alias: "alpha".into(),
        key: "TOKEN".into(),
        secret_type: SecretType::EnvVar,
        content: "SENSITIVE_VALUE".into(),
    };

    let ptr = secret.content.as_mut_ptr();
    let len = secret.content.len();

    // Explicitly zeroize to inspect buffer safely before drop.
    secret.zeroize();

    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(bytes.iter().all(|&b| b == 0), "secret bytes must be wiped");
}

#[test]
fn encryption_roundtrip_detects_tampering() {
    let salt = [7u8; 16];
    let key = derive_chacha20_key("super-secret", &salt).expect("key derivation");
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let plaintext = b"classified payload";
    let mut ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_ref())
        .expect("encryption succeeds");

    // Corrupt nonce and ensure the AEAD rejects the message.
    nonce[0] ^= 0xFF;
    assert!(cipher
        .decrypt(XNonce::from_slice(&nonce), ciphertext.as_ref())
        .is_err());

    // Restore nonce, corrupt ciphertext, ensure detection again.
    nonce[0] ^= 0xFF;
    ciphertext[0] ^= 0xFF;
    assert!(cipher
        .decrypt(XNonce::from_slice(&nonce), ciphertext.as_ref())
        .is_err());
}
