use anyhow::{ensure, Result};
use crypto_box::{
    aead::{Aead, AeadCore, OsRng},
    PublicKey, SalsaBox, SecretKey,
};

/// Ephemeral X25519 keypair for one sealed-box receive (daemon side).
/// Corresponds to NaCl `box_open`: X25519 DH + XSalsa20-Poly1305, 24B nonce.
/// Browser generates a sender keypair, seals plaintext to `public_key_bytes`,
/// daemon calls `open()` to recover it. Never reused across requests.
pub struct SealedBoxReceiver {
    pub public_key_bytes: [u8; 32],
    secret_key: SecretKey,
}

impl SealedBoxReceiver {
    /// Generate a fresh ephemeral keypair.
    pub fn generate() -> Self {
        let sk = SecretKey::generate(&mut OsRng);
        let pk_bytes: [u8; 32] = *sk.public_key().as_bytes();
        Self {
            public_key_bytes: pk_bytes,
            secret_key: sk,
        }
    }

    /// Decrypt a SalsaBox (X25519+XSalsa20-Poly1305) message from a browser sender.
    /// `sender_pub`: browser's ephemeral X25519 public key (32 bytes).
    /// `nonce`: 24-byte XSalsa20 nonce.
    /// `ciphertext`: authenticated encrypted payload.
    pub fn open(&self, sender_pub: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        ensure!(nonce.len() == 24, "SalsaBox nonce must be 24 bytes");
        let sender_pk = PublicKey::from(*sender_pub);
        let box_ = SalsaBox::new(&sender_pk, &self.secret_key);
        let n = crypto_box::aead::generic_array::GenericArray::from_slice(nonce);
        box_.decrypt(n, ciphertext)
            .map_err(|_| anyhow::anyhow!("SalsaBox decryption failed"))
    }
}

/// Seal `plaintext` to `recipient_pub` with a fresh ephemeral sender key.
/// Returns `(sender_pub_bytes[32], nonce[24], ciphertext)`.
/// Mirrors what the WASM frontend will do.
pub fn seal_to(recipient_pub: &[u8; 32], plaintext: &[u8]) -> Result<([u8; 32], Vec<u8>, Vec<u8>)> {
    let sender_sk = SecretKey::generate(&mut OsRng);
    let sender_pub: [u8; 32] = *sender_sk.public_key().as_bytes();
    let recipient_pk = PublicKey::from(*recipient_pub);
    let box_ = SalsaBox::new(&recipient_pk, &sender_sk);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = box_
        .encrypt(&nonce, plaintext)
        .map_err(|_| anyhow::anyhow!("SalsaBox encryption failed"))?;
    Ok((sender_pub, nonce.to_vec(), ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sealed_box_roundtrip() {
        let receiver = SealedBoxReceiver::generate();
        let plaintext = b"{\"API_KEY\":\"super-secret-value\"}";

        let (sender_pub, nonce, ct) = seal_to(&receiver.public_key_bytes, plaintext).unwrap();
        let pt = receiver.open(&sender_pub, &nonce, &ct).unwrap();

        assert_eq!(pt, plaintext);
    }

    #[test]
    fn test_sealed_box_wrong_sender_rejects() {
        let receiver = SealedBoxReceiver::generate();
        let (_, nonce, ct) = seal_to(&receiver.public_key_bytes, b"test").unwrap();

        let wrong_sk = SecretKey::generate(&mut OsRng);
        let wrong_pub: [u8; 32] = *wrong_sk.public_key().as_bytes();
        assert!(receiver.open(&wrong_pub, &nonce, &ct).is_err());
    }

    #[test]
    fn test_sealed_box_tampered_ct_rejects() {
        let receiver = SealedBoxReceiver::generate();
        let (sender_pub, nonce, mut ct) = seal_to(&receiver.public_key_bytes, b"test").unwrap();

        ct[0] ^= 0xFF;
        assert!(receiver.open(&sender_pub, &nonce, &ct).is_err());
    }

    #[test]
    fn test_nonce_len_check() {
        let receiver = SealedBoxReceiver::generate();
        let bad_nonce = [0u8; 12];
        assert!(receiver.open(&[0u8; 32], &bad_nonce, b"ct").is_err());
    }
}
