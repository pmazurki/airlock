//! Portable, encrypted vault export file (`.airlock-export`).
//!
//! Format (all integers big-endian):
//!
//! ```text
//! 0..8    magic  "ALEXPRT1"
//! 8..12   argon2 m_cost (KiB)
//! 12..16  argon2 t_cost
//! 16..20  argon2 p_cost
//! 20..36  salt (16 B)
//! 36..60  nonce XChaCha20 (24 B)
//! 60..    ciphertext XChaCha20-Poly1305 (JSON `ExportBundle`), AAD = bytes 0..60
//! ```
//!
//! Key = Argon2id(password, salt). The header is authenticated (AAD), so tampering
//! with the KDF parameters or the nonce fails with a tag error instead of silently
//! degrading. Parameters are bounded on read — a crafted file cannot lock up the
//! machine by demanding several GiB of memory.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::AirlockError;

pub const MAGIC: &[u8; 8] = b"ALEXPRT1";
pub const HEADER_LEN: usize = 60;
pub const FILE_EXTENSION: &str = "airlock-export";
pub const MIN_PASSWORD_CHARS: usize = 16;

/// Default parameters: 256 MiB, 3 passes, 4 lanes (~0.5–1 s on an Apple M-series chip).
pub const DEFAULT_M_COST_KIB: u32 = 256 * 1024;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;

/// Upper bounds accepted on read (protection against a bomb file).
const MAX_M_COST_KIB: u32 = 1024 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 16;
/// Lower bounds — a file with a deliberately weakened KDF is rejected too.
const MIN_M_COST_KIB: u32 = 64 * 1024;
const MIN_T_COST: u32 = 2;

pub const BUNDLE_FORMAT: &str = "airlock-export";
pub const BUNDLE_VERSION: u32 = 1;

/// A single secret value. The value is zeroized on drop.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportEntry {
    #[zeroize(skip)]
    pub key: String,
    /// "EnvVar" | "File" | "SshKey"
    #[zeroize(skip)]
    #[serde(rename = "type")]
    pub secret_type: String,
    pub value: String,
}

/// An alias with its entries. `protection` = protection in the source vault ("master" | "prf").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportSecret {
    pub alias: String,
    pub protection: String,
    pub entries: Vec<ExportEntry>,
}

/// Alias skipped during export (e.g. a bare 1Password / Keychain reference).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportSkipped {
    pub alias: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBundle {
    pub format: String,
    pub version: u32,
    pub created_at: String,
    #[serde(default)]
    pub source_host: String,
    pub secrets: Vec<ExportSecret>,
    #[serde(default)]
    pub skipped: Vec<ExportSkipped>,
}

impl ExportBundle {
    pub fn validate(&self) -> Result<(), AirlockError> {
        if self.format != BUNDLE_FORMAT {
            return Err(AirlockError::InvalidInput(format!(
                "unknown bundle format: {}",
                self.format
            )));
        }
        if self.version != BUNDLE_VERSION {
            return Err(AirlockError::InvalidInput(format!(
                "unsupported bundle version: {}",
                self.version
            )));
        }
        for s in &self.secrets {
            if s.alias.trim().is_empty() || s.alias != s.alias.trim() {
                return Err(AirlockError::InvalidInput(format!(
                    "invalid alias {:?} (empty or has leading/trailing whitespace)",
                    s.alias
                )));
            }
            if s.entries.is_empty() {
                return Err(AirlockError::InvalidInput(format!(
                    "alias '{}' has no entries",
                    s.alias
                )));
            }
            for e in &s.entries {
                if e.key.trim().is_empty() {
                    return Err(AirlockError::InvalidInput(format!(
                        "alias '{}': empty key",
                        s.alias
                    )));
                }
                e.secret_type
                    .parse::<crate::models::SecretType>()
                    .map_err(|_| {
                        AirlockError::InvalidInput(format!(
                            "alias '{}': unknown type '{}'",
                            s.alias, e.secret_type
                        ))
                    })?;
            }
        }
        Ok(())
    }
}

/// Export password strength check (counted in characters, not bytes).
pub fn check_password(password: &str) -> Result<(), AirlockError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AirlockError::InvalidInput(format!(
            "export password must be at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

fn derive_key(
    password: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>, AirlockError> {
    let params = Params::new(m, t, p, Some(32))
        .map_err(|e| AirlockError::KeyDerivationError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| AirlockError::KeyDerivationError(e.to_string()))?;
    Ok(key)
}

/// Encrypts the bundle with the default parameters.
pub fn seal_bundle(bundle: &ExportBundle, password: &str) -> Result<Vec<u8>, AirlockError> {
    seal_bundle_with(
        bundle,
        password,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    )
}

pub fn seal_bundle_with(
    bundle: &ExportBundle,
    password: &str,
    m: u32,
    t: u32,
    p: u32,
) -> Result<Vec<u8>, AirlockError> {
    check_password(password)?;
    bundle.validate()?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(bundle).map_err(|e| AirlockError::InvalidInput(e.to_string()))?,
    );

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&m.to_be_bytes());
    header.extend_from_slice(&t.to_be_bytes());
    header.extend_from_slice(&p.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let key = derive_key(password, &salt, m, t, p)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|e| AirlockError::EncryptionError(e.to_string()))?;

    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts and validates the bundle. A wrong password and a corrupted file yield the same error.
pub fn open_bundle(data: &[u8], password: &str) -> Result<ExportBundle, AirlockError> {
    if data.len() < HEADER_LEN + 16 || &data[0..8] != MAGIC {
        return Err(AirlockError::InvalidInput(
            "not an .airlock-export file (bad header)".into(),
        ));
    }
    let be = |r: std::ops::Range<usize>| {
        let mut b = [0u8; 4];
        b.copy_from_slice(&data[r]);
        u32::from_be_bytes(b)
    };
    let (m, t, p) = (be(8..12), be(12..16), be(16..20));
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m)
        || !(MIN_T_COST..=MAX_T_COST).contains(&t)
        || !(1..=MAX_P_COST).contains(&p)
    {
        return Err(AirlockError::InvalidInput(format!(
            "parametry KDF poza dozwolonym zakresem (m={m} KiB, t={t}, p={p})"
        )));
    }
    let header = &data[..HEADER_LEN];
    let salt = &data[20..36];
    let nonce = &data[36..60];

    let key = derive_key(password, salt, m, t, p)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &data[HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| {
                AirlockError::DecryptionError("wrong password or corrupted/modified file".into())
            })?,
    );
    let bundle: ExportBundle = serde_json::from_slice(&plaintext)
        .map_err(|e| AirlockError::InvalidInput(format!("uszkodzony pakiet JSON: {e}")))?;
    bundle.validate()?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct-export-password-123";
    // Tests use the minimum allowed parameters — faster than the defaults.
    const M: u32 = MIN_M_COST_KIB;
    const T: u32 = MIN_T_COST;

    fn sample() -> ExportBundle {
        ExportBundle {
            format: BUNDLE_FORMAT.into(),
            version: BUNDLE_VERSION,
            created_at: "2026-11-03T22:00:00Z".into(),
            source_host: "test".into(),
            secrets: vec![ExportSecret {
                alias: "netbox-ro".into(),
                protection: "prf".into(),
                entries: vec![ExportEntry {
                    key: "NETBOX_TOKEN".into(),
                    secret_type: "EnvVar".into(),
                    value: "wartosc-testowa".into(),
                }],
            }],
            skipped: vec![],
        }
    }

    #[test]
    fn roundtrip() {
        let sealed = seal_bundle_with(&sample(), PW, M, T, 1).expect("seal");
        assert_eq!(&sealed[..8], MAGIC);
        let opened = open_bundle(&sealed, PW).expect("open");
        assert_eq!(opened.secrets[0].alias, "netbox-ro");
        assert_eq!(opened.secrets[0].entries[0].value, "wartosc-testowa");
    }

    #[test]
    fn plaintext_not_in_file() {
        let sealed = seal_bundle_with(&sample(), PW, M, T, 1).expect("seal");
        let needle = b"wartosc-testowa";
        assert!(!sealed.windows(needle.len()).any(|w| w == needle));
        let needle = b"NETBOX_TOKEN";
        assert!(!sealed.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn wrong_password_fails() {
        let sealed = seal_bundle_with(&sample(), PW, M, T, 1).expect("seal");
        assert!(open_bundle(&sealed, "completely-different-password-xyz").is_err());
    }

    #[test]
    fn tampered_header_fails() {
        let mut sealed = seal_bundle_with(&sample(), PW, M, T, 1).expect("seal");
        sealed[40] ^= 1; // nonce
        assert!(open_bundle(&sealed, PW).is_err());
        let mut sealed = seal_bundle_with(&sample(), PW, M, T, 1).expect("seal");
        let last = sealed.len() - 1;
        sealed[last] ^= 1; // tag
        assert!(open_bundle(&sealed, PW).is_err());
    }

    #[test]
    fn weak_or_huge_kdf_rejected() {
        let mut sealed = seal_bundle_with(&sample(), PW, M, T, 1).expect("seal");
        sealed[8..12].copy_from_slice(&(8 * 1024u32).to_be_bytes());
        assert!(open_bundle(&sealed, PW).is_err());
        sealed[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(open_bundle(&sealed, PW).is_err());
    }

    #[test]
    fn short_password_rejected() {
        assert!(seal_bundle_with(&sample(), "krotkie", M, T, 1).is_err());
    }

    #[test]
    fn alias_with_spaces_rejected() {
        let mut b = sample();
        b.secrets[0].alias = " netbox-ro".into();
        assert!(seal_bundle_with(&b, PW, M, T, 1).is_err());
    }
}
