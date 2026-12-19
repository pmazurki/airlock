use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use zeroize::{Zeroize, ZeroizeOnDrop};

// --- ENUM: SecretType --- //
// This is metadata, no Zeroize needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretType {
    EnvVar,
    File,
    SshKey,
}

impl fmt::Display for SecretType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretType::EnvVar => write!(f, "EnvVar"),
            SecretType::File => write!(f, "File"),
            SecretType::SshKey => write!(f, "SshKey"),
        }
    }
}

impl FromStr for SecretType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "EnvVar" => Ok(SecretType::EnvVar),
            "File" => Ok(SecretType::File),
            "SshKey" => Ok(SecretType::SshKey),
            _ => Err(format!("Unknown secret type: {}", s)),
        }
    }
}

// --- STRUCT: DecryptedSecret --- //
// Implements automatic memory wiping (ZeroizeOnDrop)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecryptedSecret {
    #[zeroize(skip)] // Metadata: not zeroized
    pub alias: String,

    #[zeroize(skip)] // Variable / key name within the alias
    pub key: String,

    #[zeroize(skip)] // Metadata: not zeroized (fixes error E0599)
    pub secret_type: SecretType,

    // THIS IS THE SECRET: this field is overwritten with zeros on Drop
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub alias: String,
    pub secret_type: SecretType,
    pub created_at: String,
    pub created_by_uid: u32,
    /// "master" = Tier A (Argon2id+XChaCha), "prf" = Tier C (WebAuthn PRF envelope)
    #[serde(default = "default_protection")]
    pub protection: String,
}

fn default_protection() -> String {
    "master".to_string()
}

/// A row from the `prf_secrets` table (value encrypted with DEK, DEK wrapped in `wrapped_deks`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrfSecretRow {
    pub id: i64,
    pub alias: String,
    pub key: String,
    pub secret_type: SecretType,
    pub value_iv: Vec<u8>,
    pub value_ct: Vec<u8>,
    pub created_at: String,
    pub created_by_uid: u32,
}

/// A row from the `wrapped_deks` table (one DEK wrapped per key-wrapping key).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDekRow {
    pub id: i64,
    pub secret_id: i64,
    /// "prf" | "recovery"
    pub wrap_method: String,
    pub credential_id: Option<Vec<u8>>,
    pub prf_eval_salt: Option<Vec<u8>>,
    pub hkdf_salt: Vec<u8>,
    pub wrap_iv: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub label: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub alias: String,
    pub uid: u32,
    /// The exact command this session is bound to (argv joined for display).
    #[serde(default)]
    pub command: String,
    pub expires_in_secs: u64,
}

/// A reference to a 1Password secret (no actual secret stored locally).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpRef {
    pub alias: String,
    pub op_reference: String,
    pub env_key: String,
    pub created_at: String,
}

/// Reference to a macOS Keychain entry — analogous to [`OpRef`]; the secret itself
/// is not stored locally, only fetched on demand at `run`.
///
/// **Tier:** like the 1Password proxy, the value is readable by the daemon without Touch ID.
/// The gate is the approval of the `run` itself (Pending → approve). Tier C secrets
/// (`entries` + passkey PRF) are stronger — the daemon cannot decrypt them at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainRef {
    pub alias: String,
    /// For `internet` this is the host (e.g. `portal.example.com`), for `generic` the service name.
    pub service: String,
    /// Account/login. **Required** — matching on the service alone let any process
    /// under this uid plant its own entry and hijack the read.
    pub account: String,
    /// `internet` (passwords saved by Safari) or `generic`.
    pub kind: String,
    pub env_key: String,
    /// Entry fingerprint (creation date) from the time of linking. A read is rejected
    /// if the Keychain entry has a different date — i.e. someone planted their own.
    pub fingerprint: Option<String>,
    pub created_at: String,
}

// Safe Debug (hides the password in logs)
impl fmt::Debug for DecryptedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedSecret")
            .field("alias", &self.alias)
            .field("key", &self.key)
            .field("type", &self.secret_type)
            .field("content", &"REDACTED")
            .finish()
    }
}
