use crate::models::{KeychainRef, OpRef, SecretMetadata, SessionStatus};
use serde::{Deserialize, Serialize};

/// Requests sent from CLI/Admin clients to the daemon.
#[derive(Debug, Serialize, Deserialize)]
pub enum ClientRequest {
    Run { alias: String, args: Vec<String> },
    AdminAction { command: String, payload: Vec<u8> },
}

/// Responses returned by the daemon to clients.
#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonResponse {
    Ok {
        message: String,
    },
    Output {
        data: String,
    },
    MetadataList {
        entries: Vec<SecretMetadata>,
    },
    Metadata {
        entry: SecretMetadata,
    },
    SessionList {
        sessions: Vec<SessionStatus>,
    },
    Pending {
        request_id: u64,
        needs_approval: bool,
    },
    /// Streamed to a `subscribe_events` client when a request needs approval.
    Event {
        request_id: u64,
        alias: String,
        /// Full command the agent will run with the injected secret (for the approver to see).
        #[serde(default)]
        command: String,
    },
    /// Streamed to a `subscribe_events` client for security-relevant changes
    /// (e.g. `passkey_registered`), so the bridge can push a notification.
    Notice {
        kind: String,
    },
    Challenge {
        label: String,
        token: String,
        options: String,
        mode: String,
        /// JSON-encoded challenge data (SealChallengeData or UnsealChallengeData).
        #[serde(default)]
        data: Option<String>,
    },
    OpRefList {
        refs: Vec<OpRef>,
    },
    KeychainRefList {
        refs: Vec<KeychainRef>,
    },
    Error {
        code: u16,
        msg: String,
    },
}

// --- PRF seal/unseal wire types ---

/// One DEK wrapping blob stored in `wrapped_deks` and sent over IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrapBlob {
    /// "prf" | "recovery"
    pub method: String,
    /// base64url credential_id (present for prf wraps)
    pub credential_id: Option<String>,
    /// base64url 32B PRF eval salt (present for prf wraps)
    pub prf_eval_salt: Option<String>,
    /// base64url 32B random HKDF salt (always present)
    pub hkdf_salt: String,
    /// base64url 12B AES-GCM IV
    pub iv: String,
    /// base64url AES-GCM ciphertext (wrapped DEK)
    pub wrapped_dek: String,
    pub label: Option<String>,
}

/// Daemon → browser: challenge data for a seal-prf request.
#[derive(Debug, Serialize, Deserialize)]
pub struct SealChallengeData {
    /// base64url X25519 public key (daemon ephemeral; browser seals plaintext to it)
    pub daemon_ephemeral_pub: String,
    /// base64url 32B PRF eval salt to use in `prf.eval.first`
    pub prf_eval_salt: String,
    /// base64url credential_id of the PRF-capable authenticator
    pub credential_id: String,
    /// "Generate" mode: the kind of secret the browser should generate instead of asking
    /// for a value (`ssh-ed25519` | `token32`). `None` = regular seal with a typed-in value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate: Option<String>,
    /// Target alias and key — shown on the confirmation screen.
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub key: String,
    /// Agent request number (`airlock admin generate`), if the seal was initiated by an agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
}

/// Secret kinds the browser can generate (list matches the frontend).
pub const GENERATE_KINDS: &[&str] = &["ssh-ed25519", "token32"];

/// Whether `public` looks like the public part of a secret of kind `kind` (validated on
/// the daemon side — the daemon never sees the private value, so it checks shape only).
pub fn public_matches_kind(kind: &str, public: &str) -> bool {
    if public.len() > 1024 || public.chars().any(|c| c.is_control()) {
        return false;
    }
    match kind {
        "ssh-ed25519" => public.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"),
        "token32" => public.starts_with("sha256:") && public.len() == 7 + 43,
        _ => false,
    }
}

/// Browser → daemon: sealed secret after user inputs value + Touch ID.
#[derive(Debug, Serialize, Deserialize)]
pub struct SealSubmit {
    /// base64url 12B AES-GCM IV for the value ciphertext
    pub value_iv: String,
    /// base64url AES-GCM ciphertext of the plaintext secret value (encrypted with DEK)
    pub value_ct: String,
    /// DEK wrappings: at minimum one PRF wrap + one recovery wrap
    pub wraps: Vec<WrapBlob>,
    /// WebAuthn assertion forwarded to daemon for credential verification
    pub assertion: serde_json::Value,
    /// "Generate" mode: public part of the generated secret (public key / fingerprint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<String>,
}

/// One secret item sent to browser for unseal.
#[derive(Debug, Serialize, Deserialize)]
pub struct UnsealItem {
    pub key: String,
    /// base64url 12B AES-GCM IV for value_ct
    pub value_iv: String,
    /// base64url AES-GCM ciphertext of the secret value
    pub value_ct: String,
    /// base64url 32B HKDF salt for KWK derivation
    pub hkdf_salt: String,
    /// base64url 12B AES-GCM IV for wrapped_dek
    pub wrap_iv: String,
    /// base64url AES-GCM ciphertext of DEK
    pub wrapped_dek: String,
    /// base64url 32B PRF eval salt (passed as `prf.eval.first`)
    pub prf_eval_salt: String,
    /// base64url credential_id that holds the PRF wrap
    pub credential_id: String,
}

/// Daemon → browser: challenge data for an unseal request.
#[derive(Debug, Serialize, Deserialize)]
pub struct UnsealChallengeData {
    /// base64url X25519 public key (daemon ephemeral; browser encrypts plaintext to it)
    pub daemon_ephemeral_pub: String,
    /// Secrets to decrypt, keyed by env-var/file key name
    pub items: Vec<UnsealItem>,
}

/// Browser → daemon: decrypted secrets sealed in a SalsaBox for transport.
/// NaCl `box()`: X25519 DH + XSalsa20-Poly1305, 24B nonce.
#[derive(Debug, Serialize, Deserialize)]
pub struct UnsealSubmit {
    /// base64url 24B XSalsa20 nonce
    pub nonce: String,
    /// base64url SalsaBox ciphertext containing JSON `{"KEY":"value", ...}`
    pub ct: String,
    /// base64url X25519 ephemeral public key generated by browser
    pub browser_ephemeral_pub: String,
    /// WebAuthn assertion forwarded to daemon for credential verification
    pub assertion: serde_json::Value,
}

// --- migrate-to-prf ---

/// Daemon → browser: plaintext Tier A secrets to be re-encrypted client-side.
#[derive(Debug, Serialize, Deserialize)]
pub struct MigrateChallengeData {
    /// plaintext secret values keyed by env-var/file key name
    pub secrets: std::collections::HashMap<String, String>,
    /// secret type strings keyed by env-var/file key name
    pub secret_types: std::collections::HashMap<String, String>,
    /// base64url 32B PRF eval salt
    pub prf_eval_salt: String,
    /// base64url credential_id of the PRF-capable authenticator
    pub credential_id: String,
}

/// One PRF-encrypted item returned by the browser after migration.
#[derive(Debug, Serialize, Deserialize)]
pub struct MigrateItem {
    pub key: String,
    pub secret_type: String,
    /// base64url 12B AES-GCM IV for value_ct
    pub value_iv: String,
    /// base64url AES-GCM ciphertext of the secret value (encrypted with DEK)
    pub value_ct: String,
    /// DEK wrappings: at minimum one PRF wrap + one recovery wrap
    pub wraps: Vec<WrapBlob>,
}

/// Browser → daemon: all migrated items + WebAuthn assertion.
#[derive(Debug, Serialize, Deserialize)]
pub struct MigrateSubmit {
    pub items: Vec<MigrateItem>,
    /// WebAuthn assertion forwarded to daemon for credential verification
    pub assertion: serde_json::Value,
}

// --- recover ---

/// One recovery-wrapped DEK item sent to browser for key recovery.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoverItem {
    pub key: String,
    /// base64url 32B HKDF salt used when wrapping DEK with recovery KWK
    pub hkdf_salt: String,
    /// base64url 12B AES-GCM IV for the wrapped DEK
    pub wrap_iv: String,
    /// base64url AES-GCM ciphertext of DEK (wrapped with recovery KWK)
    pub wrapped_dek: String,
}

/// Daemon → browser: recovery-wrapped DEKs to be re-sealed with a new passkey.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoverChallengeData {
    /// Recovery-wrapped DEK items, one per PRF secret
    pub items: Vec<RecoverItem>,
    /// base64url 32B PRF eval salt for the new passkey
    pub prf_eval_salt: String,
    /// base64url credential_id of the PRF-capable authenticator to use
    pub credential_id: String,
}

/// Browser → daemon: re-wrapped DEKs after recovery + WebAuthn assertion.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoverSubmit {
    /// New PRF wraps (one per secret); WrapBlob.label = key name
    pub new_prf_wraps: Vec<WrapBlob>,
    /// New recovery wraps (one per secret); WrapBlob.label = key name
    pub new_rec_wraps: Vec<WrapBlob>,
    /// WebAuthn assertion forwarded to daemon for credential verification
    pub assertion: serde_json::Value,
}

// --- add-prf-wrap (add-recovery-passkey) ---

/// Daemon → browser: existing DEK blobs + two WebAuthn challenges.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddWrapChallengeData {
    /// Existing DEK-wrapped items for assertion1 (existing passkey decrypts)
    pub items: Vec<UnsealItem>,
    /// Token for the second WebAuthn challenge (new passkey)
    pub token2: String,
    /// JSON-encoded WebAuthn RequestChallengeResponse for the second passkey
    pub options2: String,
    /// base64url 32B PRF eval salt for the new passkey wrap
    pub new_prf_eval_salt: String,
    /// base64url credential_id suggested for the new passkey
    pub new_credential_id: String,
}

/// One new DEK wrap to be stored (keyed by secret key name).
#[derive(Debug, Serialize, Deserialize)]
pub struct AddWrapItem {
    /// env-var/file key name (used to look up prf_secrets.id)
    pub key: String,
    /// base64url 32B HKDF salt
    pub hkdf_salt: String,
    /// base64url 12B AES-GCM IV for wrapped_dek
    pub iv: String,
    /// base64url AES-GCM ciphertext of DEK
    pub wrapped_dek: String,
    /// base64url credential_id of the passkey used to wrap this DEK
    pub credential_id: String,
    /// base64url 32B PRF eval salt used when wrapping
    pub prf_eval_salt: String,
}

/// Browser → daemon: new DEK wraps + two WebAuthn assertions.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddWrapSubmit {
    /// New wraps to store (one per PRF secret in the alias)
    pub new_wraps: Vec<AddWrapItem>,
    /// WebAuthn assertion from the existing passkey (proves ownership)
    pub assertion1: serde_json::Value,
    /// WebAuthn assertion from the new passkey (proves possession)
    pub assertion2: serde_json::Value,
}

#[cfg(test)]
mod generate_tests {
    use super::*;

    #[test]
    fn public_shape_per_kind() {
        let ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAM x";
        assert!(public_matches_kind("ssh-ed25519", ssh));
        assert!(!public_matches_kind("ssh-ed25519", "ssh-rsa AAAAB3"));
        assert!(!public_matches_kind(
            "ssh-ed25519",
            &format!("{ssh}\nssh-ed25519 AAAA")
        ));
        let tok = format!("sha256:{}", "A".repeat(43));
        assert!(public_matches_kind("token32", &tok));
        assert!(!public_matches_kind("token32", "sha256:short"));
        assert!(!public_matches_kind("rsa", ssh));
    }

    #[test]
    fn seal_types_backward_compatible() {
        let d: SealChallengeData = serde_json::from_str(
            r#"{"daemon_ephemeral_pub":"","prf_eval_salt":"s","credential_id":"c"}"#,
        )
        .unwrap();
        assert!(d.generate.is_none() && d.request_id.is_none());
        let s: SealSubmit =
            serde_json::from_str(r#"{"value_iv":"","value_ct":"","wraps":[],"assertion":{}}"#)
                .unwrap();
        assert!(s.public.is_none());
    }
}
