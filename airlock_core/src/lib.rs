//! Core library for AIRLOCK workspace.

pub mod auth;
pub mod crypto;
pub mod error;
pub mod export;
pub mod ipc;
pub mod keychain;
pub mod models;
pub mod vault;

pub use auth::AuthenticatorRecord;
pub use crypto::derive_chacha20_key;
pub use crypto::{
    aes_gcm_open, aes_gcm_seal, hkdf_kwk, prf_eval_salt, random_32, random_iv_12, PRF_KWK_INFO,
    RECOVERY_KWK_INFO,
};
pub use error::AirlockError;
pub use ipc::public_matches_kind;
pub use ipc::{
    AddWrapChallengeData, AddWrapItem, AddWrapSubmit, ClientRequest, DaemonResponse,
    MigrateChallengeData, MigrateItem, MigrateSubmit, RecoverChallengeData, RecoverItem,
    RecoverSubmit, SealChallengeData, SealSubmit, UnsealChallengeData, UnsealItem, UnsealSubmit,
    WrapBlob, GENERATE_KINDS,
};
pub use models::{
    DecryptedSecret, OpRef, PrfSecretRow, SecretMetadata, SecretType, SessionStatus, WrappedDekRow,
};
pub use vault::Vault;

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn test_secret_zeroization_compiles() {
        // Ensures Zeroize derive functions even when metadata fields are skipped.
        let mut secret = DecryptedSecret {
            alias: "test".to_string(),
            key: "TOKEN".to_string(),
            secret_type: SecretType::EnvVar,
            content: "super_secret_password".to_string(),
        };

        assert_eq!(secret.content, "super_secret_password");

        secret.zeroize();

        assert_eq!(secret.content, "");
        assert_eq!(secret.alias, "test");
        assert_eq!(secret.key, "TOKEN");
    }

    #[test]
    fn test_secret_type_parsing() {
        let t: SecretType = "EnvVar".parse().unwrap();
        assert_eq!(t, SecretType::EnvVar);
    }
}
