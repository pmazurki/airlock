use thiserror::Error;

#[derive(Debug, Error)]
pub enum AirlockError {
    #[error("database error: {0}")]
    DatabaseError(rusqlite::Error),
    #[error("database is locked")]
    DatabaseLocked,
    #[error("secret not found for alias: {0}")]
    SecretNotFound(String),
    #[error("failed to serialize secret type: {0}")]
    SecretTypeEncoding(String),
    #[error("failed to parse secret type '{0}'")]
    SecretTypeDecoding(String),
    #[error("key derivation failed: {0}")]
    KeyDerivationError(String),
    #[error("encryption failed: {0}")]
    EncryptionError(String),
    #[error("decryption failed: {0}")]
    DecryptionError(String),
    #[error("database integrity check failed: {0}")]
    DatabaseIntegrity(String),
    #[error("authenticator not found: {0}")]
    AuthenticatorNotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("1Password reference not found for alias: {0}")]
    OpRefNotFound(String),
    #[error("1Password CLI error: {0}")]
    OpCliError(String),
    #[error("tier conflict: {0}")]
    TierConflict(String),
}

impl From<rusqlite::Error> for AirlockError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(code, _) = &err {
            if matches!(
                code.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) {
                return AirlockError::DatabaseLocked;
            }
        }
        AirlockError::DatabaseError(err)
    }
}
