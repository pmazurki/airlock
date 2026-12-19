use serde::{Deserialize, Serialize};

/// Represents a registered WebAuthn credential stored server-side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatorRecord {
    pub alias: String,
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub sign_count: u32,
}

impl AuthenticatorRecord {
    pub fn new(
        alias: impl Into<String>,
        credential_id: Vec<u8>,
        public_key: Vec<u8>,
        user_handle: Vec<u8>,
        sign_count: u32,
    ) -> Self {
        Self {
            alias: alias.into(),
            credential_id,
            public_key,
            user_handle,
            sign_count,
        }
    }
}
