use airlock_core::auth::AuthenticatorRecord;
use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use url::Url;
use webauthn_rs::prelude::*;
use webauthn_rs::{Webauthn, WebauthnBuilder};

pub struct PasskeyManager {
    webauthn: Webauthn,
}

impl PasskeyManager {
    pub fn new(rp_id: &str, origin: &str) -> Result<Self> {
        let origin_url = Url::parse(origin)?;
        let builder = WebauthnBuilder::new(rp_id, &origin_url)?;
        let webauthn = builder.allow_subdomains(true).build()?;
        Ok(Self { webauthn })
    }

    pub fn start_registration(
        &self,
        alias: &str,
        _user_id: &str,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration)> {
        let user_uuid = uuid::Uuid::new_v4();
        let (challenge, state) = self
            .webauthn
            .start_passkey_registration(user_uuid, alias, alias, None)?;
        Ok((challenge, state))
    }

    pub fn finish_registration(
        &self,
        response_json: &str,
        state: &PasskeyRegistration,
    ) -> Result<AuthenticatorRecord> {
        let response: RegisterPublicKeyCredential = serde_json::from_str(response_json)?;
        let result = self
            .webauthn
            .finish_passkey_registration(&response, state)?;
        let passkey_bytes = serde_json::to_vec(&result)?;
        Ok(AuthenticatorRecord {
            alias: "New Passkey".to_string(),
            credential_id: result.cred_id().to_vec(),
            public_key: passkey_bytes,
            user_handle: Vec::new(),
            sign_count: 0,
        })
    }

    pub fn start_authentication(
        &self,
        authenticators: &[AuthenticatorRecord],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication)> {
        let mut allow_list = Vec::new();
        for auth in authenticators {
            if let Ok(passkey) = serde_json::from_slice::<Passkey>(&auth.public_key) {
                allow_list.push(passkey);
            }
        }
        // In webauthn-rs an empty allow list is an "any passkey" (discoverable) challenge,
        // not an error. Without a single readable passkey we refuse outright.
        anyhow::ensure!(
            !allow_list.is_empty(),
            "no usable passkeys registered ({} unreadable)",
            authenticators.len()
        );
        let (challenge, state) = self.webauthn.start_passkey_authentication(&allow_list)?;
        Ok((challenge, state))
    }

    pub fn finish_authentication(
        &self,
        response_json: &str,
        state: &PasskeyAuthentication,
    ) -> Result<u32> {
        let response: PublicKeyCredential = serde_json::from_str(response_json)?;
        let result = self
            .webauthn
            .finish_passkey_authentication(&response, state)?;
        Ok(result.counter())
    }
}

/// Inject `extensions.prf = {}` into a serialized `CreationChallengeResponse` JSON.
/// Used during passkey registration to request PRF support from the authenticator.
pub fn augment_options_request_prf(options_json: &str) -> Result<String> {
    let mut root: serde_json::Value =
        serde_json::from_str(options_json).context("parse options JSON")?;
    let pk = root
        .get_mut("publicKey")
        .and_then(|v| v.as_object_mut())
        .context("options JSON missing publicKey")?;
    let extensions = pk
        .entry("extensions")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    extensions
        .as_object_mut()
        .context("extensions is not an object")?
        .insert("prf".into(), serde_json::json!({}));
    Ok(root.to_string())
}

/// Inject `extensions.prf.eval.first = <base64url(eval_salt)>` into a serialized
/// `RequestChallengeResponse` JSON. Used during authentication to request PRF output.
pub fn augment_options_with_prf_eval(options_json: &str, eval_salt: &[u8]) -> Result<String> {
    let salt_b64 = URL_SAFE_NO_PAD.encode(eval_salt);
    let mut root: serde_json::Value =
        serde_json::from_str(options_json).context("parse options JSON")?;
    let pk = root
        .get_mut("publicKey")
        .and_then(|v| v.as_object_mut())
        .context("options JSON missing publicKey")?;
    let extensions = pk
        .entry("extensions")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    extensions
        .as_object_mut()
        .context("extensions is not an object")?
        .insert(
            "prf".into(),
            serde_json::json!({ "eval": { "first": salt_b64 } }),
        );
    Ok(root.to_string())
}
