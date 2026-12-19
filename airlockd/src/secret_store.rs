use std::collections::HashMap;
use std::process::Command;

use airlock_common::parse_env_pair;
use airlock_core::error::AirlockError;
use airlock_core::models::SecretType;
use airlock_core::Vault;
use log::{debug, info, warn};
use zeroize::Zeroize;

pub struct SecretStore<'a> {
    vault: &'a Vault,
    master_key: &'a str,
}

impl<'a> SecretStore<'a> {
    pub fn new(vault: &'a Vault, master_key: &'a str) -> Self {
        Self { vault, master_key }
    }

    pub fn get_decrypted_secrets(
        &self,
        alias: &str,
    ) -> Result<HashMap<String, String>, AirlockError> {
        // First try local vault secrets
        let has_local = self.vault.get_ciphertext_len(alias).is_ok();
        let has_op = self.vault.has_op_refs(alias)?;
        let has_op_secrets = self.vault.has_op_secrets(alias)?;
        let has_keychain = self.vault.has_keychain_refs(alias)?;

        if !has_local && !has_op && !has_op_secrets && !has_keychain {
            return Err(AirlockError::SecretNotFound(alias.to_string()));
        }

        let mut envs = HashMap::new();

        // Local vault secrets
        if has_local {
            debug!("decrypting local secrets for alias '{}'", alias);
            let raw_len = self.vault.get_ciphertext_len(alias)?;
            info!("Found {} raw bytes for secret in DB", raw_len);
            let secrets = self.vault.get_secrets(alias, self.master_key)?;
            for secret in secrets {
                if secret.content.is_empty() {
                    warn!(
                        "decrypted secret for alias '{}' key '{}' is empty",
                        alias, secret.key
                    );
                }
                match secret.secret_type {
                    SecretType::EnvVar => {
                        if secret.key != alias {
                            let value = secret.content.clone();
                            if envs.insert(secret.key.clone(), value).is_some() {
                                warn!(
                                    "duplicate secret key '{}' for alias '{}'",
                                    secret.key, alias
                                );
                            }
                            continue;
                        }
                        if let Ok(map) =
                            serde_json::from_str::<HashMap<String, String>>(&secret.content)
                        {
                            for (key, value) in map {
                                if envs.insert(key.clone(), value).is_some() {
                                    warn!("duplicate secret key '{}' for alias '{}'", key, alias);
                                }
                            }
                            continue;
                        }
                        let (key, value) = parse_env_pair(&secret.key, &secret.content);
                        if envs.insert(key.clone(), value).is_some() {
                            warn!("duplicate secret key '{}' for alias '{}'", key, alias);
                        }
                    }
                    SecretType::File | SecretType::SshKey => {
                        let (key, value) = parse_env_pair(&secret.key, &secret.content);
                        if value.is_empty() {
                            warn!("value for key '{}' is empty (alias '{}')", key, alias);
                        }
                        if envs.insert(key.clone(), value).is_some() {
                            warn!("duplicate secret key '{}' for alias '{}'", key, alias);
                        }
                    }
                }
            }
        }

        // Hidden 1Password imported secrets (encrypted in op_secrets table)
        if has_op_secrets {
            debug!(
                "decrypting imported 1Password secrets for alias '{}'",
                alias
            );
            let op_secrets = self.vault.get_op_secrets(alias, self.master_key)?;
            let count = op_secrets.len();
            for (env_key, value) in op_secrets {
                if envs.insert(env_key.clone(), value).is_some() {
                    warn!(
                        "imported 1Password secret overrides key '{}' for alias '{}'",
                        env_key, alias
                    );
                }
            }
            info!(
                "decrypted {} imported 1Password secrets for alias '{}'",
                count, alias
            );
        }

        // 1Password proxy references (ephemeral — fetched on demand, never persisted)
        if has_op {
            debug!("fetching 1Password secrets for alias '{}'", alias);
            let op_refs = self.vault.get_op_refs_by_alias(alias)?;
            for op_ref in &op_refs {
                match op_read(&op_ref.op_reference) {
                    Ok(mut value) => {
                        let trimmed = value.trim().to_string();
                        value.zeroize();
                        if envs.insert(op_ref.env_key.clone(), trimmed).is_some() {
                            warn!(
                                "1Password ref overrides key '{}' for alias '{}'",
                                op_ref.env_key, alias
                            );
                        }
                    }
                    Err(err) => {
                        warn!(
                            "failed to fetch 1Password ref '{}' for alias '{}': {}",
                            op_ref.op_reference, alias, err
                        );
                        return Err(err);
                    }
                }
            }
            info!(
                "fetched {} 1Password secrets for alias '{}'",
                op_refs.len(),
                alias
            );
        }

        // macOS Keychain references (ephemeral — read on demand, not stored)
        if has_keychain {
            debug!("fetching Keychain secrets for alias '{}'", alias);
            let kc_refs = self.vault.get_keychain_refs_by_alias(alias)?;
            for kc in &kc_refs {
                // H1: this branch comes LAST, so without this check it would silently overwrite a secret
                // from the vault or from 1Password — i.e. the weakest-authenticated source
                // would win over the strongest.
                if envs.contains_key(&kc.env_key) {
                    // wipe what we've already decrypted before bailing out (M10)
                    for v in envs.values_mut() {
                        v.zeroize();
                    }
                    return Err(AirlockError::TierConflict(format!(
                        "alias '{}': key '{}' is already provided by a stronger source; a Keychain reference cannot overwrite it",
                        alias, kc.env_key
                    )));
                }
                match airlock_core::keychain::read_secret(
                    &kc.kind,
                    &kc.service,
                    &kc.account,
                    kc.fingerprint.as_deref(),
                ) {
                    Ok(mut value) => {
                        if value.is_empty() {
                            warn!(
                                "Keychain returned an empty value for '{}' (alias '{}')",
                                kc.env_key, alias
                            );
                        }
                        envs.insert(kc.env_key.clone(), std::mem::take(&mut value));
                    }
                    Err(err) => {
                        warn!(
                            "failed to fetch Keychain ref (service '{}') for alias '{}': {}",
                            kc.service, alias, err
                        );
                        for v in envs.values_mut() {
                            v.zeroize();
                        }
                        return Err(err);
                    }
                }
            }
            info!(
                "fetched {} Keychain secrets for alias '{}'",
                kc_refs.len(),
                alias
            );
        }

        debug!(
            "resolved {} keys for alias '{}': {:?}",
            envs.len(),
            alias,
            envs.keys().collect::<Vec<_>>()
        );
        Ok(envs)
    }
}

/// Fetch a secret from the macOS Keychain. Never written to disk.
///
/// The value comes back via **stdout**, so it is not visible in `ps` (argv contains only
/// the service and account names). The call may trigger the system Keychain ACL prompt —
/// this is intentional; it is a second, independent gate.
/// Fetch a single secret from 1Password CLI. Never persisted to disk.
fn op_read(reference: &str) -> Result<String, AirlockError> {
    debug!("op read '{}'", reference);
    let output = Command::new("op")
        .args(["read", reference])
        .output()
        .map_err(|err| AirlockError::OpCliError(format!("failed to execute `op read`: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AirlockError::OpCliError(format!(
            "`op read {reference}` failed: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}
