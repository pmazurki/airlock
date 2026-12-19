use airlock_core::{SecretType, Vault};
use anyhow::Result;
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "vault-multi";

#[test]
fn vault_returns_all_entries_for_alias() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;

    vault.add_secret("bundle", SecretType::EnvVar, "ONE=1", MASTER_PASSWORD, 1000)?;
    vault.add_secret("bundle", SecretType::EnvVar, "TWO=2", MASTER_PASSWORD, 1000)?;

    let secret = vault.get_secret("bundle", MASTER_PASSWORD)?;
    assert_eq!(secret.content, "TWO=2");
    Ok(())
}

#[test]
fn vault_rejects_wrong_master_key() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;
    vault.add_secret("bundle", SecretType::EnvVar, "ONE=1", MASTER_PASSWORD, 1000)?;

    let err = vault.get_secret("bundle", "wrong-key").unwrap_err();
    assert!(err.to_string().contains("decryption failed"));
    Ok(())
}
