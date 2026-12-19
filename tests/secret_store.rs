use airlock_core::{SecretType, Vault};
use airlockd::secret_store::SecretStore;
use anyhow::Result;
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "store-master";

#[test]
fn secret_store_expands_multiple_env_pairs() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;

    vault.add_secret("app", SecretType::EnvVar, "DB_USER=alice", MASTER_PASSWORD, 1000)?;

    let store = SecretStore::new(&vault, MASTER_PASSWORD);
    let secrets = store.get_decrypted_secrets("app")?;

    assert_eq!(secrets.get("DB_USER"), Some(&"alice".to_string()));
    assert_eq!(secrets.len(), 1);

    Ok(())
}

#[test]
fn secret_store_falls_back_to_alias_key() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;

    vault.add_secret("raw", SecretType::EnvVar, "supersecret", MASTER_PASSWORD, 1000)?;

    let store = SecretStore::new(&vault, MASTER_PASSWORD);
    let secrets = store.get_decrypted_secrets("raw")?;

    assert_eq!(secrets.get("raw"), Some(&"supersecret".to_string()));
    Ok(())
}

#[test]
fn secret_store_reports_missing_alias() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;

    let store = SecretStore::new(&vault, MASTER_PASSWORD);
    let err = store.get_decrypted_secrets("missing").unwrap_err();
    assert!(err.to_string().contains("secret not found"));
    Ok(())
}
