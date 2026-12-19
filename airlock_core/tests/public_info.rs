use airlock_core::{SecretType, Vault};
use anyhow::Result;
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "public-info";

#[test]
fn public_info_roundtrip_and_removed_with_alias() -> Result<()> {
    let temp = TempDir::new()?;
    let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER_PASSWORD)?;

    assert!(!vault.alias_exists("sign")?);
    vault.add_prf_secret(
        "sign",
        "SIGN_KEY_B64",
        SecretType::EnvVar,
        &[1; 12],
        &[2; 40],
        501,
    )?;
    vault.set_public_info("sign", "SIGN_KEY_B64", "ssh-ed25519", "ssh-ed25519 AAAA x")?;
    assert!(vault.alias_exists("sign")?);
    assert_eq!(
        vault.list_public_info("sign")?,
        vec![(
            "SIGN_KEY_B64".to_string(),
            "ssh-ed25519".to_string(),
            "ssh-ed25519 AAAA x".to_string()
        )]
    );

    vault.remove_secret("sign")?;
    assert!(!vault.alias_exists("sign")?);
    assert!(vault.list_public_info("sign")?.is_empty());
    Ok(())
}

#[test]
fn public_info_survives_reopen() -> Result<()> {
    let temp = TempDir::new()?;
    let db = temp.path().join("vault.db");
    {
        let vault = Vault::new_with_key(&db, MASTER_PASSWORD)?;
        vault.set_public_info("a", "K", "token32", "sha256:x")?;
    }
    let vault = Vault::new_with_key(&db, MASTER_PASSWORD)?;
    assert_eq!(vault.list_public_info("a")?.len(), 1);
    Ok(())
}
