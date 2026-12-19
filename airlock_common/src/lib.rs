use anyhow::{anyhow, Context, Result};
use directories::BaseDirs;
use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};

/// Parse an environment variable string in the format "KEY=value".
/// Returns (key, value) tuple. If no '=' is found or key is empty, returns (alias, content).
pub fn parse_env_pair(alias: &str, content: &str) -> (String, String) {
    if let Some((key, value)) = content.split_once('=') {
        let key = key.trim();
        if !key.is_empty() {
            return (key.to_string(), value.to_string());
        }
    }
    (alias.to_string(), content.to_string())
}

#[cfg(test)]
mod tests {
    use super::parse_env_pair;

    #[test]
    fn parse_env_pair_splits_key_value() {
        let (key, value) = parse_env_pair("fallback", "DB_USER=alice");
        assert_eq!(key, "DB_USER");
        assert_eq!(value, "alice");
    }

    #[test]
    fn parse_env_pair_falls_back_to_alias_on_empty_key() {
        let (key, value) = parse_env_pair("alias", "=value");
        assert_eq!(key, "alias");
        assert_eq!(value, "=value");
    }

    #[test]
    fn parse_env_pair_trims_key_whitespace() {
        let (key, value) = parse_env_pair("alias", " KEY =value");
        assert_eq!(key, "KEY");
        assert_eq!(value, "value");
    }

    #[test]
    fn parse_env_pair_handles_no_equals() {
        let (key, value) = parse_env_pair("myalias", "just_content");
        assert_eq!(key, "myalias");
        assert_eq!(value, "just_content");
    }
}

#[derive(Debug, Clone)]
pub struct AirlockPaths {
    root: PathBuf,
    run_dir: PathBuf,
    store_dir: PathBuf,
    socket_path: PathBuf,
    db_path: PathBuf,
}

impl AirlockPaths {
    pub fn discover() -> Result<Self> {
        let root = resolve_root_dir()?;
        let run_dir = root.join("run");
        let store_dir = root.join("store");
        let socket_path = run_dir.join("airlock.sock");
        let db_path = store_dir.join("vault.db");

        Ok(Self {
            root,
            run_dir,
            store_dir,
            socket_path,
            db_path,
        })
    }

    pub fn ensure_initialized(&self) -> Result<()> {
        ensure_dir(&self.root)?;
        ensure_dir(&self.run_dir)?;
        ensure_dir(&self.store_dir)?;
        Ok(())
    }

    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

fn resolve_root_dir() -> Result<PathBuf> {
    let base = BaseDirs::new().ok_or_else(|| anyhow!("unable to determine home directory"))?;

    #[cfg(target_os = "macos")]
    {
        Ok(base
            .home_dir()
            .join("Library")
            .join("Application Support")
            .join("airlock"))
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(base.home_dir().join(".airlock"))
    }
}

fn ensure_dir(path: &Path) -> Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("failed to create directory {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    }

    Ok(())
}
