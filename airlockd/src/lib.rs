pub mod passkey;
pub mod process;
pub mod sealed;
pub mod secret_store;
pub mod server;

use airlock_common::AirlockPaths;
use airlock_core::Vault;
use anyhow::{Context, Result};
use keyring::Entry;
use log::{info, warn};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use nix::unistd::User;
use passkey::PasskeyManager;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::io::FromRawFd;
use std::sync::Arc;
use tokio::sync::Mutex;

use server::{AirlockServer, DaemonState};

pub async fn run() -> Result<()> {
    let paths = AirlockPaths::discover()?;
    paths.ensure_initialized()?;

    let db_path = paths.db_path().to_path_buf();
    let socket_path = paths.socket_path().to_path_buf();

    let run_dir = paths.root_dir().join("run");
    let lock_path = run_dir.join("airlockd.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("failed to open lock file {}", lock_path.display()))?;
    let lock = match Flock::lock(lock_file, FlockArg::LockExclusiveNonblock) {
        Ok(lock) => {
            info!("acquired daemon lock {}", lock_path.display());
            lock
        }
        Err((_file, Errno::EWOULDBLOCK)) => {
            anyhow::bail!("airlockd already running (lock {})", lock_path.display())
        }
        Err((_file, err)) => {
            return Err(anyhow::anyhow!(format!(
                "failed to acquire daemon lock: {err}"
            )))
        }
    };
    let _lock = lock;

    if !db_path.exists() {
        anyhow::bail!("system not initialized. Run 'airlock admin init'");
    }

    info!("loading master key from keychain");
    let master_password = load_master_key()?;
    let run_as = std::env::var("AIRLOCK_TARGET_USER")
        .unwrap_or_else(|_| std::env::var("USER").unwrap_or_else(|_| "us".into()));

    let target_user = User::from_name(&run_as)
        .context("failed to resolve target user")?
        .ok_or_else(|| anyhow::anyhow!(format!("user {run_as} not found")))?;

    info!("opening vault at {}", db_path.display());
    let vault = Vault::new_with_key(&db_path, master_password.as_str())?;
    info!("running integrity check");
    vault.integrity_check()?;
    info!("vault ready");
    let state = Arc::new(Mutex::new(DaemonState::new(
        vault,
        master_password,
        run_as,
        target_user.uid,
        target_user.gid,
    )));
    // Origin depends on the mode:
    // - AIRLOCK_LAN=1 → https://$AIRLOCK_LAN_HOST:8444 (default airlock.lan) (TLS, LAN-accessible)
    // - default     → http://localhost:8444 (no TLS, localhost only)
    let lan_mode = std::env::var("AIRLOCK_LAN")
        .map(|v| v == "1")
        .unwrap_or(false);
    let (rp_id, rp_origin) = if lan_mode {
        let host = std::env::var("AIRLOCK_LAN_HOST")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| "airlock.lan".to_string());
        let origin = format!("https://{host}:8444");
        (host, origin)
    } else {
        ("localhost".to_string(), "http://localhost:8444".to_string())
    };
    let passkey = Arc::new(
        PasskeyManager::new(&rp_id, &rp_origin)
            .map_err(|e| anyhow::anyhow!("WebAuthn Init Error: {}", e))?,
    );
    info!("listening on {}", socket_path.display());
    let server = AirlockServer::new(socket_path, state.clone(), Some(passkey));
    server.run().await
}

fn load_master_key() -> Result<String> {
    if let Ok(fd_str) = std::env::var("AIRLOCK_MASTER_KEY_FD") {
        let fd: i32 = fd_str
            .parse()
            .context("invalid AIRLOCK_MASTER_KEY_FD value (must be integer)")?;
        // Safety: provided FD must be valid; ownership transferred for immediate read.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let mut buf = String::new();
        file.read_to_string(&mut buf)
            .context("failed to read from master key fd")?;
        return Ok(buf.trim_end_matches('\n').to_owned());
    }

    let entry =
        Entry::new("airlock", "master_key").context("failed to access system keychain entry")?;
    match entry.get_password() {
        Ok(password) => Ok(password),
        Err(err) => {
            warn!("keychain lookup failed: {}", err);
            Err(err).context("system not initialized. Run 'airlock admin init'")
        }
    }
}
