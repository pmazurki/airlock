use airlock_common::AirlockPaths;
use airlock_core::{ClientRequest, DaemonResponse, SecretType, Vault};
use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use clap::{Args, Parser, Subcommand};
use env_logger::Env;
use keyring::Entry;
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags, SockaddrStorage};
use prettytable::{row, Table};
use rand::rngs::OsRng;
use rand::RngCore;
use rcgen::generate_simple_self_signed;
use rpassword::prompt_password;
use std::fs;
use std::io::IoSlice;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::signal;
use tokio::sync::oneshot;
use tokio::sync::Mutex;
use tokio::time::{sleep, Duration, Instant};
use tower_http::services::ServeDir;

mod webpush;

#[derive(Parser)]
#[command(name = "airlock")]
#[command(about = "AIRLOCK - Secure secret injection for AI-safe workflows")]
#[command(version)]
#[command(after_help = r#"EXAMPLES:
  airlock run my-api -- curl https://api.example.com
  airlock admin seal db-prod EnvVar DB_PASSWORD
  airlock admin approve 42 --for 5m
  airlock admin status

SECURITY:
  Secrets are encrypted with XChaCha20-Poly1305 and require
  passkey (Touch ID/Face ID) approval before injection.

For more info: https://github.com/pmazurki/airlock"#)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Request the daemon to launch a process with injected secrets.
    Run(RunArgs),
    /// Show resolved AIRLOCK paths.
    Paths,
    /// Administrative operations such as approving or sealing secrets.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// 1Password proxy integration (ephemeral references, no local secrets).
    Op {
        #[command(subcommand)]
        command: OpCommand,
    },
    /// macOS Keychain integration (ephemeral references, no copy of the secret).
    Keychain {
        #[command(subcommand)]
        command: KeychainCommand,
    },
    /// Run the persistent approval bridge (LAN): SSE notifications + browser Touch ID.
    Bridge {
        #[command(subcommand)]
        command: BridgeCommand,
    },
}

#[derive(Subcommand)]
enum BridgeCommand {
    /// Serve the persistent approval listener on $AIRLOCK_LAN_HOST:8444 (LAN mode).
    Serve,
}

#[derive(Args)]
struct RunArgs {
    /// Alias of the secret stored in the vault.
    alias: String,
    /// Command to execute (first argument must be the executable).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Initialize the vault and store the master key in Keychain.
    Init,
    /// Approve a pending request.
    Approve {
        /// Identifier of the queued request.
        request_id: u64,
        /// Optional session duration (e.g. 5m, 1h). When set, the approval is cached
        /// for this exact command (same alias, user and arguments) only.
        #[arg(long = "for")]
        ttl: Option<String>,
    },
    /// Revoke cached approval sessions.
    Revoke {
        /// Optional alias to revoke; omit to clear all sessions.
        alias: Option<String>,
    },
    /// Show active approval sessions.
    Status,
    /// List stored secret aliases and metadata.
    Ls,
    /// Inspect metadata for a specific alias.
    Inspect {
        /// Alias to inspect.
        alias: String,
    },
    /// Remove a secret by alias.
    Rm {
        /// Alias to remove.
        alias: String,
    },
    /// Seal a local secret file directly into the vault (requires DB access).
    Seal {
        /// Alias under which the secret will be stored.
        alias: String,
        /// Type of the secret (EnvVar, File, SSHKey).
        #[arg(value_parser = parse_secret_type)]
        secret_type: SecretType,
        /// EnvVar key name or path to a secret file, depending on the type.
        source: String,
    },
    /// Register a passkey for administrative approvals.
    RegisterPasskey {
        /// Friendly alias to associate with the new credential.
        alias: String,
        /// Request WebAuthn PRF support — required for Tier C zero-knowledge secrets.
        #[arg(long, default_value_t = false)]
        prf: bool,
    },
    /// Seal a secret using WebAuthn PRF (Tier C zero-knowledge). Value entered in browser.
    SealPrf {
        /// Alias under which the secret will be stored.
        alias: String,
        /// Environment-variable key name (or file path for type=File).
        key: String,
        /// Secret type: EnvVar | File | SshKey
        #[arg(long, default_value = "EnvVar")]
        secret_type: String,
    },
    /// Generate a secret in the browser and seal it as Tier C — nobody ever sees the value.
    ///
    /// Creates a request awaiting approval (push / panel / `admin approve`). After Touch ID
    /// the browser generates the value, encrypts it under the passkey and hands the daemon only
    /// the ciphertext + the public part. Only the public part goes to stdout
    /// (an `ssh-ed25519 …` line or the `sha256:…` fingerprint of a token). Does not overwrite an alias.
    Generate {
        /// New alias (must not exist).
        alias: String,
        /// Environment variable name under which `airlock run` will inject the value.
        #[arg(long = "env")]
        key: String,
        /// Kind: `ssh-ed25519` (value = base64 OpenSSH key) | `token32` (32 B base64url).
        #[arg(long, default_value = "ssh-ed25519")]
        kind: String,
    },
    /// Print the public part of a generated secret (`KEY<TAB>kind<TAB>public`).
    Pubkey {
        /// Alias.
        alias: String,
    },
    /// Migrate existing Tier A secrets to PRF zero-knowledge (Tier C). One-way operation.
    MigrateToPrf {
        /// Alias to migrate.
        alias: String,
    },
    /// Recover PRF secrets using a recovery code (after losing the passkey).
    RecoverPrf {
        /// Alias whose PRF secrets should be re-keyed.
        alias: String,
    },
    /// Add a second passkey PRF wrap to existing PRF secrets (backup credential).
    AddRecoveryPasskey {
        /// Alias whose PRF secrets should be wrapped under an additional passkey.
        alias: String,
    },
    /// Export secrets to an encrypted file (Argon2id + XChaCha20-Poly1305).
    ///
    /// One passkey approval for all Tier A aliases + Touch ID (unseal) for each Tier C
    /// alias. No aliases = the whole vault. 1Password/Keychain references are skipped.
    Export {
        /// Output file (recommended extension .airlock-export). Does not overwrite without --force.
        file: PathBuf,
        /// Aliases to export (all by default).
        aliases: Vec<String>,
        /// Overwrite an existing file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Import from an .airlock-export file (one passkey approval; stored as Tier A).
    ///
    /// Aliases that were Tier C in the source can be moved straight under this machine's
    /// passkey with --migrate-prf (requires the bridge on :8444 to be stopped).
    Import {
        /// The .airlock-export file.
        file: PathBuf,
        /// Import only these aliases (all from the file by default).
        aliases: Vec<String>,
        /// Show the contents (aliases, keys, lengths) and write nothing.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Replace existing aliases (also deletes their 1Password/Keychain references).
        #[arg(long, default_value_t = false)]
        overwrite: bool,
        /// After import, run migrate-to-prf for aliases that were Tier C in the source.
        #[arg(long, default_value_t = false)]
        migrate_prf: bool,
        /// Do not ask for confirmation (the password is required anyway).
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// Generate (if needed) and print the path to the LAN-mode TLS certificate.
    /// Install this cert as trusted on remote devices (laptop/phone) for https://$AIRLOCK_LAN_HOST:8444.
    LanCert,
}

#[derive(Subcommand)]
enum KeychainCommand {
    /// Bind an alias to a macOS Keychain entry (we store a reference, not the password).
    ///
    /// The secret is read only at `airlock run` and never touches disk. Mind the tier:
    /// as with the 1Password proxy, the value is readable by the daemon without Touch ID —
    /// the gate remains approval of `run` itself. Tier C secrets are stronger.
    Add {
        /// Alias in airlock (used with `airlock run <alias>`).
        alias: String,
        /// Environment variable name injected into the command, e.g. EXAMPLE_PASS.
        env_key: String,
        /// Service: host for `internet` (e.g. portal.example.com), name for `generic`.
        #[arg(long)]
        service: String,
        /// Account/login in the Keychain. Required — matching on the service alone
        /// would let any process plant its own entry and hijack the read.
        #[arg(long)]
        account: String,
        /// Entry kind: `internet` (Safari passwords, default) or `generic`.
        #[arg(long, default_value = "internet")]
        kind: String,
    },
    /// List configured Keychain references (without values).
    Ls,
    /// Remove the alias's link to the Keychain.
    Rm {
        /// Alias to remove.
        alias: String,
    },
}

#[derive(Subcommand)]
enum OpCommand {
    /// Interactive setup: add 1Password secrets to an alias (encrypted locally).
    Add {
        /// Alias in airlock (used with `airlock run <alias>`).
        alias: String,
    },
    /// List configured 1Password references.
    Ls,
    /// Remove 1Password integration for an alias.
    Rm {
        /// Alias to remove.
        alias: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = env_logger::Builder::from_env(Env::default().default_filter_or("info"))
        .target(env_logger::Target::Stderr)
        .try_init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Run(args) => handle_run(args).await?,
        Commands::Paths => handle_paths()?,
        Commands::Admin { command } => match command {
            AdminCommand::Init => handle_init().await?,
            AdminCommand::Approve { request_id, ttl } => handle_approve(request_id, ttl).await?,
            AdminCommand::Revoke { alias } => handle_revoke(alias).await?,
            AdminCommand::Status => handle_status().await?,
            AdminCommand::Ls => handle_list().await?,
            AdminCommand::Inspect { alias } => handle_inspect(alias).await?,
            AdminCommand::Rm { alias } => handle_remove(alias).await?,
            AdminCommand::Seal {
                alias,
                secret_type,
                source,
            } => handle_seal(&alias, secret_type, &source)?,
            AdminCommand::RegisterPasskey { alias, prf } => {
                handle_register_passkey(alias, prf).await?
            }
            AdminCommand::SealPrf {
                alias,
                key,
                secret_type,
            } => handle_seal_prf(alias, key, secret_type).await?,
            AdminCommand::Generate { alias, key, kind } => {
                handle_generate(alias, key, kind).await?
            }
            AdminCommand::Pubkey { alias } => handle_pubkey(alias).await?,
            AdminCommand::MigrateToPrf { alias } => handle_migrate_to_prf(alias).await?,
            AdminCommand::RecoverPrf { alias } => handle_recover_prf(alias).await?,
            AdminCommand::AddRecoveryPasskey { alias } => {
                handle_add_recovery_passkey(alias).await?
            }
            AdminCommand::LanCert => handle_lan_cert()?,
            AdminCommand::Export {
                file,
                aliases,
                force,
            } => handle_export(file, aliases, force).await?,
            AdminCommand::Import {
                file,
                aliases,
                dry_run,
                overwrite,
                migrate_prf,
                yes,
            } => handle_import(file, aliases, dry_run, overwrite, migrate_prf, yes).await?,
        },
        Commands::Keychain { command } => match command {
            KeychainCommand::Add {
                alias,
                env_key,
                service,
                account,
                kind,
            } => handle_keychain_add(&alias, &env_key, &service, &account, &kind).await?,
            KeychainCommand::Ls => handle_keychain_ls().await?,
            KeychainCommand::Rm { alias } => handle_keychain_rm(&alias).await?,
        },
        Commands::Op { command } => match command {
            OpCommand::Add { alias } => handle_op_add_interactive(&alias)?,
            OpCommand::Ls => handle_op_list().await?,
            OpCommand::Rm { alias } => handle_op_rm(&alias).await?,
        },
        Commands::Bridge { command } => match command {
            BridgeCommand::Serve => handle_bridge_serve().await?,
        },
    }

    Ok(())
}

async fn handle_run(args: RunArgs) -> Result<()> {
    if args.command.is_empty() {
        anyhow::bail!("provide at least one command argument (executable) after --");
    }
    let request = ClientRequest::Run {
        alias: args.alias,
        args: args.command,
    };
    let mut stream = connect_daemon(true)?;
    send_request(&mut stream, &request).await?;

    let mut request_id: Option<u64> = None;
    loop {
        tokio::select! {
            resp = read_response(&mut stream) => {
                match resp? {
                    DaemonResponse::Ok { message } => {
                        eprintln!("{message}");
                        return Ok(());
                    }
                    DaemonResponse::Output { data } => {
                        print!("{data}");
                    }
                    DaemonResponse::Pending {
                        request_id: id,
                        needs_approval,
                    } => {
                        request_id = Some(id);
                        if needs_approval {
                            eprintln!("⏳ Awaiting passkey approval for request #{id}...");
                            if bridge_lan_mode() {
                                eprintln!("   🔔 Tap the notification on your other device → Touch ID (LAN listener on port 8444).");
                                eprintln!("   (timeout 10 min — without approval run will return an error)");
                            } else {
                                eprintln!("   Run: airlock admin approve {id} --for 30m");
                            }
                        } else {
                            eprintln!("✓ Session active for request #{id}. Launching...");
                        }
                    }
                    DaemonResponse::Challenge { label, .. } => {
                        eprintln!("🔐 Passkey required: {label}");
                        eprintln!("   Use 'airlock admin approve <id>' to authorize.");
                    }
                    DaemonResponse::MetadataList { .. }
                    | DaemonResponse::Metadata { .. }
                    | DaemonResponse::SessionList { .. }
                    | DaemonResponse::OpRefList { .. }
            | DaemonResponse::KeychainRefList { .. }
                    | DaemonResponse::Event { .. }
            | DaemonResponse::Notice { .. } => {}
                    DaemonResponse::Error { code, msg } => {
                        anyhow::bail!(format_daemon_error(code, &msg));
                    }
                }
            }
            _ = signal::ctrl_c() => {
                if let Some(id) = request_id {
                    eprintln!("Forwarding SIGINT to request #{id}...");
                    if let Err(err) = send_signal(id, "SIGINT").await {
                        eprintln!("Failed to forward SIGINT: {err}");
                    }
                } else {
                    eprintln!("SIGINT received before request id was issued.");
                }
            }
        }
    }
}

async fn handle_approve(request_id: u64, ttl: Option<String>) -> Result<()> {
    let ttl_secs = if let Some(spec) = ttl {
        Some(parse_duration_spec(&spec)?.as_secs())
    } else {
        None
    };
    let mut payload = serde_json::Map::new();
    payload.insert("request_id".into(), serde_json::json!(request_id));
    if let Some(secs) = ttl_secs {
        payload.insert("ttl_secs".into(), serde_json::json!(secs));
    }
    let payload = serde_json::Value::Object(payload).to_string().into_bytes();
    let request = ClientRequest::AdminAction {
        command: "approve".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                label,
                token,
                options,
                mode,
                data,
            } => {
                eprintln!("{label}");
                if mode == "seal" {
                    // `admin generate`: the browser generates the value and seals it.
                    let seal_submit =
                        run_ephemeral_webauthn_bridge(&label, &options, &mode, data).await?;
                    let payload = serde_json::json!({
                        "token": token,
                        "seal_submit": seal_submit,
                    })
                    .to_string()
                    .into_bytes();
                    let complete = ClientRequest::AdminAction {
                        command: "submit_seal".into(),
                        payload,
                    };
                    send_request(&mut stream, &complete).await?;
                } else if mode == "unseal" {
                    // PRF path: browser decrypts secrets, seals them in SalsaBox.
                    let unseal_submit =
                        run_ephemeral_webauthn_bridge(&label, &options, &mode, data).await?;
                    let payload = serde_json::json!({
                        "token": token,
                        "unseal_submit": unseal_submit,
                    })
                    .to_string()
                    .into_bytes();
                    let complete = ClientRequest::AdminAction {
                        command: "submit_unseal".into(),
                        payload,
                    };
                    send_request(&mut stream, &complete).await?;
                } else {
                    // Tier A: plain passkey authentication.
                    let credential =
                        run_ephemeral_webauthn_bridge(&label, &options, &mode, None).await?;
                    let payload = serde_json::json!({
                        "token": token,
                        "credential": credential,
                    })
                    .to_string()
                    .into_bytes();
                    let complete = ClientRequest::AdminAction {
                        command: "submit_passkey_approval".into(),
                        payload,
                    };
                    send_request(&mut stream, &complete).await?;
                }
            }
            DaemonResponse::Output { data } => {
                print!("{data}");
            }
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                if code == 412 {
                    anyhow::bail!(
                        "no administrators registered. Run 'airlock admin register-passkey'"
                    );
                }
                anyhow::bail!(format_daemon_error(code, &msg))
            }
            DaemonResponse::Pending { .. } => {}
            DaemonResponse::MetadataList { .. }
            | DaemonResponse::Metadata { .. }
            | DaemonResponse::SessionList { .. }
            | DaemonResponse::OpRefList { .. }
            | DaemonResponse::KeychainRefList { .. }
            | DaemonResponse::Event { .. }
            | DaemonResponse::Notice { .. } => {}
        }
    }
}

async fn handle_list() -> Result<()> {
    let request = ClientRequest::AdminAction {
        command: "list_secrets".into(),
        payload: Vec::new(),
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::MetadataList { entries } => {
                let mut table = Table::new();
                table.add_row(row!["Alias", "Type", "Protection", "Created At", "UID"]);
                for entry in entries {
                    table.add_row(row![
                        entry.alias,
                        entry.secret_type.to_string(),
                        entry.protection,
                        entry.created_at,
                        entry.created_by_uid
                    ]);
                }
                table.printstd();
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_inspect(alias: String) -> Result<()> {
    let payload = serde_json::json!({ "alias": alias })
        .to_string()
        .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "inspect_secret".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Metadata { entry } => {
                let mut table = Table::new();
                table.add_row(row!["Alias", "Type", "Protection", "Created At", "UID"]);
                table.add_row(row![
                    entry.alias,
                    entry.secret_type.to_string(),
                    entry.protection,
                    entry.created_at,
                    entry.created_by_uid
                ]);
                table.printstd();
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_remove(alias: String) -> Result<()> {
    let payload = serde_json::json!({ "alias": alias })
        .to_string()
        .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "remove_secret".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_revoke(alias: Option<String>) -> Result<()> {
    let payload = if let Some(alias) = alias {
        serde_json::json!({ "alias": alias })
            .to_string()
            .into_bytes()
    } else {
        Vec::new()
    };
    let request = ClientRequest::AdminAction {
        command: "revoke_session".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_status() -> Result<()> {
    let request = ClientRequest::AdminAction {
        command: "status_sessions".into(),
        payload: Vec::new(),
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::SessionList { sessions } => {
                let mut table = Table::new();
                table.add_row(row!["Alias", "UID", "Command", "Expires In (s)"]);
                for session in sessions {
                    table.add_row(row![
                        session.alias,
                        session.uid,
                        session.command,
                        session.expires_in_secs
                    ]);
                }
                table.printstd();
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

fn handle_op_add_interactive(alias: &str) -> Result<()> {
    use std::io::{self, BufRead, Write};

    let paths = AirlockPaths::discover()?;
    paths.ensure_initialized()?;
    let db_path = paths.db_path().to_path_buf();
    if !db_path.exists() {
        anyhow::bail!("system not initialized. Run 'airlock admin init'");
    }
    let master_password = load_master_key()?;
    let vault = Vault::new_with_key(&db_path, &master_password)?;

    // Check op CLI is available
    let check = std::process::Command::new("op").arg("--version").output();
    if check.is_err() || !check.unwrap().status.success() {
        anyhow::bail!(
            "1Password CLI (`op`) not found. Install: https://developer.1password.com/docs/cli/"
        );
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    eprintln!("Setting up 1Password integration for alias '{alias}'\n");

    // Step 1: List vaults
    eprintln!("Connecting to 1Password...");
    let output = std::process::Command::new("op")
        .args(["vault", "list", "--format=json"])
        .output()
        .context("failed to list 1Password vaults")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("op vault list failed: {stderr}");
    }
    let vaults: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
    if vaults.is_empty() {
        anyhow::bail!("no vaults found in 1Password");
    }

    eprintln!("\nVaults:");
    for (i, v) in vaults.iter().enumerate() {
        let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        eprintln!("  {}) {}", i + 1, name);
    }
    eprint!("Choose vault [1]: ");
    stdout.flush()?;
    let mut choice = String::new();
    stdin.lock().read_line(&mut choice)?;
    let vault_idx = if choice.trim().is_empty() {
        0
    } else {
        choice
            .trim()
            .parse::<usize>()
            .unwrap_or(1)
            .saturating_sub(1)
    };
    let vault_id = vaults
        .get(vault_idx)
        .and_then(|v| v.get("id").and_then(|n| n.as_str()))
        .ok_or_else(|| anyhow::anyhow!("invalid vault selection"))?;
    let vault_name = vaults[vault_idx]
        .get("name")
        .and_then(|n| n.as_str())
        .unwrap_or("?");

    // Step 2: List items in vault
    let output = std::process::Command::new("op")
        .args(["item", "list", "--vault", vault_id, "--format=json"])
        .output()
        .context("failed to list items")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("op item list failed: {stderr}");
    }
    let items: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
    if items.is_empty() {
        anyhow::bail!("no items found in vault '{vault_name}'");
    }

    eprintln!("\nItems in {vault_name}:");
    for (i, item) in items.iter().enumerate() {
        let title = item.get("title").and_then(|n| n.as_str()).unwrap_or("?");
        let cat = item.get("category").and_then(|n| n.as_str()).unwrap_or("");
        eprintln!("  {}) {} [{}]", i + 1, title, cat);
    }
    eprint!("Choose item [1]: ");
    stdout.flush()?;
    let mut choice = String::new();
    stdin.lock().read_line(&mut choice)?;
    let item_idx = if choice.trim().is_empty() {
        0
    } else {
        choice
            .trim()
            .parse::<usize>()
            .unwrap_or(1)
            .saturating_sub(1)
    };
    let item_id = items
        .get(item_idx)
        .and_then(|v| v.get("id").and_then(|n| n.as_str()))
        .ok_or_else(|| anyhow::anyhow!("invalid item selection"))?;
    let item_title = items[item_idx]
        .get("title")
        .and_then(|n| n.as_str())
        .unwrap_or("?");

    // Step 3: Get item fields
    let output = std::process::Command::new("op")
        .args(["item", "get", item_id, "--format=json"])
        .output()
        .context("failed to get item details")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("op item get failed: {stderr}");
    }
    let item_detail: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let fields = item_detail
        .get("fields")
        .and_then(|f| f.as_array())
        .ok_or_else(|| anyhow::anyhow!("no fields found in item"))?;

    // Filter to fields that have a value
    let useful_fields: Vec<&serde_json::Value> = fields
        .iter()
        .filter(|f| {
            let val = f.get("value").and_then(|v| v.as_str()).unwrap_or("");
            let label = f.get("label").and_then(|l| l.as_str()).unwrap_or("");
            !val.is_empty() && !label.is_empty()
        })
        .collect();

    if useful_fields.is_empty() {
        anyhow::bail!("no fields with values found in '{item_title}'");
    }

    eprintln!("\nFields in {item_title}:");
    for (i, f) in useful_fields.iter().enumerate() {
        let label = f.get("label").and_then(|l| l.as_str()).unwrap_or("?");
        let val = f.get("value").and_then(|v| v.as_str()).unwrap_or("");
        let preview = if val.len() > 4 {
            format!("{}****", &val[..4])
        } else {
            "****".to_string()
        };
        eprintln!("  {}) {} = {}", i + 1, label, preview);
    }
    eprint!("Select fields (comma-separated, * for all): ");
    stdout.flush()?;
    let mut choice = String::new();
    stdin.lock().read_line(&mut choice)?;
    let choice = choice.trim();

    let selected_indices: Vec<usize> = if choice == "*" {
        (0..useful_fields.len()).collect()
    } else {
        choice
            .split(',')
            .filter_map(|s| s.trim().parse::<usize>().ok().map(|n| n.saturating_sub(1)))
            .filter(|&i| i < useful_fields.len())
            .collect()
    };

    if selected_indices.is_empty() {
        eprintln!("No fields selected.");
        return Ok(());
    }

    // Step 4: Map fields to env var names and store
    let mut count = 0u32;
    for &idx in &selected_indices {
        let field = useful_fields[idx];
        let label = field.get("label").and_then(|l| l.as_str()).unwrap_or("?");
        let value = field.get("value").and_then(|v| v.as_str()).unwrap_or("");
        let field_id = field.get("id").and_then(|v| v.as_str()).unwrap_or(label);

        // Suggest env var name: uppercase + underscores
        let suggested = label.to_uppercase().replace([' ', '-', '.'], "_");
        eprint!("Env var for '{}' [{}]: ", label, suggested);
        stdout.flush()?;
        let mut env_key = String::new();
        stdin.lock().read_line(&mut env_key)?;
        let env_key = env_key.trim();
        let env_key = if env_key.is_empty() {
            &suggested
        } else {
            env_key
        };

        let op_ref = format!("op://{}/{}/{}", vault_name, item_title, field_id);

        vault.store_op_secret(alias, env_key, &op_ref, value, &master_password)?;
        count += 1;
    }

    eprintln!(
        "\n✅ {} secret(s) encrypted and stored. `airlock run {}` ready.",
        count, alias
    );
    Ok(())
}

async fn handle_op_list() -> Result<()> {
    let request = ClientRequest::AdminAction {
        command: "op_list".into(),
        payload: Vec::new(),
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::OpRefList { refs } => {
                if refs.is_empty() {
                    eprintln!("No 1Password references configured.");
                } else {
                    let mut table = Table::new();
                    table.add_row(row!["Alias", "Env Key", "1Password Reference", "Created"]);
                    for r in refs {
                        table.add_row(row![r.alias, r.env_key, r.op_reference, r.created_at]);
                    }
                    table.printstd();
                }
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_op_rm(alias: &str) -> Result<()> {
    let payload = serde_json::json!({ "alias": alias })
        .to_string()
        .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "op_remove".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_keychain_add(
    alias: &str,
    env_key: &str,
    service: &str,
    account: &str,
    kind: &str,
) -> Result<()> {
    // Fetch the fingerprint BEFORE saving: it also verifies the entry exists
    // and is reachable, so the error surfaces now rather than at `run`.
    let fingerprint = airlock_core::keychain::fingerprint(kind, service, account)?;
    let payload = serde_json::json!({
        "alias": alias,
        "env_key": env_key,
        "service": service,
        "account": account,
        "kind": kind,
        "fingerprint": fingerprint,
    })
    .to_string()
    .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "keychain_add".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                eprintln!("  Pinned to creation date {fingerprint} — a substituted entry will be rejected.");
                eprintln!(
                    "  Tier note: the value is readable by the daemon without Touch ID\n  \
                      (like the 1Password proxy); the gate remains approval of `airlock run {alias}`."
                );
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_keychain_ls() -> Result<()> {
    let request = ClientRequest::AdminAction {
        command: "keychain_list".into(),
        payload: Vec::new(),
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::KeychainRefList { refs } => {
                if refs.is_empty() {
                    eprintln!("No Keychain references.");
                } else {
                    let mut table = Table::new();
                    table.add_row(row![
                        "Alias",
                        "Env Key",
                        "Service",
                        "Account",
                        "Kind",
                        "Fingerprint",
                        "Created"
                    ]);
                    for r in refs {
                        table.add_row(row![
                            r.alias,
                            r.env_key,
                            r.service,
                            r.account,
                            r.kind,
                            r.fingerprint.unwrap_or_else(|| "NONE".into()),
                            r.created_at
                        ]);
                    }
                    table.printstd();
                }
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

async fn handle_keychain_rm(alias: &str) -> Result<()> {
    let payload = serde_json::json!({ "alias": alias })
        .to_string()
        .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "keychain_remove".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

fn handle_seal(alias: &str, secret_type: SecretType, source: &str) -> Result<()> {
    let paths = AirlockPaths::discover()?;
    paths.ensure_initialized()?;
    let db_path = paths.db_path().to_path_buf();
    if !db_path.exists() {
        anyhow::bail!("system not initialized. Run 'airlock admin init'");
    }
    let master_password = load_master_key()?;
    let vault = Vault::new_with_key(&db_path, &master_password)?;
    let created_by_uid = nix::unistd::Uid::current().as_raw();
    let contents = match secret_type {
        SecretType::EnvVar => {
            let key_name = source.trim();
            if key_name.is_empty() {
                anyhow::bail!("EnvVar requires a non-empty key name");
            }
            let prompt = format!("Enter value for {key_name}: ");
            let value = prompt_password(prompt)?;
            let value = value.trim_end_matches('\n').to_string();
            if let Ok(meta) = vault.inspect_secret(alias) {
                if meta.secret_type != SecretType::EnvVar {
                    anyhow::bail!(
                        "alias '{alias}' already exists with type {existing:?}",
                        existing = meta.secret_type
                    );
                }
            }
            vault.add_env_var(alias, key_name, &value, &master_password, created_by_uid)?;
            eprintln!(
                "✓ Sealed {key_name} → {alias} (EnvVar, {} bytes)",
                value.len()
            );
            return Ok(());
        }
        SecretType::File | SecretType::SshKey => {
            let path = PathBuf::from(source);
            if !path.exists() {
                anyhow::bail!("secret file not found: {}", path.display());
            }
            fs::read_to_string(&path)
                .with_context(|| format!("failed to read secret file {}", path.display()))?
        }
    };
    vault.add_secret(
        alias,
        secret_type,
        &contents,
        &master_password,
        created_by_uid,
    )?;
    eprintln!(
        "✓ Sealed {source} → {alias} ({secret_type}, {} bytes)",
        contents.len()
    );
    Ok(())
}

async fn handle_init() -> Result<()> {
    let paths = AirlockPaths::discover()?;
    paths.ensure_initialized()?;

    if paths.db_path().exists() {
        anyhow::bail!("vault already initialized at {}", paths.db_path().display());
    }

    let entry =
        Entry::new("airlock", "master_key").context("failed to access system keychain entry")?;
    if entry.get_password().is_ok() {
        anyhow::bail!("master key already present in Keychain");
    }

    let mut key_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut key_bytes);
    let key_hex = encode_hex(&key_bytes);

    entry
        .set_password(&key_hex)
        .context("failed to store master key in Keychain")?;

    let vault = Vault::new_with_key(paths.db_path(), &key_hex)?;
    vault.add_secret(
        "airlock.__init",
        SecretType::EnvVar,
        "initialized",
        &key_hex,
        nix::unistd::Uid::current().as_raw(),
    )?;

    eprintln!("✓ Vault initialized at {}", paths.db_path().display());
    eprintln!("✓ Master key stored in system keychain");
    eprintln!();
    eprintln!("🔐 Registering administrator passkey...");
    ensure_daemon_ready(paths.socket_path()).await?;
    if let Err(err) = handle_register_passkey("admin".to_string(), false).await {
        let _ = std::fs::remove_file(paths.db_path());
        let _ = entry.delete_password();
        anyhow::bail!("Passkey registration failed: {err}");
    }
    eprintln!();
    eprintln!("🎉 AIRLOCK is ready! Your secrets are now protected by passkey.");

    Ok(())
}

fn handle_paths() -> Result<()> {
    let paths = AirlockPaths::discover()?;
    println!("Root: {}", paths.root_dir().display());
    println!("Socket: {}", paths.socket_path().display());
    println!("DB: {}", paths.db_path().display());
    println!("Socket exists: {}", paths.socket_path().exists());
    println!("DB exists: {}", paths.db_path().exists());
    Ok(())
}

async fn handle_register_passkey(alias: String, prf: bool) -> Result<()> {
    let payload = serde_json::json!({ "alias": alias, "prf": prf })
        .to_string()
        .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "register_passkey".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                label,
                token,
                options,
                mode,
                data,
            } => {
                eprintln!("{label}");
                let credential =
                    run_ephemeral_webauthn_bridge(&label, &options, &mode, data).await?;
                // Another passkey: first an assertion with an existing one (register-auth),
                // only then does the daemon issue the actual registration challenge.
                let (command, field) = if mode == "register-auth" {
                    ("authorize_passkey_registration", "assertion")
                } else {
                    ("complete_passkey_registration", "credential")
                };
                let payload = serde_json::json!({
                    "token": token,
                    field: credential,
                })
                .to_string()
                .into_bytes();
                let finish = ClientRequest::AdminAction {
                    command: command.into(),
                    payload,
                };
                send_request(&mut stream, &finish).await?;
            }
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Output { data } => print!("{data}"),
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg))
            }
            DaemonResponse::Pending { .. } => {}
            DaemonResponse::MetadataList { .. }
            | DaemonResponse::Metadata { .. }
            | DaemonResponse::SessionList { .. }
            | DaemonResponse::OpRefList { .. }
            | DaemonResponse::KeychainRefList { .. }
            | DaemonResponse::Event { .. }
            | DaemonResponse::Notice { .. } => {}
        }
    }
}

async fn handle_generate(alias: String, key: String, kind: String) -> Result<()> {
    let payload = serde_json::json!({"alias": alias, "key": key, "kind": kind})
        .to_string()
        .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "request_generate".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Pending { request_id, .. } => {
                eprintln!("🔑 generate {kind} → {alias}.{key}");
                print_approval_hint(request_id);
            }
            DaemonResponse::Ok { message } => {
                eprintln!("✅ sealed '{alias}.{key}' (the value never left the browser)");
                println!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg))
            }
            _ => {}
        }
    }
}

async fn handle_pubkey(alias: String) -> Result<()> {
    let payload = serde_json::json!({"alias": alias}).to_string().into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "get_public".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                println!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg))
            }
            _ => {}
        }
    }
}

async fn handle_seal_prf(alias: String, key: String, secret_type: String) -> Result<()> {
    let payload = serde_json::json!({"alias": alias, "key": key, "type": secret_type})
        .to_string()
        .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "request_seal".into(),
            payload,
        },
    )
    .await?;

    let (token, options, data) = loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                token,
                options,
                data,
                ..
            } => break (token, options, data),
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg))
            }
            _ => {}
        }
    };

    // Bridge serves the challenge + seal form; browser returns SealSubmit JSON.
    let seal_submit_str =
        run_ephemeral_webauthn_bridge("Seal PRF secret", &options, "seal", data).await?;

    let submit_payload = serde_json::json!({"token": token, "seal_submit": seal_submit_str})
        .to_string()
        .into_bytes();
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_seal".into(),
            payload: submit_payload,
        },
    )
    .await?;

    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("✅ {message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg))
            }
            _ => {}
        }
    }
}

async fn handle_migrate_to_prf(alias: String) -> Result<()> {
    let payload = serde_json::json!({"alias": alias}).to_string().into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "request_migrate".into(),
            payload,
        },
    )
    .await?;
    let (token, options, data) = loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                token,
                options,
                data,
                ..
            } => break (token, options, data),
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    };
    let migrate_submit =
        run_ephemeral_webauthn_bridge("Migrate to PRF protection", &options, "migrate", data)
            .await?;
    let submit_payload = serde_json::json!({"token": token, "migrate_submit": migrate_submit})
        .to_string()
        .into_bytes();
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_migrate".into(),
            payload: submit_payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("✅ {message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    }
}

// ---------- eksport / import ----------

fn print_approval_hint(id: u64) {
    if bridge_lan_mode() {
        eprintln!(
            "⏳ #{id}: approve with Touch ID in the airlock panel (notification / Approvals tab)"
        );
    } else {
        eprintln!("⏳ #{id}: approve: airlock admin approve {id}");
    }
}

/// Sends an admin command and collects `Output` until `Ok`; `Pending` → approval hint.
async fn admin_exchange(command: &str, payload: Vec<u8>) -> Result<zeroize::Zeroizing<String>> {
    let payload = zeroize::Zeroizing::new(payload);
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: command.into(),
            payload: payload.to_vec(),
        },
    )
    .await?;
    let mut out = zeroize::Zeroizing::new(String::new());
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Pending { request_id, .. } => print_approval_hint(request_id),
            DaemonResponse::Output { data } => {
                let data = zeroize::Zeroizing::new(data);
                out.push_str(&data);
            }
            DaemonResponse::Ok { .. } => return Ok(out),
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    }
}

fn read_tty_line(prompt: &str) -> Result<String> {
    use std::io::{BufRead, Write};
    let tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("no terminal (/dev/tty) — confirmation requires interaction")?;
    let mut w = tty.try_clone()?;
    write!(w, "{prompt}")?;
    w.flush()?;
    let mut line = String::new();
    std::io::BufReader::new(tty).read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn now_utc_string() -> String {
    Command::new("/bin/date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn short_hostname() -> String {
    Command::new("/bin/hostname")
        .arg("-s")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn print_bundle_table(bundle: &airlock_core::export::ExportBundle) {
    let mut table = Table::new();
    table.add_row(row!["ALIAS", "SOURCE", "KEY", "TYPE", "LEN"]);
    for s in &bundle.secrets {
        for e in &s.entries {
            table.add_row(row![
                s.alias,
                if s.protection == "prf" {
                    "Tier C"
                } else {
                    "Tier A"
                },
                e.key,
                e.secret_type,
                e.value.chars().count()
            ]);
        }
    }
    table.printstd();
    for sk in &bundle.skipped {
        eprintln!("  ⚠ skipped {}: {}", sk.alias, sk.reason);
    }
}

async fn handle_export(file: PathBuf, aliases: Vec<String>, force: bool) -> Result<()> {
    use airlock_core::export::{self as ex, ExportBundle, ExportSecret, ExportSkipped};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if file.exists() && !force {
        anyhow::bail!("{} already exists (use --force)", file.display());
    }
    // Password BEFORE approval — so you don't type it with Touch ID in the other hand.
    let pw = zeroize::Zeroizing::new(prompt_password(format!(
        "Export file password (min. {} chars): ",
        ex::MIN_PASSWORD_CHARS
    ))?);
    ex::check_password(&pw)?;
    let pw2 = zeroize::Zeroizing::new(prompt_password("Repeat password: ")?);
    if *pw != *pw2 {
        anyhow::bail!("passwords do not match");
    }
    drop(pw2);

    let payload = serde_json::json!({ "aliases": aliases })
        .to_string()
        .into_bytes();
    let raw = admin_exchange("export_secrets", payload).await?;

    #[derive(serde::Deserialize)]
    struct Resp {
        secrets: Vec<ExportSecret>,
        #[serde(default)]
        skipped: Vec<ExportSkipped>,
    }
    let resp: Resp = serde_json::from_str(&raw).context("daemon response (export)")?;
    drop(raw);
    if resp.secrets.is_empty() {
        anyhow::bail!("nic do eksportu");
    }
    let bundle = ExportBundle {
        format: ex::BUNDLE_FORMAT.into(),
        version: ex::BUNDLE_VERSION,
        created_at: now_utc_string(),
        source_host: short_hostname(),
        secrets: resp.secrets,
        skipped: resp.skipped,
    };
    eprintln!("🔒 Encrypting (Argon2id 256 MiB)…");
    let sealed = ex::seal_bundle(&bundle, &pw)?;
    drop(pw);

    let tmp = file.with_extension("airlock-export.part");
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        f.write_all(&sealed)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &file)?;
    print_bundle_table(&bundle);
    let n_prf = bundle
        .secrets
        .iter()
        .filter(|s| s.protection == "prf")
        .count();
    eprintln!(
        "✅ {} aliases ({} Tier C) → {} ({} B, 0600)",
        bundle.secrets.len(),
        n_prf,
        file.display(),
        sealed.len()
    );
    eprintln!(
        "   File + password = full access to the secrets. Move it, import it, delete it (rm -P)."
    );
    Ok(())
}

async fn handle_import(
    file: PathBuf,
    aliases: Vec<String>,
    dry_run: bool,
    overwrite: bool,
    migrate_prf: bool,
    yes: bool,
) -> Result<()> {
    use airlock_core::export as ex;
    let data = fs::read(&file).with_context(|| format!("read {}", file.display()))?;
    let pw = zeroize::Zeroizing::new(prompt_password("Export file password: ")?);
    eprintln!("🔓 Decrypting…");
    let mut bundle = ex::open_bundle(&data, &pw).map_err(|e| anyhow::anyhow!(e))?;
    drop(pw);
    if !aliases.is_empty() {
        for a in &aliases {
            if !bundle.secrets.iter().any(|s| &s.alias == a) {
                anyhow::bail!("alias '{a}' is not in the file");
            }
        }
        bundle.secrets.retain(|s| aliases.contains(&s.alias));
    }
    eprintln!(
        "File from {} ({}), {} aliases:",
        if bundle.source_host.is_empty() {
            "?"
        } else {
            &bundle.source_host
        },
        bundle.created_at,
        bundle.secrets.len()
    );
    print_bundle_table(&bundle);
    if dry_run {
        eprintln!("(dry-run — nothing written)");
        return Ok(());
    }
    if !yes {
        let ans = read_tty_line(&format!(
            "Import {} aliases{}? [yes/N] ",
            bundle.secrets.len(),
            if overwrite {
                " (OVERWRITING existing ones)"
            } else {
                ""
            }
        ))?;
        if ans != "yes" && ans != "tak" {
            anyhow::bail!("aborted — nothing written");
        }
    }

    let payload = serde_json::to_vec(&serde_json::json!({
        "secrets": bundle.secrets,
        "overwrite": overwrite,
    }))?;
    drop(bundle);
    let raw = admin_exchange("import_secrets", payload).await?;
    let resp: serde_json::Value = serde_json::from_str(&raw).context("daemon response (import)")?;
    let list = |k: &str| -> Vec<String> {
        resp.get(k)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (imported, skipped, was_prf) = (list("imported"), list("skipped"), list("was_prf"));
    eprintln!(
        "✅ zaimportowano ({}): {}",
        imported.len(),
        imported.join(", ")
    );
    if !skipped.is_empty() {
        eprintln!(
            "⚠ skipped — already exist ({}): {} (use --overwrite)",
            skipped.len(),
            skipped.join(", ")
        );
    }
    if was_prf.is_empty() {
        return Ok(());
    }
    if !migrate_prf {
        eprintln!("ℹ Tier C in the source, now Tier A: {}", was_prf.join(", "));
        eprintln!("  Move under this machine's passkey: airlock admin migrate-to-prf <alias>");
        return Ok(());
    }
    let mut failed = Vec::new();
    for alias in &was_prf {
        eprintln!("▶ migrate-to-prf {alias} — approve with Touch ID in the browser");
        if let Err(e) = handle_migrate_to_prf(alias.clone()).await {
            eprintln!("✗ {alias}: {e}");
            failed.push(alias.clone());
        }
    }
    if !failed.is_empty() {
        anyhow::bail!(
            "PRF migration failed for: {} (remain Tier A)",
            failed.join(", ")
        );
    }
    Ok(())
}

/// Frontend directory (index.html + WASM). Order:
/// `AIRLOCK_STATIC_DIR` → next to the binary (`static/`, `../share/airlock/static`, `../static`)
/// → `static` relative to the CWD.
fn resolve_static_dir() -> std::path::PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::var_os("AIRLOCK_STATIC_DIR") {
        candidates.push(std::path::PathBuf::from(dir));
    }
    candidates.push(exe_dir.join("static"));
    candidates.push(exe_dir.join("../share/airlock/static"));
    candidates.push(exe_dir.join("../static"));
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(std::path::PathBuf::from(home).join("pm/airlock/static"));
    }
    candidates
        .into_iter()
        .find(|p| p.join("index.html").exists())
        .unwrap_or_else(|| std::path::PathBuf::from("static"))
}

async fn handle_recover_prf(alias: String) -> Result<()> {
    let payload = serde_json::json!({"alias": alias}).to_string().into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "request_recover".into(),
            payload,
        },
    )
    .await?;
    let (token, options, data) = loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                token,
                options,
                data,
                ..
            } => break (token, options, data),
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    };
    let recover_submit =
        run_ephemeral_webauthn_bridge("Recover PRF secrets", &options, "recover", data).await?;
    let submit_payload = serde_json::json!({"token": token, "recover_submit": recover_submit})
        .to_string()
        .into_bytes();
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_recover".into(),
            payload: submit_payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("✅ {message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    }
}

async fn handle_add_recovery_passkey(alias: String) -> Result<()> {
    let payload = serde_json::json!({"alias": alias}).to_string().into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "request_add_prf_wrap".into(),
            payload,
        },
    )
    .await?;
    let (token, options, data) = loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                token,
                options,
                data,
                ..
            } => break (token, options, data),
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    };
    let add_wrap_submit =
        run_ephemeral_webauthn_bridge("Add passkey PRF wrap", &options, "add_prf_wrap", data)
            .await?;
    let submit_payload = serde_json::json!({"token": token, "add_wrap_submit": add_wrap_submit})
        .to_string()
        .into_bytes();
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_add_prf_wrap".into(),
            payload: submit_payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("✅ {message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!(format_daemon_error(code, &msg)),
            _ => {}
        }
    }
}

async fn send_request(stream: &mut UnixStream, request: &ClientRequest) -> Result<()> {
    let body = serde_json::to_vec(request)?;
    if body.len() > u32::MAX as usize {
        anyhow::bail!("request too large");
    }
    stream.write_all(&(body.len() as u32).to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_response(stream: &mut UnixStream) -> Result<DaemonResponse> {
    let mut header = [0u8; 4];
    if let Err(err) = stream.read_exact(&mut header).await {
        return Err(err.into());
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > 1024 * 1024 {
        anyhow::bail!("invalid response length");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let response = serde_json::from_slice::<DaemonResponse>(&buf)?;
    Ok(response)
}

async fn send_signal(request_id: u64, signal_name: &str) -> Result<()> {
    let payload = serde_json::json!({
        "request_id": request_id,
        "signal": signal_name
    })
    .to_string()
    .into_bytes();
    let request = ClientRequest::AdminAction {
        command: "signal".into(),
        payload,
    };
    let mut stream = connect_daemon(false)?;
    send_request(&mut stream, &request).await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => {
                eprintln!("{message}");
                return Ok(());
            }
            DaemonResponse::Error { code, msg } => {
                anyhow::bail!(format_daemon_error(code, &msg));
            }
            _ => {}
        }
    }
}

fn parse_duration_spec(input: &str) -> Result<Duration> {
    let value = input.trim();
    if value.is_empty() {
        anyhow::bail!("duration cannot be empty");
    }
    let (number_part, suffix) = match value.chars().last() {
        Some(ch) if ch.is_ascii_digit() => (value, 's'),
        Some(ch) => (&value[..value.len() - 1], ch),
        None => unreachable!(),
    };
    let amount: u64 = number_part
        .parse()
        .with_context(|| format!("invalid duration value '{value}'"))?;
    let seconds = match suffix {
        's' | 'S' => amount,
        'm' | 'M' => amount.saturating_mul(60),
        'h' | 'H' => amount.saturating_mul(60 * 60),
        'd' | 'D' => amount.saturating_mul(60 * 60 * 24),
        _ => anyhow::bail!("invalid duration suffix '{suffix}' (use s/m/h/d)"),
    };
    Ok(Duration::from_secs(seconds))
}

fn parse_secret_type(input: &str) -> Result<SecretType, String> {
    input
        .parse()
        .map_err(|_| format!("invalid secret type '{input}'"))
}

fn resolve_socket_path() -> Result<PathBuf> {
    let paths = AirlockPaths::discover()?;
    Ok(paths.socket_path().to_path_buf())
}

fn connect_daemon(send_fds: bool) -> Result<UnixStream> {
    let socket_path = resolve_socket_path()?;
    let std_stream = std::os::unix::net::UnixStream::connect(&socket_path).with_context(|| {
        format!(
            "unable to connect to daemon socket at {}",
            socket_path.display()
        )
    })?;
    send_preface(&std_stream, send_fds)?;
    std_stream.set_nonblocking(true)?;
    let stream = UnixStream::from_std(std_stream)?;
    Ok(stream)
}

fn send_preface(stream: &std::os::unix::net::UnixStream, send_fds: bool) -> Result<()> {
    let flag = [if send_fds { 1u8 } else { 0u8 }];
    let iov = [IoSlice::new(&flag)];
    if send_fds {
        let fds = [
            std::io::stdin().as_raw_fd(),
            std::io::stdout().as_raw_fd(),
            std::io::stderr().as_raw_fd(),
        ];
        let cmsg = ControlMessage::ScmRights(&fds);
        sendmsg::<SockaddrStorage>(stream.as_raw_fd(), &iov, &[cmsg], MsgFlags::empty(), None)?;
    } else {
        sendmsg::<SockaddrStorage>(stream.as_raw_fd(), &iov, &[], MsgFlags::empty(), None)?;
    }
    Ok(())
}

fn load_master_key() -> Result<String> {
    // 1. Check env var first (for terminal/scripted workflows)
    if let Ok(key) = std::env::var("AIRLOCK_MASTER_KEY") {
        if !key.is_empty() {
            return Ok(key);
        }
    }
    // 2. Check FD (for daemon-to-CLI passing)
    if let Ok(fd_str) = std::env::var("AIRLOCK_MASTER_KEY_FD") {
        if let Ok(fd) = fd_str.parse::<i32>() {
            use std::io::Read;
            use std::os::unix::io::FromRawFd;
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut key = String::new();
            file.read_to_string(&mut key)?;
            return Ok(key.trim().to_string());
        }
    }
    // 3. Try system keychain
    let entry =
        Entry::new("airlock", "master_key").context("failed to access system keychain entry")?;
    match entry.get_password() {
        Ok(key) => Ok(key),
        Err(_) => {
            // 4. Fallback: ask in terminal
            let key = prompt_password("Master key: ")?;
            if key.is_empty() {
                anyhow::bail!("system not initialized. Run 'airlock admin init'");
            }
            Ok(key)
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{:02x}", byte);
    }
    out
}

fn format_daemon_error(code: u16, msg: &str) -> String {
    match code {
        400 => format!("Invalid request: {msg}"),
        403 => format!("Access denied: {msg}"),
        404 => {
            format!("Alias not found. Use 'airlock admin ls' to list available secrets. ({msg})")
        }
        412 => format!("Precondition failed: {msg}"),
        422 => format!("Validation error: {msg}"),
        423 => format!("Database locked. Please try again. ({msg})"),
        500 => format!("Internal error: {msg}"),
        501 => format!("Not implemented: {msg}"),
        _ => format!("Daemon error [{code}]: {msg}"),
    }
}

async fn ensure_daemon_ready(socket_path: &std::path::Path) -> Result<()> {
    if socket_path.exists() && probe_daemon(socket_path).is_ok() {
        return Ok(());
    }

    let daemon_path = find_airlockd_binary()?;
    Command::new(daemon_path)
        .spawn()
        .context("failed to start airlockd")?;

    println!("Waiting for airlockd to start (approve Keychain prompt if asked)...");
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if socket_path.exists() && probe_daemon(socket_path).is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(100)).await;
    }

    anyhow::bail!(
        "airlockd did not create socket at {}",
        socket_path.display()
    );
}

fn probe_daemon(socket_path: &std::path::Path) -> Result<()> {
    let stream = std::os::unix::net::UnixStream::connect(socket_path).with_context(|| {
        format!(
            "unable to connect to daemon socket at {}",
            socket_path.display()
        )
    })?;
    send_preface(&stream, false)?;
    Ok(())
}

fn find_airlockd_binary() -> Result<PathBuf> {
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(parent) = current_exe.parent() {
            let candidate = parent.join("airlockd");
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }
    Ok(PathBuf::from("airlockd"))
}

#[derive(Clone)]
struct LocalAuthState {
    /// One-time access code for this bridge (128 bits, base64url). It goes only into the
    /// link printed in the terminal (after `#`), so nobody else on the LAN can read the
    /// challenge or send the first answer (audit H1).
    access_token: String,
    /// Allowed values of the Origin header for `POST /verify`.
    allowed_origins: Vec<String>,
    options: String,
    mode: String,
    /// Optional JSON-encoded challenge data (SealChallengeData / UnsealChallengeData).
    data: Option<String>,
    result_tx: Arc<Mutex<Option<oneshot::Sender<String>>>>,
    shutdown_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

const BRIDGE_PORT: u16 = 8444;
/// Router-served DNS name of this Mac (used when AIRLOCK_LAN=1).
/// Override with AIRLOCK_LAN_HOST (e.g. "mac.lan"); default "airlock.lan".
fn lan_host() -> String {
    std::env::var("AIRLOCK_LAN_HOST")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| "airlock.lan".to_string())
}

fn bridge_lan_mode() -> bool {
    std::env::var("AIRLOCK_LAN")
        .map(|v| v == "1")
        .unwrap_or(false)
}

fn bridge_addr() -> String {
    if bridge_lan_mode() {
        format!("0.0.0.0:{BRIDGE_PORT}")
    } else {
        format!("127.0.0.1:{BRIDGE_PORT}")
    }
}

/// Header in which the page sends back the bridge access code.
const BRIDGE_TOKEN_HEADER: &str = "x-airlock-bridge";

fn new_bridge_token() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b)
}

fn bridge_allowed_origins() -> Vec<String> {
    if bridge_lan_mode() {
        vec![format!("https://{}:{BRIDGE_PORT}", lan_host())]
    } else {
        vec![
            format!("http://localhost:{BRIDGE_PORT}"),
            format!("http://127.0.0.1:{BRIDGE_PORT}"),
        ]
    }
}

/// Constant-time comparison (the code length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Gate for `/challenge` and `/verify` of the one-shot bridge.
fn check_bridge_request(
    headers: &axum::http::HeaderMap,
    expected_token: &str,
    allowed_origins: Option<&[String]>,
) -> std::result::Result<(), &'static str> {
    let token = headers
        .get(BRIDGE_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing bridge token")?;
    if !ct_eq(token.as_bytes(), expected_token.as_bytes()) {
        return Err("wrong bridge token");
    }
    if let Some(allowed) = allowed_origins {
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .ok_or("missing Origin")?;
        if !allowed.iter().any(|o| o == origin) {
            return Err("foreign Origin");
        }
    }
    Ok(())
}

fn bridge_url() -> String {
    if bridge_lan_mode() {
        format!("https://{}:{BRIDGE_PORT}/index.html", lan_host())
    } else {
        format!("http://localhost:{BRIDGE_PORT}/index.html")
    }
}

/// Returns (cert_pem_bytes, key_pem_bytes) for LAN mode, cached in the airlock run dir.
fn ensure_lan_tls_cert() -> Result<(Vec<u8>, Vec<u8>)> {
    let paths = AirlockPaths::discover()?;
    let run_dir = paths.root_dir().join("run");
    fs::create_dir_all(&run_dir).ok();
    let cert_path = run_dir.join("lan_tls_cert.pem");
    let key_path = run_dir.join("lan_tls_key.pem");

    if cert_path.exists() && key_path.exists() {
        let cert = fs::read(&cert_path).context("reading cached LAN TLS cert")?;
        let key = fs::read(&key_path).context("reading cached LAN TLS key")?;
        return Ok((cert, key));
    }

    let sans = vec![lan_host(), "localhost".to_string(), "127.0.0.1".to_string()];
    let certified_key =
        generate_simple_self_signed(sans).context("generating LAN TLS certificate")?;
    let cert_pem = certified_key.cert.pem().into_bytes();
    let key_pem = certified_key.key_pair.serialize_pem().into_bytes();

    fs::write(&cert_path, &cert_pem).context("saving LAN TLS cert")?;
    fs::write(&key_path, &key_pem).context("saving LAN TLS key")?;
    // Private key must never be world-readable (trustRoot CA → MITM risk if leaked).
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
        .context("locking down LAN TLS key permissions")?;

    Ok((cert_pem, key_pem))
}

fn handle_lan_cert() -> Result<()> {
    let (_cert, _key) = ensure_lan_tls_cert()?;
    let paths = AirlockPaths::discover()?;
    let cert_path = paths.root_dir().join("run").join("lan_tls_cert.pem");
    println!("{}", cert_path.display());
    eprintln!("✅ LAN cert (SAN: {}, localhost, 127.0.0.1)", lan_host());
    eprintln!("   Install as trusted on the remote device, e.g. a laptop:");
    eprintln!(
        "   scp <host>:'{}' /tmp/airlock_ca.pem",
        cert_path.display()
    );
    eprintln!("   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /tmp/airlock_ca.pem");
    Ok(())
}

async fn run_ephemeral_webauthn_bridge(
    _label: &str,
    options: &str,
    mode: &str,
    data: Option<String>,
) -> Result<String> {
    let lan = bridge_lan_mode();
    let access_token = new_bridge_token();
    let url = format!("{}#t={access_token}", bridge_url());
    let addr_str = bridge_addr();

    let (result_tx, result_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let state = Arc::new(LocalAuthState {
        access_token,
        allowed_origins: bridge_allowed_origins(),
        options: options.to_string(),
        mode: mode.to_string(),
        data,
        result_tx: Arc::new(Mutex::new(Some(result_tx))),
        shutdown_tx: Arc::new(Mutex::new(Some(shutdown_tx))),
    });

    let static_dir = resolve_static_dir();

    // In LAN mode serve the cert at /cert so phone can install it easily.
    let cert_bytes_for_route: Option<Vec<u8>> = if lan {
        let (cert_pem, _) = ensure_lan_tls_cert()?;
        Some(cert_pem.clone())
    } else {
        None
    };
    let cert_state = Arc::new(cert_bytes_for_route);

    let app = Router::new()
        .route("/challenge", get(get_challenge_handler))
        .route("/verify", post(verify_handler))
        .route(
            "/cert",
            get({
                let cs = cert_state.clone();
                move || {
                    let cs = cs.clone();
                    async move {
                        match cs.as_ref() {
                            Some(pem) => (
                                [
                                    (header::CONTENT_TYPE, "application/x-pem-file"),
                                    (
                                        header::CONTENT_DISPOSITION,
                                        "attachment; filename=\"airlock_ca.pem\"",
                                    ),
                                ],
                                pem.clone(),
                            )
                                .into_response(),
                            None => (StatusCode::NOT_FOUND, "not in LAN mode").into_response(),
                        }
                    }
                }
            }),
        )
        .nest_service("/", ServeDir::new(&static_dir))
        .with_state(state.clone());
    let app = with_security_headers(app);

    let addr: std::net::SocketAddr = addr_str.parse().unwrap();

    if lan {
        let (cert_pem, key_pem) = ensure_lan_tls_cert()?;
        let tls_config = RustlsConfig::from_pem(cert_pem, key_pem)
            .await
            .context("building LAN TLS config")?;
        let handle = axum_server::Handle::new();
        let handle_for_shutdown = handle.clone();
        tokio::spawn(async move {
            let _ = shutdown_rx.await;
            handle_for_shutdown.shutdown();
        });
        tokio::spawn(async move {
            if let Err(err) = axum_server::bind_rustls(addr, tls_config)
                .handle(handle)
                .serve(app.into_make_service())
                .await
            {
                eprintln!("[airlock_cli] LAN bridge error: {err}");
            }
        });
        eprintln!("🔐 LAN passkey bridge: {url}");
        eprintln!("   Open exactly this link (it carries a one-time code after #).");
    } else {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .context("binding passkey bridge port")?;
        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_rx => {}
                res = axum::serve(listener, app.into_make_service()) => {
                    if let Err(err) = res {
                        eprintln!("[airlock_cli] passkey bridge error: {err}");
                    }
                }
            }
        });
        eprintln!("🔐 Opening passkey bridge: {url}");
    }

    if let Err(err) = open::that(&url) {
        println!("Unable to auto-open browser ({err}). Please visit {url}");
    }

    let credential = result_rx
        .await
        .context("browser did not return passkey response")?;
    let _ = state.shutdown_tx.lock().await.take().map(|tx| tx.send(()));
    Ok(credential)
}

async fn get_challenge_handler(
    State(state): State<Arc<LocalAuthState>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(reason) = check_bridge_request(&headers, &state.access_token, None) {
        log::warn!("🚨 SECURITY: denied /challenge — {reason}");
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    let body = serde_json::from_str::<serde_json::Value>(&state.options)
        .ok()
        .and_then(|mut v| {
            let obj = v.as_object_mut()?;
            obj.insert("mode".into(), serde_json::json!(state.mode));
            if let Some(data_str) = &state.data {
                if let Ok(data_val) = serde_json::from_str::<serde_json::Value>(data_str) {
                    obj.insert("data".into(), data_val);
                }
            }
            serde_json::to_string(&v).ok()
        })
        .unwrap_or_else(|| state.options.clone());
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

async fn verify_handler(
    State(state): State<Arc<LocalAuthState>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    if let Err(reason) =
        check_bridge_request(&headers, &state.access_token, Some(&state.allowed_origins))
    {
        log::warn!("🚨 SECURITY: denied /verify — {reason}");
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    if let Some(tx) = state.result_tx.lock().await.take() {
        let _ = tx.send(String::from_utf8(body.to_vec()).unwrap_or_default());
    }
    if let Some(tx) = state.shutdown_tx.lock().await.take() {
        let _ = tx.send(());
    }
    (StatusCode::OK, "Passkey received. You may close this tab.").into_response()
}

// ===== Persistent approval bridge (LAN, SSE) =====

/// How long a relayed request is replayed to reconnecting listeners — matches the
/// daemon's approval timeout (a stale entry only yields an "expired" on approve).
const EVENT_REPLAY_WINDOW: Duration = Duration::from_secs(600);

#[derive(Clone)]
struct BridgeState {
    /// SSE feed of pending-request events (JSON strings).
    events_tx: tokio::sync::broadcast::Sender<String>,
    /// Recently relayed events, replayed to a listener that (re)connects — an
    /// SSE drop (Safari tab suspend, VPN hiccup, bridge restart) must not lose
    /// a request that is still waiting for approval on the daemon.
    recent: Arc<Mutex<Vec<(Instant, String)>>>,
    /// Valid login sessions (session id → expiry unix secs). Persisted to disk so
    /// a bridge restart does not force a re-login.
    sessions: Arc<Mutex<std::collections::HashMap<String, u64>>>,
    /// Web Push (None = disabled, e.g. no run/ directory or a corrupted VAPID key).
    push: Option<Arc<webpush::WebPush>>,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sessions_file() -> Option<PathBuf> {
    AirlockPaths::discover()
        .ok()
        .map(|p| p.root_dir().join("run").join("bridge_sessions.json"))
}

fn load_sessions() -> std::collections::HashMap<String, u64> {
    let now = now_unix();
    sessions_file()
        .and_then(|p| fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<std::collections::HashMap<String, u64>>(&b).ok())
        .map(|mut m| {
            m.retain(|_, exp| *exp > now);
            m
        })
        .unwrap_or_default()
}

impl BridgeState {
    async fn session_valid(&self, sess: Option<&str>) -> bool {
        let Some(sess) = sess else { return false };
        let now = now_unix();
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, exp| *exp > now);
        guard.get(sess).is_some_and(|exp| *exp > now)
    }

    async fn mint_session(&self, session: String, ttl_secs: u64) {
        let snapshot = {
            let mut guard = self.sessions.lock().await;
            guard.insert(session, now_unix() + ttl_secs);
            guard.clone()
        };
        if let Some(path) = sessions_file() {
            if let Ok(bytes) = serde_json::to_vec(&snapshot) {
                let _ = fs::write(&path, bytes);
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct SessionQuery {
    session: Option<String>,
}

#[derive(serde::Deserialize)]
struct SealChallengeQuery {
    session: Option<String>,
    alias: String,
    key: String,
    #[serde(default = "default_secret_type")]
    secret_type: String,
    /// Kind of secret generated in the browser (instead of a typed value).
    #[serde(default)]
    generate: Option<String>,
}

fn default_secret_type() -> String {
    "EnvVar".to_string()
}

#[derive(serde::Deserialize)]
struct SealSubmitBody {
    daemon_token: String,
    seal_submit: String,
}

#[derive(serde::Deserialize)]
struct VerifyBody {
    daemon_token: String,
    #[serde(default)]
    unseal_submit: Option<String>,
    #[serde(default)]
    credential: Option<serde_json::Value>,
}

#[derive(serde::Deserialize)]
struct LoginVerifyBody {
    daemon_token: String,
    assertion: String,
}

/// Detect the LAN-facing source IP (so we don't bind 0.0.0.0 / other interfaces).
fn detect_lan_ip() -> Option<std::net::IpAddr> {
    use std::net::UdpSocket;
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    // Connecting a UDP socket just selects the default-route source address.
    sock.connect(format!("{LAN_HOST_GW}:80")).ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

// Any routable address works: connecting a UDP socket sends no packets.
const LAN_HOST_GW: &str = "1.1.1.1";

async fn handle_bridge_serve() -> Result<()> {
    let lan = bridge_lan_mode();
    if !lan {
        eprintln!(
            "⚠️  The bridge is meant for LAN mode — set AIRLOCK_LAN=1 (TLS + $AIRLOCK_LAN_HOST)."
        );
    }

    let (events_tx, _) = tokio::sync::broadcast::channel::<String>(64);
    let recent: Arc<Mutex<Vec<(Instant, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let state = BridgeState {
        events_tx: events_tx.clone(),
        recent: recent.clone(),
        sessions: Arc::new(Mutex::new(load_sessions())),
        push: match AirlockPaths::discover() {
            Ok(p) => match webpush::WebPush::init(&p.root_dir().join("run")) {
                Ok(wp) => Some(wp),
                Err(err) => {
                    log::warn!("push disabled: {err:#}");
                    None
                }
            },
            Err(err) => {
                log::warn!("push disabled: {err:#}");
                None
            }
        },
    };
    let push_for_events = state.push.clone();

    // Background: subscribe to daemon events, relay to SSE feed; reconnect on drop.
    tokio::spawn(async move {
        loop {
            if let Ok(mut stream) = connect_daemon(false) {
                let req = ClientRequest::AdminAction {
                    command: "subscribe_events".into(),
                    payload: Vec::new(),
                };
                if send_request(&mut stream, &req).await.is_ok() {
                    log::info!("bridge subscribed to daemon events");
                    loop {
                        match read_response(&mut stream).await {
                            Ok(DaemonResponse::Event {
                                request_id,
                                alias,
                                command,
                            }) => {
                                let json = serde_json::json!({
                                    "request_id": request_id,
                                    "alias": alias,
                                    "command": command,
                                })
                                .to_string();
                                {
                                    let mut r = recent.lock().await;
                                    r.retain(|(t, _)| t.elapsed() < EVENT_REPLAY_WINDOW);
                                    // Daemon replays pending requests on (re)subscribe — no duplicates.
                                    if !r.iter().any(|(_, j)| *j == json) {
                                        r.push((Instant::now(), json.clone()));
                                    }
                                }
                                let listeners = events_tx.send(json).unwrap_or(0);
                                log::info!(
                                    "relay request #{request_id} alias='{alias}' → {listeners} listener(s)"
                                );
                                // Push: only the request number; sent in a separate task so that
                                // a slow push server does not stall the event stream.
                                if let Some(wp) = push_for_events.clone() {
                                    tokio::spawn(
                                        async move { wp.notify_request(request_id).await },
                                    );
                                }
                            }
                            Ok(DaemonResponse::Notice { kind }) => {
                                log::warn!("🔐 security notice from daemon: {kind}");
                                if let Some(wp) = push_for_events.clone() {
                                    tokio::spawn(async move { wp.notify_notice(&kind).await });
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                log::warn!("daemon event stream dropped: {err}");
                                break;
                            }
                        }
                    }
                }
            }
            sleep(Duration::from_secs(2)).await;
        }
    });

    // Static dir (serves index.html + WASM; /challenge below makes it enter listen mode).
    let static_dir = resolve_static_dir();

    let app = Router::new()
        .route(
            "/challenge",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"mode":"listen"}"#,
                )
            }),
        )
        .route("/login/challenge", get(bridge_login_challenge_handler))
        .route("/login/verify", post(bridge_login_verify_handler))
        .route("/session/check", get(bridge_session_check_handler))
        .route("/secrets", get(bridge_secrets_handler))
        .route("/events", get(bridge_events_handler))
        .route("/approve/:id", get(bridge_approve_handler))
        .route("/verify", post(bridge_verify_handler))
        .route("/seal/challenge", get(bridge_seal_challenge_handler))
        .route("/seal/submit", post(bridge_seal_submit_handler))
        .route("/push/key", get(bridge_push_key_handler))
        .route("/push/subscribe", post(bridge_push_subscribe_handler))
        .route("/push/unsubscribe", post(bridge_push_unsubscribe_handler))
        .route("/push/test", post(bridge_push_test_handler))
        .nest_service("/", ServeDir::new(&static_dir))
        .with_state(state);
    let app = with_security_headers(app);

    let bind_ip = if lan {
        detect_lan_ip().unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]))
    } else {
        std::net::IpAddr::from([127, 0, 0, 1])
    };
    let addr = std::net::SocketAddr::new(bind_ip, BRIDGE_PORT);

    let url = if lan {
        format!("https://{}:{BRIDGE_PORT}/", lan_host())
    } else {
        format!("http://localhost:{BRIDGE_PORT}/")
    };
    eprintln!("🔔 Approval listener listening on {addr}");
    eprintln!("   Open in Safari on your other device (pin the tab):");
    eprintln!("   {url}");
    eprintln!("   Access protected by passkey (Touch ID on entry).");

    if lan {
        let (cert_pem, key_pem) = ensure_lan_tls_cert()?;
        let tls_config = RustlsConfig::from_pem(cert_pem, key_pem)
            .await
            .context("building LAN TLS config")?;
        axum_server::bind_rustls(addr, tls_config)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .context("approval bridge server error")?;
    } else {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .context("binding approval bridge port")?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .context("approval bridge server error")?;
    }
    Ok(())
}

/// Security headers on EVERY response (static files, API, SSE).
/// CSP without 'unsafe-inline': all JS/CSS from files, WASM via 'wasm-unsafe-eval'.
/// no-store: nothing from airlock lands in the browser/phone cache; no-referrer: the session in the query
/// (EventSource cannot set headers) does not leak in Referer.
const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; \
         img-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'",
    ),
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=()",
    ),
    ("strict-transport-security", "max-age=31536000"),
];

fn with_security_headers(mut app: Router) -> Router {
    use axum::http::{HeaderName, HeaderValue};
    use tower_http::set_header::SetResponseHeaderLayer;
    for (name, value) in SECURITY_HEADERS {
        app = app.layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        ));
    }
    app
}

/// Log a denied/unauthorized access attempt (break-in monitoring) and return 403.
/// A subscription body from the browser is ~300–600 B; anything larger is junk.
const PUSH_BODY_MAX: usize = 4096;

/// GET /push/key — VAPID public key (`applicationServerKey`), behind a session.
async fn bridge_push_key_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/push/key", "invalid/expired session");
    }
    match &state.push {
        Some(wp) => (
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::json!({ "key": wp.public_key() }).to_string(),
        )
            .into_response(),
        None => (StatusCode::SERVICE_UNAVAILABLE, "push disabled").into_response(),
    }
}

/// POST /push/subscribe — store `PushSubscription.toJSON()` (validated: host allowlist).
async fn bridge_push_subscribe_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
    body: Bytes,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/push/subscribe", "invalid/expired session");
    }
    let Some(wp) = &state.push else {
        return (StatusCode::SERVICE_UNAVAILABLE, "push disabled").into_response();
    };
    if body.len() > PUSH_BODY_MAX {
        return deny(addr, "/push/subscribe", "body too large");
    }
    let sub = serde_json::from_slice::<webpush::SubscriptionJson>(&body)
        .map_err(anyhow::Error::from)
        .and_then(webpush::Subscription::from_json);
    match sub {
        Ok(sub) => {
            let host = url::Url::parse(&sub.endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            wp.subscribe(sub).await;
            log::info!("push: subskrypcja z {} ({host})", addr.ip());
            (StatusCode::OK, "ok").into_response()
        }
        Err(err) => deny(addr, "/push/subscribe", &format!("{err:#}")),
    }
}

#[derive(serde::Deserialize)]
struct PushUnsubscribeBody {
    endpoint: String,
}

/// POST /push/unsubscribe — `{"endpoint": "..."}`.
async fn bridge_push_unsubscribe_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
    body: Bytes,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/push/unsubscribe", "invalid/expired session");
    }
    let Some(wp) = &state.push else {
        return (StatusCode::SERVICE_UNAVAILABLE, "push disabled").into_response();
    };
    if body.len() > PUSH_BODY_MAX {
        return deny(addr, "/push/unsubscribe", "body too large");
    }
    let Ok(b) = serde_json::from_slice::<PushUnsubscribeBody>(&body) else {
        return deny(addr, "/push/unsubscribe", "malformed body");
    };
    wp.unsubscribe(&b.endpoint).await;
    (StatusCode::OK, "ok").into_response()
}

/// POST /push/test — test notification to all stored devices.
async fn bridge_push_test_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/push/test", "invalid/expired session");
    }
    let Some(wp) = &state.push else {
        return (StatusCode::SERVICE_UNAVAILABLE, "push disabled").into_response();
    };
    let n = wp.send_test().await;
    (
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({ "delivered": n }).to_string(),
    )
        .into_response()
}

fn deny(addr: std::net::SocketAddr, path: &str, reason: &str) -> axum::response::Response {
    log::warn!("🚨 SECURITY: denied {path} from {} — {reason}", addr.ip());
    (StatusCode::FORBIDDEN, "forbidden").into_response()
}

async fn bridge_events_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/events", "invalid/expired session");
    }
    // Subscribe before snapshotting so nothing slips between replay and live feed
    // (a duplicate is harmless — the listener dedupes by request_id).
    let rx = state.events_tx.subscribe();
    let replay: std::collections::VecDeque<String> = {
        let mut r = state.recent.lock().await;
        r.retain(|(t, _)| t.elapsed() < EVENT_REPLAY_WINDOW);
        r.iter().map(|(_, j)| j.clone()).collect()
    };
    log::info!(
        "/events listener connected from {} (replaying {} recent)",
        addr.ip(),
        replay.len()
    );
    let stream = futures_util::stream::unfold((replay, rx), |(mut replay, mut rx)| async move {
        if let Some(json) = replay.pop_front() {
            let ev = axum::response::sse::Event::default().data(json);
            return Some((Ok::<_, std::convert::Infallible>(ev), (replay, rx)));
        }
        loop {
            match rx.recv().await {
                Ok(json) => {
                    let ev = axum::response::sse::Event::default().data(json);
                    return Some((Ok::<_, std::convert::Infallible>(ev), (replay, rx)));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    axum::response::sse::Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::default())
        .into_response()
}

async fn bridge_approve_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Path(id): axum::extract::Path<u64>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, &format!("/approve/{id}"), "invalid/expired session");
    }
    match bridge_fetch_approve(id).await {
        Ok(json) => (
            [(header::CONTENT_TYPE, "application/json")],
            json.to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}

async fn bridge_verify_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(_state): State<BridgeState>,
    body: Bytes,
) -> axum::response::Response {
    let parsed: Result<VerifyBody, _> = serde_json::from_slice(&body);
    let Ok(vb) = parsed else {
        return deny(addr, "/verify", "malformed body");
    };
    // Tier C (PRF) sends `unseal_submit`; Tier A (master) sends a passkey `credential`.
    let result = if let Some(cred) = vb.credential {
        bridge_submit_passkey_approval(vb.daemon_token, cred).await
    } else if let Some(us) = vb.unseal_submit {
        bridge_submit_unseal(vb.daemon_token, us).await
    } else {
        return deny(addr, "/verify", "missing credential/unseal_submit");
    };
    match result {
        Ok(msg) => (StatusCode::OK, msg).into_response(),
        Err(err) => {
            log::warn!("🚨 SECURITY: /verify rejected from {} — {err}", addr.ip());
            (StatusCode::BAD_GATEWAY, "rejected").into_response()
        }
    }
}

/// Tier A approval: relay a passkey assertion to the daemon's `submit_passkey_approval`.
async fn bridge_submit_passkey_approval(
    daemon_token: String,
    credential: serde_json::Value,
) -> Result<String> {
    // The daemon reads `credential` as a JSON *string* (`finish_authentication(&str)`);
    // the browser sends an object, so serialize it here.
    let credential = match credential {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    };
    let payload = serde_json::json!({
        "token": daemon_token,
        "credential": credential,
    })
    .to_string()
    .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_passkey_approval".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => return Ok(message),
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// GET /login/challenge — start a passkey authentication; returns options + daemon_token.
async fn bridge_login_challenge_handler(
    State(_state): State<BridgeState>,
) -> axum::response::Response {
    match bridge_login_challenge().await {
        Ok(json) => (
            [(header::CONTENT_TYPE, "application/json")],
            json.to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}

/// POST /login/verify — verify assertion via daemon; on success mint a session id.
async fn bridge_login_verify_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    body: Bytes,
) -> axum::response::Response {
    let Ok(lb) = serde_json::from_slice::<LoginVerifyBody>(&body) else {
        return deny(addr, "/login/verify", "malformed body");
    };
    match bridge_login_verify(lb.daemon_token, lb.assertion).await {
        Ok(()) => {
            let mut sid = [0u8; 24];
            OsRng.fill_bytes(&mut sid);
            let session: String = sid.iter().map(|b| format!("{b:02x}")).collect();
            state.mint_session(session.clone(), 12 * 60 * 60).await;
            log::info!("✅ passkey login from {}", addr.ip());
            (
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::json!({ "session": session }).to_string(),
            )
                .into_response()
        }
        Err(err) => {
            // Failed assertion = the principal break-in signal.
            log::warn!(
                "🚨 SECURITY: failed passkey login from {} — {err}",
                addr.ip()
            );
            (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
        }
    }
}

/// Start a passkey login: returns merged options (publicKey + mode + daemon_token).
async fn bridge_login_challenge() -> Result<serde_json::Value> {
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "login_challenge".into(),
            payload: Vec::new(),
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge { options, token, .. } => {
                let mut v: serde_json::Value =
                    serde_json::from_str(&options).unwrap_or_else(|_| serde_json::json!({}));
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("mode".into(), serde_json::json!("login"));
                    obj.insert("daemon_token".into(), serde_json::json!(token));
                }
                return Ok(v);
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// Forward a login assertion to the daemon; Ok means the passkey is valid.
async fn bridge_login_verify(daemon_token: String, assertion: String) -> Result<()> {
    let payload = serde_json::json!({
        "token": daemon_token,
        "assertion": assertion,
    })
    .to_string()
    .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "login_verify".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { .. } => return Ok(()),
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// GET /session/check — 200 if the session is still valid, 403 otherwise.
/// Lets the browser reuse a stored session after refresh without a new Touch ID.
async fn bridge_session_check_handler(
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
) -> axum::response::Response {
    // Not logged as an attack: this is the legitimate "is my stored session still valid?" probe.
    if state.session_valid(q.session.as_deref()).await {
        (StatusCode::OK, "ok").into_response()
    } else {
        (StatusCode::FORBIDDEN, "expired").into_response()
    }
}

/// GET /secrets — list secret aliases + tier (session-gated). No values, ever.
async fn bridge_secrets_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SessionQuery>,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/secrets", "invalid/expired session");
    }
    match bridge_list_secrets().await {
        Ok(json) => (
            [(header::CONTENT_TYPE, "application/json")],
            json.to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}

/// Fetch the secret inventory from the daemon (alias + tier only — never values).
async fn bridge_list_secrets() -> Result<serde_json::Value> {
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "list_secrets".into(),
            payload: Vec::new(),
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::MetadataList { entries } => {
                let items: Vec<serde_json::Value> = entries
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "alias": e.alias,
                            "type": e.secret_type.to_string(),
                            "protection": e.protection,
                            "created_at": e.created_at,
                        })
                    })
                    .collect();
                return Ok(serde_json::json!({ "secrets": items }));
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// GET /seal/challenge — start a PRF seal for a new secret (session-gated).
async fn bridge_seal_challenge_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<BridgeState>,
    axum::extract::Query(q): axum::extract::Query<SealChallengeQuery>,
) -> axum::response::Response {
    if !state.session_valid(q.session.as_deref()).await {
        return deny(addr, "/seal/challenge", "invalid/expired session");
    }
    match bridge_fetch_seal(&q.alias, &q.key, &q.secret_type, q.generate.as_deref()).await {
        Ok(json) => (
            [(header::CONTENT_TYPE, "application/json")],
            json.to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}

/// POST /seal/submit — forward the browser's SealSubmit to the daemon.
/// Gated implicitly by the unguessable daemon_token issued by session-gated /seal/challenge.
async fn bridge_seal_submit_handler(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(_state): State<BridgeState>,
    body: Bytes,
) -> axum::response::Response {
    let Ok(sb) = serde_json::from_slice::<SealSubmitBody>(&body) else {
        return deny(addr, "/seal/submit", "malformed body");
    };
    match bridge_submit_seal(sb.daemon_token, sb.seal_submit).await {
        Ok(msg) => (StatusCode::OK, msg).into_response(),
        Err(err) => {
            log::warn!(
                "🚨 SECURITY: /seal/submit rejected from {} — {err}",
                addr.ip()
            );
            (StatusCode::BAD_GATEWAY, "rejected").into_response()
        }
    }
}

/// Ask the daemon to start a seal for `alias`.`key`; returns merged challenge + daemon_token.
async fn bridge_fetch_seal(
    alias: &str,
    key: &str,
    secret_type: &str,
    generate: Option<&str>,
) -> Result<serde_json::Value> {
    let payload = serde_json::json!({
        "alias": alias,
        "key": key,
        "type": secret_type,
        "generate": generate,
    })
    .to_string()
    .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "request_seal".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                options,
                mode,
                data,
                token,
                ..
            } => {
                let mut v: serde_json::Value =
                    serde_json::from_str(&options).unwrap_or_else(|_| serde_json::json!({}));
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("mode".into(), serde_json::json!(mode));
                    if let Some(d) = &data {
                        if let Ok(dv) = serde_json::from_str::<serde_json::Value>(d) {
                            obj.insert("data".into(), dv);
                        }
                    }
                    obj.insert("daemon_token".into(), serde_json::json!(token));
                }
                return Ok(v);
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// Forward the browser's SealSubmit to the daemon's `submit_seal`.
async fn bridge_submit_seal(daemon_token: String, seal_submit: String) -> Result<String> {
    let payload = serde_json::json!({
        "token": daemon_token,
        "seal_submit": seal_submit,
    })
    .to_string()
    .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_seal".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => return Ok(message),
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// Ask the daemon to start the unseal flow for `request_id`; returns the merged
/// challenge JSON (publicKey options + mode + data + daemon_token) for the browser.
async fn bridge_fetch_approve(request_id: u64) -> Result<serde_json::Value> {
    let payload = serde_json::json!({ "request_id": request_id })
        .to_string()
        .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "approve".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Challenge {
                options,
                mode,
                data,
                token,
                ..
            } => {
                let mut v: serde_json::Value =
                    serde_json::from_str(&options).unwrap_or_else(|_| serde_json::json!({}));
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("mode".into(), serde_json::json!(mode));
                    if let Some(d) = &data {
                        if let Ok(dv) = serde_json::from_str::<serde_json::Value>(d) {
                            obj.insert("data".into(), dv);
                        }
                    }
                    obj.insert("daemon_token".into(), serde_json::json!(token));
                }
                return Ok(v);
            }
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

/// Forward the browser's SalsaBox submission to the daemon's `submit_unseal`.
async fn bridge_submit_unseal(daemon_token: String, unseal_submit: String) -> Result<String> {
    let payload = serde_json::json!({
        "token": daemon_token,
        "unseal_submit": unseal_submit,
    })
    .to_string()
    .into_bytes();
    let mut stream = connect_daemon(false)?;
    send_request(
        &mut stream,
        &ClientRequest::AdminAction {
            command: "submit_unseal".into(),
            payload,
        },
    )
    .await?;
    loop {
        match read_response(&mut stream).await? {
            DaemonResponse::Ok { message } => return Ok(message),
            DaemonResponse::Error { code, msg } => anyhow::bail!("{code}: {msg}"),
            _ => {}
        }
    }
}

#[cfg(test)]
mod bridge_gate_tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.insert(*k, HeaderValue::from_str(v).expect("value"));
        }
        m
    }

    #[test]
    fn token_is_128_bit_base64url_and_unique() {
        let a = new_bridge_token();
        assert_eq!(a.len(), 22);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(a, new_bridge_token());
    }

    #[test]
    fn challenge_requires_exact_token() {
        let t = "abcdefghijklmnopqrstuv";
        assert!(check_bridge_request(&h(&[]), t, None).is_err());
        assert!(check_bridge_request(
            &h(&[(BRIDGE_TOKEN_HEADER, "abcdefghijklmnopqrstuw")]),
            t,
            None
        )
        .is_err());
        assert!(check_bridge_request(&h(&[(BRIDGE_TOKEN_HEADER, "abc")]), t, None).is_err());
        assert!(check_bridge_request(&h(&[(BRIDGE_TOKEN_HEADER, t)]), t, None).is_ok());
    }

    #[test]
    fn verify_requires_token_and_own_origin() {
        let t = "abcdefghijklmnopqrstuv";
        let allowed = vec!["https://airlock.example:8444".to_string()];
        let ok = h(&[
            (BRIDGE_TOKEN_HEADER, t),
            ("origin", "https://airlock.example:8444"),
        ]);
        assert!(check_bridge_request(&ok, t, Some(&allowed)).is_ok());
        let no_origin = h(&[(BRIDGE_TOKEN_HEADER, t)]);
        assert!(check_bridge_request(&no_origin, t, Some(&allowed)).is_err());
        let foreign = h(&[(BRIDGE_TOKEN_HEADER, t), ("origin", "https://evil.example")]);
        assert!(check_bridge_request(&foreign, t, Some(&allowed)).is_err());
        let no_token = h(&[("origin", "https://airlock.example:8444")]);
        assert!(check_bridge_request(&no_token, t, Some(&allowed)).is_err());
    }

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
