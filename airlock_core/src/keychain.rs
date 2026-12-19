//! macOS Keychain access via `security(1)`.
//!
//! Shared by the daemon (secret read on `run`) and the CLI (pinning the reference
//! on `keychain add`). The secret itself is never stored or logged here — it comes
//! back only through the subprocess's stdout.

use crate::error::AirlockError;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Absolute path — we do not trust a `PATH` inherited from the startup script.
const SECURITY_BIN: &str = "/usr/bin/security";

/// How long we wait for `security`. A locked keychain or an ACL prompt can hang
/// forever, and the call is synchronous inside the daemon's mutex —
/// without a limit a single entry freezes all of airlock.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The entry airlock uses to protect its own vault. Allowing a reference to it would
/// hand the master key to any `run` command as an environment variable.
const DENY_SERVICE: &str = "airlock";

pub fn subcommand(kind: &str) -> Result<&'static str, AirlockError> {
    match kind {
        // Passwords saved by Safari are *internet* passwords.
        "internet" => Ok("find-internet-password"),
        "generic" => Ok("find-generic-password"),
        other => Err(AirlockError::InvalidInput(format!(
            "unknown Keychain entry kind: '{other}' (internet|generic)"
        ))),
    }
}

/// We refuse to reference entries airlock uses to protect itself.
pub fn ensure_not_denied(service: &str, account: &str) -> Result<(), AirlockError> {
    if service.eq_ignore_ascii_case(DENY_SERVICE) {
        return Err(AirlockError::InvalidInput(format!(
            "refused: '{service}' is an airlock entry (account '{account}') — \
             a reference to it would hand the master key to a `run` command"
        )));
    }
    Ok(())
}

/// Data utworzenia wpisu (`cdat`), np. `20260111224644Z`.
///
/// Serves as a **fingerprint** pinning the reference to a specific entry: if someone
/// plants their own entry with the same service and account, it will have a different
/// creation date and the read will be rejected.
pub fn parse_cdat(metadata: &str) -> Option<String> {
    for line in metadata.lines() {
        let line = line.trim();
        if !line.starts_with("\"cdat\"") {
            continue;
        }
        // Format: "cdat"<timedate>=0x3230...5A00  "20260111224644Z\000"
        // The value is the LAST quoted token AFTER the '=' sign. Without anchoring
        // on '=', a line like `"cdat"` on its own returned the attribute name.
        let Some((_, rhs)) = line.split_once('=') else {
            continue;
        };
        let Some(close) = rhs.rfind('"') else {
            continue;
        };
        let Some(open) = rhs[..close].rfind('"') else {
            continue;
        };
        let val = rhs[open + 1..close].trim_end_matches("\\000").trim();
        // The date has the form YYYYMMDDhhmmssZ — filters out stray tokens.
        if val.len() >= 9
            && val.ends_with('Z')
            && val[..val.len() - 1].bytes().all(|b| b.is_ascii_digit())
        {
            return Some(val.to_string());
        }
    }
    None
}

fn base_cmd(kind: &str, service: &str, account: &str) -> Result<Command, AirlockError> {
    ensure_not_denied(service, account)?;
    let mut cmd = Command::new(SECURITY_BIN);
    cmd.arg(subcommand(kind)?)
        .arg("-s")
        .arg(service)
        // `account` is REQUIRED: matching on the service alone let any process
        // under this uid plant its own entry and hijack the read.
        .arg("-a")
        .arg(account);
    Ok(cmd)
}

/// Run `security` with a timeout and return stdout. `want_secret` controls `-w`.
fn run(mut cmd: Command, want_secret: bool, service: &str) -> Result<Vec<u8>, AirlockError> {
    if want_secret {
        cmd.arg("-w");
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AirlockError::InvalidInput(format!("failed to run `security`: {e}")))?;

    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = Vec::new();
                if let Some(mut so) = child.stdout.take() {
                    let _ = so.read_to_end(&mut out);
                }
                let mut err = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err);
                }
                if !status.success() {
                    // `security`'s stderr does not contain the password — safe to show, to
                    // tell an ACL denial apart from a missing entry.
                    let detail = err.trim();
                    return Err(AirlockError::SecretNotFound(format!(
                        "Keychain: reading '{service}' failed{}",
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(" ({detail})")
                        }
                    )));
                }
                return Ok(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AirlockError::InvalidInput(format!(
                        "Keychain: `security` did not respond within {}s for '{service}' \
                         (locked keychain or an ACL prompt on a screen nobody is watching)",
                        TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(AirlockError::InvalidInput(format!(
                    "Keychain: error waiting for `security`: {e}"
                )))
            }
        }
    }
}

/// Entry fingerprint (creation date) — for pinning the reference.
pub fn fingerprint(kind: &str, service: &str, account: &str) -> Result<String, AirlockError> {
    // `security` prints attributes to stderr, so we read them in a separate call
    // z przechwyconym stderr.
    ensure_not_denied(service, account)?;
    let out = Command::new(SECURITY_BIN)
        .arg(subcommand(kind)?)
        .arg("-s")
        .arg(service)
        .arg("-a")
        .arg(account)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AirlockError::InvalidInput(format!("failed to run `security`: {e}")))?;
    if !out.status.success() {
        return Err(AirlockError::SecretNotFound(format!(
            "Keychain: no entry '{service}' for account '{account}'"
        )));
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    parse_cdat(&text).ok_or_else(|| {
        AirlockError::InvalidInput(format!(
            "Keychain: could not read the creation date of entry '{service}'"
        ))
    })
}

/// Fetch the password. `expected_fingerprint` pins the read to a specific entry.
pub fn read_secret(
    kind: &str,
    service: &str,
    account: &str,
    expected_fingerprint: Option<&str>,
) -> Result<String, AirlockError> {
    // Fingerprint first — if someone planted their own entry, we refuse BEFORE
    // fetching anything.
    if let Some(expected) = expected_fingerprint {
        let actual = fingerprint(kind, service, account)?;
        if actual != expected {
            return Err(AirlockError::InvalidInput(format!(
                "Keychain: entry '{service}' changed since it was linked \
                 (expected creation {expected}, found {actual}) — refusing to read"
            )));
        }
    }

    let out = run(base_cmd(kind, service, account)?, true, service)?;

    // NOT from_utf8_lossy: a silent U+FFFD would yield a "wrong password" with no hint why.
    let mut raw = String::from_utf8(out).map_err(|_| {
        AirlockError::InvalidInput(format!(
            "Keychain returned non-UTF-8 data for service '{service}'"
        ))
    })?;
    // `-w` appends a newline; NOT trim() — the password may end with a space.
    let secret = raw.trim_end_matches(['\n', '\r']).to_string();
    raw.zeroize();

    if secret.is_empty() {
        return Err(AirlockError::SecretNotFound(format!(
            "Keychain: entry '{service}' has an empty value"
        )));
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn podkomenda_zalezy_od_rodzaju() {
        assert_eq!(subcommand("internet").unwrap(), "find-internet-password");
        assert_eq!(subcommand("generic").unwrap(), "find-generic-password");
    }

    #[test]
    fn unknown_kind_is_error_not_silent_internet() {
        for zly in ["", "internetowy", "INTERNET", "Generic"] {
            assert!(subcommand(zly).is_err(), "kind {zly:?} must be rejected");
        }
    }

    #[test]
    fn airlock_own_entry_is_rejected() {
        // H4: a reference to the master key = handing it to a `run` command
        assert!(ensure_not_denied("airlock", "master_key").is_err());
        assert!(ensure_not_denied("AIRLOCK", "master_key").is_err());
        assert!(ensure_not_denied("Airlock", "cokolwiek").is_err());
        // other services pass
        assert!(ensure_not_denied("portal.example.com", "jan").is_ok());
        assert!(ensure_not_denied("airlock.example.com", "jan").is_ok());
    }

    #[test]
    fn parsuje_date_utworzenia() {
        let meta = r#"
    "acct"<blob>="jan"
    "cdat"<timedate>=0x32303236303131313232343634345A00  "20260111224644Z\000"
    "srvr"<blob>="portal.example.com"
"#;
        assert_eq!(parse_cdat(meta).as_deref(), Some("20260111224644Z"));
    }

    #[test]
    fn brak_daty_to_none_a_nie_panika() {
        assert_eq!(parse_cdat(""), None);
        assert_eq!(parse_cdat("\"acct\"<blob>=\"jan\""), None);
        // regression: a bare attribute name without '=' used to return Some("cdat")
        assert_eq!(parse_cdat("\"cdat\""), None);
        assert_eq!(parse_cdat("\"cdat\"<timedate>=0x00  \"not-a-date\""), None);
        assert_eq!(parse_cdat("\"cdat\"<timedate>=0x00  \"\""), None);
    }

    #[test]
    fn fingerprint_distinguishes_entries() {
        // crux of H5: a planted entry has a different creation date
        let original = "    \"cdat\"<timedate>=0x00  \"20260111224644Z\\000\"";
        let podstawiony = "    \"cdat\"<timedate>=0x00  \"20260803105000Z\\000\"";
        assert_ne!(parse_cdat(original), parse_cdat(podstawiony));
    }
}
