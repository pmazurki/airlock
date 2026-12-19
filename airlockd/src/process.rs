use std::collections::HashMap;
use std::fs::File;
use std::os::unix::io::{FromRawFd, RawFd};
use std::process::Stdio;

use zeroize::Zeroize;

use anyhow::Result;
use log::{debug, info};
use nix::unistd::User;
use tokio::process::Command;

pub struct ClientStdio {
    stdin: File,
    stdout: File,
    stderr: File,
}

impl ClientStdio {
    pub fn from_raw_fds(fds: [RawFd; 3]) -> Self {
        // Safety: fds are provided via SCM_RIGHTS and owned by this process now.
        unsafe {
            Self {
                stdin: File::from_raw_fd(fds[0]),
                stdout: File::from_raw_fd(fds[1]),
                stderr: File::from_raw_fd(fds[2]),
            }
        }
    }

    pub fn clone_stdio(&self) -> Result<(Stdio, Stdio, Stdio)> {
        Ok((
            Stdio::from(self.stdin.try_clone()?),
            Stdio::from(self.stdout.try_clone()?),
            Stdio::from(self.stderr.try_clone()?),
        ))
    }
}

pub struct ProcessLauncher {
    clear_env: bool,
}

impl ProcessLauncher {
    pub fn new(clear_env: bool) -> Self {
        Self { clear_env }
    }

    pub async fn spawn_with_secrets(
        &self,
        cmd: String,
        args: Vec<String>,
        mut secrets: HashMap<String, String>,
        target_user: String,
        client_stdio: Option<&ClientStdio>,
    ) -> Result<tokio::process::Child> {
        let user =
            User::from_name(&target_user)?.ok_or_else(|| anyhow::anyhow!("User not found"))?;
        let uid = user.uid;
        let gid = user.gid;

        let mut command = Command::new(&cmd);
        command.args(args);
        if let Some(fds) = client_stdio {
            let (stdin, stdout, stderr) = fds.clone_stdio()?;
            command.stdin(stdin);
            command.stdout(stdout);
            command.stderr(stderr);
        } else {
            command.stdin(Stdio::inherit());
            command.stdout(Stdio::inherit());
            command.stderr(Stdio::inherit());
        }

        if self.clear_env {
            command.env_clear();
        }

        let keys: Vec<String> = secrets.keys().cloned().collect();
        info!(
            "launching '{}' as '{}' with {} injected variables",
            cmd,
            target_user,
            keys.len()
        );
        debug!("Injected variables: {:?}", keys);
        command.envs(&secrets);
        for v in secrets.values_mut() {
            v.zeroize();
        }
        secrets.clear();

        unsafe {
            command.pre_exec(move || {
                nix::unistd::setgid(gid)?;
                nix::unistd::setuid(uid)?;
                Ok(())
            });
        }

        let child = command.spawn()?;
        if let Some(pid) = child.id() {
            info!("spawned process pid {}", pid);
        }
        Ok(child)
    }
}

pub fn sanitize_alias(alias: &str) -> String {
    alias
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::sanitize_alias;

    #[test]
    fn sanitize_alias_keeps_safe_characters() {
        let alias = "valid_ALIAS_123";
        assert_eq!(sanitize_alias(alias), alias);
    }

    #[test]
    fn sanitize_alias_strips_unsafe_characters() {
        let alias = "../etc/passwd";
        let sanitized = sanitize_alias(alias);
        assert!(!sanitized.contains('/'));
        assert!(!sanitized.contains('.'));
    }
}
