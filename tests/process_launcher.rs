use std::collections::HashMap;

use airlockd::process::{ClientStdio, ProcessLauncher};
use anyhow::Result;
use nix::unistd::{pipe, Uid, User};
use std::fs::File;
use std::io::Read;
use std::os::unix::io::IntoRawFd;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launcher_injects_env_vars() -> Result<()> {
    let current_uid = Uid::current();
    let user = User::from_uid(current_uid)?
        .ok_or_else(|| anyhow::anyhow!("current user not found"))?;

    let mut secrets = HashMap::new();
    secrets.insert("AIRLOCK_TEST".to_string(), "value".to_string());

    let launcher = ProcessLauncher::new(true);

    let (out_r, out_w) = pipe()?;
    let (err_r, err_w) = pipe()?;
    let stdin = File::open("/dev/null")?;
    let client_stdio = ClientStdio::from_raw_fds([
        stdin.into_raw_fd(),
        out_w,
        err_w,
    ]);

    let mut child = launcher
        .spawn_with_secrets(
            "/usr/bin/env".to_string(),
            Vec::new(),
            secrets,
            user.name,
            Some(&client_stdio),
        )
        .await?;

    // Close parent copies of write ends so reads can complete.
    drop(client_stdio);

    let status = child.wait().await?;
    assert!(status.success());

    let mut stdout = String::new();
    let mut file = unsafe { File::from_raw_fd(out_r) };
    file.read_to_string(&mut stdout)?;
    assert!(
        stdout.contains("AIRLOCK_TEST=value"),
        "injected env var was not observed in output"
    );

    // Drain stderr to avoid unused warnings in case of output.
    let mut _stderr = String::new();
    let mut err_file = unsafe { File::from_raw_fd(err_r) };
    let _ = err_file.read_to_string(&mut _stderr);

    Ok(())
}
