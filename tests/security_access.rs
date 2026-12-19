use std::sync::Arc;

use airlock_core::{SecretType, Vault};
use airlockd::process::sanitize_alias;
use airlockd::server::{handle_client, DaemonState};
use anyhow::Result;
use nix::unistd::{Gid, Uid};
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags, SockaddrStorage};
use std::io::IoSlice;
use std::os::unix::io::AsRawFd;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

const MASTER_PASSWORD: &str = "strong-master";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_rejects_untrusted_uid() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;
    vault.add_secret(
        "demo",
        SecretType::EnvVar,
        "DEMO_CONTENT",
        MASTER_PASSWORD,
        1000,
    )?;

    let rogue_uid = Uid::from_raw(u32::MAX - 1);
    let rogue_gid = Gid::from_raw(u32::MAX - 1);
    let target_user = "rogue".to_string();
    let state = Arc::new(Mutex::new(DaemonState::new(
        vault,
        MASTER_PASSWORD.to_string(),
        target_user,
        rogue_uid,
        rogue_gid,
    )));

    let (client, server) = UnixStream::pair()?;
    let mut client = send_preface(client, true)?;
    let server_task = tokio::spawn(handle_client(server, state, None));

    send_request(
        &mut client,
        &airlock_core::ClientRequest::Run {
            alias: "demo".into(),
            args: vec!["/bin/echo".into(), "hello".into()],
        },
    )
    .await?;

    match read_response(&mut client).await? {
        airlock_core::DaemonResponse::Error { code, .. } => assert_eq!(code, 403),
        other => panic!("unexpected response: {:?}", other),
    }

    server_task.await??;
    Ok(())
}

#[test]
fn sanitize_alias_strips_traversal() {
    let alias = "../../etc/passwd";
    let sanitized = sanitize_alias(alias);
    assert!(!sanitized.contains('/'));
    assert!(!sanitized.contains('.'));
    assert!(sanitized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_'));
}

async fn send_request(
    stream: &mut UnixStream,
    request: &airlock_core::ClientRequest,
) -> Result<()> {
    let body = serde_json::to_vec(request)?;
    stream.write_all(&(body.len() as u32).to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_response(stream: &mut UnixStream) -> Result<airlock_core::DaemonResponse> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let response = serde_json::from_slice(&buf)?;
    Ok(response)
}

fn send_preface(stream: UnixStream, send_fds: bool) -> Result<UnixStream> {
    let std_stream = stream.into_std()?;
    let flag = [if send_fds { 1u8 } else { 0u8 }];
    let iov = [IoSlice::new(&flag)];
    if send_fds {
        let fds = [
            std::io::stdin().as_raw_fd(),
            std::io::stdout().as_raw_fd(),
            std::io::stderr().as_raw_fd(),
        ];
        let cmsg = ControlMessage::ScmRights(&fds);
        sendmsg::<SockaddrStorage>(
            std_stream.as_raw_fd(),
            &iov,
            &[cmsg],
            MsgFlags::empty(),
            None,
        )?;
    } else {
        sendmsg::<SockaddrStorage>(std_stream.as_raw_fd(), &iov, &[], MsgFlags::empty(), None)?;
    }
    std_stream.set_nonblocking(true)?;
    Ok(UnixStream::from_std(std_stream)?)
}
