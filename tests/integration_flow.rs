use std::sync::Arc;

use airlock_core::{ClientRequest, DaemonResponse, SecretType, Vault};
use airlockd::passkey::PasskeyManager;
use airlockd::server::{handle_client, DaemonState};
use anyhow::Result;
use nix::unistd::{Gid, Uid, User};
use nix::sys::socket::{sendmsg, MsgFlags, SockaddrStorage};
use std::io::IoSlice;
use std::os::unix::io::AsRawFd;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

const MASTER_PASSWORD: &str = "integration-master";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approve_requires_registered_passkey() -> Result<()> {
    let temp = TempDir::new()?;
    let db_path = temp.path().join("vault.db");
    let vault = Vault::new_with_key(&db_path, MASTER_PASSWORD)?;
    vault.add_secret(
        "demo",
        SecretType::EnvVar,
        "DEMO_SECRET",
        MASTER_PASSWORD,
        1000,
    )?;

    let current_uid = Uid::current();
    let current_gid = Gid::current();
    let target_user = User::from_uid(current_uid)?
        .map(|u| u.name)
        .unwrap_or_else(|| "unknown".to_string());
    let state = Arc::new(Mutex::new(DaemonState::new(
        vault,
        MASTER_PASSWORD.to_string(),
        target_user,
        current_uid,
        current_gid,
    )));

    let passkey = PasskeyManager::new("localhost", "http://localhost")?;
    let (client, server) = UnixStream::pair()?;
    let mut client = send_preface(client)?;
    let server_state = state.clone();
    let passkey = std::sync::Arc::new(passkey);
    tokio::spawn(async move {
        let _ = handle_client(server, server_state, Some(passkey)).await;
    });

    let payload = serde_json::json!({ "request_id": 42 })
        .to_string()
        .into_bytes();
    send_request(
        &mut client,
        &ClientRequest::AdminAction {
            command: "approve".into(),
            payload,
        },
    )
    .await?;

    match read_response(&mut client).await? {
        DaemonResponse::Error { code, msg } => {
            assert_eq!(code, 412, "expected no-passkey error");
            assert!(msg.contains("no passkeys"));
        }
        other => panic!("unexpected response: {:?}", other),
    }

    Ok(())
}

async fn send_request(stream: &mut UnixStream, request: &ClientRequest) -> Result<()> {
    let body = serde_json::to_vec(request)?;
    stream.write_all(&(body.len() as u32).to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_response(stream: &mut UnixStream) -> Result<DaemonResponse> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let response = serde_json::from_slice(&buf)?;
    Ok(response)
}

fn send_preface(stream: UnixStream) -> Result<UnixStream> {
    let std_stream = stream.into_std()?;
    let flag = [0u8];
    let iov = [IoSlice::new(&flag)];
    sendmsg::<SockaddrStorage>(std_stream.as_raw_fd(), &iov, &[], MsgFlags::empty(), None)?;
    std_stream.set_nonblocking(true)?;
    Ok(UnixStream::from_std(std_stream)?)
}
