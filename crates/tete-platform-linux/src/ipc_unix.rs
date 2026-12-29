//! Linux Unix Domain Socket IPC server authenticated via `SO_PEERCRED`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use firewall_ipc::{decode_frame, encode_frame, ClientRequest, ClientRole, ServerEvent};
use tete_core::types::IncomingClientCommand;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};

const MAX_CLIENT_FRAME_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_IPC_CLIENTS: usize = 40;
const MAX_STANDARD_USER_CLIENTS: usize = 24;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default Unix Domain Socket path (`/run/tete/tete.sock` when root, otherwise user runtime dir).
pub fn default_socket_path() -> PathBuf {
    if unsafe { libc::geteuid() } == 0 {
        PathBuf::from("/run/tete/tete.sock")
    } else if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("tete.sock")
    } else {
        let uid = unsafe { libc::geteuid() };
        PathBuf::from(format!("/tmp/tete-{uid}.sock"))
    }
}

/// Read a single UTF-8 NDJSON line capped at `max_bytes` to prevent memory exhaustion.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    let mut raw = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            total += take;
            if total > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC frame exceeded maximum allowed size",
                ));
            }
            raw.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        total += len;
        if total > max_bytes {
            reader.consume(len);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC frame exceeded maximum allowed size",
            ));
        }
        raw.extend_from_slice(avail);
        reader.consume(len);
    }
    if raw.is_empty() {
        return Ok(0);
    }
    let text = String::from_utf8(raw).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "IPC frame is not UTF-8")
    })?;
    out.push_str(&text);
    Ok(out.len())
}

fn classify_peer_role(stream: &UnixStream) -> ClientRole {
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == 0 => ClientRole::Admin,
        _ => ClientRole::StandardUser,
    }
}

struct StdUserSlotGuard(Arc<AtomicUsize>);
impl Drop for StdUserSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn run_unix_ipc_server(
    socket_path: &Path,
    cmd_tx: mpsc::Sender<IncomingClientCommand>,
    event_tx: broadcast::Sender<ServerEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    if let Some(parent) = socket_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    // When running as root (`/run/tete/tete.sock`), allow desktop users to connect while
    // authenticating every peer strictly via kernel `SO_PEERCRED` (`uid == 0` -> Admin).
    let mode = if unsafe { libc::geteuid() } == 0 {
        0o666
    } else {
        0o600
    };
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode));
    tracing::info!(socket = %socket_path.display(), "Listening on Unix Domain Socket");

    let client_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let std_user_count = Arc::new(AtomicUsize::new(0));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Unix socket accept failed");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&client_permits).try_acquire_owned() else {
                    tracing::warn!("Rejecting Unix IPC client: concurrent cap reached");
                    drop(stream);
                    continue;
                };
                let role = classify_peer_role(&stream);
                let std_guard = if !role.is_admin() {
                    let prev = std_user_count.fetch_add(1, Ordering::Relaxed);
                    if prev >= MAX_STANDARD_USER_CLIENTS {
                        std_user_count.fetch_sub(1, Ordering::Relaxed);
                        tracing::warn!("Rejecting non-root Unix IPC client: reserving slots for root");
                        drop(stream);
                        continue;
                    }
                    Some(StdUserSlotGuard(Arc::clone(&std_user_count)))
                } else {
                    None
                };
                let cmd_tx = cmd_tx.clone();
                let mut event_rx = event_tx.subscribe();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _std_guard = std_guard;
                    let (read_half, mut write_half) = tokio::io::split(stream);
                    let mut reader = BufReader::new(read_half);
                    let (reply_tx, mut reply_rx) = mpsc::channel::<ServerEvent>(64);
                    let mut line = String::new();
                    let mut subscribed = false;

                    loop {
                        tokio::select! {
                            res = read_bounded_line(&mut reader, &mut line, MAX_CLIENT_FRAME_BYTES) => {
                                match res {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        let Ok(req) = decode_frame::<ClientRequest>(&line) else {
                                            continue;
                                        };
                                        if matches!(req, ClientRequest::Subscribe) {
                                            subscribed = true;
                                        }
                                        let _ = cmd_tx.send(IncomingClientCommand {
                                            request: req,
                                            client_role: role,
                                            reply_tx: Some(reply_tx.clone()),
                                        }).await;
                                    }
                                }
                            }
                            Some(ev) = reply_rx.recv() => {
                                if let Ok(bytes) = encode_frame(&ev) {
                                    if tokio::time::timeout(WRITE_TIMEOUT, write_half.write_all(&bytes)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            res = event_rx.recv(), if subscribed => {
                                match res {
                                    Ok(ev) => {
                                        if let Ok(bytes) = encode_frame(&ev) {
                                            if tokio::time::timeout(WRITE_TIMEOUT, write_half.write_all(&bytes)).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                    Err(broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unix_socket_ndjson_roundtrip_and_peer_cred() {
        let sock_path =
            std::env::temp_dir().join(format!("tete_ipc_test_{}.sock", std::process::id()));
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let (event_tx, _) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let sp = sock_path.clone();
        let server = tokio::spawn(async move {
            run_unix_ipc_server(&sp, cmd_tx, event_tx, shutdown_rx)
                .await
                .unwrap();
        });

        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sock_path.exists(), "socket file should be created");

        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        let frame = encode_frame(&ClientRequest::Subscribe).unwrap();
        client.write_all(&frame).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .unwrap()
            .expect("command received");
        assert!(matches!(received.request, ClientRequest::Subscribe));
        let expected_role = if unsafe { libc::geteuid() } == 0 {
            ClientRole::Admin
        } else {
            ClientRole::StandardUser
        };
        assert_eq!(received.client_role, expected_role);

        received
            .reply_tx
            .unwrap()
            .send(ServerEvent::OperationResult {
                ok: true,
                message: "pong".into(),
            })
            .await
            .unwrap();

        let mut reader = BufReader::new(client);
        let mut resp_line = String::new();
        let n = read_bounded_line(&mut reader, &mut resp_line, 4096)
            .await
            .unwrap();
        assert!(n > 0);
        let ev = decode_frame::<ServerEvent>(&resp_line).unwrap();
        assert!(matches!(
            ev,
            ServerEvent::OperationResult { ok: true, message } if message == "pong"
        ));

        let _ = shutdown_tx.send(true);
        let _ = server.await;
        assert!(
            !sock_path.exists(),
            "socket should be cleaned up on shutdown"
        );
    }
}
