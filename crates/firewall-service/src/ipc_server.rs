use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use std::time::Duration;

use firewall_ipc::{
    decode_frame, encode_frame, ClientRequest, ClientRole, ServerEvent, MAX_IPC_FRAME_BYTES,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{broadcast, mpsc, watch, Semaphore};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    RevertToSelf, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

/// Maximum concurrent local desktop IPC clients served simultaneously.
const MAX_CONCURRENT_IPC_CLIENTS: usize = 32;

/// SDDL with Mandatory Integrity Label (`Medium` floor) blocking Low-Integrity/sandboxed clients.
const PIPE_SDDL_WITH_ML: PCWSTR = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)");

/// Fallback DACL-only SDDL if the current token lacks privilege to stamp a SACL/ML label
/// (e.g., unprivileged unit-test processes).
const PIPE_SDDL_DACL_ONLY: PCWSTR = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Read a single newline-delimited UTF-8 frame capped at `max_bytes` so a malformed or
/// hostile peer cannot cause unbounded memory allocation (OOM DoS).
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    if out.capacity() > 64 * 1024 {
        out.shrink_to(64 * 1024);
    }
    let mut raw: Vec<u8> = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if raw.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC frame exceeds maximum allowed size",
                ));
            }
            raw.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        }
        if raw.len().saturating_add(chunk.len()) > max_bytes {
            let len = chunk.len();
            reader.consume(len);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC frame exceeds maximum allowed size",
            ));
        }
        raw.extend_from_slice(chunk);
        let len = chunk.len();
        reader.consume(len);
    }
    if raw.is_empty() {
        return Ok(0);
    }
    let text = std::str::from_utf8(&raw).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid UTF-8 in IPC frame: {e}"),
        )
    })?;
    out.push_str(text);
    Ok(raw.len())
}

/// Create a hardened async Windows Named Pipe server instance with explicit DACL.
/// The first instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE` so Windows guarantees we own
/// the pipe's security descriptor and cannot attach to a squatted pipe.
fn create_hardened_pipe_instance_with_sddl(
    pipe_name: &str,
    first_instance: bool,
    sddl: PCWSTR,
) -> std::io::Result<NamedPipeServer> {
    let wide_name = to_wide(pipe_name);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, None)
            .map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
            })?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }

        let handle = CreateNamedPipeW(
            PCWSTR(wide_name.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            Some(&sa),
        );

        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }

        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        NamedPipeServer::from_raw_handle(handle.0)
    }
}

fn create_hardened_pipe_instance(
    pipe_name: &str,
    first_instance: bool,
) -> std::io::Result<NamedPipeServer> {
    match create_hardened_pipe_instance_with_sddl(pipe_name, first_instance, PIPE_SDDL_WITH_ML) {
        Ok(p) => Ok(p),
        Err(e) if matches!(e.raw_os_error(), Some(5) | Some(1314)) => {
            create_hardened_pipe_instance_with_sddl(pipe_name, first_instance, PIPE_SDDL_DACL_ONLY)
        }
        Err(e) => Err(e),
    }
}

/// Request envelope sent from an IPC client task to the central engine.
pub struct IncomingClientCommand {
    pub request: ClientRequest,
    pub client_role: ClientRole,
    pub reply_tx: Option<mpsc::Sender<ServerEvent>>,
}

struct RevertGuard;
impl Drop for RevertGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RevertToSelf();
        }
    }
}

/// Authenticate the connected Named Pipe client's kernel token via `ImpersonateNamedPipeClient`
/// and `OpenThreadToken`. Must be called only AFTER the client has written at least one byte
/// (otherwise `npfs.sys` returns `ERROR_CANNOT_IMPERSONATE`), and synchronously without `.await`.
/// Eliminates PID-reuse TOCTOU present in `GetNamedPipeClientProcessId` and `OpenProcess`.
fn detect_pipe_client_role_impersonated(raw_pipe_handle: HANDLE) -> ClientRole {
    unsafe {
        if ImpersonateNamedPipeClient(raw_pipe_handle).is_err() {
            return ClientRole::StandardUser;
        }
        let _revert = RevertGuard;
        let mut tok = HANDLE::default();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut tok).is_err() {
            return ClientRole::StandardUser;
        }
        drop(_revert);
        let is_admin = crate::managed::is_impersonation_token_elevated_admin(tok);
        let _ = CloseHandle(tok);
        if is_admin {
            ClientRole::Admin
        } else {
            ClientRole::StandardUser
        }
    }
}

async fn recreate_pipe_with_backoff(
    pipe_name: &str,
    first_instance: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<NamedPipeServer> {
    let mut backoff_ms = 100u64;
    loop {
        match create_hardened_pipe_instance(pipe_name, first_instance) {
            Ok(p) => return Some(p),
            Err(e) => {
                tracing::error!(
                    pipe = %pipe_name,
                    first_instance,
                    error = %e,
                    "Failed to create hardened Named Pipe instance; retrying"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return None;
                        }
                    }
                }
                backoff_ms = (backoff_ms * 2).min(2000);
            }
        }
    }
}

/// Run the multi-client async Named Pipe server until `shutdown_rx` signals `true`.
pub async fn run_pipe_server(
    pipe_name: String,
    cmd_tx: mpsc::Sender<IncomingClientCommand>,
    event_tx: broadcast::Sender<ServerEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let pipe_name = Arc::new(pipe_name);
    let client_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let mut server = match recreate_pipe_with_backoff(&pipe_name, true, &mut shutdown_rx).await {
        Some(p) => p,
        None => return Ok(()),
    };
    tracing::info!(pipe = %pipe_name, "Hardened Named Pipe IPC server listening");

    loop {
        tokio::select! {
            res = server.connect() => {
                match res {
                    Ok(()) => {
                        let connected = server;
                        // Create the next server instance BEFORE spawning/dropping `connected` so
                        // we never drop to 0 open instances and release ownership of the pipe name.
                        server = match recreate_pipe_with_backoff(&pipe_name, false, &mut shutdown_rx).await {
                            Some(next) => next,
                            None => break,
                        };
                        let Ok(permit) = Arc::clone(&client_permits).try_acquire_owned() else {
                            tracing::warn!("Rejecting IPC client: concurrent limit reached");
                            drop(connected);
                            continue;
                        };
                        let cmd_tx = cmd_tx.clone();
                        let event_rx = event_tx.subscribe();
                        let shutdown_child = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_client(connected, cmd_tx, event_rx, shutdown_child).await;
                        });
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Named pipe connect error");
                        // Allocate replacement BEFORE dropping failed `server` to prevent squatting window.
                        let next = recreate_pipe_with_backoff(&pipe_name, false, &mut shutdown_rx).await;
                        drop(server);
                        server = match next {
                            Some(p) => p,
                            None => break,
                        };
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Named Pipe IPC server shutting down");
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn handle_client(
    pipe: NamedPipeServer,
    cmd_tx: mpsc::Sender<IncomingClientCommand>,
    mut broadcast_rx: broadcast::Receiver<ServerEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Raw handle stays valid for the entire lifetime of `read_half` + `write_half`.
    let raw_handle_bits = pipe.as_raw_handle() as usize;
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let (direct_tx, mut direct_rx) = mpsc::channel::<ServerEvent>(64);
    let mut client_role: Option<ClientRole> = None;
    let mut subscribed = false;

    let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(15);

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(handshake_deadline), if client_role.is_none() => {
                tracing::debug!("Disconnecting idle unauthenticated IPC client (handshake timeout)");
                break;
            }
            read_res = read_bounded_line(&mut reader, &mut line, MAX_IPC_FRAME_BYTES) => {
                match read_res {
                    Ok(0) => break, // EOF / client disconnected
                    Ok(_) => {
                        let role = *client_role.get_or_insert_with(|| {
                            detect_pipe_client_role_impersonated(HANDLE(raw_handle_bits as *mut c_void))
                        });
                        match decode_frame::<ClientRequest>(&line) {
                            Ok(request) => {
                                if matches!(request, ClientRequest::Subscribe) {
                                    subscribed = true;
                                }
                                if cmd_tx
                                    .send(IncomingClientCommand {
                                        request,
                                        client_role: role,
                                        reply_tx: Some(direct_tx.clone()),
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) => {
                                let err_ev = ServerEvent::OperationResult {
                                    ok: false,
                                    message: format!("Invalid IPC frame: {e}"),
                                };
                                if let Ok(bytes) = encode_frame(&err_ev) {
                                    if tokio::time::timeout(
                                        Duration::from_secs(5),
                                        write_half.write_all(&bytes),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Disconnecting IPC client due to read/frame error");
                        break;
                    }
                }
            }
            Some(ev) = direct_rx.recv() => {
                if let Ok(bytes) = encode_frame(&ev) {
                    match tokio::time::timeout(Duration::from_secs(5), write_half.write_all(&bytes)).await {
                        Ok(Ok(())) => {}
                        _ => break,
                    }
                }
            }
            bcast = broadcast_rx.recv() => {
                match bcast {
                    Ok(ev) => {
                        if let Ok(bytes) = encode_frame(&ev) {
                            match tokio::time::timeout(Duration::from_secs(5), write_half.write_all(&bytes)).await {
                                Ok(Ok(())) => {}
                                _ => break,
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        tracing::debug!(missed, "IPC client lagged on broadcast; requesting state resync");
                        if subscribed {
                            let role = client_role.unwrap_or(ClientRole::StandardUser);
                            let _ = cmd_tx.try_send(IncomingClientCommand {
                                request: ClientRequest::Subscribe,
                                client_role: role,
                                reply_tx: Some(direct_tx.clone()),
                            });
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn bounded_line_rejects_oversized_frame() {
        let big = vec![b'a'; 2048];
        let mut reader = BufReader::new(&big[..]);
        let mut out = String::new();
        let err = read_bounded_line(&mut reader, &mut out, 512)
            .await
            .expect_err("oversized frame must error");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let ok_bytes = b"{\"type\":\"subscribe\"}\n";
        let mut reader2 = BufReader::new(&ok_bytes[..]);
        let n = read_bounded_line(&mut reader2, &mut out, 512)
            .await
            .expect("valid frame");
        assert_eq!(n, ok_bytes.len());
        assert_eq!(out.trim(), "{\"type\":\"subscribe\"}");
    }
}
