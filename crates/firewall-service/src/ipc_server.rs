use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use firewall_ipc::{
    decode_frame, encode_frame, ClientRequest, ClientRole, ServerEvent, MAX_IPC_FRAME_BYTES,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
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
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

/// Maximum concurrent local desktop IPC clients served simultaneously (reserving >= 16 slots for Admin).
const MAX_CONCURRENT_IPC_CLIENTS: usize = 40;
/// Cap on simultaneous `StandardUser` clients so unprivileged users can never exhaust Admin UI slots.
const MAX_STANDARD_USER_CLIENTS: usize = 24;
/// Bounded `CreateNamedPipeW` instance ceiling (instead of `PIPE_UNLIMITED_INSTANCES`).
const MAX_PIPE_INSTANCES: u32 = 64;

/// Protected DACL + Mandatory Integrity Label (`Medium` floor) blocking Low-Integrity/sandboxed clients.
/// Grants `IU` explicit `0x0012019B` (read/write/attrs/sync) WITHOUT `0x0004` (`FILE_CREATE_PIPE_INSTANCE`),
/// preventing unprivileged users from spawning rogue server instances on `\\.\pipe\TeteV1`.
const PIPE_SDDL_WITH_ML: PCWSTR =
    w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)S:(ML;;NW;;;ME)");

/// Fallback Protected DACL-only SDDL if the current token lacks privilege to stamp a SACL/ML label.
const PIPE_SDDL_DACL_ONLY: PCWSTR = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)");

/// Unprivileged fallback SDDL used ONLY when `tete-service` runs un-elevated (e.g. unit tests),
/// where the server process itself holds an `IU` token and needs `FILE_CREATE_PIPE_INSTANCE`
/// to allocate subsequent pipe instances after `connect()`.
const PIPE_SDDL_UNPRIVILEGED_SERVER: PCWSTR =
    w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;IU)");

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

/// Open a local Named Pipe client requesting ONLY `0x0012019B` (read/write/attrs/sync —
/// deliberately omitting bit `0x0004` `FILE_CREATE_PIPE_INSTANCE` which `GENERIC_WRITE`
/// implicitly requests) and enforcing `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` so the
/// server can identify the client token without ever being able to impersonate it for EoP.
pub fn open_pipe_client_least_privilege(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
    const CLIENT_ACCESS_NO_CREATE_INSTANCE: u32 = 0x0012_019B;
    const SECURITY_SQOS_PRESENT_BIT: u32 = 0x0010_0000;
    let wide = to_wide(pipe_name);
    unsafe {
        let handle = CreateFileW(
            PCWSTR(wide.as_ptr()),
            CLIENT_ACCESS_NO_CREATE_INSTANCE,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED
                | FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT_BIT)
                | SECURITY_IDENTIFICATION,
            None,
        )
        .map_err(|e| {
            let hr = e.code().0 as u32;
            if (hr & 0xFFFF_0000) == 0x8007_0000 {
                std::io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
            } else {
                std::io::Error::other(e.to_string())
            }
        })?;
        NamedPipeClient::from_raw_handle(handle.0)
    }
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
            MAX_PIPE_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            Some(&sa),
        );

        let last_err = if handle == INVALID_HANDLE_VALUE {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };

        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }

        if let Some(err) = last_err {
            return Err(err);
        }

        NamedPipeServer::from_raw_handle(handle.0)
    }
}

fn create_hardened_pipe_instance(
    pipe_name: &str,
    first_instance: bool,
) -> std::io::Result<NamedPipeServer> {
    if !crate::managed::is_current_process_elevated_admin() {
        return create_hardened_pipe_instance_with_sddl(
            pipe_name,
            first_instance,
            PIPE_SDDL_UNPRIVILEGED_SERVER,
        );
    }
    match create_hardened_pipe_instance_with_sddl(pipe_name, first_instance, PIPE_SDDL_WITH_ML) {
        Ok(p) => Ok(p),
        Err(e) if matches!(e.raw_os_error(), Some(5) | Some(1314)) => {
            create_hardened_pipe_instance_with_sddl(pipe_name, first_instance, PIPE_SDDL_DACL_ONLY)
        }
        Err(e) => Err(e),
    }
}

pub use tete_core::types::IncomingClientCommand;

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
    let std_user_count = Arc::new(AtomicUsize::new(0));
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
                        let std_users = Arc::clone(&std_user_count);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_client(connected, cmd_tx, event_rx, shutdown_child, std_users)
                                .await;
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

struct StdUserSlotGuard(Arc<AtomicUsize>);
impl Drop for StdUserSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_client(
    pipe: NamedPipeServer,
    cmd_tx: mpsc::Sender<IncomingClientCommand>,
    mut broadcast_rx: broadcast::Receiver<ServerEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
    std_user_count: Arc<AtomicUsize>,
) {
    // Raw handle stays valid for the entire lifetime of `read_half` + `write_half`.
    let raw_handle_bits = pipe.as_raw_handle() as usize;
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let (direct_tx, mut direct_rx) = mpsc::channel::<ServerEvent>(64);
    let mut client_role: Option<ClientRole> = None;
    let mut _std_slot_guard: Option<StdUserSlotGuard> = None;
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
                        let role = match client_role {
                            Some(r) => r,
                            None => {
                                let detected = detect_pipe_client_role_impersonated(HANDLE(
                                    raw_handle_bits as *mut c_void,
                                ));
                                if !detected.is_admin() {
                                    let prev = std_user_count.fetch_add(1, Ordering::Relaxed);
                                    if prev >= MAX_STANDARD_USER_CLIENTS {
                                        std_user_count.fetch_sub(1, Ordering::Relaxed);
                                        tracing::warn!(
                                            "Rejecting StandardUser IPC client: non-admin slot cap reached (reserving slots for Admin)"
                                        );
                                        break;
                                    }
                                    _std_slot_guard =
                                        Some(StdUserSlotGuard(Arc::clone(&std_user_count)));
                                }
                                client_role = Some(detected);
                                detected
                            }
                        };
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
