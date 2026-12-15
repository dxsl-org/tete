use std::os::windows::io::AsRawHandle;
use std::sync::Arc;

use firewall_ipc::{decode_frame, encode_frame, ClientRequest, ClientRole, ServerEvent};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{broadcast, mpsc, watch};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

/// SDDL granting:
/// - Generic All (GA) to LocalSystem (SY) and Built-in Administrators (BA)
/// - Generic Read + Write (GRGW) to Interactive local desktop users (IU)
///
/// Combined with `PIPE_REJECT_REMOTE_CLIENTS`, remote SMB access is blocked by the kernel.
const PIPE_SDDL: PCWSTR = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Create a hardened async Windows Named Pipe server instance with explicit DACL.
fn create_hardened_pipe_instance(pipe_name: &str) -> std::io::Result<NamedPipeServer> {
    let wide_name = to_wide(pipe_name);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PIPE_SDDL,
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let handle = CreateNamedPipeW(
            PCWSTR(wide_name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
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

/// Request envelope sent from an IPC client task to the central engine.
pub struct IncomingClientCommand {
    pub request: ClientRequest,
    pub client_role: ClientRole,
    pub reply_tx: Option<mpsc::UnboundedSender<ServerEvent>>,
}

/// Inspect the kernel-authenticated PID & token of a connected Named Pipe client.
fn detect_pipe_client_role(pipe: &NamedPipeServer) -> ClientRole {
    let raw = HANDLE(pipe.as_raw_handle());
    let mut client_pid: u32 = 0;
    let is_admin = unsafe { GetNamedPipeClientProcessId(raw, &mut client_pid).is_ok() }
        && client_pid > 0
        && crate::managed::is_pid_elevated_admin(client_pid);
    if is_admin {
        ClientRole::Admin
    } else {
        ClientRole::StandardUser
    }
}

/// Run the multi-client async Named Pipe server until `shutdown_rx` signals `true`.
pub async fn run_pipe_server(
    pipe_name: String,
    cmd_tx: mpsc::UnboundedSender<IncomingClientCommand>,
    event_tx: broadcast::Sender<ServerEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let pipe_name = Arc::new(pipe_name);
    let mut server = create_hardened_pipe_instance(&pipe_name)?;
    tracing::info!(pipe = %pipe_name, "Hardened Named Pipe IPC server listening");

    loop {
        tokio::select! {
            res = server.connect() => {
                match res {
                    Ok(()) => {
                        let connected = server;
                        let client_role = detect_pipe_client_role(&connected);
                        // Immediately create the next instance so concurrent UI clients never see PIPE_NOT_FOUND.
                        server = create_hardened_pipe_instance(&pipe_name)?;
                        let cmd_tx = cmd_tx.clone();
                        let event_rx = event_tx.subscribe();
                        let shutdown_child = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_client(connected, client_role, cmd_tx, event_rx, shutdown_child)
                                .await;
                        });
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Named pipe connect error");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        server = create_hardened_pipe_instance(&pipe_name)?;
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
    client_role: ClientRole,
    cmd_tx: mpsc::UnboundedSender<IncomingClientCommand>,
    mut broadcast_rx: broadcast::Receiver<ServerEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let (direct_tx, mut direct_rx) = mpsc::unbounded_channel::<ServerEvent>();

    loop {
        line.clear();
        tokio::select! {
            read_res = reader.read_line(&mut line) => {
                match read_res {
                    Ok(0) => break, // EOF / client disconnected
                    Ok(_) => {
                        match decode_frame::<ClientRequest>(&line) {
                            Ok(request) => {
                                let _ = cmd_tx.send(IncomingClientCommand {
                                    request,
                                    client_role,
                                    reply_tx: Some(direct_tx.clone()),
                                });
                            }
                            Err(e) => {
                                let err_ev = ServerEvent::OperationResult {
                                    ok: false,
                                    message: format!("Invalid IPC frame: {e}"),
                                };
                                if let Ok(bytes) = encode_frame(&err_ev) {
                                    let _ = write_half.write_all(&bytes).await;
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            Some(ev) = direct_rx.recv() => {
                if let Ok(bytes) = encode_frame(&ev) {
                    if write_half.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
            }
            bcast = broadcast_rx.recv() => {
                match bcast {
                    Ok(ev) => {
                        if let Ok(bytes) = encode_frame(&ev) {
                            if write_half.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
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
