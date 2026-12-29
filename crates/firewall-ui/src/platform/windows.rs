use std::os::windows::io::AsRawHandle;
use std::path::Path;

use firewall_ipc::DEFAULT_PIPE_NAME;
use firewall_service::ipc_server::open_pipe_client_least_privilege;
use firewall_service::managed::is_pid_elevated_admin;
use tete_core::db::FirewallDb;
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, LPARAM, WPARAM,
};
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PostMessageW, RegisterWindowMessageW, SW_HIDE, SW_SHOWNORMAL,
};

use crate::i18n::Lang;

/// Platform IPC stream type used by `ipc_client::spawn_backend_bridge`.
pub type ServiceStream = NamedPipeClient;

/// Register Windows-specific platform hooks inside `tete-core`.
pub fn init_platform_hooks() {
    firewall_service::platform_windows::register_windows_platform_hooks();
}

/// Build an unprivileged local `PlatformBundle` (IP Helper, no ETW) for UI fallback monitor mode.
pub fn build_local_platform_bundle() -> tete_core::platform::PlatformBundle {
    firewall_service::platform_windows::windows_platform_bundle(false)
}

/// Local process sampler used while disconnected from the elevated service.
pub struct LocalProcessSampler(firewall_service::sysres::ProcessMonitor);

impl LocalProcessSampler {
    pub fn with_scanner(scanner: tete_core::filescan::FileScanner) -> Self {
        Self(firewall_service::sysres::ProcessMonitor::with_scanner(
            scanner,
        ))
    }

    pub fn sample(
        &mut self,
        sockets_by_pid: &std::collections::HashMap<u32, u32>,
    ) -> tete_core::types::ProcessSample {
        self.0.sample(sockets_by_pid)
    }
}

/// Detect the current Windows user UI language (`LANG_VIETNAMESE = 0x2A`).
pub fn detect_os_lang() -> Lang {
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    if (lang_id & 0x03FF) == 0x2A {
        Lang::Vi
    } else {
        Lang::En
    }
}

pub struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Acquire a per-session single-instance mutex (`Local\TeteUiSingleInstance`).
/// Returns `None` if another tray UI instance is already running in this user session.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    unsafe {
        let Ok(handle) = CreateMutexW(None, false, w!("Local\\TeteUiSingleInstance")) else {
            return None;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
}

/// Ask an already-running tray UI instance in this session to show its main window.
pub fn notify_existing_instance_to_show() {
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("TeteTrayClass"), PCWSTR::null()) {
            let msg = RegisterWindowMessageW(w!("TeteShowExistingWindow"));
            if msg != 0 {
                let _ = PostMessageW(Some(hwnd), msg, WPARAM(0), LPARAM(0));
            }
        }
    }
}

/// Return whether `exe` resides under Windows `Program Files`.
pub fn is_installed_binary(exe: &Path) -> bool {
    firewall_service::service_scm::in_program_files(exe)
}

/// Return whether `exe` is a portable copy launched alongside an existing Program Files install.
pub fn is_portable_upgrade_copy(exe: &Path) -> bool {
    !is_installed_binary(exe) && Path::new(r"C:\Program Files\Tete\tete.exe").exists()
}

/// Reveal `path` in Windows Explorer (`explorer.exe /select,<path>`) when it exists.
pub fn reveal_in_file_manager(path: &Path) {
    if path.exists() {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path.display()))
            .spawn();
    }
}

/// Open `\\.\pipe\TeteV1` with `SECURITY_IDENTIFICATION` (preventing token impersonation EoP)
/// and verify via `GetNamedPipeServerProcessId` that the server is an elevated Admin / SYSTEM
/// process before writing any frame.
pub fn open_verified_service_pipe() -> std::io::Result<ServiceStream> {
    let pipe = open_pipe_client_least_privilege(DEFAULT_PIPE_NAME)?;
    let raw = HANDLE(pipe.as_raw_handle());
    let mut server_pid: u32 = 0;
    let verified = unsafe { GetNamedPipeServerProcessId(raw, &mut server_pid).is_ok() }
        && server_pid > 0
        && is_pid_elevated_admin(server_pid);
    if !verified {
        tracing::warn!(
            server_pid,
            "Refusing unprivileged or unverified Named Pipe server on TeteV1"
        );
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Named Pipe server is not an elevated Admin/SYSTEM process",
        ));
    }
    Ok(pipe)
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Trigger a Windows UAC elevation prompt (`runas`) to start the sibling
/// `tete-service.exe --daemon` with Administrator privileges for WFP + ETW.
pub fn launch_elevated_service() -> Result<(), String> {
    let ui_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let svc_exe = ui_exe
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("tete-service.exe");
    if !svc_exe.exists() {
        return Err(format!(
            "Could not locate {} next to UI executable",
            svc_exe.display()
        ));
    }
    let (db_path, _) = FirewallDb::default_db_location();
    let path_w = to_wide(&svc_exe.to_string_lossy());
    let args_w = to_wide(&format!("--daemon --db \"{}\"", db_path.display()));
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation cancelled or failed (code {:?})",
            rc.0
        ))
    }
}

/// Launch an elevated Administrator console instance of `tete.exe --admin-console`
/// via Windows UAC so an Admin can manage rules/shields directly on a Standard User's desktop.
pub fn launch_admin_ui_console(lang: Lang) -> Result<(), String> {
    let ui_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let path_w = to_wide(&ui_exe.to_string_lossy());
    let args_w = to_wide(&format!("--admin-console --lang {}", lang.code()));
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation cancelled or denied (code {:?})",
            rc.0
        ))
    }
}

/// Trigger elevated 24/7 personal service deployment (`tete-service.exe --install-personal`)
/// without locking the owner into Managed User Block-Only Mode.
pub fn launch_personal_installer() -> Result<(), String> {
    launch_service_installer_flag("--install-personal")
}

/// Trigger elevated Admin Managed PC deployment (`tete-service.exe --install-managed`).
pub fn launch_managed_installer() -> Result<(), String> {
    launch_service_installer_flag("--install-managed")
}

fn launch_service_installer_flag(flag: &str) -> Result<(), String> {
    let ui_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let svc_exe = ui_exe
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("tete-service.exe");
    if !svc_exe.exists() {
        return Err(format!(
            "Could not locate {} next to UI executable",
            svc_exe.display()
        ));
    }
    let path_w = to_wide(&svc_exe.to_string_lossy());
    let args_w = to_wide(flag);
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation cancelled or failed (code {:?})",
            rc.0
        ))
    }
}
