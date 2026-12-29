use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use firewall_ipc::{StorageMode, DEFAULT_PIPE_NAME};
use tokio::sync::watch;
use windows::core::{w, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, ERROR_GEN_FAILURE, ERROR_SERVICE_ALREADY_RUNNING, HLOCAL, NO_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    RegisterServiceCtrlHandlerExW, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_ACTION, SC_ACTION_RESTART,
    SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::GetCurrentProcess;

use crate::db::{is_system_install_dir, FirewallDb};
use crate::engine::{run_engine, ServiceConfig};
use crate::wfp::WfpEngine;

pub const SERVICE_NAME: &str = "TeteService";
pub const SERVICE_DISPLAY_NAME: &str = "Tete Security Service";

static SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn report_status(state: u32, exit_code: u32) {
    if let Some(&raw) = STATUS_HANDLE.get() {
        let handle = SERVICE_STATUS_HANDLE(raw as *mut c_void);
        let controls = if state == SERVICE_RUNNING.0 {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE(state),
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_status(SERVICE_STOP_PENDING.0, 0);
            if let Some(tx) = SHUTDOWN_TX.get() {
                let _ = tx.send(true);
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name_w = to_wide(SERVICE_NAME);
    let Ok(handle) =
        RegisterServiceCtrlHandlerExW(PCWSTR(name_w.as_ptr()), Some(service_ctrl_handler), None)
    else {
        return;
    };
    let _ = STATUS_HANDLE.set(handle.0 as usize);
    report_status(SERVICE_START_PENDING.0, 0);

    let (tx, rx) = watch::channel(false);
    let _ = SHUTDOWN_TX.set(tx.clone());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();

    let mut final_exit_code: u32 = 0;
    if let Ok(rt) = rt {
        let managed_db = FirewallDb::managed_db_path();
        let in_system_dir = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(is_system_install_dir))
            .unwrap_or(false);
        let (db_path, storage_mode) = if managed_db.exists() || in_system_dir {
            let data_dir = Path::new(crate::managed::MANAGED_DATA_DIR);
            if std::fs::create_dir_all(data_dir).is_ok() {
                if let Err(e) = crate::managed::harden_directory_dacl(data_dir, false) {
                    tracing::error!(error = %e, "Failed to harden Managed ProgramData directory");
                }
            }
            (managed_db, StorageMode::ManagedProgramData)
        } else {
            FirewallDb::default_db_location()
        };
        let cfg = ServiceConfig {
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            db_path,
            enable_ui_watchdog: true,
            storage_mode,
            on_ready: Some(Box::new(|| report_status(SERVICE_RUNNING.0, 0))),
        };
        if let Err(e) = rt.block_on(run_engine(cfg, rx, tx)) {
            tracing::error!(error = %e, "TeteService engine exited with fatal error");
            // Non-zero exit code ensures SCM SERVICE_FAILURE_ACTIONS triggers auto-restart.
            final_exit_code = ERROR_GEN_FAILURE.0;
        }
    } else {
        final_exit_code = ERROR_GEN_FAILURE.0;
    }

    report_status(SERVICE_STOPPED.0, final_exit_code);
}

/// Harden the current service process DACL so non-Admin / non-System processes
/// cannot terminate or inject memory into `tete-service.exe`.
pub fn harden_current_process_dacl() {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_err()
        {
            return;
        }
        let mut dacl_present = BOOL::default();
        let mut dacl_defaulted = BOOL::default();
        let mut pdacl: *mut ACL = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted).is_ok()
            && dacl_present.as_bool()
            && !pdacl.is_null()
        {
            let _ = SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(pdacl),
                None,
            );
        }
        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
}

/// Entry point invoked by Windows SCM (`--service`).
pub fn run_windows_service() -> Result<(), String> {
    let mut name_w = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr())
            .map_err(|e| format!("StartServiceCtrlDispatcherW failed: {e}"))
    }
}

/// Register `TeteService` as an auto-start Windows Service depending on `BFE`.
///
/// # Errors
/// Refuses when this executable is not inside a protected install root; see
/// [`protected_service_binary`].
pub fn install_windows_service() -> Result<(), String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    install_windows_service_with_path(&exe_path)
}

/// Resolve `exe_path` (links and junctions included) and require it to live under
/// `Program Files`.
///
/// `TeteService` runs as `LocalSystem`. Registering a binary from a folder the user can write
/// to (a zip extracted to `Downloads`, the desktop, a USB stick, `C:\Windows\Temp`) would let
/// any process of that user replace it and run as SYSTEM at the next start, so such paths are
/// refused; `--install-managed` copies the binaries into `C:\Program Files\Tete` first and
/// locks that folder's DACL.
///
/// # Errors
/// The path cannot be resolved, or it is outside every `Program Files` root.
pub fn protected_service_binary(exe_path: &Path) -> Result<PathBuf, String> {
    let resolved = std::fs::canonicalize(exe_path)
        .map_err(|e| format!("cannot resolve {}: {e}", exe_path.display()))?;
    let resolved = strip_verbatim_prefix(&resolved);
    if is_under_program_files(&resolved, &program_files_roots()) {
        Ok(resolved)
    } else {
        Err(format!(
            "Refusing to register {} as a SYSTEM service: only binaries under Program Files \
             are accepted, because any program could replace one in a user-writable folder. \
             Run `tete-service --install-managed`, which installs Tete into \
             C:\\Program Files\\Tete.",
            resolved.display()
        ))
    }
}

/// True when `path` is inside `Program Files` (no resolution; for UI hints, not for security
/// decisions, which go through [`protected_service_binary`]).
pub fn in_program_files(path: &Path) -> bool {
    is_under_program_files(path, &program_files_roots())
}

/// Lower-cased `Program Files` roots of this machine, without a trailing backslash.
fn program_files_roots() -> Vec<String> {
    let mut roots = vec![
        r"c:\program files".to_string(),
        r"c:\program files (x86)".to_string(),
    ];
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Ok(val) = std::env::var(var) {
            let v = normalize_dir(&val);
            if !v.is_empty() && !roots.contains(&v) {
                roots.push(v);
            }
        }
    }
    roots
}

fn normalize_dir(path: &str) -> String {
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// True when `path` is strictly inside one of `roots` (a file in a subfolder or the root).
fn is_under_program_files(path: &Path, roots: &[String]) -> bool {
    let norm = normalize_dir(&path.to_string_lossy());
    if norm.split('\\').any(|part| part == "..") {
        return false;
    }
    roots
        .iter()
        .any(|root| norm.starts_with(&format!("{root}\\")))
}

/// `\\?\C:\x` -> `C:\x`; `\\?\UNC\srv\share` -> `\\srv\share`. Other paths unchanged.
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Register and harden `TeteService` pointing to a specific executable path
/// (e.g. `C:\Program Files\Tete\tete-service.exe`).
///
/// # Errors
/// `exe_path` is outside a protected install root ([`protected_service_binary`]), or the
/// Service Control Manager refuses the registration.
pub fn install_windows_service_with_path(exe_path: &Path) -> Result<(), String> {
    let exe_path = protected_service_binary(exe_path)?;
    let bin_cmd = format!("\"{}\" --service", exe_path.display());

    let name_w = to_wide(SERVICE_NAME);
    let display_w = to_wide(SERVICE_DISPLAY_NAME);
    let bin_w = to_wide(&bin_cmd);
    // Double-null-terminated dependency list on Base Filtering Engine (BFE).
    let deps_w: Vec<u16> = "BFE\0\0".encode_utf16().collect();

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            .map_err(|e| format!("OpenSCManagerW failed (run as Administrator): {e}"))?;

        let svc_res = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(existing) => {
                // In-place update avoids DeleteService / ERROR_SERVICE_MARKED_FOR_DELETE races on upgrades.
                let cfg_res = ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_w.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR(deps_w.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(display_w.as_ptr()),
                );
                if let Err(e) = cfg_res {
                    let _ = ChangeServiceConfigW(
                        existing,
                        windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(bin_w.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR(deps_w.as_ptr()),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR(display_w.as_ptr()),
                    );
                    tracing::warn!(error = %e, "ChangeServiceConfigW initial call fell back to SERVICE_NO_CHANGE");
                }
                Ok(existing)
            }
            Err(_) => CreateServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                PCWSTR(display_w.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(bin_w.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR(deps_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
            ),
        };

        match svc_res {
            Ok(service) => {
                // Configure SCM automatic recovery: restart within 1000ms on unexpected termination.
                let mut actions = [
                    SC_ACTION {
                        Type: SC_ACTION_RESTART,
                        Delay: 1000,
                    },
                    SC_ACTION {
                        Type: SC_ACTION_RESTART,
                        Delay: 1000,
                    },
                    SC_ACTION {
                        Type: SC_ACTION_RESTART,
                        Delay: 1000,
                    },
                ];
                let failure_actions = SERVICE_FAILURE_ACTIONSW {
                    dwResetPeriod: 86_400,
                    lpRebootMsg: PWSTR::null(),
                    lpCommand: PWSTR::null(),
                    cActions: actions.len() as u32,
                    lpsaActions: actions.as_mut_ptr(),
                };
                let _ = ChangeServiceConfig2W(
                    service,
                    SERVICE_CONFIG_FAILURE_ACTIONS,
                    Some(&failure_actions as *const _ as *const c_void),
                );
                let flag = SERVICE_FAILURE_ACTIONS_FLAG {
                    fFailureActionsOnNonCrashFailures: BOOL(1),
                };
                let _ = ChangeServiceConfig2W(
                    service,
                    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                    Some(&flag as *const _ as *const c_void),
                );

                // Harden Service Object DACL: SY & BA full control; Interactive Users (IU) query-only (no stop/delete/config).
                let mut sd = PSECURITY_DESCRIPTOR::default();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w!("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)"),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
                .is_ok()
                {
                    let dacl_res = SetServiceObjectSecurity(service, DACL_SECURITY_INFORMATION, sd);
                    if !sd.0.is_null() {
                        let _ = LocalFree(Some(HLOCAL(sd.0)));
                    }
                    if let Err(e) = dacl_res {
                        let _ = CloseServiceHandle(service);
                        let _ = CloseServiceHandle(scm);
                        return Err(format!("SetServiceObjectSecurity failed: {e}"));
                    }
                }

                let start_res = StartServiceW(service, None);
                let _ = CloseServiceHandle(service);
                let _ = CloseServiceHandle(scm);
                if let Err(e) = start_res {
                    if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() {
                        return Err(format!("StartServiceW failed: {e}"));
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                Err(format!("CreateServiceW failed: {e}"))
            }
        }
    }
}

/// Stop `TeteService` in place without deleting it from SCM (safe for upgrades).
/// Returns `true` if the service exists in SCM.
pub fn stop_service_only() -> bool {
    let name_w = to_wide(SERVICE_NAME);
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) else {
            return false;
        };
        let Ok(service) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) else {
            let _ = CloseServiceHandle(scm);
            return false;
        };
        let mut status = SERVICE_STATUS::default();
        let _ = ControlService(service, SERVICE_CONTROL_STOP, &mut status);
        for _ in 0..30 {
            if QueryServiceStatus(service, &mut status).is_ok()
                && status.dwCurrentState == SERVICE_STOPPED
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(scm);
        true
    }
}

/// Start `TeteService` if already registered (rollback helper when an upgrade copy fails).
pub fn start_existing_service() {
    let name_w = to_wide(SERVICE_NAME);
    unsafe {
        if let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) {
            if let Ok(service) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                let _ = StartServiceW(service, None);
                let _ = CloseServiceHandle(service);
            }
            let _ = CloseServiceHandle(scm);
        }
    }
}

/// Stop and remove `TeteService` from Windows SCM without purging WFP (used during uninstall).
/// Polls `QueryServiceStatus` until `SERVICE_STOPPED` (up to ~7.5s) so binary removal never
/// races against `ERROR_SHARING_VIOLATION` / `ERROR_SERVICE_MARKED_FOR_DELETE`.
pub fn stop_and_delete_service_only() {
    let name_w = to_wide(SERVICE_NAME);
    unsafe {
        if let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) {
            if let Ok(service) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                let mut status = SERVICE_STATUS::default();
                let _ = ControlService(service, SERVICE_CONTROL_STOP, &mut status);
                for _ in 0..30 {
                    if QueryServiceStatus(service, &mut status).is_ok()
                        && status.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                let _ = DeleteService(service);
                let _ = CloseServiceHandle(service);
            }
            let _ = CloseServiceHandle(scm);
        }
    }
}

/// Stop and remove `TeteService` from Windows SCM and purge all WFP artifacts.
pub fn uninstall_windows_service() -> Result<(), String> {
    if !crate::managed::is_current_process_elevated_admin() {
        return Err(
            "Access denied: Administrator privileges required to uninstall service.".into(),
        );
    }
    stop_and_delete_service_only();
    crate::etw::EtwNetworkCollector::stop_orphaned_session();
    let managed_dir = Path::new(crate::managed::MANAGED_DATA_DIR);
    if managed_dir.is_dir() {
        let _ = crate::hardening::rollback_hardening(managed_dir);
    }
    let (portable_dir, _) = crate::db::resolve_portable_data_dir("firewall.db");
    let _ = crate::hardening::rollback_hardening(&portable_dir);
    match WfpEngine::purge_all_tagged_artifacts() {
        Ok(n) => {
            println!("Uninstalled service and cleanly purged {n} WFP filters.");
            Ok(())
        }
        Err(e) => Err(format!("Service removed, WFP purge note: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_binary_outside_program_files_is_refused() {
        let exe = std::env::current_exe().expect("test exe path");
        // Test binaries live under target/, which is never a protected root.
        let err = protected_service_binary(&exe).expect_err("target/ must be refused");
        assert!(err.contains("--install-managed"), "{err}");
    }

    #[test]
    fn system32_binary_is_refused() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = Path::new(&root).join("System32").join("svchost.exe");
        assert!(protected_service_binary(&exe).is_err());
    }

    #[test]
    fn only_paths_inside_program_files_match() {
        let roots = vec![r"c:\program files".to_string()];
        let ok = |p: &str| is_under_program_files(Path::new(p), &roots);
        assert!(ok(r"C:\Program Files\Tete\tete-service.exe"));
        assert!(ok(r"c:/program files/tete/tete-service.exe"));
        assert!(!ok(r"C:\Program Files"));
        assert!(!ok(r"C:\Program Files Evil\tete-service.exe"));
        assert!(!ok(r"C:\Program Files\..\Users\x\tete-service.exe"));
        assert!(!ok(r"C:\Windows\Temp\tete-service.exe"));
        assert!(!ok(r"D:\Downloads\Tete\tete-service.exe"));
    }

    #[test]
    fn missing_binary_is_refused() {
        assert!(protected_service_binary(Path::new(r"C:\Program Files\Tete\nope.exe")).is_err());
    }

    #[test]
    fn verbatim_prefixes_are_stripped() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Program Files\Tete\a.exe")),
            PathBuf::from(r"C:\Program Files\Tete\a.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\srv\share\a.exe")),
            PathBuf::from(r"\\srv\share\a.exe")
        );
    }
}
