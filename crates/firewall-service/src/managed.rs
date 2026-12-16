use std::ffi::c_void;
use std::path::{Path, PathBuf};

use firewall_ipc::{ClientRequest, ClientRole, FirewallRule, RuleAction, RuleTarget};
use windows::core::{w, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateToken, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, SecurityIdentification, TokenElevation,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, OpenProcess, OpenProcessToken, TerminateProcess,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_ALL_ACCESS, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, STARTUPINFOW,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::db::FirewallDb;
use crate::service_scm::{install_windows_service_with_path, stop_and_delete_service_only};
use crate::wfp::WfpEngine;

pub const MANAGED_INSTALL_DIR: &str = r"C:\Program Files\Tete";
pub const MANAGED_DATA_DIR: &str = r"C:\ProgramData\Tete";
pub const SERVICE_EXE_NAME: &str = "tete-service.exe";
pub const UI_EXE_NAME: &str = "tete.exe";
pub const UNINSTALL_REG_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tete";

const PROTECTED_SYSTEM_EXES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "smss.exe",
    "dwm.exe",
    "explorer.exe",
    "spoolsv.exe",
];

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Check whether `pid` is running under an elevated Built-in Administrator or LocalSystem token.
/// Uses `OpenProcessToken` + `GetTokenInformation(TokenElevation)` + `CheckTokenMembership`
/// so un-elevated UAC split-token sessions and Standard Users accurately return `false`.
pub fn is_pid_elevated_admin(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let Ok(proc_handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut tok = HANDLE::default();
        if OpenProcessToken(proc_handle, TOKEN_QUERY | TOKEN_DUPLICATE, &mut tok).is_err() {
            let _ = CloseHandle(proc_handle);
            return false;
        }
        let _ = CloseHandle(proc_handle);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len: u32 = 0;
        let is_elevated = GetTokenInformation(
            tok,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok()
            && elevation.TokenIsElevated != 0;

        let mut imp_tok = HANDLE::default();
        let dup_ok = DuplicateToken(tok, SecurityIdentification, &mut imp_tok).is_ok();
        let _ = CloseHandle(tok);
        if !dup_ok {
            return false;
        }

        let is_sys = check_well_known_sid_membership(imp_tok, WinLocalSystemSid);
        let is_adm = check_well_known_sid_membership(imp_tok, WinBuiltinAdministratorsSid);
        let _ = CloseHandle(imp_tok);

        is_sys || (is_adm && is_elevated)
    }
}

unsafe fn check_well_known_sid_membership(
    imp_token: HANDLE,
    sid_type: windows::Win32::Security::WELL_KNOWN_SID_TYPE,
) -> bool {
    let mut sid_buf = [0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    let psid = PSID(sid_buf.as_mut_ptr() as *mut c_void);
    if CreateWellKnownSid(sid_type, None, Some(psid), &mut sid_len).is_err() {
        return false;
    }
    let mut is_member = BOOL::default();
    CheckTokenMembership(Some(imp_token), psid, &mut is_member).is_ok() && is_member.as_bool()
}

pub fn is_current_process_elevated_admin() -> bool {
    is_pid_elevated_admin(std::process::id())
}

/// True when `path_str` identifies Tete itself or a core Windows OS process
/// that a Standard User must never be allowed to block in Managed Mode.
pub fn is_protected_critical_binary(path_str: &str) -> bool {
    let lower = path_str.trim().to_lowercase();
    if lower.is_empty()
        || lower == "system"
        || lower == "system idle process"
        || lower == "lan / arp"
    {
        return true;
    }
    let fname = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&lower);
    if fname == SERVICE_EXE_NAME || fname == UI_EXE_NAME {
        return true;
    }
    if lower.starts_with(r"c:\windows\") && PROTECTED_SYSTEM_EXES.contains(&fname) {
        return true;
    }
    false
}

/// Authoritative Option B (One-Way Self-Defense) RBAC policy check enforced by `engine.rs`.
///
/// - When `!managed_mode` or `role == ClientRole::Admin`: all requests are permitted.
/// - When `managed_mode == true` and `role == ClientRole::StandardUser`:
///   - Read/monitoring, history queries, offline threat-feed imports, and adding NEW one-way
///     `Block` rules (on non-critical, non-Admin-whitelisted targets) are permitted.
///   - Creating `Allow` rules, unblocking/deleting/disabling rules, weakening protection shields,
///     purging WFP filters, clearing security logs, or shutting down the service are strictly denied.
pub fn authorize_client_request(
    managed_mode: bool,
    role: ClientRole,
    req: &ClientRequest,
    existing_rules: &[FirewallRule],
) -> Result<(), String> {
    if !managed_mode || role.is_admin() {
        return Ok(());
    }

    match req {
        ClientRequest::Subscribe
        | ClientRequest::QueryHistory { .. }
        | ClientRequest::ImportThreatFeed { .. }
        | ClientRequest::UpdateMalwareFeed { .. }
        | ClientRequest::ScanAutoruns => Ok(()),

        ClientRequest::SetAppRule {
            app_path, action, ..
        } => {
            if *action != RuleAction::Block {
                return Err(
                    "Managed Mode: Administrator privilege required to Allow or unblock applications."
                        .into(),
                );
            }
            if is_protected_critical_binary(app_path) {
                return Err(
                    "Managed Mode: Cannot block protected Windows system or Tete binaries."
                        .into(),
                );
            }
            let admin_whitelisted = existing_rules.iter().any(|r| {
                r.locked_by_admin
                    && r.action == RuleAction::Allow
                    && matches!(&r.target, RuleTarget::App { app_path: p } if p.eq_ignore_ascii_case(app_path))
            });
            if admin_whitelisted {
                return Err(
                    "Managed Mode: This application is explicitly allowed by Administrator."
                        .into(),
                );
            }
            Ok(())
        }

        ClientRequest::AddDomainOrIpRule { target, action, .. } => {
            if *action != RuleAction::Block {
                return Err(
                    "Managed Mode: Administrator privilege required to create Allow rules.".into(),
                );
            }
            match target {
                RuleTarget::App { app_path } if is_protected_critical_binary(app_path) => {
                    return Err(
                        "Managed Mode: Cannot block protected Windows system or Tete binaries."
                            .into(),
                    );
                }
                RuleTarget::Ip { ip } => {
                    let t = ip.trim();
                    if t.starts_with("127.") || t == "::1" || t == "0.0.0.0" || t == "::" {
                        return Err(
                            "Managed Mode: Cannot block loopback or unspecified address.".into(),
                        );
                    }
                }
                _ => {}
            }
            let admin_whitelisted = existing_rules.iter().any(|r| {
                r.locked_by_admin
                    && r.action == RuleAction::Allow
                    && r.target.kind_str() == target.kind_str()
                    && r.target.value_str().eq_ignore_ascii_case(target.value_str())
            });
            if admin_whitelisted {
                return Err(
                    "Managed Mode: Target is explicitly whitelisted by Administrator.".into(),
                );
            }
            Ok(())
        }

        ClientRequest::ResolveAlert { action, .. } => {
            if *action == RuleAction::Block {
                Ok(())
            } else {
                Err(
                    "Managed Mode: Only Administrator can Allow quarantined applications."
                        .into(),
                )
            }
        }

        ClientRequest::RemoveAppRule { .. }
        | ClientRequest::ToggleRule { .. }
        | ClientRequest::DeleteRule { .. } => Err(
            "Managed Mode: Administrator privilege required to modify, disable, or delete rules."
                .into(),
        ),

        ClientRequest::SetAlertMode { .. }
        | ClientRequest::SetLockdown { .. }
        | ClientRequest::SetProtectionSettings { .. }
        | ClientRequest::SetManagedMode { .. }
        | ClientRequest::ClearSecurityFindings
        | ClientRequest::PurgeAllWfpFilters
        | ClientRequest::TerminateProcess { .. }
        | ClientRequest::ShutdownDaemon => Err(
            "Managed Mode: Administrator privilege required to change protection shields or stop the firewall."
                .into(),
        ),
    }
}

/// Apply a Protected NTFS DACL to `dir`:
/// - `allow_users_read_exec == true`: `SY:GA`, `BA:GA`, `BU:GXGR` (for `C:\Program Files\Tete`)
/// - `allow_users_read_exec == false`: `SY:GA`, `BA:GA` only (for `C:\ProgramData\Tete`)
pub fn harden_directory_dacl(dir: &Path, allow_users_read_exec: bool) -> Result<(), String> {
    let sddl = if allow_users_read_exec {
        w!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GXGR;;;BU)")
    } else {
        w!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")
    };
    let wide_path = to_wide(&dir.to_string_lossy());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, None)
            .map_err(|e| format!("ConvertSDDL failed: {e}"))?;

        let mut dacl_present = BOOL::default();
        let mut dacl_defaulted = BOOL::default();
        let mut pdacl: *mut ACL = std::ptr::null_mut();
        let res =
            if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted)
                .is_ok()
                && dacl_present.as_bool()
                && !pdacl.is_null()
            {
                let rc = SetNamedSecurityInfoW(
                    PCWSTR(wide_path.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(pdacl),
                    None,
                );
                if rc == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(format!(
                        "SetNamedSecurityInfoW failed on {} (code {})",
                        dir.display(),
                        rc.0
                    ))
                }
            } else {
                Err("Failed to extract DACL from SDDL".into())
            };

        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        res
    }
}

/// Write machine-wide `HKLM\...\Uninstall\Tete` so Windows Settings -> Apps requires
/// Administrator UAC elevation to uninstall.
pub fn register_hklm_uninstall_entry(service_exe: &Path, ui_exe: &Path) -> Result<(), String> {
    let subkey_w = to_wide(UNINSTALL_REG_SUBKEY);
    let mut hkey = HKEY::default();
    unsafe {
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if rc != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW failed (code {})", rc.0));
        }

        let uninstall_cmd = format!("\"{}\" --uninstall-managed", service_exe.display());
        let install_loc = service_exe
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| MANAGED_INSTALL_DIR.to_string());
        let ui_icon = ui_exe.to_string_lossy().to_string();

        let sz_values = [
            ("DisplayName", "Tete (Managed)"),
            ("Publisher", "Tete"),
            ("DisplayVersion", env!("CARGO_PKG_VERSION")),
            ("InstallLocation", install_loc.as_str()),
            ("DisplayIcon", ui_icon.as_str()),
            ("UninstallString", uninstall_cmd.as_str()),
        ];
        for (name, val) in sz_values {
            let name_w = to_wide(name);
            let val_w = to_wide(val);
            let bytes = std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2);
            let _ = RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), None, REG_SZ, Some(bytes));
        }

        for name in ["NoModify", "NoRepair"] {
            let name_w = to_wide(name);
            let one: [u8; 4] = 1u32.to_le_bytes();
            let _ = RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), None, REG_DWORD, Some(&one));
        }

        let _ = RegCloseKey(hkey);
    }
    Ok(())
}

pub fn remove_hklm_uninstall_entry() {
    let subkey_w = to_wide(UNINSTALL_REG_SUBKEY);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(subkey_w.as_ptr()));
    }
}

/// Re-launch the current `tete-service.exe` with Windows UAC `"runas"` elevation.
pub fn trigger_self_uac_elevation(arg: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_w = to_wide(&exe.to_string_lossy());
    let arg_w = to_wide(arg);
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(arg_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "Administrator UAC elevation cancelled or denied (code {:?})",
            rc.0
        ))
    }
}

/// Full Admin Managed Deployment:
/// 1. Copies binaries into `C:\Program Files\Tete\` (Users = Read/Exec only).
/// 2. Hardens `C:\ProgramData\Tete\` (`SYSTEM` + `Administrators` only).
/// 3. Enables `managed_mode = true` & locks existing rules as Admin in SQLite.
/// 4. Installs & hardens `TeteService` in Windows SCM (`--service`) + starts it.
/// 5. Registers UAC-gated `HKLM\...\Uninstall\Tete`.
pub fn install_managed_pc(prompt_uac_if_needed: bool) -> Result<(), String> {
    if !is_current_process_elevated_admin() {
        if prompt_uac_if_needed {
            return trigger_self_uac_elevation("--install-managed");
        }
        return Err("Administrator privileges required for --install-managed.".into());
    }

    // Stop any existing service so binaries in Program Files can be updated cleanly.
    stop_and_delete_service_only();
    terminate_running_ui_processes();
    std::thread::sleep(std::time::Duration::from_millis(400));

    let install_dir = PathBuf::from(MANAGED_INSTALL_DIR);
    std::fs::create_dir_all(&install_dir)
        .map_err(|e| format!("Failed to create {}: {e}", install_dir.display()))?;

    let current_svc = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let target_svc = install_dir.join(SERVICE_EXE_NAME);
    if !paths_same_ignore_case(&current_svc, &target_svc) {
        std::fs::copy(&current_svc, &target_svc).map_err(|e| {
            format!(
                "Failed to copy service binary to {}: {e}",
                target_svc.display()
            )
        })?;
    }

    let source_ui = current_svc
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(UI_EXE_NAME);
    let target_ui = install_dir.join(UI_EXE_NAME);
    if source_ui.exists() && !paths_same_ignore_case(&source_ui, &target_ui) {
        std::fs::copy(&source_ui, &target_ui)
            .map_err(|e| format!("Failed to copy UI binary to {}: {e}", target_ui.display()))?;
    }

    // YARA rule pack (data file beside the service; optional — missing only disables it).
    if let Some(source_pack) = crate::filescan::rule_pack_path() {
        let target_pack = install_dir.join(crate::filescan::RULE_PACK_FILE);
        if !paths_same_ignore_case(&source_pack, &target_pack) {
            std::fs::copy(&source_pack, &target_pack).map_err(|e| {
                format!("Failed to copy rule pack to {}: {e}", target_pack.display())
            })?;
        }
    }

    harden_directory_dacl(&install_dir, true)?;

    let data_dir = PathBuf::from(MANAGED_DATA_DIR);
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("Failed to create {}: {e}", data_dir.display()))?;
    harden_directory_dacl(&data_dir, false)?;

    let db_path = FirewallDb::managed_db_path();
    let db = FirewallDb::open(&db_path).map_err(|e| {
        format!(
            "Failed to initialize managed DB at {}: {e}",
            db_path.display()
        )
    })?;
    let mut settings = db.get_settings().unwrap_or_default();
    settings.managed_mode = true;
    settings.auto_block_threats = true;
    db.set_settings(settings)
        .map_err(|e| format!("Failed to save managed settings: {e}"))?;
    let _ = db.lock_all_existing_rules_as_admin();
    drop(db);

    register_hklm_uninstall_entry(&target_svc, &target_ui)?;
    install_windows_service_with_path(&target_svc)?;
    Ok(())
}

/// Full Admin Managed Uninstallation (blocked for Standard Users via UAC):
/// Stops/deletes SCM service, terminates hardened UI agents, purges persistent WFP filters,
/// removes `HKLM` Uninstall entry, and removes/schedules cleanup of `Program Files\Tete`.
pub fn uninstall_managed_pc(prompt_uac_if_needed: bool) -> Result<(), String> {
    if !is_current_process_elevated_admin() {
        if prompt_uac_if_needed {
            return trigger_self_uac_elevation("--uninstall-managed");
        }
        return Err("Access denied: Administrator privileges required to uninstall Tete.".into());
    }

    stop_and_delete_service_only();
    terminate_running_ui_processes();
    let _ = WfpEngine::purge_all_tagged_artifacts();
    remove_hklm_uninstall_entry();

    let install_dir = PathBuf::from(MANAGED_INSTALL_DIR);
    for fname in [
        UI_EXE_NAME,
        SERVICE_EXE_NAME,
        crate::filescan::RULE_PACK_FILE,
    ] {
        let p = install_dir.join(fname);
        if p.exists() && std::fs::remove_file(&p).is_err() {
            let wide = to_wide(&p.to_string_lossy());
            unsafe {
                let _ = MoveFileExW(
                    PCWSTR(wide.as_ptr()),
                    PCWSTR::null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                );
            }
        }
    }
    let _ = std::fs::remove_dir(&install_dir);
    Ok(())
}

fn paths_same_ignore_case(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Set `Owner = SYSTEM` and Protected DACL stripping `PROCESS_TERMINATE` & `WRITE_DAC`
/// on a user-session UI process handle so Standard Users get `Access Denied` in Task Manager.
///
/// # Safety
/// `process_handle` must be a valid, open process handle with `WRITE_DAC | WRITE_OWNER`
/// access for the duration of the call.
pub unsafe fn harden_process_handle_against_user_kill(process_handle: HANDLE) {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // 0x00101000 = SYNCHRONIZE (0x00100000) | PROCESS_QUERY_LIMITED_INFORMATION (0x00001000)
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(
        w!("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;IU)"),
        SDDL_REVISION_1,
        &mut sd,
        None,
    )
    .is_err()
    {
        return;
    }

    let mut owner_defaulted = BOOL::default();
    let mut psid_owner = PSID::default();
    let has_owner = GetSecurityDescriptorOwner(sd, &mut psid_owner, &mut owner_defaulted).is_ok()
        && !psid_owner.0.is_null();

    let mut dacl_present = BOOL::default();
    let mut dacl_defaulted = BOOL::default();
    let mut pdacl: *mut ACL = std::ptr::null_mut();
    let has_dacl =
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted).is_ok()
            && dacl_present.as_bool()
            && !pdacl.is_null();

    if has_dacl {
        let flags = if has_owner {
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        };
        let _ = SetSecurityInfo(
            process_handle,
            SE_KERNEL_OBJECT,
            flags,
            if has_owner { Some(psid_owner) } else { None },
            None,
            Some(pdacl),
            None,
        );
    }

    if !sd.0.is_null() {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
}

/// Session-0 Watchdog (invoked by `TeteService` in Managed Mode):
/// Ensures `tete.exe --minimized` is running inside the active interactive user
/// desktop session and hardened against `Task Manager` / `taskkill /F`.
pub fn ensure_user_session_ui_running(ui_exe_override: Option<&Path>) {
    let ui_exe = match ui_exe_override {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join(UI_EXE_NAME)))
            .unwrap_or_else(|| PathBuf::from(MANAGED_INSTALL_DIR).join(UI_EXE_NAME)),
    };
    if !ui_exe.exists() {
        return;
    }

    unsafe {
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == 0 || session_id == 0xFFFF_FFFF {
            return;
        }

        // Check if `tete.exe` is already running in `session_id`
        if let Some(existing_pid) = find_process_in_session(UI_EXE_NAME, session_id) {
            if let Ok(h) = OpenProcess(PROCESS_ALL_ACCESS, false, existing_pid) {
                harden_process_handle_against_user_kill(h);
                let _ = CloseHandle(h);
            }
            return;
        }

        // Obtain the interactive user's token and spawn the UI into their desktop session
        let mut user_token = HANDLE::default();
        if WTSQueryUserToken(session_id, &mut user_token).is_err() {
            return;
        }

        let mut desktop_w = to_wide(r"winsta0\default");
        let exe_w = to_wide(&ui_exe.to_string_lossy());
        let mut cmd_w = to_wide(&format!("\"{}\" --minimized", ui_exe.display()));
        let dir_w = ui_exe
            .parent()
            .map(|p| to_wide(&p.to_string_lossy()))
            .unwrap_or_else(|| to_wide(MANAGED_INSTALL_DIR));

        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let launched = CreateProcessAsUserW(
            Some(user_token),
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT,
            None,
            PCWSTR(dir_w.as_ptr()),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(user_token);

        if launched.is_ok() {
            harden_process_handle_against_user_kill(pi.hProcess);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
        }
    }
}

unsafe fn find_process_in_session(exe_name: &str, target_session: u32) -> Option<u32> {
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = None;
    if Process32FirstW(snap, &mut pe).is_ok() {
        loop {
            let end = pe
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pe.szExeFile.len());
            let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
            if name.eq_ignore_ascii_case(exe_name) {
                let mut sess = 0u32;
                if ProcessIdToSessionId(pe.th32ProcessID, &mut sess).is_ok()
                    && sess == target_session
                {
                    found = Some(pe.th32ProcessID);
                    break;
                }
            }
            if Process32NextW(snap, &mut pe).is_err() {
                break;
            }
        }
    }
    let _ = CloseHandle(snap);
    found
}

/// Terminate all running `tete.exe` instances (called during Admin install/uninstall).
pub fn terminate_running_ui_processes() {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return;
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
                if name.eq_ignore_ascii_case(UI_EXE_NAME) {
                    if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pe.th32ProcessID) {
                        let _ = TerminateProcess(h, 0);
                        let _ = CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firewall_ipc::RuleDirection;

    #[test]
    fn live_token_elevation_check_executes_cleanly() {
        let _ = is_current_process_elevated_admin();
        assert!(is_protected_critical_binary(
            r"C:\Program Files\Tete\tete.exe"
        ));
        assert!(is_protected_critical_binary(
            r"C:\Windows\System32\svchost.exe"
        ));
        assert!(!is_protected_critical_binary(
            r"C:\Users\User\Downloads\game.exe"
        ));
    }

    #[test]
    fn rbac_option_b_enforces_one_way_block_and_rejects_tampering() {
        let admin_rules = vec![
            FirewallRule {
                id: 1,
                target: RuleTarget::App {
                    app_path: r"C:\Apps\corp_agent.exe".into(),
                },
                action: RuleAction::Allow,
                direction: RuleDirection::Both,
                enabled: true,
                created_at: 100,
                note: None,
                locked_by_admin: true,
            },
            FirewallRule {
                id: 2,
                target: RuleTarget::Domain {
                    domain: "blocked-by-admin.example".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                enabled: true,
                created_at: 100,
                note: None,
                locked_by_admin: true,
            },
        ];

        // 1. Standard User CAN subscribe, query history, import threat intel, and add NEW Block rules
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::Subscribe,
            &admin_rules
        )
        .is_ok());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::SetAppRule {
                app_path: r"C:\Users\User\Downloads\suspicious.exe".into(),
                app_name: "suspicious.exe".into(),
                action: RuleAction::Block,
                direction: RuleDirection::Both,
            },
            &admin_rules
        )
        .is_ok());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip {
                    ip: "198.51.100.77".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                note: None,
            },
            &admin_rules
        )
        .is_ok());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ResolveAlert {
                alert_id: 1,
                action: RuleAction::Block,
                remember: true,
            },
            &admin_rules
        )
        .is_ok());

        // 2. Standard User CANNOT Allow, delete/disable rules, block Admin-allowed/Tete/system apps,
        //    weaken shields, purge WFP, or shut down daemon!
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::SetAppRule {
                app_path: r"C:\Users\User\Downloads\suspicious.exe".into(),
                app_name: "suspicious.exe".into(),
                action: RuleAction::Allow,
                direction: RuleDirection::Both,
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::SetAppRule {
                app_path: r"C:\Apps\corp_agent.exe".into(),
                app_name: "corp_agent.exe".into(),
                action: RuleAction::Block,
                direction: RuleDirection::Both,
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::SetAppRule {
                app_path: r"C:\Program Files\Tete\tete-service.exe".into(),
                app_name: "tete-service.exe".into(),
                action: RuleAction::Block,
                direction: RuleDirection::Both,
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::DeleteRule { rule_id: 2 },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ToggleRule {
                rule_id: 2,
                enabled: false,
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ResolveAlert {
                alert_id: 1,
                action: RuleAction::Allow,
                remember: true,
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::PurgeAllWfpFilters,
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ShutdownDaemon,
            &admin_rules
        )
        .is_err());
        // Managed standard users may scan autoruns but never end processes.
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ScanAutoruns,
            &admin_rules
        )
        .is_ok());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::TerminateProcess {
                pid: 1234,
                create_time: 1
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::SetManagedMode { enabled: false },
            &admin_rules
        )
        .is_err());

        // 3. Elevated Admin is permitted full control
        assert!(authorize_client_request(
            true,
            ClientRole::Admin,
            &ClientRequest::DeleteRule { rule_id: 2 },
            &admin_rules
        )
        .is_ok());
        assert!(authorize_client_request(
            true,
            ClientRole::Admin,
            &ClientRequest::ShutdownDaemon,
            &admin_rules
        )
        .is_ok());
    }
}
