use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use firewall_ipc::{
    ClientRequest, ClientRole, FirewallRule, RuleAction, RuleDirection, RuleTarget,
};
use windows::core::{w, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, FILETIME, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetNamedSecurityInfoW,
    SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateToken, EqualSid, GetSecurityDescriptorDacl,
    GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, GetTokenInformation,
    SecurityDelegation, SecurityIdentification, SecurityImpersonation, TokenElevation,
    TokenImpersonationLevel, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_IMPERSONATION_LEVEL,
    TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_DELAY_UNTIL_REBOOT,
    MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, ResumeThread, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, INFINITE, PROCESS_ALL_ACCESS,
    PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    STARTUPINFOW,
};
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::db::FirewallDb;
use crate::service_scm::{
    in_program_files, install_windows_service_with_path, start_existing_service,
    stop_and_delete_service_only, stop_service_only,
};
use crate::wfp::{parse_ipv4_cidr, parse_ipv6_cidr, WfpEngine};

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
    "sihost.exe",
    "taskhostw.exe",
    "fontdrvhost.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "dns.exe",
];

const PROTECTED_DEFENDER_EXES: &[&str] = &[
    "msmpeng.exe",
    "nissrv.exe",
    "mssense.exe",
    "senseir.exe",
    "sensecncproxy.exe",
];

static WATCHDOG_TRACKED: Mutex<Option<(u32, u32, u64)>> = Mutex::new(None);

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Resolve an absolute path inside the Windows System32 directory via `GetSystemDirectoryW`,
/// preventing binary-planting EoP from `Downloads\` or the current working directory.
pub fn system32_exe(rel_path: &str) -> Result<PathBuf, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys_dir = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join("System32")
    };
    let full = sys_dir.join(rel_path);
    if !full.is_file() {
        return Err(format!(
            "Required Windows system binary not found: {}",
            full.display()
        ));
    }
    Ok(full)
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

/// Check whether an impersonation token (obtained via `ImpersonateNamedPipeClient` +
/// `OpenThreadToken`) has `>= SecurityIdentification` level and represents an elevated
/// Built-in Administrator or LocalSystem principal.
///
/// # Safety
/// `imp_token` must be a valid open impersonation token handle with `TOKEN_QUERY`.
pub unsafe fn is_impersonation_token_elevated_admin(imp_token: HANDLE) -> bool {
    let mut imp_level = SECURITY_IMPERSONATION_LEVEL::default();
    let mut ret_len: u32 = 0;
    if GetTokenInformation(
        imp_token,
        TokenImpersonationLevel,
        Some(&mut imp_level as *mut _ as *mut c_void),
        std::mem::size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
        &mut ret_len,
    )
    .is_err()
    {
        return false;
    }
    if imp_level != SecurityIdentification
        && imp_level != SecurityImpersonation
        && imp_level != SecurityDelegation
    {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let is_elevated = GetTokenInformation(
        imp_token,
        TokenElevation,
        Some(&mut elevation as *mut _ as *mut c_void),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut ret_len,
    )
    .is_ok()
        && elevation.TokenIsElevated != 0;

    let is_sys = check_well_known_sid_membership(imp_token, WinLocalSystemSid);
    let is_adm = check_well_known_sid_membership(imp_token, WinBuiltinAdministratorsSid);
    is_sys || (is_adm && is_elevated)
}

unsafe fn check_well_known_sid_membership(
    imp_token: HANDLE,
    sid_type: windows::Win32::Security::WELL_KNOWN_SID_TYPE,
) -> bool {
    // 4-byte aligned stack storage as required by Win32 `SID` (`DWORD SubAuthority[]`).
    let mut sid_buf = [0u32; 17];
    let mut sid_len = std::mem::size_of_val(&sid_buf) as u32;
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

pub use tete_core::path_util::normalize_rule_path;

/// True when `path_str` identifies Tete itself (in its legitimate install directory) or a core
/// Windows OS process inside protected system directories (never `C:\Windows\Temp\` or `Tasks\`)
/// that a Standard User must never be allowed to block in Managed Mode.
pub fn is_protected_critical_binary(path_str: &str) -> bool {
    let norm = normalize_rule_path(path_str);
    let lower = norm.to_lowercase();
    if lower.is_empty()
        || lower == "system"
        || lower == "system idle process"
        || lower == "lan / arp"
        || lower == "<exited process>"
        || lower.starts_with("pid:")
    {
        return true;
    }

    let path_obj = Path::new(&norm);
    let fname = path_obj
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();

    // Protect Tete binaries ONLY when running from Program Files or the running service's own folder.
    if fname == SERVICE_EXE_NAME || fname == UI_EXE_NAME {
        let in_pf = in_program_files(path_obj);
        let in_self_dir = std::env::current_exe()
            .ok()
            .and_then(|e| {
                e.parent()
                    .map(|d| normalize_rule_path(&d.to_string_lossy()))
            })
            .is_some_and(|self_dir| {
                path_obj
                    .parent()
                    .map(|p| p.to_string_lossy().eq_ignore_ascii_case(&self_dir))
                    .unwrap_or(false)
            });
        return in_pf || in_self_dir;
    }

    let sys_root =
        normalize_rule_path(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .to_lowercase();
    let prog_data = normalize_rule_path(
        &std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()),
    )
    .to_lowercase();

    let parent_lower = path_obj
        .parent()
        .map(|p| p.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    let sys32 = format!(r"{sys_root}\system32");
    let syswow64 = format!(r"{sys_root}\syswow64");
    if (parent_lower == sys32
        || parent_lower == syswow64
        || (fname == "explorer.exe" && parent_lower == sys_root))
        && PROTECTED_SYSTEM_EXES.contains(&fname.as_str())
    {
        return true;
    }

    let defender_root = format!(r"{prog_data}\microsoft\windows defender\");
    let prog_files = normalize_rule_path(
        &std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
    )
    .to_lowercase();
    let defender_atp = format!(r"{prog_files}\windows defender advanced threat protection\");
    let defender_pf = format!(r"{prog_files}\windows defender\");
    (lower.starts_with(&defender_root)
        || lower.starts_with(&defender_atp)
        || lower.starts_with(&defender_pf))
        && PROTECTED_DEFENDER_EXES.contains(&fname.as_str())
}

fn is_broad_or_reserved_standard_user_ip(ip_or_cidr: &str) -> Result<(), String> {
    if let Some((addr_u32, mask_u32)) = parse_ipv4_cidr(ip_or_cidr) {
        let prefix = mask_u32.count_ones();
        if prefix < 24 {
            return Err(
                "Managed Mode: Standard User cannot block IPv4 prefixes broader than /24.".into(),
            );
        }
        let ip = Ipv4Addr::from(addr_u32);
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return Err(
                "Managed Mode: Cannot block loopback, link-local, multicast, or unspecified address."
                    .into(),
            );
        }
        return Ok(());
    }
    if let Some((octets, prefix)) = parse_ipv6_cidr(ip_or_cidr) {
        if prefix < 48 {
            return Err(
                "Managed Mode: Standard User cannot block IPv6 prefixes broader than /48.".into(),
            );
        }
        let ip = Ipv6Addr::from(octets);
        let mapped_loopback = ip.to_ipv4_mapped().is_some_and(|v4| {
            v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast()
        });
        let is_link_local = (octets[0] == 0xfe) && ((octets[1] & 0xc0) == 0x80);
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || is_link_local
            || mapped_loopback
        {
            return Err(
                "Managed Mode: Cannot block loopback, link-local, multicast, or unspecified address."
                    .into(),
            );
        }
        return Ok(());
    }
    Err("Managed Mode: Invalid IP address or CIDR format.".into())
}

fn direction_weakens(existing: RuleDirection, requested: RuleDirection) -> bool {
    match existing {
        RuleDirection::Both => requested != RuleDirection::Both,
        RuleDirection::Outbound => requested == RuleDirection::Inbound,
        RuleDirection::Inbound => requested == RuleDirection::Outbound,
    }
}

fn rule_target_matches_normalized(a: &RuleTarget, b: &RuleTarget) -> bool {
    match (a, b) {
        (RuleTarget::App { app_path: pa }, RuleTarget::App { app_path: pb }) => {
            normalize_rule_path(pa).eq_ignore_ascii_case(&normalize_rule_path(pb))
        }
        (RuleTarget::Domain { domain: da }, RuleTarget::Domain { domain: db }) => da
            .trim()
            .trim_start_matches("*.")
            .eq_ignore_ascii_case(db.trim().trim_start_matches("*.")),
        (RuleTarget::Ip { ip: ia }, RuleTarget::Ip { ip: ib }) => {
            ia.trim().eq_ignore_ascii_case(ib.trim())
        }
        _ => false,
    }
}

/// Authoritative Option B (One-Way Self-Defense) RBAC policy check enforced by `engine.rs`.
///
/// - When `!managed_mode` or `role == ClientRole::Admin`: all requests are permitted.
/// - When `managed_mode == true` and `role == ClientRole::StandardUser`:
///   - Read/monitoring, history queries, bounded non-YARA threat-indicator imports, and adding
///     NEW one-way `Block` rules (on non-critical, non-Admin-locked targets) are permitted.
///   - Creating `Allow` rules, modifying ANY Admin-locked rule (Allow or Block), narrowing
///     direction on existing Block rules, blocking broad CIDRs (`</24` V4, `</48` V6) or core
///     OS binaries, altering `abusech.key`, importing YARA rules, weakening shields, purging WFP
///     filters, clearing security logs, terminating processes, or shutting down are strictly denied.
pub fn authorize_client_request(
    managed_mode: bool,
    role: ClientRole,
    req: &ClientRequest,
    existing_rules: &[FirewallRule],
) -> Result<(), String> {
    if role.is_admin() {
        return Ok(());
    }
    if is_current_process_elevated_admin()
        && matches!(
            req,
            ClientRequest::TerminateProcess { .. }
                | ClientRequest::ApplyHardening { .. }
                | ClientRequest::OpenInstallWindow { .. }
                | ClientRequest::RollbackHardening
                | ClientRequest::ApplyAppLockerPolicy { .. }
                | ClientRequest::ApplyWdacPolicy { .. }
                | ClientRequest::ApplyLinuxExecGuard { .. }
                | ClientRequest::SetManagedMode { .. }
                | ClientRequest::SetSecurityProfile {
                    profile: firewall_ipc::SecurityProfile::Enterprise,
                }
                | ClientRequest::ShutdownDaemon
        )
    {
        return Err(
            "Administrator privileges required for OS-level hardening, process termination, or daemon control."
                .into(),
        );
    }
    if !managed_mode {
        return Ok(());
    }

    match req {
        ClientRequest::Subscribe
        | ClientRequest::QueryHistory { .. }
        | ClientRequest::ScanAutoruns
        | ClientRequest::ExportRules
        | ClientRequest::CheckForUpdates => Ok(()),

        ClientRequest::UpdateRulePack => {
            if crate::feeds::PINNED_RULE_PACK_PUBKEY.is_none() {
                return Err(
                    "Managed Mode: Administrator privilege required to update YARA rule pack without a pinned public key."
                        .into(),
                );
            }
            Ok(())
        }

        ClientRequest::UpdateMalwareFeed { auth_key } => {
            if auth_key.as_deref().is_some_and(|k| !k.trim().is_empty()) {
                return Err(
                    "Managed Mode: Administrator privilege required to modify MalwareBazaar Auth-Key."
                        .into(),
                );
            }
            Ok(())
        }

        ClientRequest::ImportThreatFeed { .. } => Err(
            "Managed Mode: Administrator privilege required to import threat intelligence indicators."
                .into(),
        ),

        ClientRequest::SetAppRule {
            app_path,
            action,
            direction,
            ..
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
            let target = RuleTarget::App {
                app_path: app_path.clone(),
            };
            for r in existing_rules {
                if rule_target_matches_normalized(&r.target, &target) {
                    if r.locked_by_admin {
                        return Err(
                            "Managed Mode: This application rule is locked by Administrator."
                                .into(),
                        );
                    }
                    if r.action == RuleAction::Block && direction_weakens(r.direction, *direction) {
                        return Err(
                            "Managed Mode: Cannot weaken direction of an existing Block rule."
                                .into(),
                        );
                    }
                }
            }
            Ok(())
        }

        ClientRequest::AddDomainOrIpRule {
            target,
            action,
            direction,
            ..
        } => {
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
                    is_broad_or_reserved_standard_user_ip(ip)?;
                }
                RuleTarget::Domain { domain } => {
                    let dom = domain.trim().trim_start_matches("*.").trim_end_matches('.');
                    if !dom.contains('.') || dom.len() < 4 {
                        return Err("Managed Mode: Invalid or overly broad domain target.".into());
                    }
                }
                _ => {}
            }
            for r in existing_rules {
                if rule_target_matches_normalized(&r.target, target) {
                    if r.locked_by_admin {
                        return Err(
                            "Managed Mode: Target rule is locked by Administrator.".into(),
                        );
                    }
                    if r.action == RuleAction::Block && direction_weakens(r.direction, *direction) {
                        return Err(
                            "Managed Mode: Cannot weaken direction of an existing Block rule."
                                .into(),
                        );
                    }
                }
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
        | ClientRequest::SetSecurityProfile { .. }
        | ClientRequest::ApplyHardening { .. }
        | ClientRequest::RunHardeningPreflight
        | ClientRequest::OpenInstallWindow { .. }
        | ClientRequest::RollbackHardening
        | ClientRequest::ApplyAppLockerPolicy { .. }
        | ClientRequest::ApplyWdacPolicy { .. }
        | ClientRequest::ApplyLinuxExecGuard { .. }
        | ClientRequest::SetManagedMode { .. }
        | ClientRequest::SetLearningMode { .. }
        | ClientRequest::SetNetworkProfile { .. }
        | ClientRequest::AddExclusion { .. }
        | ClientRequest::RemoveExclusion { .. }
        | ClientRequest::ImportRules { .. }
        | ClientRequest::ClearSecurityFindings
        | ClientRequest::UnblockAutoIp { .. }
        | ClientRequest::UnquarantineApp { .. }
        | ClientRequest::ClearBlockedTraffic
        | ClientRequest::PurgeAllWfpFilters
        | ClientRequest::TerminateProcess { .. }
        | ClientRequest::ShutdownDaemon => Err(
            "Managed Mode: Administrator privilege required to change protection shields or stop the firewall."
                .into(),
        ),
    }
}

/// Reject any NTFS junction, mount point, or symlink at `path` or recursively inside it
/// before a privileged process hardens or writes into the directory.
pub fn verify_no_reparse_points(path: &Path) -> Result<(), String> {
    if !path.exists() && std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(format!(
            "Security refusal: {} is an NTFS reparse point / symlink",
            path.display()
        ));
    }
    if meta.is_dir() {
        let entries = std::fs::read_dir(path)
            .map_err(|e| format!("Cannot enumerate {}: {e}", path.display()))?;
        for entry in entries.flatten() {
            verify_no_reparse_points(&entry.path())?;
        }
    }
    Ok(())
}

/// Apply Protected NTFS Ownership (`O:BAG:BA`) and Protected DACL to `dir` and all existing children:
/// - `allow_users_read_exec == true`: `SY:GA`, `BA:GA`, `BU:GXGR` (for `C:\Program Files\Tete`)
/// - `allow_users_read_exec == false`: `SY:GA`, `BA:GA` only (for `C:\ProgramData\Tete`)
///
/// Assigning `O:BAG:BA` strips any pre-creating Standard User of implicit NTFS `OWNER`
/// (`WRITE_DAC`) rights, preventing post-install ACL takeover.
pub fn harden_directory_dacl(dir: &Path, allow_users_read_exec: bool) -> Result<(), String> {
    verify_no_reparse_points(dir)?;

    let sddl = if allow_users_read_exec {
        w!("O:BAG:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GXGR;;;BU)")
    } else {
        w!("O:BAG:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")
    };

    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, None)
            .map_err(|e| format!("ConvertSDDL failed: {e}"))?;

        let mut owner_defaulted = BOOL::default();
        let mut psid_owner = PSID::default();
        let has_owner = GetSecurityDescriptorOwner(sd, &mut psid_owner, &mut owner_defaulted)
            .is_ok()
            && !psid_owner.0.is_null();

        let mut group_defaulted = BOOL::default();
        let mut psid_group = PSID::default();
        let has_group = GetSecurityDescriptorGroup(sd, &mut psid_group, &mut group_defaulted)
            .is_ok()
            && !psid_group.0.is_null();

        let mut dacl_present = BOOL::default();
        let mut dacl_defaulted = BOOL::default();
        let mut pdacl: *mut ACL = std::ptr::null_mut();
        let res =
            if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted)
                .is_ok()
                && dacl_present.as_bool()
                && !pdacl.is_null()
            {
                let mut flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
                if has_owner {
                    flags |= OWNER_SECURITY_INFORMATION;
                }
                if has_group {
                    flags |= GROUP_SECURITY_INFORMATION;
                }
                apply_security_recursive(
                    dir,
                    flags,
                    if has_owner { Some(psid_owner) } else { None },
                    if has_group { Some(psid_group) } else { None },
                    pdacl,
                )
            } else {
                Err("Failed to extract DACL from SDDL".into())
            };

        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        res
    }
}

unsafe fn apply_security_recursive(
    target: &Path,
    flags: windows::Win32::Security::OBJECT_SECURITY_INFORMATION,
    owner: Option<PSID>,
    group: Option<PSID>,
    pdacl: *mut ACL,
) -> Result<(), String> {
    let wide_path = to_wide(&target.to_string_lossy());
    // Open handle directly with `FILE_FLAG_OPEN_REPARSE_POINT` so junctions/symlinks are NEVER
    // followed, verify attributes on the open handle, and apply `SetSecurityInfo` top-down
    // BEFORE traversing any child entries (eliminates TOCTOU symlink-swap EoP).
    let access = READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0;
    let handle = CreateFileW(
        PCWSTR(wide_path.as_ptr()),
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    .map_err(|e| format!("CreateFileW failed on {}: {e}", target.display()))?;

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let info_ok = GetFileInformationByHandle(handle, &mut info).is_ok();
    if !info_ok {
        let _ = CloseHandle(handle);
        return Err(format!(
            "GetFileInformationByHandle failed on {}",
            target.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        let _ = CloseHandle(handle);
        return Err(format!(
            "Security refusal: {} is an NTFS reparse point / symlink",
            target.display()
        ));
    }

    let rc = SetSecurityInfo(
        handle,
        SE_FILE_OBJECT,
        flags,
        owner,
        group,
        Some(pdacl),
        None,
    );
    let _ = CloseHandle(handle);
    if rc != ERROR_SUCCESS {
        // Fallback to SetNamedSecurityInfoW only if the handle lacked backup privilege in tests.
        let rc2 = SetNamedSecurityInfoW(
            PCWSTR(wide_path.as_ptr()),
            SE_FILE_OBJECT,
            flags,
            owner,
            group,
            Some(pdacl),
            None,
        );
        if rc2 != ERROR_SUCCESS {
            return Err(format!(
                "SetSecurityInfo failed on {} (code {})",
                target.display(),
                rc2.0
            ));
        }
    }

    let is_dir = std::fs::symlink_metadata(target)
        .map(|m| {
            m.file_type().is_dir() && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0
        })
        .unwrap_or(false);
    if is_dir {
        if let Ok(entries) = std::fs::read_dir(target) {
            for entry in entries.flatten() {
                apply_security_recursive(&entry.path(), flags, owner, group, pdacl)?;
            }
        }
    }
    Ok(())
}

/// Write machine-wide `HKLM\...\Uninstall\Tete` so Windows Settings -> Apps requires
/// Administrator UAC elevation to uninstall.
pub fn register_hklm_uninstall_entry(service_exe: &Path, ui_exe: &Path) -> Result<(), String> {
    register_hklm_uninstall_entry_with_name(service_exe, ui_exe, "Tete Security (Managed)")
}

pub fn register_hklm_uninstall_entry_with_name(
    service_exe: &Path,
    ui_exe: &Path,
    display_name: &str,
) -> Result<(), String> {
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
            ("DisplayName", display_name),
            ("Publisher", "Tete Security"),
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

/// Re-launch the current `tete-service.exe` with Windows UAC `"runas"` elevation
/// and wait for the elevated child process to complete so failures are never hidden.
pub fn trigger_self_uac_elevation(arg: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_w = to_wide(&exe.to_string_lossy());
    let arg_w = to_wide(arg);
    unsafe {
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: w!("runas"),
            lpFile: PCWSTR(exe_w.as_ptr()),
            lpParameters: PCWSTR(arg_w.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        if ShellExecuteExW(&mut sei).is_err() {
            return Err("Administrator UAC elevation cancelled or denied".into());
        }
        if !sei.hProcess.is_invalid() {
            let _ = WaitForSingleObject(sei.hProcess, INFINITE);
            let mut exit_code: u32 = 0;
            let got = GetExitCodeProcess(sei.hProcess, &mut exit_code).is_ok();
            let _ = CloseHandle(sei.hProcess);
            if got && exit_code != 0 {
                return Err(format!("Elevated operation failed (exit code {exit_code})"));
            }
        }
        Ok(())
    }
}

/// Install or upgrade Tete Security as a 24/7 personal Windows service WITHOUT locking the owner
/// out into Managed User Block-Only Mode (`managed_mode` is preserved on upgrades, default `false`).
pub fn install_personal_pc(prompt_uac_if_needed: bool) -> Result<(), String> {
    install_service_pc(prompt_uac_if_needed, false)
}

/// Full Admin Managed Deployment:
/// 1. Verifies reparse-free `C:\Program Files\Tete\` & `C:\ProgramData\Tete\`.
/// 2. Stops existing service in-place and atomically swaps binaries via `.new` staging.
/// 3. Migrates Portable / `%LOCALAPPDATA%` DB & feeds on first install.
/// 4. Enables `managed_mode = true` & locks existing rules as Admin in SQLite.
/// 5. Updates/installs & hardens `TeteService` in Windows SCM (`--service`) + starts it.
/// 6. Registers UAC-gated `HKLM\...\Uninstall\Tete` + Start Menu shortcut.
pub fn install_managed_pc(prompt_uac_if_needed: bool) -> Result<(), String> {
    install_service_pc(prompt_uac_if_needed, true)
}

fn start_menu_shortcut_path() -> PathBuf {
    let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(base)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Tete Security.lnk")
}

fn create_start_menu_shortcut(target_exe: &Path) {
    let lnk = start_menu_shortcut_path();
    let esc = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.Description = 'Tete Security'; $s.Save()",
        esc(&lnk),
        esc(target_exe),
        esc(target_exe.parent().unwrap_or_else(|| Path::new(MANAGED_INSTALL_DIR))),
    );
    let Ok(ps_exe) = system32_exe(r"WindowsPowerShell\v1.0\powershell.exe") else {
        return;
    };
    let _ = std::process::Command::new(ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn copy_dir_recursive_best_effort(src: &Path, dst: &Path) {
    if !std::fs::symlink_metadata(src).is_ok_and(|m| m.file_type().is_dir()) {
        return;
    }
    let _ = std::fs::create_dir_all(dst);
    let Ok(entries) = std::fs::read_dir(src) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        let target = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive_best_effort(&path, &target);
        } else if ft.is_file() && !target.exists() {
            let _ = std::fs::copy(&path, &target);
        }
    }
}

fn migrate_portable_data_if_needed(
    source_exe_dir: &Path,
    target_db_path: &Path,
    enable_managed_lock: bool,
) {
    // Never migrate an untrusted user-writable portable / `%LOCALAPPDATA%` DB into a fresh
    // Managed Mode install where `lock_all_existing_rules_as_admin()` would promote user rules.
    if enable_managed_lock || target_db_path.exists() {
        return;
    }
    let Some(target_data_dir) = target_db_path.parent() else {
        return;
    };
    let mut candidate_dirs = vec![source_exe_dir.join("data")];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            candidate_dirs.push(PathBuf::from(local).join("Tete"));
        }
    }
    for src_dir in candidate_dirs {
        if !std::fs::symlink_metadata(&src_dir).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        let src_db = src_dir.join("firewall.db");
        if !std::fs::symlink_metadata(&src_db).is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }
        let _ = std::fs::create_dir_all(target_data_dir);
        for suffix in ["", "-wal", "-shm"] {
            let src_file = src_dir.join(format!("firewall.db{suffix}"));
            let dst_file = target_data_dir.join(format!("firewall.db{suffix}"));
            if std::fs::symlink_metadata(&src_file).is_ok_and(|m| m.file_type().is_file())
                && !dst_file.exists()
            {
                let _ = std::fs::copy(&src_file, &dst_file);
            }
        }
        let src_feeds = src_dir.join("threat_feeds");
        let dst_feeds = target_data_dir.join("threat_feeds");
        copy_dir_recursive_best_effort(&src_feeds, &dst_feeds);
        break;
    }
}

fn atomic_replace_binary(src: &Path, dst: &Path) -> Result<(), String> {
    if paths_same_ignore_case(src, dst) {
        return Ok(());
    }
    let staged = dst.with_extension("exe.new");
    let _ = std::fs::remove_file(&staged);
    std::fs::copy(src, &staged)
        .map_err(|e| format!("Failed to stage binary to {}: {e}", staged.display()))?;
    let staged_w = to_wide(&staged.to_string_lossy());
    let dst_w = to_wide(&dst.to_string_lossy());
    let ok = unsafe {
        MoveFileExW(
            PCWSTR(staged_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING,
        )
    };
    if let Err(e) = ok {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("Failed to replace {}: {e}", dst.display()));
    }
    Ok(())
}

fn install_service_pc(prompt_uac_if_needed: bool, enable_managed_lock: bool) -> Result<(), String> {
    if !is_current_process_elevated_admin() {
        if prompt_uac_if_needed {
            let flag = if enable_managed_lock {
                "--install-managed"
            } else {
                "--install-personal"
            };
            return trigger_self_uac_elevation(flag);
        }
        return Err("Administrator privileges required to install Tete Security.".into());
    }

    let install_dir = PathBuf::from(MANAGED_INSTALL_DIR);
    let data_dir = PathBuf::from(MANAGED_DATA_DIR);
    std::fs::create_dir_all(&install_dir)
        .map_err(|e| format!("Failed to create {}: {e}", install_dir.display()))?;
    harden_directory_dacl(&install_dir, true)?;
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("Failed to create {}: {e}", data_dir.display()))?;
    harden_directory_dacl(&data_dir, false)?;

    // Stop existing service in place (do NOT delete it) so binary updates cannot leave SCM broken.
    let had_existing_service = stop_service_only();
    terminate_running_ui_processes();
    std::thread::sleep(std::time::Duration::from_millis(500));

    let current_svc = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let source_dir = current_svc
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let target_svc = install_dir.join(SERVICE_EXE_NAME);
    if let Err(e) = atomic_replace_binary(&current_svc, &target_svc) {
        if had_existing_service {
            start_existing_service();
        }
        return Err(e);
    }

    let source_ui = source_dir.join(UI_EXE_NAME);
    let target_ui = install_dir.join(UI_EXE_NAME);
    if source_ui.exists() {
        if let Err(e) = atomic_replace_binary(&source_ui, &target_ui) {
            if had_existing_service {
                start_existing_service();
            }
            return Err(e);
        }
    }

    // YARA rule packs are no longer shipped beside the exe (DRL-licensed, downloaded into the
    // data directory on demand); a pack still sitting next to an older install is removed.
    let stale_pack = install_dir.join(crate::filescan::RULE_PACK_FILE);
    if stale_pack.exists() {
        let _ = std::fs::remove_file(&stale_pack);
    }

    harden_directory_dacl(&install_dir, true)?;
    harden_directory_dacl(&data_dir, false)?;

    let db_path = FirewallDb::managed_db_path();
    migrate_portable_data_if_needed(&source_dir, &db_path, enable_managed_lock);
    let db = FirewallDb::open(&db_path).map_err(|e| {
        format!(
            "Failed to initialize service DB at {}: {e}",
            db_path.display()
        )
    })?;
    let mut settings = db.get_settings().unwrap_or_default();
    settings.lockdown = false;
    if enable_managed_lock {
        settings.managed_mode = true;
        settings.auto_block_threats = true;
    }
    db.set_settings(settings)
        .map_err(|e| format!("Failed to save service settings: {e}"))?;
    if enable_managed_lock {
        let _ = db.lock_all_existing_rules_as_admin();
    }
    let display_name = if settings.managed_mode {
        "Tete Security (Managed)"
    } else {
        "Tete Security"
    };
    drop(db);

    register_hklm_uninstall_entry_with_name(&target_svc, &target_ui, display_name)?;
    if target_ui.exists() {
        create_start_menu_shortcut(&target_ui);
    }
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
    crate::etw::EtwNetworkCollector::stop_orphaned_session();
    let _ = crate::hardening::rollback_hardening(Path::new(MANAGED_DATA_DIR));
    let _ = WfpEngine::purge_all_tagged_artifacts();
    remove_hklm_uninstall_entry();
    let _ = std::fs::remove_file(start_menu_shortcut_path());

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
    if install_dir.exists() && std::fs::remove_dir(&install_dir).is_err() {
        let wide = to_wide(&install_dir.to_string_lossy());
        unsafe {
            let _ = MoveFileExW(
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            );
        }
    }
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

unsafe fn is_process_owned_by_local_system(process_handle: HANDLE) -> bool {
    let mut owner_sid = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let rc = GetSecurityInfo(
        process_handle,
        SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION,
        Some(&mut owner_sid),
        None,
        None,
        None,
        Some(&mut sd),
    );
    if rc != ERROR_SUCCESS || owner_sid.0.is_null() {
        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        return false;
    }
    let mut sys_sid_buf = [0u8; 68];
    let mut sys_sid_len = sys_sid_buf.len() as u32;
    let is_sys = CreateWellKnownSid(
        WinLocalSystemSid,
        None,
        Some(PSID(sys_sid_buf.as_mut_ptr() as *mut c_void)),
        &mut sys_sid_len,
    )
    .is_ok()
        && EqualSid(owner_sid, PSID(sys_sid_buf.as_mut_ptr() as *mut c_void)).is_ok();
    if !sd.0.is_null() {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    is_sys
}

/// Session-0 Watchdog (invoked by `TeteService` in Managed Mode):
/// Ensures the genuine `C:\Program Files\Tete\tete.exe --minimized` is running inside the active
/// interactive user desktop session with the user's own environment block (`CreateEnvironmentBlock`)
/// and hardened against `Task Manager` / `taskkill /F` before the thread resumes.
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
    let expected_ui_norm = normalize_rule_path(&ui_exe.to_string_lossy());

    unsafe {
        let session_id = active_interactive_session_id();
        if session_id == 0 || session_id == 0xFFFF_FFFF {
            return;
        }

        // Fast path: if the previously hardened genuine UI process in this session is still alive,
        // skip both the full Toolhelp snapshot and redundant SetSecurityInfo calls.
        if let Ok(guard) = WATCHDOG_TRACKED.lock() {
            if let Some((tracked_sess, tracked_pid, tracked_ct)) = *guard {
                if tracked_sess == session_id
                    && process_matches_identity(tracked_pid, tracked_ct, &expected_ui_norm)
                {
                    return;
                }
            }
        }

        // Check if the genuine `tete.exe` (verified by full image path AND SYSTEM kernel object
        // owner) is already running in `session_id`. If a Standard User pre-spawned `tete.exe`
        // (e.g. `CREATE_SUSPENDED` decoy), terminate it and launch a genuine hardened instance.
        if let Some((existing_pid, ct)) =
            find_process_in_session_by_path(&expected_ui_norm, session_id)
        {
            if let Ok(h) = OpenProcess(PROCESS_ALL_ACCESS, false, existing_pid) {
                let mut buf = vec![0u16; 1024];
                let mut len = buf.len() as u32;
                let matches_expected = QueryFullProcessImageNameW(
                    h,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
                .is_ok()
                    && len > 0
                    && normalize_rule_path(&String::from_utf16_lossy(&buf[..len as usize]))
                        .eq_ignore_ascii_case(&expected_ui_norm);
                if matches_expected && is_process_owned_by_local_system(h) {
                    harden_process_handle_against_user_kill(h);
                    let _ = CloseHandle(h);
                    if let Ok(mut guard) = WATCHDOG_TRACKED.lock() {
                        *guard = Some((session_id, existing_pid, ct));
                    }
                    return;
                }
                if matches_expected {
                    let _ = TerminateProcess(h, 1);
                    let _ = WaitForSingleObject(h, 1500);
                }
                let _ = CloseHandle(h);
            }
        }

        // Obtain the interactive user's token and user environment block, spawn suspended,
        // harden the process DACL before any user code runs, then resume.
        let mut user_token = HANDLE::default();
        if WTSQueryUserToken(session_id, &mut user_token).is_err() {
            return;
        }

        let mut env_block: *mut c_void = std::ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env_block, Some(user_token), false).is_ok()
            && !env_block.is_null();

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
        let creation_flags = if has_env {
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NO_WINDOW
        } else {
            CREATE_SUSPENDED | CREATE_NO_WINDOW
        };
        let launched = CreateProcessAsUserW(
            Some(user_token),
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            creation_flags,
            if has_env { Some(env_block) } else { None },
            PCWSTR(dir_w.as_ptr()),
            &si,
            &mut pi,
        );
        if has_env {
            let _ = DestroyEnvironmentBlock(env_block);
        }
        let _ = CloseHandle(user_token);

        if launched.is_ok() {
            harden_process_handle_against_user_kill(pi.hProcess);
            let ct = process_creation_time(pi.hProcess).unwrap_or(0);
            let _ = ResumeThread(pi.hThread);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
            if let Ok(mut guard) = WATCHDOG_TRACKED.lock() {
                *guard = Some((session_id, pi.dwProcessId, ct));
            }
        }
    }
}

unsafe fn active_interactive_session_id() -> u32 {
    let console = WTSGetActiveConsoleSessionId();
    if console != 0 && console != 0xFFFF_FFFF {
        return console;
    }
    let mut infos: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;
    let mut found = 0xFFFF_FFFFu32;
    if WTSEnumerateSessionsW(
        Some(WTS_CURRENT_SERVER_HANDLE),
        0,
        1,
        &mut infos,
        &mut count,
    )
    .is_ok()
        && !infos.is_null()
    {
        let slice = std::slice::from_raw_parts(infos, count as usize);
        for s in slice {
            if s.SessionId > 0 && s.State == WTSActive {
                found = s.SessionId;
                break;
            }
        }
        WTSFreeMemory(infos.cast::<c_void>());
    }
    found
}

unsafe fn process_creation_time(handle: HANDLE) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
        Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
    } else {
        None
    }
}

unsafe fn process_image_path_from_handle(handle: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    if QueryFullProcessImageNameW(
        handle,
        PROCESS_NAME_WIN32,
        PWSTR(buf.as_mut_ptr()),
        &mut len,
    )
    .is_ok()
        && len > 0
    {
        Some(normalize_rule_path(&String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    } else {
        None
    }
}

unsafe fn process_matches_identity(pid: u32, expected_ct: u64, expected_norm_path: &str) -> bool {
    let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
        return false;
    };
    let mut exit_code: u32 = 0;
    let still_active = GetExitCodeProcess(h, &mut exit_code).is_ok() && exit_code == 259; // STILL_ACTIVE
    let ct_ok = expected_ct == 0 || process_creation_time(h) == Some(expected_ct);
    let path_ok = process_image_path_from_handle(h)
        .is_some_and(|p| p.eq_ignore_ascii_case(expected_norm_path));
    let _ = CloseHandle(h);
    still_active && ct_ok && path_ok
}

unsafe fn find_process_in_session_by_path(
    expected_norm_path: &str,
    target_session: u32,
) -> Option<(u32, u64)> {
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
            if name.eq_ignore_ascii_case(UI_EXE_NAME) {
                let mut sess = 0u32;
                if ProcessIdToSessionId(pe.th32ProcessID, &mut sess).is_ok()
                    && sess == target_session
                {
                    if let Ok(h) =
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pe.th32ProcessID)
                    {
                        let matches = process_image_path_from_handle(h)
                            .is_some_and(|p| p.eq_ignore_ascii_case(expected_norm_path));
                        let ct = process_creation_time(h).unwrap_or(0);
                        let _ = CloseHandle(h);
                        if matches {
                            found = Some((pe.th32ProcessID, ct));
                            break;
                        }
                    }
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

/// Terminate genuine running Tete UI instances (called during Admin install/uninstall),
/// matching image path in `Program Files\Tete` or current exe dir rather than bare filename.
pub fn terminate_running_ui_processes() {
    let managed_ui = normalize_rule_path(&format!(r"{MANAGED_INSTALL_DIR}\{UI_EXE_NAME}"));
    let sibling_ui = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join(UI_EXE_NAME)))
        .map(|p| normalize_rule_path(&p.to_string_lossy()));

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
                    if let Ok(h) = OpenProcess(
                        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                        false,
                        pe.th32ProcessID,
                    ) {
                        let is_ours = process_image_path_from_handle(h).is_some_and(|p| {
                            p.eq_ignore_ascii_case(&managed_ui)
                                || sibling_ui
                                    .as_deref()
                                    .is_some_and(|s| p.eq_ignore_ascii_case(s))
                        });
                        if is_ours {
                            let _ = TerminateProcess(h, 0);
                        }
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
        assert!(is_protected_critical_binary(
            "C:/Windows/System32/svchost.exe"
        ));
        assert!(is_protected_critical_binary(
            r"\\?\C:\Windows\System32\lsass.exe"
        ));
        assert!(!is_protected_critical_binary(
            r"C:\Windows\Temp\svchost.exe"
        ));
        assert!(!is_protected_critical_binary(
            r"C:\Users\User\Downloads\tete.exe"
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
                hit_count: 0,
                remote_port: None,
                protocol: None,
                expires_at: None,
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
                hit_count: 0,
                remote_port: None,
                protocol: None,
                expires_at: None,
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
                remote_port: None,
                protocol: None,
                expires_at: None,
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

        // Regression tests for RBAC bypasses:
        // - Cannot overwrite Admin-locked Block rule direction (`Both` -> `Inbound`)
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Domain {
                    domain: "blocked-by-admin.example".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Inbound,
                note: None,
                remote_port: None,
                protocol: None,
                expires_at: None,
            },
            &admin_rules
        )
        .is_err());
        // - Cannot brick host networking via broad CIDR `0.0.0.0/0` or `::/0`
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip {
                    ip: "0.0.0.0/0".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                note: None,
                remote_port: None,
                protocol: None,
                expires_at: None,
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip { ip: "::/0".into() },
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                note: None,
                remote_port: None,
                protocol: None,
                expires_at: None,
            },
            &admin_rules
        )
        .is_err());
        // - Cannot bypass system binary check via forward slashes
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::SetAppRule {
                app_path: "C:/Windows/System32/svchost.exe".into(),
                app_name: "svchost.exe".into(),
                action: RuleAction::Block,
                direction: RuleDirection::Both,
            },
            &admin_rules
        )
        .is_err());
        // - Cannot overwrite MalwareBazaar Auth-Key or import custom YARA rules
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::UpdateMalwareFeed {
                auth_key: Some("AAAAAAAAAAAAAAAA".into()),
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ImportThreatFeed {
                indicators_text: "203.0.113.99".into(),
            },
            &admin_rules
        )
        .is_err());
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::ImportThreatFeed {
                indicators_text: "rule KillAll { condition: true }".into(),
            },
            &admin_rules
        )
        .is_err());
        // - Cannot update unpinned YARA rule pack as StandardUser in Managed Mode
        assert!(authorize_client_request(
            true,
            ClientRole::StandardUser,
            &ClientRequest::UpdateRulePack,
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
