//! Windows OS Hardening Engine — NTFS W^X Data Lock (`(D;OIIO;FX;;;BU)`),
//! DLL search hardening, optional WSH disabling, pre-flight user-space scan,
//! temporary Admin Install Window, and full SDDL/Registry backup & rollback.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use firewall_ipc::{HardeningLevel, HardeningStatus};
use serde::{Deserialize, Serialize};
use tete_core::db::now_unix;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_READ, KEY_WRITE,
    REG_DWORD, REG_OPTION_NON_VOLATILE, REG_VALUE_TYPE,
};

/// Inherit-only Deny Execute ACE for `BUILTIN\Users` (`BU`).
///
/// Uses raw bitmask `0x20` (`FILE_EXECUTE` ONLY — **NOT** `FX`, which expands to `0x001200A0`
/// and also denies `SYNCHRONIZE` / `READ_CONTROL` / `FILE_READ_ATTRIBUTES`, breaking normal file
/// I/O!). Using `OIIO` (`OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE`) ensures files inside locked
/// data folders cannot be executed by Standard Users, while directory traversal, reading,
/// writing, and all `SYSTEM` / `Administrators` operations continue to work normally.
pub const DENY_USERS_EXEC_ACE: &str = "(D;OIIO;0x20;;;BU)";
const BACKUP_FILE_NAME: &str = "hardening_backup.json";

const REG_SESSION_MGR: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
const REG_WSH_SETTINGS: &str = r"SOFTWARE\Microsoft\Windows Script Host\Settings";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FolderAclBackup {
    path: String,
    original_sddl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegDwordBackup {
    subkey: String,
    value_name: String,
    original_value: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HardeningBackup {
    level: HardeningLevel,
    disable_wsh: bool,
    install_window_until: Option<i64>,
    folders: Vec<FolderAclBackup>,
    registry: Vec<RegDwordBackup>,
    #[serde(default)]
    preflight_apps: Vec<String>,
}

fn backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BACKUP_FILE_NAME)
}

fn load_backup(data_dir: &Path) -> Option<HardeningBackup> {
    let raw = std::fs::read_to_string(backup_path(data_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_backup(data_dir: &Path, backup: &HardeningBackup) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let path = backup_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let json =
        serde_json::to_string_pretty(backup).map_err(|e| format!("serialize backup: {e}"))?;
    std::fs::write(&tmp, &json).map_err(|e| format!("write backup tmp: {e}"))?;
    if std::fs::rename(&tmp, &path).is_err() {
        std::fs::write(&path, &json).map_err(|e| format!("write backup: {e}"))?;
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(())
}

/// Insert `DENY_USERS_EXEC_ACE` right after the `D:<flags>` prefix before the first ACE.
/// Idempotent: returns `sddl` unchanged if the ACE is already present.
pub fn inject_deny_exec_ace(sddl: &str) -> Result<String, String> {
    if !sddl.starts_with("D:") {
        return Err("Invalid DACL SDDL: missing 'D:' prefix".into());
    }
    if sddl.contains(DENY_USERS_EXEC_ACE) {
        return Ok(sddl.to_string());
    }
    match sddl.find('(') {
        Some(idx) => {
            let mut out = String::with_capacity(sddl.len() + DENY_USERS_EXEC_ACE.len());
            out.push_str(&sddl[..idx]);
            out.push_str(DENY_USERS_EXEC_ACE);
            out.push_str(&sddl[idx..]);
            Ok(out)
        }
        None => Ok(format!("{sddl}{DENY_USERS_EXEC_ACE}")),
    }
}

/// Remove `DENY_USERS_EXEC_ACE` from a DACL SDDL string if present.
pub fn remove_deny_exec_ace(sddl: &str) -> String {
    sddl.replace(DENY_USERS_EXEC_ACE, "")
}

/// Refuse drive roots, Windows system roots, `Program Files`, `ProgramData\Tete`,
/// and the directory containing the running `tete-service.exe`.
pub fn is_safe_hardening_target(path: &Path) -> bool {
    let raw = path
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if raw.is_empty() {
        return false;
    }
    // Reject bare drive roots like `c:` or `d:`.
    if raw.len() == 2 && raw.as_bytes()[1] == b':' {
        return false;
    }
    let blocked_prefixes = [
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata\tete",
    ];
    for p in blocked_prefixes {
        if raw == p || raw.starts_with(&format!("{p}\\")) {
            return false;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let self_dir = dir
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase();
            if !self_dir.is_empty()
                && (raw == self_dir || raw.starts_with(&format!("{self_dir}\\")))
            {
                return false;
            }
        }
    }
    true
}

/// Bounded scan (depth <= 3, max 64 unique items) discovering `.exe` binaries in user-writable
/// application directories so admins can review potential impact before enabling Strict Lock.
pub fn scan_user_space_apps_in(roots: &[PathBuf]) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        walk_exes(root, 0, 3, &mut seen, &mut found);
        if found.len() >= 64 {
            break;
        }
    }
    found.sort();
    found
}

fn walk_exes(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    if depth > max_depth || out.len() >= 64 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if out.len() >= 64 {
            break;
        }
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name == "cache" || name == "temp" || name == "code cache" {
                continue;
            }
            walk_exes(&path, depth + 1, max_depth, seen, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let key = name.to_lowercase();
                if seen.insert(key) {
                    out.push(name.to_string());
                }
            }
        }
    }
}

const PROFILE_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

fn expand_system_drive_var(raw: &str) -> String {
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    raw.replace("%SystemDrive%", &sys_drive)
        .replace("%SYSTEMDRIVE%", &sys_drive)
        .replace("%SystemRoot%", &sys_root)
        .replace("%SYSTEMROOT%", &sys_root)
}

fn read_hklm_string_value(subkey: &str, value_name: &str) -> Option<String> {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let mut len: u32 = 0;
        let mut kind = REG_VALUE_TYPE::default();
        let _ = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut len),
        );
        if !(2..=4096).contains(&len) {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if !ok {
            return None;
        }
        let u16s: Vec<u16> = buf[..len as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&ch| ch != 0)
            .collect();
        let s = expand_system_drive_var(&String::from_utf16_lossy(&u16s));
        (!s.trim().is_empty()).then_some(s)
    }
}

/// Enumerate real human Windows user profile roots (`S-1-5-21-*`) from HKLM `ProfileList`
/// so Session-0 `NT AUTHORITY\SYSTEM` services still discover and harden `C:\Users\<user>\*`
/// instead of resolving `USERPROFILE` to `C:\Windows\System32\config\systemprofile`.
pub fn enumerate_human_profile_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_profile = |p: PathBuf| {
        if !p.is_dir()
            || !is_safe_hardening_target(&p)
            || crate::managed::verify_no_reparse_points(&p).is_err()
        {
            return;
        }
        let key = p.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    };

    let key_w = to_wide(PROFILE_LIST_KEY);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            KEY_READ | KEY_ENUMERATE_SUB_KEYS,
            &mut hkey,
        )
        .is_ok()
        {
            let mut idx = 0u32;
            let mut name_buf = [0u16; 256];
            loop {
                let mut name_len = name_buf.len() as u32;
                let rc = RegEnumKeyExW(
                    hkey,
                    idx,
                    Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    None,
                    None,
                    None,
                );
                if rc.is_err() {
                    break;
                }
                idx += 1;
                let sid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if sid.starts_with("S-1-5-21-") {
                    let sub = format!(r"{PROFILE_LIST_KEY}\{sid}");
                    if let Some(img) = read_hklm_string_value(&sub, "ProfileImagePath") {
                        push_profile(PathBuf::from(img));
                    }
                }
            }
            let _ = RegCloseKey(hkey);
        }
    }

    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        push_profile(PathBuf::from(profile));
    }
    out
}

fn candidate_user_app_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    for profile in enumerate_human_profile_dirs() {
        for rel in [r"AppData\Local", r"AppData\Roaming"] {
            let p = profile.join(rel);
            if p.is_dir() && seen.insert(p.to_string_lossy().to_lowercase()) {
                roots.push(p);
            }
        }
    }
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(val);
            if p.is_dir()
                && is_safe_hardening_target(&p)
                && seen.insert(p.to_string_lossy().to_lowercase())
            {
                roots.push(p);
            }
        }
    }
    roots
}

fn candidate_lock_dirs(level: HardeningLevel) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |p: PathBuf| {
        if !p.is_dir()
            || !is_safe_hardening_target(&p)
            || crate::managed::verify_no_reparse_points(&p).is_err()
        {
            return;
        }
        let key = p.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            dirs.push(p);
        }
    };

    push_unique(PathBuf::from(r"C:\Users\Public"));
    for base in enumerate_human_profile_dirs() {
        push_unique(base.join("Downloads"));
        push_unique(base.join("Desktop"));
        push_unique(base.join("Documents"));
        if level == HardeningLevel::StrictWorkstation {
            push_unique(base.join(r"AppData\Local\Temp"));
        }
    }
    dirs
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn read_folder_dacl_sddl(path: &Path) -> Result<String, String> {
    let path_w = to_wide(&path.to_string_lossy());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        );
        if rc.is_err() {
            return Err(format!(
                "GetNamedSecurityInfoW failed on {} ({rc:?})",
                path.display()
            ));
        }
        let mut sddl_ptr = windows::core::PWSTR::null();
        let conv = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_ptr,
            None,
        );
        let result = if conv.is_ok() && !sddl_ptr.is_null() {
            let s = sddl_ptr
                .to_string()
                .map_err(|e| format!("UTF-16 SDDL: {e}"));
            let _ = LocalFree(Some(HLOCAL(sddl_ptr.0 as _)));
            s
        } else {
            Err(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed on {}",
                path.display()
            ))
        };
        if !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        result
    }
}

pub fn apply_folder_dacl_sddl(path: &Path, sddl: &str) -> Result<(), String> {
    crate::managed::verify_no_reparse_points(path)?;
    let path_w = to_wide(&path.to_string_lossy());
    let sddl_w = to_wide(sddl);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("ConvertStringSecurityDescriptor failed: {e}"))?;

        let mut dacl_present = false.into();
        let mut dacl_defaulted = false.into();
        let mut dacl_ptr = std::ptr::null_mut();
        let got =
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted);
        let rc = if got.is_ok() && dacl_present.as_bool() {
            let header = sddl.split('(').next().unwrap_or("");
            let sec_flags = if header.contains('P') {
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
            };
            SetNamedSecurityInfoW(
                PCWSTR(path_w.as_ptr()),
                SE_FILE_OBJECT,
                sec_flags,
                None,
                None,
                Some(dacl_ptr),
                None,
            )
        } else {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            return Err("Failed to extract DACL from SDDL".into());
        };
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        if rc.is_err() {
            return Err(format!(
                "SetNamedSecurityInfoW failed on {} ({rc:?})",
                path.display()
            ));
        }
    }
    Ok(())
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let mut data: u32 = 0;
        let mut len: u32 = std::mem::size_of::<u32>() as u32;
        let mut kind = REG_DWORD;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut kind),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        ok.then_some(data)
    }
}

fn write_hklm_dword(subkey: &str, value_name: &str, value: u32) -> Result<(), String> {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if rc.is_err() {
            return Err(format!("RegCreateKeyExW failed on {subkey}: {rc:?}"));
        }
        let bytes = value.to_le_bytes();
        let wrc = RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), None, REG_DWORD, Some(&bytes));
        let _ = RegCloseKey(hkey);
        if wrc.is_err() {
            return Err(format!("RegSetValueExW failed on {value_name}: {wrc:?}"));
        }
    }
    Ok(())
}

fn delete_hklm_value(subkey: &str, value_name: &str) {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_WRITE,
            &mut hkey,
        )
        .is_ok()
        {
            let _ = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
            let _ = RegCloseKey(hkey);
        }
    }
}

fn backup_to_status(b: &HardeningBackup, data_dir: &Path) -> HardeningStatus {
    let ent = crate::enterprise_policy::load_state(data_dir);
    HardeningStatus {
        level: b.level,
        locked_dirs: b.folders.iter().map(|f| f.path.clone()).collect(),
        dll_hardening_active: b.level != HardeningLevel::Off,
        wsh_disabled: b.disable_wsh,
        has_backup: true,
        install_window_until: b.install_window_until,
        preflight_apps: b.preflight_apps.clone(),
        applocker_mode: ent.applocker_mode,
        wdac_mode: ent.wdac_mode,
        wdac_reboot_required: ent.wdac_reboot_required,
        linux_exec_guard_mode: firewall_ipc::EnterprisePolicyMode::Off,
    }
}

pub fn current_status(data_dir: &Path) -> HardeningStatus {
    if let Some(b) = load_backup(data_dir) {
        return backup_to_status(&b, data_dir);
    }
    let ent = crate::enterprise_policy::load_state(data_dir);
    HardeningStatus {
        applocker_mode: ent.applocker_mode,
        wdac_mode: ent.wdac_mode,
        wdac_reboot_required: ent.wdac_reboot_required,
        ..HardeningStatus::default()
    }
}

pub fn run_preflight(data_dir: &Path) -> Result<HardeningStatus, String> {
    let apps = scan_user_space_apps_in(&candidate_user_app_roots());
    let mut status = current_status(data_dir);
    status.preflight_apps = apps.clone();
    if let Some(mut b) = load_backup(data_dir) {
        b.preflight_apps = apps;
        let _ = save_backup(data_dir, &b);
    }
    Ok(status)
}

pub fn apply_hardening(
    data_dir: &Path,
    level: HardeningLevel,
    disable_wsh: bool,
) -> Result<(HardeningStatus, String), String> {
    if level == HardeningLevel::Off {
        return rollback_hardening(data_dir);
    }
    if !crate::managed::is_current_process_elevated_admin() {
        return Err("Administrator privileges required to apply OS W^X hardening.".into());
    }

    let existing = load_backup(data_dir);
    let mut folders = existing
        .as_ref()
        .map(|b| b.folders.clone())
        .unwrap_or_default();
    let mut registry = existing
        .as_ref()
        .map(|b| b.registry.clone())
        .unwrap_or_default();
    let preflight_apps = scan_user_space_apps_in(&candidate_user_app_roots());

    // Capture original Registry values once before first mutation.
    if registry.is_empty() {
        for (subkey, name) in [
            (REG_SESSION_MGR, "CWDIllegalInDllSearch"),
            (REG_SESSION_MGR, "SafeDllSearchMode"),
            (REG_WSH_SETTINGS, "Enabled"),
        ] {
            registry.push(RegDwordBackup {
                subkey: subkey.to_string(),
                value_name: name.to_string(),
                original_value: read_hklm_dword(subkey, name),
            });
        }
    }

    // Back up original SDDL before mutating each target folder, and unlock any folders
    // no longer in `target_dirs` (e.g. `AppData\Local\Temp` when downgrading Strict -> Safe).
    let target_dirs = candidate_lock_dirs(level);
    let target_set: HashSet<String> = target_dirs
        .iter()
        .map(|d| d.to_string_lossy().to_lowercase())
        .collect();
    let mut kept_folders = Vec::with_capacity(folders.len());
    for f in folders {
        if target_set.contains(&f.path.to_lowercase()) {
            kept_folders.push(f);
        } else {
            let p = Path::new(&f.path);
            if p.is_dir() {
                let _ = apply_folder_dacl_sddl(p, &f.original_sddl);
            }
        }
    }
    folders = kept_folders;
    for dir in &target_dirs {
        let dir_s = dir.to_string_lossy().into_owned();
        if !folders.iter().any(|f| f.path.eq_ignore_ascii_case(&dir_s)) {
            if let Ok(orig) = read_folder_dacl_sddl(dir) {
                folders.push(FolderAclBackup {
                    path: dir_s,
                    original_sddl: orig,
                });
            }
        }
    }

    // Persist backup BEFORE applying any ACL or Registry changes.
    let backup = HardeningBackup {
        level,
        disable_wsh,
        install_window_until: None,
        folders: folders.clone(),
        registry: registry.clone(),
        preflight_apps,
    };
    save_backup(data_dir, &backup)?;

    let mut locked_count = 0usize;
    for f in &backup.folders {
        let p = Path::new(&f.path);
        if p.is_dir() && is_safe_hardening_target(p) {
            if let Ok(hardened_sddl) = inject_deny_exec_ace(&f.original_sddl) {
                if apply_folder_dacl_sddl(p, &hardened_sddl).is_ok() {
                    locked_count += 1;
                }
            }
        }
    }

    let cwd_val = match level {
        HardeningLevel::SafeDataLock => 2u32,
        HardeningLevel::StrictWorkstation => 0xFFFF_FFFFu32,
        HardeningLevel::Off => 0u32,
    };
    let _ = write_hklm_dword(REG_SESSION_MGR, "CWDIllegalInDllSearch", cwd_val);
    let _ = write_hklm_dword(REG_SESSION_MGR, "SafeDllSearchMode", 1);
    if disable_wsh {
        let _ = write_hklm_dword(REG_WSH_SETTINGS, "Enabled", 0);
    } else if let Some(wsh_bak) = registry
        .iter()
        .find(|r| r.subkey == REG_WSH_SETTINGS && r.value_name == "Enabled")
    {
        match wsh_bak.original_value {
            Some(v) => {
                let _ = write_hklm_dword(REG_WSH_SETTINGS, "Enabled", v);
            }
            None => delete_hklm_value(REG_WSH_SETTINGS, "Enabled"),
        }
    }

    let status = backup_to_status(&backup, data_dir);
    Ok((
        status,
        format!(
            "OS Hardening ({}) active: {locked_count} data folder(s) locked, DLL search hardened{}",
            level.as_str(),
            if disable_wsh { ", WSH disabled" } else { "" }
        ),
    ))
}

pub fn open_install_window(
    data_dir: &Path,
    minutes: u32,
) -> Result<(HardeningStatus, String), String> {
    if !crate::managed::is_current_process_elevated_admin() {
        return Err("Administrator privileges required to open an Install Window.".into());
    }
    let Some(mut backup) = load_backup(data_dir) else {
        return Err("No active OS Hardening backup found.".into());
    };
    let clamped = minutes.clamp(1, 60);
    for f in &backup.folders {
        let p = Path::new(&f.path);
        if p.is_dir() {
            let _ = apply_folder_dacl_sddl(p, &f.original_sddl);
        }
    }
    backup.install_window_until = Some(now_unix().saturating_add((clamped as i64) * 60));
    save_backup(data_dir, &backup)?;
    Ok((
        backup_to_status(&backup, data_dir),
        format!(
            "Admin Install Window opened for {clamped} min (folders will re-lock automatically)."
        ),
    ))
}

pub fn check_install_window_expiry(data_dir: &Path, now: i64) -> Option<HardeningStatus> {
    let mut backup = load_backup(data_dir)?;
    let until = backup.install_window_until?;
    if now < until {
        return None;
    }
    for f in &backup.folders {
        let p = Path::new(&f.path);
        if p.is_dir() && is_safe_hardening_target(p) {
            if let Ok(hardened) = inject_deny_exec_ace(&f.original_sddl) {
                let _ = apply_folder_dacl_sddl(p, &hardened);
            }
        }
    }
    backup.install_window_until = None;
    let _ = save_backup(data_dir, &backup);
    Some(backup_to_status(&backup, data_dir))
}

pub fn rollback_hardening(data_dir: &Path) -> Result<(HardeningStatus, String), String> {
    let Some(backup) = load_backup(data_dir) else {
        return Ok((
            HardeningStatus::default(),
            "No OS Hardening backup to restore.".into(),
        ));
    };
    if !crate::managed::is_current_process_elevated_admin() {
        return Err("Administrator privileges required to roll back OS Hardening.".into());
    }

    let mut restored = 0usize;
    for f in &backup.folders {
        let p = Path::new(&f.path);
        if p.is_dir() && apply_folder_dacl_sddl(p, &f.original_sddl).is_ok() {
            restored += 1;
        }
    }
    for r in &backup.registry {
        match r.original_value {
            Some(v) => {
                let _ = write_hklm_dword(&r.subkey, &r.value_name, v);
            }
            None => delete_hklm_value(&r.subkey, &r.value_name),
        }
    }
    let _ = std::fs::remove_file(backup_path(data_dir));
    crate::enterprise_policy::rollback_enterprise_policies(data_dir);
    Ok((
        HardeningStatus::default(),
        format!("OS Hardening rolled back: restored {restored} folder ACL(s) and original registry values."),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_inject_and_remove_are_idempotent_and_safe() {
        let orig = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
        let hardened = inject_deny_exec_ace(orig).unwrap();
        assert!(hardened.starts_with("D:AI(D;OIIO;0x20;;;BU)(A;OICI;FA;;;SY)"));
        // Idempotent second inject
        assert_eq!(inject_deny_exec_ace(&hardened).unwrap(), hardened);
        // Clean roundtrip removal
        assert_eq!(remove_deny_exec_ace(&hardened), orig);
        assert!(inject_deny_exec_ace("INVALID").is_err());
    }

    #[test]
    fn refuses_system_and_root_hardening_targets() {
        assert!(!is_safe_hardening_target(Path::new(r"C:\")));
        assert!(!is_safe_hardening_target(Path::new(r"C:\Windows")));
        assert!(!is_safe_hardening_target(Path::new(r"C:\Windows\System32")));
        assert!(!is_safe_hardening_target(Path::new(
            r"C:\Program Files\Tete"
        )));
        assert!(!is_safe_hardening_target(Path::new(r"C:\ProgramData\Tete")));
        assert!(is_safe_hardening_target(Path::new(
            r"C:\Users\Alice\Downloads"
        )));
    }

    #[test]
    fn preflight_scan_discovers_user_space_exes() {
        let base = std::env::temp_dir().join(format!("tete_hardening_scan_{}", std::process::id()));
        let app_dir = base.join("DemoApp");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("demo.exe"), b"MZ").unwrap();
        std::fs::write(app_dir.join("notes.txt"), b"hi").unwrap();

        let found = scan_user_space_apps_in(std::slice::from_ref(&base));
        assert_eq!(found, vec!["demo.exe"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn live_temp_folder_sddl_apply_preserves_traversal_and_rolls_back() {
        let base = std::env::temp_dir().join(format!("tete_sddl_live_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let orig = read_folder_dacl_sddl(&base).expect("read temp dir SDDL");
        let hardened = inject_deny_exec_ace(&orig).expect("inject ACE");
        apply_folder_dacl_sddl(&base, &hardened).expect("apply hardened SDDL");

        // Subfolder creation and file read/write must remain healthy!
        let sub = base.join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        let file = sub.join("data.txt");
        std::fs::write(&file, b"ok").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"ok");

        // Rollback restores original SDDL cleanly.
        apply_folder_dacl_sddl(&base, &orig).expect("restore original SDDL");
        let after = read_folder_dacl_sddl(&base).expect("re-read SDDL");
        assert!(!after.contains(DENY_USERS_EXEC_ACE));
        let _ = std::fs::remove_dir_all(&base);
    }
}
