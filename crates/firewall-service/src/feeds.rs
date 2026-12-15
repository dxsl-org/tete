//! On-demand download of the MalwareBazaar "recent additions" SHA-256 feed (abuse.ch).
//!
//! - Endpoint: `https://mb-api.abuse.ch/v2/files/exports/{AUTH-KEY}/recent.csv` (last 48 h,
//!   regenerated every 5 min). abuse.ch requires a free Auth-Key since the 2025 change, so the
//!   key is stored DPAPI-encrypted (machine scope) in `threat_feeds/abusech.key`.
//! - Only triggered manually from the UI; a local guard enforces abuse.ch's "not more often
//!   than every 5 minutes" rule.
//! - The downloaded CSV replaces `threat_feeds/hashes/malwarebazaar_recent.csv`, so the hashes
//!   are also reloaded on the next start by [`crate::filescan::IocDatabase::load`].

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};

use crate::filescan::{parse_hash_line, FileScanner};

const HOST: &str = "mb-api.abuse.ch";
const RECENT_PATH_PREFIX: &str = "/v2/files/exports/";
const RECENT_FILE: &str = "recent.csv";
/// abuse.ch: recent datasets are regenerated every 5 minutes; never fetch more often.
pub const MIN_FETCH_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Hard cap on the downloaded body (the 48 h export is a few MB).
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const KEY_FILE: &str = "abusech.key";
const FEED_FILE: &str = "malwarebazaar_recent.csv";

static LAST_FETCH: Mutex<Option<Instant>> = Mutex::new(None);

/// `true` for a plausible abuse.ch Auth-Key (it is placed in the URL path, so only a strict
/// alphanumeric charset is accepted).
pub fn is_valid_auth_key(key: &str) -> bool {
    (16..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("threat_feeds").join(KEY_FILE)
}

/// Owns a DPAPI output buffer and frees it with `LocalFree`.
struct DpapiBlob(CRYPT_INTEGER_BLOB);

impl DpapiBlob {
    fn bytes(&self) -> Vec<u8> {
        if self.0.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: DPAPI returned `cbData` initialised bytes at `pbData`.
        unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }.to_vec()
    }
}

impl Drop for DpapiBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: the buffer was allocated by DPAPI with LocalAlloc and is freed once.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.pbData.cast::<c_void>())));
            }
        }
    }
}

fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| "key too large".to_string())?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut out = DpapiBlob(CRYPT_INTEGER_BLOB::default());
    // Machine scope: the elevated service (LocalSystem) and the UI fallback (user) can both
    // read the key; the file itself sits in the DACL-hardened data directory.
    let flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;
    // SAFETY: `input` points at `data` for the duration of the call (DPAPI never writes to
    // it); `out.0` is a valid out-blob released by `DpapiBlob::drop`.
    let res = unsafe {
        if protect {
            CryptProtectData(
                &input,
                w!("Tete abuse.ch Auth-Key"),
                None,
                None,
                None,
                flags,
                &mut out.0,
            )
        } else {
            CryptUnprotectData(&input, None, None, None, None, flags, &mut out.0)
        }
    };
    res.map_err(|e| format!("DPAPI failed: {e}"))?;
    Ok(out.bytes())
}

/// Encrypt and store the Auth-Key under `<data_dir>/threat_feeds/abusech.key`.
///
/// # Errors
/// Invalid key format, DPAPI or file-system failure.
pub fn save_auth_key(data_dir: &Path, key: &str) -> Result<(), String> {
    let key = key.trim();
    if !is_valid_auth_key(key) {
        return Err("Invalid abuse.ch Auth-Key format (expected 16-128 letters/digits)".into());
    }
    let blob = dpapi(key.as_bytes(), true)?;
    let path = key_path(data_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create {parent:?}: {e}"))?;
    }
    std::fs::write(&path, blob).map_err(|e| format!("Cannot write {path:?}: {e}"))
}

/// Decrypt the stored Auth-Key, if any.
pub fn load_auth_key(data_dir: &Path) -> Option<String> {
    let blob = std::fs::read(key_path(data_dir)).ok()?;
    let plain = dpapi(&blob, false).ok()?;
    String::from_utf8(plain)
        .ok()
        .filter(|k| is_valid_auth_key(k))
}

/// Closes a WinHTTP handle on drop.
struct HInternet(*mut c_void);

impl HInternet {
    fn new(h: *mut c_void, what: &str) -> Result<Self, String> {
        if h.is_null() {
            Err(format!(
                "{what} failed: {}",
                windows::core::Error::from_thread()
            ))
        } else {
            Ok(Self(h))
        }
    }
}

impl Drop for HInternet {
    fn drop(&mut self) {
        // SAFETY: non-null handle returned by WinHTTP, closed exactly once.
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// HTTPS GET via WinHTTP (system proxy + certificate validation); returns status and body.
fn https_get(host: &str, path: &str) -> Result<(u32, Vec<u8>), String> {
    let host_w = wide(host);
    let path_w = wide(path);
    // SAFETY: every pointer passed below references a live, NUL-terminated local buffer or a
    // handle owned by an `HInternet` guard that outlives the call.
    unsafe {
        let session = HInternet::new(
            WinHttpOpen(
                w!("Tete/0.1"),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            ),
            "WinHttpOpen",
        )?;
        WinHttpSetTimeouts(session.0, 10_000, 15_000, 15_000, 60_000)
            .map_err(|e| format!("WinHttpSetTimeouts failed: {e}"))?;
        let connect = HInternet::new(
            WinHttpConnect(
                session.0,
                PCWSTR(host_w.as_ptr()),
                INTERNET_DEFAULT_HTTPS_PORT,
                0,
            ),
            "WinHttpConnect",
        )?;
        let request = HInternet::new(
            WinHttpOpenRequest(
                connect.0,
                w!("GET"),
                PCWSTR(path_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            ),
            "WinHttpOpenRequest",
        )?;
        WinHttpSendRequest(request.0, None, None, 0, 0, 0)
            .map_err(|e| format!("Download failed (send): {e}"))?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut())
            .map_err(|e| format!("Download failed (response): {e}"))?;

        let mut status: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status as *mut u32).cast::<c_void>()),
            &mut len,
            std::ptr::null_mut(),
        )
        .map_err(|e| format!("Cannot read HTTP status: {e}"))?;

        let mut body = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read: u32 = 0;
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut read,
            )
            .map_err(|e| format!("Download failed (read): {e}"))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&buf[..read as usize]);
            if body.len() > MAX_BODY_BYTES {
                return Err("Feed is larger than 64 MB; refusing to load it".into());
            }
        }
        Ok((status, body))
    }
}

/// Parse a downloaded MalwareBazaar CSV/text export into hash IOCs.
///
/// # Errors
/// Zipped (full) exports and bodies without a single SHA-256 are rejected.
pub fn parse_feed(body: &[u8]) -> Result<Vec<([u8; 32], String)>, String> {
    if body.starts_with(b"PK\x03\x04") {
        return Err("Zipped exports are not supported; use the recent CSV export".into());
    }
    let text = String::from_utf8_lossy(body);
    let items: Vec<_> = text.lines().filter_map(parse_hash_line).collect();
    if items.is_empty() {
        let hint: String = text.trim().chars().take(120).collect();
        return Err(format!(
            "Feed contained no SHA-256 hashes (server said: {hint})"
        ));
    }
    Ok(items)
}

/// Download the recent MalwareBazaar feed and merge it into `scanner`.
///
/// `new_key` (when non-empty) is validated and stored first; otherwise the stored key is used.
/// Blocking: run on a worker thread.
///
/// # Errors
/// Missing/invalid key, rate-limit guard, network or HTTP failure, empty feed.
pub fn update_malwarebazaar(
    scanner: &FileScanner,
    data_dir: &Path,
    new_key: Option<&str>,
) -> Result<String, String> {
    let new_key = new_key.map(str::trim).filter(|k| !k.is_empty());
    if let Some(k) = new_key {
        save_auth_key(data_dir, k)?;
    }
    let key = match new_key {
        Some(k) => k.to_string(),
        None => load_auth_key(data_dir).ok_or_else(|| {
            "No abuse.ch Auth-Key saved: get a free key at auth.abuse.ch and enter it first"
                .to_string()
        })?,
    };
    if !is_valid_auth_key(&key) {
        return Err("Invalid abuse.ch Auth-Key format (expected 16-128 letters/digits)".into());
    }

    {
        let mut last = LAST_FETCH
            .lock()
            .map_err(|_| "feed lock poisoned".to_string())?;
        if let Some(at) = *last {
            let left = MIN_FETCH_INTERVAL.saturating_sub(at.elapsed());
            if !left.is_zero() {
                return Err(format!(
                    "MalwareBazaar feed was fetched recently; try again in {} s",
                    left.as_secs() + 1
                ));
            }
        }
        *last = Some(Instant::now());
    }

    let path = format!("{RECENT_PATH_PREFIX}{key}/{RECENT_FILE}");
    let (status, body) = https_get(HOST, &path)?;
    match status {
        200 => {}
        401 | 403 => return Err(format!("abuse.ch rejected the Auth-Key (HTTP {status})")),
        other => return Err(format!("MalwareBazaar download failed (HTTP {other})")),
    }
    let items = parse_feed(&body)?;
    let total_in_feed = items.len();

    let target = data_dir.join("threat_feeds").join("hashes").join(FEED_FILE);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create {parent:?}: {e}"))?;
    }
    std::fs::write(&target, &body).map_err(|e| format!("Cannot write {target:?}: {e}"))?;

    let added = scanner.add_hashes(items);
    Ok(format!(
        "Updated MalwareBazaar feed: {added} new malware hashes ({total_in_feed} in the last 48 h)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_and_feed_parsing() {
        assert!(is_valid_auth_key(&"a1".repeat(24)));
        assert!(!is_valid_auth_key("short"));
        assert!(!is_valid_auth_key(&format!("{}/../x", "a".repeat(20))));

        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let csv = format!(
            "################\n# MalwareBazaar recent\n\"2025-01-01 00:00:00\", \"{h1}\", \"{m}\", \"{s}\", \"r\", \"x.exe\", \"exe\", \"application/x-dosexec\", \"AgentTesla\", \"n/a\"\n\"2025-01-01 00:00:01\", \"{h2}\", \"{m}\", \"{s}\", \"r\", \"y.dll\", \"dll\", \"application/x-dosexec\", \"n/a\", \"n/a\"\n",
            m = "c".repeat(32),
            s = "d".repeat(40),
        );
        let items = parse_feed(csv.as_bytes()).expect("csv");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].1, "MalwareBazaar AgentTesla");
        assert_eq!(items[1].1, "Offline malware hash list");

        assert!(parse_feed(b"PK\x03\x04zip").is_err());
        let err = parse_feed(b"{\"query_status\":\"unknown_auth_key\"}").unwrap_err();
        assert!(err.contains("unknown_auth_key"));
    }

    #[test]
    fn auth_key_roundtrips_through_dpapi() {
        let dir = std::env::temp_dir().join(format!("tete-feedkey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = "Z9".repeat(20);
        save_auth_key(&dir, &key).expect("save");
        let raw = std::fs::read(key_path(&dir)).unwrap();
        assert!(
            !raw.windows(key.len()).any(|w| w == key.as_bytes()),
            "stored encrypted"
        );
        assert_eq!(load_auth_key(&dir).as_deref(), Some(key.as_str()));
        assert!(save_auth_key(&dir, "bad key!").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_key_is_reported_without_network() {
        let dir = std::env::temp_dir().join(format!("tete-feednokey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let err = update_malwarebazaar(&FileScanner::builtin(), &dir, None).unwrap_err();
        assert!(err.starts_with("No abuse.ch Auth-Key"));
    }
}
