//! On-demand downloads: the MalwareBazaar "recent additions" SHA-256 feed (abuse.ch) and
//! Tete's YARA rule pack (GitHub releases of `dxsl-org/tete-rules`).
//!
//! MalwareBazaar:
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

use crate::filescan::{
    decode_rule_pack, downloaded_rule_pack_path, parse_hash_line, verify_rule_pack_canary,
    FileScanner,
};
use crate::yara::RuleSet;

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

/// Rule pack location: the latest release asset of `dxsl-org/tete-rules` (redirects to
/// GitHub's asset CDN over HTTPS, which WinHTTP follows).
const RULES_HOST: &str = "github.com";
const RULES_PATH: &str = "/dxsl-org/tete-rules/releases/latest/download/tete-rules.pack";
/// Local guard against hammering GitHub with repeated clicks.
pub const RULES_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// A download compiling to fewer rules is not a real pack (error page, truncated file).
const MIN_PACK_RULES: usize = 100;

static LAST_RULES_FETCH: Mutex<Option<Instant>> = Mutex::new(None);

/// Claim a fetch slot: `Err` with the remaining wait when the last fetch was too recent.
fn rate_limit(last: &Mutex<Option<Instant>>, interval: Duration, what: &str) -> Result<(), String> {
    let mut last = last.lock().map_err(|_| format!("{what} lock poisoned"))?;
    if let Some(at) = *last {
        let left = interval.saturating_sub(at.elapsed());
        if !left.is_zero() {
            return Err(format!(
                "{what} was fetched recently; try again in {} s",
                left.as_secs() + 1
            ));
        }
    }
    *last = Some(Instant::now());
    Ok(())
}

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

const DPAPI_ENTROPY_V2: &[u8] = b"Tete::MalwareBazaar::AuthKey::v2";

/// Zeroize a mutable byte slice using volatile writes so compiler dead-store elimination
/// cannot optimize away secret scrubbing.
fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl Drop for DpapiBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: the buffer was allocated by DPAPI with LocalAlloc and is freed once;
            // scrub plaintext bytes before returning memory to the heap.
            unsafe {
                if self.0.cbData > 0 {
                    let slice =
                        std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize);
                    zeroize_bytes(slice);
                }
                let _ = LocalFree(Some(HLOCAL(self.0.pbData.cast::<c_void>())));
            }
        }
    }
}

fn dpapi_with_entropy(
    data: &[u8],
    protect: bool,
    entropy: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| "key too large".to_string())?,
        pbData: data.as_ptr().cast_mut(),
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr().cast_mut(),
    });
    let mut out = DpapiBlob(CRYPT_INTEGER_BLOB::default());
    // Machine scope: the elevated service (LocalSystem) and the UI fallback (user) can both
    // read the key; app-specific entropy prevents trivial zero-arg decryption.
    let flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;
    let res = unsafe {
        if protect {
            CryptProtectData(
                &input,
                w!("Tete abuse.ch Auth-Key"),
                entropy_blob.as_ref().map(|b| b as *const _),
                None,
                None,
                flags,
                &mut out.0,
            )
        } else {
            CryptUnprotectData(
                &input,
                None,
                entropy_blob.as_ref().map(|b| b as *const _),
                None,
                None,
                flags,
                &mut out.0,
            )
        }
    };
    res.map_err(|e| format!("DPAPI failed: {e}"))?;
    Ok(out.bytes())
}

fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    if protect {
        dpapi_with_entropy(data, true, Some(DPAPI_ENTROPY_V2))
    } else {
        dpapi_with_entropy(data, false, Some(DPAPI_ENTROPY_V2))
            .or_else(|_| dpapi_with_entropy(data, false, None))
    }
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
    let key = match new_key {
        Some(k) => {
            if !is_valid_auth_key(k) {
                return Err(
                    "Invalid abuse.ch Auth-Key format (expected 16-128 letters/digits)".into(),
                );
            }
            k.to_string()
        }
        None => load_auth_key(data_dir).ok_or_else(|| {
            "No abuse.ch Auth-Key saved: get a free key at auth.abuse.ch and enter it first"
                .to_string()
        })?,
    };
    if !is_valid_auth_key(&key) {
        return Err("Invalid abuse.ch Auth-Key format (expected 16-128 letters/digits)".into());
    }

    rate_limit(&LAST_FETCH, MIN_FETCH_INTERVAL, "MalwareBazaar feed")?;

    let path = format!("{RECENT_PATH_PREFIX}{key}/{RECENT_FILE}");
    let (status, body) = https_get(HOST, &path)?;
    match status {
        200 => {}
        401 | 403 => {
            // Clear rate limit slot so the user can fix a typo immediately without waiting 5 min.
            if let Ok(mut guard) = LAST_FETCH.lock() {
                *guard = None;
            }
            return Err(format!("abuse.ch rejected the Auth-Key (HTTP {status})"));
        }
        other => return Err(format!("MalwareBazaar download failed (HTTP {other})")),
    }
    let items = parse_feed(&body)?;
    // Only persist `new_key` AFTER abuse.ch accepted it with HTTP 200 and a valid CSV feed!
    if let Some(k) = new_key {
        save_auth_key(data_dir, k)?;
    }
    let total_in_feed = items.len();

    let target = data_dir.join("threat_feeds").join("hashes").join(FEED_FILE);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create {parent:?}: {e}"))?;
    }
    let tmp = target.with_extension("csv.tmp");
    std::fs::write(&tmp, &body).map_err(|e| format!("Cannot write {tmp:?}: {e}"))?;
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Cannot replace {target:?}: {e}")
    })?;

    let added = scanner.add_hashes(items);
    Ok(format!(
        "Updated MalwareBazaar feed: {added} new malware hashes ({total_in_feed} in the last 48 h)"
    ))
}

/// Check that `masked` is a usable rule pack and passes clean-binary canary checks;
/// returns how many rules it compiles to.
///
/// Rules this engine version cannot compile are tolerated (a newer pack may use features an
/// older Tete lacks: those rules are simply skipped).
///
/// # Errors
/// Not a Tete rule pack, fewer than [`MIN_PACK_RULES`] usable rules, or fires on clean binaries.
pub fn validate_rule_pack(masked: &[u8]) -> Result<usize, String> {
    let sources = decode_rule_pack(masked);
    if sources.is_empty() {
        return Err("Downloaded file is not a Tete rule pack".into());
    }
    let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
    let (set, _skipped) = RuleSet::compile(&refs);
    let count = set.rule_count();
    if count < MIN_PACK_RULES {
        return Err(format!(
            "Downloaded rule pack only has {count} usable rules; keeping the current rules"
        ));
    }
    verify_rule_pack_canary(&set)?;
    Ok(count)
}

/// Download the latest YARA rule pack into `<data_dir>/threat_feeds/` and reload `scanner`.
///
/// The pack is validated before it replaces the current one, and written through a temporary
/// file, so a failed or bogus download never removes working rules. Blocking: run on a
/// worker thread.
///
/// # Errors
/// Rate-limit guard, network or HTTP failure, invalid pack, file-system failure.
pub fn update_rule_pack(scanner: &FileScanner, data_dir: &Path) -> Result<String, String> {
    rate_limit(&LAST_RULES_FETCH, RULES_MIN_INTERVAL, "YARA rule pack")?;
    let (status, body) = https_get(RULES_HOST, RULES_PATH)?;
    match status {
        200 => {}
        404 => return Err("No YARA rule pack is published yet (dxsl-org/tete-rules)".into()),
        other => return Err(format!("YARA rule pack download failed (HTTP {other})")),
    }
    let count = validate_rule_pack(&body)?;

    let target = downloaded_rule_pack_path(data_dir);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create {parent:?}: {e}"))?;
    }
    let tmp = target.with_extension("pack.tmp");
    std::fs::write(&tmp, &body).map_err(|e| format!("Cannot write {tmp:?}: {e}"))?;
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Cannot replace {target:?}: {e}")
    })?;

    let active = scanner.reload_rules();
    Ok(format!(
        "Updated YARA rule pack: {count} rules ({} KiB); {active} rules active",
        body.len() / 1024
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bogus_rule_packs_are_rejected() {
        use crate::filescan::{pack_cipher, RULE_PACK_SEP};
        assert!(validate_rule_pack(b"<html>Not Found</html>").is_err());
        // A real pack format, but far too few rules.
        let small = format!("{RULE_PACK_SEP}a.yar\nrule A {{ condition: true }}\n");
        let err = validate_rule_pack(&pack_cipher(small.as_bytes())).unwrap_err();
        assert!(err.contains("only has 1 usable rules"), "{err}");
        // Pack that fires on clean PEs must be rejected by the clean-PE canary check.
        let mut poisoned = String::new();
        for i in 0..MIN_PACK_RULES {
            poisoned.push_str(&format!(
                "{RULE_PACK_SEP}p{i}.yar\nrule P{i} {{ condition: filesize > {i} }}\n"
            ));
        }
        let canary_err = validate_rule_pack(&pack_cipher(poisoned.as_bytes())).unwrap_err();
        assert!(canary_err.contains("canary check"), "{canary_err}");

        // Enough clean rules (unsupported ones are skipped, not fatal).
        let mut many = String::new();
        for i in 0..MIN_PACK_RULES {
            many.push_str(&format!(
                "{RULE_PACK_SEP}r{i}.yar\nrule R{i} {{ strings: $m = \"tete_nonexistent_pack_marker_{i}\" condition: $m }}\n"
            ));
        }
        many.push_str(&format!(
            "{RULE_PACK_SEP}bad.yar\nrule Bad {{ strings: $a = /x+/ condition: $a }}\n"
        ));
        assert_eq!(
            validate_rule_pack(&pack_cipher(many.as_bytes())),
            Ok(MIN_PACK_RULES)
        );
    }

    /// Live download from GitHub: `cargo test -p firewall-service -- --ignored rule_pack_download`.
    #[test]
    #[ignore = "network"]
    fn rule_pack_download_live() {
        let dir = std::env::temp_dir().join(format!("tete-rulepack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let scanner = FileScanner::load(&dir);
        let msg = update_rule_pack(&scanner, &dir).expect("download");
        assert!(downloaded_rule_pack_path(&dir).is_file());
        assert!(scanner.indicator_count() > 1000, "{msg}");
        eprintln!("{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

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
