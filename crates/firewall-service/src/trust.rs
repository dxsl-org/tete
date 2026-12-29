use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::IpAddr;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use firewall_ipc::TrustLevel;
use sha2::{Digest, Sha256};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{
    CertGetNameStringW, CertVerifyCertificateChainPolicy, CERT_CHAIN_POLICY_MICROSOFT_ROOT,
    CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_NONE,
    WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};

/// `TRUST_E_NOSIGNATURE` (0x800B0100)
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
const CERT_E_REVOKED: i32 = 0x800B_010Cu32 as i32;
const CRYPT_E_REVOKED: i32 = 0x8009_2010u32 as i32;
const CRYPT_E_NO_REVOCATION_CHECK: i32 = 0x8009_2012u32 as i32;
const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x8009_2013u32 as i32;
const CERT_E_REVOCATION_FAILURE: i32 = 0x800B_010Eu32 as i32;

fn is_revoked_status(status: i32) -> bool {
    status == CERT_E_REVOKED || status == CRYPT_E_REVOKED
}

fn is_revocation_cache_miss(status: i32) -> bool {
    matches!(
        status,
        CRYPT_E_NO_REVOCATION_CHECK | CRYPT_E_REVOCATION_OFFLINE | CERT_E_REVOCATION_FAILURE
    )
}

/// Core Windows binaries whose names malware most often imitates.
pub const SYSTEM_PROCESS_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "smss.exe",
    "spoolsv.exe",
    "dwm.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "explorer.exe",
];

const LOLBIN_NAMES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "certutil.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "wscript.exe",
    "cscript.exe",
    "bitsadmin.exe",
];

const HIGH_RISK_PORTS: &[u16] = &[4444, 1337, 3333, 5555, 6666, 6667, 14444, 45700];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    Pending,
    Signed {
        publisher: String,
        is_microsoft: bool,
        thumbprint: Option<String>,
    },
    Unsigned,
    Invalid {
        code: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessment {
    pub trust_level: TrustLevel,
    pub publisher: Option<String>,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 100% offline Authenticode + Windows System Catalog signature verification.
/// Uses `WTD_CACHE_ONLY_URL_RETRIEVAL` and `WTD_REVOKE_NONE` so zero network
/// OCSP/CRL requests are ever emitted.
pub fn verify_file_signature(path: &Path) -> SignatureStatus {
    let path_str = path.to_string_lossy();
    let lower = path_str.to_lowercase();
    if lower == "system" || lower == "system idle process" {
        return SignatureStatus::Signed {
            publisher: "Microsoft Windows Kernel".into(),
            is_microsoft: true,
            thumbprint: Some("microsoft-windows-kernel".into()),
        };
    }
    if !path.exists() {
        return SignatureStatus::Unsigned;
    }

    let wide_path = to_wide(&path_str);
    let embedded = verify_embedded_authenticode(path, &wide_path);
    match embedded {
        SignatureStatus::Unsigned => verify_catalog_signature(path, &wide_path),
        other => other,
    }
}

fn verify_embedded_authenticode(path: &Path, wide_path: &[u16]) -> SignatureStatus {
    // Open with full share mode (READ | WRITE | DELETE) so WinVerifyTrust never locks
    // binaries with ERROR_SHARING_VIOLATION while legitimate auto-updaters or uninstallers run.
    let share_all = (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(share_all)
        .open(path)
        .ok();
    let h_file = opened
        .as_ref()
        .map(|f| HANDLE(f.as_raw_handle()))
        .unwrap_or_default();

    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide_path.as_ptr()),
            hFile: h_file,
            pgKnownSubject: std::ptr::null_mut(),
        };

        // First pass: check local cached CRL / Disallowed CTL store (still 100% offline!).
        // Fall back to `WTD_REVOKE_NONE` only on revocation cache misses so uncached valid certs pass.
        for (revoke_mode, prov_flags) in [
            (
                WTD_REVOKE_WHOLECHAIN,
                WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            ),
            (WTD_REVOKE_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL),
        ] {
            let mut wvt_data = WINTRUST_DATA {
                cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: revoke_mode,
                dwUnionChoice: WTD_CHOICE_FILE,
                Anonymous: WINTRUST_DATA_0 {
                    pFile: &mut file_info,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: prov_flags,
                ..Default::default()
            };

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let hwnd = HWND((-1isize) as *mut c_void);
            let status = WinVerifyTrust(hwnd, &mut action, &mut wvt_data as *mut _ as *mut c_void);

            let maybe_result = if status == 0 {
                let (publisher, is_microsoft, thumbprint) =
                    extract_signer_info_from_state(wvt_data.hWVTStateData)
                        .unwrap_or_else(|| ("Verified Publisher".into(), false, None));
                Some(SignatureStatus::Signed {
                    publisher,
                    is_microsoft,
                    thumbprint,
                })
            } else if status == TRUST_E_NOSIGNATURE {
                Some(SignatureStatus::Unsigned)
            } else if is_revoked_status(status) {
                Some(SignatureStatus::Invalid {
                    code: status as u32,
                })
            } else if revoke_mode == WTD_REVOKE_WHOLECHAIN && is_revocation_cache_miss(status) {
                None
            } else {
                Some(SignatureStatus::Invalid {
                    code: status as u32,
                })
            };

            // Always close WinTrust state to avoid native memory leaks (while `opened` is still alive).
            wvt_data.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(hwnd, &mut action, &mut wvt_data as *mut _ as *mut c_void);

            if let Some(res) = maybe_result {
                drop(opened);
                return res;
            }
        }
        drop(opened);
        SignatureStatus::Unsigned
    }
}

fn verify_catalog_signature(path: &Path, wide_path: &[u16]) -> SignatureStatus {
    let share_all = (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(share_all)
        .open(path)
    else {
        return SignatureStatus::Unsigned;
    };
    let file_handle = HANDLE(file.as_raw_handle());

    unsafe {
        let mut cat_admin: isize = 0;
        if CryptCATAdminAcquireContext2(&mut cat_admin, None, PCWSTR::null(), None, None).is_err() {
            return SignatureStatus::Unsigned;
        }

        let outcome = (|| -> SignatureStatus {
            let mut hash_len: u32 = 0;
            let _ = CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                file_handle,
                &mut hash_len,
                None,
                None,
            );
            if hash_len == 0 || hash_len > 128 {
                return SignatureStatus::Unsigned;
            }
            let mut hash_buf = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                file_handle,
                &mut hash_len,
                Some(hash_buf.as_mut_ptr()),
                None,
            )
            .is_err()
            {
                return SignatureStatus::Unsigned;
            }

            let tag_str: String = hash_buf[..hash_len as usize]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            let wide_tag = to_wide(&tag_str);

            // Iterate all matching catalogs until one verifies cleanly (prevents an older/expired
            // catalog from shadowing a newer valid Windows cumulative update catalog).
            let mut prev_ctx: Option<isize> = None;
            let mut last_invalid: Option<u32> = None;
            for _ in 0..32 {
                let cat_ctx = CryptCATAdminEnumCatalogFromHash(
                    cat_admin,
                    &hash_buf[..hash_len as usize],
                    None,
                    prev_ctx.as_mut().map(|p| p as *mut isize),
                );
                if cat_ctx == 0 {
                    break;
                }
                // `CryptCATAdminEnumCatalogFromHash` releases the previous context when passing it back.
                prev_ctx = Some(cat_ctx);

                let mut cat_info = CATALOG_INFO {
                    cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                if CryptCATCatalogInfoFromContext(cat_ctx, &mut cat_info, 0).is_err() {
                    continue;
                }

                let mut wvt_cat = WINTRUST_CATALOG_INFO {
                    cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
                    pcwszMemberTag: PCWSTR(wide_tag.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(wide_path.as_ptr()),
                    hMemberFile: file_handle,
                    pbCalculatedFileHash: hash_buf.as_mut_ptr(),
                    cbCalculatedFileHash: hash_len,
                    pcCatalogContext: std::ptr::null_mut(),
                    hCatAdmin: cat_admin,
                };

                let mut verified: Option<SignatureStatus> = None;
                for (revoke_mode, prov_flags) in [
                    (
                        WTD_REVOKE_WHOLECHAIN,
                        WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                    ),
                    (WTD_REVOKE_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL),
                ] {
                    let mut wvt_data = WINTRUST_DATA {
                        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                        dwUIChoice: WTD_UI_NONE,
                        fdwRevocationChecks: revoke_mode,
                        dwUnionChoice: WTD_CHOICE_CATALOG,
                        Anonymous: WINTRUST_DATA_0 {
                            pCatalog: &mut wvt_cat,
                        },
                        dwStateAction: WTD_STATEACTION_VERIFY,
                        dwProvFlags: prov_flags,
                        ..Default::default()
                    };

                    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                    let hwnd = HWND((-1isize) as *mut c_void);
                    let status =
                        WinVerifyTrust(hwnd, &mut action, &mut wvt_data as *mut _ as *mut c_void);

                    let done = if status == 0 {
                        let (publisher, is_microsoft, thumbprint) = extract_signer_info_from_state(
                            wvt_data.hWVTStateData,
                        )
                        .unwrap_or_else(|| ("Catalog Verified Publisher".into(), false, None));
                        verified = Some(SignatureStatus::Signed {
                            publisher,
                            is_microsoft,
                            thumbprint,
                        });
                        true
                    } else if is_revoked_status(status) {
                        last_invalid = Some(status as u32);
                        true
                    } else if revoke_mode == WTD_REVOKE_WHOLECHAIN
                        && is_revocation_cache_miss(status)
                    {
                        false
                    } else {
                        if status != TRUST_E_NOSIGNATURE {
                            last_invalid = Some(status as u32);
                        }
                        true
                    };

                    wvt_data.dwStateAction = WTD_STATEACTION_CLOSE;
                    let _ =
                        WinVerifyTrust(hwnd, &mut action, &mut wvt_data as *mut _ as *mut c_void);
                    if done {
                        break;
                    }
                }

                if let Some(sig) = verified {
                    let _ = CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
                    return sig;
                }
            }
            if let Some(ctx) = prev_ctx {
                let _ = CryptCATAdminReleaseCatalogContext(cat_admin, ctx, 0);
            }
            match last_invalid {
                Some(code) => SignatureStatus::Invalid { code },
                None => SignatureStatus::Unsigned,
            }
        })();

        let _ = CryptCATAdminReleaseContext(cat_admin, 0);
        outcome
    }
}

/// Extract `(publisher_name, is_genuine_microsoft_root, composite_thumbprint)` from WinTrust state.
///
/// `is_genuine_microsoft_root` is determined cryptographically via
/// `CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT)` rather than naive string
/// matching, preventing third-party certificates with `"Microsoft"` in their CN from bypassing
/// FileScanner/YARA.
///
/// The returned `thumbprint` encodes `"<leaf_sha256>|root:<root_sha256>"` when a chain root is
/// available so `check_binary_mutation` recognizes legitimate vendor leaf-certificate renewals
/// chaining to the same Root CA and Publisher.
unsafe fn extract_signer_info_from_state(
    state_data: HANDLE,
) -> Option<(String, bool, Option<String>)> {
    if state_data.is_invalid() {
        return None;
    }
    let prov_data = WTHelperProvDataFromStateData(state_data);
    if prov_data.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(prov_data, 0, false, 0);
    if signer.is_null() {
        return None;
    }
    let cert = WTHelperGetProvCertFromChain(signer, 0);
    if cert.is_null() || (*cert).pCert.is_null() {
        return None;
    }

    let hash_cert =
        |pcert_ctx: *const windows::Win32::Security::Cryptography::CERT_CONTEXT| -> Option<String> {
            if pcert_ctx.is_null() {
                return None;
            }
            let pcert = &*pcert_ctx;
            if pcert.pbCertEncoded.is_null() || pcert.cbCertEncoded == 0 {
                return None;
            }
            let encoded =
                std::slice::from_raw_parts(pcert.pbCertEncoded, pcert.cbCertEncoded as usize);
            let digest = Sha256::digest(encoded);
            Some(digest.iter().map(|b| format!("{b:02x}")).collect())
        };

    let leaf_tp = hash_cert((*cert).pCert);
    let root_tp = if (*signer).csCertChain > 1 {
        let root_cert = WTHelperGetProvCertFromChain(signer, (*signer).csCertChain - 1);
        if !root_cert.is_null() {
            hash_cert((*root_cert).pCert)
        } else {
            None
        }
    } else {
        None
    };

    let mut is_microsoft = false;
    if !(*signer).pChainContext.is_null() {
        let policy_para = CERT_CHAIN_POLICY_PARA {
            cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            ..Default::default()
        };
        let mut policy_status = CERT_CHAIN_POLICY_STATUS {
            cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            ..Default::default()
        };
        if CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_MICROSOFT_ROOT,
            (*signer).pChainContext,
            &policy_para,
            &mut policy_status,
        )
        .as_bool()
            && policy_status.dwError == 0
        {
            is_microsoft = true;
        }
    }

    let mut name_buf = [0u16; 256];
    let len = CertGetNameStringW(
        (*cert).pCert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        None,
        Some(&mut name_buf),
    );
    let name = if len > 1 {
        String::from_utf16_lossy(&name_buf[..(len as usize - 1)])
            .trim()
            .to_string()
    } else {
        String::new()
    };
    let publisher = if name.is_empty() {
        "Verified Publisher".to_string()
    } else {
        name
    };
    let pub_norm = publisher.trim().to_lowercase();
    let thumbprint = match (leaf_tp, root_tp) {
        (Some(leaf), Some(root)) => Some(format!("{leaf}|pub:{pub_norm}|root:{root}")),
        (Some(leaf), None) => Some(format!("{leaf}|pub:{pub_norm}")),
        _ => None,
    };
    Some((publisher, is_microsoft, thumbprint))
}

/// Read `(file_size, modified_ns)` stamp for invalidating cached signatures/hashes on disk mutation.
pub fn file_stamp(path: &Path) -> Option<(u64, u64)> {
    let md = std::fs::metadata(path).ok()?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    Some((md.len(), mtime))
}

#[derive(Clone)]
struct CachedTrustEntry {
    stamp: Option<(u64, u64)>,
    checked_at: Instant,
    status: SignatureStatus,
}

/// Non-blocking cache that runs `WinVerifyTrust` on a background OS thread so
/// 250ms network monitoring ticks never block on disk hashing, while re-validating
/// `(size, mtime)` periodically so in-place binary replacement cannot reuse stale verdicts.
pub struct AppTrustCache {
    cache: Arc<Mutex<HashMap<String, CachedTrustEntry>>>,
    inflight: Arc<Mutex<HashSet<String>>>,
    tx: std::sync::mpsc::SyncSender<String>,
}

impl AppTrustCache {
    pub fn new() -> Self {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let inflight = Arc::new(Mutex::new(HashSet::new()));
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(256);

        let cache_bg = Arc::clone(&cache);
        let inflight_bg = Arc::clone(&inflight);
        let _ = std::thread::Builder::new()
            .name("tete-wintrust-worker".into())
            .spawn(move || {
                while let Ok(path_str) = rx.recv() {
                    let key = path_str.to_lowercase();
                    let p = Path::new(&path_str);
                    let stamp = file_stamp(p);
                    let status = verify_file_signature(p);
                    if let Ok(mut c) = cache_bg.lock() {
                        if c.len() > 2048 {
                            c.clear();
                        }
                        c.insert(
                            key.clone(),
                            CachedTrustEntry {
                                stamp,
                                checked_at: Instant::now(),
                                status,
                            },
                        );
                    }
                    if let Ok(mut inf) = inflight_bg.lock() {
                        inf.remove(&key);
                    }
                }
            });

        Self {
            cache,
            inflight,
            tx,
        }
    }

    pub fn lookup(&self, app_path: &str) -> SignatureStatus {
        let key = app_path.to_lowercase();
        if key == "system" || key == "system idle process" {
            return SignatureStatus::Signed {
                publisher: "Microsoft Windows Kernel".into(),
                is_microsoft: true,
                thumbprint: Some("microsoft-windows-kernel".into()),
            };
        }
        if key.starts_with("pid:") {
            return SignatureStatus::Unsigned;
        }
        let mut needs_refresh = false;
        let cached_status = if let Ok(mut c) = self.cache.lock() {
            if let Some(entry) = c.get_mut(&key) {
                if entry.checked_at.elapsed() >= Duration::from_secs(30) {
                    let cur_stamp = file_stamp(Path::new(app_path));
                    if cur_stamp != entry.stamp {
                        needs_refresh = true;
                    } else {
                        entry.checked_at = Instant::now();
                    }
                }
                Some(entry.status.clone())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(status) = cached_status {
            if !needs_refresh {
                return status;
            }
        }
        if let Ok(mut inf) = self.inflight.lock() {
            if inf.insert(key.clone()) && self.tx.try_send(app_path.to_string()).is_err() {
                inf.remove(&key);
            }
        }
        SignatureStatus::Pending
    }
}

impl Default for AppTrustCache {
    fn default() -> Self {
        Self::new()
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Map a 0..=100 risk score plus signature verdict to a trust level
/// (`>= 65` High Risk, `>= 35` Suspicious, otherwise by signer).
pub fn trust_level_from_score(risk_score: u8, sig: &SignatureStatus) -> TrustLevel {
    if risk_score >= 65 {
        TrustLevel::HighRisk
    } else if risk_score >= 35 {
        TrustLevel::Suspicious
    } else {
        match sig {
            SignatureStatus::Signed {
                is_microsoft: true, ..
            } => TrustLevel::SystemTrusted,
            SignatureStatus::Signed { .. } => TrustLevel::VerifiedPublisher,
            SignatureStatus::Pending | SignatureStatus::Unsigned => TrustLevel::Unsigned,
            SignatureStatus::Invalid { .. } => TrustLevel::HighRisk,
        }
    }
}

/// Evaluate overall trust level, risk score (0..=100), and human-readable reasons
/// combining offline digital signature status, executable path heuristics, and live endpoints.
pub fn evaluate_app_risk(
    app_path: &str,
    app_name: &str,
    sig: &SignatureStatus,
    remote_endpoints: &[(IpAddr, u16)],
) -> RiskAssessment {
    let path_lower = app_path.to_lowercase();
    let name_lower = app_name.to_lowercase();

    if path_lower == "system" || path_lower == "system idle process" {
        return RiskAssessment {
            trust_level: TrustLevel::SystemTrusted,
            publisher: Some("Microsoft Windows Kernel".into()),
            risk_score: 0,
            risk_reasons: Vec::new(),
        };
    }

    let mut score: u32 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let mut publisher: Option<String> = None;

    match sig {
        SignatureStatus::Signed {
            publisher: pub_name,
            ..
        } => {
            publisher = Some(pub_name.clone());
        }
        SignatureStatus::Unsigned => {
            score += 30;
            reasons.push("Unsigned executable (no Authenticode/Catalog signature)".into());
        }
        SignatureStatus::Invalid { code } => {
            score += 85;
            reasons.push(format!(
                "Invalid or tampered digital signature (0x{code:08X})"
            ));
        }
        SignatureStatus::Pending => {}
    }

    // 1. System binary masquerading check (exclude user-writable C:\Windows subdirs like \Temp\, \Tasks\)
    let is_sys_name = SYSTEM_PROCESS_NAMES.iter().any(|&n| n == name_lower);
    if is_sys_name {
        let in_writable_win_subdir = path_lower.contains(r"\windows\temp\")
            || path_lower.contains(r"\windows\tasks\")
            || path_lower.contains(r"\windows\tracing\")
            || path_lower.contains(r"\windows\registration\crmlog\")
            || path_lower.contains(r"\spool\drivers\color\")
            || path_lower.contains(r"\syswow64\tasks\");
        let in_windows_dir = path_lower.starts_with(r"c:\windows\") && !in_writable_win_subdir;
        let bad_sig = matches!(
            sig,
            SignatureStatus::Unsigned | SignatureStatus::Invalid { .. }
        ) || matches!(
            sig,
            SignatureStatus::Signed {
                is_microsoft: false,
                ..
            }
        );

        if !in_windows_dir || bad_sig {
            score += 90;
            reasons.push(
                "System process name masquerading outside C:\\Windows or missing Microsoft signature"
                    .into(),
            );
        }
    }

    // 2. Dropper / temporary folder check
    let in_risky_dir = path_lower.contains(r"\appdata\local\temp\")
        || path_lower.contains(r"\windows\temp\")
        || path_lower.contains(r"\downloads\")
        || path_lower.contains(r"\users\public\")
        || path_lower.contains(r"\$recycle.bin\");
    if in_risky_dir {
        if matches!(
            sig,
            SignatureStatus::Unsigned | SignatureStatus::Invalid { .. } | SignatureStatus::Pending
        ) {
            score += 55;
            reasons.push("Unsigned executable running from Temp/Downloads/Public folder".into());
        } else if matches!(
            sig,
            SignatureStatus::Signed {
                is_microsoft: false,
                ..
            }
        ) {
            score += 40;
            reasons.push(
                "Signed executable running from Temp/Downloads/Public folder (possible side-loading or abused certificate)"
                    .into(),
            );
        } else {
            score += 35;
            reasons.push("Executable running from Temp/Downloads/Public folder".into());
        }
    }

    // 3. LOLBin making external network connections
    let has_external_remote = remote_endpoints
        .iter()
        .any(|(ip, _)| !ip.is_unspecified() && !ip.is_loopback());
    if has_external_remote && LOLBIN_NAMES.iter().any(|&n| n == name_lower) {
        score += 45;
        reasons
            .push("System script/command tool (LOLBin) making external network connection".into());
    }

    // 4. High-risk C2 / RAT / miner / WAN-SMB ports
    let mut flagged_ports = HashSet::new();
    for &(ip, port) in remote_endpoints {
        if ip.is_unspecified() || ip.is_loopback() || port == 0 {
            continue;
        }
        let is_high_risk_port =
            HIGH_RISK_PORTS.contains(&port) || ((port == 445 || port == 23) && !is_private_ip(ip));
        if is_high_risk_port && flagged_ports.insert(port) {
            score += 65;
            reasons.push(format!("Connection to high-risk port {port}"));
        }
    }

    let risk_score = score.min(100) as u8;
    RiskAssessment {
        trust_level: trust_level_from_score(risk_score, sig),
        publisher,
        risk_score,
        risk_reasons: reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn verifies_real_windows_system_binary_offline() {
        let sys_bin = Path::new(r"C:\Windows\System32\svchost.exe");
        assert!(sys_bin.exists());
        let sig = verify_file_signature(sys_bin);
        match &sig {
            SignatureStatus::Signed {
                publisher,
                is_microsoft,
                thumbprint,
            } => {
                assert!(
                    *is_microsoft,
                    "Expected Microsoft signer for svchost.exe, got {publisher}"
                );
                assert!(thumbprint.is_some());
            }
            other => panic!("Expected Signed for svchost.exe, got {other:?}"),
        }
        let risk = evaluate_app_risk(r"C:\Windows\System32\svchost.exe", "svchost.exe", &sig, &[]);
        assert_eq!(risk.trust_level, TrustLevel::SystemTrusted);
        assert_eq!(risk.risk_score, 0);
    }

    #[test]
    fn flags_unsigned_test_binary() {
        let exe = std::env::current_exe().expect("current_exe");
        let sig = verify_file_signature(&exe);
        assert_eq!(sig, SignatureStatus::Unsigned);
        let risk = evaluate_app_risk(
            r"D:\firewall\target\debug\demo_app.exe",
            "demo_app.exe",
            &sig,
            &[],
        );
        assert_eq!(risk.trust_level, TrustLevel::Unsigned);
        assert!(risk.risk_score >= 30);
    }

    #[test]
    fn detects_masquerading_temp_dropper_lolbin_and_c2_ports() {
        // 1. Masquerading svchost.exe in Temp
        let masq = evaluate_app_risk(
            r"C:\Users\Admin\AppData\Local\Temp\svchost.exe",
            "svchost.exe",
            &SignatureStatus::Unsigned,
            &[],
        );
        assert_eq!(masq.trust_level, TrustLevel::HighRisk);
        assert!(masq.risk_score >= 90);

        // 2. Unsigned dropper in Downloads
        let dropper = evaluate_app_risk(
            r"C:\Users\Admin\Downloads\keygen.exe",
            "keygen.exe",
            &SignatureStatus::Unsigned,
            &[],
        );
        assert_eq!(dropper.trust_level, TrustLevel::HighRisk);
        assert!(dropper.risk_score >= 85);

        // 3. LOLBin (powershell.exe) connecting externally
        let lolbin = evaluate_app_risk(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe",
            &SignatureStatus::Signed {
                publisher: "Microsoft Windows".into(),
                is_microsoft: true,
                thumbprint: None,
            },
            &[(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)],
        );
        assert_eq!(lolbin.trust_level, TrustLevel::Suspicious);

        // 4. High-risk C2 port (4444)
        let c2 = evaluate_app_risk(
            r"C:\Program Files\Tool\tool.exe",
            "tool.exe",
            &SignatureStatus::Signed {
                publisher: "Some Corp".into(),
                is_microsoft: false,
                thumbprint: None,
            },
            &[(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 4444)],
        );
        assert_eq!(c2.trust_level, TrustLevel::HighRisk);
    }
}
