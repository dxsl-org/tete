use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};

const INVALID_TRACE_HANDLE: u64 = u64::MAX;

/// `Microsoft-Windows-Kernel-Network` ETW Provider GUID.
const KERNEL_NETWORK_PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

/// `Microsoft-Windows-DNS-Client` ETW Provider GUID for real-time per-PID DNS inspection.
const DNS_CLIENT_PROVIDER: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

/// `Microsoft-Windows-Kernel-Process` provider (ProcessStart = event 1).
const KERNEL_PROCESS_PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// `WINEVENT_KEYWORD_PROCESS`: process start/stop only (no thread / image-load noise).
const KERNEL_PROCESS_KEYWORD: u64 = 0x10;

/// `Microsoft-Windows-Kernel-File` provider (FileCreate/Open = event 12).
const KERNEL_FILE_PROVIDER: GUID = GUID::from_u128(0xedd08927_98cc_4e16_8d19_5e268a1e3e6f);
/// `KERNEL_FILE_KEYWORD_CREATE` (low-volume file create/open events for Vault Guard).
const KERNEL_FILE_KEYWORD_CREATE: u64 = 0x80;

/// Dedicated user-mode real-time ETW trace session name.
const SESSION_NAME: &str = "TeteNetTrace";

pub use tete_core::types::{
    DnsQueryEvent, PidByteCounters, SensitiveFileEvent, StartedProcessEvent,
};

#[derive(Default)]
struct SharedCounters {
    by_pid: Mutex<HashMap<u32, PidByteCounters>>,
    dns_events: Mutex<VecDeque<DnsQueryEvent>>,
    /// Processes started since the last drain (bounded).
    started_processes: Mutex<VecDeque<StartedProcessEvent>>,
    /// Sensitive credential/wallet/key file accesses since the last drain (bounded).
    sensitive_files: Mutex<VecDeque<SensitiveFileEvent>>,
}

static ACTIVE_COUNTERS: OnceLock<Arc<SharedCounters>> = OnceLock::new();

fn global_counters() -> &'static Arc<SharedCounters> {
    ACTIVE_COUNTERS.get_or_init(|| Arc::new(SharedCounters::default()))
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_properties(name_wide: &[u16]) -> Vec<u64> {
    let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(name_wide);
    let total_size = prop_size + name_bytes;
    let u64_len = total_size.div_ceil(8);
    let aligned_bytes = u64_len * 8;
    let mut buf = vec![0u64; u64_len];
    unsafe {
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = aligned_bytes as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC clock resolution
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = prop_size as u32;
        std::ptr::copy_nonoverlapping(
            name_wide.as_ptr() as *const u8,
            (buf.as_mut_ptr() as *mut u8).add(prop_size),
            name_bytes,
        );
    }
    buf
}

/// Classify a lowercase file path against high-value infostealer targets (browser vaults,
/// crypto wallets, SSH/cloud credentials). Returns `None` for all other files.
pub fn classify_sensitive_file_path(path_lower: &str) -> Option<&'static str> {
    let is_browser_dir = path_lower.contains(r"\google\chrome\user data\")
        || path_lower.contains(r"\microsoft\edge\user data\")
        || path_lower.contains(r"\bravesoftware\brave-browser\user data\")
        || path_lower.contains(r"\opera software\")
        || path_lower.contains(r"\vivaldi\user data\")
        || path_lower.contains(r"\mozilla\firefox\profiles\");
    if is_browser_dir
        && (path_lower.ends_with(r"\login data")
            || path_lower.ends_with(r"\cookies")
            || path_lower.ends_with(r"\local state")
            || path_lower.ends_with(r"\logins.json")
            || path_lower.ends_with(r"\key4.db")
            || path_lower.ends_with(r"\cookies.sqlite")
            || path_lower.ends_with(r"\web data"))
    {
        return Some("Browser Credentials/Cookies");
    }

    if path_lower.contains(r"\exodus\exodus.wallet\")
        || path_lower.contains(r"\electrum\wallets\")
        || path_lower.contains(r"\atomic\local storage\")
        || path_lower.contains(r"\ethereum\keystore\")
        || path_lower.contains(r"\metamask")
    {
        return Some("Crypto Wallet");
    }

    if path_lower.ends_with(r"\.ssh\id_rsa")
        || path_lower.ends_with(r"\.ssh\id_ed25519")
        || path_lower.ends_with(r"\.aws\credentials")
        || path_lower.ends_with(r"\.kube\config")
        || path_lower.ends_with(r"\.git-credentials")
        || path_lower.ends_with(r"\.npmrc")
        || path_lower.ends_with(r"\.pypirc")
        || path_lower.ends_with(r"\.azure\accesstokens.json")
        || path_lower.ends_with(r"\gcloud\credentials.db")
    {
        return Some("SSH/Cloud Credentials");
    }

    if path_lower.contains(r"\discord\local storage\leveldb\")
        || path_lower.contains(r"\discordcanary\local storage\leveldb\")
        || path_lower.contains(r"\discordptb\local storage\leveldb\")
        || path_lower.contains(r"\telegram desktop\tdata\")
    {
        return Some("Messaging Session/Tokens");
    }

    None
}

/// Extract a trailing null-terminated UTF-16 path (containing `\`) from an ETW payload.
fn extract_trailing_utf16_path(data: &[u8]) -> Option<String> {
    // Kernel-File Event 12 (Create) ends with OpenPath (UTF-16LE, NUL-terminated).
    let mut end = data.len();
    if end < 8 {
        return None;
    }
    if end % 2 == 1 {
        end -= 1;
    }
    // Strip trailing NUL code units.
    while end >= 2 && data[end - 2] == 0 && data[end - 1] == 0 {
        end -= 2;
    }
    if end < 8 {
        return None;
    }
    let mut start = end;
    let mut scanned = 0usize;
    while start >= 2 && scanned < 520 {
        let unit = u16::from_le_bytes([data[start - 2], data[start - 1]]);
        if unit == 0 {
            break;
        }
        start -= 2;
        scanned += 1;
    }
    if end - start < 10 {
        return None;
    }
    let units: Vec<u16> = data[start..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    (s.contains('\\') && s.len() >= 5).then_some(s)
}

fn translate_etw_nt_path(raw: String) -> String {
    if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case(r"\device\") {
        static NT_DRIVE_MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();
        let map = NT_DRIVE_MAP.get_or_init(crate::wfp::build_nt_drive_map);
        crate::wfp::nt_device_path_to_dos(&raw, map)
    } else {
        raw
    }
}

/// Best-effort extract image path from Kernel-Process Event 1 payload (UTF-16LE or ASCII),
/// translating `\Device\HarddiskVolumeX\...` NT kernel paths into DOS drive paths (`C:\...`).
fn extract_process_start_image(data: &[u8]) -> Option<String> {
    if data.len() <= 24 {
        return None;
    }
    if let Some(p) = extract_trailing_utf16_path(&data[24..]) {
        if p.to_lowercase().ends_with(".exe") {
            return Some(translate_etw_nt_path(p));
        }
    }
    let mut end = data.len();
    while end > 24 && data[end - 1] == 0 {
        end -= 1;
    }
    let mut start = end;
    while start > 24 && data[start - 1] != 0 && end - start < 520 {
        start -= 1;
    }
    if end > start {
        if let Ok(s) = std::str::from_utf8(&data[start..end]) {
            if s.to_lowercase().ends_with(".exe") && s.contains('\\') {
                return Some(translate_etw_nt_path(s.to_string()));
            }
        }
    }
    None
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if record.is_null() {
            return;
        }
        let rec = &*record;
        let provider = rec.EventHeader.ProviderId;
        let event_id = rec.EventHeader.EventDescriptor.Id;
        let user_len = rec.UserDataLength as usize;
        if rec.UserData.is_null() || user_len < 8 {
            return;
        }
        let data = std::slice::from_raw_parts(rec.UserData as *const u8, user_len);

        if provider == DNS_CLIENT_PROVIDER {
            // Only handle Event ID 3008 (Query completed in the querying client process).
            // Event 3020 is emitted by Dnscache (svchost.exe) rather than the client app,
            // and Event 3006 contains DNS Server List rather than resolved target IPs.
            if event_id == 3008 {
                if let Some((domain, query_type, resolved_ips)) = parse_dns_etw_payload(data) {
                    if let Ok(mut q) = global_counters().dns_events.lock() {
                        if q.len() >= 1024 {
                            q.pop_front();
                        }
                        q.push_back(DnsQueryEvent {
                            pid: rec.EventHeader.ProcessId,
                            domain,
                            query_type,
                            resolved_ips,
                        });
                    }
                }
            }
            return;
        }

        if provider == KERNEL_PROCESS_PROVIDER {
            // ProcessStart: PID is at offset 0; creator process ID is EventHeader.ProcessId;
            // best-effort capture ImageName so <250ms short-lived processes are never missed.
            if event_id == 1 {
                let pid = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                let parent_pid = rec.EventHeader.ProcessId;
                let image_path = extract_process_start_image(data);
                if let Ok(mut q) = global_counters().started_processes.lock() {
                    if q.len() >= 4096 {
                        q.pop_front();
                    }
                    q.push_back(StartedProcessEvent {
                        pid,
                        parent_pid,
                        image_path,
                    });
                }
            }
            return;
        }

        if provider == KERNEL_FILE_PROVIDER {
            // FileCreate/Open (Event ID 12): Credential Vault Guard.
            if event_id == 12 {
                if let Some(raw_path) = extract_trailing_utf16_path(data) {
                    let lower = raw_path.to_lowercase();
                    if let Some(category) = classify_sensitive_file_path(&lower) {
                        let accessor_pid = rec.EventHeader.ProcessId;
                        if let Ok(mut q) = global_counters().sensitive_files.lock() {
                            if q.len() >= 256 {
                                q.pop_front();
                            }
                            q.push_back(SensitiveFileEvent {
                                pid: accessor_pid,
                                file_path: raw_path,
                                category,
                            });
                        }
                    }
                }
            }
            return;
        }

        if provider != KERNEL_NETWORK_PROVIDER {
            return;
        }
        let pid = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
        let size = u32::from_ne_bytes([data[4], data[5], data[6], data[7]]) as u64;
        if size == 0 {
            return;
        }

        // Microsoft-Windows-Kernel-Network Event IDs:
        // Send: 10 (TCPv4), 26 (TCPv6), 42 (UDPv4), 58 (UDPv6)
        // Recv: 11 (TCPv4), 27 (TCPv6), 43 (UDPv4), 59 (UDPv6)
        let is_v4 = matches!(event_id, 10 | 11 | 42 | 43);
        let is_v6 = matches!(event_id, 26 | 27 | 58 | 59);
        let is_send = matches!(event_id, 10 | 26 | 42 | 58);
        let is_recv = matches!(event_id, 11 | 27 | 43 | 59);
        if !is_send && !is_recv {
            return;
        }

        // Exclude loopback traffic so localhost IPC doesn't inflate network bandwidth or exfil stats.
        if is_v4 && data.len() >= 16 {
            let daddr = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
            let saddr = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
            if daddr.is_loopback() || saddr.is_loopback() {
                return;
            }
        } else if is_v6 && data.len() >= 40 {
            let mut d = [0u8; 16];
            let mut s = [0u8; 16];
            d.copy_from_slice(&data[8..24]);
            s.copy_from_slice(&data[24..40]);
            let daddr = Ipv6Addr::from(d);
            let saddr = Ipv6Addr::from(s);
            let is_lo = |a: Ipv6Addr| {
                a.is_loopback() || a.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            };
            if is_lo(daddr) || is_lo(saddr) {
                return;
            }
        }

        if let Ok(mut map) = global_counters().by_pid.lock() {
            if !map.contains_key(&pid) && map.len() >= 8192 {
                return;
            }
            let entry = map.entry(pid).or_default();
            if is_send {
                entry.tx_bytes = entry.tx_bytes.saturating_add(size);
            } else {
                entry.rx_bytes = entry.rx_bytes.saturating_add(size);
            }
        }
    }));
}

fn parse_dns_etw_payload(data: &[u8]) -> Option<(String, u16, Vec<IpAddr>)> {
    let mut chars = Vec::with_capacity(64);
    let mut offset = 0usize;
    let mut saw_nul = false;
    while offset + 2 <= data.len() && chars.len() < 256 {
        let unit = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        if unit == 0 {
            saw_nul = true;
            break;
        }
        chars.push(unit);
    }
    if !saw_nul || chars.len() < 4 || chars.len() > 253 {
        return None;
    }
    let domain = String::from_utf16(&chars)
        .ok()?
        .trim_end_matches('.')
        .to_lowercase();
    if !domain.contains('.')
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let qtype = if offset + 2 <= data.len() {
        u16::from_le_bytes([data[offset], data[offset + 1]])
    } else {
        1
    };

    // Event 3008 layout after QueryName\0: QueryType (u32) + QueryOptions (u64) + QueryStatus (u32) = 16 bytes,
    // followed by null-terminated UTF-16 QueryResults.
    let mut resolved_ips = Vec::new();
    if offset + 16 <= data.len() {
        let status = u32::from_le_bytes([
            data[offset + 12],
            data[offset + 13],
            data[offset + 14],
            data[offset + 15],
        ]);
        if status == 0 {
            let mut scan = offset + 16;
            let mut res_chars = Vec::with_capacity(128);
            while scan + 2 <= data.len() && res_chars.len() < 1024 {
                let unit = u16::from_le_bytes([data[scan], data[scan + 1]]);
                scan += 2;
                if unit == 0 {
                    break;
                }
                res_chars.push(unit);
            }
            if let Ok(results_str) = String::from_utf16(&res_chars) {
                extract_ips_from_dns_results(&results_str, &mut resolved_ips);
            }
        }
    }

    Some((domain, qtype, resolved_ips))
}

fn extract_ips_from_dns_results(text: &str, out: &mut Vec<IpAddr>) {
    for tok in text.split([';', ' ', '\t', ',', '\r', '\n']) {
        if out.len() >= 16 {
            break;
        }
        let cleaned = tok.trim();
        if cleaned.len() < 7 || (!cleaned.contains('.') && !cleaned.contains(':')) {
            continue;
        }
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            if !ip.is_unspecified() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
}

/// Real-time User-Mode ETW consumer for `Microsoft-Windows-Kernel-Network`.
pub struct EtwNetworkCollector {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    running: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl EtwNetworkCollector {
    /// Start the real-time ETW session. Requires Administrator / LocalSystem privileges.
    /// Returns an `Err(String)` cleanly when running unprivileged so callers can fall back to IP Helper.
    pub fn start() -> Result<Self, String> {
        let name_wide = to_wide(SESSION_NAME);

        // Pre-stop any stale session from a previous run.
        let mut stop_buf = build_properties(&name_wide);
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(name_wide.as_ptr()),
                stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_STOP,
            );
        }

        let mut start_buf = build_properties(&name_wide);
        let mut session_handle = CONTROLTRACE_HANDLE::default();
        let rc = unsafe {
            StartTraceW(
                &mut session_handle,
                PCWSTR(name_wide.as_ptr()),
                start_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "StartTraceW failed with Win32 error {} (requires elevated privileges)",
                rc.0
            ));
        }

        // Enable Microsoft-Windows-Kernel-Network provider (Level 4 = Information).
        let rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                u64::MAX,
                0,
                0,
                None,
            )
        };
        if rc != ERROR_SUCCESS {
            let mut cleanup = build_properties(&name_wide);
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    PCWSTR(name_wide.as_ptr()),
                    cleanup.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(format!("EnableTraceEx2 failed with Win32 error {}", rc.0));
        }

        // Best-effort enable Microsoft-Windows-DNS-Client for real-time DGA & DNS Tunneling inspection.
        let dns_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &DNS_CLIENT_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                u64::MAX,
                0,
                0,
                None,
            )
        };
        if dns_rc != ERROR_SUCCESS {
            tracing::debug!(code = dns_rc.0, "DNS-Client ETW provider not enabled");
        }

        // Best-effort process-start events so new images are IOC-scanned at launch.
        let proc_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_PROCESS_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                KERNEL_PROCESS_KEYWORD,
                0,
                0,
                None,
            )
        };
        if proc_rc != ERROR_SUCCESS {
            tracing::debug!(code = proc_rc.0, "Kernel-Process ETW provider not enabled");
        }

        // Best-effort Credential Vault Guard (FileCreate/Open keyword only — low volume).
        let file_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_FILE_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                KERNEL_FILE_KEYWORD_CREATE,
                0,
                0,
                None,
            )
        };
        if file_rc != ERROR_SUCCESS {
            tracing::debug!(code = file_rc.0, "Kernel-File ETW provider not enabled");
        }

        let mut logger_name = to_wide(SESSION_NAME);
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_name.as_mut_ptr()),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(event_record_callback),
            },
            ..Default::default()
        };

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == INVALID_TRACE_HANDLE {
            let mut cleanup = build_properties(&name_wide);
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    PCWSTR(name_wide.as_ptr()),
                    cleanup.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err("OpenTraceW returned INVALID_PROCESSTRACE_HANDLE".to_string());
        }

        // Clear any leftover counters and queues.
        if let Ok(mut map) = global_counters().by_pid.lock() {
            map.clear();
        }
        if let Ok(mut q) = global_counters().dns_events.lock() {
            q.clear();
        }
        if let Ok(mut q) = global_counters().started_processes.lock() {
            q.clear();
        }
        if let Ok(mut q) = global_counters().sensitive_files.lock() {
            q.clear();
        }

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = Arc::clone(&running);
        let handle_val = trace_handle.Value;
        let worker = match std::thread::Builder::new()
            .name("tete-etw-consumer".into())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE { Value: handle_val }];
                let rc: WIN32_ERROR = unsafe { ProcessTrace(&handles, None, None) };
                running_clone.store(false, Ordering::SeqCst);
                if rc != ERROR_SUCCESS {
                    tracing::debug!(code = rc.0, "ETW ProcessTrace exited");
                }
            }) {
            Ok(w) => w,
            Err(e) => {
                let mut cleanup = build_properties(&name_wide);
                unsafe {
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR(name_wide.as_ptr()),
                        cleanup.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                    let _ = CloseTrace(trace_handle);
                }
                return Err(format!("Failed to spawn ETW thread: {e}"));
            }
        };

        Ok(Self {
            session_handle,
            trace_handle,
            running,
            worker: Some(worker),
        })
    }

    /// Best-effort stop of any orphaned `TeteNetTrace` kernel ETW session (for `--teardown` / uninstall).
    pub fn stop_orphaned_session() {
        let name_wide = to_wide(SESSION_NAME);
        let mut stop_buf = build_properties(&name_wide);
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(name_wide.as_ptr()),
                stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Drain accumulated per-PID RX/TX byte deltas since the last call.
    pub fn drain_deltas(&self) -> HashMap<u32, PidByteCounters> {
        if let Ok(mut map) = global_counters().by_pid.lock() {
            std::mem::take(&mut *map)
        } else {
            HashMap::new()
        }
    }

    /// Drain processes started since the last call (Kernel-Process ProcessStart).
    pub fn drain_started_processes(&self) -> Vec<StartedProcessEvent> {
        global_counters()
            .started_processes
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Drain sensitive credential/wallet/SSH-key file accesses since the last call.
    pub fn drain_sensitive_files(&self) -> Vec<SensitiveFileEvent> {
        global_counters()
            .sensitive_files
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Drain real-time `Microsoft-Windows-DNS-Client` query events since the last call.
    pub fn drain_dns_events(&self) -> Vec<DnsQueryEvent> {
        if let Ok(mut q) = global_counters().dns_events.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }
}

impl Drop for EtwNetworkCollector {
    fn drop(&mut self) {
        let name_wide = to_wide(SESSION_NAME);
        let mut stop_buf = build_properties(&name_wide);
        unsafe {
            let _ = ControlTraceW(
                self.session_handle,
                PCWSTR(name_wide.as_ptr()),
                stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_STOP,
            );
            let _ = CloseTrace(self.trace_handle);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_dns_etw_payload_with_resolved_ips() {
        let mut buf: Vec<u8> = Vec::new();
        for u in "api.github.com".encode_utf16().chain(std::iter::once(0)) {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        // QueryType (u32 = 1), QueryOptions (u64 = 0), QueryStatus (u32 = 0)
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for u in "type: 1 140.82.114.4;type: 28 2606:4700::6810:85e5;"
            .encode_utf16()
            .chain(std::iter::once(0))
        {
            buf.extend_from_slice(&u.to_le_bytes());
        }

        let (dom, qtype, ips) = parse_dns_etw_payload(&buf).expect("parse dns payload");
        assert_eq!(dom, "api.github.com");
        assert_eq!(qtype, 1);
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4))));
        assert!(ips.contains(&IpAddr::V6(
            "2606:4700::6810:85e5".parse::<Ipv6Addr>().unwrap()
        )));

        // Unterminated UTF-16 QueryName must be rejected.
        let mut bad = Vec::new();
        for u in "unterminated.example".encode_utf16() {
            bad.extend_from_slice(&u.to_le_bytes());
        }
        assert!(parse_dns_etw_payload(&bad).is_none());
    }

    #[test]
    fn classifies_infostealer_sensitive_paths() {
        assert_eq!(
            classify_sensitive_file_path(
                r"c:\users\alice\appdata\local\google\chrome\user data\default\login data"
            ),
            Some("Browser Credentials/Cookies")
        );
        assert_eq!(
            classify_sensitive_file_path(
                r"c:\users\alice\appdata\roaming\mozilla\firefox\profiles\abc.default\key4.db"
            ),
            Some("Browser Credentials/Cookies")
        );
        assert_eq!(
            classify_sensitive_file_path(
                r"c:\users\alice\appdata\roaming\exodus\exodus.wallet\seed.seco"
            ),
            Some("Crypto Wallet")
        );
        assert_eq!(
            classify_sensitive_file_path(r"c:\users\alice\.ssh\id_ed25519"),
            Some("SSH/Cloud Credentials")
        );
        assert_eq!(
            classify_sensitive_file_path(r"c:\users\alice\.git-credentials"),
            Some("SSH/Cloud Credentials")
        );
        assert_eq!(
            classify_sensitive_file_path(r"c:\users\alice\.npmrc"),
            Some("SSH/Cloud Credentials")
        );
        assert_eq!(
            classify_sensitive_file_path(
                r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\000005.ldb"
            ),
            Some("Messaging Session/Tokens")
        );
        assert_eq!(
            classify_sensitive_file_path(
                r"c:\users\alice\appdata\roaming\telegram desktop\tdata\d877f783d5d3ef8cs"
            ),
            Some("Messaging Session/Tokens")
        );
        assert_eq!(
            classify_sensitive_file_path(r"c:\projects\app\src\main.rs"),
            None
        );
    }
}
