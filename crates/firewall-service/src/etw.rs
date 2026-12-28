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

/// Dedicated user-mode real-time ETW trace session name.
const SESSION_NAME: &str = "TeteNetTrace";

#[derive(Debug, Default, Clone, Copy)]
pub struct PidByteCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct DnsQueryEvent {
    pub pid: u32,
    pub domain: String,
    pub query_type: u16,
    pub resolved_ips: Vec<IpAddr>,
}

#[derive(Default)]
struct SharedCounters {
    by_pid: Mutex<HashMap<u32, PidByteCounters>>,
    dns_events: Mutex<VecDeque<DnsQueryEvent>>,
    /// PIDs of processes started since the last drain (bounded).
    started_pids: Mutex<VecDeque<u32>>,
}

static ACTIVE_COUNTERS: OnceLock<Arc<SharedCounters>> = OnceLock::new();

fn global_counters() -> &'static Arc<SharedCounters> {
    ACTIVE_COUNTERS.get_or_init(|| Arc::new(SharedCounters::default()))
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_properties(name_wide: &[u16]) -> Vec<u8> {
    let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(name_wide);
    let total_size = prop_size + name_bytes;
    let mut buf = vec![0u8; total_size];
    unsafe {
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = total_size as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC clock resolution
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = prop_size as u32;
        std::ptr::copy_nonoverlapping(
            name_wide.as_ptr() as *const u8,
            buf.as_mut_ptr().add(prop_size),
            name_bytes,
        );
    }
    buf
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
            // ProcessStart: the new PID is the first payload field in every event version.
            if event_id == 1 {
                let pid = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                if let Ok(mut q) = global_counters().started_pids.lock() {
                    if q.len() >= 4096 {
                        q.pop_front();
                    }
                    q.push_back(pid);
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
        if let Ok(mut q) = global_counters().started_pids.lock() {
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

    /// Drain PIDs of processes started since the last call (Kernel-Process ProcessStart).
    pub fn drain_started_pids(&self) -> Vec<u32> {
        global_counters()
            .started_pids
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
}
