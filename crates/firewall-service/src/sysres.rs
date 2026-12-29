//! Whole-machine resource monitor and running-process risk inventory.
//!
//! Every sample enumerates all processes (`CreateToolhelp32Snapshot`) and reads per-process
//! CPU time, private/working-set memory, I/O transfer counters and handle counts with only
//! `PROCESS_QUERY_LIMITED_INFORMATION`. On top of the raw counters it runs:
//! - a resource-hog analyzer (sustained CPU / RAM / disk I/O, floor-based memory & handle
//!   leak detection that ignores short spikes), and
//! - an offline process risk model (signature, masquerading / look-alike names, parent
//!   mismatches for core Windows processes, deleted images, double extensions,
//!   malicious command lines, Office -> shell lineage, unsigned CPU burners).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use firewall_ipc::{ProcessRow, ResourceHogKind, SecurityFindingKind, SystemResources, TrustLevel};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    K32GetPerformanceInfo, K32GetProcessMemoryInfo, PERFORMANCE_INFORMATION,
    PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{
    GetActiveProcessorCount, GetProcessHandleCount, GetProcessIoCounters, GetProcessTimes,
    GetSystemTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    ALL_PROCESSOR_GROUPS, IO_COUNTERS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};

use crate::filescan::{FileScanner, FileVerdict};
use crate::forensics::{
    analyze_command_line, detect_suspicious_lineage, query_process_command_line,
};
use crate::intrusion::damerau_levenshtein;
use crate::managed::is_protected_critical_binary;
use crate::trust::{
    evaluate_app_risk, trust_level_from_score, AppTrustCache, RiskAssessment, SignatureStatus,
    SYSTEM_PROCESS_NAMES,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Kernel pseudo-processes that have no Win32 image and must never be scored or hog-flagged.
const KERNEL_PSEUDO_PROCESSES: &[&str] = &[
    "system idle process",
    "[system process]",
    "system",
    "registry",
    "memory compression",
    "secure system",
    "vmmem",
    "vmmemws",
];

/// Core Windows processes that must never be terminated from Tete.
const NEVER_TERMINATE: &[&str] = &[
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "fontdrvhost.exe",
    "dwm.exe",
];

/// Expected parents of core Windows processes (checked only while the parent is still alive
/// and provably older than the child, so PID reuse never produces a false mismatch).
const EXPECTED_PARENTS: &[(&str, &[&str])] = &[
    ("svchost.exe", &["services.exe"]),
    ("lsass.exe", &["wininit.exe"]),
    ("lsaiso.exe", &["wininit.exe"]),
    ("services.exe", &["wininit.exe"]),
    ("wininit.exe", &["smss.exe"]),
    ("csrss.exe", &["smss.exe"]),
    ("winlogon.exe", &["smss.exe"]),
    ("smss.exe", &["system", "smss.exe"]),
    ("taskhostw.exe", &["svchost.exe"]),
    ("runtimebroker.exe", &["svchost.exe"]),
];

const DECOY_DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
    "mp3", "mp4", "avi", "zip", "rar", "7z",
];
const EXEC_EXTS: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd"];

// ---------------------------------------------------------------------------------------
// Resource-hog analyzer
// ---------------------------------------------------------------------------------------

/// Minimum seconds between two leak-series samples (bounded memory, smooths spikes).
const SERIES_RECORD_SECS: u64 = 30;
/// Leak series retention.
const SERIES_RETAIN_SECS: u64 = 3600;
/// A leak needs evidence spanning at least this long.
const SERIES_MIN_SPAN_SECS: u64 = 600;
/// CPU must stay high this long before a process is called a CPU hog.
const CPU_SUSTAIN_SECS: u64 = 60;
/// Disk I/O must stay high this long before a process is called an I/O hog.
const IO_SUSTAIN_SECS: u64 = 120;
const IO_HIGH_BPS: u64 = 64 * MIB;
const IO_LOW_BPS: u64 = 16 * MIB;
const HANDLE_FLOOR_MIN: u64 = 1_000;
const HANDLE_EXTREME: u64 = 100_000;

/// Time series that keeps one sample per [`SERIES_RECORD_SECS`] and detects steady growth of
/// the *floor* (per-segment minimum), so garbage-collection sawtooth or a single burst does not
/// count as a leak.
#[derive(Debug, Default, Clone)]
struct FloorSeries {
    samples: Vec<(u64, u64)>,
}

impl FloorSeries {
    fn record(&mut self, now: u64, value: u64) {
        if self
            .samples
            .last()
            .is_some_and(|&(t, _)| now.saturating_sub(t) < SERIES_RECORD_SECS)
        {
            return;
        }
        self.samples.push((now, value));
        let cutoff = now.saturating_sub(SERIES_RETAIN_SECS);
        self.samples.retain(|&(t, _)| t >= cutoff);
    }

    /// Returns `(first_floor, last_floor, span_secs)` when the floor rose monotonically across
    /// three equal segments by at least `min_rise(first_floor)`.
    fn growing(&self, min_rise: impl Fn(u64) -> u64) -> Option<(u64, u64, u64)> {
        if self.samples.len() < 12 {
            return None;
        }
        let span = self
            .samples
            .last()?
            .0
            .saturating_sub(self.samples.first()?.0);
        if span < SERIES_MIN_SPAN_SECS {
            return None;
        }
        let third = self.samples.len() / 3;
        let floor = |s: &[(u64, u64)]| s.iter().map(|&(_, v)| v).min().unwrap_or(0);
        let first = floor(&self.samples[..third]);
        let mid = floor(&self.samples[third..2 * third]);
        let last = floor(&self.samples[2 * third..]);
        if mid >= first && last >= mid && last.saturating_sub(first) >= min_rise(first) {
            Some((first, last, span))
        } else {
            None
        }
    }
}

/// Per-process input for [`ResourceHogAnalyzer::observe`].
#[derive(Debug, Clone, Copy)]
pub struct HogInput {
    pub pid: u32,
    pub create_time: u64,
    /// Share of whole-machine CPU (`0..=100`).
    pub cpu_share: f32,
    /// Busy logical processors (`1.0` = one saturated core).
    pub cpu_cores: f32,
    pub private_bytes: u64,
    pub handle_count: u64,
    pub io_bps: u64,
}

#[derive(Debug, Default, Clone)]
struct HogState {
    cpu_high_since: Option<u64>,
    io_high_since: Option<u64>,
    mem: FloorSeries,
    handles: FloorSeries,
}

/// Detects processes that waste CPU, RAM, handles or disk bandwidth.
#[derive(Debug, Default)]
pub struct ResourceHogAnalyzer {
    states: HashMap<(u32, u64), HogState>,
}

impl ResourceHogAnalyzer {
    /// Feed one sample and return the hogs currently active for this process with a
    /// human-readable detail for each.
    pub fn observe(
        &mut self,
        now_secs: u64,
        mem_total_bytes: u64,
        inp: &HogInput,
    ) -> Vec<(ResourceHogKind, String)> {
        let st = self.states.entry((inp.pid, inp.create_time)).or_default();
        let mut hogs = Vec::new();

        // CPU: >= 0.9 busy core or >= 40% of the machine, sustained; hysteresis below 0.5 / 25%.
        let cpu_high = inp.cpu_cores >= 0.9 || inp.cpu_share >= 40.0;
        let cpu_low = inp.cpu_cores < 0.5 && inp.cpu_share < 25.0;
        if cpu_high {
            st.cpu_high_since.get_or_insert(now_secs);
        } else if cpu_low {
            st.cpu_high_since = None;
        }
        if let Some(since) = st.cpu_high_since {
            let held = now_secs.saturating_sub(since);
            if held >= CPU_SUSTAIN_SECS {
                hogs.push((
                    ResourceHogKind::CpuHog,
                    format!(
                        "Sustained high CPU: {:.0}% of machine ({:.1} cores) for {held}s",
                        inp.cpu_share, inp.cpu_cores
                    ),
                ));
            }
        }

        // RAM ceiling: max(2 GiB, 25% of physical memory).
        let mem_ceiling = (2 * GIB).max(mem_total_bytes / 4);
        if inp.private_bytes >= mem_ceiling {
            hogs.push((
                ResourceHogKind::MemoryHog,
                format!(
                    "Excessive memory use: {} MB private (limit {} MB)",
                    inp.private_bytes / MIB,
                    mem_ceiling / MIB
                ),
            ));
        }

        st.mem.record(now_secs, inp.private_bytes);
        if inp.private_bytes >= 300 * MIB {
            if let Some((from, to, span)) = st.mem.growing(|floor| (256 * MIB).max(floor / 2)) {
                hogs.push((
                    ResourceHogKind::MemoryLeak,
                    format!(
                        "Memory leak suspected: private memory floor grew {} MB -> {} MB over {} min",
                        from / MIB,
                        to / MIB,
                        span / 60
                    ),
                ));
            }
        }

        if inp.handle_count >= HANDLE_FLOOR_MIN {
            st.handles.record(now_secs, inp.handle_count);
            if inp.handle_count >= HANDLE_EXTREME && inp.pid != 4 {
                hogs.push((
                    ResourceHogKind::HandleLeak,
                    format!("Handle leak suspected: {} open handles", inp.handle_count),
                ));
            } else if let Some((from, to, span)) =
                st.handles.growing(|floor| HANDLE_FLOOR_MIN.max(floor / 2))
            {
                hogs.push((
                    ResourceHogKind::HandleLeak,
                    format!(
                        "Handle leak suspected: handle floor grew {from} -> {to} over {} min",
                        span / 60
                    ),
                ));
            }
        }

        if inp.io_bps >= IO_HIGH_BPS {
            st.io_high_since.get_or_insert(now_secs);
        } else if inp.io_bps < IO_LOW_BPS {
            st.io_high_since = None;
        }
        if let Some(since) = st.io_high_since {
            let held = now_secs.saturating_sub(since);
            if held >= IO_SUSTAIN_SECS {
                hogs.push((
                    ResourceHogKind::DiskIoHog,
                    format!(
                        "Sustained heavy disk I/O: {} MB/s for {held}s",
                        inp.io_bps / MIB
                    ),
                ));
            }
        }

        hogs
    }

    /// Drop state for processes that no longer exist.
    fn retain_alive(&mut self, alive: &HashSet<(u32, u64)>) {
        self.states.retain(|k, _| alive.contains(k));
    }
}

// ---------------------------------------------------------------------------------------
// Process risk model
// ---------------------------------------------------------------------------------------

/// Facts about one running process used by [`evaluate_process_risk`].
#[derive(Debug, Clone)]
pub struct ProcessRiskInput<'a> {
    pub path: &'a str,
    pub name: &'a str,
    /// `false` when the image path could not be queried (the path is then just the name).
    pub path_resolved: bool,
    pub image_exists: bool,
    pub signature: &'a SignatureStatus,
    /// Parent name, only when the parent is alive and older than the child.
    pub parent_name: Option<&'a str>,
    pub has_network: bool,
    pub cmdline_reason: Option<&'a str>,
    pub is_cpu_hog: bool,
    /// Offline file IOC hits (malware hash / YARA-lite rule) for the image.
    pub ioc_reasons: &'a [String],
}

fn stem(name: &str) -> &str {
    name.strip_suffix(".exe").unwrap_or(name)
}

/// Name differs from a core Windows binary by a single edit (e.g. `svch0st.exe`, `lsas.exe`).
pub fn lookalike_system_name(name_lower: &str) -> Option<&'static str> {
    if SYSTEM_PROCESS_NAMES.contains(&name_lower) || name_lower == "sass.exe" {
        return None;
    }
    let s = stem(name_lower);
    SYSTEM_PROCESS_NAMES.iter().copied().find(|sys| {
        let sys_stem = stem(sys);
        sys_stem.len() >= 5 && damerau_levenshtein(s, sys_stem) == 1
    })
}

/// `invoice.pdf.exe`-style double extensions used to disguise executables as documents.
pub fn has_double_extension(name_lower: &str) -> bool {
    let parts: Vec<&str> = name_lower.rsplitn(3, '.').collect();
    parts.len() == 3 && EXEC_EXTS.contains(&parts[0]) && DECOY_DOC_EXTS.contains(&parts[1])
}

/// Score a running process (0..=100) with reasons, reusing [`evaluate_app_risk`] for the
/// signature / masquerading / dropper-folder baseline.
pub fn evaluate_process_risk(inp: &ProcessRiskInput<'_>) -> RiskAssessment {
    let name_lower = inp.name.to_lowercase();
    if KERNEL_PSEUDO_PROCESSES.contains(&name_lower.as_str()) && !inp.path_resolved {
        return RiskAssessment {
            trust_level: TrustLevel::SystemTrusted,
            publisher: Some("Microsoft Windows Kernel".into()),
            risk_score: 0,
            risk_reasons: Vec::new(),
        };
    }
    if !inp.path_resolved {
        // Access denied: nothing reliable to score; never guess on protected processes.
        return RiskAssessment {
            trust_level: TrustLevel::Unsigned,
            publisher: None,
            risk_score: 0,
            risk_reasons: Vec::new(),
        };
    }

    let base = evaluate_app_risk(inp.path, inp.name, inp.signature, &[]);
    let mut score = u32::from(base.risk_score);
    let mut reasons = base.risk_reasons;
    let path_lower = inp.path.to_lowercase();
    let is_microsoft = matches!(
        inp.signature,
        SignatureStatus::Signed {
            is_microsoft: true,
            ..
        }
    );
    let is_untrusted_sig = matches!(
        inp.signature,
        SignatureStatus::Unsigned | SignatureStatus::Invalid { .. }
    );

    if !is_microsoft {
        if let Some(sys) = lookalike_system_name(&name_lower) {
            score += 80;
            reasons.push(format!(
                "Process name imitates Windows system binary ({name_lower} ~ {sys})"
            ));
        }
    }

    if let Some(parent) = inp.parent_name {
        let parent_lower = parent.to_lowercase();
        if let Some((_, expected)) = EXPECTED_PARENTS.iter().find(|(n, _)| *n == name_lower) {
            if !expected.contains(&parent_lower.as_str()) {
                score += 70;
                reasons.push(format!(
                    "Unexpected parent for {name_lower}: {parent_lower} (expected {})",
                    expected.join(" / ")
                ));
            }
        }
    }

    if !inp.image_exists {
        score += 50;
        reasons.push("Process image file deleted from disk after launch".into());
    }

    if has_double_extension(&name_lower) {
        score += 60;
        reasons.push(format!("Double file extension disguise: {name_lower}"));
    } else if name_lower.ends_with(".scr") {
        score += 40;
        reasons.push("Screensaver (.scr) executable running as a process".into());
    }

    let in_user_writable = path_lower.contains(r"\appdata\roaming\")
        || (path_lower.starts_with(r"c:\programdata\")
            && !path_lower.starts_with(r"c:\programdata\microsoft\"));
    if in_user_writable && is_untrusted_sig {
        score += 25;
        reasons.push("Unsigned executable in user-writable AppData/ProgramData".into());
    }

    if let Some(reason) = inp.cmdline_reason {
        score += 85;
        reasons.push(reason.to_string());
    }

    if let Some(lineage) =
        detect_suspicious_lineage(inp.name, inp.path, inp.parent_name, inp.has_network)
    {
        score += 70;
        reasons.push(lineage);
    }

    if inp.is_cpu_hog && is_untrusted_sig {
        score += 35;
        reasons.push("Unsigned process with sustained high CPU (possible cryptominer)".into());
    }

    if !inp.ioc_reasons.is_empty() {
        score += 100;
        // IOC hits lead the list: they are the most specific evidence.
        let mut all = inp.ioc_reasons.to_vec();
        all.append(&mut reasons);
        reasons = all;
    }

    let risk_score = score.min(100) as u8;
    RiskAssessment {
        trust_level: trust_level_from_score(risk_score, inp.signature),
        publisher: base.publisher,
        risk_score,
        risk_reasons: reasons,
    }
}

// ---------------------------------------------------------------------------------------
// Win32 collection
// ---------------------------------------------------------------------------------------

/// Closes the wrapped process handle on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful `OpenProcess` and is closed exactly once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn filetime_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

#[derive(Debug, Clone)]
struct ToolhelpEntry {
    pid: u32,
    ppid: u32,
    threads: u32,
    name: String,
}

fn snapshot_processes() -> Vec<ToolhelpEntry> {
    let mut out = Vec::with_capacity(320);
    // SAFETY: `pe.dwSize` is initialised as Toolhelp requires; the snapshot handle is closed
    // before returning and `szExeFile` is read only up to its own length.
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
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
                out.push(ToolhelpEntry {
                    pid: pe.th32ProcessID,
                    ppid: pe.th32ParentProcessID,
                    threads: pe.cntThreads,
                    name: String::from_utf16_lossy(&pe.szExeFile[..end]),
                });
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

#[derive(Debug, Default, Clone)]
struct RawCounters {
    path: Option<String>,
    create_time: u64,
    cpu_100ns: u64,
    working_set: u64,
    private_bytes: u64,
    io_read: u64,
    io_write: u64,
    handles: u32,
}

/// Win32 image path of a running process (`PROCESS_QUERY_LIMITED_INFORMATION` only).
pub fn process_image_path(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: the handle is owned by `OwnedHandle`; `buf`/`len` describe a live local buffer.
    unsafe {
        let handle = OwnedHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .ok()?;
        (len > 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

fn read_counters(pid: u32) -> Option<RawCounters> {
    // SAFETY: every out-pointer references a live, correctly sized local; the process handle
    // is owned by `OwnedHandle` and closed on every path.
    unsafe {
        let handle = OwnedHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut c = RawCounters::default();

        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
            && len > 0
        {
            c.path = Some(String::from_utf16_lossy(&buf[..len as usize]));
        }

        let (mut creation, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
            c.create_time = filetime_u64(creation);
            c.cpu_100ns = filetime_u64(kernel).saturating_add(filetime_u64(user));
        }

        let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            ..Default::default()
        };
        if K32GetProcessMemoryInfo(
            handle.0,
            (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc.cb,
        )
        .as_bool()
        {
            c.working_set = pmc.WorkingSetSize as u64;
            c.private_bytes = pmc.PrivateUsage as u64;
        }

        let mut io = IO_COUNTERS::default();
        if GetProcessIoCounters(handle.0, &mut io).is_ok() {
            c.io_read = io.ReadTransferCount;
            c.io_write = io.WriteTransferCount;
        }

        let mut handles = 0u32;
        if GetProcessHandleCount(handle.0, &mut handles).is_ok() {
            c.handles = handles;
        }
        Some(c)
    }
}

fn read_system_times() -> Option<(u64, u64)> {
    let (mut idle, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: the three out-pointers reference live locals.
    unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).ok()? };
    // Kernel time already includes idle time.
    let total = filetime_u64(kernel).saturating_add(filetime_u64(user));
    Some((filetime_u64(idle), total))
}

fn read_performance_info() -> Option<PERFORMANCE_INFORMATION> {
    let mut pi = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    // SAFETY: `pi` is a live, correctly sized out-struct with `cb` set.
    let ok = unsafe { K32GetPerformanceInfo(&mut pi, pi.cb) }.as_bool();
    ok.then_some(pi)
}

fn logical_cpu_count() -> u32 {
    // SAFETY: plain query without pointers.
    let n = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    n.max(1)
}

// ---------------------------------------------------------------------------------------
// Process monitor
// ---------------------------------------------------------------------------------------

/// Security alert raised by the process monitor (converted to `SecurityFinding` by callers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessAlert {
    pub kind: SecurityFindingKind,
    pub severity: TrustLevel,
    pub pid: u32,
    pub app_path: String,
    pub app_name: String,
    pub target: String,
    pub detail: String,
}

/// One process-monitor sample.
#[derive(Debug, Clone)]
pub struct ProcessSample {
    pub system: SystemResources,
    /// Sorted by CPU share, then private memory (descending).
    pub processes: Vec<ProcessRow>,
    /// Newly raised alerts (each process instance / hog kind is reported once).
    pub alerts: Vec<ProcessAlert>,
}

struct PrevCounters {
    cpu_100ns: u64,
    io_total: (u64, u64),
    at: Instant,
}

/// Stateful whole-machine sampler; call [`ProcessMonitor::sample`] every ~2 seconds.
pub struct ProcessMonitor {
    trust_cache: AppTrustCache,
    scanner: FileScanner,
    hogs: ResourceHogAnalyzer,
    prev: HashMap<(u32, u64), PrevCounters>,
    prev_system: Option<(u64, u64)>,
    cmdline_cache: HashMap<(u32, u64), Option<String>>,
    alerted: HashSet<(u32, u64, String)>,
    exists_cache: HashMap<String, (bool, Instant)>,
    started: Instant,
    logical_cpus: u32,
    /// `true` after the first sample: later unseen processes are "new" and scanned first.
    warmed_up: bool,
    /// New processes whose signature verdict is still pending (keep priority until known).
    fresh: HashSet<(u32, u64)>,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMonitor {
    /// Monitor using only the built-in YARA-lite rules.
    pub fn new() -> Self {
        Self::with_scanner(FileScanner::builtin())
    }

    /// Monitor sharing `scanner` (hash IOCs + rules) with the rest of the engine.
    pub fn with_scanner(scanner: FileScanner) -> Self {
        Self {
            trust_cache: AppTrustCache::new(),
            scanner,
            hogs: ResourceHogAnalyzer::default(),
            prev: HashMap::new(),
            prev_system: None,
            cmdline_cache: HashMap::new(),
            alerted: HashSet::new(),
            exists_cache: HashMap::new(),
            started: Instant::now(),
            logical_cpus: logical_cpu_count(),
            warmed_up: false,
            fresh: HashSet::new(),
        }
    }

    fn image_exists(&mut self, path: &str) -> bool {
        let key = path.to_lowercase();
        if let Some(&(exists, at)) = self.exists_cache.get(&key) {
            if at.elapsed().as_secs() < 30 {
                return exists;
            }
        }
        let exists = Path::new(path).exists();
        if self.exists_cache.len() > 4096 {
            self.exists_cache.clear();
        }
        self.exists_cache.insert(key, (exists, Instant::now()));
        exists
    }

    /// Sample every process and the machine gauges.
    ///
    /// `net_connections` maps PID -> live socket count (from the network monitor) and is used
    /// for display and for lineage checks that require network activity.
    pub fn sample(&mut self, net_connections: &HashMap<u32, u32>) -> ProcessSample {
        let now = Instant::now();
        let now_secs = now.duration_since(self.started).as_secs();
        let ncpu = self.logical_cpus as f32;
        let entries = snapshot_processes();

        let mut system = SystemResources {
            logical_cpus: self.logical_cpus,
            ..Default::default()
        };
        if let Some((idle, total)) = read_system_times() {
            if let Some((p_idle, p_total)) = self.prev_system {
                let d_total = total.saturating_sub(p_total);
                let d_idle = idle.saturating_sub(p_idle);
                if d_total > 0 {
                    system.cpu_percent =
                        (100.0 * (1.0 - d_idle as f64 / d_total as f64)).clamp(0.0, 100.0) as f32;
                }
            }
            self.prev_system = Some((idle, total));
        }
        if let Some(pi) = read_performance_info() {
            let page = pi.PageSize as u64;
            system.mem_total_bytes = pi.PhysicalTotal as u64 * page;
            system.mem_used_bytes =
                (pi.PhysicalTotal as u64).saturating_sub(pi.PhysicalAvailable as u64) * page;
            system.commit_used_bytes = pi.CommitTotal as u64 * page;
            system.commit_limit_bytes = pi.CommitLimit as u64 * page;
            system.process_count = pi.ProcessCount;
            system.thread_count = pi.ThreadCount;
            system.handle_count = pi.HandleCount;
        }

        // First pass: raw counters, identity (pid + create time) for parent validation.
        let mut raw: Vec<(ToolhelpEntry, Option<RawCounters>)> = entries
            .into_iter()
            .map(|e| {
                let c = if e.pid <= 4 {
                    None
                } else {
                    read_counters(e.pid)
                };
                (e, c)
            })
            .collect();
        let identity: HashMap<u32, (String, u64)> = raw
            .iter()
            .map(|(e, c)| {
                (
                    e.pid,
                    (
                        e.name.clone(),
                        c.as_ref().map(|c| c.create_time).unwrap_or(0),
                    ),
                )
            })
            .collect();

        let mut alive: HashSet<(u32, u64)> = HashSet::with_capacity(raw.len());
        let mut processes = Vec::with_capacity(raw.len());
        let mut alerts = Vec::new();

        for (entry, counters) in raw.drain(..) {
            let counters = counters.unwrap_or_default();
            let key = (entry.pid, counters.create_time);
            alive.insert(key);

            let is_new_process = self.warmed_up && !self.prev.contains_key(&key);
            let (cpu_share, cpu_cores, io_read_bps, io_write_bps) = match self.prev.get(&key) {
                Some(prev) => {
                    let secs = now.duration_since(prev.at).as_secs_f64().max(0.05);
                    let cpu_secs =
                        counters.cpu_100ns.saturating_sub(prev.cpu_100ns) as f64 / 10_000_000.0;
                    let cores = (cpu_secs / secs) as f32;
                    let rd = counters.io_read.saturating_sub(prev.io_total.0) as f64 / secs;
                    let wr = counters.io_write.saturating_sub(prev.io_total.1) as f64 / secs;
                    (
                        (cores / ncpu * 100.0).clamp(0.0, 100.0),
                        cores,
                        rd as u64,
                        wr as u64,
                    )
                }
                None => (0.0, 0.0, 0, 0),
            };
            self.prev.insert(
                key,
                PrevCounters {
                    cpu_100ns: counters.cpu_100ns,
                    io_total: (counters.io_read, counters.io_write),
                    at: now,
                },
            );
            system.io_read_bps = system.io_read_bps.saturating_add(io_read_bps);
            system.io_write_bps = system.io_write_bps.saturating_add(io_write_bps);

            // Parent counts only while alive and older than the child (defeats PID reuse).
            // `*pct == 0` is only trusted for PID <= 4 (System/Idle), not access-denied PPL processes.
            let parent_name = identity.get(&entry.ppid).and_then(|(pname, pct)| {
                let older = (*pct == 0 && entry.ppid <= 4)
                    || (*pct > 0 && (counters.create_time == 0 || *pct <= counters.create_time));
                (entry.ppid != entry.pid && older).then(|| pname.clone())
            });

            let path_resolved = counters.path.is_some();
            let path = counters.path.clone().unwrap_or_else(|| entry.name.clone());
            let name_lower = entry.name.to_lowercase();
            let is_pseudo =
                entry.pid <= 4 || KERNEL_PSEUDO_PROCESSES.contains(&name_lower.as_str());

            let sig = if path_resolved {
                self.trust_cache.lookup(&path)
            } else {
                SignatureStatus::Pending
            };
            let image_exists = !path_resolved || self.image_exists(&path);

            let cmdline_reason = if path_resolved && !is_pseudo {
                self.cmdline_cache
                    .entry(key)
                    .or_insert_with(|| {
                        query_process_command_line(entry.pid)
                            .and_then(|cmd| analyze_command_line(&entry.name, &cmd))
                    })
                    .clone()
            } else {
                None
            };

            let hog_list = if is_pseudo {
                Vec::new()
            } else {
                self.hogs.observe(
                    now_secs,
                    system.mem_total_bytes,
                    &HogInput {
                        pid: entry.pid,
                        create_time: counters.create_time,
                        cpu_share,
                        cpu_cores,
                        private_bytes: counters.private_bytes,
                        handle_count: u64::from(counters.handles),
                        io_bps: io_read_bps.saturating_add(io_write_bps),
                    },
                )
            };
            let net = net_connections.get(&entry.pid).copied().unwrap_or(0);
            let ioc = if path_resolved && !is_pseudo && image_exists {
                // A freshly started process jumps the scan queue (it stays "new" until its
                // signature verdict is known, so the request is retried on later samples).
                if is_new_process || self.fresh.contains(&key) {
                    if matches!(sig, SignatureStatus::Pending) {
                        self.fresh.insert(key);
                    } else {
                        self.fresh.remove(&key);
                    }
                    self.scanner.lookup_priority(&path, &sig)
                } else {
                    self.scanner.lookup(&path, &sig)
                }
            } else {
                FileVerdict::Clean
            };

            let risk = evaluate_process_risk(&ProcessRiskInput {
                path: &path,
                name: &entry.name,
                path_resolved: path_resolved && !is_pseudo,
                image_exists,
                signature: &sig,
                parent_name: parent_name.as_deref(),
                has_network: net > 0,
                cmdline_reason: cmdline_reason.as_deref(),
                is_cpu_hog: hog_list.iter().any(|(k, _)| *k == ResourceHogKind::CpuHog),
                ioc_reasons: ioc.reasons(),
            });

            // Alerts are raised only once the signature verdict is known (no Pending guesses).
            let sig_known = !matches!(sig, SignatureStatus::Pending);
            if path_resolved && !is_pseudo && sig_known {
                if !ioc.reasons().is_empty()
                    && self
                        .alerted
                        .insert((entry.pid, counters.create_time, "ioc".into()))
                {
                    alerts.push(ProcessAlert {
                        kind: SecurityFindingKind::KnownMalware,
                        severity: TrustLevel::HighRisk,
                        pid: entry.pid,
                        app_path: path.clone(),
                        app_name: entry.name.clone(),
                        target: format!("PID {}", entry.pid),
                        detail: format!("Malware IOC match: {}", ioc.reasons().join("; ")),
                    });
                } else if risk.trust_level == TrustLevel::HighRisk
                    && self
                        .alerted
                        .insert((entry.pid, counters.create_time, "risk".into()))
                {
                    alerts.push(ProcessAlert {
                        kind: SecurityFindingKind::SuspiciousProcess,
                        severity: TrustLevel::HighRisk,
                        pid: entry.pid,
                        app_path: path.clone(),
                        app_name: entry.name.clone(),
                        target: format!("PID {}", entry.pid),
                        detail: format!(
                            "High-risk running process (score {}): {}",
                            risk.risk_score,
                            risk.risk_reasons.join("; ")
                        ),
                    });
                }
                let untrusted = risk.trust_level.is_risky_or_unsigned();
                for (kind, detail) in &hog_list {
                    let is_leak = matches!(
                        kind,
                        ResourceHogKind::MemoryLeak | ResourceHogKind::HandleLeak
                    );
                    if !(is_leak || untrusted) {
                        continue;
                    }
                    if !self.alerted.insert((
                        entry.pid,
                        counters.create_time,
                        kind.badge_label().to_string(),
                    )) {
                        continue;
                    }
                    let severity = if *kind == ResourceHogKind::CpuHog
                        && matches!(
                            sig,
                            SignatureStatus::Unsigned | SignatureStatus::Invalid { .. }
                        ) {
                        TrustLevel::HighRisk
                    } else {
                        TrustLevel::Suspicious
                    };
                    alerts.push(ProcessAlert {
                        kind: SecurityFindingKind::ResourceAbuse,
                        severity,
                        pid: entry.pid,
                        app_path: path.clone(),
                        app_name: entry.name.clone(),
                        target: kind.badge_label().to_string(),
                        detail: detail.clone(),
                    });
                }
            }

            processes.push(ProcessRow {
                pid: entry.pid,
                parent_pid: entry.ppid,
                create_time: counters.create_time,
                name: entry.name,
                path,
                parent_name,
                cpu_percent: cpu_share,
                working_set_bytes: counters.working_set,
                private_bytes: counters.private_bytes,
                io_read_bps,
                io_write_bps,
                handle_count: counters.handles,
                thread_count: entry.threads,
                net_connections: net,
                trust_level: risk.trust_level,
                publisher: risk.publisher,
                risk_score: risk.risk_score,
                risk_reasons: risk.risk_reasons,
                hogs: hog_list.into_iter().map(|(k, _)| k).collect(),
            });
        }

        self.prev.retain(|k, _| alive.contains(k));
        self.fresh.retain(|k| alive.contains(k));
        self.warmed_up = true;
        self.cmdline_cache.retain(|k, _| alive.contains(k));
        self.alerted
            .retain(|(pid, ct, _)| alive.contains(&(*pid, *ct)));
        self.hogs.retain_alive(&alive);

        processes.sort_by(|a, b| {
            b.cpu_percent
                .total_cmp(&a.cpu_percent)
                .then_with(|| b.private_bytes.cmp(&a.private_bytes))
        });

        ProcessSample {
            system,
            processes,
            alerts,
        }
    }
}

/// Run a [`ProcessMonitor`] on a dedicated OS thread, sampling every `interval`.
///
/// Socket counts per PID come from the IP Helper tables. The thread exits on its own as soon
/// as the returned receiver is dropped, so engine shutdown needs no extra signalling.
pub fn spawn_process_sampler(
    interval: std::time::Duration,
    scanner: FileScanner,
) -> tokio::sync::mpsc::UnboundedReceiver<ProcessSample> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let spawned = std::thread::Builder::new()
        .name("tete-process-sampler".into())
        .spawn(move || {
            let mut mon = ProcessMonitor::with_scanner(scanner);
            while !tx.is_closed() {
                let mut sockets: HashMap<u32, u32> = HashMap::new();
                for s in crate::monitor::collect_all_sockets() {
                    *sockets.entry(s.pid).or_default() += 1;
                }
                if tx.send(mon.sample(&sockets)).is_err() {
                    break;
                }
                std::thread::sleep(interval);
            }
        });
    if let Err(e) = spawned {
        tracing::error!(error = %e, "Failed to spawn process sampler thread");
    }
    rx
}

/// End one process instance after re-validating its identity.
///
/// Refuses kernel pseudo-processes, core Windows processes, Tete itself and any PID whose
/// creation time no longer matches `create_time` (PID reuse).
///
/// # Errors
/// Returns a human-readable reason when the process is protected, gone, reused or when
/// `OpenProcess` / `TerminateProcess` is denied for the caller's token.
pub fn terminate_process(pid: u32, create_time: u64) -> Result<String, String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("Refusing to terminate a protected Windows or Tete process".into());
    }
    // SAFETY: out-pointers reference live locals; the handle is owned by `OwnedHandle`.
    unsafe {
        let handle = OwnedHandle(
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                false,
                pid,
            )
            .map_err(|e| format!("Cannot open process {pid} for termination: {e}"))?,
        );
        let (mut creation, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user)
            .map_err(|e| format!("Cannot query process {pid}: {e}"))?;
        if filetime_u64(creation) != create_time {
            return Err(format!(
                "Process {pid} has exited or its PID was reused; refresh and retry"
            ));
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let path = if QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        };
        let name = Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        if path.is_empty()
            || NEVER_TERMINATE.contains(&name.as_str())
            || is_protected_critical_binary(&path)
        {
            return Err(format!(
                "Refusing to terminate a protected Windows or Tete process ({name})"
            ));
        }
        TerminateProcess(handle.0, 1)
            .map_err(|e| format!("TerminateProcess failed for {name} (PID {pid}): {e}"))?;
        Ok(format!("Terminated {name} (PID {pid})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsigned() -> SignatureStatus {
        SignatureStatus::Unsigned
    }

    fn ms_signed() -> SignatureStatus {
        SignatureStatus::Signed {
            publisher: "Microsoft Windows".into(),
            is_microsoft: true,
            thumbprint: None,
        }
    }

    fn input<'a>(path: &'a str, name: &'a str, sig: &'a SignatureStatus) -> ProcessRiskInput<'a> {
        ProcessRiskInput {
            path,
            name,
            path_resolved: true,
            image_exists: true,
            signature: sig,
            parent_name: None,
            has_network: false,
            cmdline_reason: None,
            is_cpu_hog: false,
            ioc_reasons: &[],
        }
    }

    #[test]
    fn cpu_hog_requires_sustained_load_and_resets_with_hysteresis() {
        let mut a = ResourceHogAnalyzer::default();
        let hot = HogInput {
            pid: 100,
            create_time: 1,
            cpu_share: 95.0,
            cpu_cores: 7.6,
            private_bytes: 50 * MIB,
            handle_count: 200,
            io_bps: 0,
        };
        assert!(a.observe(0, 16 * GIB, &hot).is_empty());
        assert!(
            a.observe(30, 16 * GIB, &hot).is_empty(),
            "30s spike is not a hog"
        );
        let hogs = a.observe(61, 16 * GIB, &hot);
        assert!(hogs.iter().any(|(k, _)| *k == ResourceHogKind::CpuHog));

        let cool = HogInput {
            cpu_share: 2.0,
            cpu_cores: 0.1,
            ..hot
        };
        assert!(a.observe(62, 16 * GIB, &cool).is_empty());
        assert!(
            a.observe(100, 16 * GIB, &hot).is_empty(),
            "streak restarts after cooling"
        );
    }

    #[test]
    fn memory_leak_uses_rising_floor_not_spikes() {
        let mut a = ResourceHogAnalyzer::default();
        let mk = |private_mb: u64| HogInput {
            pid: 7,
            create_time: 9,
            cpu_share: 1.0,
            cpu_cores: 0.1,
            private_bytes: private_mb * MIB,
            handle_count: 300,
            io_bps: 0,
        };
        // Sawtooth that always returns to 400 MB: never a leak.
        let mut flagged = false;
        for i in 0..40u64 {
            let mb = if i % 2 == 0 { 400 } else { 1500 };
            flagged |= a
                .observe(i * 30, 64 * GIB, &mk(mb))
                .iter()
                .any(|(k, _)| *k == ResourceHogKind::MemoryLeak);
        }
        assert!(!flagged);

        // Steady growth 400 MB -> ~1.6 GB over 20 min: leak.
        let mut b = ResourceHogAnalyzer::default();
        let mut last = Vec::new();
        for i in 0..41u64 {
            last = b.observe(i * 30, 64 * GIB, &mk(400 + i * 30));
        }
        assert!(last.iter().any(|(k, _)| *k == ResourceHogKind::MemoryLeak));
    }

    #[test]
    fn handle_leak_extreme_and_growth() {
        let mut a = ResourceHogAnalyzer::default();
        let extreme = HogInput {
            pid: 55,
            create_time: 1,
            cpu_share: 0.0,
            cpu_cores: 0.0,
            private_bytes: 10 * MIB,
            handle_count: 150_000,
            io_bps: 0,
        };
        assert!(a
            .observe(0, 16 * GIB, &extreme)
            .iter()
            .any(|(k, _)| *k == ResourceHogKind::HandleLeak));

        let mut b = ResourceHogAnalyzer::default();
        let mut last = Vec::new();
        for i in 0..30u64 {
            last = b.observe(
                i * 30,
                16 * GIB,
                &HogInput {
                    handle_count: 2_000 + i * 150,
                    ..extreme
                },
            );
        }
        assert!(last.iter().any(|(k, _)| *k == ResourceHogKind::HandleLeak));
    }

    #[test]
    fn process_risk_catches_lookalikes_parents_disguises_and_miners() {
        let sig = unsigned();
        let lookalike = evaluate_process_risk(&input(
            r"C:\Users\A\AppData\Roaming\scvhost.exe",
            "scvhost.exe",
            &sig,
        ));
        assert_eq!(lookalike.trust_level, TrustLevel::HighRisk);
        assert!(lookalike
            .risk_reasons
            .iter()
            .any(|r| r.contains("imitates")));

        let ms = ms_signed();
        let mut bad_parent = input(r"C:\Windows\System32\lsass.exe", "lsass.exe", &ms);
        bad_parent.parent_name = Some("explorer.exe");
        let r = evaluate_process_risk(&bad_parent);
        assert_eq!(r.trust_level, TrustLevel::HighRisk);
        assert!(r
            .risk_reasons
            .iter()
            .any(|x| x.starts_with("Unexpected parent")));

        let mut good_parent = input(r"C:\Windows\System32\svchost.exe", "svchost.exe", &ms);
        good_parent.parent_name = Some("services.exe");
        let r = evaluate_process_risk(&good_parent);
        assert_eq!(r.trust_level, TrustLevel::SystemTrusted);
        assert_eq!(r.risk_score, 0);

        let disguise = evaluate_process_risk(&input(
            r"C:\Users\A\Desktop\invoice.pdf.exe",
            "invoice.pdf.exe",
            &sig,
        ));
        assert_eq!(disguise.trust_level, TrustLevel::HighRisk);

        let mut deleted = input(r"C:\Tools\agent.exe", "agent.exe", &sig);
        deleted.image_exists = false;
        assert!(evaluate_process_risk(&deleted).risk_score >= 80);

        let mut miner = input(r"C:\Tools\worker.exe", "worker.exe", &sig);
        miner.is_cpu_hog = true;
        let r = evaluate_process_risk(&miner);
        assert_eq!(r.trust_level, TrustLevel::HighRisk);
        assert!(r.risk_reasons.iter().any(|x| x.contains("cryptominer")));

        // Plain signed third-party app stays clean.
        let vendor = SignatureStatus::Signed {
            publisher: "Vendor".into(),
            is_microsoft: false,
            thumbprint: None,
        };
        let clean = evaluate_process_risk(&input(
            r"C:\Program Files\Vendor\app.exe",
            "app.exe",
            &vendor,
        ));
        assert_eq!(clean.trust_level, TrustLevel::VerifiedPublisher);
        assert!(!has_double_extension("setup.exe"));
        assert!(has_double_extension("photo.jpg.scr"));
        assert_eq!(lookalike_system_name("svchost.exe"), None);
        assert_eq!(lookalike_system_name("svch0st.exe"), Some("svchost.exe"));
    }

    #[test]
    fn live_sample_reports_child_process_and_machine_gauges() {
        // Use a child: engine tests in this binary harden our own process DACL.
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "ping", "-n", "20", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let mut mon = ProcessMonitor::new();
        let _ = mon.sample(&HashMap::new());
        std::thread::sleep(std::time::Duration::from_millis(300));
        let s = mon.sample(&HashMap::new());
        let _ = child.kill();
        let _ = child.wait();
        assert!(s.system.mem_total_bytes > 0);
        assert!(s.system.mem_used_bytes <= s.system.mem_total_bytes);
        assert!(s.system.logical_cpus >= 1);
        assert!(s.system.process_count > 5);
        let me = s
            .processes
            .iter()
            .find(|p| p.pid == child.id())
            .expect("child process listed");
        assert!(me.private_bytes > 0);
        assert!(me.create_time > 0);
        assert!(me.path.to_lowercase().ends_with("cmd.exe"));
        assert_eq!(me.parent_pid, std::process::id());
        assert!(s.processes.iter().any(|p| p.pid == 4));
    }

    #[test]
    fn terminate_guards_and_kills_child_instance() {
        assert!(terminate_process(4, 0).is_err());
        assert!(terminate_process(std::process::id(), 0).is_err());

        let mut child = std::process::Command::new("cmd")
            .args(["/C", "ping", "-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let pid = child.id();
        let ct = read_counters(pid).expect("child counters").create_time;
        assert!(terminate_process(pid, ct + 1).is_err(), "PID-reuse guard");
        terminate_process(pid, ct).expect("terminate child");
        let status = child.wait().expect("wait child");
        assert!(!status.success());
    }
}
