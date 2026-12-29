use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use firewall_ipc::{
    AppTrafficRow, ConnectionSnapshot, Protocol, RuleAction, SecurityFindingKind, TrustLevel,
};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2, MIB_IF_ROW2,
    MIB_IF_TABLE2, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSED,
    MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB,
    MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN,
    MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    getnameinfo, socklen_t, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
    NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::etw::PidByteCounters;
use crate::forensics::{
    detect_suspicious_lineage, DeepProcessScanner, ProcessCpuTracker, ProcessLineageTable,
};
use crate::trust::{evaluate_app_risk, AppTrustCache, SignatureStatus};

/// Convert a Windows IP Helper IPv4 `u32` (in network byte order in memory) to `Ipv4Addr`.
#[inline]
pub fn iphelper_u32_to_ipv4(addr: u32) -> Ipv4Addr {
    Ipv4Addr::from(addr.to_be())
}

/// Convert a Windows IP Helper port `u32` (network byte order in lower 16 bits) to host `u16`.
#[inline]
pub fn iphelper_u32_to_port(port: u32) -> u16 {
    u16::from_be((port & 0xFFFF) as u16)
}

fn tcp_state_label(state: u32) -> &'static str {
    match state as i32 {
        x if x == MIB_TCP_STATE_CLOSED.0 => "CLOSED",
        x if x == MIB_TCP_STATE_LISTEN.0 => "LISTEN",
        x if x == MIB_TCP_STATE_SYN_SENT.0 => "SYN_SENT",
        x if x == MIB_TCP_STATE_SYN_RCVD.0 => "SYN_RCVD",
        x if x == MIB_TCP_STATE_ESTAB.0 => "ESTABLISHED",
        x if x == MIB_TCP_STATE_FIN_WAIT1.0 => "FIN_WAIT1",
        x if x == MIB_TCP_STATE_FIN_WAIT2.0 => "FIN_WAIT2",
        x if x == MIB_TCP_STATE_CLOSE_WAIT.0 => "CLOSE_WAIT",
        x if x == MIB_TCP_STATE_CLOSING.0 => "CLOSING",
        x if x == MIB_TCP_STATE_LAST_ACK.0 => "LAST_ACK",
        x if x == MIB_TCP_STATE_TIME_WAIT.0 => "TIME_WAIT",
        x if x == MIB_TCP_STATE_DELETE_TCB.0 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[derive(Debug, Clone)]
pub struct RawSocket {
    pub protocol: Protocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state: &'static str,
    pub pid: u32,
}

#[derive(Debug, Clone)]
struct CachedProcess {
    app_path: String,
    app_name: String,
    create_time: u64,
    fetched_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdnsStatus {
    Pending,
    Resolved(String),
    NoPtr,
}

type RdnsCacheMap = HashMap<IpAddr, (Option<String>, Instant)>;

/// Non-blocking reverse DNS cache using a 4-thread OS `getnameinfo` pool with 30-min TTL
/// (prevents single-thread head-of-line blocking on PTR-less IPs and avoids full cache wipes).
pub struct ReverseDnsCache {
    cache: Arc<Mutex<RdnsCacheMap>>,
    inflight: Arc<Mutex<HashSet<IpAddr>>>,
    tx: std::sync::mpsc::SyncSender<IpAddr>,
}

impl ReverseDnsCache {
    pub fn new() -> Self {
        let cache = Arc::new(Mutex::new(HashMap::new()));
        let inflight = Arc::new(Mutex::new(HashSet::new()));
        let (tx, rx) = std::sync::mpsc::sync_channel::<IpAddr>(512);
        let rx = Arc::new(Mutex::new(rx));

        for worker_idx in 0..4 {
            let cache_bg = Arc::clone(&cache);
            let inflight_bg = Arc::clone(&inflight);
            let rx_bg = Arc::clone(&rx);
            let _ = std::thread::Builder::new()
                .name(format!("tete-rdns-worker-{worker_idx}"))
                .spawn(move || loop {
                    let ip = {
                        let Ok(guard) = rx_bg.lock() else {
                            break;
                        };
                        match guard.recv() {
                            Ok(ip) => ip,
                            Err(_) => break,
                        }
                    };
                    let resolved = resolve_ip_hostname(ip);
                    let now = Instant::now();
                    if let Ok(mut c) = cache_bg.lock() {
                        if c.len() >= 4096 {
                            c.retain(|_, (_, ts)| {
                                now.duration_since(*ts) < Duration::from_secs(1800)
                            });
                            if c.len() >= 4096 {
                                c.clear();
                            }
                        }
                        c.insert(ip, (resolved, now));
                    }
                    if let Ok(mut inf) = inflight_bg.lock() {
                        inf.remove(&ip);
                    }
                });
        }

        Self {
            cache,
            inflight,
            tx,
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        match self.lookup_status(ip) {
            RdnsStatus::Resolved(h) => Some(h),
            RdnsStatus::Pending | RdnsStatus::NoPtr => None,
        }
    }

    pub fn lookup_status(&self, ip: IpAddr) -> RdnsStatus {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return RdnsStatus::NoPtr;
        }
        if let Ok(c) = self.cache.lock() {
            if let Some((found, ts)) = c.get(&ip) {
                if ts.elapsed() < Duration::from_secs(1800) {
                    return match found {
                        Some(h) => RdnsStatus::Resolved(h.clone()),
                        None => RdnsStatus::NoPtr,
                    };
                }
            }
        }
        if let Ok(mut inf) = self.inflight.lock() {
            if inf.insert(ip) && self.tx.try_send(ip).is_err() {
                inf.remove(&ip);
            }
        }
        RdnsStatus::Pending
    }
}

impl Default for ReverseDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

fn resolve_ip_hostname(ip: IpAddr) -> Option<String> {
    let mut host = [0u8; 256];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let sa = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                getnameinfo(
                    &sa as *const SOCKADDR_IN as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
            IpAddr::V6(v6) => {
                let sa = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: v6.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
                };
                getnameinfo(
                    &sa as *const SOCKADDR_IN6 as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };
    if rc == 0 {
        let end = host.iter().position(|&b| b == 0).unwrap_or(host.len());
        let name = String::from_utf8_lossy(&host[..end]).trim().to_string();
        if !name.is_empty() && name != ip.to_string() {
            return Some(name);
        }
    }
    None
}

/// Output of one monitor polling cycle.
#[derive(Debug, Clone)]
pub struct MonitorTickOutput {
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub active_apps: Vec<AppTrafficRow>,
    pub connections: Vec<ConnectionSnapshot>,
    /// Raw TCP/UDP socket table for inbound scan & wildcard listener analysis.
    pub raw_sockets: Vec<RawSocket>,
    /// Per-app `(app_path, app_name, rx_delta_bytes, tx_delta_bytes, conn_count)` for SQLite ledger.
    pub app_byte_deltas: Vec<(String, String, u64, u64, u64)>,
    /// Per-app full forensic metadata.
    pub app_forensics: Vec<AppForensicMeta>,
}

#[derive(Debug, Clone)]
pub struct AppForensicMeta {
    pub app_path: String,
    pub app_name: String,
    pub primary_pid: u32,
    pub trust_level: TrustLevel,
    pub sha256: Option<String>,
    pub signature: SignatureStatus,
    pub parent_name: Option<String>,
    pub dll_sideload: Option<String>,
    pub unbacked_rwx: Option<String>,
    pub suspicious_lineage: Option<String>,
    pub suspicious_cmdline: Option<String>,
    pub cpu_percent: f32,
    pub high_cpu_streak: u8,
    pub remote_endpoints: Vec<(IpAddr, u16)>,
    pub unattributed_public_tcp: Vec<(IpAddr, u16)>,
    pub resolved_hostnames: Vec<String>,
    pub syn_sent_count: u32,
    pub rx_delta: u64,
    pub tx_delta: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    /// All active PIDs belonging to this executable during the tick.
    pub all_pids: Vec<u32>,
    /// True when the executable's underlying Authenticode/Catalog signature is valid (preserved
    /// even if heuristic findings elevate `trust_level` to `HighRisk`).
    pub signature_is_signed: bool,
}

/// Cross-privilege Windows network monitor combining IP Helper API (`GetExtendedTcpTable`,
/// `GetExtendedUdpTable`, `GetIfTable2`), process `.exe` resolution, reverse-DNS cache,
/// offline WinVerifyTrust, process lineage & deep forensics, and optional real-time ETW deltas.
pub struct NetworkMonitor {
    proc_cache: HashMap<u32, CachedProcess>,
    dns_cache: ReverseDnsCache,
    trust_cache: AppTrustCache,
    lineage: ProcessLineageTable,
    deep_scanner: DeepProcessScanner,
    cpu_tracker: ProcessCpuTracker,
    last_nic_by_luid: HashMap<u64, (u64, u64)>,
    session_app_totals: HashMap<String, (u64, u64, Instant)>,
    last_tick: Instant,
}

impl NetworkMonitor {
    pub fn new() -> Self {
        Self {
            proc_cache: HashMap::new(),
            dns_cache: ReverseDnsCache::new(),
            trust_cache: AppTrustCache::new(),
            lineage: ProcessLineageTable::new(),
            deep_scanner: DeepProcessScanner::new(),
            cpu_tracker: ProcessCpuTracker::default(),
            last_nic_by_luid: HashMap::new(),
            session_app_totals: HashMap::new(),
            last_tick: Instant::now(),
        }
    }

    /// Periodic housekeeping to evict stale PIDs and inactive session totals over multi-day uptime.
    pub fn prune(&mut self) {
        let now = Instant::now();
        self.proc_cache
            .retain(|_, v| now.duration_since(v.fetched_at) <= Duration::from_secs(60));
        if self.proc_cache.len() > 4096 {
            self.proc_cache.clear();
        }
        self.session_app_totals
            .retain(|_, (_, _, last)| now.duration_since(*last) <= Duration::from_secs(86_400));
        if self.session_app_totals.len() > 4096 {
            self.session_app_totals.clear();
        }
        self.cpu_tracker.prune();
    }

    /// Resolve `(app_path, app_name, create_time)` for a Windows PID, validating `create_time`
    /// to prevent PID-reuse misattribution and never caching transient `"PID:..."` failures.
    fn resolve_process_with_ct(&mut self, pid: u32) -> (String, String, u64) {
        if pid == 0 {
            return ("System Idle Process".into(), "System Idle".into(), 0);
        }
        if pid == 4 {
            return ("System".into(), "System".into(), 0);
        }
        let now = Instant::now();
        if let Some(cached) = self.proc_cache.get(&pid) {
            if now.duration_since(cached.fetched_at) < Duration::from_secs(10)
                && (cached.create_time == 0
                    || query_process_create_time(pid) == Some(cached.create_time))
            {
                return (
                    cached.app_path.clone(),
                    cached.app_name.clone(),
                    cached.create_time,
                );
            }
        }

        if let Some((app_path, app_name, create_time)) = query_process_image_and_ct(pid) {
            self.proc_cache.insert(
                pid,
                CachedProcess {
                    app_path: app_path.clone(),
                    app_name: app_name.clone(),
                    create_time,
                    fetched_at: now,
                },
            );
            (app_path, app_name, create_time)
        } else {
            // Do not cache transient failures (exited/PPL process) for 10s.
            (format!("PID:{pid}"), format!("Process #{pid}"), 0)
        }
    }

    /// Resolve `(app_path, app_name)` for a Windows PID with short-TTL caching.
    pub fn resolve_process(&mut self, pid: u32) -> (String, String) {
        let (path, name, _) = self.resolve_process_with_ct(pid);
        (path, name)
    }

    /// Collect active TCP/UDP sockets, interface RX/TX rates, and per-app throughput.
    pub fn sample(
        &mut self,
        etw_deltas: Option<&HashMap<u32, PidByteCounters>>,
        app_rules: &HashMap<String, RuleAction>,
        now_unix: i64,
    ) -> MonitorTickOutput {
        let now = Instant::now();
        let elapsed_secs = now.duration_since(self.last_tick).as_secs_f64().max(0.05);
        self.last_tick = now;
        self.lineage.refresh_if_stale();

        let raw_sockets = collect_all_sockets();
        let (nic_rx_delta, nic_tx_delta) = self.sample_nic_deltas();

        let mut pid_deltas: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut total_rx_delta: u64 = 0;
        let mut total_tx_delta: u64 = 0;

        if let Some(etw) = etw_deltas {
            for (&pid, counters) in etw {
                if counters.rx_bytes > 0 || counters.tx_bytes > 0 {
                    pid_deltas.insert(pid, (counters.rx_bytes, counters.tx_bytes));
                    total_rx_delta = total_rx_delta.saturating_add(counters.rx_bytes);
                    total_tx_delta = total_tx_delta.saturating_add(counters.tx_bytes);
                }
            }
            // If ETW reported zero during this tick while NIC moved (e.g. kernel/driver traffic), keep NIC total visible.
            if total_rx_delta == 0 && nic_rx_delta > 0 {
                total_rx_delta = nic_rx_delta;
            }
            if total_tx_delta == 0 && nic_tx_delta > 0 {
                total_tx_delta = nic_tx_delta;
            }
        } else {
            // Unprivileged / IP Helper fallback: attribute NIC deltas proportionally across active non-loopback PIDs.
            total_rx_delta = nic_rx_delta;
            total_tx_delta = nic_tx_delta;
            let mut active_weights: HashMap<u32, u64> = HashMap::new();
            for s in &raw_sockets {
                if !s.remote_addr.is_unspecified()
                    && !s.remote_addr.is_loopback()
                    && (s.state == "ESTABLISHED"
                        || matches!(s.protocol, Protocol::UdpV4 | Protocol::UdpV6))
                {
                    *active_weights.entry(s.pid).or_insert(0) += 1;
                }
            }
            let total_w: u64 = active_weights.values().sum();
            if total_w > 0 && (nic_rx_delta > 0 || nic_tx_delta > 0) {
                for (pid, w) in active_weights {
                    let rx = (nic_rx_delta as u128 * w as u128 / total_w as u128) as u64;
                    let tx = (nic_tx_delta as u128 * w as u128 / total_w as u128) as u64;
                    pid_deltas.insert(pid, (rx, tx));
                }
            }
        }

        let total_rx_bps = (total_rx_delta as f64 / elapsed_secs) as u64;
        let total_tx_bps = (total_tx_delta as f64 / elapsed_secs) as u64;

        // Count active non-LISTEN, non-loopback sockets per PID so LISTEN/localhost sockets
        // do not dilute active connection throughput rates.
        let mut active_conns_per_pid: HashMap<u32, u64> = HashMap::new();
        for s in &raw_sockets {
            if s.state != "LISTEN"
                && !s.remote_addr.is_unspecified()
                && !s.remote_addr.is_loopback()
            {
                *active_conns_per_pid.entry(s.pid).or_insert(0) += 1;
            }
        }

        struct AppAcc {
            app_path: String,
            app_name: String,
            primary_pid: u32,
            active_connections: u32,
            primary_remote: String,
            rx_delta: u64,
            tx_delta: u64,
            pids_accounted: HashSet<u32>,
            pid_ct_list: Vec<(u32, u64)>,
            remote_endpoints: Vec<(IpAddr, u16)>,
            remote_endpoint_set: HashSet<(IpAddr, u16)>,
            unattributed_public_tcp: Vec<(IpAddr, u16)>,
            resolved_hostnames: Vec<String>,
            syn_sent_count: u32,
        }

        let mut by_app: HashMap<String, AppAcc> = HashMap::new();
        let mut accounted_global_pids: HashSet<u32> = HashSet::new();
        let mut tick_procs: HashMap<u32, (String, String, u64)> = HashMap::with_capacity(64);
        let mut connections = Vec::with_capacity(raw_sockets.len());

        for sock in &raw_sockets {
            let (app_path, app_name, create_time) = tick_procs
                .entry(sock.pid)
                .or_insert_with(|| self.resolve_process_with_ct(sock.pid))
                .clone();
            let rdns_status = self.dns_cache.lookup_status(sock.remote_addr);
            let remote_hostname = match &rdns_status {
                RdnsStatus::Resolved(h) => Some(h.clone()),
                _ => None,
            };
            let is_active_remote = sock.state != "LISTEN"
                && !sock.remote_addr.is_unspecified()
                && !sock.remote_addr.is_loopback();
            let (conn_rx_bps, conn_tx_bps) = if is_active_remote {
                let pid_count = active_conns_per_pid
                    .get(&sock.pid)
                    .copied()
                    .unwrap_or(1)
                    .max(1) as f64;
                let (pid_rx, pid_tx) = pid_deltas.get(&sock.pid).copied().unwrap_or((0, 0));
                (
                    (pid_rx as f64 / (pid_count * elapsed_secs)) as u64,
                    (pid_tx as f64 / (pid_count * elapsed_secs)) as u64,
                )
            } else {
                (0, 0)
            };

            let remote_display = if sock.remote_addr.is_unspecified() {
                "*".to_string()
            } else if let Some(ref host) = remote_hostname {
                format!("{host}:{}", sock.remote_port)
            } else {
                format!("{}:{}", sock.remote_addr, sock.remote_port)
            };

            let app_key = app_path.to_lowercase();
            let acc = by_app.entry(app_key).or_insert_with(|| AppAcc {
                app_path: app_path.clone(),
                app_name: app_name.clone(),
                primary_pid: sock.pid,
                active_connections: 0,
                primary_remote: String::new(),
                rx_delta: 0,
                tx_delta: 0,
                pids_accounted: HashSet::new(),
                pid_ct_list: Vec::new(),
                remote_endpoints: Vec::new(),
                remote_endpoint_set: HashSet::new(),
                unattributed_public_tcp: Vec::new(),
                resolved_hostnames: Vec::new(),
                syn_sent_count: 0,
            });
            acc.active_connections += 1;
            if sock.state == "SYN_SENT" {
                acc.syn_sent_count = acc.syn_sent_count.saturating_add(1);
            }
            if !sock.remote_addr.is_unspecified() {
                let ep = (sock.remote_addr, sock.remote_port);
                if acc.remote_endpoint_set.insert(ep) {
                    acc.remote_endpoints.push(ep);
                }
                if matches!(sock.protocol, Protocol::TcpV4 | Protocol::TcpV6)
                    && sock.state != "LISTEN"
                    && matches!(rdns_status, RdnsStatus::NoPtr)
                    && !acc.unattributed_public_tcp.contains(&ep)
                {
                    acc.unattributed_public_tcp.push(ep);
                }
            }
            if let Some(ref host) = remote_hostname {
                if !acc.resolved_hostnames.contains(host) {
                    acc.resolved_hostnames.push(host.clone());
                }
            }
            if (acc.primary_remote.is_empty() || acc.primary_remote == "*")
                && !sock.remote_addr.is_unspecified()
            {
                acc.primary_remote = remote_display;
            }
            if acc.pids_accounted.insert(sock.pid) {
                accounted_global_pids.insert(sock.pid);
                if acc.pid_ct_list.len() < 16 {
                    acc.pid_ct_list.push((sock.pid, create_time));
                }
                let (pid_rx, pid_tx) = pid_deltas.get(&sock.pid).copied().unwrap_or((0, 0));
                acc.rx_delta = acc.rx_delta.saturating_add(pid_rx);
                acc.tx_delta = acc.tx_delta.saturating_add(pid_tx);
            }

            connections.push(ConnectionSnapshot {
                protocol: sock.protocol,
                local_addr: sock.local_addr.to_string(),
                local_port: sock.local_port,
                remote_addr: sock.remote_addr.to_string(),
                remote_port: sock.remote_port,
                remote_hostname,
                state: sock.state.to_string(),
                pid: sock.pid,
                app_path,
                app_name,
                rx_bytes_per_sec: conn_rx_bps,
                tx_bytes_per_sec: conn_tx_bps,
            });
        }

        // Account for short-lived ETW traffic whose sockets closed before the 250ms IP Helper poll.
        for (&pid, &(pid_rx, pid_tx)) in &pid_deltas {
            if accounted_global_pids.contains(&pid) || (pid_rx == 0 && pid_tx == 0) {
                continue;
            }
            let (raw_path, raw_name, create_time) = self.resolve_process_with_ct(pid);
            let (app_path, app_name) = if raw_path.starts_with("PID:") {
                ("<Exited Process>".to_string(), "Exited Process".to_string())
            } else {
                (raw_path, raw_name)
            };
            let app_key = app_path.to_lowercase();
            let acc = by_app.entry(app_key).or_insert_with(|| AppAcc {
                app_path: app_path.clone(),
                app_name: app_name.clone(),
                primary_pid: pid,
                active_connections: 0,
                primary_remote: "Short-lived / Closed".to_string(),
                rx_delta: 0,
                tx_delta: 0,
                pids_accounted: HashSet::new(),
                pid_ct_list: Vec::new(),
                remote_endpoints: Vec::new(),
                remote_endpoint_set: HashSet::new(),
                unattributed_public_tcp: Vec::new(),
                resolved_hostnames: Vec::new(),
                syn_sent_count: 0,
            });
            if acc.pids_accounted.insert(pid) {
                if acc.pid_ct_list.len() < 16 {
                    acc.pid_ct_list.push((pid, create_time));
                }
                acc.rx_delta = acc.rx_delta.saturating_add(pid_rx);
                acc.tx_delta = acc.tx_delta.saturating_add(pid_tx);
            }
        }

        let mut active_apps = Vec::with_capacity(by_app.len());
        let mut app_byte_deltas = Vec::with_capacity(by_app.len());
        let mut app_forensics = Vec::with_capacity(by_app.len());

        for (app_key, acc) in by_app {
            let app_path = acc.app_path;
            let is_ephemeral_pid = app_path.starts_with("PID:");
            let (session_rx, session_tx) = if is_ephemeral_pid {
                (acc.rx_delta, acc.tx_delta)
            } else {
                let totals = self
                    .session_app_totals
                    .entry(app_key.clone())
                    .or_insert((0, 0, now));
                totals.0 = totals.0.saturating_add(acc.rx_delta);
                totals.1 = totals.1.saturating_add(acc.tx_delta);
                totals.2 = now;
                (totals.0, totals.1)
            };

            let rx_bps = (acc.rx_delta as f64 / elapsed_secs) as u64;
            let tx_bps = (acc.tx_delta as f64 / elapsed_secs) as u64;
            let rule_action = app_rules.get(&app_key).copied();
            let sig = self.trust_cache.lookup(&app_path);
            let mut risk = evaluate_app_risk(&app_path, &acc.app_name, &sig, &acc.remote_endpoints);

            let is_signed = matches!(sig, SignatureStatus::Signed { .. });
            let has_external = acc
                .remote_endpoints
                .iter()
                .any(|(ip, _)| !ip.is_unspecified() && !ip.is_loopback());

            // Inspect EVERY active PID of this executable (not just `primary_pid`) so multi-instance
            // processes like powershell.exe / svchost.exe / cmd.exe cannot hide malicious instances.
            let mut sha256: Option<String> = None;
            let mut dll_sideload: Option<String> = None;
            let mut unbacked_rwx: Option<String> = None;
            let mut suspicious_cmdline: Option<String> = None;
            let mut parent_name: Option<String> = None;
            let mut suspicious_lineage: Option<String> = None;
            let mut max_cpu_percent: f32 = 0.0;
            let mut max_cpu_streak: u8 = 0;

            for &(pid, create_time) in &acc.pid_ct_list {
                if let Some(d) = self.deep_scanner.lookup_or_schedule(
                    pid,
                    create_time,
                    &app_path,
                    &acc.app_name,
                    is_signed,
                ) {
                    if sha256.is_none() {
                        sha256 = d.sha256;
                    }
                    if dll_sideload.is_none() {
                        dll_sideload = d.dll_sideload;
                    }
                    if unbacked_rwx.is_none() {
                        unbacked_rwx = d.unbacked_rwx;
                    }
                    if suspicious_cmdline.is_none() {
                        suspicious_cmdline = d.suspicious_cmdline;
                    }
                }
                let p_name = self.lineage.parent_name_of(pid);
                if parent_name.is_none() {
                    parent_name = p_name.clone();
                }
                if suspicious_lineage.is_none() {
                    suspicious_lineage = detect_suspicious_lineage(
                        &acc.app_name,
                        &app_path,
                        p_name.as_deref(),
                        has_external,
                    );
                }
                let (cpu_pct, streak) = self.cpu_tracker.sample_cpu(pid);
                if cpu_pct > max_cpu_percent {
                    max_cpu_percent = cpu_pct;
                }
                if streak > max_cpu_streak {
                    max_cpu_streak = streak;
                }
            }

            let mut active_findings = Vec::new();
            if let Some(ref reason) = suspicious_lineage {
                active_findings.push(SecurityFindingKind::SuspiciousLineage);
                risk.risk_score = risk.risk_score.saturating_add(70).min(100);
                risk.trust_level = TrustLevel::HighRisk;
                risk.risk_reasons.push(reason.clone());
            }
            if let Some(ref reason) = dll_sideload {
                active_findings.push(SecurityFindingKind::DllSideLoading);
                risk.risk_score = risk.risk_score.saturating_add(85).min(100);
                risk.trust_level = TrustLevel::HighRisk;
                risk.risk_reasons.push(reason.clone());
            }
            if let Some(ref reason) = unbacked_rwx {
                active_findings.push(SecurityFindingKind::UnbackedRwxMemory);
                risk.risk_score = risk.risk_score.saturating_add(75).min(100);
                risk.trust_level = TrustLevel::HighRisk;
                risk.risk_reasons.push(reason.clone());
            }
            if let Some(ref reason) = suspicious_cmdline {
                active_findings.push(SecurityFindingKind::SuspiciousCommandLine);
                risk.risk_score = risk.risk_score.saturating_add(85).min(100);
                risk.trust_level = TrustLevel::HighRisk;
                risk.risk_reasons.push(reason.clone());
            }

            let sha256_prefix = sha256.as_ref().map(|h| h.chars().take(16).collect());

            if !is_ephemeral_pid
                && (acc.rx_delta > 0 || acc.tx_delta > 0 || acc.active_connections > 0)
            {
                app_byte_deltas.push((
                    app_path.clone(),
                    acc.app_name.clone(),
                    acc.rx_delta,
                    acc.tx_delta,
                    acc.active_connections as u64,
                ));
            }

            let all_pids: Vec<u32> = acc.pids_accounted.into_iter().collect();
            app_forensics.push(AppForensicMeta {
                app_path: app_path.clone(),
                app_name: acc.app_name.clone(),
                primary_pid: acc.primary_pid,
                trust_level: risk.trust_level,
                sha256,
                signature: sig,
                parent_name: parent_name.clone(),
                dll_sideload,
                unbacked_rwx,
                suspicious_lineage,
                suspicious_cmdline,
                cpu_percent: max_cpu_percent,
                high_cpu_streak: max_cpu_streak,
                remote_endpoints: acc.remote_endpoints,
                unattributed_public_tcp: acc.unattributed_public_tcp,
                resolved_hostnames: acc.resolved_hostnames,
                syn_sent_count: acc.syn_sent_count,
                rx_delta: acc.rx_delta,
                tx_delta: acc.tx_delta,
                rx_bps,
                tx_bps,
                all_pids,
                signature_is_signed: is_signed,
            });

            active_apps.push(AppTrafficRow {
                app_path,
                app_name: acc.app_name,
                active_connections: acc.active_connections,
                primary_remote: if acc.primary_remote.is_empty() {
                    "Listening / Local".to_string()
                } else {
                    acc.primary_remote
                },
                rx_bps,
                tx_bps,
                session_rx_bytes: session_rx,
                session_tx_bytes: session_tx,
                rule_action,
                last_seen_unix: now_unix,
                trust_level: risk.trust_level,
                publisher: risk.publisher,
                risk_score: risk.risk_score,
                risk_reasons: risk.risk_reasons,
                sha256_prefix,
                parent_name,
                active_findings,
            });
        }

        // Default sort: highest live throughput first, then active connections, then name.
        active_apps.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps)
                .cmp(&(a.rx_bps + a.tx_bps))
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()))
        });

        MonitorTickOutput {
            total_rx_bps,
            total_tx_bps,
            active_apps,
            connections,
            raw_sockets,
            app_byte_deltas,
            app_forensics,
        }
    }

    /// Compute NIC RX/TX deltas per `InterfaceLuid` so hot-plugging/reconnecting an adapter
    /// with prior boot octets never injects a multi-gigabyte phantom traffic spike.
    fn sample_nic_deltas(&mut self) -> (u64, u64) {
        let Some(cur) = read_nic_octets_by_luid() else {
            return (0, 0);
        };
        let mut rx_sum = 0u64;
        let mut tx_sum = 0u64;
        for (&luid, &(in_oct, out_oct)) in &cur {
            if let Some(&(prev_in, prev_out)) = self.last_nic_by_luid.get(&luid) {
                rx_sum = rx_sum.saturating_add(in_oct.saturating_sub(prev_in));
                tx_sum = tx_sum.saturating_add(out_oct.saturating_sub(prev_out));
            }
        }
        self.last_nic_by_luid = cur;
        (rx_sum, tx_sum)
    }
}

impl Default for NetworkMonitor {
    fn default() -> Self {
        Self::new()
    }
}

fn query_process_create_time(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).is_ok();
        let _ = CloseHandle(handle);
        ok.then_some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
    }
}

/// Resolve `.exe` path, filename, and creation `FILETIME` for a PID.
fn query_process_image_and_ct(pid: u32) -> Option<(String, String, u64)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ct =
            if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
                ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64)
            } else {
                0
            };
        let _ = CloseHandle(handle);
        if ok.is_err() || len == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        let name = std::path::Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&path)
            .to_string();
        Some((path, name, ct))
    }
}

/// Resolve `.exe` path for a PID using `OpenProcess` + `QueryFullProcessImageNameW`.
pub fn query_process_image(pid: u32) -> Option<(String, String)> {
    query_process_image_and_ct(pid).map(|(p, n, _)| (p, n))
}

/// Read per-interface RX/TX octets keyed by `InterfaceLuid.Value` via `GetIfTable2`.
/// Falls back to non-loopback `IfOperStatusUp` NDIS interfaces if no `HardwareInterface` NIC
/// is present (e.g. certain virtualized adapters).
pub fn read_nic_octets_by_luid() -> Option<HashMap<u64, (u64, u64)>> {
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let rc = GetIfTable2(&mut table_ptr);
        if rc != NO_ERROR || table_ptr.is_null() {
            return None;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows: &[MIB_IF_ROW2] = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), num);

        let mut hw_map = HashMap::new();
        let mut fallback_map = HashMap::new();
        for row in rows {
            if row.OperStatus != IfOperStatusUp || row.Type == 24 {
                continue;
            }
            let luid = row.InterfaceLuid.Value;
            let is_hw = (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
            if is_hw {
                hw_map.insert(luid, (row.InOctets, row.OutOctets));
            } else if row.InOctets > 0 || row.OutOctets > 0 {
                fallback_map.insert(luid, (row.InOctets, row.OutOctets));
            }
        }
        FreeMibTable(table_ptr as *const _);
        Some(if !hw_map.is_empty() {
            hw_map
        } else {
            fallback_map
        })
    }
}

/// Read aggregate hardware NIC RX/TX octets via `GetIfTable2`.
pub fn read_nic_octets() -> Option<(u64, u64)> {
    let map = read_nic_octets_by_luid()?;
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    for (i, o) in map.values() {
        total_in = total_in.saturating_add(*i);
        total_out = total_out.saturating_add(*o);
    }
    Some((total_in, total_out))
}

/// Enumerate all active TCPv4, TCPv6, UDPv4, and UDPv6 sockets with owning PIDs via IP Helper API.
pub fn collect_all_sockets() -> Vec<RawSocket> {
    let mut out = Vec::with_capacity(256);
    collect_tcp4(&mut out);
    collect_tcp6(&mut out);
    collect_udp4(&mut out);
    collect_udp6(&mut out);
    out
}

fn collect_tcp4(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let rc = GetExtendedTcpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut _)
                },
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == NO_ERROR.0 && !buf.is_empty() {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    out.push(RawSocket {
                        protocol: Protocol::TcpV4,
                        local_addr: IpAddr::V4(iphelper_u32_to_ipv4(row.dwLocalAddr)),
                        local_port: iphelper_u32_to_port(row.dwLocalPort),
                        remote_addr: IpAddr::V4(iphelper_u32_to_ipv4(row.dwRemoteAddr)),
                        remote_port: iphelper_u32_to_port(row.dwRemotePort),
                        state: tcp_state_label(row.dwState),
                        pid: row.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
                buf.resize(size as usize + 2048, 0);
                size = buf.len() as u32;
            } else {
                return;
            }
        }
    }
}

fn collect_tcp6(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let rc = GetExtendedTcpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut _)
                },
                &mut size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == NO_ERROR.0 && !buf.is_empty() {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    out.push(RawSocket {
                        protocol: Protocol::TcpV6,
                        local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                        local_port: iphelper_u32_to_port(row.dwLocalPort),
                        remote_addr: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                        remote_port: iphelper_u32_to_port(row.dwRemotePort),
                        state: tcp_state_label(row.dwState),
                        pid: row.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
                buf.resize(size as usize + 2048, 0);
                size = buf.len() as u32;
            } else {
                return;
            }
        }
    }
}

fn collect_udp4(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let rc = GetExtendedUdpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut _)
                },
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc == NO_ERROR.0 && !buf.is_empty() {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    out.push(RawSocket {
                        protocol: Protocol::UdpV4,
                        local_addr: IpAddr::V4(iphelper_u32_to_ipv4(row.dwLocalAddr)),
                        local_port: iphelper_u32_to_port(row.dwLocalPort),
                        remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        remote_port: 0,
                        state: "UDP",
                        pid: row.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
                buf.resize(size as usize + 2048, 0);
                size = buf.len() as u32;
            } else {
                return;
            }
        }
    }
}

fn collect_udp6(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let rc = GetExtendedUdpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut _)
                },
                &mut size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc == NO_ERROR.0 && !buf.is_empty() {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    out.push(RawSocket {
                        protocol: Protocol::UdpV6,
                        local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                        local_port: iphelper_u32_to_port(row.dwLocalPort),
                        remote_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                        remote_port: 0,
                        state: "UDP6",
                        pid: row.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
                buf.resize(size as usize + 2048, 0);
                size = buf.len() as u32;
            } else {
                return;
            }
        }
    }
}

/// Resolve a domain name to local IPv4/IPv6 addresses using the OS resolver with a 3s timeout.
pub async fn resolve_domain_ips(domain: &str) -> Vec<IpAddr> {
    let target = format!("{}:443", domain.trim().trim_start_matches("*."));
    match tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(target)).await {
        Ok(Ok(addrs)) => {
            let mut uniq: Vec<IpAddr> = addrs.map(|sa: SocketAddr| sa.ip()).collect();
            uniq.sort();
            uniq.dedup();
            uniq
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iphelper_byte_order_conversions() {
        // 127.0.0.1 in memory is [127, 0, 0, 1] -> LE u32 0x0100_007F
        assert_eq!(
            iphelper_u32_to_ipv4(0x0100_007F),
            Ipv4Addr::new(127, 0, 0, 1)
        );
        // Port 443 (0x01BB) in network order in low 16 bits is 0xBB01
        assert_eq!(iphelper_u32_to_port(0x0000_BB01), 443);
        // Port 80 (0x0050) -> 0x5000
        assert_eq!(iphelper_u32_to_port(0x0000_5000), 80);
    }

    #[test]
    fn live_windows_iphelper_enumerates_sockets_and_nic() {
        let mut monitor = NetworkMonitor::new();
        let tick = monitor.sample(None, &HashMap::new(), crate::db::now_unix());
        assert!(
            !tick.connections.is_empty(),
            "Expected live Windows host to report active TCP/UDP sockets"
        );
        assert!(!tick.active_apps.is_empty());
        assert!(read_nic_octets().is_some());
    }
}
