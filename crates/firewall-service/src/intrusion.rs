use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use firewall_ipc::{Protocol, TrustLevel};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIpForwardTable, GetIpNetTable, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARDTABLE, MIB_IPNETTABLE,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

use crate::monitor::{iphelper_u32_to_ipv4, RawSocket};
use crate::trust::SignatureStatus;

// ============================================================================
// 1. L2 ARP Spoofing / MITM & Gateway Impersonation Detector
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub if_index: u32,
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub is_static: bool,
}

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    if mac == [0; 6] || mac == [0xFF; 6] {
        return false;
    }
    // IEEE 802 multicast/group bit (LSB of first octet)
    if (mac[0] & 0x01) != 0 {
        return false;
    }
    // Exclude enterprise VRRP (00:00:5E:00:01:xx) & Cisco HSRP (00:00:0C:07:AC:xx / 00:00:0C:9F:F0..FF)
    if mac[0] == 0x00 && mac[1] == 0x00 && mac[2] == 0x5E && mac[3] == 0x00 && mac[4] == 0x01 {
        return false;
    }
    if mac[0] == 0x00
        && mac[1] == 0x00
        && mac[2] == 0x0C
        && ((mac[3] == 0x07 && mac[4] == 0xAC) || (mac[3] == 0x9F && (mac[4] & 0xF0) == 0xF0))
    {
        return false;
    }
    true
}

fn is_inspectable_arp_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_link_local()
}

/// Collect host infrastructure IPs that must NEVER be automatically blocked in WFP:
/// active default gateways (`GetIpForwardTable`), local interface unicast IPs, and configured
/// DNS server IPs (`GetAdaptersAddresses`).
pub fn collect_protected_infrastructure_ips() -> HashSet<IpAddr> {
    let mut protected = HashSet::new();
    let (gateways, _) = collect_system_arp_and_gateways();
    for gw in gateways.values() {
        protected.insert(IpAddr::V4(*gw));
    }

    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if rc == ERROR_BUFFER_OVERFLOW.0 && size > 0 && size <= 8 * 1024 * 1024 {
            buf.resize(size as usize + 512, 0);
            size = buf.len() as u32;
            rc = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
        }
        if rc == NO_ERROR.0 {
            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let adapter = &*cur;
                let mut u = adapter.FirstUnicastAddress;
                while !u.is_null() {
                    if let Some(ip) = sockaddr_to_ip((*u).Address.lpSockaddr) {
                        protected.insert(ip);
                    }
                    u = (*u).Next;
                }
                let mut d = adapter.FirstDnsServerAddress;
                while !d.is_null() {
                    if let Some(ip) = sockaddr_to_ip((*d).Address.lpSockaddr) {
                        protected.insert(ip);
                    }
                    d = (*d).Next;
                }
                cur = adapter.Next;
            }
        }
    }

    protected
}

unsafe fn sockaddr_to_ip(
    sa: *const windows::Win32::Networking::WinSock::SOCKADDR,
) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    let family = (*sa).sa_family;
    if family == AF_INET {
        let sin = &*(sa as *const SOCKADDR_IN);
        let addr = iphelper_u32_to_ipv4(sin.sin_addr.S_un.S_addr);
        if !addr.is_unspecified() {
            return Some(IpAddr::V4(addr));
        }
    } else if family == AF_INET6 {
        let sin6 = &*(sa as *const SOCKADDR_IN6);
        let addr = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
        if !addr.is_unspecified() {
            return Some(IpAddr::V6(addr));
        }
    }
    None
}

/// Collect active IPv4 default gateways (`0.0.0.0/0`, picking the lowest-metric route per interface)
/// and unicast ARP neighbour entries using 100% User-Mode Windows IP Helper API.
pub fn collect_system_arp_and_gateways() -> (HashMap<u32, Ipv4Addr>, Vec<ArpEntry>) {
    let mut gateways_with_metric: HashMap<u32, (u32, Ipv4Addr)> = HashMap::new();
    let mut entries: Vec<ArpEntry> = Vec::new();

    unsafe {
        // 1. Default gateways via GetIpForwardTable (lowest dwForwardMetric1 wins per interface)
        let mut size: u32 = 0;
        let rc = GetIpForwardTable(None, &mut size, false);
        if (rc == ERROR_INSUFFICIENT_BUFFER.0 || rc == NO_ERROR.0) && size > 0 {
            let mut buf = vec![0u8; size as usize + 512];
            size = buf.len() as u32;
            if GetIpForwardTable(
                Some(buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE),
                &mut size,
                false,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    if row.dwForwardDest == 0 && row.dwForwardMask == 0 && row.dwForwardNextHop != 0
                    {
                        let gw = iphelper_u32_to_ipv4(row.dwForwardNextHop);
                        if is_inspectable_arp_ipv4(gw) {
                            let metric = row.dwForwardMetric1;
                            gateways_with_metric
                                .entry(row.dwForwardIfIndex)
                                .and_modify(|e| {
                                    if metric < e.0 {
                                        *e = (metric, gw);
                                    }
                                })
                                .or_insert((metric, gw));
                        }
                    }
                }
            }
        }

        // 2. ARP Neighbour table via GetIpNetTable
        let mut net_size: u32 = 0;
        let rc = GetIpNetTable(None, &mut net_size, false);
        if (rc == ERROR_INSUFFICIENT_BUFFER.0 || rc == NO_ERROR.0) && net_size > 0 {
            let mut buf = vec![0u8; net_size as usize + 512];
            net_size = buf.len() as u32;
            if GetIpNetTable(
                Some(buf.as_mut_ptr() as *mut MIB_IPNETTABLE),
                &mut net_size,
                false,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_IPNETTABLE);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let dw_type = row.Anonymous.dwType;
                    // 3 = MIB_IPNET_TYPE_DYNAMIC, 4 = MIB_IPNET_TYPE_STATIC
                    if dw_type != 3 && dw_type != 4 {
                        continue;
                    }
                    if row.dwPhysAddrLen != 6 {
                        continue;
                    }
                    let mac = [
                        row.bPhysAddr[0],
                        row.bPhysAddr[1],
                        row.bPhysAddr[2],
                        row.bPhysAddr[3],
                        row.bPhysAddr[4],
                        row.bPhysAddr[5],
                    ];
                    let ip = iphelper_u32_to_ipv4(row.dwAddr);
                    if is_inspectable_arp_ipv4(ip) && is_valid_unicast_mac(mac) {
                        entries.push(ArpEntry {
                            if_index: row.dwIndex,
                            ip,
                            mac,
                            is_static: dw_type == 4,
                        });
                    }
                }
            }
        }
    }

    let gateways: HashMap<u32, Ipv4Addr> = gateways_with_metric
        .into_iter()
        .map(|(if_idx, (_, gw))| (if_idx, gw))
        .collect();
    (gateways, entries)
}

#[derive(Default)]
pub struct ArpSpoofDetector {
    known_gateway_mac: HashMap<(u32, Ipv4Addr), [u8; 6]>,
    last_gateway_ip: HashMap<u32, Ipv4Addr>,
    cooldown: HashMap<(u32, [u8; 6]), i64>,
    last_poll_unix: i64,
    last_inspect_unix: i64,
}

impl ArpSpoofDetector {
    /// Poll the host ARP & routing tables at most once every 2 seconds.
    pub fn poll_host_arp(&mut self, now_unix: i64) -> Vec<(String, String)> {
        if now_unix.saturating_sub(self.last_poll_unix) < 2 {
            return Vec::new();
        }
        self.last_poll_unix = now_unix;
        let (gateways, entries) = collect_system_arp_and_gateways();
        self.inspect_snapshot(now_unix, &gateways, &entries)
    }

    /// Inspect an ARP snapshot for Gateway MAC Flips and Gateway/Multi-Host MAC Collisions.
    /// Returns `(target_summary, detail)` pairs.
    pub fn inspect_snapshot(
        &mut self,
        now_unix: i64,
        gateways: &HashMap<u32, Ipv4Addr>,
        entries: &[ArpEntry],
    ) -> Vec<(String, String)> {
        let mut alerts = Vec::new();

        // Reset baselines cleanly after sleep/Wi-Fi roam (> 300s gap) or gateway IP change.
        let roamed_after_gap =
            self.last_inspect_unix > 0 && now_unix.saturating_sub(self.last_inspect_unix) > 300;
        self.last_inspect_unix = now_unix;
        if roamed_after_gap {
            self.known_gateway_mac.clear();
            self.last_gateway_ip.clear();
        }
        for (&if_idx, &gw_ip) in gateways {
            if let Some(&prev_gw) = self.last_gateway_ip.get(&if_idx) {
                if prev_gw != gw_ip {
                    self.known_gateway_mac.remove(&(if_idx, prev_gw));
                }
            }
            self.last_gateway_ip.insert(if_idx, gw_ip);
        }

        // Group distinct IPs per (if_index, unicast_mac)
        let mut by_if_mac: HashMap<(u32, [u8; 6]), Vec<Ipv4Addr>> = HashMap::new();
        for e in entries {
            if !is_inspectable_arp_ipv4(e.ip) || !is_valid_unicast_mac(e.mac) {
                continue;
            }
            let list = by_if_mac.entry((e.if_index, e.mac)).or_default();
            if !list.contains(&e.ip) {
                list.push(e.ip);
            }

            // Rule A: Gateway MAC Flip detection (only update baseline when emitting an alert so
            // recovery back to the genuine router MAC during cooldown doesn't poison the baseline).
            if gateways.get(&e.if_index) == Some(&e.ip) {
                let key = (e.if_index, e.ip);
                if let Some(&prev_mac) = self.known_gateway_mac.get(&key) {
                    if prev_mac != e.mac {
                        let last = self
                            .cooldown
                            .get(&(e.if_index, e.mac))
                            .copied()
                            .unwrap_or(0);
                        if now_unix.saturating_sub(last) >= 300 {
                            self.known_gateway_mac.insert(key, e.mac);
                            self.cooldown.insert((e.if_index, e.mac), now_unix);
                            alerts.push((
                                format!("Gateway {}", e.ip),
                                format!(
                                    "ARP Spoofing / MITM: Default gateway {} changed MAC {} -> {}",
                                    e.ip,
                                    format_mac(prev_mac),
                                    format_mac(e.mac)
                                ),
                            ));
                        }
                    }
                } else {
                    self.known_gateway_mac.insert(key, e.mac);
                }
            }
        }

        // Rule B: Gateway MAC Impersonation or >= 3 distinct LAN IPs collapsing onto 1 unicast MAC
        for ((if_idx, mac), ips) in by_if_mac {
            if ips.len() < 2 {
                continue;
            }
            let gw_involved = gateways.get(&if_idx).is_some_and(|gw| ips.contains(gw));
            if gw_involved || ips.len() >= 3 {
                let last = self.cooldown.get(&(if_idx, mac)).copied().unwrap_or(0);
                if now_unix.saturating_sub(last) >= 300 {
                    self.cooldown.insert((if_idx, mac), now_unix);
                    let ip_list: Vec<String> =
                        ips.iter().take(4).map(|ip| ip.to_string()).collect();
                    let joined = ip_list.join(", ");
                    if gw_involved {
                        let gw = gateways[&if_idx];
                        alerts.push((
                            format!("Gateway {gw} / {}", format_mac(mac)),
                            format!(
                                "ARP Spoofing / MITM: Gateway {gw} shares MAC {} with LAN host(s) [{joined}]",
                                format_mac(mac)
                            ),
                        ));
                    } else {
                        alerts.push((
                            format!("ARP MAC {}", format_mac(mac)),
                            format!(
                                "ARP Spoofing / MITM: {} LAN IPs [{joined}] mapped to identical MAC {}",
                                ips.len(),
                                format_mac(mac)
                            ),
                        ));
                    }
                }
            }
        }

        alerts
    }

    /// Periodic housekeeping to bound cooldown map over multi-day uptime.
    pub fn prune(&mut self, now_unix: i64) {
        self.cooldown
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 900);
        if self.cooldown.len() > 2048 {
            self.cooldown.clear();
        }
    }
}

// ============================================================================
// 2. Inbound Port-Sweep, SYN-Flood & Brute-Force Intrusion Detector
// ============================================================================

const SENSITIVE_INBOUND_PORTS: &[u16] = &[
    21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986,
];

#[derive(Debug, Clone)]
pub struct InboundAlert {
    pub attacker_ip: IpAddr,
    pub victim_pid: u32,
    pub target_summary: String,
    pub detail: String,
    /// `true` when triggered solely by unauthenticated half-open `SYN_RCVD` packets
    /// (spoofable source IP — must raise a warning without blindly auto-blocking).
    pub syn_only: bool,
}

#[derive(Default)]
struct InboundWindow {
    window_start: i64,
    probed_local_ports: HashSet<u16>,
    sensitive_attempts: HashMap<u16, HashSet<u16>>, // local_port -> set of remote_ports
    last_alert: i64,
}

#[derive(Default)]
pub struct InboundAttackDetector {
    windows: HashMap<IpAddr, InboundWindow>,
}

impl InboundAttackDetector {
    /// Detect inbound vertical port sweeps, half-open `SYN_RCVD` floods, and rapid brute-force bursts
    /// targeting this host's active `LISTEN` ports.
    pub fn inspect_sockets(&mut self, now_unix: i64, sockets: &[RawSocket]) -> Vec<InboundAlert> {
        let mut listen_set: HashSet<(u32, u16)> = HashSet::new();
        for s in sockets {
            if s.state == "LISTEN" && matches!(s.protocol, Protocol::TcpV4 | Protocol::TcpV6) {
                listen_set.insert((s.pid, s.local_port));
            }
        }

        let mut syn_rcvd_counts: HashMap<IpAddr, (u32, u32, u16)> = HashMap::new(); // ip -> (count, pid, local_port)
        let mut victim_by_ip: HashMap<IpAddr, u32> = HashMap::new();

        for s in sockets {
            if !matches!(s.protocol, Protocol::TcpV4 | Protocol::TcpV6)
                || s.remote_addr.is_unspecified()
                || s.remote_addr.is_loopback()
                || matches!(
                    s.state,
                    "LISTEN"
                        | "TIME_WAIT"
                        | "CLOSE_WAIT"
                        | "FIN_WAIT1"
                        | "FIN_WAIT2"
                        | "CLOSING"
                        | "LAST_ACK"
                        | "CLOSED"
                )
            {
                continue;
            }
            let is_syn_rcvd = s.state == "SYN_RCVD";
            let is_inbound = is_syn_rcvd || listen_set.contains(&(s.pid, s.local_port));
            if !is_inbound {
                continue;
            }

            victim_by_ip.entry(s.remote_addr).or_insert(s.pid);

            if is_syn_rcvd {
                let entry =
                    syn_rcvd_counts
                        .entry(s.remote_addr)
                        .or_insert((0, s.pid, s.local_port));
                entry.0 = entry.0.saturating_add(1);
            }

            // Cap tracked remote IPs to prevent spoofed-SYN OOM on LocalSystem.
            if !self.windows.contains_key(&s.remote_addr) && self.windows.len() >= 4096 {
                self.windows
                    .retain(|_, w| now_unix.saturating_sub(w.window_start) <= 120);
                if self.windows.len() >= 4096 {
                    continue;
                }
            }

            let win = self
                .windows
                .entry(s.remote_addr)
                .or_insert_with(|| InboundWindow {
                    window_start: now_unix,
                    ..Default::default()
                });
            if now_unix.saturating_sub(win.window_start) > 15 {
                win.window_start = now_unix;
                win.probed_local_ports.clear();
                win.sensitive_attempts.clear();
            }

            // Only count completed handshakes (`!is_syn_rcvd`) toward port sweep & brute-force,
            // preventing spoofed SYN packets from auto-blocking legitimate peers.
            if !is_syn_rcvd {
                win.probed_local_ports.insert(s.local_port);
                if SENSITIVE_INBOUND_PORTS.contains(&s.local_port) && s.remote_port != 0 {
                    win.sensitive_attempts
                        .entry(s.local_port)
                        .or_default()
                        .insert(s.remote_port);
                }
            }
        }

        let mut alerts = Vec::new();
        let active_ips: Vec<IpAddr> = victim_by_ip.keys().copied().collect();

        for ip in active_ips {
            let victim_pid = victim_by_ip.get(&ip).copied().unwrap_or(0);
            let Some(win) = self.windows.get_mut(&ip) else {
                continue;
            };
            if now_unix.saturating_sub(win.last_alert) < 120 {
                continue;
            }

            // 1. Half-open SYN_RCVD flood (flagged as `syn_only: true` so engine alerts without
            // auto-blocking a trivially spoofable gateway/DNS source IP).
            if let Some(&(syn_cnt, syn_pid, syn_port)) = syn_rcvd_counts.get(&ip) {
                if syn_cnt >= 8 {
                    win.last_alert = now_unix;
                    alerts.push(InboundAlert {
                        attacker_ip: ip,
                        victim_pid: syn_pid,
                        target_summary: ip.to_string(),
                        detail: format!(
                            "Inbound SYN flood from {ip}: {syn_cnt} half-open SYN_RCVD sockets on local port {syn_port}"
                        ),
                        syn_only: true,
                    });
                    continue;
                }
            }

            // 2. Vertical port sweep against this host's listening ports
            if win.probed_local_ports.len() >= 4 {
                let count = win.probed_local_ports.len();
                win.last_alert = now_unix;
                alerts.push(InboundAlert {
                    attacker_ip: ip,
                    victim_pid,
                    target_summary: ip.to_string(),
                    detail: format!(
                        "Inbound port scan from {ip}: probed {count} local listening ports within 15s"
                    ),
                    syn_only: false,
                });
                continue;
            }

            // 3. Rapid brute-force burst against sensitive management/service port
            if let Some((&port, attempts)) = win
                .sensitive_attempts
                .iter()
                .find(|(_, set)| set.len() >= 12)
            {
                let cnt = attempts.len();
                win.last_alert = now_unix;
                alerts.push(InboundAlert {
                    attacker_ip: ip,
                    victim_pid,
                    target_summary: ip.to_string(),
                    detail: format!(
                        "Inbound brute-force burst from {ip} on port {port}: {cnt} rapid sessions in 15s"
                    ),
                    syn_only: false,
                });
            }
        }

        alerts
    }

    /// Periodic housekeeping to evict stale remote IP windows.
    pub fn prune(&mut self, now_unix: i64) {
        self.windows
            .retain(|_, w| now_unix.saturating_sub(w.window_start) <= 300);
        if self.windows.len() > 4096 {
            self.windows.clear();
        }
    }
}

// ============================================================================
// 3. Wildcard Bind-Shell & High-Risk Listener Exposure Detector
// ============================================================================

const BIND_SHELL_BINS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "nc.exe",
    "ncat.exe",
    "socat.exe",
];

const BACKDOOR_LISTEN_PORTS: &[u16] = &[12345, 31337, 54321];
const DEV_OR_DUAL_USE_PORTS: &[u16] = &[1337, 4444, 5555, 6666, 6667];

#[derive(Debug, Clone)]
pub struct ListenerAlert {
    pub pid: u32,
    pub app_path: String,
    pub app_name: String,
    pub severity: TrustLevel,
    pub target: String,
    pub detail: String,
}

#[derive(Default)]
pub struct ListenerExposureAnalyzer {
    cooldown: HashMap<(String, u16), i64>,
}

impl ListenerExposureAnalyzer {
    /// Inspect non-loopback `LISTEN` sockets for bind-shell LOLBins, backdoor ports,
    /// or unsigned executables running from risky Temp/Downloads/Public folders.
    pub fn inspect_wildcard_listeners(
        &mut self,
        now_unix: i64,
        sockets: &[RawSocket],
        app_by_pid: &HashMap<u32, (String, String, TrustLevel)>,
    ) -> Vec<ListenerAlert> {
        let mut out = Vec::new();
        for s in sockets {
            if s.state != "LISTEN" || s.pid <= 4 || s.local_addr.is_loopback() {
                continue;
            }
            let Some((app_path, app_name, trust)) = app_by_pid.get(&s.pid) else {
                continue;
            };
            let path_lower = app_path.to_lowercase();
            let name_lower = app_name.to_lowercase();

            let in_risky_dir = path_lower.contains(r"\appdata\local\temp\")
                || path_lower.contains(r"\windows\temp\")
                || path_lower.contains(r"\downloads\")
                || path_lower.contains(r"\users\public\")
                || path_lower.contains(r"\$recycle.bin\");
            let is_shell_bin = BIND_SHELL_BINS.iter().any(|&b| b == name_lower);
            let is_backdoor_port = *trust != TrustLevel::SystemTrusted
                && (BACKDOOR_LISTEN_PORTS.contains(&s.local_port)
                    || (DEV_OR_DUAL_USE_PORTS.contains(&s.local_port)
                        && (is_shell_bin || in_risky_dir)));
            let is_untrusted_temp_listener = in_risky_dir && trust.is_risky_or_unsigned();

            if !is_shell_bin && !is_backdoor_port && !is_untrusted_temp_listener {
                continue;
            }

            let key = (path_lower, s.local_port);
            let last = self.cooldown.get(&key).copied().unwrap_or(0);
            if now_unix.saturating_sub(last) < 300 {
                continue;
            }
            self.cooldown.insert(key, now_unix);

            let detail = if is_shell_bin {
                format!(
                    "Suspicious bind-shell listener: shell/LOLBin {app_name} listening on {}:{}",
                    s.local_addr, s.local_port
                )
            } else if is_backdoor_port {
                format!(
                    "Suspicious backdoor-port listener: {app_name} listening on {}:{}",
                    s.local_addr, s.local_port
                )
            } else {
                format!(
                    "Untrusted Temp/Downloads binary {app_name} exposing network listener on {}:{}",
                    s.local_addr, s.local_port
                )
            };

            out.push(ListenerAlert {
                pid: s.pid,
                app_path: app_path.clone(),
                app_name: app_name.clone(),
                severity: TrustLevel::HighRisk,
                target: format!("{}:{}", s.local_addr, s.local_port),
                detail,
            });
        }
        out
    }

    /// Periodic housekeeping to bound listener cooldown map over multi-day uptime.
    pub fn prune(&mut self, now_unix: i64) {
        self.cooldown
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 900);
        if self.cooldown.len() > 2048 {
            self.cooldown.clear();
        }
    }
}

// ============================================================================
// 4. IDN Punycode Homograph & Damerau-Levenshtein Brand Typosquatting Detector
// ============================================================================

const MULTI_PART_TLDS: &[&str] = &[
    "com.vn",
    "net.vn",
    "org.vn",
    "gov.vn",
    "edu.vn",
    "int.vn",
    "ac.vn",
    "biz.vn",
    "info.vn",
    "name.vn",
    "pro.vn",
    "health.vn",
    "co.uk",
    "org.uk",
    "me.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "co.kr",
    "or.kr",
    "com.sg",
    "edu.sg",
    "gov.sg",
    "com.my",
    "co.id",
    "ac.id",
    "go.id",
    "com.tw",
    "org.tw",
    "edu.tw",
    "gov.tw",
    "com.hk",
    "edu.hk",
    "gov.hk",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "co.in",
    "net.in",
    "org.in",
    "gov.in",
    "ac.in",
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "com.mx",
    "gob.mx",
    "co.za",
    "org.za",
    "gov.za",
    "co.nz",
    "org.nz",
    "govt.nz",
    "com.tr",
    "gov.tr",
    "com.ph",
    "co.th",
    "in.th",
    "ac.th",
    "go.th",
];

/// True when `suffix` is a known 2-level public suffix (e.g. `"com.vn"`, `"co.uk"`).
pub fn is_multi_part_tld(suffix: &str) -> bool {
    let clean = suffix.trim().trim_matches('.').to_lowercase();
    MULTI_PART_TLDS.contains(&clean.as_str())
}

/// Legitimate distinct SLDs that sit at edit distance 1 from a protected brand (e.g. real
/// Vietnamese/regional banks or open-source projects) and must never trigger typosquatting FPs.
const LEGITIMATE_DISTINCT_SLDS: &[&str] = &[
    "abbank",
    "lpbank",
    "hdbank",
    "ocbbank",
    "seabank",
    "vibbank",
    "shinhanbank",
    "baovietbank",
    "vietabank",
    "vietbank",
    "pgbank",
    "gpbank",
    "pvcombank",
    "namabank",
    "bacabank",
    "kienlongbank",
    "saigonbank",
    "upbank",
    "mybank",
    "openal",
    "openui",
];

const PROTECTED_BRANDS: &[(&str, &[&str])] = &[
    (
        "microsoft",
        &[
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "office.com",
            "windows.com",
            "azure.com",
        ],
    ),
    ("windowsupdate", &["windowsupdate.com", "microsoft.com"]),
    (
        "google",
        &[
            "google.com",
            "google.com.vn",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
        ],
    ),
    (
        "github",
        &[
            "github.com",
            "github.io",
            "githubusercontent.com",
            "githubassets.com",
        ],
    ),
    ("apple", &["apple.com", "icloud.com", "cdn-apple.com"]),
    ("paypal", &["paypal.com", "paypalobjects.com"]),
    ("amazon", &["amazon.com", "amazonaws.com", "cloudfront.net"]),
    (
        "cloudflare",
        &[
            "cloudflare.com",
            "cloudflare-dns.com",
            "cloudflareinsights.com",
        ],
    ),
    ("openai", &["openai.com", "chatgpt.com", "oaistatic.com"]),
    ("telegram", &["telegram.org", "t.me", "tdesktop.com"]),
    (
        "discord",
        &[
            "discord.com",
            "discordapp.com",
            "discord.gg",
            "discord.media",
        ],
    ),
    (
        "steampowered",
        &["steampowered.com", "steamcommunity.com", "steamstatic.com"],
    ),
    ("facebook", &["facebook.com", "fbcdn.net", "fb.com"]),
    ("binance", &["binance.com", "bnbstatic.com"]),
    ("vietcombank", &["vietcombank.com.vn"]),
    ("techcombank", &["techcombank.com", "techcombank.com.vn"]),
    ("vpbank", &["vpbank.com.vn"]),
    ("mbbank", &["mbbank.com.vn"]),
    ("tpbank", &["tpbank.vn"]),
    ("vietinbank", &["vietinbank.vn"]),
    ("agribank", &["agribank.com.vn"]),
    ("sacombank", &["sacombank.com.vn"]),
    ("zalopay", &["zalopay.vn"]),
];

/// Offline RFC 3492 Punycode decoder for `xn--` IDN labels.
pub fn decode_punycode_label(label: &str) -> Option<String> {
    let input = label.strip_prefix("xn--")?;
    if input.is_empty() {
        return None;
    }
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    let mut output: Vec<char> = Vec::new();
    let mut idx = 0usize;
    if let Some(delim) = input.rfind('-') {
        for c in input[..delim].chars() {
            if !c.is_ascii() {
                return None;
            }
            output.push(c);
        }
        idx = delim + 1;
    }

    let bytes = input.as_bytes();
    let mut n: u32 = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias: u32 = INITIAL_BIAS;

    while idx < bytes.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k: u32 = BASE;
        loop {
            if idx >= bytes.len() {
                return None;
            }
            let b = bytes[idx];
            idx += 1;
            let digit = match b {
                b'a'..=b'z' => (b - b'a') as u32,
                b'A'..=b'Z' => (b - b'A') as u32,
                b'0'..=b'9' => (b - b'0') as u32 + 26,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let out_len = (output.len() + 1) as u32;
        bias = {
            let mut delta = if old_i == 0 {
                (i - old_i) / DAMP
            } else {
                (i - old_i) / 2
            };
            delta += delta / out_len;
            let mut k_b = 0;
            while delta > ((BASE - TMIN) * TMAX) / 2 {
                delta /= BASE - TMIN;
                k_b += BASE;
            }
            k_b + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
        };
        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let ch = char::from_u32(n)?;
        output.insert(i as usize, ch);
        i += 1;
    }

    Some(output.into_iter().collect())
}

fn confusable_skeleton(s: &str) -> String {
    let mut mapped = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = match ch {
            // Cyrillic & Greek visual homoglyphs -> ASCII
            '\u{0430}' | '\u{03B1}' | '\u{00E0}'..='\u{00E5}' => 'a',
            '\u{0435}' | '\u{03B5}' | '\u{00E8}'..='\u{00EB}' => 'e',
            '\u{0456}' | '\u{04CF}' | '\u{03B9}' | '\u{00EC}'..='\u{00EF}' | '1' | '|' => 'i',
            '\u{043E}' | '\u{03BF}' | '\u{00F2}'..='\u{00F6}' | '0' => 'o',
            '\u{0440}' | '\u{03C1}' => 'p',
            '\u{0441}' | '\u{03F2}' => 'c',
            '\u{0443}' | '\u{03C5}' => 'y',
            '\u{0445}' | '\u{03C7}' => 'x',
            '\u{0455}' => 's',
            '\u{04BB}' => 'h',
            '\u{043A}' | '\u{03BA}' => 'k',
            '\u{043C}' => 'm',
            '\u{043D}' => 'h',
            '\u{0442}' => 't',
            '\u{03BD}' => 'v',
            other => other.to_ascii_lowercase(),
        };
        mapped.push(c);
    }
    mapped
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("cl", "d")
}

/// Extract `(registrable_domain, sld_label)` while respecting common 2-level ccTLDs (e.g. `.com.vn`).
pub fn extract_registrable_and_sld(domain: &str) -> Option<(String, String)> {
    let clean = domain.trim().trim_matches('.').to_lowercase();
    let parts: Vec<&str> = clean.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    if parts.len() >= 3 {
        let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if MULTI_PART_TLDS.contains(&last_two.as_str()) {
            let sld = parts[parts.len() - 3].to_string();
            let reg = format!("{sld}.{last_two}");
            return Some((reg, sld));
        }
    }
    let sld = parts[parts.len() - 2].to_string();
    let reg = format!("{sld}.{}", parts[parts.len() - 1]);
    Some((reg, sld))
}

/// Optimal String Alignment (Damerau-Levenshtein) edit distance supporting adjacent transpositions.
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let n = a.len();
    let m = b.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in dp.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(m + 1) {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[n][m]
}

#[derive(Default)]
pub struct HomographAnalyzer {
    cooldown: HashMap<(u32, String), i64>,
}

impl HomographAnalyzer {
    /// Inspect a domain for IDN Punycode (`xn--`) homographs, visual-digraph lookalikes (`rn`->`m`, `0`->`o`),
    /// and Damerau-Levenshtein ($d \le 1$) brand typosquatting.
    pub fn inspect_domain(
        &mut self,
        now_unix: i64,
        pid: u32,
        domain: &str,
    ) -> Option<(TrustLevel, String)> {
        let (reg, sld) = extract_registrable_and_sld(domain)?;

        // Immediate pass for official brand domains & known legitimate distinct SLDs.
        for &(_, officials) in PROTECTED_BRANDS {
            if officials.iter().any(|&o| reg == o) {
                return None;
            }
        }
        if LEGITIMATE_DISTINCT_SLDS.contains(&sld.as_str()) {
            return None;
        }

        let is_punycode = sld.starts_with("xn--");
        let decoded = if is_punycode {
            decode_punycode_label(&sld)?
        } else {
            sld.clone()
        };
        let skeleton = confusable_skeleton(&decoded);
        let has_confusable_cue = is_punycode
            || sld.bytes().any(|b| matches!(b, b'0' | b'1' | b'|'))
            || sld.contains("rn")
            || sld.contains("vv")
            || sld.contains("cl");
        let skeleton_l = skeleton.replace(['1', 'i'], "l");

        for &(brand, _) in PROTECTED_BRANDS {
            let brand_skeleton = confusable_skeleton(brand);
            let brand_l = brand_skeleton.replace('i', "l");

            // 1. IDN Punycode homograph impersonating a protected brand (including 5-letter `apple`)
            if is_punycode {
                let dist = damerau_levenshtein(&skeleton, &brand_skeleton);
                if skeleton == brand_skeleton || dist <= 1 {
                    return self.emit_if_cooled(
                        now_unix,
                        pid,
                        &reg,
                        TrustLevel::HighRisk,
                        format!(
                            "Phishing IDN Punycode homograph '{reg}' (decodes to '{decoded}', impersonates '{brand}')"
                        ),
                    );
                }
                continue;
            }

            // 2. Visual homoglyph / digraph match (e.g. `rnicrosoft.com`, `paypa1.com`, `micr0soft.com`)
            // Only fold plain ASCII `'l'` == `'i'` when a confusable cue (digit/digraph) is present,
            // avoiding false positives on normal English words like `openal.org`.
            let visual_match =
                skeleton == brand_skeleton || (has_confusable_cue && skeleton_l == brand_l);
            if visual_match && sld != brand {
                return self.emit_if_cooled(
                    now_unix,
                    pid,
                    &reg,
                    TrustLevel::HighRisk,
                    format!("Phishing homoglyph domain '{reg}' visually impersonating '{brand}'"),
                );
            }

            // 3. Damerau-Levenshtein distance == 1 typosquatting for brands of length >= 6
            if brand.len() >= 6 && sld.len().abs_diff(brand.len()) <= 1 {
                let dist = damerau_levenshtein(&sld, brand);
                if dist == 1 {
                    return self.emit_if_cooled(
                        now_unix,
                        pid,
                        &reg,
                        TrustLevel::Suspicious,
                        format!(
                            "Phishing typosquatting domain '{reg}' (edit distance=1 from '{brand}')"
                        ),
                    );
                }
            }
        }

        None
    }

    /// Periodic housekeeping to bound cooldown map over multi-day uptime.
    pub fn prune(&mut self, now_unix: i64) {
        self.cooldown
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 900);
        if self.cooldown.len() > 8192 {
            self.cooldown.clear();
        }
    }

    fn emit_if_cooled(
        &mut self,
        now_unix: i64,
        pid: u32,
        reg: &str,
        sev: TrustLevel,
        msg: String,
    ) -> Option<(TrustLevel, String)> {
        let key = (pid, reg.to_string());
        let last = self.cooldown.get(&key).copied().unwrap_or(0);
        if now_unix.saturating_sub(last) < 300 {
            return None;
        }
        self.cooldown.insert(key, now_unix);
        Some((sev, msg))
    }
}

// ============================================================================
// 5. Direct-to-IP (No-DNS) C2, Botnet Fan-Out & Cross-Domain Cryptojacking
// ============================================================================

const KNOWN_BROWSERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
];

const STRATUM_PORTS: &[u16] = &[3333, 5555, 7777, 8888, 9999, 14433, 14444, 45560, 45700];

const MINING_POOL_PATTERNS: &[&str] = &[
    "stratum.",
    "xmrpool",
    "supportxmr",
    "nanopool.org",
    "herominers.com",
    "2miners.com",
    "minexmr",
    "c3pool",
    "hashvault.pro",
    "unmineable.com",
    "f2pool.com",
    "ethermine.org",
    "nicehash.com",
    "kryptex.network",
];

pub fn is_global_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !is_cgnat
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xfe00) != 0xfc00
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

fn subnet_bucket(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            u64::from(u32::from_be_bytes([a, b, c, 0]))
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            ((seg[0] as u64) << 48) | ((seg[1] as u64) << 32) | ((seg[2] as u64) << 16)
        }
    }
}

#[derive(Default)]
struct FanoutWindow {
    window_start: i64,
    public_subnets: HashSet<u64>,
    last_alert: i64,
}

#[derive(Default)]
pub struct C2EvasionAndMinerAnalyzer {
    known_dns_ips: HashMap<IpAddr, i64>,
    direct_ip_cooldown: HashMap<(String, IpAddr), i64>,
    fanout: HashMap<String, FanoutWindow>,
    miner_cooldown: HashMap<String, i64>,
}

impl C2EvasionAndMinerAnalyzer {
    /// Record IPs resolved legitimately via DNS-Client ETW or domain rules (TTL 3600s, hard cap 8192).
    pub fn record_dns_resolution(&mut self, now_unix: i64, ips: &[IpAddr]) {
        if self.known_dns_ips.len() > 8192 {
            self.known_dns_ips
                .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 3600);
            if self.known_dns_ips.len() > 8192 {
                self.known_dns_ips.clear();
            }
        }
        for &ip in ips {
            if !ip.is_unspecified() {
                self.known_dns_ips.insert(ip, now_unix);
            }
        }
    }

    /// Periodic housekeeping across all maps to prevent unbounded growth over multi-day uptime.
    pub fn prune(&mut self, now_unix: i64) {
        self.known_dns_ips
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 3600);
        self.direct_ip_cooldown
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 900);
        self.fanout
            .retain(|_, w| now_unix.saturating_sub(w.window_start) <= 300);
        self.miner_cooldown
            .retain(|_, &mut ts| now_unix.saturating_sub(ts) <= 900);
        if self.direct_ip_cooldown.len() > 4096 {
            self.direct_ip_cooldown.clear();
        }
        if self.fanout.len() > 4096 {
            self.fanout.clear();
        }
        if self.miner_cooldown.len() > 2048 {
            self.miner_cooldown.clear();
        }
    }

    /// Detect Direct-to-IP (No-DNS) raw public TCP connections from unsigned/risky processes,
    /// or from signed non-browser apps with corroborated risk signals when `monitor_signed_apps` is enabled.
    #[allow(clippy::too_many_arguments)]
    pub fn check_direct_ip_c2(
        &mut self,
        now_unix: i64,
        app_path: &str,
        app_name: &str,
        trust_level: TrustLevel,
        monitor_signed_apps: bool,
        has_corroborating_signal: bool,
        unattributed_public_tcp: &[(IpAddr, u16)],
    ) -> Option<(String, String)> {
        let is_browser = KNOWN_BROWSERS
            .iter()
            .any(|&b| b == app_name.to_lowercase().as_str());
        let signed_corroborated = monitor_signed_apps
            && trust_level == TrustLevel::VerifiedPublisher
            && has_corroborating_signal
            && !is_browser;
        if !trust_level.is_risky_or_unsigned() && !signed_corroborated {
            return None;
        }
        let app_key = app_path.to_lowercase();
        for &(ip, port) in unattributed_public_tcp {
            if matches!(port, 0 | 53 | 123 | 853) || !is_global_public_ip(ip) {
                continue;
            }
            let was_dns_resolved = self
                .known_dns_ips
                .get(&ip)
                .is_some_and(|&ts| now_unix.saturating_sub(ts) <= 3600);
            if was_dns_resolved {
                continue;
            }
            let last = self
                .direct_ip_cooldown
                .get(&(app_key.clone(), ip))
                .copied()
                .unwrap_or(0);
            if now_unix.saturating_sub(last) >= 300 {
                self.direct_ip_cooldown.insert((app_key, ip), now_unix);
                let msg = if signed_corroborated {
                    format!(
                        "Direct-to-IP C2 (signed app with corroborated risk): connected to raw public IP {ip}:{port} with no DNS or PTR record"
                    )
                } else {
                    format!(
                        "Direct-to-IP C2 evasion: untrusted process connected to raw public IP {ip}:{port} with no DNS or PTR record"
                    )
                };
                return Some((format!("{ip}:{port}"), msg));
            }
        }
        None
    }

    /// Detect outbound botnet/scanner fan-out (>= 16 distinct public /24 subnets in 20s)
    /// or half-open `SYN_SENT` connection storms (>= 10 concurrent `SYN_SENT` sockets).
    pub fn check_botnet_fanout(
        &mut self,
        now_unix: i64,
        app_path: &str,
        app_name: &str,
        trust_level: TrustLevel,
        remote_endpoints: &[(IpAddr, u16)],
        syn_sent_count: u32,
    ) -> Option<String> {
        let app_key = app_path.to_lowercase();
        let name_lower = app_name.to_lowercase();
        if app_key == "system" || app_key == "system idle process" {
            return None;
        }

        let win = self.fanout.entry(app_key).or_insert_with(|| FanoutWindow {
            window_start: now_unix,
            ..Default::default()
        });
        if now_unix.saturating_sub(win.window_start) > 20 {
            win.window_start = now_unix;
            win.public_subnets.clear();
        }
        for &(ip, port) in remote_endpoints {
            if port != 0 && is_global_public_ip(ip) {
                win.public_subnets.insert(subnet_bucket(ip));
            }
        }

        if now_unix.saturating_sub(win.last_alert) < 120 {
            return None;
        }

        let is_browser =
            KNOWN_BROWSERS.iter().any(|&b| b == name_lower) && !trust_level.is_risky_or_unsigned();

        if !is_browser && syn_sent_count >= 10 {
            win.last_alert = now_unix;
            return Some(format!(
                "Outbound SYN_SENT connection storm: {syn_sent_count} concurrent half-open attempts ({} public subnets in 20s)",
                win.public_subnets.len()
            ));
        }

        if !is_browser && win.public_subnets.len() >= 16 {
            let cnt = win.public_subnets.len();
            win.last_alert = now_unix;
            return Some(format!(
                "Outbound botnet/scanner fan-out: contacted {cnt} distinct external /24 subnets within 20s"
            ));
        }

        None
    }

    /// Check a DNS query or reverse-DNS hostname for known Stratum cryptomining pool indicators.
    pub fn check_mining_domain(
        &mut self,
        now_unix: i64,
        app_path: &str,
        domain: &str,
    ) -> Option<String> {
        let lower = domain.trim().trim_end_matches('.').to_lowercase();
        if !MINING_POOL_PATTERNS.iter().any(|&p| lower.contains(p)) {
            return None;
        }
        let key = format!("dom:{}:{lower}", app_path.to_lowercase());
        let last = self.miner_cooldown.get(&key).copied().unwrap_or(0);
        if now_unix.saturating_sub(last) < 300 {
            return None;
        }
        self.miner_cooldown.insert(key, now_unix);
        Some(format!(
            "Cryptomining pool domain detected: '{lower}' (Stratum/mining pool signature)"
        ))
    }

    /// Cross-domain cryptojacking correlation: sustained high CPU burn (`>= 65%` for `>= 30s`)
    /// paired with a canonical Stratum port or persistent micro-bandwidth external TCP flow.
    #[allow(clippy::too_many_arguments)] // reason: plain per-process telemetry fields, called from one place
    pub fn check_process_cryptomining(
        &mut self,
        now_unix: i64,
        app_path: &str,
        trust_level: TrustLevel,
        monitor_signed_apps: bool,
        cpu_percent: f32,
        high_cpu_secs: u8,
        total_bps: u64,
        remote_endpoints: &[(IpAddr, u16)],
    ) -> Option<(String, String)> {
        let is_signed_watch = monitor_signed_apps && trust_level == TrustLevel::VerifiedPublisher;
        if high_cpu_secs < 30 || (!trust_level.is_risky_or_unsigned() && !is_signed_watch) {
            return None;
        }
        let public_ep = remote_endpoints
            .iter()
            .copied()
            .find(|&(ip, port)| port != 0 && is_global_public_ip(ip))?;

        let on_stratum_port = STRATUM_PORTS.contains(&public_ep.1);
        let path_lower = app_path.to_lowercase();
        let in_risky_dir = path_lower.contains(r"\appdata\local\temp\")
            || path_lower.contains(r"\windows\temp\")
            || path_lower.contains(r"\downloads\")
            || path_lower.contains(r"\users\public\")
            || path_lower.contains(r"\$recycle.bin\");
        let name_lower = std::path::Path::new(app_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        let is_dev_compute_tool = matches!(
            name_lower.as_str(),
            "rustc.exe"
                | "cargo.exe"
                | "cl.exe"
                | "link.exe"
                | "lld.exe"
                | "clang.exe"
                | "gcc.exe"
                | "g++.exe"
                | "go.exe"
                | "ffmpeg.exe"
                | "7z.exe"
                | "ollama.exe"
                | "llama-server.exe"
        );
        let is_micro_flow = !is_dev_compute_tool && total_bps > 0 && total_bps <= 12_288;
        let flow_matched = if is_signed_watch {
            on_stratum_port || (is_micro_flow && in_risky_dir)
        } else {
            on_stratum_port || is_micro_flow
        };
        if !flow_matched {
            return None;
        }

        let key = format!("cpu:{}", app_path.to_lowercase());
        let last = self.miner_cooldown.get(&key).copied().unwrap_or(0);
        if now_unix.saturating_sub(last) < 300 {
            return None;
        }
        self.miner_cooldown.insert(key, now_unix);

        Some((
            format!("{}:{}", public_ep.0, public_ep.1),
            format!(
                "Suspected cryptojacking miner: sustained CPU {:.0}% + persistent Stratum/micro-flow to {}:{} ({total_bps} B/s)",
                cpu_percent, public_ep.0, public_ep.1
            ),
        ))
    }
}

// ============================================================================
// 7. Signed RMM & Reverse-Tunnel Watch (Audit-First)
// ============================================================================

const RMM_EXES: &[&str] = &[
    "anydesk.exe",
    "screenconnect.clientservice.exe",
    "screenconnect.windowsclient.exe",
    "rustdesk.exe",
    "teamviewer.exe",
    "teamviewer_service.exe",
    "meshagent.exe",
    "ateraagent.exe",
    "splashtop.exe",
    "srservice.exe",
    "srusermgr.exe",
    "tacticalrmm.exe",
    "alpemix.exe",
    "ammyy.exe",
    "supremo.exe",
    "ultraviewer_desktop.exe",
    "ultraviewer_service.exe",
    "awesun.exe",
    "sunloginclient.exe",
    "todesk.exe",
    "todesk_service.exe",
    "simplehelp.exe",
    "action1_agent.exe",
    "pdqconnectagent.exe",
    "radmin.exe",
    "rserver3.exe",
    "netsupport.exe",
];

const TUNNEL_EXES: &[&str] = &[
    "cloudflared.exe",
    "ngrok.exe",
    "frpc.exe",
    "chisel.exe",
    "bore.exe",
    "playit.exe",
    "rathole.exe",
    "ligolo.exe",
];

const RMM_COOLDOWN_SECS: i64 = 3600;

/// Audit-first detector for legitimate (often Authenticode-signed) Remote Monitoring &
/// Management (RMM) agents and reverse-tunnel utilities commonly abused for stealth access.
#[derive(Default)]
pub struct SignedRmmTunnelDetector {
    cooldown: HashMap<String, i64>,
}

impl SignedRmmTunnelDetector {
    pub fn inspect(
        &mut self,
        now_unix: i64,
        app_path: &str,
        app_name: &str,
        sig: &SignatureStatus,
        remote_endpoints: &[(IpAddr, u16)],
    ) -> Option<(TrustLevel, String, String)> {
        let name_lower = app_name.to_lowercase();
        let path_lower = app_path.to_lowercase();
        let pub_opt = match sig {
            SignatureStatus::Signed { publisher, .. } => Some(publisher.as_str()),
            _ => None,
        };
        let is_netsupport_client = name_lower == "client32.exe"
            && pub_opt.is_some_and(|p| p.to_lowercase().contains("netsupport"));
        let is_rmm = RMM_EXES.contains(&name_lower.as_str()) || is_netsupport_client;
        let is_tunnel = TUNNEL_EXES.contains(&name_lower.as_str());
        if !is_rmm && !is_tunnel {
            return None;
        }

        let ext_ep = remote_endpoints
            .iter()
            .copied()
            .find(|&(ip, port)| port != 0 && !ip.is_loopback() && !ip.is_unspecified());
        let in_risky_dir = path_lower.contains(r"\temp\")
            || path_lower.contains(r"\downloads\")
            || path_lower.contains(r"\users\public\")
            || path_lower.contains(r"\appdata\");
        if ext_ep.is_none() && !in_risky_dir {
            return None;
        }

        if self.cooldown.len() >= 512 {
            self.cooldown
                .retain(|_, &mut ts| now_unix.saturating_sub(ts) < RMM_COOLDOWN_SECS);
        }
        if let Some(&last) = self.cooldown.get(&path_lower) {
            if now_unix.saturating_sub(last) < RMM_COOLDOWN_SECS {
                return None;
            }
        }
        self.cooldown.insert(path_lower, now_unix);

        let is_signed = pub_opt.is_some();
        let severity = if !is_signed || in_risky_dir {
            TrustLevel::HighRisk
        } else {
            TrustLevel::Suspicious
        };
        let target = match ext_ep {
            Some((ip, port)) => format!("{ip}:{port}"),
            None => app_name.to_string(),
        };
        let category = match (is_signed, is_tunnel) {
            (true, true) => "Signed reverse-tunnel tool",
            (true, false) => "Signed RMM tool",
            (false, true) => "Unsigned reverse-tunnel tool",
            (false, false) => "Unsigned RMM tool",
        };
        let pub_clause = match pub_opt {
            Some(p) => format!(" (Publisher: {p})"),
            None => String::new(),
        };
        let detail = format!(
            "{category} {app_name}{pub_clause} active targeting {target} — add to Exclusions if authorized"
        );
        Some((severity, target, detail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_spoof_detector_catches_gateway_flip_and_mac_collision() {
        // Live Windows ARP + Gateway enumeration must not panic unprivileged
        let (_live_gw, _live_arp) = collect_system_arp_and_gateways();

        let mut det = ArpSpoofDetector::default();
        let mut gateways = HashMap::new();
        gateways.insert(7, Ipv4Addr::new(192, 168, 1, 1));

        // 1. Clean baseline
        let clean = vec![
            ArpEntry {
                if_index: 7,
                ip: Ipv4Addr::new(192, 168, 1, 1),
                mac: [0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03],
                is_static: false,
            },
            ArpEntry {
                if_index: 7,
                ip: Ipv4Addr::new(192, 168, 1, 50),
                mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
                is_static: false,
            },
        ];
        assert!(det.inspect_snapshot(1000, &gateways, &clean).is_empty());

        // 2. Attacker poisons gateway MAC to match host .50 -> both MAC flip & collision!
        let poisoned = vec![
            ArpEntry {
                if_index: 7,
                ip: Ipv4Addr::new(192, 168, 1, 1),
                mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
                is_static: false,
            },
            ArpEntry {
                if_index: 7,
                ip: Ipv4Addr::new(192, 168, 1, 50),
                mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
                is_static: false,
            },
        ];
        let alerts = det.inspect_snapshot(1005, &gateways, &poisoned);
        assert!(!alerts.is_empty(), "Expected ARP Spoofing / MITM alert");
        assert!(alerts[0].1.contains("ARP Spoofing / MITM"));
    }

    #[test]
    fn inbound_attack_detector_flags_port_sweep_and_syn_flood_without_outbound_fp() {
        let mut det = InboundAttackDetector::default();
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let local = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

        // 1. Outbound browser sockets (not matching any LISTEN (pid, local_port)) must NOT alert
        let outbound_only: Vec<RawSocket> = (50000..50010)
            .map(|ephem| RawSocket {
                protocol: Protocol::TcpV4,
                local_addr: local,
                local_port: ephem,
                remote_addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                remote_port: 443,
                state: "ESTABLISHED",
                pid: 999,
            })
            .collect();
        assert!(det.inspect_sockets(1000, &outbound_only).is_empty());

        // 2. Inbound vertical scan against 4 listening ports
        let mut scan_sockets = Vec::new();
        for &port in &[22u16, 80, 445, 3389] {
            scan_sockets.push(RawSocket {
                protocol: Protocol::TcpV4,
                local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: port,
                remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                state: "LISTEN",
                pid: 400,
            });
            scan_sockets.push(RawSocket {
                protocol: Protocol::TcpV4,
                local_addr: local,
                local_port: port,
                remote_addr: attacker,
                remote_port: 41000 + port,
                state: "ESTABLISHED",
                pid: 400,
            });
        }
        let alerts = det.inspect_sockets(1010, &scan_sockets);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].attacker_ip, attacker);
        assert!(alerts[0].detail.contains("Inbound port scan"));

        // 3. Half-open SYN_RCVD flood from another IP
        let syn_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let syn_sockets: Vec<RawSocket> = (0..9)
            .map(|i| RawSocket {
                protocol: Protocol::TcpV4,
                local_addr: local,
                local_port: 3389,
                remote_addr: syn_ip,
                remote_port: 50000 + i,
                state: "SYN_RCVD",
                pid: 500,
            })
            .collect();
        let syn_alerts = det.inspect_sockets(1020, &syn_sockets);
        assert_eq!(syn_alerts.len(), 1);
        assert!(syn_alerts[0].detail.contains("SYN flood"));
    }

    #[test]
    fn wildcard_bind_shell_listener_detection() {
        let mut analyzer = ListenerExposureAnalyzer::default();
        let mut apps = HashMap::new();
        apps.insert(
            777,
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                "powershell.exe".into(),
                TrustLevel::SystemTrusted,
            ),
        );
        let sockets = vec![RawSocket {
            protocol: Protocol::TcpV4,
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 4444,
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_port: 0,
            state: "LISTEN",
            pid: 777,
        }];
        let alerts = analyzer.inspect_wildcard_listeners(1000, &sockets, &apps);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].detail.contains("bind-shell"));
    }

    #[test]
    fn homograph_punycode_and_typosquatting_detection() {
        let mut h = HomographAnalyzer::default();

        // Official domains (including 2-level .com.vn) must pass cleanly
        assert!(h.inspect_domain(1000, 10, "microsoft.com").is_none());
        assert!(h
            .inspect_domain(1000, 10, "ebank.vietcombank.com.vn")
            .is_none());
        assert!(h.inspect_domain(1000, 10, "api.github.com").is_none());

        // Punycode IDN homograph: Cyrillic 'а' + "pple" -> `xn--pple-43d.com`
        assert_eq!(
            decode_punycode_label("xn--pple-43d").as_deref(),
            Some("\u{0430}pple")
        );
        let idn = h.inspect_domain(1000, 10, "xn--pple-43d.com");
        assert!(matches!(idn, Some((TrustLevel::HighRisk, _))));

        // Visual digraph homoglyph: `rnicrosoft.com`, `paypa1.com`
        assert!(matches!(
            h.inspect_domain(1000, 10, "rnicrosoft.com"),
            Some((TrustLevel::HighRisk, _))
        ));
        assert!(matches!(
            h.inspect_domain(1000, 10, "paypa1.com"),
            Some((TrustLevel::HighRisk, _))
        ));

        // Damerau-Levenshtein transposition typosquatting on Vietnamese bank
        assert!(h.inspect_domain(1000, 10, "vietcmobank.com.vn").is_some());
    }

    #[test]
    fn direct_ip_c2_botnet_fanout_and_cryptomining_detection() {
        let mut c2 = C2EvasionAndMinerAnalyzer::default();
        let raw_ip = IpAddr::V4(Ipv4Addr::new(45, 33, 32, 156));
        let dns_ip = IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4));
        c2.record_dns_resolution(1000, &[dns_ip]);

        // DNS-resolved IP must not trigger DirectIpC2
        assert!(c2
            .check_direct_ip_c2(
                1005,
                r"C:\Temp\a.exe",
                "a.exe",
                TrustLevel::Unsigned,
                true,
                false,
                &[(dns_ip, 443)]
            )
            .is_none());
        // Raw public IP with no DNS from unsigned binary -> DirectIpC2
        assert!(c2
            .check_direct_ip_c2(
                1005,
                r"C:\Temp\a.exe",
                "a.exe",
                TrustLevel::Unsigned,
                true,
                false,
                &[(raw_ip, 8443)]
            )
            .is_some());
        // Signed app WITHOUT corroborating signal -> skipped
        assert!(c2
            .check_direct_ip_c2(
                1006,
                r"C:\Program Files\Acme\app.exe",
                "app.exe",
                TrustLevel::VerifiedPublisher,
                true,
                false,
                &[(raw_ip, 8443)]
            )
            .is_none());
        // Signed app WITH corroborating signal and monitor_signed_apps=true -> flagged
        assert!(c2
            .check_direct_ip_c2(
                1006,
                r"C:\Program Files\Acme\app.exe",
                "app.exe",
                TrustLevel::VerifiedPublisher,
                true,
                true,
                &[(raw_ip, 8443)]
            )
            .is_some());
        // Signed app WITH corroborating signal but monitor_signed_apps=false -> skipped
        assert!(c2
            .check_direct_ip_c2(
                1500,
                r"C:\Program Files\Acme\app.exe",
                "app.exe",
                TrustLevel::VerifiedPublisher,
                false,
                true,
                &[(raw_ip, 8443)]
            )
            .is_none());

        // Botnet /24 fan-out across 18 distinct public /24 subnets
        let fan_eps: Vec<(IpAddr, u16)> = (1..=18)
            .map(|n| (IpAddr::V4(Ipv4Addr::new(45, 10, n, 1)), 443))
            .collect();
        assert!(c2
            .check_botnet_fanout(
                1010,
                r"C:\Temp\bot.exe",
                "bot.exe",
                TrustLevel::Unsigned,
                &fan_eps,
                0
            )
            .is_some());

        // Cryptomining pool domain + CPU/Stratum behavioral correlation
        assert!(c2
            .check_mining_domain(1020, r"C:\Temp\m.exe", "pool.supportxmr.com")
            .is_some());
        assert!(c2
            .check_process_cryptomining(
                1025,
                r"C:\Temp\xmrig.exe",
                TrustLevel::Unsigned,
                true,
                92.0,
                45,
                512,
                &[(raw_ip, 3333)]
            )
            .is_some());
        // Signed app hitting Stratum port with monitor_signed_apps=true -> flagged
        assert!(c2
            .check_process_cryptomining(
                1026,
                r"C:\Program Files\Acme\worker.exe",
                TrustLevel::VerifiedPublisher,
                true,
                90.0,
                40,
                512,
                &[(raw_ip, 3333)]
            )
            .is_some());
        // Signed app in Program Files with normal non-Stratum micro-flow -> NOT flagged
        assert!(c2
            .check_process_cryptomining(
                1027,
                r"C:\Program Files\Acme\encoder.exe",
                TrustLevel::VerifiedPublisher,
                true,
                90.0,
                40,
                512,
                &[(raw_ip, 443)]
            )
            .is_none());
        // Short CPU spike (2s) must not trigger cryptomining alert
        assert!(c2
            .check_process_cryptomining(
                1030,
                r"C:\Temp\rustc_helper.exe",
                TrustLevel::Unsigned,
                true,
                92.0,
                2,
                512,
                &[(raw_ip, 443)]
            )
            .is_none());
    }

    #[test]
    fn signed_rmm_and_tunnel_detector_respects_severity_and_cooldown() {
        let mut det = SignedRmmTunnelDetector::default();
        let ext = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let anydesk_sig = SignatureStatus::Signed {
            publisher: "AnyDesk Software GmbH".into(),
            is_microsoft: false,
            thumbprint: None,
        };
        // Signed AnyDesk in Program Files targeting external IP -> Suspicious
        let hit = det
            .inspect(
                1000,
                r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
                "AnyDesk.exe",
                &anydesk_sig,
                &[(ext, 443)],
            )
            .expect("should flag AnyDesk");
        assert_eq!(hit.0, TrustLevel::Suspicious);
        assert!(hit.2.contains("AnyDesk Software GmbH"));
        // Cooldown suppresses duplicate alert within 1h
        assert!(det
            .inspect(
                1060,
                r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
                "AnyDesk.exe",
                &anydesk_sig,
                &[(ext, 443)],
            )
            .is_none());
        // Signed ngrok in Temp -> HighRisk even before external socket
        let ngrok_sig = SignatureStatus::Signed {
            publisher: "ngrok Inc.".into(),
            is_microsoft: false,
            thumbprint: None,
        };
        let tunnel_hit = det
            .inspect(
                1000,
                r"C:\Users\bob\AppData\Local\Temp\ngrok.exe",
                "ngrok.exe",
                &ngrok_sig,
                &[],
            )
            .expect("should flag ngrok in Temp");
        assert_eq!(tunnel_hit.0, TrustLevel::HighRisk);
        assert!(tunnel_hit.2.contains("reverse-tunnel"));
    }
}
