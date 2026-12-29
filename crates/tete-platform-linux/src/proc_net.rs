//! Pure `/proc` parsers (cross-platform tested) plus live Linux `/proc` telemetry readers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tete_core::intrusion::ArpEntry;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcSocketEntry {
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state: &'static str,
    pub inode: u64,
}

fn tcp_state_name(hex_state: &str) -> &'static str {
    match hex_state.trim().to_ascii_uppercase().as_str() {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RCVD",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSED",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

fn parse_ipv4_hex_le(hex: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(hex.trim(), 16).ok()?;
    // `/proc/net/*` stores IPv4 in little-endian byte order on x86/arm64 Linux.
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

fn parse_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    let s = hex.trim();
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for chunk_idx in 0..4 {
        let start = chunk_idx * 8;
        let word = u32::from_str_radix(&s[start..start + 8], 16).ok()?;
        let le_bytes = word.to_le_bytes();
        out[chunk_idx * 4..chunk_idx * 4 + 4].copy_from_slice(&le_bytes);
    }
    Some(Ipv6Addr::from(out))
}

fn parse_addr_port(token: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ipv6 {
        IpAddr::V6(parse_ipv6_hex(ip_hex)?)
    } else {
        IpAddr::V4(parse_ipv4_hex_le(ip_hex)?)
    };
    Some((ip, port))
}

fn parse_proc_net_sockets(content: &str, ipv6: bool, is_udp: bool) -> Vec<ProcSocketEntry> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = parse_addr_port(fields[1], ipv6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_addr_port(fields[2], ipv6) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let state = if is_udp {
            "STATELESS"
        } else {
            tcp_state_name(fields[3])
        };
        out.push(ProcSocketEntry {
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            inode,
        });
    }
    out
}

pub fn parse_proc_net_tcp(content: &str, ipv6: bool) -> Vec<ProcSocketEntry> {
    parse_proc_net_sockets(content, ipv6, false)
}

pub fn parse_proc_net_udp(content: &str, ipv6: bool) -> Vec<ProcSocketEntry> {
    parse_proc_net_sockets(content, ipv6, true)
}

fn stable_iface_index(name: &str) -> u32 {
    // Stable FNV-1a 32-bit hash for interface names when mapping `/proc/net/route` & `/proc/net/arp`.
    let mut h: u32 = 0x811c_9dc5;
    for b in name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn parse_mac(mac_str: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac_str.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    if mac == [0u8; 6] {
        return None;
    }
    Some(mac)
}

/// Parse `/proc/net/arp`, skipping incomplete (`0x0`) entries and all-zero MAC addresses.
pub fn parse_proc_net_arp(content: &str) -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let Ok(ip) = fields[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let flags = u32::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap_or(0);
        if flags == 0 {
            continue;
        }
        let Some(mac) = parse_mac(fields[3]) else {
            continue;
        };
        let if_index = stable_iface_index(fields[5]);
        // Linux `ATF_PERM` (0x04) indicates a permanent/static ARP entry.
        let is_static = (flags & 0x04) != 0;
        entries.push(ArpEntry {
            if_index,
            ip,
            mac,
            is_static,
        });
    }
    entries
}

/// Parse `/proc/net/route`, returning default gateways (`Destination == 00000000`).
pub fn parse_proc_net_route(content: &str) -> HashMap<u32, Ipv4Addr> {
    let mut gateways = HashMap::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[1] != "00000000" {
            continue;
        }
        let Some(gw) = parse_ipv4_hex_le(fields[2]) else {
            continue;
        };
        if gw.is_unspecified() {
            continue;
        }
        gateways.insert(stable_iface_index(fields[0]), gw);
    }
    gateways
}

/// Parse `/proc/net/dev`, summing non-loopback `(rx_bytes, tx_bytes)` across all interfaces.
pub fn parse_proc_net_dev(content: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in content.lines().skip(2) {
        let Some((iface_raw, stats_raw)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let fields: Vec<&str> = stats_raw.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let rx = fields[0].parse::<u64>().unwrap_or(0);
        let tx = fields[8].parse::<u64>().unwrap_or(0);
        rx_total = rx_total.saturating_add(rx);
        tx_total = tx_total.saturating_add(tx);
    }
    (rx_total, tx_total)
}

/// Extract field 22 (`starttime` in clock ticks) from `/proc/<pid>/stat`, safely handling
/// process names that contain spaces or parentheses.
pub fn parse_proc_stat_starttime(stat_line: &str) -> Option<u64> {
    let close_idx = stat_line.rfind(')')?;
    let rest = stat_line.get(close_idx + 1..)?;
    // After `(comm)`, fields start at field 3 (`state` is index 0), so field 22 (`starttime`) is index 19.
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Parse the unified cgroup v2 hierarchy line (`0::<path>`) from `/proc/<pid>/cgroup`.
pub fn parse_proc_cgroup_v2(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.trim().strip_prefix("0::") {
            let path = rest.trim();
            if path.starts_with('/') {
                return Some(path.to_string());
            }
        }
    }
    None
}

/// Return true only for app- or service-scoped cgroups so nftables never blocks a whole
/// desktop session, init scope, or shared user slice.
pub fn is_app_scoped_cgroup(cgroup_path: &str) -> bool {
    let norm = cgroup_path.trim().trim_end_matches('/');
    if norm.is_empty() || norm == "/" || norm == "/non-systemd" {
        return false;
    }
    let last = norm.rsplit('/').next().unwrap_or(norm);
    if last == "init.scope" || last.starts_with("session-") || last.starts_with("user@") {
        return false;
    }
    norm.contains("/app-")
        || norm.contains("/snap.")
        || norm.contains("/app.flatpak.")
        || last.ends_with(".service")
}

/// Convert an app-scoped cgroup v2 path into `(level, relative_path)` for nftables
/// `socket cgroupv2 level <N> "<relative_path>"`, rejecting unsafe characters.
pub fn cgroup_v2_level_and_path(cgroup_path: &str) -> Option<(usize, String)> {
    if !is_app_scoped_cgroup(cgroup_path) {
        return None;
    }
    let rel = cgroup_path.trim().trim_matches('/');
    if rel.is_empty()
        || rel
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\'' || c == '\\')
    {
        return None;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "..") {
        return None;
    }
    Some((parts.len(), rel.to_string()))
}

#[cfg(target_os = "linux")]
pub mod live {
    use std::collections::HashMap;
    use std::fs;
    use std::net::Ipv4Addr;

    use firewall_ipc::Protocol;
    use tete_core::intrusion::ArpEntry;
    use tete_core::types::RawSocket;

    use super::{
        parse_proc_net_arp, parse_proc_net_dev, parse_proc_net_route, parse_proc_net_tcp,
        parse_proc_net_udp, parse_proc_stat_starttime,
    };

    /// Scan `/proc/<pid>/fd/*` to map ONLY the requested socket `target_inodes` back to PIDs,
    /// stopping early as soon as every active socket inode has been attributed.
    pub fn build_inode_pid_map_for(
        target_inodes: &std::collections::HashSet<u64>,
    ) -> HashMap<u64, u32> {
        let mut map = HashMap::with_capacity(target_inodes.len());
        if target_inodes.is_empty() {
            return map;
        }
        let Ok(proc_dir) = fs::read_dir("/proc") else {
            return map;
        };
        for entry in proc_dir.flatten() {
            if map.len() >= target_inodes.len() {
                break;
            }
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = fs::read_dir(fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let s = target.to_string_lossy();
                if let Some(inode_s) = s
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    if let Ok(inode) = inode_s.parse::<u64>() {
                        if target_inodes.contains(&inode) {
                            map.entry(inode).or_insert(pid);
                            if map.len() >= target_inodes.len() {
                                return map;
                            }
                        }
                    }
                }
            }
        }
        map
    }

    /// Scan `/proc/<pid>/fd/*` to map all socket inodes (`socket:[12345]`) back to PIDs.
    pub fn build_inode_pid_map() -> HashMap<u64, u32> {
        let mut map = HashMap::new();
        let Ok(proc_dir) = fs::read_dir("/proc") else {
            return map;
        };
        for entry in proc_dir.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = fs::read_dir(fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let s = target.to_string_lossy();
                if let Some(inode_s) = s
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    if let Ok(inode) = inode_s.parse::<u64>() {
                        map.entry(inode).or_insert(pid);
                    }
                }
            }
        }
        map
    }

    pub fn read_process_exe(pid: u32) -> Option<String> {
        let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let s = path.to_string_lossy().into_owned();
        Some(s.strip_suffix(" (deleted)").unwrap_or(&s).to_string())
    }

    pub fn read_process_comm(pid: u32) -> Option<String> {
        let raw = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    pub fn read_process_cmdline(pid: u32) -> Option<String> {
        let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        if raw.is_empty() {
            return None;
        }
        let s = raw
            .split(|&b| b == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        (!s.is_empty()).then_some(s)
    }

    pub fn read_process_starttime(pid: u32) -> Option<u64> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_proc_stat_starttime(&stat)
    }

    pub fn list_running_pids() -> Vec<u32> {
        let Ok(proc_dir) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        proc_dir
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .collect()
    }

    pub fn collect_live_sockets() -> Vec<RawSocket> {
        let mut parsed_all = Vec::new();
        let mut target_inodes = std::collections::HashSet::new();
        let sources = [
            ("/proc/net/tcp", Protocol::TcpV4, false, false),
            ("/proc/net/tcp6", Protocol::TcpV6, true, false),
            ("/proc/net/udp", Protocol::UdpV4, false, true),
            ("/proc/net/udp6", Protocol::UdpV6, true, true),
        ];
        for (path, proto, ipv6, is_udp) in sources {
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            let parsed = if is_udp {
                parse_proc_net_udp(&content, ipv6)
            } else {
                parse_proc_net_tcp(&content, ipv6)
            };
            for sock in parsed {
                if sock.inode != 0 {
                    target_inodes.insert(sock.inode);
                }
                parsed_all.push((proto, sock));
            }
        }
        let inode_pids = build_inode_pid_map_for(&target_inodes);
        let mut out = Vec::with_capacity(parsed_all.len());
        for (proto, sock) in parsed_all {
            let pid = inode_pids.get(&sock.inode).copied().unwrap_or(0);
            out.push(RawSocket {
                protocol: proto,
                local_addr: sock.local_addr,
                local_port: sock.local_port,
                remote_addr: sock.remote_addr,
                remote_port: sock.remote_port,
                state: sock.state,
                pid,
            });
        }
        out
    }

    pub fn collect_live_arp_and_gateways() -> (HashMap<u32, Ipv4Addr>, Vec<ArpEntry>) {
        let gateways = fs::read_to_string("/proc/net/route")
            .map(|s| parse_proc_net_route(&s))
            .unwrap_or_default();
        let arps = fs::read_to_string("/proc/net/arp")
            .map(|s| parse_proc_net_arp(&s))
            .unwrap_or_default();
        (gateways, arps)
    }

    pub fn read_live_nic_bytes() -> (u64, u64) {
        fs::read_to_string("/proc/net/dev")
            .map(|s| parse_proc_net_dev(&s))
            .unwrap_or((0, 0))
    }

    pub fn read_process_cgroup_v2(pid: u32) -> Option<String> {
        let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        super::parse_proc_cgroup_v2(&raw)
    }

    /// Map case-sensitive POSIX executable paths to app-scoped cgroup v2 `(level, rel_path)`.
    pub fn resolve_app_cgroups(
        app_paths: &std::collections::HashSet<String>,
    ) -> HashMap<String, (usize, String)> {
        let mut map = HashMap::new();
        if app_paths.is_empty() {
            return map;
        }
        for pid in list_running_pids() {
            let Some(exe) = read_process_exe(pid) else {
                continue;
            };
            let key = tete_core::path_util::path_match_key(&exe);
            if !app_paths.contains(&key) || map.contains_key(&key) {
                continue;
            }
            if let Some(cg) = read_process_cgroup_v2(pid) {
                if let Some(spec) = super::cgroup_v2_level_and_path(&cg) {
                    map.insert(key, spec);
                }
            }
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_v4_and_v6() {
        let tcp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42424 1 0000000000000000 100 0 0 10 0
   1: 0A00A8C0:C000 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 99001 1 0000000000000000 20 0 0 10 -1
";
        let rows = parse_proc_net_tcp(tcp4, false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].local_addr, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(rows[0].local_port, 8080);
        assert_eq!(rows[0].state, "LISTEN");
        assert_eq!(rows[0].inode, 42424);
        assert_eq!(
            rows[1].local_addr,
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10))
        );
        assert_eq!(
            rows[1].remote_addr,
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(rows[1].remote_port, 443);
        assert_eq!(rows[1].state, "ESTABLISHED");

        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0 0
";
        let rows6 = parse_proc_net_tcp(tcp6, true);
        assert_eq!(rows6.len(), 1);
        assert_eq!(rows6[0].local_addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(rows6[0].local_port, 80);
        assert_eq!(rows6[0].state, "LISTEN");
    }

    #[test]
    fn parses_proc_net_udp() {
        let udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12345 2 0 0
";
        let rows = parse_proc_net_udp(udp, false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local_port, 53);
        assert_eq!(rows[0].state, "STATELESS");
        assert_eq!(rows[0].inode, 12345);
    }

    #[test]
    fn parses_proc_net_arp_and_route() {
        let arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
";
        let entries = parse_proc_net_arp(arp);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(entries[0].mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let gws = parse_proc_net_route(route);
        assert_eq!(gws.len(), 1);
        assert_eq!(
            gws.values().next().copied(),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn parses_proc_net_dev_skipping_loopback() {
        let dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999999  1000    0    0    0     0          0         0   999999  1000    0    0    0     0       0          0
  eth0:   1234    10      0    0    0     0          0         0     5678    20      0    0    0     0       0          0
 wlan0:   1000     5      0    0    0     0          0         0     2000     8      0    0    0     0       0          0
";
        assert_eq!(parse_proc_net_dev(dev), (2234, 7678));
    }

    #[test]
    fn parses_proc_stat_starttime_with_spaces_and_parens() {
        let line = "42 (my (weird) proc) S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 4096 10 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        assert_eq!(parse_proc_stat_starttime(line), Some(987654));
    }

    #[test]
    fn parses_and_validates_app_scoped_cgroup_v2() {
        let app_cg =
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope\n";
        let parsed = parse_proc_cgroup_v2(app_cg).expect("cgroup parsed");
        assert!(is_app_scoped_cgroup(&parsed));
        assert_eq!(
            cgroup_v2_level_and_path(&parsed),
            Some((
                5,
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope"
                    .into()
            ))
        );

        let svc_cg = "0::/system.slice/nginx.service\n";
        assert_eq!(
            cgroup_v2_level_and_path(&parse_proc_cgroup_v2(svc_cg).unwrap()),
            Some((2, "system.slice/nginx.service".into()))
        );

        // Shared/root cgroups must never match.
        assert_eq!(cgroup_v2_level_and_path("/"), None);
        assert_eq!(cgroup_v2_level_and_path("/non-systemd"), None);
        assert_eq!(
            cgroup_v2_level_and_path("/user.slice/user-1000.slice/session-2.scope"),
            None
        );
        assert_eq!(
            cgroup_v2_level_and_path("/user.slice/user-1000.slice/user@1000.service"),
            None
        );
        assert_eq!(
            cgroup_v2_level_and_path("/system.slice/bad\"name.service"),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_proc_readers_execute_cleanly() {
        let pid = std::process::id();
        assert!(live::read_process_starttime(pid).is_some());
        assert!(live::read_process_exe(pid).is_some());
        let _ = live::collect_live_sockets();
        let _ = live::collect_live_arp_and_gateways();
        let _ = live::read_live_nic_bytes();
    }
}
