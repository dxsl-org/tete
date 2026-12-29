//! Windows IP Helper queries for default gateways, ARP neighbors, and protected host IPs.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIpForwardTable, GetIpNetTable, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARDTABLE, MIB_IPNETTABLE,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

use crate::intrusion::{is_inspectable_arp_ipv4, is_valid_unicast_mac, ArpEntry};
use crate::monitor::iphelper_u32_to_ipv4;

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
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        size = (buf.len() * 8) as u32;
        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if rc == ERROR_BUFFER_OVERFLOW.0 && size > 0 && size <= 8 * 1024 * 1024 {
            buf.resize((size as usize + 512).div_ceil(8), 0);
            size = (buf.len() * 8) as u32;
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
            let mut buf = vec![0u64; (size as usize + 512).div_ceil(8)];
            let buf_bytes = buf.len() * 8;
            size = buf_bytes as u32;
            if GetIpForwardTable(
                Some(buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE),
                &mut size,
                false,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE);
                let rows_offset =
                    (table.table.as_ptr() as usize).saturating_sub(buf.as_ptr() as usize);
                let max_rows =
                    buf_bytes.saturating_sub(rows_offset) / std::mem::size_of_val(&table.table[0]);
                let count = (table.dwNumEntries as usize).min(max_rows);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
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
            let mut buf = vec![0u64; (net_size as usize + 512).div_ceil(8)];
            let buf_bytes = buf.len() * 8;
            net_size = buf_bytes as u32;
            if GetIpNetTable(
                Some(buf.as_mut_ptr() as *mut MIB_IPNETTABLE),
                &mut net_size,
                false,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_IPNETTABLE);
                let rows_offset =
                    (table.table.as_ptr() as usize).saturating_sub(buf.as_ptr() as usize);
                let max_rows =
                    buf_bytes.saturating_sub(rows_offset) / std::mem::size_of_val(&table.table[0]);
                let count = (table.dwNumEntries as usize).min(max_rows);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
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
