use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};

use firewall_ipc::{FirewallRule, Protocol, RuleAction, RuleDirection, RuleTarget};
use windows::core::{w, BOOL, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmEngineSetOption0, FwpmFilterAdd0,
    FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmNetEventSubscribe4,
    FwpmNetEventUnsubscribe0, FwpmProviderAdd0, FwpmProviderDeleteByKey0,
    FwpmProviderSetSecurityInfoByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FwpmSubLayerSetSecurityInfoByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_ENGINE_COLLECT_NET_EVENTS, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAGS,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_NET_EVENT5,
    FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_PROVIDER0,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_IP_VERSION_V4,
    FWP_IP_VERSION_V6, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT8, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

/// RPC_C_AUTHN_WINNT (10) used by `FwpmEngineOpen0`.
const RPC_C_AUTHN_WINNT: u32 = 10;

/// Deterministic Provider GUID uniquely identifying Tete in Windows BFE.
pub const PROVIDER_KEY: GUID = GUID::from_u128(0x8f4e2a10_5b7c_4d9e_9a11_2c3d4e5f6071);

/// Deterministic Sublayer GUID uniquely identifying Tete in Windows BFE.
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x8f4e2a10_5b7c_4d9e_9a11_2c3d4e5f6072);

// Filter weights using inline FWP_UINT8 (0..=15) to avoid pointer lifetime issues with FWP_UINT64.
const WEIGHT_LOOPBACK_PERMIT: u8 = 15;
const WEIGHT_EXPLICIT_ALLOW: u8 = 14;
const WEIGHT_QUARANTINE_BLOCK: u8 = 13;
const WEIGHT_EXPLICIT_BLOCK: u8 = 12;
const WEIGHT_DOH_SHIELD: u8 = 11;
const WEIGHT_WHITELIST_DEFAULT_BLOCK: u8 = 3;
const WEIGHT_LOCKDOWN_BLOCK: u8 = 2;

/// Well-known public DoH / DoT resolver IPv4 & IPv6 endpoints blocked by the DoH Bypass Shield
/// for non-whitelisted applications (explicitly Allowed apps at weight 14 still pass).
pub const PUBLIC_DOH_RESOLVER_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "2620:fe::fe",
];

#[derive(Debug, Clone, Default)]
pub struct WfpProtectionOptions {
    pub lockdown: bool,
    pub zero_leak_whitelist: bool,
    pub block_doh_bypass: bool,
    pub auto_blocked_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct WfpDropEvent {
    pub app_path: String,
    pub app_name: String,
    pub protocol: Protocol,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
}

#[derive(Default)]
struct NetEventShared {
    whitelist_filter_ids: HashSet<u64>,
    drops: VecDeque<WfpDropEvent>,
    nt_drive_map: Vec<(String, String)>,
}

static NET_EVENT_SHARED: OnceLock<Mutex<NetEventShared>> = OnceLock::new();

fn net_event_shared() -> &'static Mutex<NetEventShared> {
    NET_EVENT_SHARED.get_or_init(|| {
        Mutex::new(NetEventShared {
            nt_drive_map: build_nt_drive_map(),
            ..Default::default()
        })
    })
}

/// Build `("\device\harddiskvolume3", "C:")` lookup table via `QueryDosDeviceW`.
pub fn build_nt_drive_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buf = [0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide = to_wide(&drive);
        let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if len > 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(len as usize);
            let nt_prefix = String::from_utf16_lossy(&buf[..end]).to_lowercase();
            if !nt_prefix.is_empty() {
                map.push((nt_prefix, drive));
            }
        }
    }
    map
}

pub fn nt_device_path_to_dos(nt_path: &str, drive_map: &[(String, String)]) -> String {
    let lower = nt_path.to_lowercase();
    for (nt_prefix, drive) in drive_map {
        if lower.starts_with(nt_prefix) {
            return format!("{drive}{}", &nt_path[nt_prefix.len()..]);
        }
    }
    nt_path.to_string()
}

unsafe extern "system" fn net_event_callback4(
    _context: *mut c_void,
    event: *const FWPM_NET_EVENT5,
) {
    if event.is_null() {
        return;
    }
    let ev = &*event;
    if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    let drop_info = ev.Anonymous.classifyDrop;
    if drop_info.is_null() || (*drop_info).isLoopback.as_bool() {
        return;
    }
    let filter_id = (*drop_info).filterId;

    let Ok(mut shared) = net_event_shared().lock() else {
        return;
    };
    if !shared.whitelist_filter_ids.contains(&filter_id) {
        return;
    }

    // Decode UTF-16 appId blob (NT device path)
    let app_blob = ev.header.appId;
    if app_blob.data.is_null() || app_blob.size < 4 {
        return;
    }
    let u16_len = (app_blob.size as usize) / 2;
    let wide = std::slice::from_raw_parts(app_blob.data as *const u16, u16_len);
    let trimmed_len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let nt_path = String::from_utf16_lossy(&wide[..trimmed_len]);
    let app_path = nt_device_path_to_dos(&nt_path, &shared.nt_drive_map);
    let app_name = std::path::Path::new(&app_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&app_path)
        .to_string();

    let (remote_addr, protocol) = if ev.header.ipVersion == FWP_IP_VERSION_V4 {
        let addr = IpAddr::V4(Ipv4Addr::from(ev.header.Anonymous2.remoteAddrV4));
        let proto = if ev.header.ipProtocol == 17 {
            Protocol::UdpV4
        } else {
            Protocol::TcpV4
        };
        (addr, proto)
    } else if ev.header.ipVersion == FWP_IP_VERSION_V6 {
        let addr = IpAddr::V6(Ipv6Addr::from(
            ev.header.Anonymous2.remoteAddrV6.byteArray16,
        ));
        let proto = if ev.header.ipProtocol == 17 {
            Protocol::UdpV6
        } else {
            Protocol::TcpV6
        };
        (addr, proto)
    } else {
        return;
    };

    if shared.drops.len() >= 256 {
        shared.drops.pop_front();
    }
    shared.drops.push_back(WfpDropEvent {
        app_path,
        app_name,
        protocol,
        remote_addr,
        remote_port: ev.header.remotePort,
    });
}

#[derive(Debug)]
pub enum WfpError {
    AccessDenied,
    Win32 { op: &'static str, code: u32 },
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WfpError::AccessDenied => {
                write!(
                    f,
                    "WFP access denied (Administrator / LocalSystem privileges required)"
                )
            }
            WfpError::Win32 { op, code } => {
                write!(f, "WFP `{op}` failed with Win32/FWP error 0x{code:08X}")
            }
        }
    }
}

impl std::error::Error for WfpError {}

fn check_fwp(op: &'static str, code: u32) -> Result<(), WfpError> {
    if code == ERROR_SUCCESS.0 {
        Ok(())
    } else if code == ERROR_ACCESS_DENIED.0 || code == 0x8032_0005 {
        Err(WfpError::AccessDenied)
    } else {
        Err(WfpError::Win32 { op, code })
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Parse an IPv4 address or CIDR (e.g. `"1.1.1.1"` or `"192.168.1.0/24"`) into
/// **host byte order** `(addr, mask)` as required by `FWP_V4_ADDR_AND_MASK`.
pub fn parse_ipv4_cidr(input: &str) -> Option<(u32, u32)> {
    let trimmed = input.trim();
    let (ip_part, prefix_len) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u32>().ok()?),
        None => (trimmed, 32),
    };
    if prefix_len > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_part.parse().ok()?;
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    Some((u32::from(ip) & mask, mask))
}

/// Parse an IPv6 address or CIDR (e.g. `"2606:4700::1111"` or `"2001:db8::/32"`)
/// into `([u8; 16], prefix_len)` as required by `FWP_V6_ADDR_AND_MASK`.
pub fn parse_ipv6_cidr(input: &str) -> Option<([u8; 16], u8)> {
    let trimmed = input.trim();
    let (ip_part, prefix_len) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u8>().ok()?),
        None => (trimmed, 128),
    };
    if prefix_len > 128 {
        return None;
    }
    let ip: Ipv6Addr = ip_part.parse().ok()?;
    Some((ip.octets(), prefix_len))
}

/// Select the ALE IPv4/IPv6 layers for a rule direction.
pub fn layers_for_direction(direction: RuleDirection) -> Vec<GUID> {
    match direction {
        RuleDirection::Outbound => vec![
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ],
        RuleDirection::Inbound => vec![
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ],
        RuleDirection::Both => vec![
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ],
    }
}

/// User-mode Windows Filtering Platform (WFP) session manager.
///
/// - `persistent == false`: Opens with `FWPM_SESSION_FLAG_DYNAMIC` so Windows BFE automatically
///   reaps all provider, sublayer, and filter objects if the process exits or crashes.
/// - `persistent == true` (Managed Mode): Registers `FWPM_*_FLAG_PERSISTENT` objects so blocking
///   rules stay enforced across service restarts and early boot until explicit Admin uninstall/teardown.
pub struct WfpEngine {
    handle: HANDLE,
    net_event_handle: Option<HANDLE>,
    active_filter_ids: Vec<u64>,
    persistent: bool,
}

// SAFETY: All WFP calls are serialized by the engine owning `WfpEngine`.
unsafe impl Send for WfpEngine {}

impl WfpEngine {
    /// Defense-in-depth cleanup: opens a standard management session and removes
    /// any filters, sublayers, or providers tagged with `PROVIDER_KEY` / `SUBLAYER_KEY`.
    /// Called on startup, graceful exit, `--teardown`, and `--uninstall-service`.
    pub fn purge_all_tagged_artifacts() -> Result<usize, WfpError> {
        unsafe {
            let mut handle = HANDLE::default();
            check_fwp(
                "FwpmEngineOpen0(purge)",
                FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle),
            )?;

            let result = (|| -> Result<usize, WfpError> {
                check_fwp("FwpmTransactionBegin0", FwpmTransactionBegin0(handle, 0))?;

                let mut enum_handle = HANDLE::default();
                check_fwp(
                    "FwpmFilterCreateEnumHandle0",
                    FwpmFilterCreateEnumHandle0(handle, None, &mut enum_handle),
                )?;

                let mut to_delete = Vec::new();
                loop {
                    let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                    let mut count: u32 = 0;
                    let rc = FwpmFilterEnum0(handle, enum_handle, 256, &mut entries, &mut count);
                    if rc != ERROR_SUCCESS.0 {
                        let _ = FwpmFilterDestroyEnumHandle0(handle, enum_handle);
                        return Err(WfpError::Win32 {
                            op: "FwpmFilterEnum0",
                            code: rc,
                        });
                    }
                    if count == 0 || entries.is_null() {
                        break;
                    }
                    let slice = std::slice::from_raw_parts(entries, count as usize);
                    for &ptr in slice {
                        if ptr.is_null() {
                            continue;
                        }
                        let f = &*ptr;
                        let matches_provider =
                            !f.providerKey.is_null() && *f.providerKey == PROVIDER_KEY;
                        let matches_sublayer = f.subLayerKey == SUBLAYER_KEY;
                        if matches_provider || matches_sublayer {
                            to_delete.push(f.filterId);
                        }
                    }
                    FwpmFreeMemory0(&mut (entries as *mut c_void));
                }

                let _ = FwpmFilterDestroyEnumHandle0(handle, enum_handle);

                let deleted_count = to_delete.len();
                for filter_id in to_delete {
                    let _ = FwpmFilterDeleteById0(handle, filter_id);
                }

                // Ignore FWP_E_SUBLAYER_NOT_FOUND / FWP_E_PROVIDER_NOT_FOUND.
                let _ = FwpmSubLayerDeleteByKey0(handle, &SUBLAYER_KEY);
                let _ = FwpmProviderDeleteByKey0(handle, &PROVIDER_KEY);

                check_fwp("FwpmTransactionCommit0", FwpmTransactionCommit0(handle))?;
                Ok(deleted_count)
            })();

            if result.is_err() {
                let _ = FwpmTransactionAbort0(handle);
            }
            let _ = FwpmEngineClose0(handle);
            result
        }
    }

    /// Open a crash-proof dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`).
    pub fn open_dynamic() -> Result<Self, WfpError> {
        Self::open(false)
    }

    /// Open a WFP session in either Dynamic (`persistent == false`) or Managed Persistent (`persistent == true`) mode.
    pub fn open(persistent: bool) -> Result<Self, WfpError> {
        // Sweep any leftover artifacts from an earlier run before hydrating rules.
        let _ = Self::purge_all_tagged_artifacts();

        unsafe {
            let mut session_name = to_wide(if persistent {
                "Tete Managed Persistent Session"
            } else {
                "Tete Dynamic Session"
            });
            let mut session_desc = to_wide("User-mode WFP session for Tete");
            let session = FWPM_SESSION0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(session_name.as_mut_ptr()),
                    description: PWSTR(session_desc.as_mut_ptr()),
                },
                flags: if persistent {
                    0
                } else {
                    FWPM_SESSION_FLAG_DYNAMIC
                },
                ..Default::default()
            };

            let mut handle = HANDLE::default();
            check_fwp(
                "FwpmEngineOpen0",
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut handle,
                ),
            )?;

            let setup = (|| -> Result<(), WfpError> {
                check_fwp("FwpmTransactionBegin0", FwpmTransactionBegin0(handle, 0))?;

                let mut prov_name = to_wide("Tete Provider");
                let mut prov_desc = to_wide("User-mode visual firewall provider");
                let provider = FWPM_PROVIDER0 {
                    providerKey: PROVIDER_KEY,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(prov_name.as_mut_ptr()),
                        description: PWSTR(prov_desc.as_mut_ptr()),
                    },
                    flags: if persistent {
                        FWPM_PROVIDER_FLAG_PERSISTENT
                    } else {
                        0
                    },
                    ..Default::default()
                };
                check_fwp(
                    "FwpmProviderAdd0",
                    FwpmProviderAdd0(handle, &provider, None),
                )?;

                let mut sub_name = to_wide("Tete Sublayer");
                let mut sub_desc = to_wide("ALE App, Domain, and IP filter sublayer");
                let mut prov_key = PROVIDER_KEY;
                let sublayer = FWPM_SUBLAYER0 {
                    subLayerKey: SUBLAYER_KEY,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(sub_name.as_mut_ptr()),
                        description: PWSTR(sub_desc.as_mut_ptr()),
                    },
                    flags: if persistent {
                        FWPM_SUBLAYER_FLAG_PERSISTENT
                    } else {
                        0
                    },
                    providerKey: &mut prov_key,
                    weight: 0x8000,
                    ..Default::default()
                };
                check_fwp(
                    "FwpmSubLayerAdd0",
                    FwpmSubLayerAdd0(handle, &sublayer, None),
                )?;

                check_fwp("FwpmTransactionCommit0", FwpmTransactionCommit0(handle))?;
                Ok(())
            })();

            if let Err(err) = setup {
                let _ = FwpmTransactionAbort0(handle);
                let _ = FwpmEngineClose0(handle);
                return Err(err);
            }

            // Harden WFP Provider & Sublayer DACL (SYSTEM + Administrators full control; blocks tampering by standard/restricted processes).
            harden_wfp_objects_dacl(handle);

            // Enable real-time WFP NetEvent collection & subscribe via FwpmNetEventSubscribe4 for Zero-Leak Whitelist drops.
            let mut net_event_handle = None;
            let opt_val = FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 1 },
            };
            if FwpmEngineSetOption0(handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &opt_val)
                == ERROR_SUCCESS.0
            {
                let sub = FWPM_NET_EVENT_SUBSCRIPTION0::default();
                let mut ev_handle = HANDLE::default();
                if FwpmNetEventSubscribe4(
                    handle,
                    &sub,
                    Some(net_event_callback4),
                    None,
                    &mut ev_handle,
                ) == ERROR_SUCCESS.0
                {
                    net_event_handle = Some(ev_handle);
                }
            }

            Ok(Self {
                handle,
                net_event_handle,
                active_filter_ids: Vec::new(),
                persistent,
            })
        }
    }

    /// Drain first-packet kernel drop events caught by `FwpmNetEventSubscribe4` in Zero-Leak Whitelist Mode.
    pub fn drain_zero_leak_drops(&self) -> Vec<WfpDropEvent> {
        if let Ok(mut shared) = net_event_shared().lock() {
            shared.drops.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    /// Atomically replace all active WFP filters inside a single transaction to match
    /// SQLite rules, Alert Mode quarantined apps, Zero-Leak Whitelist, DoH Shield, and Lockdown.
    pub fn sync_rules(
        &mut self,
        rules: &[FirewallRule],
        quarantine_apps: &HashSet<String>,
        options: &WfpProtectionOptions,
        resolved_domains: &HashMap<String, Vec<IpAddr>>,
    ) -> Result<usize, WfpError> {
        unsafe {
            check_fwp(
                "FwpmTransactionBegin0",
                FwpmTransactionBegin0(self.handle, 0),
            )?;

            let mut whitelist_ids = HashSet::new();
            let outcome = (|| -> Result<Vec<u64>, WfpError> {
                // 1. Delete previously installed filters.
                for id in &self.active_filter_ids {
                    let _ = FwpmFilterDeleteById0(self.handle, *id);
                }

                let mut new_ids = Vec::new();

                // 2. Always permit loopback (127.0.0.0/8 and ::1) at highest weight so IPC/local services never break.
                self.add_ipv4_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    u32::from(Ipv4Addr::new(127, 0, 0, 0)),
                    0xFF00_0000,
                    RuleAction::Allow,
                    WEIGHT_LOOPBACK_PERMIT,
                    "Tete Loopback Permit V4",
                    &mut new_ids,
                )?;
                self.add_ipv6_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    Ipv6Addr::LOCALHOST.octets(),
                    128,
                    RuleAction::Allow,
                    WEIGHT_LOOPBACK_PERMIT,
                    "Tete Loopback Permit V6",
                    &mut new_ids,
                )?;

                // 3. Lockdown (emergency kill-switch) blocks all non-loopback traffic at weight 2.
                if options.lockdown {
                    for layer in layers_for_direction(RuleDirection::Both) {
                        self.add_unconditional_filter(
                            layer,
                            RuleAction::Block,
                            WEIGHT_LOCKDOWN_BLOCK,
                            "Tete Lockdown Block All",
                            &mut new_ids,
                        )?;
                    }
                }

                // 4. Zero-Leak Strict Whitelist: blocks unknown outbound traffic on the VERY FIRST packet (weight 3).
                if options.zero_leak_whitelist {
                    // Permit local DNS (53) and DHCP (67/68) so OS networking stays healthy.
                    for port in [53u16, 67, 68] {
                        for layer in [
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        ] {
                            self.add_port_filter(
                                layer,
                                port,
                                RuleAction::Allow,
                                WEIGHT_LOOPBACK_PERMIT,
                                &format!("Tete Whitelist Permit Port {port}"),
                                &mut new_ids,
                            )?;
                        }
                    }
                    for layer in [
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    ] {
                        let id = self.add_filter_raw(
                            layer,
                            RuleAction::Block,
                            WEIGHT_WHITELIST_DEFAULT_BLOCK,
                            "Tete Zero-Leak Whitelist Default Block",
                            &mut [],
                        )?;
                        whitelist_ids.insert(id);
                        new_ids.push(id);
                    }
                }

                // 5. DoH Bypass Shield: block ports 443 & 853 to public DoH resolvers at weight 11
                // (explicitly Allowed apps at weight 14 still pass).
                if options.block_doh_bypass {
                    for &resolver_ip in PUBLIC_DOH_RESOLVER_IPS {
                        for port in [443u16, 853] {
                            self.add_ip_and_port_block(
                                resolver_ip,
                                port,
                                WEIGHT_DOH_SHIELD,
                                &format!("Tete DoH Shield: {resolver_ip}:{port}"),
                                &mut new_ids,
                            )?;
                        }
                    }
                }

                // 6. Auto-blocked Threat Intel IPs (weight 13).
                for ip in &options.auto_blocked_ips {
                    self.add_ip_string_filters(
                        &ip.to_string(),
                        RuleAction::Block,
                        RuleDirection::Both,
                        WEIGHT_QUARANTINE_BLOCK,
                        &mut new_ids,
                    )?;
                }

                // 7. Temporary Alert Mode quarantine blocks for unseen/tampered apps (weight 13).
                for app_path in quarantine_apps {
                    if let Err(e) = self.add_app_rule_filters(
                        app_path,
                        RuleAction::Block,
                        RuleDirection::Outbound,
                        WEIGHT_QUARANTINE_BLOCK,
                        &mut new_ids,
                    ) {
                        tracing::warn!(%app_path, error = %e, "Skipping WFP quarantine filter for path");
                    }
                }

                // 8. User-configured rules from SQLite.
                for rule in rules.iter().filter(|r| r.enabled) {
                    let weight = match rule.action {
                        RuleAction::Allow => WEIGHT_EXPLICIT_ALLOW,
                        RuleAction::Block => WEIGHT_EXPLICIT_BLOCK,
                    };
                    match &rule.target {
                        RuleTarget::App { app_path } => {
                            if let Err(e) = self.add_app_rule_filters(
                                app_path,
                                rule.action,
                                rule.direction,
                                weight,
                                &mut new_ids,
                            ) {
                                tracing::warn!(%app_path, error = %e, "Skipping WFP app filter");
                            }
                        }
                        RuleTarget::Ip { ip } => {
                            self.add_ip_string_filters(
                                ip,
                                rule.action,
                                rule.direction,
                                weight,
                                &mut new_ids,
                            )?;
                        }
                        RuleTarget::Domain { domain } => {
                            if let Some(ips) = resolved_domains.get(&domain.to_lowercase()) {
                                for addr in ips {
                                    self.add_ip_string_filters(
                                        &addr.to_string(),
                                        rule.action,
                                        rule.direction,
                                        weight,
                                        &mut new_ids,
                                    )?;
                                }
                            }
                        }
                    }
                }

                check_fwp(
                    "FwpmTransactionCommit0",
                    FwpmTransactionCommit0(self.handle),
                )?;
                Ok(new_ids)
            })();

            match outcome {
                Ok(new_ids) => {
                    self.active_filter_ids = new_ids;
                    if let Ok(mut shared) = net_event_shared().lock() {
                        shared.whitelist_filter_ids = whitelist_ids;
                    }
                    Ok(self.active_filter_ids.len())
                }
                Err(err) => {
                    let _ = FwpmTransactionAbort0(self.handle);
                    Err(err)
                }
            }
        }
    }

    /// Explicitly remove all active filters right now (used by UI "Clean Teardown & Reset").
    pub fn clear_active_filters(&mut self) -> Result<usize, WfpError> {
        unsafe {
            check_fwp(
                "FwpmTransactionBegin0",
                FwpmTransactionBegin0(self.handle, 0),
            )?;
            let count = self.active_filter_ids.len();
            for id in self.active_filter_ids.drain(..) {
                let _ = FwpmFilterDeleteById0(self.handle, id);
            }
            check_fwp(
                "FwpmTransactionCommit0",
                FwpmTransactionCommit0(self.handle),
            )?;
            Ok(count)
        }
    }

    unsafe fn add_app_rule_filters(
        &self,
        app_path: &str,
        action: RuleAction,
        direction: RuleDirection,
        weight: u8,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        let wide_path = to_wide(app_path);
        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id);
        check_fwp("FwpmGetAppIdFromFileName0", rc)?;

        let result = (|| -> Result<(), WfpError> {
            let mut condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                },
            };

            for layer in layers_for_direction(direction) {
                let label = format!("Tete App {:?}: {app_path}", action);
                let id = self.add_filter_raw(layer, action, weight, &label, &mut [condition])?;
                out_ids.push(id);
                // Re-initialize copy for next loop iteration (Copy trait).
                let _ = &mut condition;
            }
            Ok(())
        })();

        if !app_id.is_null() {
            FwpmFreeMemory0(&mut (app_id as *mut c_void));
        }
        result
    }

    unsafe fn add_ip_string_filters(
        &self,
        ip_or_cidr: &str,
        action: RuleAction,
        direction: RuleDirection,
        weight: u8,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        if let Some((addr, mask)) = parse_ipv4_cidr(ip_or_cidr) {
            let layers = match direction {
                RuleDirection::Outbound => vec![FWPM_LAYER_ALE_AUTH_CONNECT_V4],
                RuleDirection::Inbound => vec![FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4],
                RuleDirection::Both => vec![
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                ],
            };
            for layer in layers {
                self.add_ipv4_filter(
                    layer,
                    addr,
                    mask,
                    action,
                    weight,
                    &format!("Tete IPv4 {:?}: {ip_or_cidr}", action),
                    out_ids,
                )?;
            }
        } else if let Some((addr, prefix)) = parse_ipv6_cidr(ip_or_cidr) {
            let layers = match direction {
                RuleDirection::Outbound => vec![FWPM_LAYER_ALE_AUTH_CONNECT_V6],
                RuleDirection::Inbound => vec![FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6],
                RuleDirection::Both => vec![
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ],
            };
            for layer in layers {
                self.add_ipv6_filter(
                    layer,
                    addr,
                    prefix,
                    action,
                    weight,
                    &format!("Tete IPv6 {:?}: {ip_or_cidr}", action),
                    out_ids,
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn add_ipv4_filter(
        &self,
        layer: GUID,
        addr_host_order: u32,
        mask_host_order: u32,
        action: RuleAction,
        weight: u8,
        label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        let mut v4 = FWP_V4_ADDR_AND_MASK {
            addr: addr_host_order,
            mask: mask_host_order,
        };
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut v4,
                },
            },
        }];
        let id = self.add_filter_raw(layer, action, weight, label, &mut cond)?;
        out_ids.push(id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn add_ipv6_filter(
        &self,
        layer: GUID,
        addr: [u8; 16],
        prefix_length: u8,
        action: RuleAction,
        weight: u8,
        label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        let mut v6 = FWP_V6_ADDR_AND_MASK {
            addr,
            prefixLength: prefix_length,
        };
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut v6,
                },
            },
        }];
        let id = self.add_filter_raw(layer, action, weight, label, &mut cond)?;
        out_ids.push(id);
        Ok(())
    }

    unsafe fn add_port_filter(
        &self,
        layer: GUID,
        remote_port: u16,
        action: RuleAction,
        weight: u8,
        label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint16: remote_port,
                },
            },
        }];
        let id = self.add_filter_raw(layer, action, weight, label, &mut cond)?;
        out_ids.push(id);
        Ok(())
    }

    unsafe fn add_ip_and_port_block(
        &self,
        ip_str: &str,
        remote_port: u16,
        weight: u8,
        label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        if let Some((addr, mask)) = parse_ipv4_cidr(ip_str) {
            let mut v4 = FWP_V4_ADDR_AND_MASK { addr, mask };
            let mut conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint16: remote_port,
                        },
                    },
                },
            ];
            let id = self.add_filter_raw(
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                RuleAction::Block,
                weight,
                label,
                &mut conds,
            )?;
            out_ids.push(id);
        } else if let Some((addr, prefix)) = parse_ipv6_cidr(ip_str) {
            let mut v6 = FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix,
            };
            let mut conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint16: remote_port,
                        },
                    },
                },
            ];
            let id = self.add_filter_raw(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                RuleAction::Block,
                weight,
                label,
                &mut conds,
            )?;
            out_ids.push(id);
        }
        Ok(())
    }

    unsafe fn add_unconditional_filter(
        &self,
        layer: GUID,
        action: RuleAction,
        weight: u8,
        label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), WfpError> {
        let id = self.add_filter_raw(layer, action, weight, label, &mut [])?;
        out_ids.push(id);
        Ok(())
    }

    unsafe fn add_filter_raw(
        &self,
        layer_key: GUID,
        action: RuleAction,
        weight: u8,
        label: &str,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<u64, WfpError> {
        let mut name_w = to_wide(label);
        let mut prov_key = PROVIDER_KEY;
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: if self.persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                FWPM_FILTER_FLAGS::default()
            },
            providerKey: &mut prov_key,
            layerKey: layer_key,
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: match action {
                    RuleAction::Allow => FWP_ACTION_PERMIT,
                    RuleAction::Block => FWP_ACTION_BLOCK,
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let mut filter_id: u64 = 0;
        check_fwp(
            "FwpmFilterAdd0",
            FwpmFilterAdd0(self.handle, &filter, None, Some(&mut filter_id)),
        )?;
        Ok(filter_id)
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        unsafe {
            if let Some(ev_handle) = self.net_event_handle.take() {
                let _ = FwpmNetEventUnsubscribe0(self.handle, ev_handle);
            }
            if !self.handle.is_invalid() {
                // In Dynamic mode, cleanly delete filters/sublayer/provider on exit.
                // In Managed Persistent mode, keep filters active in BFE across restarts/boot
                // until explicit Admin `--uninstall-managed` / `--teardown` / `PurgeAllWfpFilters`.
                if !self.persistent && FwpmTransactionBegin0(self.handle, 0) == ERROR_SUCCESS.0 {
                    for id in self.active_filter_ids.drain(..) {
                        let _ = FwpmFilterDeleteById0(self.handle, id);
                    }
                    let _ = FwpmSubLayerDeleteByKey0(self.handle, &SUBLAYER_KEY);
                    let _ = FwpmProviderDeleteByKey0(self.handle, &PROVIDER_KEY);
                    let _ = FwpmTransactionCommit0(self.handle);
                }
                let _ = FwpmEngineClose0(self.handle);
            }
        }
    }
}

/// Harden our WFP Provider and Sublayer DACLs so only LocalSystem and Built-in Administrators
/// can modify or remove them (preventing tampering by standard or restricted processes).
unsafe fn harden_wfp_objects_dacl(engine: HANDLE) {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(
        w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)"),
        SDDL_REVISION_1,
        &mut sd,
        None,
    )
    .is_err()
    {
        return;
    }

    let mut dacl_present = BOOL::default();
    let mut dacl_defaulted = BOOL::default();
    let mut pdacl: *mut ACL = std::ptr::null_mut();
    if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted).is_ok()
        && dacl_present.as_bool()
        && !pdacl.is_null()
    {
        let _ = FwpmProviderSetSecurityInfoByKey0(
            engine,
            Some(&PROVIDER_KEY),
            DACL_SECURITY_INFORMATION.0,
            None,
            None,
            Some(pdacl),
            None,
        );
        let _ = FwpmSubLayerSetSecurityInfoByKey0(
            engine,
            Some(&SUBLAYER_KEY),
            DACL_SECURITY_INFORMATION.0,
            None,
            None,
            Some(pdacl),
            None,
        );
    }
    if !sd.0.is_null() {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_cidr_uses_host_byte_order() {
        assert_eq!(parse_ipv4_cidr("1.1.1.1"), Some((0x0101_0101, 0xFFFF_FFFF)));
        assert_eq!(
            parse_ipv4_cidr("192.168.1.42/24"),
            Some((0xC0A8_0100, 0xFFFF_FF00))
        );
        assert_eq!(parse_ipv4_cidr("0.0.0.0/0"), Some((0, 0)));
        assert_eq!(parse_ipv4_cidr("192.168.1.1/33"), None);
        assert_eq!(parse_ipv4_cidr("not-an-ip"), None);
    }

    #[test]
    fn ipv6_cidr_parsing() {
        let (octets, prefix) = parse_ipv6_cidr("::1").unwrap();
        assert_eq!(octets, Ipv6Addr::LOCALHOST.octets());
        assert_eq!(prefix, 128);
        assert_eq!(parse_ipv6_cidr("2001:db8::/32").unwrap().1, 32);
        assert_eq!(parse_ipv6_cidr("::1/129"), None);
    }

    #[test]
    fn direction_layer_mapping() {
        assert_eq!(layers_for_direction(RuleDirection::Outbound).len(), 2);
        assert_eq!(layers_for_direction(RuleDirection::Inbound).len(), 2);
        assert_eq!(layers_for_direction(RuleDirection::Both).len(), 4);
    }

    #[test]
    fn purge_handles_unprivileged_cleanly() {
        // Must either succeed (if elevated) or return AccessDenied cleanly without panicking.
        match WfpEngine::purge_all_tagged_artifacts() {
            Ok(_) | Err(WfpError::AccessDenied) => {}
            Err(other) => panic!("unexpected WFP error: {other}"),
        }
    }

    #[test]
    fn nt_device_path_maps_to_dos_drive_and_doh_ips_parse() {
        let drive_map = build_nt_drive_map();
        assert!(
            !drive_map.is_empty(),
            "Expected Windows QueryDosDeviceW drive map"
        );
        let sample = vec![(r"\device\harddiskvolume3".to_string(), "C:".to_string())];
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume3\Apps\app.exe", &sample),
            r"C:\Apps\app.exe"
        );
        for &ip in PUBLIC_DOH_RESOLVER_IPS {
            assert!(
                parse_ipv4_cidr(ip).is_some() || parse_ipv6_cidr(ip).is_some(),
                "Invalid DoH resolver IP: {ip}"
            );
        }
    }
}
