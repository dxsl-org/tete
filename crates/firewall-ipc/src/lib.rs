pub mod ring;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

pub use ring::{BandwidthRing, BandwidthSample};

/// Parse an IPv4 address or CIDR (e.g. `"1.1.1.1"` or `"192.168.1.0/24"`) into
/// **host byte order** `(addr, mask)`.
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
/// into `([u8; 16], prefix_len)`, zeroing trailing host bits.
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
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix_len)
    };
    let masked = (u128::from_be_bytes(ip.octets()) & mask).to_be_bytes();
    Some((masked, prefix_len))
}

/// Returns `true` when `input` is a syntactically valid IPv4/IPv6 address or CIDR block.
pub fn is_valid_ip_or_cidr(input: &str) -> bool {
    canonicalize_ip_or_cidr(input).is_some()
}

/// Strictly validate and canonicalize an IPv4/IPv6 address or CIDR block, rejecting any
/// whitespace, newlines, comments, or trailing tokens so the result is safe to embed in
/// firewall rulesets (e.g. `nft -f -`).
pub fn canonicalize_ip_or_cidr(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b'#' | b';' | b'{' | b'}' | b'"' | b'\'')
        })
    {
        return None;
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
            let p: u32 = prefix_part.parse().ok()?;
            if p > 32 {
                return None;
            }
            let mask = if p == 0 { 0u32 } else { !0u32 << (32 - p) };
            let masked = Ipv4Addr::from(u32::from(v4) & mask);
            return Some(format!("{masked}/{p}"));
        }
        if let Ok(v6) = ip_part.parse::<Ipv6Addr>() {
            let p: u8 = prefix_part.parse().ok()?;
            if p > 128 {
                return None;
            }
            let mask = if p == 0 { 0u128 } else { !0u128 << (128 - p) };
            let masked = Ipv6Addr::from(u128::from_be_bytes(v6.octets()) & mask);
            return Some(format!("{masked}/{p}"));
        }
        return None;
    }
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Returns `true` when `target` is contained within the IPv4/IPv6 address or CIDR `cidr_or_ip`.
pub fn cidr_contains_ip(cidr_or_ip: &str, target: IpAddr) -> bool {
    match target {
        IpAddr::V4(v4) => {
            if let Some((net, mask)) = parse_ipv4_cidr(cidr_or_ip) {
                (u32::from(v4) & mask) == net
            } else {
                false
            }
        }
        IpAddr::V6(v6) => {
            if let Some((net, prefix_len)) = parse_ipv6_cidr(cidr_or_ip) {
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                (u128::from_be_bytes(v6.octets()) & mask) == u128::from_be_bytes(net)
            } else {
                false
            }
        }
    }
}

/// Default local Windows Named Pipe exposed by `tete-service`.
/// Default local Named Pipe endpoint shared by `tete-service` and `tete`.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\TeteV1";

/// Maximum NDJSON IPC frame length accepted from a client (1 MiB) to prevent OOM DoS.
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    TcpV4,
    TcpV6,
    UdpV4,
    UdpV6,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::TcpV4 => "TCP",
            Protocol::TcpV6 => "TCP6",
            Protocol::UdpV4 => "UDP",
            Protocol::UdpV6 => "UDP6",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleAction {
    Allow,
    Block,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleAction::Allow => "allow",
            RuleAction::Block => "block",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(RuleAction::Allow),
            "block" => Some(RuleAction::Block),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleDirection {
    Outbound,
    Inbound,
    Both,
}

impl RuleDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleDirection::Outbound => "outbound",
            RuleDirection::Inbound => "inbound",
            RuleDirection::Both => "both",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "outbound" => Some(RuleDirection::Outbound),
            "inbound" => Some(RuleDirection::Inbound),
            "both" => Some(RuleDirection::Both),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleTarget {
    App { app_path: String },
    Domain { domain: String },
    Ip { ip: String },
}

impl RuleTarget {
    pub fn kind_str(&self) -> &'static str {
        match self {
            RuleTarget::App { .. } => "app",
            RuleTarget::Domain { .. } => "domain",
            RuleTarget::Ip { .. } => "ip",
        }
    }

    pub fn value_str(&self) -> &str {
        match self {
            RuleTarget::App { app_path } => app_path,
            RuleTarget::Domain { domain } => domain,
            RuleTarget::Ip { ip } => ip,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ClientRole {
    Admin,
    #[default]
    StandardUser,
}

impl ClientRole {
    pub fn is_admin(self) -> bool {
        matches!(self, ClientRole::Admin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum StorageMode {
    #[default]
    PortableExeDir,
    LocalAppDataFallback,
    ManagedProgramData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum NetworkProfile {
    #[default]
    HomePrivate,
    PublicStrict,
}

impl NetworkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkProfile::HomePrivate => "home_private",
            NetworkProfile::PublicStrict => "public_strict",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "public_strict" => NetworkProfile::PublicStrict,
            _ => NetworkProfile::HomePrivate,
        }
    }
}

/// High-level protection preset that bundles Tete's individual firewall, behavior, and
/// OS-hardening controls into a single clear choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SecurityProfile {
    #[default]
    Dev,
    Home,
    Enterprise,
    Custom,
}

impl SecurityProfile {
    pub const ALL: &'static [SecurityProfile] = &[
        SecurityProfile::Dev,
        SecurityProfile::Home,
        SecurityProfile::Enterprise,
        SecurityProfile::Custom,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            SecurityProfile::Dev => "dev",
            SecurityProfile::Home => "home",
            SecurityProfile::Enterprise => "enterprise",
            SecurityProfile::Custom => "custom",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "home" => SecurityProfile::Home,
            "enterprise" => SecurityProfile::Enterprise,
            "custom" => SecurityProfile::Custom,
            _ => SecurityProfile::Dev,
        }
    }
}

/// Detected OS edition and which kernel-level execution-hardening backends are supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OsHardeningCapabilities {
    pub os_edition: String,
    pub supports_wx_data_lock: bool,
    pub supports_applocker: bool,
    pub supports_wdac: bool,
    pub supports_fanotify_exec: bool,
}

/// Level of kernel-enforced OS execution hardening (NTFS W^X Data Lock + DLL/WSH lock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HardeningLevel {
    #[default]
    Off,
    SafeDataLock,
    StrictWorkstation,
}

impl HardeningLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            HardeningLevel::Off => "off",
            HardeningLevel::SafeDataLock => "safe_data_lock",
            HardeningLevel::StrictWorkstation => "strict_workstation",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "safe_data_lock" => HardeningLevel::SafeDataLock,
            "strict_workstation" => HardeningLevel::StrictWorkstation,
            _ => HardeningLevel::Off,
        }
    }
}

/// Enforcement mode for OS-level application-control policies (AppLocker, WDAC, Linux fanotify exec).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnterprisePolicyMode {
    #[default]
    Off,
    Audit,
    Enforce,
}

impl EnterprisePolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            EnterprisePolicyMode::Off => "off",
            EnterprisePolicyMode::Audit => "audit",
            EnterprisePolicyMode::Enforce => "enforce",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "audit" => EnterprisePolicyMode::Audit,
            "enforce" => EnterprisePolicyMode::Enforce,
            _ => EnterprisePolicyMode::Off,
        }
    }
}

/// Live state of OS W^X hardening, backup snapshot, pre-flight app inventory, and install window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HardeningStatus {
    pub level: HardeningLevel,
    pub locked_dirs: Vec<String>,
    pub dll_hardening_active: bool,
    pub wsh_disabled: bool,
    pub has_backup: bool,
    pub install_window_until: Option<i64>,
    pub preflight_apps: Vec<String>,
    #[serde(default)]
    pub applocker_mode: EnterprisePolicyMode,
    #[serde(default)]
    pub wdac_mode: EnterprisePolicyMode,
    #[serde(default)]
    pub wdac_reboot_required: bool,
    #[serde(default)]
    pub linux_exec_guard_mode: EnterprisePolicyMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExclusionKind {
    AppPath,
    FolderPrefix,
    FindingKind,
    PeerIp,
}

impl ExclusionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ExclusionKind::AppPath => "app_path",
            ExclusionKind::FolderPrefix => "folder_prefix",
            ExclusionKind::FindingKind => "finding_kind",
            ExclusionKind::PeerIp => "peer_ip",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "app_path" => Some(ExclusionKind::AppPath),
            "folder_prefix" => Some(ExclusionKind::FolderPrefix),
            "finding_kind" => Some(ExclusionKind::FindingKind),
            "peer_ip" => Some(ExclusionKind::PeerIp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallExclusion {
    pub id: i64,
    pub kind: ExclusionKind,
    pub pattern: String,
    pub note: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: i64,
    pub target: RuleTarget,
    pub action: RuleAction,
    pub direction: RuleDirection,
    pub enabled: bool,
    pub created_at: i64,
    pub note: Option<String>,
    #[serde(default)]
    pub locked_by_admin: bool,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<u8>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedTrafficEvent {
    pub timestamp_unix: i64,
    pub app_path: String,
    pub app_name: String,
    pub protocol: Protocol,
    pub remote_addr: String,
    pub remote_port: u16,
    pub rule_id: Option<i64>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBlockedIpEntry {
    pub ip: String,
    pub remaining_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub remote_hostname: Option<String>,
    pub state: String,
    pub pid: u32,
    pub app_path: String,
    pub app_name: String,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TrustLevel {
    SystemTrusted,
    VerifiedPublisher,
    #[default]
    Unsigned,
    Suspicious,
    HighRisk,
}

impl TrustLevel {
    pub fn badge_label(self) -> &'static str {
        match self {
            TrustLevel::SystemTrusted => "SYSTEM",
            TrustLevel::VerifiedPublisher => "SIGNED",
            TrustLevel::Unsigned => "UNSIGNED",
            TrustLevel::Suspicious => "SUSPICIOUS",
            TrustLevel::HighRisk => "HIGH RISK",
        }
    }

    pub fn severity_rank(self) -> u8 {
        match self {
            TrustLevel::SystemTrusted => 0,
            TrustLevel::VerifiedPublisher => 1,
            TrustLevel::Unsigned => 2,
            TrustLevel::Suspicious => 3,
            TrustLevel::HighRisk => 4,
        }
    }

    pub fn is_risky_or_unsigned(self) -> bool {
        matches!(
            self,
            TrustLevel::Unsigned | TrustLevel::Suspicious | TrustLevel::HighRisk
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecurityFindingKind {
    BinaryTampered,
    DllSideLoading,
    SuspiciousLineage,
    UnbackedRwxMemory,
    ThreatIntelMatch,
    DnsDga,
    DnsTunneling,
    C2Beaconing,
    DataExfiltration,
    LanPortScan,
    ZeroLeakBlocked,
    ArpSpoofMitm,
    InboundAttack,
    SuspiciousListener,
    PhishingHomograph,
    SuspiciousCommandLine,
    DirectIpC2,
    BotnetFanout,
    Cryptomining,
    /// Running process scored High Risk by the process inventory heuristics
    /// (masquerading, look-alike names, deleted image, parent mismatch...).
    SuspiciousProcess,
    /// Untrusted process abusing CPU / RAM / handles / disk I/O.
    ResourceAbuse,
    /// High-risk autostart entry (Run keys, services, tasks, Winlogon, IFEO...).
    SuspiciousPersistence,
    /// Running image or autostart file matched an offline SHA-256 IOC or a YARA-lite rule.
    KnownMalware,
    /// Unauthorized process accessed browser credentials/cookies, crypto wallet, or SSH/cloud keys.
    CredentialAccess,
    /// Signed or unsigned remote-access (RMM) or reverse-tunnel tool active externally.
    RemoteAccessTool,
}

impl SecurityFindingKind {
    pub fn badge_label(self) -> &'static str {
        match self {
            SecurityFindingKind::BinaryTampered => "TAMPERED",
            SecurityFindingKind::DllSideLoading => "DLL SIDELOAD",
            SecurityFindingKind::SuspiciousLineage => "LINEAGE",
            SecurityFindingKind::UnbackedRwxMemory => "RWX MEM",
            SecurityFindingKind::ThreatIntelMatch => "THREAT INTEL",
            SecurityFindingKind::DnsDga => "DGA DNS",
            SecurityFindingKind::DnsTunneling => "DNS TUNNEL",
            SecurityFindingKind::C2Beaconing => "C2 BEACON",
            SecurityFindingKind::DataExfiltration => "EXFILTRATION",
            SecurityFindingKind::LanPortScan => "LAN SCAN",
            SecurityFindingKind::ZeroLeakBlocked => "ZERO-LEAK",
            SecurityFindingKind::ArpSpoofMitm => "ARP MITM",
            SecurityFindingKind::InboundAttack => "INBOUND ATK",
            SecurityFindingKind::SuspiciousListener => "BIND SHELL",
            SecurityFindingKind::PhishingHomograph => "PHISHING IDN",
            SecurityFindingKind::SuspiciousCommandLine => "MAL-CMDLINE",
            SecurityFindingKind::DirectIpC2 => "DIRECT-IP C2",
            SecurityFindingKind::BotnetFanout => "BOTNET SCAN",
            SecurityFindingKind::Cryptomining => "CRYPTOMINER",
            SecurityFindingKind::SuspiciousProcess => "SUSP PROCESS",
            SecurityFindingKind::ResourceAbuse => "RESOURCE ABUSE",
            SecurityFindingKind::SuspiciousPersistence => "PERSISTENCE",
            SecurityFindingKind::KnownMalware => "MALWARE IOC",
            SecurityFindingKind::CredentialAccess => "CRED THEFT",
            SecurityFindingKind::RemoteAccessTool => "RMM / TUNNEL",
        }
    }

    /// True when the threat originates from an external/LAN attacking IP targeting this host.
    pub fn is_inbound_ip_attack(self) -> bool {
        matches!(self, SecurityFindingKind::InboundAttack)
    }

    /// True when the threat is a Layer-2 LAN/ARP spoofing attack without a local offending `.exe`.
    pub fn is_l2_network_attack(self) -> bool {
        matches!(self, SecurityFindingKind::ArpSpoofMitm)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub id: u64,
    pub timestamp_unix: i64,
    pub kind: SecurityFindingKind,
    pub severity: TrustLevel,
    pub app_path: String,
    pub app_name: String,
    pub pid: u32,
    pub target: String,
    pub detail: String,
    pub auto_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTrafficRow {
    pub app_path: String,
    pub app_name: String,
    pub active_connections: u32,
    pub primary_remote: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub session_rx_bytes: u64,
    pub session_tx_bytes: u64,
    pub rule_action: Option<RuleAction>,
    pub last_seen_unix: i64,
    #[serde(default)]
    pub trust_level: TrustLevel,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub risk_score: u8,
    #[serde(default)]
    pub risk_reasons: Vec<String>,
    #[serde(default)]
    pub sha256_prefix: Option<String>,
    #[serde(default)]
    pub parent_name: Option<String>,
    #[serde(default)]
    pub active_findings: Vec<SecurityFindingKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertPrompt {
    pub alert_id: u64,
    pub app_path: String,
    pub app_name: String,
    pub pid: u32,
    pub protocol: Protocol,
    pub remote_addr: String,
    pub remote_port: u16,
    pub remote_hostname: Option<String>,
    pub timestamp_unix: i64,
    pub quarantined: bool,
    #[serde(default)]
    pub trust_level: TrustLevel,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub risk_score: u8,
    #[serde(default)]
    pub risk_reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HistoryWindow {
    Today,
    Days7,
    Days30,
}

impl HistoryWindow {
    pub fn label(self) -> &'static str {
        match self {
            HistoryWindow::Today => "Today",
            HistoryWindow::Days7 => "7 Days",
            HistoryWindow::Days30 => "30 Days",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUsageSummary {
    pub app_path: String,
    pub app_name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub conn_count: u64,
    pub rule_action: Option<RuleAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyBucketPoint {
    pub bucket_hour_utc: i64,
    pub label: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceMode {
    ElevatedWfpEtw,
    ElevatedWfpIpHelper,
    UnprivilegedFallback,
}

impl ServiceMode {
    pub fn is_wfp_active(self) -> bool {
        matches!(
            self,
            ServiceMode::ElevatedWfpEtw | ServiceMode::ElevatedWfpIpHelper
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            ServiceMode::ElevatedWfpEtw => "WFP + ETW Active",
            ServiceMode::ElevatedWfpIpHelper => "WFP + IP Helper Active",
            ServiceMode::UnprivilegedFallback => "Monitor Mode (Unprivileged)",
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientRequest {
    Subscribe,
    SetAppRule {
        app_path: String,
        app_name: String,
        action: RuleAction,
        direction: RuleDirection,
    },
    RemoveAppRule {
        app_path: String,
    },
    AddDomainOrIpRule {
        target: RuleTarget,
        action: RuleAction,
        direction: RuleDirection,
        note: Option<String>,
        #[serde(default)]
        remote_port: Option<u16>,
        #[serde(default)]
        protocol: Option<u8>,
        #[serde(default)]
        expires_at: Option<i64>,
    },
    ToggleRule {
        rule_id: i64,
        enabled: bool,
    },
    DeleteRule {
        rule_id: i64,
    },
    SetAlertMode {
        enabled: bool,
        quarantine_unknown: bool,
    },
    ResolveAlert {
        alert_id: u64,
        action: RuleAction,
        remember: bool,
    },
    SetLockdown {
        enabled: bool,
    },
    SetProtectionSettings {
        alert_mode: bool,
        quarantine_unknown: bool,
        lockdown: bool,
        zero_leak_whitelist: bool,
        block_doh_bypass: bool,
        auto_block_threats: bool,
        #[serde(default)]
        auto_block_heuristics: bool,
        #[serde(default = "default_true")]
        monitor_signed_apps: bool,
    },
    SetSecurityProfile {
        profile: SecurityProfile,
    },
    ApplyHardening {
        level: HardeningLevel,
        disable_wsh: bool,
    },
    RunHardeningPreflight,
    OpenInstallWindow {
        minutes: u32,
    },
    RollbackHardening,
    ApplyAppLockerPolicy {
        mode: EnterprisePolicyMode,
    },
    ApplyWdacPolicy {
        mode: EnterprisePolicyMode,
    },
    ApplyLinuxExecGuard {
        mode: EnterprisePolicyMode,
    },
    SetManagedMode {
        enabled: bool,
    },
    ImportThreatFeed {
        indicators_text: String,
    },
    ClearSecurityFindings,
    UnblockAutoIp {
        ip: String,
    },
    UnquarantineApp {
        app_path: String,
    },
    ClearBlockedTraffic,
    SetNetworkProfile {
        profile: NetworkProfile,
    },
    AddExclusion {
        kind: ExclusionKind,
        pattern: String,
        note: Option<String>,
    },
    RemoveExclusion {
        id: i64,
    },
    ExportRules,
    ImportRules {
        rules_json: String,
    },
    SetLearningMode {
        hours: Option<u32>,
    },
    CheckForUpdates,
    QueryHistory {
        window: HistoryWindow,
    },
    PurgeAllWfpFilters,
    ShutdownDaemon,
    /// Enumerate autostart / persistence entries; answered with `AutorunsReport`.
    ScanAutoruns,
    /// End a process instance; `create_time` must match to defeat PID reuse.
    TerminateProcess {
        pid: u32,
        create_time: u64,
    },
    /// Download the MalwareBazaar "recent" SHA-256 feed. A non-empty `auth_key` is stored
    /// (DPAPI-encrypted) first; otherwise the saved key is used.
    UpdateMalwareFeed {
        #[serde(default)]
        auth_key: Option<String>,
    },
    /// Download the latest YARA rule pack from the `dxsl-org/tete-rules` GitHub releases
    /// (the rules are DRL-licensed, so they are not shipped with Tete).
    UpdateRulePack,
}

/// Machine-wide resource gauges, sampled on every process tick.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct SystemResources {
    /// Whole-machine CPU utilisation (`0.0..=100.0`).
    pub cpu_percent: f32,
    pub logical_cpus: u32,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub commit_used_bytes: u64,
    pub commit_limit_bytes: u64,
    pub process_count: u32,
    pub thread_count: u32,
    pub handle_count: u32,
    /// Sum of per-process read transfer rates (file + device + network I/O).
    pub io_read_bps: u64,
    /// Sum of per-process write transfer rates.
    pub io_write_bps: u64,
}

/// Kind of resource abuse currently observed for a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceHogKind {
    /// Sustained high share of total machine CPU.
    CpuHog,
    /// Private memory above an absolute / relative ceiling.
    MemoryHog,
    /// Private memory floor growing steadily over >= 10 minutes.
    MemoryLeak,
    /// Handle-count floor growing steadily, or an extreme handle count.
    HandleLeak,
    /// Sustained heavy read/write I/O throughput.
    DiskIoHog,
}

impl ResourceHogKind {
    pub fn badge_label(self) -> &'static str {
        match self {
            ResourceHogKind::CpuHog => "CPU HOG",
            ResourceHogKind::MemoryHog => "RAM HOG",
            ResourceHogKind::MemoryLeak => "MEM LEAK",
            ResourceHogKind::HandleLeak => "HANDLE LEAK",
            ResourceHogKind::DiskIoHog => "DISK I/O",
        }
    }
}

/// One running process with live resource counters and offline risk assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub pid: u32,
    pub parent_pid: u32,
    /// Process creation `FILETIME` (100 ns ticks); with `pid` it identifies the
    /// process instance and guards actions against PID reuse.
    pub create_time: u64,
    pub name: String,
    /// Full image path, or the bare name when the process cannot be opened.
    pub path: String,
    pub parent_name: Option<String>,
    /// Share of whole-machine CPU (`0.0..=100.0`, Task Manager semantics).
    pub cpu_percent: f32,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub io_read_bps: u64,
    pub io_write_bps: u64,
    pub handle_count: u32,
    pub thread_count: u32,
    pub net_connections: u32,
    pub trust_level: TrustLevel,
    pub publisher: Option<String>,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
    pub hogs: Vec<ResourceHogKind>,
}

/// Where an autostart (persistence) entry is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AutorunLocation {
    RunKey,
    RunOnceKey,
    StartupFolder,
    Service,
    Driver,
    ScheduledTask,
    Winlogon,
    IfeoDebugger,
    SilentProcessExit,
    AppInitDlls,
    ComHijack,
    WmiSubscription,
    BrowserExtension,
    PowerShellProfile,
}

impl AutorunLocation {
    pub fn badge_label(self) -> &'static str {
        match self {
            AutorunLocation::RunKey => "RUN KEY",
            AutorunLocation::RunOnceKey => "RUNONCE",
            AutorunLocation::StartupFolder => "STARTUP",
            AutorunLocation::Service => "SERVICE",
            AutorunLocation::Driver => "DRIVER",
            AutorunLocation::ScheduledTask => "TASK",
            AutorunLocation::Winlogon => "WINLOGON",
            AutorunLocation::IfeoDebugger => "IFEO",
            AutorunLocation::SilentProcessExit => "SILENT EXIT",
            AutorunLocation::AppInitDlls => "APPINIT",
            AutorunLocation::ComHijack => "COM HIJACK",
            AutorunLocation::WmiSubscription => "WMI",
            AutorunLocation::BrowserExtension => "BROWSER EXT",
            AutorunLocation::PowerShellProfile => "PS PROFILE",
        }
    }
}

/// One autostart entry with its resolved image and offline risk assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunEntry {
    pub location: AutorunLocation,
    /// Value name, service name, task path or startup file name.
    pub name: String,
    /// Registry key or file the entry was read from.
    pub source: String,
    /// Raw command line as registered.
    pub command: String,
    /// Resolved executable / DLL / script that actually runs (if resolvable).
    pub image_path: Option<String>,
    pub image_exists: bool,
    pub enabled: bool,
    pub trust_level: TrustLevel,
    pub publisher: Option<String>,
    pub is_microsoft: bool,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    InitialState {
        service_mode: ServiceMode,
        alert_mode: bool,
        quarantine_unknown: bool,
        lockdown: bool,
        #[serde(default)]
        zero_leak_whitelist: bool,
        #[serde(default)]
        block_doh_bypass: bool,
        #[serde(default = "default_true")]
        auto_block_threats: bool,
        #[serde(default)]
        auto_block_heuristics: bool,
        #[serde(default = "default_true")]
        monitor_signed_apps: bool,
        #[serde(default)]
        network_profile: NetworkProfile,
        #[serde(default)]
        security_profile: SecurityProfile,
        #[serde(default)]
        os_capabilities: OsHardeningCapabilities,
        #[serde(default)]
        hardening_status: Box<HardeningStatus>,
        #[serde(default)]
        learning_mode_until: Option<i64>,
        #[serde(default)]
        managed_mode: bool,
        #[serde(default)]
        client_role: ClientRole,
        #[serde(default)]
        storage_mode: StorageMode,
        #[serde(default)]
        storage_dir: String,
        #[serde(default)]
        threat_intel_count: usize,
        #[serde(default)]
        findings: Vec<SecurityFinding>,
        #[serde(default)]
        exclusions: Vec<FirewallExclusion>,
        #[serde(default)]
        recent_drops: Vec<BlockedTrafficEvent>,
        #[serde(default)]
        quarantined_apps: Vec<String>,
        #[serde(default)]
        auto_blocked_ips: Vec<AutoBlockedIpEntry>,
        rules: Vec<FirewallRule>,
        pending_alerts: Vec<AlertPrompt>,
        history_today: Vec<AppUsageSummary>,
        hourly_today: Vec<HourlyBucketPoint>,
    },
    TelemetryTick {
        timestamp_ms: u64,
        total_rx_bps: u64,
        total_tx_bps: u64,
        active_apps: Vec<AppTrafficRow>,
        connections: Vec<ConnectionSnapshot>,
    },
    RulesUpdated {
        rules: Vec<FirewallRule>,
    },
    AlertRaised {
        alert: AlertPrompt,
    },
    AlertResolved {
        alert_id: u64,
    },
    SettingsUpdated {
        alert_mode: bool,
        quarantine_unknown: bool,
        lockdown: bool,
        #[serde(default)]
        zero_leak_whitelist: bool,
        #[serde(default)]
        block_doh_bypass: bool,
        #[serde(default = "default_true")]
        auto_block_threats: bool,
        #[serde(default)]
        auto_block_heuristics: bool,
        #[serde(default = "default_true")]
        monitor_signed_apps: bool,
        #[serde(default)]
        network_profile: NetworkProfile,
        #[serde(default)]
        security_profile: SecurityProfile,
        #[serde(default)]
        learning_mode_until: Option<i64>,
        #[serde(default)]
        managed_mode: bool,
    },
    HardeningStatusUpdated {
        status: HardeningStatus,
    },
    ExclusionsUpdated {
        exclusions: Vec<FirewallExclusion>,
    },
    RulesExported {
        json: String,
    },
    SecurityFindingRaised {
        finding: SecurityFinding,
    },
    BlockedTrafficRaised {
        event: BlockedTrafficEvent,
    },
    ActiveBlocksUpdated {
        quarantined_apps: Vec<String>,
        auto_blocked_ips: Vec<AutoBlockedIpEntry>,
    },
    ThreatIntelUpdated {
        total_indicators: usize,
    },
    HistoryReport {
        window: HistoryWindow,
        apps: Vec<AppUsageSummary>,
        buckets: Vec<HourlyBucketPoint>,
    },
    OperationResult {
        ok: bool,
        message: String,
    },
    /// Process inventory + machine resource gauges (every ~2 s).
    ProcessTick {
        system: SystemResources,
        processes: Vec<ProcessRow>,
    },
    /// Result of `ClientRequest::ScanAutoruns`, sorted by descending risk.
    AutorunsReport {
        entries: Vec<AutorunEntry>,
    },
}

/// Encode a message as a single newline-delimited JSON frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decode a single newline-delimited JSON frame.
pub fn decode_frame<'a, T: Deserialize<'a>>(line: &'a str) -> Result<T, serde_json::Error> {
    serde_json::from_str(line.trim_end_matches(&['\r', '\n'][..]))
}

/// Format a byte count into a concise human-readable string.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else if b < TB {
        format!("{:.2} GB", b / GB)
    } else {
        format!("{:.2} TB", b / TB)
    }
}

/// Format a bytes-per-second throughput rate into a concise human-readable string.
pub fn format_rate(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let b = bps as f64;
    if bps < 1024 {
        format!("{bps} B/s")
    } else if b < MB {
        format!("{:.1} KB/s", b / KB)
    } else if b < GB {
        format!("{:.2} MB/s", b / MB)
    } else {
        format!("{:.2} GB/s", b / GB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndjson_roundtrip_client_requests() {
        let requests = vec![
            ClientRequest::Subscribe,
            ClientRequest::SetAppRule {
                app_path: r"C:\Program Files\App\app.exe".into(),
                app_name: "app.exe".into(),
                action: RuleAction::Block,
                direction: RuleDirection::Both,
            },
            ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Domain {
                    domain: "telemetry.example.com".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Outbound,
                note: Some("Block telemetry".into()),
                remote_port: Some(443),
                protocol: Some(6),
                expires_at: None,
            },
            ClientRequest::SetNetworkProfile {
                profile: NetworkProfile::PublicStrict,
            },
            ClientRequest::AddExclusion {
                kind: ExclusionKind::FolderPrefix,
                pattern: r"D:\Projects\target".into(),
                note: Some("Dev build dir".into()),
            },
            ClientRequest::RemoveExclusion { id: 3 },
            ClientRequest::ExportRules,
            ClientRequest::ImportRules {
                rules_json: "[]".into(),
            },
            ClientRequest::SetAlertMode {
                enabled: true,
                quarantine_unknown: true,
            },
            ClientRequest::ResolveAlert {
                alert_id: 42,
                action: RuleAction::Allow,
                remember: true,
            },
            ClientRequest::QueryHistory {
                window: HistoryWindow::Days7,
            },
            ClientRequest::PurgeAllWfpFilters,
            ClientRequest::UnblockAutoIp {
                ip: "198.51.100.7".into(),
            },
            ClientRequest::UnquarantineApp {
                app_path: r"C:\Temp\demo.exe".into(),
            },
            ClientRequest::ClearBlockedTraffic,
            ClientRequest::SetProtectionSettings {
                alert_mode: true,
                quarantine_unknown: true,
                lockdown: false,
                zero_leak_whitelist: false,
                block_doh_bypass: false,
                auto_block_threats: true,
                auto_block_heuristics: false,
                monitor_signed_apps: true,
            },
            ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Enterprise,
            },
            ClientRequest::ApplyHardening {
                level: HardeningLevel::SafeDataLock,
                disable_wsh: true,
            },
            ClientRequest::RunHardeningPreflight,
            ClientRequest::OpenInstallWindow { minutes: 15 },
            ClientRequest::RollbackHardening,
            ClientRequest::ApplyAppLockerPolicy {
                mode: EnterprisePolicyMode::Audit,
            },
            ClientRequest::ApplyWdacPolicy {
                mode: EnterprisePolicyMode::Audit,
            },
            ClientRequest::ApplyLinuxExecGuard {
                mode: EnterprisePolicyMode::Enforce,
            },
            ClientRequest::ScanAutoruns,
            ClientRequest::UpdateMalwareFeed {
                auth_key: Some("k".repeat(32)),
            },
            ClientRequest::UpdateRulePack,
            ClientRequest::TerminateProcess {
                pid: 4242,
                create_time: 133_000_000_000_000_000,
            },
            ClientRequest::SetLearningMode { hours: Some(24) },
            ClientRequest::CheckForUpdates,
        ];
        assert_eq!(
            SecurityFindingKind::RemoteAccessTool.badge_label(),
            "RMM / TUNNEL"
        );

        for req in requests {
            let encoded = encode_frame(&req).expect("encode");
            assert!(encoded.ends_with(b"\n"));
            let line = std::str::from_utf8(&encoded).expect("utf8");
            let decoded: ClientRequest = decode_frame(line).expect("decode");
            assert_eq!(req, decoded);
        }
    }

    #[test]
    fn ndjson_roundtrip_server_events() {
        let ev = ServerEvent::TelemetryTick {
            timestamp_ms: 1_700_000_000_000,
            total_rx_bps: 1_500_000,
            total_tx_bps: 250_000,
            active_apps: vec![AppTrafficRow {
                app_path: r"C:\Windows\System32\svchost.exe".into(),
                app_name: "svchost.exe".into(),
                active_connections: 3,
                primary_remote: "1.1.1.1:443".into(),
                rx_bps: 1024,
                tx_bps: 512,
                session_rx_bytes: 50_000,
                session_tx_bytes: 20_000,
                rule_action: Some(RuleAction::Allow),
                last_seen_unix: 1_700_000_000,
                trust_level: TrustLevel::SystemTrusted,
                publisher: Some("Microsoft Windows".into()),
                risk_score: 0,
                risk_reasons: vec![],
                sha256_prefix: Some("a1b2c3d4e5f60708".into()),
                parent_name: Some("services.exe".into()),
                active_findings: vec![],
            }],
            connections: vec![],
        };
        let encoded = encode_frame(&ev).expect("encode");
        let decoded: ServerEvent =
            decode_frame(std::str::from_utf8(&encoded).unwrap()).expect("decode");
        assert_eq!(ev, decoded);

        let proc_ev = ServerEvent::ProcessTick {
            system: SystemResources {
                cpu_percent: 42.5,
                logical_cpus: 8,
                mem_total_bytes: 16 << 30,
                mem_used_bytes: 9 << 30,
                commit_used_bytes: 12 << 30,
                commit_limit_bytes: 24 << 30,
                process_count: 210,
                thread_count: 3100,
                handle_count: 98_000,
                io_read_bps: 1_000_000,
                io_write_bps: 250_000,
            },
            processes: vec![ProcessRow {
                pid: 4242,
                parent_pid: 1000,
                create_time: 133_000_000_000_000_000,
                name: "xmrig.exe".into(),
                path: r"C:\Users\A\AppData\Roaming\xmrig.exe".into(),
                parent_name: Some("explorer.exe".into()),
                cpu_percent: 87.5,
                working_set_bytes: 300 << 20,
                private_bytes: 280 << 20,
                io_read_bps: 0,
                io_write_bps: 0,
                handle_count: 400,
                thread_count: 9,
                net_connections: 1,
                trust_level: TrustLevel::HighRisk,
                publisher: None,
                risk_score: 75,
                risk_reasons: vec!["Unsigned process with sustained high CPU".into()],
                hogs: vec![ResourceHogKind::CpuHog],
            }],
        };
        let encoded = encode_frame(&proc_ev).expect("encode");
        let decoded: ServerEvent =
            decode_frame(std::str::from_utf8(&encoded).unwrap()).expect("decode");
        assert_eq!(proc_ev, decoded);

        let drop_ev = ServerEvent::BlockedTrafficRaised {
            event: BlockedTrafficEvent {
                timestamp_unix: 1_700_000_000,
                app_path: r"C:\Temp\app.exe".into(),
                app_name: "app.exe".into(),
                protocol: Protocol::TcpV4,
                remote_addr: "203.0.113.10".into(),
                remote_port: 443,
                rule_id: Some(7),
                reason: "Blocked by Rule #7".into(),
            },
        };
        let encoded = encode_frame(&drop_ev).expect("encode");
        let decoded: ServerEvent =
            decode_frame(std::str::from_utf8(&encoded).unwrap()).expect("decode");
        assert_eq!(drop_ev, decoded);

        let blocks_ev = ServerEvent::ActiveBlocksUpdated {
            quarantined_apps: vec![r"c:\temp\app.exe".into()],
            auto_blocked_ips: vec![AutoBlockedIpEntry {
                ip: "198.51.100.7".into(),
                remaining_secs: 1200,
            }],
        };
        let encoded = encode_frame(&blocks_ev).expect("encode");
        let decoded: ServerEvent =
            decode_frame(std::str::from_utf8(&encoded).unwrap()).expect("decode");
        assert_eq!(blocks_ev, decoded);
    }

    #[test]
    fn format_bytes_and_rates() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(842), "842 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");

        assert_eq!(format_rate(0), "0 B/s");
        assert_eq!(format_rate(1024), "1.0 KB/s");
        assert_eq!(format_rate(2 * 1024 * 1024), "2.00 MB/s");
    }

    #[test]
    fn client_role_defaults_fail_closed() {
        assert_eq!(ClientRole::default(), ClientRole::StandardUser);
        assert!(!ClientRole::default().is_admin());
    }

    #[test]
    fn cidr_parsing_and_validation() {
        assert_eq!(
            parse_ipv4_cidr("192.168.1.42/24"),
            Some((u32::from(Ipv4Addr::new(192, 168, 1, 0)), 0xFFFF_FF00))
        );
        assert_eq!(
            parse_ipv4_cidr("1.1.1.1"),
            Some((u32::from(Ipv4Addr::new(1, 1, 1, 1)), 0xFFFF_FFFF))
        );
        assert!(parse_ipv4_cidr("1.1.1.1/33").is_none());
        assert_eq!(
            parse_ipv6_cidr("2001:db8::5/32"),
            Some((Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0).octets(), 32))
        );
        assert!(parse_ipv6_cidr("2001:db8::/129").is_none());
        assert!(is_valid_ip_or_cidr("10.0.0.0/8"));
        assert!(is_valid_ip_or_cidr("2606:4700::1111"));
        assert!(!is_valid_ip_or_cidr("not-an-ip"));
        assert_eq!(
            canonicalize_ip_or_cidr("192.168.1.42/24").as_deref(),
            Some("192.168.1.0/24")
        );
        assert!(canonicalize_ip_or_cidr("1.2.3.4/24\nflush ruleset").is_none());
        assert!(canonicalize_ip_or_cidr("1.2.3.4/32 drop #").is_none());
        assert!(cidr_contains_ip(
            "192.168.1.0/24",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        ));
        assert!(!cidr_contains_ip(
            "192.168.1.0/24",
            IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))
        ));
        assert!(cidr_contains_ip(
            "2001:db8::/32",
            "2001:db8::1".parse().unwrap()
        ));
    }
}
