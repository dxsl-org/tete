//! Platform-neutral telemetry, firewall, IPC, forensics, and process DTOs & pure helpers.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use firewall_ipc::{
    AppTrafficRow, AutorunEntry, ClientRequest, ClientRole, ConnectionSnapshot, ProcessRow,
    Protocol, SecurityFindingKind, ServerEvent, SystemResources, TrustLevel,
};
use tokio::sync::mpsc;

use crate::db::KnownAppIdentity;
use crate::trust_types::SignatureStatus;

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

#[derive(Debug, Clone)]
pub struct StartedProcessEvent {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SensitiveFileEvent {
    pub pid: u32,
    pub file_path: String,
    pub category: &'static str,
}

#[derive(Debug, Clone, Default)]
pub struct WfpProtectionOptions {
    pub lockdown: bool,
    pub zero_leak_whitelist: bool,
    pub block_doh_bypass: bool,
    pub public_strict: bool,
    pub auto_blocked_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct WfpDropEvent {
    pub app_path: String,
    pub app_name: String,
    pub protocol: Protocol,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub rule_id: Option<i64>,
    pub reason: String,
    pub is_zero_leak: bool,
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

#[derive(Debug, Clone)]
pub struct IncomingClientCommand {
    pub request: ClientRequest,
    pub client_role: ClientRole,
    pub reply_tx: Option<mpsc::Sender<ServerEvent>>,
}

#[derive(Debug, Clone)]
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

/// Resolve domain A/AAAA records asynchronously with a bounded timeout.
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

/// True when an autostart entry warrants a `SuspiciousPersistence` or `KnownMalware` finding.
pub fn is_alert_worthy(entry: &AutorunEntry) -> bool {
    entry.enabled && entry.trust_level == TrustLevel::HighRisk
}

const OFFICE_OR_READER_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitreader.exe",
    "onenote.exe",
    "mspub.exe",
];

const SHELL_OR_LOLBIN_CHILDREN: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

const SERVICE_PARENTS: &[&str] = &["wmiprvse.exe", "services.exe", "svchost.exe", "taskeng.exe"];

const BROWSER_OR_EXPLORER_PARENTS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "explorer.exe",
];

const CLICKFIX_LOLBIN_CHILDREN: &[&str] = &[
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationCheck {
    Unchanged,
    TrustedVendorUpdate,
    /// Unsigned allowed binary changed on disk (e.g. local dev rebuild); warn without auto-ban.
    UnsignedModified {
        old_hash: String,
        new_hash: String,
    },
    Tampered {
        old_hash: String,
        new_hash: String,
    },
}

fn parse_composite_thumbprint(tp: &str) -> (&str, Option<&str>) {
    let (leaf, rest) = tp.split_once('|').unwrap_or((tp, ""));
    let publisher = rest.split('|').find_map(|part| {
        part.strip_prefix("pub:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    (leaf, publisher)
}

/// Binary Mutation Guard: detect when a previously Allowed executable changes its SHA-256 hash.
/// - Unsigned -> Unsigned: returns `UnsignedModified` (warn only, never auto-ban dev rebuilds).
/// - Signed -> Signed: allows `TrustedVendorUpdate` ONLY when leaf thumbprint matches OR
///   normalized publisher identity matches (`<leaf>|pub:<publisher>|root:<root>`). Bare Root CA
///   equality is explicitly rejected to stop cross-publisher stolen-cert bypasses.
pub fn check_binary_mutation(
    prev: &KnownAppIdentity,
    current_sha256: &str,
    current_sig: &SignatureStatus,
) -> MutationCheck {
    if prev.decision != "allow" {
        return MutationCheck::Unchanged;
    }
    let Some(ref old_hash) = prev.sha256 else {
        return MutationCheck::Unchanged;
    };
    if old_hash.eq_ignore_ascii_case(current_sha256) {
        return MutationCheck::Unchanged;
    }
    // Wait until signature verification finishes before accusing an app of tampering.
    if matches!(current_sig, SignatureStatus::Pending) {
        return MutationCheck::Unchanged;
    }

    // Unsigned allowed binary modified on disk (e.g., local compiler rebuild) -> soft warning only.
    if prev.signer_thumbprint.is_none() && !matches!(current_sig, SignatureStatus::Signed { .. }) {
        return MutationCheck::UnsignedModified {
            old_hash: old_hash.clone(),
            new_hash: current_sha256.to_string(),
        };
    }

    if let (
        Some(prev_tp),
        SignatureStatus::Signed {
            publisher: curr_pub_raw,
            thumbprint: Some(curr_tp),
            ..
        },
    ) = (prev.signer_thumbprint.as_deref(), current_sig)
    {
        if prev_tp.eq_ignore_ascii_case(curr_tp) {
            return MutationCheck::TrustedVendorUpdate;
        }
        let (prev_leaf, prev_pub) = parse_composite_thumbprint(prev_tp);
        let (curr_leaf, curr_pub) = parse_composite_thumbprint(curr_tp);
        if prev_leaf.eq_ignore_ascii_case(curr_leaf) {
            return MutationCheck::TrustedVendorUpdate;
        }
        let curr_pub_eff = curr_pub.or_else(|| {
            let p = curr_pub_raw.trim();
            (!p.is_empty()).then_some(p)
        });
        if let (Some(pp), Some(cp)) = (prev_pub, curr_pub_eff) {
            if pp.eq_ignore_ascii_case(cp) {
                return MutationCheck::TrustedVendorUpdate;
            }
        }
    }

    MutationCheck::Tampered {
        old_hash: old_hash.clone(),
        new_hash: current_sha256.to_string(),
    }
}

/// Flag suspicious parent-child process lineage chains associated with phishing macros,
/// living-off-the-land execution, and service abuse.
pub fn detect_suspicious_lineage(
    app_name: &str,
    app_path: &str,
    parent_name: Option<&str>,
    has_external_net: bool,
) -> Option<String> {
    let parent = parent_name?.to_lowercase();
    let child = app_name.to_lowercase();
    let path_lower = app_path.to_lowercase();

    if OFFICE_OR_READER_PARENTS.iter().any(|&p| p == parent) {
        if SHELL_OR_LOLBIN_CHILDREN.iter().any(|&c| c == child) {
            return Some(format!(
                "Document/Office app ({parent}) spawned script/shell ({child})"
            ));
        }
        if BROWSER_OR_EXPLORER_PARENTS.iter().any(|&p| p == parent)
            && CLICKFIX_LOLBIN_CHILDREN.iter().any(|&c| c == child)
        {
            return Some(format!(
                "Suspicious ClickFix/LNK execution: {parent} spawned LOLBin ({child})"
            ));
        }

        if has_external_net
            && !matches!(
                child.as_str(),
                "chrome.exe" | "msedge.exe" | "firefox.exe" | "brave.exe" | "teams.exe"
            )
        {
            return Some(format!(
                "Document/Office app ({parent}) spawned unexpected network child ({child})"
            ));
        }
    }

    if BROWSER_OR_EXPLORER_PARENTS.iter().any(|&p| p == parent)
        && CLICKFIX_LOLBIN_CHILDREN.iter().any(|&c| c == child)
    {
        return Some(format!(
            "Suspicious ClickFix/LNK execution: {parent} spawned LOLBin ({child})"
        ));
    }

    if has_external_net
        && SERVICE_PARENTS.iter().any(|&p| p == parent)
        && (path_lower.contains(r"\users\")
            || path_lower.contains(r"\temp\")
            || path_lower.contains(r"\public\"))
    {
        return Some(format!(
            "System service ({parent}) spawned user-writable network binary ({child})"
        ));
    }

    None
}
