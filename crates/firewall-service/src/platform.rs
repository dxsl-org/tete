//! Platform-neutral abstraction traits separating `engine` from OS-specific backends.
//!
//! Zero Win32 dependencies — ready to move directly into `tete-core` in Phase 3.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use firewall_ipc::{AutorunEntry, ClientRequest, ClientRole, FirewallRule, RuleAction};

use crate::etw::{DnsQueryEvent, SensitiveFileEvent, StartedProcessEvent};
use crate::filescan::FileScanner;
use crate::intrusion::ArpEntry;
use crate::monitor::MonitorTickOutput;
use crate::trust_types::SignatureStatus;
use crate::wfp::{WfpDropEvent, WfpProtectionOptions};

/// Kernel/OS packet filtering backend (Windows: WFP; future Linux: nftables/eBPF).
pub trait FirewallBackend: Send {
    fn sync_rules(
        &mut self,
        rules: &[FirewallRule],
        quarantine_apps: &HashSet<String>,
        session_allow_apps: &HashSet<String>,
        options: &WfpProtectionOptions,
        resolved_domains: &HashMap<String, Vec<IpAddr>>,
    ) -> Result<usize, String>;

    fn sync_dynamic_blocks(
        &mut self,
        quarantine_apps: &HashSet<String>,
        auto_blocked_ips: &HashMap<IpAddr, i64>,
    ) -> Result<usize, String>;

    fn drain_drop_events(&self) -> Vec<WfpDropEvent>;

    fn clear_active_filters(&mut self) -> Result<usize, String>;
}

/// Live network, DNS, process-start, and sensitive-file telemetry source
/// (Windows: IP Helper + ETW; future Linux: netlink/eBPF + fanotify).
pub trait TelemetrySource: Send {
    fn has_realtime_events(&self) -> bool;
    fn is_realtime_healthy(&self) -> bool;
    fn restart_realtime(&mut self) -> Result<(), String>;
    fn drain_started_processes(&self) -> Vec<StartedProcessEvent>;
    fn drain_sensitive_files(&self) -> Vec<SensitiveFileEvent>;
    fn drain_dns_events(&self) -> Vec<DnsQueryEvent>;
    fn sample_network(
        &mut self,
        app_rules: &HashMap<String, RuleAction>,
        now_unix: i64,
    ) -> MonitorTickOutput;
    fn resolve_process(&mut self, pid: u32) -> (String, String);
    fn process_image_path(&self, pid: u32) -> Option<String>;
    fn prune(&mut self);
    fn stop_realtime(&mut self);
}

/// Offline executable signature/trust verifier
/// (Windows: Authenticode + Catalog; future Linux: package-manager ownership + permissions).
pub trait TrustVerifier: Send + Sync {
    fn verify_signature(&self, path: &Path) -> SignatureStatus;
}

/// System persistence / autostart scanner
/// (Windows: Registry/SCM/Tasks/WMI/COM; future Linux: systemd/cron/ld.so.preload/XDG).
pub trait PersistenceScanner: Send + Sync {
    fn scan_autoruns(&self, scanner: &FileScanner) -> Vec<AutorunEntry>;
}

/// Host OS services used by the core engine (elevation, hardening, firewall lifecycle,
/// ARP/gateway enumeration, RBAC, process termination, path normalization).
pub trait HostPlatform: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn harden_process(&self);
    fn open_firewall(&self, persistent: bool) -> Result<Box<dyn FirewallBackend>, String>;
    fn purge_all_firewall_artifacts(&self) -> Result<usize, String>;
    fn collect_protected_ips(&self) -> HashSet<IpAddr>;
    fn collect_arp_and_gateways(&self) -> (HashMap<u32, Ipv4Addr>, Vec<ArpEntry>);
    fn ensure_ui_watchdog(&self);
    fn terminate_process(&self, pid: u32, create_time: u64) -> Result<String, String>;
    fn authorize_request(
        &self,
        managed_mode: bool,
        role: ClientRole,
        req: &ClientRequest,
        rules: &[FirewallRule],
    ) -> Result<(), String>;
    fn is_protected_binary(&self, app_path: &str) -> bool;
    fn normalize_path(&self, raw: &str) -> String;
}

/// Complete platform implementation bundle injected into `EngineState`.
pub struct PlatformBundle {
    pub host: Arc<dyn HostPlatform>,
    pub telemetry: Box<dyn TelemetrySource>,
    pub trust: Arc<dyn TrustVerifier>,
    pub persistence: Arc<dyn PersistenceScanner>,
}
