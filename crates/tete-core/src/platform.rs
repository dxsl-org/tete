//! Platform-neutral abstraction traits separating `tete-core` from OS-specific backends.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use firewall_ipc::{AutorunEntry, ClientRequest, ClientRole, FirewallRule, RuleAction};

use crate::filescan::FileScanner;
use crate::intrusion::ArpEntry;
use crate::trust_types::SignatureStatus;
use crate::types::{
    DnsQueryEvent, MonitorTickOutput, SensitiveFileEvent, StartedProcessEvent, WfpDropEvent,
    WfpProtectionOptions,
};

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
/// ARP/gateway enumeration, RBAC, process termination, path normalization, feed downloads).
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
    fn os_capabilities(&self) -> firewall_ipc::OsHardeningCapabilities {
        firewall_ipc::OsHardeningCapabilities::default()
    }
    fn hardening_status(&self, _data_dir: &Path) -> firewall_ipc::HardeningStatus {
        firewall_ipc::HardeningStatus::default()
    }
    fn run_hardening_preflight(
        &self,
        _data_dir: &Path,
    ) -> Result<firewall_ipc::HardeningStatus, String> {
        Err("OS hardening pre-flight is not supported on this platform".into())
    }
    fn apply_hardening(
        &self,
        _data_dir: &Path,
        _level: firewall_ipc::HardeningLevel,
        _disable_wsh: bool,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        Err("OS hardening is not supported on this platform".into())
    }
    fn open_install_window(
        &self,
        _data_dir: &Path,
        _minutes: u32,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        Err("Admin install window is not supported on this platform".into())
    }
    fn rollback_hardening(
        &self,
        _data_dir: &Path,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        Err("OS hardening rollback is not supported on this platform".into())
    }
    fn check_install_window_expiry(
        &self,
        _data_dir: &Path,
        _now_unix: i64,
    ) -> Option<firewall_ipc::HardeningStatus> {
        None
    }
    fn apply_applocker_policy(
        &self,
        _data_dir: &Path,
        _mode: firewall_ipc::EnterprisePolicyMode,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        Err("AppLocker policy orchestration is only supported on Windows Pro/Enterprise".into())
    }
    fn apply_wdac_policy(
        &self,
        _data_dir: &Path,
        _mode: firewall_ipc::EnterprisePolicyMode,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        Err("WDAC policy orchestration is only supported on Windows".into())
    }
    fn apply_linux_exec_guard(
        &self,
        _data_dir: &Path,
        _mode: firewall_ipc::EnterprisePolicyMode,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        Err("fanotify execution guard is only supported on Linux".into())
    }
    fn update_malware_feed(
        &self,
        _scanner: &FileScanner,
        _data_dir: &Path,
        _auth_key: Option<&str>,
    ) -> Result<String, String> {
        Err("Malware feed updates are not supported on this platform".into())
    }
    fn update_rule_pack(&self, _scanner: &FileScanner, _data_dir: &Path) -> Result<String, String> {
        Err("Rule pack updates are not supported on this platform".into())
    }
    fn check_latest_release(
        &self,
        _current_version: &str,
    ) -> Result<Option<(String, String)>, String> {
        Err("Release update checks are not supported on this platform".into())
    }
}

/// Complete platform implementation bundle injected into `EngineState`.
pub struct PlatformBundle {
    pub host: Arc<dyn HostPlatform>,
    pub telemetry: Box<dyn TelemetrySource>,
    pub trust: Arc<dyn TrustVerifier>,
    pub persistence: Arc<dyn PersistenceScanner>,
    /// Optional pre-loaded `FileScanner` (avoids compiling the YARA rule pack twice when
    /// the host already created a scanner for its background process sampler).
    pub file_scanner: Option<FileScanner>,
}
