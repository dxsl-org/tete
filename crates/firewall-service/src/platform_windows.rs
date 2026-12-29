//! Windows implementations of the 5 core platform traits.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use firewall_ipc::{AutorunEntry, ClientRequest, ClientRole, FirewallRule, RuleAction};

use crate::autoruns::scan_autoruns_with;
use crate::etw::{DnsQueryEvent, EtwNetworkCollector, SensitiveFileEvent, StartedProcessEvent};
use crate::filescan::FileScanner;
use crate::intrusion::ArpEntry;
use crate::managed::{
    authorize_client_request, ensure_user_session_ui_running, is_current_process_elevated_admin,
    is_protected_critical_binary, normalize_rule_path,
};
use crate::monitor::{MonitorTickOutput, NetworkMonitor};
use crate::net_platform::{collect_protected_infrastructure_ips, collect_system_arp_and_gateways};
use crate::platform::{
    FirewallBackend, HostPlatform, PersistenceScanner, PlatformBundle, TelemetrySource,
    TrustVerifier,
};
#[cfg(not(test))]
use crate::service_scm::harden_current_process_dacl;
use crate::sysres::{process_image_path, terminate_process};
use crate::trust::verify_file_signature;
use crate::trust_types::SignatureStatus;
use crate::wfp::{WfpDropEvent, WfpEngine, WfpProtectionOptions};

impl FirewallBackend for WfpEngine {
    fn sync_rules(
        &mut self,
        rules: &[FirewallRule],
        quarantine_apps: &HashSet<String>,
        session_allow_apps: &HashSet<String>,
        options: &WfpProtectionOptions,
        resolved_domains: &HashMap<String, Vec<IpAddr>>,
    ) -> Result<usize, String> {
        WfpEngine::sync_rules(
            self,
            rules,
            quarantine_apps,
            session_allow_apps,
            options,
            resolved_domains,
        )
        .map_err(|e| e.to_string())
    }

    fn sync_dynamic_blocks(
        &mut self,
        quarantine_apps: &HashSet<String>,
        auto_blocked_ips: &HashMap<IpAddr, i64>,
    ) -> Result<usize, String> {
        WfpEngine::sync_dynamic_blocks(self, quarantine_apps, auto_blocked_ips)
            .map_err(|e| e.to_string())
    }

    fn drain_drop_events(&self) -> Vec<WfpDropEvent> {
        WfpEngine::drain_zero_leak_drops(self)
    }

    fn clear_active_filters(&mut self) -> Result<usize, String> {
        WfpEngine::clear_active_filters(self).map_err(|e| e.to_string())
    }
}

pub struct WindowsTelemetry {
    monitor: NetworkMonitor,
    etw: Option<EtwNetworkCollector>,
}

impl WindowsTelemetry {
    pub fn new(start_etw: bool) -> Self {
        let etw = if start_etw {
            match EtwNetworkCollector::start() {
                Ok(c) => {
                    tracing::info!("Kernel Network + DNS-Client ETW collector started");
                    Some(c)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "ETW collector unavailable; using IP Helper fallback");
                    None
                }
            }
        } else {
            None
        };
        Self {
            monitor: NetworkMonitor::new(),
            etw,
        }
    }
}

impl TelemetrySource for WindowsTelemetry {
    fn has_realtime_events(&self) -> bool {
        self.etw.is_some()
    }

    fn is_realtime_healthy(&self) -> bool {
        self.etw.as_ref().is_none_or(|e| e.is_running())
    }

    fn restart_realtime(&mut self) -> Result<(), String> {
        let restarted = EtwNetworkCollector::start().map_err(|e| e.to_string())?;
        self.etw = Some(restarted);
        Ok(())
    }

    fn drain_started_processes(&self) -> Vec<StartedProcessEvent> {
        self.etw
            .as_ref()
            .map(|e| e.drain_started_processes())
            .unwrap_or_default()
    }

    fn drain_sensitive_files(&self) -> Vec<SensitiveFileEvent> {
        self.etw
            .as_ref()
            .map(|e| e.drain_sensitive_files())
            .unwrap_or_default()
    }

    fn drain_dns_events(&self) -> Vec<DnsQueryEvent> {
        self.etw
            .as_ref()
            .map(|e| e.drain_dns_events())
            .unwrap_or_default()
    }

    fn sample_network(
        &mut self,
        app_rules: &HashMap<String, RuleAction>,
        now_unix: i64,
    ) -> MonitorTickOutput {
        let etw_deltas = self.etw.as_ref().map(|e| e.drain_deltas());
        self.monitor
            .sample(etw_deltas.as_ref(), app_rules, now_unix)
    }

    fn resolve_process(&mut self, pid: u32) -> (String, String) {
        self.monitor.resolve_process(pid)
    }

    fn process_image_path(&self, pid: u32) -> Option<String> {
        process_image_path(pid)
    }

    fn prune(&mut self) {
        self.monitor.prune();
    }

    fn stop_realtime(&mut self) {
        drop(self.etw.take());
    }
}

pub struct WindowsTrustVerifier;

impl TrustVerifier for WindowsTrustVerifier {
    fn verify_signature(&self, path: &Path) -> SignatureStatus {
        verify_file_signature(path)
    }
}

pub struct WindowsPersistenceScanner;

impl PersistenceScanner for WindowsPersistenceScanner {
    fn scan_autoruns(&self, scanner: &FileScanner) -> Vec<AutorunEntry> {
        scan_autoruns_with(scanner)
    }
}

pub struct WindowsHostPlatform;

impl HostPlatform for WindowsHostPlatform {
    fn is_elevated(&self) -> bool {
        is_current_process_elevated_admin()
    }

    fn harden_process(&self) {
        #[cfg(not(test))]
        if is_current_process_elevated_admin() {
            harden_current_process_dacl();
        }
    }

    fn open_firewall(&self, persistent: bool) -> Result<Box<dyn FirewallBackend>, String> {
        WfpEngine::open(persistent)
            .map(|e| Box::new(e) as Box<dyn FirewallBackend>)
            .map_err(|e| e.to_string())
    }

    fn purge_all_firewall_artifacts(&self) -> Result<usize, String> {
        WfpEngine::purge_all_tagged_artifacts().map_err(|e| e.to_string())
    }

    fn collect_protected_ips(&self) -> HashSet<IpAddr> {
        collect_protected_infrastructure_ips()
    }

    fn collect_arp_and_gateways(&self) -> (HashMap<u32, Ipv4Addr>, Vec<ArpEntry>) {
        collect_system_arp_and_gateways()
    }

    fn ensure_ui_watchdog(&self) {
        ensure_user_session_ui_running(None);
    }

    fn terminate_process(&self, pid: u32, create_time: u64) -> Result<String, String> {
        terminate_process(pid, create_time)
    }

    fn authorize_request(
        &self,
        managed_mode: bool,
        role: ClientRole,
        req: &ClientRequest,
        rules: &[FirewallRule],
    ) -> Result<(), String> {
        authorize_client_request(managed_mode, role, req, rules)
    }

    fn is_protected_binary(&self, app_path: &str) -> bool {
        is_protected_critical_binary(app_path)
    }

    fn normalize_path(&self, raw: &str) -> String {
        normalize_rule_path(raw)
    }

    fn update_malware_feed(
        &self,
        scanner: &FileScanner,
        data_dir: &Path,
        auth_key: Option<&str>,
    ) -> Result<String, String> {
        crate::feeds::update_malwarebazaar(scanner, data_dir, auth_key)
    }

    fn update_rule_pack(&self, scanner: &FileScanner, data_dir: &Path) -> Result<String, String> {
        crate::feeds::update_rule_pack(scanner, data_dir)
    }

    fn check_latest_release(
        &self,
        current_version: &str,
    ) -> Result<Option<(String, String)>, String> {
        crate::feeds::check_latest_release(current_version)
    }
}

struct BackgroundThreadGuard(bool);

impl Drop for BackgroundThreadGuard {
    fn drop(&mut self) {
        if self.0 {
            use windows::Win32::System::Threading::{
                GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_END,
            };
            unsafe {
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
            }
        }
    }
}

fn enter_windows_background_mode() -> Option<Box<dyn Send>> {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
    };
    let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) }.is_ok();
    ok.then(|| Box::new(BackgroundThreadGuard(true)) as Box<dyn Send>)
}

fn windows_local_utc_offset_secs() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    unsafe {
        let mut tzi = TIME_ZONE_INFORMATION::default();
        let mode = GetTimeZoneInformation(&mut tzi);
        if mode == u32::MAX {
            return 0;
        }
        let extra = match mode {
            2 => tzi.DaylightBias,
            1 => tzi.StandardBias,
            _ => 0,
        };
        -((tzi.Bias.saturating_add(extra)) as i64) * 60
    }
}

/// Register Windows-specific OS hooks into `tete-core` (timezone offset, background I/O/CPU
/// thread priority, and Authenticode default verifier). Idempotent (`OnceLock`).
pub fn register_windows_platform_hooks() {
    tete_core::db::register_utc_offset_provider(windows_local_utc_offset_secs);
    tete_core::filescan::register_background_guard_factory(enter_windows_background_mode);
    tete_core::filescan::register_default_trust_verifier(Arc::new(WindowsTrustVerifier));
}

/// Construct the default Windows platform bundle for `EngineState`.
pub fn windows_platform_bundle(start_etw: bool) -> PlatformBundle {
    PlatformBundle {
        host: Arc::new(WindowsHostPlatform),
        telemetry: Box::new(WindowsTelemetry::new(start_etw)),
        trust: Arc::new(WindowsTrustVerifier),
        persistence: Arc::new(WindowsPersistenceScanner),
    }
}
