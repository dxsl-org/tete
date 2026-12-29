//! Linux `HostPlatform` adapter and platform hook registration for `tete-core`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use firewall_ipc::{
    parse_ipv4_cidr, parse_ipv6_cidr, ClientRequest, ClientRole, EnterprisePolicyMode,
    FirewallRule, HardeningStatus, RuleAction, RuleDirection, RuleTarget,
};
use tete_core::intrusion::ArpEntry;
use tete_core::path_util::{normalize_rule_path, path_match_key};
use tete_core::platform::{FirewallBackend, HostPlatform, PlatformBundle};

use crate::nftables::{purge_all_tete_nft_tables, LinuxFirewallBackend};
use crate::persistence::LinuxPersistenceScanner;
use crate::telemetry::LinuxTelemetrySource;
use crate::trust::LinuxTrustVerifier;

const PROTECTED_SYSTEM_BINS: &[&str] = &[
    "/sbin/init",
    "/usr/sbin/init",
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/usr/lib/systemd/systemd-resolved",
    "/lib/systemd/systemd-resolved",
    "/usr/lib/systemd/systemd-networkd",
    "/lib/systemd/systemd-networkd",
    "/usr/sbin/sshd",
    "/sbin/sshd",
    "/sbin/agetty",
    "/usr/sbin/agetty",
    "/usr/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/sbin/NetworkManager",
    "/usr/bin/NetworkManager",
    "/usr/sbin/nft",
    "/sbin/nft",
    "/usr/local/bin/tete-service-linux",
    "/usr/bin/tete-service-linux",
    "/usr/local/bin/tete",
    "/usr/bin/tete",
];

fn direction_weakens(existing: RuleDirection, requested: RuleDirection) -> bool {
    match existing {
        RuleDirection::Both => requested != RuleDirection::Both,
        RuleDirection::Outbound => requested == RuleDirection::Inbound,
        RuleDirection::Inbound => requested == RuleDirection::Outbound,
    }
}

fn check_standard_user_ip_target(ip_or_cidr: &str) -> Result<(), String> {
    if let Some((addr_u32, mask_u32)) = parse_ipv4_cidr(ip_or_cidr) {
        if mask_u32.count_ones() < 24 {
            return Err(
                "Managed Mode: Standard User cannot block IPv4 prefixes broader than /24.".into(),
            );
        }
        let ip = Ipv4Addr::from(addr_u32);
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return Err(
                "Managed Mode: Cannot block loopback, link-local, multicast, or unspecified address."
                    .into(),
            );
        }
        return Ok(());
    }
    if let Some((octets, prefix)) = parse_ipv6_cidr(ip_or_cidr) {
        if prefix < 48 {
            return Err(
                "Managed Mode: Standard User cannot block IPv6 prefixes broader than /48.".into(),
            );
        }
        let ip = std::net::Ipv6Addr::from(octets);
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || (ip.segments()[0] & 0xffc0) == 0xfe80
        {
            return Err(
                "Managed Mode: Cannot block loopback, link-local, multicast, or unspecified IPv6 address."
                    .into(),
            );
        }
        return Ok(());
    }
    Err("Managed Mode: Invalid IP address or CIDR format.".into())
}

pub struct LinuxHostPlatform {
    exec_guard: Mutex<Option<crate::fanotify::FanotifyExecGuard>>,
    exec_guard_mode: Mutex<EnterprisePolicyMode>,
}

impl Default for LinuxHostPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxHostPlatform {
    pub fn new() -> Self {
        Self {
            exec_guard: Mutex::new(None),
            exec_guard_mode: Mutex::new(EnterprisePolicyMode::Off),
        }
    }
}

impl HostPlatform for LinuxHostPlatform {
    fn is_elevated(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn harden_process(&self) {
        #[cfg(target_os = "linux")]
        unsafe {
            // Prevent unprivileged ptrace attachment / core dump memory leaks.
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }

    fn open_firewall(&self, _persistent: bool) -> Result<Box<dyn FirewallBackend>, String> {
        LinuxFirewallBackend::open().map(|b| Box::new(b) as Box<dyn FirewallBackend>)
    }

    fn purge_all_firewall_artifacts(&self) -> Result<usize, String> {
        purge_all_tete_nft_tables()
    }

    fn collect_protected_ips(&self) -> HashSet<IpAddr> {
        let mut set = HashSet::new();
        set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
        set.insert(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        let (gws, _) = self.collect_arp_and_gateways();
        for gw in gws.into_values() {
            set.insert(IpAddr::V4(gw));
        }
        set
    }

    fn collect_arp_and_gateways(&self) -> (HashMap<u32, Ipv4Addr>, Vec<ArpEntry>) {
        #[cfg(target_os = "linux")]
        {
            crate::proc_net::live::collect_live_arp_and_gateways()
        }
        #[cfg(not(target_os = "linux"))]
        {
            (HashMap::new(), Vec::new())
        }
    }

    fn ensure_ui_watchdog(&self) {}

    fn terminate_process(&self, pid: u32, create_time: u64) -> Result<String, String> {
        #[cfg(target_os = "linux")]
        {
            if pid <= 1 || pid == std::process::id() {
                return Err(format!("Refusing to terminate protected PID {pid}"));
            }
            if create_time != 0 {
                if let Some(actual) = crate::proc_net::live::read_process_starttime(pid) {
                    if actual != create_time {
                        return Err(format!(
                            "PID {pid} was reused (expected start {create_time}, got {actual})"
                        ));
                    }
                }
            }
            if let Some(exe) = crate::proc_net::live::read_process_exe(pid) {
                if self.is_protected_binary(&exe) {
                    return Err(format!("Refusing to terminate protected binary {exe}"));
                }
            }
            let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if rc == 0 {
                Ok(format!("Sent SIGTERM to PID {pid}"))
            } else {
                Err(format!(
                    "kill({pid}, SIGTERM) failed: {}",
                    std::io::Error::last_os_error()
                ))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pid, create_time);
            Err("Linux process termination is only available on Linux".into())
        }
    }

    fn authorize_request(
        &self,
        managed_mode: bool,
        role: ClientRole,
        req: &ClientRequest,
        rules: &[FirewallRule],
    ) -> Result<(), String> {
        if role == ClientRole::Admin {
            return Ok(());
        }
        if self.is_elevated()
            && matches!(
                req,
                ClientRequest::TerminateProcess { .. }
                    | ClientRequest::ApplyHardening { .. }
                    | ClientRequest::OpenInstallWindow { .. }
                    | ClientRequest::RollbackHardening
                    | ClientRequest::ApplyAppLockerPolicy { .. }
                    | ClientRequest::ApplyWdacPolicy { .. }
                    | ClientRequest::ApplyLinuxExecGuard { .. }
                    | ClientRequest::SetManagedMode { .. }
                    | ClientRequest::SetSecurityProfile {
                        profile: firewall_ipc::SecurityProfile::Enterprise,
                    }
                    | ClientRequest::ShutdownDaemon
            )
        {
            return Err("Root privileges required for OS-level or daemon control actions.".into());
        }
        if !managed_mode {
            return Ok(());
        }
        match req {
            ClientRequest::Subscribe
            | ClientRequest::QueryHistory { .. }
            | ClientRequest::ScanAutoruns
            | ClientRequest::ExportRules
            | ClientRequest::CheckForUpdates => Ok(()),
            ClientRequest::SetAppRule {
                app_path,
                action: RuleAction::Block,
                direction,
                ..
            } => {
                if self.is_protected_binary(app_path) {
                    return Err("Standard users cannot block critical system binaries".into());
                }
                let key = path_match_key(app_path);
                for r in rules {
                    if matches!(&r.target, RuleTarget::App { app_path: p } if path_match_key(p) == key)
                    {
                        if r.locked_by_admin {
                            return Err("Rule is locked by administrator".into());
                        }
                        if r.action == RuleAction::Block
                            && direction_weakens(r.direction, *direction)
                        {
                            return Err(
                                "Managed Mode: Cannot weaken direction of an existing Block rule."
                                    .into(),
                            );
                        }
                    }
                }
                Ok(())
            }
            ClientRequest::AddDomainOrIpRule {
                target,
                action: RuleAction::Block,
                direction,
                ..
            } => {
                match target {
                    RuleTarget::App { app_path } if self.is_protected_binary(app_path) => {
                        return Err("Standard users cannot block critical system binaries".into());
                    }
                    RuleTarget::Ip { ip } => check_standard_user_ip_target(ip)?,
                    RuleTarget::Domain { domain } => {
                        let dom = domain.trim().trim_start_matches("*.").trim_end_matches('.');
                        if !dom.contains('.') || dom.len() < 4 {
                            return Err(
                                "Managed Mode: Invalid or overly broad domain target.".into()
                            );
                        }
                    }
                    _ => {}
                }
                for r in rules {
                    let same = match (&r.target, target) {
                        (RuleTarget::App { app_path: a }, RuleTarget::App { app_path: b }) => {
                            path_match_key(a) == path_match_key(b)
                        }
                        (RuleTarget::Domain { domain: a }, RuleTarget::Domain { domain: b }) => a
                            .trim()
                            .trim_start_matches("*.")
                            .eq_ignore_ascii_case(b.trim().trim_start_matches("*.")),
                        (RuleTarget::Ip { ip: a }, RuleTarget::Ip { ip: b }) => {
                            a.trim().eq_ignore_ascii_case(b.trim())
                        }
                        _ => false,
                    };
                    if same {
                        if r.locked_by_admin {
                            return Err("Rule is locked by administrator".into());
                        }
                        if r.action == RuleAction::Block
                            && direction_weakens(r.direction, *direction)
                        {
                            return Err(
                                "Managed Mode: Cannot weaken direction of an existing Block rule."
                                    .into(),
                            );
                        }
                    }
                }
                Ok(())
            }
            ClientRequest::ResolveAlert {
                action: RuleAction::Block,
                ..
            } => Ok(()),
            _ => Err("Administrator privileges (root) required in Managed Mode".into()),
        }
    }

    fn is_protected_binary(&self, app_path: &str) -> bool {
        let norm = self.normalize_path(app_path);
        if PROTECTED_SYSTEM_BINS.iter().any(|b| norm == *b) {
            return true;
        }
        if let Ok(exe) = std::env::current_exe() {
            if self.normalize_path(&exe.to_string_lossy()) == norm {
                return true;
            }
        }
        false
    }

    fn normalize_path(&self, raw: &str) -> String {
        normalize_rule_path(raw)
    }

    fn os_capabilities(&self) -> firewall_ipc::OsHardeningCapabilities {
        let edition = {
            #[cfg(target_os = "linux")]
            {
                std::fs::read_to_string("/etc/os-release")
                    .ok()
                    .and_then(|s| parse_os_release_pretty_name(&s))
                    .unwrap_or_else(|| "Linux".into())
            }
            #[cfg(not(target_os = "linux"))]
            {
                "Linux".to_string()
            }
        };
        firewall_ipc::OsHardeningCapabilities {
            os_edition: edition,
            supports_wx_data_lock: false,
            supports_applocker: false,
            supports_wdac: false,
            supports_fanotify_exec: true,
        }
    }

    fn hardening_status(&self, _data_dir: &Path) -> HardeningStatus {
        let mode = self
            .exec_guard_mode
            .lock()
            .map(|m| *m)
            .unwrap_or(EnterprisePolicyMode::Off);
        HardeningStatus {
            linux_exec_guard_mode: mode,
            has_backup: mode != EnterprisePolicyMode::Off,
            ..HardeningStatus::default()
        }
    }

    fn apply_linux_exec_guard(
        &self,
        data_dir: &Path,
        mode: EnterprisePolicyMode,
    ) -> Result<(HardeningStatus, String), String> {
        let mut guard_slot = self
            .exec_guard
            .lock()
            .map_err(|_| "exec guard mutex poisoned".to_string())?;
        let mut mode_slot = self
            .exec_guard_mode
            .lock()
            .map_err(|_| "exec guard mode mutex poisoned".to_string())?;

        if mode == EnterprisePolicyMode::Off {
            if let Some(mut old) = guard_slot.take() {
                old.stop();
            }
            *mode_slot = EnterprisePolicyMode::Off;
            drop(guard_slot);
            drop(mode_slot);
            return Ok((
                self.hardening_status(data_dir),
                "Linux fanotify execution guard stopped.".into(),
            ));
        }

        if let Some(ref existing) = *guard_slot {
            existing.set_mode(mode);
        } else {
            let started = crate::fanotify::FanotifyExecGuard::start(mode)?;
            *guard_slot = Some(started);
        }
        *mode_slot = mode;
        drop(guard_slot);
        drop(mode_slot);
        Ok((
            self.hardening_status(data_dir),
            format!("Linux fanotify execution guard set to {}.", mode.as_str()),
        ))
    }

    fn rollback_hardening(&self, data_dir: &Path) -> Result<(HardeningStatus, String), String> {
        self.apply_linux_exec_guard(data_dir, EnterprisePolicyMode::Off)
    }
}

/// Extract `PRETTY_NAME="..."` from `/etc/os-release`.
pub fn parse_os_release_pretty_name(content: &str) -> Option<String> {
    for raw in content.lines() {
        let line = raw.trim();
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            let clean = val.trim().trim_matches('"').trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

/// Register Linux-specific UTC offset and trust-verifier hooks inside `tete-core`.
pub fn register_linux_platform_hooks() {
    #[cfg(target_os = "linux")]
    tete_core::db::register_utc_offset_provider(|| unsafe {
        let mut now: libc::time_t = 0;
        libc::time(&mut now);
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            0
        } else {
            tm.tm_gmtoff as i64
        }
    });

    tete_core::filescan::register_default_trust_verifier(Arc::new(LinuxTrustVerifier::new()));
}

/// Construct a complete Linux `PlatformBundle` for `tete_core::engine::run_engine_with_platform`.
pub fn build_linux_platform_bundle() -> PlatformBundle {
    register_linux_platform_hooks();
    PlatformBundle {
        host: Arc::new(LinuxHostPlatform::new()),
        telemetry: Box::new(LinuxTelemetrySource::new()),
        trust: Arc::new(LinuxTrustVerifier::new()),
        persistence: Arc::new(LinuxPersistenceScanner::new()),
        file_scanner: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_release_pretty_name() {
        let raw = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n";
        assert_eq!(
            parse_os_release_pretty_name(raw),
            Some("Ubuntu 24.04.1 LTS".into())
        );
    }
}
