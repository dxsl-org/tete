use std::path::Path;

use crate::i18n::Lang;

#[cfg(target_os = "linux")]
pub type ServiceStream = tokio::net::UnixStream;

#[cfg(not(target_os = "linux"))]
pub type ServiceStream = tokio::io::DuplexStream;

pub fn init_platform_hooks() {
    #[cfg(target_os = "linux")]
    tete_platform_linux::register_linux_platform_hooks();
}

#[cfg(target_os = "linux")]
pub fn build_local_platform_bundle() -> tete_core::platform::PlatformBundle {
    tete_platform_linux::build_linux_platform_bundle()
}

#[cfg(target_os = "linux")]
pub struct LocalProcessSampler(tete_platform_linux::sysres::LinuxProcessMonitor);

#[cfg(target_os = "linux")]
impl LocalProcessSampler {
    pub fn with_scanner(scanner: tete_core::filescan::FileScanner) -> Self {
        Self(tete_platform_linux::sysres::LinuxProcessMonitor::with_scanner(scanner))
    }

    pub fn sample(
        &mut self,
        _sockets_by_pid: &std::collections::HashMap<u32, u32>,
    ) -> tete_core::types::ProcessSample {
        self.0.sample()
    }
}

#[cfg(not(target_os = "linux"))]
pub struct LocalProcessSampler;

#[cfg(not(target_os = "linux"))]
impl LocalProcessSampler {
    pub fn with_scanner(_scanner: tete_core::filescan::FileScanner) -> Self {
        Self
    }

    pub fn sample(
        &mut self,
        _sockets_by_pid: &std::collections::HashMap<u32, u32>,
    ) -> tete_core::types::ProcessSample {
        tete_core::types::ProcessSample {
            system: firewall_ipc::SystemResources::default(),
            processes: Vec::new(),
            alerts: Vec::new(),
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn build_local_platform_bundle() -> tete_core::platform::PlatformBundle {
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use tete_core::platform::{
        FirewallBackend, HostPlatform, PersistenceScanner, PlatformBundle, TelemetrySource,
        TrustVerifier,
    };

    struct StubHost;
    impl HostPlatform for StubHost {
        fn is_elevated(&self) -> bool {
            false
        }
        fn harden_process(&self) {}
        fn open_firewall(&self, _persistent: bool) -> Result<Box<dyn FirewallBackend>, String> {
            Err("Firewall backend unavailable on this OS".into())
        }
        fn purge_all_firewall_artifacts(&self) -> Result<usize, String> {
            Ok(0)
        }
        fn collect_protected_ips(&self) -> HashSet<IpAddr> {
            HashSet::new()
        }
        fn collect_arp_and_gateways(
            &self,
        ) -> (HashMap<u32, Ipv4Addr>, Vec<tete_core::intrusion::ArpEntry>) {
            (HashMap::new(), Vec::new())
        }
        fn ensure_ui_watchdog(&self) {}
        fn terminate_process(&self, _pid: u32, _ct: u64) -> Result<String, String> {
            Err("Process termination unavailable on this OS".into())
        }
        fn authorize_request(
            &self,
            _managed: bool,
            _role: firewall_ipc::ClientRole,
            _req: &firewall_ipc::ClientRequest,
            _rules: &[firewall_ipc::FirewallRule],
        ) -> Result<(), String> {
            Ok(())
        }
        fn is_protected_binary(&self, _app_path: &str) -> bool {
            false
        }
        fn normalize_path(&self, raw: &str) -> String {
            tete_core::path_util::normalize_rule_path(raw)
        }
    }
    struct StubTelemetry;
    impl TelemetrySource for StubTelemetry {
        fn has_realtime_events(&self) -> bool {
            false
        }
        fn is_realtime_healthy(&self) -> bool {
            true
        }
        fn restart_realtime(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn drain_started_processes(&self) -> Vec<tete_core::types::StartedProcessEvent> {
            Vec::new()
        }
        fn drain_sensitive_files(&self) -> Vec<tete_core::types::SensitiveFileEvent> {
            Vec::new()
        }
        fn drain_dns_events(&self) -> Vec<tete_core::types::DnsQueryEvent> {
            Vec::new()
        }
        fn sample_network(
            &mut self,
            _app_rules: &HashMap<String, firewall_ipc::RuleAction>,
            _now_unix: i64,
        ) -> tete_core::types::MonitorTickOutput {
            tete_core::types::MonitorTickOutput {
                total_rx_bps: 0,
                total_tx_bps: 0,
                active_apps: Vec::new(),
                connections: Vec::new(),
                raw_sockets: Vec::new(),
                app_byte_deltas: Vec::new(),
                app_forensics: Vec::new(),
            }
        }
        fn resolve_process(&mut self, pid: u32) -> (String, String) {
            (format!("pid:{pid}"), format!("pid:{pid}"))
        }
        fn process_image_path(&self, _pid: u32) -> Option<String> {
            None
        }
        fn prune(&mut self) {}
        fn stop_realtime(&mut self) {}
    }
    struct StubTrust;
    impl TrustVerifier for StubTrust {
        fn verify_signature(&self, _path: &Path) -> tete_core::trust_types::SignatureStatus {
            tete_core::trust_types::SignatureStatus::Unsigned
        }
    }
    struct StubPersistence;
    impl PersistenceScanner for StubPersistence {
        fn scan_autoruns(
            &self,
            _scanner: &tete_core::filescan::FileScanner,
        ) -> Vec<firewall_ipc::AutorunEntry> {
            Vec::new()
        }
    }
    PlatformBundle {
        host: Arc::new(StubHost),
        telemetry: Box::new(StubTelemetry),
        trust: Arc::new(StubTrust),
        persistence: Arc::new(StubPersistence),
        file_scanner: None,
    }
}

pub fn detect_os_lang() -> Lang {
    for key in ["LC_ALL", "LANG"] {
        if let Ok(val) = std::env::var(key) {
            if let Some(lang) = Lang::from_code(&val) {
                return lang;
            }
        }
    }
    Lang::En
}

pub struct SingleInstanceGuard;

pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

pub fn notify_existing_instance_to_show() {}

pub fn is_installed_binary(_exe: &Path) -> bool {
    false
}

pub fn is_portable_upgrade_copy(_exe: &Path) -> bool {
    false
}

pub fn reveal_in_file_manager(path: &Path) {
    if !path.exists() {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(parent) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

#[cfg(target_os = "linux")]
pub fn open_verified_service_pipe() -> std::io::Result<ServiceStream> {
    use std::path::PathBuf;

    let candidates = [
        PathBuf::from("/run/tete/tete.sock"),
        tete_platform_linux::ipc_unix::default_socket_path(),
    ];
    let my_uid = unsafe { libc::geteuid() };
    let mut last_err = std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "No tete-service-linux Unix socket found",
    );
    for path in candidates {
        match std::os::unix::net::UnixStream::connect(&path) {
            Ok(std_stream) => {
                std_stream.set_nonblocking(true)?;
                let stream = tokio::net::UnixStream::from_std(std_stream)?;
                let peer = stream.peer_cred()?;
                if peer.uid() != 0 && peer.uid() != my_uid {
                    tracing::warn!(
                        peer_uid = peer.uid(),
                        path = %path.display(),
                        "Refusing untrusted Unix socket server owned by another user"
                    );
                    last_err = std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Unix socket server is not owned by root or current user",
                    );
                    continue;
                }
                return Ok(stream);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(not(target_os = "linux"))]
pub fn open_verified_service_pipe() -> std::io::Result<ServiceStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IPC service not yet implemented on this OS",
    ))
}

pub fn launch_elevated_service() -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub fn launch_admin_ui_console(_lang: Lang) -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub fn launch_personal_installer() -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub fn launch_managed_installer() -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub mod tray {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use crate::i18n::Lang;

    static TRAY_LANG: AtomicU8 = AtomicU8::new(0);
    static TRAY_MANAGED_LOCK: AtomicBool = AtomicBool::new(false);
    static TRAY_WFP_ACTIVE: AtomicBool = AtomicBool::new(false);
    static TRAY_ALERT_MODE: AtomicBool = AtomicBool::new(false);
    static TRAY_LOCKDOWN: AtomicBool = AtomicBool::new(false);

    pub fn set_tray_managed_lock(locked: bool) {
        TRAY_MANAGED_LOCK.store(locked, Ordering::Relaxed);
    }

    pub fn set_tray_status(wfp_active: bool, alert_mode: bool, lockdown: bool) {
        TRAY_WFP_ACTIVE.store(wfp_active, Ordering::Relaxed);
        TRAY_ALERT_MODE.store(alert_mode, Ordering::Relaxed);
        TRAY_LOCKDOWN.store(lockdown, Ordering::Relaxed);
    }

    pub fn is_tray_managed_locked() -> bool {
        TRAY_MANAGED_LOCK.load(Ordering::Relaxed)
    }

    pub fn set_tray_lang(lang: Lang) {
        TRAY_LANG.store(
            match lang {
                Lang::En => 0,
                Lang::Vi => 1,
            },
            Ordering::Relaxed,
        );
    }

    pub fn current_tray_lang() -> Lang {
        match TRAY_LANG.load(Ordering::Relaxed) {
            1 => Lang::Vi,
            _ => Lang::En,
        }
    }

    #[derive(Debug, Clone)]
    pub enum TrayEvent {
        ShowWindow,
        ToggleAlertMode,
        ToggleLockdown,
        ToggleLanguage,
        ElevateService,
        UnlockAdmin,
        Quit,
    }

    pub struct TrayHandle;

    impl TrayHandle {
        pub fn start(_on_event: impl Fn(TrayEvent) + Send + Sync + 'static) -> Option<Self> {
            None
        }

        pub fn refresh_tooltip(&self) {}

        pub fn refresh_status(&self) {}

        pub fn show_balloon(&self, _title: &str, _body: &str, _warning: bool) {}
    }
}
