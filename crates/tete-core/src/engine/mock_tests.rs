//! Admin-free `EngineState` integration tests backed by `MockPlatform`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use firewall_ipc::{
    AppTrafficRow, AutorunEntry, ClientRequest, ClientRole, ConnectionSnapshot, ExclusionKind,
    FirewallRule, Protocol, RuleAction, RuleDirection, RuleTarget, SecurityFindingKind,
    ServerEvent, TrustLevel,
};
use tokio::sync::{broadcast, mpsc, watch};

use crate::db::{now_unix, FirewallDb};
use crate::filescan::FileScanner;
use crate::intrusion::ArpEntry;
use crate::path_util::normalize_rule_path;
use crate::platform::{
    FirewallBackend, HostPlatform, PersistenceScanner, PlatformBundle, TelemetrySource,
    TrustVerifier,
};
use crate::trust_types::SignatureStatus;
use crate::types::{
    AppForensicMeta, DnsQueryEvent, IncomingClientCommand, MonitorTickOutput, SensitiveFileEvent,
    StartedProcessEvent, WfpDropEvent, WfpProtectionOptions,
};

use super::state::EngineState;

static TEST_DB_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_db_path(label: &str) -> PathBuf {
    let n = TEST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("tete_mock_{label}_{}_{}.db", std::process::id(), n));
    let _ = std::fs::remove_file(&path);
    path
}

fn cleanup_db(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

#[derive(Default)]
struct MockFirewallState {
    sync_calls: usize,
    dynamic_sync_calls: usize,
    last_rules: Vec<FirewallRule>,
    last_quarantine: HashSet<String>,
    last_session_allow: HashSet<String>,
    last_lockdown: bool,
    pending_drops: Vec<WfpDropEvent>,
}

struct MockFirewall {
    state: Arc<Mutex<MockFirewallState>>,
}

impl FirewallBackend for MockFirewall {
    fn sync_rules(
        &mut self,
        rules: &[FirewallRule],
        quarantine_apps: &HashSet<String>,
        session_allow_apps: &HashSet<String>,
        options: &WfpProtectionOptions,
        _resolved_domains: &HashMap<String, Vec<IpAddr>>,
    ) -> Result<usize, String> {
        let mut st = self.state.lock().unwrap();
        st.sync_calls += 1;
        st.last_rules = rules.to_vec();
        st.last_quarantine = quarantine_apps.clone();
        st.last_session_allow = session_allow_apps.clone();
        st.last_lockdown = options.lockdown;
        Ok(rules.len() + quarantine_apps.len())
    }

    fn sync_dynamic_blocks(
        &mut self,
        quarantine_apps: &HashSet<String>,
        _auto_blocked_ips: &HashMap<IpAddr, i64>,
    ) -> Result<usize, String> {
        let mut st = self.state.lock().unwrap();
        st.dynamic_sync_calls += 1;
        st.last_quarantine = quarantine_apps.clone();
        Ok(quarantine_apps.len())
    }

    fn drain_drop_events(&self) -> Vec<WfpDropEvent> {
        std::mem::take(&mut self.state.lock().unwrap().pending_drops)
    }

    fn clear_active_filters(&mut self) -> Result<usize, String> {
        let mut st = self.state.lock().unwrap();
        let n = st.last_rules.len();
        st.last_rules.clear();
        st.last_quarantine.clear();
        Ok(n)
    }
}

#[derive(Default)]
struct MockTelemetryData {
    realtime: bool,
    healthy: bool,
    started: Vec<StartedProcessEvent>,
    sensitive_files: Vec<SensitiveFileEvent>,
    dns_events: Vec<DnsQueryEvent>,
    next_sample: Option<MonitorTickOutput>,
    pid_paths: HashMap<u32, (String, String)>,
}

struct MockTelemetry {
    data: Arc<Mutex<MockTelemetryData>>,
}

impl TelemetrySource for MockTelemetry {
    fn has_realtime_events(&self) -> bool {
        self.data.lock().unwrap().realtime
    }

    fn is_realtime_healthy(&self) -> bool {
        self.data.lock().unwrap().healthy
    }

    fn restart_realtime(&mut self) -> Result<(), String> {
        self.data.lock().unwrap().healthy = true;
        Ok(())
    }

    fn drain_started_processes(&self) -> Vec<StartedProcessEvent> {
        std::mem::take(&mut self.data.lock().unwrap().started)
    }

    fn drain_sensitive_files(&self) -> Vec<SensitiveFileEvent> {
        std::mem::take(&mut self.data.lock().unwrap().sensitive_files)
    }

    fn drain_dns_events(&self) -> Vec<DnsQueryEvent> {
        std::mem::take(&mut self.data.lock().unwrap().dns_events)
    }

    fn sample_network(
        &mut self,
        _app_rules: &HashMap<String, RuleAction>,
        _now_unix: i64,
    ) -> MonitorTickOutput {
        self.data
            .lock()
            .unwrap()
            .next_sample
            .take()
            .unwrap_or_else(empty_sample)
    }

    fn resolve_process(&mut self, pid: u32) -> (String, String) {
        self.data
            .lock()
            .unwrap()
            .pid_paths
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| (format!("PID:{pid}"), format!("pid_{pid}")))
    }

    fn process_image_path(&self, pid: u32) -> Option<String> {
        self.data
            .lock()
            .unwrap()
            .pid_paths
            .get(&pid)
            .map(|(p, _)| p.clone())
    }

    fn prune(&mut self) {}
    fn stop_realtime(&mut self) {}
}

struct MockTrust {
    sigs: HashMap<String, SignatureStatus>,
}

impl TrustVerifier for MockTrust {
    fn verify_signature(&self, path: &Path) -> SignatureStatus {
        self.sigs
            .get(&path.to_string_lossy().to_lowercase())
            .cloned()
            .unwrap_or(SignatureStatus::Unsigned)
    }
}

struct MockPersistence;

impl PersistenceScanner for MockPersistence {
    fn scan_autoruns(&self, _scanner: &FileScanner) -> Vec<AutorunEntry> {
        Vec::new()
    }
}

#[derive(Default)]
struct MockHostState {
    arp_gateways: HashMap<u32, Ipv4Addr>,
    arp_entries: Vec<ArpEntry>,
    protected_ips: HashSet<IpAddr>,
    hardening: firewall_ipc::HardeningStatus,
}

struct MockHost {
    state: Arc<Mutex<MockHostState>>,
}

impl HostPlatform for MockHost {
    fn is_elevated(&self) -> bool {
        true
    }
    fn harden_process(&self) {}
    fn open_firewall(&self, _persistent: bool) -> Result<Box<dyn FirewallBackend>, String> {
        Ok(Box::new(MockFirewall {
            state: Arc::new(Mutex::new(MockFirewallState::default())),
        }))
    }
    fn purge_all_firewall_artifacts(&self) -> Result<usize, String> {
        Ok(0)
    }
    fn collect_protected_ips(&self) -> HashSet<IpAddr> {
        self.state.lock().unwrap().protected_ips.clone()
    }
    fn collect_arp_and_gateways(&self) -> (HashMap<u32, Ipv4Addr>, Vec<ArpEntry>) {
        let st = self.state.lock().unwrap();
        (st.arp_gateways.clone(), st.arp_entries.clone())
    }
    fn ensure_ui_watchdog(&self) {}
    fn terminate_process(&self, pid: u32, _create_time: u64) -> Result<String, String> {
        Ok(format!("mock terminated pid {pid}"))
    }
    fn authorize_request(
        &self,
        managed_mode: bool,
        role: ClientRole,
        req: &ClientRequest,
        _rules: &[FirewallRule],
    ) -> Result<(), String> {
        if !managed_mode || role.is_admin() {
            return Ok(());
        }
        match req {
            ClientRequest::SetAppRule {
                action: RuleAction::Block,
                ..
            } => Ok(()),
            _ => Err("Managed Mode: Administrator privilege required".into()),
        }
    }
    fn is_protected_binary(&self, app_path: &str) -> bool {
        app_path.to_lowercase().ends_with(r"\system32\lsass.exe")
    }
    fn normalize_path(&self, raw: &str) -> String {
        normalize_rule_path(raw)
    }
    fn hardening_status(&self, _data_dir: &Path) -> firewall_ipc::HardeningStatus {
        self.state.lock().unwrap().hardening.clone()
    }
    fn apply_hardening(
        &self,
        _data_dir: &Path,
        level: firewall_ipc::HardeningLevel,
        disable_wsh: bool,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        let mut st = self.state.lock().unwrap();
        st.hardening = firewall_ipc::HardeningStatus {
            level,
            locked_dirs: vec![r"C:\Users\Public".into()],
            dll_hardening_active: level != firewall_ipc::HardeningLevel::Off,
            wsh_disabled: disable_wsh,
            has_backup: level != firewall_ipc::HardeningLevel::Off,
            install_window_until: None,
            preflight_apps: vec![],
            ..Default::default()
        };
        Ok((st.hardening.clone(), "mock hardening applied".into()))
    }
    fn open_install_window(
        &self,
        _data_dir: &Path,
        minutes: u32,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        let mut st = self.state.lock().unwrap();
        st.hardening.install_window_until = Some(now_unix() - 10 - i64::from(minutes));
        Ok((st.hardening.clone(), "mock window opened".into()))
    }
    fn rollback_hardening(
        &self,
        _data_dir: &Path,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        self.state.lock().unwrap().hardening = firewall_ipc::HardeningStatus::default();
        Ok((
            self.state.lock().unwrap().hardening.clone(),
            "mock rolled back".into(),
        ))
    }
    fn apply_applocker_policy(
        &self,
        _data_dir: &Path,
        mode: firewall_ipc::EnterprisePolicyMode,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        let mut st = self.state.lock().unwrap();
        st.hardening.applocker_mode = mode;
        Ok((st.hardening.clone(), "mock applocker".into()))
    }
    fn apply_wdac_policy(
        &self,
        _data_dir: &Path,
        mode: firewall_ipc::EnterprisePolicyMode,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        let mut st = self.state.lock().unwrap();
        st.hardening.wdac_mode = mode;
        st.hardening.wdac_reboot_required = mode != firewall_ipc::EnterprisePolicyMode::Off;
        Ok((st.hardening.clone(), "mock wdac".into()))
    }
    fn apply_linux_exec_guard(
        &self,
        _data_dir: &Path,
        mode: firewall_ipc::EnterprisePolicyMode,
    ) -> Result<(firewall_ipc::HardeningStatus, String), String> {
        let mut st = self.state.lock().unwrap();
        st.hardening.linux_exec_guard_mode = mode;
        Ok((st.hardening.clone(), "mock linux exec guard".into()))
    }
    fn check_install_window_expiry(
        &self,
        _data_dir: &Path,
        now: i64,
    ) -> Option<firewall_ipc::HardeningStatus> {
        let mut st = self.state.lock().unwrap();
        let until = st.hardening.install_window_until?;
        if now >= until {
            st.hardening.install_window_until = None;
            return Some(st.hardening.clone());
        }
        None
    }
}

fn empty_sample() -> MonitorTickOutput {
    MonitorTickOutput {
        total_rx_bps: 0,
        total_tx_bps: 0,
        active_apps: Vec::new(),
        connections: Vec::new(),
        raw_sockets: Vec::new(),
        app_byte_deltas: Vec::new(),
        app_forensics: Vec::new(),
    }
}

struct TestHarness {
    db_path: PathBuf,
    engine: EngineState,
    events: broadcast::Receiver<ServerEvent>,
    fw: Arc<Mutex<MockFirewallState>>,
    tel: Arc<Mutex<MockTelemetryData>>,
    host: Arc<Mutex<MockHostState>>,
    autoruns_tx: mpsc::UnboundedSender<Vec<AutorunEntry>>,
    shutdown_tx: watch::Sender<bool>,
}

impl TestHarness {
    fn new(label: &str, sigs: HashMap<String, SignatureStatus>) -> Self {
        let db_path = temp_db_path(label);
        Self::with_db_path(db_path, sigs)
    }

    fn with_db_path(db_path: PathBuf, sigs: HashMap<String, SignatureStatus>) -> Self {
        let fw = Arc::new(Mutex::new(MockFirewallState::default()));
        let tel = Arc::new(Mutex::new(MockTelemetryData {
            realtime: true,
            healthy: true,
            ..Default::default()
        }));
        let host = Arc::new(Mutex::new(MockHostState::default()));
        let bundle = PlatformBundle {
            host: Arc::new(MockHost {
                state: Arc::clone(&host),
            }),
            telemetry: Box::new(MockTelemetry {
                data: Arc::clone(&tel),
            }),
            trust: Arc::new(MockTrust { sigs }),
            persistence: Arc::new(MockPersistence),
            file_scanner: None,
        };
        let (engine, events) = EngineState::new_for_test(
            db_path.clone(),
            bundle,
            Some(Box::new(MockFirewall {
                state: Arc::clone(&fw),
            })),
        );
        let (autoruns_tx, _autoruns_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        Self {
            db_path,
            engine,
            events,
            fw,
            tel,
            host,
            autoruns_tx,
            shutdown_tx,
        }
    }

    async fn send_cmd(&mut self, role: ClientRole, request: ClientRequest) -> Option<ServerEvent> {
        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        self.engine
            .handle_client_command(
                IncomingClientCommand {
                    request,
                    client_role: role,
                    reply_tx: Some(reply_tx),
                },
                &self.autoruns_tx,
                &self.shutdown_tx,
            )
            .await;
        reply_rx.try_recv().ok()
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        cleanup_db(&self.db_path);
    }
}

fn make_conn(
    app_path: &str,
    app_name: &str,
    pid: u32,
    remote: &str,
    port: u16,
) -> ConnectionSnapshot {
    ConnectionSnapshot {
        protocol: Protocol::TcpV4,
        local_addr: "192.168.1.50".into(),
        local_port: 51000,
        remote_addr: remote.into(),
        remote_port: port,
        remote_hostname: None,
        state: "ESTABLISHED".into(),
        pid,
        app_path: app_path.into(),
        app_name: app_name.into(),
        rx_bytes_per_sec: 100,
        tx_bytes_per_sec: 50,
    }
}

fn make_meta(
    app_path: &str,
    app_name: &str,
    pid: u32,
    trust_level: TrustLevel,
    signature: SignatureStatus,
) -> AppForensicMeta {
    let signed = matches!(signature, SignatureStatus::Signed { .. });
    AppForensicMeta {
        app_path: app_path.into(),
        app_name: app_name.into(),
        primary_pid: pid,
        trust_level,
        sha256: None,
        signature,
        parent_name: None,
        dll_sideload: None,
        unbacked_rwx: None,
        suspicious_lineage: None,
        suspicious_cmdline: None,
        cpu_percent: 1.0,
        high_cpu_streak: 0,
        remote_endpoints: Vec::new(),
        unattributed_public_tcp: Vec::new(),
        resolved_hostnames: Vec::new(),
        syn_sent_count: 0,
        rx_delta: 0,
        tx_delta: 0,
        rx_bps: 0,
        tx_bps: 0,
        all_pids: vec![pid],
        signature_is_signed: signed,
    }
}

fn make_app_row(app_path: &str, app_name: &str, trust_level: TrustLevel) -> AppTrafficRow {
    AppTrafficRow {
        app_path: app_path.into(),
        app_name: app_name.into(),
        active_connections: 1,
        primary_remote: "93.184.216.34:443".into(),
        rx_bps: 10,
        tx_bps: 10,
        session_rx_bytes: 10,
        session_tx_bytes: 10,
        rule_action: None,
        last_seen_unix: now_unix(),
        trust_level,
        publisher: None,
        risk_score: 0,
        risk_reasons: Vec::new(),
        sha256_prefix: None,
        parent_name: None,
        active_findings: Vec::new(),
    }
}

#[tokio::test]
async fn mock_learning_mode_allows_new_apps_and_expires_cleanly() {
    let mut h = TestHarness::new("learning", HashMap::new());
    h.engine.settings.alert_mode = true;
    h.engine.settings.learning_mode_until = Some(now_unix() + 3600);

    let mut s = empty_sample();
    s.connections.push(make_conn(
        r"C:\Apps\new.exe",
        "new.exe",
        101,
        "93.184.216.34",
        443,
    ));
    h.tel.lock().unwrap().next_sample = Some(s);
    h.engine.handle_telemetry_tick();
    assert!(h.engine.pending_alerts.is_empty());
    assert!(h.engine.quarantine_apps.is_empty());

    // Expire learning mode -> housekeeping clears learning_mode_until.
    h.engine.settings.learning_mode_until = Some(now_unix() - 5);
    h.engine.handle_housekeeping_tick();
    assert_eq!(h.engine.settings.learning_mode_until, None);
}

#[tokio::test]
async fn mock_allow_once_session_permit_does_not_persist_rule() {
    let mut h = TestHarness::new("allow_once", HashMap::new());
    h.engine.settings.alert_mode = true;

    let mut s = empty_sample();
    s.connections.push(make_conn(
        r"C:\Apps\once.exe",
        "once.exe",
        202,
        "1.1.1.1",
        443,
    ));
    h.tel.lock().unwrap().next_sample = Some(s);
    h.engine.handle_telemetry_tick();
    assert_eq!(h.engine.pending_alerts.len(), 1);
    let alert_id = h.engine.pending_alerts[0].alert_id;

    // Resolve with Allow + remember=false -> session permit only, no persisted SQLite rule.
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::ResolveAlert {
                alert_id,
                action: RuleAction::Allow,
                remember: false,
            },
        )
        .await;
    assert!(h.engine.session_allow_apps.contains(r"c:\apps\once.exe"));
    assert!(h.engine.db.list_rules().unwrap().is_empty());
    assert!(h
        .fw
        .lock()
        .unwrap()
        .last_session_allow
        .contains(r"c:\apps\once.exe"));
}

#[tokio::test]
async fn mock_timed_rule_pruned_by_housekeeping_and_resyncs_firewall() {
    let mut h = TestHarness::new("timed_rule", HashMap::new());
    let past = now_unix() - 60;
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip {
                    ip: "203.0.113.5".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Outbound,
                note: Some("temp block".into()),
                remote_port: None,
                protocol: None,
                expires_at: Some(past),
            },
        )
        .await;
    assert_eq!(h.engine.rules.len(), 1);
    let syncs_before = h.fw.lock().unwrap().sync_calls;

    h.engine.handle_housekeeping_tick();
    assert!(h.engine.rules.is_empty());
    assert!(h.fw.lock().unwrap().sync_calls > syncs_before);
}

#[tokio::test]
async fn mock_exclusions_suppress_matching_findings() {
    let mut h = TestHarness::new("exclusions", HashMap::new());
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::AddExclusion {
                kind: ExclusionKind::AppPath,
                pattern: r"C:\Tools\AnyDesk.exe".into(),
                note: Some("authorized remote support".into()),
            },
        )
        .await;

    let sig = SignatureStatus::Signed {
        publisher: "AnyDesk Software GmbH".into(),
        is_microsoft: false,
        thumbprint: None,
    };
    let mut meta = make_meta(
        r"C:\Tools\AnyDesk.exe",
        "AnyDesk.exe",
        303,
        TrustLevel::VerifiedPublisher,
        sig,
    );
    meta.remote_endpoints
        .push((IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 443));
    let mut s = empty_sample();
    s.app_forensics.push(meta);
    h.tel.lock().unwrap().next_sample = Some(s);
    h.engine.handle_telemetry_tick();
    assert!(h.engine.findings.is_empty());
}

#[tokio::test]
async fn mock_binary_mutation_revokes_allow_and_quarantines() {
    let mut h = TestHarness::new("mutation", HashMap::new());
    let app = r"C:\Apps\helper.exe";
    let _ = h.engine.db.upsert_app_rule(
        app,
        "helper.exe",
        RuleAction::Allow,
        RuleDirection::Outbound,
    );
    h.engine.rules = h.engine.db.list_rules().unwrap();
    let _ = h.engine.db.update_known_app_identity(
        app,
        "helper.exe",
        "allow",
        Some("11111111111111111111111111111111"),
        Some("old-thumbprint"),
    );

    let mut meta = make_meta(
        app,
        "helper.exe",
        404,
        TrustLevel::Unsigned,
        SignatureStatus::Unsigned,
    );
    meta.sha256 = Some("22222222222222222222222222222222".into());
    let mut s = empty_sample();
    s.app_forensics.push(meta);
    h.tel.lock().unwrap().next_sample = Some(s);
    h.engine.handle_telemetry_tick();

    assert!(h
        .engine
        .findings
        .iter()
        .any(|f| f.kind == SecurityFindingKind::BinaryTampered && f.auto_blocked));
    assert!(h
        .engine
        .quarantine_apps
        .contains(&normalize_rule_path(app).to_lowercase()));
}

#[tokio::test]
async fn mock_vault_guard_blocks_unsigned_and_audits_signed_only() {
    let signed_path = r"C:\Program Files\Acme\AcmeUpdater.exe";
    let unsigned_path = r"C:\Temp\stealer.exe";
    let mut sigs = HashMap::new();
    sigs.insert(
        signed_path.to_lowercase(),
        SignatureStatus::Signed {
            publisher: "Acme Corp".into(),
            is_microsoft: false,
            thumbprint: None,
        },
    );
    let mut h = TestHarness::new("vault_guard", sigs);
    {
        let mut t = h.tel.lock().unwrap();
        t.pid_paths
            .insert(501, (signed_path.into(), "AcmeUpdater.exe".into()));
        t.pid_paths
            .insert(502, (unsigned_path.into(), "stealer.exe".into()));
        t.sensitive_files.push(SensitiveFileEvent {
            pid: 501,
            file_path: r"c:\users\alice\appdata\local\google\chrome\user data\default\login data"
                .into(),
            category: "Browser Credentials/Cookies",
        });
        t.sensitive_files.push(SensitiveFileEvent {
            pid: 502,
            file_path: r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\000005.ldb"
                .into(),
            category: "Messaging Session/Tokens",
        });
    }
    h.engine.handle_telemetry_tick();

    let signed_finding = h
        .engine
        .findings
        .iter()
        .find(|f| f.app_name == "AcmeUpdater.exe")
        .expect("signed vault reader must be audited");
    assert_eq!(signed_finding.kind, SecurityFindingKind::CredentialAccess);
    assert!(!signed_finding.auto_blocked);
    assert!(signed_finding.detail.contains("Acme Corp"));

    let unsigned_finding = h
        .engine
        .findings
        .iter()
        .find(|f| f.app_name == "stealer.exe")
        .expect("unsigned stealer must be flagged");
    assert_eq!(unsigned_finding.kind, SecurityFindingKind::CredentialAccess);
    assert!(unsigned_finding.auto_blocked);
}

#[tokio::test]
async fn mock_signed_rmm_watch_is_audit_only_and_toggleable() {
    let mut h = TestHarness::new("rmm_watch", HashMap::new());
    let sig = SignatureStatus::Signed {
        publisher: "AnyDesk Software GmbH".into(),
        is_microsoft: false,
        thumbprint: None,
    };
    let mut meta = make_meta(
        r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
        "AnyDesk.exe",
        601,
        TrustLevel::VerifiedPublisher,
        sig.clone(),
    );
    meta.remote_endpoints
        .push((IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443));

    // Toggle OFF -> suppressed.
    h.engine.settings.monitor_signed_apps = false;
    let mut s = empty_sample();
    s.app_forensics.push(meta.clone());
    h.tel.lock().unwrap().next_sample = Some(s);
    h.engine.handle_telemetry_tick();
    assert!(h.engine.findings.is_empty());

    // Toggle ON -> audit-only finding emitted.
    h.engine.settings.monitor_signed_apps = true;
    let mut s2 = empty_sample();
    s2.app_forensics.push(meta);
    h.tel.lock().unwrap().next_sample = Some(s2);
    h.engine.handle_telemetry_tick();
    let f = h
        .engine
        .findings
        .iter()
        .find(|f| f.kind == SecurityFindingKind::RemoteAccessTool)
        .expect("AnyDesk must raise RemoteAccessTool");
    assert!(!f.auto_blocked);
}

#[tokio::test]
async fn mock_corroborated_direct_ip_c2_on_signed_app() {
    let mut h = TestHarness::new("corroborated_c2", HashMap::new());
    let raw_ip = IpAddr::V4(Ipv4Addr::new(45, 33, 32, 156));
    let sig = SignatureStatus::Signed {
        publisher: "Acme Corp".into(),
        is_microsoft: false,
        thumbprint: None,
    };

    // Signed app in Program Files without corroboration -> NOT flagged.
    let mut clean = make_meta(
        r"C:\Program Files\Acme\app.exe",
        "app.exe",
        701,
        TrustLevel::VerifiedPublisher,
        sig.clone(),
    );
    clean.unattributed_public_tcp.push((raw_ip, 8443));
    let mut s1 = empty_sample();
    s1.app_forensics.push(clean);
    h.tel.lock().unwrap().next_sample = Some(s1);
    h.engine.handle_telemetry_tick();
    assert!(h
        .engine
        .findings
        .iter()
        .all(|f| f.kind != SecurityFindingKind::DirectIpC2));

    // Signed app WITH corroborating signal (DLL side-loading) -> flagged audit-only.
    let mut corr = make_meta(
        r"C:\Program Files\Acme\app.exe",
        "app.exe",
        701,
        TrustLevel::VerifiedPublisher,
        sig,
    );
    corr.dll_sideload = Some("unsigned helper.dll".into());
    corr.unattributed_public_tcp.push((raw_ip, 8443));
    let mut s2 = empty_sample();
    s2.app_forensics.push(corr);
    h.tel.lock().unwrap().next_sample = Some(s2);
    h.engine.handle_telemetry_tick();
    let f = h
        .engine
        .findings
        .iter()
        .find(|f| f.kind == SecurityFindingKind::DirectIpC2)
        .expect("corroborated signed app must emit DirectIpC2");
    assert!(!f.auto_blocked);
}

#[tokio::test]
async fn mock_managed_mode_rbac_blocks_standard_user_and_allows_one_way_block() {
    let mut h = TestHarness::new("managed_rbac", HashMap::new());
    h.engine.settings.managed_mode = true;

    let denied = h
        .send_cmd(ClientRole::StandardUser, ClientRequest::PurgeAllWfpFilters)
        .await;
    assert!(matches!(
        denied,
        Some(ServerEvent::OperationResult { ok: false, .. })
    ));

    let allowed = h
        .send_cmd(
            ClientRole::StandardUser,
            ClientRequest::SetAppRule {
                app_path: r"C:\Temp\bad.exe".into(),
                app_name: "bad.exe".into(),
                action: RuleAction::Block,
                direction: RuleDirection::Outbound,
            },
        )
        .await;
    assert!(matches!(
        allowed,
        Some(ServerEvent::OperationResult { ok: true, .. })
    ));
    assert_eq!(h.engine.rules.len(), 1);
}

#[tokio::test]
async fn mock_zero_leak_drop_records_hit_and_raises_alert() {
    let mut h = TestHarness::new("zero_leak", HashMap::new());
    h.fw.lock().unwrap().pending_drops.push(WfpDropEvent {
        app_path: r"C:\Temp\unseen.exe".into(),
        app_name: "unseen.exe".into(),
        protocol: Protocol::TcpV4,
        remote_addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        remote_port: 443,
        rule_id: Some(42),
        reason: "Zero-Leak default block".into(),
        is_zero_leak: true,
    });
    let mut s = empty_sample();
    s.active_apps.push(make_app_row(
        r"C:\Temp\unseen.exe",
        "unseen.exe",
        TrustLevel::Unsigned,
    ));
    h.tel.lock().unwrap().next_sample = Some(s);
    h.engine.handle_telemetry_tick();

    assert_eq!(h.engine.rule_hit_counts.get(&42).copied(), Some(1));
    assert_eq!(h.engine.pending_alerts.len(), 1);
    assert!(h
        .engine
        .findings
        .iter()
        .any(|f| f.kind == SecurityFindingKind::ZeroLeakBlocked));
}

#[tokio::test]
async fn mock_arp_spoof_uses_host_platform_collector() {
    let mut h = TestHarness::new("arp_spoof", HashMap::new());
    let gw = Ipv4Addr::new(192, 168, 1, 1);
    let peer = Ipv4Addr::new(192, 168, 1, 50);
    {
        let mut hs = h.host.lock().unwrap();
        hs.arp_gateways.insert(7, gw);
        hs.arp_entries = vec![
            ArpEntry {
                if_index: 7,
                ip: gw,
                mac: [0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03],
                is_static: false,
            },
            ArpEntry {
                if_index: 7,
                ip: peer,
                mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
                is_static: false,
            },
        ];
    }
    h.engine.handle_telemetry_tick();
    assert!(h.engine.findings.is_empty());

    // Advance past 2s ARP poll throttle (wait using real clock? Simply reset poll timestamp via a 2nd arp test with real sleep isn't needed if we inject right after updating detector baseline).
    // Verify collector wiring directly using poll_with on engine.arp_detector with future timestamp.
    let now = now_unix();
    let alerts_baseline = h
        .engine
        .arp_detector
        .poll_with(now + 10, || h.engine.host.collect_arp_and_gateways());
    assert!(alerts_baseline.is_empty());
    {
        let mut hs = h.host.lock().unwrap();
        hs.arp_entries[0].mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    }
    let alerts = h
        .engine
        .arp_detector
        .poll_with(now + 20, || h.engine.host.collect_arp_and_gateways());
    assert!(
        !alerts.is_empty(),
        "ARP gateway flip must be detected via HostPlatform"
    );
}

#[tokio::test]
async fn mock_lockdown_cleared_on_startup_and_toggled_via_command() {
    let db_path = temp_db_path("lockdown_boot");
    {
        let db = FirewallDb::open(&db_path).unwrap();
        let mut st = db.get_settings().unwrap();
        st.lockdown = true;
        db.set_settings(st).unwrap();
    }
    let mut h = TestHarness::with_db_path(db_path, HashMap::new());
    // Startup clears persisted lockdown to prevent reboot lockout.
    assert!(!h.engine.settings.lockdown);

    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::SetLockdown { enabled: true },
        )
        .await;
    assert!(h.engine.settings.lockdown);
    assert!(h.fw.lock().unwrap().last_lockdown);

    // Ensure broadcast event stream stays connected.
    let mut got_settings = false;
    while let Ok(ev) = h.events.try_recv() {
        if matches!(ev, ServerEvent::SettingsUpdated { lockdown: true, .. }) {
            got_settings = true;
        }
    }
    assert!(got_settings);
}

#[tokio::test]
async fn mock_security_profile_presets_and_custom_auto_switch() {
    use firewall_ipc::SecurityProfile;

    let mut h = TestHarness::new("security_profiles", HashMap::new());

    // Dev: minimal blocking, hard IOCs still active.
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Dev,
            },
        )
        .await;
    assert_eq!(h.engine.settings.security_profile, SecurityProfile::Dev);
    assert!(!h.engine.settings.alert_mode);
    assert!(!h.engine.settings.zero_leak_whitelist);
    assert!(!h.engine.settings.block_doh_bypass);
    assert!(h.engine.settings.auto_block_threats);
    assert!(!h.engine.settings.managed_mode);

    // Home: balanced personal protection.
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Home,
            },
        )
        .await;
    assert_eq!(h.engine.settings.security_profile, SecurityProfile::Home);
    assert!(h.engine.settings.alert_mode);
    assert!(h.engine.settings.quarantine_unknown);
    assert!(h.engine.settings.block_doh_bypass);
    assert!(!h.engine.settings.zero_leak_whitelist);
    assert!(!h.engine.settings.auto_block_heuristics);

    // Enterprise on PortableExeDir: keeps all Enterprise shields active, skips managed_mode
    // so portable copies cannot self-lockout.
    let syncs_before = h.fw.lock().unwrap().sync_calls;
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Enterprise,
            },
        )
        .await;
    assert_eq!(
        h.engine.settings.security_profile,
        SecurityProfile::Enterprise
    );
    assert!(h.engine.settings.zero_leak_whitelist);
    assert!(h.engine.settings.auto_block_heuristics);
    assert!(!h.engine.settings.managed_mode);
    assert!(h.fw.lock().unwrap().sync_calls > syncs_before);

    // Enterprise on ManagedProgramData: enables managed_mode & locks rules.
    h.engine.config.storage_mode = firewall_ipc::StorageMode::ManagedProgramData;
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Enterprise,
            },
        )
        .await;
    assert!(h.engine.settings.managed_mode);

    // Toggling an individual switch automatically transitions profile to Custom.
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::SetAlertMode {
                enabled: false,
                quarantine_unknown: false,
            },
        )
        .await;
    assert_eq!(h.engine.settings.security_profile, SecurityProfile::Custom);
    let persisted = h.engine.db.get_settings().unwrap();
    assert_eq!(persisted.security_profile, SecurityProfile::Custom);
}

#[tokio::test]
async fn mock_hardening_apply_install_window_expiry_and_rollback() {
    use firewall_ipc::HardeningLevel;

    let mut h = TestHarness::new("hardening_lifecycle", HashMap::new());
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::ApplyHardening {
                level: HardeningLevel::StrictWorkstation,
                disable_wsh: true,
            },
        )
        .await;
    assert_eq!(
        h.host.lock().unwrap().hardening.level,
        HardeningLevel::StrictWorkstation
    );
    assert!(h.host.lock().unwrap().hardening.wsh_disabled);

    // Open an already-expired window in mock so housekeeping tick immediately re-locks it.
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::OpenInstallWindow { minutes: 15 },
        )
        .await;
    assert!(h
        .host
        .lock()
        .unwrap()
        .hardening
        .install_window_until
        .is_some());

    h.engine.handle_housekeeping_tick();
    assert!(h
        .host
        .lock()
        .unwrap()
        .hardening
        .install_window_until
        .is_none());

    // Rollback clears state cleanly.
    let _ = h
        .send_cmd(ClientRole::Admin, ClientRequest::RollbackHardening)
        .await;
    assert_eq!(h.host.lock().unwrap().hardening.level, HardeningLevel::Off);
    assert!(!h.host.lock().unwrap().hardening.has_backup);

    // Enterprise AppLocker / WDAC / Linux exec guard transitions.
    use firewall_ipc::EnterprisePolicyMode;
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::ApplyAppLockerPolicy {
                mode: EnterprisePolicyMode::Audit,
            },
        )
        .await;
    assert_eq!(
        h.host.lock().unwrap().hardening.applocker_mode,
        EnterprisePolicyMode::Audit
    );
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::ApplyWdacPolicy {
                mode: EnterprisePolicyMode::Enforce,
            },
        )
        .await;
    assert_eq!(
        h.host.lock().unwrap().hardening.wdac_mode,
        EnterprisePolicyMode::Enforce
    );
    assert!(h.host.lock().unwrap().hardening.wdac_reboot_required);
    let _ = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::ApplyLinuxExecGuard {
                mode: EnterprisePolicyMode::Enforce,
            },
        )
        .await;
    assert_eq!(
        h.host.lock().unwrap().hardening.linux_exec_guard_mode,
        EnterprisePolicyMode::Enforce
    );
}

#[tokio::test]
async fn standard_user_denied_eop_commands_even_when_unmanaged() {
    use firewall_ipc::{EnterprisePolicyMode, HardeningLevel, SecurityProfile};

    let mut h = TestHarness::new("unmanaged_eop_guard", HashMap::new());
    assert!(!h.engine.settings.managed_mode);

    let forbidden = [
        ClientRequest::TerminateProcess {
            pid: 4242,
            create_time: 0,
        },
        ClientRequest::ApplyHardening {
            level: HardeningLevel::SafeDataLock,
            disable_wsh: false,
        },
        ClientRequest::ApplyWdacPolicy {
            mode: EnterprisePolicyMode::Audit,
        },
        ClientRequest::ApplyAppLockerPolicy {
            mode: EnterprisePolicyMode::Audit,
        },
        ClientRequest::ApplyLinuxExecGuard {
            mode: EnterprisePolicyMode::Enforce,
        },
        ClientRequest::SetSecurityProfile {
            profile: SecurityProfile::Enterprise,
        },
        ClientRequest::ShutdownDaemon,
    ];
    for req in forbidden {
        let reply = h.send_cmd(ClientRole::StandardUser, req.clone()).await;
        assert!(
            matches!(reply, Some(ServerEvent::OperationResult { ok: false, .. })),
            "expected StandardUser to be denied {req:?} on elevated daemon even when !managed_mode, got {reply:?}"
        );
    }
}

#[tokio::test]
async fn linux_posix_quarantine_and_unquarantine_roundtrip() {
    let mut h = TestHarness::new("posix_quarantine_roundtrip", HashMap::new());
    h.engine.quarantine_apps.insert("/usr/bin/curl".into());

    let reply = h
        .send_cmd(
            ClientRole::Admin,
            ClientRequest::UnquarantineApp {
                app_path: "/usr/bin/curl".into(),
            },
        )
        .await;
    assert!(
        matches!(reply, Some(ServerEvent::OperationResult { ok: true, .. })),
        "expected POSIX unquarantine to succeed, got {reply:?}"
    );
    assert!(!h.engine.quarantine_apps.contains("/usr/bin/curl"));
}
