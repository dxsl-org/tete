use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    AlertPrompt, AutorunEntry, BlockedTrafficEvent, FirewallExclusion, FirewallRule,
    SecurityFinding, SecurityFindingKind, ServerEvent, ServiceMode, TrustLevel,
};
use tokio::sync::{broadcast, mpsc, watch};

use crate::autoruns::is_alert_worthy;
use crate::behavior::{BeaconAnalyzer, DnsBehaviorAnalyzer, TrafficAnomalyAnalyzer};
use crate::db::{now_unix, FirewallDb, ServiceSettings, UsageAccumulator};
use crate::filescan::{is_ioc_reason, FileScanner};
use crate::intrusion::{
    ArpSpoofDetector, C2EvasionAndMinerAnalyzer, HomographAnalyzer, InboundAttackDetector,
    ListenerExposureAnalyzer, SignedRmmTunnelDetector,
};
use crate::ipc_server::{run_pipe_server, IncomingClientCommand};
use crate::managed::normalize_rule_path;
use crate::platform::{
    FirewallBackend, HostPlatform, PersistenceScanner, PlatformBundle, TelemetrySource,
    TrustVerifier,
};
use crate::platform_windows::{
    WindowsHostPlatform, WindowsPersistenceScanner, WindowsTelemetry, WindowsTrustVerifier,
};
use crate::sysres::ProcessSample;
use crate::threat_intel::ThreatIntelStore;
use crate::trust_types::SignatureStatus;

use super::domain_cache::{enabled_domain_set, resolve_domains_concurrently, DomainIpCache};
use super::helpers::{
    broadcast_active_blocks, broadcast_settings, make_wfp_opts, record_finding, rules_with_hits,
    sync_wfp_status, try_auto_quarantine_app,
};
use super::ServiceConfig;

pub(super) struct EngineState {
    pub(super) config: ServiceConfig,
    pub(super) db: FirewallDb,
    pub(super) db_dir: PathBuf,
    pub(super) settings: ServiceSettings,
    pub(super) rules: Vec<FirewallRule>,
    pub(super) exclusions: Vec<FirewallExclusion>,
    pub(super) threat_intel: ThreatIntelStore,
    pub(super) file_scanner: FileScanner,
    pub(super) host: Arc<dyn HostPlatform>,
    pub(super) trust: Arc<dyn TrustVerifier>,
    pub(super) persistence: Arc<dyn PersistenceScanner>,
    pub(super) wfp: Option<Box<dyn FirewallBackend>>,
    pub(super) telemetry: Box<dyn TelemetrySource>,
    pub(super) service_mode: ServiceMode,
    pub(super) domain_ip_cache: DomainIpCache,
    pub(super) quarantine_apps: HashSet<String>,
    pub(super) session_allow_apps: HashSet<String>,
    pub(super) auto_blocked_ips: HashMap<IpAddr, i64>,
    pub(super) rule_hit_counts: HashMap<i64, u64>,
    pub(super) recent_drops: VecDeque<BlockedTrafficEvent>,
    pub(super) protected_ips: HashSet<IpAddr>,
    pub(super) pending_alerts: Vec<AlertPrompt>,
    pub(super) next_finding_id: u64,
    pub(super) findings: VecDeque<SecurityFinding>,
    pub(super) emitted_finding_keys: HashSet<(String, SecurityFindingKind, String)>,
    pub(super) next_alert_id: u64,
    pub(super) last_passive_wfp_sync: std::time::Instant,
    pub(super) event_tx: broadcast::Sender<ServerEvent>,
    pub(super) usage_acc: UsageAccumulator,
    pub(super) dns_analyzer: DnsBehaviorAnalyzer,
    pub(super) beacon_analyzer: BeaconAnalyzer,
    pub(super) traffic_analyzer: TrafficAnomalyAnalyzer,
    pub(super) arp_detector: ArpSpoofDetector,
    pub(super) inbound_detector: InboundAttackDetector,
    pub(super) listener_analyzer: ListenerExposureAnalyzer,
    pub(super) homograph_analyzer: HomographAnalyzer,
    pub(super) evasion_miner_analyzer: C2EvasionAndMinerAnalyzer,
    pub(super) rmm_detector: SignedRmmTunnelDetector,
    pub(super) vault_sig_cache: HashMap<String, (SignatureStatus, i64)>,
    pub(super) signed_risk_signals: HashMap<String, HashSet<SecurityFindingKind>>,
    pub(super) autoruns_inflight: bool,
    pub(super) autoruns_waiters: Vec<mpsc::Sender<ServerEvent>>,
    pub(super) dns_refresh_inflight: bool,
    pub(super) watchdog_inflight: Arc<AtomicBool>,
    pub(super) last_db_prune: i64,
    pub(super) launch_ioc_paths: HashSet<String>,
}

pub(super) struct EngineChannels {
    pub(super) state: EngineState,
    pub(super) cmd_rx: mpsc::Receiver<IncomingClientCommand>,
    pub(super) pipe_task: tokio::task::JoinHandle<()>,
}

impl EngineState {
    pub(super) async fn init(
        config: ServiceConfig,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Result<EngineChannels, String> {
        let host: Arc<dyn HostPlatform> = Arc::new(WindowsHostPlatform);
        host.harden_process();
        let db = FirewallDb::open(&config.db_path)
            .map_err(|e| format!("Failed to open SQLite DB at {:?}: {e}", config.db_path))?;
        let settings: ServiceSettings = db.get_settings().unwrap_or_default();
        let wfp = match host.open_firewall(settings.managed_mode) {
            Ok(engine) => {
                tracing::info!(
                    persistent = settings.managed_mode,
                    "WFP Session + NetEvent subscriber opened cleanly"
                );
                Some(engine)
            }
            Err(e) => {
                tracing::warn!(error = %e, "WFP unavailable (running in unprivileged monitor mode)");
                None
            }
        };
        let bundle = PlatformBundle {
            host,
            telemetry: Box::new(WindowsTelemetry::new(wfp.is_some())),
            trust: Arc::new(WindowsTrustVerifier),
            persistence: Arc::new(WindowsPersistenceScanner),
        };
        drop(db);
        Self::init_with_platform(config, bundle, wfp, shutdown_rx).await
    }

    pub(super) async fn init_with_platform(
        config: ServiceConfig,
        bundle: PlatformBundle,
        mut wfp: Option<Box<dyn FirewallBackend>>,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Result<EngineChannels, String> {
        let PlatformBundle {
            host,
            telemetry,
            trust,
            persistence,
        } = bundle;

        let db = FirewallDb::open(&config.db_path)
            .map_err(|e| format!("Failed to open SQLite DB at {:?}: {e}", config.db_path))?;
        let mut settings: ServiceSettings = db.get_settings().unwrap_or_default();
        if settings.lockdown {
            tracing::warn!(
                "Clearing persisted Lockdown flag on service startup to prevent reboot network lockout"
            );
            settings.lockdown = false;
            let _ = db.set_settings(settings);
        }
        let rules = db.list_rules().unwrap_or_default();
        let exclusions = db.list_exclusions().unwrap_or_default();

        let db_dir = config
            .db_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let threat_intel = ThreatIntelStore::load_default(&db_dir);
        let file_scanner = FileScanner::with_database_and_verifier(
            crate::filescan::IocDatabase::load(&db_dir),
            Some(db_dir.clone()),
            Arc::clone(&trust),
        );
        file_scanner.set_monitor_signed_apps(settings.monitor_signed_apps);

        let service_mode = match (wfp.is_some(), telemetry.has_realtime_events()) {
            (true, true) => ServiceMode::ElevatedWfpEtw,
            (true, false) => ServiceMode::ElevatedWfpIpHelper,
            (false, _) => ServiceMode::UnprivilegedFallback,
        };

        let mut domain_ip_cache = DomainIpCache::default();
        let initial_now = now_unix();
        let initial_resolutions = resolve_domains_concurrently(&rules).await;
        for (dom, ips) in initial_resolutions {
            domain_ip_cache.record_ips(&dom, &ips, initial_now);
        }

        let quarantine_apps: HashSet<String> = HashSet::new();
        let session_allow_apps: HashSet<String> = HashSet::new();
        let auto_blocked_ips: HashMap<IpAddr, i64> = HashMap::new();
        let rule_hit_counts: HashMap<i64, u64> = HashMap::new();
        let recent_drops: VecDeque<BlockedTrafficEvent> = VecDeque::with_capacity(200);
        let protected_ips: HashSet<IpAddr> = host.collect_protected_ips();
        let pending_alerts: Vec<AlertPrompt> = Vec::new();
        let persisted_findings = db.load_recent_findings(500).unwrap_or_default();
        let next_finding_id: u64 = persisted_findings
            .iter()
            .map(|f| f.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut findings: VecDeque<SecurityFinding> = VecDeque::with_capacity(500);
        for f in persisted_findings {
            findings.push_back(f);
        }
        let emitted_finding_keys: HashSet<(String, SecurityFindingKind, String)> = HashSet::new();
        let next_alert_id: u64 = 1;
        let last_passive_wfp_sync = std::time::Instant::now() - Duration::from_secs(10);

        if let Some(ref mut engine) = wfp {
            let opts = make_wfp_opts(settings, &auto_blocked_ips);
            let snap = domain_ip_cache.snapshot_active(initial_now);
            if let Err(e) =
                engine.sync_rules(&rules, &quarantine_apps, &session_allow_apps, &opts, &snap)
            {
                tracing::error!(error = %e, "Initial WFP rule sync failed");
            }
        }

        let (cmd_tx, cmd_rx) = mpsc::channel::<IncomingClientCommand>(256);
        let (event_tx, _) = broadcast::channel::<ServerEvent>(512);

        let pipe_shutdown = shutdown_rx.clone();
        let pipe_event_tx = event_tx.clone();
        let pipe_name = config.pipe_name.clone();
        let pipe_task = tokio::spawn(async move {
            if let Err(e) = run_pipe_server(pipe_name, cmd_tx, pipe_event_tx, pipe_shutdown).await {
                tracing::error!(error = %e, "IPC pipe server exited with error");
            }
        });

        let mut config = config;
        if let Some(on_ready) = config.on_ready.take() {
            on_ready();
        }

        let mut evasion_miner_analyzer = C2EvasionAndMinerAnalyzer::default();
        let initial_ips = domain_ip_cache.all_ips();
        if !initial_ips.is_empty() {
            evasion_miner_analyzer.record_dns_resolution(initial_now, &initial_ips);
        }

        let state = Self {
            config,
            db,
            db_dir,
            settings,
            rules,
            exclusions,
            threat_intel,
            file_scanner,
            host,
            trust,
            persistence,
            wfp,
            telemetry,
            service_mode,
            domain_ip_cache,
            quarantine_apps,
            session_allow_apps,
            auto_blocked_ips,
            rule_hit_counts,
            recent_drops,
            protected_ips,
            pending_alerts,
            next_finding_id,
            findings,
            emitted_finding_keys,
            next_alert_id,
            last_passive_wfp_sync,
            event_tx,
            usage_acc: UsageAccumulator::default(),
            dns_analyzer: DnsBehaviorAnalyzer::default(),
            beacon_analyzer: BeaconAnalyzer::default(),
            traffic_analyzer: TrafficAnomalyAnalyzer::default(),
            arp_detector: ArpSpoofDetector::default(),
            inbound_detector: InboundAttackDetector::default(),
            listener_analyzer: ListenerExposureAnalyzer::default(),
            homograph_analyzer: HomographAnalyzer::default(),
            evasion_miner_analyzer,
            rmm_detector: SignedRmmTunnelDetector::default(),
            vault_sig_cache: HashMap::new(),
            signed_risk_signals: HashMap::new(),
            autoruns_inflight: false,
            autoruns_waiters: Vec::new(),
            dns_refresh_inflight: false,
            watchdog_inflight: Arc::new(AtomicBool::new(false)),
            last_db_prune: initial_now,
            launch_ioc_paths: HashSet::new(),
        };

        Ok(EngineChannels {
            state,
            cmd_rx,
            pipe_task,
        })
    }

    pub(super) fn handle_flush_tick(&mut self) {
        if !self.usage_acc.is_empty() {
            let batch = self.usage_acc.drain();
            if let Err(e) = self.db.flush_usage_batch(&batch) {
                tracing::error!(error = %e, "Failed to flush SQLite hourly usage batch");
            }
        }
    }

    pub(super) fn handle_dns_refresh_tick(
        &mut self,
        dns_res_tx: &mpsc::Sender<Vec<(String, Vec<IpAddr>)>>,
    ) {
        if !self.dns_refresh_inflight {
            let rules_snapshot = self.rules.clone();
            let tx = dns_res_tx.clone();
            self.dns_refresh_inflight = true;
            tokio::spawn(async move {
                let batch = resolve_domains_concurrently(&rules_snapshot).await;
                let _ = tx.send(batch).await;
            });
        }
    }

    pub(super) fn handle_dns_refresh_result(&mut self, dns_batch: Vec<(String, Vec<IpAddr>)>) {
        let EngineState {
            dns_refresh_inflight,
            evasion_miner_analyzer,
            domain_ip_cache,
            rules,
            settings,
            auto_blocked_ips,
            wfp,
            quarantine_apps,
            session_allow_apps,
            ..
        } = self;
        let settings = *settings;
        *dns_refresh_inflight = false;
        let now = now_unix();
        let mut changed = false;
        for (dom, ips) in dns_batch {
            if !ips.is_empty() {
                evasion_miner_analyzer.record_dns_resolution(now, &ips);
                if domain_ip_cache.record_ips(&dom, &ips, now) {
                    changed = true;
                }
            }
        }
        let active_domains = enabled_domain_set(rules);
        if domain_ip_cache.prune(&active_domains, now) {
            changed = true;
        }
        if changed {
            let opts = make_wfp_opts(settings, auto_blocked_ips);
            let snap = domain_ip_cache.snapshot_active(now);
            if let Some(ref mut engine) = wfp {
                let _ = engine.sync_rules(rules, quarantine_apps, session_allow_apps, &opts, &snap);
            }
        }
    }

    pub(super) fn handle_housekeeping_tick(&mut self) {
        let EngineState {
            telemetry,
            host,
            dns_analyzer,
            beacon_analyzer,
            traffic_analyzer,
            arp_detector,
            inbound_detector,
            listener_analyzer,
            homograph_analyzer,
            evasion_miner_analyzer,
            auto_blocked_ips,
            wfp,
            quarantine_apps,
            session_allow_apps,
            event_tx,
            protected_ips,
            emitted_finding_keys,
            vault_sig_cache,
            signed_risk_signals,
            pending_alerts,
            last_db_prune,
            db,
            settings,
            rules,
            domain_ip_cache,
            rule_hit_counts,
            service_mode,
            ..
        } = self;
        let now = now_unix();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        telemetry.prune();
        dns_analyzer.prune(now);
        beacon_analyzer.prune(now_secs);
        traffic_analyzer.prune(now);
        arp_detector.prune(now);
        inbound_detector.prune(now);
        listener_analyzer.prune(now);
        homograph_analyzer.prune(now);
        evasion_miner_analyzer.prune(now);

        let before_ips = auto_blocked_ips.len();
        auto_blocked_ips.retain(|_, &mut ts| now.saturating_sub(ts) <= 1800);
        if auto_blocked_ips.len() != before_ips {
            if let Some(ref mut engine) = wfp {
                let _ = engine.sync_dynamic_blocks(quarantine_apps, auto_blocked_ips);
            }
            broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now);
        }
        *protected_ips = host.collect_protected_ips();

        if emitted_finding_keys.len() > 8192 {
            emitted_finding_keys.clear();
        }
        if vault_sig_cache.len() > 512 {
            let now_hk = now_unix();
            vault_sig_cache.retain(|_, (_, ts)| now_hk.saturating_sub(*ts) < 300);
        }
        if signed_risk_signals.len() > 1024 {
            signed_risk_signals.clear();
        }
        if pending_alerts.len() > 256 {
            let excess = pending_alerts.len() - 256;
            pending_alerts.drain(..excess);
        }
        if quarantine_apps.len() > 1024 {
            let keep: HashSet<String> = pending_alerts
                .iter()
                .map(|a| normalize_rule_path(&a.app_path).to_lowercase())
                .collect();
            quarantine_apps.retain(|p| keep.contains(p));
            if let Some(ref mut engine) = wfp {
                let _ = engine.sync_dynamic_blocks(quarantine_apps, auto_blocked_ips);
            }
        }
        if now.saturating_sub(*last_db_prune) >= 86_400 {
            db.prune_old_history(now);
            *last_db_prune = now;
        }
        if let Some(until) = settings.learning_mode_until {
            if now >= until {
                settings.learning_mode_until = None;
                let _ = db.set_settings(*settings);
                broadcast_settings(event_tx, *settings);
            }
        }
        if let Ok(expired) = db.prune_expired_rules(now) {
            if expired > 0 {
                *rules = db.list_rules().unwrap_or_default();
                domain_ip_cache.prune(&enabled_domain_set(rules), now);
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now);
                let _ = sync_wfp_status(
                    wfp,
                    rules,
                    quarantine_apps,
                    session_allow_apps,
                    &opts,
                    &snap,
                );
                let _ = event_tx.send(ServerEvent::RulesUpdated {
                    rules: rules_with_hits(rules, rule_hit_counts),
                });
            }
        }
        // Real-time telemetry watchdog: auto-restart trace session if externally stopped or errored out.
        if wfp.is_some() && telemetry.has_realtime_events() && !telemetry.is_realtime_healthy() {
            tracing::warn!("Realtime telemetry stopped unexpectedly; attempting auto-restart");
            match telemetry.restart_realtime() {
                Ok(()) => {
                    *service_mode = ServiceMode::ElevatedWfpEtw;
                }
                Err(e) => {
                    tracing::error!(error = %e, "Realtime telemetry auto-restart failed");
                }
            }
        }
    }

    pub(super) fn handle_watchdog_tick(&self) {
        if self.config.enable_ui_watchdog
            && self.settings.managed_mode
            && !self.watchdog_inflight.swap(true, Ordering::AcqRel)
        {
            let flag = Arc::clone(&self.watchdog_inflight);
            let host = Arc::clone(&self.host);
            tokio::task::spawn_blocking(move || {
                host.ensure_ui_watchdog();
                flag.store(false, Ordering::Release);
            });
        }
    }

    pub(super) fn handle_process_sample(&mut self, proc_sample: ProcessSample) {
        let EngineState {
            file_scanner,
            launch_ioc_paths,
            emitted_finding_keys,
            settings,
            wfp,
            host,
            rules,
            quarantine_apps,
            auto_blocked_ips,
            next_finding_id,
            db,
            findings,
            event_tx,
            ..
        } = self;
        let settings = *settings;
        let now = now_unix();
        let mut wfp_dirty = false;
        for (path, reasons) in file_scanner.drain_hits() {
            let key = (
                path.to_lowercase(),
                SecurityFindingKind::KnownMalware,
                "launch".to_string(),
            );
            if launch_ioc_paths.len() >= 4096 {
                launch_ioc_paths.clear();
            }
            launch_ioc_paths.insert(path.to_lowercase());
            if !emitted_finding_keys.insert(key) {
                continue;
            }
            let auto_blocked = settings.auto_block_threats
                && wfp.is_some()
                && try_auto_quarantine_app(
                    host.as_ref(),
                    &path,
                    TrustLevel::HighRisk,
                    false,
                    true,
                    rules,
                    quarantine_apps,
                );
            if auto_blocked {
                wfp_dirty = true;
            }
            let app_name = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&path)
                .to_string();
            let finding = SecurityFinding {
                id: *next_finding_id,
                timestamp_unix: now,
                kind: SecurityFindingKind::KnownMalware,
                severity: TrustLevel::HighRisk,
                app_path: path,
                app_name,
                pid: 0,
                target: "Process start".into(),
                detail: format!("Malware IOC match: {}", reasons.join("; ")),
                auto_blocked,
            };
            *next_finding_id += 1;
            record_finding(db, findings, event_tx, finding);
        }
        for alert in proc_sample.alerts {
            // Already reported at launch: do not raise a second finding for it.
            if alert.kind == SecurityFindingKind::KnownMalware
                && launch_ioc_paths.contains(&alert.app_path.to_lowercase())
            {
                continue;
            }
            let key = (
                alert.app_path.to_lowercase(),
                alert.kind,
                format!("{}:{}", alert.pid, alert.target),
            );
            if !emitted_finding_keys.insert(key) {
                continue;
            }
            let auto_blocked = alert.kind == SecurityFindingKind::KnownMalware
                && settings.auto_block_threats
                && wfp.is_some()
                && try_auto_quarantine_app(
                    host.as_ref(),
                    &alert.app_path,
                    TrustLevel::HighRisk,
                    false,
                    true,
                    rules,
                    quarantine_apps,
                );
            if auto_blocked {
                wfp_dirty = true;
            }
            let finding = SecurityFinding {
                id: *next_finding_id,
                timestamp_unix: now,
                kind: alert.kind,
                severity: alert.severity,
                app_path: alert.app_path,
                app_name: alert.app_name,
                pid: alert.pid,
                target: alert.target,
                detail: alert.detail,
                auto_blocked,
            };
            *next_finding_id += 1;
            record_finding(db, findings, event_tx, finding);
        }
        if wfp_dirty {
            if let Some(ref mut engine) = wfp {
                let _ = engine.sync_dynamic_blocks(quarantine_apps, auto_blocked_ips);
            }
            broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now);
        }
        let _ = event_tx.send(ServerEvent::ProcessTick {
            system: proc_sample.system,
            processes: proc_sample.processes,
        });
    }

    pub(super) fn handle_autoruns_tick(
        &mut self,
        autoruns_tx: &mpsc::UnboundedSender<Vec<AutorunEntry>>,
    ) {
        if !self.autoruns_inflight {
            self.autoruns_inflight = true;
            let tx = autoruns_tx.clone();
            let scanner = self.file_scanner.clone();
            let persistence = Arc::clone(&self.persistence);
            tokio::task::spawn_blocking(move || {
                let _ = tx.send(persistence.scan_autoruns(&scanner));
            });
        }
    }

    pub(super) fn handle_autoruns_report(&mut self, entries: Vec<AutorunEntry>) {
        let EngineState {
            autoruns_inflight,
            emitted_finding_keys,
            next_finding_id,
            db,
            findings,
            event_tx,
            autoruns_waiters,
            ..
        } = self;
        *autoruns_inflight = false;
        let now = now_unix();
        for e in entries.iter().filter(|e| is_alert_worthy(e)) {
            let app_path = e.image_path.clone().unwrap_or_else(|| e.command.clone());
            let kind = if e.risk_reasons.first().is_some_and(|r| is_ioc_reason(r)) {
                SecurityFindingKind::KnownMalware
            } else {
                SecurityFindingKind::SuspiciousPersistence
            };
            let key = (
                app_path.to_lowercase(),
                kind,
                format!("{}:{}", e.source, e.name),
            );
            if !emitted_finding_keys.insert(key) {
                continue;
            }
            let app_name = std::path::Path::new(&app_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&e.name)
                .to_string();
            let finding = SecurityFinding {
                id: *next_finding_id,
                timestamp_unix: now,
                kind,
                severity: e.trust_level,
                app_path,
                app_name,
                pid: 0,
                target: format!("{} {}", e.location.badge_label(), e.name),
                detail: format!(
                    "High-risk autostart entry (score {}): {}",
                    e.risk_score,
                    e.risk_reasons.join("; ")
                ),
                auto_blocked: false,
            };
            *next_finding_id += 1;
            record_finding(db, findings, event_tx, finding);
        }
        for reply in autoruns_waiters.drain(..) {
            let _ = reply.try_send(ServerEvent::AutorunsReport {
                entries: entries.clone(),
            });
        }
    }

    pub(super) fn teardown(&mut self) {
        if !self.usage_acc.is_empty() {
            let _ = self.db.flush_usage_batch(&self.usage_acc.drain());
        }
        self.telemetry.stop_realtime();
        drop(self.wfp.take());
    }
}

#[cfg(test)]
impl EngineState {
    pub(super) fn new_for_test(
        db_path: PathBuf,
        bundle: PlatformBundle,
        wfp: Option<Box<dyn FirewallBackend>>,
    ) -> (Self, broadcast::Receiver<ServerEvent>) {
        let PlatformBundle {
            host,
            telemetry,
            trust,
            persistence,
        } = bundle;
        let db = FirewallDb::open(&db_path).expect("open test db");
        let mut settings: ServiceSettings = db.get_settings().unwrap_or_default();
        if settings.lockdown {
            settings.lockdown = false;
            let _ = db.set_settings(settings);
        }
        let rules = db.list_rules().unwrap_or_default();
        let exclusions = db.list_exclusions().unwrap_or_default();
        let db_dir = db_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let threat_intel = ThreatIntelStore::load_default(&db_dir);
        let file_scanner = FileScanner::with_database_and_verifier(
            crate::filescan::IocDatabase::builtin(),
            None,
            Arc::clone(&trust),
        );
        file_scanner.set_monitor_signed_apps(settings.monitor_signed_apps);
        let service_mode = match (wfp.is_some(), telemetry.has_realtime_events()) {
            (true, true) => ServiceMode::ElevatedWfpEtw,
            (true, false) => ServiceMode::ElevatedWfpIpHelper,
            (false, _) => ServiceMode::UnprivilegedFallback,
        };
        let (event_tx, event_rx) = broadcast::channel::<ServerEvent>(128);
        let initial_now = now_unix();
        let protected_ips = host.collect_protected_ips();
        let state = Self {
            config: ServiceConfig {
                pipe_name: String::new(),
                db_path,
                enable_ui_watchdog: false,
                storage_mode: firewall_ipc::StorageMode::PortableExeDir,
                on_ready: None,
            },
            db,
            db_dir,
            settings,
            rules,
            exclusions,
            threat_intel,
            file_scanner,
            host,
            trust,
            persistence,
            wfp,
            telemetry,
            service_mode,
            domain_ip_cache: DomainIpCache::default(),
            quarantine_apps: HashSet::new(),
            session_allow_apps: HashSet::new(),
            auto_blocked_ips: HashMap::new(),
            rule_hit_counts: HashMap::new(),
            recent_drops: VecDeque::new(),
            protected_ips,
            pending_alerts: Vec::new(),
            next_finding_id: 1,
            findings: VecDeque::new(),
            emitted_finding_keys: HashSet::new(),
            next_alert_id: 1,
            last_passive_wfp_sync: std::time::Instant::now() - Duration::from_secs(10),
            event_tx,
            usage_acc: UsageAccumulator::default(),
            dns_analyzer: DnsBehaviorAnalyzer::default(),
            beacon_analyzer: BeaconAnalyzer::default(),
            traffic_analyzer: TrafficAnomalyAnalyzer::default(),
            arp_detector: ArpSpoofDetector::default(),
            inbound_detector: InboundAttackDetector::default(),
            listener_analyzer: ListenerExposureAnalyzer::default(),
            homograph_analyzer: HomographAnalyzer::default(),
            evasion_miner_analyzer: C2EvasionAndMinerAnalyzer::default(),
            rmm_detector: SignedRmmTunnelDetector::default(),
            vault_sig_cache: HashMap::new(),
            signed_risk_signals: HashMap::new(),
            autoruns_inflight: false,
            autoruns_waiters: Vec::new(),
            dns_refresh_inflight: false,
            watchdog_inflight: Arc::new(AtomicBool::new(false)),
            last_db_prune: initial_now,
            launch_ioc_paths: HashSet::new(),
        };
        (state, event_rx)
    }
}
