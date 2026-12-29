use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    AlertPrompt, AutoBlockedIpEntry, BlockedTrafficEvent, ClientRequest, ExclusionKind,
    FirewallExclusion, HistoryWindow, NetworkProfile, RuleAction, RuleDirection, RuleTarget,
    SecurityFinding, SecurityFindingKind, ServerEvent, ServiceMode, StorageMode, TrustLevel,
};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};

use crate::autoruns::{is_alert_worthy, scan_autoruns_with};
use crate::behavior::{BeaconAnalyzer, DnsBehaviorAnalyzer, TrafficAnomalyAnalyzer};
use crate::db::{now_unix, FirewallDb, KnownAppState, ServiceSettings, UsageAccumulator};
use crate::etw::EtwNetworkCollector;
use crate::filescan::{is_ioc_reason, is_standard_program_dir, looks_like_yara, FileScanner};
use crate::forensics::{check_binary_mutation, detect_suspicious_lineage, MutationCheck};
use crate::intrusion::{
    collect_protected_infrastructure_ips, ArpSpoofDetector, C2EvasionAndMinerAnalyzer,
    HomographAnalyzer, InboundAttackDetector, ListenerExposureAnalyzer, SignedRmmTunnelDetector,
};
use crate::ipc_server::{run_pipe_server, IncomingClientCommand};
#[cfg(not(test))]
use crate::managed::is_current_process_elevated_admin;
use crate::managed::{
    authorize_client_request, ensure_user_session_ui_running, is_protected_critical_binary,
    normalize_rule_path,
};
use crate::monitor::{resolve_domain_ips, NetworkMonitor};
#[cfg(not(test))]
use crate::service_scm::harden_current_process_dacl;
use crate::sysres::{spawn_process_sampler, terminate_process};
use crate::threat_intel::ThreatIntelStore;
use crate::trust::{verify_file_signature, SignatureStatus};
use crate::wfp::{WfpEngine, WfpProtectionOptions};

pub struct ServiceConfig {
    pub pipe_name: String,
    pub db_path: PathBuf,
    pub enable_ui_watchdog: bool,
    pub storage_mode: StorageMode,
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
}

/// Reply text for `ImportThreatFeed` covering network indicators, hash IOCs and YARA rules.
pub fn import_feed_message(
    is_yara: bool,
    net_added: usize,
    file: &crate::filescan::ImportSummary,
    total: usize,
) -> (bool, String) {
    let added = net_added + file.hashes_added + file.rules_added;
    let mut msg = if is_yara {
        format!(
            "Imported {} YARA-lite rules (total indicators: {total})",
            file.rules_added
        )
    } else {
        format!(
            "Imported {added} offline Threat Intel indicators ({} malware hashes; total: {total})",
            file.hashes_added
        )
    };
    if let Some(first) = file.errors.first() {
        msg.push_str(&format!(
            " — {} rule error(s), first: {first}",
            file.errors.len()
        ));
    }
    (added > 0 || file.errors.is_empty(), msg)
}

pub async fn run_engine(
    config: ServiceConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), String> {
    // Self-defense: harden process DACL only when elevated (never lock out an unprivileged user's
    // own `--daemon` process or the cargo test runner).
    #[cfg(not(test))]
    if is_current_process_elevated_admin() {
        harden_current_process_dacl();
    }

    let mut db = FirewallDb::open(&config.db_path)
        .map_err(|e| format!("Failed to open SQLite DB at {:?}: {e}", config.db_path))?;
    let mut settings: ServiceSettings = db.get_settings().unwrap_or_default();
    if settings.lockdown {
        tracing::warn!(
            "Clearing persisted Lockdown flag on service startup to prevent reboot network lockout"
        );
        settings.lockdown = false;
        let _ = db.set_settings(settings);
    }
    let mut rules = db.list_rules().unwrap_or_default();
    let mut exclusions = db.list_exclusions().unwrap_or_default();

    let db_dir = config
        .db_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut threat_intel = ThreatIntelStore::load_default(&db_dir);
    // Offline file IOCs (SHA-256 list + YARA-lite rules) shared by the process sampler and
    // the autoruns sweep; only running images and autostart files are ever scanned.
    let file_scanner = FileScanner::load(&db_dir);
    file_scanner.set_monitor_signed_apps(settings.monitor_signed_apps);

    // Open WFP session (Persistent in Managed Mode; Dynamic otherwise; gracefully degrades if unprivileged).
    let mut wfp = match WfpEngine::open(settings.managed_mode) {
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

    // Start Kernel Network + DNS-Client ETW collector if elevated.
    let mut etw = if wfp.is_some() {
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

    let mut service_mode = match (&wfp, &etw) {
        (Some(_), Some(_)) => ServiceMode::ElevatedWfpEtw,
        (Some(_), None) => ServiceMode::ElevatedWfpIpHelper,
        (None, _) => ServiceMode::UnprivilegedFallback,
    };

    let mut domain_ip_cache = DomainIpCache::default();
    let initial_now = now_unix();
    let initial_resolutions = resolve_domains_concurrently(&rules).await;
    for (dom, ips) in initial_resolutions {
        domain_ip_cache.record_ips(&dom, &ips, initial_now);
    }

    let mut quarantine_apps: HashSet<String> = HashSet::new();
    let mut session_allow_apps: HashSet<String> = HashSet::new();
    let mut auto_blocked_ips: HashMap<IpAddr, i64> = HashMap::new();
    let mut rule_hit_counts: HashMap<i64, u64> = HashMap::new();
    let mut recent_drops: VecDeque<BlockedTrafficEvent> = VecDeque::with_capacity(200);
    let mut protected_ips: HashSet<IpAddr> = collect_protected_infrastructure_ips();
    let mut pending_alerts: Vec<AlertPrompt> = Vec::new();
    let persisted_findings = db.load_recent_findings(500).unwrap_or_default();
    let mut next_finding_id: u64 = persisted_findings
        .iter()
        .map(|f| f.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let mut findings: VecDeque<SecurityFinding> = VecDeque::with_capacity(500);
    for f in persisted_findings {
        findings.push_back(f);
    }
    let mut emitted_finding_keys: HashSet<(String, SecurityFindingKind, String)> = HashSet::new();
    let mut next_alert_id: u64 = 1;
    let mut last_passive_wfp_sync = std::time::Instant::now() - Duration::from_secs(10);

    if let Some(ref mut engine) = wfp {
        let opts = make_wfp_opts(settings, &auto_blocked_ips);
        let snap = domain_ip_cache.snapshot_active(initial_now);
        if let Err(e) =
            engine.sync_rules(&rules, &quarantine_apps, &session_allow_apps, &opts, &snap)
        {
            tracing::error!(error = %e, "Initial WFP rule sync failed");
        }
    }

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<IncomingClientCommand>(256);
    let (event_tx, _) = broadcast::channel::<ServerEvent>(512);

    let pipe_shutdown = shutdown_rx.clone();
    let pipe_event_tx = event_tx.clone();
    let pipe_name = config.pipe_name.clone();
    let pipe_task = tokio::spawn(async move {
        if let Err(e) = run_pipe_server(pipe_name, cmd_tx, pipe_event_tx, pipe_shutdown).await {
            tracing::error!(error = %e, "IPC pipe server exited with error");
        }
    });

    if let Some(on_ready) = config.on_ready {
        on_ready();
    }

    let mut monitor = NetworkMonitor::new();
    let mut usage_acc = UsageAccumulator::default();
    let mut dns_analyzer = DnsBehaviorAnalyzer::default();
    let mut beacon_analyzer = BeaconAnalyzer::default();
    let mut traffic_analyzer = TrafficAnomalyAnalyzer::default();
    let mut arp_detector = ArpSpoofDetector::default();
    let mut inbound_detector = InboundAttackDetector::default();
    let mut listener_analyzer = ListenerExposureAnalyzer::default();
    let mut homograph_analyzer = HomographAnalyzer::default();
    let mut evasion_miner_analyzer = C2EvasionAndMinerAnalyzer::default();
    let mut rmm_detector = SignedRmmTunnelDetector::default();
    let mut vault_sig_cache: HashMap<String, (SignatureStatus, i64)> = HashMap::new();
    let mut signed_risk_signals: HashMap<String, HashSet<SecurityFindingKind>> = HashMap::new();
    let initial_ips = domain_ip_cache.all_ips();
    if !initial_ips.is_empty() {
        evasion_miner_analyzer.record_dns_resolution(initial_now, &initial_ips);
    }

    let mut telemetry_tick = tokio::time::interval(Duration::from_millis(250));
    let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
    let mut dns_refresh_tick = tokio::time::interval(Duration::from_secs(60));
    let mut housekeeping_tick = tokio::time::interval(Duration::from_secs(60));
    let mut watchdog_tick = tokio::time::interval(Duration::from_secs(3));
    let mut process_rx = spawn_process_sampler(Duration::from_secs(2), file_scanner.clone());
    // Background persistence sweep: first run after 60 s, then every 30 min.
    let mut autoruns_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(60),
        Duration::from_secs(1800),
    );
    let (autoruns_tx, mut autoruns_rx) =
        mpsc::unbounded_channel::<Vec<firewall_ipc::AutorunEntry>>();
    let mut autoruns_inflight = false;
    let mut autoruns_waiters: Vec<mpsc::Sender<ServerEvent>> = Vec::new();
    let (dns_res_tx, mut dns_res_rx) = mpsc::channel::<Vec<(String, Vec<IpAddr>)>>(4);
    let mut dns_refresh_inflight = false;
    let watchdog_inflight = Arc::new(AtomicBool::new(false));
    let mut last_db_prune = initial_now;
    // Images already reported as known malware at process start (lower-case paths).
    let mut launch_ioc_paths: HashSet<String> = HashSet::new();

    loop {
        tokio::select! {
            _ = telemetry_tick.tick() => {
                let now = now_unix();
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                let etw_deltas = etw.as_ref().map(|e| e.drain_deltas());
                let dns_events = etw.as_ref().map(|e| e.drain_dns_events()).unwrap_or_default();
                let mut new_findings: Vec<SecurityFinding> = Vec::new();
                // Process-start events: scan new images ahead of the 2 s inventory AND
                // check lineage using captured ETW parent_pid/image_path (catches <250ms LOLBins).
                if let Some(ref e) = etw {
                    for started in e.drain_started_processes() {
                        let resolved = started
                            .image_path
                            .or_else(|| crate::sysres::process_image_path(started.pid));
                        if let Some(path) = resolved {
                            file_scanner.scan_new_image(&path);
                            if started.parent_pid > 4 {
                                let (_, parent_name) = monitor.resolve_process(started.parent_pid);
                                let app_name = std::path::Path::new(&path)
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or(&path)
                                    .to_string();
                                if let Some(detail) = detect_suspicious_lineage(
                                    &app_name,
                                    &path,
                                    Some(&parent_name),
                                    false,
                                ) {
                                    let key = (
                                        path.to_lowercase(),
                                        SecurityFindingKind::SuspiciousLineage,
                                        started.pid.to_string(),
                                    );
                                    if emitted_finding_keys.insert(key) {
                                        new_findings.push(SecurityFinding {
                                            id: next_finding_id,
                                            timestamp_unix: now,
                                            kind: SecurityFindingKind::SuspiciousLineage,
                                            severity: TrustLevel::HighRisk,
                                            app_path: path,
                                            app_name,
                                            pid: started.pid,
                                            target: format!("Parent: {parent_name}"),
                                            detail,
                                            auto_blocked: false,
                                        });
                                        next_finding_id += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                let sensitive_file_events = etw
                    .as_ref()
                    .map(|e| e.drain_sensitive_files())
                    .unwrap_or_default();
                let app_rule_map = build_app_rule_map(&rules);
                let mut sample = monitor.sample(etw_deltas.as_ref(), &app_rule_map, now);

                for (path, name, rx_d, tx_d, conns) in &sample.app_byte_deltas {
                    usage_acc.record(now, path, name, *rx_d, *tx_d, *conns);
                }

                let mut wfp_dirty = false;
                let mut wfp_full_dirty = false;
                let mut wfp_passive_dirty = false;
                let mut active_blocks_changed = false;

                // ── WFP Block Drop Log + Zero-Leak Whitelist first-packet prompts ──
                if let Some(ref engine) = wfp {
                    for drop_ev in engine.drain_zero_leak_drops() {
                        if let Some(rid) = drop_ev.rule_id {
                            *rule_hit_counts.entry(rid).or_insert(0) += 1;
                        }
                        let remote_str = drop_ev.remote_addr.to_string();
                        let dup = recent_drops.iter().take(32).any(|d| {
                            now.saturating_sub(d.timestamp_unix) <= 2
                                && d.app_path.eq_ignore_ascii_case(&drop_ev.app_path)
                                && d.remote_addr == remote_str
                                && d.remote_port == drop_ev.remote_port
                                && d.reason == drop_ev.reason
                        });
                        if !dup {
                            let ev = BlockedTrafficEvent {
                                timestamp_unix: now,
                                app_path: drop_ev.app_path.clone(),
                                app_name: drop_ev.app_name.clone(),
                                protocol: drop_ev.protocol,
                                remote_addr: remote_str,
                                remote_port: drop_ev.remote_port,
                                rule_id: drop_ev.rule_id,
                                reason: drop_ev.reason.clone(),
                            };
                            if recent_drops.len() >= 200 {
                                recent_drops.pop_back();
                            }
                            recent_drops.push_front(ev.clone());
                            let _ = event_tx.send(ServerEvent::BlockedTrafficRaised { event: ev });
                        }

                        if !drop_ev.is_zero_leak {
                            continue;
                        }
                        let lower_drop = normalize_rule_path(&drop_ev.app_path).to_lowercase();
                        if app_rule_map.contains_key(&lower_drop)
                            || session_allow_apps.contains(&lower_drop)
                        {
                            continue;
                        }
                        let already_pending = pending_alerts.iter().any(|a| {
                            normalize_rule_path(&a.app_path).to_lowercase() == lower_drop
                        });
                        if already_pending {
                            continue;
                        }
                        let _ = db.check_or_register_known_app(&drop_ev.app_path, &drop_ev.app_name);
                        let learning_active =
                            settings.learning_mode_until.is_some_and(|u| now < u);
                        if learning_active {
                            let _ = db.set_known_app_decision(
                                &drop_ev.app_path,
                                &drop_ev.app_name,
                                "allow",
                            );
                            session_allow_apps.insert(lower_drop);
                            wfp_full_dirty = true;
                            continue;
                        }
                        let alert = AlertPrompt {
                            alert_id: next_alert_id,
                            app_path: drop_ev.app_path.clone(),
                            app_name: drop_ev.app_name.clone(),
                            pid: 0,
                            protocol: drop_ev.protocol,
                            remote_addr: drop_ev.remote_addr.to_string(),
                            remote_port: drop_ev.remote_port,
                            remote_hostname: None,
                            timestamp_unix: now,
                            quarantined: true,
                            trust_level: TrustLevel::Unsigned,
                            publisher: None,
                            risk_score: 50,
                            risk_reasons: vec![
                                "First packet blocked in kernel by Zero-Leak Whitelist Mode".into(),
                            ],
                        };
                        next_alert_id += 1;
                        pending_alerts.push(alert.clone());
                        let _ = event_tx.send(ServerEvent::AlertRaised { alert });

                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::ZeroLeakBlocked,
                            severity: TrustLevel::Suspicious,
                            app_path: drop_ev.app_path,
                            app_name: drop_ev.app_name,
                            pid: 0,
                            target: format!("{}:{}", drop_ev.remote_addr, drop_ev.remote_port),
                            detail: "Packet blocked in kernel by Zero-Leak Whitelist Mode".into(),
                            auto_blocked: true,
                        });
                        next_finding_id += 1;
                    }
                }

                // Build per-PID & per-path lookup from current forensics snapshot so DNS / listener
                // detectors know verified Authenticode signature state before auto-quarantining.
                let mut app_by_pid: HashMap<u32, (String, String, TrustLevel)> =
                    HashMap::with_capacity(sample.app_forensics.len());
                let mut trust_by_path: HashMap<String, (TrustLevel, bool)> =
                    HashMap::with_capacity(sample.app_forensics.len());
                let mut sig_by_path: HashMap<String, SignatureStatus> =
                    HashMap::with_capacity(sample.app_forensics.len());
                for meta in &sample.app_forensics {
                    let norm_k = normalize_rule_path(&meta.app_path).to_lowercase();
                    trust_by_path.insert(norm_k.clone(), (meta.trust_level, meta.signature_is_signed));
                    sig_by_path.insert(norm_k, meta.signature.clone());
                    for &pid in &meta.all_pids {
                        app_by_pid.insert(
                            pid,
                            (
                                meta.app_path.clone(),
                                meta.app_name.clone(),
                                meta.trust_level,
                            ),
                        );
                    }
                }

                // ── Phase 2: Hardened Infostealer Credential / Browser Vault Guard ──
                let mut corroborated_apps: HashSet<String> = HashSet::new();
                for sev in sensitive_file_events {
                    let (app_path, app_name) = match crate::sysres::process_image_path(sev.pid) {
                        Some(p) => {
                            let name = std::path::Path::new(&p)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&p)
                                .to_string();
                            (p, name)
                        }
                        None => monitor.resolve_process(sev.pid),
                    };
                    let app_lower = app_name.to_lowercase();
                    let file_lower = sev.file_path.to_lowercase();
                    let norm_path = normalize_rule_path(&app_path).to_lowercase();
                    let sig = if let Some(s) = sig_by_path.get(&norm_path) {
                        s.clone()
                    } else if let Some((cached_sig, ts)) = vault_sig_cache.get(&norm_path) {
                        if now.saturating_sub(*ts) < 300 {
                            cached_sig.clone()
                        } else {
                            let fresh = verify_file_signature(std::path::Path::new(&app_path));
                            vault_sig_cache.insert(norm_path.clone(), (fresh.clone(), now));
                            fresh
                        }
                    } else {
                        let fresh = verify_file_signature(std::path::Path::new(&app_path));
                        if vault_sig_cache.len() > 512 {
                            vault_sig_cache.retain(|_, (_, ts)| now.saturating_sub(*ts) < 300);
                        }
                        vault_sig_cache.insert(norm_path.clone(), (fresh.clone(), now));
                        fresh
                    };
                    if is_authorized_vault_reader(
                        &app_path,
                        &app_lower,
                        &sig,
                        sev.category,
                        &file_lower,
                    ) {
                        continue;
                    }
                    let cred_signed = matches!(sig, SignatureStatus::Signed { .. });
                    // Respect monitor_signed_apps toggle for vendor-signed vault readers.
                    if cred_signed && !settings.monitor_signed_apps {
                        continue;
                    }
                    corroborated_apps.insert(norm_path.clone());
                    let key = (
                        norm_path.clone(),
                        SecurityFindingKind::CredentialAccess,
                        sev.category.to_string(),
                    );
                    if !emitted_finding_keys.insert(key) {
                        continue;
                    }
                    let cred_trust = trust_by_path
                        .get(&norm_path)
                        .map(|&(tl, _)| tl)
                        .unwrap_or(if cred_signed {
                            TrustLevel::VerifiedPublisher
                        } else {
                            TrustLevel::Unsigned
                        });
                    // Signed apps are strictly audit-only (never auto-quarantined).
                    let auto_blocked = settings.auto_block_threats
                        && !cred_signed
                        && wfp.is_some()
                        && try_auto_quarantine_app(
                            &app_path,
                            cred_trust,
                            cred_signed,
                            true,
                            &rules,
                            &mut quarantine_apps,
                        );
                    if auto_blocked {
                        wfp_dirty = true;
                        active_blocks_changed = true;
                    }
                    let detail = match &sig {
                        SignatureStatus::Signed { publisher, .. } => format!(
                            "Signed app {app_name} (Publisher: {publisher}) accessed {} ({})",
                            sev.category, sev.file_path
                        ),
                        _ => format!(
                            "Unauthorized process {app_name} accessed {} ({})",
                            sev.category, sev.file_path
                        ),
                    };
                    new_findings.push(SecurityFinding {
                        id: next_finding_id,
                        timestamp_unix: now,
                        kind: SecurityFindingKind::CredentialAccess,
                        severity: TrustLevel::HighRisk,
                        app_path,
                        app_name: app_name.clone(),
                        pid: sev.pid,
                        target: sev.category.to_string(),
                        detail,
                        auto_blocked,
                    });
                    next_finding_id += 1;
                }

                // ── Package 2 & 4: Real-Time DNS-Client ETW DGA, Tunneling, Homograph, Miner & Threat Intel ──
                for dns_ev in dns_events {
                    if !dns_ev.resolved_ips.is_empty() {
                        evasion_miner_analyzer.record_dns_resolution(now, &dns_ev.resolved_ips);
                        // Harvest live ETW DNS 3008 answers matching any enabled Domain rule
                        // (including `*.example.com` wildcards) and coalesce WFP rebuilds.
                        let qdom = dns_ev.domain.trim().trim_end_matches('.').to_lowercase();
                        for rule in rules.iter().filter(|r| r.enabled) {
                            if let RuleTarget::Domain { ref domain } = rule.target {
                                let rdom = domain.trim().trim_end_matches('.').to_lowercase();
                                let base = rdom.strip_prefix("*.").unwrap_or(&rdom);
                                let matched = if rdom.starts_with("*.") {
                                    qdom.ends_with(&format!(".{base}"))
                                } else {
                                    qdom == base || qdom.ends_with(&format!(".{base}"))
                                };
                                if matched
                                    && domain_ip_cache.record_ips(&rdom, &dns_ev.resolved_ips, now)
                                {
                                    wfp_passive_dirty = true;
                                }
                            }
                        }
                    }
                    let (app_path, app_name) = monitor.resolve_process(dns_ev.pid);
                    let norm_dns_path = normalize_rule_path(&app_path).to_lowercase();
                    // If signature is not yet verified in `sample.app_forensics`, default `is_signed = true`
                    // so behavioral DNS heuristics never prematurely quarantine an unverified signed app.
                    let (dns_trust, dns_signed) = trust_by_path
                        .get(&norm_dns_path)
                        .copied()
                        .unwrap_or((TrustLevel::Unsigned, true));
                    if let Some(tag) = threat_intel.check_domain(&dns_ev.domain) {
                        let key = (
                            app_path.to_lowercase(),
                            SecurityFindingKind::ThreatIntelMatch,
                            dns_ev.domain.clone(),
                        );
                        if emitted_finding_keys.insert(key) {
                            let auto_blocked = settings.auto_block_threats
                                && wfp.is_some()
                                && try_auto_quarantine_app(
                                    &app_path,
                                    dns_trust,
                                    dns_signed,
                                    false,
                                    &rules,
                                    &mut quarantine_apps,
                                );
                            if auto_blocked {
                                wfp_dirty = true;
                            }
                            new_findings.push(SecurityFinding {
                                id: next_finding_id,
                                timestamp_unix: now,
                                kind: SecurityFindingKind::ThreatIntelMatch,
                                severity: TrustLevel::HighRisk,
                                app_path: app_path.clone(),
                                app_name: app_name.clone(),
                                pid: dns_ev.pid,
                                target: dns_ev.domain.clone(),
                                detail: format!("DNS query matched offline Threat Intel ({tag})"),
                                auto_blocked,
                            });
                            next_finding_id += 1;
                        }
                    }
                    if let Some((sev, detail)) =
                        homograph_analyzer.inspect_domain(now, dns_ev.pid, &dns_ev.domain)
                    {
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::PhishingHomograph,
                            severity: sev,
                            app_path: app_path.clone(),
                            app_name: app_name.clone(),
                            pid: dns_ev.pid,
                            target: dns_ev.domain.clone(),
                            detail,
                            auto_blocked: false,
                        });
                        next_finding_id += 1;
                    }
                    if let Some(detail) =
                        evasion_miner_analyzer.check_mining_domain(now, &app_path, &dns_ev.domain)
                    {
                        let auto_blocked = settings.auto_block_heuristics
                            && wfp.is_some()
                            && try_auto_quarantine_app(
                                &app_path,
                                dns_trust,
                                dns_signed,
                                false,
                                &rules,
                                &mut quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::Cryptomining,
                            severity: TrustLevel::HighRisk,
                            app_path: app_path.clone(),
                            app_name: app_name.clone(),
                            pid: dns_ev.pid,
                            target: dns_ev.domain.clone(),
                            detail,
                            auto_blocked,
                        });
                        next_finding_id += 1;
                    }
                    if let Some((kind, detail)) = dns_analyzer.inspect_query(
                        now,
                        dns_ev.pid,
                        &dns_ev.domain,
                        dns_ev.query_type,
                    ) {
                        let auto_blocked = matches!(kind, SecurityFindingKind::DnsTunneling)
                            && settings.auto_block_heuristics
                            && wfp.is_some()
                            && try_auto_quarantine_app(
                                &app_path,
                                dns_trust,
                                dns_signed,
                                false,
                                &rules,
                                &mut quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind,
                            severity: if matches!(kind, SecurityFindingKind::DnsTunneling) {
                                TrustLevel::HighRisk
                            } else {
                                TrustLevel::Suspicious
                            },
                            app_path,
                            app_name,
                            pid: dns_ev.pid,
                            target: dns_ev.domain,
                            detail,
                            auto_blocked,
                        });
                        next_finding_id += 1;
                    }
                }

                // ── Package 4: L2 ARP Spoofing / MITM, Inbound Scans/Brute-Force & Wildcard Bind-Shell Listeners ──
                for (target, detail) in arp_detector.poll_host_arp(now) {
                    new_findings.push(SecurityFinding {
                        id: next_finding_id,
                        timestamp_unix: now,
                        kind: SecurityFindingKind::ArpSpoofMitm,
                        severity: TrustLevel::HighRisk,
                        app_path: "LAN / ARP".into(),
                        app_name: "LAN / ARP Neighbour".into(),
                        pid: 0,
                        target,
                        detail,
                        auto_blocked: false,
                    });
                    next_finding_id += 1;
                }

                for alert in inbound_detector.inspect_sockets(now, &sample.raw_sockets) {
                    let (victim_path, victim_name) = monitor.resolve_process(alert.victim_pid);
                    // On inbound attacks, auto-block the ATTACKER IP only (never quarantine the local victim process,
                    // and never auto-block unconfirmed SYN-only spoofable floods or protected infrastructure IPs!).
                    let auto_blocked = !alert.syn_only
                        && settings.auto_block_heuristics
                        && wfp.is_some()
                        && try_auto_block_ip(
                            alert.attacker_ip,
                            now,
                            &mut auto_blocked_ips,
                            &protected_ips,
                        );
                    if auto_blocked {
                        wfp_dirty = true;
                        active_blocks_changed = true;
                    }
                    new_findings.push(SecurityFinding {
                        id: next_finding_id,
                        timestamp_unix: now,
                        kind: SecurityFindingKind::InboundAttack,
                        severity: TrustLevel::HighRisk,
                        app_path: victim_path,
                        app_name: victim_name,
                        pid: alert.victim_pid,
                        target: alert.target_summary,
                        detail: alert.detail,
                        auto_blocked,
                    });
                    next_finding_id += 1;
                }

                for l_alert in
                    listener_analyzer.inspect_wildcard_listeners(now, &sample.raw_sockets, &app_by_pid)
                {
                    let norm_l = normalize_rule_path(&l_alert.app_path).to_lowercase();
                    let (l_trust, l_signed) = trust_by_path
                        .get(&norm_l)
                        .copied()
                        .unwrap_or((l_alert.severity, true));
                    let auto_blocked = settings.auto_block_heuristics
                        && wfp.is_some()
                        && try_auto_quarantine_app(
                            &l_alert.app_path,
                            l_trust,
                            l_signed,
                            false,
                            &rules,
                            &mut quarantine_apps,
                        );
                    if auto_blocked {
                        wfp_dirty = true;
                        active_blocks_changed = true;
                    }
                    new_findings.push(SecurityFinding {
                        id: next_finding_id,
                        timestamp_unix: now,
                        kind: SecurityFindingKind::SuspiciousListener,
                        severity: l_alert.severity,
                        app_path: l_alert.app_path,
                        app_name: l_alert.app_name,
                        pid: l_alert.pid,
                        target: l_alert.target,
                        detail: l_alert.detail,
                        auto_blocked,
                    });
                    next_finding_id += 1;
                }

                // ── Packages 1 & 2: Forensics, Binary Mutation Guard, Threat Intel IPs, Beaconing, Exfil, LAN Scan ──
                for meta in &sample.app_forensics {
                    // 1. Binary Mutation Guard (SHA-256 + Cert Thumbprint)
                    // Never baseline or tamper-judge while async WinVerifyTrust is still Pending.
                    if !matches!(meta.signature, SignatureStatus::Pending) {
                        if let Some(ref current_sha) = meta.sha256 {
                            let thumbprint = match &meta.signature {
                                SignatureStatus::Signed { thumbprint, .. } => thumbprint.as_deref(),
                                _ => None,
                            };
                            if let Ok(Some(identity)) = db.get_known_app_identity(&meta.app_path) {
                                match check_binary_mutation(&identity, current_sha, &meta.signature) {
                                    MutationCheck::Unchanged => {
                                        if identity.sha256.is_none()
                                            || (identity.signer_thumbprint.is_none()
                                                && thumbprint.is_some())
                                        {
                                            let _ = db.update_known_app_identity(
                                                &meta.app_path,
                                                &meta.app_name,
                                                &identity.decision,
                                                Some(current_sha),
                                                thumbprint,
                                            );
                                        }
                                    }
                                    MutationCheck::TrustedVendorUpdate => {
                                        let _ = db.update_known_app_identity(
                                            &meta.app_path,
                                            &meta.app_name,
                                            "allow",
                                            Some(current_sha),
                                            thumbprint,
                                        );
                                    }
                                    MutationCheck::UnsignedModified { old_hash, new_hash } => {
                                        // Update stored hash so rebuilding unsigned dev tools never bans them.
                                        let _ = db.update_known_app_identity(
                                            &meta.app_path,
                                            &meta.app_name,
                                            &identity.decision,
                                            Some(current_sha),
                                            None,
                                        );
                                        let key = (
                                            meta.app_path.to_lowercase(),
                                            SecurityFindingKind::BinaryTampered,
                                            new_hash.clone(),
                                        );
                                        if emitted_finding_keys.insert(key) {
                                            new_findings.push(SecurityFinding {
                                                id: next_finding_id,
                                                timestamp_unix: now,
                                                kind: SecurityFindingKind::BinaryTampered,
                                                severity: TrustLevel::Suspicious,
                                                app_path: meta.app_path.clone(),
                                                app_name: meta.app_name.clone(),
                                                pid: meta.primary_pid,
                                                target: meta.app_name.clone(),
                                                detail: format!(
                                                    "Unsigned allowed binary changed ({} -> {}); kept allowed (verify if expected rebuild)",
                                                    &old_hash[..old_hash.len().min(12)],
                                                    &new_hash[..new_hash.len().min(12)],
                                                ),
                                                auto_blocked: false,
                                            });
                                            next_finding_id += 1;
                                        }
                                    }
                                    MutationCheck::Tampered { old_hash, new_hash } => {
                                        let key = (
                                            meta.app_path.to_lowercase(),
                                            SecurityFindingKind::BinaryTampered,
                                            new_hash.clone(),
                                        );
                                        if emitted_finding_keys.insert(key) {
                                            let auto_blocked = settings.auto_block_threats
                                                && wfp.is_some()
                                                && try_auto_quarantine_app(
                                                    &meta.app_path,
                                                    TrustLevel::HighRisk,
                                                    false,
                                                    true,
                                                    &rules,
                                                    &mut quarantine_apps,
                                                );
                                            if auto_blocked {
                                                // Pass is_admin=false so Admin-locked Allow rules are never overwritten.
                                                if db
                                                    .upsert_app_rule_with_lock(
                                                        &normalize_rule_path(&meta.app_path),
                                                        &meta.app_name,
                                                        RuleAction::Block,
                                                        RuleDirection::Both,
                                                        false,
                                                    )
                                                    .is_ok()
                                                {
                                                    let _ = db.update_known_app_identity(
                                                        &meta.app_path,
                                                        &meta.app_name,
                                                        "block",
                                                        Some(current_sha),
                                                        thumbprint,
                                                    );
                                                    rules = db.list_rules().unwrap_or_default();
                                                    let _ = event_tx.send(ServerEvent::RulesUpdated {
                                                        rules: rules.clone(),
                                                    });
                                                    wfp_full_dirty = true;
                                                }
                                                wfp_dirty = true;
                                            }
                                            new_findings.push(SecurityFinding {
                                                id: next_finding_id,
                                                timestamp_unix: now,
                                                kind: SecurityFindingKind::BinaryTampered,
                                                severity: TrustLevel::HighRisk,
                                                app_path: meta.app_path.clone(),
                                                app_name: meta.app_name.clone(),
                                                pid: meta.primary_pid,
                                                target: meta.app_name.clone(),
                                                detail: format!(
                                                    "Allowed binary mutated without matching vendor cert ({} -> {}){}",
                                                    &old_hash[..old_hash.len().min(12)],
                                                    &new_hash[..new_hash.len().min(12)],
                                                    if auto_blocked {
                                                        "; Allow revoked & blocked"
                                                    } else {
                                                        ""
                                                    }
                                                ),
                                                auto_blocked,
                                            });
                                            next_finding_id += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 2. Deep Forensics findings (DLL Side-Loading, Lineage, Unbacked RWX, Malicious Command-Line)
                    for (kind, opt_reason) in [
                        (SecurityFindingKind::DllSideLoading, &meta.dll_sideload),
                        (SecurityFindingKind::SuspiciousLineage, &meta.suspicious_lineage),
                        (SecurityFindingKind::UnbackedRwxMemory, &meta.unbacked_rwx),
                        (SecurityFindingKind::SuspiciousCommandLine, &meta.suspicious_cmdline),
                    ] {
                        if let Some(reason) = opt_reason {
                            let key = (meta.app_path.to_lowercase(), kind, meta.primary_pid.to_string());
                            if emitted_finding_keys.insert(key) {
                                let auto_blocked = settings.auto_block_heuristics
                                    && wfp.is_some()
                                    && matches!(
                                        kind,
                                        SecurityFindingKind::DllSideLoading
                                            | SecurityFindingKind::UnbackedRwxMemory
                                            | SecurityFindingKind::SuspiciousCommandLine
                                    )
                                    && try_auto_quarantine_app(
                                        &meta.app_path,
                                        meta.trust_level,
                                        meta.signature_is_signed,
                                        false,
                                        &rules,
                                        &mut quarantine_apps,
                                    );
                                if auto_blocked {
                                    wfp_dirty = true;
                                    active_blocks_changed = true;
                                }
                                new_findings.push(SecurityFinding {
                                    id: next_finding_id,
                                    timestamp_unix: now,
                                    kind,
                                    severity: TrustLevel::HighRisk,
                                    app_path: meta.app_path.clone(),
                                    app_name: meta.app_name.clone(),
                                    pid: meta.primary_pid,
                                    target: meta.app_name.clone(),
                                    detail: reason.clone(),
                                    auto_blocked,
                                });
                                next_finding_id += 1;
                            }
                        }
                    }

                    // 3. Offline Threat Intel IP matching & RITA C2 Beaconing
                    // Check up to 4 external endpoints per app so dummy sockets cannot bypass RITA.
                    for (ep_idx, &(ip, port)) in meta.remote_endpoints.iter().enumerate() {
                        if let Some(tag) = threat_intel.check_ip(ip) {
                            let key = (
                                meta.app_path.to_lowercase(),
                                SecurityFindingKind::ThreatIntelMatch,
                                ip.to_string(),
                            );
                            if emitted_finding_keys.insert(key) {
                                let auto_blocked = settings.auto_block_threats
                                    && wfp.is_some()
                                    && try_auto_block_ip(
                                        ip,
                                        now,
                                        &mut auto_blocked_ips,
                                        &protected_ips,
                                    );
                                if auto_blocked {
                                    wfp_dirty = true;
                                }
                                new_findings.push(SecurityFinding {
                                    id: next_finding_id,
                                    timestamp_unix: now,
                                    kind: SecurityFindingKind::ThreatIntelMatch,
                                    severity: TrustLevel::HighRisk,
                                    app_path: meta.app_path.clone(),
                                    app_name: meta.app_name.clone(),
                                    pid: meta.primary_pid,
                                    target: format!("{ip}:{port}"),
                                    detail: format!("Remote IP matched offline Threat Intel ({tag})"),
                                    auto_blocked,
                                });
                                next_finding_id += 1;
                            }
                        }

                        if meta.tx_delta > 0 && ep_idx < 4 {
                            if let Some((_, _, detail)) = beacon_analyzer.record_activity(
                                now_secs,
                                &meta.app_path,
                                &ip.to_string(),
                                port,
                                meta.tx_delta,
                            ) {
                                let auto_blocked = settings.auto_block_heuristics
                                    && wfp.is_some()
                                    && try_auto_quarantine_app(
                                        &meta.app_path,
                                        meta.trust_level,
                                        meta.signature_is_signed,
                                        false,
                                        &rules,
                                        &mut quarantine_apps,
                                    );
                                if auto_blocked {
                                    wfp_dirty = true;
                                    active_blocks_changed = true;
                                }
                                new_findings.push(SecurityFinding {
                                    id: next_finding_id,
                                    timestamp_unix: now,
                                    kind: SecurityFindingKind::C2Beaconing,
                                    severity: TrustLevel::HighRisk,
                                    app_path: meta.app_path.clone(),
                                    app_name: meta.app_name.clone(),
                                    pid: meta.primary_pid,
                                    target: format!("{ip}:{port}"),
                                    detail,
                                    auto_blocked,
                                });
                                next_finding_id += 1;
                            }
                        }
                    }

                    // 4. Data Exfiltration (PCR + EWMA) & LAN Port Scan
                    if let Some(detail) = traffic_analyzer.check_exfiltration(
                        now,
                        &meta.app_path,
                        meta.rx_delta,
                        meta.tx_delta,
                        meta.tx_bps,
                    ) {
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::DataExfiltration,
                            severity: TrustLevel::Suspicious,
                            app_path: meta.app_path.clone(),
                            app_name: meta.app_name.clone(),
                            pid: meta.primary_pid,
                            target: meta.app_name.clone(),
                            detail,
                            auto_blocked: false,
                        });
                        next_finding_id += 1;
                    }

                    if let Some(detail) =
                        traffic_analyzer.check_lan_scan(now, &meta.app_path, &meta.remote_endpoints)
                    {
                        let auto_blocked = settings.auto_block_heuristics
                            && wfp.is_some()
                            && try_auto_quarantine_app(
                                &meta.app_path,
                                meta.trust_level,
                                meta.signature_is_signed,
                                false,
                                &rules,
                                &mut quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::LanPortScan,
                            severity: TrustLevel::HighRisk,
                            app_path: meta.app_path.clone(),
                            app_name: meta.app_name.clone(),
                            pid: meta.primary_pid,
                            target: "RFC1918 LAN".into(),
                            detail,
                            auto_blocked,
                        });
                        next_finding_id += 1;
                    }

                    // 5. Package 4: Reverse-DNS Homograph/Miner, Direct-to-IP C2, Botnet Fan-Out & CPU-Miner Correlation
                    for host in &meta.resolved_hostnames {
                        if let Some((sev, detail)) =
                            homograph_analyzer.inspect_domain(now, meta.primary_pid, host)
                        {
                            new_findings.push(SecurityFinding {
                                id: next_finding_id,
                                timestamp_unix: now,
                                kind: SecurityFindingKind::PhishingHomograph,
                                severity: sev,
                                app_path: meta.app_path.clone(),
                                app_name: meta.app_name.clone(),
                                pid: meta.primary_pid,
                                target: host.clone(),
                                detail,
                                auto_blocked: false,
                            });
                            next_finding_id += 1;
                        }
                        if let Some(detail) =
                            evasion_miner_analyzer.check_mining_domain(now, &meta.app_path, host)
                        {
                            let auto_blocked = settings.auto_block_heuristics
                                && wfp.is_some()
                                && try_auto_quarantine_app(
                                    &meta.app_path,
                                    meta.trust_level,
                                    meta.signature_is_signed,
                                    false,
                                    &rules,
                                    &mut quarantine_apps,
                                );
                            if auto_blocked {
                                wfp_dirty = true;
                                active_blocks_changed = true;
                            }
                            new_findings.push(SecurityFinding {
                                id: next_finding_id,
                                timestamp_unix: now,
                                kind: SecurityFindingKind::Cryptomining,
                                severity: TrustLevel::HighRisk,
                                app_path: meta.app_path.clone(),
                                app_name: meta.app_name.clone(),
                                pid: meta.primary_pid,
                                target: host.clone(),
                                detail,
                                auto_blocked,
                            });
                            next_finding_id += 1;
                        }
                    }

                    if settings.monitor_signed_apps {
                        if let Some((severity, target, detail)) = rmm_detector.inspect(
                            now,
                            &meta.app_path,
                            &meta.app_name,
                            &meta.signature,
                            &meta.remote_endpoints,
                        ) {
                            // Strictly audit-only: never auto-block legitimate RMM/tunnel tools.
                            new_findings.push(SecurityFinding {
                                id: next_finding_id,
                                timestamp_unix: now,
                                kind: SecurityFindingKind::RemoteAccessTool,
                                severity,
                                app_path: meta.app_path.clone(),
                                app_name: meta.app_name.clone(),
                                pid: meta.primary_pid,
                                target,
                                detail,
                                auto_blocked: false,
                            });
                            next_finding_id += 1;
                        }
                    }

                    let norm_meta_path = normalize_rule_path(&meta.app_path).to_lowercase();
                    let has_corroborating_signal = !is_standard_program_dir(&norm_meta_path)
                        || meta.dll_sideload.is_some()
                        || meta.suspicious_lineage.is_some()
                        || meta.suspicious_cmdline.is_some()
                        || corroborated_apps.contains(&norm_meta_path)
                        || signed_risk_signals
                            .get(&norm_meta_path)
                            .is_some_and(|s| !s.is_empty());

                    if etw.is_some() {
                        if let Some((target, detail)) = evasion_miner_analyzer.check_direct_ip_c2(
                            now,
                            &meta.app_path,
                            &meta.app_name,
                            meta.trust_level,
                            settings.monitor_signed_apps,
                            has_corroborating_signal,
                            &meta.unattributed_public_tcp,
                        ) {
                            new_findings.push(SecurityFinding {
                                id: next_finding_id,
                                timestamp_unix: now,
                                kind: SecurityFindingKind::DirectIpC2,
                                severity: TrustLevel::Suspicious,
                                app_path: meta.app_path.clone(),
                                app_name: meta.app_name.clone(),
                                pid: meta.primary_pid,
                                target,
                                detail,
                                auto_blocked: false,
                            });
                            next_finding_id += 1;
                        }
                    }

                    if let Some(detail) = evasion_miner_analyzer.check_botnet_fanout(
                        now,
                        &meta.app_path,
                        &meta.app_name,
                        meta.trust_level,
                        &meta.remote_endpoints,
                        meta.syn_sent_count,
                    ) {
                        let auto_blocked = settings.auto_block_heuristics
                            && wfp.is_some()
                            && try_auto_quarantine_app(
                                &meta.app_path,
                                meta.trust_level,
                                meta.signature_is_signed,
                                false,
                                &rules,
                                &mut quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::BotnetFanout,
                            severity: TrustLevel::HighRisk,
                            app_path: meta.app_path.clone(),
                            app_name: meta.app_name.clone(),
                            pid: meta.primary_pid,
                            target: meta.app_name.clone(),
                            detail,
                            auto_blocked,
                        });
                        next_finding_id += 1;
                    }

                    if let Some((target, detail)) = evasion_miner_analyzer.check_process_cryptomining(
                        now,
                        &meta.app_path,
                        meta.trust_level,
                        settings.monitor_signed_apps,
                        meta.cpu_percent,
                        meta.high_cpu_streak,
                        meta.rx_bps.saturating_add(meta.tx_bps),
                        &meta.remote_endpoints,
                    ) {
                        let auto_blocked = settings.auto_block_heuristics
                            && wfp.is_some()
                            && try_auto_quarantine_app(
                                &meta.app_path,
                                meta.trust_level,
                                meta.signature_is_signed,
                                false,
                                &rules,
                                &mut quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: next_finding_id,
                            timestamp_unix: now,
                            kind: SecurityFindingKind::Cryptomining,
                            severity: TrustLevel::HighRisk,
                            app_path: meta.app_path.clone(),
                            app_name: meta.app_name.clone(),
                            pid: meta.primary_pid,
                            target,
                            detail,
                            auto_blocked,
                        });
                        next_finding_id += 1;
                    }
                }

                // Propagate newly raised findings into active_apps badges & broadcast to UI clients.
                for finding in new_findings {
                    if is_excluded(&exclusions, &finding.app_path, finding.kind, &finding.target) {
                        continue;
                    }
                    let norm_fp = normalize_rule_path(&finding.app_path).to_lowercase();
                    if finding.kind != SecurityFindingKind::RemoteAccessTool {
                        signed_risk_signals
                            .entry(norm_fp)
                            .or_default()
                            .insert(finding.kind);
                    }
                    if let Some(row) = sample
                        .active_apps
                        .iter_mut()
                        .find(|a| a.app_path.eq_ignore_ascii_case(&finding.app_path))
                    {
                        if !row.active_findings.contains(&finding.kind) {
                            row.active_findings.push(finding.kind);
                        }
                        if finding.severity.severity_rank() > row.trust_level.severity_rank() {
                            row.trust_level = finding.severity;
                        }
                    }
                    record_finding(&db, &mut findings, &event_tx, finding);
                }

                // Alert Mode (Ask to Connect): inspect non-loopback outbound connections for unseen .exe paths.
                if settings.alert_mode {
                    for conn in &sample.connections {
                        if conn.remote_addr == "0.0.0.0"
                            || conn.remote_addr == "::"
                            || conn.remote_addr.starts_with("127.")
                            || conn.remote_addr == "::1"
                            || conn.app_path.starts_with("PID:")
                            || conn.app_path == "System"
                            || conn.app_path == "System Idle Process"
                        {
                            continue;
                        }
                        let lower_conn = normalize_rule_path(&conn.app_path).to_lowercase();
                        if app_rule_map.contains_key(&lower_conn)
                            || session_allow_apps.contains(&lower_conn)
                        {
                            continue;
                        }
                        if let Ok(KnownAppState::NewApp) =
                            db.check_or_register_known_app(&conn.app_path, &conn.app_name)
                        {
                            let learning_active =
                                settings.learning_mode_until.is_some_and(|u| now < u);
                            if learning_active {
                                let _ = db.set_known_app_decision(
                                    &conn.app_path,
                                    &conn.app_name,
                                    "allow",
                                );
                                continue;
                            }
                            let quarantined = settings.quarantine_unknown && wfp.is_some();
                            if quarantined {
                                quarantine_apps.insert(lower_conn);
                                wfp_dirty = true;
                                active_blocks_changed = true;
                            }
                            let risk_meta = sample
                                .active_apps
                                .iter()
                                .find(|a| a.app_path.eq_ignore_ascii_case(&conn.app_path));
                            let alert = AlertPrompt {
                                alert_id: next_alert_id,
                                app_path: conn.app_path.clone(),
                                app_name: conn.app_name.clone(),
                                pid: conn.pid,
                                protocol: conn.protocol,
                                remote_addr: conn.remote_addr.clone(),
                                remote_port: conn.remote_port,
                                remote_hostname: conn.remote_hostname.clone(),
                                timestamp_unix: now,
                                quarantined,
                                trust_level: risk_meta.map(|m| m.trust_level).unwrap_or_default(),
                                publisher: risk_meta.and_then(|m| m.publisher.clone()),
                                risk_score: risk_meta.map(|m| m.risk_score).unwrap_or(0),
                                risk_reasons: risk_meta
                                    .map(|m| m.risk_reasons.clone())
                                    .unwrap_or_default(),
                            };
                            next_alert_id += 1;
                            pending_alerts.push(alert.clone());
                            let _ = event_tx.send(ServerEvent::AlertRaised { alert });
                        }
                    }
                }

                if wfp_full_dirty
                    || (wfp_passive_dirty
                        && last_passive_wfp_sync.elapsed() >= Duration::from_secs(2))
                {
                    let opts = make_wfp_opts(settings, &auto_blocked_ips);
                    let snap = domain_ip_cache.snapshot_active(now);
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_rules(
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                    }
                    last_passive_wfp_sync = std::time::Instant::now();
                } else if wfp_dirty {
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_dynamic_blocks(&quarantine_apps, &auto_blocked_ips);
                    }
                }
                if active_blocks_changed {
                    broadcast_active_blocks(&event_tx, &quarantine_apps, &auto_blocked_ips, now);
                }

                let ts_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let _ = event_tx.send(ServerEvent::TelemetryTick {
                    timestamp_ms: ts_ms,
                    total_rx_bps: sample.total_rx_bps,
                    total_tx_bps: sample.total_tx_bps,
                    active_apps: sample.active_apps,
                    connections: sample.connections,
                });
            }

            _ = flush_tick.tick() => {
                if !usage_acc.is_empty() {
                    let batch = usage_acc.drain();
                    if let Err(e) = db.flush_usage_batch(&batch) {
                        tracing::error!(error = %e, "Failed to flush SQLite hourly usage batch");
                    }
                }
            }

            _ = dns_refresh_tick.tick() => {
                if !dns_refresh_inflight {
                    let rules_snapshot = rules.clone();
                    let tx = dns_res_tx.clone();
                    dns_refresh_inflight = true;
                    tokio::spawn(async move {
                        let batch = resolve_domains_concurrently(&rules_snapshot).await;
                        let _ = tx.send(batch).await;
                    });
                }
            }

            Some(dns_batch) = dns_res_rx.recv() => {
                dns_refresh_inflight = false;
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
                let active_domains = enabled_domain_set(&rules);
                if domain_ip_cache.prune(&active_domains, now) {
                    changed = true;
                }
                if changed {
                    let opts = make_wfp_opts(settings, &auto_blocked_ips);
                    let snap = domain_ip_cache.snapshot_active(now);
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_rules(
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                    }
                }
            }

            _ = housekeeping_tick.tick() => {
                let now = now_unix();
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                monitor.prune();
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
                        let _ = engine.sync_dynamic_blocks(&quarantine_apps, &auto_blocked_ips);
                    }
                    broadcast_active_blocks(&event_tx, &quarantine_apps, &auto_blocked_ips, now);
                }
                protected_ips = collect_protected_infrastructure_ips();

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
                        let _ = engine.sync_dynamic_blocks(&quarantine_apps, &auto_blocked_ips);
                    }
                }
                if now.saturating_sub(last_db_prune) >= 86_400 {
                    db.prune_old_history(now);
                    last_db_prune = now;
                }
                if let Some(until) = settings.learning_mode_until {
                    if now >= until {
                        settings.learning_mode_until = None;
                        let _ = db.set_settings(settings);
                        broadcast_settings(&event_tx, settings);
                    }
                }
                if let Ok(expired) = db.prune_expired_rules(now) {
                    if expired > 0 {
                        rules = db.list_rules().unwrap_or_default();
                        domain_ip_cache.prune(&enabled_domain_set(&rules), now);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now);
                        let _ = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules_with_hits(&rules, &rule_hit_counts),
                        });
                    }
                }
                // ETW Watchdog: auto-restart trace session if externally stopped or errored out.
                if wfp.is_some() && etw.as_ref().is_some_and(|e| !e.is_running()) {
                    tracing::warn!("ETW collector stopped unexpectedly; attempting auto-restart");
                    match EtwNetworkCollector::start() {
                        Ok(restarted) => {
                            etw = Some(restarted);
                            service_mode = ServiceMode::ElevatedWfpEtw;
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "ETW auto-restart failed");
                        }
                    }
                }
            }

            _ = watchdog_tick.tick() => {
                if config.enable_ui_watchdog
                    && settings.managed_mode
                    && !watchdog_inflight.swap(true, Ordering::AcqRel)
                {
                    let flag = Arc::clone(&watchdog_inflight);
                    tokio::task::spawn_blocking(move || {
                        ensure_user_session_ui_running(None);
                        flag.store(false, Ordering::Release);
                    });
                }
            }

            Some(proc_sample) = process_rx.recv() => {
                let now = now_unix();
                let mut wfp_dirty = false;
                for (path, reasons) in file_scanner.drain_hits() {
                    let key = (path.to_lowercase(), SecurityFindingKind::KnownMalware, "launch".to_string());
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
                            &path,
                            TrustLevel::HighRisk,
                            false,
                            true,
                            &rules,
                            &mut quarantine_apps,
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
                        id: next_finding_id,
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
                    next_finding_id += 1;
                    record_finding(&db, &mut findings, &event_tx, finding);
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
                            &alert.app_path,
                            TrustLevel::HighRisk,
                            false,
                            true,
                            &rules,
                            &mut quarantine_apps,
                        );
                    if auto_blocked {
                        wfp_dirty = true;
                    }
                    let finding = SecurityFinding {
                        id: next_finding_id,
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
                    next_finding_id += 1;
                    record_finding(&db, &mut findings, &event_tx, finding);
                }
                if wfp_dirty {
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_dynamic_blocks(&quarantine_apps, &auto_blocked_ips);
                    }
                    broadcast_active_blocks(&event_tx, &quarantine_apps, &auto_blocked_ips, now);
                }
                let _ = event_tx.send(ServerEvent::ProcessTick {
                    system: proc_sample.system,
                    processes: proc_sample.processes,
                });
            }

            _ = autoruns_tick.tick() => {
                if !autoruns_inflight {
                    autoruns_inflight = true;
                    let tx = autoruns_tx.clone();
                    let scanner = file_scanner.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = tx.send(scan_autoruns_with(&scanner));
                    });
                }
            }

            Some(entries) = autoruns_rx.recv() => {
                autoruns_inflight = false;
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
                        id: next_finding_id,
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
                    next_finding_id += 1;
                    record_finding(&db, &mut findings, &event_tx, finding);
                }
                for reply in autoruns_waiters.drain(..) {
                    let _ = reply.try_send(ServerEvent::AutorunsReport {
                        entries: entries.clone(),
                    });
                }
            }

            Some(incoming) = cmd_rx.recv() => {
                if let Err(denied_msg) = authorize_client_request(
                    settings.managed_mode,
                    incoming.client_role,
                    &incoming.request,
                    &rules,
                ) {
                    send_reply(incoming.reply_tx, false, denied_msg);
                    continue;
                }
                let is_admin_client = incoming.client_role.is_admin();
                match incoming.request {
                    ClientRequest::Subscribe => {
                        let now = now_unix();
                        let (history_today, hourly_today) = db
                            .query_history(HistoryWindow::Today, now)
                            .unwrap_or_default();
                        let init = ServerEvent::InitialState {
                            service_mode,
                            alert_mode: settings.alert_mode,
                            quarantine_unknown: settings.quarantine_unknown,
                            lockdown: settings.lockdown,
                            zero_leak_whitelist: settings.zero_leak_whitelist,
                            block_doh_bypass: settings.block_doh_bypass,
                            auto_block_threats: settings.auto_block_threats,
                            auto_block_heuristics: settings.auto_block_heuristics,
                            monitor_signed_apps: settings.monitor_signed_apps,
                            network_profile: settings.network_profile,
                            learning_mode_until: settings.learning_mode_until,
                            managed_mode: settings.managed_mode,
                            client_role: incoming.client_role,
                            storage_mode: config.storage_mode,
                            storage_dir: db_dir.to_string_lossy().to_string(),
                            threat_intel_count: threat_intel.total_count()
                                + file_scanner.indicator_count(),
                            findings: findings.iter().cloned().collect(),
                            exclusions: exclusions.clone(),
                            recent_drops: recent_drops.iter().cloned().collect(),
                            quarantined_apps: sorted_quarantined(&quarantine_apps),
                            auto_blocked_ips: active_auto_ip_entries(&auto_blocked_ips, now),
                            rules: rules_with_hits(&rules, &rule_hit_counts),
                            pending_alerts: pending_alerts.clone(),
                            history_today,
                            hourly_today,
                        };
                        if let Some(reply) = incoming.reply_tx {
                            let _ = reply.try_send(init);
                        }
                    }
                    ClientRequest::SetAppRule {
                        app_path,
                        app_name,
                        action,
                        direction,
                    } => {
                        let norm_path = normalize_rule_path(&app_path);
                        let res = db.upsert_app_rule_with_lock(
                            &norm_path,
                            &app_name,
                            action,
                            direction,
                            is_admin_client,
                        );
                        let norm_lower = norm_path.to_lowercase();
                        quarantine_apps.remove(&norm_lower);
                        if action == RuleAction::Block {
                            session_allow_apps.remove(&norm_lower);
                        }
                        let msg = match res {
                            Ok(_) => {
                                rules = db.list_rules().unwrap_or_default();
                                let now = now_unix();
                                let opts = make_wfp_opts(settings, &auto_blocked_ips);
                                let snap = domain_ip_cache.snapshot_active(now);
                                let wfp_note = sync_wfp_status(
                                    &mut wfp,
                                    &rules,
                                    &quarantine_apps,
                                    &session_allow_apps,
                                    &opts,
                                    &snap,
                                );
                                let _ = event_tx.send(ServerEvent::RulesUpdated {
                                    rules: rules_with_hits(&rules, &rule_hit_counts),
                                });
                                broadcast_active_blocks(
                                    &event_tx,
                                    &quarantine_apps,
                                    &auto_blocked_ips,
                                    now,
                                );
                                (true, format!("{app_name} set to {:?} ({wfp_note})", action))
                            }
                            Err(e) => (false, format!("Database error: {e}")),
                        };
                        send_reply(incoming.reply_tx, msg.0, msg.1);
                    }
                    ClientRequest::RemoveAppRule { app_path } => {
                        let norm_path = normalize_rule_path(&app_path);
                        let norm_lower = norm_path.to_lowercase();
                        let _ = db.remove_app_rule(&norm_path);
                        let _ = db.remove_app_rule(&app_path);
                        quarantine_apps.remove(&norm_lower);
                        session_allow_apps.remove(&norm_lower);
                        rules = db.list_rules().unwrap_or_default();
                        let now = now_unix();
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now);
                        let note = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules_with_hits(&rules, &rule_hit_counts),
                        });
                        broadcast_active_blocks(
                            &event_tx,
                            &quarantine_apps,
                            &auto_blocked_ips,
                            now,
                        );
                        send_reply(incoming.reply_tx, true, format!("Removed rule ({note})"));
                    }
                    ClientRequest::AddDomainOrIpRule {
                        target,
                        action,
                        direction,
                        note,
                        remote_port,
                        protocol,
                        expires_at,
                    } => {
                        if settings.managed_mode && !is_admin_client {
                            if let RuleTarget::Ip { ref ip } = target {
                                let bare = ip.split('/').next().unwrap_or(ip).trim();
                                if let Ok(parsed) = bare.parse::<IpAddr>() {
                                    if protected_ips.contains(&parsed) {
                                        send_reply(
                                            incoming.reply_tx,
                                            false,
                                            "Managed Mode: Cannot block host gateway, local interface, or DNS server IP.".into(),
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                        match db.add_rule_with_details(
                            &target,
                            action,
                            direction,
                            note,
                            is_admin_client,
                            remote_port,
                            protocol,
                            expires_at,
                        ) {
                            Ok(_) => {
                                rules = db.list_rules().unwrap_or_default();
                                let now = now_unix();
                                if let RuleTarget::Domain { ref domain } = target {
                                    let ips = resolve_domain_ips(domain).await;
                                    if !ips.is_empty() {
                                        evasion_miner_analyzer.record_dns_resolution(now, &ips);
                                        domain_ip_cache.record_ips(domain, &ips, now);
                                    }
                                }
                                let opts = make_wfp_opts(settings, &auto_blocked_ips);
                                let snap = domain_ip_cache.snapshot_active(now);
                                let status = sync_wfp_status(
                                    &mut wfp,
                                    &rules,
                                    &quarantine_apps,
                                    &session_allow_apps,
                                    &opts,
                                    &snap,
                                );
                                let _ = event_tx.send(ServerEvent::RulesUpdated {
                                    rules: rules_with_hits(&rules, &rule_hit_counts),
                                });
                                send_reply(
                                    incoming.reply_tx,
                                    true,
                                    format!("Rule added for {} ({status})", target.value_str()),
                                );
                            }
                            Err(e) => send_reply(incoming.reply_tx, false, format!("DB error: {e}")),
                        }
                    }
                    ClientRequest::ToggleRule { rule_id, enabled } => {
                        let _ = db.toggle_rule(rule_id, enabled);
                        rules = db.list_rules().unwrap_or_default();
                        let now = now_unix();
                        domain_ip_cache.prune(&enabled_domain_set(&rules), now);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now);
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules_with_hits(&rules, &rule_hit_counts),
                        });
                        send_reply(incoming.reply_tx, true, format!("Rule updated ({status})"));
                    }
                    ClientRequest::DeleteRule { rule_id } => {
                        let _ = db.delete_rule(rule_id);
                        rule_hit_counts.remove(&rule_id);
                        rules = db.list_rules().unwrap_or_default();
                        let now = now_unix();
                        domain_ip_cache.prune(&enabled_domain_set(&rules), now);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now);
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules_with_hits(&rules, &rule_hit_counts),
                        });
                        send_reply(incoming.reply_tx, true, format!("Rule deleted ({status})"));
                    }
                    ClientRequest::SetAlertMode {
                        enabled,
                        quarantine_unknown,
                    } => {
                        settings.alert_mode = enabled;
                        settings.quarantine_unknown = quarantine_unknown;
                        let _ = db.set_settings(settings);
                        broadcast_settings(&event_tx, settings);
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!(
                                "Alert Mode {}",
                                if enabled { "ENABLED" } else { "DISABLED" }
                            ),
                        );
                    }
                    ClientRequest::ResolveAlert {
                        alert_id,
                        action,
                        remember,
                    } => {
                        if let Some(pos) =
                            pending_alerts.iter().position(|a| a.alert_id == alert_id)
                        {
                            let alert = pending_alerts.remove(pos);
                            let norm_path = normalize_rule_path(&alert.app_path);
                            let norm_lower = norm_path.to_lowercase();
                            // In Managed Mode, StandardUser block resolutions are always persisted
                            // as one-way Block rules; for non-remembered Block, keep the app in
                            // `quarantine_apps` for the session instead of unblocking it!
                            let force_remember =
                                remember || (settings.managed_mode && !is_admin_client && action == RuleAction::Block);
                            match action {
                                RuleAction::Allow => {
                                    quarantine_apps.remove(&norm_lower);
                                    if force_remember {
                                        session_allow_apps.remove(&norm_lower);
                                        let _ = db.upsert_app_rule_with_lock(
                                            &norm_path,
                                            &alert.app_name,
                                            RuleAction::Allow,
                                            RuleDirection::Both,
                                            is_admin_client,
                                        );
                                        rules = db.list_rules().unwrap_or_default();
                                    } else {
                                        // Session-only Allow Once: real WFP permit filter without persisting a DB rule.
                                        session_allow_apps.insert(norm_lower);
                                    }
                                }
                                RuleAction::Block => {
                                    if settings.managed_mode && !is_admin_client {
                                        let has_admin_allow = rules.iter().any(|r| {
                                            r.enabled
                                                && r.locked_by_admin
                                                && r.action == RuleAction::Allow
                                                && matches!(&r.target, RuleTarget::App { app_path: rp } if normalize_rule_path(rp).to_lowercase() == norm_lower)
                                        });
                                        if is_protected_critical_binary(&norm_path)
                                            || has_admin_allow
                                        {
                                            send_reply(
                                                incoming.reply_tx,
                                                false,
                                                "Managed Mode: Cannot block protected Windows system, Tete, or Admin-allowed binary.".into(),
                                            );
                                            continue;
                                        }
                                    }
                                    session_allow_apps.remove(&norm_lower);
                                    if force_remember {
                                        quarantine_apps.remove(&norm_lower);
                                        let _ = db.upsert_app_rule_with_lock(
                                            &norm_path,
                                            &alert.app_name,
                                            RuleAction::Block,
                                            RuleDirection::Both,
                                            is_admin_client,
                                        );
                                        rules = db.list_rules().unwrap_or_default();
                                    } else {
                                        // Session-only block: keep active in `quarantine_apps`!
                                        quarantine_apps.insert(norm_lower);
                                    }
                                }
                            }
                            let now = now_unix();
                            let opts = make_wfp_opts(settings, &auto_blocked_ips);
                            let snap = domain_ip_cache.snapshot_active(now);
                            let _ = sync_wfp_status(
                                &mut wfp,
                                &rules,
                                &quarantine_apps,
                                &session_allow_apps,
                                &opts,
                                &snap,
                            );
                            let _ = event_tx.send(ServerEvent::AlertResolved { alert_id });
                            let _ = event_tx.send(ServerEvent::RulesUpdated {
                                rules: rules_with_hits(&rules, &rule_hit_counts),
                            });
                            broadcast_active_blocks(
                                &event_tx,
                                &quarantine_apps,
                                &auto_blocked_ips,
                                now,
                            );
                            send_reply(
                                incoming.reply_tx,
                                true,
                                format!("Alert resolved: {} -> {:?}", alert.app_name, action),
                            );
                        }
                    }
                    ClientRequest::SetLockdown { enabled } => {
                        settings.lockdown = enabled;
                        let _ = db.set_settings(settings);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now_unix());
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        broadcast_settings(&event_tx, settings);
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!(
                                "Lockdown {} ({status})",
                                if enabled { "ENGAGED" } else { "RELEASED" }
                            ),
                        );
                    }
                    ClientRequest::SetProtectionSettings {
                        alert_mode,
                        quarantine_unknown,
                        lockdown,
                        zero_leak_whitelist,
                        block_doh_bypass,
                        auto_block_threats,
                        auto_block_heuristics,
                        monitor_signed_apps,
                    } => {
                        settings = ServiceSettings {
                            alert_mode,
                            quarantine_unknown,
                            lockdown,
                            zero_leak_whitelist,
                            block_doh_bypass,
                            auto_block_threats,
                            auto_block_heuristics,
                            monitor_signed_apps,
                            managed_mode: settings.managed_mode,
                            network_profile: settings.network_profile,
                            learning_mode_until: settings.learning_mode_until,
                        };
                        file_scanner.set_monitor_signed_apps(settings.monitor_signed_apps);
                        let _ = db.set_settings(settings);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now_unix());
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        broadcast_settings(&event_tx, settings);
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!("Protection settings updated ({status})"),
                        );
                    }
                    ClientRequest::SetManagedMode { enabled } => {
                        if enabled && config.storage_mode != StorageMode::ManagedProgramData {
                            send_reply(
                                incoming.reply_tx,
                                false,
                                "Managed Mode requires installation in C:\\ProgramData\\Tete (run Install / --install-managed).".into(),
                            );
                            continue;
                        }
                        let was_managed = settings.managed_mode;
                        settings.managed_mode = enabled;
                        let _ = db.set_settings(settings);
                        if enabled {
                            let _ = db.lock_all_existing_rules_as_admin();
                            rules = db.list_rules().unwrap_or_default();
                            let _ = event_tx.send(ServerEvent::RulesUpdated {
                                rules: rules.clone(),
                            });
                        }
                        if wfp.is_some() && was_managed != enabled {
                            drop(wfp.take());
                            if was_managed && !enabled {
                                let _ = WfpEngine::purge_all_tagged_artifacts();
                            }
                            wfp = WfpEngine::open(settings.managed_mode).ok();
                            service_mode = match (&wfp, &etw) {
                                (Some(_), Some(_)) => ServiceMode::ElevatedWfpEtw,
                                (Some(_), None) => ServiceMode::ElevatedWfpIpHelper,
                                (None, _) => ServiceMode::UnprivilegedFallback,
                            };
                        }
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now_unix());
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        broadcast_settings(&event_tx, settings);
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!(
                                "Managed User Lock {} ({status})",
                                if enabled { "ENABLED" } else { "DISABLED" }
                            ),
                        );
                    }
                    ClientRequest::ImportThreatFeed { indicators_text } => {
                        let is_yara = looks_like_yara(&indicators_text);
                        let net_added = if is_yara {
                            0
                        } else {
                            threat_intel.import_text(&indicators_text, true)
                        };
                        let scanner = file_scanner.clone();
                        let text = indicators_text;
                        let file = tokio::task::spawn_blocking(move || scanner.import_text(&text, true))
                            .await
                            .unwrap_or_default();
                        let total = threat_intel.total_count() + file_scanner.indicator_count();
                        let _ = event_tx.send(ServerEvent::ThreatIntelUpdated {
                            total_indicators: total,
                        });
                        let (ok, message) = import_feed_message(
                            is_yara,
                            net_added,
                            &file,
                            total,
                        );
                        send_reply(incoming.reply_tx, ok, message);
                    }
                    ClientRequest::ClearSecurityFindings => {
                        findings.clear();
                        let _ = db.clear_findings();
                        // Keep `emitted_finding_keys` intact so muted false positives do not immediately re-fire.
                        send_reply(incoming.reply_tx, true, "Cleared security findings log".into());
                    }
                    ClientRequest::UnblockAutoIp { ip } => {
                        match ip.trim().parse::<IpAddr>() {
                            Ok(parsed) => {
                                let removed = auto_blocked_ips.remove(&parsed).is_some();
                                if removed {
                                    if let Some(ref mut engine) = wfp {
                                        let _ = engine.sync_dynamic_blocks(
                                            &quarantine_apps,
                                            &auto_blocked_ips,
                                        );
                                    }
                                    broadcast_active_blocks(
                                        &event_tx,
                                        &quarantine_apps,
                                        &auto_blocked_ips,
                                        now_unix(),
                                    );
                                    send_reply(
                                        incoming.reply_tx,
                                        true,
                                        format!("Unblocked auto-blocked IP {parsed}"),
                                    );
                                } else {
                                    send_reply(
                                        incoming.reply_tx,
                                        false,
                                        format!("IP {parsed} is not currently auto-blocked"),
                                    );
                                }
                            }
                            Err(_) => {
                                send_reply(incoming.reply_tx, false, format!("Invalid IP: {ip}"))
                            }
                        }
                    }
                    ClientRequest::UnquarantineApp { app_path } => {
                        let lower = normalize_rule_path(&app_path).to_lowercase();
                        let removed = quarantine_apps.remove(&lower);
                        if removed {
                            if let Some(ref mut engine) = wfp {
                                let _ = engine
                                    .sync_dynamic_blocks(&quarantine_apps, &auto_blocked_ips);
                            }
                            broadcast_active_blocks(
                                &event_tx,
                                &quarantine_apps,
                                &auto_blocked_ips,
                                now_unix(),
                            );
                            send_reply(
                                incoming.reply_tx,
                                true,
                                format!("Removed quarantine for {app_path}"),
                            );
                        } else {
                            send_reply(
                                incoming.reply_tx,
                                false,
                                format!("App is not currently quarantined: {app_path}"),
                            );
                        }
                    }
                    ClientRequest::ClearBlockedTraffic => {
                        recent_drops.clear();
                        send_reply(incoming.reply_tx, true, "Cleared blocked traffic log".into());
                    }
                    ClientRequest::SetNetworkProfile { profile } => {
                        settings.network_profile = profile;
                        let _ = db.set_settings(settings);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now_unix());
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &session_allow_apps,
                            &opts,
                            &snap,
                        );
                        broadcast_settings(&event_tx, settings);
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!("Network profile set to {} ({status})", profile.as_str()),
                        );
                    }
                    ClientRequest::AddExclusion {
                        kind,
                        pattern,
                        note,
                    } => {
                        if pattern.trim().is_empty() {
                            send_reply(incoming.reply_tx, false, "Exclusion pattern cannot be empty".into());
                        } else {
                            match db.add_exclusion(kind, &pattern, note) {
                                Ok(_) => {
                                    exclusions = db.list_exclusions().unwrap_or_default();
                                    let _ = event_tx.send(ServerEvent::ExclusionsUpdated {
                                        exclusions: exclusions.clone(),
                                    });
                                    send_reply(
                                        incoming.reply_tx,
                                        true,
                                        format!("Added exclusion: {pattern}"),
                                    );
                                }
                                Err(e) => send_reply(incoming.reply_tx, false, format!("DB error: {e}")),
                            }
                        }
                    }
                    ClientRequest::RemoveExclusion { id } => {
                        let _ = db.remove_exclusion(id);
                        exclusions = db.list_exclusions().unwrap_or_default();
                        let _ = event_tx.send(ServerEvent::ExclusionsUpdated {
                            exclusions: exclusions.clone(),
                        });
                        send_reply(incoming.reply_tx, true, "Removed exclusion".into());
                    }
                    ClientRequest::ExportRules => {
                        match serde_json::to_string_pretty(&rules) {
                            Ok(json) => {
                                let export_path = db_dir.join("rules_export.json");
                                let _ = std::fs::write(&export_path, &json);
                                if let Some(reply) = incoming.reply_tx {
                                    let _ = reply.try_send(ServerEvent::RulesExported { json });
                                }
                            }
                            Err(e) => send_reply(incoming.reply_tx, false, format!("Export failed: {e}")),
                        }
                    }
                    ClientRequest::ImportRules { rules_json } => {
                        match serde_json::from_str::<Vec<firewall_ipc::FirewallRule>>(&rules_json) {
                            Ok(imported) => {
                                let mut added = 0usize;
                                for r in imported {
                                    if db
                                        .add_rule_with_details(
                                            &r.target,
                                            r.action,
                                            r.direction,
                                            r.note,
                                            is_admin_client,
                                            r.remote_port,
                                            r.protocol,
                                            r.expires_at,
                                        )
                                        .is_ok()
                                    {
                                        added += 1;
                                    }
                                }
                                rules = db.list_rules().unwrap_or_default();
                                let opts = make_wfp_opts(settings, &auto_blocked_ips);
                                let snap = domain_ip_cache.snapshot_active(now_unix());
                                let status = sync_wfp_status(
                                    &mut wfp,
                                    &rules,
                                    &quarantine_apps,
                                    &session_allow_apps,
                                    &opts,
                                    &snap,
                                );
                                let _ = event_tx.send(ServerEvent::RulesUpdated {
                                    rules: rules_with_hits(&rules, &rule_hit_counts),
                                });
                                send_reply(
                                    incoming.reply_tx,
                                    true,
                                    format!("Imported {added} rules ({status})"),
                                );
                            }
                            Err(e) => send_reply(incoming.reply_tx, false, format!("Invalid rules JSON: {e}")),
                        }
                    }
                    ClientRequest::QueryHistory { window } => {
                        if !usage_acc.is_empty() {
                            let _ = db.flush_usage_batch(&usage_acc.drain());
                        }
                        let (apps, buckets) =
                            db.query_history(window, now_unix()).unwrap_or_default();
                        if let Some(reply) = incoming.reply_tx {
                            let _ = reply.try_send(ServerEvent::HistoryReport {
                                window,
                                apps,
                                buckets,
                            });
                        }
                    }
                    ClientRequest::PurgeAllWfpFilters => {
                        quarantine_apps.clear();
                        session_allow_apps.clear();
                        auto_blocked_ips.clear();
                        rule_hit_counts.clear();
                        recent_drops.clear();
                        settings.lockdown = false;
                        settings.zero_leak_whitelist = false;
                        settings.block_doh_bypass = false;
                        let _ = db.set_settings(settings);
                        let _ = db.clear_all_rules();
                        rules.clear();
                        let msg = if let Some(ref mut engine) = wfp {
                            match engine.clear_active_filters() {
                                Ok(n) => format!("Clean WFP teardown complete ({n} filters removed)"),
                                Err(e) => format!("WFP teardown warning: {e}"),
                            }
                        } else {
                            "Cleared stored rules (WFP inactive in unprivileged mode)".to_string()
                        };
                        let _ = event_tx.send(ServerEvent::RulesUpdated { rules: vec![] });
                        broadcast_active_blocks(
                            &event_tx,
                            &quarantine_apps,
                            &auto_blocked_ips,
                            now_unix(),
                        );
                        broadcast_settings(&event_tx, settings);
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    ClientRequest::ScanAutoruns => {
                        if let Some(reply) = incoming.reply_tx {
                            autoruns_waiters.push(reply);
                        }
                        if !autoruns_inflight {
                            autoruns_inflight = true;
                            let tx = autoruns_tx.clone();
                            let scanner = file_scanner.clone();
                            tokio::task::spawn_blocking(move || {
                                let _ = tx.send(scan_autoruns_with(&scanner));
                            });
                        }
                    }
                    ClientRequest::UpdateMalwareFeed { auth_key } => {
                        // Network download runs off the engine loop; the reply comes later.
                        let scanner = file_scanner.clone();
                        let dir = db_dir.clone();
                        let net_count = threat_intel.total_count();
                        let reply = incoming.reply_tx;
                        let events = event_tx.clone();
                        tokio::spawn(async move {
                            let res = tokio::task::spawn_blocking({
                                let scanner = scanner.clone();
                                move || {
                                    crate::feeds::update_malwarebazaar(
                                        &scanner,
                                        &dir,
                                        auth_key.as_deref(),
                                    )
                                }
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("Feed worker failed: {e}")));
                            let _ = events.send(ServerEvent::ThreatIntelUpdated {
                                total_indicators: net_count + scanner.indicator_count(),
                            });
                            match res {
                                Ok(msg) => send_reply(reply, true, msg),
                                Err(msg) => send_reply(reply, false, msg),
                            }
                        });
                    }
                    ClientRequest::UpdateRulePack => {
                        let scanner = file_scanner.clone();
                        let dir = db_dir.clone();
                        let net_count = threat_intel.total_count();
                        let reply = incoming.reply_tx;
                        let events = event_tx.clone();
                        tokio::spawn(async move {
                            let res = tokio::task::spawn_blocking({
                                let scanner = scanner.clone();
                                move || crate::feeds::update_rule_pack(&scanner, &dir)
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("Rule pack worker failed: {e}")));
                            let _ = events.send(ServerEvent::ThreatIntelUpdated {
                                total_indicators: net_count + scanner.indicator_count(),
                            });
                            match res {
                                Ok(msg) => send_reply(reply, true, msg),
                                Err(msg) => send_reply(reply, false, msg),
                            }
                        });
                    }
                    ClientRequest::SetLearningMode { hours } => {
                        let now = now_unix();
                        settings.learning_mode_until = hours
                            .filter(|&h| h > 0)
                            .map(|h| now.saturating_add((h.min(168) as i64) * 3600));
                        let _ = db.set_settings(settings);
                        broadcast_settings(&event_tx, settings);
                        let msg = match settings.learning_mode_until {
                            Some(_) => format!(
                                "Learning Mode enabled for {}h (popups suppressed; hard IOCs still active)",
                                hours.unwrap_or(24).min(168)
                            ),
                            None => "Learning Mode stopped".into(),
                        };
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    ClientRequest::CheckForUpdates => {
                        let reply = incoming.reply_tx;
                        tokio::spawn(async move {
                            let cur = env!("CARGO_PKG_VERSION");
                            let res = tokio::task::spawn_blocking(move || {
                                crate::feeds::check_latest_release(cur)
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("Update check worker failed: {e}")));
                            match res {
                                Ok(Some((tag, url))) => send_reply(
                                    reply,
                                    true,
                                    format!("Update available: {tag} — download at {url}"),
                                ),
                                Ok(None) => send_reply(
                                    reply,
                                    true,
                                    format!("Tete Security v{cur} is up to date"),
                                ),
                                Err(msg) => send_reply(reply, false, msg),
                            }
                        });
                    }
                    ClientRequest::TerminateProcess { pid, create_time } => {
                        let res = tokio::task::spawn_blocking(move || {
                            terminate_process(pid, create_time)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("Terminate worker failed: {e}")));
                        match res {
                            Ok(msg) => send_reply(incoming.reply_tx, true, msg),
                            Err(msg) => send_reply(incoming.reply_tx, false, msg),
                        }
                    }
                    ClientRequest::ShutdownDaemon => {
                        send_reply(incoming.reply_tx, true, "Shutting down firewall daemon".into());
                        let _ = shutdown_tx.send(true);
                    }
                }
            }

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    if !usage_acc.is_empty() {
        let _ = db.flush_usage_batch(&usage_acc.drain());
    }
    drop(etw);
    drop(wfp);
    let _ = pipe_task.await;
    tracing::info!("Tete Service exited with clean WFP teardown");
    Ok(())
}

fn make_wfp_opts(
    settings: ServiceSettings,
    auto_blocked_ips: &HashMap<IpAddr, i64>,
) -> WfpProtectionOptions {
    WfpProtectionOptions {
        lockdown: settings.lockdown,
        zero_leak_whitelist: settings.zero_leak_whitelist,
        block_doh_bypass: settings.block_doh_bypass,
        public_strict: settings.network_profile == NetworkProfile::PublicStrict,
        auto_blocked_ips: auto_blocked_ips.keys().copied().collect(),
    }
}

fn broadcast_settings(event_tx: &broadcast::Sender<ServerEvent>, settings: ServiceSettings) {
    let _ = event_tx.send(ServerEvent::SettingsUpdated {
        alert_mode: settings.alert_mode,
        quarantine_unknown: settings.quarantine_unknown,
        lockdown: settings.lockdown,
        zero_leak_whitelist: settings.zero_leak_whitelist,
        block_doh_bypass: settings.block_doh_bypass,
        auto_block_threats: settings.auto_block_threats,
        auto_block_heuristics: settings.auto_block_heuristics,
        monitor_signed_apps: settings.monitor_signed_apps,
        network_profile: settings.network_profile,
        learning_mode_until: settings.learning_mode_until,
        managed_mode: settings.managed_mode,
    });
}

fn is_excluded(
    exclusions: &[FirewallExclusion],
    app_path: &str,
    kind: SecurityFindingKind,
    target: &str,
) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let norm_app = normalize_rule_path(app_path).to_lowercase();
    let badge = kind.badge_label().to_lowercase();
    let target_lower = target.to_lowercase();
    exclusions.iter().any(|ex| match ex.kind {
        ExclusionKind::AppPath => normalize_rule_path(&ex.pattern).eq_ignore_ascii_case(&norm_app),
        ExclusionKind::FolderPrefix => {
            let prefix = normalize_rule_path(&ex.pattern).to_lowercase();
            !prefix.is_empty() && norm_app.starts_with(&prefix)
        }
        ExclusionKind::FindingKind => {
            let p = ex.pattern.trim().to_lowercase();
            p == badge || format!("{kind:?}").to_lowercase() == p
        }
        ExclusionKind::PeerIp => {
            let p = ex.pattern.trim().to_lowercase();
            !p.is_empty() && (target_lower == p || target_lower.starts_with(&format!("{p}:")))
        }
    })
}

fn sorted_quarantined(quarantine_apps: &HashSet<String>) -> Vec<String> {
    let mut v: Vec<String> = quarantine_apps.iter().cloned().collect();
    v.sort();
    v
}

fn active_auto_ip_entries(
    auto_blocked_ips: &HashMap<IpAddr, i64>,
    now_unix: i64,
) -> Vec<AutoBlockedIpEntry> {
    let mut entries: Vec<AutoBlockedIpEntry> = auto_blocked_ips
        .iter()
        .map(|(ip, &ts)| AutoBlockedIpEntry {
            ip: ip.to_string(),
            remaining_secs: (1800 - now_unix.saturating_sub(ts)).max(0),
        })
        .collect();
    entries.sort_by(|a, b| a.ip.cmp(&b.ip));
    entries
}

fn broadcast_active_blocks(
    event_tx: &broadcast::Sender<ServerEvent>,
    quarantine_apps: &HashSet<String>,
    auto_blocked_ips: &HashMap<IpAddr, i64>,
    now_unix: i64,
) {
    let _ = event_tx.send(ServerEvent::ActiveBlocksUpdated {
        quarantined_apps: sorted_quarantined(quarantine_apps),
        auto_blocked_ips: active_auto_ip_entries(auto_blocked_ips, now_unix),
    });
}

fn rules_with_hits(
    rules: &[firewall_ipc::FirewallRule],
    hit_counts: &HashMap<i64, u64>,
) -> Vec<firewall_ipc::FirewallRule> {
    rules
        .iter()
        .map(|r| {
            let mut copy = r.clone();
            copy.hit_count = hit_counts.get(&r.id).copied().unwrap_or(0);
            copy
        })
        .collect()
}

fn record_finding(
    db: &FirewallDb,
    findings: &mut VecDeque<SecurityFinding>,
    event_tx: &broadcast::Sender<ServerEvent>,
    finding: SecurityFinding,
) {
    let _ = db.insert_finding(&finding);
    if findings.len() >= 500 {
        findings.pop_back();
    }
    findings.push_front(finding.clone());
    let _ = event_tx.send(ServerEvent::SecurityFindingRaised { finding });
}

fn build_app_rule_map(rules: &[firewall_ipc::FirewallRule]) -> HashMap<String, RuleAction> {
    let mut map = HashMap::new();
    // `rules` is ordered by `id DESC`, so `.or_insert` keeps the newest enabled rule.
    for rule in rules {
        if rule.enabled {
            if let RuleTarget::App { ref app_path } = rule.target {
                map.entry(normalize_rule_path(app_path).to_lowercase())
                    .or_insert(rule.action);
            }
        }
    }
    map
}

fn sync_wfp_status(
    wfp: &mut Option<WfpEngine>,
    rules: &[firewall_ipc::FirewallRule],
    quarantine_apps: &HashSet<String>,
    session_allow_apps: &HashSet<String>,
    options: &WfpProtectionOptions,
    resolved_domains: &HashMap<String, Vec<IpAddr>>,
) -> String {
    match wfp {
        Some(engine) => {
            match engine.sync_rules(
                rules,
                quarantine_apps,
                session_allow_apps,
                options,
                resolved_domains,
            ) {
                Ok(n) => format!("WFP active: {n} filters"),
                Err(e) => format!("WFP sync error: {e}"),
            }
        }
        None => "Saved to DB (elevate service for WFP blocking)".to_string(),
    }
}

fn try_auto_block_ip(
    ip: IpAddr,
    now_unix: i64,
    auto_blocked_ips: &mut HashMap<IpAddr, i64>,
    protected_ips: &HashSet<IpAddr>,
) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || protected_ips.contains(&ip) {
        return false;
    }
    if !auto_blocked_ips.contains_key(&ip) && auto_blocked_ips.len() >= 2048 {
        if let Some((&oldest_ip, _)) = auto_blocked_ips.iter().min_by_key(|(_, &ts)| ts) {
            auto_blocked_ips.remove(&oldest_ip);
        }
    }
    auto_blocked_ips.insert(ip, now_unix);
    true
}

fn try_auto_quarantine_app(
    app_path: &str,
    trust: TrustLevel,
    signature_is_signed: bool,
    is_hard_ioc: bool,
    rules: &[firewall_ipc::FirewallRule],
    quarantine_apps: &mut HashSet<String>,
) -> bool {
    if is_protected_critical_binary(app_path) {
        return false;
    }
    let lower = normalize_rule_path(app_path).to_lowercase();
    if lower.is_empty()
        || lower == "system"
        || lower == "system idle process"
        || lower == "lan / arp"
        || lower == "<exited process>"
        || lower.starts_with("pid:")
    {
        return false;
    }
    // Never auto-quarantine an app with an explicit Admin-locked Allow rule.
    if rules.iter().any(|r| {
        r.enabled
            && r.locked_by_admin
            && r.action == RuleAction::Allow
            && matches!(&r.target, RuleTarget::App { app_path: rp } if normalize_rule_path(rp).to_lowercase() == lower)
    }) {
        return false;
    }
    // Behavioral heuristics must never quarantine Authenticode-signed applications.
    if !is_hard_ioc
        && (signature_is_signed
            || matches!(
                trust,
                TrustLevel::SystemTrusted | TrustLevel::VerifiedPublisher
            ))
    {
        return false;
    }
    quarantine_apps.insert(lower);
    true
}

fn send_reply(reply_tx: Option<mpsc::Sender<ServerEvent>>, ok: bool, message: String) {
    if let Some(tx) = reply_tx {
        let _ = tx.try_send(ServerEvent::OperationResult { ok, message });
    }
}

const DOMAIN_IP_TTL_SECS: i64 = 1800;

/// TTL-aware cache of resolved domain IPs so transient DNS outages do not clear
/// active WFP block filters and ETW DNS Event 3008 answers can feed CDN rotations live.
#[derive(Default)]
struct DomainIpCache {
    entries: HashMap<String, HashMap<IpAddr, i64>>,
}

impl DomainIpCache {
    fn record_ips(&mut self, domain: &str, ips: &[IpAddr], now_unix: i64) -> bool {
        if ips.is_empty() {
            return false;
        }
        let key = domain.trim().trim_end_matches('.').to_lowercase();
        let map = self.entries.entry(key).or_default();
        let mut changed = false;
        for &ip in ips {
            if !map.contains_key(&ip) && map.len() >= 64 {
                if let Some((&oldest_ip, _)) = map.iter().min_by_key(|(_, &ts)| ts) {
                    map.remove(&oldest_ip);
                }
            }
            if map.insert(ip, now_unix).is_none() {
                changed = true;
            }
        }
        changed
    }

    fn prune(&mut self, active_domains: &HashSet<String>, now_unix: i64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|dom, _| active_domains.contains(dom));
        let mut changed = self.entries.len() != before;
        for ips in self.entries.values_mut() {
            let b = ips.len();
            ips.retain(|_, &mut ts| now_unix.saturating_sub(ts) <= DOMAIN_IP_TTL_SECS);
            if ips.len() != b {
                changed = true;
            }
        }
        changed
    }

    fn snapshot_active(&self, now_unix: i64) -> HashMap<String, Vec<IpAddr>> {
        self.entries
            .iter()
            .map(|(dom, ips)| {
                let active: Vec<IpAddr> = ips
                    .iter()
                    .filter(|(_, &ts)| now_unix.saturating_sub(ts) <= DOMAIN_IP_TTL_SECS)
                    .map(|(&ip, _)| ip)
                    .collect();
                (dom.clone(), active)
            })
            .collect()
    }

    fn all_ips(&self) -> Vec<IpAddr> {
        self.entries
            .values()
            .flat_map(|m| m.keys().copied())
            .collect()
    }
}

fn is_in_trusted_system_dir(path_lower: &str) -> bool {
    path_lower.starts_with(r"c:\windows\system32\")
        || path_lower.starts_with(r"c:\windows\syswow64\")
        || path_lower.starts_with(r"c:\windows\explorer.exe")
        || path_lower.starts_with(r"c:\programdata\microsoft\windows defender\")
        || path_lower.starts_with(r"c:\program files\windows defender\")
}

fn is_in_standard_install_dir(path_lower: &str) -> bool {
    is_standard_program_dir(path_lower)
        || path_lower.contains(r"\appdata\local\programs\")
        || path_lower.contains(r"\appdata\local\google\chrome\")
        || path_lower.contains(r"\appdata\local\bravesoftware\")
        || path_lower.contains(r"\appdata\local\vivaldi\")
        || path_lower.contains(r"\appdata\local\discord\")
        || path_lower.contains(r"\appdata\local\discordcanary\")
        || path_lower.contains(r"\appdata\local\discordptb\")
        || path_lower.contains(r"\appdata\roaming\telegram desktop\")
        || path_lower.contains(r"\appdata\local\exodus\")
        || path_lower.contains(r"\appdata\local\atomic\")
}

fn signer_matches(sig: &SignatureStatus, expected_substr: &str) -> bool {
    matches!(
        sig,
        SignatureStatus::Signed { publisher, .. }
            if publisher.to_lowercase().contains(expected_substr)
    )
}

fn is_microsoft_signed(sig: &SignatureStatus) -> bool {
    matches!(
        sig,
        SignatureStatus::Signed {
            is_microsoft: true,
            ..
        }
    )
}

fn is_tete_self_dir(path_lower: &str) -> bool {
    if path_lower.starts_with(r"c:\program files\tete\") {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let dir_lower = dir.to_string_lossy().to_lowercase();
            let prefix = format!("{}\\", dir_lower.trim_end_matches('\\'));
            return path_lower.starts_with(&prefix);
        }
    }
    false
}

/// Hardened Credential Vault Guard authorization: requires matching filename, legitimate
/// install/system directory, AND valid Authenticode signature / expected publisher so
/// masquerading binaries and unrelated signed apps cannot silently read credentials.
pub(crate) fn is_authorized_vault_reader(
    app_path: &str,
    app_name_lower: &str,
    sig: &SignatureStatus,
    category: &str,
    file_lower: &str,
) -> bool {
    let path_lower = normalize_rule_path(app_path).to_lowercase();
    if app_name_lower == "system" && path_lower == "system" {
        return true;
    }
    if matches!(
        app_name_lower,
        "msmpeng.exe"
            | "searchindexer.exe"
            | "searchprotocolhost.exe"
            | "svchost.exe"
            | "explorer.exe"
    ) {
        return is_in_trusted_system_dir(&path_lower) && is_microsoft_signed(sig);
    }
    if matches!(app_name_lower, "tete.exe" | "tete-service.exe") {
        return is_tete_self_dir(&path_lower);
    }
    if !is_in_standard_install_dir(&path_lower) {
        return false;
    }
    let is_any_signed = matches!(sig, SignatureStatus::Signed { .. });
    match category {
        "Browser Credentials/Cookies" => {
            (file_lower.contains(r"\google\chrome\")
                && app_name_lower == "chrome.exe"
                && signer_matches(sig, "google"))
                || (file_lower.contains(r"\microsoft\edge\")
                    && matches!(app_name_lower, "msedge.exe" | "msedgewebview2.exe")
                    && is_microsoft_signed(sig))
                || (file_lower.contains(r"\bravesoftware\")
                    && app_name_lower == "brave.exe"
                    && signer_matches(sig, "brave"))
                || (file_lower.contains(r"\mozilla\firefox\")
                    && app_name_lower == "firefox.exe"
                    && signer_matches(sig, "mozilla"))
                || (file_lower.contains(r"\opera software\")
                    && app_name_lower == "opera.exe"
                    && signer_matches(sig, "opera"))
                || (file_lower.contains(r"\vivaldi\")
                    && app_name_lower == "vivaldi.exe"
                    && signer_matches(sig, "vivaldi"))
        }
        "Crypto Wallet" => match app_name_lower {
            "exodus.exe" => signer_matches(sig, "exodus"),
            "atomic.exe" => is_any_signed,
            "electrum.exe" => is_any_signed,
            _ => false,
        },
        "Messaging Session/Tokens" => {
            (file_lower.contains(r"\discord")
                && matches!(
                    app_name_lower,
                    "discord.exe" | "discordcanary.exe" | "discordptb.exe"
                )
                && signer_matches(sig, "discord"))
                || (file_lower.contains(r"\telegram desktop\")
                    && app_name_lower == "telegram.exe"
                    && signer_matches(sig, "telegram"))
        }
        "SSH/Cloud Credentials" => {
            is_any_signed
                && matches!(
                    app_name_lower,
                    "ssh.exe"
                        | "ssh-agent.exe"
                        | "ssh-keygen.exe"
                        | "git.exe"
                        | "git-remote-https.exe"
                        | "code.exe"
                        | "cursor.exe"
                        | "aws.exe"
                        | "kubectl.exe"
                        | "docker.exe"
                        | "gh.exe"
                        | "putty.exe"
                        | "pageant.exe"
                        | "winscp.exe"
                        | "openssh.exe"
                )
        }
        _ => false,
    }
}

fn enabled_domain_set(rules: &[firewall_ipc::FirewallRule]) -> HashSet<String> {
    rules
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| match &r.target {
            RuleTarget::Domain { domain } => {
                Some(domain.trim().trim_end_matches('.').to_lowercase())
            }
            _ => None,
        })
        .collect()
}

async fn resolve_domains_concurrently(
    rules: &[firewall_ipc::FirewallRule],
) -> Vec<(String, Vec<IpAddr>)> {
    let domains: Vec<String> = enabled_domain_set(rules).into_iter().collect();
    if domains.is_empty() {
        return Vec::new();
    }
    let sem = Arc::new(Semaphore::new(8));
    let mut handles = Vec::with_capacity(domains.len());
    for dom in domains {
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let ips = resolve_domain_ips(&dom).await;
            (dom, ips)
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(pair) = h.await {
            out.push(pair);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use firewall_ipc::{decode_frame, encode_frame};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    #[tokio::test]
    async fn end_to_end_named_pipe_ipc_handshake_and_rules() {
        let pipe = format!(r"\\.\pipe\TeteTest_{}", std::process::id());
        let db_path =
            std::env::temp_dir().join(format!("tete_fw_ipc_test_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pipe_clone = pipe.clone();
        let db_clone = db_path.clone();
        let tx_clone = shutdown_tx.clone();

        let server_handle = tokio::spawn(async move {
            let _ = run_engine(
                ServiceConfig {
                    pipe_name: pipe_clone,
                    db_path: db_clone,
                    enable_ui_watchdog: false,
                    storage_mode: StorageMode::PortableExeDir,
                    on_ready: None,
                },
                shutdown_rx,
                tx_clone,
            )
            .await;
        });

        let client = loop {
            match ClientOptions::new().open(&pipe) {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(30)).await,
            }
        };

        let (read_half, mut write_half) = tokio::io::split(client);
        let mut reader = BufReader::new(read_half);

        // 1. Subscribe -> expect InitialState with offline threat intel loaded
        write_half
            .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
            .await
            .unwrap();
        // Live engine: real findings/ticks may be broadcast before the reply; skip them.
        let mut line = String::new();
        let ev = loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let ev: ServerEvent = decode_frame(&line).unwrap();
            if matches!(ev, ServerEvent::InitialState { .. }) {
                break ev;
            }
        };
        match ev {
            ServerEvent::InitialState {
                threat_intel_count, ..
            } => assert!(threat_intel_count > 0),
            other => panic!("Expected InitialState, got {other:?}"),
        }

        // 2. Import custom offline Threat Intel indicator -> expect ThreatIntelUpdated
        write_half
            .write_all(
                &encode_frame(&ClientRequest::ImportThreatFeed {
                    indicators_text: "0.0.0.0 smoke-evil.invalid".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();

        let mut saw_ti = false;
        for _ in 0..10 {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let ev: ServerEvent = decode_frame(&line).unwrap();
            if matches!(ev, ServerEvent::ThreatIntelUpdated { .. }) {
                saw_ti = true;
                break;
            }
        }
        assert!(saw_ti, "expected ThreatIntelUpdated over Named Pipe");

        // 3. Clean shutdown
        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[tokio::test]
    async fn managed_mode_rbac_blocks_tampering_and_allows_one_way_block() {
        let pipe = format!(r"\\.\pipe\TeteManagedTest_{}", std::process::id());
        let db_path =
            std::env::temp_dir().join(format!("tete_fw_managed_rbac_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);

        // Pre-seed DB with Managed Mode enabled and 1 Admin-locked Allow rule + 1 Admin-locked Block rule.
        {
            let db = FirewallDb::open(&db_path).unwrap();
            let st = ServiceSettings {
                managed_mode: true,
                ..Default::default()
            };
            db.set_settings(st).unwrap();
            db.add_rule_with_lock(
                &RuleTarget::App {
                    app_path: r"C:\Apps\admin_allowed.exe".into(),
                },
                RuleAction::Allow,
                RuleDirection::Both,
                Some("Admin Whitelist".into()),
                true,
            )
            .unwrap();
            db.add_rule_with_lock(
                &RuleTarget::Domain {
                    domain: "admin-blocked.example".into(),
                },
                RuleAction::Block,
                RuleDirection::Both,
                None,
                true,
            )
            .unwrap();
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pipe_clone = pipe.clone();
        let db_clone = db_path.clone();
        let tx_clone = shutdown_tx.clone();

        let server_handle = tokio::spawn(async move {
            let _ = run_engine(
                ServiceConfig {
                    pipe_name: pipe_clone,
                    db_path: db_clone,
                    enable_ui_watchdog: false,
                    storage_mode: StorageMode::PortableExeDir,
                    on_ready: None,
                },
                shutdown_rx,
                tx_clone,
            )
            .await;
        });

        let client = loop {
            match ClientOptions::new().open(&pipe) {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(30)).await,
            }
        };

        let (read_half, mut write_half) = tokio::io::split(client);
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        // 1. Subscribe -> verify managed_mode = true and kernel-detected role
        write_half
            .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
            .await
            .unwrap();
        let init = loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let ev: ServerEvent = decode_frame(&line).unwrap();
            if matches!(ev, ServerEvent::InitialState { .. }) {
                break ev;
            }
        };
        let (is_managed, role, admin_rule_id) = match init {
            ServerEvent::InitialState {
                managed_mode,
                client_role,
                rules,
                ..
            } => (managed_mode, client_role, rules[0].id),
            other => panic!("Expected InitialState, got {other:?}"),
        };
        assert!(is_managed);

        // If test runs in an unprivileged shell (StandardUser), verify Option B RBAC live over Named Pipe!
        if !role.is_admin() {
            // A. One-way Block on a new malicious domain MUST succeed
            write_half
                .write_all(
                    &encode_frame(&ClientRequest::AddDomainOrIpRule {
                        target: RuleTarget::Domain {
                            domain: "user-blocked-threat.invalid".into(),
                        },
                        action: RuleAction::Block,
                        direction: RuleDirection::Both,
                        note: None,
                        remote_port: None,
                        protocol: None,
                        expires_at: None,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            let mut block_ok = false;
            for _ in 0..10 {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if let Ok(ServerEvent::OperationResult { ok, .. }) = decode_frame(&line) {
                    block_ok = ok;
                    break;
                }
            }
            assert!(
                block_ok,
                "StandardUser must be allowed to add one-way Block rules"
            );

            // B. Attempting DeleteRule, PurgeAllWfpFilters, or ShutdownDaemon MUST be denied!
            for forbidden in [
                ClientRequest::DeleteRule {
                    rule_id: admin_rule_id,
                },
                ClientRequest::PurgeAllWfpFilters,
                ClientRequest::ShutdownDaemon,
            ] {
                write_half
                    .write_all(&encode_frame(&forbidden).unwrap())
                    .await
                    .unwrap();
                let mut denied = false;
                for _ in 0..10 {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if let Ok(ServerEvent::OperationResult { ok, .. }) = decode_frame(&line) {
                        denied = !ok;
                        break;
                    }
                }
                assert!(
                    denied,
                    "Expected {forbidden:?} to be denied for StandardUser"
                );
            }
        }

        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn hardened_vault_guard_verifies_path_and_publisher() {
        let chrome_vault =
            r"c:\users\alice\appdata\local\google\chrome\user data\default\login data";
        let discord_vault =
            r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\000005.ldb";
        let ssh_key = r"c:\users\alice\.ssh\id_rsa";

        let ms_sig = SignatureStatus::Signed {
            publisher: "Microsoft Windows".into(),
            is_microsoft: true,
            thumbprint: None,
        };
        let google_sig = SignatureStatus::Signed {
            publisher: "Google LLC".into(),
            is_microsoft: false,
            thumbprint: None,
        };
        let acme_sig = SignatureStatus::Signed {
            publisher: "Acme Corp".into(),
            is_microsoft: false,
            thumbprint: None,
        };

        // Fake unsigned svchost.exe in Temp reading Chrome vault -> REJECTED
        assert!(!is_authorized_vault_reader(
            r"C:\Users\bob\AppData\Local\Temp\svchost.exe",
            "svchost.exe",
            &SignatureStatus::Unsigned,
            "Browser Credentials/Cookies",
            chrome_vault,
        ));
        // Real Microsoft-signed System32 svchost.exe -> ALLOWED
        assert!(is_authorized_vault_reader(
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe",
            &ms_sig,
            "Browser Credentials/Cookies",
            chrome_vault,
        ));
        // Third-party signed updater reading Chrome vault or Discord tokens -> REJECTED
        assert!(!is_authorized_vault_reader(
            r"C:\Program Files\Acme\AcmeUpdater.exe",
            "acmeupdater.exe",
            &acme_sig,
            "Browser Credentials/Cookies",
            chrome_vault,
        ));
        assert!(!is_authorized_vault_reader(
            r"C:\Program Files\Acme\AcmeUpdater.exe",
            "acmeupdater.exe",
            &acme_sig,
            "Messaging Session/Tokens",
            discord_vault,
        ));
        // Legitimate Google-signed Chrome reading Chrome vault -> ALLOWED
        assert!(is_authorized_vault_reader(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "chrome.exe",
            &google_sig,
            "Browser Credentials/Cookies",
            chrome_vault,
        ));
        // Chrome reading SSH private key -> REJECTED
        assert!(!is_authorized_vault_reader(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "chrome.exe",
            &google_sig,
            "SSH/Cloud Credentials",
            ssh_key,
        ));
    }
}
