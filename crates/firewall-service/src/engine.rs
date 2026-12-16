use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    AlertPrompt, ClientRequest, HistoryWindow, RuleAction, RuleDirection, RuleTarget,
    SecurityFinding, SecurityFindingKind, ServerEvent, ServiceMode, StorageMode, TrustLevel,
};
use tokio::sync::{broadcast, mpsc, watch};

use crate::autoruns::{is_alert_worthy, scan_autoruns_with};
use crate::behavior::{BeaconAnalyzer, DnsBehaviorAnalyzer, TrafficAnomalyAnalyzer};
use crate::db::{now_unix, FirewallDb, KnownAppState, ServiceSettings, UsageAccumulator};
use crate::etw::EtwNetworkCollector;
use crate::filescan::{is_ioc_reason, looks_like_yara, FileScanner};
use crate::forensics::{check_binary_mutation, MutationCheck};
use crate::intrusion::{
    ArpSpoofDetector, C2EvasionAndMinerAnalyzer, HomographAnalyzer, InboundAttackDetector,
    ListenerExposureAnalyzer,
};
use crate::ipc_server::{run_pipe_server, IncomingClientCommand};
use crate::managed::{authorize_client_request, ensure_user_session_ui_running};
use crate::monitor::{resolve_domain_ips, NetworkMonitor};
use crate::service_scm::harden_current_process_dacl;
use crate::sysres::{spawn_process_sampler, terminate_process};
use crate::threat_intel::ThreatIntelStore;
use crate::trust::SignatureStatus;
use crate::wfp::{WfpEngine, WfpProtectionOptions};

pub struct ServiceConfig {
    pub pipe_name: String,
    pub db_path: PathBuf,
    pub enable_ui_watchdog: bool,
    pub storage_mode: StorageMode,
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
    // Self-defense: harden process DACL against non-Admin termination/injection.
    harden_current_process_dacl();

    let mut db = FirewallDb::open(&config.db_path)
        .map_err(|e| format!("Failed to open SQLite DB at {:?}: {e}", config.db_path))?;
    let mut settings: ServiceSettings = db.get_settings().unwrap_or_default();
    let mut rules = db.list_rules().unwrap_or_default();

    let db_dir = config
        .db_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut threat_intel = ThreatIntelStore::load_default(&db_dir);
    // Offline file IOCs (SHA-256 list + YARA-lite rules) shared by the process sampler and
    // the autoruns sweep; only running images and autostart files are ever scanned.
    let file_scanner = FileScanner::load(&db_dir);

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
    let etw = if wfp.is_some() {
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

    let service_mode = match (&wfp, &etw) {
        (Some(_), Some(_)) => ServiceMode::ElevatedWfpEtw,
        (Some(_), None) => ServiceMode::ElevatedWfpIpHelper,
        (None, _) => ServiceMode::UnprivilegedFallback,
    };

    let mut resolved_domains: HashMap<String, Vec<IpAddr>> = HashMap::new();
    refresh_domain_resolutions(&rules, &mut resolved_domains).await;

    let mut quarantine_apps: HashSet<String> = HashSet::new();
    let mut auto_blocked_ips: HashSet<IpAddr> = HashSet::new();
    let mut pending_alerts: Vec<AlertPrompt> = Vec::new();
    let mut findings: VecDeque<SecurityFinding> = VecDeque::with_capacity(200);
    let mut emitted_finding_keys: HashSet<(String, SecurityFindingKind, String)> = HashSet::new();
    let mut next_alert_id: u64 = 1;
    let mut next_finding_id: u64 = 1;

    if let Some(ref mut engine) = wfp {
        let opts = make_wfp_opts(settings, &auto_blocked_ips);
        if let Err(e) = engine.sync_rules(&rules, &quarantine_apps, &opts, &resolved_domains) {
            tracing::error!(error = %e, "Initial WFP rule sync failed");
        }
    }

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<IncomingClientCommand>();
    let (event_tx, _) = broadcast::channel::<ServerEvent>(128);

    let pipe_shutdown = shutdown_rx.clone();
    let pipe_event_tx = event_tx.clone();
    let pipe_name = config.pipe_name.clone();
    let pipe_task = tokio::spawn(async move {
        if let Err(e) = run_pipe_server(pipe_name, cmd_tx, pipe_event_tx, pipe_shutdown).await {
            tracing::error!(error = %e, "IPC pipe server exited with error");
        }
    });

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
    for ips in resolved_domains.values() {
        evasion_miner_analyzer.record_dns_resolution(now_unix(), ips);
    }

    let mut telemetry_tick = tokio::time::interval(Duration::from_millis(250));
    let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
    let mut dns_refresh_tick = tokio::time::interval(Duration::from_secs(60));
    let mut watchdog_tick = tokio::time::interval(Duration::from_secs(3));
    let mut process_rx = spawn_process_sampler(Duration::from_secs(2), file_scanner.clone());
    // Background persistence sweep: first run after 60 s, then every 30 min.
    let mut autoruns_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(60),
        Duration::from_secs(1800),
    );
    let (autoruns_tx, mut autoruns_rx) = mpsc::unbounded_channel::<(
        Vec<firewall_ipc::AutorunEntry>,
        Option<mpsc::UnboundedSender<ServerEvent>>,
    )>();
    let mut autoruns_inflight = false;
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
                // Process-start events: scan new images ahead of the 2 s inventory.
                if let Some(ref e) = etw {
                    for pid in e.drain_started_pids() {
                        if let Some(path) = crate::sysres::process_image_path(pid) {
                            file_scanner.scan_new_image(&path);
                        }
                    }
                }
                let app_rule_map = build_app_rule_map(&rules);
                let mut sample = monitor.sample(etw_deltas.as_ref(), &app_rule_map, now);

                for (path, name, rx_d, tx_d, conns) in &sample.app_byte_deltas {
                    usage_acc.record(now, path, name, *rx_d, *tx_d, *conns);
                }

                let mut wfp_dirty = false;
                let mut new_findings: Vec<SecurityFinding> = Vec::new();

                // ── Package 3: Zero-Leak Whitelist first-packet WFP drop events ──
                if let Some(ref engine) = wfp {
                    for drop_ev in engine.drain_zero_leak_drops() {
                        if app_rule_map.contains_key(&drop_ev.app_path.to_lowercase()) {
                            continue;
                        }
                        if let Ok(KnownAppState::NewApp) =
                            db.check_or_register_known_app(&drop_ev.app_path, &drop_ev.app_name)
                        {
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
                                detail: "First outbound packet blocked in kernel before any data left the host".into(),
                                auto_blocked: true,
                            });
                            next_finding_id += 1;
                        }
                    }
                }

                // ── Package 2 & 4: Real-Time DNS-Client ETW DGA, Tunneling, Homograph, Miner & Threat Intel ──
                for dns_ev in dns_events {
                    if !dns_ev.resolved_ips.is_empty() {
                        evasion_miner_analyzer.record_dns_resolution(now, &dns_ev.resolved_ips);
                    }
                    let (app_path, app_name) = monitor.resolve_process(dns_ev.pid);
                    if let Some(tag) = threat_intel.check_domain(&dns_ev.domain) {
                        let key = (
                            app_path.to_lowercase(),
                            SecurityFindingKind::ThreatIntelMatch,
                            dns_ev.domain.clone(),
                        );
                        if emitted_finding_keys.insert(key) {
                            let auto_blocked = settings.auto_block_threats && wfp.is_some();
                            if auto_blocked {
                                quarantine_apps.insert(app_path.clone());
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
                        let auto_blocked = settings.auto_block_threats
                            && wfp.is_some()
                            && can_auto_quarantine_app(&app_path, TrustLevel::Suspicious);
                        if auto_blocked {
                            quarantine_apps.insert(app_path.clone());
                            wfp_dirty = true;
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
                            && settings.auto_block_threats
                            && wfp.is_some();
                        if auto_blocked {
                            quarantine_apps.insert(app_path.clone());
                            wfp_dirty = true;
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
                    // On inbound attacks, auto-block the ATTACKER IP only — never quarantine the local victim process!
                    let auto_blocked = settings.auto_block_threats && wfp.is_some();
                    if auto_blocked {
                        auto_blocked_ips.insert(alert.attacker_ip);
                        wfp_dirty = true;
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

                let mut app_by_pid: HashMap<u32, (String, String, TrustLevel)> =
                    HashMap::with_capacity(sample.app_forensics.len());
                for meta in &sample.app_forensics {
                    app_by_pid.insert(
                        meta.primary_pid,
                        (
                            meta.app_path.clone(),
                            meta.app_name.clone(),
                            meta.trust_level,
                        ),
                    );
                }
                for l_alert in
                    listener_analyzer.inspect_wildcard_listeners(now, &sample.raw_sockets, &app_by_pid)
                {
                    let auto_blocked = settings.auto_block_threats
                        && wfp.is_some()
                        && can_auto_quarantine_app(&l_alert.app_path, l_alert.severity);
                    if auto_blocked {
                        quarantine_apps.insert(l_alert.app_path.clone());
                        wfp_dirty = true;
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
                    if let Some(ref current_sha) = meta.sha256 {
                        let thumbprint = match &meta.signature {
                            SignatureStatus::Signed { thumbprint, .. } => thumbprint.as_deref(),
                            _ => None,
                        };
                        if let Ok(Some(identity)) = db.get_known_app_identity(&meta.app_path) {
                            match check_binary_mutation(&identity, current_sha, &meta.signature) {
                                MutationCheck::Unchanged => {
                                    if identity.sha256.is_none() {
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
                                MutationCheck::Tampered { old_hash, new_hash } => {
                                    let key = (
                                        meta.app_path.to_lowercase(),
                                        SecurityFindingKind::BinaryTampered,
                                        new_hash.clone(),
                                    );
                                    if emitted_finding_keys.insert(key) {
                                        let _ = db.upsert_app_rule(
                                            &meta.app_path,
                                            &meta.app_name,
                                            RuleAction::Block,
                                            RuleDirection::Both,
                                        );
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
                                        quarantine_apps.insert(meta.app_path.clone());
                                        wfp_dirty = true;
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
                                                "Allowed binary mutated without matching vendor cert ({} -> {}); Allow revoked & blocked",
                                                &old_hash[..old_hash.len().min(12)],
                                                &new_hash[..new_hash.len().min(12)]
                                            ),
                                            auto_blocked: true,
                                        });
                                        next_finding_id += 1;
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
                                let auto_blocked = settings.auto_block_threats
                                    && wfp.is_some()
                                    && can_auto_quarantine_app(&meta.app_path, meta.trust_level)
                                    && matches!(
                                        kind,
                                        SecurityFindingKind::DllSideLoading
                                            | SecurityFindingKind::UnbackedRwxMemory
                                            | SecurityFindingKind::SuspiciousCommandLine
                                    );
                                if auto_blocked {
                                    quarantine_apps.insert(meta.app_path.clone());
                                    wfp_dirty = true;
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
                    for &(ip, port) in &meta.remote_endpoints {
                        if let Some(tag) = threat_intel.check_ip(ip) {
                            let key = (
                                meta.app_path.to_lowercase(),
                                SecurityFindingKind::ThreatIntelMatch,
                                ip.to_string(),
                            );
                            if emitted_finding_keys.insert(key) {
                                let auto_blocked = settings.auto_block_threats && wfp.is_some();
                                if auto_blocked {
                                    auto_blocked_ips.insert(ip);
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

                        if meta.tx_delta > 0 {
                            if let Some((_, _, detail)) = beacon_analyzer.record_activity(
                                now_secs,
                                &meta.app_path,
                                &ip.to_string(),
                                port,
                                meta.tx_delta,
                            ) {
                                let auto_blocked = settings.auto_block_threats && wfp.is_some();
                                if auto_blocked {
                                    quarantine_apps.insert(meta.app_path.clone());
                                    wfp_dirty = true;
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
                        let auto_blocked = settings.auto_block_threats
                            && wfp.is_some()
                            && can_auto_quarantine_app(&meta.app_path, meta.trust_level);
                        if auto_blocked {
                            quarantine_apps.insert(meta.app_path.clone());
                            wfp_dirty = true;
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
                            let auto_blocked = settings.auto_block_threats
                                && wfp.is_some()
                                && can_auto_quarantine_app(&meta.app_path, meta.trust_level);
                            if auto_blocked {
                                quarantine_apps.insert(meta.app_path.clone());
                                wfp_dirty = true;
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

                    if let Some((target, detail)) = evasion_miner_analyzer.check_direct_ip_c2(
                        now,
                        &meta.app_path,
                        meta.trust_level,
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

                    if let Some(detail) = evasion_miner_analyzer.check_botnet_fanout(
                        now,
                        &meta.app_path,
                        &meta.app_name,
                        meta.trust_level,
                        &meta.remote_endpoints,
                        meta.syn_sent_count,
                    ) {
                        let auto_blocked = settings.auto_block_threats
                            && wfp.is_some()
                            && can_auto_quarantine_app(&meta.app_path, meta.trust_level);
                        if auto_blocked {
                            quarantine_apps.insert(meta.app_path.clone());
                            wfp_dirty = true;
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
                        meta.cpu_percent,
                        meta.high_cpu_streak,
                        meta.rx_bps.saturating_add(meta.tx_bps),
                        &meta.remote_endpoints,
                    ) {
                        let auto_blocked = settings.auto_block_threats
                            && wfp.is_some()
                            && can_auto_quarantine_app(&meta.app_path, meta.trust_level);
                        if auto_blocked {
                            quarantine_apps.insert(meta.app_path.clone());
                            wfp_dirty = true;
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
                    if findings.len() >= 200 {
                        findings.pop_back();
                    }
                    findings.push_front(finding.clone());
                    let _ = event_tx.send(ServerEvent::SecurityFindingRaised { finding });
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
                        if app_rule_map.contains_key(&conn.app_path.to_lowercase()) {
                            continue;
                        }
                        if let Ok(KnownAppState::NewApp) =
                            db.check_or_register_known_app(&conn.app_path, &conn.app_name)
                        {
                            let quarantined = settings.quarantine_unknown && wfp.is_some();
                            if quarantined {
                                quarantine_apps.insert(conn.app_path.clone());
                                wfp_dirty = true;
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

                if wfp_dirty {
                    let opts = make_wfp_opts(settings, &auto_blocked_ips);
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_rules(&rules, &quarantine_apps, &opts, &resolved_domains);
                    }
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
                if refresh_domain_resolutions(&rules, &mut resolved_domains).await {
                    let opts = make_wfp_opts(settings, &auto_blocked_ips);
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_rules(&rules, &quarantine_apps, &opts, &resolved_domains);
                    }
                }
            }

            _ = watchdog_tick.tick() => {
                if config.enable_ui_watchdog && settings.managed_mode {
                    ensure_user_session_ui_running(None);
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
                        && can_auto_quarantine_app(&path, TrustLevel::HighRisk);
                    if auto_blocked {
                        wfp_dirty |= quarantine_apps.insert(path.clone());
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
                    if findings.len() >= 200 {
                        findings.pop_back();
                    }
                    findings.push_front(finding.clone());
                    let _ = event_tx.send(ServerEvent::SecurityFindingRaised { finding });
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
                        && can_auto_quarantine_app(&alert.app_path, TrustLevel::HighRisk);
                    if auto_blocked {
                        wfp_dirty |= quarantine_apps.insert(alert.app_path.clone());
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
                    if findings.len() >= 200 {
                        findings.pop_back();
                    }
                    findings.push_front(finding.clone());
                    let _ = event_tx.send(ServerEvent::SecurityFindingRaised { finding });
                }
                if wfp_dirty {
                    let opts = make_wfp_opts(settings, &auto_blocked_ips);
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_rules(&rules, &quarantine_apps, &opts, &resolved_domains);
                    }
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
                        let _ = tx.send((scan_autoruns_with(&scanner), None));
                    });
                }
            }

            Some((entries, reply_tx)) = autoruns_rx.recv() => {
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
                    if findings.len() >= 200 {
                        findings.pop_back();
                    }
                    findings.push_front(finding.clone());
                    let _ = event_tx.send(ServerEvent::SecurityFindingRaised { finding });
                }
                if let Some(reply) = reply_tx {
                    let _ = reply.send(ServerEvent::AutorunsReport { entries });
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
                        let (history_today, hourly_today) = db
                            .query_history(HistoryWindow::Today, now_unix())
                            .unwrap_or_default();
                        let init = ServerEvent::InitialState {
                            service_mode,
                            alert_mode: settings.alert_mode,
                            quarantine_unknown: settings.quarantine_unknown,
                            lockdown: settings.lockdown,
                            zero_leak_whitelist: settings.zero_leak_whitelist,
                            block_doh_bypass: settings.block_doh_bypass,
                            auto_block_threats: settings.auto_block_threats,
                            managed_mode: settings.managed_mode,
                            client_role: incoming.client_role,
                            storage_mode: config.storage_mode,
                            storage_dir: db_dir.to_string_lossy().to_string(),
                            threat_intel_count: threat_intel.total_count()
                                + file_scanner.indicator_count(),
                            findings: findings.iter().cloned().collect(),
                            rules: rules.clone(),
                            pending_alerts: pending_alerts.clone(),
                            history_today,
                            hourly_today,
                        };
                        if let Some(reply) = incoming.reply_tx {
                            let _ = reply.send(init);
                        }
                    }
                    ClientRequest::SetAppRule {
                        app_path,
                        app_name,
                        action,
                        direction,
                    } => {
                        let res = db.upsert_app_rule_with_lock(
                            &app_path,
                            &app_name,
                            action,
                            direction,
                            is_admin_client,
                        );
                        quarantine_apps.remove(&app_path);
                        let msg = match res {
                            Ok(_) => {
                                rules = db.list_rules().unwrap_or_default();
                                let opts = make_wfp_opts(settings, &auto_blocked_ips);
                                let wfp_note = sync_wfp_status(
                                    &mut wfp,
                                    &rules,
                                    &quarantine_apps,
                                    &opts,
                                    &resolved_domains,
                                );
                                let _ = event_tx.send(ServerEvent::RulesUpdated {
                                    rules: rules.clone(),
                                });
                                (true, format!("{app_name} set to {:?} ({wfp_note})", action))
                            }
                            Err(e) => (false, format!("Database error: {e}")),
                        };
                        send_reply(incoming.reply_tx, msg.0, msg.1);
                    }
                    ClientRequest::RemoveAppRule { app_path } => {
                        let _ = db.remove_app_rule(&app_path);
                        quarantine_apps.remove(&app_path);
                        rules = db.list_rules().unwrap_or_default();
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let note = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &opts,
                            &resolved_domains,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules.clone(),
                        });
                        send_reply(incoming.reply_tx, true, format!("Removed rule ({note})"));
                    }
                    ClientRequest::AddDomainOrIpRule {
                        target,
                        action,
                        direction,
                        note,
                    } => {
                        match db.add_rule_with_lock(&target, action, direction, note, is_admin_client) {
                            Ok(_) => {
                                rules = db.list_rules().unwrap_or_default();
                                if let RuleTarget::Domain { ref domain } = target {
                                    let ips = resolve_domain_ips(domain).await;
                                    resolved_domains.insert(domain.to_lowercase(), ips);
                                }
                                let opts = make_wfp_opts(settings, &auto_blocked_ips);
                                let status = sync_wfp_status(
                                    &mut wfp,
                                    &rules,
                                    &quarantine_apps,
                                    &opts,
                                    &resolved_domains,
                                );
                                let _ = event_tx.send(ServerEvent::RulesUpdated {
                                    rules: rules.clone(),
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
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &opts,
                            &resolved_domains,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules.clone(),
                        });
                        send_reply(incoming.reply_tx, true, format!("Rule updated ({status})"));
                    }
                    ClientRequest::DeleteRule { rule_id } => {
                        let _ = db.delete_rule(rule_id);
                        rules = db.list_rules().unwrap_or_default();
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &opts,
                            &resolved_domains,
                        );
                        let _ = event_tx.send(ServerEvent::RulesUpdated {
                            rules: rules.clone(),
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
                            quarantine_apps.remove(&alert.app_path);
                            if remember {
                                let _ = db.upsert_app_rule_with_lock(
                                    &alert.app_path,
                                    &alert.app_name,
                                    action,
                                    RuleDirection::Both,
                                    is_admin_client,
                                );
                                rules = db.list_rules().unwrap_or_default();
                            } else {
                                let _ = db.set_known_app_decision(
                                    &alert.app_path,
                                    &alert.app_name,
                                    action.as_str(),
                                );
                            }
                            let opts = make_wfp_opts(settings, &auto_blocked_ips);
                            let _ = sync_wfp_status(
                                &mut wfp,
                                &rules,
                                &quarantine_apps,
                                &opts,
                                &resolved_domains,
                            );
                            let _ = event_tx.send(ServerEvent::AlertResolved { alert_id });
                            let _ = event_tx.send(ServerEvent::RulesUpdated {
                                rules: rules.clone(),
                            });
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
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &opts,
                            &resolved_domains,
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
                    } => {
                        settings = ServiceSettings {
                            alert_mode,
                            quarantine_unknown,
                            lockdown,
                            zero_leak_whitelist,
                            block_doh_bypass,
                            auto_block_threats,
                            managed_mode: settings.managed_mode,
                        };
                        let _ = db.set_settings(settings);
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &opts,
                            &resolved_domains,
                        );
                        broadcast_settings(&event_tx, settings);
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!("Protection settings updated ({status})"),
                        );
                    }
                    ClientRequest::SetManagedMode { enabled } => {
                        settings.managed_mode = enabled;
                        let _ = db.set_settings(settings);
                        if enabled {
                            let _ = db.lock_all_existing_rules_as_admin();
                            rules = db.list_rules().unwrap_or_default();
                            let _ = event_tx.send(ServerEvent::RulesUpdated {
                                rules: rules.clone(),
                            });
                        }
                        if wfp.is_some() {
                            drop(wfp.take());
                            wfp = WfpEngine::open(settings.managed_mode).ok();
                        }
                        let opts = make_wfp_opts(settings, &auto_blocked_ips);
                        let status = sync_wfp_status(
                            &mut wfp,
                            &rules,
                            &quarantine_apps,
                            &opts,
                            &resolved_domains,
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
                        emitted_finding_keys.clear();
                        send_reply(incoming.reply_tx, true, "Cleared security findings log".into());
                    }
                    ClientRequest::QueryHistory { window } => {
                        if !usage_acc.is_empty() {
                            let _ = db.flush_usage_batch(&usage_acc.drain());
                        }
                        let (apps, buckets) =
                            db.query_history(window, now_unix()).unwrap_or_default();
                        if let Some(reply) = incoming.reply_tx {
                            let _ = reply.send(ServerEvent::HistoryReport {
                                window,
                                apps,
                                buckets,
                            });
                        }
                    }
                    ClientRequest::PurgeAllWfpFilters => {
                        quarantine_apps.clear();
                        auto_blocked_ips.clear();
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
                        broadcast_settings(&event_tx, settings);
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    ClientRequest::ScanAutoruns => {
                        let tx = autoruns_tx.clone();
                        let reply = incoming.reply_tx;
                        let scanner = file_scanner.clone();
                        autoruns_inflight = true;
                        tokio::task::spawn_blocking(move || {
                            let _ = tx.send((scan_autoruns_with(&scanner), reply));
                        });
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
    auto_blocked_ips: &HashSet<IpAddr>,
) -> WfpProtectionOptions {
    WfpProtectionOptions {
        lockdown: settings.lockdown,
        zero_leak_whitelist: settings.zero_leak_whitelist,
        block_doh_bypass: settings.block_doh_bypass,
        auto_blocked_ips: auto_blocked_ips.iter().copied().collect(),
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
        managed_mode: settings.managed_mode,
    });
}

fn build_app_rule_map(rules: &[firewall_ipc::FirewallRule]) -> HashMap<String, RuleAction> {
    let mut map = HashMap::new();
    for rule in rules {
        if rule.enabled {
            if let RuleTarget::App { ref app_path } = rule.target {
                map.insert(app_path.to_lowercase(), rule.action);
            }
        }
    }
    map
}

fn sync_wfp_status(
    wfp: &mut Option<WfpEngine>,
    rules: &[firewall_ipc::FirewallRule],
    quarantine_apps: &HashSet<String>,
    options: &WfpProtectionOptions,
    resolved_domains: &HashMap<String, Vec<IpAddr>>,
) -> String {
    match wfp {
        Some(engine) => {
            match engine.sync_rules(rules, quarantine_apps, options, resolved_domains) {
                Ok(n) => format!("WFP active: {n} filters"),
                Err(e) => format!("WFP sync error: {e}"),
            }
        }
        None => "Saved to DB (elevate service for WFP blocking)".to_string(),
    }
}

fn can_auto_quarantine_app(app_path: &str, trust: TrustLevel) -> bool {
    let lower = app_path.to_lowercase();
    if lower.is_empty()
        || lower == "system"
        || lower == "system idle process"
        || lower == "lan / arp"
        || lower.starts_with("pid:")
    {
        return false;
    }
    if trust == TrustLevel::SystemTrusted && lower.starts_with(r"c:\windows\") {
        return false;
    }
    true
}

fn send_reply(reply_tx: Option<mpsc::UnboundedSender<ServerEvent>>, ok: bool, message: String) {
    if let Some(tx) = reply_tx {
        let _ = tx.send(ServerEvent::OperationResult { ok, message });
    }
}

async fn refresh_domain_resolutions(
    rules: &[firewall_ipc::FirewallRule],
    cache: &mut HashMap<String, Vec<IpAddr>>,
) -> bool {
    let mut changed = false;
    for rule in rules.iter().filter(|r| r.enabled) {
        if let RuleTarget::Domain { ref domain } = rule.target {
            let key = domain.to_lowercase();
            let ips = resolve_domain_ips(&key).await;
            if cache.get(&key) != Some(&ips) {
                cache.insert(key, ips);
                changed = true;
            }
        }
    }
    changed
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
}
