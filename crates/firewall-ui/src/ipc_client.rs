use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    decode_frame, encode_frame, ClientRequest, ClientRole, HistoryWindow, RuleAction, RuleTarget,
    SecurityFinding, SecurityFindingKind, ServerEvent, ServiceMode, TrustLevel, DEFAULT_PIPE_NAME,
};
use firewall_service::behavior::TrafficAnomalyAnalyzer;
use firewall_service::db::{now_unix, FirewallDb, UsageAccumulator};
use firewall_service::filescan::FileScanner;
use firewall_service::intrusion::{
    ArpSpoofDetector, C2EvasionAndMinerAnalyzer, HomographAnalyzer, InboundAttackDetector,
    ListenerExposureAnalyzer,
};
use firewall_service::managed::is_current_process_elevated_admin;
use firewall_service::monitor::NetworkMonitor;
use firewall_service::sysres::{terminate_process, ProcessMonitor};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::sync::mpsc;
use windows::core::{w, PCWSTR};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Trigger a Windows UAC elevation prompt (`runas`) to start the sibling
/// `tete-service.exe --daemon` with Administrator privileges for WFP + ETW.
pub fn launch_elevated_service() -> Result<(), String> {
    let ui_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let svc_exe = ui_exe
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("tete-service.exe");
    if !svc_exe.exists() {
        return Err(format!(
            "Could not locate {} next to UI executable",
            svc_exe.display()
        ));
    }
    let (db_path, _) = FirewallDb::default_db_location();
    let path_w = to_wide(&svc_exe.to_string_lossy());
    let args_w = to_wide(&format!("--daemon --db \"{}\"", db_path.display()));
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation cancelled or failed (code {:?})",
            rc.0
        ))
    }
}

/// Launch an elevated Administrator console instance of `tete.exe --admin-console`
/// via Windows UAC so an Admin can manage rules/shields directly on a Standard User's desktop.
pub fn launch_admin_ui_console() -> Result<(), String> {
    let ui_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let path_w = to_wide(&ui_exe.to_string_lossy());
    let args_w = to_wide("--admin-console");
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation cancelled or denied (code {:?})",
            rc.0
        ))
    }
}

/// Trigger elevated Admin Managed PC deployment (`tete-service.exe --install-managed`).
pub fn launch_managed_installer() -> Result<(), String> {
    let ui_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let svc_exe = ui_exe
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("tete-service.exe");
    if !svc_exe.exists() {
        return Err(format!(
            "Could not locate {} next to UI executable",
            svc_exe.display()
        ));
    }
    let path_w = to_wide(&svc_exe.to_string_lossy());
    let args_w = to_wide("--install-managed");
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        )
    };
    if (rc.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation cancelled or failed (code {:?})",
            rc.0
        ))
    }
}

/// Spawn the background IPC client runtime.
///
/// Connects to `\\.\pipe\TeteV1` when the elevated service is running.
/// While disconnected, automatically runs a local unprivileged IP Helper + SQLite WAL
/// fallback monitor so the UI is immediately live and responsive even without Admin.
pub fn spawn_backend_bridge(
    on_event: impl Fn(ServerEvent) + Send + Sync + 'static,
) -> mpsc::UnboundedSender<ClientRequest> {
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<ClientRequest>();

    std::thread::Builder::new()
        .name("tete-ipc-client".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("ui tokio runtime");

            rt.block_on(async move {
                let (local_db_path, local_storage_mode) = FirewallDb::default_db_location();
                let local_storage_dir = local_db_path
                    .parent()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let mut local_db = FirewallDb::open(&local_db_path).ok();
                let mut local_monitor = NetworkMonitor::new();
                let mut local_acc = UsageAccumulator::default();
                let mut local_traffic = TrafficAnomalyAnalyzer::default();
                let mut local_arp = ArpSpoofDetector::default();
                let mut local_inbound = InboundAttackDetector::default();
                let mut local_listener = ListenerExposureAnalyzer::default();
                let mut local_homograph = HomographAnalyzer::default();
                let mut local_c2_miner = C2EvasionAndMinerAnalyzer::default();
                // Same offline hash/YARA-lite feeds as the service (read from the local data dir).
                let local_scanner = local_db_path
                    .parent()
                    .map(FileScanner::load)
                    .unwrap_or_else(FileScanner::builtin);
                let mut local_proc = ProcessMonitor::with_scanner(local_scanner.clone());
                let mut last_proc_sample = tokio::time::Instant::now() - Duration::from_secs(10);
                let mut local_emitted: HashSet<(String, SecurityFindingKind, String)> =
                    HashSet::new();
                let mut local_finding_id: u64 = 10_000;
                let mut last_flush = tokio::time::Instant::now();

                loop {
                    match ClientOptions::new().open(DEFAULT_PIPE_NAME) {
                        Ok(pipe) => {
                            let (read_half, mut write_half) = tokio::io::split(pipe);
                            let mut reader = BufReader::new(read_half);
                            let _ = write_half
                                .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
                                .await;

                            let mut line = String::new();
                            loop {
                                line.clear();
                                tokio::select! {
                                    res = reader.read_line(&mut line) => {
                                        match res {
                                            Ok(0) | Err(_) => break,
                                            Ok(_) => {
                                                if let Ok(ev) = decode_frame::<ServerEvent>(&line) {
                                                    on_event(ev);
                                                }
                                            }
                                        }
                                    }
                                    Some(req) = req_rx.recv() => {
                                        if let Ok(bytes) = encode_frame(&req) {
                                            if write_half.write_all(&bytes).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            // Unprivileged local fallback mode until the elevated service comes online.
                            if let Some(ref db) = local_db {
                                let settings = db.get_settings().unwrap_or_default();
                                let rules = db.list_rules().unwrap_or_default();
                                let (hist, hourly) = db
                                    .query_history(HistoryWindow::Today, now_unix())
                                    .unwrap_or_default();
                                on_event(ServerEvent::InitialState {
                                    service_mode: ServiceMode::UnprivilegedFallback,
                                    alert_mode: settings.alert_mode,
                                    quarantine_unknown: settings.quarantine_unknown,
                                    lockdown: settings.lockdown,
                                    zero_leak_whitelist: settings.zero_leak_whitelist,
                                    block_doh_bypass: settings.block_doh_bypass,
                                    auto_block_threats: settings.auto_block_threats,
                                    managed_mode: settings.managed_mode,
                                    client_role: if is_current_process_elevated_admin() {
                                        ClientRole::Admin
                                    } else {
                                        ClientRole::StandardUser
                                    },
                                    storage_mode: local_storage_mode,
                                    storage_dir: local_storage_dir.clone(),
                                    threat_intel_count: 10,
                                    findings: Vec::new(),
                                    rules,
                                    pending_alerts: Vec::new(),
                                    history_today: hist,
                                    hourly_today: hourly,
                                });
                            }

                            // Run 3 fallback ticks (~1.5s) while handling local UI requests, then retry pipe.
                            for _ in 0..3 {
                                while let Ok(req) = req_rx.try_recv() {
                                    handle_local_fallback_request(
                                        req,
                                        &local_scanner,
                                        &mut local_db,
                                        &mut local_acc,
                                        &on_event,
                                    );
                                }

                                let now = now_unix();
                                let mut app_rules: HashMap<String, RuleAction> = HashMap::new();
                                if let Some(ref db) = local_db {
                                    if let Ok(rules) = db.list_rules() {
                                        for r in rules.into_iter().filter(|r| r.enabled) {
                                            if let RuleTarget::App { app_path } = r.target {
                                                app_rules.insert(app_path.to_lowercase(), r.action);
                                            }
                                        }
                                    }
                                }

                                let mut tick = local_monitor.sample(None, &app_rules, now);
                                for (path, name, rx_d, tx_d, conns) in &tick.app_byte_deltas {
                                    local_acc.record(now, path, name, *rx_d, *tx_d, *conns);
                                }

                                if last_proc_sample.elapsed() >= Duration::from_secs(2) {
                                    last_proc_sample = tokio::time::Instant::now();
                                    let mut sockets: HashMap<u32, u32> = HashMap::new();
                                    for s in &tick.raw_sockets {
                                        *sockets.entry(s.pid).or_default() += 1;
                                    }
                                    let ps = local_proc.sample(&sockets);
                                    for alert in ps.alerts {
                                        let key = (
                                            alert.app_path.to_lowercase(),
                                            alert.kind,
                                            format!("{}:{}", alert.pid, alert.target),
                                        );
                                        if !local_emitted.insert(key) {
                                            continue;
                                        }
                                        on_event(ServerEvent::SecurityFindingRaised {
                                            finding: SecurityFinding {
                                                id: local_finding_id,
                                                timestamp_unix: now,
                                                kind: alert.kind,
                                                severity: alert.severity,
                                                app_path: alert.app_path,
                                                app_name: alert.app_name,
                                                pid: alert.pid,
                                                target: alert.target,
                                                detail: alert.detail,
                                                auto_blocked: false,
                                            },
                                        });
                                        local_finding_id += 1;
                                    }
                                    on_event(ServerEvent::ProcessTick {
                                        system: ps.system,
                                        processes: ps.processes,
                                    });
                                }

                                // Run unprivileged User-Mode attack-risk & behavioral detectors so Monitor Mode shows live warnings too.
                                let mut local_findings: Vec<SecurityFinding> = Vec::new();
                                for (target, detail) in local_arp.poll_host_arp(now) {
                                    local_findings.push(SecurityFinding {
                                        id: local_finding_id,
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
                                    local_finding_id += 1;
                                }
                                for alert in local_inbound.inspect_sockets(now, &tick.raw_sockets) {
                                    let (vp, vn) = local_monitor.resolve_process(alert.victim_pid);
                                    local_findings.push(SecurityFinding {
                                        id: local_finding_id,
                                        timestamp_unix: now,
                                        kind: SecurityFindingKind::InboundAttack,
                                        severity: TrustLevel::HighRisk,
                                        app_path: vp,
                                        app_name: vn,
                                        pid: alert.victim_pid,
                                        target: alert.target_summary,
                                        detail: alert.detail,
                                        auto_blocked: false,
                                    });
                                    local_finding_id += 1;
                                }
                                let mut app_by_pid: HashMap<u32, (String, String, TrustLevel)> =
                                    HashMap::with_capacity(tick.app_forensics.len());
                                for meta in &tick.app_forensics {
                                    app_by_pid.insert(
                                        meta.primary_pid,
                                        (
                                            meta.app_path.clone(),
                                            meta.app_name.clone(),
                                            meta.trust_level,
                                        ),
                                    );
                                }
                                for la in local_listener.inspect_wildcard_listeners(
                                    now,
                                    &tick.raw_sockets,
                                    &app_by_pid,
                                ) {
                                    local_findings.push(SecurityFinding {
                                        id: local_finding_id,
                                        timestamp_unix: now,
                                        kind: SecurityFindingKind::SuspiciousListener,
                                        severity: la.severity,
                                        app_path: la.app_path,
                                        app_name: la.app_name,
                                        pid: la.pid,
                                        target: la.target,
                                        detail: la.detail,
                                        auto_blocked: false,
                                    });
                                    local_finding_id += 1;
                                }
                                for meta in &tick.app_forensics {
                                    for (kind, opt_reason) in [
                                        (SecurityFindingKind::DllSideLoading, &meta.dll_sideload),
                                        (
                                            SecurityFindingKind::SuspiciousLineage,
                                            &meta.suspicious_lineage,
                                        ),
                                        (
                                            SecurityFindingKind::UnbackedRwxMemory,
                                            &meta.unbacked_rwx,
                                        ),
                                        (
                                            SecurityFindingKind::SuspiciousCommandLine,
                                            &meta.suspicious_cmdline,
                                        ),
                                    ] {
                                        if let Some(reason) = opt_reason {
                                            let key = (
                                                meta.app_path.to_lowercase(),
                                                kind,
                                                meta.primary_pid.to_string(),
                                            );
                                            if local_emitted.insert(key) {
                                                local_findings.push(SecurityFinding {
                                                    id: local_finding_id,
                                                    timestamp_unix: now,
                                                    kind,
                                                    severity: TrustLevel::HighRisk,
                                                    app_path: meta.app_path.clone(),
                                                    app_name: meta.app_name.clone(),
                                                    pid: meta.primary_pid,
                                                    target: meta.app_name.clone(),
                                                    detail: reason.clone(),
                                                    auto_blocked: false,
                                                });
                                                local_finding_id += 1;
                                            }
                                        }
                                    }
                                    if let Some(detail) = local_traffic.check_exfiltration(
                                        now,
                                        &meta.app_path,
                                        meta.rx_delta,
                                        meta.tx_delta,
                                        meta.tx_bps,
                                    ) {
                                        local_findings.push(SecurityFinding {
                                            id: local_finding_id,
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
                                        local_finding_id += 1;
                                    }
                                    if let Some(detail) = local_traffic.check_lan_scan(
                                        now,
                                        &meta.app_path,
                                        &meta.remote_endpoints,
                                    ) {
                                        local_findings.push(SecurityFinding {
                                            id: local_finding_id,
                                            timestamp_unix: now,
                                            kind: SecurityFindingKind::LanPortScan,
                                            severity: TrustLevel::HighRisk,
                                            app_path: meta.app_path.clone(),
                                            app_name: meta.app_name.clone(),
                                            pid: meta.primary_pid,
                                            target: "RFC1918 LAN".into(),
                                            detail,
                                            auto_blocked: false,
                                        });
                                        local_finding_id += 1;
                                    }
                                    for host in &meta.resolved_hostnames {
                                        if let Some((sev, detail)) = local_homograph.inspect_domain(
                                            now,
                                            meta.primary_pid,
                                            host,
                                        ) {
                                            local_findings.push(SecurityFinding {
                                                id: local_finding_id,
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
                                            local_finding_id += 1;
                                        }
                                        if let Some(detail) = local_c2_miner.check_mining_domain(
                                            now,
                                            &meta.app_path,
                                            host,
                                        ) {
                                            local_findings.push(SecurityFinding {
                                                id: local_finding_id,
                                                timestamp_unix: now,
                                                kind: SecurityFindingKind::Cryptomining,
                                                severity: TrustLevel::HighRisk,
                                                app_path: meta.app_path.clone(),
                                                app_name: meta.app_name.clone(),
                                                pid: meta.primary_pid,
                                                target: host.clone(),
                                                detail,
                                                auto_blocked: false,
                                            });
                                            local_finding_id += 1;
                                        }
                                    }
                                    if let Some((target, detail)) = local_c2_miner
                                        .check_direct_ip_c2(
                                            now,
                                            &meta.app_path,
                                            meta.trust_level,
                                            &meta.unattributed_public_tcp,
                                        )
                                    {
                                        local_findings.push(SecurityFinding {
                                            id: local_finding_id,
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
                                        local_finding_id += 1;
                                    }
                                    if let Some(detail) = local_c2_miner.check_botnet_fanout(
                                        now,
                                        &meta.app_path,
                                        &meta.app_name,
                                        meta.trust_level,
                                        &meta.remote_endpoints,
                                        meta.syn_sent_count,
                                    ) {
                                        local_findings.push(SecurityFinding {
                                            id: local_finding_id,
                                            timestamp_unix: now,
                                            kind: SecurityFindingKind::BotnetFanout,
                                            severity: TrustLevel::HighRisk,
                                            app_path: meta.app_path.clone(),
                                            app_name: meta.app_name.clone(),
                                            pid: meta.primary_pid,
                                            target: meta.app_name.clone(),
                                            detail,
                                            auto_blocked: false,
                                        });
                                        local_finding_id += 1;
                                    }
                                    if let Some((target, detail)) = local_c2_miner
                                        .check_process_cryptomining(
                                            now,
                                            &meta.app_path,
                                            meta.trust_level,
                                            meta.cpu_percent,
                                            meta.high_cpu_streak,
                                            meta.rx_bps.saturating_add(meta.tx_bps),
                                            &meta.remote_endpoints,
                                        )
                                    {
                                        local_findings.push(SecurityFinding {
                                            id: local_finding_id,
                                            timestamp_unix: now,
                                            kind: SecurityFindingKind::Cryptomining,
                                            severity: TrustLevel::HighRisk,
                                            app_path: meta.app_path.clone(),
                                            app_name: meta.app_name.clone(),
                                            pid: meta.primary_pid,
                                            target,
                                            detail,
                                            auto_blocked: false,
                                        });
                                        local_finding_id += 1;
                                    }
                                }
                                for finding in local_findings {
                                    if let Some(row) = tick.active_apps.iter_mut().find(|a| {
                                        a.app_path.eq_ignore_ascii_case(&finding.app_path)
                                    }) {
                                        if !row.active_findings.contains(&finding.kind) {
                                            row.active_findings.push(finding.kind);
                                        }
                                        if finding.severity.severity_rank()
                                            > row.trust_level.severity_rank()
                                        {
                                            row.trust_level = finding.severity;
                                        }
                                    }
                                    on_event(ServerEvent::SecurityFindingRaised { finding });
                                }
                                if last_flush.elapsed() >= Duration::from_secs(5) {
                                    if let Some(ref mut db) = local_db {
                                        let _ = db.flush_usage_batch(&local_acc.drain());
                                    }
                                    last_flush = tokio::time::Instant::now();
                                }

                                let ts_ms = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0);
                                on_event(ServerEvent::TelemetryTick {
                                    timestamp_ms: ts_ms,
                                    total_rx_bps: tick.total_rx_bps,
                                    total_tx_bps: tick.total_tx_bps,
                                    active_apps: tick.active_apps,
                                    connections: tick.connections,
                                });

                                tokio::time::sleep(Duration::from_millis(500)).await;
                            }
                        }
                    }
                }
            });
        })
        .expect("spawn ipc client thread");

    req_tx
}

fn handle_local_fallback_request(
    req: ClientRequest,
    scanner: &FileScanner,
    local_db: &mut Option<FirewallDb>,
    local_acc: &mut UsageAccumulator,
    on_event: &impl Fn(ServerEvent),
) {
    // Process & persistence tools work without the database (read-only scans, own-token kill).
    match req {
        ClientRequest::ScanAutoruns => {
            let entries = tokio::task::block_in_place(|| {
                firewall_service::autoruns::scan_autoruns_with(scanner)
            });
            on_event(ServerEvent::AutorunsReport { entries });
            return;
        }
        ClientRequest::ImportThreatFeed {
            ref indicators_text,
        } if firewall_service::filescan::looks_like_yara(indicators_text)
            || indicators_text
                .lines()
                .any(|l| firewall_service::filescan::parse_hash_line(l).is_some()) =>
        {
            let s = tokio::task::block_in_place(|| scanner.import_text(indicators_text, true));
            let total = scanner.indicator_count();
            on_event(ServerEvent::ThreatIntelUpdated {
                total_indicators: total,
            });
            let (ok, message) =
                firewall_service::engine::import_feed_message(s.was_yara, 0, &s, total);
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::UpdateMalwareFeed { ref auth_key } => {
            let res = match scanner.feed_dir() {
                Some(dir) => tokio::task::block_in_place(|| {
                    firewall_service::feeds::update_malwarebazaar(scanner, dir, auth_key.as_deref())
                }),
                None => Err("No local data directory for threat feeds".to_string()),
            };
            on_event(ServerEvent::ThreatIntelUpdated {
                total_indicators: scanner.indicator_count(),
            });
            let (ok, message) = match res {
                Ok(m) => (true, m),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::UpdateRulePack => {
            let res = match scanner.feed_dir() {
                Some(dir) => tokio::task::block_in_place(|| {
                    firewall_service::feeds::update_rule_pack(scanner, dir)
                }),
                None => Err("No local data directory for threat feeds".to_string()),
            };
            on_event(ServerEvent::ThreatIntelUpdated {
                total_indicators: scanner.indicator_count(),
            });
            let (ok, message) = match res {
                Ok(m) => (true, m),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::TerminateProcess { pid, create_time } => {
            let (ok, message) = match terminate_process(pid, create_time) {
                Ok(m) => (true, m),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        _ => {}
    }
    let Some(db) = local_db.as_mut() else {
        return;
    };
    match req {
        ClientRequest::SetAppRule {
            app_path,
            app_name,
            action,
            direction,
        } => {
            let _ = db.upsert_app_rule(&app_path, &app_name, action, direction);
            let rules = db.list_rules().unwrap_or_default();
            on_event(ServerEvent::RulesUpdated { rules });
            on_event(ServerEvent::OperationResult {
                ok: true,
                message: format!(
                    "Saved {:?} rule for {app_name} — click 'Elevate WFP Service' to enforce",
                    action
                ),
            });
        }
        ClientRequest::AddDomainOrIpRule {
            target,
            action,
            direction,
            note,
        } => {
            let _ = db.add_rule(&target, action, direction, note);
            let rules = db.list_rules().unwrap_or_default();
            on_event(ServerEvent::RulesUpdated { rules });
            on_event(ServerEvent::OperationResult {
                ok: true,
                message: "Rule saved locally — click 'Elevate WFP Service' to enforce in WFP"
                    .into(),
            });
        }
        ClientRequest::ToggleRule { rule_id, enabled } => {
            let _ = db.toggle_rule(rule_id, enabled);
            let rules = db.list_rules().unwrap_or_default();
            on_event(ServerEvent::RulesUpdated { rules });
        }
        ClientRequest::DeleteRule { rule_id } => {
            let _ = db.delete_rule(rule_id);
            let rules = db.list_rules().unwrap_or_default();
            on_event(ServerEvent::RulesUpdated { rules });
        }
        ClientRequest::QueryHistory { window } => {
            if !local_acc.is_empty() {
                let _ = db.flush_usage_batch(&local_acc.drain());
            }
            let (apps, buckets) = db.query_history(window, now_unix()).unwrap_or_default();
            on_event(ServerEvent::HistoryReport {
                window,
                apps,
                buckets,
            });
        }
        ClientRequest::PurgeAllWfpFilters => {
            let _ = db.clear_all_rules();
            on_event(ServerEvent::RulesUpdated { rules: vec![] });
            on_event(ServerEvent::OperationResult {
                ok: true,
                message: "Cleared local rules (WFP inactive in unprivileged mode)".into(),
            });
        }
        _ => {}
    }
}
