use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    decode_frame, encode_frame, ClientRequest, ClientRole, HistoryWindow, RuleAction, RuleTarget,
    SecurityFinding, SecurityFindingKind, ServerEvent, ServiceMode, StorageMode, TrustLevel,
};
use tete_core::behavior::TrafficAnomalyAnalyzer;
use tete_core::db::{now_unix, FirewallDb, UsageAccumulator};
use tete_core::filescan::FileScanner;
use tete_core::intrusion::{
    ArpSpoofDetector, C2EvasionAndMinerAnalyzer, HomographAnalyzer, InboundAttackDetector,
    ListenerExposureAnalyzer, SignedRmmTunnelDetector,
};
use tete_core::path_util::path_match_key;
use tete_core::platform::{HostPlatform, PersistenceScanner, PlatformBundle, TelemetrySource};
use tete_core::threat_intel::ThreatIntelStore;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::platform::LocalProcessSampler;
pub use crate::platform::{
    launch_admin_ui_console, launch_elevated_service, launch_managed_installer,
    launch_personal_installer,
};

/// Maximum ServerEvent NDJSON frame accepted by UI client (16 MiB).
const MAX_SERVER_FRAME_BYTES: usize = 16 * 1024 * 1024;

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    if out.capacity() > 64 * 1024 {
        out.shrink_to(64 * 1024);
    }
    let mut raw: Vec<u8> = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if raw.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC frame exceeds maximum allowed size",
                ));
            }
            raw.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        }
        if raw.len().saturating_add(chunk.len()) > max_bytes {
            let len = chunk.len();
            reader.consume(len);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC frame exceeds maximum allowed size",
            ));
        }
        raw.extend_from_slice(chunk);
        let len = chunk.len();
        reader.consume(len);
    }
    if raw.is_empty() {
        return Ok(0);
    }
    let text = std::str::from_utf8(&raw).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid UTF-8 in IPC frame: {e}"),
        )
    })?;
    out.push_str(text);
    Ok(raw.len())
}

/// Lazily initialized unprivileged fallback engine; allocated ONLY when the elevated
/// service IPC endpoint is unavailable and dropped immediately upon connection.
struct FallbackEngine {
    storage_mode: StorageMode,
    storage_dir: String,
    db: Option<FirewallDb>,
    threat_intel: ThreatIntelStore,
    scanner: FileScanner,
    host: Arc<dyn HostPlatform>,
    telemetry: Box<dyn TelemetrySource>,
    persistence: Arc<dyn PersistenceScanner>,
    acc: UsageAccumulator,
    traffic: TrafficAnomalyAnalyzer,
    arp: ArpSpoofDetector,
    inbound: InboundAttackDetector,
    listener: ListenerExposureAnalyzer,
    homograph: HomographAnalyzer,
    c2_miner: C2EvasionAndMinerAnalyzer,
    rmm_detector: SignedRmmTunnelDetector,
    monitor_signed_apps: bool,
    proc: LocalProcessSampler,
    last_proc_sample: tokio::time::Instant,
    last_flush: tokio::time::Instant,
    last_prune: tokio::time::Instant,
    local_emitted: HashSet<(String, SecurityFindingKind, String)>,
    local_findings: VecDeque<SecurityFinding>,
    local_finding_id: u64,
}

impl FallbackEngine {
    fn new() -> Self {
        crate::platform::init_platform_hooks();
        let PlatformBundle {
            host,
            telemetry,
            persistence,
            ..
        } = crate::platform::build_local_platform_bundle();
        let (local_db_path, storage_mode) = FirewallDb::default_db_location();
        let db_dir = local_db_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let storage_dir = db_dir.to_string_lossy().to_string();
        let db = FirewallDb::open(&local_db_path).ok();
        let threat_intel = ThreatIntelStore::load_default(&db_dir);
        let scanner = FileScanner::load(&db_dir);
        let monitor_signed_apps = db
            .as_ref()
            .and_then(|d| d.get_settings().ok())
            .map(|s| s.monitor_signed_apps)
            .unwrap_or(true);
        scanner.set_monitor_signed_apps(monitor_signed_apps);
        let proc = LocalProcessSampler::with_scanner(scanner.clone());
        let now = tokio::time::Instant::now();
        Self {
            storage_mode,
            storage_dir,
            db,
            threat_intel,
            scanner,
            host,
            telemetry,
            persistence,
            acc: UsageAccumulator::default(),
            traffic: TrafficAnomalyAnalyzer::default(),
            arp: ArpSpoofDetector::default(),
            inbound: InboundAttackDetector::default(),
            listener: ListenerExposureAnalyzer::default(),
            homograph: HomographAnalyzer::default(),
            c2_miner: C2EvasionAndMinerAnalyzer::default(),
            rmm_detector: SignedRmmTunnelDetector::default(),
            monitor_signed_apps,
            proc,
            last_proc_sample: now - Duration::from_secs(10),
            last_flush: now,
            last_prune: now,
            local_emitted: HashSet::new(),
            local_findings: VecDeque::with_capacity(200),
            local_finding_id: 10_000,
        }
    }

    fn flush_before_drop(&mut self) {
        if !self.acc.is_empty() {
            if let Some(ref mut db) = self.db {
                let _ = db.flush_usage_batch(&self.acc.drain());
            }
        }
    }

    fn record_finding(&mut self, finding: SecurityFinding) {
        if self.local_findings.len() >= 200 {
            self.local_findings.pop_back();
        }
        self.local_findings.push_front(finding);
    }

    fn total_indicators(&self) -> usize {
        self.threat_intel.total_count() + self.scanner.indicator_count()
    }
}

/// Spawn the background IPC client runtime.
///
/// Connects to `\\.\pipe\TeteV1` when the elevated service is running.
/// While disconnected, lazily spins up a local unprivileged IP Helper + SQLite WAL
/// fallback monitor and releases it as soon as the elevated service connects.
pub fn spawn_backend_bridge(
    on_event: impl Fn(ServerEvent) + Send + Sync + 'static,
) -> mpsc::UnboundedSender<ClientRequest> {
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<ClientRequest>();

    std::thread::Builder::new()
        .name("tete-ipc-client".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("ui tokio runtime");

            rt.block_on(async move {
                let mut fallback: Option<FallbackEngine> = None;
                let mut in_fallback = false;
                let mut pending_req: Option<ClientRequest> = None;

                loop {
                    match crate::platform::open_verified_service_pipe() {
                        Ok(pipe) => {
                            if let Some(mut fb) = fallback.take() {
                                fb.flush_before_drop();
                            }
                            in_fallback = false;

                            let (read_half, mut write_half) = tokio::io::split(pipe);
                            let mut reader = BufReader::new(read_half);
                            if write_half
                                .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
                                .await
                                .is_err()
                            {
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                continue;
                            }

                            // Replay any request that failed right as the previous pipe disconnected.
                            if let Some(req) = pending_req.take() {
                                if let Ok(bytes) = encode_frame(&req) {
                                    if write_half.write_all(&bytes).await.is_err() {
                                        pending_req = Some(req);
                                        continue;
                                    }
                                }
                            }

                            let mut line = String::new();
                            loop {
                                tokio::select! {
                                    res = read_bounded_line(&mut reader, &mut line, MAX_SERVER_FRAME_BYTES) => {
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
                                                pending_req = Some(req);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            // Unprivileged local fallback mode until the elevated service comes online.
                            let fb = fallback.get_or_insert_with(FallbackEngine::new);
                            if !in_fallback {
                                in_fallback = true;
                                if let Some(ref db) = fb.db {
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
                                        auto_block_heuristics: settings.auto_block_heuristics,
                                        monitor_signed_apps: settings.monitor_signed_apps,
                                        network_profile: settings.network_profile,
                                        security_profile: settings.security_profile,
                                        os_capabilities: fb.host.os_capabilities(),
                                        hardening_status: Box::new(
                                            fb.host
                                                .hardening_status(std::path::Path::new(&fb.storage_dir)),
                                        ),
                                        learning_mode_until: settings.learning_mode_until,
                                        managed_mode: settings.managed_mode,
                                        client_role: if fb.host.is_elevated() {
                                            ClientRole::Admin
                                        } else {
                                            ClientRole::StandardUser
                                        },
                                        storage_mode: fb.storage_mode,
                                        storage_dir: fb.storage_dir.clone(),
                                        threat_intel_count: fb.total_indicators(),
                                        findings: fb.local_findings.iter().cloned().collect(),
                                        exclusions: db.list_exclusions().unwrap_or_default(),
                                        recent_drops: Vec::new(),
                                        quarantined_apps: Vec::new(),
                                        auto_blocked_ips: Vec::new(),
                                        rules,
                                        pending_alerts: Vec::new(),
                                        history_today: hist,
                                        hourly_today: hourly,
                                    });
                                }
                            }

                            // Run 3 fallback ticks (~1.5s) while handling local UI requests, then retry pipe.
                            for _ in 0..3 {
                                if let Some(req) = pending_req.take() {
                                    handle_local_fallback_request(req, fb, &on_event).await;
                                }
                                while let Ok(req) = req_rx.try_recv() {
                                    handle_local_fallback_request(req, fb, &on_event).await;
                                }

                                let now = now_unix();
                                let mut app_rules: HashMap<String, RuleAction> = HashMap::new();
                                if let Some(ref db) = fb.db {
                                    if let Ok(rules) = db.list_rules() {
                                        for r in rules.into_iter().filter(|r| r.enabled) {
                                            if let RuleTarget::App { app_path } = r.target {
                                                app_rules
                                                    .entry(path_match_key(&app_path))
                                                    .or_insert(r.action);
                                            }
                                        }
                                    }
                                }

                                let mut tick = fb.telemetry.sample_network(&app_rules, now);
                                for (path, name, rx_d, tx_d, conns) in &tick.app_byte_deltas {
                                    fb.acc.record(now, path, name, *rx_d, *tx_d, *conns);
                                }

                                if fb.last_proc_sample.elapsed() >= Duration::from_secs(2) {
                                    fb.last_proc_sample = tokio::time::Instant::now();
                                    let mut sockets: HashMap<u32, u32> = HashMap::new();
                                    for s in &tick.raw_sockets {
                                        *sockets.entry(s.pid).or_default() += 1;
                                    }
                                    let ps = fb.proc.sample(&sockets);
                                    for alert in ps.alerts {
                                        let key = (
                                            alert.app_path.to_lowercase(),
                                            alert.kind,
                                            format!("{}:{}", alert.pid, alert.target),
                                        );
                                        if !fb.local_emitted.insert(key) {
                                            continue;
                                        }
                                        let finding = SecurityFinding {
                                            id: fb.local_finding_id,
                                            timestamp_unix: now,
                                            kind: alert.kind,
                                            severity: alert.severity,
                                            app_path: alert.app_path,
                                            app_name: alert.app_name,
                                            pid: alert.pid,
                                            target: alert.target,
                                            detail: alert.detail,
                                            auto_blocked: false,
                                        };
                                        fb.local_finding_id += 1;
                                        fb.record_finding(finding.clone());
                                        on_event(ServerEvent::SecurityFindingRaised { finding });
                                    }
                                    on_event(ServerEvent::ProcessTick {
                                        system: ps.system,
                                        processes: ps.processes,
                                    });
                                }

                                // Run unprivileged User-Mode attack-risk & behavioral detectors so Monitor Mode shows live warnings too.
                                let mut new_findings: Vec<SecurityFinding> = Vec::new();
                                for (target, detail) in fb
                                    .arp
                                    .poll_with(now, || fb.host.collect_arp_and_gateways())
                                {
                                    new_findings.push(SecurityFinding {
                                        id: fb.local_finding_id,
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
                                    fb.local_finding_id += 1;
                                }
                                for alert in fb.inbound.inspect_sockets(now, &tick.raw_sockets) {
                                    let (vp, vn) = fb.telemetry.resolve_process(alert.victim_pid);
                                    new_findings.push(SecurityFinding {
                                        id: fb.local_finding_id,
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
                                    fb.local_finding_id += 1;
                                }
                                let mut app_by_pid: HashMap<u32, (String, String, TrustLevel)> =
                                    HashMap::with_capacity(tick.app_forensics.len());
                                for meta in &tick.app_forensics {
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
                                for la in fb.listener.inspect_wildcard_listeners(
                                    now,
                                    &tick.raw_sockets,
                                    &app_by_pid,
                                ) {
                                    new_findings.push(SecurityFinding {
                                        id: fb.local_finding_id,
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
                                    fb.local_finding_id += 1;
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
                                            if fb.local_emitted.insert(key) {
                                                new_findings.push(SecurityFinding {
                                                    id: fb.local_finding_id,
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
                                                fb.local_finding_id += 1;
                                            }
                                        }
                                    }
                                    if let Some(detail) = fb.traffic.check_exfiltration(
                                        now,
                                        &meta.app_path,
                                        meta.rx_delta,
                                        meta.tx_delta,
                                        meta.tx_bps,
                                    ) {
                                        new_findings.push(SecurityFinding {
                                            id: fb.local_finding_id,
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
                                        fb.local_finding_id += 1;
                                    }
                                    if let Some(detail) = fb.traffic.check_lan_scan(
                                        now,
                                        &meta.app_path,
                                        &meta.remote_endpoints,
                                    ) {
                                        new_findings.push(SecurityFinding {
                                            id: fb.local_finding_id,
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
                                        fb.local_finding_id += 1;
                                    }
                                    for host in &meta.resolved_hostnames {
                                        if let Some((sev, detail)) = fb.homograph.inspect_domain(
                                            now,
                                            meta.primary_pid,
                                            host,
                                        ) {
                                            new_findings.push(SecurityFinding {
                                                id: fb.local_finding_id,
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
                                            fb.local_finding_id += 1;
                                        }
                                        if let Some(detail) = fb.c2_miner.check_mining_domain(
                                            now,
                                            &meta.app_path,
                                            host,
                                        ) {
                                            new_findings.push(SecurityFinding {
                                                id: fb.local_finding_id,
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
                                            fb.local_finding_id += 1;
                                        }
                                    }
                                    if let Some(detail) = fb.c2_miner.check_botnet_fanout(
                                        now,
                                        &meta.app_path,
                                        &meta.app_name,
                                        meta.trust_level,
                                        &meta.remote_endpoints,
                                        meta.syn_sent_count,
                                    ) {
                                        new_findings.push(SecurityFinding {
                                            id: fb.local_finding_id,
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
                                        fb.local_finding_id += 1;
                                    }
                                    if fb.monitor_signed_apps {
                                        if let Some((severity, target, detail)) =
                                            fb.rmm_detector.inspect(
                                                now,
                                                &meta.app_path,
                                                &meta.app_name,
                                                &meta.signature,
                                                &meta.remote_endpoints,
                                            )
                                        {
                                            new_findings.push(SecurityFinding {
                                                id: fb.local_finding_id,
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
                                            fb.local_finding_id += 1;
                                        }
                                    }
                                    if let Some((target, detail)) = fb
                                        .c2_miner
                                        .check_process_cryptomining(
                                            now,
                                            &meta.app_path,
                                            meta.trust_level,
                                            fb.monitor_signed_apps,
                                            meta.cpu_percent,
                                            meta.high_cpu_streak,
                                            meta.rx_bps.saturating_add(meta.tx_bps),
                                            &meta.remote_endpoints,
                                        )
                                    {
                                        new_findings.push(SecurityFinding {
                                            id: fb.local_finding_id,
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
                                        fb.local_finding_id += 1;
                                    }
                                }
                                for finding in new_findings {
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
                                    fb.record_finding(finding.clone());
                                    on_event(ServerEvent::SecurityFindingRaised { finding });
                                }
                                if fb.last_flush.elapsed() >= Duration::from_secs(5) {
                                    if let Some(ref mut db) = fb.db {
                                        let _ = db.flush_usage_batch(&fb.acc.drain());
                                    }
                                    fb.last_flush = tokio::time::Instant::now();
                                }
                                if fb.last_prune.elapsed() >= Duration::from_secs(60) {
                                    fb.last_prune = tokio::time::Instant::now();
                                    fb.telemetry.prune();
                                    fb.traffic.prune(now);
                                    fb.arp.prune(now);
                                    fb.inbound.prune(now);
                                    fb.listener.prune(now);
                                    fb.homograph.prune(now);
                                    fb.c2_miner.prune(now);
                                    if fb.local_emitted.len() > 4096 {
                                        fb.local_emitted.clear();
                                    }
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

async fn handle_local_fallback_request(
    req: ClientRequest,
    fb: &mut FallbackEngine,
    on_event: &impl Fn(ServerEvent),
) {
    // Process & persistence tools work without the database (read-only scans, own-token kill).
    match req {
        ClientRequest::ScanAutoruns => {
            let scanner = fb.scanner.clone();
            let persistence = Arc::clone(&fb.persistence);
            let entries = tokio::task::spawn_blocking(move || persistence.scan_autoruns(&scanner))
                .await
                .unwrap_or_default();
            on_event(ServerEvent::AutorunsReport { entries });
            return;
        }
        ClientRequest::ImportThreatFeed { indicators_text } => {
            let is_yara = tete_core::filescan::looks_like_yara(&indicators_text);
            let net_added = if is_yara {
                0
            } else {
                fb.threat_intel.import_text(&indicators_text, true)
            };
            let scanner = fb.scanner.clone();
            let file =
                tokio::task::spawn_blocking(move || scanner.import_text(&indicators_text, true))
                    .await
                    .unwrap_or_default();
            let total = fb.total_indicators();
            on_event(ServerEvent::ThreatIntelUpdated {
                total_indicators: total,
            });
            let (ok, message) =
                tete_core::engine::import_feed_message(is_yara, net_added, &file, total);
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::UpdateMalwareFeed { auth_key } => {
            let res = match fb.scanner.feed_dir().map(|d| d.to_path_buf()) {
                Some(dir) => {
                    let scanner = fb.scanner.clone();
                    let host = Arc::clone(&fb.host);
                    tokio::task::spawn_blocking(move || {
                        host.update_malware_feed(&scanner, &dir, auth_key.as_deref())
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("Feed worker failed: {e}")))
                }
                None => Err("No local data directory for threat feeds".to_string()),
            };
            on_event(ServerEvent::ThreatIntelUpdated {
                total_indicators: fb.total_indicators(),
            });
            let (ok, message) = match res {
                Ok(m) => (true, m),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::UpdateRulePack => {
            let res = match fb.scanner.feed_dir().map(|d| d.to_path_buf()) {
                Some(dir) => {
                    let scanner = fb.scanner.clone();
                    let host = Arc::clone(&fb.host);
                    tokio::task::spawn_blocking(move || host.update_rule_pack(&scanner, &dir))
                        .await
                        .unwrap_or_else(|e| Err(format!("Rule pack worker failed: {e}")))
                }
                None => Err("No local data directory for threat feeds".to_string()),
            };
            on_event(ServerEvent::ThreatIntelUpdated {
                total_indicators: fb.total_indicators(),
            });
            let (ok, message) = match res {
                Ok(m) => (true, m),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::CheckForUpdates => {
            let cur = env!("CARGO_PKG_VERSION");
            let host = Arc::clone(&fb.host);
            let res = tokio::task::spawn_blocking(move || host.check_latest_release(cur))
                .await
                .unwrap_or_else(|e| Err(format!("Update check worker failed: {e}")));
            let (ok, message) = match res {
                Ok(Some((tag, url))) => {
                    (true, format!("Update available: {tag} — download at {url}"))
                }
                Ok(None) => (true, format!("Tete Security v{cur} is up to date")),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::TerminateProcess { pid, create_time } => {
            let host = Arc::clone(&fb.host);
            let res = tokio::task::spawn_blocking(move || host.terminate_process(pid, create_time))
                .await
                .unwrap_or_else(|e| Err(format!("Terminate worker failed: {e}")));
            let (ok, message) = match res {
                Ok(m) => (true, m),
                Err(m) => (false, m),
            };
            on_event(ServerEvent::OperationResult { ok, message });
            return;
        }
        ClientRequest::ClearSecurityFindings => {
            fb.local_findings.clear();
            fb.local_emitted.clear();
            on_event(ServerEvent::OperationResult {
                ok: true,
                message: "Cleared security findings log".into(),
            });
            return;
        }
        ClientRequest::RunHardeningPreflight => {
            if let Ok(status) = fb
                .host
                .run_hardening_preflight(std::path::Path::new(&fb.storage_dir))
            {
                let n = status.preflight_apps.len();
                on_event(ServerEvent::HardeningStatusUpdated { status });
                on_event(ServerEvent::OperationResult {
                    ok: true,
                    message: format!("Pre-flight scan found {n} executable(s) in user app folders"),
                });
            }
            return;
        }
        ClientRequest::ApplyHardening { .. }
        | ClientRequest::OpenInstallWindow { .. }
        | ClientRequest::RollbackHardening
        | ClientRequest::ApplyAppLockerPolicy { .. }
        | ClientRequest::ApplyWdacPolicy { .. }
        | ClientRequest::ApplyLinuxExecGuard { .. } => {
            on_event(ServerEvent::OperationResult {
                ok: false,
                message: "Elevate WFP Service (Admin) to apply or roll back OS W^X hardening."
                    .into(),
            });
            return;
        }
        ClientRequest::SetAlertMode { .. }
        | ClientRequest::SetLockdown { .. }
        | ClientRequest::SetProtectionSettings { .. }
        | ClientRequest::SetSecurityProfile { .. }
        | ClientRequest::SetLearningMode { .. }
        | ClientRequest::SetManagedMode { .. } => {
            if let Some(ref db) = fb.db {
                let mut st = db.get_settings().unwrap_or_default();
                match req {
                    ClientRequest::SetAlertMode {
                        enabled,
                        quarantine_unknown,
                    } => {
                        st.alert_mode = enabled;
                        st.quarantine_unknown = quarantine_unknown;
                        st.security_profile = firewall_ipc::SecurityProfile::Custom;
                    }
                    ClientRequest::SetLockdown { enabled } => st.lockdown = enabled,
                    ClientRequest::SetLearningMode { hours } => {
                        st.learning_mode_until = hours
                            .filter(|&h| h > 0)
                            .map(|h| now_unix().saturating_add((h.min(168) as i64) * 3600));
                    }
                    ClientRequest::SetSecurityProfile { profile } => {
                        st.apply_profile(profile);
                        fb.monitor_signed_apps = st.monitor_signed_apps;
                        fb.scanner.set_monitor_signed_apps(st.monitor_signed_apps);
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
                        st.alert_mode = alert_mode;
                        st.quarantine_unknown = quarantine_unknown;
                        st.lockdown = lockdown;
                        st.zero_leak_whitelist = zero_leak_whitelist;
                        st.block_doh_bypass = block_doh_bypass;
                        st.auto_block_threats = auto_block_threats;
                        st.auto_block_heuristics = auto_block_heuristics;
                        st.monitor_signed_apps = monitor_signed_apps;
                        st.security_profile = firewall_ipc::SecurityProfile::Custom;
                        fb.monitor_signed_apps = monitor_signed_apps;
                        fb.scanner.set_monitor_signed_apps(monitor_signed_apps);
                    }
                    _ => {}
                }
                let _ = db.set_settings(st);
                on_event(ServerEvent::SettingsUpdated {
                    alert_mode: st.alert_mode,
                    quarantine_unknown: st.quarantine_unknown,
                    lockdown: st.lockdown,
                    zero_leak_whitelist: st.zero_leak_whitelist,
                    block_doh_bypass: st.block_doh_bypass,
                    auto_block_threats: st.auto_block_threats,
                    auto_block_heuristics: st.auto_block_heuristics,
                    monitor_signed_apps: st.monitor_signed_apps,
                    network_profile: st.network_profile,
                    security_profile: st.security_profile,
                    learning_mode_until: st.learning_mode_until,
                    managed_mode: st.managed_mode,
                });
            }
            on_event(ServerEvent::OperationResult {
                ok: true,
                message: "Saved locally — click 'Elevate WFP Service' to enforce in kernel".into(),
            });
            return;
        }
        _ => {}
    }
    let Some(db) = fb.db.as_mut() else {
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
        ClientRequest::RemoveAppRule { app_path } => {
            let _ = db.remove_app_rule(&app_path);
            let rules = db.list_rules().unwrap_or_default();
            on_event(ServerEvent::RulesUpdated { rules });
            on_event(ServerEvent::OperationResult {
                ok: true,
                message: "Removed rule (WFP inactive in unprivileged mode)".into(),
            });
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
            let _ = db.add_rule_with_details(
                &target,
                action,
                direction,
                note,
                false,
                remote_port,
                protocol,
                expires_at,
            );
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
            if !fb.acc.is_empty() {
                let _ = db.flush_usage_batch(&fb.acc.drain());
            }
            let (apps, buckets) = db.query_history(window, now_unix()).unwrap_or_default();
            on_event(ServerEvent::HistoryReport {
                window,
                apps,
                buckets,
            });
        }
        ClientRequest::SetNetworkProfile { profile } => {
            let mut st = db.get_settings().unwrap_or_default();
            st.network_profile = profile;
            let _ = db.set_settings(st);
            on_event(ServerEvent::SettingsUpdated {
                alert_mode: st.alert_mode,
                quarantine_unknown: st.quarantine_unknown,
                lockdown: st.lockdown,
                zero_leak_whitelist: st.zero_leak_whitelist,
                block_doh_bypass: st.block_doh_bypass,
                auto_block_threats: st.auto_block_threats,
                auto_block_heuristics: st.auto_block_heuristics,
                monitor_signed_apps: st.monitor_signed_apps,
                network_profile: st.network_profile,
                security_profile: st.security_profile,
                learning_mode_until: st.learning_mode_until,
                managed_mode: st.managed_mode,
            });
        }
        ClientRequest::AddExclusion {
            kind,
            pattern,
            note,
        } => {
            let _ = db.add_exclusion(kind, &pattern, note);
            let exclusions = db.list_exclusions().unwrap_or_default();
            on_event(ServerEvent::ExclusionsUpdated { exclusions });
        }
        ClientRequest::RemoveExclusion { id } => {
            let _ = db.remove_exclusion(id);
            let exclusions = db.list_exclusions().unwrap_or_default();
            on_event(ServerEvent::ExclusionsUpdated { exclusions });
        }
        ClientRequest::ExportRules => {
            let rules = db.list_rules().unwrap_or_default();
            if let Ok(json) = serde_json::to_string_pretty(&rules) {
                on_event(ServerEvent::RulesExported { json });
            }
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
