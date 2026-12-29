use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    AlertPrompt, BlockedTrafficEvent, RuleAction, RuleDirection, RuleTarget, SecurityFinding,
    SecurityFindingKind, ServerEvent, TrustLevel,
};

use crate::db::{now_unix, KnownAppState};
use crate::filescan::is_standard_program_dir;
use crate::path_util::normalize_rule_path;
use crate::trust_types::SignatureStatus;
use crate::types::{check_binary_mutation, detect_suspicious_lineage, MutationCheck};

use super::helpers::{
    broadcast_active_blocks, build_app_rule_map, is_excluded, make_wfp_opts, record_finding,
    try_auto_block_ip, try_auto_quarantine_app,
};
use super::state::EngineState;
use super::vault_guard::process_vault_guard;

impl EngineState {
    pub(super) fn handle_telemetry_tick(&mut self) {
        let EngineState {
            telemetry,
            host,
            trust,
            file_scanner,
            emitted_finding_keys,
            next_finding_id,
            rules,
            usage_acc,
            wfp,
            threat_intel,
            rule_hit_counts,
            recent_drops,
            event_tx,
            settings,
            quarantine_apps,
            session_allow_apps,
            auto_blocked_ips,
            protected_ips,
            next_alert_id,
            pending_alerts,
            vault_sig_cache,
            dns_analyzer,
            domain_ip_cache,
            evasion_miner_analyzer,
            homograph_analyzer,
            arp_detector,
            inbound_detector,
            listener_analyzer,
            db,
            beacon_analyzer,
            traffic_analyzer,
            rmm_detector,
            signed_risk_signals,
            exclusions,
            findings,
            last_passive_wfp_sync,
            ..
        } = self;
        let settings = *settings;
        let now = now_unix();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let dns_events = telemetry.drain_dns_events();
        let mut new_findings: Vec<SecurityFinding> = Vec::new();
        // Process-start events: scan new images ahead of the 2 s inventory AND
        // check lineage using captured ETW parent_pid/image_path (catches <250ms LOLBins).
        for started in telemetry.drain_started_processes() {
            let resolved = started
                .image_path
                .or_else(|| telemetry.process_image_path(started.pid));
            if let Some(path) = resolved {
                file_scanner.scan_new_image(&path);
                if started.parent_pid > 4 {
                    let (_, parent_name) = telemetry.resolve_process(started.parent_pid);
                    let app_name = std::path::Path::new(&path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&path)
                        .to_string();
                    if let Some(detail) =
                        detect_suspicious_lineage(&app_name, &path, Some(&parent_name), false)
                    {
                        let key = (
                            path.to_lowercase(),
                            SecurityFindingKind::SuspiciousLineage,
                            started.pid.to_string(),
                        );
                        if emitted_finding_keys.insert(key) {
                            new_findings.push(SecurityFinding {
                                id: *next_finding_id,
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
                            *next_finding_id += 1;
                        }
                    }
                }
            }
        }
        let sensitive_file_events = telemetry.drain_sensitive_files();
        let app_rule_map = build_app_rule_map(rules);
        let mut sample = telemetry.sample_network(&app_rule_map, now);

        for (path, name, rx_d, tx_d, conns) in &sample.app_byte_deltas {
            usage_acc.record(now, path, name, *rx_d, *tx_d, *conns);
        }

        let mut wfp_dirty = false;
        let mut wfp_full_dirty = false;
        let mut wfp_passive_dirty = false;
        let mut active_blocks_changed = false;

        // ── WFP Block Drop Log + Zero-Leak Whitelist first-packet prompts ──
        if let Some(ref engine) = wfp {
            for drop_ev in engine.drain_drop_events() {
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
                let already_pending = pending_alerts
                    .iter()
                    .any(|a| normalize_rule_path(&a.app_path).to_lowercase() == lower_drop);
                if already_pending {
                    continue;
                }
                let _ = db.check_or_register_known_app(&drop_ev.app_path, &drop_ev.app_name);
                let learning_active = settings.learning_mode_until.is_some_and(|u| now < u);
                if learning_active {
                    let _ =
                        db.set_known_app_decision(&drop_ev.app_path, &drop_ev.app_name, "allow");
                    session_allow_apps.insert(lower_drop);
                    wfp_full_dirty = true;
                    continue;
                }
                let alert = AlertPrompt {
                    alert_id: *next_alert_id,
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
                *next_alert_id += 1;
                pending_alerts.push(alert.clone());
                let _ = event_tx.send(ServerEvent::AlertRaised { alert });

                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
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

        let corroborated_apps = process_vault_guard(
            now,
            sensitive_file_events,
            telemetry.as_mut(),
            trust.as_ref(),
            host.as_ref(),
            &sig_by_path,
            &trust_by_path,
            vault_sig_cache,
            settings,
            rules,
            wfp,
            quarantine_apps,
            emitted_finding_keys,
            &mut new_findings,
            next_finding_id,
            &mut wfp_dirty,
            &mut active_blocks_changed,
        );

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
                        if matched && domain_ip_cache.record_ips(&rdom, &dns_ev.resolved_ips, now) {
                            wfp_passive_dirty = true;
                        }
                    }
                }
            }
            let (app_path, app_name) = telemetry.resolve_process(dns_ev.pid);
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
                    // For exact Threat Intel IOC hits, verify the binary signature when not yet
                    // in `trust_by_path` so an unsigned process cannot evade auto-quarantine.
                    let (ti_trust, ti_signed) = match trust_by_path.get(&norm_dns_path).copied() {
                        Some(pair) => pair,
                        None if !app_path.is_empty()
                            && std::path::Path::new(&app_path).is_absolute() =>
                        {
                            match trust.verify_signature(std::path::Path::new(&app_path)) {
                                SignatureStatus::Signed {
                                    is_microsoft: true, ..
                                } => (TrustLevel::SystemTrusted, true),
                                SignatureStatus::Signed { .. } => {
                                    (TrustLevel::VerifiedPublisher, true)
                                }
                                SignatureStatus::Invalid { .. } => (TrustLevel::HighRisk, false),
                                SignatureStatus::Unsigned | SignatureStatus::Pending => {
                                    (TrustLevel::Unsigned, false)
                                }
                            }
                        }
                        None => (TrustLevel::Unsigned, false),
                    };
                    let auto_blocked = settings.auto_block_threats
                        && wfp.is_some()
                        && try_auto_quarantine_app(
                            host.as_ref(),
                            &app_path,
                            ti_trust,
                            ti_signed,
                            false,
                            rules,
                            quarantine_apps,
                        );
                    if auto_blocked {
                        wfp_dirty = true;
                    }
                    new_findings.push(SecurityFinding {
                        id: *next_finding_id,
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
                    *next_finding_id += 1;
                }
            }
            if let Some((sev, detail)) =
                homograph_analyzer.inspect_domain(now, dns_ev.pid, &dns_ev.domain)
            {
                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
            }
            if let Some(detail) =
                evasion_miner_analyzer.check_mining_domain(now, &app_path, &dns_ev.domain)
            {
                let auto_blocked = settings.auto_block_heuristics
                    && wfp.is_some()
                    && try_auto_quarantine_app(
                        host.as_ref(),
                        &app_path,
                        dns_trust,
                        dns_signed,
                        false,
                        rules,
                        quarantine_apps,
                    );
                if auto_blocked {
                    wfp_dirty = true;
                    active_blocks_changed = true;
                }
                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
            }
            if let Some((kind, detail)) =
                dns_analyzer.inspect_query(now, dns_ev.pid, &dns_ev.domain, dns_ev.query_type)
            {
                let auto_blocked = matches!(kind, SecurityFindingKind::DnsTunneling)
                    && settings.auto_block_heuristics
                    && wfp.is_some()
                    && try_auto_quarantine_app(
                        host.as_ref(),
                        &app_path,
                        dns_trust,
                        dns_signed,
                        false,
                        rules,
                        quarantine_apps,
                    );
                if auto_blocked {
                    wfp_dirty = true;
                    active_blocks_changed = true;
                }
                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
            }
        }

        // ── Package 4: L2 ARP Spoofing / MITM, Inbound Scans/Brute-Force & Wildcard Bind-Shell Listeners ──
        for (target, detail) in arp_detector.poll_with(now, || host.collect_arp_and_gateways()) {
            new_findings.push(SecurityFinding {
                id: *next_finding_id,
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
            *next_finding_id += 1;
        }

        for alert in inbound_detector.inspect_sockets(now, &sample.raw_sockets) {
            let (victim_path, victim_name) = telemetry.resolve_process(alert.victim_pid);
            // On inbound attacks, auto-block the ATTACKER IP only (never quarantine the local victim process,
            // and never auto-block unconfirmed SYN-only spoofable floods or protected infrastructure IPs!).
            let auto_blocked = !alert.syn_only
                && settings.auto_block_heuristics
                && wfp.is_some()
                && try_auto_block_ip(alert.attacker_ip, now, auto_blocked_ips, protected_ips);
            if auto_blocked {
                wfp_dirty = true;
                active_blocks_changed = true;
            }
            new_findings.push(SecurityFinding {
                id: *next_finding_id,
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
            *next_finding_id += 1;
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
                    host.as_ref(),
                    &l_alert.app_path,
                    l_trust,
                    l_signed,
                    false,
                    rules,
                    quarantine_apps,
                );
            if auto_blocked {
                wfp_dirty = true;
                active_blocks_changed = true;
            }
            new_findings.push(SecurityFinding {
                id: *next_finding_id,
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
            *next_finding_id += 1;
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
                                        id: *next_finding_id,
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
                                    *next_finding_id += 1;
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
                                            host.as_ref(),
                                            &meta.app_path,
                                            TrustLevel::HighRisk,
                                            false,
                                            true,
                                            rules,
                                            quarantine_apps,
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
                                            *rules = db.list_rules().unwrap_or_default();
                                            let _ = event_tx.send(ServerEvent::RulesUpdated {
                                                rules: rules.clone(),
                                            });
                                            wfp_full_dirty = true;
                                        }
                                        wfp_dirty = true;
                                    }
                                    new_findings.push(SecurityFinding {
                                        id: *next_finding_id,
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
                                    *next_finding_id += 1;
                                }
                            }
                        }
                    }
                }
            }

            // 2. Deep Forensics findings (DLL Side-Loading, Lineage, Unbacked RWX, Malicious Command-Line)
            for (kind, opt_reason) in [
                (SecurityFindingKind::DllSideLoading, &meta.dll_sideload),
                (
                    SecurityFindingKind::SuspiciousLineage,
                    &meta.suspicious_lineage,
                ),
                (SecurityFindingKind::UnbackedRwxMemory, &meta.unbacked_rwx),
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
                                host.as_ref(),
                                &meta.app_path,
                                meta.trust_level,
                                meta.signature_is_signed,
                                false,
                                rules,
                                quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: *next_finding_id,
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
                        *next_finding_id += 1;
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
                            && try_auto_block_ip(ip, now, auto_blocked_ips, protected_ips);
                        if auto_blocked {
                            wfp_dirty = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: *next_finding_id,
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
                        *next_finding_id += 1;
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
                                host.as_ref(),
                                &meta.app_path,
                                meta.trust_level,
                                meta.signature_is_signed,
                                false,
                                rules,
                                quarantine_apps,
                            );
                        if auto_blocked {
                            wfp_dirty = true;
                            active_blocks_changed = true;
                        }
                        new_findings.push(SecurityFinding {
                            id: *next_finding_id,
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
                        *next_finding_id += 1;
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
                    id: *next_finding_id,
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
                *next_finding_id += 1;
            }

            if let Some(detail) =
                traffic_analyzer.check_lan_scan(now, &meta.app_path, &meta.remote_endpoints)
            {
                let auto_blocked = settings.auto_block_heuristics
                    && wfp.is_some()
                    && try_auto_quarantine_app(
                        host.as_ref(),
                        &meta.app_path,
                        meta.trust_level,
                        meta.signature_is_signed,
                        false,
                        rules,
                        quarantine_apps,
                    );
                if auto_blocked {
                    wfp_dirty = true;
                    active_blocks_changed = true;
                }
                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
            }

            // 5. Package 4: Reverse-DNS Homograph/Miner, Direct-to-IP C2, Botnet Fan-Out & CPU-Miner Correlation
            for hostname in &meta.resolved_hostnames {
                if let Some((sev, detail)) =
                    homograph_analyzer.inspect_domain(now, meta.primary_pid, hostname)
                {
                    new_findings.push(SecurityFinding {
                        id: *next_finding_id,
                        timestamp_unix: now,
                        kind: SecurityFindingKind::PhishingHomograph,
                        severity: sev,
                        app_path: meta.app_path.clone(),
                        app_name: meta.app_name.clone(),
                        pid: meta.primary_pid,
                        target: hostname.clone(),
                        detail,
                        auto_blocked: false,
                    });
                    *next_finding_id += 1;
                }
                if let Some(detail) =
                    evasion_miner_analyzer.check_mining_domain(now, &meta.app_path, hostname)
                {
                    let auto_blocked = settings.auto_block_heuristics
                        && wfp.is_some()
                        && try_auto_quarantine_app(
                            host.as_ref(),
                            &meta.app_path,
                            meta.trust_level,
                            meta.signature_is_signed,
                            false,
                            rules,
                            quarantine_apps,
                        );
                    if auto_blocked {
                        wfp_dirty = true;
                        active_blocks_changed = true;
                    }
                    new_findings.push(SecurityFinding {
                        id: *next_finding_id,
                        timestamp_unix: now,
                        kind: SecurityFindingKind::Cryptomining,
                        severity: TrustLevel::HighRisk,
                        app_path: meta.app_path.clone(),
                        app_name: meta.app_name.clone(),
                        pid: meta.primary_pid,
                        target: hostname.clone(),
                        detail,
                        auto_blocked,
                    });
                    *next_finding_id += 1;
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
                        id: *next_finding_id,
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
                    *next_finding_id += 1;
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

            if telemetry.has_realtime_events() {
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
                        id: *next_finding_id,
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
                    *next_finding_id += 1;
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
                        host.as_ref(),
                        &meta.app_path,
                        meta.trust_level,
                        meta.signature_is_signed,
                        false,
                        rules,
                        quarantine_apps,
                    );
                if auto_blocked {
                    wfp_dirty = true;
                    active_blocks_changed = true;
                }
                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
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
                        host.as_ref(),
                        &meta.app_path,
                        meta.trust_level,
                        meta.signature_is_signed,
                        false,
                        rules,
                        quarantine_apps,
                    );
                if auto_blocked {
                    wfp_dirty = true;
                    active_blocks_changed = true;
                }
                new_findings.push(SecurityFinding {
                    id: *next_finding_id,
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
                *next_finding_id += 1;
            }
        }

        // Propagate newly raised findings into active_apps badges & broadcast to UI clients.
        for finding in new_findings {
            if is_excluded(exclusions, &finding.app_path, finding.kind, &finding.target) {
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
            record_finding(db, findings, event_tx, finding);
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
                    let learning_active = settings.learning_mode_until.is_some_and(|u| now < u);
                    if learning_active {
                        let _ = db.set_known_app_decision(&conn.app_path, &conn.app_name, "allow");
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
                        alert_id: *next_alert_id,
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
                    *next_alert_id += 1;
                    pending_alerts.push(alert.clone());
                    let _ = event_tx.send(ServerEvent::AlertRaised { alert });
                }
            }
        }

        if wfp_full_dirty
            || (wfp_passive_dirty && last_passive_wfp_sync.elapsed() >= Duration::from_secs(2))
        {
            let opts = make_wfp_opts(settings, auto_blocked_ips);
            let snap = domain_ip_cache.snapshot_active(now);
            if let Some(ref mut engine) = wfp {
                let _ = engine.sync_rules(rules, quarantine_apps, session_allow_apps, &opts, &snap);
            }
            *last_passive_wfp_sync = std::time::Instant::now();
        } else if wfp_dirty {
            if let Some(ref mut engine) = wfp {
                let _ = engine.sync_dynamic_blocks(quarantine_apps, auto_blocked_ips);
            }
        }
        if active_blocks_changed {
            broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now);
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
}
