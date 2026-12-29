use std::net::IpAddr;
use std::sync::Arc;

use firewall_ipc::{
    AutorunEntry, ClientRequest, ClientRole, HistoryWindow, RuleAction, RuleDirection, RuleTarget,
    SecurityProfile, ServerEvent, ServiceMode, StorageMode,
};
use tokio::sync::{mpsc, watch};

use crate::db::{now_unix, ServiceSettings};
use crate::filescan::looks_like_yara;
use crate::path_util::{normalize_rule_path, path_match_key};
use crate::types::{resolve_domain_ips, IncomingClientCommand};

use super::domain_cache::enabled_domain_set;
use super::helpers::{
    active_auto_ip_entries, broadcast_active_blocks, broadcast_settings, make_wfp_opts,
    rules_with_hits, send_reply, sorted_quarantined, sync_wfp_status,
};
use super::import_feed_message;
use super::state::EngineState;

/// Mandatory baseline authorization enforced whenever the daemon runs with elevated
/// OS privileges (`NT AUTHORITY\SYSTEM` / `Administrator` / `root`), **even when**
/// `managed_mode == false`. Prevents unprivileged local clients from abusing the elevated
/// service for process termination, OS hardening/boot policy tampering, or daemon shutdown.
pub fn authorize_elevated_daemon_request(
    is_service_elevated: bool,
    storage_mode: StorageMode,
    managed_mode: bool,
    role: ClientRole,
    req: &ClientRequest,
) -> Result<(), String> {
    if !is_service_elevated || role.is_admin() {
        return Ok(());
    }
    // Tier 1: Always require Admin/root for OS-level EoP, kernel policies, or daemon shutdown.
    if matches!(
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
                profile: SecurityProfile::Enterprise,
            }
            | ClientRequest::ShutdownDaemon
    ) {
        return Err(
            "Administrator/root privileges required for OS-level hardening, process termination, or daemon control."
                .into(),
        );
    }
    // Tier 2: On installed 24/7 services (`ManagedProgramData`) or Managed Mode, prevent
    // un-elevated sessions from blinding detections or purging firewall filters.
    if (managed_mode || storage_mode == StorageMode::ManagedProgramData)
        && matches!(
            req,
            ClientRequest::PurgeAllWfpFilters
                | ClientRequest::AddExclusion { .. }
                | ClientRequest::RemoveExclusion { .. }
                | ClientRequest::ClearSecurityFindings
        )
    {
        return Err(
            "Administrator/root privileges required to purge firewall filters or alter exclusions on an installed service."
                .into(),
        );
    }
    Ok(())
}

impl EngineState {
    pub(super) async fn handle_client_command(
        &mut self,
        incoming: IncomingClientCommand,
        autoruns_tx: &mpsc::UnboundedSender<Vec<AutorunEntry>>,
        shutdown_tx: &watch::Sender<bool>,
    ) {
        let EngineState {
            config,
            db,
            db_dir,
            settings,
            rules,
            exclusions,
            threat_intel,
            file_scanner,
            host,
            persistence,
            wfp,
            telemetry,
            service_mode,
            domain_ip_cache,
            quarantine_apps,
            session_allow_apps,
            auto_blocked_ips,
            protected_ips,
            usage_acc,
            rule_hit_counts,
            recent_drops,
            pending_alerts,
            findings,
            event_tx,
            evasion_miner_analyzer,
            autoruns_inflight,
            autoruns_waiters,
            ..
        } = self;
        if let Err(denied_msg) = authorize_elevated_daemon_request(
            host.is_elevated(),
            config.storage_mode,
            settings.managed_mode,
            incoming.client_role,
            &incoming.request,
        ) {
            send_reply(incoming.reply_tx, false, denied_msg);
            return;
        }
        if let Err(denied_msg) = host.authorize_request(
            settings.managed_mode,
            incoming.client_role,
            &incoming.request,
            rules,
        ) {
            send_reply(incoming.reply_tx, false, denied_msg);
            return;
        }
        let is_admin_client = incoming.client_role.is_admin();
        match incoming.request {
            ClientRequest::Subscribe => {
                let now = now_unix();
                let (history_today, hourly_today) = db
                    .query_history(HistoryWindow::Today, now)
                    .unwrap_or_default();
                let init = ServerEvent::InitialState {
                    service_mode: *service_mode,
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
                    os_capabilities: host.os_capabilities(),
                    hardening_status: Box::new(host.hardening_status(db_dir)),
                    learning_mode_until: settings.learning_mode_until,
                    managed_mode: settings.managed_mode,
                    client_role: incoming.client_role,
                    storage_mode: config.storage_mode,
                    storage_dir: db_dir.to_string_lossy().to_string(),
                    threat_intel_count: threat_intel.total_count() + file_scanner.indicator_count(),
                    findings: findings.iter().cloned().collect(),
                    exclusions: exclusions.clone(),
                    recent_drops: recent_drops.iter().cloned().collect(),
                    quarantined_apps: sorted_quarantined(quarantine_apps),
                    auto_blocked_ips: active_auto_ip_entries(auto_blocked_ips, now),
                    rules: rules_with_hits(rules, rule_hit_counts),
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
                let norm_key = path_match_key(&norm_path);
                quarantine_apps.remove(&norm_key);
                if action == RuleAction::Block {
                    session_allow_apps.remove(&norm_key);
                }
                let msg = match res {
                    Ok(_) => {
                        *rules = db.list_rules().unwrap_or_default();
                        let now = now_unix();
                        let opts = make_wfp_opts(*settings, auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now);
                        let wfp_note = sync_wfp_status(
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
                        broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now);
                        (true, format!("{app_name} set to {:?} ({wfp_note})", action))
                    }
                    Err(e) => (false, format!("Database error: {e}")),
                };
                send_reply(incoming.reply_tx, msg.0, msg.1);
            }
            ClientRequest::RemoveAppRule { app_path } => {
                let norm_path = normalize_rule_path(&app_path);
                let norm_key = path_match_key(&norm_path);
                let _ = db.remove_app_rule(&norm_path);
                let _ = db.remove_app_rule(&app_path);
                quarantine_apps.remove(&norm_key);
                session_allow_apps.remove(&norm_key);
                *rules = db.list_rules().unwrap_or_default();
                let now = now_unix();
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now);
                let note = sync_wfp_status(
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
                broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now);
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
                if let RuleTarget::Ip { ref ip } = target {
                    let Some(canonical_ip) = firewall_ipc::canonicalize_ip_or_cidr(ip) else {
                        send_reply(
                            incoming.reply_tx,
                            false,
                            format!("Invalid IP address or CIDR format: {ip}"),
                        );
                        return;
                    };
                    if settings.managed_mode
                        && !is_admin_client
                        && protected_ips
                            .iter()
                            .any(|&pip| firewall_ipc::cidr_contains_ip(&canonical_ip, pip))
                    {
                        send_reply(
                            incoming.reply_tx,
                            false,
                            "Managed Mode: Cannot block host gateway, local interface, or DNS server IP.".into(),
                        );
                        return;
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
                        *rules = db.list_rules().unwrap_or_default();
                        let now = now_unix();
                        if let RuleTarget::Domain { ref domain } = target {
                            let ips = resolve_domain_ips(domain).await;
                            if !ips.is_empty() {
                                evasion_miner_analyzer.record_dns_resolution(now, &ips);
                                domain_ip_cache.record_ips(domain, &ips, now);
                            }
                        }
                        let opts = make_wfp_opts(*settings, auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now);
                        let status = sync_wfp_status(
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
                *rules = db.list_rules().unwrap_or_default();
                let now = now_unix();
                domain_ip_cache.prune(&enabled_domain_set(rules), now);
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now);
                let status = sync_wfp_status(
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
                send_reply(incoming.reply_tx, true, format!("Rule updated ({status})"));
            }
            ClientRequest::DeleteRule { rule_id } => {
                let _ = db.delete_rule(rule_id);
                rule_hit_counts.remove(&rule_id);
                *rules = db.list_rules().unwrap_or_default();
                let now = now_unix();
                domain_ip_cache.prune(&enabled_domain_set(rules), now);
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now);
                let status = sync_wfp_status(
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
                send_reply(incoming.reply_tx, true, format!("Rule deleted ({status})"));
            }
            ClientRequest::SetAlertMode {
                enabled,
                quarantine_unknown,
            } => {
                settings.alert_mode = enabled;
                settings.quarantine_unknown = quarantine_unknown;
                settings.security_profile = firewall_ipc::SecurityProfile::Custom;
                let _ = db.set_settings(*settings);
                broadcast_settings(event_tx, *settings);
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
                if let Some(pos) = pending_alerts.iter().position(|a| a.alert_id == alert_id) {
                    let alert = pending_alerts.remove(pos);
                    let norm_path = normalize_rule_path(&alert.app_path);
                    let norm_key = path_match_key(&norm_path);
                    // In Managed Mode, StandardUser block resolutions are always persisted
                    // as one-way Block rules; for non-remembered Block, keep the app in
                    // `quarantine_apps` for the session instead of unblocking it!
                    let force_remember = remember
                        || (settings.managed_mode
                            && !is_admin_client
                            && action == RuleAction::Block);
                    match action {
                        RuleAction::Allow => {
                            quarantine_apps.remove(&norm_key);
                            if force_remember {
                                session_allow_apps.remove(&norm_key);
                                let _ = db.upsert_app_rule_with_lock(
                                    &norm_path,
                                    &alert.app_name,
                                    RuleAction::Allow,
                                    RuleDirection::Both,
                                    is_admin_client,
                                );
                                *rules = db.list_rules().unwrap_or_default();
                            } else {
                                // Session-only Allow Once: real WFP permit filter without persisting a DB rule.
                                session_allow_apps.insert(norm_key);
                            }
                        }
                        RuleAction::Block => {
                            if settings.managed_mode && !is_admin_client {
                                let has_admin_allow = rules.iter().any(|r| {
                                    r.enabled
                                        && r.locked_by_admin
                                        && r.action == RuleAction::Allow
                                        && matches!(&r.target, RuleTarget::App { app_path: rp } if path_match_key(rp) == norm_key)
                                });
                                if host.is_protected_binary(&norm_path) || has_admin_allow {
                                    send_reply(
                                        incoming.reply_tx,
                                        false,
                                        "Managed Mode: Cannot block protected Windows system, Tete, or Admin-allowed binary.".into(),
                                    );
                                    return;
                                }
                            }
                            session_allow_apps.remove(&norm_key);
                            if force_remember {
                                quarantine_apps.remove(&norm_key);
                                let _ = db.upsert_app_rule_with_lock(
                                    &norm_path,
                                    &alert.app_name,
                                    RuleAction::Block,
                                    RuleDirection::Both,
                                    is_admin_client,
                                );
                                *rules = db.list_rules().unwrap_or_default();
                            } else {
                                // Session-only block: keep active in `quarantine_apps`!
                                quarantine_apps.insert(norm_key);
                            }
                        }
                    }
                    let now = now_unix();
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
                    let _ = event_tx.send(ServerEvent::AlertResolved { alert_id });
                    let _ = event_tx.send(ServerEvent::RulesUpdated {
                        rules: rules_with_hits(rules, rule_hit_counts),
                    });
                    broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now);
                    send_reply(
                        incoming.reply_tx,
                        true,
                        format!("Alert resolved: {} -> {:?}", alert.app_name, action),
                    );
                }
            }
            ClientRequest::SetLockdown { enabled } => {
                settings.lockdown = enabled;
                let _ = db.set_settings(*settings);
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now_unix());
                let status = sync_wfp_status(
                    wfp,
                    rules,
                    quarantine_apps,
                    session_allow_apps,
                    &opts,
                    &snap,
                );
                broadcast_settings(event_tx, *settings);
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
                *settings = ServiceSettings {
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
                    security_profile: firewall_ipc::SecurityProfile::Custom,
                    learning_mode_until: settings.learning_mode_until,
                };
                file_scanner.set_monitor_signed_apps(settings.monitor_signed_apps);
                let _ = db.set_settings(*settings);
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now_unix());
                let status = sync_wfp_status(
                    wfp,
                    rules,
                    quarantine_apps,
                    session_allow_apps,
                    &opts,
                    &snap,
                );
                broadcast_settings(event_tx, *settings);
                send_reply(
                    incoming.reply_tx,
                    true,
                    format!("Protection settings updated ({status})"),
                );
            }
            ClientRequest::SetSecurityProfile { profile } => {
                let was_managed = settings.managed_mode;
                settings.apply_profile(profile);
                let mut managed_note = "";
                if settings.managed_mode && config.storage_mode != StorageMode::ManagedProgramData {
                    // Prevent portable / un-installed self-lockout; keep all Enterprise shields active.
                    settings.managed_mode = false;
                    managed_note = "; Managed User Lock requires Managed installation";
                }
                file_scanner.set_monitor_signed_apps(settings.monitor_signed_apps);
                let _ = db.set_settings(*settings);
                if settings.managed_mode && !was_managed {
                    let _ = db.lock_all_existing_rules_as_admin();
                    *rules = db.list_rules().unwrap_or_default();
                    let _ = event_tx.send(ServerEvent::RulesUpdated {
                        rules: rules_with_hits(rules, rule_hit_counts),
                    });
                }
                if wfp.is_some() && was_managed != settings.managed_mode {
                    drop(wfp.take());
                    if was_managed && !settings.managed_mode {
                        let _ = host.purge_all_firewall_artifacts();
                    }
                    *wfp = host.open_firewall(settings.managed_mode).ok();
                    *service_mode = match (wfp.is_some(), telemetry.has_realtime_events()) {
                        (true, true) => ServiceMode::ElevatedWfpEtw,
                        (true, false) => ServiceMode::ElevatedWfpIpHelper,
                        (false, _) => ServiceMode::UnprivilegedFallback,
                    };
                }
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now_unix());
                let status = sync_wfp_status(
                    wfp,
                    rules,
                    quarantine_apps,
                    session_allow_apps,
                    &opts,
                    &snap,
                );
                broadcast_settings(event_tx, *settings);
                send_reply(
                    incoming.reply_tx,
                    true,
                    format!(
                        "Security profile switched to {} ({status}{managed_note})",
                        profile.as_str()
                    ),
                );
            }
            ClientRequest::RunHardeningPreflight => {
                match host.run_hardening_preflight(db_dir) {
                    Ok(status) => {
                        let n = status.preflight_apps.len();
                        let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                        send_reply(
                        incoming.reply_tx,
                        true,
                        format!("Pre-flight scan found {n} executable(s) in user-writable app folders"),
                    );
                    }
                    Err(e) => send_reply(incoming.reply_tx, false, e),
                }
            }
            ClientRequest::ApplyHardening { level, disable_wsh } => {
                match host.apply_hardening(db_dir, level, disable_wsh) {
                    Ok((status, msg)) => {
                        let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    Err(e) => send_reply(incoming.reply_tx, false, e),
                }
            }
            ClientRequest::OpenInstallWindow { minutes } => {
                match host.open_install_window(db_dir, minutes) {
                    Ok((status, msg)) => {
                        let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    Err(e) => send_reply(incoming.reply_tx, false, e),
                }
            }
            ClientRequest::RollbackHardening => match host.rollback_hardening(db_dir) {
                Ok((status, msg)) => {
                    let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                    send_reply(incoming.reply_tx, true, msg);
                }
                Err(e) => send_reply(incoming.reply_tx, false, e),
            },
            ClientRequest::ApplyAppLockerPolicy { mode } => {
                match host.apply_applocker_policy(db_dir, mode) {
                    Ok((status, msg)) => {
                        let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    Err(e) => send_reply(incoming.reply_tx, false, e),
                }
            }
            ClientRequest::ApplyWdacPolicy { mode } => match host.apply_wdac_policy(db_dir, mode) {
                Ok((status, msg)) => {
                    let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                    send_reply(incoming.reply_tx, true, msg);
                }
                Err(e) => send_reply(incoming.reply_tx, false, e),
            },
            ClientRequest::ApplyLinuxExecGuard { mode } => {
                match host.apply_linux_exec_guard(db_dir, mode) {
                    Ok((status, msg)) => {
                        let _ = event_tx.send(ServerEvent::HardeningStatusUpdated { status });
                        send_reply(incoming.reply_tx, true, msg);
                    }
                    Err(e) => send_reply(incoming.reply_tx, false, e),
                }
            }
            ClientRequest::SetManagedMode { enabled } => {
                if enabled && config.storage_mode != StorageMode::ManagedProgramData {
                    send_reply(
                        incoming.reply_tx,
                        false,
                        "Managed Mode requires installation in C:\\ProgramData\\Tete (run Install / --install-managed).".into(),
                    );
                    return;
                }
                let was_managed = settings.managed_mode;
                settings.managed_mode = enabled;
                settings.security_profile = firewall_ipc::SecurityProfile::Custom;
                let _ = db.set_settings(*settings);
                if enabled {
                    let _ = db.lock_all_existing_rules_as_admin();
                    *rules = db.list_rules().unwrap_or_default();
                    let _ = event_tx.send(ServerEvent::RulesUpdated {
                        rules: rules.clone(),
                    });
                }
                if wfp.is_some() && was_managed != enabled {
                    drop(wfp.take());
                    if was_managed && !enabled {
                        let _ = host.purge_all_firewall_artifacts();
                    }
                    *wfp = host.open_firewall(settings.managed_mode).ok();
                    *service_mode = match (wfp.is_some(), telemetry.has_realtime_events()) {
                        (true, true) => ServiceMode::ElevatedWfpEtw,
                        (true, false) => ServiceMode::ElevatedWfpIpHelper,
                        (false, _) => ServiceMode::UnprivilegedFallback,
                    };
                }
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now_unix());
                let status = sync_wfp_status(
                    wfp,
                    rules,
                    quarantine_apps,
                    session_allow_apps,
                    &opts,
                    &snap,
                );
                broadcast_settings(event_tx, *settings);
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
                let (ok, message) = import_feed_message(is_yara, net_added, &file, total);
                send_reply(incoming.reply_tx, ok, message);
            }
            ClientRequest::ClearSecurityFindings => {
                findings.clear();
                let _ = db.clear_findings();
                // Keep `emitted_finding_keys` intact so muted false positives do not immediately re-fire.
                send_reply(
                    incoming.reply_tx,
                    true,
                    "Cleared security findings log".into(),
                );
            }
            ClientRequest::UnblockAutoIp { ip } => match ip.trim().parse::<IpAddr>() {
                Ok(parsed) => {
                    let removed = auto_blocked_ips.remove(&parsed).is_some();
                    if removed {
                        if let Some(ref mut engine) = wfp {
                            let _ = engine.sync_dynamic_blocks(quarantine_apps, auto_blocked_ips);
                        }
                        broadcast_active_blocks(
                            event_tx,
                            quarantine_apps,
                            auto_blocked_ips,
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
                Err(_) => send_reply(incoming.reply_tx, false, format!("Invalid IP: {ip}")),
            },
            ClientRequest::UnquarantineApp { app_path } => {
                let key = path_match_key(&app_path);
                let removed = quarantine_apps.remove(&key);
                if removed {
                    if let Some(ref mut engine) = wfp {
                        let _ = engine.sync_dynamic_blocks(quarantine_apps, auto_blocked_ips);
                    }
                    broadcast_active_blocks(
                        event_tx,
                        quarantine_apps,
                        auto_blocked_ips,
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
                send_reply(
                    incoming.reply_tx,
                    true,
                    "Cleared blocked traffic log".into(),
                );
            }
            ClientRequest::SetNetworkProfile { profile } => {
                settings.network_profile = profile;
                let _ = db.set_settings(*settings);
                let opts = make_wfp_opts(*settings, auto_blocked_ips);
                let snap = domain_ip_cache.snapshot_active(now_unix());
                let status = sync_wfp_status(
                    wfp,
                    rules,
                    quarantine_apps,
                    session_allow_apps,
                    &opts,
                    &snap,
                );
                broadcast_settings(event_tx, *settings);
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
                    send_reply(
                        incoming.reply_tx,
                        false,
                        "Exclusion pattern cannot be empty".into(),
                    );
                } else {
                    match db.add_exclusion(kind, &pattern, note) {
                        Ok(_) => {
                            *exclusions = db.list_exclusions().unwrap_or_default();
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
                *exclusions = db.list_exclusions().unwrap_or_default();
                let _ = event_tx.send(ServerEvent::ExclusionsUpdated {
                    exclusions: exclusions.clone(),
                });
                send_reply(incoming.reply_tx, true, "Removed exclusion".into());
            }
            ClientRequest::ExportRules => match serde_json::to_string_pretty(rules) {
                Ok(json) => {
                    let export_path = db_dir.join("rules_export.json");
                    let _ = std::fs::write(&export_path, &json);
                    if let Some(reply) = incoming.reply_tx {
                        let _ = reply.try_send(ServerEvent::RulesExported { json });
                    }
                }
                Err(e) => send_reply(incoming.reply_tx, false, format!("Export failed: {e}")),
            },
            ClientRequest::ImportRules { rules_json } => {
                match serde_json::from_str::<Vec<firewall_ipc::FirewallRule>>(&rules_json) {
                    Ok(imported) => {
                        let mut added = 0usize;
                        for r in imported {
                            if let RuleTarget::Ip { ref ip } = r.target {
                                if firewall_ipc::canonicalize_ip_or_cidr(ip).is_none() {
                                    continue;
                                }
                            }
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
                        *rules = db.list_rules().unwrap_or_default();
                        let opts = make_wfp_opts(*settings, auto_blocked_ips);
                        let snap = domain_ip_cache.snapshot_active(now_unix());
                        let status = sync_wfp_status(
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
                        send_reply(
                            incoming.reply_tx,
                            true,
                            format!("Imported {added} rules ({status})"),
                        );
                    }
                    Err(e) => {
                        send_reply(incoming.reply_tx, false, format!("Invalid rules JSON: {e}"))
                    }
                }
            }
            ClientRequest::QueryHistory { window } => {
                if !usage_acc.is_empty() {
                    let _ = db.flush_usage_batch(&usage_acc.drain());
                }
                let (apps, buckets) = db.query_history(window, now_unix()).unwrap_or_default();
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
                let _ = db.set_settings(*settings);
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
                broadcast_active_blocks(event_tx, quarantine_apps, auto_blocked_ips, now_unix());
                broadcast_settings(event_tx, *settings);
                send_reply(incoming.reply_tx, true, msg);
            }
            ClientRequest::ScanAutoruns => {
                if let Some(reply) = incoming.reply_tx {
                    autoruns_waiters.push(reply);
                }
                if !*autoruns_inflight {
                    *autoruns_inflight = true;
                    let tx = autoruns_tx.clone();
                    let scanner = file_scanner.clone();
                    let persistence = Arc::clone(persistence);
                    tokio::task::spawn_blocking(move || {
                        let _ = tx.send(persistence.scan_autoruns(&scanner));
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
                let host = Arc::clone(host);
                tokio::spawn(async move {
                    let res = tokio::task::spawn_blocking({
                        let scanner = scanner.clone();
                        move || host.update_malware_feed(&scanner, &dir, auth_key.as_deref())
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
                let host = Arc::clone(host);
                tokio::spawn(async move {
                    let res = tokio::task::spawn_blocking({
                        let scanner = scanner.clone();
                        move || host.update_rule_pack(&scanner, &dir)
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
                let _ = db.set_settings(*settings);
                broadcast_settings(event_tx, *settings);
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
                let host = Arc::clone(host);
                tokio::spawn(async move {
                    let cur = env!("CARGO_PKG_VERSION");
                    let res = tokio::task::spawn_blocking(move || host.check_latest_release(cur))
                        .await
                        .unwrap_or_else(|e| Err(format!("Update check worker failed: {e}")));
                    match res {
                        Ok(Some((tag, url))) => send_reply(
                            reply,
                            true,
                            format!("Update available: {tag} — download at {url}"),
                        ),
                        Ok(None) => {
                            send_reply(reply, true, format!("Tete Security v{cur} is up to date"))
                        }
                        Err(msg) => send_reply(reply, false, msg),
                    }
                });
            }
            ClientRequest::TerminateProcess { pid, create_time } => {
                let host = Arc::clone(host);
                let res =
                    tokio::task::spawn_blocking(move || host.terminate_process(pid, create_time))
                        .await
                        .unwrap_or_else(|e| Err(format!("Terminate worker failed: {e}")));
                match res {
                    Ok(msg) => send_reply(incoming.reply_tx, true, msg),
                    Err(msg) => send_reply(incoming.reply_tx, false, msg),
                }
            }
            ClientRequest::ShutdownDaemon => {
                send_reply(
                    incoming.reply_tx,
                    true,
                    "Shutting down firewall daemon".into(),
                );
                let _ = shutdown_tx.send(true);
            }
        }
    }
}
