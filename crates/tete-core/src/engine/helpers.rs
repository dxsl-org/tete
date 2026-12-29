use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use firewall_ipc::{
    AutoBlockedIpEntry, ExclusionKind, FirewallExclusion, NetworkProfile, RuleAction, RuleTarget,
    SecurityFinding, SecurityFindingKind, ServerEvent, TrustLevel,
};
use tokio::sync::{broadcast, mpsc};

use crate::db::{FirewallDb, ServiceSettings};
use crate::path_util::{normalize_rule_path, path_match_key};
use crate::platform::{FirewallBackend, HostPlatform};
use crate::types::WfpProtectionOptions;

pub(super) fn make_wfp_opts(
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

pub(super) fn broadcast_settings(
    event_tx: &broadcast::Sender<ServerEvent>,
    settings: ServiceSettings,
) {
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
        security_profile: settings.security_profile,
        learning_mode_until: settings.learning_mode_until,
        managed_mode: settings.managed_mode,
    });
}

pub(super) fn is_excluded(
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

pub(super) fn sorted_quarantined(quarantine_apps: &HashSet<String>) -> Vec<String> {
    let mut v: Vec<String> = quarantine_apps.iter().cloned().collect();
    v.sort();
    v
}

pub(super) fn active_auto_ip_entries(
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

pub(super) fn broadcast_active_blocks(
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

pub(super) fn rules_with_hits(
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

pub(super) fn record_finding(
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

pub(super) fn build_app_rule_map(
    rules: &[firewall_ipc::FirewallRule],
) -> HashMap<String, RuleAction> {
    let mut map = HashMap::new();
    // `rules` is ordered by `id DESC`, so `.or_insert` keeps the newest enabled rule.
    for rule in rules {
        if rule.enabled {
            if let RuleTarget::App { ref app_path } = rule.target {
                map.entry(path_match_key(app_path)).or_insert(rule.action);
            }
        }
    }
    map
}

pub(super) fn sync_wfp_status(
    wfp: &mut Option<Box<dyn FirewallBackend>>,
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

pub(super) fn try_auto_block_ip(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn try_auto_quarantine_app(
    host: &dyn HostPlatform,
    app_path: &str,
    trust: TrustLevel,
    signature_is_signed: bool,
    is_hard_ioc: bool,
    rules: &[firewall_ipc::FirewallRule],
    quarantine_apps: &mut HashSet<String>,
) -> bool {
    if host.is_protected_binary(app_path) {
        return false;
    }
    let key = path_match_key(&host.normalize_path(app_path));
    let lower = key.to_lowercase();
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
            && matches!(&r.target, RuleTarget::App { app_path: rp } if path_match_key(&host.normalize_path(rp)) == key)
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
    quarantine_apps.insert(key);
    true
}

pub(super) fn send_reply(reply_tx: Option<mpsc::Sender<ServerEvent>>, ok: bool, message: String) {
    if let Some(tx) = reply_tx {
        let _ = tx.try_send(ServerEvent::OperationResult { ok, message });
    }
}
