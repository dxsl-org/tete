use std::collections::{HashMap, HashSet};

use firewall_ipc::{FirewallRule, SecurityFinding, SecurityFindingKind, TrustLevel};

use crate::db::ServiceSettings;
use crate::filescan::is_standard_program_dir;
use crate::path_util::normalize_rule_path;
use crate::platform::{FirewallBackend, HostPlatform, TelemetrySource, TrustVerifier};
use crate::trust_types::SignatureStatus;
use crate::types::SensitiveFileEvent;

use super::helpers::try_auto_quarantine_app;

fn is_in_trusted_system_dir(path_lower: &str) -> bool {
    let slash = path_lower.replace('\\', "/");
    path_lower.starts_with(r"c:\windows\system32\")
        || path_lower.starts_with(r"c:\windows\syswow64\")
        || path_lower.starts_with(r"c:\windows\explorer.exe")
        || path_lower.starts_with(r"c:\programdata\microsoft\windows defender\")
        || path_lower.starts_with(r"c:\program files\windows defender\")
        || slash.starts_with("/usr/bin/")
        || slash.starts_with("/usr/sbin/")
        || slash.starts_with("/bin/")
        || slash.starts_with("/sbin/")
        || slash.starts_with("/usr/lib/")
}

fn is_in_standard_install_dir(path_lower: &str) -> bool {
    let slash = path_lower.replace('\\', "/");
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
        || slash.starts_with("/usr/bin/")
        || slash.starts_with("/usr/sbin/")
        || slash.starts_with("/bin/")
        || slash.starts_with("/sbin/")
        || slash.starts_with("/usr/lib/")
        || slash.starts_with("/opt/")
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
    let slash = path_lower.replace('\\', "/");
    if path_lower.starts_with(r"c:\program files\tete\")
        || slash.starts_with("/usr/bin/tete")
        || slash.starts_with("/usr/local/bin/tete")
    {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let dir_slash = dir.to_string_lossy().replace('\\', "/").to_lowercase();
            let prefix = format!("{}/", dir_slash.trim_end_matches('/'));
            return slash.starts_with(&prefix);
        }
    }
    false
}

/// Hardened Credential Vault Guard authorization: requires matching filename, legitimate
/// install/system directory, AND valid Authenticode signature / expected publisher so
/// masquerading binaries and unrelated signed apps cannot silently read credentials.
pub fn is_authorized_vault_reader(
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
    if matches!(
        app_name_lower,
        "tete.exe" | "tete-service.exe" | "tete" | "tete-service-linux"
    ) {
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
                || (is_any_signed
                    && matches!(
                        app_name_lower,
                        "chrome" | "google-chrome" | "chromium" | "firefox" | "brave"
                    ))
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
                || (is_any_signed && matches!(app_name_lower, "discord" | "telegram-desktop"))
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
                        | "ssh"
                        | "ssh-agent"
                        | "ssh-keygen"
                        | "git"
                        | "docker"
                        | "kubectl"
                        | "aws"
                        | "gh"
                        | "code"
                )
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn process_vault_guard(
    now: i64,
    sensitive_file_events: Vec<SensitiveFileEvent>,
    telemetry: &mut dyn TelemetrySource,
    trust: &dyn TrustVerifier,
    host: &dyn HostPlatform,
    sig_by_path: &HashMap<String, SignatureStatus>,
    trust_by_path: &HashMap<String, (TrustLevel, bool)>,
    vault_sig_cache: &mut HashMap<String, (SignatureStatus, i64)>,
    settings: ServiceSettings,
    rules: &[FirewallRule],
    wfp: &Option<Box<dyn FirewallBackend>>,
    quarantine_apps: &mut HashSet<String>,
    emitted_finding_keys: &mut HashSet<(String, SecurityFindingKind, String)>,
    new_findings: &mut Vec<SecurityFinding>,
    next_finding_id: &mut u64,
    wfp_dirty: &mut bool,
    active_blocks_changed: &mut bool,
) -> HashSet<String> {
    // ── Phase 2: Hardened Infostealer Credential / Browser Vault Guard ──
    let mut corroborated_apps: HashSet<String> = HashSet::new();
    for sev in sensitive_file_events {
        let (app_path, app_name) = match telemetry.process_image_path(sev.pid) {
            Some(p) => {
                let name = crate::path_util::file_name_any_sep(&p);
                let name = if name.is_empty() {
                    p.clone()
                } else {
                    name.to_string()
                };
                (p, name)
            }
            None => telemetry.resolve_process(sev.pid),
        };
        let app_lower = app_name.to_lowercase();
        let file_lower = sev.file_path.to_lowercase();
        let norm_path = host.normalize_path(&app_path).to_lowercase();
        let sig = if let Some(s) = sig_by_path.get(&norm_path) {
            s.clone()
        } else if let Some((cached_sig, ts)) = vault_sig_cache.get(&norm_path) {
            if now.saturating_sub(*ts) < 300 {
                cached_sig.clone()
            } else {
                let fresh = trust.verify_signature(std::path::Path::new(&app_path));
                vault_sig_cache.insert(norm_path.clone(), (fresh.clone(), now));
                fresh
            }
        } else {
            let fresh = trust.verify_signature(std::path::Path::new(&app_path));
            if vault_sig_cache.len() > 512 {
                vault_sig_cache.retain(|_, (_, ts)| now.saturating_sub(*ts) < 300);
            }
            vault_sig_cache.insert(norm_path.clone(), (fresh.clone(), now));
            fresh
        };
        if is_authorized_vault_reader(&app_path, &app_lower, &sig, sev.category, &file_lower) {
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
        let cred_trust =
            trust_by_path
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
                host,
                &app_path,
                cred_trust,
                cred_signed,
                true,
                rules,
                quarantine_apps,
            );
        if auto_blocked {
            *wfp_dirty = true;
            *active_blocks_changed = true;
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
            id: *next_finding_id,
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
        *next_finding_id += 1;
    }
    corroborated_apps
}
