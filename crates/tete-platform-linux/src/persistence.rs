//! Linux persistence/autostart parsers (cross-platform tested) and scanner.

use std::path::Path;

use firewall_ipc::{AutorunEntry, AutorunLocation, TrustLevel};
use tete_core::filescan::FileScanner;
use tete_core::platform::{PersistenceScanner, TrustVerifier};
use tete_core::trust_types::SignatureStatus;

fn extract_first_token(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let rest = trimmed
        .strip_prefix('-')
        .or_else(|| trimmed.strip_prefix('@'))
        .or_else(|| trimmed.strip_prefix('+'))
        .unwrap_or(trimmed)
        .trim_start();
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        let token = &quoted[..end];
        (!token.is_empty()).then(|| token.to_string())
    } else if let Some(quoted) = rest.strip_prefix('\'') {
        let end = quoted.find('\'')?;
        let token = &quoted[..end];
        (!token.is_empty()).then(|| token.to_string())
    } else {
        rest.split_whitespace().next().map(str::to_string)
    }
}

fn make_entry(
    location: AutorunLocation,
    name: String,
    source: String,
    command: String,
    image_path: Option<String>,
    enabled: bool,
) -> AutorunEntry {
    AutorunEntry {
        location,
        name,
        source,
        command,
        image_path,
        image_exists: false,
        enabled,
        trust_level: TrustLevel::Unsigned,
        publisher: None,
        is_microsoft: false,
        risk_score: 0,
        risk_reasons: Vec::new(),
    }
}

/// Parse a `systemd` `.service` unit file and extract its `ExecStart=` command.
pub fn parse_systemd_service(
    unit_name: &str,
    source: &str,
    content: &str,
    enabled: bool,
) -> Option<AutorunEntry> {
    let mut in_service = false;
    let mut exec_start: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_service = line == "[Service]";
            continue;
        }
        if in_service {
            if let Some(val) = line.strip_prefix("ExecStart=") {
                let cmd = val.trim();
                if !cmd.is_empty() {
                    exec_start = Some(cmd.to_string());
                }
            }
        }
    }
    let command = exec_start?;
    let image_path = extract_first_token(&command);
    Some(make_entry(
        AutorunLocation::Service,
        unit_name.to_string(),
        source.to_string(),
        command,
        image_path,
        enabled,
    ))
}

/// Parse an XDG `.desktop` autostart entry.
pub fn parse_desktop_autostart(
    file_name: &str,
    source: &str,
    content: &str,
) -> Option<AutorunEntry> {
    let mut in_entry = false;
    let mut exec_cmd: Option<String> = None;
    let mut name: Option<String> = None;
    let mut enabled = true;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        if let Some(v) = line.strip_prefix("Name=") {
            if name.is_none() && !v.trim().is_empty() {
                name = Some(v.trim().to_string());
            }
        } else if let Some(v) = line.strip_prefix("Exec=") {
            let cmd = v.trim();
            if !cmd.is_empty() {
                exec_cmd = Some(cmd.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Hidden=") {
            if v.trim().eq_ignore_ascii_case("true") {
                enabled = false;
            }
        } else if let Some(v) = line.strip_prefix("X-GNOME-Autostart-enabled=") {
            if v.trim().eq_ignore_ascii_case("false") {
                enabled = false;
            }
        }
    }
    let command = exec_cmd?;
    let image_path = extract_first_token(&command);
    Some(make_entry(
        AutorunLocation::StartupFolder,
        name.unwrap_or_else(|| file_name.to_string()),
        source.to_string(),
        command,
        image_path,
        enabled,
    ))
}

/// Parse `/etc/crontab` or `/etc/cron.d/*` lines (`has_user_col = true`) or user crontabs (`false`).
pub fn parse_crontab_lines(source: &str, content: &str, has_user_col: bool) -> Vec<AutorunEntry> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Skip environment assignments like `PATH=/usr/bin:/bin` or `SHELL=/bin/sh`.
        if let Some((k, _)) = line.split_once('=') {
            if !k.contains(char::is_whitespace) && !k.starts_with('@') {
                continue;
            }
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let cmd_start = if line.starts_with('@') {
            if has_user_col {
                2
            } else {
                1
            }
        } else if has_user_col {
            6
        } else {
            5
        };
        if tokens.len() <= cmd_start {
            continue;
        }
        let command = tokens[cmd_start..].join(" ");
        let image_path = extract_first_token(&command);
        let label = format!("{} {}", tokens[0], image_path.as_deref().unwrap_or("cron"));
        out.push(make_entry(
            AutorunLocation::ScheduledTask,
            label,
            source.to_string(),
            command,
            image_path,
            true,
        ));
    }
    out
}

/// Parse `/etc/ld.so.preload` — every non-comment library entry is flagged `HighRisk`.
pub fn parse_ld_so_preload(source: &str, content: &str) -> Vec<AutorunEntry> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for lib in line.split_whitespace() {
            let mut entry = make_entry(
                AutorunLocation::AppInitDlls,
                lib.to_string(),
                source.to_string(),
                lib.to_string(),
                Some(lib.to_string()),
                true,
            );
            entry.trust_level = TrustLevel::HighRisk;
            entry.risk_score = 85;
            entry
                .risk_reasons
                .push("Shared library injected into all processes via /etc/ld.so.preload".into());
            out.push(entry);
        }
    }
    out
}

fn score_entry(entry: &mut AutorunEntry, trust: &dyn TrustVerifier, scanner: &FileScanner) {
    if let Some(ref img_str) = entry.image_path {
        let img = Path::new(img_str);
        if img.is_file() {
            entry.image_exists = true;
            let sig = trust.verify_signature(img);
            match &sig {
                SignatureStatus::Signed {
                    publisher,
                    is_microsoft,
                    ..
                } => {
                    entry.publisher = Some(publisher.clone());
                    entry.is_microsoft = *is_microsoft;
                    if entry.trust_level != TrustLevel::HighRisk {
                        entry.trust_level = if *is_microsoft {
                            TrustLevel::SystemTrusted
                        } else {
                            TrustLevel::VerifiedPublisher
                        };
                    }
                }
                SignatureStatus::Invalid { code } => {
                    entry.trust_level = TrustLevel::HighRisk;
                    entry.risk_score = entry.risk_score.max(80);
                    entry
                        .risk_reasons
                        .push(format!("Invalid binary trust/permissions (code {code:#x})"));
                }
                SignatureStatus::Unsigned | SignatureStatus::Pending => {
                    if entry.trust_level != TrustLevel::HighRisk {
                        entry.trust_level = TrustLevel::Unsigned;
                    }
                }
            }
            if let tete_core::filescan::FileVerdict::Malicious(reasons) =
                scanner.lookup_priority(img_str, &sig)
            {
                entry.trust_level = TrustLevel::HighRisk;
                entry.risk_score = entry.risk_score.max(95);
                entry.risk_reasons.extend(reasons);
            }
        }
        let lower = img_str.to_lowercase();
        if (lower.starts_with("/tmp/")
            || lower.starts_with("/var/tmp/")
            || lower.starts_with("/dev/shm/"))
            && entry.risk_score < 75
        {
            entry.trust_level = TrustLevel::HighRisk;
            entry.risk_score = entry.risk_score.max(75);
            entry
                .risk_reasons
                .push("Persistence target executes from world-writable temp path".into());
        }
    }
}

pub struct LinuxPersistenceScanner {
    trust: crate::trust::LinuxTrustVerifier,
}

impl Default for LinuxPersistenceScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxPersistenceScanner {
    pub fn new() -> Self {
        Self {
            trust: crate::trust::LinuxTrustVerifier::new(),
        }
    }
}

/// Parse `/etc/passwd` lines into deduplicated home directories for root (`uid == 0`)
/// and interactive human users (`1000 <= uid < 65534`), ignoring `/nonexistent` and `/dev/null`.
pub fn parse_passwd_user_homes(passwd_content: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in passwd_content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let _name = fields.next();
        let _pw = fields.next();
        let Some(uid_str) = fields.next() else {
            continue;
        };
        let _gid = fields.next();
        let _gecos = fields.next();
        let Some(home) = fields.next() else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if !(uid == 0 || (1000..65534).contains(&uid)) {
            continue;
        }
        let home = home.trim();
        if !home.starts_with('/') || home == "/nonexistent" || home == "/dev/null" {
            continue;
        }
        if seen.insert(home.to_string()) {
            out.push(std::path::PathBuf::from(home));
        }
    }
    out
}

impl PersistenceScanner for LinuxPersistenceScanner {
    fn scan_autoruns(&self, scanner: &FileScanner) -> Vec<AutorunEntry> {
        let mut entries = Vec::new();
        #[cfg(target_os = "linux")]
        {
            use std::collections::HashSet;
            use std::fs;
            use std::path::PathBuf;

            let mut homes: Vec<PathBuf> = Vec::new();
            let mut seen_homes: HashSet<PathBuf> = HashSet::new();
            if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
                if seen_homes.insert(h.clone()) {
                    homes.push(h);
                }
            }
            if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
                for h in parse_passwd_user_homes(&passwd) {
                    if seen_homes.insert(h.clone()) {
                        homes.push(h);
                    }
                }
            }

            let mut systemd_dirs = vec![PathBuf::from("/etc/systemd/system")];
            let mut desktop_dirs = vec![PathBuf::from("/etc/xdg/autostart")];
            for h in &homes {
                systemd_dirs.push(h.join(".config/systemd/user"));
                desktop_dirs.push(h.join(".config/autostart"));
            }

            for dir in systemd_dirs {
                if let Ok(rd) = fs::read_dir(&dir) {
                    for item in rd.flatten() {
                        let path = item.path();
                        if path.extension().and_then(|e| e.to_str()) != Some("service") {
                            continue;
                        }
                        if let Ok(content) = fs::read_to_string(&path) {
                            let unit = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("unknown.service");
                            let src = path.to_string_lossy();
                            if let Some(entry) = parse_systemd_service(unit, &src, &content, true) {
                                entries.push(entry);
                            }
                        }
                    }
                }
            }

            for dir in desktop_dirs {
                if let Ok(rd) = fs::read_dir(&dir) {
                    for item in rd.flatten() {
                        let path = item.path();
                        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                            continue;
                        }
                        if let Ok(content) = fs::read_to_string(&path) {
                            let fname = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("autostart.desktop");
                            let src = path.to_string_lossy();
                            if let Some(entry) = parse_desktop_autostart(fname, &src, &content) {
                                entries.push(entry);
                            }
                        }
                    }
                }
            }

            if let Ok(content) = fs::read_to_string("/etc/crontab") {
                entries.extend(parse_crontab_lines("/etc/crontab", &content, true));
            }
            if let Ok(rd) = fs::read_dir("/etc/cron.d") {
                for item in rd.flatten() {
                    let path = item.path();
                    if path.is_file() {
                        if let Ok(content) = fs::read_to_string(&path) {
                            entries.extend(parse_crontab_lines(
                                &path.to_string_lossy(),
                                &content,
                                true,
                            ));
                        }
                    }
                }
            }
            for spool_dir in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
                if let Ok(rd) = fs::read_dir(spool_dir) {
                    for item in rd.flatten() {
                        let path = item.path();
                        if path.is_file() {
                            if let Ok(content) = fs::read_to_string(&path) {
                                entries.extend(parse_crontab_lines(
                                    &path.to_string_lossy(),
                                    &content,
                                    false,
                                ));
                            }
                        }
                    }
                }
            }
            if let Ok(content) = fs::read_to_string("/etc/ld.so.preload") {
                entries.extend(parse_ld_so_preload("/etc/ld.so.preload", &content));
            }
        }
        for entry in &mut entries {
            score_entry(entry, &self.trust, scanner);
        }
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemd_desktop_cron_and_ld_preload() {
        let unit = "[Unit]\nDescription=Demo\n[Service]\nExecStart=-/usr/bin/demo --daemon\n";
        let svc = parse_systemd_service(
            "demo.service",
            "/etc/systemd/system/demo.service",
            unit,
            true,
        )
        .expect("systemd unit parsed");
        assert_eq!(svc.location, AutorunLocation::Service);
        assert_eq!(svc.image_path.as_deref(), Some("/usr/bin/demo"));

        let desktop = "[Desktop Entry]\nName=Hidden App\nExec=/usr/bin/app --tray\nX-GNOME-Autostart-enabled=false\n";
        let desk =
            parse_desktop_autostart("app.desktop", "/etc/xdg/autostart/app.desktop", desktop)
                .expect("desktop parsed");
        assert_eq!(desk.location, AutorunLocation::StartupFolder);
        assert_eq!(desk.name, "Hidden App");
        assert!(!desk.enabled);

        let cron = "SHELL=/bin/sh\n# comment\n*/5 * * * * root /tmp/beacon.sh --quiet\n@reboot root /usr/local/bin/job\n";
        let jobs = parse_crontab_lines("/etc/crontab", cron, true);
        assert_eq!(jobs.len(), 2);

        let passwd = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/zsh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
";
        let homes = parse_passwd_user_homes(passwd);
        assert_eq!(
            homes,
            vec![
                std::path::PathBuf::from("/root"),
                std::path::PathBuf::from("/home/alice"),
                std::path::PathBuf::from("/home/bob"),
            ]
        );
        assert_eq!(jobs[0].image_path.as_deref(), Some("/tmp/beacon.sh"));
        assert_eq!(jobs[1].image_path.as_deref(), Some("/usr/local/bin/job"));

        let preload = "# comment\n/tmp/evil.so\n";
        let libs = parse_ld_so_preload("/etc/ld.so.preload", preload);
        assert_eq!(libs.len(), 1);
        assert_eq!(libs[0].location, AutorunLocation::AppInitDlls);
        assert_eq!(libs[0].trust_level, TrustLevel::HighRisk);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_persistence_scan_executes_cleanly() {
        let scanner = FileScanner::builtin();
        let pers = LinuxPersistenceScanner::new();
        let _entries = pers.scan_autoruns(&scanner);
    }
}
