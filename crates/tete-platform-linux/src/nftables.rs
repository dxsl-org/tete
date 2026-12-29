//! Atomic `nftables` (`table inet tete`) backend implementing `tete_core::platform::FirewallBackend`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use firewall_ipc::{FirewallRule, RuleAction, RuleDirection, RuleTarget};
use tete_core::platform::FirewallBackend;
use tete_core::types::{WfpDropEvent, WfpProtectionOptions};

/// Well-known public DoH/DoT resolver IPs blocked when `block_doh_bypass` is enabled.
const PUBLIC_DOH_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
];

fn ip_family_match(target: &str, outbound: bool) -> Option<String> {
    let base = target.split('/').next().unwrap_or(target);
    let addr: IpAddr = base.parse().ok()?;
    let dir = if outbound { "daddr" } else { "saddr" };
    match addr {
        IpAddr::V4(_) => Some(format!("ip {dir} {target}")),
        IpAddr::V6(_) => Some(format!("ip6 {dir} {target}")),
    }
}

fn proto_port_clause(protocol: Option<u8>, remote_port: Option<u16>, outbound: bool) -> String {
    let port_dir = if outbound { "dport" } else { "sport" };
    match (protocol, remote_port) {
        (Some(6), Some(p)) => format!(" tcp {port_dir} {p}"),
        (Some(17), Some(p)) => format!(" udp {port_dir} {p}"),
        (Some(6), None) => " meta l4proto tcp".into(),
        (Some(17), None) => " meta l4proto udp".into(),
        (None, Some(p)) => format!(" meta l4proto {{ tcp, udp }} th {port_dir} {p}"),
        _ => String::new(),
    }
}

/// Render an atomic `nftables` ruleset for `table inet tete`.
/// Returns `(nft_script, rule_count)`.
pub fn render_nft_ruleset(
    rules: &[FirewallRule],
    options: &WfpProtectionOptions,
    resolved_domains: &HashMap<String, Vec<IpAddr>>,
    auto_blocked_ips: &HashMap<IpAddr, i64>,
) -> (String, usize) {
    let mut input_rules: Vec<String> = vec![
        "iifname \"lo\" accept".into(),
        "ct state established,related accept".into(),
    ];
    let mut output_rules: Vec<String> = vec![
        "oifname \"lo\" accept".into(),
        "ct state established,related accept".into(),
    ];
    let mut count = 0usize;

    let mut add_ip_rule =
        |target: &str, action: &str, dir: RuleDirection, proto: Option<u8>, port: Option<u16>| {
            if matches!(dir, RuleDirection::Outbound | RuleDirection::Both) {
                if let Some(m) = ip_family_match(target, true) {
                    output_rules.push(format!(
                        "{m}{} {action}",
                        proto_port_clause(proto, port, true)
                    ));
                    count += 1;
                }
            }
            if matches!(dir, RuleDirection::Inbound | RuleDirection::Both) {
                if let Some(m) = ip_family_match(target, false) {
                    input_rules.push(format!(
                        "{m}{} {action}",
                        proto_port_clause(proto, port, false)
                    ));
                    count += 1;
                }
            }
        };

    if options.lockdown {
        input_rules.push("drop comment \"tete-lockdown\"".into());
        output_rules.push("drop comment \"tete-lockdown\"".into());
        count += 2;
    } else {
        // 1. Auto-blocked attacker/C2 IPs (from both options and dynamic map)
        let mut blocked_set: Vec<IpAddr> = options.auto_blocked_ips.clone();
        blocked_set.extend(auto_blocked_ips.keys().copied());
        blocked_set.sort();
        blocked_set.dedup();
        for ip in blocked_set {
            add_ip_rule(&ip.to_string(), "drop", RuleDirection::Both, None, None);
        }

        // 2. Explicit Block rules (override Allow rules)
        for r in rules
            .iter()
            .filter(|r| r.enabled && r.action == RuleAction::Block)
        {
            match &r.target {
                RuleTarget::Ip { ip } => {
                    add_ip_rule(ip, "drop", r.direction, r.protocol, r.remote_port);
                }
                RuleTarget::Domain { domain } => {
                    let key = domain.trim().trim_start_matches("*.").to_lowercase();
                    if let Some(ips) = resolved_domains.get(&key) {
                        for ip in ips {
                            add_ip_rule(
                                &ip.to_string(),
                                "drop",
                                r.direction,
                                r.protocol,
                                r.remote_port,
                            );
                        }
                    }
                }
                RuleTarget::App { .. } => {
                    // Per-app enforcement on Linux requires eBPF cgroup/sock_addr or NFQUEUE
                    // (scheduled for Linux Milestone 2).
                }
            }
        }

        // 3. Explicit Allow rules
        for r in rules
            .iter()
            .filter(|r| r.enabled && r.action == RuleAction::Allow)
        {
            match &r.target {
                RuleTarget::Ip { ip } => {
                    add_ip_rule(ip, "accept", r.direction, r.protocol, r.remote_port);
                }
                RuleTarget::Domain { domain } => {
                    let key = domain.trim().trim_start_matches("*.").to_lowercase();
                    if let Some(ips) = resolved_domains.get(&key) {
                        for ip in ips {
                            add_ip_rule(
                                &ip.to_string(),
                                "accept",
                                r.direction,
                                r.protocol,
                                r.remote_port,
                            );
                        }
                    }
                }
                RuleTarget::App { .. } => {}
            }
        }

        // 4. DoH/DoT bypass shield
        if options.block_doh_bypass {
            for ip in PUBLIC_DOH_IPS {
                if let Some(m) = ip_family_match(ip, true) {
                    output_rules.push(format!("{m} tcp dport {{ 443, 853 }} drop"));
                    output_rules.push(format!("{m} udp dport {{ 443, 853 }} drop"));
                    count += 2;
                }
            }
        }

        // 5. PublicStrict inbound drop (allow DHCP replies + ICMPv6 neighbor discovery)
        if options.public_strict {
            input_rules.push("udp sport { 67, 547 } accept".into());
            input_rules.push("meta l4proto ipv6-icmp accept".into());
            input_rules.push("drop comment \"tete-public-strict\"".into());
            count += 1;
        }

        // 6. Zero-Leak bootstrap & default drop
        if options.zero_leak_whitelist {
            output_rules.push("udp dport { 53, 67, 68, 123, 546, 547 } accept".into());
            output_rules.push("tcp dport 53 accept".into());
            output_rules.push("meta l4proto ipv6-icmp accept".into());
            output_rules.push("drop comment \"tete-zero-leak\"".into());
            count += 1;
        }
    }

    let mut script = String::new();
    script.push_str("add table inet tete\n");
    script.push_str("flush table inet tete\n");
    script.push_str("table inet tete {\n");
    script.push_str("  chain input {\n");
    script.push_str("    type filter hook input priority filter; policy accept;\n");
    for line in &input_rules {
        script.push_str("    ");
        script.push_str(line);
        script.push('\n');
    }
    script.push_str("  }\n");
    script.push_str("  chain output {\n");
    script.push_str("    type filter hook output priority filter; policy accept;\n");
    for line in &output_rules {
        script.push_str("    ");
        script.push_str(line);
        script.push('\n');
    }
    script.push_str("  }\n");
    script.push_str("}\n");

    (script, count)
}

#[derive(Default)]
struct CachedNftState {
    rules: Vec<FirewallRule>,
    options: WfpProtectionOptions,
    resolved_domains: HashMap<String, Vec<IpAddr>>,
    auto_blocked_ips: HashMap<IpAddr, i64>,
}

pub struct LinuxFirewallBackend {
    state: CachedNftState,
}

impl LinuxFirewallBackend {
    /// Open the nftables backend after confirming root privileges and `nft` availability.
    pub fn open() -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            if unsafe { libc::geteuid() } != 0 {
                return Err("nftables backend requires root (CAP_NET_ADMIN)".into());
            }
            let status = std::process::Command::new("nft")
                .arg("--version")
                .output()
                .map_err(|e| format!("failed to execute nft: {e}"))?;
            if !status.status.success() {
                return Err("nft command returned non-zero status".into());
            }
            Ok(Self {
                state: CachedNftState::default(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("nftables backend is only available on Linux".into())
        }
    }

    #[cfg(target_os = "linux")]
    fn apply_script(script: &str) -> Result<(), String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn nft -f -: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("write nft script: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("wait nft: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "nft apply failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn apply_script(_script: &str) -> Result<(), String> {
        Err("nftables backend is only available on Linux".into())
    }
}

/// Remove `table inet tete` if present; succeeds with `0` when the table does not exist.
pub fn purge_all_tete_nft_tables() -> Result<usize, String> {
    #[cfg(target_os = "linux")]
    {
        let output = std::process::Command::new("nft")
            .args(["delete", "table", "inet", "tete"])
            .output()
            .map_err(|e| format!("nft delete table failed: {e}"))?;
        if output.status.success() {
            return Ok(1);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
            Ok(0)
        } else {
            Err(format!(
                "nft delete table inet tete failed: {}",
                stderr.trim()
            ))
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(0)
    }
}

impl FirewallBackend for LinuxFirewallBackend {
    fn sync_rules(
        &mut self,
        rules: &[FirewallRule],
        _quarantine_apps: &HashSet<String>,
        _session_allow_apps: &HashSet<String>,
        options: &WfpProtectionOptions,
        resolved_domains: &HashMap<String, Vec<IpAddr>>,
    ) -> Result<usize, String> {
        self.state.rules = rules.to_vec();
        self.state.options = options.clone();
        self.state.resolved_domains = resolved_domains.clone();
        let (script, count) = render_nft_ruleset(
            &self.state.rules,
            &self.state.options,
            &self.state.resolved_domains,
            &self.state.auto_blocked_ips,
        );
        Self::apply_script(&script)?;
        Ok(count)
    }

    fn sync_dynamic_blocks(
        &mut self,
        _quarantine_apps: &HashSet<String>,
        auto_blocked_ips: &HashMap<IpAddr, i64>,
    ) -> Result<usize, String> {
        self.state.auto_blocked_ips = auto_blocked_ips.clone();
        let (script, count) = render_nft_ruleset(
            &self.state.rules,
            &self.state.options,
            &self.state.resolved_domains,
            &self.state.auto_blocked_ips,
        );
        Self::apply_script(&script)?;
        Ok(count)
    }

    fn drain_drop_events(&self) -> Vec<WfpDropEvent> {
        Vec::new()
    }

    fn clear_active_filters(&mut self) -> Result<usize, String> {
        self.state = CachedNftState::default();
        purge_all_tete_nft_tables()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rule(
        id: i64,
        target: RuleTarget,
        action: RuleAction,
        direction: RuleDirection,
        protocol: Option<u8>,
        remote_port: Option<u16>,
    ) -> FirewallRule {
        FirewallRule {
            id,
            target,
            action,
            direction,
            enabled: true,
            created_at: 0,
            note: None,
            locked_by_admin: false,
            hit_count: 0,
            remote_port,
            protocol,
            expires_at: None,
        }
    }

    #[test]
    fn renders_ip_domain_doh_zero_leak_and_auto_blocks() {
        let rules = vec![
            sample_rule(
                1,
                RuleTarget::Ip {
                    ip: "203.0.113.0/24".into(),
                },
                RuleAction::Block,
                RuleDirection::Outbound,
                Some(6),
                Some(443),
            ),
            sample_rule(
                2,
                RuleTarget::Domain {
                    domain: "evil.example".into(),
                },
                RuleAction::Block,
                RuleDirection::Both,
                None,
                None,
            ),
            sample_rule(
                3,
                RuleTarget::Ip {
                    ip: "93.184.216.34".into(),
                },
                RuleAction::Allow,
                RuleDirection::Outbound,
                Some(17),
                Some(123),
            ),
        ];
        let mut domains = HashMap::new();
        domains.insert(
            "evil.example".into(),
            vec!["198.51.100.77".parse().unwrap()],
        );
        let mut auto_blocks = HashMap::new();
        auto_blocks.insert("198.51.100.99".parse().unwrap(), 9999);
        let opts = WfpProtectionOptions {
            lockdown: false,
            zero_leak_whitelist: true,
            block_doh_bypass: true,
            public_strict: true,
            auto_blocked_ips: vec![],
        };

        let (script, count) = render_nft_ruleset(&rules, &opts, &domains, &auto_blocks);
        assert!(count > 10);
        assert!(script.contains("add table inet tete"));
        assert!(script.contains("flush table inet tete"));
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("ip daddr 203.0.113.0/24 tcp dport 443 drop"));
        assert!(script.contains("ip daddr 198.51.100.77 drop"));
        assert!(script.contains("ip saddr 198.51.100.77 drop"));
        assert!(script.contains("ip daddr 198.51.100.99 drop"));
        assert!(script.contains("ip daddr 93.184.216.34 udp dport 123 accept"));
        assert!(script.contains("tcp dport { 443, 853 } drop"));
        assert!(script.contains("tete-public-strict"));
        assert!(script.contains("tete-zero-leak"));
    }

    #[test]
    fn renders_lockdown_preserving_loopback() {
        let opts = WfpProtectionOptions {
            lockdown: true,
            ..Default::default()
        };
        let (script, count) = render_nft_ruleset(&[], &opts, &HashMap::new(), &HashMap::new());
        assert_eq!(count, 2);
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("tete-lockdown"));
    }
}
