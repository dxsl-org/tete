use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Bitwise Radix / Binary Prefix Trie for O(32) IPv4 and O(128) IPv6 CIDR matching.
#[derive(Default)]
struct TrieNode {
    zero: Option<Box<TrieNode>>,
    one: Option<Box<TrieNode>>,
    tag: Option<String>,
}

#[derive(Default)]
pub struct IpPrefixTrie {
    v4_root: TrieNode,
    v6_root: TrieNode,
    count: usize,
}

impl IpPrefixTrie {
    pub fn insert_v4(&mut self, addr: Ipv4Addr, prefix_len: u8, tag: String) -> bool {
        let bits = u32::from(addr);
        let len = prefix_len.min(32);
        let mut node = &mut self.v4_root;
        for i in 0..len {
            let bit = (bits >> (31 - i)) & 1;
            node = if bit == 0 {
                node.zero.get_or_insert_with(Default::default)
            } else {
                node.one.get_or_insert_with(Default::default)
            };
        }
        let changed = node.tag.as_deref() != Some(tag.as_str());
        if node.tag.is_none() {
            self.count += 1;
        }
        node.tag = Some(tag);
        changed
    }

    pub fn insert_v6(&mut self, addr: Ipv6Addr, prefix_len: u8, tag: String) -> bool {
        let bits = u128::from(addr);
        let len = prefix_len.min(128);
        let mut node = &mut self.v6_root;
        for i in 0..len {
            let bit = (bits >> (127 - i)) & 1;
            node = if bit == 0 {
                node.zero.get_or_insert_with(Default::default)
            } else {
                node.one.get_or_insert_with(Default::default)
            };
        }
        let changed = node.tag.as_deref() != Some(tag.as_str());
        if node.tag.is_none() {
            self.count += 1;
        }
        node.tag = Some(tag);
        changed
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&str> {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let mut node = &self.v4_root;
                let mut best = node.tag.as_deref();
                for i in 0..32 {
                    let bit = (bits >> (31 - i)) & 1;
                    let next = if bit == 0 { &node.zero } else { &node.one };
                    match next {
                        Some(child) => {
                            node = child;
                            if node.tag.is_some() {
                                best = node.tag.as_deref();
                            }
                        }
                        None => break,
                    }
                }
                best
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let mut node = &self.v6_root;
                let mut best = node.tag.as_deref();
                for i in 0..128 {
                    let bit = (bits >> (127 - i)) & 1;
                    let next = if bit == 0 { &node.zero } else { &node.one };
                    match next {
                        Some(child) => {
                            node = child;
                            if node.tag.is_some() {
                                best = node.tag.as_deref();
                            }
                        }
                        None => break,
                    }
                }
                best
            }
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Reversed-label Domain Suffix Trie matching exact domains and all subdomains (`*.evil.tld`).
#[derive(Default)]
struct DomainNode {
    children: HashMap<String, DomainNode>,
    tag: Option<String>,
}

#[derive(Default)]
pub struct DomainSuffixTrie {
    root: DomainNode,
    count: usize,
}

impl DomainSuffixTrie {
    pub fn insert(&mut self, domain: &str, tag: String) -> bool {
        let clean = domain.trim().trim_matches('.').to_lowercase();
        if clean.is_empty() || !clean.contains('.') {
            return false;
        }
        let mut node = &mut self.root;
        for label in clean.split('.').rev() {
            if label.is_empty() {
                continue;
            }
            node = node.children.entry(label.to_string()).or_default();
        }
        let changed = node.tag.as_deref() != Some(tag.as_str());
        if node.tag.is_none() {
            self.count += 1;
        }
        node.tag = Some(tag);
        changed
    }

    pub fn lookup(&self, domain: &str) -> Option<&str> {
        let clean = domain.trim().trim_matches('.').to_lowercase();
        let mut node = &self.root;
        let mut best = node.tag.as_deref();
        for label in clean.split('.').rev() {
            match node.children.get(label) {
                Some(child) => {
                    node = child;
                    if node.tag.is_some() {
                        best = node.tag.as_deref();
                    }
                }
                None => break,
            }
        }
        best
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Built-in curated offline indicators (safe sinkhole / RFC documentation threat-test CIDRs
/// & high-confidence malware/miner sinkhole domains) plus user-imported local threat feeds.
const BUILTIN_OFFLINE_FEED: &str = r#"
# Built-in offline Threat Intelligence baseline (zero false-positive baseline)
198.51.100.0/24 ; ThreatIntel-Test-C2-Range
203.0.113.0/24 ; ThreatIntel-Test-Botnet-Range
2001:db8:bad::/48 ; ThreatIntel-Test-IPv6-C2
feodotracker-c2.invalid ; Feodo-Botnet-Test
cryptominer-pool.invalid ; Cryptojacking-Pool
ransom-dropper.invalid ; Ransomware-Dropper
coinhive.com ; Known-Cryptojacker
coin-hive.com ; Known-Cryptojacker
authedmine.com ; Known-Cryptojacker
cnhv.co ; Known-Cryptojacker
"#;

pub struct ThreatIntelStore {
    ips: IpPrefixTrie,
    domains: DomainSuffixTrie,
    custom_feed_path: PathBuf,
}

impl ThreatIntelStore {
    pub fn load_default(db_dir: &Path) -> Self {
        let feed_path = db_dir.join("threat_feeds").join("custom_blocklist.txt");
        let mut store = Self {
            ips: IpPrefixTrie::default(),
            domains: DomainSuffixTrie::default(),
            custom_feed_path: feed_path.clone(),
        };
        store.import_text(BUILTIN_OFFLINE_FEED, false);
        if let Ok(contents) = std::fs::read_to_string(&feed_path) {
            store.import_text(&contents, false);
        }
        store
    }

    /// Parse and load IP, CIDR, plain domain, or `hosts` (`0.0.0.0 bad.tld`) lines.
    pub fn import_text(&mut self, text: &str, persist: bool) -> usize {
        let mut added = 0usize;
        let mut persisted_lines = Vec::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Strip inline `#` comment and split optional `; tag`.
            let before_hash = line.split('#').next().unwrap_or("").trim();
            let (entry_raw, tag) = match before_hash.split_once(';') {
                Some((e, t)) => (e.trim(), t.trim().to_string()),
                None => (before_hash, "Offline-Threat-Feed".to_string()),
            };
            if entry_raw.is_empty() {
                continue;
            }

            // Support `hosts` file format: `0.0.0.0 evil.com` or `127.0.0.1 evil.com`
            let mut parts = entry_raw.split_whitespace();
            let first = parts.next().unwrap_or("");
            let second = parts.next();
            let indicator = if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                if let Some(dom) = second {
                    dom
                } else {
                    continue;
                }
            } else {
                first
            };

            if self.insert_indicator(indicator, tag, persist) {
                added += 1;
                persisted_lines.push(line.to_string());
            }
        }

        if persist && !persisted_lines.is_empty() {
            // Cap custom_blocklist.txt at 8 MiB to prevent disk exhaustion.
            const MAX_CUSTOM_BLOCKLIST_BYTES: u64 = 8 * 1024 * 1024;
            let cur_len = std::fs::metadata(&self.custom_feed_path)
                .map(|m| m.len())
                .unwrap_or(0);
            if cur_len < MAX_CUSTOM_BLOCKLIST_BYTES {
                if let Some(parent) = self.custom_feed_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.custom_feed_path)
                {
                    use std::io::Write;
                    for l in persisted_lines {
                        let _ = writeln!(file, "{l}");
                    }
                }
            }
        }

        added
    }

    fn is_non_routable_or_private_v6(v6: Ipv6Addr, strict_user_import: bool) -> bool {
        let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
        let is_ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
        if v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || is_link_local
            || (strict_user_import && is_ula)
        {
            return true;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            return v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || (strict_user_import && v4.is_private());
        }
        false
    }

    fn insert_indicator(&mut self, indicator: &str, tag: String, strict_user_import: bool) -> bool {
        let min_v4_prefix = if strict_user_import { 16 } else { 8 };
        let min_v6_prefix = if strict_user_import { 32 } else { 16 };

        if let Some((ip_part, prefix_part)) = indicator.split_once('/') {
            if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
                if let Ok(p) = prefix_part.parse::<u8>() {
                    if p >= min_v4_prefix
                        && p <= 32
                        && !v4.is_loopback()
                        && !v4.is_unspecified()
                        && !v4.is_link_local()
                        && !v4.is_multicast()
                        && (!strict_user_import || !v4.is_private())
                    {
                        return self.ips.insert_v4(v4, p, tag);
                    }
                }
            } else if let Ok(v6) = ip_part.parse::<Ipv6Addr>() {
                if let Ok(p) = prefix_part.parse::<u8>() {
                    if p >= min_v6_prefix
                        && p <= 128
                        && !Self::is_non_routable_or_private_v6(v6, strict_user_import)
                    {
                        return self.ips.insert_v6(v6, p, tag);
                    }
                }
            }
            return false;
        }

        if let Ok(v4) = indicator.parse::<Ipv4Addr>() {
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || (strict_user_import && v4.is_private())
            {
                return false;
            }
            return self.ips.insert_v4(v4, 32, tag);
        }
        if let Ok(v6) = indicator.parse::<Ipv6Addr>() {
            if Self::is_non_routable_or_private_v6(v6, strict_user_import) {
                return false;
            }
            return self.ips.insert_v6(v6, 128, tag);
        }

        // Otherwise treat as domain suffix if valid hostname syntax (reject bare 2-level ccTLDs).
        let clean = indicator
            .trim()
            .trim_start_matches("*.")
            .trim_matches('.')
            .to_lowercase();
        if clean.len() >= 4
            && clean.contains('.')
            && !crate::intrusion::is_multi_part_tld(&clean)
            && clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return self.domains.insert(&clean, tag);
        }
        false
    }

    pub fn check_ip(&self, ip: IpAddr) -> Option<&str> {
        self.ips.lookup(ip)
    }

    pub fn check_domain(&self, domain: &str) -> Option<&str> {
        self.domains.lookup(domain)
    }

    pub fn total_count(&self) -> usize {
        self.ips.len() + self.domains.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_radix_trie_matches_v4_and_v6_cidrs() {
        let mut trie = IpPrefixTrie::default();
        trie.insert_v4(Ipv4Addr::new(185, 220, 101, 0), 24, "Tor-Exit".into());
        trie.insert_v6(
            "2001:db8:bad::".parse::<Ipv6Addr>().unwrap(),
            48,
            "Bad-IPv6".into(),
        );

        assert_eq!(
            trie.lookup(IpAddr::V4(Ipv4Addr::new(185, 220, 101, 42))),
            Some("Tor-Exit")
        );
        assert_eq!(
            trie.lookup(IpAddr::V4(Ipv4Addr::new(185, 220, 102, 1))),
            None
        );
        assert_eq!(
            trie.lookup(IpAddr::V6("2001:db8:bad:1::99".parse().unwrap())),
            Some("Bad-IPv6")
        );
    }

    #[test]
    fn domain_suffix_trie_and_hosts_importer() {
        let mut store = ThreatIntelStore::load_default(&std::env::temp_dir());
        let added = store.import_text(
            "
            # sample hosts and cidr feed
            0.0.0.0 evil-tracker.org # comment
            192.0.2.10 ; Custom-C2
            malware.example.net ; Malware-Host
            ",
            false,
        );
        assert_eq!(added, 3);
        assert!(store.check_domain("evil-tracker.org").is_some());
        assert!(store.check_domain("sub.api.evil-tracker.org").is_some());
        assert!(store.check_domain("notevil-tracker.org").is_none());
        assert_eq!(
            store.check_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            Some("Custom-C2")
        );

        // Wildcard domains strip `*.`, while IPv6 ULA and IPv4-mapped loopback/private are rejected.
        let strict_added = store.import_text(
            "
            *.wildcard.evil.example ; Wildcard-C2
            fd00::1 ; Local-ULA
            ::ffff:127.0.0.1 ; Mapped-Loopback
            ::ffff:192.168.1.5 ; Mapped-Private
            ",
            true,
        );
        assert_eq!(strict_added, 1);
        assert_eq!(
            store.check_domain("c2.wildcard.evil.example"),
            Some("Wildcard-C2")
        );
        assert!(store.check_ip("fd00::1".parse().unwrap()).is_none());
        assert!(store
            .check_ip("::ffff:127.0.0.1".parse().unwrap())
            .is_none());
    }
}
