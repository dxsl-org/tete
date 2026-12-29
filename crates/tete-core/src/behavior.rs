use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use firewall_ipc::SecurityFindingKind;

const SAFE_CDN_SUFFIXES: &[&str] = &[
    "cloudfront.net",
    "akamaiedge.net",
    "akadns.net",
    "1e100.net",
    "googleusercontent.com",
    "amazonaws.com",
    "trafficmanager.net",
    "azureedge.net",
    "windows.com",
    "microsoft.com",
    "office.com",
    "live.com",
    "digicert.com",
    "in-addr.arpa",
    "ip6.arpa",
    "local",
];

/// High-frequency English / natural domain character bigrams used for fast
/// offline 2nd-order Markov plausibility scoring against DGA domains.
const COMMON_BIGRAMS: &[&str] = &[
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of", "ed",
    "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le", "ve", "co",
    "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si",
    "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec", "pr", "no", "ct", "us",
    "ac", "ot", "il", "tr", "ly", "nc", "et", "ut", "ss", "so", "rs", "un", "lo", "wa", "ge", "ie",
    "wh", "ee", "wi", "em", "ad", "ol", "rt", "po", "we", "na", "ul", "ni", "ts", "mo", "ow", "pa",
    "im", "mi", "ai", "sh", "ir", "su", "id", "os", "iv", "ia", "am", "fi", "ci", "vi", "pl", "ig",
    "tu", "ev", "ld", "ry", "mp", "fe", "bl", "ab", "gh", "ty", "op", "wo", "sa", "ay", "ex", "ke",
    "fr", "oo", "av", "ag", "if", "ap", "ud", "up", "da", "cl", "ou", "gr", "sp", "go", "cr", "br",
    "dr", "fl", "gl", "sc", "sk", "sl", "sm", "sn", "sw", "tw", "wr", "ph", "qu", "ck", "ng", "nk",
    "nt", "nd", "rd", "rn", "rm",
];

const LATERAL_PORTS: &[u16] = &[445, 3389, 135, 139, 22, 5985, 5986, 1433, 3306];

/// Compute Shannon entropy $H(X) = -\sum p_i \log_2 p_i$ of a domain label.
pub fn shannon_entropy(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 128];
    let mut total = 0u32;
    for b in s.bytes() {
        if (b as usize) < 128 {
            freq[b as usize] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let t = total as f32;
    let mut h = 0.0f32;
    for &c in &freq {
        if c > 0 {
            let p = c as f32 / t;
            h -= p * p.log2();
        }
    }
    h
}

/// Linguistic plausibility score in `[0.0, 1.0]` approximating a 2nd-order character
/// Markov model (bigram transition hits + vowel ratio + consonant-cluster & digit-mix penalties).
pub fn bigram_markov_plausibility(label: &str) -> f32 {
    let clean: String = label
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if clean.len() < 4 {
        return 1.0;
    }

    let bytes = clean.as_bytes();
    let mut bigram_hits = 0u32;
    let mut alpha_pairs = 0u32;
    let mut transitions_alpha_digit = 0u32;
    let mut vowels = 0u32;
    let mut digits = 0u32;
    let mut max_consonants = 0u32;
    let mut cur_consonants = 0u32;

    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            digits += 1;
            cur_consonants = 0;
        } else if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
            vowels += 1;
            cur_consonants = 0;
        } else {
            cur_consonants += 1;
            max_consonants = max_consonants.max(cur_consonants);
        }

        if i + 1 < bytes.len() {
            let a = bytes[i];
            let next = bytes[i + 1];
            if a.is_ascii_alphabetic() && next.is_ascii_alphabetic() {
                alpha_pairs += 1;
                let pair = [a, next];
                if let Ok(s) = std::str::from_utf8(&pair) {
                    if COMMON_BIGRAMS.contains(&s) {
                        bigram_hits += 1;
                    }
                }
            } else if a.is_ascii_alphabetic() != next.is_ascii_alphabetic() {
                transitions_alpha_digit += 1;
            }
        }
    }

    let bigram_ratio = if alpha_pairs > 0 {
        (bigram_hits as f32 / alpha_pairs as f32).min(1.0)
    } else {
        0.0
    };
    let vowel_ratio = vowels as f32 / bytes.len() as f32;
    let digit_ratio = digits as f32 / bytes.len() as f32;

    let mut score = bigram_ratio * 0.70 + (vowel_ratio * 1.4).min(0.30);
    if max_consonants >= 5 {
        score -= (max_consonants - 4) as f32 * 0.14;
    }
    if transitions_alpha_digit >= 4 {
        score -= (transitions_alpha_digit - 3) as f32 * 0.10;
    }
    if digit_ratio > 0.45 {
        score -= 0.25;
    }
    score.clamp(0.0, 1.0)
}

fn is_safe_cdn_domain(domain: &str) -> bool {
    SAFE_CDN_SUFFIXES
        .iter()
        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
}

fn registrable_base(domain: &str) -> String {
    if let Some((reg, _)) = crate::intrusion::extract_registrable_and_sld(domain) {
        return reg;
    }
    let parts: Vec<&str> = domain.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        domain.to_string()
    }
}

#[derive(Default)]
struct TunnelWindow {
    window_start: i64,
    unique_long_subs: HashSet<String>,
    encoded_bytes: usize,
    txt_null_queries: u32,
    last_alerted: i64,
}

/// Real-time DGA & DNS Tunneling detector fed by `Microsoft-Windows-DNS-Client` ETW.
#[derive(Default)]
pub struct DnsBehaviorAnalyzer {
    windows: HashMap<(u32, String), TunnelWindow>,
    dga_cooldown: HashMap<(u32, String), i64>,
}

impl DnsBehaviorAnalyzer {
    pub fn inspect_query(
        &mut self,
        now_unix: i64,
        pid: u32,
        domain: &str,
        qtype: u16,
    ) -> Option<(SecurityFindingKind, String)> {
        let dom = domain.trim().trim_end_matches('.').to_lowercase();
        if dom.len() < 6 || !dom.contains('.') || is_safe_cdn_domain(&dom) {
            return None;
        }

        let labels: Vec<&str> = dom.split('.').filter(|l| !l.is_empty()).collect();
        if labels.len() < 2 {
            return None;
        }
        let base = registrable_base(&dom);

        // 1. DNS Tunneling sliding 60-second window per (pid, base_domain)
        let entry = self
            .windows
            .entry((pid, base.clone()))
            .or_insert_with(|| TunnelWindow {
                window_start: now_unix,
                ..Default::default()
            });
        if now_unix.saturating_sub(entry.window_start) > 60 {
            entry.window_start = now_unix;
            entry.unique_long_subs.clear();
            entry.encoded_bytes = 0;
            entry.txt_null_queries = 0;
        }

        // TXT = 16, NULL = 10
        if qtype == 16 || qtype == 10 {
            entry.txt_null_queries += 1;
        }
        if let Some(sub) = dom.strip_suffix(&format!(".{base}")) {
            if sub.len() >= 20 && entry.unique_long_subs.insert(sub.to_string()) {
                entry.encoded_bytes += sub.len();
            }
        }

        if (entry.unique_long_subs.len() >= 12
            || entry.encoded_bytes >= 500
            || entry.txt_null_queries >= 20)
            && now_unix.saturating_sub(entry.last_alerted) >= 120
        {
            entry.last_alerted = now_unix;
            return Some((
                SecurityFindingKind::DnsTunneling,
                format!(
                    "DNS tunneling to {base}: {} unique long subdomains ({} encoded bytes, {} TXT/NULL queries in 60s)",
                    entry.unique_long_subs.len(),
                    entry.encoded_bytes,
                    entry.txt_null_queries
                ),
            ));
        }

        // 2. DGA (Domain Generation Algorithm) check on SLD or leftmost label
        let sld_owned = crate::intrusion::extract_registrable_and_sld(&dom)
            .map(|(_, s)| s)
            .unwrap_or_else(|| labels[labels.len() - 2].to_string());
        let sld = sld_owned.as_str();
        let leftmost = labels[0];
        let candidate = if sld.len() >= 10 { sld } else { leftmost };
        if candidate.len() >= 10 {
            let ent = shannon_entropy(candidate);
            let markov = bigram_markov_plausibility(candidate);
            let is_dga = (candidate.len() >= 12 && ent >= 3.70 && markov < 0.32)
                || (candidate.len() >= 10 && markov < 0.16 && ent >= 3.0);
            if is_dga {
                let last = self
                    .dga_cooldown
                    .get(&(pid, base.clone()))
                    .copied()
                    .unwrap_or(0);
                if now_unix.saturating_sub(last) >= 120 {
                    self.dga_cooldown.insert((pid, base), now_unix);
                    return Some((
                        SecurityFindingKind::DnsDga,
                        format!(
                            "Suspected DGA domain '{dom}' (Shannon entropy={ent:.2}, Markov plausibility={markov:.2})"
                        ),
                    ));
                }
            }
        }

        None
    }

    /// Prune expired sliding windows and cooldown entries for multi-day stability.
    pub fn prune(&mut self, now_unix: i64) {
        self.windows
            .retain(|_, w| now_unix.saturating_sub(w.window_start) <= 180);
        if self.windows.len() > 4096 {
            self.windows.clear();
        }
        self.dga_cooldown
            .retain(|_, ts| now_unix.saturating_sub(*ts) <= 300);
        if self.dga_cooldown.len() > 4096 {
            self.dga_cooldown.clear();
        }
    }
}

/// RITA-style C2 Beaconing detector using Bowley Skewness and Median Absolute Deviation (MADM)
/// over inter-arrival time deltas and payload sizes.
#[derive(Default)]
struct BeaconSeries {
    timestamps: VecDeque<f64>,
    sizes: VecDeque<f64>,
    last_burst_ts: f64,
    last_alert_ts: f64,
}

#[derive(Default)]
pub struct BeaconAnalyzer {
    series: HashMap<(String, String, u16), BeaconSeries>,
}

impl BeaconAnalyzer {
    /// Record an outbound activity burst for `(app_path, remote_ip, remote_port)`.
    /// Returns `Some((rita_score, median_interval_secs, detail))` when periodic C2 beaconing is detected.
    pub fn record_activity(
        &mut self,
        now_secs: f64,
        app_path: &str,
        remote_ip: &str,
        remote_port: u16,
        tx_bytes: u64,
    ) -> Option<(f32, f64, String)> {
        if remote_ip == "0.0.0.0"
            || remote_ip == "::"
            || remote_ip.starts_with("127.")
            || remote_ip == "::1"
            || remote_port == 0
        {
            return None;
        }
        let key = (app_path.to_lowercase(), remote_ip.to_string(), remote_port);
        let entry = self.series.entry(key).or_default();

        // Coalesce packets within 1.5s into a single burst.
        if entry.last_burst_ts > 0.0 && (now_secs - entry.last_burst_ts) < 1.5 {
            if let Some(last_size) = entry.sizes.back_mut() {
                *last_size += tx_bytes as f64;
            }
            return None;
        }

        entry.last_burst_ts = now_secs;
        if entry.timestamps.len() >= 32 {
            entry.timestamps.pop_front();
            entry.sizes.pop_front();
        }
        entry.timestamps.push_back(now_secs);
        entry.sizes.push_back(tx_bytes.max(1) as f64);

        if entry.timestamps.len() < 9 {
            return None;
        }
        if entry.last_alert_ts > 0.0 && (now_secs - entry.last_alert_ts) < 600.0 {
            return None;
        }

        let mut deltas: Vec<f64> = entry
            .timestamps
            .iter()
            .zip(entry.timestamps.iter().skip(1))
            .map(|(a, b)| (b - a).max(0.0))
            .collect();
        deltas.sort_by(|a, b| a.total_cmp(b));

        let (q1, q2, q3) = quartiles(&deltas);
        if q2 < 2.0 {
            return None;
        }

        // 1. Bowley Skewness score (1.0 = perfectly symmetric)
        let iqr = q3 - q1;
        let skew_score = if iqr < 0.001 {
            1.0
        } else {
            let bowley = ((q1 + q3 - 2.0 * q2) / iqr).abs();
            (1.0 - bowley).clamp(0.0, 1.0)
        };

        // 2. Median Absolute Deviation (MADM) of time deltas
        let madm_time = median_abs_dev(&deltas, q2);
        let madm_score = (1.0 - (madm_time / 30.0)).clamp(0.0, 1.0);

        // 3. Payload size consistency via MADM
        let mut sizes: Vec<f64> = entry.sizes.iter().copied().collect();
        sizes.sort_by(|a, b| a.total_cmp(b));
        let (_, size_q2, _) = quartiles(&sizes);
        let size_madm = median_abs_dev(&sizes, size_q2);
        let size_score = (1.0 - (size_madm / size_q2.max(256.0))).clamp(0.0, 1.0);

        let rita_score = (0.40 * madm_score + 0.35 * skew_score + 0.25 * size_score) as f32;
        if rita_score >= 0.80 {
            entry.last_alert_ts = now_secs;
            return Some((
                rita_score,
                q2,
                format!(
                    "RITA C2 beacon pattern to {remote_ip}:{remote_port} (score={rita_score:.2}, interval≈{q2:.1}s, MADM={madm_time:.1}s, {} bursts)",
                    entry.timestamps.len()
                ),
            ));
        }

        None
    }

    /// Prune idle beacon series for multi-day stability.
    pub fn prune(&mut self, now_secs: f64) {
        self.series
            .retain(|_, s| (now_secs - s.last_burst_ts) <= 1800.0);
        if self.series.len() > 4096 {
            self.series.clear();
        }
    }
}

fn quartiles(sorted: &[f64]) -> (f64, f64, f64) {
    let n = sorted.len();
    let at = |frac: f64| -> f64 {
        let idx = ((n - 1) as f64 * frac).round() as usize;
        sorted[idx.min(n - 1)]
    };
    (at(0.25), at(0.50), at(0.75))
}

fn median_abs_dev(sorted: &[f64], med: f64) -> f64 {
    let mut devs: Vec<f64> = sorted.iter().map(|v| (v - med).abs()).collect();
    devs.sort_by(|a, b| a.total_cmp(b));
    quartiles(&devs).1
}

#[derive(Default)]
struct AppBaseline {
    ewma_tx_bps: f64,
    cusum_drift_bytes: f64,
    total_rx: u64,
    total_tx: u64,
    samples: u32,
    last_exfil_alert: i64,
    last_seen: i64,
}

#[derive(Default)]
struct LanScanWindow {
    window_start: i64,
    targets: HashSet<(IpAddr, u16)>,
    weighted_score: u32,
    last_alert: i64,
}

/// Detects Data Exfiltration (Producer-Consumer Ratio `PCR` + EWMA baseline)
/// and Ransomware LAN Lateral Movement / Port Sweeps.
pub struct TrafficAnomalyAnalyzer {
    baselines: HashMap<String, AppBaseline>,
    lan_scans: HashMap<String, LanScanWindow>,
    exfil_min_bytes: u64,
}

impl Default for TrafficAnomalyAnalyzer {
    fn default() -> Self {
        Self::new(15 * 1024 * 1024) // 15 MB default upload floor
    }
}

impl TrafficAnomalyAnalyzer {
    pub fn new(exfil_min_bytes: u64) -> Self {
        Self {
            baselines: HashMap::new(),
            lan_scans: HashMap::new(),
            exfil_min_bytes,
        }
    }

    /// Update per-app EWMA/PCR state and return an Exfiltration alert if anomalous upload spike occurs.
    pub fn check_exfiltration(
        &mut self,
        now_unix: i64,
        app_path: &str,
        rx_delta: u64,
        tx_delta: u64,
        tx_bps: u64,
    ) -> Option<String> {
        let key = app_path.to_lowercase();
        let b = self.baselines.entry(key).or_default();
        b.last_seen = now_unix;
        b.total_rx = b.total_rx.saturating_add(rx_delta);
        b.total_tx = b.total_tx.saturating_add(tx_delta);
        b.samples = b.samples.saturating_add(1);

        let prev_ewma = b.ewma_tx_bps;
        // Slow EWMA baseline (alpha = 0.05) so sudden upload spikes stand out clearly.
        b.ewma_tx_bps = if b.samples == 1 {
            tx_bps as f64
        } else {
            0.95 * b.ewma_tx_bps + 0.05 * (tx_bps as f64)
        };

        // Page's Tabular CUSUM accumulator for low-and-slow throttled drip exfiltration.
        let tick_denom = (tx_delta + rx_delta) as f64;
        if tick_denom > 0.0 {
            let tick_pcr = (tx_delta as f64 - rx_delta as f64) / tick_denom;
            let slack_k = (prev_ewma * 0.35).max(8_192.0);
            if tick_pcr >= 0.65 {
                b.cusum_drift_bytes =
                    (b.cusum_drift_bytes + (tx_delta as f64 * tick_pcr) - slack_k).max(0.0);
            } else {
                b.cusum_drift_bytes = (b.cusum_drift_bytes - rx_delta as f64 * 0.5).max(0.0);
            }
        }

        let denom = (b.total_tx + b.total_rx) as f64;
        if denom < 1.0 {
            return None;
        }
        let pcr = (b.total_tx as f64 - b.total_rx as f64) / denom;

        // 1. Sudden high-rate upload spike (PCR + EWMA)
        let spike_threshold = (prev_ewma * 4.0).max(250_000.0);
        if b.total_tx >= self.exfil_min_bytes
            && pcr >= 0.65
            && (tx_bps as f64) >= spike_threshold
            && now_unix.saturating_sub(b.last_exfil_alert) >= 300
        {
            b.last_exfil_alert = now_unix;
            b.cusum_drift_bytes = 0.0;
            return Some(format!(
                "Anomalous upload spike: {:.1} MB uploaded (PCR={pcr:.2}, rate={:.1} KB/s vs baseline {:.1} KB/s)",
                b.total_tx as f64 / (1024.0 * 1024.0),
                tx_bps as f64 / 1024.0,
                prev_ewma / 1024.0
            ));
        }

        // 2. Page's Tabular CUSUM change-point alert for steady low-and-slow drip exfiltration
        let cusum_threshold = (self.exfil_min_bytes as f64) * 0.60;
        if b.cusum_drift_bytes >= cusum_threshold
            && pcr >= 0.60
            && now_unix.saturating_sub(b.last_exfil_alert) >= 300
        {
            let drift_mb = b.cusum_drift_bytes / (1024.0 * 1024.0);
            b.last_exfil_alert = now_unix;
            b.cusum_drift_bytes = 0.0;
            return Some(format!(
                "CUSUM low-and-slow data exfiltration: {:.1} MB cumulative asymmetric upload drift (PCR={pcr:.2}, rate={:.1} KB/s)",
                drift_mb,
                tx_bps as f64 / 1024.0
            ));
        }
        None
    }

    /// Track RFC1918 LAN targets touched by `app_path` in a 10-second rolling window.
    pub fn check_lan_scan(
        &mut self,
        now_unix: i64,
        app_path: &str,
        remote_endpoints: &[(IpAddr, u16)],
    ) -> Option<String> {
        let key = app_path.to_lowercase();
        let win = self.lan_scans.entry(key).or_insert_with(|| LanScanWindow {
            window_start: now_unix,
            ..Default::default()
        });
        if now_unix.saturating_sub(win.window_start) > 10 {
            win.window_start = now_unix;
            win.targets.clear();
            win.weighted_score = 0;
        }

        for &(ip, port) in remote_endpoints {
            if port == 0 || !is_lan_private(ip) {
                continue;
            }
            if win.targets.insert((ip, port)) {
                let w = if LATERAL_PORTS.contains(&port) { 2 } else { 1 };
                win.weighted_score = win.weighted_score.saturating_add(w);
            }
        }

        if win.weighted_score >= 16 && now_unix.saturating_sub(win.last_alert) >= 60 {
            win.last_alert = now_unix;
            let count = win.targets.len();
            return Some(format!(
                "Rapid LAN lateral-movement / port sweep: {count} internal endpoints probed in 10s (score={})",
                win.weighted_score
            ));
        }
        None
    }

    /// Prune idle traffic baselines and LAN scan windows for multi-day stability.
    pub fn prune(&mut self, now_unix: i64) {
        self.baselines
            .retain(|_, b| now_unix.saturating_sub(b.last_seen) <= 3600);
        if self.baselines.len() > 2048 {
            self.baselines.clear();
        }
        self.lan_scans
            .retain(|_, w| now_unix.saturating_sub(w.window_start) <= 120);
        if self.lan_scans.len() > 2048 {
            self.lan_scans.clear();
        }
    }
}

fn is_lan_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn dga_and_dns_tunneling_detection() {
        let mut dns = DnsBehaviorAnalyzer::default();

        // Legitimate domains & CDNs should pass cleanly.
        assert!(dns.inspect_query(1000, 50, "api.github.com", 1).is_none());
        assert!(dns
            .inspect_query(1000, 50, "d3a8f9k2m1p4.cloudfront.net", 1)
            .is_none());
        assert!(dns
            .inspect_query(1000, 50, "login.microsoftonline.com", 1)
            .is_none());

        // High-entropy random DGA domain should trigger DnsDga.
        let dga = dns.inspect_query(1000, 55, "x9k2m7q4p8z1v5n3w6.ru", 1);
        assert!(matches!(dga, Some((SecurityFindingKind::DnsDga, _))));

        // Rapid unique long Base64-like subdomains should trigger DnsTunneling.
        let mut saw_tunnel = false;
        for i in 0..14 {
            let sub = format!("4a6f686e446f6578736c73{i:04}abcd.tunnel-evil.org");
            if let Some((SecurityFindingKind::DnsTunneling, _)) =
                dns.inspect_query(1005 + i as i64, 77, &sub, 16)
            {
                saw_tunnel = true;
                break;
            }
        }
        assert!(saw_tunnel, "Expected DNS tunneling burst to be detected");
    }

    #[test]
    fn rita_beaconing_distinguishes_c2_from_human_browsing() {
        let mut beacon = BeaconAnalyzer::default();

        // 1. Periodic C2 heartbeat: every 30s ± 1.5s jitter, ~128 bytes
        let mut detected = false;
        let jitters = [-1.0, 0.5, 1.2, -0.8, 0.3, -1.1, 0.9, -0.4, 0.6, -0.2];
        let mut t = 100.0;
        for (i, &j) in jitters.iter().enumerate() {
            t += 30.0 + j;
            if let Some((score, med, _)) = beacon.record_activity(
                t,
                r"C:\Temp\agent.exe",
                "198.51.100.9",
                443,
                128 + (i as u64 % 8),
            ) {
                assert!(score >= 0.80);
                assert!((med - 30.0).abs() < 3.0);
                detected = true;
            }
        }
        assert!(detected, "Expected RITA C2 beacon to be detected");

        // 2. Erratic human browsing: wild gaps & wildly varying payload sizes
        let human_gaps = [2.0, 95.0, 3.0, 240.0, 12.0, 5.0, 180.0, 4.0, 310.0, 2.0];
        let human_sizes = [
            400, 150_000, 1_200, 900_000, 3_400, 45_000, 800, 500_000, 2_100, 95_000,
        ];
        let mut ht = 500.0;
        for (&g, &sz) in human_gaps.iter().zip(human_sizes.iter()) {
            ht += g;
            assert!(
                beacon
                    .record_activity(ht, r"C:\Apps\browser.exe", "93.184.216.34", 443, sz)
                    .is_none(),
                "Human browsing should not trigger C2 beacon alert"
            );
        }
    }

    #[test]
    fn exfiltration_pcr_and_lan_port_scan_detection() {
        let mut traffic = TrafficAnomalyAnalyzer::new(10 * 1024 * 1024);
        // Establish low baseline
        for i in 0..5 {
            assert!(traffic
                .check_exfiltration(1000 + i, r"C:\Apps\sync.exe", 50_000, 10_000, 5_000)
                .is_none());
        }
        // Sudden 12 MB pure upload spike -> DataExfiltration
        let exfil = traffic.check_exfiltration(
            1010,
            r"C:\Apps\sync.exe",
            100_000,
            12 * 1024 * 1024,
            2_500_000,
        );
        assert!(exfil.is_some());

        // Probing 9 distinct LAN hosts on SMB port 445 -> LanPortScan
        let targets: Vec<(IpAddr, u16)> = (1..=9)
            .map(|host| (IpAddr::V4(Ipv4Addr::new(192, 168, 1, host)), 445))
            .collect();
        let scan = traffic.check_lan_scan(2000, r"C:\Temp\worm.exe", &targets);
        assert!(scan.is_some());
    }

    #[test]
    fn cusum_catches_low_and_slow_throttled_exfiltration() {
        // Floor = 5 MB -> CUSUM threshold = 3 MB; rate stays at 60 KB/s (well below 250 KB/s spike floor)
        let mut traffic = TrafficAnomalyAnalyzer::new(5 * 1024 * 1024);
        let mut triggered = false;
        for tick in 0..80 {
            if let Some(msg) = traffic.check_exfiltration(
                3000 + tick,
                r"C:\Temp\stealer.exe",
                1_500,
                80_000,
                60_000,
            ) {
                assert!(msg.starts_with("CUSUM low-and-slow"));
                triggered = true;
                break;
            }
        }
        assert!(
            triggered,
            "Expected Page's Tabular CUSUM to catch slow drip exfiltration"
        );

        // Normal download-heavy browsing must never trigger CUSUM
        for tick in 0..80 {
            assert!(traffic
                .check_exfiltration(4000 + tick, r"C:\Apps\browser.exe", 150_000, 15_000, 15_000,)
                .is_none());
        }
    }
}
