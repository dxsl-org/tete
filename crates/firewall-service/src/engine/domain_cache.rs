use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use firewall_ipc::RuleTarget;
use tokio::sync::Semaphore;

use crate::monitor::resolve_domain_ips;

const DOMAIN_IP_TTL_SECS: i64 = 1800;

/// TTL-aware cache of resolved domain IPs so transient DNS outages do not clear
/// active WFP block filters and ETW DNS Event 3008 answers can feed CDN rotations live.
#[derive(Default)]
pub(super) struct DomainIpCache {
    entries: HashMap<String, HashMap<IpAddr, i64>>,
}

impl DomainIpCache {
    pub(super) fn record_ips(&mut self, domain: &str, ips: &[IpAddr], now_unix: i64) -> bool {
        if ips.is_empty() {
            return false;
        }
        let key = domain.trim().trim_end_matches('.').to_lowercase();
        let map = self.entries.entry(key).or_default();
        let mut changed = false;
        for &ip in ips {
            if !map.contains_key(&ip) && map.len() >= 64 {
                if let Some((&oldest_ip, _)) = map.iter().min_by_key(|(_, &ts)| ts) {
                    map.remove(&oldest_ip);
                }
            }
            if map.insert(ip, now_unix).is_none() {
                changed = true;
            }
        }
        changed
    }

    pub(super) fn prune(&mut self, active_domains: &HashSet<String>, now_unix: i64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|dom, _| active_domains.contains(dom));
        let mut changed = self.entries.len() != before;
        for ips in self.entries.values_mut() {
            let b = ips.len();
            ips.retain(|_, &mut ts| now_unix.saturating_sub(ts) <= DOMAIN_IP_TTL_SECS);
            if ips.len() != b {
                changed = true;
            }
        }
        changed
    }

    pub(super) fn snapshot_active(&self, now_unix: i64) -> HashMap<String, Vec<IpAddr>> {
        self.entries
            .iter()
            .map(|(dom, ips)| {
                let active: Vec<IpAddr> = ips
                    .iter()
                    .filter(|(_, &ts)| now_unix.saturating_sub(ts) <= DOMAIN_IP_TTL_SECS)
                    .map(|(&ip, _)| ip)
                    .collect();
                (dom.clone(), active)
            })
            .collect()
    }

    pub(super) fn all_ips(&self) -> Vec<IpAddr> {
        self.entries
            .values()
            .flat_map(|m| m.keys().copied())
            .collect()
    }
}

pub(super) fn enabled_domain_set(rules: &[firewall_ipc::FirewallRule]) -> HashSet<String> {
    rules
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| match &r.target {
            RuleTarget::Domain { domain } => {
                Some(domain.trim().trim_end_matches('.').to_lowercase())
            }
            _ => None,
        })
        .collect()
}

pub(super) async fn resolve_domains_concurrently(
    rules: &[firewall_ipc::FirewallRule],
) -> Vec<(String, Vec<IpAddr>)> {
    let domains: Vec<String> = enabled_domain_set(rules).into_iter().collect();
    if domains.is_empty() {
        return Vec::new();
    }
    let sem = Arc::new(Semaphore::new(8));
    let mut handles = Vec::with_capacity(domains.len());
    for dom in domains {
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let ips = resolve_domain_ips(&dom).await;
            (dom, ips)
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(pair) = h.await {
            out.push(pair);
        }
    }
    out
}
