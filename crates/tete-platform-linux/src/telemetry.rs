//! Linux `/proc` + `fanotify` `TelemetrySource` implementation.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

use firewall_ipc::RuleAction;
use tete_core::path_util::file_name_any_sep;
use tete_core::platform::TelemetrySource;
use tete_core::types::{DnsQueryEvent, MonitorTickOutput, SensitiveFileEvent, StartedProcessEvent};

use crate::fanotify::FanotifyVaultGuard;
use crate::trust::LinuxTrustVerifier;

pub struct LinuxTelemetrySource {
    trust: LinuxTrustVerifier,
    fanotify: Option<FanotifyVaultGuard>,
    last_nic: Option<(u64, u64, Instant)>,
    seen_pids: HashSet<u32>,
    baseline_done: bool,
    started_queue: Mutex<Vec<StartedProcessEvent>>,
    pid_cache: HashMap<(u32, u64), (String, String)>,
}

impl Default for LinuxTelemetrySource {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxTelemetrySource {
    pub fn new() -> Self {
        let fanotify = match FanotifyVaultGuard::start() {
            Ok(g) => {
                tracing::info!("Linux fanotify Credential Vault Guard started");
                Some(g)
            }
            Err(e) => {
                tracing::debug!(error = %e, "fanotify Vault Guard unavailable; continuing with /proc polling");
                None
            }
        };
        Self {
            trust: LinuxTrustVerifier::new(),
            fanotify,
            last_nic: None,
            seen_pids: HashSet::new(),
            baseline_done: false,
            started_queue: Mutex::new(Vec::new()),
            pid_cache: HashMap::new(),
        }
    }
}

impl TelemetrySource for LinuxTelemetrySource {
    fn has_realtime_events(&self) -> bool {
        self.fanotify.is_some()
    }

    fn is_realtime_healthy(&self) -> bool {
        self.fanotify.as_ref().is_none_or(|f| f.is_running())
    }

    fn restart_realtime(&mut self) -> Result<(), String> {
        if let Some(mut old) = self.fanotify.take() {
            old.stop();
        }
        let started = FanotifyVaultGuard::start()?;
        self.fanotify = Some(started);
        Ok(())
    }

    fn drain_started_processes(&self) -> Vec<StartedProcessEvent> {
        self.started_queue
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }

    fn drain_sensitive_files(&self) -> Vec<SensitiveFileEvent> {
        self.fanotify
            .as_ref()
            .map(|f| f.drain_events())
            .unwrap_or_default()
    }

    fn drain_dns_events(&self) -> Vec<DnsQueryEvent> {
        Vec::new()
    }

    fn sample_network(
        &mut self,
        app_rules: &HashMap<String, RuleAction>,
        now_unix: i64,
    ) -> MonitorTickOutput {
        #[cfg(target_os = "linux")]
        {
            use std::net::IpAddr;
            use std::path::Path;

            use firewall_ipc::{AppTrafficRow, ConnectionSnapshot, TrustLevel};
            use tete_core::platform::TrustVerifier;
            use tete_core::trust_types::SignatureStatus;
            use tete_core::types::AppForensicMeta;

            use crate::proc_net::live;

            let (rx_now, tx_now) = live::read_live_nic_bytes();
            let now_inst = Instant::now();
            let (total_rx_bps, total_tx_bps) = match self.last_nic {
                Some((prev_rx, prev_tx, prev_t)) => {
                    let dt = now_inst.duration_since(prev_t).as_secs_f64().max(0.05);
                    (
                        (rx_now.saturating_sub(prev_rx) as f64 / dt) as u64,
                        (tx_now.saturating_sub(prev_tx) as f64 / dt) as u64,
                    )
                }
                None => (0, 0),
            };
            self.last_nic = Some((rx_now, tx_now, now_inst));

            let raw_sockets = live::collect_live_sockets();
            let mut connections = Vec::with_capacity(raw_sockets.len());
            type AppBucket = (String, Vec<u32>, Vec<(IpAddr, u16)>, u32);
            let mut by_app: HashMap<String, AppBucket> = HashMap::new();
            let mut newly_started = Vec::new();

            for sock in &raw_sockets {
                let (app_path, app_name) = if sock.pid > 0 {
                    self.resolve_process(sock.pid)
                } else {
                    ("unknown".into(), "unknown".into())
                };
                if sock.pid > 0 && self.seen_pids.insert(sock.pid) && self.baseline_done {
                    newly_started.push(StartedProcessEvent {
                        pid: sock.pid,
                        parent_pid: 0,
                        image_path: (app_path != "unknown").then(|| app_path.clone()),
                    });
                }
                let entry = by_app
                    .entry(app_path.clone())
                    .or_insert_with(|| (app_name.clone(), Vec::new(), Vec::new(), 0));
                if sock.pid > 0 && !entry.1.contains(&sock.pid) {
                    entry.1.push(sock.pid);
                }
                if !sock.remote_addr.is_unspecified() && sock.remote_port > 0 {
                    entry.2.push((sock.remote_addr, sock.remote_port));
                }
                if sock.state == "SYN_SENT" {
                    entry.3 += 1;
                }
                connections.push(ConnectionSnapshot {
                    protocol: sock.protocol,
                    local_addr: sock.local_addr.to_string(),
                    local_port: sock.local_port,
                    remote_addr: sock.remote_addr.to_string(),
                    remote_port: sock.remote_port,
                    remote_hostname: None,
                    state: sock.state.to_string(),
                    pid: sock.pid,
                    app_path,
                    app_name,
                    rx_bytes_per_sec: 0,
                    tx_bytes_per_sec: 0,
                });
            }
            self.baseline_done = true;
            if !newly_started.is_empty() {
                if let Ok(mut q) = self.started_queue.lock() {
                    q.extend(newly_started);
                    if q.len() > 512 {
                        let excess = q.len() - 512;
                        q.drain(..excess);
                    }
                }
            }

            let mut active_apps = Vec::with_capacity(by_app.len());
            let mut app_forensics = Vec::with_capacity(by_app.len());
            for (app_path, (app_name, pids, remotes, syn_sent_count)) in by_app {
                let sig = if app_path != "unknown" {
                    self.trust.verify_signature(Path::new(&app_path))
                } else {
                    SignatureStatus::Unsigned
                };
                let (trust_level, publisher, signature_is_signed) = match &sig {
                    SignatureStatus::Signed {
                        publisher,
                        is_microsoft,
                        ..
                    } => (
                        if *is_microsoft {
                            TrustLevel::SystemTrusted
                        } else {
                            TrustLevel::VerifiedPublisher
                        },
                        Some(publisher.clone()),
                        true,
                    ),
                    SignatureStatus::Invalid { .. } => (TrustLevel::HighRisk, None, false),
                    SignatureStatus::Unsigned | SignatureStatus::Pending => {
                        (TrustLevel::Unsigned, None, false)
                    }
                };
                let primary_remote = remotes
                    .first()
                    .map(|(ip, port)| format!("{ip}:{port}"))
                    .unwrap_or_default();
                let rule_action = app_rules
                    .get(&tete_core::path_util::path_match_key(&app_path))
                    .copied();
                let primary_pid = pids.first().copied().unwrap_or(0);
                let cmdline = if primary_pid > 0 {
                    live::read_process_cmdline(primary_pid)
                } else {
                    None
                };

                active_apps.push(AppTrafficRow {
                    app_path: app_path.clone(),
                    app_name: app_name.clone(),
                    active_connections: remotes.len() as u32,
                    primary_remote,
                    rx_bps: 0,
                    tx_bps: 0,
                    session_rx_bytes: 0,
                    session_tx_bytes: 0,
                    rule_action,
                    last_seen_unix: now_unix,
                    trust_level,
                    publisher,
                    risk_score: 0,
                    risk_reasons: Vec::new(),
                    sha256_prefix: None,
                    parent_name: None,
                    active_findings: Vec::new(),
                });
                app_forensics.push(AppForensicMeta {
                    app_path,
                    app_name,
                    primary_pid,
                    trust_level,
                    sha256: None,
                    signature: sig,
                    parent_name: None,
                    dll_sideload: None,
                    unbacked_rwx: None,
                    suspicious_lineage: None,
                    suspicious_cmdline: cmdline
                        .filter(|c| c.contains("base64 -d") || c.contains("/dev/tcp/")),
                    cpu_percent: 0.0,
                    high_cpu_streak: 0,
                    remote_endpoints: remotes,
                    unattributed_public_tcp: Vec::new(),
                    resolved_hostnames: Vec::new(),
                    syn_sent_count,
                    rx_delta: 0,
                    tx_delta: 0,
                    rx_bps: 0,
                    tx_bps: 0,
                    all_pids: pids,
                    signature_is_signed,
                });
            }

            MonitorTickOutput {
                total_rx_bps,
                total_tx_bps,
                active_apps,
                connections,
                raw_sockets,
                app_byte_deltas: Vec::new(),
                app_forensics,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                app_rules,
                now_unix,
                &self.trust,
                &self.last_nic,
                &self.seen_pids,
                self.baseline_done,
            );
            MonitorTickOutput {
                total_rx_bps: 0,
                total_tx_bps: 0,
                active_apps: Vec::new(),
                connections: Vec::new(),
                raw_sockets: Vec::new(),
                app_byte_deltas: Vec::new(),
                app_forensics: Vec::new(),
            }
        }
    }

    fn resolve_process(&mut self, pid: u32) -> (String, String) {
        #[cfg(target_os = "linux")]
        {
            let starttime = crate::proc_net::live::read_process_starttime(pid).unwrap_or(0);
            let cache_key = (pid, starttime);
            if starttime != 0 {
                if let Some(cached) = self.pid_cache.get(&cache_key) {
                    return cached.clone();
                }
            }
            let path = crate::proc_net::live::read_process_exe(pid)
                .or_else(|| crate::proc_net::live::read_process_comm(pid))
                .unwrap_or_else(|| format!("pid:{pid}"));
            let name = file_name_any_sep(&path);
            let name = if name.is_empty() {
                path.clone()
            } else {
                name.to_string()
            };
            let res = (path, name);
            if starttime != 0 {
                if self.pid_cache.len() > 2048 {
                    self.pid_cache.clear();
                }
                self.pid_cache.insert(cache_key, res.clone());
            }
            res
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &self.pid_cache;
            let path = format!("pid:{pid}");
            let name = file_name_any_sep(&path).to_string();
            (path, name)
        }
    }

    fn process_image_path(&self, pid: u32) -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            crate::proc_net::live::read_process_exe(pid)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            None
        }
    }

    fn prune(&mut self) {
        if self.seen_pids.len() > 4096 {
            self.seen_pids.clear();
            self.baseline_done = false;
        }
        if self.pid_cache.len() > 2048 {
            self.pid_cache.clear();
        }
    }

    fn stop_realtime(&mut self) {
        if let Some(mut f) = self.fanotify.take() {
            f.stop();
        }
    }
}
