mod commands;
mod detections;
mod domain_cache;
mod helpers;
mod state;
mod vault_guard;

#[cfg(test)]
mod mock_tests;

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use firewall_ipc::{AutorunEntry, ServerEvent, StorageMode};
use tokio::sync::{broadcast, mpsc, watch};

use crate::platform::{FirewallBackend, PlatformBundle};
use crate::types::{IncomingClientCommand, ProcessSample};

use self::state::EngineState;

pub use self::vault_guard::is_authorized_vault_reader;

pub struct ServiceConfig {
    pub pipe_name: String,
    pub db_path: PathBuf,
    pub enable_ui_watchdog: bool,
    pub storage_mode: StorageMode,
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
}

/// Reply text for `ImportThreatFeed` covering network indicators, hash IOCs and YARA rules.
pub fn import_feed_message(
    is_yara: bool,
    net_added: usize,
    file: &crate::filescan::ImportSummary,
    total: usize,
) -> (bool, String) {
    let added = net_added + file.hashes_added + file.rules_added;
    let mut msg = if is_yara {
        format!(
            "Imported {} YARA-lite rules (total indicators: {total})",
            file.rules_added
        )
    } else {
        format!(
            "Imported {added} offline Threat Intel indicators ({} malware hashes; total: {total})",
            file.hashes_added
        )
    };
    if let Some(first) = file.errors.first() {
        msg.push_str(&format!(
            " — {} rule error(s), first: {first}",
            file.errors.len()
        ));
    }
    (added > 0 || file.errors.is_empty(), msg)
}

/// Run the platform-neutral core firewall engine with injected OS platform backends and IPC channels.
#[allow(clippy::too_many_arguments)]
pub async fn run_engine_with_platform(
    config: ServiceConfig,
    bundle: PlatformBundle,
    wfp: Option<Box<dyn FirewallBackend>>,
    mut cmd_rx: mpsc::Receiver<IncomingClientCommand>,
    event_tx: broadcast::Sender<ServerEvent>,
    mut process_rx: mpsc::UnboundedReceiver<ProcessSample>,
    pipe_task: tokio::task::JoinHandle<()>,
    mut shutdown_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), String> {
    let mut state = EngineState::init_with_platform(config, bundle, wfp, event_tx).await?;

    let mut telemetry_tick = tokio::time::interval(Duration::from_millis(250));
    let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
    let mut dns_refresh_tick = tokio::time::interval(Duration::from_secs(60));
    let mut housekeeping_tick = tokio::time::interval(Duration::from_secs(60));
    let mut watchdog_tick = tokio::time::interval(Duration::from_secs(3));
    // Background persistence sweep: first run after 60 s, then every 30 min.
    let mut autoruns_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(60),
        Duration::from_secs(1800),
    );
    let (autoruns_tx, mut autoruns_rx) = mpsc::unbounded_channel::<Vec<AutorunEntry>>();
    let (dns_res_tx, mut dns_res_rx) = mpsc::channel::<Vec<(String, Vec<IpAddr>)>>(4);

    loop {
        tokio::select! {
            _ = telemetry_tick.tick() => {
                state.handle_telemetry_tick();
            }

            _ = flush_tick.tick() => {
                state.handle_flush_tick();
            }

            _ = dns_refresh_tick.tick() => {
                state.handle_dns_refresh_tick(&dns_res_tx);
            }

            Some(dns_batch) = dns_res_rx.recv() => {
                state.handle_dns_refresh_result(dns_batch);
            }

            _ = housekeeping_tick.tick() => {
                state.handle_housekeeping_tick();
            }

            _ = watchdog_tick.tick() => {
                state.handle_watchdog_tick();
            }

            Some(proc_sample) = process_rx.recv() => {
                state.handle_process_sample(proc_sample);
            }

            _ = autoruns_tick.tick() => {
                state.handle_autoruns_tick(&autoruns_tx);
            }

            Some(entries) = autoruns_rx.recv() => {
                state.handle_autoruns_report(entries);
            }

            Some(incoming) = cmd_rx.recv() => {
                state.handle_client_command(incoming, &autoruns_tx, &shutdown_tx).await;
            }

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    state.teardown();
    let _ = pipe_task.await;
    tracing::info!("Tete core engine exited with clean teardown");
    Ok(())
}
