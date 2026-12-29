//! Thin Windows service engine entry point wrapping `tete_core::engine`.

use std::sync::Arc;
use std::time::Duration;

use firewall_ipc::ServerEvent;
use tokio::sync::{broadcast, mpsc, watch};

pub use tete_core::engine::{import_feed_message, run_engine_with_platform, ServiceConfig};

use crate::ipc_server::{run_pipe_server, IncomingClientCommand};
use crate::platform::{HostPlatform, PlatformBundle};
use crate::platform_windows::{
    register_windows_platform_hooks, WindowsHostPlatform, WindowsPersistenceScanner,
    WindowsTelemetry, WindowsTrustVerifier,
};
use crate::sysres::spawn_process_sampler;

/// Run the privileged Windows firewall service over Named Pipe + WFP + ETW + IP Helper.
pub async fn run_engine(
    config: ServiceConfig,
    shutdown_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), String> {
    register_windows_platform_hooks();

    let host: Arc<dyn HostPlatform> = Arc::new(WindowsHostPlatform);
    host.harden_process();

    let db = crate::db::FirewallDb::open(&config.db_path)
        .map_err(|e| format!("Failed to open SQLite DB at {:?}: {e}", config.db_path))?;
    let settings = db.get_settings().unwrap_or_default();
    let db_dir = config
        .db_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let db_dir_load = db_dir.clone();
    let file_scanner =
        tokio::task::spawn_blocking(move || crate::filescan::FileScanner::load(&db_dir_load))
            .await
            .unwrap_or_else(|_| crate::filescan::FileScanner::builtin());
    drop(db);

    let wfp = match host.open_firewall(settings.managed_mode) {
        Ok(engine) => {
            tracing::info!(
                persistent = settings.managed_mode,
                "WFP Session + NetEvent subscriber opened cleanly"
            );
            Some(engine)
        }
        Err(e) => {
            tracing::warn!(error = %e, "WFP unavailable (running in unprivileged monitor mode)");
            None
        }
    };

    let bundle = PlatformBundle {
        host,
        telemetry: Box::new(WindowsTelemetry::new(wfp.is_some())),
        trust: Arc::new(WindowsTrustVerifier),
        persistence: Arc::new(WindowsPersistenceScanner),
        file_scanner: Some(file_scanner.clone()),
    };

    let (cmd_tx, cmd_rx) = mpsc::channel::<IncomingClientCommand>(256);
    let (event_tx, _) = broadcast::channel::<ServerEvent>(512);
    let pipe_shutdown = shutdown_rx.clone();
    let pipe_event_tx = event_tx.clone();
    let pipe_name = config.pipe_name.clone();
    let pipe_task = tokio::spawn(async move {
        if let Err(e) = run_pipe_server(pipe_name, cmd_tx, pipe_event_tx, pipe_shutdown).await {
            tracing::error!(error = %e, "IPC pipe server exited with error");
        }
    });

    let process_rx = spawn_process_sampler(Duration::from_secs(2), file_scanner);

    run_engine_with_platform(
        config,
        bundle,
        wfp,
        cmd_rx,
        event_tx,
        process_rx,
        pipe_task,
        shutdown_rx,
        shutdown_tx,
    )
    .await
}

#[cfg(test)]
#[path = "engine_win_tests.rs"]
mod tests;
