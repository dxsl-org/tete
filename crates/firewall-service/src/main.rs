use std::path::PathBuf;

use firewall_ipc::{StorageMode, DEFAULT_PIPE_NAME};
use firewall_service::db::FirewallDb;
use firewall_service::engine::{run_engine, ServiceConfig};
use firewall_service::managed::{
    install_managed_pc, is_current_process_elevated_admin, uninstall_managed_pc,
};
use firewall_service::service_scm::{
    install_windows_service, run_windows_service, uninstall_windows_service,
};
use firewall_service::wfp::WfpEngine;
use tokio::sync::watch;

fn print_help() {
    println!(
        "Tete Service (100% User-Mode WFP + ETW + IP Helper)\n\
         Usage:\n\
           tete-service [--daemon] [--pipe <name>] [--db <path>]\n\
           tete-service --service\n\
           tete-service --install-service\n\
           tete-service --uninstall-service\n\
           tete-service --install-managed [--no-uac]\n\
           tete-service --uninstall-managed [--no-uac]\n\
           tete-service --teardown\n\
           tete-service --help"
    );
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();
    let mut db_path: Option<PathBuf> = None;
    let mut mode = "daemon";
    let mut prompt_uac = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_help();
                return;
            }
            "--service" => mode = "service",
            "--daemon" => mode = "daemon",
            "--install-service" => mode = "install",
            "--uninstall-service" => mode = "uninstall",
            "--install-managed" => mode = "install-managed",
            "--uninstall-managed" => mode = "uninstall-managed",
            "--no-uac" => prompt_uac = false,
            "--teardown" => mode = "teardown",
            "--pipe" if i + 1 < args.len() => {
                pipe_name = args[i + 1].clone();
                i += 1;
            }
            "--db" if i + 1 < args.len() => {
                db_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_help();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    match mode {
        "service" => {
            if let Err(e) = run_windows_service() {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        "install" => match install_windows_service() {
            Ok(()) => println!("TeteService installed and started (depends on BFE)."),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "uninstall" => match uninstall_windows_service() {
            Ok(()) => {}
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "install-managed" => match install_managed_pc(prompt_uac) {
            Ok(()) => println!(
                "Tete installed in Managed Mode (C:\\Program Files\\Tete, RBAC Option B active)."
            ),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(5);
            }
        },
        "uninstall-managed" => match uninstall_managed_pc(prompt_uac) {
            Ok(()) => println!("Tete Managed deployment cleanly uninstalled."),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(5);
            }
        },
        "teardown" => {
            if !is_current_process_elevated_admin() {
                eprintln!("Access denied: Administrator privileges required for --teardown.");
                std::process::exit(5);
            }
            match WfpEngine::purge_all_tagged_artifacts() {
                Ok(n) => println!("Clean WFP teardown succeeded: removed {n} tagged filters, sublayer, and provider."),
                Err(e) => {
                    eprintln!("WFP teardown skipped/failed: {e}");
                    std::process::exit(0);
                }
            }
        }
        _ => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let ctrl_c_tx = shutdown_tx.clone();
            rt.spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("Ctrl+C received; initiating clean WFP teardown...");
                let _ = ctrl_c_tx.send(true);
            });

            let (resolved_db_path, storage_mode) = match db_path {
                Some(explicit) => {
                    let lower = explicit.to_string_lossy().to_lowercase();
                    let local_root = std::env::var("LOCALAPPDATA")
                        .unwrap_or_default()
                        .to_lowercase();
                    let prog_data = std::env::var("PROGRAMDATA")
                        .unwrap_or_default()
                        .to_lowercase();
                    let mode = if !local_root.is_empty() && lower.starts_with(&local_root) {
                        StorageMode::LocalAppDataFallback
                    } else if !prog_data.is_empty() && lower.starts_with(&prog_data) {
                        StorageMode::ManagedProgramData
                    } else {
                        StorageMode::PortableExeDir
                    };
                    (explicit, mode)
                }
                None => FirewallDb::default_db_location(),
            };
            let cfg = ServiceConfig {
                pipe_name,
                db_path: resolved_db_path,
                enable_ui_watchdog: false,
                storage_mode,
            };
            if let Err(e) = rt.block_on(run_engine(cfg, shutdown_rx, shutdown_tx)) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
}
