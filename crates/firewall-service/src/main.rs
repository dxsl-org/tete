use std::io::IsTerminal;
use std::path::PathBuf;

use firewall_ipc::{StorageMode, DEFAULT_PIPE_NAME};
use firewall_service::banner::{render_cli_banner, stdout_supports_color};
use firewall_service::db::FirewallDb;
use firewall_service::engine::{run_engine, ServiceConfig};
use firewall_service::logging::init_file_and_stderr_logging;
use firewall_service::managed::{
    install_managed_pc, install_personal_pc, is_current_process_elevated_admin,
    uninstall_managed_pc,
};
use firewall_service::service_scm::{
    install_windows_service, run_windows_service, uninstall_windows_service,
};
use firewall_service::wfp::WfpEngine;
use tokio::sync::watch;

fn print_help() {
    println!(
        "{}\n\n\
         Usage:\n\
           tete-service [--daemon] [--pipe <name>] [--db <path>]\n\
           tete-service --service\n\
           tete-service --install-service\n\
           tete-service --uninstall-service\n\
           tete-service --install-personal [--no-uac]\n\
           tete-service --install-managed [--no-uac]\n\
           tete-service --uninstall-managed [--no-uac]\n\
           tete-service --teardown\n\
           tete-service --help",
        render_cli_banner(env!("CARGO_PKG_VERSION"), stdout_supports_color())
    );
}

fn main() {
    firewall_service::platform_windows::register_windows_platform_hooks();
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
            "--install-personal" => mode = "install-personal",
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

    let log_base_dir = if mode == "service" || FirewallDb::managed_db_path().exists() {
        PathBuf::from(firewall_service::managed::MANAGED_DATA_DIR)
    } else if let Some(ref p) = db_path {
        p.parent().map(|d| d.to_path_buf()).unwrap_or_else(|| {
            FirewallDb::default_db_location()
                .0
                .parent()
                .unwrap()
                .to_path_buf()
        })
    } else {
        FirewallDb::default_db_location()
            .0
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let mut safe_to_log_to_file = true;
    if is_current_process_elevated_admin()
        && log_base_dir
            .to_string_lossy()
            .eq_ignore_ascii_case(firewall_service::managed::MANAGED_DATA_DIR)
        && (std::fs::create_dir_all(&log_base_dir).is_err()
            || firewall_service::managed::harden_directory_dacl(&log_base_dir, false).is_err())
    {
        eprintln!(
            "Security refusal: {} failed reparse-point / DACL hardening; disabling file logging.",
            log_base_dir.display()
        );
        safe_to_log_to_file = false;
    }
    if safe_to_log_to_file {
        init_file_and_stderr_logging(&log_base_dir.join("logs"), "tete-service", "info");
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
        "install-personal" => match install_personal_pc(prompt_uac) {
            Ok(()) => println!(
                "Tete Security installed as a 24/7 personal service (C:\\Program Files\\Tete)."
            ),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(5);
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
            firewall_service::etw::EtwNetworkCollector::stop_orphaned_session();
            let managed_dir = std::path::Path::new(firewall_service::managed::MANAGED_DATA_DIR);
            if managed_dir.is_dir() {
                let _ = firewall_service::hardening::rollback_hardening(managed_dir);
            }
            let (data_dir, _) = firewall_service::db::resolve_portable_data_dir("firewall.db");
            let _ = firewall_service::hardening::rollback_hardening(&data_dir);
            match WfpEngine::purge_all_tagged_artifacts() {
                Ok(n) => println!("Clean WFP teardown succeeded: removed {n} tagged filters, sublayer, and provider."),
                Err(e) => {
                    eprintln!("WFP teardown failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            if std::io::stdout().is_terminal() {
                println!(
                    "{}\n",
                    render_cli_banner(env!("CARGO_PKG_VERSION"), stdout_supports_color())
                );
            }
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
                    let norm_explicit = PathBuf::from(
                        firewall_service::managed::normalize_rule_path(&explicit.to_string_lossy())
                            .to_lowercase(),
                    );
                    let local_root = std::env::var("LOCALAPPDATA")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .map(|s| {
                            PathBuf::from(
                                firewall_service::managed::normalize_rule_path(&s).to_lowercase(),
                            )
                        });
                    let prog_data = std::env::var("PROGRAMDATA")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .map(|s| {
                            PathBuf::from(
                                firewall_service::managed::normalize_rule_path(&s).to_lowercase(),
                            )
                        });
                    let mode = if local_root
                        .as_ref()
                        .is_some_and(|r| norm_explicit.starts_with(r))
                    {
                        StorageMode::LocalAppDataFallback
                    } else if prog_data
                        .as_ref()
                        .is_some_and(|r| norm_explicit.starts_with(r))
                    {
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
                on_ready: None,
            };
            if let Err(e) = rt.block_on(run_engine(cfg, shutdown_rx, shutdown_tx)) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
}
