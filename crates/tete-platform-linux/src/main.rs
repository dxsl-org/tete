//! `tete-service-linux` — Linux daemon preview built on `tete-core` + `tete-platform-linux`.

use std::io::IsTerminal;

use tete_core::banner::render_cli_banner_with_subtitle;

const LINUX_SUBTITLE: &str = "Linux nftables Firewall & Behavior Monitor";

fn should_color_stdout() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn print_help() {
    let use_color = should_color_stdout();
    println!(
        "{}",
        render_cli_banner_with_subtitle(env!("CARGO_PKG_VERSION"), LINUX_SUBTITLE, use_color)
    );
    println!(
        "Usage: tete-service-linux [OPTIONS]\n\
         \n\
         Options:\n\
           --daemon            Run the Linux firewall & monitor daemon\n\
           --db <path>         Path to SQLite firewall database\n\
           --socket <path>     Path to Unix Domain Socket\n\
           --teardown          Remove `table inet tete` nftables rules and exit\n\
           --version           Print version and exit\n\
           --help, -h          Print this help message and exit"
    );
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    use std::path::PathBuf;
    use tokio::sync::{broadcast, mpsc, watch};

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "--version") {
        println!("tete-service-linux {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--teardown") {
        match tete_platform_linux::purge_all_tete_nft_tables() {
            Ok(n) => println!("Removed {n} Tete nftables table(s)."),
            Err(e) => {
                eprintln!("Teardown failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let mut db_path: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" if i + 1 < args.len() => {
                db_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--socket" if i + 1 < args.len() => {
                socket_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let is_root = unsafe { libc::geteuid() } == 0;
    let (db_path, storage_mode) = match db_path {
        Some(explicit) => {
            let mode = if explicit.starts_with("/var/lib/tete") {
                firewall_ipc::StorageMode::ManagedProgramData
            } else {
                firewall_ipc::StorageMode::PortableExeDir
            };
            (explicit, mode)
        }
        None if is_root => {
            use std::os::unix::fs::PermissionsExt;
            let managed_dir = PathBuf::from("/var/lib/tete");
            if std::fs::create_dir_all(&managed_dir).is_ok() {
                let _ =
                    std::fs::set_permissions(&managed_dir, std::fs::Permissions::from_mode(0o700));
            }
            (
                managed_dir.join("firewall.db"),
                firewall_ipc::StorageMode::ManagedProgramData,
            )
        }
        None => tete_core::db::FirewallDb::default_db_location(),
    };
    let log_dir = db_path
        .parent()
        .map(|p| p.join("logs"))
        .unwrap_or_else(|| PathBuf::from("/tmp/tete-logs"));
    tete_core::logging::init_file_and_stderr_logging(&log_dir, "tete-service-linux", "info");

    let use_color = should_color_stdout();
    eprintln!(
        "{}",
        render_cli_banner_with_subtitle(env!("CARGO_PKG_VERSION"), LINUX_SUBTITLE, use_color)
    );

    let socket_path =
        socket_path.unwrap_or_else(tete_platform_linux::ipc_unix::default_socket_path);
    let mut bundle = tete_platform_linux::build_linux_platform_bundle();
    let firewall = match bundle.host.open_firewall(false) {
        Ok(fw) => {
            tracing::info!("nftables firewall backend initialized");
            Some(fw)
        }
        Err(e) => {
            tracing::warn!(error = %e, "Starting in unprivileged monitor mode (nftables inactive)");
            None
        }
    };

    let (cmd_tx, cmd_rx) = mpsc::channel(128);
    let (event_tx, _) = broadcast::channel(256);
    let scanner = tete_core::filescan::FileScanner::load(
        db_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new(".")),
    );
    bundle.file_scanner = Some(scanner.clone());
    let (process_rx, proc_stop_tx) = tete_platform_linux::spawn_linux_process_sampler(scanner);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let sock_for_task = socket_path.clone();
    let event_tx_for_ipc = event_tx.clone();
    let shutdown_rx_for_ipc = shutdown_rx.clone();
    let ipc_task = tokio::spawn(async move {
        if let Err(e) = tete_platform_linux::ipc_unix::run_unix_ipc_server(
            &sock_for_task,
            cmd_tx,
            event_tx_for_ipc,
            shutdown_rx_for_ipc,
        )
        .await
        {
            tracing::error!(error = %e, "Unix IPC server exited with error");
        }
    });

    let shutdown_tx_sig = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = proc_stop_tx.send(true);
            let _ = shutdown_tx_sig.send(true);
        }
    });

    let config = tete_core::engine::ServiceConfig {
        pipe_name: socket_path.to_string_lossy().into_owned(),
        db_path,
        enable_ui_watchdog: false,
        storage_mode,
        on_ready: None,
    };

    if let Err(e) = tete_core::engine::run_engine_with_platform(
        config,
        bundle,
        firewall,
        cmd_rx,
        event_tx,
        process_rx,
        ipc_task,
        shutdown_rx,
        shutdown_tx,
    )
    .await
    {
        tracing::error!(error = %e, "Engine exited with error");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version") {
        println!("tete-service-linux {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    print_help();
    eprintln!("\nNote: tete-service-linux daemon runtime requires Linux.");
}
