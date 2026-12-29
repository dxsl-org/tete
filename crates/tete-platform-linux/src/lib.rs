//! Linux platform adapter implementing `tete-core`'s 5 Platform Traits.
//!
//! Pure parsers and ruleset generators (`proc_net`, `nftables`, `fanotify`, `sysres`, `trust`,
//! `persistence`, `vault_paths`) compile and unit-test on both Windows and Linux. Live Linux
//! syscalls (`/proc`, `fanotify`, `nft` cgroupv2, `dpkg`/`rpm`/`pacman`, Unix Domain Socket
//! `SO_PEERCRED`) are gated under `#[cfg(target_os = "linux")]`.

pub mod fanotify;
pub mod host;
#[cfg(target_os = "linux")]
pub mod ipc_unix;
pub mod nftables;
pub mod persistence;
pub mod proc_net;
pub mod sysres;
pub mod telemetry;
pub mod trust;
pub mod vault_paths;

pub use fanotify::{parse_fanotify_metadata_records, FanotifyEventRecord, FanotifyVaultGuard};
pub use host::{build_linux_platform_bundle, register_linux_platform_hooks, LinuxHostPlatform};
pub use nftables::{purge_all_tete_nft_tables, render_nft_ruleset, LinuxFirewallBackend};
pub use persistence::LinuxPersistenceScanner;
pub use sysres::{spawn_linux_process_sampler, ProcPidStat};
pub use telemetry::LinuxTelemetrySource;
pub use trust::LinuxTrustVerifier;
pub use vault_paths::classify_linux_sensitive_path;

#[cfg(all(test, target_os = "linux"))]
mod e2e_tests {
    use std::time::Duration;

    use firewall_ipc::{
        decode_frame, encode_frame, ClientRequest, RuleAction, RuleDirection, ServerEvent,
        StorageMode,
    };
    use tete_core::engine::{run_engine_with_platform, ServiceConfig};
    use tete_core::filescan::FileScanner;
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::{broadcast, mpsc, watch};

    use crate::{
        build_linux_platform_bundle,
        ipc_unix::{read_bounded_line, run_unix_ipc_server},
        spawn_linux_process_sampler,
    };

    #[tokio::test]
    async fn linux_engine_e2e_over_unix_socket() {
        let base = std::env::temp_dir().join(format!("tete_linux_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let db_path = base.join("firewall.db");
        let sock_path = base.join("tete.sock");

        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (event_tx, _) = broadcast::channel(128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (process_rx, proc_stop_tx) = spawn_linux_process_sampler(FileScanner::builtin());

        let sock_server = sock_path.clone();
        let ev_ipc = event_tx.clone();
        let shut_ipc = shutdown_rx.clone();
        let ipc_task = tokio::spawn(async move {
            let _ = run_unix_ipc_server(&sock_server, cmd_tx, ev_ipc, shut_ipc).await;
        });

        let cfg = ServiceConfig {
            pipe_name: sock_path.to_string_lossy().into_owned(),
            db_path,
            enable_ui_watchdog: false,
            storage_mode: StorageMode::PortableExeDir,
            on_ready: None,
        };
        let bundle = build_linux_platform_bundle();
        let engine_task = tokio::spawn(run_engine_with_platform(
            cfg,
            bundle,
            None,
            cmd_rx,
            event_tx,
            process_rx,
            ipc_task,
            shutdown_rx,
            shutdown_tx.clone(),
        ));

        for _ in 0..100 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(sock_path.exists(), "Unix socket should exist");

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);

        write_half
            .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
            .await
            .unwrap();

        let mut line = String::new();
        let mut saw_initial = false;
        for _ in 0..10 {
            let n = tokio::time::timeout(
                Duration::from_secs(3),
                read_bounded_line(&mut reader, &mut line, 16 * 1024 * 1024),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n > 0);
            if matches!(
                decode_frame::<ServerEvent>(&line).unwrap(),
                ServerEvent::InitialState { .. }
            ) {
                saw_initial = true;
                break;
            }
        }
        assert!(saw_initial, "must receive InitialState");

        write_half
            .write_all(
                &encode_frame(&ClientRequest::AddDomainOrIpRule {
                    target: firewall_ipc::RuleTarget::Ip {
                        ip: "198.51.100.42".into(),
                    },
                    action: RuleAction::Block,
                    direction: RuleDirection::Outbound,
                    note: Some("linux e2e test".into()),
                    remote_port: Some(443),
                    protocol: Some(6),
                    expires_at: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();

        let mut saw_rule = false;
        for _ in 0..15 {
            let n = tokio::time::timeout(
                Duration::from_secs(3),
                read_bounded_line(&mut reader, &mut line, 16 * 1024 * 1024),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n > 0);
            if let Ok(ServerEvent::RulesUpdated { rules }) = decode_frame::<ServerEvent>(&line) {
                if rules.len() == 1 {
                    saw_rule = true;
                    break;
                }
            }
        }
        assert!(saw_rule, "must receive RulesUpdated with new rule");

        let _ = proc_stop_tx.send(true);
        let _ = shutdown_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(5), engine_task)
            .await
            .unwrap()
            .unwrap();
        assert!(res.is_ok(), "engine shutdown cleanly: {res:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}
