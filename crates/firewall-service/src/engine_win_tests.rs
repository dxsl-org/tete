use super::*;
use crate::db::{FirewallDb, ServiceSettings};
use crate::trust::SignatureStatus;
use firewall_ipc::{
    decode_frame, encode_frame, ClientRequest, RuleAction, RuleDirection, RuleTarget, ServerEvent,
    StorageMode,
};
use tete_core::engine::is_authorized_vault_reader;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
async fn end_to_end_named_pipe_ipc_handshake_and_rules() {
    let pipe = format!(r"\\.\pipe\TeteTest_{}", std::process::id());
    let db_path = std::env::temp_dir().join(format!("tete_fw_ipc_test_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pipe_clone = pipe.clone();
    let db_clone = db_path.clone();
    let tx_clone = shutdown_tx.clone();

    let server_handle = tokio::spawn(async move {
        let _ = run_engine(
            ServiceConfig {
                pipe_name: pipe_clone,
                db_path: db_clone,
                enable_ui_watchdog: false,
                storage_mode: StorageMode::PortableExeDir,
                on_ready: None,
            },
            shutdown_rx,
            tx_clone,
        )
        .await;
    });

    let client = {
        let mut last_err = None;
        let mut connected = None;
        for _ in 0..400 {
            match crate::ipc_server::open_pipe_client_least_privilege(&pipe) {
                Ok(c) => {
                    connected = Some(c);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
        }
        connected.unwrap_or_else(|| panic!("failed to connect to test pipe {pipe}: {last_err:?}"))
    };

    let (read_half, mut write_half) = tokio::io::split(client);
    let mut reader = BufReader::new(read_half);

    // 1. Subscribe -> expect InitialState with offline threat intel loaded
    write_half
        .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
        .await
        .unwrap();
    // Live engine: real findings/ticks may be broadcast before the reply; skip them.
    let mut line = String::new();
    let ev = loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ev: ServerEvent = decode_frame(&line).unwrap();
        if matches!(ev, ServerEvent::InitialState { .. }) {
            break ev;
        }
    };
    match ev {
        ServerEvent::InitialState {
            threat_intel_count, ..
        } => assert!(threat_intel_count > 0),
        other => panic!("Expected InitialState, got {other:?}"),
    }

    // 2. Import custom offline Threat Intel indicator -> expect ThreatIntelUpdated
    write_half
        .write_all(
            &encode_frame(&ClientRequest::ImportThreatFeed {
                indicators_text: "0.0.0.0 smoke-evil.invalid".into(),
            })
            .unwrap(),
        )
        .await
        .unwrap();

    let mut saw_ti = false;
    for _ in 0..10 {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ev: ServerEvent = decode_frame(&line).unwrap();
        if matches!(ev, ServerEvent::ThreatIntelUpdated { .. }) {
            saw_ti = true;
            break;
        }
    }
    assert!(saw_ti, "expected ThreatIntelUpdated over Named Pipe");

    // 3. Clean shutdown
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}

#[tokio::test]
async fn managed_mode_rbac_blocks_tampering_and_allows_one_way_block() {
    let pipe = format!(r"\\.\pipe\TeteManagedTest_{}", std::process::id());
    let db_path =
        std::env::temp_dir().join(format!("tete_fw_managed_rbac_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    // Pre-seed DB with Managed Mode enabled and 1 Admin-locked Allow rule + 1 Admin-locked Block rule.
    {
        let db = FirewallDb::open(&db_path).unwrap();
        let st = ServiceSettings {
            managed_mode: true,
            ..Default::default()
        };
        db.set_settings(st).unwrap();
        db.add_rule_with_lock(
            &RuleTarget::App {
                app_path: r"C:\Apps\admin_allowed.exe".into(),
            },
            RuleAction::Allow,
            RuleDirection::Both,
            Some("Admin Whitelist".into()),
            true,
        )
        .unwrap();
        db.add_rule_with_lock(
            &RuleTarget::Domain {
                domain: "admin-blocked.example".into(),
            },
            RuleAction::Block,
            RuleDirection::Both,
            None,
            true,
        )
        .unwrap();
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pipe_clone = pipe.clone();
    let db_clone = db_path.clone();
    let tx_clone = shutdown_tx.clone();

    let server_handle = tokio::spawn(async move {
        let _ = run_engine(
            ServiceConfig {
                pipe_name: pipe_clone,
                db_path: db_clone,
                enable_ui_watchdog: false,
                storage_mode: StorageMode::PortableExeDir,
                on_ready: None,
            },
            shutdown_rx,
            tx_clone,
        )
        .await;
    });

    let client = {
        let mut last_err = None;
        let mut connected = None;
        for _ in 0..400 {
            match crate::ipc_server::open_pipe_client_least_privilege(&pipe) {
                Ok(c) => {
                    connected = Some(c);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
        }
        connected.unwrap_or_else(|| panic!("failed to connect to test pipe {pipe}: {last_err:?}"))
    };

    let (read_half, mut write_half) = tokio::io::split(client);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    // 1. Subscribe -> verify managed_mode = true and kernel-detected role
    write_half
        .write_all(&encode_frame(&ClientRequest::Subscribe).unwrap())
        .await
        .unwrap();
    let init = loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ev: ServerEvent = decode_frame(&line).unwrap();
        if matches!(ev, ServerEvent::InitialState { .. }) {
            break ev;
        }
    };
    let (is_managed, role, admin_rule_id) = match init {
        ServerEvent::InitialState {
            managed_mode,
            client_role,
            rules,
            ..
        } => (managed_mode, client_role, rules[0].id),
        other => panic!("Expected InitialState, got {other:?}"),
    };
    assert!(is_managed);

    // If test runs in an unprivileged shell (StandardUser), verify Option B RBAC live over Named Pipe!
    if !role.is_admin() {
        // A. One-way Block on a new malicious domain MUST succeed
        write_half
            .write_all(
                &encode_frame(&ClientRequest::AddDomainOrIpRule {
                    target: RuleTarget::Domain {
                        domain: "user-blocked-threat.invalid".into(),
                    },
                    action: RuleAction::Block,
                    direction: RuleDirection::Both,
                    note: None,
                    remote_port: None,
                    protocol: None,
                    expires_at: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        let mut block_ok = false;
        for _ in 0..10 {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if let Ok(ServerEvent::OperationResult { ok, .. }) = decode_frame(&line) {
                block_ok = ok;
                break;
            }
        }
        assert!(
            block_ok,
            "StandardUser must be allowed to add one-way Block rules"
        );

        // B. Attempting DeleteRule, PurgeAllWfpFilters, or ShutdownDaemon MUST be denied!
        for forbidden in [
            ClientRequest::DeleteRule {
                rule_id: admin_rule_id,
            },
            ClientRequest::PurgeAllWfpFilters,
            ClientRequest::ShutdownDaemon,
        ] {
            write_half
                .write_all(&encode_frame(&forbidden).unwrap())
                .await
                .unwrap();
            let mut denied = false;
            for _ in 0..10 {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if let Ok(ServerEvent::OperationResult { ok, .. }) = decode_frame(&line) {
                    denied = !ok;
                    break;
                }
            }
            assert!(
                denied,
                "Expected {forbidden:?} to be denied for StandardUser"
            );
        }
    }

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}

#[test]
fn hardened_vault_guard_verifies_path_and_publisher() {
    let chrome_vault = r"c:\users\alice\appdata\local\google\chrome\user data\default\login data";
    let discord_vault = r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\000005.ldb";
    let ssh_key = r"c:\users\alice\.ssh\id_rsa";

    let ms_sig = SignatureStatus::Signed {
        publisher: "Microsoft Windows".into(),
        is_microsoft: true,
        thumbprint: None,
    };
    let google_sig = SignatureStatus::Signed {
        publisher: "Google LLC".into(),
        is_microsoft: false,
        thumbprint: None,
    };
    let acme_sig = SignatureStatus::Signed {
        publisher: "Acme Corp".into(),
        is_microsoft: false,
        thumbprint: None,
    };

    // Fake unsigned svchost.exe in Temp reading Chrome vault -> REJECTED
    assert!(!is_authorized_vault_reader(
        r"C:\Users\bob\AppData\Local\Temp\svchost.exe",
        "svchost.exe",
        &SignatureStatus::Unsigned,
        "Browser Credentials/Cookies",
        chrome_vault,
    ));
    // Real Microsoft-signed System32 svchost.exe -> ALLOWED
    assert!(is_authorized_vault_reader(
        r"C:\Windows\System32\svchost.exe",
        "svchost.exe",
        &ms_sig,
        "Browser Credentials/Cookies",
        chrome_vault,
    ));
    // Third-party signed updater reading Chrome vault or Discord tokens -> REJECTED
    assert!(!is_authorized_vault_reader(
        r"C:\Program Files\Acme\AcmeUpdater.exe",
        "acmeupdater.exe",
        &acme_sig,
        "Browser Credentials/Cookies",
        chrome_vault,
    ));
    assert!(!is_authorized_vault_reader(
        r"C:\Program Files\Acme\AcmeUpdater.exe",
        "acmeupdater.exe",
        &acme_sig,
        "Messaging Session/Tokens",
        discord_vault,
    ));
    // Legitimate Google-signed Chrome reading Chrome vault -> ALLOWED
    assert!(is_authorized_vault_reader(
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "chrome.exe",
        &google_sig,
        "Browser Credentials/Cookies",
        chrome_vault,
    ));
    // Chrome reading SSH private key -> REJECTED
    assert!(!is_authorized_vault_reader(
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "chrome.exe",
        &google_sig,
        "SSH/Cloud Credentials",
        ssh_key,
    ));
}
