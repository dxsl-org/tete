pub mod graph;
pub mod i18n;
pub mod ipc_client;
pub mod platform;
pub mod state;
pub mod theme;
pub mod tray;
pub mod views;

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use firewall_ipc::{
        AlertPrompt, AppTrafficRow, AppUsageSummary, ClientRequest, ClientRole, ConnectionSnapshot,
        FirewallRule, HistoryWindow, HourlyBucketPoint, Protocol, RuleAction, RuleDirection,
        RuleTarget, SecurityFinding, SecurityFindingKind, ServerEvent, ServiceMode, StorageMode,
        TrustLevel,
    };
    use lipos::testing::Harness;

    use crate::state::{AppSortCol, UiAction, UiState};
    use crate::theme::configure_app_theme;
    use crate::views::build_root_ui;

    #[test]
    fn headless_lipos_ui_renders_graph_tabs_alerts_and_rules() {
        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new(move |act| sink.borrow_mut().push(act));

        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1200, 780));
        configure_app_theme(harness.app());

        let initial_frame = harness.frame();
        assert!(!initial_frame.is_empty());

        // Feed initial state + live telemetry + Alert Mode prompt
        state.apply_server_event(ServerEvent::InitialState {
            service_mode: ServiceMode::ElevatedWfpEtw,
            alert_mode: true,
            quarantine_unknown: true,
            lockdown: false,
            zero_leak_whitelist: false,
            block_doh_bypass: true,
            auto_block_threats: true,
            auto_block_heuristics: false,
            monitor_signed_apps: true,
            network_profile: firewall_ipc::NetworkProfile::HomePrivate,
            security_profile: firewall_ipc::SecurityProfile::Home,
            os_capabilities: firewall_ipc::OsHardeningCapabilities::default(),
            hardening_status: Box::new(firewall_ipc::HardeningStatus::default()),
            learning_mode_until: None,
            managed_mode: false,
            client_role: ClientRole::Admin,
            storage_mode: StorageMode::PortableExeDir,
            storage_dir: r"D:\Tete\data".into(),
            threat_intel_count: 12,
            findings: vec![SecurityFinding {
                id: 1,
                timestamp_unix: 1_750_000_000,
                kind: SecurityFindingKind::C2Beaconing,
                severity: TrustLevel::HighRisk,
                app_path: r"C:\Users\Admin\AppData\Local\Temp\miner.exe".into(),
                app_name: "miner.exe".into(),
                pid: 1234,
                target: "93.184.216.34:4444".into(),
                detail: "RITA C2 beacon score=0.91".into(),
                auto_blocked: true,
            }],
            exclusions: vec![],
            recent_drops: vec![],
            quarantined_apps: vec![],
            auto_blocked_ips: vec![],
            rules: vec![],
            pending_alerts: vec![AlertPrompt {
                alert_id: 7,
                app_path: r"C:\Users\Admin\AppData\Local\Temp\unknown.exe".into(),
                app_name: "unknown.exe".into(),
                pid: 4242,
                protocol: Protocol::TcpV4,
                remote_addr: "1.1.1.1".into(),
                remote_port: 443,
                remote_hostname: Some("one.one.one.one".into()),
                timestamp_unix: 1_750_000_000,
                quarantined: true,
                trust_level: TrustLevel::HighRisk,
                publisher: None,
                risk_score: 85,
                risk_reasons: vec!["Unsigned executable running from Temp folder".into()],
            }],
            history_today: vec![AppUsageSummary {
                app_path: r"C:\Apps\chrome.exe".into(),
                app_name: "chrome.exe".into(),
                rx_bytes: 5_000_000,
                tx_bytes: 400_000,
                total_bytes: 5_400_000,
                conn_count: 12,
                rule_action: None,
            }],
            hourly_today: vec![HourlyBucketPoint {
                bucket_hour_utc: 1_750_000_000,
                label: "14:00".into(),
                rx_bytes: 5_000_000,
                tx_bytes: 400_000,
            }],
        });

        state.apply_server_event(ServerEvent::TelemetryTick {
            timestamp_ms: 1_750_000_000_000,
            total_rx_bps: 2_500_000,
            total_tx_bps: 350_000,
            active_apps: vec![
                AppTrafficRow {
                    app_path: r"C:\Windows\System32\svchost.exe".into(),
                    app_name: "svchost.exe".into(),
                    active_connections: 2,
                    primary_remote: "Listening / Local".into(),
                    rx_bps: 0,
                    tx_bps: 0,
                    session_rx_bytes: 1_000,
                    session_tx_bytes: 500,
                    rule_action: None,
                    last_seen_unix: 1_750_000_000,
                    trust_level: TrustLevel::SystemTrusted,
                    publisher: Some("Microsoft Windows".into()),
                    risk_score: 0,
                    risk_reasons: vec![],
                    sha256_prefix: Some("0123456789abcdef".into()),
                    parent_name: Some("services.exe".into()),
                    active_findings: vec![],
                },
                AppTrafficRow {
                    app_path: r"C:\Users\Admin\AppData\Local\Temp\miner.exe".into(),
                    app_name: "miner.exe".into(),
                    active_connections: 4,
                    primary_remote: "93.184.216.34:4444".into(),
                    rx_bps: 2_500_000,
                    tx_bps: 350_000,
                    session_rx_bytes: 12_000_000,
                    session_tx_bytes: 1_200_000,
                    rule_action: Some(RuleAction::Allow),
                    last_seen_unix: 1_750_000_000,
                    trust_level: TrustLevel::HighRisk,
                    publisher: None,
                    risk_score: 95,
                    risk_reasons: vec!["Connection to high-risk port 4444".into()],
                    sha256_prefix: Some("deadbeefcafebabe".into()),
                    parent_name: Some("winword.exe".into()),
                    active_findings: vec![SecurityFindingKind::C2Beaconing],
                },
            ],
            connections: vec![ConnectionSnapshot {
                protocol: Protocol::TcpV4,
                local_addr: "192.168.1.10".into(),
                local_port: 54321,
                remote_addr: "93.184.216.34".into(),
                remote_port: 4444,
                remote_hostname: None,
                state: "ESTABLISHED".into(),
                pid: 1234,
                app_path: r"C:\Users\Admin\AppData\Local\Temp\miner.exe".into(),
                app_name: "miner.exe".into(),
                rx_bytes_per_sec: 2_500_000,
                tx_bytes_per_sec: 350_000,
            }],
        });

        assert!(*state.is_wfp_active.get());
        assert!(*state.has_pending_alert.get());
        assert_eq!(state.apps_model.get().len(), 2);

        // Filter: Active sending/receiving (> 0 B/s) only -> drops idle svchost.exe
        state.filter_active_only.set(true);
        state.rebuild_filtered_views();
        assert_eq!(state.apps_model.get().len(), 1);
        assert_eq!(state.apps_model.get().get(0).unwrap().app_name, "miner.exe");

        // Filter: Risky / Unsigned only -> drops SystemTrusted svchost.exe
        state.filter_active_only.set(false);
        state.filter_risky_only.set(true);
        state.rebuild_filtered_views();
        assert_eq!(state.apps_model.get().len(), 1);
        assert_eq!(
            state.apps_model.get().get(0).unwrap().trust_level,
            TrustLevel::HighRisk
        );

        // Sort by Risk descending puts HighRisk first when both visible
        state.filter_risky_only.set(false);
        state.set_sort(AppSortCol::Risk);
        assert_eq!(state.apps_model.get().len(), 2);
        assert_eq!(state.apps_model.get().get(0).unwrap().app_name, "miner.exe");

        // Advance 60 FPS graph frames and verify pixels update cleanly.
        for _ in 0..5 {
            state.tick_graph_frame();
        }
        let live_frame = harness.frame();
        assert_ne!(initial_frame, live_frame);

        // Switch across all 3 tabs (Live Monitor -> Firewall Rules -> Traffic History).
        state.active_tab.set(1);
        let rules_frame = harness.frame();
        assert_ne!(live_frame, rules_frame);

        // Submit a new Domain rule via UI state helper.
        state.new_rule_kind.set("Domain".into());
        state.new_rule_target.set("telemetry.example.com".into());
        state.submit_new_rule(RuleAction::Block);
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::AddDomainOrIpRule { .. })
        )));

        state.active_tab.set(2);
        let history_frame = harness.frame();
        assert_ne!(rules_frame, history_frame);

        // Switch to 4th tab: Security & Threats and verify Threat Intel import + findings render
        state.active_tab.set(3);
        let security_frame = harness.frame();
        assert_ne!(history_frame, security_frame);
        state.new_threat_indicator.set("185.220.101.0/24".into());
        state.submit_threat_indicator();
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::ImportThreatFeed { .. })
        )));

        // Resolve the Alert Mode prompt and verify banner clears.
        state.apply_server_event(ServerEvent::AlertResolved { alert_id: 7 });
        assert!(!*state.has_pending_alert.get());
        let _ = harness.frame();

        // Request 7 Days history report.
        state.emit(UiAction::SendRequest(ClientRequest::QueryHistory {
            window: HistoryWindow::Days7,
        }));

        // Phase 4: Learning Mode toggle & manual opt-in update check.
        state.toggle_learning_mode();
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::SetLearningMode { hours: Some(24) })
        )));
        state.check_for_updates();
        assert!(dispatched
            .borrow()
            .iter()
            .any(|a| matches!(a, UiAction::SendRequest(ClientRequest::CheckForUpdates))));
    }

    #[test]
    fn headless_bilingual_en_vi_live_switch_renders_all_tabs() {
        use crate::i18n::{tr, trust_badge_label, Lang};

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new_with_lang(Lang::En, move |act| sink.borrow_mut().push(act));

        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1240, 800));
        configure_app_theme(harness.app());

        let en_tab0 = harness.frame();

        // Switch live to Vietnamese
        state.set_lang(Lang::Vi);
        assert_eq!(state.current_lang(), Lang::Vi);
        assert_eq!(*state.lang_dropdown.get(), "Tiếng Việt (VI)");
        assert_eq!(
            trust_badge_label(Lang::Vi, TrustLevel::HighRisk),
            "RỦI RO CAO"
        );
        assert!(state.active_summary_text.get().contains("ứng dụng"));
        assert!(state.selected_app_label.get().contains("Tất cả kết nối"));
        assert_eq!(*state.new_rule_kind.get(), tr(Lang::Vi).rule_kind_domain);
        assert_eq!(*state.new_rule_dir.get(), tr(Lang::Vi).rule_dir_both);

        let vi_tab0 = harness.frame();
        assert_ne!(en_tab0, vi_tab0, "Switching EN -> VI must repaint UI live");

        // Render all 4 tabs cleanly in Vietnamese
        for tab in 1..=3 {
            state.active_tab.set(tab);
            let frame = harness.frame();
            assert!(!frame.is_empty());
        }

        // Submit a Firewall Rule using Vietnamese dropdown labels
        state
            .new_rule_kind
            .set(tr(Lang::Vi).rule_kind_domain.into());
        state
            .new_rule_dir
            .set(tr(Lang::Vi).rule_dir_outbound.into());
        state.new_rule_target.set("ads.example.vn".into());
        state.submit_new_rule(RuleAction::Block);
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                direction: firewall_ipc::RuleDirection::Outbound,
                ..
            })
        )));

        // Switch back to English via dropdown signal
        state.lang_dropdown.set(Lang::En.display_name().to_string());
        assert_eq!(state.current_lang(), Lang::En);
        assert!(state.active_summary_text.get().contains("apps"));
    }

    #[test]
    fn headless_new_threat_warnings_banner_smart_block_and_bilingual_labels() {
        use crate::i18n::{finding_badge_label, translate_backend_reason, Lang};

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new_with_lang(Lang::Vi, move |act| sink.borrow_mut().push(act));

        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1240, 800));
        configure_app_theme(harness.app());

        let base_frame = harness.frame();
        assert!(!*state.has_threat_warning.get());

        // 1. Raise an InboundAttack finding -> must show Coral Threat Banner, Toast, tab badge (1),
        //    and smart-block the ATTACKER IP (not the local victim service!)
        state.apply_server_event(ServerEvent::SecurityFindingRaised {
            finding: SecurityFinding {
                id: 90,
                timestamp_unix: 1_750_000_100,
                kind: SecurityFindingKind::InboundAttack,
                severity: TrustLevel::HighRisk,
                app_path: r"C:\Windows\System32\svchost.exe".into(),
                app_name: "svchost.exe".into(),
                pid: 888,
                target: "198.51.100.77".into(),
                detail: "Inbound port scan from 198.51.100.77: probed 5 local listening ports within 15s".into(),
                auto_blocked: false,
            },
        });

        assert!(*state.has_threat_warning.get());
        assert!(state.security_tab_label.get().contains("(1)"));
        assert!(state.threat_warning_summary.get().contains("BỊ TẤN CÔNG"));
        assert!(state
            .threat_warning_detail
            .get()
            .contains("quét cổng chiều đến"));
        assert!(dispatched
            .borrow()
            .iter()
            .any(|a| matches!(a, UiAction::ShowToast { .. })));

        let warn_frame = harness.frame();
        assert_ne!(
            base_frame, warn_frame,
            "Threat warning banner must visibly paint"
        );

        // Clicking 1-click block on InboundAttack must emit AddDomainOrIpRule(Ip), NOT SetAppRule(svchost.exe)!
        state.block_active_threat_warning();
        assert!(!*state.has_threat_warning.get());
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                target: firewall_ipc::RuleTarget::Ip { ref ip },
                action: RuleAction::Block,
                ..
            }) if ip == "198.51.100.77"
        )));

        // 2. Verify Vietnamese badges & translations for all 8 new threat kinds
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::ArpSpoofMitm),
            "GIẢ MẠO ARP"
        );
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::SuspiciousListener),
            "MỞ CỔNG LẠ"
        );
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::PhishingHomograph),
            "TÊN MIỀN GIẢ"
        );
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::SuspiciousCommandLine),
            "LỆNH ĐỘC HẠI"
        );
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::DirectIpC2),
            "IP CỨNG C2"
        );
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::BotnetFanout),
            "QUÉT BOTNET"
        );
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::Cryptomining),
            "ĐÀO TIỀN ẢO"
        );
        assert!(translate_backend_reason(
            Lang::Vi,
            "ARP Spoofing / MITM: Gateway 192.168.1.1 changed MAC"
        )
        .contains("MITM"));

        // 3. Switch live to English and verify tab count badge updates live
        state.set_lang(Lang::En);
        assert!(state
            .security_tab_label
            .get()
            .contains("Security & Threats (1)"));
        let _ = harness.frame();
    }

    #[test]
    fn headless_managed_option_b_locks_destructive_controls_and_allows_blocking() {
        use crate::i18n::Lang;

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new_with_lang(Lang::Vi, move |act| sink.borrow_mut().push(act));

        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1240, 800));
        configure_app_theme(harness.app());

        // Simulate connecting as a StandardUser to a Managed Mode service (Option B)
        state.apply_server_event(ServerEvent::InitialState {
            service_mode: ServiceMode::ElevatedWfpEtw,
            alert_mode: true,
            quarantine_unknown: true,
            lockdown: false,
            zero_leak_whitelist: false,
            block_doh_bypass: true,
            auto_block_threats: true,
            auto_block_heuristics: false,
            monitor_signed_apps: true,
            network_profile: firewall_ipc::NetworkProfile::HomePrivate,
            security_profile: firewall_ipc::SecurityProfile::Enterprise,
            os_capabilities: firewall_ipc::OsHardeningCapabilities::default(),
            hardening_status: Box::new(firewall_ipc::HardeningStatus::default()),
            learning_mode_until: None,
            managed_mode: true,
            client_role: ClientRole::StandardUser,
            storage_mode: StorageMode::LocalAppDataFallback,
            storage_dir: r"C:\Users\User\AppData\Local\Tete".into(),
            threat_intel_count: 10,
            findings: vec![],
            exclusions: vec![],
            recent_drops: vec![],
            quarantined_apps: vec![],
            auto_blocked_ips: vec![],
            rules: vec![FirewallRule {
                id: 1,
                target: RuleTarget::Domain {
                    domain: "admin-blocked.example".into(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                enabled: true,
                created_at: 1_750_000_000,
                note: None,
                locked_by_admin: true,
                hit_count: 0,
                remote_port: None,
                protocol: None,
                expires_at: None,
            }],
            pending_alerts: vec![],
            history_today: vec![],
            hourly_today: vec![],
        });

        assert!(*state.managed_mode.get());
        assert!(*state.is_managed_restricted.get());
        assert_eq!(*state.storage_mode.get(), StorageMode::LocalAppDataFallback);
        assert!(
            crate::i18n::format_footer_tagline(Lang::Vi, StorageMode::LocalAppDataFallback)
                .contains("LOCALAPPDATA")
        );
        assert!(
            crate::i18n::format_footer_tagline(Lang::Vi, StorageMode::PortableExeDir)
                .contains("./data")
        );
        assert!(dispatched
            .borrow()
            .iter()
            .any(|a| matches!(a, UiAction::ManagedLockChanged(true))));

        // Render all 4 tabs cleanly in Managed Restricted mode (both VI and EN)
        for tab in 0..=3 {
            state.active_tab.set(tab);
            assert!(!harness.frame().is_empty());
        }
        state.set_lang(Lang::En);
        assert!(!harness.frame().is_empty());

        // StandardUser CAN still submit a one-way Block rule on threats
        state.new_rule_kind.set("Domain".into());
        state.new_rule_target.set("malicious-user-block.org".into());
        state.submit_new_rule(RuleAction::Block);
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                action: RuleAction::Block,
                ..
            })
        )));
    }

    #[test]
    fn headless_processes_and_startup_tabs_filter_sort_and_act() {
        use firewall_ipc::{
            AutorunEntry, AutorunLocation, ProcessRow, ResourceHogKind, SystemResources,
        };

        use crate::i18n::{finding_badge_label, hog_badge_label, translate_backend_reason, Lang};
        use crate::state::ProcSortCol;

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new(move |act| sink.borrow_mut().push(act));
        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1240, 800));
        configure_app_theme(harness.app());

        let proc_row =
            |pid: u32, name: &str, cpu: f32, private: u64, trust: TrustLevel| ProcessRow {
                pid,
                parent_pid: 4,
                create_time: 1000 + u64::from(pid),
                name: name.into(),
                path: format!("C:\\Apps\\{name}"),
                parent_name: Some("explorer.exe".into()),
                cpu_percent: cpu,
                working_set_bytes: private,
                private_bytes: private,
                io_read_bps: 0,
                io_write_bps: 0,
                handle_count: 200,
                thread_count: 8,
                net_connections: 0,
                trust_level: trust,
                publisher: None,
                risk_score: if trust == TrustLevel::HighRisk { 80 } else { 0 },
                risk_reasons: if trust == TrustLevel::HighRisk {
                    vec!["Unsigned process with sustained high CPU".into()]
                } else {
                    Vec::new()
                },
                hogs: if cpu > 50.0 {
                    vec![ResourceHogKind::CpuHog]
                } else {
                    Vec::new()
                },
            };

        state.active_tab.set(4);
        let empty_proc_frame = harness.frame();
        state.apply_server_event(ServerEvent::ProcessTick {
            system: SystemResources {
                cpu_percent: 63.0,
                logical_cpus: 8,
                mem_total_bytes: 16 << 30,
                mem_used_bytes: 9 << 30,
                commit_used_bytes: 12 << 30,
                commit_limit_bytes: 24 << 30,
                process_count: 3,
                thread_count: 40,
                handle_count: 900,
                io_read_bps: 1 << 20,
                io_write_bps: 2 << 20,
            },
            processes: vec![
                proc_row(100, "notepad.exe", 0.5, 30 << 20, TrustLevel::SystemTrusted),
                proc_row(200, "xmrig.exe", 75.0, 200 << 20, TrustLevel::HighRisk),
                proc_row(
                    300,
                    "chrome.exe",
                    4.0,
                    900 << 20,
                    TrustLevel::VerifiedPublisher,
                ),
            ],
        });
        assert_eq!(state.processes_model.get().len(), 3);
        assert_eq!(
            state.processes_model.get().get(0).unwrap().name,
            "xmrig.exe"
        );
        assert!(state.process_summary_text.get().contains("3 processes"));
        let proc_frame = harness.frame();
        assert_ne!(empty_proc_frame, proc_frame, "process list must paint");

        state.set_proc_sort(ProcSortCol::Memory);
        assert_eq!(
            state.processes_model.get().get(0).unwrap().name,
            "chrome.exe"
        );
        state.proc_risky_only.set(true);
        state.rebuild_process_view();
        assert_eq!(state.processes_model.get().len(), 1);
        state.proc_risky_only.set(false);
        state.proc_search.set("note".into());
        state.rebuild_process_view();
        assert_eq!(
            state.processes_model.get().get(0).unwrap().name,
            "notepad.exe"
        );

        let miner = proc_row(200, "xmrig.exe", 75.0, 200 << 20, TrustLevel::HighRisk);
        state.terminate_process(&miner);
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::TerminateProcess {
                pid: 200,
                create_time: 1200
            })
        )));

        // Startup & Persistence tab.
        state.active_tab.set(5);
        let empty_startup_frame = harness.frame();
        state.request_autoruns_scan();
        assert!(*state.autoruns_scanning.get());
        assert!(dispatched
            .borrow()
            .iter()
            .any(|a| matches!(a, UiAction::SendRequest(ClientRequest::ScanAutoruns))));
        let autorun = |name: &str, ms: bool, trust: TrustLevel| AutorunEntry {
            location: AutorunLocation::RunKey,
            name: name.into(),
            source: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".into(),
            command: format!("C:\\x\\{name}.exe"),
            image_path: Some(format!("C:\\x\\{name}.exe")),
            image_exists: true,
            enabled: true,
            trust_level: trust,
            publisher: None,
            is_microsoft: ms,
            risk_score: 0,
            risk_reasons: Vec::new(),
        };
        state.apply_server_event(ServerEvent::AutorunsReport {
            entries: vec![
                autorun("OneDrive", true, TrustLevel::SystemTrusted),
                autorun("updater", false, TrustLevel::HighRisk),
            ],
        });
        assert!(!*state.autoruns_scanning.get());
        assert_eq!(
            state.autoruns_model.get().len(),
            1,
            "Microsoft entries hidden by default"
        );
        assert!(state.autoruns_summary_text.get().contains("1 high-risk"));
        state.autoruns_hide_microsoft.set(false);
        state.rebuild_autoruns_view();
        assert_eq!(state.autoruns_model.get().len(), 2);
        assert_ne!(
            empty_startup_frame,
            harness.frame(),
            "autoruns list must paint"
        );

        // Vietnamese labels for the new detections.
        state.set_lang(Lang::Vi);
        assert!(state.process_summary_text.get().contains("tiến trình"));
        assert_eq!(
            finding_badge_label(Lang::Vi, SecurityFindingKind::SuspiciousPersistence),
            "BÁM TRỤ"
        );
        assert_eq!(
            hog_badge_label(Lang::Vi, ResourceHogKind::MemoryLeak),
            "RÒ RAM"
        );
        assert!(
            translate_backend_reason(Lang::Vi, "Memory leak suspected: x")
                .starts_with("Nghi rò rỉ")
        );
        let _ = harness.frame();
    }

    #[test]
    fn first_run_setup_prompt_and_temporary_banner() {
        use crate::i18n::{Lang, SetupChoice};

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new_with_lang(Lang::Vi, move |act| sink.borrow_mut().push(act));
        // Default (tests, admin console): treated as installed, nothing shown.
        assert!(!*state.show_setup_prompt.get());
        assert!(!*state.show_temporary_banner.get());

        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1240, 800));
        configure_app_theme(harness.app());

        // Portable copy, first launch: the card is shown.
        state.set_setup_context(false, None);
        assert!(*state.show_setup_prompt.get());
        assert!(!harness.frame().is_empty());

        // "Run temporarily": card hides, banner appears, the shell is told.
        state.choose_setup(SetupChoice::Temporary);
        assert!(!*state.show_setup_prompt.get());
        assert!(*state.show_temporary_banner.get());
        assert!(!harness.frame().is_empty());
        assert!(dispatched
            .borrow()
            .iter()
            .any(|a| matches!(a, UiAction::SetupChosen(SetupChoice::Temporary))));

        // The service reports managed storage: installed, banner gone.
        state.apply_server_event(ServerEvent::InitialState {
            service_mode: ServiceMode::ElevatedWfpEtw,
            alert_mode: false,
            quarantine_unknown: true,
            lockdown: false,
            zero_leak_whitelist: false,
            block_doh_bypass: false,
            auto_block_threats: true,
            auto_block_heuristics: false,
            monitor_signed_apps: true,
            network_profile: firewall_ipc::NetworkProfile::HomePrivate,
            security_profile: firewall_ipc::SecurityProfile::Enterprise,
            os_capabilities: firewall_ipc::OsHardeningCapabilities::default(),
            hardening_status: Box::new(firewall_ipc::HardeningStatus::default()),
            learning_mode_until: None,
            managed_mode: true,
            client_role: ClientRole::Admin,
            storage_mode: StorageMode::ManagedProgramData,
            storage_dir: r"C:\ProgramData\Tete".into(),
            threat_intel_count: 0,
            findings: vec![],
            exclusions: vec![],
            recent_drops: vec![],
            quarantined_apps: vec![],
            auto_blocked_ips: vec![],
            rules: vec![],
            pending_alerts: vec![],
            history_today: vec![],
            hourly_today: vec![],
        });
        assert!(*state.is_installed.get());
        assert!(!*state.show_temporary_banner.get());
        assert!(!harness.frame().is_empty());
    }

    #[test]
    fn phase4_ui_validation_inbound_block_safety_and_hidden_deferral() {
        use firewall_ipc::{ProcessRow, SystemResources};

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new(move |act| sink.borrow_mut().push(act));

        // 1. InboundAttack with IP:port and [IPv6]:port extracts attacker IP cleanly;
        //    unparseable target NEVER falls through to blocking local victim svchost.exe.
        let mk_inbound = |target: &str| SecurityFinding {
            id: 1,
            timestamp_unix: 1_750_000_000,
            kind: SecurityFindingKind::InboundAttack,
            severity: TrustLevel::HighRisk,
            app_path: r"C:\Windows\System32\svchost.exe".into(),
            app_name: "svchost.exe".into(),
            pid: 900,
            target: target.into(),
            detail: "Inbound brute force".into(),
            auto_blocked: false,
        };
        state.block_finding(&mk_inbound("198.51.100.77:445"));
        state.block_finding(&mk_inbound("[2001:db8::9]:3389"));
        state.block_finding(&mk_inbound("SYN flood"));
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip { ref ip },
                ..
            }) if ip == "198.51.100.77"
        )));
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip { ref ip },
                ..
            }) if ip == "2001:db8::9"
        )));
        assert!(
            !dispatched
                .borrow()
                .iter()
                .any(|a| matches!(a, UiAction::SendRequest(ClientRequest::SetAppRule { .. }))),
            "InboundAttack must NEVER fall through to SetAppRule on the local victim"
        );

        // 2. submit_new_rule validates syntax without clearing invalid input, and dispatches SetAppRule for App (.exe).
        dispatched.borrow_mut().clear();
        state.new_rule_kind.set("IP / CIDR".into());
        state.new_rule_target.set("not-an-ip".into());
        state.submit_new_rule(RuleAction::Block);
        assert_eq!(*state.new_rule_target.get(), "not-an-ip");
        assert!(!dispatched
            .borrow()
            .iter()
            .any(|a| matches!(a, UiAction::SendRequest(_))));

        state.new_rule_kind.set("App (.exe)".into());
        state.new_rule_target.set(r#""C:\Apps\demo.exe""#.into());
        state.submit_new_rule(RuleAction::Block);
        assert!(state.new_rule_target.get().is_empty());
        assert!(dispatched.borrow().iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::SetAppRule {
                ref app_path,
                ref app_name,
                action: RuleAction::Block,
                ..
            }) if app_path == r"C:\Apps\demo.exe" && app_name == "demo.exe"
        )));

        // 3. Hidden UI defers apps_model & processes_model rebuilds until set_ui_visible(true).
        state.active_tab.set(4);
        state.set_ui_visible(false);
        state.apply_server_event(ServerEvent::TelemetryTick {
            timestamp_ms: 1,
            total_rx_bps: 100,
            total_tx_bps: 50,
            active_apps: vec![AppTrafficRow {
                app_path: r"C:\Apps\demo.exe".into(),
                app_name: "demo.exe".into(),
                active_connections: 1,
                primary_remote: "1.1.1.1:443".into(),
                rx_bps: 100,
                tx_bps: 50,
                session_rx_bytes: 100,
                session_tx_bytes: 50,
                rule_action: None,
                last_seen_unix: 1,
                trust_level: TrustLevel::Unsigned,
                publisher: None,
                risk_score: 0,
                risk_reasons: vec![],
                sha256_prefix: None,
                parent_name: None,
                active_findings: vec![],
            }],
            connections: vec![],
        });
        state.apply_server_event(ServerEvent::ProcessTick {
            system: SystemResources::default(),
            processes: vec![ProcessRow {
                pid: 42,
                parent_pid: 4,
                create_time: 100,
                name: "demo.exe".into(),
                path: r"C:\Apps\demo.exe".into(),
                parent_name: None,
                cpu_percent: 1.0,
                working_set_bytes: 1024,
                private_bytes: 1024,
                io_read_bps: 0,
                io_write_bps: 0,
                handle_count: 10,
                thread_count: 1,
                net_connections: 0,
                trust_level: TrustLevel::Unsigned,
                publisher: None,
                risk_score: 0,
                risk_reasons: vec![],
                hogs: vec![],
            }],
        });
        assert_eq!(state.apps_model.get().len(), 0);
        assert_eq!(state.processes_model.get().len(), 0);

        state.set_ui_visible(true);
        assert_eq!(state.apps_model.get().len(), 1);
        assert_eq!(state.processes_model.get().len(), 1);
    }

    #[test]
    fn headless_security_profile_selector_and_custom_disclosure() {
        use firewall_ipc::{OsHardeningCapabilities, SecurityProfile};

        let dispatched: Rc<RefCell<Vec<UiAction>>> = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&dispatched);
        let state = UiState::new(move |act| sink.borrow_mut().push(act));

        let root = build_root_ui(&state);
        let mut harness = Harness::new(root, (1240, 800));
        configure_app_theme(harness.app());

        state.apply_server_event(ServerEvent::InitialState {
            service_mode: ServiceMode::ElevatedWfpEtw,
            alert_mode: true,
            quarantine_unknown: true,
            lockdown: false,
            zero_leak_whitelist: false,
            block_doh_bypass: true,
            auto_block_threats: true,
            auto_block_heuristics: false,
            monitor_signed_apps: true,
            network_profile: firewall_ipc::NetworkProfile::HomePrivate,
            security_profile: SecurityProfile::Home,
            os_capabilities: OsHardeningCapabilities {
                os_edition: "Windows 11 Home".into(),
                supports_wx_data_lock: true,
                supports_applocker: false,
                supports_wdac: true,
                supports_fanotify_exec: false,
            },
            hardening_status: Box::new(firewall_ipc::HardeningStatus::default()),
            learning_mode_until: None,
            managed_mode: false,
            client_role: ClientRole::Admin,
            storage_mode: StorageMode::PortableExeDir,
            storage_dir: r"D:\Tete\data".into(),
            threat_intel_count: 5,
            findings: vec![],
            exclusions: vec![],
            recent_drops: vec![],
            quarantined_apps: vec![],
            auto_blocked_ips: vec![],
            rules: vec![],
            pending_alerts: vec![],
            history_today: vec![],
            hourly_today: vec![],
        });
        assert_eq!(*state.security_profile.get(), SecurityProfile::Home);
        assert!(!*state.show_custom_shields.get());

        // Switching to Security tab and selecting Enterprise keeps switches collapsed.
        state.active_tab.set(2);
        state.select_security_profile(SecurityProfile::Enterprise);
        assert_eq!(*state.security_profile.get(), SecurityProfile::Enterprise);
        assert!(!*state.show_custom_shields.get());
        assert!(!harness.frame().is_empty());

        // Selecting Custom auto-expands individual switches.
        state.select_security_profile(SecurityProfile::Custom);
        assert_eq!(*state.security_profile.get(), SecurityProfile::Custom);
        assert!(*state.show_custom_shields.get());
        assert!(!harness.frame().is_empty());

        // Applying HardeningStatusUpdated updates live hardening summary and renders cleanly.
        state.apply_server_event(ServerEvent::HardeningStatusUpdated {
            status: firewall_ipc::HardeningStatus {
                level: firewall_ipc::HardeningLevel::SafeDataLock,
                locked_dirs: vec![r"C:\Users\Public".into()],
                dll_hardening_active: true,
                wsh_disabled: true,
                has_backup: true,
                install_window_until: None,
                preflight_apps: vec!["Code.exe".into()],
                applocker_mode: firewall_ipc::EnterprisePolicyMode::Audit,
                wdac_mode: firewall_ipc::EnterprisePolicyMode::Audit,
                wdac_reboot_required: true,
                linux_exec_guard_mode: firewall_ipc::EnterprisePolicyMode::Off,
            },
        });
        assert!(state.hardening_status.get().has_backup);
        assert!(!harness.frame().is_empty());

        // High-impact enforcement controls require explicit confirmation before dispatching.
        state.apply_hardening(firewall_ipc::HardeningLevel::StrictWorkstation);
        assert!(matches!(
            *state.pending_confirm.get(),
            Some(crate::state::PendingConfirm::ApplyStrictHardening { .. })
        ));
        state.confirm_pending();
        state.apply_wdac_policy(firewall_ipc::EnterprisePolicyMode::Enforce);
        assert_eq!(
            *state.pending_confirm.get(),
            Some(crate::state::PendingConfirm::ApplyWdacEnforce)
        );
        state.confirm_pending();

        // Linux capabilities render the Linux Exec Guard controls cleanly and require confirm on Enforce.
        state.os_capabilities.set(OsHardeningCapabilities {
            os_edition: "Ubuntu 24.04".into(),
            supports_wx_data_lock: false,
            supports_applocker: false,
            supports_wdac: false,
            supports_fanotify_exec: true,
        });
        state.apply_linux_exec_guard(firewall_ipc::EnterprisePolicyMode::Enforce);
        assert_eq!(
            *state.pending_confirm.get(),
            Some(crate::state::PendingConfirm::ApplyLinuxExecEnforce)
        );
        state.confirm_pending();
        assert!(!harness.frame().is_empty());

        let sent = dispatched.borrow();
        assert!(sent.iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Enterprise
            })
        )));
        assert!(sent.iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::SetSecurityProfile {
                profile: SecurityProfile::Custom
            })
        )));
        assert!(sent.iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::ApplyHardening {
                level: firewall_ipc::HardeningLevel::StrictWorkstation,
                ..
            })
        )));
        assert!(sent.iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::ApplyWdacPolicy {
                mode: firewall_ipc::EnterprisePolicyMode::Enforce
            })
        )));
        assert!(sent.iter().any(|a| matches!(
            a,
            UiAction::SendRequest(ClientRequest::ApplyLinuxExecGuard {
                mode: firewall_ipc::EnterprisePolicyMode::Enforce
            })
        )));
    }
}
