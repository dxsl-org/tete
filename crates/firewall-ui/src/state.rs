use std::cell::{Cell, RefCell};
use std::rc::Rc;

use firewall_ipc::{
    format_rate, AlertPrompt, AppTrafficRow, AppUsageSummary, AutoBlockedIpEntry, AutorunEntry,
    BandwidthRing, BlockedTrafficEvent, ClientRequest, ClientRole, ConnectionSnapshot,
    ExclusionKind, FirewallExclusion, FirewallRule, HardeningLevel, HardeningStatus, HistoryWindow,
    HourlyBucketPoint, NetworkProfile, OsHardeningCapabilities, ProcessRow, RuleAction,
    RuleDirection, RuleTarget, SecurityFinding, SecurityProfile, ServerEvent, ServiceMode,
    StorageMode, SystemResources, TrustLevel,
};
use lipos::prelude::*;
use lipos::signal::SubscriptionHandle;

use crate::i18n::{
    format_active_summary, format_alert_banner, format_autoruns_summary, format_findings_count,
    format_history_totals, format_process_summary, format_security_tab_title,
    format_selected_app_connections, format_threat_intel_count, format_threat_toast,
    format_threat_warning_banner, service_mode_label, tr, trust_badge_label, Lang, SetupChoice,
};

/// Sort column of the Processes tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcSortCol {
    Cpu,
    Memory,
    DiskIo,
    Risk,
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppSortCol {
    Name,
    Risk,
    Connections,
    Download,
    Upload,
    SessionTotal,
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingConfirm {
    PurgeWfp,
    DeleteRule {
        id: i64,
        label: String,
    },
    EndProcess {
        pid: u32,
        create_time: u64,
        name: String,
    },
    EnableLockdown,
    ApplyStrictHardening {
        disable_wsh: bool,
    },
    ApplyAppLockerEnforce,
    ApplyWdacEnforce,
    ApplyLinuxExecEnforce,
}

#[derive(Clone)]
pub enum UiAction {
    SendRequest(ClientRequest),
    ElevateService,
    UnlockAdminConsole,
    InstallPersonalProtection,
    InstallManagedProtection,
    /// First-run screen answered: `Install` runs the managed installer, `Temporary` is saved
    /// to prefs and starts the elevated service.
    SetupChosen(SetupChoice),
    ManagedLockChanged(bool),
    LanguageChanged(Lang),
    ShowToast {
        message: String,
        kind: ToastKind,
    },
    QuitApp,
}

/// Last history query: (window, total rx, total tx, app count).
pub type HistoryMeta = (HistoryWindow, u64, u64, usize);

/// Stable 5-tuple identity for a connection row so selection survives 500ms table rebuilds.
type ConnKey = (String, String, u16, String, u16);

fn conn_key(c: &ConnectionSnapshot) -> ConnKey {
    (
        c.protocol.as_str().to_string(),
        c.local_addr.clone(),
        c.local_port,
        c.remote_addr.clone(),
        c.remote_port,
    )
}

fn is_valid_app_rule_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_lowercase();
    if lower == "system"
        || lower == "system idle process"
        || lower == "lan / arp"
        || lower == "<exited process>"
        || lower.starts_with("pid:")
    {
        return false;
    }
    trimmed.contains('\\') || trimmed.contains('/') || lower.ends_with(".exe")
}

/// Extract an IP address from a finding target string (e.g. `"198.51.100.77"`,
/// `"198.51.100.77:445"`, `"[2001:db8::1]:445"`, `"fe80::1%12"`, `"198.51.100.77 -> 445"`).
fn extract_ip_from_target(target: &str) -> Option<std::net::IpAddr> {
    let first = target
        .split("->")
        .next()
        .unwrap_or(target)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim();
    if first.is_empty() {
        return None;
    }
    // Strip CIDR suffix if present.
    let no_cidr = first.split('/').next().unwrap_or(first);
    // Handle bracketed IPv6 `[::1]:port` or `[fe80::1%12]:443`.
    if let Some(rest) = no_cidr.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once(']') {
            let no_zone = inside.split('%').next().unwrap_or(inside);
            return no_zone.parse::<std::net::IpAddr>().ok();
        }
    }
    // Direct IPv4 or IPv6 (optionally with `%zone`).
    let no_zone = no_cidr.split('%').next().unwrap_or(no_cidr);
    if let Ok(ip) = no_zone.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    // IPv4:port
    if let Some((host, _port)) = no_cidr.rsplit_once(':') {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Some(ip);
        }
    }
    None
}

fn is_valid_domain_rule(domain: &str) -> bool {
    let clean = domain.trim().trim_end_matches('.');
    if clean.len() < 4 || clean.len() > 253 || !clean.contains('.') {
        return false;
    }
    if clean.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    clean.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Reactive state container for the entire Tete UI.
#[derive(Clone)]
pub struct UiState {
    pub lang: Signal<Lang>,
    pub lang_dropdown: Signal<String>,
    _lang_sub: Rc<RefCell<Option<SubscriptionHandle>>>,
    _tab_sub: Rc<RefCell<Option<SubscriptionHandle>>>,
    _conn_sel_sub: Rc<RefCell<Option<SubscriptionHandle>>>,

    /// True while the desktop window is visible and not minimized (defaults `true` for headless tests).
    ui_visible: Rc<Cell<bool>>,
    apps_dirty: Rc<Cell<bool>>,
    conns_dirty: Rc<Cell<bool>>,
    procs_dirty: Rc<Cell<bool>>,
    rebuilding_conns: Rc<Cell<bool>>,
    selected_conn_key: Rc<RefCell<Option<ConnKey>>>,

    pub active_tab: Signal<i32>,
    pub service_mode: Signal<ServiceMode>,
    pub service_status: Signal<String>,
    pub is_wfp_active: Signal<bool>,

    pub total_rx_text: Signal<String>,
    pub total_tx_text: Signal<String>,
    pub active_summary_text: Signal<String>,

    pub alert_mode: Signal<bool>,
    pub quarantine_unknown: Signal<bool>,
    pub lockdown_mode: Signal<bool>,
    pub zero_leak_whitelist: Signal<bool>,
    pub block_doh_bypass: Signal<bool>,
    pub auto_block_threats: Signal<bool>,
    pub auto_block_heuristics: Signal<bool>,
    pub monitor_signed_apps: Signal<bool>,
    pub network_profile: Signal<NetworkProfile>,
    pub public_strict_enabled: Signal<bool>,
    pub security_profile: Signal<SecurityProfile>,
    pub os_capabilities: Signal<OsHardeningCapabilities>,
    pub hardening_status: Signal<HardeningStatus>,
    pub hardening_disable_wsh: Signal<bool>,
    pub show_custom_shields: Signal<bool>,
    pub learning_mode_until: Signal<Option<i64>>,
    pub learning_mode_active: Computed<bool>,
    pub managed_mode: Signal<bool>,
    pub pending_confirm: Signal<Option<PendingConfirm>>,
    pub has_pending_confirm: Computed<bool>,
    pub confirm_prompt_text: Computed<String>,
    pub raw_drops: Rc<RefCell<Vec<BlockedTrafficEvent>>>,
    pub drops_model: Signal<ModelRc<BlockedTrafficEvent>>,
    pub quarantined_apps_model: Signal<ModelRc<String>>,
    pub auto_blocked_ips_model: Signal<ModelRc<AutoBlockedIpEntry>>,
    pub exclusions_model: Signal<ModelRc<FirewallExclusion>>,
    pub new_exclusion_kind: Signal<String>,
    pub new_exclusion_pattern: Signal<String>,
    pub selected_finding: Signal<Option<SecurityFinding>>,
    pub has_selected_finding: Computed<bool>,
    pub selected_finding_header: Computed<String>,
    pub selected_finding_meta: Computed<String>,
    pub selected_finding_detail: Computed<String>,
    pub client_role: Signal<ClientRole>,
    pub is_managed_restricted: Signal<bool>,
    pub storage_mode: Signal<StorageMode>,
    pub storage_dir: Signal<String>,
    /// This copy runs from Program Files (installed) or the service reports managed storage.
    pub is_installed: Signal<bool>,
    /// First-run choice of a portable copy (`None` = not answered yet).
    pub setup_choice: Signal<Option<SetupChoice>>,
    /// Show the first-run "Install / Run temporarily" card.
    pub show_setup_prompt: Computed<bool>,
    /// Show the "running temporarily" banner.
    pub show_temporary_banner: Computed<bool>,

    pub last_ti_count: Rc<Cell<usize>>,
    pub threat_intel_count_text: Signal<String>,
    pub new_threat_indicator: Signal<String>,
    /// abuse.ch Auth-Key being typed (cleared after it is sent; never stored in the UI).
    pub abusech_key_input: Signal<String>,
    pub raw_findings: Rc<RefCell<Vec<SecurityFinding>>>,
    pub findings_model: Signal<ModelRc<SecurityFinding>>,
    pub findings_count_text: Signal<String>,
    pub security_tab_label: Signal<String>,

    pub latest_threat_finding: Rc<RefCell<Option<SecurityFinding>>>,
    pub has_threat_warning: Signal<bool>,
    pub threat_warning_summary: Signal<String>,
    pub threat_warning_detail: Signal<String>,
    pub threat_warning_action_label: Signal<String>,

    pub pending_alerts: Rc<RefCell<Vec<AlertPrompt>>>,
    pub has_pending_alert: Signal<bool>,
    pub current_alert_summary: Signal<String>,
    pub current_alert_detail: Signal<String>,
    pub current_alert_id: Signal<u64>,

    pub ring: Rc<RefCell<BandwidthRing>>,
    pub graph_tick: Signal<u64>,

    pub search_query: Signal<String>,
    pub filter_active_only: Signal<bool>,
    pub filter_risky_only: Signal<bool>,
    pub sort_col: Signal<AppSortCol>,
    pub sort_asc: Signal<bool>,

    pub raw_apps: Rc<RefCell<Vec<AppTrafficRow>>>,
    pub raw_connections: Rc<RefCell<Vec<ConnectionSnapshot>>>,
    pub apps_model: Signal<ModelRc<AppTrafficRow>>,
    pub selected_app_path: Signal<Option<String>>,
    pub selected_app_name: Rc<RefCell<Option<String>>>,
    pub selected_app_label: Signal<String>,
    pub connections_model: Signal<ModelRc<ConnectionSnapshot>>,
    pub selected_conn_row: Signal<i32>,

    pub raw_rules: Rc<RefCell<Vec<FirewallRule>>>,
    pub rules_model: Signal<ModelRc<FirewallRule>>,
    pub rule_search: Signal<String>,
    pub new_rule_target: Signal<String>,
    pub new_rule_kind: Signal<String>,
    pub new_rule_dir: Signal<String>,
    pub new_rule_port: Signal<String>,
    pub new_rule_proto: Signal<String>,
    pub new_rule_duration: Signal<String>,

    pub history_window: Signal<HistoryWindow>,
    pub last_history_meta: Rc<RefCell<Option<HistoryMeta>>>,
    pub history_totals_text: Signal<String>,
    pub history_apps_model: Signal<ModelRc<AppUsageSummary>>,
    pub history_buckets: Rc<RefCell<Vec<HourlyBucketPoint>>>,
    pub history_chart_tick: Signal<u64>,

    pub status_banner: Signal<String>,

    pub system_resources: Signal<SystemResources>,
    pub raw_processes: Rc<RefCell<Vec<ProcessRow>>>,
    pub processes_model: Signal<ModelRc<ProcessRow>>,
    pub process_summary_text: Signal<String>,
    pub proc_search: Signal<String>,
    pub proc_risky_only: Signal<bool>,
    pub proc_hogs_only: Signal<bool>,
    pub proc_sort: Signal<ProcSortCol>,
    pub proc_sort_asc: Signal<bool>,

    pub raw_autoruns: Rc<RefCell<Vec<AutorunEntry>>>,
    pub autoruns_model: Signal<ModelRc<AutorunEntry>>,
    pub autoruns_summary_text: Signal<String>,
    pub autoruns_hide_microsoft: Signal<bool>,
    pub autoruns_scanning: Signal<bool>,

    pub dispatch: Rc<dyn Fn(UiAction)>,
}

impl UiState {
    pub fn new(dispatch: impl Fn(UiAction) + 'static) -> Self {
        Self::new_with_lang(Lang::En, dispatch)
    }

    pub fn new_with_lang(initial_lang: Lang, dispatch: impl Fn(UiAction) + 'static) -> Self {
        let s = tr(initial_lang);
        let lang = Signal::new(initial_lang);
        let lang_dropdown = Signal::new(initial_lang.display_name().to_string());
        let lang_sub_slot = Rc::new(RefCell::new(None));
        let tab_sub_slot = Rc::new(RefCell::new(None));
        let conn_sel_sub_slot = Rc::new(RefCell::new(None));
        // Tests and the admin console never show the first-run card; `main` calls
        // `set_setup_context` for the real window.
        let is_installed = Signal::new(true);
        let setup_choice: Signal<Option<SetupChoice>> = Signal::new(None);
        let pending_confirm: Signal<Option<PendingConfirm>> = Signal::new(None);
        let has_pending_confirm = pending_confirm.map(|p| p.is_some());
        let confirm_prompt_text = pending_confirm.zip(&lang).map(|(p, l)| match p {
            None => String::new(),
            Some(PendingConfirm::PurgeWfp) => match l {
                Lang::En => "Confirm: Remove ALL firewall rules & reset WFP filters?".into(),
                Lang::Vi => "Xác nhận: Xóa TOÀN BỘ luật tường lửa và đặt lại WFP filter?".into(),
            },
            Some(PendingConfirm::DeleteRule { label, .. }) => match l {
                Lang::En => format!("Confirm: Delete rule '{label}'?"),
                Lang::Vi => format!("Xác nhận: Xóa luật '{label}'?"),
            },
            Some(PendingConfirm::EndProcess { pid, name, .. }) => match l {
                Lang::En => format!("Confirm: Terminate process '{name}' (PID {pid})?"),
                Lang::Vi => format!("Xác nhận: Kết thúc tiến trình '{name}' (PID {pid})?"),
            },
            Some(PendingConfirm::EnableLockdown) => match l {
                Lang::En => {
                    "Confirm: Enable Lockdown (blocks ALL non-loopback network traffic)?".into()
                }
                Lang::Vi => {
                    "Xác nhận: Bật Khóa toàn bộ (chặn MỌI kết nối mạng trừ localhost)?".into()
                }
            },
            Some(PendingConfirm::ApplyStrictHardening { .. }) => match l {
                Lang::En => "Confirm: Apply Strict Workstation Lock (+Temp)? User-folder installers and apps in Temp will be blocked until you open an Install Window or Rollback.".into(),
                Lang::Vi => "Xác nhận: Bật Khóa cực hạn (+Temp)? Trình cài đặt và ứng dụng chạy trong Temp/thư mục dữ liệu sẽ bị chặn cho tới khi mở Cửa sổ cài đặt hoặc Khôi phục gốc.".into(),
            },
            Some(PendingConfirm::ApplyAppLockerEnforce) => match l {
                Lang::En => "Confirm: Enable AppLocker ENFORCE mode? Only Windows, Program Files, and Administrators can execute binaries; test Audit mode first.".into(),
                Lang::Vi => "Xác nhận: Bật AppLocker chế độ CHẶN (Enforce)? Chỉ ứng dụng trong Windows, Program Files và Admin được chạy; nên thử Audit trước.".into(),
            },
            Some(PendingConfirm::ApplyWdacEnforce) => match l {
                Lang::En => "Confirm: Enable WDAC / App Control ENFORCE mode? Unsigned user-space apps outside Program Files/Windows will be blocked (reboot required to activate/remove).".into(),
                Lang::Vi => "Xác nhận: Bật WDAC chế độ CHẶN (Enforce)? Ứng dụng chưa ký ngoài Program Files/Windows sẽ bị chặn (cần khởi động lại máy để áp dụng/gỡ bỏ).".into(),
            },
            Some(PendingConfirm::ApplyLinuxExecEnforce) => match l {
                Lang::En => "Confirm: Enable Linux fanotify Exec Guard ENFORCE mode? Execution from /tmp, /var/tmp, /dev/shm, and /home will be blocked in kernel space.".into(),
                Lang::Vi => "Xác nhận: Bật Linux fanotify Exec Guard chế độ CHẶN (Enforce)? Mọi thực thi từ /tmp, /var/tmp, /dev/shm và /home sẽ bị chặn ở mức nhân.".into(),
            },
        });

        let selected_finding: Signal<Option<SecurityFinding>> = Signal::new(None);
        let has_selected_finding = selected_finding.map(|f| f.is_some());
        let selected_finding_header = selected_finding.zip(&lang).map(|(opt, l)| match opt {
            None => String::new(),
            Some(f) => format!(
                "[{}] {} (PID {}) -> {}",
                crate::i18n::finding_badge_label(*l, f.kind),
                f.app_name,
                f.pid,
                f.target
            ),
        });
        let selected_finding_meta = selected_finding.map(|opt| match opt {
            None => String::new(),
            Some(f) => format!("{} • PID {}", f.app_path, f.pid),
        });
        let selected_finding_detail = selected_finding.zip(&lang).map(|(opt, l)| match opt {
            None => String::new(),
            Some(f) => crate::i18n::translate_backend_reason(*l, &f.detail),
        });

        let learning_mode_until: Signal<Option<i64>> = Signal::new(None);
        let learning_mode_active = learning_mode_until.map(|opt| opt.is_some());

        let state = Self {
            lang: lang.clone(),
            lang_dropdown: lang_dropdown.clone(),
            _lang_sub: Rc::clone(&lang_sub_slot),
            _tab_sub: Rc::clone(&tab_sub_slot),
            _conn_sel_sub: Rc::clone(&conn_sel_sub_slot),

            ui_visible: Rc::new(Cell::new(true)),
            apps_dirty: Rc::new(Cell::new(false)),
            conns_dirty: Rc::new(Cell::new(false)),
            procs_dirty: Rc::new(Cell::new(false)),
            rebuilding_conns: Rc::new(Cell::new(false)),
            selected_conn_key: Rc::new(RefCell::new(None)),

            active_tab: Signal::new(0),
            service_mode: Signal::new(ServiceMode::UnprivilegedFallback),
            service_status: Signal::new(
                service_mode_label(initial_lang, ServiceMode::UnprivilegedFallback).to_string(),
            ),
            is_wfp_active: Signal::new(false),

            total_rx_text: Signal::new("↓ 0 B/s".into()),
            total_tx_text: Signal::new("↑ 0 B/s".into()),
            active_summary_text: Signal::new(format_active_summary(initial_lang, 0, 0, 0, 0)),

            alert_mode: Signal::new(false),
            quarantine_unknown: Signal::new(false),
            lockdown_mode: Signal::new(false),
            zero_leak_whitelist: Signal::new(false),
            block_doh_bypass: Signal::new(false),
            auto_block_threats: Signal::new(true),
            auto_block_heuristics: Signal::new(false),
            monitor_signed_apps: Signal::new(true),
            network_profile: Signal::new(NetworkProfile::HomePrivate),
            public_strict_enabled: Signal::new(false),
            security_profile: Signal::new(SecurityProfile::Dev),
            os_capabilities: Signal::new(OsHardeningCapabilities::default()),
            hardening_status: Signal::new(HardeningStatus::default()),
            hardening_disable_wsh: Signal::new(false),
            show_custom_shields: Signal::new(false),
            learning_mode_until,
            learning_mode_active,
            managed_mode: Signal::new(false),
            pending_confirm,
            has_pending_confirm,
            confirm_prompt_text,
            raw_drops: Rc::new(RefCell::new(Vec::new())),
            drops_model: Signal::new(ModelRc::new(VecModel::default())),
            quarantined_apps_model: Signal::new(ModelRc::new(VecModel::default())),
            auto_blocked_ips_model: Signal::new(ModelRc::new(VecModel::default())),
            exclusions_model: Signal::new(ModelRc::new(VecModel::default())),
            new_exclusion_kind: Signal::new("app_path".into()),
            new_exclusion_pattern: Signal::new(String::new()),
            selected_finding,
            has_selected_finding,
            selected_finding_header,
            selected_finding_meta,
            selected_finding_detail,
            client_role: Signal::new(ClientRole::Admin),
            is_managed_restricted: Signal::new(false),
            storage_mode: Signal::new(StorageMode::PortableExeDir),
            storage_dir: Signal::new(String::new()),
            is_installed: is_installed.clone(),
            setup_choice: setup_choice.clone(),
            show_setup_prompt: is_installed
                .zip(&setup_choice)
                .map(|(installed, choice)| !*installed && choice.is_none()),
            show_temporary_banner: is_installed
                .zip(&setup_choice)
                .map(|(installed, choice)| !*installed && *choice == Some(SetupChoice::Temporary)),

            last_ti_count: Rc::new(Cell::new(0)),
            threat_intel_count_text: Signal::new(format_threat_intel_count(initial_lang, 0)),
            new_threat_indicator: Signal::new(String::new()),
            abusech_key_input: Signal::new(String::new()),
            raw_findings: Rc::new(RefCell::new(Vec::new())),
            findings_model: Signal::new(ModelRc::new(VecModel::default())),
            findings_count_text: Signal::new(format_findings_count(initial_lang, 0)),
            security_tab_label: Signal::new(format_security_tab_title(initial_lang, 0)),

            latest_threat_finding: Rc::new(RefCell::new(None)),
            has_threat_warning: Signal::new(false),
            threat_warning_summary: Signal::new(String::new()),
            threat_warning_detail: Signal::new(String::new()),
            threat_warning_action_label: Signal::new(s.btn_block_app_row.to_string()),

            pending_alerts: Rc::new(RefCell::new(Vec::new())),
            has_pending_alert: Signal::new(false),
            current_alert_summary: Signal::new(String::new()),
            current_alert_detail: Signal::new(String::new()),
            current_alert_id: Signal::new(0),

            ring: Rc::new(RefCell::new(BandwidthRing::new(360))),
            graph_tick: Signal::new(0),

            search_query: Signal::new(String::new()),
            filter_active_only: Signal::new(false),
            filter_risky_only: Signal::new(false),
            sort_col: Signal::new(AppSortCol::Download),
            sort_asc: Signal::new(false),

            raw_apps: Rc::new(RefCell::new(Vec::new())),
            raw_connections: Rc::new(RefCell::new(Vec::new())),
            apps_model: Signal::new(ModelRc::new(VecModel::default())),
            selected_app_path: Signal::new(None),
            selected_app_name: Rc::new(RefCell::new(None)),
            selected_app_label: Signal::new(s.all_active_connections.to_string()),
            connections_model: Signal::new(ModelRc::new(VecModel::default())),
            selected_conn_row: Signal::new(-1),

            raw_rules: Rc::new(RefCell::new(Vec::new())),
            rules_model: Signal::new(ModelRc::new(VecModel::default())),
            rule_search: Signal::new(String::new()),
            new_rule_target: Signal::new(String::new()),
            new_rule_kind: Signal::new(s.rule_kind_domain.to_string()),
            new_rule_dir: Signal::new(s.rule_dir_both.to_string()),
            new_rule_port: Signal::new(String::new()),
            new_rule_proto: Signal::new("Any".into()),
            new_rule_duration: Signal::new("Permanent".into()),

            history_window: Signal::new(HistoryWindow::Today),
            last_history_meta: Rc::new(RefCell::new(None)),
            history_totals_text: Signal::new(s.no_recorded_traffic.to_string()),
            history_apps_model: Signal::new(ModelRc::new(VecModel::default())),
            history_buckets: Rc::new(RefCell::new(Vec::new())),
            history_chart_tick: Signal::new(0),

            status_banner: Signal::new(s.ready_status.to_string()),

            system_resources: Signal::new(SystemResources::default()),
            raw_processes: Rc::new(RefCell::new(Vec::new())),
            processes_model: Signal::new(ModelRc::new(VecModel::default())),
            process_summary_text: Signal::new(format_process_summary(initial_lang, 0, 0, 0)),
            proc_search: Signal::new(String::new()),
            proc_risky_only: Signal::new(false),
            proc_hogs_only: Signal::new(false),
            proc_sort: Signal::new(ProcSortCol::Cpu),
            proc_sort_asc: Signal::new(false),

            raw_autoruns: Rc::new(RefCell::new(Vec::new())),
            autoruns_model: Signal::new(ModelRc::new(VecModel::default())),
            autoruns_summary_text: Signal::new(s.autoruns_not_scanned.to_string()),
            autoruns_hide_microsoft: Signal::new(true),
            autoruns_scanning: Signal::new(false),

            dispatch: Rc::new(dispatch),
        };

        // Keep top-bar language Dropdown synchronized with `lang`.
        let st_clone = state.clone();
        let dd_weak = lang_dropdown.downgrade();
        let handle = lang_dropdown.subscribe(move || {
            if let Some(dd) = dd_weak.upgrade() {
                if let Some(chosen) = Lang::from_display_name(&dd.get()) {
                    if *st_clone.lang.get() != chosen {
                        st_clone.set_lang(chosen);
                    }
                }
            }
        });
        *lang_sub_slot.borrow_mut() = Some(handle);

        // Flush deferred models when switching into Live Monitor (0) or Processes (4).
        let st_tab = state.clone();
        let tab_handle = state.active_tab.subscribe(move || {
            let tab = *st_tab.active_tab.get();
            if tab == 4 && st_tab.procs_dirty.replace(false) {
                st_tab.rebuild_process_view();
            } else if tab == 0
                && (st_tab.apps_dirty.replace(false) || st_tab.conns_dirty.replace(false))
            {
                st_tab.refresh_active_summary();
                st_tab.rebuild_filtered_views();
            }
        });
        *tab_sub_slot.borrow_mut() = Some(tab_handle);

        // Track selected connection 5-tuple across 500ms table rebuilds.
        let st_conn = state.clone();
        let conn_handle = state.selected_conn_row.subscribe(move || {
            if st_conn.rebuilding_conns.get() {
                return;
            }
            let idx = *st_conn.selected_conn_row.get();
            if idx < 0 {
                *st_conn.selected_conn_key.borrow_mut() = None;
                return;
            }
            let model = st_conn.connections_model.get();
            *st_conn.selected_conn_key.borrow_mut() = model.get(idx as usize).map(|c| conn_key(&c));
        });
        *conn_sel_sub_slot.borrow_mut() = Some(conn_handle);

        state
    }

    /// Notify UI state whether the window is actively visible (not hidden in tray or minimized).
    /// While hidden, expensive model rebuilds are deferred until the window becomes visible again.
    pub fn set_ui_visible(&self, visible: bool) {
        let was = self.ui_visible.replace(visible);
        if visible && !was {
            if self.apps_dirty.replace(false) || self.conns_dirty.replace(false) {
                self.refresh_active_summary();
                self.rebuild_filtered_views();
            }
            if *self.active_tab.get() == 4 && self.procs_dirty.replace(false) {
                self.rebuild_process_view();
            }
        }
    }

    pub fn current_lang(&self) -> Lang {
        *self.lang.get()
    }

    /// Switch the entire UI language live without restarting.
    pub fn set_lang(&self, new_lang: Lang) {
        if *self.lang.get() == new_lang {
            return;
        }
        let s = tr(new_lang);

        // Translate currently selected Rule Creator dropdown values before flipping `lang`.
        let kind_norm = match self.new_rule_kind.get().as_str() {
            "IP / CIDR" => s.rule_kind_ip,
            "App (.exe)" | "Ứng dụng (.exe)" => s.rule_kind_app,
            _ => s.rule_kind_domain,
        };
        let dir_norm = match self.new_rule_dir.get().as_str() {
            "Outbound" | "Chiều đi" => s.rule_dir_outbound,
            "Inbound" | "Chiều đến" => s.rule_dir_inbound,
            _ => s.rule_dir_both,
        };
        self.new_rule_kind.set(kind_norm.to_string());
        self.new_rule_dir.set(dir_norm.to_string());

        self.lang.set(new_lang);
        let disp = new_lang.display_name().to_string();
        if *self.lang_dropdown.get() != disp {
            self.lang_dropdown.set(disp);
        }

        // Refresh all cached dynamic text signals in the new language.
        self.service_status
            .set(service_mode_label(new_lang, *self.service_mode.get()).to_string());
        self.refresh_active_summary();
        self.rebuild_process_view();
        self.rebuild_autoruns_view();
        self.threat_intel_count_text.set(format_threat_intel_count(
            new_lang,
            self.last_ti_count.get(),
        ));
        let findings_len = self.raw_findings.borrow().len();
        self.findings_count_text
            .set(format_findings_count(new_lang, findings_len));
        self.security_tab_label
            .set(format_security_tab_title(new_lang, findings_len));
        self.sync_threat_warning_banner();
        self.selected_app_label.set(format_selected_app_connections(
            new_lang,
            self.selected_app_name.borrow().as_deref(),
        ));
        if let Some((w, rx, tx, cnt)) = *self.last_history_meta.borrow() {
            self.history_totals_text
                .set(format_history_totals(new_lang, w, rx, tx, cnt));
        } else {
            self.history_totals_text
                .set(s.no_recorded_traffic.to_string());
        }
        self.status_banner.set(s.ready_status.to_string());
        self.sync_alert_banner();
        self.graph_tick.update(|n| *n = n.wrapping_add(1));
        self.history_chart_tick.update(|n| *n = n.wrapping_add(1));

        self.emit(UiAction::LanguageChanged(new_lang));
    }

    pub fn toggle_lang(&self) {
        self.set_lang(self.current_lang().next());
    }

    /// Set whether this copy is installed and what the user picked on first run.
    pub fn set_setup_context(&self, installed: bool, choice: Option<SetupChoice>) {
        self.is_installed.set(installed);
        self.setup_choice.set(choice);
    }

    /// Record the first-run answer and hand it to the app shell.
    pub fn choose_setup(&self, choice: SetupChoice) {
        self.setup_choice.set(Some(choice));
        self.emit(UiAction::SetupChosen(choice));
    }

    pub fn emit(&self, action: UiAction) {
        (self.dispatch)(action);
    }

    /// Advance the 60 FPS bandwidth graph by one interpolated frame.
    pub fn tick_graph_frame(&self) {
        self.ring.borrow_mut().advance_frame();
        self.graph_tick.update(|n| *n = n.wrapping_add(1));
    }

    /// Apply an incoming `ServerEvent` from the Named Pipe (or local fallback monitor).
    pub fn apply_server_event(&self, event: ServerEvent) {
        let lang = self.current_lang();
        match event {
            ServerEvent::InitialState {
                service_mode,
                alert_mode,
                quarantine_unknown,
                lockdown,
                zero_leak_whitelist,
                block_doh_bypass,
                auto_block_threats,
                auto_block_heuristics,
                monitor_signed_apps,
                network_profile,
                security_profile,
                os_capabilities,
                hardening_status,
                learning_mode_until,
                managed_mode,
                client_role,
                storage_mode,
                storage_dir,
                threat_intel_count,
                findings,
                exclusions,
                recent_drops,
                quarantined_apps,
                auto_blocked_ips,
                rules,
                pending_alerts,
                history_today,
                hourly_today,
            } => {
                self.service_mode.set(service_mode);
                self.service_status
                    .set(service_mode_label(lang, service_mode).to_string());
                self.is_wfp_active.set(service_mode.is_wfp_active());
                self.alert_mode.set(alert_mode);
                self.quarantine_unknown.set(quarantine_unknown);
                self.lockdown_mode.set(lockdown);
                self.zero_leak_whitelist.set(zero_leak_whitelist);
                self.block_doh_bypass.set(block_doh_bypass);
                self.auto_block_threats.set(auto_block_threats);
                self.auto_block_heuristics.set(auto_block_heuristics);
                self.monitor_signed_apps.set(monitor_signed_apps);
                self.network_profile.set(network_profile);
                self.public_strict_enabled
                    .set(network_profile == NetworkProfile::PublicStrict);
                self.security_profile.set(security_profile);
                self.os_capabilities.set(os_capabilities);
                let hardening_status = *hardening_status;
                self.hardening_disable_wsh
                    .set(hardening_status.wsh_disabled);
                self.hardening_status.set(hardening_status);
                if security_profile == SecurityProfile::Custom {
                    self.show_custom_shields.set(true);
                }
                self.learning_mode_until.set(learning_mode_until);
                self.managed_mode.set(managed_mode);
                self.client_role.set(client_role);
                self.storage_mode.set(storage_mode);
                self.storage_dir.set(storage_dir);
                if storage_mode == StorageMode::ManagedProgramData {
                    self.is_installed.set(true);
                }
                let restricted = managed_mode && !client_role.is_admin();
                self.is_managed_restricted.set(restricted);
                self.emit(UiAction::ManagedLockChanged(restricted));
                self.last_ti_count.set(threat_intel_count);
                self.threat_intel_count_text
                    .set(format_threat_intel_count(lang, threat_intel_count));
                *self.raw_findings.borrow_mut() = findings;
                self.sync_findings_model();
                if let Some(first_hi) = self
                    .raw_findings
                    .borrow()
                    .iter()
                    .find(|f| !f.auto_blocked)
                    .cloned()
                {
                    *self.latest_threat_finding.borrow_mut() = Some(first_hi);
                    self.sync_threat_warning_banner();
                }
                self.exclusions_model
                    .set(ModelRc::new(VecModel::from(exclusions)));
                *self.raw_drops.borrow_mut() = recent_drops.clone();
                self.drops_model
                    .set(ModelRc::new(VecModel::from(recent_drops)));
                self.quarantined_apps_model
                    .set(ModelRc::new(VecModel::from(quarantined_apps)));
                self.auto_blocked_ips_model
                    .set(ModelRc::new(VecModel::from(auto_blocked_ips)));
                *self.raw_rules.borrow_mut() = rules;
                self.rebuild_rules_view();
                *self.pending_alerts.borrow_mut() = pending_alerts;
                self.sync_alert_banner();
                self.update_history(HistoryWindow::Today, history_today, hourly_today);
            }
            ServerEvent::TelemetryTick {
                total_rx_bps,
                total_tx_bps,
                active_apps,
                connections,
                ..
            } => {
                self.ring
                    .borrow_mut()
                    .set_target(total_rx_bps, total_tx_bps);
                *self.raw_apps.borrow_mut() = active_apps;
                *self.raw_connections.borrow_mut() = connections;
                if self.ui_visible.get() {
                    self.total_rx_text
                        .set(format!("↓ {}", format_rate(total_rx_bps)));
                    self.total_tx_text
                        .set(format!("↑ {}", format_rate(total_tx_bps)));
                    self.refresh_active_summary();
                    if *self.active_tab.get() == 0 {
                        self.apps_dirty.set(false);
                        self.conns_dirty.set(false);
                        self.rebuild_filtered_views();
                    } else {
                        self.apps_dirty.set(true);
                        self.conns_dirty.set(true);
                    }
                } else {
                    self.apps_dirty.set(true);
                    self.conns_dirty.set(true);
                }
            }
            ServerEvent::RulesUpdated { rules } => {
                *self.raw_rules.borrow_mut() = rules;
                self.rebuild_rules_view();
            }
            ServerEvent::AlertRaised { alert } => {
                {
                    let mut list = self.pending_alerts.borrow_mut();
                    if !list.iter().any(|a| a.alert_id == alert.alert_id) {
                        list.push(alert);
                    }
                }
                self.sync_alert_banner();
            }
            ServerEvent::AlertResolved { alert_id } => {
                self.pending_alerts
                    .borrow_mut()
                    .retain(|a| a.alert_id != alert_id);
                self.sync_alert_banner();
            }
            ServerEvent::SettingsUpdated {
                alert_mode,
                quarantine_unknown,
                lockdown,
                zero_leak_whitelist,
                block_doh_bypass,
                auto_block_threats,
                auto_block_heuristics,
                monitor_signed_apps,
                network_profile,
                security_profile,
                learning_mode_until,
                managed_mode,
            } => {
                self.alert_mode.set(alert_mode);
                self.quarantine_unknown.set(quarantine_unknown);
                self.lockdown_mode.set(lockdown);
                self.zero_leak_whitelist.set(zero_leak_whitelist);
                self.block_doh_bypass.set(block_doh_bypass);
                self.auto_block_threats.set(auto_block_threats);
                self.auto_block_heuristics.set(auto_block_heuristics);
                self.monitor_signed_apps.set(monitor_signed_apps);
                self.network_profile.set(network_profile);
                self.public_strict_enabled
                    .set(network_profile == NetworkProfile::PublicStrict);
                self.security_profile.set(security_profile);
                if security_profile == SecurityProfile::Custom {
                    self.show_custom_shields.set(true);
                }
                self.learning_mode_until.set(learning_mode_until);
                self.managed_mode.set(managed_mode);
                let restricted = managed_mode && !self.client_role.get().is_admin();
                self.is_managed_restricted.set(restricted);
                self.emit(UiAction::ManagedLockChanged(restricted));
            }
            ServerEvent::HardeningStatusUpdated { status } => {
                self.hardening_disable_wsh.set(status.wsh_disabled);
                self.hardening_status.set(status);
            }
            ServerEvent::ExclusionsUpdated { exclusions } => {
                self.exclusions_model
                    .set(ModelRc::new(VecModel::from(exclusions)));
            }
            ServerEvent::RulesExported { json } => {
                let dir = self.storage_dir.get().clone();
                let target_path = if dir.is_empty() {
                    std::env::temp_dir().join("rules_export.json")
                } else {
                    std::path::PathBuf::from(dir).join("rules_export.json")
                };
                if let Some(parent) = target_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let msg = match std::fs::write(&target_path, json) {
                    Ok(()) => match lang {
                        Lang::En => format!("Exported rules to {}", target_path.display()),
                        Lang::Vi => format!("Đã xuất luật ra {}", target_path.display()),
                    },
                    Err(e) => match lang {
                        Lang::En => format!("Failed to write export file: {e}"),
                        Lang::Vi => format!("Không ghi được tệp xuất luật: {e}"),
                    },
                };
                self.status_banner.set(msg.clone());
                self.emit(UiAction::ShowToast {
                    message: msg,
                    kind: ToastKind::Success,
                });
            }
            ServerEvent::BlockedTrafficRaised { event } => {
                let mut list = self.raw_drops.borrow_mut();
                list.insert(0, event);
                if list.len() > 200 {
                    list.truncate(200);
                }
                let snap = list.clone();
                drop(list);
                self.drops_model.set(ModelRc::new(VecModel::from(snap)));
            }
            ServerEvent::ActiveBlocksUpdated {
                quarantined_apps,
                auto_blocked_ips,
            } => {
                self.quarantined_apps_model
                    .set(ModelRc::new(VecModel::from(quarantined_apps)));
                self.auto_blocked_ips_model
                    .set(ModelRc::new(VecModel::from(auto_blocked_ips)));
            }
            ServerEvent::SecurityFindingRaised { finding } => {
                let toast_kind = if finding.severity == firewall_ipc::TrustLevel::HighRisk {
                    ToastKind::Error
                } else {
                    ToastKind::Warning
                };
                let toast_msg = format_threat_toast(lang, &finding);
                *self.latest_threat_finding.borrow_mut() = Some(finding.clone());
                {
                    let mut list = self.raw_findings.borrow_mut();
                    list.insert(0, finding);
                    if list.len() > 200 {
                        list.truncate(200);
                    }
                }
                self.sync_findings_model();
                self.sync_threat_warning_banner();
                self.emit(UiAction::ShowToast {
                    message: toast_msg,
                    kind: toast_kind,
                });
            }
            ServerEvent::ThreatIntelUpdated { total_indicators } => {
                self.last_ti_count.set(total_indicators);
                self.threat_intel_count_text
                    .set(format_threat_intel_count(lang, total_indicators));
            }
            ServerEvent::HistoryReport {
                window,
                apps,
                buckets,
            } => {
                self.update_history(window, apps, buckets);
            }
            ServerEvent::ProcessTick { system, processes } => {
                self.system_resources.set(system);
                *self.raw_processes.borrow_mut() = processes;
                if self.ui_visible.get() && *self.active_tab.get() == 4 {
                    self.procs_dirty.set(false);
                    self.rebuild_process_view();
                } else {
                    self.procs_dirty.set(true);
                }
            }
            ServerEvent::AutorunsReport { entries } => {
                *self.raw_autoruns.borrow_mut() = entries;
                self.autoruns_scanning.set(false);
                self.rebuild_autoruns_view();
            }
            ServerEvent::OperationResult { ok, message } => {
                let display_msg = crate::i18n::translate_backend_reason(lang, &message);
                self.status_banner.set(display_msg.clone());
                self.emit(UiAction::ShowToast {
                    message: display_msg,
                    kind: if ok {
                        ToastKind::Success
                    } else {
                        ToastKind::Error
                    },
                });
            }
        }
    }

    fn refresh_active_summary(&self) {
        let apps = self.raw_apps.borrow();
        let conns = self.raw_connections.borrow();
        let sending = apps.iter().filter(|a| a.rx_bps > 0 || a.tx_bps > 0).count();
        let risky = apps
            .iter()
            .filter(|a| a.trust_level.is_risky_or_unsigned())
            .count();
        self.active_summary_text.set(format_active_summary(
            self.current_lang(),
            apps.len(),
            sending,
            risky,
            conns.len(),
        ));
    }

    pub fn set_sort(&self, col: AppSortCol) {
        if *self.sort_col.get() == col {
            self.sort_asc.update(|a| *a = !*a);
        } else {
            self.sort_col.set(col);
            self.sort_asc.set(matches!(col, AppSortCol::Name));
        }
        self.rebuild_filtered_views();
    }

    pub fn select_app(&self, app_path: Option<String>, app_name: Option<String>) {
        self.selected_app_path.set(app_path);
        *self.selected_app_name.borrow_mut() = app_name.clone();
        self.selected_app_label.set(format_selected_app_connections(
            self.current_lang(),
            app_name.as_deref(),
        ));
        self.rebuild_connections_view();
    }

    pub fn rebuild_filtered_views(&self) {
        let lang = self.current_lang();
        let q = self.search_query.get().trim().to_lowercase();
        let active_only = *self.filter_active_only.get();
        let risky_only = *self.filter_risky_only.get();
        let col = *self.sort_col.get();
        let asc = *self.sort_asc.get();

        let mut rows: Vec<AppTrafficRow> = self
            .raw_apps
            .borrow()
            .iter()
            .filter(|r| {
                if active_only && r.rx_bps == 0 && r.tx_bps == 0 {
                    return false;
                }
                if risky_only && !r.trust_level.is_risky_or_unsigned() {
                    return false;
                }
                if q.is_empty() {
                    true
                } else {
                    r.app_name.to_lowercase().contains(&q)
                        || r.app_path.to_lowercase().contains(&q)
                        || r.primary_remote.to_lowercase().contains(&q)
                        || r.publisher
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&q)
                        || r.trust_level.badge_label().to_lowercase().contains(&q)
                        || trust_badge_label(lang, r.trust_level)
                            .to_lowercase()
                            .contains(&q)
                }
            })
            .cloned()
            .collect();

        rows.sort_by(|a, b| {
            let ord = match col {
                AppSortCol::Name => a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()),
                AppSortCol::Risk => a
                    .trust_level
                    .severity_rank()
                    .cmp(&b.trust_level.severity_rank())
                    .then_with(|| a.risk_score.cmp(&b.risk_score))
                    .then_with(|| (a.rx_bps + a.tx_bps).cmp(&(b.rx_bps + b.tx_bps))),
                AppSortCol::Connections => a.active_connections.cmp(&b.active_connections),
                AppSortCol::Download => a.rx_bps.cmp(&b.rx_bps),
                AppSortCol::Upload => a.tx_bps.cmp(&b.tx_bps),
                AppSortCol::SessionTotal => (a.session_rx_bytes + a.session_tx_bytes)
                    .cmp(&(b.session_rx_bytes + b.session_tx_bytes)),
                AppSortCol::Status => {
                    let rank = |r: Option<RuleAction>| match r {
                        Some(RuleAction::Block) => 2,
                        Some(RuleAction::Allow) => 1,
                        None => 0,
                    };
                    rank(a.rule_action).cmp(&rank(b.rule_action))
                }
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });

        self.apps_model.set(ModelRc::new(VecModel::from(rows)));
        self.rebuild_connections_view();
    }

    fn rebuild_connections_view(&self) {
        let q = self.search_query.get().trim().to_lowercase();
        let active_only = *self.filter_active_only.get();
        let selected = self.selected_app_path.get().clone();
        let filtered: Vec<ConnectionSnapshot> = self
            .raw_connections
            .borrow()
            .iter()
            .filter(|c| {
                if active_only && c.rx_bytes_per_sec == 0 && c.tx_bytes_per_sec == 0 {
                    return false;
                }
                if let Some(ref sel) = selected {
                    if !c.app_path.eq_ignore_ascii_case(sel) {
                        return false;
                    }
                }
                if q.is_empty() {
                    true
                } else {
                    c.app_name.to_lowercase().contains(&q)
                        || c.remote_addr.to_lowercase().contains(&q)
                        || c.remote_hostname
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&q)
                }
            })
            .cloned()
            .collect();

        // Re-locate previously selected connection by its 5-tuple so 500ms updates
        // never silently shift selection onto a neighboring row.
        self.rebuilding_conns.set(true);
        let prev_key = self.selected_conn_key.borrow().clone();
        let new_idx = match prev_key {
            Some(ref key) => filtered
                .iter()
                .position(|c| conn_key(c) == *key)
                .map(|i| i as i32)
                .unwrap_or(-1),
            None => -1,
        };
        if new_idx < 0 {
            *self.selected_conn_key.borrow_mut() = None;
        }
        self.connections_model
            .set(ModelRc::new(VecModel::from(filtered)));
        if *self.selected_conn_row.get() != new_idx {
            self.selected_conn_row.set(new_idx);
        }
        self.rebuilding_conns.set(false);
    }

    pub fn select_security_profile(&self, profile: SecurityProfile) {
        self.security_profile.set(profile);
        self.show_custom_shields
            .set(profile == SecurityProfile::Custom);
        self.emit(UiAction::SendRequest(ClientRequest::SetSecurityProfile {
            profile,
        }));
    }

    pub fn run_hardening_preflight(&self) {
        self.emit(UiAction::SendRequest(ClientRequest::RunHardeningPreflight));
    }

    pub fn apply_hardening(&self, level: HardeningLevel) {
        let disable_wsh = *self.hardening_disable_wsh.get();
        if level == HardeningLevel::StrictWorkstation {
            self.request_confirm(PendingConfirm::ApplyStrictHardening { disable_wsh });
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::ApplyHardening {
            level,
            disable_wsh,
        }));
    }

    pub fn open_install_window(&self, minutes: u32) {
        self.emit(UiAction::SendRequest(ClientRequest::OpenInstallWindow {
            minutes,
        }));
    }

    pub fn rollback_hardening(&self) {
        self.emit(UiAction::SendRequest(ClientRequest::RollbackHardening));
    }

    pub fn apply_applocker_policy(&self, mode: firewall_ipc::EnterprisePolicyMode) {
        if mode == firewall_ipc::EnterprisePolicyMode::Enforce {
            self.request_confirm(PendingConfirm::ApplyAppLockerEnforce);
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::ApplyAppLockerPolicy {
            mode,
        }));
    }

    pub fn apply_wdac_policy(&self, mode: firewall_ipc::EnterprisePolicyMode) {
        if mode == firewall_ipc::EnterprisePolicyMode::Enforce {
            self.request_confirm(PendingConfirm::ApplyWdacEnforce);
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::ApplyWdacPolicy {
            mode,
        }));
    }

    pub fn apply_linux_exec_guard(&self, mode: firewall_ipc::EnterprisePolicyMode) {
        if mode == firewall_ipc::EnterprisePolicyMode::Enforce {
            self.request_confirm(PendingConfirm::ApplyLinuxExecEnforce);
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::ApplyLinuxExecGuard {
            mode,
        }));
    }

    pub fn send_protection_settings(&self) {
        self.security_profile.set(SecurityProfile::Custom);
        self.emit(UiAction::SendRequest(
            ClientRequest::SetProtectionSettings {
                alert_mode: *self.alert_mode.get(),
                quarantine_unknown: *self.quarantine_unknown.get(),
                lockdown: *self.lockdown_mode.get(),
                zero_leak_whitelist: *self.zero_leak_whitelist.get(),
                block_doh_bypass: *self.block_doh_bypass.get(),
                auto_block_threats: *self.auto_block_threats.get(),
                auto_block_heuristics: *self.auto_block_heuristics.get(),
                monitor_signed_apps: *self.monitor_signed_apps.get(),
            },
        ));
    }

    pub fn request_confirm(&self, action: PendingConfirm) {
        self.pending_confirm.set(Some(action));
    }

    pub fn cancel_confirm(&self) {
        if matches!(
            *self.pending_confirm.get(),
            Some(PendingConfirm::EnableLockdown)
        ) {
            self.lockdown_mode.set(false);
        }
        self.pending_confirm.set(None);
    }

    pub fn confirm_pending(&self) {
        let Some(action) = self.pending_confirm.get().clone() else {
            return;
        };
        self.pending_confirm.set(None);
        match action {
            PendingConfirm::PurgeWfp => {
                self.emit(UiAction::SendRequest(ClientRequest::PurgeAllWfpFilters));
            }
            PendingConfirm::DeleteRule { id, .. } => {
                self.emit(UiAction::SendRequest(ClientRequest::DeleteRule {
                    rule_id: id,
                }));
            }
            PendingConfirm::EndProcess {
                pid, create_time, ..
            } => {
                self.emit(UiAction::SendRequest(ClientRequest::TerminateProcess {
                    pid,
                    create_time,
                }));
            }
            PendingConfirm::EnableLockdown => {
                self.emit(UiAction::SendRequest(ClientRequest::SetLockdown {
                    enabled: true,
                }));
            }
            PendingConfirm::ApplyStrictHardening { disable_wsh } => {
                self.emit(UiAction::SendRequest(ClientRequest::ApplyHardening {
                    level: HardeningLevel::StrictWorkstation,
                    disable_wsh,
                }));
            }
            PendingConfirm::ApplyAppLockerEnforce => {
                self.emit(UiAction::SendRequest(ClientRequest::ApplyAppLockerPolicy {
                    mode: firewall_ipc::EnterprisePolicyMode::Enforce,
                }));
            }
            PendingConfirm::ApplyWdacEnforce => {
                self.emit(UiAction::SendRequest(ClientRequest::ApplyWdacPolicy {
                    mode: firewall_ipc::EnterprisePolicyMode::Enforce,
                }));
            }
            PendingConfirm::ApplyLinuxExecEnforce => {
                self.emit(UiAction::SendRequest(ClientRequest::ApplyLinuxExecGuard {
                    mode: firewall_ipc::EnterprisePolicyMode::Enforce,
                }));
            }
        }
    }

    pub fn clear_blocked_traffic(&self) {
        self.raw_drops.borrow_mut().clear();
        self.drops_model.set(ModelRc::new(VecModel::default()));
        self.emit(UiAction::SendRequest(ClientRequest::ClearBlockedTraffic));
    }

    pub fn set_proc_sort(&self, col: ProcSortCol) {
        if *self.proc_sort.get() == col {
            self.proc_sort_asc.update(|a| *a = !*a);
        } else {
            self.proc_sort.set(col);
            self.proc_sort_asc.set(matches!(col, ProcSortCol::Name));
        }
        self.rebuild_process_view();
    }

    /// Filter + sort the process inventory into `processes_model`.
    pub fn rebuild_process_view(&self) {
        let q = self.proc_search.get().trim().to_lowercase();
        let risky_only = *self.proc_risky_only.get();
        let hogs_only = *self.proc_hogs_only.get();
        let col = *self.proc_sort.get();
        let asc = *self.proc_sort_asc.get();
        let all = self.raw_processes.borrow();
        let risky = all
            .iter()
            .filter(|p| matches!(p.trust_level, TrustLevel::Suspicious | TrustLevel::HighRisk))
            .count();
        let hogs = all.iter().filter(|p| !p.hogs.is_empty()).count();
        let mut rows: Vec<ProcessRow> = all
            .iter()
            .filter(|p| {
                if risky_only
                    && !matches!(p.trust_level, TrustLevel::Suspicious | TrustLevel::HighRisk)
                {
                    return false;
                }
                if hogs_only && p.hogs.is_empty() {
                    return false;
                }
                q.is_empty()
                    || p.name.to_lowercase().contains(&q)
                    || p.path.to_lowercase().contains(&q)
                    || p.pid.to_string() == q
                    || p.publisher
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&q)
            })
            .cloned()
            .collect();
        drop(all);
        rows.sort_by(|a, b| {
            let ord = match col {
                ProcSortCol::Cpu => a.cpu_percent.total_cmp(&b.cpu_percent),
                ProcSortCol::Memory => a.private_bytes.cmp(&b.private_bytes),
                ProcSortCol::DiskIo => {
                    (a.io_read_bps + a.io_write_bps).cmp(&(b.io_read_bps + b.io_write_bps))
                }
                ProcSortCol::Risk => a
                    .risk_score
                    .cmp(&b.risk_score)
                    .then_with(|| a.cpu_percent.total_cmp(&b.cpu_percent)),
                ProcSortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });
        let total = self.raw_processes.borrow().len();
        self.process_summary_text.set(format_process_summary(
            self.current_lang(),
            total,
            risky,
            hogs,
        ));
        self.processes_model.set(ModelRc::new(VecModel::from(rows)));
    }

    pub fn request_autoruns_scan(&self) {
        self.autoruns_scanning.set(true);
        self.autoruns_summary_text
            .set(tr(self.current_lang()).autoruns_scanning.to_string());
        self.emit(UiAction::SendRequest(ClientRequest::ScanAutoruns));
    }

    pub fn rebuild_autoruns_view(&self) {
        let hide_ms = *self.autoruns_hide_microsoft.get();
        let all = self.raw_autoruns.borrow();
        let high = all
            .iter()
            .filter(|e| e.trust_level == TrustLevel::HighRisk)
            .count();
        let suspicious = all
            .iter()
            .filter(|e| e.trust_level == TrustLevel::Suspicious)
            .count();
        let rows: Vec<AutorunEntry> = all
            .iter()
            .filter(|e| !(hide_ms && e.is_microsoft))
            .cloned()
            .collect();
        if !*self.autoruns_scanning.get() {
            self.autoruns_summary_text.set(format_autoruns_summary(
                self.current_lang(),
                all.len(),
                high,
                suspicious,
            ));
        }
        drop(all);
        self.autoruns_model.set(ModelRc::new(VecModel::from(rows)));
    }

    /// Ask the backend to end a process (protected processes are refused server-side).
    pub fn terminate_process(&self, row: &ProcessRow) {
        if *self.is_managed_restricted.get() {
            self.notify_admin_required();
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::TerminateProcess {
            pid: row.pid,
            create_time: row.create_time,
        }));
    }

    /// Block a process's network access with a one-way WFP app rule.
    pub fn block_process_network(&self, row: &ProcessRow) {
        if !is_valid_app_rule_path(&row.path) {
            let msg = match self.current_lang() {
                Lang::En => format!(
                    "Cannot create WFP rule for '{}': no executable path",
                    row.name
                ),
                Lang::Vi => format!(
                    "Không thể tạo luật WFP cho '{}': không có đường dẫn tệp .exe",
                    row.name
                ),
            };
            self.status_banner.set(msg.clone());
            self.emit(UiAction::ShowToast {
                message: msg,
                kind: ToastKind::Warning,
            });
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
            app_path: row.path.clone(),
            app_name: row.name.clone(),
            action: RuleAction::Block,
            direction: RuleDirection::Both,
        }));
    }

    pub fn notify_admin_required(&self) {
        self.emit(UiAction::ShowToast {
            message: tr(self.current_lang()).toast_admin_required.into(),
            kind: ToastKind::Warning,
        });
    }

    pub fn submit_threat_indicator(&self) {
        let text = self.new_threat_indicator.get().trim().to_string();
        if text.is_empty() {
            self.emit(UiAction::ShowToast {
                message: tr(self.current_lang()).toast_enter_ti_indicator.into(),
                kind: ToastKind::Warning,
            });
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::ImportThreatFeed {
            indicators_text: text,
        }));
        self.new_threat_indicator.set(String::new());
    }

    /// Ask the backend to download the MalwareBazaar recent feed (optionally saving a new
    /// Auth-Key first). The typed key is cleared immediately.
    pub fn update_malware_feed(&self) {
        let key = self.abusech_key_input.get().trim().to_string();
        self.abusech_key_input.set(String::new());
        self.emit(UiAction::ShowToast {
            message: tr(self.current_lang()).toast_updating_feed.into(),
            kind: ToastKind::Success,
        });
        self.emit(UiAction::SendRequest(ClientRequest::UpdateMalwareFeed {
            auth_key: (!key.is_empty()).then_some(key),
        }));
    }

    /// Ask the backend to download the latest YARA rule pack (dxsl-org/tete-rules releases).
    pub fn update_rule_pack(&self) {
        self.emit(UiAction::ShowToast {
            message: tr(self.current_lang()).toast_updating_rules.into(),
            kind: ToastKind::Success,
        });
        self.emit(UiAction::SendRequest(ClientRequest::UpdateRulePack));
    }

    /// Toggle 24-hour Learning Mode (silently allows unseen clean apps, suppresses popups).
    pub fn toggle_learning_mode(&self) {
        let hours = if self.learning_mode_until.get().is_some() {
            None
        } else {
            Some(24)
        };
        self.emit(UiAction::SendRequest(ClientRequest::SetLearningMode {
            hours,
        }));
    }

    /// Opt-in manual update check against GitHub Releases (never automatic).
    pub fn check_for_updates(&self) {
        self.emit(UiAction::ShowToast {
            message: tr(self.current_lang()).toast_checking_updates.into(),
            kind: ToastKind::Success,
        });
        self.emit(UiAction::SendRequest(ClientRequest::CheckForUpdates));
    }

    pub fn clear_findings(&self) {
        self.raw_findings.borrow_mut().clear();
        *self.latest_threat_finding.borrow_mut() = None;
        self.selected_finding.set(None);
        self.sync_findings_model();
        self.sync_threat_warning_banner();
        self.emit(UiAction::SendRequest(ClientRequest::ClearSecurityFindings));
    }

    pub fn rebuild_rules_view(&self) {
        let q = self.rule_search.get().trim().to_lowercase();
        let filtered: Vec<FirewallRule> = self
            .raw_rules
            .borrow()
            .iter()
            .filter(|r| {
                if q.is_empty() {
                    true
                } else {
                    r.target.value_str().to_lowercase().contains(&q)
                        || r.note.as_deref().unwrap_or("").to_lowercase().contains(&q)
                }
            })
            .cloned()
            .collect();
        self.rules_model.set(ModelRc::new(VecModel::from(filtered)));
    }

    pub fn submit_exclusion(&self) {
        let pattern = self.new_exclusion_pattern.get().trim().to_string();
        if pattern.is_empty() {
            return;
        }
        let kind = ExclusionKind::from_db_str(self.new_exclusion_kind.get().trim())
            .unwrap_or(ExclusionKind::AppPath);
        self.emit(UiAction::SendRequest(ClientRequest::AddExclusion {
            kind,
            pattern,
            note: Some("Added from Security tab".into()),
        }));
        self.new_exclusion_pattern.set(String::new());
    }

    pub fn ignore_finding_app(&self, finding: &SecurityFinding) {
        if !is_valid_app_rule_path(&finding.app_path) {
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::AddExclusion {
            kind: ExclusionKind::AppPath,
            pattern: finding.app_path.clone(),
            note: Some(format!(
                "Ignored from finding: {}",
                finding.kind.badge_label()
            )),
        }));
    }

    pub fn import_rules_from_export_file(&self) {
        let lang = self.current_lang();
        let dir = self.storage_dir.get().clone();
        let path = if dir.is_empty() {
            std::env::temp_dir().join("rules_export.json")
        } else {
            std::path::PathBuf::from(dir).join("rules_export.json")
        };
        match std::fs::read_to_string(&path) {
            Ok(rules_json) => {
                self.emit(UiAction::SendRequest(ClientRequest::ImportRules {
                    rules_json,
                }));
            }
            Err(e) => {
                let msg = match lang {
                    Lang::En => format!("Could not read {}: {e}", path.display()),
                    Lang::Vi => format!("Không đọc được {}: {e}", path.display()),
                };
                self.status_banner.set(msg.clone());
                self.emit(UiAction::ShowToast {
                    message: msg,
                    kind: ToastKind::Warning,
                });
            }
        }
    }

    pub fn dismiss_threat_warning(&self) {
        *self.latest_threat_finding.borrow_mut() = None;
        self.sync_threat_warning_banner();
    }

    pub fn jump_to_security_tab(&self) {
        self.active_tab.set(3);
    }

    /// Context-aware 1-click threat response:
    /// - `InboundAttack` -> blocks the remote attacker's IP (NEVER falls through to block the local victim process).
    /// - `ArpSpoofMitm` -> activates emergency WFP Lockdown.
    /// - Process-level threat -> validates filesystem path and blocks the offending `.exe`.
    pub fn block_finding(&self, finding: &SecurityFinding) {
        if finding.kind.is_inbound_ip_attack() {
            if let Some(ip) = extract_ip_from_target(&finding.target) {
                self.emit(UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                    target: RuleTarget::Ip { ip: ip.to_string() },
                    action: RuleAction::Block,
                    direction: RuleDirection::Both,
                    note: Some(format!("Blocked inbound attacker: {}", finding.detail)),
                    remote_port: None,
                    protocol: None,
                    expires_at: None,
                }));
            } else {
                let msg = match self.current_lang() {
                    Lang::En => format!("Could not parse attacker IP from '{}'", finding.target),
                    Lang::Vi => format!(
                        "Không tách được địa chỉ IP tấn công từ '{}'",
                        finding.target
                    ),
                };
                self.status_banner.set(msg.clone());
                self.emit(UiAction::ShowToast {
                    message: msg,
                    kind: ToastKind::Warning,
                });
            }
            return;
        }
        if finding.kind.is_l2_network_attack()
            || finding.app_path.eq_ignore_ascii_case("System")
            || finding.app_path.eq_ignore_ascii_case("LAN / ARP")
        {
            if *self.is_managed_restricted.get() {
                self.notify_admin_required();
            } else {
                self.emit(UiAction::SendRequest(ClientRequest::SetLockdown {
                    enabled: true,
                }));
            }
            return;
        }
        if !is_valid_app_rule_path(&finding.app_path) {
            let msg = match self.current_lang() {
                Lang::En => format!(
                    "Cannot block '{}': no valid executable path",
                    finding.app_name
                ),
                Lang::Vi => format!(
                    "Không thể chặn '{}': đường dẫn tệp thực thi không hợp lệ",
                    finding.app_name
                ),
            };
            self.status_banner.set(msg.clone());
            self.emit(UiAction::ShowToast {
                message: msg,
                kind: ToastKind::Warning,
            });
            return;
        }
        self.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
            app_path: finding.app_path.clone(),
            app_name: finding.app_name.clone(),
            action: RuleAction::Block,
            direction: RuleDirection::Both,
        }));
    }

    pub fn block_active_threat_warning(&self) {
        let maybe = self.latest_threat_finding.borrow().clone();
        if let Some(finding) = maybe {
            self.block_finding(&finding);
            self.dismiss_threat_warning();
        }
    }

    fn sync_threat_warning_banner(&self) {
        let lang = self.current_lang();
        let s = tr(lang);
        let maybe = self.latest_threat_finding.borrow().clone();
        if let Some(f) = maybe {
            let total = self.raw_findings.borrow().len().max(1);
            let (summary, detail) = format_threat_warning_banner(lang, &f, total);
            let action_lbl = if f.kind.is_inbound_ip_attack() {
                s.btn_block_threat_ip
            } else if f.kind.is_l2_network_attack() {
                s.sw_lockdown
            } else {
                s.btn_block_app_row
            };
            self.threat_warning_summary.set(summary);
            self.threat_warning_detail.set(detail);
            self.threat_warning_action_label.set(action_lbl.to_string());
            self.has_threat_warning.set(true);
        } else {
            self.has_threat_warning.set(false);
            self.threat_warning_summary.set(String::new());
            self.threat_warning_detail.set(String::new());
        }
    }

    fn sync_findings_model(&self) {
        let items = self.raw_findings.borrow().clone();
        let lang = self.current_lang();
        self.findings_count_text
            .set(format_findings_count(lang, items.len()));
        self.security_tab_label
            .set(format_security_tab_title(lang, items.len()));
        self.findings_model.set(ModelRc::new(VecModel::from(items)));
    }

    pub fn submit_new_rule(&self, action: RuleAction) {
        let lang = self.current_lang();
        let target_raw = self
            .new_rule_target
            .get()
            .trim()
            .trim_matches('"')
            .trim()
            .to_string();
        if target_raw.is_empty() {
            self.emit(UiAction::ShowToast {
                message: tr(lang).toast_enter_rule_target.into(),
                kind: ToastKind::Warning,
            });
            return;
        }
        let kind = self.new_rule_kind.get().clone();
        let dir = match self.new_rule_dir.get().as_str() {
            "Outbound" | "Chiều đi" => RuleDirection::Outbound,
            "Inbound" | "Chiều đến" => RuleDirection::Inbound,
            _ => RuleDirection::Both,
        };
        let remote_port = {
            let p = self.new_rule_port.get().trim().to_string();
            if p.is_empty() {
                None
            } else {
                match p.parse::<u16>() {
                    Ok(v) if v > 0 => Some(v),
                    _ => {
                        let msg = match lang {
                            Lang::En => format!("Invalid port: '{p}'"),
                            Lang::Vi => format!("Cổng không hợp lệ: '{p}'"),
                        };
                        self.emit(UiAction::ShowToast {
                            message: msg,
                            kind: ToastKind::Warning,
                        });
                        return;
                    }
                }
            }
        };
        let protocol = match self.new_rule_proto.get().as_str() {
            "TCP" => Some(6u8),
            "UDP" => Some(17u8),
            _ => None,
        };
        let expires_at = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match self.new_rule_duration.get().as_str() {
                "15 min" => Some(now + 900),
                "1 hour" => Some(now + 3600),
                _ => None,
            }
        };
        match kind.as_str() {
            "IP / CIDR" => {
                if !firewall_ipc::is_valid_ip_or_cidr(&target_raw) {
                    let msg = match lang {
                        Lang::En => format!("Invalid IP or CIDR: '{target_raw}'"),
                        Lang::Vi => {
                            format!("Địa chỉ IP hoặc dải CIDR không hợp lệ: '{target_raw}'")
                        }
                    };
                    self.status_banner.set(msg.clone());
                    self.emit(UiAction::ShowToast {
                        message: msg,
                        kind: ToastKind::Warning,
                    });
                    return;
                }
                self.emit(UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                    target: RuleTarget::Ip { ip: target_raw },
                    action,
                    direction: dir,
                    note: None,
                    remote_port,
                    protocol,
                    expires_at,
                }));
            }
            "App (.exe)" | "Ứng dụng (.exe)" => {
                if !is_valid_app_rule_path(&target_raw) {
                    let msg = match lang {
                        Lang::En => format!("Invalid executable path: '{target_raw}'"),
                        Lang::Vi => format!("Đường dẫn tệp .exe không hợp lệ: '{target_raw}'"),
                    };
                    self.status_banner.set(msg.clone());
                    self.emit(UiAction::ShowToast {
                        message: msg,
                        kind: ToastKind::Warning,
                    });
                    return;
                }
                let app_name = tete_core::path_util::file_name_any_sep(&target_raw).to_string();
                self.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
                    app_path: target_raw,
                    app_name,
                    action,
                    direction: dir,
                }));
            }
            _ => {
                let dom = target_raw.trim_end_matches('.').to_lowercase();
                if !is_valid_domain_rule(&dom) {
                    let msg = match lang {
                        Lang::En => format!("Invalid domain name: '{target_raw}'"),
                        Lang::Vi => format!("Tên miền không hợp lệ: '{target_raw}'"),
                    };
                    self.status_banner.set(msg.clone());
                    self.emit(UiAction::ShowToast {
                        message: msg,
                        kind: ToastKind::Warning,
                    });
                    return;
                }
                self.emit(UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                    target: RuleTarget::Domain { domain: dom },
                    action,
                    direction: dir,
                    note: None,
                    remote_port,
                    protocol,
                    expires_at,
                }));
            }
        }
        self.new_rule_target.set(String::new());
        self.new_rule_port.set(String::new());
    }

    pub fn block_selected_connection_ip(&self) {
        let idx = *self.selected_conn_row.get();
        if idx < 0 {
            return;
        }
        let model = self.connections_model.get();
        if let Some(conn) = model.get(idx as usize) {
            if conn.remote_addr == "0.0.0.0" || conn.remote_addr == "::" {
                self.emit(UiAction::ShowToast {
                    message: tr(self.current_lang())
                        .toast_cannot_block_unspecified
                        .into(),
                    kind: ToastKind::Warning,
                });
                return;
            }
            self.emit(UiAction::SendRequest(ClientRequest::AddDomainOrIpRule {
                target: RuleTarget::Ip {
                    ip: conn.remote_addr.clone(),
                },
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                note: conn.remote_hostname.clone(),
                remote_port: None,
                protocol: None,
                expires_at: None,
            }));
        }
    }

    fn sync_alert_banner(&self) {
        let list = self.pending_alerts.borrow();
        if let Some(first) = list.first() {
            let (summary, detail) = format_alert_banner(self.current_lang(), first, list.len());
            self.current_alert_id.set(first.alert_id);
            self.current_alert_summary.set(summary);
            self.current_alert_detail.set(detail);
            self.has_pending_alert.set(true);
        } else {
            self.has_pending_alert.set(false);
            self.current_alert_id.set(0);
            self.current_alert_summary.set(String::new());
            self.current_alert_detail.set(String::new());
        }
    }

    fn update_history(
        &self,
        window: HistoryWindow,
        apps: Vec<AppUsageSummary>,
        buckets: Vec<HourlyBucketPoint>,
    ) {
        self.history_window.set(window);
        let total_rx: u64 = apps.iter().map(|a| a.rx_bytes).sum();
        let total_tx: u64 = apps.iter().map(|a| a.tx_bytes).sum();
        let count = apps.len();
        *self.last_history_meta.borrow_mut() = Some((window, total_rx, total_tx, count));
        self.history_totals_text.set(format_history_totals(
            self.current_lang(),
            window,
            total_rx,
            total_tx,
            count,
        ));
        self.history_apps_model
            .set(ModelRc::new(VecModel::from(apps)));
        *self.history_buckets.borrow_mut() = buckets;
        self.history_chart_tick.update(|n| *n = n.wrapping_add(1));
    }
}
