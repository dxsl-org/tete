use std::path::PathBuf;
use std::sync::OnceLock;

use firewall_ipc::{
    format_bytes, format_rate, AlertPrompt, AutorunLocation, HistoryWindow, ResourceHogKind,
    RuleAction, RuleDirection, RuleTarget, SecurityFinding, SecurityFindingKind, SecurityProfile,
    ServiceMode, StorageMode, TrustLevel,
};
use serde::{Deserialize, Serialize};

/// Supported UI languages. Adding a new language requires only adding a variant here
/// and defining its `const Strings` table — the Rust compiler enforces 100% key coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum Lang {
    #[default]
    En,
    Vi,
}

impl Lang {
    pub const ALL: &'static [Lang] = &[Lang::Vi, Lang::En];

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Vi => "vi",
        }
    }

    pub fn from_code(s: &str) -> Option<Self> {
        let lower = s.trim().to_lowercase();
        if lower == "vi" || lower.starts_with("vi-") || lower.starts_with("vi_") {
            Some(Lang::Vi)
        } else if lower == "en" || lower.starts_with("en-") || lower.starts_with("en_") {
            Some(Lang::En)
        } else {
            None
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Lang::En => "English (EN)",
            Lang::Vi => "Tiếng Việt (VI)",
        }
    }

    pub fn from_display_name(s: &str) -> Option<Self> {
        match s.trim() {
            "Tiếng Việt (VI)" => Some(Lang::Vi),
            "English (EN)" => Some(Lang::En),
            other => Self::from_code(other),
        }
    }

    pub fn dropdown_items() -> Vec<String> {
        Self::ALL
            .iter()
            .map(|l| l.display_name().to_string())
            .collect()
    }

    pub fn next(self) -> Self {
        match self {
            Lang::En => Lang::Vi,
            Lang::Vi => Lang::En,
        }
    }
}

/// What the user picked on the first-run screen of a portable (not installed) copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SetupChoice {
    /// Install into Program Files as an auto-start service (`--install-managed`).
    Install,
    /// Run from the extracted folder; protection stops when Tete closes.
    Temporary,
}

#[derive(Default, Serialize, Deserialize)]
struct UiPrefs {
    #[serde(default)]
    lang: Option<Lang>,
    #[serde(default)]
    setup_choice: Option<SetupChoice>,
}

fn prefs_path() -> &'static PathBuf {
    static PREFS_PATH: OnceLock<PathBuf> = OnceLock::new();
    PREFS_PATH.get_or_init(|| {
        let (dir, _) = tete_core::db::resolve_portable_data_dir("ui_prefs.json");
        dir.join("ui_prefs.json")
    })
}

/// Detect the current OS user UI language.
pub fn detect_system_lang() -> Lang {
    crate::platform::detect_os_lang()
}

fn load_prefs() -> UiPrefs {
    std::fs::read_to_string(prefs_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_prefs(prefs: &UiPrefs) {
    let path = prefs_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &json).is_ok() && std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::write(path, json);
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Load persisted language from `<exe_dir>\data\ui_prefs.json` (Portable) or
/// `%LOCALAPPDATA%\Tete\ui_prefs.json` (Read-Only Fallback),
/// falling back to the OS UI language on first launch.
pub fn load_preferred_lang() -> Lang {
    load_prefs().lang.unwrap_or_else(detect_system_lang)
}

/// Persist user language preference 100% offline.
pub fn save_preferred_lang(lang: Lang) {
    let mut prefs = load_prefs();
    prefs.lang = Some(lang);
    save_prefs(&prefs);
}

/// First-run choice saved for this copy of Tete, if any.
pub fn load_setup_choice() -> Option<SetupChoice> {
    load_prefs().setup_choice
}

/// Remember the first-run choice so the screen is not shown again.
pub fn save_setup_choice(choice: SetupChoice) {
    let mut prefs = load_prefs();
    prefs.setup_choice = Some(choice);
    save_prefs(&prefs);
}

/// Strongly-typed translation table. Every static UI label must exist in every `Lang`.
pub struct Strings {
    pub window_title: &'static str,
    pub brand_title: &'static str,
    pub btn_elevate_wfp: &'static str,
    pub btn_unlock_admin: &'static str,
    pub btn_install_managed: &'static str,
    pub badge_admin_role: &'static str,
    pub badge_managed_user: &'static str,
    pub sw_alert_mode: &'static str,
    pub sw_lockdown: &'static str,
    pub sw_managed_mode: &'static str,
    pub tag_admin_locked: &'static str,
    pub btn_locked_blocked: &'static str,
    pub btn_locked_allow: &'static str,
    pub footer_tagline: &'static str,
    pub ready_status: &'static str,

    pub tab_live_monitor: &'static str,
    pub tab_firewall_rules: &'static str,
    pub tab_traffic_history: &'static str,
    pub tab_security_threats: &'static str,

    pub btn_allow_app: &'static str,
    pub btn_block_app: &'static str,
    pub btn_view_threats: &'static str,
    pub btn_block_threat_ip: &'static str,
    pub btn_dismiss_warning: &'static str,

    pub graph_realtime_title: &'static str,
    pub graph_now_label: &'static str,
    pub graph_history_title: &'static str,
    pub graph_history_empty: &'static str,

    pub search_placeholder: &'static str,
    pub sw_active_only: &'static str,
    pub sw_risky_only: &'static str,
    pub sort_app: &'static str,
    pub sort_risk: &'static str,
    pub sort_conns: &'static str,
    pub sort_down: &'static str,
    pub sort_up: &'static str,
    pub sort_session: &'static str,
    pub sort_rule: &'static str,

    pub status_active: &'static str,
    pub status_idle: &'static str,
    pub label_parent: &'static str,
    pub label_risk: &'static str,
    pub btn_sockets: &'static str,
    pub btn_blocked_allow: &'static str,
    pub btn_allowed_block: &'static str,
    pub btn_block_app_row: &'static str,
    pub all_active_connections: &'static str,
    pub btn_clear_filter: &'static str,
    pub btn_block_remote_ip: &'static str,

    pub col_proto: &'static str,
    pub col_app: &'static str,
    pub col_pid: &'static str,
    pub col_local: &'static str,
    pub col_remote_ip: &'static str,
    pub col_hostname: &'static str,
    pub col_state: &'static str,

    pub rule_kind_domain: &'static str,
    pub rule_kind_ip: &'static str,
    pub rule_kind_app: &'static str,
    pub rule_dir_both: &'static str,
    pub rule_dir_outbound: &'static str,
    pub rule_dir_inbound: &'static str,
    pub rule_target_placeholder: &'static str,
    pub btn_add_block_rule: &'static str,
    pub btn_add_allow_rule: &'static str,
    pub btn_delete: &'static str,
    pub wfp_dynamic_note: &'static str,
    pub btn_clean_teardown: &'static str,

    pub win_today: &'static str,
    pub win_7days: &'static str,
    pub win_30days: &'static str,
    pub btn_refresh: &'static str,
    pub no_recorded_traffic: &'static str,
    pub btn_unblock: &'static str,

    pub shields_header: &'static str,
    pub sw_zero_leak: &'static str,
    pub sw_block_doh: &'static str,
    pub sw_auto_block: &'static str,
    pub sw_auto_block_heuristics: &'static str,
    pub sw_monitor_signed_apps: &'static str,
    pub btn_allow_once: &'static str,
    pub btn_confirm: &'static str,
    pub btn_cancel: &'static str,
    pub btn_unblock_ip: &'static str,
    pub btn_unquarantine: &'static str,
    pub btn_clear_drops: &'static str,
    pub drops_card_title: &'static str,
    pub active_blocks_empty: &'static str,
    pub drops_empty: &'static str,
    pub toast_installing_personal: &'static str,
    pub sw_public_strict: &'static str,
    pub rule_search_placeholder: &'static str,
    pub rule_port_placeholder: &'static str,
    pub btn_export_rules: &'static str,
    pub btn_import_rules: &'static str,
    pub exclusions_header: &'static str,
    pub exclusion_placeholder: &'static str,
    pub btn_add_exclusion: &'static str,
    pub btn_remove: &'static str,
    pub btn_inspect: &'static str,
    pub btn_ignore_app: &'static str,
    pub btn_open_folder: &'static str,
    pub btn_close: &'static str,
    pub engines_summary: &'static str,
    pub ti_input_placeholder: &'static str,
    pub btn_import_ti: &'static str,
    pub btn_clear_findings: &'static str,
    pub tag_auto_blocked: &'static str,

    pub toast_enter_rule_target: &'static str,
    pub toast_cannot_block_unspecified: &'static str,
    pub toast_enter_ti_indicator: &'static str,
    pub abusech_key_placeholder: &'static str,
    pub btn_update_malware_feed: &'static str,
    pub toast_updating_feed: &'static str,
    pub btn_update_rule_pack: &'static str,
    pub toast_updating_rules: &'static str,
    pub btn_start_learning: &'static str,
    pub btn_stop_learning: &'static str,
    pub btn_check_updates: &'static str,
    pub toast_checking_updates: &'static str,
    pub profile_header: &'static str,
    pub profile_dev: &'static str,
    pub profile_home: &'static str,
    pub profile_enterprise: &'static str,
    pub profile_custom: &'static str,
    pub profile_desc_dev: &'static str,
    pub profile_desc_home: &'static str,
    pub profile_desc_enterprise: &'static str,
    pub profile_desc_custom: &'static str,
    pub profile_home_applocker_note: &'static str,
    pub btn_show_custom_shields: &'static str,
    pub btn_hide_custom_shields: &'static str,
    pub hardening_header: &'static str,
    pub sw_disable_wsh: &'static str,
    pub btn_hardening_preflight: &'static str,
    pub btn_hardening_safe: &'static str,
    pub btn_hardening_strict: &'static str,
    pub btn_install_window: &'static str,
    pub btn_hardening_rollback: &'static str,
    pub enterprise_policy_header: &'static str,
    pub linux_exec_guard_label: &'static str,
    pub btn_policy_audit: &'static str,
    pub btn_policy_enforce: &'static str,
    pub btn_policy_off: &'static str,
    pub wdac_reboot_notice: &'static str,
    pub toast_launching_elevated: &'static str,
    pub toast_admin_required: &'static str,
    pub toast_launching_admin_console: &'static str,
    pub toast_installing_managed: &'static str,
    pub setup_title: &'static str,
    pub setup_body: &'static str,
    pub btn_setup_install: &'static str,
    pub btn_setup_temporary: &'static str,
    pub temporary_run_banner: &'static str,
    pub btn_install_now: &'static str,

    pub tray_tip: &'static str,
    pub tray_minimized_title: &'static str,
    pub tray_minimized_body: &'static str,
    pub tray_alert_title: &'static str,
    pub tray_threat_title: &'static str,
    pub tray_menu_open: &'static str,
    pub tray_menu_alert: &'static str,
    pub tray_menu_lockdown: &'static str,
    pub tray_menu_lang: &'static str,
    pub tray_menu_elevate: &'static str,
    pub tray_menu_unlock_admin: &'static str,
    pub tray_menu_quit: &'static str,

    pub tab_processes: &'static str,
    pub tab_startup: &'static str,
    pub res_cpu: &'static str,
    pub res_memory: &'static str,
    pub res_commit: &'static str,
    pub res_disk: &'static str,
    pub proc_search_placeholder: &'static str,
    pub sw_proc_risky: &'static str,
    pub sw_proc_hogs: &'static str,
    pub sort_cpu: &'static str,
    pub sort_memory: &'static str,
    pub sort_disk: &'static str,
    pub btn_end_process: &'static str,
    pub btn_block_net: &'static str,
    pub label_threads: &'static str,
    pub label_handles: &'static str,
    pub btn_scan_autoruns: &'static str,
    pub sw_hide_microsoft: &'static str,
    pub autoruns_not_scanned: &'static str,
    pub autoruns_scanning: &'static str,
    pub label_disabled: &'static str,
    pub label_missing_file: &'static str,
}

pub const EN: Strings = Strings {
    window_title: "Tete Security — Real-Time Network Monitor",
    brand_title: "TETE SECURITY",
    btn_elevate_wfp: "Elevate WFP Service",
    btn_unlock_admin: "Unlock Admin (UAC)",
    btn_install_managed: "Install Managed PC Lock (Program Files)",
    badge_admin_role: "ADMIN",
    badge_managed_user: "MANAGED (BLOCK-ONLY)",
    sw_alert_mode: "Alert Mode",
    sw_lockdown: "Lockdown",
    sw_managed_mode: "Managed User Lock (Standard User = Block-Only, Anti-Close/Uninstall)",
    tag_admin_locked: " [ADMIN]",
    btn_locked_blocked: "LOCKED: BLOCKED",
    btn_locked_allow: "ADMIN ALLOW",
    footer_tagline: "100% Offline • User-Mode WFP + ETW + SQLite WAL • Lipos Native UI",
    ready_status: "Ready • 100% Offline User-Mode Firewall",

    tab_live_monitor: "Live Monitor",
    tab_firewall_rules: "Firewall Rules",
    tab_traffic_history: "Traffic History",
    tab_security_threats: "Security & Threats",

    btn_allow_app: "Allow App",
    btn_block_app: "Block App",
    btn_view_threats: "View Details",
    btn_block_threat_ip: "Block Attacker IP",
    btn_dismiss_warning: "Dismiss",

    graph_realtime_title: "REAL-TIME BANDWIDTH (60 FPS)",
    graph_now_label: "Now",
    graph_history_title: "BANDWIDTH HISTORY (CYAN = DOWNLOAD, EMERALD = UPLOAD)",
    graph_history_empty:
        "Traffic history accumulates automatically every 5 seconds into SQLite (WAL mode).",

    search_placeholder: "Filter active apps, .exe paths, remote IPs, or hostnames...",
    sw_active_only: "Active (>0 B/s)",
    sw_risky_only: "Risky / Unsigned",
    sort_app: "App",
    sort_risk: "Risk",
    sort_conns: "Conns",
    sort_down: "Down/s",
    sort_up: "Up/s",
    sort_session: "Session",
    sort_rule: "Rule",

    status_active: "● ACTIVE",
    status_idle: "○ IDLE",
    label_parent: "Parent",
    label_risk: "Risk",
    btn_sockets: "Sockets",
    btn_blocked_allow: "BLOCKED (Allow)",
    btn_allowed_block: "ALLOWED (Block)",
    btn_block_app_row: "Block App",
    all_active_connections: "All Active Connections",
    btn_clear_filter: "Clear Filter",
    btn_block_remote_ip: "Block Selected Remote IP",

    col_proto: "Proto",
    col_app: "App",
    col_pid: "PID",
    col_local: "Local",
    col_remote_ip: "Remote IP",
    col_hostname: "Hostname",
    col_state: "State",

    rule_kind_domain: "Domain",
    rule_kind_ip: "IP / CIDR",
    rule_kind_app: "App (.exe)",
    rule_dir_both: "Both",
    rule_dir_outbound: "Outbound",
    rule_dir_inbound: "Inbound",
    rule_target_placeholder:
        "Enter domain (ads.example.com), IP/CIDR (1.2.3.4/24), or C:\\path\\app.exe",
    btn_add_block_rule: "+ Block Rule",
    btn_add_allow_rule: "+ Allow Rule",
    btn_delete: "Delete",
    wfp_dynamic_note:
        "WFP Dynamic Session guarantees automatic kernel filter teardown on exit or crash.",
    btn_clean_teardown: "Clean Teardown & Reset All WFP Filters",

    win_today: "Today",
    win_7days: "7 Days",
    win_30days: "30 Days",
    btn_refresh: "Refresh",
    no_recorded_traffic: "No recorded traffic yet",
    btn_unblock: "Unblock",

    shields_header: "PROACTIVE DEFENSE SHIELDS (100% USER-MODE WFP + ETW + FORENSICS)",
    sw_zero_leak: "Zero-Leak Whitelist (Block 1st Packet via WFP NetEvent)",
    sw_block_doh: "Block DoH Bypass (Force System DNS)",
    sw_auto_block: "Auto-Block Confirmed Threats (Malware / Threat Intel / Tamper)",
    sw_auto_block_heuristics: "Auto-Block Heuristic Alerts (Advanced)",
    sw_monitor_signed_apps: "Monitor Signed Apps (RMM, Vault & Side-Load Audit)",
    btn_allow_once: "Allow Once",
    btn_confirm: "Confirm",
    btn_cancel: "Cancel",
    btn_unblock_ip: "Unblock IP",
    btn_unquarantine: "Un-quarantine",
    btn_clear_drops: "Clear Log",
    drops_card_title: "RECENT BLOCKED TRAFFIC & ACTIVE AUTO-BLOCKS",
    active_blocks_empty: "No quarantined apps or auto-blocked IPs.",
    drops_empty: "No blocked packets recorded yet.",
    toast_installing_personal: "Installing 24/7 personal firewall service into Program Files...",
    sw_public_strict: "Public Wi-Fi (Block Inbound)",
    rule_search_placeholder: "Search rules...",
    rule_port_placeholder: "Port",
    btn_export_rules: "Export JSON",
    btn_import_rules: "Import JSON",
    exclusions_header: "EXCLUSIONS / FALSE-POSITIVE SUPPRESSION",
    exclusion_placeholder: "Folder prefix, app path, finding badge, or peer IP...",
    btn_add_exclusion: "+ Exclude",
    btn_remove: "Remove",
    btn_inspect: "Inspect",
    btn_ignore_app: "Ignore App",
    btn_open_folder: "Open Folder",
    btn_close: "Close",
    engines_summary:
        "Active Engines: ARP MITM • Inbound Scan/Brute-Force • Bind-Shell • IDN Phishing • PEB CmdLine • CUSUM Drip Exfil • Direct-IP C2 • Botnet • Cryptominer • SHA-256 • DLL/RWX • DGA/RITA",
    ti_input_placeholder:
        "Import offline IP/CIDR, domain, hosts line, SHA-256 malware hash or YARA rule",
    btn_import_ti: "+ Import Offline Indicator",
    btn_clear_findings: "Clear Findings",
    tag_auto_blocked: " [AUTO-BLOCKED]",

    toast_enter_rule_target: "Enter a domain, IP/CIDR, or .exe path first",
    toast_cannot_block_unspecified: "Cannot block unspecified remote address",
    toast_enter_ti_indicator: "Enter an IP/CIDR, domain, hosts line, SHA-256 hash or YARA rule to add offline",
    abusech_key_placeholder: "abuse.ch Auth-Key (free at auth.abuse.ch) — leave empty to use the saved key",
    btn_update_malware_feed: "Update MalwareBazaar Feed",
    toast_updating_feed: "Downloading the MalwareBazaar feed (last 48 h)...",
    btn_update_rule_pack: "Download / Update YARA Rules",
    toast_updating_rules: "Downloading the YARA rule pack from github.com/dxsl-org/tete-rules...",
    btn_start_learning: "Start 24h Learning Mode",
    btn_stop_learning: "Stop Learning Mode",
    btn_check_updates: "Check for Updates",
    toast_checking_updates: "Checking GitHub releases for Tete Security...",
    profile_header: "Security Profile",
    profile_dev: "Dev",
    profile_home: "Home",
    profile_enterprise: "Enterprise",
    profile_custom: "Custom",
    profile_desc_dev: "Minimal blocking for coding & builds; hard IOCs and signed-app audits stay on.",
    profile_desc_home: "Balanced protection for personal PCs & Windows Home (Alert Mode, DoH shield, hard IOCs).",
    profile_desc_enterprise: "Maximum lockdown: Zero-Leak whitelist, heuristic auto-block, and Managed anti-tamper.",
    profile_desc_custom: "Manual control over individual protection switches.",
    profile_home_applocker_note: "Windows Home detected: AppLocker requires Pro/Enterprise. WFP Zero-Leak, Managed Mode, W^X Data Lock, and WDAC remain available.",
    btn_show_custom_shields: "Customize shields",
    btn_hide_custom_shields: "Hide shields",
    hardening_header: "OS Hardening (NTFS W^X Data Lock)",
    sw_disable_wsh: "Disable WSH scripts (.vbs/.js/.wsf)",
    btn_hardening_preflight: "Pre-flight Scan",
    btn_hardening_safe: "Safe Data Lock",
    btn_hardening_strict: "Strict Lock (+Temp)",
    btn_install_window: "Install Window (15m)",
    btn_hardening_rollback: "Rollback",
    enterprise_policy_header: "Enterprise App Control (AppLocker / WDAC)",
    linux_exec_guard_label: "Linux Exec Guard (fanotify):",
    btn_policy_audit: "Audit",
    btn_policy_enforce: "Enforce",
    btn_policy_off: "Off",
    wdac_reboot_notice: "WDAC policy changed — reboot Windows to complete activation or removal.",
    toast_launching_elevated: "Launching elevated WFP Firewall Service...",
    toast_admin_required:
        "Managed Mode: Administrator privilege required — click 'Unlock Admin (UAC)'",
    toast_launching_admin_console: "Opening elevated Administrator Firewall Console...",
    toast_installing_managed: "Installing Managed PC Protection into Program Files...",
    setup_title: "Install Tete Security to keep this PC protected?",
    setup_body: "Installed: Tete Security runs as a Windows service from Program Files, starts with Windows and keeps your rules even when this window is closed. Run temporarily: protection stops when Tete Security closes, you sign out or restart.",
    btn_setup_install: "Install (recommended)",
    btn_setup_temporary: "Run temporarily",
    temporary_run_banner: "Running temporarily: protection stops when Tete Security closes or Windows restarts.",
    btn_install_now: "Install",

    tray_tip: "Tete Security — User-Mode WFP",
    tray_minimized_title: "Tete Security",
    tray_minimized_body: "Minimized to System Tray. Right-click the shield icon to open or quit.",
    tray_alert_title: "Tete Security — New Outbound Connection",
    tray_threat_title: "Tete Security — Threat Warning",
    tray_menu_open: "Open Tete Security",
    tray_menu_alert: "Toggle Alert Mode",
    tray_menu_lockdown: "Toggle Lockdown (Block All)",
    tray_menu_lang: "Language: English → Tiếng Việt",
    tray_menu_elevate: "Start Elevated WFP Service",
    tray_menu_unlock_admin: "Unlock Admin Console (UAC)",
    tray_menu_quit: "Quit Tete Security",

    tab_processes: "Processes & Resources",
    tab_startup: "Startup & Persistence",
    res_cpu: "CPU",
    res_memory: "Memory",
    res_commit: "Commit",
    res_disk: "Disk I/O",
    proc_search_placeholder: "Search process name, path, PID, publisher...",
    sw_proc_risky: "Risky only",
    sw_proc_hogs: "Resource hogs only",
    sort_cpu: "CPU",
    sort_memory: "RAM",
    sort_disk: "Disk",
    btn_end_process: "End",
    btn_block_net: "Block Net",
    label_threads: "threads",
    label_handles: "handles",
    btn_scan_autoruns: "Scan Startup Entries",
    sw_hide_microsoft: "Hide Microsoft entries",
    autoruns_not_scanned: "Not scanned yet — scan Run keys, Startup folders, services, drivers, tasks, Winlogon, IFEO, AppInit",
    autoruns_scanning: "Scanning autostart locations and verifying signatures...",
    label_disabled: "DISABLED",
    label_missing_file: "file missing",
};

pub const VI: Strings = Strings {
    window_title: "Tete Security — Giám sát Mạng Thời gian thực",
    brand_title: "TETE SECURITY",
    btn_elevate_wfp: "Bật Dịch vụ WFP (Admin)",
    btn_unlock_admin: "Mở khóa Quản trị (Admin)",
    btn_install_managed: "Cài Khóa Bảo vệ Máy cố định (Program Files)",
    badge_admin_role: "QUẢN TRỊ",
    badge_managed_user: "ĐƯỢC QUẢN LÝ (CHỈ CHẶN)",
    sw_alert_mode: "Cảnh báo (Hỏi)",
    sw_lockdown: "Khóa toàn bộ",
    sw_managed_mode: "Khóa Người dùng (User chỉ được Chặn thêm, cấm Tắt/Gỡ)",
    tag_admin_locked: " [ADMIN]",
    btn_locked_blocked: "ĐÃ KHÓA CHẶN",
    btn_locked_allow: "ADMIN CHO PHÉP",
    footer_tagline: "100% Ngoại tuyến • User-Mode WFP + ETW + SQLite WAL • Giao diện Lipos",
    ready_status: "Sẵn sàng • Tường lửa User-Mode 100% Ngoại tuyến",

    tab_live_monitor: "Giám sát Trực tiếp",
    tab_firewall_rules: "Luật Tường lửa",
    tab_traffic_history: "Lịch sử Băng thông",
    tab_security_threats: "Bảo mật & Đe dọa",

    btn_allow_app: "Cho phép",
    btn_block_app: "Chặn ngay",
    btn_view_threats: "Xem chi tiết",
    btn_block_threat_ip: "Chặn IP Tấn công",
    btn_dismiss_warning: "Ẩn",

    graph_realtime_title: "BĂNG THÔNG THỜI GIAN THỰC (60 FPS)",
    graph_now_label: "Hiện tại",
    graph_history_title: "LỊCH SỬ BĂNG THÔNG (XANH DƯƠNG = TẢI XUỐNG, XANH LÁ = TẢI LÊN)",
    graph_history_empty:
        "Lịch sử lưu lượng được tự động lưu mỗi 5 giây vào cơ sở dữ liệu SQLite (WAL).",

    search_placeholder: "Lọc ứng dụng, đường dẫn .exe, IP đích, tên miền hoặc nhãn rủi ro...",
    sw_active_only: "Đang truyền (>0 B/s)",
    sw_risky_only: "Rủi ro / Chưa ký",
    sort_app: "Ứng dụng",
    sort_risk: "Rủi ro",
    sort_conns: "Kết nối",
    sort_down: "Tải xuống",
    sort_up: "Tải lên",
    sort_session: "Phiên",
    sort_rule: "Luật",

    status_active: "● ĐANG TRUYỀN",
    status_idle: "○ CHỜ",
    label_parent: "Tiến trình cha",
    label_risk: "Rủi ro",
    btn_sockets: "Kết nối",
    btn_blocked_allow: "ĐÃ CHẶN (Mở)",
    btn_allowed_block: "ĐÃ MỞ (Chặn)",
    btn_block_app_row: "Chặn App",
    all_active_connections: "Tất cả kết nối đang hoạt động",
    btn_clear_filter: "Bỏ lọc",
    btn_block_remote_ip: "Chặn IP đích đang chọn",

    col_proto: "Giao thức",
    col_app: "Ứng dụng",
    col_pid: "PID",
    col_local: "Nội bộ",
    col_remote_ip: "IP đích",
    col_hostname: "Tên miền",
    col_state: "Trạng thái",

    rule_kind_domain: "Tên miền",
    rule_kind_ip: "IP / CIDR",
    rule_kind_app: "Ứng dụng (.exe)",
    rule_dir_both: "Cả hai",
    rule_dir_outbound: "Chiều đi",
    rule_dir_inbound: "Chiều đến",
    rule_target_placeholder:
        "Nhập tên miền (ads.example.com), IP/CIDR (1.2.3.4/24) hoặc C:\\duong_dan\\app.exe",
    btn_add_block_rule: "+ Thêm luật Chặn",
    btn_add_allow_rule: "+ Thêm luật Mở",
    btn_delete: "Xóa",
    wfp_dynamic_note:
        "Phiên WFP Động tự động dọn sạch toàn bộ filter trong kernel khi thoát hoặc sự cố.",
    btn_clean_teardown: "Dọn sạch & Đặt lại toàn bộ WFP Filter",

    win_today: "Hôm nay",
    win_7days: "7 Ngày",
    win_30days: "30 Ngày",
    btn_refresh: "Làm mới",
    no_recorded_traffic: "Chưa có dữ liệu lưu lượng",
    btn_unblock: "Bỏ chặn",

    shields_header: "LÁ CHẮN PHÒNG THỦ CHỦ ĐỘNG (100% USER-MODE WFP + ETW + PHÁP Y)",
    sw_zero_leak: "Whitelist Chặn Gói Đầu (Zero-Leak WFP NetEvent)",
    sw_block_doh: "Chặn lách DoH (Ép qua DNS hệ thống)",
    sw_auto_block: "Tự động chặn Đe dọa Xác thực (Mã độc / Threat Intel / Sửa file)",
    sw_auto_block_heuristics: "Tự động chặn Cảnh báo Hành vi (Nâng cao)",
    sw_monitor_signed_apps: "Giám sát App đã ký số (RMM, Vault & Side-Load)",
    btn_allow_once: "Cho phép 1 phiên",
    btn_confirm: "Xác nhận",
    btn_cancel: "Hủy",
    btn_unblock_ip: "Bỏ chặn IP",
    btn_unquarantine: "Gỡ cách ly",
    btn_clear_drops: "Xóa log",
    drops_card_title: "LƯU LƯỢNG BỊ CHẶN GẦN ĐÂY & ĐANG TỰ ĐỘNG KHÓA",
    active_blocks_empty: "Không có ứng dụng cách ly hay IP tự động chặn.",
    drops_empty: "Chưa có gói tin bị chặn nào được ghi nhận.",
    toast_installing_personal: "Đang cài dịch vụ bảo vệ cá nhân 24/7 vào Program Files...",
    sw_public_strict: "Wi-Fi Công cộng (Chặn chiều đến)",
    rule_search_placeholder: "Tìm kiếm luật...",
    rule_port_placeholder: "Cổng",
    btn_export_rules: "Xuất JSON",
    btn_import_rules: "Nhập JSON",
    exclusions_header: "LOẠI TRỪ / BỎ QUA CẢNH BÁO NHẦM",
    exclusion_placeholder: "Thư mục, đường dẫn app, mã cảnh báo hoặc IP nội bộ...",
    btn_add_exclusion: "+ Loại trừ",
    btn_remove: "Gỡ",
    btn_inspect: "Chi tiết",
    btn_ignore_app: "Bỏ qua App",
    btn_open_folder: "Mở thư mục",
    btn_close: "Đóng",
    engines_summary:
        "Bộ máy đang chạy: ARP MITM • Quét/Brute-Force chiều đến • Bind-Shell • Tên miền giả IDN • Lệnh PEB • CUSUM Rò rỉ • IP cứng C2 • Botnet • Đào tiền ảo • SHA-256 • DLL/RWX • DGA/RITA",
    ti_input_placeholder:
        "Nhập ngoại tuyến IP/CIDR, tên miền, dòng hosts, hash SHA-256 mã độc hoặc luật YARA",
    btn_import_ti: "+ Nạp Chỉ dấu Ngoại tuyến",
    btn_clear_findings: "Xóa nhật ký",
    tag_auto_blocked: " [ĐÃ TỰ CHẶN]",

    toast_enter_rule_target: "Vui lòng nhập tên miền, IP/CIDR hoặc đường dẫn .exe trước",
    toast_cannot_block_unspecified: "Không thể chặn địa chỉ đích không xác định",
    toast_enter_ti_indicator: "Vui lòng nhập IP/CIDR, tên miền, dòng hosts, hash SHA-256 hoặc luật YARA để nạp ngoại tuyến",
    abusech_key_placeholder: "Auth-Key của abuse.ch (miễn phí tại auth.abuse.ch) — để trống nếu đã lưu",
    btn_update_malware_feed: "Cập nhật feed MalwareBazaar",
    toast_updating_feed: "Đang tải feed MalwareBazaar (48 giờ gần nhất)...",
    btn_update_rule_pack: "Tải / cập nhật luật YARA",
    toast_updating_rules: "Đang tải gói luật YARA từ github.com/dxsl-org/tete-rules...",
    btn_start_learning: "Bật Chế độ Học 24h",
    btn_stop_learning: "Tắt Chế độ Học",
    btn_check_updates: "Kiểm tra Cập nhật",
    toast_checking_updates: "Đang kiểm tra bản mới trên GitHub...",
    profile_header: "Hồ sơ bảo vệ (Profile)",
    profile_dev: "Dev",
    profile_home: "Home",
    profile_enterprise: "Enterprise",
    profile_custom: "Custom",
    profile_desc_dev: "Chặn ít nhất để lập trình & build mượt; vẫn chặn IOC độc hại và theo dõi app ký số.",
    profile_desc_home: "Cân bằng cho máy cá nhân & Windows Home (Alert Mode, chặn DoH, chặn IOC cứng).",
    profile_desc_enterprise: "Chặn tối đa: Zero-Leak whitelist, tự chặn heuristic, khóa Managed chống gỡ.",
    profile_desc_custom: "Tự do bật/tắt từng công tắc bảo vệ bên dưới.",
    profile_home_applocker_note: "Phát hiện Windows Home: AppLocker cần bản Pro/Enterprise. WFP Zero-Leak, Managed Mode, W^X Data Lock và WDAC vẫn dùng được.",
    btn_show_custom_shields: "Tùy biến chi tiết",
    btn_hide_custom_shields: "Thu gọn chi tiết",
    hardening_header: "Khóa thực thi OS (NTFS W^X Data Lock)",
    sw_disable_wsh: "Tắt WSH script (.vbs/.js/.wsf)",
    btn_hardening_preflight: "Quét trước",
    btn_hardening_safe: "Khóa an toàn",
    btn_hardening_strict: "Khóa cực hạn (+Temp)",
    btn_install_window: "Mở cài đặt (15p)",
    btn_hardening_rollback: "Khôi phục gốc",
    enterprise_policy_header: "Kiểm soát ứng dụng Doanh nghiệp (AppLocker / WDAC)",
    linux_exec_guard_label: "Khóa thực thi Linux (fanotify):",
    btn_policy_audit: "Kiểm toán (Audit)",
    btn_policy_enforce: "Bật chặn (Enforce)",
    btn_policy_off: "Tắt",
    wdac_reboot_notice: "Đã thay đổi chính sách WDAC — nên khởi động lại Windows để áp dụng/gỡ bỏ hoàn toàn.",
    toast_launching_elevated: "Đang khởi chạy dịch vụ tường lửa WFP với quyền Quản trị...",
    toast_admin_required:
        "Chế độ Quản lý: Cần quyền Quản trị (Admin) — bấm 'Mở khóa Quản trị (Admin)'",
    toast_launching_admin_console: "Đang mở Bảng điều khiển Quản trị (Admin)...",
    toast_installing_managed: "Đang cài đặt Bảo vệ Máy cố định vào Program Files...",
    setup_title: "Cài đặt Tete Security để luôn bảo vệ máy?",
    setup_body: "Cài đặt: Tete Security chạy như dịch vụ Windows từ Program Files, tự khởi động cùng Windows và giữ luật kể cả khi đóng cửa sổ này. Chạy tạm: bảo vệ dừng khi đóng Tete Security, đăng xuất hoặc khởi động lại máy.",
    btn_setup_install: "Cài đặt (khuyên dùng)",
    btn_setup_temporary: "Chạy tạm",
    temporary_run_banner: "Đang chạy tạm: bảo vệ sẽ dừng khi đóng Tete Security hoặc khởi động lại Windows.",
    btn_install_now: "Cài đặt",

    tray_tip: "Tete Security — Tường lửa User-Mode WFP",
    tray_minimized_title: "Tete Security",
    tray_minimized_body:
        "Đã thu nhỏ xuống khay hệ thống. Nhấp chuột phải vào biểu tượng khiên để mở hoặc thoát.",
    tray_alert_title: "Tete Security — Phát hiện Kết nối ra Mới",
    tray_threat_title: "Tete Security — Cảnh báo Nguy cơ Tấn công",
    tray_menu_open: "Mở Tete Security",
    tray_menu_alert: "Bật/Tắt Chế độ Cảnh báo",
    tray_menu_lockdown: "Bật/Tắt Khóa toàn bộ (Lockdown)",
    tray_menu_lang: "Ngôn ngữ: Tiếng Việt → English",
    tray_menu_elevate: "Khởi chạy Dịch vụ WFP (Admin)",
    tray_menu_unlock_admin: "Mở khóa Quản trị (Admin)",
    tray_menu_quit: "Thoát Tete Security",

    tab_processes: "Tiến trình & Tài nguyên",
    tab_startup: "Khởi động & Bám trụ",
    res_cpu: "CPU",
    res_memory: "Bộ nhớ",
    res_commit: "Commit",
    res_disk: "Đọc/ghi đĩa",
    proc_search_placeholder: "Tìm tên tiến trình, đường dẫn, PID, nhà phát hành...",
    sw_proc_risky: "Chỉ rủi ro",
    sw_proc_hogs: "Chỉ ngốn tài nguyên",
    sort_cpu: "CPU",
    sort_memory: "RAM",
    sort_disk: "Đĩa",
    btn_end_process: "Kết thúc",
    btn_block_net: "Chặn mạng",
    label_threads: "luồng",
    label_handles: "handle",
    btn_scan_autoruns: "Quét mục Khởi động",
    sw_hide_microsoft: "Ẩn mục của Microsoft",
    autoruns_not_scanned: "Chưa quét — quét Run key, thư mục Startup, dịch vụ, driver, tác vụ, Winlogon, IFEO, AppInit",
    autoruns_scanning: "Đang quét các vị trí tự khởi động và xác minh chữ ký số...",
    label_disabled: "ĐÃ TẮT",
    label_missing_file: "mất tệp",
};

pub fn tr(lang: Lang) -> &'static Strings {
    match lang {
        Lang::En => &EN,
        Lang::Vi => &VI,
    }
}

pub fn service_mode_label(lang: Lang, mode: ServiceMode) -> &'static str {
    match (lang, mode) {
        (Lang::En, ServiceMode::ElevatedWfpEtw) => "WFP + ETW Active",
        (Lang::En, ServiceMode::ElevatedWfpIpHelper) => "WFP + IP Helper Active",
        (Lang::En, ServiceMode::UnprivilegedFallback) => "Monitor Mode (Unprivileged)",
        (Lang::Vi, ServiceMode::ElevatedWfpEtw) => "WFP + ETW Đang bật",
        (Lang::Vi, ServiceMode::ElevatedWfpIpHelper) => "WFP + IP Helper Đang bật",
        (Lang::Vi, ServiceMode::UnprivilegedFallback) => "Chế độ Giám sát (Chưa Admin)",
    }
}

pub fn trust_badge_label(lang: Lang, level: TrustLevel) -> &'static str {
    match (lang, level) {
        (Lang::En, _) => level.badge_label(),
        (Lang::Vi, TrustLevel::SystemTrusted) => "HỆ THỐNG",
        (Lang::Vi, TrustLevel::VerifiedPublisher) => "ĐÃ KÝ SỐ",
        (Lang::Vi, TrustLevel::Unsigned) => "CHƯA KÝ",
        (Lang::Vi, TrustLevel::Suspicious) => "ĐÁNG NGỜ",
        (Lang::Vi, TrustLevel::HighRisk) => "RỦI RO CAO",
    }
}

pub fn finding_badge_label(lang: Lang, kind: SecurityFindingKind) -> &'static str {
    match (lang, kind) {
        (Lang::En, _) => kind.badge_label(),
        (Lang::Vi, SecurityFindingKind::BinaryTampered) => "BỊ SỬA ĐỔI",
        (Lang::Vi, SecurityFindingKind::DllSideLoading) => "NẠP DLL LẬU",
        (Lang::Vi, SecurityFindingKind::SuspiciousLineage) => "PHẢ HỆ LẠ",
        (Lang::Vi, SecurityFindingKind::UnbackedRwxMemory) => "BỘ NHỚ RWX",
        (Lang::Vi, SecurityFindingKind::ThreatIntelMatch) => "THREAT INTEL",
        (Lang::Vi, SecurityFindingKind::DnsDga) => "TÊN MIỀN DGA",
        (Lang::Vi, SecurityFindingKind::DnsTunneling) => "ĐƯỜNG HẦM DNS",
        (Lang::Vi, SecurityFindingKind::C2Beaconing) => "C2 BEACON",
        (Lang::Vi, SecurityFindingKind::DataExfiltration) => "RÒ RỈ DỮ LIỆU",
        (Lang::Vi, SecurityFindingKind::LanPortScan) => "QUÉT MẠNG LAN",
        (Lang::Vi, SecurityFindingKind::ZeroLeakBlocked) => "CHẶN GÓI ĐẦU",
        (Lang::Vi, SecurityFindingKind::ArpSpoofMitm) => "GIẢ MẠO ARP",
        (Lang::Vi, SecurityFindingKind::InboundAttack) => "BỊ TẤN CÔNG",
        (Lang::Vi, SecurityFindingKind::SuspiciousListener) => "MỞ CỔNG LẠ",
        (Lang::Vi, SecurityFindingKind::PhishingHomograph) => "TÊN MIỀN GIẢ",
        (Lang::Vi, SecurityFindingKind::SuspiciousCommandLine) => "LỆNH ĐỘC HẠI",
        (Lang::Vi, SecurityFindingKind::DirectIpC2) => "IP CỨNG C2",
        (Lang::Vi, SecurityFindingKind::BotnetFanout) => "QUÉT BOTNET",
        (Lang::Vi, SecurityFindingKind::Cryptomining) => "ĐÀO TIỀN ẢO",
        (Lang::Vi, SecurityFindingKind::SuspiciousProcess) => "TIẾN TRÌNH LẠ",
        (Lang::Vi, SecurityFindingKind::ResourceAbuse) => "NGỐN TÀI NGUYÊN",
        (Lang::Vi, SecurityFindingKind::SuspiciousPersistence) => "BÁM TRỤ",
        (Lang::Vi, SecurityFindingKind::KnownMalware) => "MÃ ĐỘC ĐÃ BIẾT",
        (Lang::Vi, SecurityFindingKind::CredentialAccess) => "ĐÁNH CẮP KHÓA",
        (Lang::Vi, SecurityFindingKind::RemoteAccessTool) => "RMM / TUNNEL",
    }
}

pub fn hog_badge_label(lang: Lang, kind: ResourceHogKind) -> &'static str {
    match (lang, kind) {
        (Lang::En, _) => kind.badge_label(),
        (Lang::Vi, ResourceHogKind::CpuHog) => "NGỐN CPU",
        (Lang::Vi, ResourceHogKind::MemoryHog) => "NGỐN RAM",
        (Lang::Vi, ResourceHogKind::MemoryLeak) => "RÒ RAM",
        (Lang::Vi, ResourceHogKind::HandleLeak) => "RÒ HANDLE",
        (Lang::Vi, ResourceHogKind::DiskIoHog) => "NGỐN ĐĨA",
    }
}

pub fn autorun_location_label(lang: Lang, loc: AutorunLocation) -> &'static str {
    match (lang, loc) {
        (Lang::En, _) => loc.badge_label(),
        (Lang::Vi, AutorunLocation::RunKey) => "RUN KEY",
        (Lang::Vi, AutorunLocation::RunOnceKey) => "RUNONCE",
        (Lang::Vi, AutorunLocation::StartupFolder) => "STARTUP",
        (Lang::Vi, AutorunLocation::Service) => "DỊCH VỤ",
        (Lang::Vi, AutorunLocation::Driver) => "DRIVER",
        (Lang::Vi, AutorunLocation::ScheduledTask) => "TÁC VỤ",
        (Lang::Vi, AutorunLocation::Winlogon) => "WINLOGON",
        (Lang::Vi, AutorunLocation::IfeoDebugger) => "IFEO",
        (Lang::Vi, AutorunLocation::SilentProcessExit) => "SILENT EXIT",
        (Lang::Vi, AutorunLocation::AppInitDlls) => "APPINIT",
        (Lang::Vi, AutorunLocation::ComHijack) => "COM HIJACK",
        (Lang::Vi, AutorunLocation::WmiSubscription) => "WMI",
        (Lang::Vi, AutorunLocation::BrowserExtension) => "TIỆN ÍCH WEB",
        (Lang::Vi, AutorunLocation::PowerShellProfile) => "PS PROFILE",
    }
}

pub fn format_process_summary(lang: Lang, total: usize, risky: usize, hogs: usize) -> String {
    match lang {
        Lang::En => {
            format!("{total} processes • {risky} suspicious/high-risk • {hogs} resource hogs")
        }
        Lang::Vi => {
            format!("{total} tiến trình • {risky} đáng ngờ/rủi ro cao • {hogs} ngốn tài nguyên")
        }
    }
}

pub fn format_autoruns_summary(lang: Lang, total: usize, high: usize, suspicious: usize) -> String {
    match lang {
        Lang::En => {
            format!("{total} autostart entries • {high} high-risk • {suspicious} suspicious")
        }
        Lang::Vi => format!("{total} mục tự khởi động • {high} rủi ro cao • {suspicious} đáng ngờ"),
    }
}

pub fn rule_kind_badge(lang: Lang, target: &RuleTarget) -> &'static str {
    match (lang, target) {
        (Lang::En, RuleTarget::App { .. }) => "APP",
        (Lang::En, RuleTarget::Domain { .. }) => "DOMAIN",
        (Lang::En, RuleTarget::Ip { .. }) => "IP",
        (Lang::Vi, RuleTarget::App { .. }) => "ỨNG DỤNG",
        (Lang::Vi, RuleTarget::Domain { .. }) => "TÊN MIỀN",
        (Lang::Vi, RuleTarget::Ip { .. }) => "IP",
    }
}

pub fn rule_dir_badge(lang: Lang, dir: RuleDirection) -> &'static str {
    match (lang, dir) {
        (Lang::En, RuleDirection::Both) => "BOTH",
        (Lang::En, RuleDirection::Outbound) => "OUTBOUND",
        (Lang::En, RuleDirection::Inbound) => "INBOUND",
        (Lang::Vi, RuleDirection::Both) => "CẢ HAI",
        (Lang::Vi, RuleDirection::Outbound) => "CHIỀU ĐI",
        (Lang::Vi, RuleDirection::Inbound) => "CHIỀU ĐẾN",
    }
}

pub fn rule_action_badge(lang: Lang, action: RuleAction) -> &'static str {
    match (lang, action) {
        (Lang::En, RuleAction::Block) => "BLOCK",
        (Lang::En, RuleAction::Allow) => "ALLOW",
        (Lang::Vi, RuleAction::Block) => "CHẶN",
        (Lang::Vi, RuleAction::Allow) => "CHO PHÉP",
    }
}

pub fn history_window_label(lang: Lang, window: HistoryWindow) -> &'static str {
    let s = tr(lang);
    match window {
        HistoryWindow::Today => s.win_today,
        HistoryWindow::Days7 => s.win_7days,
        HistoryWindow::Days30 => s.win_30days,
    }
}

pub fn translate_primary_remote(lang: Lang, primary: &str) -> String {
    if lang == Lang::Vi && primary == "Listening / Local" {
        "Đang lắng nghe / Nội bộ".to_string()
    } else {
        primary.to_string()
    }
}

pub fn translate_backend_reason(lang: Lang, reason: &str) -> String {
    if lang == Lang::En {
        return reason.to_string();
    }
    if reason.starts_with("Unsigned executable running from Temp") {
        "Tệp chưa ký số chạy từ thư mục tạm Temp/Downloads/Public".to_string()
    } else if reason.starts_with("Unsigned executable (no Authenticode") {
        "Tệp thực thi chưa có chữ ký số (Authenticode/Catalog)".to_string()
    } else if reason.starts_with("System process name masquerading") {
        "Giả mạo tên tiến trình hệ thống ngoài C:\\Windows hoặc thiếu chữ ký Microsoft".to_string()
    } else if reason.starts_with("Executable running from Temp") {
        "Ứng dụng đang chạy từ thư mục tạm Temp/Downloads/Public".to_string()
    } else if reason.starts_with("System script/command tool (LOLBin)") {
        "Công cụ dòng lệnh hệ thống (LOLBin) kết nối mạng bên ngoài".to_string()
    } else if let Some(rest) = reason.strip_prefix("Connection to high-risk port ") {
        format!("Kết nối tới cổng rủi ro cao {rest}")
    } else if let Some(rest) = reason.strip_prefix("Invalid or tampered digital signature ") {
        format!("Chữ ký số không hợp lệ hoặc đã bị sửa đổi {rest}")
    } else if reason.starts_with("First packet blocked in kernel") {
        "Gói tin đầu tiên đã bị chặn tại kernel bởi chế độ Zero-Leak Whitelist".to_string()
    } else if let Some(rest) = reason.strip_prefix("ARP Spoofing / MITM: ") {
        format!("Cảnh báo Giả mạo ARP / Tấn công MITM nội mạng: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Inbound SYN flood from ") {
        format!("Tấn công ngập lụt SYN chiều đến từ {rest}")
    } else if let Some(rest) = reason.strip_prefix("Inbound port scan from ") {
        format!("Phát hiện quét cổng chiều đến từ {rest}")
    } else if let Some(rest) = reason.strip_prefix("Inbound brute-force burst from ") {
        format!("Tấn công dò mật khẩu (Brute-Force) chiều đến từ {rest}")
    } else if let Some(rest) = reason.strip_prefix("Suspicious bind-shell listener: ") {
        format!("Nguy cơ Bind-Shell mở cổng lắng nghe bất thường: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Suspicious backdoor-port listener: ") {
        format!("Phát hiện mở cổng hậu (Backdoor) lắng nghe: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Untrusted Temp/Downloads binary ") {
        format!("Tệp chưa tin cậy trong Temp/Downloads đang mở cổng mạng: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Phishing IDN Punycode homograph ") {
        format!("Cảnh báo lừa đảo tên miền Punycode IDN giả mạo {rest}")
    } else if let Some(rest) = reason.strip_prefix("Phishing homoglyph domain ") {
        format!("Cảnh báo tên miền giả mạo ký tự tương đồng {rest}")
    } else if let Some(rest) = reason.strip_prefix("Phishing typosquatting domain ") {
        format!("Cảnh báo tên miền giả mạo sai chính tả {rest}")
    } else if let Some(rest) = reason.strip_prefix("Ransomware pre-encryption command ") {
        format!("Lệnh nguy hiểm kiểu Ransomware (xóa bản sao lưu/khôi phục) {rest}")
    } else if let Some(rest) = reason.strip_prefix("Defense-evasion command ") {
        format!("Lệnh vô hiệu hóa phòng thủ tường lửa/antivirus {rest}")
    } else if let Some(rest) = reason.strip_prefix("Credential-dumping command ") {
        format!("Lệnh đánh cắp thông tin đăng nhập LSASS/SAM {rest}")
    } else if let Some(rest) =
        reason.strip_prefix("Encoded PowerShell payload execution detected: ")
    {
        format!("Thực thi mã PowerShell mã hóa Base64 đáng ngờ: {rest}")
    } else if let Some(rest) =
        reason.strip_prefix("Hidden-window PowerShell script/network execution: ")
    {
        format!("Thực thi PowerShell ẩn cửa sổ kết nối mạng: {rest}")
    } else if let Some(rest) =
        reason.strip_prefix("Fileless download cradle / LOLBin proxy command: ")
    {
        format!("Lệnh tải thực thi không file (Fileless / LOLBin): {rest}")
    } else if let Some(rest) = reason.strip_prefix("Heavily obfuscated command line ") {
        format!("Dòng lệnh bị làm rối ký tự bất thường {rest}")
    } else if let Some(rest) = reason.strip_prefix("Direct-to-IP C2 evasion: ") {
        format!("Nghi ngờ C2 kết nối thẳng IP cứng bỏ qua DNS: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Outbound SYN_SENT connection storm: ") {
        format!("Bão kết nối ra SYN_SENT bất thường (quét/C2): {rest}")
    } else if let Some(rest) = reason.strip_prefix("Outbound botnet/scanner fan-out: ") {
        format!("Hành vi phát tán kiểu Botnet/quét mạng rộng: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Cryptomining pool domain detected: ") {
        format!("Phát hiện kết nối máy chủ đào tiền ảo (Mining Pool): {rest}")
    } else if let Some(rest) = reason.strip_prefix("Suspected cryptojacking miner: ") {
        format!("Nghi ngờ mã độc đào tiền ảo ngầm (CPU cao + luồng Stratum): {rest}")
    } else if let Some(rest) = reason.strip_prefix("CUSUM low-and-slow data exfiltration: ") {
        format!("Thuật toán CUSUM phát hiện rò rỉ dữ liệu nhỏ giọt: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Anomalous upload spike: ") {
        format!("Tải lên đột biến bất thường (nguy cơ rò rỉ dữ liệu): {rest}")
    } else if let Some(rest) = reason.strip_prefix("Rapid LAN lateral-movement / port sweep: ") {
        format!("Quét mạng nội bộ LAN / di chuyển ngang bất thường: {rest}")
    } else if let Some(rest) = reason.strip_prefix("RITA C2 beacon pattern to ") {
        format!("Phát hiện nhịp tim C2 Beacon (RITA) tới {rest}")
    } else if let Some(rest) = reason.strip_prefix("DNS tunneling to ") {
        format!("Phát hiện đường hầm truyền lén DNS tới {rest}")
    } else if let Some(rest) = reason.strip_prefix("Suspected DGA domain ") {
        format!("Phát hiện tên miền sinh ngẫu nhiên DGA {rest}")
    } else if let Some(rest) = reason.strip_prefix("Process name imitates Windows system binary ") {
        format!("Tên tiến trình nhái tệp hệ thống Windows {rest}")
    } else if let Some(rest) = reason.strip_prefix("Autostart image imitates Windows binary ") {
        format!("Tệp tự khởi động nhái tên tệp hệ thống Windows {rest}")
    } else if let Some(rest) = reason.strip_prefix("Unexpected parent for ") {
        format!("Tiến trình cha bất thường cho {rest}")
    } else if reason.starts_with("Process image file deleted from disk") {
        "Tệp thực thi của tiến trình đã bị xóa khỏi đĩa sau khi chạy".to_string()
    } else if let Some(rest) = reason.strip_prefix("Double file extension disguise: ") {
        format!("Ngụy trang đuôi tệp kép: {rest}")
    } else if reason.starts_with("Screensaver (.scr) executable") {
        "Tệp bảo vệ màn hình (.scr) đang chạy như tiến trình".to_string()
    } else if reason.starts_with("Unsigned executable in user-writable") {
        "Tệp chưa ký số nằm trong AppData/ProgramData (người dùng ghi được)".to_string()
    } else if reason.starts_with("Unsigned process with sustained high CPU") {
        "Tiến trình chưa ký số chiếm CPU cao kéo dài (nghi đào tiền ảo)".to_string()
    } else if let Some(rest) = reason.strip_prefix("High-risk running process ") {
        format!("Tiến trình đang chạy có rủi ro cao {rest}")
    } else if let Some(rest) = reason.strip_prefix("Sustained high CPU: ") {
        format!("CPU cao kéo dài: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Excessive memory use: ") {
        format!("Dùng bộ nhớ quá mức: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Memory leak suspected: ") {
        format!("Nghi rò rỉ bộ nhớ: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Handle leak suspected: ") {
        format!("Nghi rò rỉ handle: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Sustained heavy disk I/O: ") {
        format!("Đọc/ghi đĩa nặng kéo dài: {rest}")
    } else if let Some(rest) = reason.strip_prefix("High-risk autostart entry ") {
        format!("Mục tự khởi động rủi ro cao {rest}")
    } else if let Some(rest) = reason.strip_prefix("Autostart target missing on disk: ") {
        format!("Tệp tự khởi động không còn trên đĩa: {rest}")
    } else if reason.starts_with("Autostart command could not be resolved") {
        "Không xác định được tệp của lệnh tự khởi động".to_string()
    } else if reason.starts_with("Unsigned autostart binary in user-writable") {
        "Tệp tự khởi động chưa ký số trong thư mục người dùng ghi được".to_string()
    } else if reason.starts_with("Service/driver image in user-writable") {
        "Dịch vụ/driver chạy từ thư mục người dùng ghi được".to_string()
    } else if let Some(rest) = reason.strip_prefix("Autostart uses script host ") {
        format!("Tự khởi động qua trình chạy script {rest}")
    } else if let Some(rest) = reason.strip_prefix("Autostart launched through script host ") {
        format!("Tự khởi động thông qua trình chạy script {rest}")
    } else if reason.starts_with("Scheduled task is marked Hidden") {
        "Tác vụ theo lịch bị đặt ẩn (Hidden)".to_string()
    } else if reason.starts_with("Winlogon Shell replaced") {
        "Shell của Winlogon bị thay thế (thay vì explorer.exe)".to_string()
    } else if reason.starts_with("Winlogon Userinit has extra programs") {
        "Userinit của Winlogon bị chèn thêm chương trình (cửa hậu khi đăng nhập)".to_string()
    } else if let Some(rest) = reason.strip_prefix("IFEO Debugger hijacks every launch of ") {
        format!("IFEO Debugger chiếm quyền mỗi lần chạy {rest}")
    } else if let Some(rest) = reason.strip_prefix("SilentProcessExit monitor runs whenever ") {
        format!("SilentProcessExit chạy chương trình mỗi khi tiến trình thoát: {rest}")
    } else if reason.starts_with("AppInit_DLLs injects") {
        "AppInit_DLLs nạp DLL này vào mọi tiến trình có giao diện".to_string()
    } else if reason.starts_with("svchost-hosted ServiceDll outside") {
        "ServiceDll của svchost nằm ngoài thư mục Windows".to_string()
    } else if let Some(rest) = reason.strip_prefix("Malware IOC match: ") {
        format!("Khớp dấu hiệu mã độc đã biết: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Known malware hash ") {
        format!("Trùng hash mã độc đã biết {rest}")
    } else if let Some(rest) = reason.strip_prefix("YARA rule match: ") {
        format!("Khớp luật YARA: {rest}")
    } else if let Some(rest) = reason.strip_prefix("Updated MalwareBazaar feed: ") {
        format!("Đã cập nhật feed MalwareBazaar: {rest}")
    } else if reason.starts_with("No abuse.ch Auth-Key saved") {
        "Chưa lưu Auth-Key của abuse.ch: lấy key miễn phí tại auth.abuse.ch rồi nhập vào"
            .to_string()
    } else if reason.starts_with("Invalid abuse.ch Auth-Key") {
        "Auth-Key abuse.ch không hợp lệ (16-128 chữ/số)".to_string()
    } else if let Some(rest) = reason.strip_prefix("abuse.ch rejected the Auth-Key ") {
        format!("abuse.ch từ chối Auth-Key {rest}")
    } else if let Some(rest) =
        reason.strip_prefix("MalwareBazaar feed was fetched recently; try again in ")
    {
        format!("Feed vừa được tải gần đây; thử lại sau {rest}")
    } else if let Some(rest) = reason.strip_prefix("MalwareBazaar download failed ") {
        format!("Tải MalwareBazaar thất bại {rest}")
    } else if let Some(rest) = reason.strip_prefix("Imported ") {
        format!("Đã nạp {rest}")
    } else if let Some(rest) = reason.strip_prefix("Terminated ") {
        format!("Đã kết thúc {rest}")
    } else if reason.starts_with("Refusing to terminate a protected") {
        "Từ chối kết thúc tiến trình được bảo vệ của Windows/Tete Security".to_string()
    } else if reason.contains("has exited or its PID was reused") {
        "Tiến trình đã thoát hoặc PID đã bị dùng lại — làm mới rồi thử lại".to_string()
    } else if reason.starts_with("Managed Mode:") {
        let detail = reason.trim_start_matches("Managed Mode:").trim();
        format!("Chế độ Quản lý (cần quyền Quản trị): {detail}")
    } else if let Some(rest) = reason.strip_prefix("Rule added for ") {
        format!("Đã thêm luật cho {rest}")
    } else if let Some(rest) = reason.strip_prefix("Removed rule ") {
        format!("Đã gỡ luật {rest}")
    } else if let Some(rest) = reason.strip_prefix("Rule updated ") {
        format!("Đã cập nhật luật {rest}")
    } else if let Some(rest) = reason.strip_prefix("Rule deleted ") {
        format!("Đã xóa luật {rest}")
    } else if let Some(rest) = reason.strip_prefix("Protection settings updated ") {
        format!("Đã cập nhật thiết lập bảo vệ {rest}")
    } else if let Some(rest) = reason.strip_prefix("Managed User Lock ") {
        format!("Khóa Người dùng Quản lý {rest}")
    } else if let Some(rest) = reason.strip_prefix("Alert Mode ") {
        format!("Chế độ Cảnh báo {rest}")
    } else if let Some(rest) = reason.strip_prefix("Lockdown ") {
        format!("Khóa mạng khẩn cấp {rest}")
    } else if let Some(rest) = reason.strip_prefix("Clean WFP teardown complete ") {
        format!("Đã dọn sạch bộ lọc WFP {rest}")
    } else if reason.starts_with("Cleared security findings") {
        "Đã xóa nhật ký phát hiện bảo mật".to_string()
    } else if reason.starts_with("UAC elevation cancelled") {
        "Đã hủy hoặc từ chối hộp thoại nâng quyền UAC".to_string()
    } else if reason.starts_with("Rule saved locally") {
        "Đã lưu luật cục bộ — bấm 'Nâng quyền Dịch vụ WFP' để thực thi ở tầng nhân".to_string()
    } else if reason.contains("elevate service for WFP") || reason.contains("Elevate WFP Service") {
        format!("Đã lưu cục bộ (cần nâng quyền dịch vụ WFP để thực thi): {reason}")
    } else {
        reason.to_string()
    }
}

pub fn format_active_summary(
    lang: Lang,
    total_apps: usize,
    sending: usize,
    risky: usize,
    sockets: usize,
) -> String {
    match lang {
        Lang::En => format!("{total_apps} apps ({sending} active • {risky} risky/unsigned) • {sockets} sockets"),
        Lang::Vi => format!("{total_apps} ứng dụng ({sending} đang truyền • {risky} chưa ký/rủi ro) • {sockets} kết nối"),
    }
}

pub fn format_threat_intel_count(lang: Lang, count: usize) -> String {
    match lang {
        Lang::En => format!("Offline Threat Intel: {count} IP/CIDR, domain, malware-hash & YARA indicators loaded"),
        Lang::Vi => format!("Threat Intel Ngoại tuyến: đã nạp {count} chỉ dấu IP/CIDR, tên miền, hash mã độc & YARA"),
    }
}

pub fn format_findings_count(lang: Lang, count: usize) -> String {
    match lang {
        Lang::En => format!("{count} security findings"),
        Lang::Vi => format!("{count} phát hiện bảo mật"),
    }
}

pub fn format_footer_tagline(lang: Lang, mode: StorageMode) -> &'static str {
    match (lang, mode) {
        (Lang::En, StorageMode::PortableExeDir) => {
            "Portable Data: ./data • 100% Offline • User-Mode WFP + ETW + SQLite WAL"
        }
        (Lang::En, StorageMode::LocalAppDataFallback) => {
            "Read-Only Dir → Data: %LOCALAPPDATA%\\Tete • 100% Offline • WFP + ETW"
        }
        (Lang::En, StorageMode::ManagedProgramData) => {
            "Managed Data: ProgramData\\Tete • 100% Offline • Persistent WFP"
        }
        (Lang::Vi, StorageMode::PortableExeDir) => {
            "Dữ liệu Portable: ./data • 100% Ngoại tuyến • User-Mode WFP + ETW + SQLite WAL"
        }
        (Lang::Vi, StorageMode::LocalAppDataFallback) => {
            "Thư mục chỉ đọc → Lưu tại: %LOCALAPPDATA%\\Tete • 100% Ngoại tuyến"
        }
        (Lang::Vi, StorageMode::ManagedProgramData) => {
            "Dữ liệu Hệ thống: ProgramData\\Tete • 100% Ngoại tuyến • WFP Quản trị"
        }
    }
}

pub fn format_security_tab_title(lang: Lang, count: usize) -> String {
    let base = tr(lang).tab_security_threats;
    if count == 0 {
        base.to_string()
    } else {
        format!("{base} ({count})")
    }
}

pub fn format_threat_warning_banner(
    lang: Lang,
    finding: &SecurityFinding,
    total_findings: usize,
) -> (String, String) {
    let badge = finding_badge_label(lang, finding.kind);
    let auto_tag = if finding.auto_blocked {
        tr(lang).tag_auto_blocked
    } else {
        ""
    };
    let detail = translate_backend_reason(lang, &finding.detail);
    match lang {
        Lang::En => (
            format!(
                "THREAT WARNING ({total_findings} total) [{badge}]{auto_tag}: {} -> {}",
                finding.app_name, finding.target
            ),
            format!("{detail} • {}", finding.app_path),
        ),
        Lang::Vi => (
            format!(
                "CẢNH BÁO NGUY CƠ ({total_findings} phát hiện) [{badge}]{auto_tag}: {} -> {}",
                finding.app_name, finding.target
            ),
            format!("{detail} • {}", finding.app_path),
        ),
    }
}

pub fn format_threat_toast(lang: Lang, finding: &SecurityFinding) -> String {
    let badge = finding_badge_label(lang, finding.kind);
    let detail = translate_backend_reason(lang, &finding.detail);
    format!(
        "[{badge}] {} -> {} — {detail}",
        finding.app_name, finding.target
    )
}

pub fn format_selected_app_connections(lang: Lang, app_name: Option<&str>) -> String {
    match (lang, app_name) {
        (Lang::En, Some(name)) => format!("Connections for {name} (click Clear Filter for all)"),
        (Lang::Vi, Some(name)) => format!("Kết nối của {name} (bấm Bỏ lọc để xem tất cả)"),
        (_, None) => tr(lang).all_active_connections.to_string(),
    }
}

pub fn format_history_totals(
    lang: Lang,
    window: HistoryWindow,
    total_rx: u64,
    total_tx: u64,
    app_count: usize,
) -> String {
    let win = history_window_label(lang, window);
    let rx = format_bytes(total_rx);
    let tx = format_bytes(total_tx);
    let combined = format_bytes(total_rx.saturating_add(total_tx));
    match lang {
        Lang::En => format!("{win}  |  Downloaded: {rx}  |  Uploaded: {tx}  |  Combined: {combined}  |  {app_count} apps"),
        Lang::Vi => format!("{win}  |  Tải xuống: {rx}  |  Tải lên: {tx}  |  Tổng cộng: {combined}  |  {app_count} ứng dụng"),
    }
}

pub fn format_graph_legend(lang: Lang, peak_bps: u64) -> String {
    let peak = format_rate(peak_bps);
    match lang {
        Lang::En => format!("■ Download (RX)   ■ Upload (TX)   Peak: {peak}"),
        Lang::Vi => format!("■ Tải xuống (RX)   ■ Tải lên (TX)   Đỉnh: {peak}"),
    }
}

pub fn format_alert_banner(lang: Lang, first: &AlertPrompt, count: usize) -> (String, String) {
    let remote = match &first.remote_hostname {
        Some(h) => format!("{h} ({}:{})", first.remote_addr, first.remote_port),
        None => format!("{}:{}", first.remote_addr, first.remote_port),
    };
    let badge = trust_badge_label(lang, first.trust_level);
    let reason_str = if first.risk_reasons.is_empty() {
        String::new()
    } else {
        let translated: Vec<String> = first
            .risk_reasons
            .iter()
            .map(|r| translate_backend_reason(lang, r))
            .collect();
        format!(" • {}", translated.join("; "))
    };

    match lang {
        Lang::En => {
            let q_tag = if first.quarantined {
                " [QUARANTINED]"
            } else {
                ""
            };
            let pub_str = first
                .publisher
                .as_deref()
                .unwrap_or("Unsigned / Unknown Publisher");
            (
                format!(
                    "ALERT MODE ({count} pending) [{badge}]{q_tag}: {} (PID {}) -> {} [{}]",
                    first.app_name,
                    first.pid,
                    remote,
                    first.protocol.as_str()
                ),
                format!(
                    "{pub_str} (Risk {}){reason_str} • {}",
                    first.risk_score, first.app_path
                ),
            )
        }
        Lang::Vi => {
            let q_tag = if first.quarantined {
                " [ĐÃ TẠM KHÓA]"
            } else {
                ""
            };
            let pub_str = first
                .publisher
                .as_deref()
                .unwrap_or("Chưa ký số / Nhà phát hành không xác định");
            (
                format!(
                    "CẢNH BÁO ({count} chờ duyệt) [{badge}]{q_tag}: {} (PID {}) -> {} [{}]",
                    first.app_name,
                    first.pid,
                    remote,
                    first.protocol.as_str()
                ),
                format!(
                    "{pub_str} (Rủi ro {}){reason_str} • {}",
                    first.risk_score, first.app_path
                ),
            )
        }
    }
}

pub fn profile_label(lang: Lang, profile: SecurityProfile) -> &'static str {
    let s = tr(lang);
    match profile {
        SecurityProfile::Dev => s.profile_dev,
        SecurityProfile::Home => s.profile_home,
        SecurityProfile::Enterprise => s.profile_enterprise,
        SecurityProfile::Custom => s.profile_custom,
    }
}

pub fn profile_desc(lang: Lang, profile: SecurityProfile) -> &'static str {
    let s = tr(lang);
    match profile {
        SecurityProfile::Dev => s.profile_desc_dev,
        SecurityProfile::Home => s.profile_desc_home,
        SecurityProfile::Enterprise => s.profile_desc_enterprise,
        SecurityProfile::Custom => s.profile_desc_custom,
    }
}

pub fn format_hardening_status(
    lang: Lang,
    st: &firewall_ipc::HardeningStatus,
    caps: &firewall_ipc::OsHardeningCapabilities,
) -> String {
    use firewall_ipc::HardeningLevel;
    let mut parts = Vec::new();
    if caps.supports_wx_data_lock || st.level != HardeningLevel::Off || st.has_backup {
        let level_label = match (lang, st.level) {
            (Lang::Vi, HardeningLevel::Off) => "Chưa bật (Mặc định Windows)",
            (Lang::Vi, HardeningLevel::SafeDataLock) => {
                "Khóa an toàn (Downloads/Desktop/Documents/Public)"
            }
            (Lang::Vi, HardeningLevel::StrictWorkstation) => "Khóa cực hạn (+ Temp)",
            (Lang::En, HardeningLevel::Off) => "Off (Windows defaults)",
            (Lang::En, HardeningLevel::SafeDataLock) => {
                "Safe Data Lock (Downloads/Desktop/Documents/Public)"
            }
            (Lang::En, HardeningLevel::StrictWorkstation) => "Strict Workstation (+ Temp)",
        };
        parts.push(level_label.to_string());
    } else if caps.supports_fanotify_exec {
        parts.push(match lang {
            Lang::Vi => format!("Linux Exec Guard: {}", st.linux_exec_guard_mode.as_str()),
            Lang::En => format!("Linux Exec Guard: {}", st.linux_exec_guard_mode.as_str()),
        });
    } else {
        parts.push(match lang {
            Lang::Vi => "Chưa bật".into(),
            Lang::En => "Off".into(),
        });
    }
    if !st.locked_dirs.is_empty() {
        parts.push(match lang {
            Lang::Vi => format!("{} thư mục", st.locked_dirs.len()),
            Lang::En => format!("{} folder(s)", st.locked_dirs.len()),
        });
    }
    if st.install_window_until.is_some() {
        parts.push(match lang {
            Lang::Vi => "Đang mở cửa sổ cài đặt".into(),
            Lang::En => "Install Window open".into(),
        });
    }
    if st.wsh_disabled {
        parts.push("WSH OFF".into());
    }
    if st.applocker_mode != firewall_ipc::EnterprisePolicyMode::Off {
        parts.push(format!("AppLocker: {}", st.applocker_mode.as_str()));
    }
    if st.wdac_mode != firewall_ipc::EnterprisePolicyMode::Off {
        parts.push(format!("WDAC: {}", st.wdac_mode.as_str()));
    }
    if st.linux_exec_guard_mode != firewall_ipc::EnterprisePolicyMode::Off
        && (caps.supports_wx_data_lock || !caps.supports_fanotify_exec)
    {
        parts.push(format!("ExecGuard: {}", st.linux_exec_guard_mode.as_str()));
    }
    parts.join(" · ")
}
