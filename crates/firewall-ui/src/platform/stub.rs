use std::path::Path;

use crate::i18n::Lang;

/// Placeholder IPC stream type for non-Windows targets until a Unix domain socket client is wired.
pub type ServiceStream = tokio::io::DuplexStream;

pub fn init_platform_hooks() {}

pub fn detect_os_lang() -> Lang {
    for key in ["LC_ALL", "LANG"] {
        if let Ok(val) = std::env::var(key) {
            if let Some(lang) = Lang::from_code(&val) {
                return lang;
            }
        }
    }
    Lang::En
}

pub struct SingleInstanceGuard;

pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

pub fn notify_existing_instance_to_show() {}

pub fn is_installed_binary(_exe: &Path) -> bool {
    false
}

pub fn is_portable_upgrade_copy(_exe: &Path) -> bool {
    false
}

pub fn reveal_in_file_manager(path: &Path) {
    if !path.exists() {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(parent) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

pub fn open_verified_service_pipe() -> std::io::Result<ServiceStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IPC service not yet implemented on this OS",
    ))
}

pub fn launch_elevated_service() -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub fn launch_admin_ui_console(_lang: Lang) -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub fn launch_personal_installer() -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub fn launch_managed_installer() -> Result<(), String> {
    Err("Windows UAC elevation is only available on Windows".into())
}

pub mod tray {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use crate::i18n::Lang;

    static TRAY_LANG: AtomicU8 = AtomicU8::new(0);
    static TRAY_MANAGED_LOCK: AtomicBool = AtomicBool::new(false);
    static TRAY_WFP_ACTIVE: AtomicBool = AtomicBool::new(false);
    static TRAY_ALERT_MODE: AtomicBool = AtomicBool::new(false);
    static TRAY_LOCKDOWN: AtomicBool = AtomicBool::new(false);

    pub fn set_tray_managed_lock(locked: bool) {
        TRAY_MANAGED_LOCK.store(locked, Ordering::Relaxed);
    }

    pub fn set_tray_status(wfp_active: bool, alert_mode: bool, lockdown: bool) {
        TRAY_WFP_ACTIVE.store(wfp_active, Ordering::Relaxed);
        TRAY_ALERT_MODE.store(alert_mode, Ordering::Relaxed);
        TRAY_LOCKDOWN.store(lockdown, Ordering::Relaxed);
    }

    pub fn is_tray_managed_locked() -> bool {
        TRAY_MANAGED_LOCK.load(Ordering::Relaxed)
    }

    pub fn set_tray_lang(lang: Lang) {
        TRAY_LANG.store(
            match lang {
                Lang::En => 0,
                Lang::Vi => 1,
            },
            Ordering::Relaxed,
        );
    }

    pub fn current_tray_lang() -> Lang {
        match TRAY_LANG.load(Ordering::Relaxed) {
            1 => Lang::Vi,
            _ => Lang::En,
        }
    }

    #[derive(Debug, Clone)]
    pub enum TrayEvent {
        ShowWindow,
        ToggleAlertMode,
        ToggleLockdown,
        ToggleLanguage,
        ElevateService,
        UnlockAdmin,
        Quit,
    }

    pub struct TrayHandle;

    impl TrayHandle {
        pub fn start(_on_event: impl Fn(TrayEvent) + Send + Sync + 'static) -> Option<Self> {
            None
        }

        pub fn refresh_tooltip(&self) {}

        pub fn refresh_status(&self) {}

        pub fn show_balloon(&self, _title: &str, _body: &str, _warning: bool) {}
    }
}
