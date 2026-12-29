#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::rc::Rc;
use std::time::{Duration, Instant};

use firewall_ipc::{ClientRequest, ServerEvent};
use firewall_ui::i18n::{
    finding_badge_label, load_preferred_lang, load_setup_choice, save_preferred_lang,
    save_setup_choice, tr, translate_backend_reason, trust_badge_label, Lang, SetupChoice,
};
use firewall_ui::ipc_client::{
    launch_admin_ui_console, launch_elevated_service, launch_managed_installer,
    launch_personal_installer, spawn_backend_bridge,
};
use firewall_ui::state::{UiAction, UiState};
use firewall_ui::theme::configure_app_theme;
use firewall_ui::tray::{
    set_tray_lang, set_tray_managed_lock, set_tray_status, TrayEvent, TrayHandle,
};
use firewall_ui::views::build_root_ui;
use lipos::prelude::*;
use lipos_winit::Embedded;
use tokio::sync::mpsc;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, LPARAM, WPARAM,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, RegisterWindowMessageW};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowId};

/// 60 FPS frame interval for smooth bandwidth graph scrolling while visible.
const GRAPH_FRAME_INTERVAL: Duration = Duration::from_millis(16);

enum ElevationKind {
    ElevateService { save_temporary: bool },
    UnlockAdminConsole,
    InstallPersonalProtection,
    InstallManagedProtection,
}

enum UiUserEvent {
    WakeLipos,
    Server(ServerEvent),
    Tray(TrayEvent),
    UiAction(UiAction),
    ElevationFinished {
        kind: ElevationKind,
        result: Result<(), String>,
    },
}

struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Acquire a per-session single-instance mutex (`Local\TeteUiSingleInstance`).
/// Returns `None` if another tray UI instance is already running in this user session.
fn acquire_single_instance_mutex() -> Option<SingleInstanceGuard> {
    unsafe {
        let Ok(handle) = CreateMutexW(None, false, w!("Local\\TeteUiSingleInstance")) else {
            return None;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
}

fn notify_existing_instance_to_show() {
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("TeteTrayClass"), PCWSTR::null()) {
            let msg = RegisterWindowMessageW(w!("TeteShowExistingWindow"));
            if msg != 0 {
                let _ = PostMessageW(Some(hwnd), msg, WPARAM(0), LPARAM(0));
            }
        }
    }
}

struct FirewallDesktopApp {
    proxy: EventLoopProxy<UiUserEvent>,
    req_tx: mpsc::UnboundedSender<ClientRequest>,
    tray: Option<TrayHandle>,
    initial_lang: Lang,
    start_minimized: bool,
    is_admin_console: bool,
    embedded: Option<Embedded>,
    state: Option<UiState>,
    visible: bool,
    occluded: bool,
    notified_tray_once: bool,
    last_alert_balloon: Option<Instant>,
    last_threat_balloon: Option<Instant>,
    next_graph_frame: Instant,
}

impl FirewallDesktopApp {
    fn new(
        proxy: EventLoopProxy<UiUserEvent>,
        req_tx: mpsc::UnboundedSender<ClientRequest>,
        tray: Option<TrayHandle>,
        initial_lang: Lang,
        start_minimized: bool,
        is_admin_console: bool,
    ) -> Self {
        Self {
            proxy,
            req_tx,
            tray,
            initial_lang,
            start_minimized,
            is_admin_console,
            embedded: None,
            state: None,
            visible: !start_minimized,
            occluded: false,
            notified_tray_once: false,
            last_alert_balloon: None,
            last_threat_balloon: None,
            next_graph_frame: Instant::now() + GRAPH_FRAME_INTERVAL,
        }
    }

    fn is_actively_visible(&self) -> bool {
        self.visible
            && !self.occluded
            && self
                .embedded
                .as_ref()
                .and_then(|e| e.window().is_minimized())
                != Some(true)
    }

    fn sync_visibility_to_state(&self) {
        let active = self.is_actively_visible();
        if let Some(state) = self.state.as_ref() {
            state.set_ui_visible(active);
        }
    }

    fn spawn_elevation(
        &self,
        kind: ElevationKind,
        work: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) {
        let proxy = self.proxy.clone();
        let _ = std::thread::Builder::new()
            .name("tete-uac-worker".into())
            .spawn(move || {
                let result = work();
                let _ = proxy.send_event(UiUserEvent::ElevationFinished { kind, result });
            });
    }
}

impl ApplicationHandler<UiUserEvent> for FirewallDesktopApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.embedded.is_some() {
            return;
        }

        let attrs = Window::default_attributes()
            .with_title(tr(self.initial_lang).window_title)
            .with_visible(!self.start_minimized)
            .with_inner_size(LogicalSize::new(1240.0, 800.0))
            .with_min_inner_size(LogicalSize::new(920.0, 620.0));

        let window = Rc::new(event_loop.create_window(attrs).expect("create window"));

        let proxy_dispatch = self.proxy.clone();
        let state = UiState::new_with_lang(self.initial_lang, move |action| {
            let _ = proxy_dispatch.send_event(UiUserEvent::UiAction(action));
        });
        if !self.is_admin_console {
            let installed = std::env::current_exe()
                .map(|exe| firewall_service::service_scm::in_program_files(&exe))
                .unwrap_or(false);
            state.set_setup_context(installed, load_setup_choice());
        }
        let state_for_build = state.clone();

        let proxy_wake = self.proxy.clone();
        let embedded = Embedded::new(
            window,
            move |renderer| {
                let root = build_root_ui(&state_for_build);
                let mut app = App::new(root, renderer);
                configure_app_theme(&mut app);
                app
            },
            move || {
                let _ = proxy_wake.send_event(UiUserEvent::WakeLipos);
            },
        )
        .expect("attach lipos embedded app");

        self.state = Some(state);
        self.embedded = Some(embedded);
        self.sync_visibility_to_state();
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UiUserEvent) {
        match event {
            UiUserEvent::WakeLipos => {
                if self.is_actively_visible() {
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.wake();
                    }
                }
            }
            UiUserEvent::Server(ev) => {
                match &ev {
                    ServerEvent::InitialState {
                        service_mode,
                        alert_mode,
                        lockdown,
                        ..
                    } => {
                        set_tray_status(service_mode.is_wfp_active(), *alert_mode, *lockdown);
                        if let Some(ref tray) = self.tray {
                            tray.refresh_status();
                        }
                    }
                    ServerEvent::SettingsUpdated {
                        alert_mode,
                        lockdown,
                        ..
                    } => {
                        let wfp_on = self.state.as_ref().is_some_and(|s| *s.is_wfp_active.get());
                        set_tray_status(wfp_on, *alert_mode, *lockdown);
                        if let Some(ref tray) = self.tray {
                            tray.refresh_status();
                        }
                    }
                    _ => {}
                }
                if let ServerEvent::AlertRaised { ref alert } = ev {
                    let allow_balloon = self
                        .last_alert_balloon
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(4));
                    if allow_balloon {
                        if let Some(ref tray) = self.tray {
                            let lang = self
                                .state
                                .as_ref()
                                .map(|s| s.current_lang())
                                .unwrap_or(self.initial_lang);
                            let dest = alert
                                .remote_hostname
                                .as_deref()
                                .unwrap_or(&alert.remote_addr);
                            tray.show_balloon(
                                tr(lang).tray_alert_title,
                                &format!(
                                    "[{}] {} (PID {}) -> {}:{}",
                                    trust_badge_label(lang, alert.trust_level),
                                    alert.app_name,
                                    alert.pid,
                                    dest,
                                    alert.remote_port
                                ),
                                true,
                            );
                            self.last_alert_balloon = Some(Instant::now());
                        }
                    }
                }
                if let ServerEvent::SecurityFindingRaised { ref finding } = ev {
                    let should_notify = self
                        .last_threat_balloon
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(10));
                    if should_notify {
                        if let Some(ref tray) = self.tray {
                            let lang = self
                                .state
                                .as_ref()
                                .map(|s| s.current_lang())
                                .unwrap_or(self.initial_lang);
                            let badge = finding_badge_label(lang, finding.kind);
                            let detail = translate_backend_reason(lang, &finding.detail);
                            tray.show_balloon(
                                tr(lang).tray_threat_title,
                                &format!(
                                    "[{badge}] {} -> {} — {detail}",
                                    finding.app_name, finding.target
                                ),
                                true,
                            );
                            self.last_threat_balloon = Some(Instant::now());
                        }
                    }
                }
                if let Some(state) = self.state.as_ref() {
                    state.apply_server_event(ev);
                }
                if self.is_actively_visible() {
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.wake();
                    }
                }
            }
            UiUserEvent::Tray(tray_ev) => match tray_ev {
                TrayEvent::ShowWindow => {
                    if let Some(emb) = self.embedded.as_ref() {
                        emb.window().set_minimized(false);
                        emb.window().set_visible(true);
                        emb.window().focus_window();
                    }
                    self.visible = true;
                    self.sync_visibility_to_state();
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.wake();
                    }
                }
                TrayEvent::ToggleAlertMode => {
                    if let Some(state) = self.state.as_ref() {
                        let next = !*state.alert_mode.get();
                        let q = *state.quarantine_unknown.get();
                        let _ = self.req_tx.send(ClientRequest::SetAlertMode {
                            enabled: next,
                            quarantine_unknown: q,
                        });
                    }
                }
                TrayEvent::ToggleLockdown => {
                    if let Some(state) = self.state.as_ref() {
                        let next = !*state.lockdown_mode.get();
                        let _ = self
                            .req_tx
                            .send(ClientRequest::SetLockdown { enabled: next });
                    }
                }
                TrayEvent::ToggleLanguage => {
                    if let Some(state) = self.state.as_ref() {
                        state.toggle_lang();
                    }
                }
                TrayEvent::ElevateService => {
                    let _ = self
                        .proxy
                        .send_event(UiUserEvent::UiAction(UiAction::ElevateService));
                }
                TrayEvent::UnlockAdmin => {
                    let _ = self
                        .proxy
                        .send_event(UiUserEvent::UiAction(UiAction::UnlockAdminConsole));
                }
                TrayEvent::Quit => {
                    let locked = !self.is_admin_console
                        && self
                            .state
                            .as_ref()
                            .is_some_and(|s| *s.is_managed_restricted.get());
                    if !locked {
                        event_loop.exit();
                    }
                }
            },
            UiUserEvent::UiAction(action) => match action {
                UiAction::SendRequest(req) => {
                    let _ = self.req_tx.send(req);
                }
                UiAction::ManagedLockChanged(locked) => {
                    if !self.is_admin_console {
                        set_tray_managed_lock(locked);
                    }
                }
                UiAction::UnlockAdminConsole => {
                    let lang = self
                        .state
                        .as_ref()
                        .map(|s| s.current_lang())
                        .unwrap_or(self.initial_lang);
                    self.spawn_elevation(ElevationKind::UnlockAdminConsole, move || {
                        launch_admin_ui_console(lang)
                    });
                }
                UiAction::InstallPersonalProtection => {
                    self.spawn_elevation(
                        ElevationKind::InstallPersonalProtection,
                        launch_personal_installer,
                    );
                }
                UiAction::InstallManagedProtection => {
                    self.spawn_elevation(
                        ElevationKind::InstallManagedProtection,
                        launch_managed_installer,
                    );
                }
                UiAction::SetupChosen(choice) => match choice {
                    SetupChoice::Install => {
                        self.spawn_elevation(
                            ElevationKind::InstallPersonalProtection,
                            launch_personal_installer,
                        );
                    }
                    SetupChoice::Temporary => {
                        // Persist Temporary choice ONLY after UAC elevation succeeds.
                        self.spawn_elevation(
                            ElevationKind::ElevateService {
                                save_temporary: true,
                            },
                            launch_elevated_service,
                        );
                    }
                },
                UiAction::LanguageChanged(new_lang) => {
                    set_tray_lang(new_lang);
                    if let Some(ref tray) = self.tray {
                        tray.refresh_tooltip();
                    }
                    save_preferred_lang(new_lang);
                    let active_vis = self.is_actively_visible();
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.window().set_title(tr(new_lang).window_title);
                        if active_vis {
                            emb.wake();
                        }
                    }
                }
                UiAction::ElevateService => {
                    self.spawn_elevation(
                        ElevationKind::ElevateService {
                            save_temporary: false,
                        },
                        launch_elevated_service,
                    );
                }
                UiAction::ShowToast { message, kind } => {
                    let active_vis = self.is_actively_visible();
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.app_mut()
                            .show_toast(ToastConfig::new(message, kind).duration_ms(3500));
                        if active_vis {
                            emb.wake();
                        }
                    }
                }
                UiAction::QuitApp => {
                    let locked = !self.is_admin_console
                        && self
                            .state
                            .as_ref()
                            .is_some_and(|s| *s.is_managed_restricted.get());
                    if !locked {
                        event_loop.exit();
                    }
                }
            },
            UiUserEvent::ElevationFinished { kind, result } => {
                let lang = self
                    .state
                    .as_ref()
                    .map(|s| s.current_lang())
                    .unwrap_or(self.initial_lang);
                match result {
                    Ok(()) => {
                        let msg = match kind {
                            ElevationKind::UnlockAdminConsole => {
                                tr(lang).toast_launching_admin_console
                            }
                            ElevationKind::InstallPersonalProtection => {
                                tr(lang).toast_installing_personal
                            }
                            ElevationKind::InstallManagedProtection => {
                                tr(lang).toast_installing_managed
                            }
                            ElevationKind::ElevateService { save_temporary } => {
                                if save_temporary {
                                    save_setup_choice(SetupChoice::Temporary);
                                }
                                tr(lang).toast_launching_elevated
                            }
                        };
                        let active_vis = self.is_actively_visible();
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(
                                ToastConfig::new(msg, ToastKind::Info).duration_ms(3500),
                            );
                            if active_vis {
                                emb.wake();
                            }
                        }
                    }
                    Err(err) => {
                        // UAC cancelled: restore previous first-run setup prompt if applicable.
                        if matches!(
                            kind,
                            ElevationKind::InstallPersonalProtection
                                | ElevationKind::InstallManagedProtection
                                | ElevationKind::ElevateService {
                                    save_temporary: true
                                }
                        ) {
                            if let Some(state) = self.state.as_ref() {
                                state.setup_choice.set(load_setup_choice());
                            }
                        }
                        let msg = translate_backend_reason(lang, &err);
                        let active_vis = self.is_actively_visible();
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(
                                ToastConfig::new(msg, ToastKind::Warning).duration_ms(4500),
                            );
                            if active_vis {
                                emb.wake();
                            }
                        }
                    }
                }
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        if matches!(event, WindowEvent::CloseRequested) {
            // Elevated `--admin-console` exits immediately on close so an unlocked Admin session
            // is never left lingering inside a Standard User's tray.
            if self.is_admin_console {
                event_loop.exit();
                return;
            }
            // Minimize to System Tray instead of quitting to keep zero-bloat background monitoring.
            if let Some(emb) = self.embedded.as_ref() {
                emb.window().set_visible(false);
                self.visible = false;
                self.sync_visibility_to_state();
                if !self.notified_tray_once {
                    self.notified_tray_once = true;
                    let lang = self
                        .state
                        .as_ref()
                        .map(|s| s.current_lang())
                        .unwrap_or(self.initial_lang);
                    if let Some(ref tray) = self.tray {
                        tray.show_balloon(
                            tr(lang).tray_minimized_title,
                            tr(lang).tray_minimized_body,
                            false,
                        );
                    }
                }
            }
            return;
        }

        if let WindowEvent::Occluded(occ) = event {
            self.occluded = occ;
            self.sync_visibility_to_state();
        } else if matches!(event, WindowEvent::Resized(_) | WindowEvent::Focused(_)) {
            self.sync_visibility_to_state();
        }

        if let Some(emb) = self.embedded.as_mut() {
            let _ = emb.handle_event(&event);
            if emb.take_close_request() {
                event_loop.exit();
            }
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let active_vis = self.is_actively_visible();
        let Some(emb) = self.embedded.as_mut() else {
            return;
        };

        if !active_vis {
            event_loop.set_control_flow(ControlFlow::Wait);
            return;
        }

        // Drive 60 FPS smooth bandwidth graph ticks ONLY when visible and not minimized on the Live Monitor tab.
        // When hidden in the System Tray or minimized, sleep cleanly at ~0% CPU until IPC or tray events arrive.
        let animate_graph = self
            .state
            .as_ref()
            .is_some_and(|s| *s.active_tab.get() == 0);

        let now = Instant::now();
        if animate_graph && now >= self.next_graph_frame {
            if let Some(state) = self.state.as_ref() {
                state.tick_graph_frame();
            }
            self.next_graph_frame = now + GRAPH_FRAME_INTERVAL;
            emb.wake();
        }

        let lipos_next = emb.about_to_wait();
        let next_wake = match (animate_graph, lipos_next) {
            (true, Some(t)) => Some(t.min(self.next_graph_frame)),
            (true, None) => Some(self.next_graph_frame),
            (false, t) => t,
        };

        match next_wake {
            Some(deadline) => event_loop.set_control_flow(ControlFlow::WaitUntil(deadline)),
            None => event_loop.set_control_flow(ControlFlow::Wait),
        }
    }
}

fn main() {
    firewall_service::platform_windows::register_windows_platform_hooks();
    let (ui_data_dir, _) = tete_core::db::resolve_portable_data_dir("ui_prefs.json");
    tete_core::logging::init_file_and_stderr_logging(&ui_data_dir.join("logs"), "tete-ui", "info");

    let mut initial_lang = load_preferred_lang();
    let mut start_minimized = false;
    let mut is_admin_console = false;
    let args: Vec<String> = std::env::args().skip(1).collect();
    for arg in &args {
        match arg.as_str() {
            "--minimized" => start_minimized = true,
            "--admin-console" => is_admin_console = true,
            _ => {}
        }
    }
    for pair in args.windows(2) {
        if pair[0] == "--lang" {
            if let Some(parsed) = Lang::from_code(&pair[1]) {
                initial_lang = parsed;
            }
        }
    }
    set_tray_lang(initial_lang);

    // Enforce single tray UI instance per Windows user session (elevated `--admin-console`
    // and portable upgrade copies outside `Program Files` are exempt so an Admin can unlock
    // or upgrade from a freshly extracted ZIP without silently waking the old copy).
    let is_upgrade_copy = std::env::current_exe()
        .map(|exe| {
            !firewall_service::service_scm::in_program_files(&exe)
                && std::path::Path::new(r"C:\Program Files\Tete\tete.exe").exists()
        })
        .unwrap_or(false);
    let _single_instance = if is_admin_console || is_upgrade_copy {
        None
    } else {
        match acquire_single_instance_mutex() {
            Some(guard) => Some(guard),
            None => {
                notify_existing_instance_to_show();
                return;
            }
        }
    };

    let event_loop = EventLoop::<UiUserEvent>::with_user_event()
        .build()
        .expect("build winit event loop");
    let proxy = event_loop.create_proxy();

    let proxy_ipc = proxy.clone();
    let req_tx = spawn_backend_bridge(move |ev| {
        let _ = proxy_ipc.send_event(UiUserEvent::Server(ev));
    });

    // Skip creating a duplicate System Tray icon when launched as an elevated `--admin-console`.
    let tray = if is_admin_console {
        None
    } else {
        let proxy_tray = proxy.clone();
        TrayHandle::start(move |ev| {
            let _ = proxy_tray.send_event(UiUserEvent::Tray(ev));
        })
    };

    let mut app = FirewallDesktopApp::new(
        proxy,
        req_tx,
        tray,
        initial_lang,
        start_minimized,
        is_admin_console,
    );
    if let Err(e) = event_loop.run_app(&mut app) {
        eprintln!("Lipos UI event loop error: {e}");
    }
}
