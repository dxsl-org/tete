use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use firewall_ipc::{ClientRequest, ServerEvent};
use firewall_ui::i18n::{
    finding_badge_label, load_preferred_lang, load_setup_choice, save_preferred_lang,
    save_setup_choice, tr, translate_backend_reason, trust_badge_label, Lang, SetupChoice,
};
use firewall_ui::ipc_client::{
    launch_admin_ui_console, launch_elevated_service, launch_managed_installer,
    spawn_backend_bridge,
};
use firewall_ui::state::{UiAction, UiState};
use firewall_ui::theme::configure_app_theme;
use firewall_ui::tray::{set_tray_lang, set_tray_managed_lock, TrayEvent, TrayHandle};
use firewall_ui::views::build_root_ui;
use lipos::prelude::*;
use lipos_winit::Embedded;
use tokio::sync::mpsc;
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowId};

/// 60 FPS frame interval for smooth bandwidth graph scrolling while visible.
const GRAPH_FRAME_INTERVAL: Duration = Duration::from_millis(16);

enum UiUserEvent {
    WakeLipos,
    Server(ServerEvent),
    Tray(TrayEvent),
    UiAction(UiAction),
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
    notified_tray_once: bool,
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
            notified_tray_once: false,
            last_threat_balloon: None,
            next_graph_frame: Instant::now() + GRAPH_FRAME_INTERVAL,
        }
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
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UiUserEvent) {
        match event {
            UiUserEvent::WakeLipos => {
                if let Some(emb) = self.embedded.as_mut() {
                    emb.wake();
                }
            }
            UiUserEvent::Server(ev) => {
                if let ServerEvent::AlertRaised { ref alert } = ev {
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
                    }
                    // Bring window forward on Alert Mode prompt if hidden in tray.
                    if let Some(emb) = self.embedded.as_ref() {
                        if !self.visible {
                            emb.window().set_visible(true);
                            emb.window().focus_window();
                            self.visible = true;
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
                if let Some(emb) = self.embedded.as_mut() {
                    if self.visible {
                        emb.wake();
                    }
                }
            }
            UiUserEvent::Tray(tray_ev) => match tray_ev {
                TrayEvent::ShowWindow => {
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.window().set_visible(true);
                        emb.window().focus_window();
                        self.visible = true;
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
                UiAction::UnlockAdminConsole => match launch_admin_ui_console() {
                    Ok(()) => {
                        let lang = self
                            .state
                            .as_ref()
                            .map(|s| s.current_lang())
                            .unwrap_or(self.initial_lang);
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(ToastConfig {
                                message: tr(lang).toast_launching_admin_console.into(),
                                kind: ToastKind::Info,
                                duration_ms: 3500,
                            });
                            emb.wake();
                        }
                    }
                    Err(err) => {
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(ToastConfig {
                                message: err,
                                kind: ToastKind::Warning,
                                duration_ms: 4500,
                            });
                            emb.wake();
                        }
                    }
                },
                UiAction::InstallManagedProtection => match launch_managed_installer() {
                    Ok(()) => {
                        let lang = self
                            .state
                            .as_ref()
                            .map(|s| s.current_lang())
                            .unwrap_or(self.initial_lang);
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(ToastConfig {
                                message: tr(lang).toast_installing_managed.into(),
                                kind: ToastKind::Info,
                                duration_ms: 4000,
                            });
                            emb.wake();
                        }
                    }
                    Err(err) => {
                        // UAC cancelled: bring back the previous first-run state.
                        if let Some(state) = self.state.as_ref() {
                            state.setup_choice.set(load_setup_choice());
                        }
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(ToastConfig {
                                message: err,
                                kind: ToastKind::Warning,
                                duration_ms: 4500,
                            });
                            emb.wake();
                        }
                    }
                },
                UiAction::SetupChosen(choice) => {
                    let next = match choice {
                        // Not saved: whether Tete is installed is read from where it runs and
                        // from the service, so a cancelled UAC prompt asks again next time.
                        SetupChoice::Install => UiAction::InstallManagedProtection,
                        SetupChoice::Temporary => {
                            save_setup_choice(choice);
                            UiAction::ElevateService
                        }
                    };
                    let _ = self.proxy.send_event(UiUserEvent::UiAction(next));
                }
                UiAction::LanguageChanged(new_lang) => {
                    set_tray_lang(new_lang);
                    save_preferred_lang(new_lang);
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.window().set_title(tr(new_lang).window_title);
                        emb.wake();
                    }
                }
                UiAction::ElevateService => match launch_elevated_service() {
                    Ok(()) => {
                        let lang = self
                            .state
                            .as_ref()
                            .map(|s| s.current_lang())
                            .unwrap_or(self.initial_lang);
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(ToastConfig {
                                message: tr(lang).toast_launching_elevated.into(),
                                kind: ToastKind::Info,
                                duration_ms: 3500,
                            });
                            emb.wake();
                        }
                    }
                    Err(err) => {
                        if let Some(emb) = self.embedded.as_mut() {
                            emb.app_mut().show_toast(ToastConfig {
                                message: err,
                                kind: ToastKind::Warning,
                                duration_ms: 4500,
                            });
                            emb.wake();
                        }
                    }
                },
                UiAction::ShowToast { message, kind } => {
                    if let Some(emb) = self.embedded.as_mut() {
                        emb.app_mut().show_toast(ToastConfig {
                            message,
                            kind,
                            duration_ms: 3500,
                        });
                        emb.wake();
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

        if let Some(emb) = self.embedded.as_mut() {
            let _ = emb.handle_event(&event);
            if emb.take_close_request() {
                event_loop.exit();
            }
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let Some(emb) = self.embedded.as_mut() else {
            return;
        };

        // Drive 60 FPS smooth bandwidth graph ticks ONLY when visible on the Live Monitor tab.
        // When hidden in the System Tray, sleep cleanly at 0% CPU until IPC or tray events arrive.
        let animate_graph = self.visible
            && self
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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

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

    // Keep RefCell import satisfied if needed in future extensions.
    let _ = RefCell::new(());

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
