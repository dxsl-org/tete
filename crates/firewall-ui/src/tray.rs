use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc;
use std::sync::OnceLock;
use std::thread::JoinHandle;

use crate::i18n::{tr, Lang};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject, HBITMAP};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu,
    TranslateMessage, CS_HREDRAW, CS_VREDRAW, HICON, ICONINFO, MF_CHECKED, MF_STRING, MSG,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

const WM_TRAY_CALLBACK: u32 = WM_APP + 101;
const WM_TRAY_BALLOON: u32 = WM_APP + 102;
const WM_TRAY_SHUTDOWN: u32 = WM_APP + 103;
const WM_TRAY_REFRESH_TIP: u32 = WM_APP + 104;
const WM_TRAY_REFRESH_STATUS: u32 = WM_APP + 105;
const TRAY_UID: u32 = 0x4C49_504F;
const MAX_BALLOON_QUEUE: usize = 16;

const MENU_OPEN: usize = 1001;
const MENU_ALERT_MODE: usize = 1002;
const MENU_LOCKDOWN: usize = 1003;
const MENU_ELEVATE: usize = 1004;
const MENU_QUIT: usize = 1005;
const MENU_LANG: usize = 1006;
const MENU_UNLOCK_ADMIN: usize = 1007;

static TRAY_LANG: AtomicU8 = AtomicU8::new(0);
static TRAY_MANAGED_LOCK: AtomicBool = AtomicBool::new(false);
static TRAY_WFP_ACTIVE: AtomicBool = AtomicBool::new(false);
static TRAY_ALERT_MODE: AtomicBool = AtomicBool::new(false);
static TRAY_LOCKDOWN: AtomicBool = AtomicBool::new(false);
static TRAY_ICON_RAW: AtomicIsize = AtomicIsize::new(0);
static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static WM_SHOW_EXISTING: AtomicU32 = AtomicU32::new(0);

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

#[derive(Debug, Clone)]
struct BalloonPayload {
    title: String,
    body: String,
    warning: bool,
}

type TrayCallback = Box<dyn Fn(TrayEvent) + Send + Sync>;

static TRAY_TX: OnceLock<std::sync::Mutex<Option<TrayCallback>>> = OnceLock::new();
static BALLOON_QUEUE: OnceLock<std::sync::Mutex<VecDeque<BalloonPayload>>> = OnceLock::new();

pub struct TrayHandle {
    hwnd_raw: isize,
    join: Option<JoinHandle<()>>,
}

impl TrayHandle {
    /// Start the native Win32 `Shell_NotifyIconW` System Tray icon on a lightweight dedicated thread.
    pub fn start(on_event: impl Fn(TrayEvent) + Send + Sync + 'static) -> Option<Self> {
        let slot = TRAY_TX.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(Box::new(on_event));
        }

        let (ready_tx, ready_rx) = mpsc::channel::<Option<isize>>();
        let join = std::thread::Builder::new()
            .name("tete-win32-tray".into())
            .spawn(move || unsafe {
                WM_TASKBAR_CREATED.store(
                    RegisterWindowMessageW(w!("TaskbarCreated")),
                    Ordering::Relaxed,
                );
                WM_SHOW_EXISTING.store(
                    RegisterWindowMessageW(w!("TeteShowExistingWindow")),
                    Ordering::Relaxed,
                );

                let hinstance: HINSTANCE = GetModuleHandleW(PCWSTR::null())
                    .map(|m| HINSTANCE(m.0))
                    .unwrap_or_default();
                let class_name = w!("TeteTrayClass");
                let wc = WNDCLASSW {
                    style: CS_HREDRAW | CS_VREDRAW,
                    lpfnWndProc: Some(tray_wnd_proc),
                    hInstance: hinstance,
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let Ok(hwnd) = CreateWindowExW(
                    Default::default(),
                    class_name,
                    w!("Tete Tray"),
                    WS_OVERLAPPEDWINDOW,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    Some(hinstance),
                    None,
                ) else {
                    let _ = ready_tx.send(None);
                    return;
                };

                let icon = create_shield_icon();
                TRAY_ICON_RAW.store(icon.0 as isize, Ordering::Relaxed);
                add_tray_icon(hwnd, icon);

                let _ = ready_tx.send(Some(hwnd.0 as isize));

                let mut msg = MSG::default();
                loop {
                    let r = GetMessageW(&mut msg, None, 0, 0);
                    if r.0 <= 0 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: TRAY_UID,
                    ..Default::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                TRAY_ICON_RAW.store(0, Ordering::Relaxed);
                if !icon.is_invalid() {
                    let _ = DestroyIcon(icon);
                }
            })
            .ok()?;

        match ready_rx.recv().ok().flatten() {
            Some(hwnd_raw) => Some(Self {
                hwnd_raw,
                join: Some(join),
            }),
            None => {
                let _ = join.join();
                None
            }
        }
    }

    /// Refresh the System Tray tooltip text after a live language switch.
    pub fn refresh_tooltip(&self) {
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = PostMessageW(Some(hwnd), WM_TRAY_REFRESH_TIP, WPARAM(0), LPARAM(0));
        }
    }

    /// Refresh both the System Tray shield icon color and tooltip after protection state changes.
    pub fn refresh_status(&self) {
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = PostMessageW(Some(hwnd), WM_TRAY_REFRESH_STATUS, WPARAM(0), LPARAM(0));
        }
    }

    /// Show a native Windows System Tray balloon/toast notification (100% offline, zero COM/AUMID setup).
    pub fn show_balloon(&self, title: &str, body: &str, warning: bool) {
        let q = BALLOON_QUEUE.get_or_init(|| std::sync::Mutex::new(VecDeque::new()));
        if let Ok(mut guard) = q.lock() {
            while guard.len() >= MAX_BALLOON_QUEUE {
                guard.pop_front();
            }
            guard.push_back(BalloonPayload {
                title: title.to_string(),
                body: body.to_string(),
                warning,
            });
        }
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = PostMessageW(Some(hwnd), WM_TRAY_BALLOON, WPARAM(0), LPARAM(0));
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = PostMessageW(Some(hwnd), WM_TRAY_SHUTDOWN, WPARAM(0), LPARAM(0));
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

unsafe fn add_tray_icon(hwnd: HWND, icon: HICON) {
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_UID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        hIcon: icon,
        ..Default::default()
    };
    write_wide_buf(&mut nid.szTip, tr(current_tray_lang()).tray_tip);
    let _ = Shell_NotifyIconW(NIM_ADD, &nid);
}

fn emit_tray(ev: TrayEvent) {
    if let Some(slot) = TRAY_TX.get() {
        if let Ok(guard) = slot.lock() {
            if let Some(cb) = guard.as_ref() {
                cb(ev);
            }
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_CALLBACK => {
            let code = (lparam.0 as u32) & 0xFFFF;
            match code {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => emit_tray(TrayEvent::ShowWindow),
                WM_RBUTTONUP => show_context_menu(hwnd),
                _ => {}
            }
            LRESULT(0)
        }
        WM_TRAY_BALLOON => {
            if let Some(q) = BALLOON_QUEUE.get() {
                let items: Vec<BalloonPayload> = q
                    .lock()
                    .map(|mut g| g.drain(..).collect())
                    .unwrap_or_default();
                for item in items {
                    let mut nid = NOTIFYICONDATAW {
                        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                        hWnd: hwnd,
                        uID: TRAY_UID,
                        uFlags: NIF_INFO,
                        dwInfoFlags: if item.warning {
                            NIIF_WARNING
                        } else {
                            NIIF_INFO
                        },
                        ..Default::default()
                    };
                    write_wide_buf(&mut nid.szInfoTitle, &item.title);
                    write_wide_buf(&mut nid.szInfo, &item.body);
                    let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                }
            }
            LRESULT(0)
        }
        WM_TRAY_REFRESH_TIP => {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: TRAY_UID,
                uFlags: NIF_TIP,
                ..Default::default()
            };
            write_wide_buf(&mut nid.szTip, &format_status_tooltip());
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
            LRESULT(0)
        }
        WM_TRAY_REFRESH_STATUS => {
            let wfp_on = TRAY_WFP_ACTIVE.load(Ordering::Relaxed);
            let alert_on = TRAY_ALERT_MODE.load(Ordering::Relaxed);
            let lockdown_on = TRAY_LOCKDOWN.load(Ordering::Relaxed);
            let new_icon = create_shield_icon_for_state(wfp_on, alert_on, lockdown_on);
            let old_raw = TRAY_ICON_RAW.swap(new_icon.0 as isize, Ordering::Relaxed);
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: TRAY_UID,
                uFlags: NIF_ICON | NIF_TIP,
                hIcon: new_icon,
                ..Default::default()
            };
            write_wide_buf(&mut nid.szTip, &format_status_tooltip());
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
            if old_raw != 0 {
                let _ = DestroyIcon(HICON(old_raw as *mut _));
            }
            LRESULT(0)
        }
        WM_TRAY_SHUTDOWN => {
            let nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: TRAY_UID,
                ..Default::default()
            };
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xFFFF;
            match id {
                MENU_OPEN => emit_tray(TrayEvent::ShowWindow),
                MENU_ALERT_MODE => emit_tray(TrayEvent::ToggleAlertMode),
                MENU_LOCKDOWN => emit_tray(TrayEvent::ToggleLockdown),
                MENU_LANG => emit_tray(TrayEvent::ToggleLanguage),
                MENU_ELEVATE => emit_tray(TrayEvent::ElevateService),
                MENU_UNLOCK_ADMIN => emit_tray(TrayEvent::UnlockAdmin),
                MENU_QUIT if !is_tray_managed_locked() => {
                    emit_tray(TrayEvent::Quit);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => {
            let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
            if tb_msg != 0 && msg == tb_msg {
                let raw = TRAY_ICON_RAW.load(Ordering::Relaxed);
                if raw != 0 {
                    add_tray_icon(hwnd, HICON(raw as *mut _));
                }
                return LRESULT(0);
            }
            let show_msg = WM_SHOW_EXISTING.load(Ordering::Relaxed);
            if show_msg != 0 && msg == show_msg {
                emit_tray(TrayEvent::ShowWindow);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Ok(menu) = CreatePopupMenu() else {
        return;
    };
    let s = tr(current_tray_lang());
    let managed_locked = is_tray_managed_locked();
    let wfp_active = TRAY_WFP_ACTIVE.load(Ordering::Relaxed);
    let alert_on = TRAY_ALERT_MODE.load(Ordering::Relaxed);
    let lockdown_on = TRAY_LOCKDOWN.load(Ordering::Relaxed);

    let items: Vec<(usize, &str, bool)> = if managed_locked {
        vec![
            (MENU_OPEN, s.tray_menu_open, false),
            (MENU_LANG, s.tray_menu_lang, false),
            (MENU_UNLOCK_ADMIN, s.tray_menu_unlock_admin, false),
        ]
    } else {
        let mut list = vec![
            (MENU_OPEN, s.tray_menu_open, false),
            (MENU_ALERT_MODE, s.tray_menu_alert, alert_on),
            (MENU_LOCKDOWN, s.tray_menu_lockdown, lockdown_on),
            (MENU_LANG, s.tray_menu_lang, false),
        ];
        if !wfp_active {
            list.push((MENU_ELEVATE, s.tray_menu_elevate, false));
        }
        list.push((MENU_QUIT, s.tray_menu_quit, false));
        list
    };
    for (id, label, checked) in items {
        let wide = to_wide(label);
        let flags = if checked {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let _ = AppendMenuW(menu, flags, id, PCWSTR(wide.as_ptr()));
    }

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        Some(0),
        hwnd,
        None,
    );
    // Win32 KB135788: post WM_NULL so menu dismissal triggers immediate task switch.
    let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(menu);
}

fn write_wide_buf(dst: &mut [u16], text: &str) {
    dst.fill(0);
    let max_len = dst.len().saturating_sub(1);
    let mut written = 0usize;
    for ch in text.encode_utf16().take(max_len) {
        dst[written] = ch;
        written += 1;
    }
    // Never terminate on an unpaired UTF-16 high surrogate.
    if written > 0 && (0xD800..=0xDBFF).contains(&dst[written - 1]) {
        dst[written - 1] = 0;
    }
}

fn format_status_tooltip() -> String {
    let lang = current_tray_lang();
    let wfp_on = TRAY_WFP_ACTIVE.load(Ordering::Relaxed);
    let alert_on = TRAY_ALERT_MODE.load(Ordering::Relaxed);
    let lockdown_on = TRAY_LOCKDOWN.load(Ordering::Relaxed);
    let base = tr(lang).tray_tip;
    if lockdown_on {
        format!("{base} — LOCKDOWN")
    } else if !wfp_on {
        format!("{base} — Monitor Mode")
    } else if alert_on {
        format!("{base} — Alert Mode")
    } else {
        base.to_string()
    }
}

/// Procedurally rasterize a crisp 32x32 cyber-shield `HICON` colored by live protection state.
unsafe fn create_shield_icon() -> HICON {
    create_shield_icon_for_state(
        TRAY_WFP_ACTIVE.load(Ordering::Relaxed),
        TRAY_ALERT_MODE.load(Ordering::Relaxed),
        TRAY_LOCKDOWN.load(Ordering::Relaxed),
    )
}

unsafe fn create_shield_icon_for_state(
    wfp_active: bool,
    alert_mode: bool,
    lockdown: bool,
) -> HICON {
    // BGRA colors: Red for Lockdown, Amber for Unprivileged/Alert, Cyan+Emerald for Protected.
    let (border_bgra, core_bgra): ([u8; 4], [u8; 4]) = if lockdown {
        ([113, 113, 248, 255], [113, 113, 248, 255]) // Coral Red (#F87171)
    } else if !wfp_active || alert_mode {
        ([11, 158, 245, 255], [11, 158, 245, 255]) // Amber (#F59E0B)
    } else {
        ([238, 211, 34, 255], [153, 211, 52, 255]) // Cyan (#22D3EE) + Emerald (#34D399)
    };
    let w = 32usize;
    let h = 32usize;
    let mut bgra = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let dx = (x as f32 - 15.5).abs();
            let fy = y as f32 / 31.0;
            // Shield silhouette: wide upper torso tapering cleanly to a pointed base.
            let max_half_w = if fy < 0.12 {
                0.0
            } else if fy < 0.55 {
                12.5
            } else {
                12.5 * (1.0 - (fy - 0.55) / 0.42).max(0.0)
            };
            let idx = (y * w + x) * 4;
            if dx <= max_half_w && (0.12..=0.96).contains(&fy) {
                let border = (max_half_w - dx) < 2.0 || fy < 0.19;
                if border {
                    bgra[idx..idx + 4].copy_from_slice(&border_bgra);
                } else {
                    // Deep Obsidian fill (#0B1324) with status-colored 4E "T" monogram
                    let in_t_bar = (0.26..=0.39).contains(&fy) && dx <= 7.2;
                    let in_t_stem = (0.36..=0.74).contains(&fy) && dx <= 2.4;
                    let inner_core = in_t_bar || in_t_stem;
                    if inner_core {
                        bgra[idx..idx + 4].copy_from_slice(&core_bgra);
                    } else {
                        bgra[idx] = 36;
                        bgra[idx + 1] = 19;
                        bgra[idx + 2] = 11;
                        bgra[idx + 3] = 255;
                    }
                }
            }
        }
    }

    let color_bmp: HBITMAP =
        CreateBitmap(w as i32, h as i32, 1, 32, Some(bgra.as_ptr() as *const _));
    let mask_bytes = vec![0u8; (w * h) / 8];
    let mask_bmp: HBITMAP = CreateBitmap(
        w as i32,
        h as i32,
        1,
        1,
        Some(mask_bytes.as_ptr() as *const _),
    );
    let info = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    let icon = CreateIconIndirect(&info).unwrap_or_default();
    let _ = DeleteObject(color_bmp.into());
    let _ = DeleteObject(mask_bmp.into());
    icon
}
