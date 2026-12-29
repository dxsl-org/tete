//! Windows console color detection layered over `tete_core::banner`.

use std::io::IsTerminal;

pub use tete_core::banner::{render_cli_banner, render_logo_4e, LOGO_4E_PLAIN};

/// Returns `true` when stdout is an interactive terminal, `NO_COLOR` is unset,
/// and Virtual Terminal ANSI escape processing is available.
pub fn stdout_supports_color() -> bool {
    if !std::io::stdout().is_terminal() || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    #[cfg(windows)]
    {
        use windows::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
        };
        unsafe {
            let Ok(handle) = GetStdHandle(STD_OUTPUT_HANDLE) else {
                return false;
            };
            let mut mode = CONSOLE_MODE(0);
            if GetConsoleMode(handle, &mut mode).is_err() {
                return false;
            }
            if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == CONSOLE_MODE(0) {
                return SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING).is_ok();
            }
            true
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
}
