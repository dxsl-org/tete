//! Shared **4E** ASCII shield-and-`T` brand mark and CLI banner rendering.
//!
//! Uses monochrome plain text for Markdown/logs/`NO_COLOR`/redirected output, and
//! ANSI 16-color codes (Cyan border + Green/Emerald `T` core) on interactive VT-capable
//! terminals so the emblem remains legible on both light and dark themes.

use std::io::IsTerminal;

/// Canonical 8-line plain monochrome **4E** shield-and-`T` emblem.
pub const LOGO_4E_PLAIN: &str = "\
\x20  ▄▄███████▄▄
\x20▄█▀▀       ▀▀█▄
\x20██  ███████  ██
\x20██    ███    ██
\x20 ▀█▄  ███  ▄█▀
\x20   ▀█▄ ▀ ▄█▀
\x20     ▀███▀
\x20       ▀";

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_CYAN: &str = "\x1b[36m";
const ANSI_GREEN: &str = "\x1b[32m";

/// Render the 8-line 4E shield emblem in plain monochrome or ANSI Cyan + Emerald.
pub fn render_logo_4e(use_color: bool) -> String {
    if !use_color {
        return LOGO_4E_PLAIN.to_string();
    }
    let c = ANSI_CYAN;
    let g = ANSI_GREEN;
    let r = ANSI_RESET;
    [
        format!("{c}   ▄▄███████▄▄{r}"),
        format!("{c} ▄█▀▀       ▀▀█▄{r}"),
        format!("{c} ██  {g}███████{c}  ██{r}"),
        format!("{c} ██    {g}███{c}    ██{r}"),
        format!("{c}  ▀█▄  {g}███{c}  ▄█▀{r}"),
        format!("{c}    ▀█▄ {g}▀{c} ▄█▀{r}"),
        format!("{c}      ▀███▀{r}"),
        format!("{c}        ▀{r}"),
    ]
    .join("\n")
}

/// Render the 4E shield paired with product name, version, and tagline for CLI output.
pub fn render_cli_banner(version: &str, use_color: bool) -> String {
    let logo = render_logo_4e(use_color);
    let mut lines: Vec<String> = logo.lines().map(ToOwned::to_owned).collect();
    let title = if use_color {
        format!("{ANSI_BOLD}Tete Security v{version}{ANSI_RESET}")
    } else {
        format!("Tete Security v{version}")
    };
    if lines.len() >= 4 {
        lines[1].push_str(&format!("   {title}"));
        lines[2].push_str("   User-Mode WFP Firewall & Behavior Monitor");
        lines[3].push_str("   100% Offline · Zero Kernel Driver");
    }
    lines.join("\n")
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_plain_has_8_lines_and_no_ansi() {
        let lines: Vec<&str> = LOGO_4E_PLAIN.lines().collect();
        assert_eq!(lines.len(), 8);
        assert!(!LOGO_4E_PLAIN.contains("\x1b["));
        assert_eq!(render_logo_4e(false), LOGO_4E_PLAIN);
    }

    #[test]
    fn logo_colored_contains_cyan_and_emerald_and_resets() {
        let colored = render_logo_4e(true);
        let lines: Vec<&str> = colored.lines().collect();
        assert_eq!(lines.len(), 8);
        assert!(colored.contains(ANSI_CYAN));
        assert!(colored.contains(ANSI_GREEN));
        assert!(colored.contains(ANSI_RESET));
        assert!(lines.iter().all(|l| l.ends_with(ANSI_RESET)));
    }

    #[test]
    fn cli_banner_includes_version_in_plain_and_colored_modes() {
        let plain = render_cli_banner("0.1.2", false);
        assert_eq!(plain.lines().count(), 8);
        assert!(plain.contains("Tete Security v0.1.2"));
        assert!(plain.contains("User-Mode WFP Firewall & Behavior Monitor"));
        assert!(plain.contains("100% Offline · Zero Kernel Driver"));
        assert!(!plain.contains("\x1b["));

        let colored = render_cli_banner("0.1.2", true);
        assert_eq!(colored.lines().count(), 8);
        assert!(colored.contains("Tete Security v0.1.2"));
        assert!(colored.contains(ANSI_BOLD));
        assert!(colored.contains(ANSI_CYAN));
        assert!(colored.contains(ANSI_GREEN));
        assert!(colored.contains(ANSI_RESET));
    }
}
