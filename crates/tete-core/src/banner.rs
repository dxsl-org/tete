//! Shared **4E** ASCII shield-and-`T` brand mark and CLI banner rendering (pure cross-platform).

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

/// Render the 4E shield paired with product name, version, and default Windows tagline.
pub fn render_cli_banner(version: &str, use_color: bool) -> String {
    render_cli_banner_with_subtitle(
        version,
        "User-Mode WFP Firewall & Behavior Monitor",
        use_color,
    )
}

/// Render the 4E shield paired with product name, version, and an OS-specific subtitle.
pub fn render_cli_banner_with_subtitle(version: &str, subtitle: &str, use_color: bool) -> String {
    let logo = render_logo_4e(use_color);
    let mut lines: Vec<String> = logo.lines().map(ToOwned::to_owned).collect();
    let title = if use_color {
        format!("{ANSI_BOLD}Tete Security v{version}{ANSI_RESET}")
    } else {
        format!("Tete Security v{version}")
    };
    if lines.len() >= 4 {
        lines[1].push_str(&format!("   {title}"));
        lines[2].push_str(&format!("   {subtitle}"));
        lines[3].push_str("   100% Offline · Zero Kernel Driver");
    }
    lines.join("\n")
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

        let linux = render_cli_banner_with_subtitle(
            "0.1.3",
            "Linux nftables Firewall & Behavior Monitor",
            false,
        );
        assert!(linux.contains("Tete Security v0.1.3"));
        assert!(linux.contains("Linux nftables Firewall & Behavior Monitor"));
        assert!(colored.contains("Tete Security v0.1.2"));
        assert!(colored.contains(ANSI_BOLD));
        assert!(colored.contains(ANSI_CYAN));
        assert!(colored.contains(ANSI_GREEN));
        assert!(colored.contains(ANSI_RESET));
    }
}
