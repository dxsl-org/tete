use lipos::prelude::*;
use lipos::theme::SystemPalette;

/// High-contrast cyber-minimalist dark palette inspired by GlassWire,
/// rendered natively by Lipos CPU canvas.
pub mod palette {
    use lipos::render::Color;

    pub const BG_WINDOW: Color = Color::rgb(11, 15, 23); // #0B0F17
    pub const BG_SURFACE: Color = Color::rgb(17, 24, 39); // #111827
    pub const BG_ELEVATED: Color = Color::rgb(26, 35, 51); // #1A2333
    pub const BG_PLOT: Color = Color::rgb(9, 13, 21); // #090D15
    pub const BORDER_SUBTLE: Color = Color::rgb(36, 48, 71); // #243047
    pub const GRID_LINE: Color = Color::rgb(28, 38, 56);

    pub const TEXT_PRIMARY: Color = Color::rgb(241, 245, 249); // #F1F5F9
    pub const TEXT_SECONDARY: Color = Color::rgb(148, 163, 184); // #94A3B8
    pub const TEXT_MUTED: Color = Color::rgb(100, 116, 139); // #64748B

    pub const CYAN_RX: Color = Color::rgb(34, 211, 238); // #22D3EE Download
    pub const CYAN_RX_FILL: Color = Color::rgba(6, 182, 212, 42);
    pub const EMERALD_TX: Color = Color::rgb(52, 211, 153); // #34D399 Upload / Allowed
    pub const EMERALD_TX_FILL: Color = Color::rgba(16, 185, 129, 38);
    pub const CORAL_BLOCK: Color = Color::rgb(248, 113, 113); // #F87171 Blocked
    pub const CORAL_BG: Color = Color::rgb(69, 20, 26);
    pub const EMERALD_BG: Color = Color::rgb(14, 54, 42);
    pub const AMBER_ALERT: Color = Color::rgb(251, 191, 36); // #FBBF24 Alert Mode
    pub const AMBER_BG: Color = Color::rgb(66, 42, 12);
}

/// Apply our dark Lipos design system and register Inter + JetBrains Mono fonts.
pub fn configure_app_theme(app: &mut App) {
    app.set_design(&lipos_designs::CELLOS);
    app.follow_palette(Value::constant(SystemPalette::Dark));
    app.set_font(lipos_fonts::INTER_REGULAR, 14.0);
    app.register_font("mono", lipos_fonts::JETBRAINS_MONO_REGULAR);
    app.register_font("mono-bold", lipos_fonts::JETBRAINS_MONO_BOLD);
}
