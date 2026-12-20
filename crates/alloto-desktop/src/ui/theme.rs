//! The desktop palette.
//!
//! Light and dark values come from the approved design table. There is no
//! in-app appearance switch: [`Theme::from_appearance`] follows the operating
//! system window appearance.
//!
//! `ACCENT_INK_PRESSED` is a pressed-only dark ink. On the dark pressed accent
//! (`#C9674A`), the normal accent ink (`#1F1E1D`) measures 4.377:1; `#171615`
//! measures 4.75:1. Both pairs are covered by the tests below.

use gpui::{FontWeight, Rgba, WindowAppearance, rgb};

pub const LIGHT_APP_BG: u32 = 0xFAF9F5;
pub const LIGHT_SIDEBAR_BG: u32 = 0xF2F0E8;
pub const LIGHT_CARD: u32 = 0xFFFFFF;
pub const LIGHT_LINE: u32 = 0xE6E3D8;
pub const LIGHT_INPUT_LINE: u32 = 0xD9D5C6;
pub const LIGHT_TEXT: u32 = 0x2B2A25;
pub const LIGHT_MUTED: u32 = 0x6B675A;
pub const LIGHT_ACTIVE_BG: u32 = 0xE9E6DA;
pub const LIGHT_SELECTED_ROW: u32 = 0xF6F3EA;
pub const LIGHT_ACCENT: u32 = 0xB3563A;
pub const LIGHT_ACCENT_INK: u32 = 0xFFFFFF;
pub const LIGHT_ACCENT_HOVER: u32 = 0xA04A30;
pub const LIGHT_ACCENT_PRESSED: u32 = 0x8C3F27;
pub const LIGHT_SUCCESS: u32 = 0x3F7A4E;
pub const LIGHT_WARN: u32 = 0x8F6410;
pub const LIGHT_DANGER: u32 = 0xB3412E;
pub const LIGHT_DISABLED_BG: u32 = 0xE6E3D8;
pub const LIGHT_DISABLED_TEXT: u32 = 0x8F8B7C;

pub const DARK_APP_BG: u32 = 0x262624;
pub const DARK_SIDEBAR_BG: u32 = 0x1F1E1D;
pub const DARK_CARD: u32 = 0x30302E;
pub const DARK_LINE: u32 = 0x403F3B;
pub const DARK_INPUT_LINE: u32 = 0x4A4945;
pub const DARK_TEXT: u32 = 0xF3F2EC;
pub const DARK_MUTED: u32 = 0xB4B1A4;
pub const DARK_ACTIVE_BG: u32 = 0x33322F;
pub const DARK_SELECTED_ROW: u32 = 0x2C2B29;
pub const DARK_ACCENT: u32 = 0xD97757;
pub const DARK_ACCENT_INK: u32 = 0x1F1E1D;
pub const DARK_ACCENT_HOVER: u32 = 0xE48866;
pub const DARK_ACCENT_PRESSED: u32 = 0xC9674A;
pub const DARK_ACCENT_INK_PRESSED: u32 = 0x171615;
pub const DARK_SUCCESS: u32 = 0x8FC59B;
pub const DARK_WARN: u32 = 0xE3B65C;
pub const DARK_DANGER: u32 = 0xF09A86;
pub const DARK_DISABLED_BG: u32 = 0x403F3B;
pub const DARK_DISABLED_TEXT: u32 = 0x8A877C;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub dark: bool,
    pub app_bg: u32,
    pub sidebar_bg: u32,
    pub card: u32,
    pub line: u32,
    pub input_line: u32,
    pub text: u32,
    pub muted: u32,
    pub active_bg: u32,
    pub selected_row: u32,
    pub accent: u32,
    pub accent_ink: u32,
    pub accent_hover: u32,
    pub accent_pressed: u32,
    pub accent_ink_pressed: u32,
    /// Accent-colored text on cards. The dark accent itself is 4.24:1 on the
    /// dark card, so links use the hover value (`#E48866`, 5.05:1) instead.
    pub accent_text: u32,
    pub success: u32,
    pub warn: u32,
    pub danger: u32,
    pub disabled_bg: u32,
    pub disabled_text: u32,
}

impl Default for Theme {
    fn default() -> Self {
        Self::light()
    }
}

impl Theme {
    pub const fn light() -> Self {
        Self {
            dark: false,
            app_bg: LIGHT_APP_BG,
            sidebar_bg: LIGHT_SIDEBAR_BG,
            card: LIGHT_CARD,
            line: LIGHT_LINE,
            input_line: LIGHT_INPUT_LINE,
            text: LIGHT_TEXT,
            muted: LIGHT_MUTED,
            active_bg: LIGHT_ACTIVE_BG,
            selected_row: LIGHT_SELECTED_ROW,
            accent: LIGHT_ACCENT,
            accent_ink: LIGHT_ACCENT_INK,
            accent_hover: LIGHT_ACCENT_HOVER,
            accent_pressed: LIGHT_ACCENT_PRESSED,
            accent_ink_pressed: LIGHT_ACCENT_INK,
            accent_text: LIGHT_ACCENT,
            success: LIGHT_SUCCESS,
            warn: LIGHT_WARN,
            danger: LIGHT_DANGER,
            disabled_bg: LIGHT_DISABLED_BG,
            disabled_text: LIGHT_DISABLED_TEXT,
        }
    }

    pub const fn dark() -> Self {
        Self {
            dark: true,
            app_bg: DARK_APP_BG,
            sidebar_bg: DARK_SIDEBAR_BG,
            card: DARK_CARD,
            line: DARK_LINE,
            input_line: DARK_INPUT_LINE,
            text: DARK_TEXT,
            muted: DARK_MUTED,
            active_bg: DARK_ACTIVE_BG,
            selected_row: DARK_SELECTED_ROW,
            accent: DARK_ACCENT,
            accent_ink: DARK_ACCENT_INK,
            accent_hover: DARK_ACCENT_HOVER,
            accent_pressed: DARK_ACCENT_PRESSED,
            accent_ink_pressed: DARK_ACCENT_INK_PRESSED,
            accent_text: DARK_ACCENT_HOVER,
            success: DARK_SUCCESS,
            warn: DARK_WARN,
            danger: DARK_DANGER,
            disabled_bg: DARK_DISABLED_BG,
            disabled_text: DARK_DISABLED_TEXT,
        }
    }

    pub fn from_appearance(appearance: WindowAppearance) -> Self {
        match appearance {
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::light(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::dark(),
        }
    }

    /// Foreground/background pair for the primary button. Pressed uses its own
    /// dark ink so the darkest pressed accent still clears 4.5:1.
    pub fn primary_button_colors(self, state: ButtonState) -> (u32, u32) {
        match state {
            ButtonState::Default => (self.accent_ink, self.accent),
            ButtonState::Hover => (self.accent_ink, self.accent_hover),
            ButtonState::Pressed => (self.accent_ink_pressed, self.accent_pressed),
        }
    }

    /// The translucent halo behind a focused input.
    pub fn focus_halo(self) -> Rgba {
        color(self.accent).opacity(0.14)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonState {
    Default,
    Hover,
    Pressed,
}

pub fn color(value: u32) -> Rgba {
    rgb(value)
}

pub const WEIGHT_REGULAR: FontWeight = FontWeight(400.0);
pub const WEIGHT_MEDIUM: FontWeight = FontWeight(500.0);
pub const WEIGHT_SEMIBOLD: FontWeight = FontWeight(600.0);
pub const WEIGHT_BOLD: FontWeight = FontWeight(700.0);

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(value: u8) -> f64 {
        let value = f64::from(value) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    }

    fn luminance(hex: u32) -> f64 {
        let [_, r, g, b] = hex.to_be_bytes();
        0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    }

    fn contrast(a: u32, b: u32) -> f64 {
        let (lighter, darker) = {
            let (la, lb) = (luminance(a), luminance(b));
            if la >= lb { (la, lb) } else { (lb, la) }
        };
        (lighter + 0.05) / (darker + 0.05)
    }

    fn assert_contrast(label: &str, fg: u32, bg: u32) {
        let ratio = contrast(fg, bg);
        assert!(
            ratio >= 4.5,
            "{label}: #{fg:06X} on #{bg:06X} is {ratio:.3}:1, expected >= 4.5:1"
        );
    }

    #[test]
    fn light_palette_matches_the_approved_table() {
        let theme = Theme::light();
        assert_eq!(theme.app_bg, 0xFAF9F5);
        assert_eq!(theme.sidebar_bg, 0xF2F0E8);
        assert_eq!(theme.card, 0xFFFFFF);
        assert_eq!(theme.line, 0xE6E3D8);
        assert_eq!(theme.input_line, 0xD9D5C6);
        assert_eq!(theme.text, 0x2B2A25);
        assert_eq!(theme.muted, 0x6B675A);
        assert_eq!(theme.active_bg, 0xE9E6DA);
        assert_eq!(theme.selected_row, 0xF6F3EA);
        assert_eq!(theme.accent, 0xB3563A);
        assert_eq!(theme.accent_ink, 0xFFFFFF);
        assert_eq!(theme.accent_hover, 0xA04A30);
        assert_eq!(theme.accent_pressed, 0x8C3F27);
        assert_eq!(theme.success, 0x3F7A4E);
        assert_eq!(theme.warn, 0x8F6410);
        assert_eq!(theme.danger, 0xB3412E);
    }

    #[test]
    fn dark_palette_matches_the_approved_table() {
        let theme = Theme::dark();
        assert_eq!(theme.app_bg, 0x262624);
        assert_eq!(theme.sidebar_bg, 0x1F1E1D);
        assert_eq!(theme.card, 0x30302E);
        assert_eq!(theme.line, 0x403F3B);
        assert_eq!(theme.input_line, 0x4A4945);
        assert_eq!(theme.text, 0xF3F2EC);
        assert_eq!(theme.muted, 0xB4B1A4);
        assert_eq!(theme.active_bg, 0x33322F);
        assert_eq!(theme.selected_row, 0x2C2B29);
        assert_eq!(theme.accent, 0xD97757);
        assert_eq!(theme.accent_ink, 0x1F1E1D);
        assert_eq!(theme.accent_hover, 0xE48866);
        assert_eq!(theme.accent_pressed, 0xC9674A);
        assert_eq!(theme.accent_ink_pressed, 0x171615);
        assert_eq!(theme.success, 0x8FC59B);
        assert_eq!(theme.warn, 0xE3B65C);
        assert_eq!(theme.danger, 0xF09A86);
    }

    #[test]
    fn body_and_muted_text_clear_contrast_in_both_themes() {
        for theme in [Theme::light(), Theme::dark()] {
            let label = if theme.dark { "dark" } else { "light" };
            for bg in [
                theme.app_bg,
                theme.sidebar_bg,
                theme.card,
                theme.selected_row,
                theme.active_bg,
            ] {
                assert_contrast(&format!("{label} body"), theme.text, bg);
                assert_contrast(&format!("{label} muted"), theme.muted, bg);
            }
        }
    }

    #[test]
    fn status_text_clears_contrast_in_both_themes() {
        for theme in [Theme::light(), Theme::dark()] {
            let label = if theme.dark { "dark" } else { "light" };
            for bg in [theme.app_bg, theme.card, theme.selected_row] {
                assert_contrast(&format!("{label} success"), theme.success, bg);
                assert_contrast(&format!("{label} warning"), theme.warn, bg);
                assert_contrast(&format!("{label} error"), theme.danger, bg);
            }
        }
    }

    #[test]
    fn accent_ink_clears_contrast_on_every_primary_button_state() {
        for theme in [Theme::light(), Theme::dark()] {
            let label = if theme.dark { "dark" } else { "light" };
            for state in [
                ButtonState::Default,
                ButtonState::Hover,
                ButtonState::Pressed,
            ] {
                let (ink, bg) = theme.primary_button_colors(state);
                assert_contrast(&format!("{label} primary {state:?} ink"), ink, bg);
            }
        }
    }

    #[test]
    fn dark_pressed_ink_is_darker_than_default_ink() {
        let theme = Theme::dark();
        assert_eq!(theme.accent_ink, 0x1F1E1D);
        assert_eq!(theme.accent_ink_pressed, 0x171615);
        assert!(
            contrast(theme.accent_ink_pressed, theme.accent_pressed)
                > contrast(theme.accent_ink, theme.accent_pressed)
        );
    }

    #[test]
    fn accent_links_clear_contrast_on_cards() {
        for theme in [Theme::light(), Theme::dark()] {
            let label = if theme.dark { "dark" } else { "light" };
            assert_contrast(
                &format!("{label} accent link on card"),
                theme.accent_text,
                theme.card,
            );
            assert_contrast(
                &format!("{label} accent link on app bg"),
                theme.accent_text,
                theme.app_bg,
            );
        }
    }
}
