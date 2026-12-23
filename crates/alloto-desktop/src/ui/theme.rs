//! The desktop palette.
//!
//! The values are the ones alloto.ai uses for its console, in both
//! appearances, so the app and the website look like one product. There is no
//! in-app appearance switch: [`Theme::from_appearance`] follows the operating
//! system window appearance.

use gpui::{FontWeight, Rgba, WindowAppearance, rgb};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub dark: bool,
    pub app_bg: u32,
    pub sidebar_bg: u32,
    pub card: u32,
    /// Hairlines around cards and between rows.
    pub line: u32,
    /// Stronger borders: inputs, checkboxes and outlined buttons.
    pub input_line: u32,
    pub text: u32,
    /// Labels of outlined buttons and other secondary text.
    pub soft: u32,
    pub muted: u32,
    /// Hovered rows and the selected navigation row.
    pub active_bg: u32,
    /// Neutral pills, switch tracks and unavailable buttons.
    pub track: u32,
    /// The raised part of a segmented control.
    pub thumb: u32,
    pub accent: u32,
    pub accent_ink: u32,
    pub accent_hover: u32,
    pub accent_pressed: u32,
    /// Accent-colored text on the page or on a card.
    pub accent_text: u32,
    pub success: u32,
    pub success_bg: u32,
    pub warn: u32,
    pub warn_bg: u32,
    pub danger: u32,
    pub danger_bg: u32,
    pub claude: u32,
    pub brand_ring: u32,
    pub brand_sail: u32,
    pub brand_sail_small: u32,
}

impl Default for Theme {
    fn default() -> Self {
        Self::dark()
    }
}

impl Theme {
    pub const fn light() -> Self {
        Self {
            dark: false,
            app_bg: 0xFFFFFF,
            sidebar_bg: 0xF7F7F8,
            card: 0xFFFFFF,
            line: 0xE6E8EB,
            input_line: 0xD4D7DC,
            text: 0x0A0B0D,
            soft: 0x33383F,
            muted: 0x5C636E,
            active_bg: 0xEBECEF,
            track: 0xE6E8EB,
            thumb: 0xFFFFFF,
            accent: 0xC2410C,
            accent_ink: 0xFFFFFF,
            accent_hover: 0x9A3412,
            accent_pressed: 0x7C2D12,
            accent_text: 0x9A3412,
            success: 0x166534,
            success_bg: 0xDCFCE7,
            warn: 0x9A3412,
            warn_bg: 0xFFEDD5,
            danger: 0xB91C1C,
            danger_bg: 0xFEE2E2,
            claude: 0xC15F3C,
            brand_ring: 0xD4D7DC,
            brand_sail: 0xFF7A4D,
            brand_sail_small: 0x0A0B0D,
        }
    }

    pub const fn dark() -> Self {
        Self {
            dark: true,
            app_bg: 0x0A0B0D,
            sidebar_bg: 0x0A0B0D,
            card: 0x111317,
            line: 0x1C1F24,
            input_line: 0x2A2E35,
            text: 0xE8EAED,
            soft: 0xC9CED6,
            muted: 0x9AA1AB,
            active_bg: 0x17191E,
            track: 0x23262C,
            thumb: 0x23262C,
            accent: 0xFF7A4D,
            accent_ink: 0x1A0D07,
            accent_hover: 0xFF9B7A,
            accent_pressed: 0xE8663A,
            accent_text: 0xFF9B7A,
            success: 0x4ADE80,
            success_bg: 0x10291B,
            warn: 0xFFB08E,
            warn_bg: 0x2A1D16,
            danger: 0xFF8A8A,
            danger_bg: 0x2C1517,
            claude: 0xD97757,
            brand_ring: 0x2A2E35,
            brand_sail: 0xFF7A4D,
            brand_sail_small: 0xE8EAED,
        }
    }

    pub fn from_appearance(appearance: WindowAppearance) -> Self {
        match appearance {
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::light(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::dark(),
        }
    }

    /// The translucent halo behind a focused input.
    pub fn focus_halo(self) -> Rgba {
        color(self.accent).opacity(if self.dark { 0.28 } else { 0.18 })
    }
}

pub fn color(value: u32) -> Rgba {
    rgb(value)
}

pub const WEIGHT_REGULAR: FontWeight = FontWeight(400.0);
pub const WEIGHT_MEDIUM: FontWeight = FontWeight(500.0);
pub const WEIGHT_SEMIBOLD: FontWeight = FontWeight(600.0);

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

    fn assert_contrast(theme: Theme, label: &str, fg: u32, bg: u32) {
        let ratio = contrast(fg, bg);
        assert!(
            ratio >= 4.5,
            "{} {label}: #{fg:06X} on #{bg:06X} is {ratio:.3}:1, expected >= 4.5:1",
            if theme.dark { "dark" } else { "light" }
        );
    }

    #[test]
    fn the_palette_is_the_one_the_website_uses() {
        let dark = Theme::dark();
        assert_eq!(
            [
                dark.app_bg,
                dark.card,
                dark.line,
                dark.input_line,
                dark.text,
                dark.muted,
                dark.accent,
                dark.accent_ink,
                dark.accent_hover
            ],
            [
                0x0A0B0D, 0x111317, 0x1C1F24, 0x2A2E35, 0xE8EAED, 0x9AA1AB, 0xFF7A4D, 0x1A0D07,
                0xFF9B7A
            ]
        );
        let light = Theme::light();
        assert_eq!(
            [
                light.app_bg,
                light.line,
                light.input_line,
                light.text,
                light.muted,
                light.accent,
                light.accent_ink,
                light.accent_hover
            ],
            [
                0xFFFFFF, 0xE6E8EB, 0xD4D7DC, 0x0A0B0D, 0x5C636E, 0xC2410C, 0xFFFFFF, 0x9A3412
            ]
        );
    }

    #[test]
    fn text_clears_contrast_on_every_surface_it_is_painted_on() {
        for theme in [Theme::light(), Theme::dark()] {
            for bg in [
                theme.app_bg,
                theme.sidebar_bg,
                theme.card,
                theme.active_bg,
                theme.track,
                theme.thumb,
            ] {
                assert_contrast(theme, "body", theme.text, bg);
                assert_contrast(theme, "soft", theme.soft, bg);
                assert_contrast(theme, "muted", theme.muted, bg);
            }
            for bg in [theme.app_bg, theme.card] {
                assert_contrast(theme, "accent text", theme.accent_text, bg);
                assert_contrast(theme, "success", theme.success, bg);
                assert_contrast(theme, "warning", theme.warn, bg);
                assert_contrast(theme, "error", theme.danger, bg);
            }
        }
    }

    #[test]
    fn pills_and_primary_buttons_clear_contrast() {
        for theme in [Theme::light(), Theme::dark()] {
            assert_contrast(theme, "success pill", theme.success, theme.success_bg);
            assert_contrast(theme, "warning pill", theme.warn, theme.warn_bg);
            assert_contrast(theme, "error pill", theme.danger, theme.danger_bg);
            for bg in [theme.accent, theme.accent_hover, theme.accent_pressed] {
                assert_contrast(theme, "primary button", theme.accent_ink, bg);
            }
        }
    }
}
