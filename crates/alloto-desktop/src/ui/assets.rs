//! Embedded UI assets shared by the production binary, the preview example,
//! and the headless harness.
//!
//! Everything is compiled into the executable: the bundled Source Serif 4
//! variable font, the 24px icon set, and the official client marks. No runtime
//! file lookup or download is involved, so the same asset paths work in a
//! packaged app and in a `cargo test` build.

use std::borrow::Cow;

use gpui::{App, AssetSource, Result, SharedString};

/// Family name of the bundled serif face. Titles fall back to the platform
/// serif when registration fails.
pub const SERIF_FAMILY: &str = "Source Serif 4";
pub const FONT_PATH: &str = "fonts/SourceSerif4-Variable.ttf";

pub const ICON_CONNECT: &str = "icons/connect.svg";
pub const ICON_CLIENTS: &str = "icons/clients.svg";
pub const ICON_RESULTS: &str = "icons/results.svg";
pub const ICON_STEPS: &str = "icons/steps.svg";
pub const ICON_SETTINGS: &str = "icons/settings.svg";
pub const ICON_KEY: &str = "icons/key.svg";
pub const ICON_LOCK: &str = "icons/lock.svg";
pub const ICON_EXTERNAL: &str = "icons/external.svg";
pub const ICON_ARROW_RIGHT: &str = "icons/arrow-right.svg";
pub const ICON_ARROW_LEFT: &str = "icons/arrow-left.svg";
pub const ICON_BOLT: &str = "icons/bolt.svg";
pub const ICON_PENCIL: &str = "icons/pencil.svg";
pub const ICON_CHECK: &str = "icons/check.svg";
pub const ICON_CHECK_CIRCLE: &str = "icons/check-circle.svg";
pub const ICON_X_CIRCLE: &str = "icons/x-circle.svg";
pub const ICON_WARNING: &str = "icons/warning.svg";
pub const ICON_COPY: &str = "icons/copy.svg";
pub const ICON_EYE: &str = "icons/eye.svg";
pub const ICON_UNDO: &str = "icons/undo.svg";
pub const ICON_RESTART: &str = "icons/restart.svg";
pub const ICON_REFRESH: &str = "icons/refresh.svg";
pub const ICON_GLOBE: &str = "icons/globe.svg";
pub const ICON_BOX: &str = "icons/box.svg";
pub const ICON_INFO: &str = "icons/info.svg";
pub const ICON_CHEVRON_DOWN: &str = "icons/chevron-down.svg";
pub const ICON_SPINNER: &str = "icons/spinner.svg";
pub const ICON_PROGRESS: &str = "icons/progress.svg";

pub const LOGO_CLAUDE: &str = "logos/claude.svg";
pub const LOGO_OPENAI: &str = "logos/openai.svg";
pub const LOGO_OPENCODE: &str = "logos/opencode.svg";
pub const LOGO_OPENCLAW: &str = "logos/openclaw.svg";
pub const LOGO_TENCENT: &str = "logos/tencent.svg";

const ICONS: &[&str] = &[
    ICON_CONNECT,
    ICON_CLIENTS,
    ICON_RESULTS,
    ICON_STEPS,
    ICON_SETTINGS,
    ICON_KEY,
    ICON_LOCK,
    ICON_EXTERNAL,
    ICON_ARROW_RIGHT,
    ICON_ARROW_LEFT,
    ICON_BOLT,
    ICON_PENCIL,
    ICON_CHECK,
    ICON_CHECK_CIRCLE,
    ICON_X_CIRCLE,
    ICON_WARNING,
    ICON_COPY,
    ICON_EYE,
    ICON_UNDO,
    ICON_RESTART,
    ICON_REFRESH,
    ICON_GLOBE,
    ICON_BOX,
    ICON_INFO,
    ICON_CHEVRON_DOWN,
    ICON_SPINNER,
    ICON_PROGRESS,
];

const LOGOS: &[&str] = &[
    LOGO_CLAUDE,
    LOGO_OPENAI,
    LOGO_OPENCODE,
    LOGO_OPENCLAW,
    LOGO_TENCENT,
];
const FONT_FILES: &[&str] = &[FONT_PATH, "fonts/OFL.txt"];

/// The bundled mark for a client, if an official asset is available. Clients
/// without one use a two-letter placeholder square (see `app.rs`).
pub fn logo_path(client_id: &str) -> Option<&'static str> {
    match client_id {
        "claude-code" | "claude-desktop" => Some(LOGO_CLAUDE),
        "codex" => Some(LOGO_OPENAI),
        "opencode" => Some(LOGO_OPENCODE),
        "openclaw" => Some(LOGO_OPENCLAW),
        "codebuddy" | "workbuddy" => Some(LOGO_TENCENT),
        _ => None,
    }
}

pub struct UiAssets;

impl AssetSource for UiAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let bytes: &'static [u8] = match path {
            ICON_CONNECT => include_bytes!("../../assets/icons/connect.svg"),
            ICON_CLIENTS => include_bytes!("../../assets/icons/clients.svg"),
            ICON_RESULTS => include_bytes!("../../assets/icons/results.svg"),
            ICON_STEPS => include_bytes!("../../assets/icons/steps.svg"),
            ICON_SETTINGS => include_bytes!("../../assets/icons/settings.svg"),
            ICON_KEY => include_bytes!("../../assets/icons/key.svg"),
            ICON_LOCK => include_bytes!("../../assets/icons/lock.svg"),
            ICON_EXTERNAL => include_bytes!("../../assets/icons/external.svg"),
            ICON_ARROW_RIGHT => include_bytes!("../../assets/icons/arrow-right.svg"),
            ICON_ARROW_LEFT => include_bytes!("../../assets/icons/arrow-left.svg"),
            ICON_BOLT => include_bytes!("../../assets/icons/bolt.svg"),
            ICON_PENCIL => include_bytes!("../../assets/icons/pencil.svg"),
            ICON_CHECK => include_bytes!("../../assets/icons/check.svg"),
            ICON_CHECK_CIRCLE => include_bytes!("../../assets/icons/check-circle.svg"),
            ICON_X_CIRCLE => include_bytes!("../../assets/icons/x-circle.svg"),
            ICON_WARNING => include_bytes!("../../assets/icons/warning.svg"),
            ICON_COPY => include_bytes!("../../assets/icons/copy.svg"),
            ICON_EYE => include_bytes!("../../assets/icons/eye.svg"),
            ICON_UNDO => include_bytes!("../../assets/icons/undo.svg"),
            ICON_RESTART => include_bytes!("../../assets/icons/restart.svg"),
            ICON_REFRESH => include_bytes!("../../assets/icons/refresh.svg"),
            ICON_GLOBE => include_bytes!("../../assets/icons/globe.svg"),
            ICON_BOX => include_bytes!("../../assets/icons/box.svg"),
            ICON_INFO => include_bytes!("../../assets/icons/info.svg"),
            ICON_CHEVRON_DOWN => include_bytes!("../../assets/icons/chevron-down.svg"),
            ICON_SPINNER => include_bytes!("../../assets/icons/spinner.svg"),
            ICON_PROGRESS => include_bytes!("../../assets/icons/progress.svg"),
            LOGO_CLAUDE => include_bytes!("../../assets/logos/claude.svg"),
            LOGO_OPENAI => include_bytes!("../../assets/logos/openai.svg"),
            LOGO_OPENCODE => include_bytes!("../../assets/logos/opencode.svg"),
            LOGO_OPENCLAW => include_bytes!("../../assets/logos/openclaw.svg"),
            LOGO_TENCENT => include_bytes!("../../assets/logos/tencent.svg"),
            FONT_PATH => include_bytes!("../../assets/fonts/SourceSerif4-Variable.ttf"),
            "fonts/OFL.txt" => include_bytes!("../../assets/fonts/OFL.txt"),
            _ => return Ok(None),
        };
        Ok(Some(Cow::Borrowed(bytes)))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let names = match path.trim_end_matches('/') {
            "" => ICONS
                .iter()
                .chain(LOGOS)
                .chain(FONT_FILES)
                .copied()
                .collect(),
            "icons" => ICONS.to_vec(),
            "logos" => LOGOS.to_vec(),
            "fonts" => FONT_FILES.to_vec(),
            _ => Vec::new(),
        };
        Ok(names.into_iter().map(SharedString::from).collect())
    }
}

/// Register the bundled serif face with the app text system. Returns `false`
/// when the platform rejects the font; the UI then keeps its system-serif
/// fallback instead of failing to start.
pub fn install_fonts(cx: &mut App) -> bool {
    let Some(font) = UiAssets.load(FONT_PATH).ok().flatten() else {
        return false;
    };
    if cx.text_system().add_fonts(vec![font]).is_err() {
        return false;
    }
    cx.text_system()
        .all_font_names()
        .iter()
        .any(|name| name == SERIF_FAMILY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_asset_loads() {
        let source = UiAssets;
        for path in ICONS.iter().chain(LOGOS).chain(FONT_FILES) {
            let loaded = source.load(path).expect("asset source read").is_some();
            assert!(loaded, "{path} must be embedded");
        }
    }

    #[test]
    fn unknown_assets_are_not_silently_faked() {
        assert!(UiAssets.load("icons/missing.svg").unwrap().is_none());
    }

    #[test]
    fn bundled_font_is_true_type_data() {
        let bytes = UiAssets.load(FONT_PATH).unwrap().unwrap();
        assert!(
            bytes.starts_with(&[0x00, 0x01, 0x00, 0x00]) || bytes.starts_with(b"OTTO"),
            "bundled font must be an OpenType/TrueType file"
        );
        assert!(bytes.len() > 100_000, "font data is suspiciously small");
    }

    #[test]
    fn logo_assets_are_svg_documents() {
        for path in LOGOS {
            let bytes = UiAssets.load(path).unwrap().unwrap();
            let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
            assert!(text.contains("<svg"), "{path} must be SVG");
        }
    }
}
