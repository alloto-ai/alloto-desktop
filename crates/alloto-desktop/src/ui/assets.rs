//! Embedded UI assets shared by the production binary, the preview example,
//! and the headless harness.
//!
//! Everything is compiled into the executable: the Geist fonts the website
//! uses, the 24px icon set, the Alloto mark, and the client marks. No runtime
//! file lookup or download is involved, so the same asset paths work in a
//! packaged app and in a `cargo test` build.

use std::borrow::Cow;

use gpui::{App, AssetSource, Result, SharedString};

/// Family names of the bundled faces. Text falls back to the platform faces
/// when registration fails, and always for Chinese.
pub const SANS_FAMILY: &str = "Geist";
pub const MONO_FAMILY: &str = "Geist Mono";

/// The mark is three single-color shapes, because GPUI tints a whole SVG.
pub const BRAND_RING: &str = "brand/ring.svg";
pub const BRAND_SAIL: &str = "brand/sail.svg";
pub const BRAND_SAIL_SMALL: &str = "brand/sail-small.svg";

pub const ICON_CLIENTS: &str = "icons/clients.svg";
pub const ICON_MODELS: &str = "icons/models.svg";
pub const ICON_FIND: &str = "icons/find.svg";
pub const ICON_SETTINGS: &str = "icons/settings.svg";
pub const ICON_KEY: &str = "icons/key.svg";
pub const ICON_LOCK: &str = "icons/lock.svg";
pub const ICON_EXTERNAL: &str = "icons/external.svg";
pub const ICON_ARROW_LEFT: &str = "icons/arrow-left.svg";
pub const ICON_CHECK: &str = "icons/check.svg";
pub const ICON_CHECK_CIRCLE: &str = "icons/check-circle.svg";
pub const ICON_X_CIRCLE: &str = "icons/x-circle.svg";
pub const ICON_WARNING: &str = "icons/warning.svg";
pub const ICON_COPY: &str = "icons/copy.svg";
pub const ICON_UNDO: &str = "icons/undo.svg";
pub const ICON_REFRESH: &str = "icons/refresh.svg";
pub const ICON_INFO: &str = "icons/info.svg";
pub const ICON_GLOBE: &str = "icons/globe.svg";
pub const ICON_CHEVRON_DOWN: &str = "icons/chevron-down.svg";
pub const ICON_SPINNER: &str = "icons/spinner.svg";

pub const LOGO_CLAUDE: &str = "logos/claude.svg";
pub const LOGO_CLAUDE_CODE: &str = "logos/claudecode.svg";
pub const LOGO_CHATGPT: &str = "logos/chatgpt.svg";
/// The only mark with colors of its own.
pub const LOGO_CODEX: &str = "logos/codex.svg";
pub const LOGO_OPENCODE: &str = "logos/opencode.svg";
pub const LOGO_OPENCLAW: &str = "logos/openclaw.svg";
pub const LOGO_CURSOR: &str = "logos/cursor.svg";
pub const LOGO_CLINE: &str = "logos/cline.svg";
pub const LOGO_KILO_CODE: &str = "logos/kilocode.svg";
pub const LOGO_CHERRY_STUDIO: &str = "logos/cherrystudio.svg";
pub const LOGO_HERMES: &str = "logos/hermes.svg";
pub const LOGO_CODEBUDDY: &str = "logos/codebuddy.svg";
pub const LOGO_PI: &str = "logos/pi.svg";
pub const LOGO_QWEN_CODE: &str = "logos/qwen.svg";
pub const LOGO_COPILOT_CLI: &str = "logos/copilot.svg";
pub const LOGO_ANTIGRAVITY: &str = "logos/antigravity.svg";
pub const LOGO_ZED: &str = "logos/zed.svg";
pub const LOGO_KIMI_CODE: &str = "logos/kimi.svg";
pub const LOGO_GROK_BUILD: &str = "logos/grok.svg";
pub const LOGO_OMP: &str = "logos/omp.svg";
pub const LOGO_GOOSE: &str = "logos/goose.svg";
pub const LOGO_OPENHANDS: &str = "logos/openhands.svg";
pub const LOGO_ZOO_CODE: &str = "logos/zoocode.svg";
pub const LOGO_QODER: &str = "logos/qoder.svg";
pub const LOGO_STRIX: &str = "logos/strix.svg";
pub const LOGO_ZCODE: &str = "logos/zcode.svg";
/// The blue whale, tinted with its brand color by `widgets::client_mark`.
pub const LOGO_DSH: &str = "logos/dsh.svg";

const ICONS: &[&str] = &[
    ICON_CLIENTS,
    ICON_MODELS,
    ICON_FIND,
    ICON_SETTINGS,
    ICON_KEY,
    ICON_LOCK,
    ICON_EXTERNAL,
    ICON_ARROW_LEFT,
    ICON_CHECK,
    ICON_CHECK_CIRCLE,
    ICON_X_CIRCLE,
    ICON_WARNING,
    ICON_COPY,
    ICON_UNDO,
    ICON_REFRESH,
    ICON_INFO,
    ICON_GLOBE,
    ICON_CHEVRON_DOWN,
    ICON_SPINNER,
];

const LOGOS: &[&str] = &[
    LOGO_CLAUDE,
    LOGO_CLAUDE_CODE,
    LOGO_CHATGPT,
    LOGO_CODEX,
    LOGO_OPENCODE,
    LOGO_OPENCLAW,
    LOGO_CURSOR,
    LOGO_CLINE,
    LOGO_KILO_CODE,
    LOGO_CHERRY_STUDIO,
    LOGO_HERMES,
    LOGO_CODEBUDDY,
    LOGO_PI,
    LOGO_QWEN_CODE,
    LOGO_COPILOT_CLI,
    LOGO_ANTIGRAVITY,
    LOGO_ZED,
    LOGO_KIMI_CODE,
    LOGO_GROK_BUILD,
    LOGO_OMP,
    LOGO_GOOSE,
    LOGO_OPENHANDS,
    LOGO_ZOO_CODE,
    LOGO_QODER,
    LOGO_STRIX,
    LOGO_ZCODE,
    LOGO_DSH,
];
const BRAND: &[&str] = &[BRAND_RING, BRAND_SAIL, BRAND_SAIL_SMALL];
const FONTS: &[&str] = &[
    "fonts/Geist-Regular.ttf",
    "fonts/Geist-Medium.ttf",
    "fonts/Geist-SemiBold.ttf",
    "fonts/GeistMono-Regular.ttf",
];
const FONT_LICENSE: &str = "fonts/OFL.txt";

/// The bundled mark for a client. Every client in the registry has one; an
/// unknown id falls back to two letters (see `widgets::logo`).
pub fn logo_path(client_id: &str) -> Option<&'static str> {
    match client_id {
        "claude-desktop" => Some(LOGO_CLAUDE),
        "claude-code" => Some(LOGO_CLAUDE_CODE),
        // Codex is in the ChatGPT app; `widgets::logo` draws it alone.
        "codex" => Some(LOGO_CHATGPT),
        "opencode" => Some(LOGO_OPENCODE),
        "openclaw" => Some(LOGO_OPENCLAW),
        "cursor" => Some(LOGO_CURSOR),
        "cline" => Some(LOGO_CLINE),
        "kilo-code" => Some(LOGO_KILO_CODE),
        "cherry-studio" => Some(LOGO_CHERRY_STUDIO),
        "hermes-agent" => Some(LOGO_HERMES),
        // Tencent ships both products with the same mark.
        "codebuddy" | "workbuddy" => Some(LOGO_CODEBUDDY),
        "pi" => Some(LOGO_PI),
        "qwen-code" => Some(LOGO_QWEN_CODE),
        "copilot-cli" => Some(LOGO_COPILOT_CLI),
        "antigravity" => Some(LOGO_ANTIGRAVITY),
        "zed" => Some(LOGO_ZED),
        "kimi-code" => Some(LOGO_KIMI_CODE),
        "grok-build" => Some(LOGO_GROK_BUILD),
        "omp" => Some(LOGO_OMP),
        "goose" => Some(LOGO_GOOSE),
        "openhands" => Some(LOGO_OPENHANDS),
        "zoo-code" => Some(LOGO_ZOO_CODE),
        "qoder" => Some(LOGO_QODER),
        "strix" => Some(LOGO_STRIX),
        "zcode" => Some(LOGO_ZCODE),
        "deepseek-harness" => Some(LOGO_DSH),
        _ => None,
    }
}

pub struct UiAssets;

impl AssetSource for UiAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let bytes: &'static [u8] = match path {
            ICON_CLIENTS => include_bytes!("../../assets/icons/clients.svg"),
            ICON_MODELS => include_bytes!("../../assets/icons/models.svg"),
            ICON_FIND => include_bytes!("../../assets/icons/find.svg"),
            ICON_SETTINGS => include_bytes!("../../assets/icons/settings.svg"),
            ICON_KEY => include_bytes!("../../assets/icons/key.svg"),
            ICON_LOCK => include_bytes!("../../assets/icons/lock.svg"),
            ICON_EXTERNAL => include_bytes!("../../assets/icons/external.svg"),
            ICON_ARROW_LEFT => include_bytes!("../../assets/icons/arrow-left.svg"),
            ICON_CHECK => include_bytes!("../../assets/icons/check.svg"),
            ICON_CHECK_CIRCLE => include_bytes!("../../assets/icons/check-circle.svg"),
            ICON_X_CIRCLE => include_bytes!("../../assets/icons/x-circle.svg"),
            ICON_WARNING => include_bytes!("../../assets/icons/warning.svg"),
            ICON_COPY => include_bytes!("../../assets/icons/copy.svg"),
            ICON_UNDO => include_bytes!("../../assets/icons/undo.svg"),
            ICON_REFRESH => include_bytes!("../../assets/icons/refresh.svg"),
            ICON_INFO => include_bytes!("../../assets/icons/info.svg"),
            ICON_GLOBE => include_bytes!("../../assets/icons/globe.svg"),
            ICON_CHEVRON_DOWN => include_bytes!("../../assets/icons/chevron-down.svg"),
            ICON_SPINNER => include_bytes!("../../assets/icons/spinner.svg"),
            LOGO_CLAUDE => include_bytes!("../../assets/logos/claude.svg"),
            LOGO_CLAUDE_CODE => include_bytes!("../../assets/logos/claudecode.svg"),
            LOGO_CHATGPT => include_bytes!("../../assets/logos/chatgpt.svg"),
            LOGO_CODEX => include_bytes!("../../assets/logos/codex.svg"),
            LOGO_OPENCODE => include_bytes!("../../assets/logos/opencode.svg"),
            LOGO_OPENCLAW => include_bytes!("../../assets/logos/openclaw.svg"),
            LOGO_CURSOR => include_bytes!("../../assets/logos/cursor.svg"),
            LOGO_CLINE => include_bytes!("../../assets/logos/cline.svg"),
            LOGO_KILO_CODE => include_bytes!("../../assets/logos/kilocode.svg"),
            LOGO_CHERRY_STUDIO => include_bytes!("../../assets/logos/cherrystudio.svg"),
            LOGO_HERMES => include_bytes!("../../assets/logos/hermes.svg"),
            LOGO_CODEBUDDY => include_bytes!("../../assets/logos/codebuddy.svg"),
            LOGO_PI => include_bytes!("../../assets/logos/pi.svg"),
            LOGO_QWEN_CODE => include_bytes!("../../assets/logos/qwen.svg"),
            LOGO_COPILOT_CLI => include_bytes!("../../assets/logos/copilot.svg"),
            LOGO_ANTIGRAVITY => include_bytes!("../../assets/logos/antigravity.svg"),
            LOGO_ZED => include_bytes!("../../assets/logos/zed.svg"),
            LOGO_KIMI_CODE => include_bytes!("../../assets/logos/kimi.svg"),
            LOGO_GROK_BUILD => include_bytes!("../../assets/logos/grok.svg"),
            LOGO_OMP => include_bytes!("../../assets/logos/omp.svg"),
            LOGO_GOOSE => include_bytes!("../../assets/logos/goose.svg"),
            LOGO_OPENHANDS => include_bytes!("../../assets/logos/openhands.svg"),
            LOGO_ZOO_CODE => include_bytes!("../../assets/logos/zoocode.svg"),
            LOGO_QODER => include_bytes!("../../assets/logos/qoder.svg"),
            LOGO_STRIX => include_bytes!("../../assets/logos/strix.svg"),
            LOGO_ZCODE => include_bytes!("../../assets/logos/zcode.svg"),
            LOGO_DSH => include_bytes!("../../assets/logos/dsh.svg"),
            BRAND_RING => include_bytes!("../../assets/brand/ring.svg"),
            BRAND_SAIL => include_bytes!("../../assets/brand/sail.svg"),
            BRAND_SAIL_SMALL => include_bytes!("../../assets/brand/sail-small.svg"),
            "fonts/Geist-Regular.ttf" => include_bytes!("../../assets/fonts/Geist-Regular.ttf"),
            "fonts/Geist-Medium.ttf" => include_bytes!("../../assets/fonts/Geist-Medium.ttf"),
            "fonts/Geist-SemiBold.ttf" => include_bytes!("../../assets/fonts/Geist-SemiBold.ttf"),
            "fonts/GeistMono-Regular.ttf" => {
                include_bytes!("../../assets/fonts/GeistMono-Regular.ttf")
            }
            FONT_LICENSE => include_bytes!("../../assets/fonts/OFL.txt"),
            _ => return Ok(None),
        };
        Ok(Some(Cow::Borrowed(bytes)))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let names = match path.trim_end_matches('/') {
            "" => ICONS
                .iter()
                .chain(LOGOS)
                .chain(BRAND)
                .chain(FONTS)
                .chain(&[FONT_LICENSE])
                .copied()
                .collect(),
            "icons" => ICONS.to_vec(),
            "logos" => LOGOS.to_vec(),
            "brand" => BRAND.to_vec(),
            "fonts" => FONTS.iter().chain(&[FONT_LICENSE]).copied().collect(),
            _ => Vec::new(),
        };
        Ok(names.into_iter().map(SharedString::from).collect())
    }
}

/// Register the bundled faces with the app text system. Returns `false` when
/// the platform rejects them; the UI then keeps its system fallback instead of
/// failing to start.
pub fn install_fonts(cx: &mut App) -> bool {
    let fonts = FONTS
        .iter()
        .filter_map(|path| UiAssets.load(path).ok().flatten())
        .collect();
    if cx.text_system().add_fonts(fonts).is_err() {
        return false;
    }
    let names = cx.text_system().all_font_names();
    [SANS_FAMILY, MONO_FAMILY]
        .iter()
        .all(|family| names.iter().any(|name| name == family))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_asset_loads() {
        let source = UiAssets;
        for path in ICONS.iter().chain(LOGOS).chain(BRAND).chain(FONTS) {
            let loaded = source.load(path).expect("asset source read").is_some();
            assert!(loaded, "{path} must be embedded");
        }
    }

    #[test]
    fn every_client_has_a_bundled_mark() {
        for client in alloto_core::CLIENTS {
            let path = logo_path(client.id);
            assert!(
                path.is_some_and(|path| LOGOS.contains(&path)),
                "{} has no mark",
                client.id
            );
        }
    }

    #[test]
    fn claude_code_and_claude_desktop_have_different_marks() {
        assert_eq!(logo_path("claude-desktop"), Some(LOGO_CLAUDE));
        assert_eq!(logo_path("claude-code"), Some(LOGO_CLAUDE_CODE));
        assert_ne!(
            UiAssets.load(LOGO_CLAUDE).unwrap(),
            UiAssets.load(LOGO_CLAUDE_CODE).unwrap()
        );
    }

    #[test]
    fn dsh_uses_its_own_bundled_whale_mark() {
        assert_eq!(logo_path("deepseek-harness"), Some(LOGO_DSH));
        assert!(LOGOS.contains(&LOGO_DSH));
        let bytes = UiAssets.load(LOGO_DSH).unwrap().unwrap();
        let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
        assert!(text.contains("viewBox=\"0 0 24 24\""));
        assert!(text.contains("fill=\"currentColor\""));
        assert!(text.contains("<title>DeepSeek Harness</title>"));
    }

    #[test]
    fn pi_uses_its_own_bundled_mark() {
        assert_eq!(logo_path("pi"), Some(LOGO_PI));
        assert!(LOGOS.contains(&LOGO_PI));
        let bytes = UiAssets.load(LOGO_PI).unwrap().unwrap();
        let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
        assert!(text.contains("viewBox=\"0 0 24 24\""));
        assert!(text.contains("fill=\"currentColor\""));
        assert!(text.contains("<title>Pi</title>"));
    }

    #[test]
    fn batch_two_clients_use_their_own_bundled_marks() {
        for (id, title) in [
            ("qwen-code", "Qwen"),
            ("copilot-cli", "Copilot"),
            ("antigravity", "Antigravity"),
            ("zed", "Zed"),
            ("kimi-code", "Kimi"),
            ("grok-build", "Grok"),
        ] {
            let path = logo_path(id).unwrap_or_else(|| panic!("{id} has a mark"));
            assert!(LOGOS.contains(&path), "{id}");
            let bytes = UiAssets.load(path).unwrap().unwrap();
            let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
            assert!(text.contains("<svg"), "{id}");
            assert!(text.contains("<title>"), "{id}");
            assert!(text.contains(title), "{id}");
        }
    }

    #[test]
    fn batch_three_clients_use_their_own_bundled_marks() {
        for (id, title) in [("omp", "omp"), ("goose", "Goose")] {
            let path = logo_path(id).unwrap_or_else(|| panic!("{id} has a mark"));
            assert!(LOGOS.contains(&path), "{id}");
            let bytes = UiAssets.load(path).unwrap().unwrap();
            let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
            assert!(text.contains("<svg"), "{id}");
            assert!(text.contains("<title>"), "{id}");
            assert!(text.contains("fill=\"currentColor\""), "{id}");
            assert!(text.contains(title), "{id}");
        }
    }

    #[test]
    fn batch_four_manual_clients_use_their_own_bundled_marks() {
        for (id, title) in [
            ("openhands", "OpenHands"),
            ("zoo-code", "Zoo Code"),
            ("qoder", "Qoder"),
            ("strix", "Strix"),
        ] {
            let path = logo_path(id).unwrap_or_else(|| panic!("{id} has a mark"));
            assert!(LOGOS.contains(&path), "{id}");
            let bytes = UiAssets.load(path).unwrap().unwrap();
            let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
            assert!(text.contains("<svg"), "{id}");
            assert!(text.contains("<title>"), "{id}");
            assert!(text.contains("fill=\"currentColor\""), "{id}");
            assert!(text.contains(title), "{id}");
        }
        assert_eq!(logo_path("roo-code"), None);
    }

    #[test]
    fn native_zcode_uses_its_own_bundled_mark() {
        let path = logo_path("zcode").expect("ZCode has a mark");
        assert!(LOGOS.contains(&path), "ZCode mark is bundled");
        let bytes = UiAssets.load(path).unwrap().unwrap();
        let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
        assert!(text.contains("<svg"), "ZCode mark is SVG");
        assert!(text.contains("<title>ZCode</title>"));
        assert!(text.contains("fill=\"currentColor\""));
    }

    /// An SVG is drawn as wide as its box with its own proportions, so a tall
    /// canvas makes a mark larger than the others and lets it leave the box.
    #[test]
    fn every_mark_has_a_square_canvas() {
        for path in LOGOS {
            let bytes = UiAssets.load(path).unwrap().unwrap();
            let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
            let canvas = text.split("viewBox=\"").nth(1).expect("a viewBox");
            let numbers: Vec<f32> = canvas[..canvas.find('"').unwrap()]
                .split_whitespace()
                .map(|number| number.parse().expect("a number"))
                .collect();
            assert_eq!(numbers[2], numbers[3], "{path} is not square");
        }
    }

    /// Marks are drawn in one color from their opacity alone. The block inside
    /// the OpenCode frame is a lighter shade, so it has to be see-through or
    /// it runs into the frame; eyes have to be holes.
    #[test]
    fn marks_with_several_shades_stay_readable_in_one_color() {
        let text = |path| {
            let bytes = UiAssets.load(path).unwrap().unwrap();
            String::from_utf8(bytes.into_owned()).expect("svg is UTF-8")
        };
        assert!(text(LOGO_OPENCODE).contains("fill-opacity=\".25\""));
        assert!(!text(LOGO_OPENCLAW).contains("<circle"));
    }

    #[test]
    fn unknown_assets_are_not_silently_faked() {
        assert!(UiAssets.load("icons/missing.svg").unwrap().is_none());
    }

    #[test]
    fn bundled_fonts_are_true_type_data() {
        for path in FONTS {
            let bytes = UiAssets.load(path).unwrap().unwrap();
            assert!(bytes.starts_with(&[0x00, 0x01, 0x00, 0x00]), "{path}");
            assert!(bytes.len() > 100_000, "{path} is suspiciously small");
        }
    }

    #[test]
    fn logo_assets_are_svg_documents() {
        for path in LOGOS.iter().chain(BRAND) {
            let bytes = UiAssets.load(path).unwrap().unwrap();
            let text = std::str::from_utf8(&bytes).expect("svg is UTF-8");
            assert!(text.contains("<svg"), "{path} must be SVG");
        }
    }
}
