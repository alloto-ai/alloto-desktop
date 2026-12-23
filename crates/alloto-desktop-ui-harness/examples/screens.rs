//! Render every screen to PNG files without opening a window.
//!
//! Development only (macOS or Linux). It uses the platform's real text shaper
//! and GPUI's offscreen renderer, so the pictures show the real layout, fonts
//! and colors. It reads fake data only and never touches a key store, a client
//! configuration, or the network.
//!
//! ```sh
//! cargo run --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml \
//!   --features screens --example screens -- /tmp/alloto-screens
//! ```

#[path = "../../alloto-desktop/src/ui/mod.rs"]
mod ui;

use std::path::PathBuf;
use std::sync::Arc;

use gpui::{AppContext as _, HeadlessAppContext, WindowAppearance, px, size};
use ui::{AllotoApp, LanguageSetting, Scenario, Screen, assets::UiAssets, mock::preview_session};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("usage: screens OUTPUT_DIRECTORY")?,
    );
    std::fs::create_dir_all(&out)?;

    let shots = [
        ("key", Screen::Key, Scenario::Full),
        ("key-invalid", Screen::Key, Scenario::InvalidKey),
        ("clients", Screen::Clients, Scenario::Full),
        ("results", Screen::Results, Scenario::PartialFailure),
        ("steps", Screen::Steps, Scenario::Full),
        ("settings", Screen::Settings, Scenario::Full),
    ];
    for (language, language_name) in [
        (LanguageSetting::Chinese, "zh"),
        (LanguageSetting::English, "en"),
    ] {
        for (appearance, appearance_name) in [
            (WindowAppearance::Dark, "dark"),
            (WindowAppearance::Light, "light"),
        ] {
            for (name, screen, scenario) in shots {
                let mut cx = HeadlessAppContext::with_platform(
                    gpui_platform::current_platform(true).text_system(),
                    Arc::new(UiAssets),
                    gpui_platform::current_headless_renderer,
                );
                cx.update(|cx| {
                    ui::assets::install_fonts(cx);
                    cx.set_window_appearance(Some(appearance));
                });
                let window = cx.open_window(size(px(1080.0), px(700.0)), |_, cx| {
                    cx.new(|_| AllotoApp::new(preview_session(scenario, screen, language)))
                })?;
                cx.run_until_parked();
                // Entry transitions finish before the picture is taken.
                cx.advance_clock(std::time::Duration::from_secs(1));
                cx.update_window(window.into(), |_, window, _| window.refresh())?;
                cx.run_until_parked();
                let image = cx.capture_screenshot(window.into())?;
                let path = out.join(format!("{name}-{language_name}-{appearance_name}.png"));
                image.save(&path)?;
                println!("{}", path.display());
            }
        }
    }
    Ok(())
}
