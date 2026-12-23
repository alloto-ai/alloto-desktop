//! Opt-in main-thread native-font storage notice fit harness.
//!
//! Run on a hosted runner with:
//!
//! ```sh
//! cargo test --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml \
//!   --features native-font-fit --test native_font_fit
//! ```
//!
//! It injects the current platform's real native text system (DirectWrite on
//! Windows, CoreText on macOS) into GPUI's `TestAppContext` and registers the
//! same shipped Source Serif 4 asset as the product. It renders only synthetic
//! sessions, navigates directly, and scrolls through the harness handle; it
//! does not start the app, open a native window, read credentials, or use the
//! network. This proves native font shaping/layout fit at the shared 760x480
//! test viewport, not the operating system's resize clamp.

#[path = "common/storage_notice.rs"]
mod storage_notice;
#[allow(unused_imports)]
#[path = "../../alloto-desktop/src/ui/mod.rs"]
mod ui;

use std::sync::Arc;

use gpui::{ForegroundExecutor, TestAppContext, TestDispatcher};
use storage_notice::{STORAGE_NOTICE_SIZES, StorageNoticeCase, render_storage_notice};
use ui::copy::{CopyPlatform, Language};
use ui::model::Screen;

fn main() {
    let summary = gpui::run_test_once(0, Box::new(run_native_font_fit));
    println!("{summary}");
}

fn run_native_font_fit(dispatcher: TestDispatcher) -> String {
    let platform = gpui_platform::current_platform(false);
    let native_text_system = platform.text_system();
    let mut cx = TestAppContext::build_with_text_system(
        dispatcher.clone(),
        Some("native_font_fit"),
        native_text_system,
    );
    let executor = Arc::new(dispatcher.clone());
    let rendered = ForegroundExecutor::new(executor).block_test(async {
        let fonts_installed = cx.update(ui::assets::install_fonts);
        let font_names = cx.update(|cx| cx.text_system().all_font_names());
        assert!(
            fonts_installed
                && font_names
                    .iter()
                    .any(|name| name == ui::assets::SERIF_FAMILY),
            "native text system rejected the shipped font {}: installed={fonts_installed}, names={font_names:?}",
            ui::assets::SERIF_FAMILY
        );
        assert!(
            font_names.len() > 1,
            "native text system reported no platform fonts (Noop fallback): {font_names:?}"
        );

        let platform_copy = CopyPlatform::current();
        let cases: Vec<StorageNoticeCase> = StorageNoticeCase::ALL
            .into_iter()
            .filter(|case| case.platform() == platform_copy)
            .collect();
        let mut rendered = 0usize;
        for &(width, height) in STORAGE_NOTICE_SIZES {
            for language in [Language::English, Language::Chinese] {
                for screen in [Screen::Key, Screen::Settings] {
                    for &case in &cases {
                        assert_eq!(case.platform(), platform_copy);
                        let bounds =
                            render_storage_notice(&mut cx, case, language, screen, width, height);
                        println!(
                            "NATIVE_FONT_FIT platform={platform_copy:?} case={case:?} size={width}x{height} language={language:?} screen={screen:?} notice={}x{}",
                            bounds.size.width.as_f32(),
                            bounds.size.height.as_f32(),
                        );
                        rendered += 1;
                    }
                }
            }
        }
        rendered
    });
    cx.run_until_parked();
    cx.update(|cx| {
        cx.background_executor().forbid_parking();
        cx.quit();
    });
    cx.run_until_parked();
    drop(cx);
    drop(platform);
    dispatcher.drain_tasks();
    format!(
        "NATIVE_FONT_FIT_OK platform={:?} family={} cases={rendered}",
        CopyPlatform::current(),
        ui::assets::SERIF_FAMILY
    )
}
