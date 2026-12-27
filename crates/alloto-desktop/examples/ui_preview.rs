//! Development preview for the D2 GPUI UI trial.
//!
//! This opens the real window with fake data. It does not touch the keychain,
//! network, or any user configuration. It is not the production entry point.
//!
//! ```sh
//! cargo run -p alloto-desktop --example ui_preview -- --screen clients --lang zh
//! cargo run -p alloto-desktop --example ui_preview -- --screen results --scenario partial-failure
//! ```

#[path = "../src/ui/mod.rs"]
mod ui;

use gpui::{
    App, AppContext as _, Bounds, QuitMode, TaskExt as _, WindowAppearance, WindowBounds,
    WindowOptions, px, size,
};
use gpui_platform::application;

use ui::{
    AllotoApp, Language, LanguageSetting, Scenario, Screen, assets::UiAssets, mock::preview_session,
};

#[derive(Debug)]
struct Options {
    screen: Screen,
    language: LanguageSetting,
    scenario: Scenario,
    /// `None` follows the system. Preview-only; production has no appearance
    /// setting.
    appearance: Option<WindowAppearance>,
    /// True only when `--scenario` appeared on the command line, so the demo
    /// badge cannot leak into an unflagged preview run.
    scenario_explicit: bool,
    check_locale: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            screen: Screen::Key,
            language: LanguageSetting::System,
            scenario: Scenario::Full,
            appearance: None,
            scenario_explicit: false,
            check_locale: false,
        }
    }
}

fn parse_appearance(value: &str) -> Result<Option<WindowAppearance>, String> {
    match value {
        "system" => Ok(None),
        "light" => Ok(Some(WindowAppearance::Light)),
        "dark" => Ok(Some(WindowAppearance::Dark)),
        other => Err(format!("unknown --appearance value: {other}")),
    }
}

fn parse_language(value: &str) -> Result<LanguageSetting, String> {
    LanguageSetting::from_preference(value)
        .or_else(|| {
            Language::ALL
                .iter()
                .copied()
                .find(|lang| {
                    lang.tag().eq_ignore_ascii_case(value)
                        || lang
                            .web_prefix()
                            .strip_prefix('/')
                            .is_some_and(|slug| slug.eq_ignore_ascii_case(value))
                })
                .map(Language::setting)
        })
        .ok_or_else(|| format!("unknown --lang value: {value}"))
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--check-locale" => options.check_locale = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--screen" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--screen needs a value".to_owned())?;
                options.screen = Screen::parse(&value)
                    .ok_or_else(|| format!("unknown --screen value: {value}"))?;
            }
            "--lang" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--lang needs a value".to_owned())?;
                options.language = parse_language(&value)?;
            }
            "--scenario" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--scenario needs a value".to_owned())?;
                options.scenario = Scenario::parse(&value)
                    .ok_or_else(|| format!("unknown --scenario value: {value}"))?;
                options.scenario_explicit = true;
            }
            "--appearance" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--appearance needs a value".to_owned())?;
                options.appearance = parse_appearance(&value)?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(options)
}

fn print_help() {
    println!(
        "Alloto Desktop D2 UI trial (fake data only)\n\
         \n\
         Usage: ui_preview [--screen key|clients|models|steps|settings]\n\
         \x20                 [--lang system|zh|{}]\n\
         \x20                 [--scenario full|empty|offline|invalid-key|no-models|partial-failure|request-failed|action-request-failed]\n\
         \x20                 [--appearance system|light|dark]\n\
         \x20                 [--check-locale]\n\
         \n\
         The demo badge appears only when --scenario is explicit.\n\
         This preview never writes a key, a client configuration, or the OS keychain.",
        Language::ALL
            .iter()
            .map(|lang| lang.tag())
            .collect::<Vec<_>>()
            .join("|")
    );
}

// Exercise native shaping and fallback fonts on the same desktop that renders
// the preview. This uses only the mock session, including on hosted Windows.
fn check_label(window: &gpui::Window, language: Language, text: &str) -> gpui::Pixels {
    let run = gpui::TextRun {
        len: text.len(),
        font: ui::app::sans(language),
        color: gpui::transparent_black(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let line = window
        .text_system()
        .layout_line(text, px(13.), &[run], None);
    assert!(line.width > px(0.) && !line.runs.is_empty(), "{text}");
    for run in &line.runs {
        for glyph in &run.glyphs {
            assert_ne!(glyph.id.0, 0, "missing glyph for {text} at {}", glyph.index);
        }
    }
    line.width
}

fn main() {
    let options = match parse_args() {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    let session = preview_session(options.scenario, options.screen, options.language);
    let language = session.state.language;
    let check = options.check_locale;
    let appearance = options.appearance;
    let scenario_explicit = options.scenario_explicit;
    let title = "Alloto Desktop".to_owned();

    application()
        .with_assets(UiAssets)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            cx.set_window_appearance(appearance);
            if !ui::assets::install_fonts(cx) {
                eprintln!(
                    "UI_FONT_FALLBACK families={},{}",
                    ui::assets::SANS_FAMILY,
                    ui::assets::MONO_FAMILY
                );
            }
            let dimensions = if check {
                size(px(ui::MIN_WINDOW_WIDTH), px(ui::MIN_WINDOW_HEIGHT))
            } else {
                size(px(1080.0), px(700.0))
            };
            let bounds = Bounds::centered(None, dimensions, cx);
            cx.open_window(
                WindowOptions {
                    titlebar: Some(ui::titlebar(title.clone())),
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |window, cx| {
                    if check {
                        window.on_next_frame(move |window, cx| {
                            // Menu width less border, insets and selected-state icon.
                            let width = check_label(window, language, language.name());
                            assert!(width <= px(166.), "language menu overflow: {language:?}");
                            for button in ui::ButtonLabel::ALL {
                                check_label(window, language, button.text(language));
                            }
                            println!("LOCALE_FRAME {}", language.tag());
                            cx.quit();
                        });
                    }
                    cx.new(|_| AllotoApp::new(session).with_demo_badge(scenario_explicit))
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_recognizes_all_locales_and_keeps_legacy_names() {
        for &language in Language::ALL {
            assert_eq!(parse_language(language.tag()).unwrap(), language.setting());
        }
        assert_eq!(parse_language("system").unwrap(), LanguageSetting::System);
        assert_eq!(parse_language("chinese").unwrap(), LanguageSetting::Chinese);
        assert_eq!(parse_language("zh").unwrap(), LanguageSetting::Chinese);
        assert_eq!(parse_language("english").unwrap(), LanguageSetting::English);
        assert!(parse_language("missing").is_err());
    }

    #[test]
    fn appearance_argument_is_preview_only_and_optional() {
        assert_eq!(parse_appearance("system").unwrap(), None);
        assert_eq!(
            parse_appearance("light").unwrap(),
            Some(WindowAppearance::Light)
        );
        assert_eq!(
            parse_appearance("dark").unwrap(),
            Some(WindowAppearance::Dark)
        );
        assert!(parse_appearance("sepia").is_err());
    }
}
