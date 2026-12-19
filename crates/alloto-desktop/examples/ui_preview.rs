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
    App, AppContext as _, Bounds, QuitMode, TaskExt as _, WindowBounds, WindowOptions, px, size,
};
use gpui_platform::application;

use ui::{AllotoApp, LanguageSetting, Scenario, Screen, mock::preview_session};

#[derive(Debug)]
struct Options {
    screen: Screen,
    language: LanguageSetting,
    scenario: Scenario,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            screen: Screen::Key,
            language: LanguageSetting::System,
            scenario: Scenario::Full,
        }
    }
}

fn parse_language(value: &str) -> Result<LanguageSetting, String> {
    match value {
        "system" => Ok(LanguageSetting::System),
        "en" | "english" => Ok(LanguageSetting::English),
        "zh" | "chinese" => Ok(LanguageSetting::Chinese),
        other => Err(format!("unknown --lang value: {other}")),
    }
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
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
         Usage: ui_preview [--screen key|clients|results|steps|settings]\n\
         \x20                 [--lang system|en|zh]\n\
         \x20                 [--scenario full|empty|offline|invalid-key|no-models|partial-failure]\n\
         \n\
         This preview never writes a key, a client configuration, or the OS keychain."
    );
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
    let title = format!(
        "Alloto Desktop — D2 UI trial ({} / {})",
        options.screen.name(),
        options.scenario.name()
    );

    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(1180.0), px(820.0)), cx);
            cx.open_window(
                WindowOptions {
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some(title.clone().into()),
                        ..Default::default()
                    }),
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |_window, cx| cx.new(|cx| AllotoApp::new(session, cx)),
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
