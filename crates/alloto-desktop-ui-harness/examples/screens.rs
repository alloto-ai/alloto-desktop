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
//!
//! An optional name filters pictures. Add --all-languages for the full locale matrix.

#[path = "../../alloto-desktop/src/ui/mod.rs"]
mod ui;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use alloto_core::setup::ModelChoice;
use gpui::{
    AppContext as _, HeadlessAppContext, InputEvent as _, Keystroke, MouseMoveEvent, ScrollDelta,
    ScrollEvent, WindowAppearance, WindowHandle, point, px, size,
};
use ui::contract::{Account, DesktopApp, SignInApi, SignInProblem};
use ui::contract::{ApiKey, Catalog, CoreApi, Issue, KeyValidation, KeyValidator, Report};
use ui::contract::{
    AvailableUpdate, ChatSync, EarlierChats, Selection, StagedUpdate, Target, UpdateAvailability,
    UpdateBackend, UpdateCheck, UpdateProgress,
};
use ui::copy::Language;
use ui::credentials::SyntheticCredentials;
use ui::mock::{FakeApps, FakeCore, FakeSignIn};
use ui::mock::{catalog_of, fake_catalog, preview_session, unbound};
use ui::model::UiSession;
use ui::preferences::SyntheticPreferences;
use ui::{AllotoApp, Capabilities, ErrorCode, LanguageSetting, Scenario, Screen};
use ui::{MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, assets::UiAssets};

/// The fixed fixture behind the ordinary key lifecycle, so the pictures show
/// the controls people use rather than the preview's demo token.
struct PictureCore {
    inner: FakeCore,
    accepts: bool,
    codex_alone: bool,
    catalog: Catalog,
    sign_in: Arc<dyn SignInApi>,
}

struct PictureValidator {
    accepts: bool,
    catalog: Catalog,
}

impl KeyValidator for PictureValidator {
    fn validate(&self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        if !self.accepts {
            return Err(Issue::new(ErrorCode::InvalidKey));
        }
        Ok(KeyValidation {
            catalog: self.catalog.clone(),
            shared_catalog: Some(unbound(&self.catalog)),
            endpoint: None,
        })
    }
}

impl CoreApi for PictureCore {
    fn status(&self) -> Report {
        let mut report = self.inner.status();
        for status in &mut report.clients {
            status.command_line_only = self.codex_alone && status.client.as_str() == "codex";
        }
        report
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        PictureValidator {
            accepts: self.accepts,
            catalog: self.catalog.clone(),
        }
        .validate(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn earlier_chats(&self) -> Option<EarlierChats> {
        self.inner.earlier_chats()
    }

    fn sync_earlier_chats(
        &mut self,
        follow: Option<bool>,
        catalog: Option<&alloto_core::models::Catalog>,
    ) -> Result<ChatSync, Issue> {
        self.inner.sync_earlier_chats(follow, catalog)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::new(PictureValidator {
            accepts: self.accepts,
            catalog: self.catalog.clone(),
        }))
    }

    fn sign_in(&self) -> Option<Arc<dyn SignInApi>> {
        Some(self.sign_in.clone())
    }

    fn model_choice(&self) -> ModelChoice {
        self.inner.model_choice()
    }

    fn save_model_choice(&mut self, choice: &ModelChoice) -> Result<(), Issue> {
        self.inner.save_model_choice(choice)
    }
}

/// Updates as an installed app has them: current, or with a newer version.
struct PictureUpdates {
    newer: bool,
}

impl UpdateBackend for PictureUpdates {
    fn availability(&self) -> UpdateAvailability {
        UpdateAvailability::Supported
    }

    fn automatic_checks_supported(&self) -> bool {
        true
    }

    fn check(&self) -> Result<UpdateCheck, Issue> {
        if !self.newer {
            return Ok(UpdateCheck::UpToDate);
        }
        Ok(UpdateCheck::Available(AvailableUpdate {
            version: "0.2.0".to_owned(),
        }))
    }

    fn download(
        &self,
        update: &AvailableUpdate,
        _: &mut dyn FnMut(UpdateProgress),
    ) -> Result<StagedUpdate, Issue> {
        Ok(StagedUpdate {
            version: update.version.clone(),
        })
    }

    fn restart(&self, _: &StagedUpdate) -> Result<(), Issue> {
        Ok(())
    }
}

/// What to do to a fresh session before taking its picture.
#[derive(Clone, Copy)]
enum Shot {
    /// Signing in through the browser: the first page, and what follows.
    Welcome,
    Waiting,
    Denied,
    NoPlan,
    StillNoPlan,
    /// The first program turned on, and the question before that.
    Asking,
    Stubborn,
    Done,
    Reopen,
    SigningOut,
    /// The settings with everything open.
    More,
    /// Nothing installed, and only programs for writing code.
    NoApps,
    /// The key field, with nothing typed, a key typed, or that key refused.
    Gate,
    Typed,
    Refused,
    /// A page of a connected session.
    Page(Screen),
    /// The client list after a write.
    Written,
    PartlyWritten,
    /// After a write, and then another key.
    OtherKey,
    /// Codex without the ChatGPT app, before and after a write.
    CodexAlone,
    CodexAloneWritten,
    /// The button of a client with the pointer on it, and reached by keyboard.
    ButtonHovered,
    ButtonFocused,
    /// The choice to take earlier Codex chats along, before a write, after one
    /// that had to leave two of them, and after an undo.
    Chats,
    ChatsWritten,
    ChatsUndone,
    /// The client list with the clients that are not offered.
    Others,
    /// The same, with the pointer on the row that opens them.
    OthersHovered,
    /// A page with a new version ready, before and after connecting.
    UpdateGate,
    Update(Screen),
    /// The models page.
    Models(Models),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Models {
    /// Every model in every menu, which is how it starts.
    All,
    /// A smaller choice, not saved yet, and then saved.
    Picking,
    Saved,
    /// No Claude model, and one client that could not be written.
    Partly,
    New,
    Gone,
    /// Nothing selected.
    Nothing,
    Found,
    NotFound,
    /// Before any client uses Alloto, and before a key is there.
    NoClient,
    NoKey,
    /// The pointer or the keyboard on a model, a heading, the search field.
    RowHovered,
    RowFocused,
    HeadingFocused,
    FindFocused,
}

const MODELS: [&str; 13] = [
    "claude-opus-5-6",
    "claude-sonnet-5-6",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "claude-opus-5-6-eco",
    "claude-sonnet-5-6-eco",
    "claude-opus-5-5-eco",
    "gpt-6.2-astra",
    "gpt-6.2-sol",
    "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-eco",
    "kimi-k3",
    "glm-5",
];
const NEW_MODELS: [&str; 2] = ["claude-haiku-5-6", "gpt-6.3-sol"];
const PICKED: [&str; 5] = [
    "claude-opus-5-6",
    "claude-sonnet-5-6",
    "gpt-6.2-astra",
    "gpt-6.2-sol",
    "deepseek-v4.1-flash",
];

fn models_choice(shot: Models) -> ModelChoice {
    let only = |picked: &[&str]| ModelChoice::Only {
        picked: picked.iter().map(|id| (*id).to_owned()).collect(),
        known: MODELS.map(str::to_owned).to_vec(),
    };
    match shot {
        Models::All | Models::Picking | Models::Saved | Models::NoKey => ModelChoice::All,
        Models::Partly => only(&PICKED[2..]),
        Models::Gone => only(&[&PICKED[..], &["gpt-6.1-sol"]].concat()),
        _ => only(&PICKED),
    }
}

thread_local! {
    /// The clients that cannot be written, from the moment a picture needs it.
    static FAILURES: Rc<RefCell<BTreeMap<&'static str, ErrorCode>>> = Rc::default();
}

/// A session as the app starts with it.
fn new_session(shot: Shot, language: LanguageSetting, system: Language) -> UiSession {
    let scenario = match shot {
        Shot::PartlyWritten => Scenario::PartialFailure,
        Shot::NoApps => Scenario::EmptyMachine,
        _ => Scenario::Full,
    };
    if matches!(shot, Shot::Page(Screen::Steps)) {
        return preview_session(scenario, Screen::Steps, language);
    }
    let inner = match shot {
        Shot::Models(shot) => FakeCore::new(scenario)
            .with_model_choice(Rc::new(RefCell::new(models_choice(shot))))
            .with_failures(FAILURES.with(Rc::clone)),
        Shot::ChatsWritten => {
            FakeCore::new(scenario).with_earlier_chats(696, Rc::new(Cell::new(2)))
        }
        _ => FakeCore::new(scenario).with_earlier_chats(696, Rc::default()),
    };
    let catalog = match shot {
        Shot::Models(Models::New) => catalog_of(&[&MODELS[..], &NEW_MODELS].concat()),
        Shot::Models(_) => catalog_of(&MODELS),
        _ => fake_catalog(),
    };
    let sign_in = FakeSignIn::new(
        match shot {
            Shot::Denied => vec![Err(SignInProblem::Denied)],
            _ => vec![Ok(("sk-alloto-picture-only-signed-in", "mei@example.com"))],
        },
        [Ok(match shot {
            Shot::NoPlan | Shot::StillNoPlan => Account::Empty,
            _ => Account::Ready,
        })],
    );
    let apps = match shot {
        Shot::Asking | Shot::Stubborn | Shot::Reopen | Shot::SigningOut => {
            FakeApps::running(&[DesktopApp::Claude, DesktopApp::ChatGpt])
        }
        _ => FakeApps::running(&[]),
    };
    apps.stubborn.store(
        matches!(shot, Shot::Stubborn),
        std::sync::atomic::Ordering::Relaxed,
    );
    let mut session = UiSession::new(
        Box::new(PictureCore {
            sign_in,
            inner,
            catalog,
            accepts: !matches!(shot, Shot::Refused),
            codex_alone: matches!(shot, Shot::CodexAlone | Shot::CodexAloneWritten),
        }),
        system,
    )
    .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
    .with_preferences(Arc::new(SyntheticPreferences::default()))
    .with_update_backend(Arc::new(PictureUpdates {
        newer: matches!(shot, Shot::UpdateGate | Shot::Update(_)),
    }))
    .with_apps(Some(apps));
    session.set_language_setting(language);
    session
}

/// What a person presses after opening the app to get to the picture.
fn presses(shot: Shot) -> &'static [&'static str] {
    match shot {
        Shot::Denied | Shot::NoPlan | Shot::NoApps => &["btn-sign-in"],
        Shot::StillNoPlan => &["btn-sign-in", "btn-bought"],
        Shot::Asking => &["btn-sign-in", "btn-write-claude-desktop"],
        Shot::Stubborn => &["btn-sign-in", "btn-write-claude-desktop", "dialog-confirm"],
        Shot::Done => &["btn-sign-in", "btn-write-claude-desktop"],
        Shot::SigningOut => &["nav-settings", "btn-sign-out"],
        Shot::More => &["nav-settings", "btn-more-settings"],
        _ => &[],
    }
}

/// Press the button of every client the list offers one for.
fn write_all(session: &mut UiSession) {
    for client in ["claude-code", "claude-desktop", "codex"] {
        let _ = session.write_target(&Target::native(ui::ClientId::from_static(client)));
    }
}

/// Check a key and save it, as Continue does.
fn connect(session: &mut UiSession, key: &str) {
    session.enter_key_by_hand();
    session
        .paste_key_text(key)
        .expect("the picture key is well formed");
    let job = session.begin_key_continue().expect("the check starts");
    session.apply_key_test(job.execute());
    if let Some(save) = session.take_key_continue_save_job() {
        session.apply_key_outcome(gpui::block_on(save.execute()));
    }
}

/// Take the steps a person would take to get to the picture.
fn prepare(session: &mut UiSession, shot: Shot) {
    if matches!(shot, Shot::Gate | Shot::UpdateGate) {
        session.enter_key_by_hand();
        return;
    }
    if matches!(shot, Shot::Waiting) {
        // The browser never answers.
        let (round, api) = session.begin_sign_in().expect("signing in starts");
        drop(session.sign_in_started(round, api.start()));
        return;
    }
    let starts_signed_out = matches!(
        shot,
        Shot::Welcome
            | Shot::Denied
            | Shot::NoPlan
            | Shot::StillNoPlan
            | Shot::Asking
            | Shot::Stubborn
            | Shot::Done
            | Shot::NoApps
    );
    if starts_signed_out || matches!(shot, Shot::Page(Screen::Steps)) {
        return;
    }
    if matches!(shot, Shot::Typed) {
        session.enter_key_by_hand();
        session
            .paste_key_text("sk-alloto-picture-only-not-a-real-key")
            .expect("the picture key is well formed");
        return;
    }
    if matches!(shot, Shot::Models(Models::NoKey)) {
        session.set_screen(Screen::Models);
        return;
    }
    connect(session, "sk-alloto-picture-only-not-a-real-key");
    match shot {
        Shot::Models(shot) => prepare_models(session, shot),
        Shot::Page(screen) | Shot::Update(screen) => session.set_screen(screen),
        Shot::Written
        | Shot::PartlyWritten
        | Shot::CodexAloneWritten
        | Shot::Reopen
        | Shot::SigningOut
        | Shot::More => {
            session.set_screen(Screen::Clients);
            write_all(session);
        }
        Shot::OtherKey => {
            session.set_screen(Screen::Clients);
            write_all(session);
            connect(session, "sk-alloto-picture-only-another-one");
            session.set_screen(Screen::Clients);
        }
        Shot::Chats | Shot::ChatsWritten | Shot::ChatsUndone => {
            session.set_screen(Screen::Clients);
            session.toggle_earlier_chats();
            if !matches!(shot, Shot::Chats) {
                write_all(session);
            }
            if matches!(shot, Shot::ChatsUndone) {
                session.undo_all();
            }
        }
        Shot::Others | Shot::OthersHovered => {
            session.set_screen(Screen::Clients);
            session.toggle_others();
        }
        _ => {}
    }
}

fn prepare_models(session: &mut UiSession, shot: Models) {
    if !matches!(shot, Models::NoClient) {
        for client in ["claude-code", "claude-desktop", "codex", "opencode"] {
            let _ = session.write_target(&Target::native(ui::ClientId::from_static(client)));
        }
    }
    session.set_screen(Screen::Models);
    match shot {
        Models::Picking | Models::Saved => {
            session.set_models_only(true);
            session.pick_models(
                MODELS
                    .iter()
                    .filter(|id| !PICKED.contains(id))
                    .map(|id| (*id).to_owned()),
                false,
            );
        }
        Models::Nothing => session.pick_models(PICKED.map(str::to_owned), false),
        Models::Found => session.set_models_find("5-6".to_owned()),
        Models::NotFound => session.set_models_find("llama".to_owned()),
        _ => {}
    }
    if matches!(shot, Models::Partly) {
        let busy = ("opencode", ErrorCode::FileBusy);
        FAILURES.with(|failures| failures.borrow_mut().extend([busy]));
    }
    if matches!(shot, Models::Saved | Models::Partly) {
        for target in session.save_models() {
            let _ = session.write_target(&target);
        }
    }
    FAILURES.with(|failures| failures.borrow_mut().clear());
}

/// Transitions finish before a picture is taken.
fn finish_transitions(
    cx: &mut HeadlessAppContext,
    window: WindowHandle<AllotoApp>,
) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..3 {
        cx.run_until_parked();
        cx.advance_clock(Duration::from_secs(1));
        cx.update_window(window.into(), |_, window, _| window.refresh())?;
    }
    cx.run_until_parked();
    Ok(())
}

fn scroll_to_the_end(
    cx: &mut HeadlessAppContext,
    window: WindowHandle<AllotoApp>,
    (width, height): (f32, f32),
) -> Result<(), Box<dyn std::error::Error>> {
    cx.update_window(window.into(), |_, window, cx| {
        let scrolled = ScrollEvent {
            position: point(px(width * 0.6), px(height * 0.5)),
            delta: ScrollDelta::Pixels(point(px(0.), px(-2000.))),
            ..Default::default()
        };
        window.dispatch_event(scrolled.to_platform_input(), cx);
    })?;
    finish_transitions(cx, window)
}

/// Move the pointer down the page at `x` until it is over a control.
fn point_at(
    cx: &mut HeadlessAppContext,
    window: WindowHandle<AllotoApp>,
    control: &str,
    x: f32,
    height: f32,
) -> Result<(), Box<dyn std::error::Error>> {
    for step in 0..(height as usize / 8) {
        let position = point(px(x), px(step as f32 * 8.));
        cx.update_window(window.into(), |_, window, cx| {
            let moved = MouseMoveEvent {
                position,
                ..Default::default()
            };
            window.dispatch_event(moved.to_platform_input(), cx);
        })?;
        cx.run_until_parked();
        if cx.update(|cx| window.read_with(cx, |app, _| app.hovered_for_test(control)))? {
            return Ok(());
        }
    }
    Err(format!("{control} is not under the pointer anywhere").into())
}

/// Press a control with the keyboard.
fn press(
    cx: &mut HeadlessAppContext,
    window: WindowHandle<AllotoApp>,
    control: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    tab_to(cx, window, control)?;
    let keystroke = Keystroke::parse("enter")?;
    cx.update_window(window.into(), |_, window, cx| {
        window.dispatch_keystroke(keystroke.clone(), cx);
        window.dispatch_event(gpui::KeyUpEvent { keystroke }.to_platform_input(), cx);
    })?;
    // A write starts two frames later.
    for _ in 0..2 {
        cx.run_until_parked();
        cx.update_window(window.into(), |_, window, cx| {
            window.simulate_next_frame(cx)
        })?;
    }
    finish_transitions(cx, window)
}

/// Press Tab until a control has the focus.
fn tab_to(
    cx: &mut HeadlessAppContext,
    window: WindowHandle<AllotoApp>,
    control: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let tab = Keystroke::parse("tab")?;
    for _ in 0..40 {
        cx.update_window(window.into(), |_, window, cx| {
            window.dispatch_keystroke(tab.clone(), cx);
        })?;
        cx.run_until_parked();
        let focused = cx.update_window(window.into(), |_, window, cx| {
            window.focused(cx).is_some_and(|focused| {
                window
                    .root::<AllotoApp>()
                    .flatten()
                    .is_some_and(|app| app.read(cx).focus_handle_for(control) == Some(focused))
            })
        })?;
        if focused {
            return Ok(());
        }
    }
    Err(format!("Tab does not reach {control}").into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args_os().skip(1);
    let out = PathBuf::from(
        arguments
            .next()
            .ok_or("usage: screens OUTPUT_DIRECTORY [NAME] [--all-languages]")?,
    );
    let mut only = String::new();
    let mut all_languages = false;
    for argument in arguments {
        if argument == "--all-languages" {
            all_languages = true;
        } else {
            only = argument.to_string_lossy().into_owned();
        }
    }
    std::fs::create_dir_all(&out)?;

    let shots = [
        ("sign-in", Shot::Welcome),
        ("sign-in-waiting", Shot::Waiting),
        ("sign-in-denied", Shot::Denied),
        ("sign-in-no-plan", Shot::NoPlan),
        ("sign-in-still-no-plan", Shot::StillNoPlan),
        ("clients-no-apps", Shot::NoApps),
        ("clients-asking", Shot::Asking),
        ("clients-stubborn", Shot::Stubborn),
        ("clients-done", Shot::Done),
        ("clients-reopen", Shot::Reopen),
        ("settings-signing-out", Shot::SigningOut),
        ("settings-more", Shot::More),
        ("gate", Shot::Gate),
        ("language-picker", Shot::Gate),
        ("settings-language-picker", Shot::Page(Screen::Settings)),
        ("gate-typed", Shot::Typed),
        ("gate-refused", Shot::Refused),
        ("clients", Shot::Page(Screen::Clients)),
        ("clients-written", Shot::Written),
        ("clients-partly", Shot::PartlyWritten),
        ("clients-other-key", Shot::OtherKey),
        ("clients-codex-alone", Shot::CodexAlone),
        ("clients-codex-alone-written", Shot::CodexAloneWritten),
        ("clients-button-hovered", Shot::ButtonHovered),
        ("clients-button-focused", Shot::ButtonFocused),
        ("clients-chats", Shot::Chats),
        ("clients-chats-written", Shot::ChatsWritten),
        ("clients-chats-undone", Shot::ChatsUndone),
        ("clients-others", Shot::Others),
        ("clients-others-hovered", Shot::OthersHovered),
        ("models-all", Shot::Models(Models::All)),
        ("models-picking", Shot::Models(Models::Picking)),
        ("models-saved", Shot::Models(Models::Saved)),
        ("models-partly", Shot::Models(Models::Partly)),
        ("models-new", Shot::Models(Models::New)),
        ("models-gone", Shot::Models(Models::Gone)),
        ("models-nothing", Shot::Models(Models::Nothing)),
        ("models-found", Shot::Models(Models::Found)),
        ("models-not-found", Shot::Models(Models::NotFound)),
        ("models-no-client", Shot::Models(Models::NoClient)),
        ("models-no-key", Shot::Models(Models::NoKey)),
        ("models-row-hovered", Shot::Models(Models::RowHovered)),
        ("models-row-focused", Shot::Models(Models::RowFocused)),
        (
            "models-heading-focused",
            Shot::Models(Models::HeadingFocused),
        ),
        ("models-find-focused", Shot::Models(Models::FindFocused)),
        ("steps", Shot::Page(Screen::Steps)),
        ("connection", Shot::Page(Screen::Key)),
        ("settings", Shot::Page(Screen::Settings)),
        ("update-gate", Shot::UpdateGate),
        ("update-clients", Shot::Update(Screen::Clients)),
        ("update-settings", Shot::Update(Screen::Settings)),
    ];
    let ordinary = (1080.0, 700.0, "");
    let smallest = (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, "-small");
    // Preserve the existing baseline names and default two-language captures.
    let languages = if all_languages {
        Language::ALL
    } else {
        &[Language::Chinese, Language::English]
    };
    for &locale in languages {
        let language_name = if locale == Language::Chinese {
            "zh"
        } else {
            locale.tag()
        };
        for (appearance, appearance_name) in [
            (WindowAppearance::Dark, "dark"),
            (WindowAppearance::Light, "light"),
        ] {
            for (width, height, size_name) in [ordinary, smallest] {
                for (name, shot) in shots {
                    let picker = name.ends_with("language-picker");
                    if picker && !all_languages {
                        continue;
                    }
                    // Exercise manual selection over Chinese on the gate, and
                    // following each system locale in Settings.
                    let (language, system) = if name == "settings-language-picker" {
                        (LanguageSetting::System, locale)
                    } else {
                        (locale.setting(), Language::Chinese)
                    };
                    let name = format!("{name}-{language_name}-{appearance_name}{size_name}");
                    if !name.contains(&only) {
                        continue;
                    }
                    let mut cx = HeadlessAppContext::with_platform(
                        gpui_platform::current_platform(true).text_system(),
                        Arc::new(UiAssets),
                        gpui_platform::current_headless_renderer,
                    );
                    cx.update(ui::assets::install_fonts);
                    let window = cx.open_window(size(px(width), px(height)), |_, cx| {
                        cx.new(|_| {
                            AllotoApp::new(new_session(shot, language, system))
                                .with_appearance(appearance)
                        })
                    })?;
                    cx.run_until_parked();
                    cx.update(|cx| {
                        window.update(cx, |app, _, cx| {
                            prepare(app.session_mut(), shot);
                            cx.notify();
                        })
                    })?;
                    finish_transitions(&mut cx, window)?;
                    for control in presses(shot) {
                        press(&mut cx, window, control)?;
                    }
                    if matches!(shot, Shot::OthersHovered) {
                        scroll_to_the_end(&mut cx, window, (width, height))?;
                        point_at(&mut cx, window, "btn-other-clients", width * 0.6, height)?;
                        finish_transitions(&mut cx, window)?;
                    }
                    if matches!(shot, Shot::ButtonHovered) {
                        let button = "btn-write-claude-desktop";
                        point_at(&mut cx, window, button, width - 80., height)?;
                        finish_transitions(&mut cx, window)?;
                    }
                    if matches!(shot, Shot::Models(Models::RowHovered)) {
                        point_at(&mut cx, window, "model-claude-opus-5-5", 300., height)?;
                        finish_transitions(&mut cx, window)?;
                    }
                    let focused = match shot {
                        Shot::Models(Models::RowFocused) => Some("model-claude-opus-5-5"),
                        Shot::Models(Models::HeadingFocused) => Some("models-every-claude"),
                        Shot::Models(Models::FindFocused) => Some("models-find"),
                        _ => None,
                    };
                    if let Some(control) = focused {
                        tab_to(&mut cx, window, control)?;
                        finish_transitions(&mut cx, window)?;
                    }
                    if matches!(shot, Shot::ButtonFocused) {
                        tab_to(&mut cx, window, "btn-write-claude-desktop")?;
                        finish_transitions(&mut cx, window)?;
                    }
                    if picker {
                        tab_to(&mut cx, window, "language-picker")?;
                        let keystroke = Keystroke::parse("enter")?;
                        cx.update_window(window.into(), |_, window, cx| {
                            window.dispatch_keystroke(keystroke.clone(), cx);
                            window.dispatch_event(
                                gpui::KeyUpEvent { keystroke }.to_platform_input(),
                                cx,
                            );
                            // Keep the focus ring in the regular window. Show
                            // the pointer appearance at the minimum size.
                            if width == MIN_WINDOW_WIDTH {
                                window.dispatch_event(
                                    MouseMoveEvent {
                                        position: point(px(width - 8.), px(8.)),
                                        ..Default::default()
                                    }
                                    .to_platform_input(),
                                    cx,
                                );
                            }
                        })?;
                        finish_transitions(&mut cx, window)?;
                        if !cx.update(|cx| {
                            window.read_with(cx, |app, _| {
                                app.focus_handle_for("language-system").is_some()
                            })
                        })? {
                            return Err("language menu did not open".into());
                        }
                    }
                    let path = out.join(format!("{name}.png"));
                    cx.capture_screenshot(window.into())?.save(&path)?;
                    println!("{}", path.display());
                }
            }
        }
    }
    Ok(())
}
