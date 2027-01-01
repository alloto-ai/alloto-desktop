//! Signing in through the browser, and turning programs on and off, as a
//! person does it: every step is a press on a control that is on the page.

#[path = "../../alloto-desktop/src/ui/mod.rs"]
mod ui;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui::{AppContext as _, InputEvent as _, TestAppContext, WindowHandle};

use ui::contract::{Account, DesktopApp, SignInProblem, Target};
use ui::copy::{Language, LanguageSetting};
use ui::credentials::{CredentialApi, SyntheticCredentials};
use ui::mock::{FakeApps, FakeCore, FakeSignIn, FakeStats};
use ui::model::{AfterSignIn, SignInNotice, SignInStage, UiSession, UpdateState};
use ui::preferences::{PreferenceApi, SyntheticPreferences};
use ui::{AllotoApp, ErrorCode, Scenario, Screen};

const KEY: &str = "sk-alloto-test-signed-in";
const EMAIL: &str = "mei@example.com";

type Answer = Result<(&'static str, &'static str), SignInProblem>;

/// One computer: what is on it, what is open, and the service it talks to.
struct Desk {
    window: WindowHandle<AllotoApp>,
    service: Arc<FakeSignIn>,
    refused: Arc<Mutex<Option<ErrorCode>>>,
    apps: Arc<FakeApps>,
    keys: Arc<SyntheticCredentials>,
    preferences: Arc<SyntheticPreferences>,
    stats: Rc<RefCell<FakeStats>>,
}

struct Setup {
    scenario: Scenario,
    answers: Vec<Answer>,
    accounts: Vec<Result<Account, SignInProblem>>,
    open: Vec<DesktopApp>,
    stored: Option<&'static str>,
    refused: Option<ErrorCode>,
    account: Option<(String, String)>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            scenario: Scenario::Full,
            answers: vec![Ok((KEY, EMAIL))],
            accounts: vec![Ok(Account::Ready)],
            open: Vec::new(),
            stored: None,
            refused: None,
            account: None,
        }
    }
}

impl Setup {
    fn start(self, cx: &mut TestAppContext) -> Desk {
        self.start_with_core(cx, std::convert::identity)
    }

    fn start_with_core(
        self,
        cx: &mut TestAppContext,
        prepare: impl FnOnce(FakeCore) -> FakeCore,
    ) -> Desk {
        let service = FakeSignIn::new(self.answers, self.accounts);
        let refused = Arc::new(Mutex::new(self.refused));
        let apps = FakeApps::running(&self.open);
        let keys = Arc::new(SyntheticCredentials::persistent(self.stored));
        let preferences = Arc::new(SyntheticPreferences::default());
        preferences
            .save_account(self.account.as_ref())
            .expect("synthetic account");
        let stats = Rc::new(RefCell::new(FakeStats::default()));
        let core = FakeCore::with_stats(self.scenario, stats.clone())
            .with_sign_in(service.clone(), refused.clone());
        let mut session = UiSession::new(Box::new(prepare(core)), Language::Chinese)
            .with_key_entry(keys.clone())
            .with_preferences(preferences.clone())
            .with_apps(Some(apps.clone()));
        session.set_language_setting(LanguageSetting::Chinese);
        let window = cx.add_window(|_, _| AllotoApp::new(session));
        let desk = Desk {
            window,
            service,
            refused,
            apps,
            keys,
            preferences,
            stats,
        };
        desk.rest(cx);
        desk
    }
}

impl Desk {
    /// Recreate the whole window and model. Only the computer, its preferences,
    /// installed programs and the remote service survive.
    fn restart(&mut self, cx: &mut TestAppContext) {
        self.window
            .update(cx, |_, window, _| window.remove_window())
            .unwrap();
        let core = FakeCore::with_stats(Scenario::Full, self.stats.clone())
            .with_sign_in(self.service.clone(), self.refused.clone());
        let session = UiSession::new(Box::new(core), Language::Chinese)
            .with_key_entry(self.keys.clone())
            .with_preferences(self.preferences.clone())
            .with_apps(Some(self.apps.clone()));
        self.window = cx.add_window(|_, _| AllotoApp::new(session));
        self.rest(cx);
    }

    /// Let everything that needs no time finish, and draw what came of it.
    fn rest(&self, cx: &mut TestAppContext) {
        for _ in 0..4 {
            cx.update_window(*self.window, |_, window, cx| {
                window.draw(cx).clear(cx);
                window.simulate_next_frame(cx);
            })
            .expect("the window is open");
            cx.background_executor.run_until_parked();
        }
    }

    fn pass(&self, cx: &mut TestAppContext, seconds: u64) {
        cx.background_executor
            .advance_clock(Duration::from_secs(seconds));
        self.rest(cx);
    }

    fn key(&self, cx: &mut TestAppContext, key: &'static str) {
        let keystroke = gpui::Keystroke::parse(key).expect("a key");
        cx.update_window(*self.window, |_, window, cx| {
            window.dispatch_keystroke(keystroke.clone(), cx);
            window.dispatch_event(gpui::KeyUpEvent { keystroke }.to_platform_input(), cx);
        })
        .expect("the window is open");
        self.rest(cx);
    }

    fn has(&self, cx: &mut TestAppContext, control: &str) -> bool {
        self.window
            .read_with(cx, |app, _| app.is_focus_mounted(control))
            .expect("the window is open")
    }

    fn focused(&self, cx: &mut TestAppContext, control: &str) -> bool {
        self.window
            .update(cx, |app, window, cx| {
                window.focused(cx).is_some() && window.focused(cx) == app.focus_handle_for(control)
            })
            .expect("the window is open")
    }

    /// Reach a control with Tab, as a person without a mouse, and press it.
    #[track_caller]
    fn press(&self, cx: &mut TestAppContext, control: &str) {
        self.rest(cx);
        for _ in 0..60 {
            if self.has(cx, control) && self.focused(cx, control) {
                self.key(cx, "enter");
                return;
            }
            self.key(cx, "tab");
        }
        panic!("Tab never reached {control}");
    }

    fn session<T>(&self, cx: &mut TestAppContext, read: impl FnOnce(&UiSession) -> T) -> T {
        self.window
            .read_with(cx, |app, _| read(app.session()))
            .expect("the window is open")
    }

    #[track_caller]
    fn assert_stage(&self, cx: &mut TestAppContext, stage: SignInStage) {
        let now = self.session(cx, |session| {
            (session.state.screen, session.sign_in_stage())
        });
        assert_eq!(now, (Screen::Key, stage));
    }

    #[track_caller]
    fn assert_in_the_list(&self, cx: &mut TestAppContext) {
        let now = self.session(cx, |session| (session.state.screen, session.connected()));
        assert_eq!(now, (Screen::Clients, true));
    }

    fn notice(&self, cx: &mut TestAppContext) -> Option<SignInNotice> {
        self.session(cx, UiSession::sign_in_notice)
    }

    fn set_up(&self, cx: &mut TestAppContext) -> Vec<&'static str> {
        self.session(cx, |session| {
            session
                .targets_set_up()
                .iter()
                .map(|target| target.client.as_str())
                .collect()
        })
    }

    fn writes(&self) -> usize {
        self.stats.borrow().configure_calls
    }

    fn sign_in(&self, cx: &mut TestAppContext) {
        self.press(cx, "btn-sign-in");
        self.assert_in_the_list(cx);
    }

    fn change_via_browser(&self, cx: &mut TestAppContext) {
        self.start_change_via_browser(cx);
        self.assert_in_the_list(cx);
    }

    fn start_change_via_browser(&self, cx: &mut TestAppContext) {
        self.press(cx, "nav-settings");
        if !self.has(cx, "btn-open-key") {
            self.press(cx, "btn-more-settings");
        }
        for control in [
            "btn-open-key",
            "btn-change-key",
            "btn-use-browser",
            "btn-sign-in",
        ] {
            self.press(cx, control);
        }
        self.rest(cx);
    }
}

// ---- signing in -----------------------------------------------------------

#[gpui::test]
async fn one_press_and_the_browser_end_in_the_list(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    desk.assert_stage(cx, SignInStage::Welcome);
    assert!(desk.focused(cx, "btn-sign-in"), "Return is enough");
    assert!(!desk.has(cx, "nav-settings"), "nothing to do there yet");

    desk.key(cx, "enter");
    let page = cx.opened_url().expect("the browser opened");
    assert_eq!(
        page,
        "https://alloto.ai/zh/console/connect?challenge=fake&state=fake&port=50000"
    );
    assert!(!page.contains(KEY));
    desk.assert_in_the_list(cx);
    assert!(desk.keys.stored_matches(KEY));
    assert_eq!(desk.preferences.current_remember_key(), Some(true));

    desk.press(cx, "nav-settings");
    let text = desk.session(cx, UiSession::text_snapshot);
    assert!(text.iter().any(|line| line.contains(EMAIL)), "{text:?}");
    assert!(!text.iter().any(|line| line.contains(KEY)));
}

#[gpui::test]
async fn an_answer_other_than_yes_leads_back_to_the_button(cx: &mut TestAppContext) {
    let problems = [
        SignInProblem::Denied,
        SignInProblem::Expired,
        SignInProblem::KeyLimit,
        SignInProblem::Suspended,
        SignInProblem::Offline,
        SignInProblem::Unavailable,
    ];
    let desk = Setup {
        answers: problems
            .iter()
            .map(|problem| Err(*problem))
            .chain([Ok((KEY, EMAIL))])
            .collect(),
        ..Setup::default()
    }
    .start(cx);
    for problem in problems {
        desk.press(cx, "btn-sign-in");
        desk.assert_stage(cx, SignInStage::Welcome);
        assert_eq!(desk.notice(cx), Some(SignInNotice::Problem(problem)));
        assert!(!desk.keys.stored_matches(KEY));
    }
    // The same button works the next time.
    desk.sign_in(cx);
    assert_eq!(desk.notice(cx), None);
}

#[gpui::test]
async fn a_key_that_comes_after_cancel_is_given_back(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    let (round, wait) = desk
        .window
        .update(cx, |app, _, cx| {
            let session = app.session_mut();
            let (round, api) = session.begin_sign_in().expect("signing in starts");
            let wait = session.sign_in_started(round, api.start());
            cx.notify();
            (round, wait.expect("the browser is asked"))
        })
        .expect("the window is open");
    desk.assert_stage(cx, SignInStage::Waiting);
    desk.press(cx, "btn-open-again");
    assert!(
        cx.opened_url()
            .expect("again")
            .contains("/console/connect?")
    );
    desk.press(cx, "btn-cancel-sign-in");
    desk.assert_stage(cx, SignInStage::Welcome);

    // The person had allowed it a moment before.
    let after = desk
        .window
        .update(cx, |app, _, _| {
            app.session_mut().finish_sign_in(round, wait())
        })
        .expect("the window is open");
    let AfterSignIn::Revoke(revoke) = after else {
        panic!("a key nobody waits for must not stay valid");
    };
    assert!(revoke());
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    desk.rest(cx);
    desk.assert_stage(cx, SignInStage::Welcome);
    assert!(!desk.keys.stored_matches(KEY));
}

#[gpui::test]
async fn an_account_without_a_plan_waits_for_one(cx: &mut TestAppContext) {
    let desk = Setup {
        accounts: vec![
            Ok(Account::Empty),
            Ok(Account::Empty),
            Err(SignInProblem::Offline),
            Ok(Account::Empty),
            Ok(Account::Ready),
        ],
        ..Setup::default()
    }
    .start(cx);
    desk.press(cx, "btn-sign-in");
    desk.assert_stage(cx, SignInStage::NoPlan);
    assert!(
        desk.keys.stored_matches(KEY),
        "closing the app now must not lose the sign-in"
    );
    assert_eq!(desk.notice(cx), None);
    desk.press(cx, "btn-choose-plan");
    assert_eq!(
        cx.opened_url().as_deref(),
        Some("https://alloto.ai/zh/pricing")
    );

    // Asking says what came of it. The checks in between say nothing.
    desk.press(cx, "btn-bought");
    desk.assert_stage(cx, SignInStage::NoPlan);
    assert_eq!(desk.notice(cx), Some(SignInNotice::StillNoPlan));
    desk.pass(cx, 5);
    desk.pass(cx, 5);
    desk.assert_stage(cx, SignInStage::NoPlan);
    assert_eq!(desk.notice(cx), Some(SignInNotice::StillNoPlan));

    // The plan arrives, and nobody has to press anything.
    desk.pass(cx, 5);
    desk.assert_in_the_list(cx);
    let asked = desk.service.accounts.lock().unwrap().len();
    desk.pass(cx, 60);
    assert_eq!(desk.service.accounts.lock().unwrap().len(), asked);
}

#[gpui::test]
async fn another_account_can_be_used_instead_of_buying(cx: &mut TestAppContext) {
    let desk = Setup {
        answers: vec![
            Ok((KEY, EMAIL)),
            Ok(("sk-alloto-test-other", "lin@example.com")),
        ],
        accounts: vec![Ok(Account::Empty), Ok(Account::Ready)],
        ..Setup::default()
    }
    .start(cx);
    desk.press(cx, "btn-sign-in");
    desk.assert_stage(cx, SignInStage::NoPlan);
    desk.press(cx, "btn-other-account");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    desk.sign_in(cx);
    assert!(desk.keys.stored_matches("sk-alloto-test-other"));
}

#[gpui::test]
async fn the_next_start_goes_on_where_the_last_one_stopped(cx: &mut TestAppContext) {
    let stored = Some(KEY);
    let start = |cx: &mut TestAppContext, refused, accounts| {
        Setup {
            stored,
            refused,
            accounts,
            ..Setup::default()
        }
        .start(cx)
    };
    // Signed in, with a plan.
    let desk = start(cx, None, vec![Ok(Account::Ready)]);
    desk.assert_in_the_list(cx);
    assert_eq!(cx.opened_url(), None);

    // A discoverable catalog says nothing about the customer's funds.
    let desk = start(cx, None, vec![Ok(Account::Empty), Ok(Account::Ready)]);
    desk.assert_stage(cx, SignInStage::NoPlan);
    assert!(!desk.has(cx, "btn-write-claude-desktop"));
    assert!(desk.keys.stored_matches(KEY));
    desk.pass(cx, 5);
    desk.assert_in_the_list(cx);

    // Signed out on the website.
    let desk = start(cx, Some(ErrorCode::InvalidKey), vec![Ok(Account::Ready)]);
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(desk.notice(cx), Some(SignInNotice::SignedOut));

    // Without a connection the list stays, and so does the way back.
    let desk = start(cx, Some(ErrorCode::Network), vec![Ok(Account::Ready)]);
    assert_eq!(
        desk.session(cx, |session| session.state.screen),
        Screen::Clients
    );
    assert!(desk.has(cx, "btn-retry-connection"));
    *desk.refused.lock().unwrap() = None;
    desk.press(cx, "btn-retry-connection");
    desk.assert_in_the_list(cx);
}

#[gpui::test]
async fn a_saved_browser_key_waits_for_funds_even_when_models_are_visible(cx: &mut TestAppContext) {
    let desk = Setup {
        stored: Some(KEY),
        account: Some((alloto_core::sign_in::fingerprint(KEY), EMAIL.into())),
        accounts: vec![Ok(Account::Empty), Ok(Account::Ready)],
        ..Setup::default()
    }
    .start(cx);
    desk.assert_stage(cx, SignInStage::NoPlan);
    assert!(!desk.has(cx, "btn-write-claude-desktop"));
    assert!(desk.session(cx, UiSession::signed_in));
    desk.press(cx, "btn-bought");
    desk.assert_in_the_list(cx);
    desk.press(cx, "btn-write-claude-desktop");
    assert_eq!(desk.set_up(cx), ["claude-desktop"]);
    assert!(desk.keys.stored_matches(KEY));
}

#[gpui::test]
async fn an_unreadable_account_does_not_unlock_a_saved_key(cx: &mut TestAppContext) {
    let desk = Setup {
        stored: Some(KEY),
        accounts: vec![Err(SignInProblem::Offline), Ok(Account::Ready)],
        ..Setup::default()
    }
    .start(cx);
    assert!(!desk.session(cx, UiSession::connected));
    assert!(desk.keys.stored_matches(KEY));
    desk.press(cx, "btn-retry-connection");
    desk.assert_in_the_list(cx);
}

#[gpui::test]
async fn an_empty_replacement_account_keeps_restore_and_retry_available(cx: &mut TestAppContext) {
    let desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        accounts: vec![Ok(Account::Ready), Ok(Account::Empty), Ok(Account::Ready)],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.start_change_via_browser(cx);
    assert!(!desk.session(cx, UiSession::connected));
    assert_eq!(desk.writes(), 1);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert!(desk.has(cx, "btn-choose-plan"));
    assert!(desk.has(cx, "btn-undo-claude-desktop"));
    desk.press(cx, "btn-retry-connection");
    desk.assert_in_the_list(cx);
    assert_eq!(desk.writes(), 2);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn a_pasted_key_with_models_still_needs_funds(cx: &mut TestAppContext) {
    let desk = Setup {
        accounts: vec![Ok(Account::Empty), Ok(Account::Ready)],
        ..Setup::default()
    }
    .start(cx);
    desk.press(cx, "btn-enter-key");
    desk.window
        .update(cx, |app, _, cx| {
            app.session_mut()
                .paste_key_text("sk-alloto-test-pasted")
                .unwrap();
            cx.notify();
        })
        .unwrap();
    desk.press(cx, "btn-continue-key");
    desk.assert_stage(cx, SignInStage::NoPlan);
    assert!(!desk.has(cx, "btn-write-claude-desktop"));
    assert_eq!(desk.writes(), 0);
    desk.pass(cx, 5);
    desk.assert_in_the_list(cx);
    assert!(!desk.session(cx, UiSession::signed_in));
}

#[gpui::test]
async fn a_key_can_still_be_pasted(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    desk.press(cx, "btn-enter-key");
    desk.assert_stage(cx, SignInStage::Manual);
    desk.press(cx, "btn-create-key");
    assert_eq!(
        cx.opened_url().as_deref(),
        Some("https://alloto.ai/zh/console/keys")
    );
    desk.press(cx, "btn-use-browser");
    desk.assert_stage(cx, SignInStage::Welcome);
    desk.press(cx, "btn-enter-key");
    desk.window
        .update(cx, |app, _, cx| {
            app.session_mut()
                .paste_key_text("sk-alloto-test-pasted")
                .expect("a key");
            cx.notify();
        })
        .expect("the window is open");
    desk.press(cx, "btn-continue-key");
    desk.assert_in_the_list(cx);

    // Someone else may use this key, so signing out leaves it valid.
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
}

// ---- signing out ----------------------------------------------------------

#[gpui::test]
async fn failed_restore_keeps_the_login_until_an_explicit_decision(cx: &mut TestAppContext) {
    let desk = Setup {
        scenario: Scenario::ActionRequestFailed,
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert_eq!(desk.stats.borrow().undo_calls, 1);
    assert!(desk.keys.stored_matches(KEY));
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert_eq!(desk.set_up(cx), ["claude-desktop"]);
    assert!(desk.session(cx, |s| s.state.notice.is_some()));
    assert!(desk.has(cx, "dialog-sign-out-anyway"));
    assert!(!desk.has(cx, "dialog-confirm"));
    desk.key(cx, "enter");
    assert!(desk.keys.stored_matches(KEY));
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    desk.key(cx, "escape");
    assert!(desk.session(cx, UiSession::signed_in));
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert_eq!(desk.stats.borrow().undo_calls, 2);
    desk.press(cx, "dialog-sign-out-anyway");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn a_partial_restore_retries_only_the_remaining_program(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "btn-write-codex");
    let claude = Target::native(ui::ClientId::from_static("claude-desktop"));
    desk.stats.borrow_mut().fail_next_restore = Some(claude.clone());
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert!(desk.has(cx, "dialog-sign-out-anyway"));
    assert!(desk.keys.stored_matches(KEY));
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert!(desk.session(cx, |s| s.state.notice.as_ref().unwrap().contains("Claude")));
    desk.press(cx, "dialog-cancel");
    assert_eq!(desk.set_up(cx), ["claude-desktop"]);
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(desk.stats.borrow().last_undo_targets, [claude]);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn signing_out_puts_everything_back(cx: &mut TestAppContext) {
    let desk = Setup {
        open: vec![DesktopApp::ChatGpt],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "btn-write-codex");
    desk.press(cx, "dialog-confirm");
    assert_eq!(desk.set_up(cx), ["claude-desktop", "codex"]);
    let log = desk.apps.log().len();

    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.key(cx, "escape");
    assert_eq!(desk.set_up(cx).len(), 2, "Escape changes nothing");
    assert!(desk.keys.stored_matches(KEY));

    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(desk.notice(cx), None);
    assert!(desk.set_up(cx).is_empty());
    assert!(!desk.keys.stored_matches(KEY));
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert_eq!(desk.preferences.load_account(), None);
    assert_eq!(desk.apps.log()[log..], ["quit ChatGPT", "open ChatGPT"]);
    assert!(!desk.session(cx, UiSession::has_key));
}

#[gpui::test]
async fn signing_out_retries_busy_codex_chats_without_reopening_the_window(
    cx: &mut TestAppContext,
) {
    let open = Rc::new(std::cell::Cell::new(0));
    let desk =
        Setup::default().start_with_core(cx, |core| core.with_earlier_chats(3, open.clone()));
    desk.sign_in(cx);
    desk.press(cx, "earlier-chats");
    desk.press(cx, "btn-write-codex");
    assert_eq!(desk.set_up(cx), ["codex"]);
    assert!(desk.session(cx, UiSession::earlier_chats_on));
    assert!(!desk.session(cx, UiSession::earlier_chats_waiting));
    let before = desk.stats.borrow().chat_sync_calls;
    desk.pass(cx, 6);
    assert_eq!(
        desk.stats.borrow().chat_sync_calls,
        before,
        "no prior retry"
    );

    // The CLI still has a chat open when the desktop login is retired.
    open.set(1);
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert!(!desk.keys.stored_matches(KEY));
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert!(desk.session(cx, UiSession::earlier_chats_waiting));
    assert_eq!(desk.stats.borrow().chat_sync_calls, before + 1);

    open.set(0);
    desk.pass(cx, 6);
    assert!(!desk.session(cx, UiSession::earlier_chats_waiting));
    assert_eq!(desk.stats.borrow().chat_sync_calls, before + 2);
    desk.pass(cx, 6);
    assert_eq!(
        desk.stats.borrow().chat_sync_calls,
        before + 2,
        "retry stops"
    );
    assert_eq!(desk.stats.borrow().undo_calls, 1);
    desk.assert_stage(cx, SignInStage::Welcome);
}

#[gpui::test]
async fn signing_out_after_only_claude_never_syncs_codex_chats(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-tools");
    desk.press(cx, "btn-write-claude-code");
    assert_eq!(desk.set_up(cx), ["claude-code"]);
    let before = desk.stats.borrow().chat_sync_calls;
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    desk.pass(cx, 6);
    assert_eq!(desk.stats.borrow().undo_calls, 1);
    assert_eq!(desk.stats.borrow().chat_sync_calls, before);
}

#[gpui::test]
async fn signing_out_without_a_connection_says_that_the_key_still_works(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    desk.sign_in(cx);
    desk.service.sign_out_fails.store(true, Ordering::Relaxed);
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(desk.notice(cx), Some(SignInNotice::KeyStillWorks));
    assert!(!desk.keys.stored_matches(KEY));
}

// ---- turning programs on and off ------------------------------------------

#[gpui::test]
async fn a_program_that_is_closed_is_turned_on_without_a_question(cx: &mut TestAppContext) {
    let desk = Setup::default().start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    assert_eq!(desk.set_up(cx), ["claude-desktop"]);
    assert!(desk.apps.log().is_empty(), "nothing had to close");
    assert!(!desk.has(cx, "btn-reopen-claude-desktop"));

    // What to do next is one press away, and so is help.
    desk.press(cx, "btn-no-reply");
    let page = cx.opened_url().expect("the website opened");
    assert!(page.starts_with("https://alloto.ai/zh/console/tickets?report="));
    assert!(page.contains("claude-desktop") && !page.contains(KEY));
    desk.press(cx, "btn-open-app");
    assert_eq!(desk.apps.log(), ["open Claude"]);
}

#[gpui::test]
async fn an_open_program_closes_before_the_change_and_opens_after_it(cx: &mut TestAppContext) {
    let desk = Setup {
        open: vec![DesktopApp::Claude, DesktopApp::ChatGpt],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    assert!(desk.focused(cx, "dialog-confirm"));
    assert!(
        desk.apps.log().is_empty(),
        "nothing happens before the answer"
    );

    // Tab stays with the question.
    for _ in 0..4 {
        desk.key(cx, "tab");
        assert!(desk.focused(cx, "dialog-cancel") || desk.focused(cx, "dialog-confirm"));
    }
    desk.press(cx, "dialog-cancel");
    assert!(!desk.has(cx, "dialog-confirm"));
    assert_eq!((desk.writes(), desk.apps.log().len()), (0, 0));

    // It wants to save something first.
    desk.apps.stubborn.store(true, Ordering::Relaxed);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "dialog-confirm");
    assert_eq!(desk.apps.log(), ["quit Claude"]);
    desk.pass(cx, 5);
    assert_eq!(desk.writes(), 0, "it is still open");
    assert!(desk.has(cx, "dialog-cancel") && !desk.has(cx, "dialog-confirm"));
    desk.apps.close(DesktopApp::Claude);
    desk.pass(cx, 5);
    assert_eq!(desk.apps.log(), ["quit Claude", "open Claude"]);
    assert_eq!(desk.writes(), 1);
    assert_eq!(desk.set_up(cx), ["claude-desktop"]);
    assert!(!desk.has(cx, "dialog-cancel"));
    assert!(desk.has(cx, "btn-open-app"));
    assert!(
        !desk.has(cx, "btn-reopen-claude-desktop"),
        "it has started again since"
    );
}

#[gpui::test]
async fn giving_up_on_a_program_that_stays_open_changes_nothing(cx: &mut TestAppContext) {
    let desk = Setup {
        open: vec![DesktopApp::Claude],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.apps.stubborn.store(true, Ordering::Relaxed);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "dialog-confirm");
    desk.press(cx, "dialog-cancel");
    // It closes later for a reason of its own.
    desk.apps.close(DesktopApp::Claude);
    desk.pass(cx, 5);
    assert_eq!(desk.writes(), 0);
    assert_eq!(desk.apps.log(), ["quit Claude"]);
    assert!(desk.has(cx, "btn-write-claude-desktop"));
}

#[gpui::test]
async fn signing_in_again_gives_the_new_key_to_what_is_turned_on(cx: &mut TestAppContext) {
    let desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "btn-tools");
    desk.press(cx, "btn-write-claude-code");
    let before = desk.writes();
    desk.apps.running.lock().unwrap().push(DesktopApp::Claude);

    desk.change_via_browser(cx);
    assert_eq!(desk.writes(), before + 2);
    // The open one still has the old key.
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    let logged = desk.apps.log().len();
    desk.press(cx, "btn-reopen-claude-desktop");
    desk.press(cx, "dialog-confirm");
    assert_eq!(desk.apps.log()[logged..], ["quit Claude", "open Claude"]);
    assert_eq!(desk.writes(), before + 2, "opening it again is enough");
    assert!(!desk.has(cx, "btn-reopen-claude-desktop"));
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert!(desk.keys.stored_matches("sk-alloto-test-second"));
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert_eq!(
        *desk.service.signed_out.lock().unwrap(),
        [KEY, "sk-alloto-test-second"]
    );
}

#[gpui::test]
async fn signing_out_before_reopening_retires_both_browser_keys(cx: &mut TestAppContext) {
    let desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.apps.running.lock().unwrap().push(DesktopApp::Claude);
    desk.change_via_browser(cx);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert!(desk.has(cx, "btn-review-keys"));
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.assert_stage(cx, SignInStage::Welcome);
    assert_eq!(
        *desk.service.signed_out.lock().unwrap(),
        [KEY, "sk-alloto-test-second"]
    );
}

#[gpui::test]
async fn a_failed_rewrite_does_not_disable_the_key_still_on_disk(cx: &mut TestAppContext) {
    let desk = Setup {
        scenario: Scenario::ActionRequestFailed,
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.change_via_browser(cx);
    assert_eq!(desk.writes(), 2);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    desk.press(cx, "btn-review-keys");
    assert_eq!(
        cx.opened_url().as_deref(),
        Some("https://alloto.ai/zh/console/keys")
    );
}

#[gpui::test]
async fn a_failed_retirement_points_to_keys_and_leaves_the_new_login_usable(
    cx: &mut TestAppContext,
) {
    let desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.service.sign_out_fails.store(true, Ordering::Relaxed);
    desk.change_via_browser(cx);
    desk.assert_in_the_list(cx);
    assert!(desk.keys.stored_matches("sk-alloto-test-second"));
    assert!(desk.has(cx, "btn-review-keys"));
    desk.service.sign_out_fails.store(false, Ordering::Relaxed);
    desk.pass(cx, 6);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert!(!desk.has(cx, "btn-review-keys"));
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert_eq!(
        *desk.service.signed_out.lock().unwrap(),
        [KEY, "sk-alloto-test-second"]
    );
    assert_eq!(desk.notice(cx), None);
}

#[gpui::test]
async fn restart_keeps_the_running_program_on_its_old_key_until_it_closes(cx: &mut TestAppContext) {
    let mut desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.apps.running.lock().unwrap().push(DesktopApp::Claude);
    desk.change_via_browser(cx);
    let writes = desk.writes();
    desk.restart(cx);
    desk.assert_in_the_list(cx);
    assert!(desk.has(cx, "btn-reopen-claude-desktop"));
    desk.pass(cx, 30);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert_eq!(desk.writes(), writes);
    assert!(desk.apps.log().is_empty());
    desk.apps.close(DesktopApp::Claude);
    desk.pass(cx, 30);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert!(desk.keys.stored_matches("sk-alloto-test-second"));
    desk.restart(cx);
    desk.pass(cx, 60);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn restart_retries_offline_retirement_without_rewriting_a_switched_client(
    cx: &mut TestAppContext,
) {
    let mut desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.service.sign_out_fails.store(true, Ordering::Relaxed);
    desk.change_via_browser(cx);
    let writes = desk.writes();
    desk.restart(cx);
    assert!(desk.has(cx, "btn-review-keys"));
    desk.service.sign_out_fails.store(false, Ordering::Relaxed);
    desk.pass(cx, 60);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert_eq!(desk.writes(), writes);
    assert!(desk.keys.stored_matches("sk-alloto-test-second"));
    assert!(!desk.has(cx, "btn-review-keys"));
}

#[gpui::test]
async fn restart_during_an_offline_switch_waits_for_the_new_account_before_writing(
    cx: &mut TestAppContext,
) {
    let mut desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        accounts: vec![Ok(Account::Ready), Err(SignInProblem::Offline)],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.start_change_via_browser(cx);
    desk.restart(cx);
    assert_eq!(desk.writes(), 1);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    *desk.service.accounts.lock().unwrap() = [Ok(Account::Ready)].into();
    desk.pass(cx, 12);
    desk.assert_in_the_list(cx);
    assert_eq!(desk.writes(), 2);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn restart_after_offline_logout_does_not_sign_in_with_the_cleanup_key(
    cx: &mut TestAppContext,
) {
    let mut desk = Setup::default().start(cx);
    desk.sign_in(cx);
    desk.service.sign_out_fails.store(true, Ordering::Relaxed);
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert!(!desk.keys.stored_is_some());
    desk.service.sign_out_fails.store(false, Ordering::Relaxed);
    desk.restart(cx);
    desk.assert_stage(cx, SignInStage::Welcome);
    assert!(!desk.session(cx, UiSession::signed_in));
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    desk.restart(cx);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn all_old_processes_must_exit_even_across_multiple_launches(cx: &mut TestAppContext) {
    let mut desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.press(cx, "btn-write-codex");
    desk.apps
        .running
        .lock()
        .unwrap()
        .extend([DesktopApp::Claude, DesktopApp::ChatGpt]);
    desk.change_via_browser(cx);
    let writes = desk.writes();
    desk.apps.close(DesktopApp::ChatGpt);
    desk.restart(cx);
    desk.pass(cx, 10);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert!(desk.keys.read_cleanup().unwrap().is_some());
    // Claude exited and reopened before this computer started Alloto again.
    desk.apps.process_id.store(42, Ordering::Relaxed);
    desk.restart(cx);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    assert!(desk.keys.read_cleanup().unwrap().is_none());
    assert_eq!(desk.writes(), writes);
    assert!(desk.apps.log().is_empty());
}

#[gpui::test]
async fn a_second_switch_preserves_each_unconfirmed_login(cx: &mut TestAppContext) {
    let mut desk = Setup {
        answers: vec![
            Ok((KEY, EMAIL)),
            Ok(("sk-alloto-test-second", EMAIL)),
            Ok(("sk-alloto-test-third", EMAIL)),
        ],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.service.sign_out_fails.store(true, Ordering::Relaxed);
    desk.change_via_browser(cx);
    desk.press(cx, "btn-write-claude-desktop");
    desk.apps.running.lock().unwrap().push(DesktopApp::Claude);
    desk.change_via_browser(cx);
    desk.service.sign_out_fails.store(false, Ordering::Relaxed);
    desk.restart(cx);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    desk.restart(cx);
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
    desk.apps.close(DesktopApp::Claude);
    desk.pass(cx, 10);
    assert_eq!(
        *desk.service.signed_out.lock().unwrap(),
        [KEY, "sk-alloto-test-second"]
    );
    assert!(desk.keys.stored_matches("sk-alloto-test-third"));
    assert!(desk.keys.read_cleanup().unwrap().is_none());
}

#[gpui::test]
async fn pasting_an_old_key_cancels_its_pending_revocation(cx: &mut TestAppContext) {
    let mut desk = Setup::default().start(cx);
    desk.sign_in(cx);
    desk.service.sign_out_fails.store(true, Ordering::Relaxed);
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert!(desk.keys.read_cleanup().unwrap().is_some());
    desk.press(cx, "btn-enter-key");
    desk.window
        .update(cx, |app, _, cx| {
            app.session_mut().paste_key_text(KEY).unwrap();
            cx.notify();
        })
        .unwrap();
    desk.press(cx, "btn-continue-key");
    desk.assert_in_the_list(cx);
    assert!(!desk.session(cx, UiSession::signed_in));
    desk.service.sign_out_fails.store(false, Ordering::Relaxed);
    desk.pass(cx, 65);
    assert!(desk.keys.read_cleanup().unwrap().is_none());
    desk.restart(cx);
    desk.assert_in_the_list(cx);
    assert!(!desk.session(cx, UiSession::signed_in));
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    desk.restart(cx);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
}

#[gpui::test]
async fn a_failed_save_never_retires_the_key_still_in_the_login_store(cx: &mut TestAppContext) {
    let mut desk = Setup {
        answers: vec![Ok((KEY, EMAIL)), Ok(("sk-alloto-test-second", EMAIL))],
        accounts: vec![Ok(Account::Ready), Err(SignInProblem::Offline)],
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    desk.keys
        .fail_next(alloto_credentials::CredentialError::AccessDenied);
    desk.start_change_via_browser(cx);
    assert!(desk.keys.stored_matches(KEY));
    *desk.service.accounts.lock().unwrap() = [Ok(Account::Ready)].into();
    desk.pass(cx, 12);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    desk.restart(cx);
    desk.assert_in_the_list(cx);
    assert!(desk.keys.stored_matches(KEY));
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    assert!(desk.keys.read_cleanup().unwrap().is_none());
}

#[gpui::test]
async fn replacing_a_saved_manual_key_never_revokes_it(cx: &mut TestAppContext) {
    let desk = Setup {
        stored: Some("sk-alloto-test-pasted"),
        ..Setup::default()
    }
    .start(cx);
    desk.assert_in_the_list(cx);
    desk.change_via_browser(cx);
    assert!(desk.service.signed_out.lock().unwrap().is_empty());
    desk.press(cx, "nav-settings");
    desk.press(cx, "btn-sign-out");
    desk.press(cx, "dialog-confirm");
    assert_eq!(*desk.service.signed_out.lock().unwrap(), [KEY]);
}

#[gpui::test]
async fn a_computer_without_a_program_shows_where_to_get_one(cx: &mut TestAppContext) {
    let desk = Setup {
        scenario: Scenario::EmptyMachine,
        ..Setup::default()
    }
    .start(cx);
    desk.sign_in(cx);
    for (button, address) in [
        ("btn-get-claude-desktop", "https://claude.ai/download"),
        ("btn-get-codex", "https://chatgpt.com/download"),
    ] {
        desk.press(cx, button);
        assert_eq!(cx.opened_url().as_deref(), Some(address));
    }
    let looked = desk.stats.borrow().status_calls;
    let mut visual = gpui::VisualTestContext::from_window(*desk.window, cx);
    visual.deactivate_window();
    visual.update(|window, _| window.activate_window());
    desk.rest(cx);
    assert!(
        desk.stats.borrow().status_calls > looked,
        "coming back from installing one finds it"
    );
}

// ---- layout ---------------------------------------------------------------

/// The longest words of every language fit into the smallest window. Only the
/// page for pasting a key may scroll, below its field.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn every_step_fits_the_smallest_window_in_every_language(cx: &mut TestAppContext) {
    use ui::{MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH};
    let cx = &mut TestAppContext::build_with_text_system(
        cx.dispatcher.clone(),
        cx.test_function_name(),
        Arc::new(gpui_platform_apple::AppleTextSystem::new()),
    );
    assert!(cx.update(ui::assets::install_fonts));
    let steps: [(&[&str], &[&'static str]); 6] = [
        (&[], &["btn-sign-in", "btn-enter-key", "btn-help"]),
        (
            &["btn-sign-in"],
            &["btn-choose-plan", "btn-bought", "btn-other-account"],
        ),
        (
            &["btn-enter-key"],
            &["btn-paste-key", "btn-continue-key-disabled"],
        ),
        (
            &["btn-sign-in", "btn-write-claude-desktop"],
            &["dialog", "dialog-cancel", "dialog-confirm"],
        ),
        (
            &["btn-sign-in", "nav-settings", "btn-sign-out"],
            &["dialog", "dialog-cancel", "dialog-confirm"],
        ),
        (
            &[
                "btn-sign-in",
                "btn-write-claude-desktop",
                "dialog-confirm",
                "nav-settings",
                "btn-sign-out",
                "dialog-confirm",
            ],
            &["dialog", "dialog-cancel", "dialog-sign-out-anyway"],
        ),
    ];
    for &language in Language::ALL {
        for (index, (presses, controls)) in steps.into_iter().enumerate() {
            let desk = Setup {
                scenario: if index == 5 {
                    Scenario::ActionRequestFailed
                } else {
                    Scenario::Full
                },
                accounts: vec![Ok(if index == 1 {
                    Account::Empty
                } else {
                    Account::Ready
                })],
                open: vec![DesktopApp::Claude],
                ..Setup::default()
            }
            .start(cx);
            desk.window
                .update(cx, |app, _, cx| {
                    app.session_mut().set_language_setting(language.setting());
                    app.session_mut().state.settings.update = UpdateState::Idle;
                    cx.notify();
                })
                .expect("the window is open");
            let size = gpui::size(gpui::px(MIN_WINDOW_WIDTH), gpui::px(MIN_WINDOW_HEIGHT));
            let visual = gpui::VisualTestContext::from_window(*desk.window, cx);
            visual.simulate_resize(size);
            for control in presses {
                desk.press(cx, control);
            }
            desk.pass(cx, 1);
            let mut visual = gpui::VisualTestContext::from_window(*desk.window, cx);
            for &control in controls {
                let bounds = visual
                    .debug_bounds(control)
                    .unwrap_or_else(|| panic!("{language:?}: {control} is not there"));
                assert!(
                    bounds.left() >= gpui::px(0.)
                        && bounds.top() >= gpui::px(0.)
                        && bounds.right() <= size.width
                        && (bounds.bottom() <= size.height
                            || control.starts_with("btn-continue-key")),
                    "{language:?}: {control} at {bounds:?}"
                );
            }
        }
    }
}

/// Only the browser's own page gets the challenge, and support never sees it.
#[gpui::test]
async fn the_message_to_support_names_the_problem_and_no_secret(cx: &mut TestAppContext) {
    let desk = Setup {
        answers: vec![Err(SignInProblem::Unavailable)],
        ..Setup::default()
    }
    .start(cx);
    desk.press(cx, "btn-sign-in");
    desk.press(cx, "btn-help");
    let page = cx.opened_url().expect("the website opened");
    assert!(page.contains("Unavailable"), "{page}");
    assert!(!page.contains("fake"), "{page}");
    let target = Target::native(ui::ClientId::from_static("codex"));
    assert!(!desk.session(cx, |session| session.can_undo(&target)));
}
