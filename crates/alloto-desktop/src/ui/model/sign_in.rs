//! Signing in through the browser, and the account behind the key in use.
//!
//! The view runs every job off the UI thread and hands the result back with
//! the round it belongs to, so an answer to a sign-in that was given up
//! changes nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use alloto_core::sign_in::{encode, fingerprint};
use zeroize::Zeroizing;

use super::super::contract::{
    Account, ApiKey, ErrorCode, KeyValidator, SignInApi, SignInAttempt, SignInProblem, SignedIn,
};
use super::*;

/// What the window shows until a key is ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInStage {
    Welcome,
    /// The browser is about to open, or is open and has not answered.
    Waiting,
    /// Signed in; the account and its models are being read.
    Preparing,
    /// Signed in with nothing to pay with.
    NoPlan,
    /// The person pastes a key.
    Manual,
}

/// Why the first page is shown again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInNotice {
    Problem(SignInProblem),
    /// The service no longer takes the key of this computer.
    SignedOut,
    /// Signed out here while the service could not be told.
    KeyStillWorks,
    /// The person has paid, and the service does not know yet.
    StillNoPlan,
}

type Job<T> = Box<dyn FnOnce() -> T + Send>;

/// One look at the account, tagged with the round that asked.
pub struct AccountJob {
    pub round: u64,
    pub run: Job<Result<Account, SignInProblem>>,
}

/// What to do once the browser has answered.
pub enum AfterSignIn {
    Nothing,
    /// Nobody waits for this key any more, so it must not stay valid.
    Revoke(Job<bool>),
    Save(CredentialJob),
    CheckKey,
}

/// What the account check calls for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterAccount {
    Nothing,
    CheckKey,
}

/// Catalog visibility alone does not prove that the account can pay. Keep
/// both reads on the very same key, in one revision-checked background job.
struct ConnectionCheck {
    api: Arc<dyn SignInApi>,
    models: Arc<dyn KeyValidator>,
    wait: bool,
}

impl KeyValidator for ConnectionCheck {
    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        match self.api.account(key, self.wait) {
            Ok(Account::Ready) => self.models.validate(key),
            Ok(Account::Empty) => Err(Issue::new(ErrorCode::NoPlan)),
            Ok(Account::Unknown) => Err(Issue::new(ErrorCode::InvalidKey)),
            Err(_) => Err(Issue::new(ErrorCode::Network)),
        }
    }
}

#[derive(Default)]
pub(super) struct SignIn {
    api: Option<Arc<dyn SignInApi>>,
    stage: Option<SignInStage>,
    round: u64,
    cancelled: Arc<AtomicBool>,
    /// The page opened for this round.
    address: String,
    notice: Option<SignInNotice>,
    /// The account a browser sign-in named, and the key it is for.
    account: Option<(String, String)>,
    /// The person asked whether the plan has arrived.
    asking: bool,
    /// Programs set up earlier still have the key before this one.
    renew: bool,
    // Never persist an extra credential or put one in the display state.
    previous: Vec<PreviousLogin>,
    previous_revoke_failed: bool,
}

struct PreviousLogin {
    key: Zeroizing<String>,
    targets: Vec<Target>,
}

impl SignIn {
    pub fn new(api: Option<Arc<dyn SignInApi>>) -> Self {
        Self {
            api,
            ..Self::default()
        }
    }
}

impl UiSession {
    pub(super) fn connection_check(&self) -> Option<Arc<dyn KeyValidator>> {
        let models = self.validator.clone()?;
        let Some(api) = self.sign_in.api.clone() else {
            // Offline previews and isolated model-only test endpoints.
            return Some(models);
        };
        Some(Arc::new(ConnectionCheck {
            api,
            models,
            wait: self.state.screen == Screen::Key
                && self.sign_in_stage() == SignInStage::Preparing,
        }))
    }

    pub fn can_sign_in(&self) -> bool {
        self.sign_in.api.is_some()
    }

    pub fn sign_in_stage(&self) -> SignInStage {
        if self.can_sign_in() {
            self.sign_in.stage.unwrap_or(SignInStage::Welcome)
        } else {
            SignInStage::Manual
        }
    }

    pub fn sign_in_notice(&self) -> Option<SignInNotice> {
        self.sign_in.notice
    }

    pub fn asking_about_plan(&self) -> bool {
        self.sign_in.asking
    }

    fn enter_stage(&mut self, stage: SignInStage) {
        self.sign_in.stage = Some(stage);
        self.sign_in.notice = None;
        self.sign_in.asking = false;
        self.set_screen(Screen::Key);
    }

    /// Back to the first page, saying why.
    pub fn show_welcome(&mut self, notice: Option<SignInNotice>) {
        self.leave_round();
        self.enter_stage(SignInStage::Welcome);
        self.sign_in.notice = notice;
    }

    pub fn enter_key_by_hand(&mut self) {
        self.remember_browser_login();
        self.leave_round();
        self.enter_stage(SignInStage::Manual);
        // What is wrong with an earlier key says nothing about the next one.
        if matches!(self.state.key_state, KeyState::Invalid(_)) {
            self.state.key_state = KeyState::Missing;
        }
    }

    fn leave_round(&mut self) {
        self.sign_in.cancelled.store(true, Ordering::Relaxed);
        self.sign_in.round += 1;
    }

    /// Start one sign-in. The answer goes to [`Self::sign_in_started`].
    pub fn begin_sign_in(&mut self) -> Option<(u64, Arc<dyn SignInApi>)> {
        let api = self.sign_in.api.clone()?;
        if self.key_entry_is_pending() || self.refuse_restart_write() {
            return None;
        }
        self.remember_browser_login();
        self.leave_round();
        self.sign_in.cancelled = Arc::default();
        self.sign_in.address.clear();
        self.enter_stage(SignInStage::Waiting);
        Some((self.sign_in.round, api))
    }

    /// The app can hear the browser now: name the page to open, and return the
    /// wait for its answer.
    pub fn sign_in_started(
        &mut self,
        round: u64,
        started: Result<Box<dyn SignInAttempt>, SignInProblem>,
    ) -> Option<Job<Result<SignedIn, SignInProblem>>> {
        if round != self.sign_in.round {
            return None;
        }
        match started {
            Ok(attempt) => {
                let page = website_page(self.state.language, "console/connect");
                self.sign_in.address = format!("{page}?{}", attempt.query());
                let cancelled = self.sign_in.cancelled.clone();
                Some(Box::new(move || attempt.finish(&page, &cancelled)))
            }
            Err(problem) => {
                self.show_welcome(Some(SignInNotice::Problem(problem)));
                None
            }
        }
    }

    /// The page the browser shows for this sign-in, once there is one.
    pub fn sign_in_address(&self) -> Option<&str> {
        let address = self.sign_in.address.as_str();
        (self.sign_in_stage() == SignInStage::Waiting && !address.is_empty()).then_some(address)
    }

    /// Take the key the browser sign-in brought, and store it at once where
    /// keys are remembered: closing the app on the next page must not lose it.
    pub fn finish_sign_in(
        &mut self,
        round: u64,
        answer: Result<SignedIn, SignInProblem>,
    ) -> AfterSignIn {
        let current = round == self.sign_in.round;
        let signed_in = match answer {
            Ok(signed_in) if current && self.paste_key_text(&signed_in.key).is_ok() => signed_in,
            Ok(SignedIn { key, .. }) => {
                if current {
                    self.show_welcome(Some(SignInNotice::Problem(SignInProblem::Offline)));
                }
                return match self.revoke(ApiKey::new(key.as_str())) {
                    Some(revoke) => AfterSignIn::Revoke(revoke),
                    None => AfterSignIn::Nothing,
                };
            }
            Err(problem) => {
                if current {
                    self.show_welcome(Some(SignInNotice::Problem(problem)));
                }
                return AfterSignIn::Nothing;
            }
        };
        self.enter_stage(SignInStage::Preparing);
        self.sign_in.account = Some((fingerprint(&signed_in.key), signed_in.email));
        self.sign_in.renew = true;
        self.refresh_continue_key_preference();
        // Someone who signs in expects to stay signed in, unless they have
        // turned that off.
        if self.remember_key_available()
            && !self.remember_key_recorded
            && !self.state.settings.remember_key
        {
            self.toggle_remember_key();
        }
        if self.automatic_key_policy() == AutomaticKeyPolicy::Allowed
            && let Some(entry) = self.key_entry.as_mut()
        {
            // The service has just issued it, which is as good as a check.
            entry.mark_current_draft_validated();
            if let Some(job) = self.begin_key_save() {
                return AfterSignIn::Save(job);
            }
            if let Some(entry) = self.key_entry.as_mut() {
                entry.abandon_validation();
            }
        }
        AfterSignIn::CheckKey
    }

    /// Whether the key of a browser sign-in waits for its account check.
    pub fn sign_in_needs_account(&self) -> bool {
        self.sign_in_stage() == SignInStage::Preparing
            && self.state.screen == Screen::Key
            && !self.key_entry_is_pending()
            && !self.key_entry_is_validating()
    }

    /// Poll for a purchase. Only the subsequent connection check can enable a write.
    pub fn begin_account_check(&self) -> Option<AccountJob> {
        let api = self.sign_in.api.clone()?;
        let key = self.key_entry.as_ref()?.test_candidate()?;
        Some(AccountJob {
            round: self.sign_in.round,
            run: Box::new(move || api.account(&key, false)),
        })
    }

    pub fn ask_about_plan(&mut self) {
        self.sign_in.asking = true;
    }

    pub fn account_checked(
        &mut self,
        round: u64,
        answer: Result<Account, SignInProblem>,
    ) -> AfterAccount {
        if round != self.sign_in.round || self.state.screen != Screen::Key {
            return AfterAccount::Nothing;
        }
        match (self.sign_in_stage(), answer) {
            (SignInStage::NoPlan, Ok(Account::Ready)) => {
                self.enter_stage(SignInStage::Preparing);
                AfterAccount::CheckKey
            }
            (SignInStage::NoPlan, Ok(Account::Unknown)) => {
                self.show_welcome(Some(SignInNotice::SignedOut));
                AfterAccount::Nothing
            }
            (SignInStage::NoPlan, answer) => {
                if std::mem::take(&mut self.sign_in.asking) {
                    self.sign_in.notice = Some(match answer {
                        Err(problem) => SignInNotice::Problem(problem),
                        Ok(_) => SignInNotice::StillNoPlan,
                    });
                }
                AfterAccount::Nothing
            }
            _ => AfterAccount::Nothing,
        }
    }

    /// Show the page that fits a key that did not pass its check. `startup` is
    /// for the key found when the app opened.
    pub fn follow_key_problem(&mut self, startup: bool) {
        let KeyState::Invalid(issue) = &self.state.key_state else {
            return;
        };
        let code = issue.code;
        let preparing = self.state.screen == Screen::Key
            && self.can_sign_in()
            && self.sign_in_stage() == SignInStage::Preparing;
        let startup = startup && self.state.screen == Screen::Clients;
        match code {
            // Programs that are set up can still be switched back in the list.
            ErrorCode::NoPlan if self.can_sign_in() => {
                if self.targets_set_up().is_empty() {
                    self.enter_stage(SignInStage::NoPlan);
                } else {
                    self.set_screen(Screen::Clients);
                }
            }
            ErrorCode::InvalidKey if startup => {
                self.show_welcome(Some(SignInNotice::SignedOut));
            }
            ErrorCode::InvalidKey if preparing => {
                self.show_welcome(Some(SignInNotice::Problem(SignInProblem::Unavailable)));
            }
            // The list stays useful, and says what is wrong.
            _ if preparing => self.set_screen(Screen::Clients),
            _ => {}
        }
    }

    /// Programs that still have the key before this sign-in.
    pub fn take_targets_to_renew(&mut self) -> Vec<Target> {
        if !self.connected() || !std::mem::take(&mut self.sign_in.renew) {
            return Vec::new();
        }
        self.state
            .status
            .clients
            .iter()
            .map(|status| Target::native(status.client))
            .filter(|target| {
                self.set_up_on_disk(target) && self.can_write(target) && !self.key_pending(target)
            })
            .collect()
    }

    // ---- the account -----------------------------------------------------

    fn key_fingerprint(&self) -> Option<String> {
        let key = self.key_entry.as_ref()?.test_candidate()?;
        Some(fingerprint(key.expose()))
    }

    /// Find out whose key this is, after one was read or stored.
    pub(super) fn follow_account(&mut self, stored: bool) {
        let key = self.key_fingerprint();
        let known = |account: &Option<(String, String)>| {
            account.as_ref().map(|(owner, _)| owner) == key.as_ref()
        };
        if !known(&self.sign_in.account) || key.is_none() {
            self.sign_in.account = None;
        }
        let Some(api) = self.preferences.clone() else {
            return;
        };
        if stored {
            // Only a name on a page depends on this.
            let _ = api.save_account(self.sign_in.account.as_ref());
        } else if self.sign_in.account.is_none() {
            self.sign_in.account = api.load_account().filter(|account| {
                key.as_ref() == Some(&account.0) && !account.1.chars().any(char::is_control)
            });
        }
    }

    fn account(&self) -> Option<&str> {
        let (owner, email) = self.sign_in.account.as_ref()?;
        (*owner == self.key_fingerprint()?).then_some(email.as_str())
    }

    /// Whether this computer signed in through the browser, which also made the
    /// key in use.
    pub fn signed_in(&self) -> bool {
        self.account().is_some()
    }

    /// Whose account this computer uses, for the settings.
    pub fn account_line(&self) -> &str {
        let copy = self.copy();
        match self.account_email() {
            Some(email) => email,
            None if self.signed_in() => copy.settings_signed_in(),
            None if self.connected() || self.key_entry_has_active() => copy.settings_by_key(),
            None => copy.settings_signed_out(),
        }
    }

    pub fn account_email(&self) -> Option<&str> {
        self.account().filter(|email| !email.is_empty())
    }

    fn revoke(&self, key: ApiKey) -> Option<Job<bool>> {
        let api = self.sign_in.api.clone()?;
        Some(Box::new(move || api.sign_out(&key).is_ok()))
    }

    /// Remember only a key known to have come from this browser sign-in.
    /// Opening the change page or cancelling a login must not retire it.
    fn remember_browser_login(&mut self) {
        if !self.signed_in() {
            return;
        }
        let Some(key) = self.key_entry.as_ref().and_then(KeyEntry::test_candidate) else {
            return;
        };
        if !self
            .sign_in
            .previous
            .iter()
            .any(|prior| prior.key.as_str() == key.expose())
        {
            self.sign_in.previous.push(PreviousLogin {
                key: Zeroizing::new(key.expose().to_owned()),
                targets: self.targets_set_up(),
            });
        }
    }

    /// The old key is still needed after a failed write or while an open
    /// program has not read its new configuration. A later retry, reopen or
    /// successful restore can finish the handoff.
    pub fn retire_previous_logins(&mut self) -> Option<Job<bool>> {
        if self.sign_in.previous.is_empty() || !self.connected() {
            return None;
        }
        let current = self.key_entry.as_ref()?.test_candidate()?;
        let mut ready = Vec::new();
        for prior in std::mem::take(&mut self.sign_in.previous) {
            if prior.key.as_str() == current.expose() {
                continue;
            }
            if prior.targets.iter().all(|target| {
                !self.can_reopen(target)
                    && match self.outcome(target).map(|row| row.status) {
                        Some(OutcomeStatus::Undone) => true,
                        Some(OutcomeStatus::Configured | OutcomeStatus::NeedsRestart) => {
                            self.written_with.get(target) == Some(&self.evidence_request)
                        }
                        _ => false,
                    }
            }) {
                ready.push(prior.key);
            } else {
                self.sign_in.previous.push(prior);
            }
        }
        self.revoke_logins(ready)
    }

    fn revoke_logins(&self, keys: Vec<Zeroizing<String>>) -> Option<Job<bool>> {
        if keys.is_empty() {
            return None;
        }
        let api = self.sign_in.api.clone()?;
        Some(Box::new(move || {
            let mut ok = true;
            for key in keys {
                // Always attempt the others even if one request fails.
                ok &= api.sign_out(&ApiKey::new(key.as_str())).is_ok();
            }
            ok
        }))
    }

    pub fn previous_login_active(&self) -> bool {
        self.sign_in.previous_revoke_failed || !self.sign_in.previous.is_empty()
    }

    pub fn note_previous_login_active(&mut self) {
        self.sign_in.previous_revoke_failed = true;
        self.note_key_still_works();
    }

    /// Forget the key on this computer. The first job makes the service refuse
    /// a key that signing in made, the second takes it out of the system's
    /// store. A key the person pasted may be in use elsewhere, so it stays
    /// valid.
    pub fn sign_out(&mut self) -> (Option<Job<bool>>, Option<CredentialJob>) {
        if self.key_entry_is_writing() || self.refuse_restart_write() {
            return (None, None);
        }
        // A sign-out can also follow an unfinished switch, e.g. before the
        // customer reopened Claude. Restore has already run at this point.
        self.remember_browser_login();
        let keys = self.sign_in.previous.drain(..).map(|old| old.key).collect();
        let revoke = self.revoke_logins(keys);
        self.sign_in.renew = false;
        self.sign_in.account = None;
        if let Some(api) = &self.preferences {
            let _ = api.save_account(None);
        }
        let remove = match self.key_entry.as_mut() {
            Some(entry) => {
                entry.drop_draft();
                self.begin_key_remove()
            }
            None => None,
        };
        if remove.is_none()
            && let Some(entry) = self.key_entry.as_mut()
        {
            entry.drop_active();
        }
        self.pending_continue = None;
        self.pending_continue_save = None;
        self.pending_continue_save_job = None;
        self.withdraw_validation_evidence();
        self.state.key_state = KeyState::Missing;
        self.state.results = None;
        let warning = std::mem::take(&mut self.sign_in.previous_revoke_failed);
        self.show_welcome(warning.then_some(SignInNotice::KeyStillWorks));
        (revoke, remove)
    }

    /// Signed out here, but the service could not be told.
    pub fn note_key_still_works(&mut self) {
        if self.state.screen == Screen::Key && self.sign_in_stage() == SignInStage::Welcome {
            self.sign_in.notice = Some(SignInNotice::KeyStillWorks);
        }
    }

    // ---- getting help ----------------------------------------------------

    /// A page of the website that starts a message to support. It names the
    /// version, the system and what went wrong, and never a key or a file.
    pub fn support_address(&self, about: Option<&str>) -> String {
        let mut report = [
            concat!("alloto-desktop/", env!("CARGO_PKG_VERSION")),
            std::env::consts::OS,
            std::env::consts::ARCH,
        ]
        .join(" ");
        for problem in self.problems().into_iter().chain(about.map(str::to_owned)) {
            report.push('\n');
            report.push_str(&problem);
        }
        let report: String = report.chars().take(500).collect();
        format!(
            "{}?report={}",
            website_page(self.state.language, "console/tickets"),
            encode(&report)
        )
    }

    /// What is wrong now, in codes that mean the same in every language.
    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let KeyState::Invalid(issue) = &self.state.key_state {
            problems.push(format!("key: {}", issue.code.as_str()));
        }
        if let Some(SignInNotice::Problem(problem)) = self.sign_in.notice {
            problems.push(format!("sign-in: {problem:?}"));
        }
        for outcome in self
            .state
            .results
            .iter()
            .flat_map(|report| &report.outcomes)
        {
            if let Some(issue) = &outcome.issue {
                let reason = issue.reason.map(|reason| format!(" ({reason:?})"));
                problems.push(format!(
                    "{}: {}{}",
                    outcome.target.client,
                    issue.code.as_str(),
                    reason.unwrap_or_default()
                ));
            }
        }
        problems
    }
}

/// A page of alloto.ai in the app's language. English lives at the root.
pub fn website_page(language: Language, path: &str) -> String {
    format!("https://alloto.ai{}/{path}", language.web_prefix())
}
