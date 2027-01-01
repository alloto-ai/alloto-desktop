//! Localized desktop UI copy. The product IDs, commands, paths and user
//! input passed to the UI are never translation keys. Known diagnostics
//! carry a localized next step, not a raw upstream error.

use alloto_credentials::{CredentialError, KeyIssue};

use super::contract::{ClientId, DesktopApp, ErrorCode, Issue, Scope, SignInProblem, Target};
use super::credentials::KeyEntryStatus;
use super::model::{
    Change, ManualCopyUnavailable, ManualField, ModelKind, RowState, Screen, SignInNotice, Tone,
};

#[allow(unused_imports)]
pub use super::localization::{
    Language, LanguageSetting, detect_system_language, language_from_preferences,
};

/// Bind Rust locals to identically named FTL parameters, keeping counts
/// numeric so translators can supply their own plural categories.
macro_rules! message {
    ($copy:expr, $key:literal, $($name:ident),+ $(,)?) => {{
        let mut args = fluent_bundle::FluentArgs::new();
        $( args.set(stringify!($name), $name); )+
        $copy.language.format($key, &args)
    }};
}
pub(super) use message;

/// Which native credential store's wording and startup policy apply.
///
/// Production uses the compiled target. Tests may inject the other platform
/// to cover both copies and policies without touching a native store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CopyPlatform {
    #[default]
    MacOs,
    Windows,
}

impl CopyPlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::MacOs
        }
    }
}

/// Declare every action once so every locale covers the same buttons.
macro_rules! button_labels {
    ($( $variant:ident => $id:literal );* $(;)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ButtonLabel { $( $variant, )* }

        impl ButtonLabel {
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )* ];

            pub fn text(self, language: Language) -> &'static str {
                language.label(match self { $( Self::$variant => $id, )* })
            }

            #[cfg(test)]
            pub fn english(self) -> &'static str {
                self.text(Language::English)
            }

            #[cfg(test)]
            pub fn chinese(self) -> &'static str {
                self.text(Language::Chinese)
            }
        }
    };
}

button_labels! {
    Continue => "desktop-button-continue";
    Connecting => "desktop-button-connecting";
    Paste => "desktop-button-paste";
    LoadSavedKey => "desktop-button-load-saved-key";
    CreateKey => "desktop-button-create-key";
    ChangeKey => "desktop-button-change-key";
    RemoveKey => "desktop-button-remove-key";
    Rescan => "desktop-button-rescan";
    Retry => "shared-retry";
    Replace => "desktop-button-replace";
    ReplaceAgain => "desktop-button-replace-again";
    Inspect => "desktop-button-inspect";
    Undo => "desktop-button-undo";
    UndoAll => "desktop-button-undo-all";
    ShowSteps => "desktop-button-show-steps";
    Back => "desktop-button-back";
    FilledIn => "desktop-button-filled-in";
    Copy => "shared-copy";
    CopyKey => "desktop-button-copy-key";
    Copied => "desktop-button-copied";
    RefreshModels => "desktop-button-refresh-models";
    Downloads => "desktop-button-downloads";
    Restore => "desktop-button-restore";
    CheckForUpdates => "desktop-button-check-for-updates";
    DownloadUpdate => "desktop-button-download-update";
    UpdateLater => "desktop-button-update-later";
    RestartToUpdate => "desktop-button-restart-to-update";
    Save => "desktop-button-save";
    Discard => "desktop-button-discard";
    SelectAll => "desktop-button-select-all";
    SelectNone => "desktop-button-select-none";
    SelectNew => "desktop-button-select-new";
    IgnoreNew => "desktop-button-ignore-new";
    UpdateMenus => "desktop-button-update-menus";
    SignIn => "desktop-button-sign-in";
    EnterKey => "desktop-button-enter-key";
    OpenAgain => "desktop-button-open-again";
    Cancel => "desktop-button-cancel";
    ChoosePlan => "desktop-button-choose-plan";
    Bought => "desktop-button-bought";
    OtherAccount => "desktop-button-other-account";
    UseBrowser => "desktop-button-use-browser";
    Help => "desktop-button-help";
    NoReply => "desktop-button-no-reply";
    Contact => "desktop-button-contact";
    GetApp => "desktop-button-get-app";
    EnableAndReopen => "desktop-button-enable-reopen";
    RestoreAndReopen => "desktop-button-restore-reopen";
    Reopen => "desktop-button-reopen";
    SignOut => "desktop-button-sign-out";
    SignOutAnyway => "desktop-button-sign-out-anyway";
    View => "desktop-button-view";
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorText {
    pub title: String,
    pub guidance: String,
    pub original: Option<String>,
}

impl ErrorText {
    /// Title and next step in one line, with the punctuation of the title's
    /// language.
    pub fn combined(&self) -> String {
        let colon = if self
            .title
            .chars()
            .any(|c| matches!(c, 'ぁ'..='ヿ' | '㐀'..='鿿'))
        {
            "："
        } else {
            ": "
        };
        format!("{}{colon}{}", self.title, self.guidance)
    }
}

#[derive(Clone, Copy)]
pub struct Copy {
    pub language: Language,
    platform: CopyPlatform,
}

impl Copy {
    pub fn new(language: Language) -> Self {
        Self::for_platform(language, CopyPlatform::current())
    }

    pub fn for_platform(language: Language, platform: CopyPlatform) -> Self {
        Self { language, platform }
    }

    pub fn platform(self) -> CopyPlatform {
        self.platform
    }

    pub fn is_windows(self) -> bool {
        self.platform == CopyPlatform::Windows
    }

    pub(super) fn label(self, key: &'static str) -> &'static str {
        self.language.label(key)
    }

    /// Label shown only when the preview is launched with a `--scenario`
    /// development fixture. The product UI never explains that it is a trial.
    pub fn demo_data_badge(self) -> &'static str {
        self.label("desktop-demo-data-badge")
    }

    // ---- shell -----------------------------------------------------------

    pub fn screen_title(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.label("desktop-settings-key-and-models"),
            Screen::Clients => self.label("desktop-screen-title-clients"),
            Screen::Models => self.label("shared-models"),
            Screen::Steps => self.label("desktop-screen-title-steps"),
            Screen::Settings => self.label("shared-settings"),
        }
    }

    /// The row at the foot of the sidebar that opens the web console.
    pub fn console_link(self) -> &'static str {
        self.label("desktop-console-link")
    }

    pub fn connection_status(self, connected: bool, models: usize) -> String {
        if connected {
            message!(self, "desktop-connected", models)
        } else {
            self.label("desktop-disconnected").to_owned()
        }
    }

    // ---- signing in ------------------------------------------------------

    pub fn welcome_title(self) -> &'static str {
        self.label("desktop-welcome-title")
    }

    pub fn welcome_text(self) -> &'static str {
        self.label("desktop-welcome-text")
    }

    pub fn welcome_note(self) -> &'static str {
        self.label("desktop-welcome-note")
    }

    /// Names the button of the website's page with the word it has there.
    pub fn waiting_title(self) -> &'static str {
        self.label("desktop-waiting-title")
    }

    pub fn waiting_text(self) -> &'static str {
        self.label("desktop-waiting-text")
    }

    pub fn preparing_title(self) -> &'static str {
        self.label("desktop-preparing-title")
    }

    pub fn preparing_text(self) -> &'static str {
        self.label("desktop-preparing-text")
    }

    pub fn no_plan_title(self) -> &'static str {
        self.label("desktop-no-plan-title")
    }

    pub fn no_plan_text(self, email: Option<&str>) -> String {
        match email {
            Some(email) => message!(self, "desktop-no-plan-text", email),
            None => self.label("desktop-no-plan-text-plain").to_owned(),
        }
    }

    pub fn no_plan_note(self) -> &'static str {
        self.label("desktop-no-plan-note")
    }

    pub fn sign_in_notice(self, notice: SignInNotice) -> &'static str {
        self.label(match notice {
            SignInNotice::SignedOut => "desktop-sign-in-signed-out",
            SignInNotice::KeyStillWorks => "desktop-sign-in-key-still-works",
            SignInNotice::StillNoPlan => "desktop-no-plan-still",
            SignInNotice::Problem(problem) => match problem {
                SignInProblem::Offline => "desktop-key-problem-offline",
                SignInProblem::Denied => "desktop-sign-in-denied",
                SignInProblem::Expired | SignInProblem::Cancelled => "desktop-sign-in-expired",
                SignInProblem::KeyLimit => "desktop-sign-in-key-limit",
                SignInProblem::Suspended => "desktop-sign-in-suspended",
                SignInProblem::Unavailable => "desktop-sign-in-unavailable",
            },
        })
    }

    /// The two steps of getting a key by hand, each a title and what to do.
    pub fn paste_steps(self) -> [[&'static str; 2]; 2] {
        [
            [
                self.label("desktop-paste-create-title"),
                self.label("desktop-paste-create-text"),
            ],
            [
                self.label("desktop-paste-paste-title"),
                self.label("desktop-paste-paste-text"),
            ],
        ]
    }

    // ---- choosing programs -----------------------------------------------

    pub fn apps_title(self) -> &'static str {
        self.label("desktop-apps-title")
    }

    pub fn apps_text(self) -> &'static str {
        self.label("desktop-apps-text")
    }

    pub fn recommended(self) -> &'static str {
        self.label("desktop-apps-recommended")
    }

    /// What a client is for, for someone who has never heard of it.
    pub fn client_about(self, client: ClientId, codex_alone: bool) -> &'static str {
        self.label(match client.as_str() {
            "claude-desktop" => "desktop-about-claude",
            "codex" if !codex_alone => "desktop-about-chatgpt",
            "cherry-studio" => "desktop-about-cherry",
            "kilo-code" | "cline" | "zoo-code" => "desktop-about-vscode",
            "cursor" | "zed" | "qoder" | "zcode" | "antigravity" | "codebuddy" => {
                "desktop-about-editor"
            }
            "openclaw" | "hermes-agent" | "workbuddy" => "desktop-about-assistant",
            _ => "desktop-about-terminal",
        })
    }

    pub fn tools_summary(self, count: usize) -> String {
        message!(self, "desktop-tools-summary", count)
    }

    pub fn empty_title(self) -> &'static str {
        self.label("desktop-empty-title")
    }

    pub fn empty_text(self) -> &'static str {
        self.label("desktop-empty-text")
    }

    pub fn empty_note(self) -> &'static str {
        self.label("desktop-empty-note")
    }

    pub fn empty_app(self, app: DesktopApp) -> &'static str {
        self.label(match app {
            DesktopApp::Claude => "desktop-empty-claude",
            DesktopApp::ChatGpt => "desktop-empty-chatgpt",
        })
    }

    pub fn done_title(self, app: DesktopApp) -> String {
        // Only the Codex part of ChatGPT receives these settings.
        let app = match app {
            DesktopApp::ChatGpt => "Codex",
            DesktopApp::Claude => app.name(),
        };
        message!(self, "desktop-done-title", app)
    }

    pub fn done_text(self, app: DesktopApp) -> &'static str {
        self.label(match app {
            DesktopApp::Claude => "desktop-done-claude",
            DesktopApp::ChatGpt => "desktop-done-chatgpt",
        })
    }

    pub fn open_app(self, app: DesktopApp) -> String {
        let app = app.name();
        message!(self, "desktop-done-open", app)
    }

    // ---- closing and opening programs ------------------------------------

    pub fn ask_title(self, change: &Change, app: Option<DesktopApp>) -> String {
        let app = app.map_or("", DesktopApp::name);
        match change {
            Change::Enable(_) => message!(self, "desktop-ask-enable", app),
            Change::Inspect(_) => self.label("desktop-button-inspect").to_owned(),
            Change::Restore(_) | Change::RestoreBackup(_) if app.is_empty() => {
                self.label("desktop-preview-title").to_owned()
            }
            Change::Restore(_) | Change::RestoreBackup(_) => {
                message!(self, "desktop-ask-restore", app)
            }
            Change::Reopen(_) => message!(self, "desktop-ask-reopen", app),
            Change::RestoreAll => self.label("desktop-ask-restore-all").to_owned(),
            Change::SignOut => self.label("desktop-ask-sign-out").to_owned(),
        }
    }

    pub fn ask_unsent(self) -> &'static str {
        self.label("desktop-ask-unsent")
    }

    pub fn ask_claude_chats(self) -> &'static str {
        self.label("desktop-ask-claude-chats")
    }

    pub fn ask_reopens(self) -> &'static str {
        self.label("desktop-ask-reopens")
    }

    pub fn restore_incomplete(self) -> &'static str {
        self.label("desktop-restore-incomplete")
    }

    pub fn restore_before_logout(self) -> &'static str {
        self.label("desktop-restore-before-logout")
    }

    pub fn previous_login(self) -> &'static str {
        self.label("desktop-previous-login")
    }

    /// What happens to the key of this computer.
    pub fn ask_sign_out_key(self, signed_in: bool) -> &'static str {
        if signed_in {
            self.label("desktop-ask-sign-out-key")
        } else {
            self.label("desktop-ask-sign-out-pasted-key")
        }
    }

    pub fn wait_title(self, app: DesktopApp) -> String {
        let app = app.name();
        message!(self, "desktop-wait-title", app)
    }

    pub fn wait_text(self) -> &'static str {
        if self.is_windows() {
            self.label("desktop-wait-text-windows")
        } else {
            self.label("desktop-wait-text-mac")
        }
    }

    // ---- key -------------------------------------------------------------

    pub fn key_label(self) -> &'static str {
        self.label("shared-key")
    }

    pub fn key_placeholder(self) -> &'static str {
        self.label("desktop-key-placeholder")
    }

    pub fn remember_label(self) -> &'static str {
        self.label("desktop-remember-label")
    }

    /// The row that says where the key is, when there is no choice about it.
    pub fn key_storage_heading(self) -> &'static str {
        self.label("desktop-key-storage-heading")
    }

    pub fn key_storage_system(self) -> &'static str {
        if self.is_windows() {
            self.label("desktop-key-storage-system-windows")
        } else {
            self.label("desktop-key-storage-system-mac")
        }
    }

    pub fn key_storage_not_remembered(self) -> &'static str {
        self.label("desktop-key-storage-not-remembered")
    }

    /// Remembering is off, but a key saved earlier is still in the store.
    pub fn key_storage_still_saved(self) -> &'static str {
        if self.is_windows() {
            self.label("desktop-key-storage-still-saved-windows")
        } else {
            self.label("desktop-key-storage-still-saved-mac")
        }
    }

    pub fn key_storage_session(self) -> &'static str {
        self.label("desktop-key-storage-session")
    }

    pub fn key_storage_unavailable(self) -> &'static str {
        self.label("desktop-key-storage-unavailable")
    }

    /// The exact approved Windows Credential Manager notice, shown where a key
    /// is in use and loads automatically.
    pub fn windows_key_storage_note(self) -> &'static str {
        self.label("desktop-windows-key-storage-note")
    }

    /// Continue verified the key but could not store it. It never includes the
    /// key or any fragment of it.
    pub fn key_continue_unsaved_warning(self) -> &'static str {
        self.label("desktop-key-continue-unsaved-warning")
    }

    /// Why Alloto did not accept the key, and what to do about it.
    pub fn key_problem(self, issue: &Issue) -> String {
        match issue.code {
            ErrorCode::InvalidKey => self.label("desktop-key-problem-invalid").to_owned(),
            ErrorCode::Network => self.label("desktop-key-problem-offline").to_owned(),
            ErrorCode::NoModels | ErrorCode::NoPlan => {
                self.label("desktop-key-problem-empty").to_owned()
            }
            _ => self.error(issue).combined(),
        }
    }

    /// The line under the key field for the credential lifecycle. States that
    /// need no words return `None`. It never includes the key or a fragment of
    /// it.
    pub fn key_status(self, status: &KeyEntryStatus) -> Option<(Tone, String)> {
        let (tone, text) = match status {
            KeyEntryStatus::Idle
            | KeyEntryStatus::Missing
            | KeyEntryStatus::Saved
            | KeyEntryStatus::SessionOnly => return None,
            KeyEntryStatus::Loading => (Tone::Quiet, self.label("desktop-key-status-loading")),
            KeyEntryStatus::Saving => (Tone::Quiet, self.label("desktop-key-status-saving")),
            KeyEntryStatus::Removing => (Tone::Quiet, self.label("desktop-key-status-removing")),
            KeyEntryStatus::Loaded => (Tone::Quiet, self.label("desktop-key-status-loaded")),
            KeyEntryStatus::Denied => (Tone::Bad, self.label("desktop-key-status-denied")),
            KeyEntryStatus::InteractionRequired => {
                (Tone::Warn, self.label("desktop-key-status-confirmation"))
            }
            KeyEntryStatus::Unavailable => (Tone::Warn, self.key_storage_unavailable()),
            KeyEntryStatus::Invalid(KeyIssue::Empty) => {
                (Tone::Bad, self.label("desktop-key-status-empty"))
            }
            KeyEntryStatus::Invalid(KeyIssue::ControlCharacter) => {
                (Tone::Bad, self.label("desktop-key-status-invalid"))
            }
            KeyEntryStatus::Invalid(KeyIssue::TooLong) => {
                (Tone::Bad, self.label("desktop-key-status-too-long"))
            }
            KeyEntryStatus::NothingToPaste => {
                (Tone::Bad, self.label("desktop-key-status-clipboard-empty"))
            }
            KeyEntryStatus::ManualFixtureOnly => {
                (Tone::Bad, self.label("desktop-key-status-test-only"))
            }
            KeyEntryStatus::Unsaved(CredentialError::AccessDenied) => {
                (Tone::Bad, self.label("desktop-key-status-unsaved-denied"))
            }
            KeyEntryStatus::Unsaved(_) => (Tone::Bad, self.label("desktop-key-status-unsaved")),
            KeyEntryStatus::Failed(_) => (Tone::Bad, self.label("desktop-key-status-failed")),
        };
        Some((tone, text.to_owned()))
    }

    pub fn no_key_guidance(self) -> &'static str {
        self.label("desktop-no-key-guidance")
    }

    /// Shown when this build cannot accept or validate a key.
    pub fn key_unavailable_guidance(self) -> &'static str {
        self.label("desktop-key-unavailable-guidance")
    }

    pub fn network_guidance(self) -> &'static str {
        self.label("desktop-network-guidance")
    }

    pub fn models_heading(self) -> &'static str {
        self.label("shared-models")
    }

    // ---- models ----------------------------------------------------------

    pub fn models_need_key(self) -> &'static str {
        self.label("desktop-models-need-key")
    }

    pub fn menu_mode_heading(self) -> &'static str {
        self.label("desktop-menu-mode-heading")
    }

    pub fn menu_mode_all(self) -> &'static str {
        self.label("desktop-menu-mode-all")
    }

    pub fn menu_mode_only(self) -> &'static str {
        self.label("desktop-menu-mode-only")
    }

    pub fn menu_mode_note(self, only: bool) -> &'static str {
        if only {
            self.label("desktop-menu-mode-note-only")
        } else {
            self.label("desktop-menu-mode-note-all")
        }
    }

    pub fn models_find(self) -> &'static str {
        self.label("desktop-models-find")
    }

    pub fn models_not_found(self) -> &'static str {
        self.label("desktop-models-not-found")
    }

    pub fn models_picked(self, count: usize) -> String {
        if count == 0 {
            self.label("desktop-models-picked").to_owned()
        } else {
            message!(self, "desktop-models-selection", count)
        }
    }

    pub fn model_kind(self, kind: ModelKind) -> &'static str {
        match kind {
            ModelKind::Claude => "Claude",
            ModelKind::Gpt => "GPT",
            ModelKind::DeepSeek => "DeepSeek",
            ModelKind::Other => self.label("desktop-model-kind"),
        }
    }

    pub fn model_new(self) -> &'static str {
        self.label("desktop-model-new")
    }

    pub fn models_new(self, count: usize) -> String {
        message!(self, "desktop-models-new", count)
    }

    /// Selected models that are no longer offered; `left` are.
    pub fn models_gone(self, gone: usize, left: usize) -> String {
        if left == 0 {
            self.label("desktop-models-gone-all").to_owned()
        } else {
            message!(self, "desktop-models-gone", gone)
        }
    }

    pub fn models_not_saved(self) -> &'static str {
        self.label("desktop-models-not-saved")
    }

    /// Saved while no client uses Alloto.
    pub fn models_saved(self) -> &'static str {
        self.label("desktop-models-saved")
    }

    pub fn menus_updated(self, done: usize, failed: usize) -> String {
        match (done, failed) {
            (_, 0) => message!(self, "desktop-menus-updated", done),
            (0, _) => message!(self, "desktop-menus-failed", failed),
            _ => message!(self, "desktop-menus-partial", done, failed),
        }
    }

    /// Claude Desktop replaces a model that is not in its menu by the first one
    /// there, and may go on showing another name.
    pub fn with_earlier_sessions(self, updated: &str) -> String {
        message!(self, "desktop-earlier-sessions", updated)
    }

    pub fn menus_heading(self) -> &'static str {
        self.label("desktop-menus-heading")
    }

    pub fn menus_empty(self) -> &'static str {
        self.label("desktop-menus-empty")
    }

    pub fn menu_count(self, count: usize, claude: bool) -> String {
        if claude {
            message!(self, "desktop-menu-count-claude", count)
        } else {
            message!(self, "desktop-menu-count", count)
        }
    }

    pub fn menu_default(self, model: &str) -> String {
        message!(self, "desktop-menu-default", model)
    }

    /// Nothing that is selected fits this client.
    pub fn menu_everything(self, claude: bool) -> &'static str {
        if claude {
            self.label("desktop-menu-everything-claude")
        } else {
            self.label("desktop-menu-everything-any")
        }
    }

    pub fn menu_no_claude(self) -> &'static str {
        self.label("desktop-menu-no-claude")
    }

    pub fn menu_in_effect(self) -> &'static str {
        self.label("desktop-menu-in-effect")
    }

    pub fn menu_after_restart(self) -> &'static str {
        self.label("desktop-menu-after-restart")
    }

    /// The client has a step of its own left, which its row on the Clients page
    /// explains.
    pub fn menu_waits(self) -> &'static str {
        self.label("desktop-menu-waits")
    }

    pub fn menu_asleep(self) -> &'static str {
        self.label("desktop-menu-asleep")
    }

    /// The short reason beside Retry. The Clients page has the long one.
    pub fn menu_not_updated(self, issue: Option<&Issue>) -> String {
        self.label(match issue.map(|issue| issue.code) {
            Some(ErrorCode::FileBusy) => "desktop-menu-not-updated-file-busy",
            Some(ErrorCode::PermissionDenied) => "desktop-menu-not-updated-permission-denied",
            Some(ErrorCode::InvalidConfig) => "desktop-menu-not-updated-invalid-config",
            Some(ErrorCode::Conflict) => "desktop-menu-not-updated-conflict",
            Some(ErrorCode::Network) => "desktop-menu-not-updated-network",
            Some(ErrorCode::NoModels | ErrorCode::NoPlan) => "desktop-menu-not-updated-no-models",
            _ => "desktop-menu-not-updated",
        })
        .to_owned()
    }

    pub fn models_notes(self) -> [&'static str; 2] {
        [
            self.label("desktop-models-notes-names"),
            self.label("desktop-models-notes-manual"),
        ]
    }

    // ---- preview scenarios -----------------------------------------------

    pub fn simulated_offline_guidance_text(self) -> &'static str {
        self.label("desktop-simulated-offline-guidance-text")
    }

    pub fn simulated_offline_guidance(self) -> ErrorText {
        ErrorText {
            title: self.label("desktop-simulated-offline-guidance").to_owned(),
            guidance: self.simulated_offline_guidance_text().to_owned(),
            original: None,
        }
    }

    pub fn simulated_invalid_token_guidance(self) -> ErrorText {
        ErrorText {
            title: self
                .label("desktop-simulated-invalid-token-guidance-title")
                .to_owned(),
            guidance: self
                .label("desktop-simulated-invalid-token-guidance-body")
                .to_owned(),
            original: None,
        }
    }

    pub fn simulated_no_models_guidance(self) -> ErrorText {
        ErrorText {
            title: self
                .label("desktop-simulated-no-models-guidance-title")
                .to_owned(),
            guidance: self
                .label("desktop-simulated-no-models-guidance-body")
                .to_owned(),
            original: None,
        }
    }

    // ---- clients ---------------------------------------------------------

    pub fn client_name(self, client: ClientId) -> &'static str {
        match client.as_str() {
            // The registry uses Chinese names for these two products.
            "claude-desktop" => self.label("desktop-client-claude"),
            "codex" => self.label("desktop-client-codex"),
            _ => client.display_name(),
        }
    }

    /// Where DeepSeek Harness keeps the profiles Alloto writes, under its name
    /// before setup.
    pub fn dsh_profiles_path(self) -> &'static str {
        if self.is_windows() {
            "%USERPROFILE%\\.dsh\\profiles"
        } else {
            "~/.dsh/profiles"
        }
    }

    /// The profiles folder shown under DeepSeek Harness: the resolved path from
    /// the config path the core reports when it names one, otherwise the short
    /// default. The default location keeps the short `~/.dsh/profiles` form.
    pub fn dsh_profiles_display(self, config_path: Option<&str>) -> String {
        let fallback = self.dsh_profiles_path();
        let Some(path) = config_path.map(str::trim).filter(|path| !path.is_empty()) else {
            return fallback.to_owned();
        };
        let Some(profiles) = dsh_profiles_from_config_path(path) else {
            return fallback.to_owned();
        };
        if is_default_dsh_profiles(&profiles) {
            fallback.to_owned()
        } else {
            profiles
        }
    }

    /// The line under DeepSeek Harness once it uses Alloto. `model` is the
    /// default that was written; when it is unknown the line still names
    /// Alloto without guessing a model.
    pub fn dsh_replaced(self, model: Option<&str>) -> String {
        match model {
            Some(model) => message!(self, "desktop-dsh-replaced", model),
            None => self.label("desktop-dsh-replaced-default").to_owned(),
        }
    }

    pub fn scope_label(self, scope: &Scope) -> String {
        match scope {
            Scope::Native => self.label("desktop-scope-label").to_owned(),
            Scope::Wsl { distro } => format!("WSL · {distro}"),
        }
    }

    /// The pill in a row. A client that is not set up has none: its button says
    /// so.
    pub fn row_state(self, state: RowState) -> Option<&'static str> {
        match state {
            RowState::NotWritten => None,
            // What is left to do is in the line under the name.
            RowState::Written | RowState::NeedsRestart => {
                Some(self.label("desktop-row-state-written"))
            }
            RowState::NeedsConfirmation => Some(self.label("desktop-row-state-confirm")),
            RowState::Failed => Some(self.label("desktop-row-state-failed")),
        }
    }

    /// Zed waits for the user to paste the key.
    pub fn row_state_for(self, client: ClientId, state: RowState) -> Option<&'static str> {
        match (client.as_str(), state) {
            ("claude-code" | "codex", RowState::Written | RowState::NeedsRestart) => {
                Some(self.label("desktop-inspect-configured"))
            }
            ("zed", RowState::NeedsConfirmation) => Some(self.zed_waiting_for_key()),
            _ => self.row_state(state),
        }
    }

    pub fn cherry_before(self) -> &'static str {
        self.label("desktop-cherry-studio-before")
    }

    pub fn cherry_undone(self) -> &'static str {
        self.label("desktop-cherry-studio-undone")
    }

    pub fn cherry_issue(self, issue: &Issue) -> Option<&'static str> {
        use alloto_core::setup::IssueReason;
        match issue.reason {
            Some(IssueReason::CherryRunning) => Some(self.label("desktop-cherry-studio-running")),
            Some(IssueReason::CherryLayout) => Some(self.label("desktop-cherry-studio-layout")),
            Some(IssueReason::CherryConflict) => Some(self.label("desktop-cherry-studio-conflict")),
            Some(IssueReason::CherryCommitted) => {
                Some(self.label("desktop-cherry-studio-committed"))
            }
            _ => None,
        }
    }

    /// Zed keeps the key in its own keychain. The row stays in this state
    /// until the user pastes the key there; copying or reopening does not
    /// prove the key was pasted.
    pub fn zed_waiting_for_key(self) -> &'static str {
        self.label("desktop-zed-waiting-for-key")
    }

    /// Where the key copied for Zed is pasted.
    pub fn zed_paste_guidance(self) -> &'static str {
        self.label("desktop-zed-paste-guidance")
    }

    /// Undo only restores settings.json; Zed keeps the pasted key itself.
    pub fn zed_undo_next_step(self) -> &'static str {
        self.label("desktop-zed-undo-next-step")
    }

    /// Shown under Antigravity before setup: its gateway replaces Google
    /// sign-in for the desktop app and agy, and admin settings or environment
    /// variables take precedence.
    pub fn antigravity_before_replace(self) -> &'static str {
        self.label("desktop-antigravity-before-replace")
    }

    /// Antigravity was left alone because an administrator's settings win.
    pub fn antigravity_admin_conflict(self) -> &'static str {
        self.label("desktop-antigravity-admin-conflict")
    }

    pub fn antigravity_undo_legacy(self, can_undo: bool) -> &'static str {
        if can_undo {
            self.label("desktop-antigravity-undo-legacy-undo")
        } else {
            self.label("desktop-antigravity-undo-legacy-unavailable")
        }
    }

    /// Kimi Code refuses an Undo that would break the user's own entries.
    pub fn kimi_code_conflict(self) -> &'static str {
        self.label("desktop-kimi-code-conflict")
    }

    /// Grok Build refuses to write when an organization's requirements leave
    /// Alloto out.
    pub fn grok_build_conflict(self) -> &'static str {
        self.label("desktop-grok-build-conflict")
    }

    /// ZCode's directory lock is held by another writer until the wait times
    /// out. Alloto never removes a lock it did not create.
    pub fn zcode_lock_timeout(self) -> &'static str {
        self.label("desktop-zcode-lock-timeout")
    }

    /// ZCode has not created its configuration folder yet. Alloto never
    /// creates ZCode's folders and changes no files in this case.
    pub fn zcode_folder_missing(self) -> &'static str {
        self.label("desktop-zcode-folder-missing")
    }

    /// The Alloto entry was edited in ZCode or ZCode's data folder moved after
    /// setup. Alloto leaves the files untouched and never undoes across
    /// folders.
    pub fn zcode_undo_entry_conflict(self) -> &'static str {
        self.label("desktop-zcode-undo-entry-conflict")
    }

    /// ZCode already has an Alloto provider entry that Alloto did not write.
    pub fn zcode_existing_provider_conflict(self) -> &'static str {
        self.label("desktop-zcode-existing-provider-conflict")
    }

    /// True only for the FileBusy that names ZCode's own provider-config lock
    /// folder beside its config file. Another busy file keeps the ordinary
    /// guidance. Only the file name is inspected; no path is put in the copy.
    fn is_zcode_lock(issue: &Issue) -> bool {
        issue.code == ErrorCode::FileBusy
            && issue.file.as_deref().is_some_and(|path| {
                path.rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|name| name == "provider_config.json.lock")
            })
    }

    /// The exact ZCode next step for its own lock or conflict reasons, chosen
    /// from the issue's existing code and reason. `None` means any other
    /// conflict, malformed config or busy file, which keeps the ordinary
    /// scope-specific report.
    pub fn zcode_issue(self, issue: &Issue) -> Option<&'static str> {
        use alloto_core::setup::IssueReason;
        match (issue.code, issue.reason) {
            (ErrorCode::Conflict, Some(IssueReason::ZcodeDataDirectoryMissing)) => {
                Some(self.zcode_folder_missing())
            }
            (ErrorCode::Conflict, Some(IssueReason::ZcodeUndoEntryConflict)) => {
                Some(self.zcode_undo_entry_conflict())
            }
            (ErrorCode::Conflict, Some(IssueReason::ZcodeExistingProviderConflict)) => {
                Some(self.zcode_existing_provider_conflict())
            }
            _ if Self::is_zcode_lock(issue) => Some(self.zcode_lock_timeout()),
            _ => None,
        }
    }

    pub fn writing(self) -> &'static str {
        self.label("desktop-writing")
    }

    pub fn reopen_client(self) -> &'static str {
        self.label("desktop-reopen-client")
    }

    /// The line after a successful write: what to do next in this client.
    /// Most clients ask for a reopen; some have their own step.
    pub fn replaced_hint(self, client: ClientId) -> &'static str {
        match client.as_str() {
            "openclaw" => self.label("desktop-replaced-hint-openclaw"),
            "codebuddy" => self.label("desktop-replaced-hint-codebuddy"),
            "workbuddy" => self.label("desktop-replaced-hint-workbuddy"),
            "kilo-code" => self.restart_client(client, false),
            "qwen-code" | "copilot-cli" | "grok-build" => self.restart_client(client, false),
            "goose" => self.label("desktop-replaced-hint-goose"),
            "strix" => self.label("desktop-replaced-hint-next-use"),
            // ZCode reads the provider rule as it runs and Alloto never edits
            // the default model. Only the official chooser step is promised.
            "zcode" => self.label("desktop-replaced-hint-zcode"),
            _ => self.reopen_client(),
        }
    }

    /// The clients whose setup is still being checked against their real apps.
    pub fn experimental_setup_note(self) -> &'static str {
        self.label("desktop-experimental-setup-note")
    }

    /// The key was changed or the models were refreshed after the write.
    pub fn write_again(self) -> &'static str {
        self.label("desktop-write-again")
    }

    /// Codex names Alloto's model list and the file is unusable.
    pub fn codex_list_lost(self) -> &'static str {
        self.label("desktop-codex-list-lost")
    }

    /// Why OpenCode was left alone: what it has would hide Alloto.
    pub fn opencode_conflict(self) -> &'static str {
        self.label("desktop-opencode-conflict")
    }

    pub fn write_failure(self, issue: Option<&Issue>) -> String {
        match issue {
            Some(issue) if issue.code == ErrorCode::PermissionDenied => {
                self.label("desktop-write-failure-denied").to_owned()
            }
            // Only Claude Desktop turns down a key that has other models.
            Some(issue) if issue.code == ErrorCode::NoModels => {
                self.label("desktop-write-failure-claude").to_owned()
            }
            Some(issue) => self.error(issue).combined(),
            None => self.label("desktop-write-failure-invalid").to_owned(),
        }
    }

    /// Codex is in the ChatGPT app and on the command line, which share one
    /// configuration. `chatgpt_app` says whether the app may be here.
    pub fn restart_client(self, client: ClientId, chatgpt_app: bool) -> &'static str {
        match (client.as_str(), chatgpt_app) {
            ("cherry-studio", _) => self.label("desktop-cherry-studio-ready"),
            // A chat keeps the provider it was started with.
            ("codex", true) => self.label("desktop-restart-client-chatgpt"),
            ("codex", false) => self.label("desktop-restart-client-codex"),
            ("kilo-code", _) => self.label("desktop-restart-client-kilo"),
            ("qwen-code", _) => self.label("desktop-restart-client-qwen"),
            ("copilot-cli", _) => self.label("desktop-restart-client-copilot"),
            ("grok-build", _) => self.label("desktop-restart-client-grok"),
            _ => self.label("desktop-restart-client-other"),
        }
    }

    /// The same, when the earlier sessions use Alloto too.
    pub fn restart_with_earlier_chats(self, chatgpt_app: bool) -> &'static str {
        if chatgpt_app {
            self.label("desktop-restart-with-earlier-chats-chatgpt")
        } else {
            self.label("desktop-restart-with-earlier-chats-codex")
        }
    }

    /// What has to be quit before its open sessions can change.
    fn codex_host(self, chatgpt_app: bool) -> &'static str {
        if chatgpt_app {
            self.label("desktop-codex-host-chatgpt")
        } else {
            self.label("desktop-codex-host-codex")
        }
    }

    pub fn earlier_chats(self) -> &'static str {
        self.label("desktop-earlier-chats")
    }

    pub fn earlier_chats_count(self, count: usize) -> String {
        message!(self, "desktop-earlier-chats-count", count)
    }

    pub fn earlier_chats_stay(self) -> &'static str {
        self.label("desktop-earlier-chats-stay")
    }

    /// Codex replaces the early part of a long session with a summary only the
    /// service that wrote it can read.
    pub fn earlier_chats_move(self) -> &'static str {
        self.label("desktop-earlier-chats-move")
    }

    /// `open` sessions are left until Codex no longer has them open.
    pub fn earlier_chats_moved(self, moved: usize, open: usize, chatgpt_app: bool) -> String {
        if open == 0 {
            message!(self, "desktop-earlier-chats-moved", moved)
        } else {
            let host = self.codex_host(chatgpt_app);
            message!(self, "desktop-earlier-chats-pending", moved, open, host)
        }
    }

    pub fn earlier_chats_still_moved(self, open: usize, chatgpt_app: bool) -> String {
        let host = self.codex_host(chatgpt_app);
        message!(self, "desktop-earlier-chats-restore", open, host)
    }

    pub fn earlier_chats_failed(self) -> &'static str {
        self.label("desktop-earlier-chats-failed")
    }

    pub fn confirm_in_client(self) -> &'static str {
        self.label("desktop-confirm-in-client")
    }

    pub fn by_hand(self) -> &'static str {
        self.label("desktop-by-hand")
    }

    /// The line that opens the rest of the client list.
    pub fn others_summary(self, unsupported: usize, uninstalled: usize) -> String {
        match (unsupported, uninstalled) {
            (0, _) => message!(self, "desktop-others-missing", uninstalled),
            (_, 0) => message!(self, "desktop-others-unsupported", unsupported),
            _ => message!(self, "desktop-others-both", unsupported, uninstalled),
        }
    }

    pub fn unsupported_heading(self) -> &'static str {
        self.label("desktop-unsupported-heading")
    }

    /// Claude Desktop lists the sessions of the account it is signed in to. It
    /// has no Chinese interface, so the Chinese text names its page in English.
    pub fn claude_desktop_note(self) -> &'static str {
        self.label("desktop-claude-desktop-note")
    }

    pub fn wsl_note(self, supported: bool) -> &'static str {
        if supported {
            self.label("desktop-wsl-note-detected")
        } else {
            self.label("desktop-wsl-note-missing")
        }
    }

    /// Under a cached WSL distribution row whose distribution is known not to
    /// be running: what is shown comes from the last time it was read. Only a
    /// row that can be written or undone says that action will start the named
    /// distribution.
    pub fn wsl_not_running_hint(self, can_start: bool) -> &'static str {
        if can_start {
            self.label("desktop-wsl-not-running-hint-can-start")
        } else {
            self.label("desktop-wsl-not-running-hint-unavailable")
        }
    }

    /// Under a cached WSL row whose distribution is not known to be stopped:
    /// the row is last-known evidence, not a fresh read of the distribution.
    pub fn wsl_last_known_hint(self) -> &'static str {
        self.label("desktop-wsl-last-known-hint")
    }

    /// This platform has no supported install evidence at all.
    pub fn clients_no_detection(self) -> &'static str {
        self.label("desktop-clients-no-detection")
    }

    /// Some sources were readable but at least one was not.
    pub fn clients_partial(self) -> &'static str {
        self.label("desktop-clients-partial")
    }

    pub fn not_connected_guidance(self) -> &'static str {
        self.label("desktop-not-connected-guidance")
    }

    pub fn saved_key_guidance(self, issue: &Issue) -> String {
        match issue.code {
            ErrorCode::Network => self.label("desktop-saved-key-guidance-network").to_owned(),
            ErrorCode::NoModels | ErrorCode::NoPlan => self
                .label("desktop-saved-key-guidance-no-models")
                .to_owned(),
            _ => self.key_problem(issue),
        }
    }

    /// A client stopped being writable before the write began.
    pub fn client_changed_guidance(self) -> &'static str {
        self.label("desktop-client-changed-guidance")
    }

    /// Shown when this platform or build cannot write client configuration.
    pub fn configure_unavailable_guidance(self) -> &'static str {
        self.label("desktop-configure-unavailable-guidance")
    }

    /// Shown when this platform or build cannot restore a backup.
    pub fn undo_unavailable_guidance(self) -> &'static str {
        self.label("desktop-undo-unavailable-guidance")
    }

    pub fn undo_next_step(self) -> &'static str {
        self.label("desktop-undo-next-step")
    }

    /// The same, when old Codex sessions went back too.
    pub fn undo_next_step_with_chats(self, restored: usize) -> String {
        message!(self, "desktop-undo-chats", restored)
    }

    /// The adapter did not report the requested target as undone.
    pub fn undo_nothing_changed(self) -> &'static str {
        self.label("desktop-undo-nothing-changed")
    }

    // ---- manual steps ----------------------------------------------------

    pub fn manual_title(self, client: ClientId) -> String {
        let name = self.client_name(client);
        message!(self, "desktop-manual-title", name)
    }

    /// The manual steps heading. When the client-specific title does not fit,
    /// the page simply says what it is instead of clipping the client's name.
    pub fn manual_heading(self, client: ClientId, client_fits: bool) -> String {
        if client_fits {
            self.manual_title(client)
        } else {
            self.screen_title(Screen::Steps).to_owned()
        }
    }

    /// The three steps, each with the value to copy for it.
    pub fn manual_steps(self, client: ClientId) -> [(&'static str, Option<ManualField>); 3] {
        let first = match client.as_str() {
            "cursor" => self.label("desktop-manual-steps-cursor-start"),
            "cline" => self.label("desktop-manual-steps-cline-start"),
            "openhands" => self.label("desktop-manual-steps-openhands-start"),
            "zoo-code" => self.label("desktop-manual-steps-zoo-start"),
            "qoder" => self.label("desktop-manual-steps-qoder-start"),
            _ => self.label("desktop-manual-steps-cursor-start"),
        };
        let second = match client.as_str() {
            "cursor" => self.label("desktop-manual-steps-cursor-base"),
            "openhands" => self.label("desktop-manual-steps-openhands-base"),
            "qoder" => self.label("desktop-manual-steps-qoder-base"),
            _ => self.label("desktop-manual-steps-base"),
        };
        let third = match client.as_str() {
            "openhands" => self.label("desktop-manual-steps-openhands-model"),
            "zoo-code" => self.label("desktop-manual-steps-zoo-model"),
            "qoder" => self.label("desktop-manual-steps-qoder-model"),
            _ => self.label("desktop-manual-steps-model"),
        };
        [
            (first, None),
            (second, Some(ManualField::BaseUrl)),
            (third, Some(ManualField::Model)),
        ]
    }

    pub fn field_label(self, field: ManualField) -> &'static str {
        match field {
            ManualField::BaseUrl => "Base URL",
            ManualField::Key => self.key_label(),
            ManualField::Model => self.label("desktop-field-label"),
        }
    }

    /// What the manual screen says instead of offering a value it cannot
    /// prove. Each reason has a concrete next step and none renders a
    /// placeholder address or token as real configuration.
    pub fn manual_copy_unavailable(self, reason: ManualCopyUnavailable) -> ErrorText {
        let (title, guidance) = match reason {
            ManualCopyUnavailable::DemoData => (
                self.label("desktop-manual-copy-unavailable-demo-title"),
                self.label("desktop-manual-copy-unavailable-demo-body"),
            ),
            ManualCopyUnavailable::NoKey => (
                self.label("desktop-manual-copy-unavailable-key-title"),
                self.label("desktop-manual-copy-unavailable-key-body"),
            ),
            ManualCopyUnavailable::NoCatalog => (
                self.label("desktop-manual-copy-unavailable-catalog-title"),
                self.label("desktop-manual-copy-unavailable-catalog-body"),
            ),
            ManualCopyUnavailable::Offline => (
                self.label("desktop-manual-copy-unavailable-network-title"),
                self.label("desktop-manual-copy-unavailable-network-body"),
            ),
            ManualCopyUnavailable::NotWired => (
                self.label("desktop-manual-copy-unavailable-service-title"),
                self.label("desktop-manual-copy-unavailable-service-body"),
            ),
            ManualCopyUnavailable::KeyNotCopyable => (
                self.label("desktop-manual-copy-unavailable-secret-title"),
                self.label("desktop-manual-copy-unavailable-secret-body"),
            ),
        };
        ErrorText {
            title: title.to_owned(),
            guidance: guidance.to_owned(),
            original: None,
        }
    }

    // ---- settings --------------------------------------------------------

    pub fn settings_account(self) -> &'static str {
        self.label("desktop-settings-account")
    }

    pub fn settings_signed_in(self) -> &'static str {
        self.label("desktop-settings-signed-in")
    }

    pub fn settings_by_key(self) -> &'static str {
        self.label("desktop-settings-by-key")
    }

    pub fn settings_signed_out(self) -> &'static str {
        self.label("desktop-settings-signed-out")
    }

    pub fn settings_contact_note(self) -> &'static str {
        self.label("desktop-settings-contact-note")
    }

    pub fn settings_restore_all(self) -> &'static str {
        self.label("desktop-settings-restore-all")
    }

    pub fn settings_restore_all_note(self) -> &'static str {
        self.label("desktop-settings-restore-all-note")
    }

    pub fn settings_more(self) -> &'static str {
        self.label("desktop-settings-more")
    }

    pub fn settings_key_and_models(self) -> &'static str {
        self.label("desktop-settings-key-and-models")
    }

    pub fn settings_files(self) -> &'static str {
        self.label("desktop-settings-files")
    }

    pub fn settings_language_heading(self) -> &'static str {
        self.label("shared-language")
    }

    pub fn language_setting_label(self, setting: LanguageSetting) -> &'static str {
        match setting {
            LanguageSetting::System => self.label("desktop-language-setting-label"),
            _ => setting.resolve(self.language).name(),
        }
    }

    pub fn settings_version_heading(self) -> &'static str {
        self.label("desktop-settings-version-heading")
    }

    pub fn about_version(self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Shown when a settings switch has no durable store. An in-memory value
    /// must never be painted as a saved preference.
    pub fn settings_preferences_unavailable(self) -> &'static str {
        self.label("desktop-settings-preferences-unavailable")
    }

    /// Shown when reading or writing the saved switches failed.
    pub fn settings_preferences_failed(self) -> &'static str {
        self.label("desktop-settings-preferences-failed")
    }

    /// Shown when a language or remember-key choice could not be stored.
    pub fn settings_preference_failed(self) -> &'static str {
        self.label("desktop-settings-preference-failed")
    }

    /// Shown when the replacement may have landed but its durability could not
    /// be confirmed. The screen then re-reads the record instead of guessing.
    pub fn settings_preferences_uncertain(self) -> &'static str {
        self.label("desktop-settings-preferences-uncertain")
    }

    /// Shown when an uncertain write could not even be re-read. The value may
    /// or may not be on disk, so the screen neither claims it was saved nor
    /// that it was unchanged, and disables further writes.
    pub fn settings_preferences_unconfirmed(self) -> &'static str {
        self.label("desktop-settings-preferences-unconfirmed")
    }

    /// Shown when this platform or build cannot persist the remember-key
    /// choice.
    pub fn settings_remember_unavailable(self) -> &'static str {
        self.label("desktop-settings-remember-unavailable")
    }

    /// Shown after an explicit removal of the saved fixed item.
    pub fn settings_key_removed(self) -> &'static str {
        self.label("desktop-settings-key-removed")
    }

    /// Shown when an explicit removal failed. The stored item may still exist.
    pub fn settings_key_remove_failed(self) -> &'static str {
        self.label("desktop-settings-key-remove-failed")
    }

    // ---- model list ------------------------------------------------------

    /// Shown when this build cannot refresh the model list.
    pub fn sync_unavailable_guidance(self) -> &'static str {
        self.label("desktop-sync-unavailable-guidance")
    }

    pub fn settings_sync_failed(self) -> &'static str {
        self.label("desktop-settings-sync-failed")
    }

    pub fn settings_sync_needs_key(self) -> &'static str {
        self.label("desktop-settings-sync-needs-key")
    }

    pub fn settings_sync_running(self) -> &'static str {
        self.label("desktop-settings-sync-running")
    }

    /// Shown when another key operation already occupies the one request slot.
    pub fn settings_sync_busy(self) -> &'static str {
        self.label("desktop-settings-sync-busy")
    }

    pub fn settings_sync_automatic_unavailable(self) -> &'static str {
        self.label("desktop-settings-sync-automatic-unavailable")
    }

    // ---- updates ---------------------------------------------------------

    /// Shown when this build cannot check for a newer release.
    pub fn update_unavailable_guidance(self) -> &'static str {
        self.label("desktop-update-unavailable-guidance")
    }

    pub fn settings_update_heading(self) -> &'static str {
        self.label("desktop-settings-update-heading")
    }

    pub fn settings_auto_update(self) -> &'static str {
        self.label("desktop-settings-auto-update")
    }

    pub fn settings_auto_update_note(self) -> &'static str {
        self.label("desktop-settings-auto-update-note")
    }

    /// Above the restart button in the sidebar.
    pub fn update_ready(self) -> &'static str {
        self.label("desktop-update-ready")
    }

    /// The installed version never changes when a step fails.
    fn update_failed(self, issue: &Issue) -> &'static str {
        match issue.code {
            ErrorCode::Network => self.label("desktop-update-failed-network"),
            ErrorCode::PermissionDenied => self.label("desktop-update-failed-install"),
            _ => self.label("desktop-update-failed-other"),
        }
    }

    pub fn update_state(self, state: &super::model::UpdateState) -> String {
        use super::model::UpdateState;
        match state {
            UpdateState::Idle => self.label("desktop-update-state-unchecked").to_owned(),
            UpdateState::Unavailable => self.update_unavailable_guidance().to_owned(),
            UpdateState::Checking => self.label("desktop-update-state-checking").to_owned(),
            UpdateState::UpToDate => self.label("desktop-update-state-current").to_owned(),
            UpdateState::NoCompatibleRelease => {
                self.label("desktop-update-state-unavailable").to_owned()
            }
            UpdateState::Available(version) => message!(self, "desktop-update-available", version),
            UpdateState::Downloading { version, progress } => {
                self.update_downloading(version, *progress)
            }
            UpdateState::Staged(version) => message!(self, "desktop-update-staged", version),
            UpdateState::Restarting => self.label("desktop-update-state-installing").to_owned(),
            UpdateState::RestartRequested => self.update_restart_succeeded().to_owned(),
            UpdateState::Failed(issue) => self.update_failed(issue).to_owned(),
        }
    }

    fn update_downloading(
        self,
        version: &str,
        progress: super::contract::UpdateProgress,
    ) -> String {
        if progress.total() == 0 {
            return message!(self, "desktop-update-download", version);
        }
        // Do not round 99.6% up to a completed 100%.
        let percent = ((progress.fraction() * 100.0) as u32).min(100);
        message!(self, "desktop-update-progress", version, percent)
    }

    /// Shown when an update step is already running.
    pub fn update_busy(self) -> &'static str {
        self.label("desktop-update-busy")
    }

    /// Shown when Download is pressed before an Available result.
    pub fn update_download_not_ready(self) -> &'static str {
        self.label("desktop-update-download-not-ready")
    }

    /// Shown when Restart is pressed before a verified staged update.
    pub fn update_restart_not_ready(self) -> &'static str {
        self.label("desktop-update-restart-not-ready")
    }

    /// Shown for the moment between the replacement and this window closing.
    pub fn update_restart_requested_for(self, version: &str) -> String {
        message!(self, "desktop-update-reopening", version)
    }

    /// Shown after a requested restart is accepted by the backend.
    pub fn update_restart_succeeded(self) -> &'static str {
        self.label("desktop-update-restart-succeeded")
    }

    /// Shown when Restart or Retry is pressed while a credential write is pending.
    pub fn update_wait_for_key_write(self) -> &'static str {
        self.label("desktop-update-wait-for-key-write")
    }

    /// Shown when Restart or Retry is pressed while a setup/rollback request is pending.
    pub fn update_wait_for_configure(self) -> &'static str {
        self.label("desktop-update-wait-for-configure")
    }

    /// Shown when a new way, rollback, or preference write is attempted after a
    /// restart request was accepted.
    pub fn wait_for_pending_request(self) -> &'static str {
        self.label("desktop-wait-for-pending-request")
    }

    /// Shown when Retry has no failed step to repeat.
    pub fn update_retry_nothing(self) -> &'static str {
        self.label("desktop-update-retry-nothing")
    }

    // ---- backups ---------------------------------------------------------

    pub fn backups_heading(self) -> &'static str {
        self.label("desktop-backups-heading")
    }

    /// The stored UTC timestamp and the backup identifier remain unchanged.
    pub fn backup_date(self, timestamp: &str) -> String {
        if let Some((date, time)) = timestamp.split_once(' ')
            && let Ok(date) = date.parse::<jiff::civil::Date>()
        {
            let year = date.strftime("%Y").to_string();
            let month = date.strftime("%m").to_string();
            let day = date.strftime("%d").to_string();
            return message!(self, "desktop-backup-date", year, month, day, time);
        }
        timestamp.to_owned()
    }

    pub fn backup_empty(self) -> &'static str {
        self.label("desktop-backup-empty")
    }

    /// The exact client and scope of a backup. A WSL entry keeps its
    /// distribution name and is never painted as native.
    pub fn backup_target_label(self, target: &Target) -> String {
        let name = match &target.scope {
            // There is no ChatGPT app inside WSL.
            Scope::Wsl { .. } if target.client.as_str() == "codex" => "Codex",
            _ => self.client_name(target.client),
        };
        match &target.scope {
            Scope::Native => name.to_owned(),
            scope => format!("{name} · {}", self.scope_label(scope)),
        }
    }

    pub fn backup_restored(self, label: &str) -> String {
        message!(self, "desktop-backup-restored", label)
    }

    pub fn backup_restore_failed(self, label: &str, issue: &Issue) -> String {
        let error = self.error(issue).combined();
        message!(self, "desktop-backup-restore-failed", label, error)
    }

    pub fn backup_restore_nothing(self, label: &str) -> String {
        message!(self, "desktop-backup-restore-nothing", label)
    }

    pub fn backup_refresh_failed(self, issue: &Issue) -> String {
        let error = self.error(issue).combined();
        message!(self, "desktop-backup-refresh-failed", error)
    }

    // ---- errors ----------------------------------------------------------

    pub fn unknown_error(self, detail: &str) -> ErrorText {
        ErrorText {
            title: message!(self, "desktop-error-unknown-title", detail),
            guidance: self.label("desktop-error-unknown-guidance").to_owned(),
            original: Some(detail.to_owned()),
        }
    }

    /// Known errors are explained only in the UI language. Never append the raw
    /// English code or an English upstream message here.
    pub fn error(self, issue: &Issue) -> ErrorText {
        use alloto_core::setup::IssueReason;
        match issue.reason {
            Some(IssueReason::AntigravityAdminSettings) => {
                return ErrorText {
                    title: self.label("desktop-error-antigravity-admin").to_owned(),
                    guidance: self.antigravity_admin_conflict().to_owned(),
                    original: None,
                };
            }
            Some(IssueReason::AntigravityGatewayCredentials) => {
                return ErrorText {
                    title: self
                        .label("desktop-error-antigravity-credentials")
                        .to_owned(),
                    guidance: self.label("desktop-error-antigravity-guidance").to_owned(),
                    original: None,
                };
            }
            _ => {}
        }
        let (title, guidance) = match issue.code {
            ErrorCode::InvalidKey => (
                "desktop-error-invalid-key-title",
                "desktop-error-invalid-key-guidance",
            ),
            ErrorCode::Network => (
                "desktop-error-network-title",
                "desktop-error-network-guidance",
            ),
            ErrorCode::NoModels | ErrorCode::NoPlan => (
                "desktop-error-no-models-title",
                "desktop-error-no-models-guidance",
            ),
            ErrorCode::InvalidConfig => {
                let guidance = match (&issue.file, issue.line) {
                    (Some(file), Some(line)) => {
                        message!(self, "desktop-error-invalid-config-line", file, line)
                    }
                    (Some(file), None) => message!(self, "desktop-error-invalid-config-path", file),
                    _ => self
                        .label("desktop-error-invalid-config-guidance")
                        .to_owned(),
                };
                return ErrorText {
                    title: self.label("desktop-error-invalid-config-title").to_owned(),
                    guidance,
                    original: None,
                };
            }
            ErrorCode::FileBusy => (
                "desktop-error-file-busy-title",
                "desktop-error-file-busy-guidance",
            ),
            ErrorCode::PermissionDenied => (
                "desktop-error-permission-denied-title",
                "desktop-error-permission-denied-guidance",
            ),
            ErrorCode::Conflict => (
                "desktop-error-conflict-title",
                "desktop-error-conflict-guidance",
            ),
            ErrorCode::UnsafePath => (
                "desktop-error-unsafe-path-title",
                "desktop-error-unsafe-path-guidance",
            ),
            ErrorCode::UnsupportedReplace => (
                "desktop-error-unsupported-replace-title",
                "desktop-error-unsupported-replace-guidance",
            ),
            ErrorCode::RecoveryRequired => (
                "desktop-error-recovery-required-title",
                "desktop-error-recovery-required-guidance",
            ),
            ErrorCode::Unknown => {
                let detail = issue
                    .detail
                    .as_deref()
                    .filter(|detail| !detail.is_empty())
                    .unwrap_or_else(|| self.label("desktop-error-no-detail"));
                return self.unknown_error(detail);
            }
        };
        ErrorText {
            title: self.label(title).to_owned(),
            guidance: self.label(guidance).to_owned(),
            original: None,
        }
    }
}

/// The profiles folder inside a DeepSeek Harness path the core reports; anything
/// that does not name the folder is not guessed.
fn dsh_profiles_from_config_path(path: &str) -> Option<String> {
    let mut offset = 0usize;
    let mut found = None;
    for part in path.split(['/', '\\']) {
        if part.eq_ignore_ascii_case("profiles") {
            found = Some(path[..offset + part.len()].to_owned());
        }
        offset += part.len() + 1;
    }
    found
}

fn is_default_dsh_profiles(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "~/.dsh/profiles" | "%userprofile%/.dsh/profiles"
    )
}

/// Clients whose setup is still being checked against the real apps.
/// The list and its note use this one set.
pub fn is_experimental_client(client: ClientId) -> bool {
    matches!(client.as_str(), "workbuddy" | "zed" | "antigravity")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(id: &'static str) -> ClientId {
        ClientId::from_static(id)
    }

    #[test]
    fn each_new_client_gets_its_own_next_step() {
        for language in [Language::Chinese, Language::English] {
            let copy = Copy::for_platform(language, CopyPlatform::MacOs);
            let reopen = copy.reopen_client();
            for id in ["openclaw", "codebuddy", "workbuddy", "kilo-code"] {
                assert_ne!(copy.replaced_hint(client(id)), reopen, "{id}");
            }
            assert_eq!(copy.replaced_hint(client("pi")), reopen);
            assert_eq!(copy.replaced_hint(client("kimi-code")), reopen);
            assert_eq!(
                copy.replaced_hint(client("grok-build")),
                copy.restart_client(client("grok-build"), false)
            );
            assert!(
                copy.replaced_hint(client("grok-build"))
                    .contains("GROK_DEFAULT_MODEL")
            );
            assert!(copy.replaced_hint(client("grok-build")).contains("xAI"));
            assert_eq!(
                copy.replaced_hint(client("kilo-code")),
                copy.restart_client(client("kilo-code"), false)
            );
            for id in ["qwen-code", "copilot-cli"] {
                assert_ne!(copy.replaced_hint(client(id)), reopen, "{id}");
                assert_eq!(
                    copy.replaced_hint(client(id)),
                    copy.restart_client(client(id), false)
                );
            }
            assert!(
                copy.replaced_hint(client("qwen-code"))
                    .contains("ALLOTO_API_KEY")
            );
            assert!(
                copy.replaced_hint(client("copilot-cli"))
                    .contains("COPILOT_PROVIDER_*")
            );
            assert_eq!(copy.replaced_hint(client("hermes-agent")), reopen);
            assert_eq!(copy.replaced_hint(client("omp")), reopen);
            let goose = copy.replaced_hint(client("goose"));
            assert_ne!(goose, reopen);
            assert!(goose.contains("GOOSE_PROVIDER"));
            assert!(goose.contains("GOOSE_MODEL"));
            assert!(goose.contains("Goose"));
            // One of these in the shell makes Strix drop the whole saved connection.
            let strix = copy.replaced_hint(client("strix"));
            for name in ["STRIX_LLM", "LLM_API_KEY", "OPENAI_API_KEY"] {
                assert!(strix.contains(name), "{name}: {strix}");
            }
            // ZCode applies without a restart; the user picks Alloto's model
            // in ZCode's own chooser and does not get a default model change.
            let zcode = copy.replaced_hint(client("zcode"));
            assert_ne!(zcode, reopen);
            assert!(zcode.contains("ZCode"));
            assert!(zcode.contains("模型选择器") || zcode.contains("model picker"));
            assert!(
                !zcode.contains("重新打开") && !zcode.contains("Reopen"),
                "ZCode must not claim a restart: {zcode}"
            );
            let lock = copy.zcode_lock_timeout();
            assert_ne!(lock, reopen);
            assert!(lock.contains("ZCode"));
            assert!(lock.contains("退出 ZCode") || lock.contains("Quit ZCode"));
            assert!(lock.contains("没有改动") || lock.contains("nothing was modified"));
            for conflict in [
                copy.zcode_folder_missing(),
                copy.zcode_undo_entry_conflict(),
                copy.zcode_existing_provider_conflict(),
            ] {
                assert_ne!(conflict, reopen);
                assert!(
                    !conflict.contains("重新打开") && !conflict.contains("Reopen"),
                    "ZCode conflict copy must not claim a restart: {conflict}"
                );
            }
            let note = copy.experimental_setup_note();
            assert_ne!(note, reopen);
            for name in ["WorkBuddy", "Zed", "Antigravity"] {
                assert!(note.contains(name), "{name}: {note}");
            }
            for name in [
                "Kilo Code",
                "pi",
                "OpenClaw",
                "CodeBuddy",
                "Qwen Code",
                "Copilot CLI",
                "Kimi Code",
                "Grok Build",
                "Hermes Agent",
                "Goose",
                "oh-my-pi",
            ] {
                assert!(!note.contains(name), "{name}: {note}");
            }
        }
        let chinese = Copy::new(Language::Chinese);
        assert!(
            chinese
                .replaced_hint(client("goose"))
                .contains("设了 GOOSE_PROVIDER 或 GOOSE_MODEL 环境变量时以它为准")
        );
        let english = Copy::new(Language::English);
        assert!(english.replaced_hint(client("goose")).contains(
            "If GOOSE_PROVIDER or GOOSE_MODEL is set in your environment, it takes precedence"
        ));
    }

    #[test]
    fn zcode_copy_names_each_reason_and_only_its_own_lock() {
        use alloto_core::setup::IssueReason;
        for language in [Language::Chinese, Language::English] {
            let copy = Copy::for_platform(language, CopyPlatform::MacOs);
            let reopen = copy.reopen_client();
            let folder = copy.zcode_folder_missing();
            let undo = copy.zcode_undo_entry_conflict();
            let existing = copy.zcode_existing_provider_conflict();
            let lock = copy.zcode_lock_timeout();
            for text in [folder, undo, existing, lock] {
                assert_ne!(text, reopen);
                assert!(text.contains("ZCode"), "{text}");
                assert!(
                    !text.contains("重新打开") && !text.contains("Reopen"),
                    "ZCode issue copy must not claim a restart: {text}"
                );
            }
            assert_ne!(folder, undo);
            assert_ne!(folder, existing);
            assert_ne!(undo, existing);
            assert_ne!(undo, lock);
            assert_ne!(existing, lock);

            // A folder ZCode has not created: open it once, and Alloto created
            // no folders and changed no files.
            assert!(
                folder.contains("打开 ZCode 一次")
                    || folder.to_ascii_lowercase().contains("open zcode once"),
                "{folder}"
            );
            assert!(
                folder.contains("没有创建") || folder.contains("did not create"),
                "{folder}"
            );
            assert!(
                folder.contains("没有改动") || folder.contains("change any files"),
                "{folder}"
            );

            // An edited entry or moved data folder: untouched files, and
            // delete Alloto inside ZCode.
            assert!(
                undo.contains("删除 Alloto") || undo.contains("Delete Alloto"),
                "{undo}"
            );
            assert!(
                undo.contains("换了位置") || undo.contains("folder moved"),
                "{undo}"
            );
            assert!(
                undo.contains("没有改动任何文件") || undo.contains("nothing was modified"),
                "{undo}"
            );

            // An unmanaged Alloto entry: delete or rename it in ZCode, retry.
            assert!(
                existing.contains("删除或重命名") || existing.contains("Delete or rename"),
                "{existing}"
            );
            assert!(
                existing.contains("不是 Alloto 写入") || existing.contains("Alloto did not write"),
                "{existing}"
            );
            assert!(
                existing.contains("重试") || existing.contains("try again"),
                "{existing}"
            );

            assert!(
                lock.contains("退出 ZCode") || lock.contains("Quit ZCode"),
                "{lock}"
            );
            assert!(
                lock.contains("没有改动") || lock.contains("nothing was modified"),
                "{lock}"
            );

            let conflict = |reason| Issue {
                reason: Some(reason),
                ..Issue::new(ErrorCode::Conflict)
            };
            assert_eq!(
                copy.zcode_issue(&conflict(IssueReason::ZcodeDataDirectoryMissing)),
                Some(folder)
            );
            assert_eq!(
                copy.zcode_issue(&conflict(IssueReason::ZcodeUndoEntryConflict)),
                Some(undo)
            );
            assert_eq!(
                copy.zcode_issue(&conflict(IssueReason::ZcodeExistingProviderConflict)),
                Some(existing)
            );

            // Only the FileBusy naming ZCode's own provider lock implies ZCode
            // is holding it, and the personal path is never echoed.
            let lock_issue = Issue::new(ErrorCode::FileBusy).with_file(
                "/home/someone/private/.zcode/v2/provider_config.json.lock",
                None,
            );
            assert_eq!(copy.zcode_issue(&lock_issue), Some(lock));
            assert!(!lock.contains("someone"), "personal path echoed: {lock}");
            for path in [
                "/home/someone/private/.zcode/v2/provider_config.json",
                "/home/someone/.alloto/state/locks/setup.lock",
                "/home/someone/.alloto/state/locks/path-0123.lock",
            ] {
                let other = Issue::new(ErrorCode::FileBusy).with_file(path, None);
                assert_eq!(copy.zcode_issue(&other), None, "{path}");
            }
            assert_eq!(copy.zcode_issue(&Issue::new(ErrorCode::FileBusy)), None);

            // Other conflicts and malformed configuration keep the ordinary
            // scope-specific report and never claim the folder moved.
            let malformed = Issue::new(ErrorCode::Conflict)
                .with_file("/home/someone/private/.zcode/v2/provider_config.json", None);
            assert_eq!(copy.zcode_issue(&malformed), None);
            let ordinary = copy.error(&malformed).combined();
            assert!(
                !ordinary.contains("数据目录") && !ordinary.contains("data folder"),
                "{ordinary}"
            );
            assert!(
                !ordinary.contains("删除 Alloto") && !ordinary.contains("delete Alloto"),
                "{ordinary}"
            );
        }
    }

    #[test]
    fn clients_that_take_the_key_themselves_have_their_own_pending_copy() {
        for language in [Language::Chinese, Language::English] {
            let copy = Copy::for_platform(language, CopyPlatform::MacOs);
            let zed = client("zed");
            assert_eq!(
                copy.row_state_for(zed, RowState::NeedsConfirmation),
                Some(copy.zed_waiting_for_key())
            );
            assert!(copy.cherry_before().contains("2.2.12"));
            assert_ne!(copy.cherry_before(), copy.cherry_undone());
            assert_eq!(
                copy.row_state_for(zed, RowState::Written),
                copy.row_state(RowState::Written)
            );
            assert_ne!(copy.zed_waiting_for_key(), copy.confirm_in_client());
            assert_ne!(copy.zed_paste_guidance(), copy.confirm_in_client());
            assert_ne!(copy.zed_undo_next_step(), copy.undo_next_step());
            assert_ne!(copy.antigravity_before_replace(), copy.reopen_client());
            assert_ne!(
                copy.antigravity_admin_conflict(),
                copy.write_failure(Some(&Issue::new(ErrorCode::Conflict)))
            );
            assert_ne!(
                copy.kimi_code_conflict(),
                copy.write_failure(Some(&Issue::new(ErrorCode::Conflict)))
            );
            assert_ne!(
                copy.grok_build_conflict(),
                copy.write_failure(Some(&Issue::new(ErrorCode::Conflict)))
            );
        }
        let chinese = Copy::new(Language::Chinese);
        assert_eq!(chinese.zed_waiting_for_key(), "等待在 Zed 里填密钥");
        assert!(chinese.zed_paste_guidance().contains(
            "在 Zed 的 Settings（设置）→ AI → LLM Providers（模型服务商）→ Alloto 里粘贴"
        ));
        assert!(
            chinese
                .antigravity_before_replace()
                .contains("AGY_LLM_GATEWAY_*")
        );
        assert!(
            chinese
                .antigravity_before_replace()
                .contains("admin_settings.json")
        );
        assert!(chinese.antigravity_before_replace().contains("Google"));
    }

    #[test]
    fn experimental_labels_cover_only_workbuddy_zed_and_antigravity() {
        for id in ["workbuddy", "zed", "antigravity"] {
            assert!(is_experimental_client(client(id)), "{id}");
        }
        for id in [
            "claude-code",
            "codex",
            "opencode",
            "cursor",
            "cline",
            "openhands",
            "zoo-code",
            "qoder",
            "strix",
            "zcode",
            "kilo-code",
            "pi",
            "openclaw",
            "codebuddy",
            "qwen-code",
            "copilot-cli",
            "kimi-code",
            "grok-build",
            "hermes-agent",
            "omp",
            "goose",
        ] {
            assert!(!is_experimental_client(client(id)), "{id}");
        }
    }

    #[test]
    fn manual_heading_uses_the_generic_name_only_when_the_client_title_does_not_fit() {
        let chinese = Copy::new(Language::Chinese);
        let english = Copy::new(Language::English);
        for (copy, specific, generic) in [
            (&chinese, "手动配置 OpenHands", "手动配置"),
            (&english, "Set up OpenHands", "Manual setup"),
        ] {
            let target = client("openhands");
            assert_eq!(copy.manual_heading(target, true), specific);
            assert_eq!(copy.manual_heading(target, false), generic);
        }
    }

    #[test]
    fn manual_steps_cover_the_three_new_by_hand_clients() {
        let chinese = Copy::new(Language::Chinese);
        let openhands = chinese
            .manual_steps(client("openhands"))
            .map(|(text, _)| text)
            .join(" ");
        assert!(openhands.contains("Settings（设置）→ LLM"));
        assert!(openhands.contains("Advanced（高级）"));
        assert!(openhands.contains("openai/"));
        assert!(openhands.contains("Custom Model（自定义模型）"));
        assert!(openhands.contains("设为当前使用"));

        let zoo = chinese
            .manual_steps(client("zoo-code"))
            .map(|(text, _)| text)
            .join(" ");
        assert!(zoo.contains("Settings（设置）→ Providers（提供商）"));
        assert!(zoo.contains("OpenAI Compatible（兼容 OpenAI）"));
        assert!(zoo.contains("Use custom（使用自定义）"));
        assert!(zoo.contains("Base URL（基础地址）"));

        let qoder = chinese
            .manual_steps(client("qoder"))
            .map(|(text, _)| text)
            .join(" ");
        assert!(qoder.contains("登录 Qoder"));
        assert!(qoder.contains("Individual plan（个人版）"));
        assert!(qoder.contains("/model"));
        assert!(qoder.contains("Custom（自定义）"));
        assert!(qoder.contains("Add custom model...（添加自定义模型）"));
        assert!(qoder.contains("Provider（服务商）"));
        assert!(qoder.contains("Base URL（基础地址）"));
        assert!(qoder.contains("以你账号里实际显示的为准"));

        let english = Copy::new(Language::English);
        for (id, expected) in [
            ("openhands", "openai/"),
            ("zoo-code", "Use custom"),
            ("qoder", "Add custom model..."),
        ] {
            let text = english
                .manual_steps(client(id))
                .map(|(text, _)| text)
                .join(" ");
            assert!(text.contains(expected), "{id}: {text}");
        }
        assert!(
            english
                .manual_steps(client("qoder"))
                .map(|(text, _)| text)
                .join(" ")
                .contains("Individual plan")
        );
    }
}
