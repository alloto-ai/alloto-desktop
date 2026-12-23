//! Bilingual copy for the Alloto desktop UI.
//!
//! Rules encoded here:
//!
//! * The language follows the operating system by default and can be pinned to
//!   Chinese or English in Settings.
//! * Chinese UI buttons are Chinese only; English UI buttons are English only.
//!   Product names (`Claude`, `Cherry Studio`), code, and pasted values are
//!   never translated.
//! * Full-width parentheses are reserved for English interface terms of
//!   third-party apps on the steps screen, for example
//!   `Settings（设置）→ Models（模型）`.
//! * A known error is explained in the UI language only. Only an unknown error
//!   keeps its original text, prefixed with `未知错误：` in Chinese.
//! * Every error and every empty state states what happened and then gives a
//!   concrete next step.
//! * The product UI does not explain that it is a preview. Development
//!   scenarios show a single `演示数据` badge via [`Copy::demo_data_badge`].

use alloto_credentials::{CredentialError, KeyIssue};

use super::contract::{ClientId, ConfigureMethod, ErrorCode, Issue, Scope, Target};
use super::credentials::{CredentialAvailability, KeyEntryStatus};
use super::model::{ManualCopyUnavailable, Screen};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    English,
    Chinese,
}

impl Language {
    pub fn is_chinese(self) -> bool {
        matches!(self, Self::Chinese)
    }
}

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LanguageSetting {
    #[default]
    System,
    English,
    Chinese,
}

impl LanguageSetting {
    pub fn resolve(self, system: Language) -> Language {
        match self {
            Self::System => system,
            Self::English => Language::English,
            Self::Chinese => Language::Chinese,
        }
    }
}

/// Pick the UI language from the languages the user prefers, best first.
///
/// This is the rule the operating systems use for an application that ships
/// Chinese and English: the first preferred language it has wins. A user who
/// prefers neither gets English.
pub fn language_from_preferences(preferred: impl IntoIterator<Item = impl AsRef<str>>) -> Language {
    preferred
        .into_iter()
        .find_map(|tag| {
            let tag = tag.as_ref().trim().to_ascii_lowercase();
            match tag.split(['-', '_', '.']).next() {
                Some("zh") => Some(Language::Chinese),
                Some("en") => Some(Language::English),
                _ => None,
            }
        })
        .unwrap_or(Language::English)
}

/// Read the language list of the operating system.
///
/// An application opened from Finder or the Start menu has no `LANG`, so the
/// list comes from the system settings. Kept apart from the rule above so
/// tests never depend on the host's settings.
pub fn detect_system_language() -> Language {
    language_from_preferences(sys_locale::get_locales())
}

/// Declares every Alloto action label once: the enum, [`ButtonLabel::ALL`],
/// and both language maps are generated from the same entries.
macro_rules! button_labels {
    ($( $variant:ident => $english:literal, $chinese:literal );* $(;)?) => {
        /// Every action label rendered as a button by Alloto itself.
        ///
        /// Each language renders its own label only: the Chinese UI never
        /// appends an English word, the English UI never appends Chinese.
        /// Product names are not routed through this enum.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ButtonLabel {
            $( $variant, )*
        }

        impl ButtonLabel {
            /// Every variant, generated from the same declaration as the labels.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )* ];

            pub const fn english(self) -> &'static str {
                match self {
                    $( Self::$variant => $english, )*
                }
            }

            pub const fn chinese(self) -> &'static str {
                match self {
                    $( Self::$variant => $chinese, )*
                }
            }
        }
    };
}

button_labels! {
    Continue => "Continue", "继续";
    SaveKey => "Save key", "保存 Key";
    TestKey => "Test key", "测试 Key";
    LoadSavedKey => "Load saved key", "载入已保存的 Key";
    PasteKey => "Paste", "粘贴";
    UseSessionKey => "Use for this run", "仅在本次运行中使用";
    Validating => "Validating…", "验证中";
    Configure => "Configure", "配置";
    ConfigureSelected => "Configure selected", "配置选中的客户端";
    Retry => "Retry", "重试";
    Undo => "Undo", "撤销";
    UndoAll => "Undo all", "全部撤销";
    Back => "Back", "返回";
    BackToResults => "Back to results", "返回结果";
    BackToClients => "Back to clients", "返回客户端";
    Copy => "Copy", "复制";
    Refresh => "Refresh", "刷新";
    Show => "Show", "显示";
    Hide => "Hide", "隐藏";
    Expand => "Expand", "展开";
    Collapse => "Collapse", "收起";
    Settings => "Settings", "设置";
    SelectAll => "Select all", "全选";
    Clear => "Clear", "清除";
    ViewSteps => "View steps", "查看步骤";
    ChangeKey => "Change key", "更换密钥";
    RemoveKey => "Remove saved key", "删除已保存的 Key";
    UseDemoToken => "Use demo token", "使用演示令牌";
    OpenCherryStudio => "Open Cherry Studio", "打开 Cherry Studio";
    RestartClaudeDesktop => "Restart Claude Desktop", "重启 Claude 桌面端";
    SyncNow => "Sync now", "立即同步";
    CheckForUpdates => "Check for updates", "检查更新";
    DownloadUpdate => "Download update", "下载更新";
    UpdateLater => "Later", "稍后";
    RestartToUpdate => "Restart to update", "重启以更新";
    GetApiKey => "Get API key", "获取密钥";
    Done => "Done", "完成";
    FilledIn => "I've filled it in", "我填好了";
    Close => "Close", "关闭";
}

impl ButtonLabel {
    pub fn text(self, language: Language) -> String {
        match language {
            Language::English => self.english().to_owned(),
            Language::Chinese => self.chinese().to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorText {
    pub title: String,
    pub guidance: String,
    pub original: Option<String>,
}

impl ErrorText {
    pub fn combined(&self) -> String {
        format!("{}：{}", self.title, self.guidance)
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

    pub fn is_chinese(self) -> bool {
        self.language.is_chinese()
    }

    pub fn text(self, zh: &'static str, en: &'static str) -> &'static str {
        match self.language {
            Language::Chinese => zh,
            Language::English => en,
        }
    }

    pub fn app_name(self) -> &'static str {
        "Alloto"
    }

    /// Label shown only when the preview is launched with a `--scenario`
    /// development fixture. The product UI never explains that it is a trial.
    pub fn demo_data_badge(self) -> &'static str {
        self.text("演示数据", "Demo data")
    }

    /// Compatibility hook for the old shell. A renders the demo label through
    /// [`Copy::demo_data_badge`] only in development scenarios.
    pub fn trial_badge(self) -> &'static str {
        self.demo_data_badge()
    }

    /// The old trial disclaimer is intentionally gone from the product UI.
    pub fn trial_note(self) -> &'static str {
        ""
    }

    pub fn nav_label(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text("连接", "Connect"),
            Screen::Clients => self.text("客户端", "Clients"),
            Screen::Results => self.text("结果", "Results"),
            Screen::Steps => self.text("步骤", "Steps"),
            Screen::Settings => self.text("设置", "Settings"),
        }
    }

    pub fn screen_title(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text("连接你的 Alloto 账号", "Connect your Alloto account"),
            Screen::Clients => self.text("选择要配置的客户端", "Choose clients to configure"),
            Screen::Results => self.text("配置结果", "Configuration results"),
            Screen::Steps => self.text("手动配置 Cursor", "Set up Cursor manually"),
            Screen::Settings => self.text("设置", "Settings"),
        }
    }

    pub fn screen_subtitle(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text(
                "先获取 API Key，之后 Alloto 会配置你电脑上的编程工具。",
                "Get an API key; Alloto then configures the coding tools on this computer.",
            ),
            Screen::Clients => self.text(
                "只显示检测到安装证据的客户端；其余收成一行，展开后可以查看。",
                "Only clients with install evidence are shown; the rest collapse into one row you can expand.",
            ),
            Screen::Results => self.text(
                "写入结果和每个客户端的下一步都在这里。",
                "Write results and the next step for each client are listed here.",
            ),
            Screen::Steps => self.text(
                "Cursor 和 Cline 不会自动写入，照着三步填入你自己的值。",
                "Alloto does not write Cursor or Cline; follow the three steps with your own values.",
            ),
            Screen::Settings => self.text(
                "账号、更新、备份和语言。",
                "Account, updates, backups, and language.",
            ),
        }
    }

    pub fn screen_kicker(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text("第 1 步，共 4 步", "Step 1 of 4"),
            Screen::Clients => self.text("第 2 步，共 4 步", "Step 2 of 4"),
            Screen::Results => self.text("第 3 步，共 4 步", "Step 3 of 4"),
            Screen::Steps => self.text("第 4 步，共 4 步", "Step 4 of 4"),
            Screen::Settings => self.text("偏好设置", "Preferences"),
        }
    }

    pub fn client_name(self, client: ClientId) -> &'static str {
        match (self.language, client.as_str()) {
            // D0 registers the Chinese product name for this one client.
            // English UI uses the product's English name, without adding a
            // Chinese suffix to the product name.
            (Language::English, "claude-desktop") => "Claude Desktop",
            _ => client.display_name(),
        }
    }

    pub fn method_badge(self, method: ConfigureMethod) -> &'static str {
        match method {
            ConfigureMethod::Automatic => self.text("自动写入", "Automatic"),
            ConfigureMethod::AutomaticRestart => self.text("需重启", "Restart needed"),
            ConfigureMethod::Confirm => self.text("需确认", "Confirm in app"),
            ConfigureMethod::Steps => self.text("照步骤", "Manual steps"),
            ConfigureMethod::Unsupported => self.text("暂不支持", "Not supported yet"),
        }
    }

    pub fn method_explanation(self, method: ConfigureMethod) -> &'static str {
        match method {
            ConfigureMethod::Automatic => self.text(
                "Alloto 只改自己需要的键，写入前先备份。",
                "Alloto changes only its own keys and backs up first.",
            ),
            ConfigureMethod::AutomaticRestart => self.text(
                "写入后需要重启该客户端才会读到新配置。",
                "Restart the client after writing so it reads the new configuration.",
            ),
            ConfigureMethod::Confirm => self.text(
                "由你在对方应用中确认导入。",
                "You confirm the import in the other app.",
            ),
            ConfigureMethod::Steps => self.text(
                "Alloto 不写配置，只显示步骤和要填的值。",
                "Alloto does not write this client; it shows steps and values.",
            ),
            ConfigureMethod::Unsupported => self.text(
                "这个版本还不能自动配置该客户端，也不会改动它的文件。",
                "This build cannot configure this client automatically and will not change its files.",
            ),
        }
    }

    pub fn scope_label(self, scope: &Scope) -> String {
        match scope {
            Scope::Native => self.text("本机", "This device").to_owned(),
            Scope::Wsl { distro } => format!("WSL · {distro}"),
        }
    }

    pub fn scope_note(self, scope: &Scope, method: ConfigureMethod) -> &'static str {
        match scope {
            Scope::Native => self.text(
                "写入当前系统的用户配置目录。",
                "Writes to the current system's user configuration directory.",
            ),
            Scope::Wsl { .. } => match method {
                ConfigureMethod::Steps => self.text(
                    "Alloto 不写入该发行版；请按步骤在应用中手动填写。",
                    "Alloto does not write inside this distribution; follow the steps in the app.",
                ),
                ConfigureMethod::Unsupported => self.text(
                    "这个版本还不能配置该发行版，也不会改动它的文件。",
                    "This build cannot configure this distribution and will not change its files.",
                ),
                ConfigureMethod::Automatic
                | ConfigureMethod::AutomaticRestart
                | ConfigureMethod::Confirm => self.text(
                    "通过 \\\\wsl.localhost 写入该发行版内的配置。",
                    "Writes inside this distribution through \\\\wsl.localhost.",
                ),
            },
        }
    }

    /// The required session-loss warning for Claude Desktop and Codex.
    ///
    /// Both rows use the same sentence in both the list and the results screen.
    pub fn client_warning(self, client: ClientId) -> Option<String> {
        let prefix = match (self.language, client.as_str()) {
            (_, "claude-desktop") => self.client_name(client),
            (_, "codex") => "Codex",
            _ => return None,
        };
        let text = self.text(
            "切换后，桌面端看不到原来账号下的会话；切回原来的登录就回来，什么都不会删。",
            "After switching, the desktop app cannot see sessions from the original account. Switch back to the original login and they return; nothing is deleted.",
        );
        Some(format!("{prefix}：{text}"))
    }

    pub fn key_heading(self) -> &'static str {
        self.text("API Key", "API key")
    }

    pub fn key_label(self) -> &'static str {
        self.text("API Key", "API key")
    }

    pub fn key_placeholder(self) -> &'static str {
        self.text("未填写", "Not set")
    }

    pub fn key_guidance(self) -> &'static str {
        self.text(
            "Alloto 会验证这份 Key，并读取可用的模型。",
            "Alloto validates this key and reads the available models.",
        )
    }

    pub fn key_storage_note(self) -> &'static str {
        self.text(
            "Key 只在本次运行中使用，不会写入磁盘。",
            "The key is used only for this run and never written to disk.",
        )
    }

    pub fn footer_storage_note(self) -> &'static str {
        self.text(
            "Key 只在本次运行中使用",
            "The key is used only for this run",
        )
    }

    pub fn key_validation_note(self) -> &'static str {
        self.text(
            "读取模型清单时会同时验证 Key，后续配置复用这份清单。",
            "Reading the model list also validates the key; later configuration reuses that list.",
        )
    }

    /// Shown on the ordinary Key screen. Saving does not make a network request;
    /// the explicit Test action validates the private draft (or the loaded key)
    /// with one model-list request.
    pub fn key_entry_guidance(self) -> &'static str {
        self.text(
            "可以输入并保存这份 Key。保存不会联网；点“测试 Key”会用当前输入或已载入的 Key 请求一次模型清单；在会保存 Key 的平台上，当前输入测试成功后保存才会替换已保存的 Key。",
            "You can enter and save this key. Saving makes no network request; Test key validates the current draft or loaded key with one model-list request; on a platform that saves the key, Save replaces the stored key only after the current draft has tested successfully.",
        )
    }

    /// A validation request is running off the UI thread.
    pub fn key_validation_running(self) -> &'static str {
        self.text(
            "正在后台验证 Key 并读取模型…",
            "Validating the key and reading models in the background…",
        )
    }

    /// The successful validation summary. Model ids follow on their own lines.
    pub fn key_validation_success(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!("验证成功，返回 {count} 个模型。"),
            Language::English => format!("Validated successfully; {count} models returned."),
        }
    }

    /// Shown beside a key that belongs to the credential lifecycle.
    pub fn key_not_copyable_note(self) -> &'static str {
        self.text(
            "Key 不会在这里显示或复制。",
            "The key is never shown or copied here.",
        )
    }

    /// The exact approved Windows Credential Manager notice used on both the
    /// Key screen and Settings when automatic loading is enabled.
    pub fn windows_key_storage_note(self) -> &'static str {
        self.text(
            "Key 存在 Windows 凭据管理器里，下次打开会自动载入。用这个 Windows 账户运行的其他程序也可能读到。",
            "Your key is stored in Windows Credential Manager and loads automatically next time. Other programs running under this Windows account may be able to read it.",
        )
    }

    /// The exact approved Windows notice when automatic loading is explicitly
    /// off or cannot be confirmed. It never promises automatic loading.
    pub fn windows_key_storage_unavailable_note(self) -> &'static str {
        self.text(
            "Key 可以存在 Windows 凭据管理器里。自动载入未开启或无法确认，重启后请点‘载入已保存的 Key’。用这个 Windows 账户运行的其他程序也可能读到。",
            "Your key can be stored in Windows Credential Manager. Automatic loading is off or could not be confirmed; after restarting, choose Load saved key. Other programs running under this Windows account may be able to read it.",
        )
    }

    /// The Windows notice for the session's automatic-load state. The enabled
    /// wording is kept only when automatic loading is actually allowed.
    pub fn windows_key_storage_notice(self, automatic_load: bool) -> String {
        if automatic_load {
            self.windows_key_storage_note().to_owned()
        } else {
            self.windows_key_storage_unavailable_note().to_owned()
        }
    }

    /// Shown on Clients when Continue verified the Key but the automatic save
    /// did not store it. It never includes the key or any fragment of it.
    pub fn key_continue_unsaved_warning(self) -> &'static str {
        self.text(
            "这个 Key 没有保存到系统凭据；下次打开时需要重新输入。",
            "This key was not saved to the system credential; you will need to enter it again next time.",
        )
    }

    /// Storage explanation for the explicit credential lifecycle. The preview
    /// keeps the older session-only note through [`Copy::key_storage_note`].
    pub fn key_entry_storage_note(self, availability: CredentialAvailability) -> &'static str {
        match availability {
            CredentialAvailability::Persistent => {
                if self.is_windows() {
                    self.windows_key_storage_note()
                } else {
                    self.text(
                        "Key 保存到系统钥匙串的 Alloto 专用条目；更新构建后可能需要重新授权或重新输入。",
                        "The key is saved in the system keychain under Alloto's fixed item. After a build change you may need to authorize it again or re-enter the key.",
                    )
                }
            }
            CredentialAvailability::SessionOnly => self.text(
                "Key 只在本次运行中使用；重启后需要重新输入，不会写入文件或其他存储。",
                "The key is used only for this run. After a restart you must re-enter it; it is never written to a file or another store.",
            ),
            CredentialAvailability::Unavailable => self.text(
                "此构建无法使用系统凭据存储；不会改用文件、环境变量或其他存储。",
                "This build cannot use the system credential store. It does not fall back to a file, an environment variable, or another store.",
            ),
        }
    }

    pub fn key_entry_missing_guidance(self) -> &'static str {
        self.text(
            "还没有可用的 Key。输入后保存，或载入系统凭据中已保存的 Key。",
            "No key is available yet. Enter and save one, or load a key already saved in the system credential store.",
        )
    }

    /// The manual-steps screen never shows or copies a real credential.
    pub fn key_entry_steps_deferred(self) -> &'static str {
        self.text(
            "还没有同一次测试成功的模型清单；回到连接页点“测试 Key”后，可复制服务地址和模型名。Key 不会在这里显示或复制。",
            "No model list from a successful test yet. Test the key on the connect screen to copy the service address and model name. The key is never shown or copied here.",
        )
    }

    /// A status line for the explicit Key lifecycle. It never includes the key
    /// or a fragment of it.
    pub fn key_entry_status_text(
        self,
        status: &KeyEntryStatus,
        has_draft: bool,
        has_active: bool,
        availability: CredentialAvailability,
    ) -> String {
        match status {
            KeyEntryStatus::Idle if availability == CredentialAvailability::SessionOnly => self
                .text(
                    "输入后仅在本次运行中使用；重启后需要重新输入。",
                    "After you enter it, the key is used for this run only; re-enter it after a restart.",
                )
                .to_owned(),
            KeyEntryStatus::Idle if has_draft => self
                .text(
                    "输入后先测试当前 Key；测试成功后才能保存。",
                    "Test the current draft first; Save becomes available after a successful Test.",
                )
                .to_owned(),
            KeyEntryStatus::Idle => self
                .text(
                    "尚未检查系统凭据；选择载入已保存的 Key。",
                    "The system store has not been checked; choose Load saved key.",
                )
                .to_owned(),
            KeyEntryStatus::Loading => self
                .text(
                    "正在读取系统凭据。若系统提示解锁或允许访问，请先完成。",
                    "Reading the system credential. If the system asks you to unlock or allow access, complete that first.",
                )
                .to_owned(),
            KeyEntryStatus::Saving => self
                .text(
                    "正在保存到系统凭据。若系统提示允许访问，请先完成。关闭窗口后，已经开始的保存可能仍会完成；如果退出应用前未确认结果，则保存结果未知。",
                    "Saving to the system credential. If the system asks you to allow access, complete that first. A save already underway may finish after closing the window. If the app exits before confirming the save, the result is unknown.",
                )
                .to_owned(),
            KeyEntryStatus::Removing => self
                .text(
                    "正在删除系统凭据中保存的 Key。若系统提示确认，请先完成。",
                    "Removing the saved key from the system credential. If the system asks you to confirm, complete that first.",
                )
                .to_owned(),
            KeyEntryStatus::Loaded => self
                .text(
                    "已从系统凭据读取已保存的 Key，本次运行可以使用。",
                    "The saved key was read from the system store and is available for this run.",
                )
                .to_owned(),
            KeyEntryStatus::Saved => self
                .text(
                    "已保存到系统凭据，遮罩后的重试草稿已清除。",
                    "Saved to the system credential; the masked retry draft was cleared.",
                )
                .to_owned(),
            KeyEntryStatus::Missing => self
                .text(
                    "系统凭据中没有 Alloto 的 Key。输入后可以保存。",
                    "No Alloto key is stored. You can enter one and save it.",
                )
                .to_owned(),
            KeyEntryStatus::Denied => self
                .text(
                    "系统拒绝访问，或系统提示未获批准。系统接口无法区分拒绝和取消，请重试；更新构建后可能需要重新授权或重新输入 Key。",
                    "The system refused access, or its prompt was not approved. The native API cannot tell a refusal from a cancelled prompt; retry. After a build change you may need to authorize it again or re-enter the key.",
                )
                .to_owned(),
            KeyEntryStatus::InteractionRequired => self
                .text(
                    "读取已保存的 Key 还需要你在系统中完成一步操作。请选择“载入已保存的 Key”重试，或重新输入 Key。",
                    "Reading the saved key needs one more step in the operating system. Choose Load saved key to retry, or enter the key again.",
                )
                .to_owned(),
            KeyEntryStatus::Unavailable => self
                .text(
                    "此构建无法使用系统凭据存储；不会改用文件或其他存储。",
                    "This build cannot use the system credential store; it does not fall back to a file or another store.",
                )
                .to_owned(),
            KeyEntryStatus::Invalid(issue) => match issue {
                KeyIssue::Empty => self
                    .text("Key 不能为空。", "The key cannot be empty.")
                    .to_owned(),
                KeyIssue::ControlCharacter => self
                    .text(
                        "Key 不能包含换行或其他控制字符；一次只粘贴一行纯文本。",
                        "The key cannot contain a newline or another control character; paste one plain-text line at a time.",
                    )
                    .to_owned(),
                KeyIssue::TooLong => self
                    .text("Key 太长。", "The key is too long.")
                    .to_owned(),
            },
            KeyEntryStatus::NothingToPaste => self
                .text(
                    "剪贴板里没有文字。请先复制 API Key，再粘贴。",
                    "There is no text on the clipboard. Copy your API key first, then paste it.",
                )
                .to_owned(),
            KeyEntryStatus::ManualFixtureOnly => self
                .text(
                    "此手动测试窗口仅接受公开的测试 Key。",
                    "This manual test window accepts only its public fixture key.",
                )
                .to_owned(),
            KeyEntryStatus::Unsaved(error) => {
                let reason = match error {
                    CredentialError::AccessDenied => self.text(
                        "保存失败，保存结果未确认：系统拒绝访问，或提示未获批准。",
                        "Save failed and the result is unconfirmed: the system refused access, or its prompt was not approved. ",
                    ),
                    CredentialError::InteractionRequired => self.text(
                        "保存失败，保存结果未确认：系统还需要一步操作才能完成这次保存。",
                        "Save failed and the result is unconfirmed: the system needs one more step before this save can complete. ",
                    ),
                    _ => self.text(
                        "保存失败，保存结果未确认。",
                        "Save failed and the result is unconfirmed. ",
                    ),
                };
                let consequence = if has_active {
                    self.text(
                        "已保留遮罩后的重试输入，原来保存或载入的 Key 仍在使用；请重新测试后再保存。",
                        "The masked retry input is kept and the previously saved or loaded key is still in use; test it again before retrying the save.",
                    )
                } else {
                    self.text(
                        "已保留遮罩后的重试输入；本次会话没有已载入的旧 Key，请重新测试后再保存。",
                        "The masked retry input is kept; this session has no previously loaded key. Test it again before retrying the save.",
                    )
                };
                format!("{reason}{consequence}")
            }
            KeyEntryStatus::SessionOnly => self
                .text(
                    "已转为本次运行使用，输入草稿已清除；重启后需要重新输入，未写入任何持久存储。",
                    "Moved into this run and the input draft was cleared; after a restart you must re-enter it, and nothing was persisted.",
                )
                .to_owned(),
            KeyEntryStatus::Failed(_) => self
                .text(
                    "读取或保存系统凭据失败。请重试；不会改用文件或其他存储。",
                    "The system credential operation failed. Retry; there is no file or alternate-store fallback.",
                )
                .to_owned(),
        }
    }

    /// Guidance after an explicit Test fails in the ordinary Key lifecycle.
    ///
    /// On a session-only platform there is no stored key to load, so the next
    /// step is to check or re-enter the key and test it again. The wording is
    /// neutral: a failed Test says nothing about a lock or an authorization.
    pub fn key_entry_test_failure(
        self,
        issue: &Issue,
        availability: CredentialAvailability,
    ) -> ErrorText {
        if availability != CredentialAvailability::SessionOnly {
            return self.error(issue);
        }
        let guidance = match issue.code {
            ErrorCode::InvalidKey => self.text(
                "Key 没有被接受。请重新输入 Key 后再点“测试 Key”；本次运行不会写入持久存储。",
                "The key was not accepted. Re-enter the key and choose Test key again; nothing is persisted in this run.",
            ),
            ErrorCode::Network => self.text(
                "没能验证这个 Key。检查网络或代理后，再点“测试 Key”；本次运行不会写入持久存储。",
                "The key could not be validated. Check the connection or proxy and choose Test key again; nothing is persisted in this run.",
            ),
            ErrorCode::NoModels => self.text(
                "这个 Key 没有返回可用模型。确认套餐后重试，必要时重新输入 Key；本次运行不会写入持久存储。",
                "The key returned no models. Confirm the plan and retry, re-entering the key if needed; nothing is persisted in this run.",
            ),
            _ => self.text(
                "Key 没能验证。请重新输入 Key 后再点“测试 Key”；本次运行不会写入持久存储。",
                "The key could not be validated. Re-enter it and choose Test key again; nothing is persisted in this run.",
            ),
        };
        ErrorText {
            title: self.text("Key 未能通过测试", "Key test failed").to_owned(),
            guidance: guidance.to_owned(),
            original: None,
        }
    }

    pub fn no_key_guidance(self) -> &'static str {
        self.text(
            "还没有可用的 Key。先获取 Key，再点“继续”。",
            "No key available yet. Get a key, then choose Continue.",
        )
    }

    pub fn network_guidance(self) -> &'static str {
        self.text(
            "网络不通。检查网络或代理后重试。",
            "No network. Check the connection or proxy, then retry.",
        )
    }

    pub fn simulated_offline_guidance_text(self) -> &'static str {
        self.text(
            "这是固定的离线演示场景，不会真的联网。要用正常流程，请用 --scenario full 重新启动。",
            "This is a fixed offline simulation and uses no network. For the normal flow, relaunch with --scenario full.",
        )
    }

    pub fn simulated_offline_guidance(self) -> ErrorText {
        ErrorText {
            title: self.text("离线演示场景", "Offline simulation").to_owned(),
            guidance: self.simulated_offline_guidance_text().to_owned(),
            original: None,
        }
    }

    pub fn simulated_invalid_token_guidance(self) -> ErrorText {
        ErrorText {
            title: self
                .text("失效 token 演示场景", "Invalid token simulation")
                .to_owned(),
            guidance: self
                .text(
                    "这是固定的失效 token 演示，不会真的验证。要用演示令牌走正常流程，请用 --scenario full 重新启动。",
                    "This is a fixed invalid-token simulation and does not validate anything. For the normal flow, relaunch with --scenario full.",
                )
                .to_owned(),
            original: None,
        }
    }

    pub fn simulated_no_models_guidance(self) -> ErrorText {
        ErrorText {
            title: self
                .text("无模型演示场景", "No-models simulation")
                .to_owned(),
            guidance: self
                .text(
                    "这是固定的无模型演示，不会真的请求套餐。要用演示令牌走正常流程，请用 --scenario full 重新启动。",
                    "This is a fixed no-models simulation and does not query a plan. For the normal flow, relaunch with --scenario full.",
                )
                .to_owned(),
            original: None,
        }
    }

    pub fn results_simulated_note(self) -> &'static str {
        self.text(
            "只会改动选中的客户端，写入前自动备份。",
            "Only selected clients are changed, and a backup is made before each write.",
        )
    }

    pub fn clients_empty_title(self) -> &'static str {
        self.text("没有检测到安装证据", "No install evidence detected")
    }

    pub fn clients_empty_guidance(self) -> &'static str {
        self.text(
            "这个版本按系统读取安装证据：macOS 的应用位置、Windows 卸载注册表和 WSL2 注册状态，以及 PATH 命令和 VS Code 扩展目录。WSL2 只确认发行版注册，不读取发行版内部；没有证据不等于没有安装。安装后点“刷新”重新检测，也可以展开下面的列表查看其余客户端。",
            "This build reads evidence per system: macOS application locations, the Windows uninstall registry and WSL2 registrations, plus PATH commands and VS Code extension directories. WSL2 registrations are checked, but distribution interiors are not read; no evidence does not mean a client is missing. Install one and choose Refresh, or expand the list to see the other clients.",
        )
    }

    /// Shown when this platform has no supported evidence source at all.
    pub fn clients_no_detection_title(self) -> &'static str {
        self.text(
            "本机还没有可用的安装检测",
            "Install detection is not available on this system",
        )
    }

    pub fn clients_no_detection_guidance(self) -> &'static str {
        self.text(
            "这台系统没有可用的安装证据来源；下面的列表不代表客户端没有安装。",
            "No install evidence source is available on this system; the list below does not mean those clients are missing.",
        )
    }

    /// Shown when some sources were readable but at least one was not.
    pub fn clients_partial_title(self) -> &'static str {
        self.text(
            "部分安装证据读取不到",
            "Some install evidence could not be read",
        )
    }

    pub fn clients_partial_guidance(self) -> &'static str {
        self.text(
            "读取失败的客户端没有列在下面；WSL2 发行版只确认注册，不读取内部，因此也不会列出。这不代表没有安装。",
            "Clients whose evidence could not be read are omitted below. WSL2 distributions are checked only for registration, not their interiors, so they are not listed either. This does not mean they are missing.",
        )
    }

    pub fn installed_heading(self) -> &'static str {
        self.text("已检测到安装证据", "Install evidence found")
    }

    pub fn uninstalled_heading(self) -> &'static str {
        self.text("没有安装证据", "No install evidence")
    }

    pub fn uninstalled_summary(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!("另有 {count} 个没有安装证据"),
            Language::English => format!("{count} more without install evidence"),
        }
    }

    pub fn uninstalled_disclosure(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!(
                "默认只显示检测到安装证据的客户端。这里还有 {count} 个没有安装证据；安装后点“刷新”重新检测。"
            ),
            Language::English => format!(
                "Only clients with install evidence are shown by default. {count} more have no evidence; install one and choose Refresh to detect it."
            ),
        }
    }

    /// Short label for one row without supported install evidence.
    pub fn no_install_evidence(self) -> &'static str {
        self.text("本机未检测到安装证据", "No install evidence on this device")
    }

    pub fn not_installed_note(self) -> &'static str {
        self.text(
            "未检测到安装证据。这不代表没有安装；这个版本只读取本机支持的安装证据。",
            "No install evidence. This does not mean it is not installed; this build reads only supported install evidence on this machine.",
        )
    }

    pub fn installed_note(self) -> &'static str {
        self.text("已检测到安装证据", "Install evidence found")
    }

    pub fn configured_note(self) -> &'static str {
        self.text("已配置", "Configured")
    }

    pub fn wsl_heading(self) -> &'static str {
        self.text("WSL2 发行版", "WSL2 distributions")
    }

    pub fn wsl_note(self, selectable: bool) -> &'static str {
        if selectable {
            self.text(
                "勾选发行版会一并配置装在 WSL2 里的命令行工具。",
                "Selecting a distribution also configures the command-line tool installed inside WSL2.",
            )
        } else {
            self.text(
                "这里只列出检测到的 WSL2 发行版；这个版本不会写入发行版内的配置。",
                "WSL2 distributions are listed for reference; this build does not write inside them yet.",
            )
        }
    }

    /// Only the selected count: the list above already shows how many clients
    /// are installed, so the summary does not repeat it.
    pub fn selection_summary(self, selected: usize, _installed: usize) -> String {
        match self.language {
            Language::Chinese => format!("已选 {selected} 个"),
            Language::English => format!("{selected} selected"),
        }
    }

    pub fn no_selection_guidance(self) -> &'static str {
        self.text(
            "还没有选择客户端。勾选至少一个客户端或 WSL 发行版，再点“配置选中的客户端”。",
            "Nothing selected. Tick at least one client or WSL distribution, then choose Configure selected.",
        )
    }

    pub fn results_empty_title(self) -> &'static str {
        self.text("还没有配置结果", "No results yet")
    }

    pub fn results_empty_guidance(self) -> &'static str {
        self.text(
            "先在客户端列表选择要配置的客户端，再点“配置选中的客户端”。",
            "Choose clients on the client list, then use Configure selected.",
        )
    }

    pub fn results_summary(self, stats: &super::contract::ReportStats) -> String {
        let mut counts = Vec::new();
        match self.language {
            Language::Chinese => {
                counts.push(format!("完成 {} 项", stats.configured));
                counts.push(format!("失败 {} 项", stats.failed));
                counts.push(format!("需手动 {} 项", stats.manual));
                counts.push(format!("待确认 {} 项", stats.awaiting));
                if stats.undone > 0 {
                    counts.push(format!("已撤销 {} 项", stats.undone));
                }
                if stats.skipped > 0 {
                    counts.push(format!("已跳过 {} 项", stats.skipped));
                }
                format!("共 {} 项目标：{}", stats.total(), counts.join("，"))
            }
            Language::English => {
                counts.push(format!("{} completed", stats.configured));
                counts.push(format!("{} failed", stats.failed));
                counts.push(format!("{} need manual steps", stats.manual));
                counts.push(format!("{} awaiting confirmation", stats.awaiting));
                if stats.undone > 0 {
                    counts.push(format!("{} undone", stats.undone));
                }
                if stats.skipped > 0 {
                    counts.push(format!("{} skipped", stats.skipped));
                }
                format!("{} targets: {}", stats.total(), counts.join(", "))
            }
        }
    }

    /// Shown when this build cannot accept or validate a key yet.
    pub fn key_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本还没有接通 Key 输入和验证，不会真的联网。先到“客户端”页查看本机安装检测结果。",
            "This build does not accept or validate a key yet and makes no network request. Use the client list to see what this computer actually reports.",
        )
    }

    /// Shown when this platform or build cannot write client configuration.
    pub fn configure_unavailable_guidance(self) -> &'static str {
        self.text(
            "当前平台或构建不支持配置写入，选中项不会改动任何文件。",
            "This platform or build does not support writing client configuration; the selection changes nothing on disk.",
        )
    }

    /// Shown when this platform or build cannot restore a backup.
    pub fn undo_unavailable_guidance(self) -> &'static str {
        self.text(
            "当前平台或构建不支持撤销，备份不会被恢复。",
            "This platform or build does not support undo; no backup is restored.",
        )
    }

    /// Shown when this build cannot sync the model catalog yet.
    pub fn sync_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本还没有接通模型同步，不会更新同步时间。",
            "This build does not sync the model list yet, so no sync time is recorded.",
        )
    }

    /// Shown when this build cannot check for a newer release yet.
    pub fn update_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本还没有接通更新检查，不会显示已是最新版。",
            "This build does not check for updates yet, so it never claims to be current.",
        )
    }

    /// Shown when a settings switch has no durable store. An in-memory value
    /// must never be painted as a saved preference.
    pub fn settings_preferences_unavailable(self) -> &'static str {
        self.text(
            "这个版本还不能保存设置偏好，开关已停用，不会写入任何存储。",
            "This build cannot save settings preferences yet; the switches are disabled and nothing is stored.",
        )
    }

    /// Shown when reading or writing the saved switches failed.
    pub fn settings_preferences_failed(self) -> &'static str {
        self.text(
            "偏好没有保存，开关保持原状。",
            "The preference was not saved; the switches are unchanged.",
        )
    }

    /// Shown when a language or remember-key choice could not be stored.
    pub fn settings_preference_failed(self) -> &'static str {
        self.text(
            "偏好没有保存，已保持原来的值。",
            "The preference was not saved; the previous value is unchanged.",
        )
    }

    /// Shown when the replacement may have landed but its durability could not
    /// be confirmed. The screen then re-reads the record instead of guessing.
    pub fn settings_preferences_uncertain(self) -> &'static str {
        self.text(
            "写入结果不确定，已重新读取存储中的实际值。",
            "The write result was uncertain, so the stored values were re-read.",
        )
    }

    /// Shown when an uncertain write could not even be re-read. The value may
    /// or may not be on disk, so the screen neither claims it was saved nor
    /// that it was unchanged, and disables further writes.
    pub fn settings_preferences_unconfirmed(self) -> &'static str {
        self.text(
            "写入结果不确定，且无法重新读取存储确认；已停用设置写入，避免覆盖磁盘上的值。",
            "The write result is unconfirmed and the stored values could not be re-read; settings writes are disabled so they cannot overwrite what is on disk.",
        )
    }

    /// Shown when this platform or build cannot persist the remember-key
    /// choice. The switch stays disabled instead of claiming the key returns.
    pub fn settings_remember_unavailable(self) -> &'static str {
        self.text(
            "这个平台或构建还不能保存记住选择，开关已停用。",
            "This platform or build cannot persist the remember choice, so the switch is disabled.",
        )
    }

    /// Shown after a manual sync fails. The last successful time is retained.
    pub fn settings_sync_failed(self) -> &'static str {
        self.text(
            "同步失败，上次成功时间保持不变。",
            "Sync failed; the last successful time is unchanged.",
        )
    }

    /// Shown when a manual sync is requested without a loaded or saved key.
    /// The store is never read by the sync action itself.
    pub fn settings_sync_needs_key(self) -> &'static str {
        self.text(
            "先在连接页载入或保存 Key，再同步；同步只使用当前 Key 读取模型清单。",
            "Load or save the current Key on the connect screen before syncing; sync only reads the model list with that Key.",
        )
    }

    /// Shown while the manual sync runs on the background executor.
    pub fn settings_sync_running(self) -> &'static str {
        self.text(
            "正在后台同步模型清单。",
            "Syncing the model list in the background.",
        )
    }

    /// Shown when another Key operation already occupies the one request slot.
    pub fn settings_sync_busy(self) -> &'static str {
        self.text(
            "当前 Key 操作尚未完成，请稍后再同步。",
            "A Key operation is still running; sync again when it finishes.",
        )
    }

    pub fn result_status(self, status: super::contract::OutcomeStatus) -> &'static str {
        use super::contract::OutcomeStatus;
        match status {
            OutcomeStatus::Configured => self.text("已写入", "Written"),
            OutcomeStatus::NeedsRestart => self.text("已写入 · 需重启", "Written · restart needed"),
            OutcomeStatus::ManualSteps => self.text("需要照步骤", "Manual steps required"),
            OutcomeStatus::AwaitingConfirmation => {
                self.text("等待对方确认", "Waiting for confirmation")
            }
            OutcomeStatus::Failed => self.text("失败", "Failed"),
            OutcomeStatus::Undone => self.text("已撤销", "Undone"),
            OutcomeStatus::Skipped => self.text("已跳过", "Skipped"),
        }
    }

    pub fn result_next_step(self, outcome: &super::contract::TargetOutcome) -> String {
        use super::contract::OutcomeStatus;
        match outcome.status {
            OutcomeStatus::Configured => self.text(
                "已写入并备份原文件。下次启动客户端会读到新配置。",
                "Written and the old file backed up. The client reads it on next launch.",
            )
            .to_owned(),
            OutcomeStatus::NeedsRestart => self.text(
                "已写入。请手动重启 Claude 桌面端，重启完成后再确认配置。",
                "Written. Restart Claude Desktop yourself, then confirm the configuration.",
            )
            .to_owned(),
            OutcomeStatus::ManualSteps => self.text(
                "Alloto 没有改它。点“查看步骤”，照着填几个值。",
                "Alloto did not change it. Choose View steps and fill in the values.",
            )
            .to_owned(),
            OutcomeStatus::AwaitingConfirmation => self.text(
                "请打开 Cherry Studio，确认导入后再继续。",
                "Open Cherry Studio and confirm the import before continuing.",
            )
            .to_owned(),
            OutcomeStatus::Failed => outcome
                .issue
                .as_ref()
                .map(|issue| self.error(issue).combined())
                .unwrap_or_else(|| {
                    self.text(
                        "没能写入配置文件，请关闭它后重试。",
                        "The configuration file could not be written. Close it and try again.",
                    )
                    .to_owned()
                }),
            OutcomeStatus::Undone => self.text(
                "已恢复写入前的备份。若客户端正在运行，重启后再确认。",
                "The pre-write backup was restored. Restart the client if it is running, then verify.",
            )
            .to_owned(),
            OutcomeStatus::Skipped => self.text(
                "已跳过，没有改动这个客户端。",
                "Skipped without changing this client.",
            )
            .to_owned(),
        }
    }

    pub fn undo_next_step(self) -> &'static str {
        self.text(
            "已恢复写入前的备份。若客户端正在运行，重启后再确认。",
            "The pre-write backup was restored. Restart the client if it is running, then verify.",
        )
    }

    /// The adapter did not report the requested target as undone.
    pub fn undo_nothing_changed(self) -> &'static str {
        self.text(
            "没有可撤销的改动；状态未变。",
            "There was nothing to undo; nothing changed.",
        )
    }

    pub fn backups_heading(self) -> &'static str {
        self.text("备份", "Backups")
    }

    pub fn backup_empty(self) -> &'static str {
        self.text(
            "还没有备份。第一次写入前会自动创建一份。",
            "No backups yet. One is created before the first write.",
        )
    }

    /// A retained displaced file is not the same as a managed backup.
    pub fn retained_files_note(self) -> &'static str {
        self.text(
            "写入启用后，被替换的旧文件会留在原目录；它可能含密钥或之后才写入的编辑，Alloto 不会自动清理。",
            "Once writes are enabled, the old file is kept beside the new one. It may contain secrets or edits saved later; Alloto never removes it automatically.",
        )
    }

    pub fn undo_note(self) -> &'static str {
        self.text(
            "撤销会恢复该客户端写入前的备份；每家可以单独撤销，也可以全部撤销。全部撤销按记录的更改执行，不只是当前显示的行。",
            "Undo restores that client's pre-write backup. You can undo one client or all of them. Undo all follows the recorded changes, not only the rendered rows.",
        )
    }

    pub fn restart_note(self) -> &'static str {
        self.text(
            "请手动重启，重启完成后再确认配置。",
            "Restart it manually, then confirm the configuration when it finishes.",
        )
    }

    pub fn cherry_note(self) -> &'static str {
        self.text(
            "请手动打开 Cherry Studio，确认模型后再继续。",
            "Open Cherry Studio yourself and verify the models before continuing.",
        )
    }

    pub fn steps_intro(self) -> &'static str {
        self.text(
            "Cursor 和 Cline 不会自动写入；照着三步填入上面的 Alloto 服务值。",
            "Alloto does not write Cursor or Cline; follow the three steps with the Alloto service values above.",
        )
    }

    /// What the manual screen says instead of offering a value it cannot
    /// prove. Each reason has a concrete next step and none renders a
    /// placeholder address or token as real configuration.
    pub fn manual_copy_unavailable(self, reason: ManualCopyUnavailable) -> ErrorText {
        match reason {
            ManualCopyUnavailable::DemoData => ErrorText {
                title: self
                    .text(
                        "演示数据不能作为可用配置",
                        "Demo data is not a usable configuration",
                    )
                    .to_owned(),
                guidance: self
                    .text(
                        "当前窗口使用演示数据。请从普通启动验证 Key 并读取模型后，再复制真实值。",
                        "This window uses demo data. Start the normal app, validate a key, and load models before copying real values.",
                    )
                    .to_owned(),
                original: None,
            },
            ManualCopyUnavailable::NoKey => ErrorText {
                title: self.text("还没有可复制的 Key", "No key to copy yet").to_owned(),
                guidance: self
                    .text(
                        "先回到连接页获取并验证 Key，再查看步骤。",
                        "Return to the connect screen to get and validate a key, then view the steps.",
                    )
                    .to_owned(),
                original: None,
            },
            ManualCopyUnavailable::NoCatalog => ErrorText {
                title: self
                    .text("还没有可用模型", "No usable models yet")
                    .to_owned(),
                guidance: self
                    .text(
                        "先返回连接页验证 Key，成功读取模型后再复制。",
                        "Return to the connect screen, validate the key, and load models before copying.",
                    )
                    .to_owned(),
                original: None,
            },
            ManualCopyUnavailable::Offline => ErrorText {
                title: self
                    .text(
                        "当前离线，无法确认配置可用",
                        "Offline; the configuration cannot be confirmed",
                    )
                    .to_owned(),
                guidance: self
                    .text(
                        "恢复网络并重新验证 Key 后再复制。",
                        "Restore the network and validate the key again before copying.",
                    )
                    .to_owned(),
                original: None,
            },
            ManualCopyUnavailable::NotWired => ErrorText {
                title: self
                    .text(
                        "还没有接通真实服务地址",
                        "No real service address is wired yet",
                    )
                    .to_owned(),
                guidance: self
                    .text(
                        "当前版本没有可用的复制能力；请改用可以自动配置的客户端，或等待接入真实服务地址的版本。",
                        "This build has no copy capability. Use a client that can be configured automatically, or wait for a build that wires the real service address.",
                    )
                    .to_owned(),
                original: None,
            },
            ManualCopyUnavailable::KeyNotCopyable => ErrorText {
                title: self
                    .text(
                        "Key 不会在这里显示或复制",
                        "The key is not shown or copied here",
                    )
                    .to_owned(),
                guidance: self.key_not_copyable_note().to_owned(),
                original: None,
            },
        }
    }

    pub fn steps_no_key(self) -> &'static str {
        self.text(
            "还没有可用的 Key。先回到连接页获取，再查看步骤。",
            "No key available yet. Return to the connect screen to get one, then view the steps.",
        )
    }

    pub fn base_url_label(self) -> &'static str {
        self.text("Base URL", "Base URL")
    }

    pub fn model_label(self) -> &'static str {
        self.text("模型", "Model")
    }

    pub fn cursor_steps(self) -> [&'static str; 3] {
        [
            self.text(
                "打开 Cursor，进入 Settings（设置）→ Models（模型）。",
                "Open Cursor and go to Settings → Models.",
            ),
            self.text(
                "勾选 Override OpenAI Base URL（覆盖 OpenAI 基础地址），填入你的 Alloto Base URL。",
                "Turn on Override OpenAI Base URL, then enter your Alloto Base URL.",
            ),
            self.text(
                "在 OpenAI API Key 一栏填入你的 Alloto Key，再添加你的模型名。",
                "Enter your Alloto key in OpenAI API Key, then add your model name.",
            ),
        ]
    }

    pub fn cline_steps(self) -> [&'static str; 3] {
        [
            self.text(
                "在 Cline 设置里把 API Provider（接口提供方）选为 OpenAI Compatible。",
                "In Cline settings, set API Provider to OpenAI Compatible.",
            ),
            self.text(
                "填入你的 Alloto Base URL、Key 和模型名。",
                "Enter your Alloto Base URL, key, and model name.",
            ),
            self.text(
                "填好后回到 Alloto，点“我填好了”。",
                "When finished, return to Alloto and choose I've filled it in.",
            ),
        ]
    }

    pub fn settings_key_heading(self) -> &'static str {
        self.text("API Key", "API key")
    }

    pub fn settings_remember_heading(self) -> &'static str {
        self.text("在此设备上记住 API Key", "Remember API key on this device")
    }

    /// Settings heading on native Windows when no loaded preference store can
    /// show the remember switch. Credential Manager still persists the key; the
    /// storage notice states whether the automatic startup load is available.
    pub fn settings_native_windows_heading(self) -> &'static str {
        self.text("Windows API Key 存储", "Windows API key storage")
    }

    pub fn settings_remember_note(self) -> &'static str {
        self.text(
            "这个选择会随重启和覆盖升级保留；保存 Key 仍只在连接页明确操作。",
            "This choice survives restarts and installer upgrades; saving a key still takes the explicit connect-screen action.",
        )
    }

    pub fn settings_key_present(self) -> &'static str {
        self.text("本次运行已使用 Key。", "Key in use for this run.")
    }

    /// Shown after an explicit Settings removal of the saved fixed item.
    pub fn settings_key_removed(self) -> &'static str {
        self.text(
            "已删除系统凭据中保存的 Key；本次运行的副本也已清除。",
            "The saved key was removed from the system credential, and this run's copy was cleared too.",
        )
    }

    /// Shown when an explicit removal failed. The stored item may still exist.
    pub fn settings_key_remove_failed(self) -> &'static str {
        self.text(
            "删除保存的 Key 失败；系统凭据中的项目可能仍然存在。",
            "The saved key could not be removed; the system credential item may still exist.",
        )
    }

    pub fn settings_key_missing(self) -> &'static str {
        self.text(
            "还没有可用的 Key。回到连接页获取。",
            "No key available yet. Return to the connect screen to get one.",
        )
    }

    pub fn settings_sync_heading(self) -> &'static str {
        self.text("自动同步新模型", "Sync new models automatically")
    }

    pub fn settings_sync_note(self) -> &'static str {
        self.text(
            "启动时检查新模型并更新清单。",
            "Check for new models at launch and update the list.",
        )
    }

    /// Shown when automatic sync at launch is not implemented yet. The manual
    /// sync action next to it is still available.
    pub fn settings_sync_automatic_unavailable(self) -> &'static str {
        self.text(
            "启动时自动同步尚未实现；手动同步仍可使用。",
            "Automatic sync at launch is not implemented yet; manual sync is still available.",
        )
    }

    pub fn settings_sync_last(self, last: Option<&str>) -> String {
        match (self.language, last) {
            (Language::Chinese, Some(value)) => format!("上次同步：{value}"),
            (Language::Chinese, None) => "还没有同步记录。".to_owned(),
            (Language::English, Some(value)) => format!("Last sync: {value}"),
            (Language::English, None) => "No sync yet.".to_owned(),
        }
    }

    pub fn settings_update_heading(self) -> &'static str {
        self.text("更新", "Updates")
    }

    pub fn settings_update_note(self) -> &'static str {
        self.text(
            "打开开关后自动检查签名更新；下载和重启都需要你确认。",
            "When the switch is on, signed updates are checked automatically; download and restart always need your confirmation.",
        )
    }

    pub fn update_state(self, state: &super::model::UpdateState) -> String {
        use super::model::UpdateState;
        match state {
            UpdateState::Idle => self.text("还没有检查。", "Not checked yet.").to_owned(),
            UpdateState::Unavailable => self
                .text(
                    "这个版本没有可用的签名更新组件，不会检查、下载或重启。",
                    "This build has no signed update helper; it does not check, download, or restart.",
                )
                .to_owned(),
            UpdateState::Checking => self.text("正在检查…", "Checking…").to_owned(),
            UpdateState::UpToDate => self.text("已是最新。", "Up to date.").to_owned(),
            UpdateState::NoCompatibleRelease => self
                .text(
                    "有更新，但没有适用于这台设备和系统的版本。",
                    "An update exists, but none is compatible with this device and system.",
                )
                .to_owned(),
            UpdateState::Available(version) => match self.language {
                Language::Chinese => format!("发现新版本 {version}，确认后才会下载。"),
                Language::English => {
                    format!("Version {version} is available; it downloads only after you confirm.")
                }
            },
            UpdateState::Downloading { version, progress } => self.update_downloading(version, *progress),
            UpdateState::Staged(version) => match self.language {
                Language::Chinese => {
                    format!("已下载并验证 {version}，重启后才会应用。")
                }
                Language::English => {
                    format!("Version {version} is downloaded and verified; it applies after you restart.")
                }
            },
            UpdateState::Restarting => self
                .text("正在请求重启以应用更新…", "Requesting a restart to apply the update…")
                .to_owned(),
            UpdateState::RestartRequested => self.update_restart_succeeded().to_owned(),
            UpdateState::Failed(issue) => self.error(issue).combined(),
        }
    }

    /// Shown when a verified update is staged in the updater's private root but
    /// this build has no product-owned handoff to activate it. It never claims
    /// the update applies after a restart.
    pub fn update_staged_handoff_pending(self) -> &'static str {
        self.text(
            "已下载并验证，安全暂存；此版本尚未启用安装或重启。",
            "Downloaded, verified, and staged safely; installing or restarting is not enabled in this build.",
        )
    }

    fn update_downloading(
        self,
        version: &str,
        progress: super::contract::UpdateProgress,
    ) -> String {
        if progress.total() == 0 {
            return match self.language {
                Language::Chinese => format!("正在下载 {version}…"),
                Language::English => format!("Downloading {version}…"),
            };
        }
        let downloaded = progress.downloaded();
        let total = progress.total();
        // Truncate: a rounded 99.6% must not paint as a completed 100% before
        // the verified staged handoff lands.
        let percent = ((progress.fraction() * 100.0) as u32).min(100);
        match self.language {
            Language::Chinese => {
                format!("正在下载 {version}：{downloaded}/{total} 字节（{percent}%）。")
            }
            Language::English => {
                format!("Downloading {version}: {downloaded}/{total} bytes ({percent}%).")
            }
        }
    }

    /// Shown when an update step is already running.
    pub fn update_busy(self) -> &'static str {
        self.text(
            "更新操作正在进行，请稍候。",
            "An update action is already running; wait for it to finish.",
        )
    }

    /// Shown when Download is pressed before an Available result.
    pub fn update_download_not_ready(self) -> &'static str {
        self.text(
            "先检查更新；确认发现新版本后才能下载。",
            "Check for updates first; Download becomes available only after a newer version is found.",
        )
    }

    /// Shown when Restart is pressed before a verified staged update.
    pub fn update_restart_not_ready(self) -> &'static str {
        self.text(
            "还没有已下载并验证的更新，不能重启应用更新。",
            "No downloaded and verified update is staged, so it cannot restart to apply one.",
        )
    }

    /// Text for a restart request the backend accepted for `version`. This
    /// never claims the app is already on that release.
    pub fn update_restart_requested_for(self, version: &str) -> String {
        match self.language {
            Language::Chinese => {
                format!("已请求重启：{version} 会在应用重新启动后应用。")
            }
            Language::English => {
                format!("Restart requested; version {version} applies after the app starts again.")
            }
        }
    }

    /// Shown after a requested restart is accepted by the backend.
    pub fn update_restart_succeeded(self) -> &'static str {
        self.text(
            "重启请求已发出；更新会在应用重新启动后应用。",
            "The restart was requested; the update applies after the app starts again.",
        )
    }

    /// Shown when Restart or Retry is pressed while a credential write is pending.
    pub fn update_wait_for_key_write(self) -> &'static str {
        self.text(
            "正在写入密钥，完成后才能重启更新或重试。",
            "A key write is still in progress; restart or retry once it finishes.",
        )
    }

    /// Shown when Restart or Retry is pressed while a setup/rollback request is pending.
    pub fn update_wait_for_configure(self) -> &'static str {
        self.text(
            "配置或回滚仍在进行，完成后才能重启更新或重试。",
            "A setup or rollback request is still in progress; restart or retry once it finishes.",
        )
    }

    /// Shown when a new way, rollback, or preference write is attempted after a
    /// restart request was accepted.
    pub fn wait_for_pending_request(self) -> &'static str {
        self.text(
            "已有请求正在进行，请稍候。",
            "A request is already in progress; wait for it to finish.",
        )
    }

    /// Shown when Retry has no failed step to repeat.
    pub fn update_retry_nothing(self) -> &'static str {
        self.text(
            "没有可重试的更新操作。",
            "There is no failed update step to retry.",
        )
    }

    pub fn settings_backup_heading(self) -> &'static str {
        self.text("配置备份", "Configuration backups")
    }

    /// The exact scope of a listed backup. A WSL entry keeps its distribution
    /// name and is never painted as native.
    pub fn backup_scope_label(self, scope: &Scope) -> String {
        match scope {
            Scope::Native => self.text("本机", "This computer").to_owned(),
            Scope::Wsl { distro } => format!("WSL · {distro}"),
        }
    }

    /// The exact client + scope key used by a keyed restore result.
    pub fn backup_target_label(self, target: &Target) -> String {
        format!(
            "{} · {}",
            self.client_name(target.client),
            self.backup_scope_label(&target.scope)
        )
    }

    pub fn backup_restored(self, label: &str) -> String {
        match self.language {
            Language::Chinese => {
                format!("已恢复所选备份：{label}。若客户端正在运行，重启后再确认。")
            }
            Language::English => format!(
                "The selected backup for {label} was restored. Restart the client if it is running, then verify."
            ),
        }
    }

    pub fn backup_restore_failed(self, label: &str, issue: &Issue) -> String {
        let error = self.error(issue).combined();
        match self.language {
            Language::Chinese => format!("{label} 的备份未恢复：{error}"),
            Language::English => {
                format!("The selected backup for {label} was not restored: {error}")
            }
        }
    }

    pub fn backup_restore_nothing(self, label: &str) -> String {
        match self.language {
            Language::Chinese => format!("{label} 没有可恢复的更改；状态未变。"),
            Language::English => {
                format!("The selected backup for {label} had nothing to restore; nothing changed.")
            }
        }
    }

    pub fn backup_refresh_failed(self, issue: &Issue) -> String {
        let error = self.error(issue).combined();
        match self.language {
            Language::Chinese => format!("刷新备份列表失败：{error}"),
            Language::English => format!("The backup list could not be refreshed: {error}"),
        }
    }

    pub fn settings_language_heading(self) -> &'static str {
        self.text("语言", "Language")
    }

    pub fn language_setting_label(self, setting: LanguageSetting) -> &'static str {
        match setting {
            LanguageSetting::System => self.text("跟随系统", "System"),
            LanguageSetting::English => "English",
            LanguageSetting::Chinese => "中文",
        }
    }

    pub fn language_current(self, language: Language) -> String {
        match (self.language, language) {
            (Language::Chinese, Language::Chinese) => "当前使用：中文".to_owned(),
            (Language::Chinese, Language::English) => "当前使用：English".to_owned(),
            (Language::English, Language::Chinese) => "Currently using: 中文".to_owned(),
            (Language::English, Language::English) => "Currently using: English".to_owned(),
        }
    }

    pub fn settings_about_heading(self) -> &'static str {
        self.text("关于", "About")
    }

    pub fn about_version(self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    pub fn about_lines(self) -> [&'static str; 3] {
        [
            self.text(
                "Alloto 帮你把模型配置写入本机的编程工具，写入前自动备份。",
                "Alloto writes model configuration into local coding tools and backs up first.",
            ),
            self.text(
                "需要重启或手动确认的客户端会在结果页单独提示。",
                "Clients that need a restart or manual confirmation are called out on the results screen.",
            ),
            self.text(
                "正式版会复用 cc-switch 和 magpie 的 MIT 代码并保留版权声明。",
                "The production build reuses MIT-licensed cc-switch and magpie code with notices preserved.",
            ),
        ]
    }

    pub fn unknown_error(self, detail: &str) -> ErrorText {
        match self.language {
            Language::Chinese => ErrorText {
                title: format!("未知错误：{detail}"),
                guidance: "请重试；若仍失败，把这段原文发给支持。".to_owned(),
                original: Some(detail.to_owned()),
            },
            Language::English => ErrorText {
                title: format!("Unknown error: {detail}"),
                guidance: "Try again; if it still fails, send this original text to support."
                    .to_owned(),
                original: Some(detail.to_owned()),
            },
        }
    }

    /// Known errors are explained only in the UI language. Never append the raw
    /// English code or an English upstream message here.
    pub fn error(self, issue: &Issue) -> ErrorText {
        let detail = issue.detail.as_deref().unwrap_or("");
        match self.language {
            Language::Chinese => match issue.code {
                ErrorCode::InvalidKey => ErrorText {
                    title: "API Key 无效（401）".to_owned(),
                    guidance: "请重新获取 API Key，再点“继续”。".to_owned(),
                    original: None,
                },
                ErrorCode::Network => ErrorText {
                    title: "网络不通".to_owned(),
                    guidance: "检查网络或代理后重试。".to_owned(),
                    original: None,
                },
                ErrorCode::NoModels => ErrorText {
                    title: "套餐里没有可用模型".to_owned(),
                    guidance: "确认套餐含模型后重试。".to_owned(),
                    original: None,
                },
                ErrorCode::InvalidConfig => ErrorText {
                    title: "客户端配置文件格式错误".to_owned(),
                    guidance: match (&issue.file, issue.line) {
                        (Some(file), Some(line)) => {
                            format!("打开 {file} 第 {line} 行修好格式；修好前不会改动任何字节。")
                        }
                        (Some(file), None) => {
                            format!("打开 {file} 修好格式；修好前不会改动任何字节。")
                        }
                        _ => "打开提示的文件修好格式；修好前不会改动任何字节。".to_owned(),
                    },
                    original: None,
                },
                ErrorCode::FileBusy => ErrorText {
                    title: "文件被占用".to_owned(),
                    guidance: "关闭正在占用该文件的客户端后重试。".to_owned(),
                    original: None,
                },
                ErrorCode::PermissionDenied => ErrorText {
                    title: "没有权限".to_owned(),
                    guidance: "检查文件权限，或用有权限的账户运行；Alloto 不会自动提权。".to_owned(),
                    original: None,
                },
                ErrorCode::Conflict => ErrorText {
                    title: "检测到冲突".to_owned(),
                    guidance: "先处理冲突的配置或备份，再重试；不会覆盖别人的条目。".to_owned(),
                    original: None,
                },
                ErrorCode::UnsafePath => ErrorText {
                    title: "路径不安全".to_owned(),
                    guidance: "确认配置目录不是符号链接或共享路径；必要时手动选择安全目录。".to_owned(),
                    original: None,
                },
                ErrorCode::UnsupportedReplace => ErrorText {
                    title: "不支持自动替换".to_owned(),
                    guidance: "该客户端版本暂不支持自动写入，请按步骤手动配置。".to_owned(),
                    original: None,
                },
                ErrorCode::RecoveryRequired => ErrorText {
                    title: "需要先恢复".to_owned(),
                    guidance: "上次写入未完成；先在设置里恢复备份，再重试。".to_owned(),
                    original: None,
                },
                ErrorCode::Unknown => self.unknown_error(if detail.is_empty() {
                    "没有更多信息"
                } else {
                    detail
                }),
            },
            Language::English => match issue.code {
                ErrorCode::InvalidKey => ErrorText {
                    title: "The API key is invalid (401)".to_owned(),
                    guidance: "Get the API key again, then choose Continue.".to_owned(),
                    original: None,
                },
                ErrorCode::Network => ErrorText {
                    title: "No network".to_owned(),
                    guidance: "Check the connection or proxy and retry.".to_owned(),
                    original: None,
                },
                ErrorCode::NoModels => ErrorText {
                    title: "The plan has no available models".to_owned(),
                    guidance: "Confirm the plan has models and retry.".to_owned(),
                    original: None,
                },
                ErrorCode::InvalidConfig => ErrorText {
                    title: "The client configuration file is malformed".to_owned(),
                    guidance: match (&issue.file, issue.line) {
                        (Some(file), Some(line)) => format!(
                            "Open {file} at line {line} and fix the format; nothing is changed until it is fixed."
                        ),
                        (Some(file), None) => format!(
                            "Open {file} and fix the format; nothing is changed until it is fixed."
                        ),
                        _ => "Open the file named in the message and fix the format; nothing is changed until it is fixed."
                            .to_owned(),
                    },
                    original: None,
                },
                ErrorCode::FileBusy => ErrorText {
                    title: "The file is in use".to_owned(),
                    guidance: "Close the client that holds the file and try again.".to_owned(),
                    original: None,
                },
                ErrorCode::PermissionDenied => ErrorText {
                    title: "Permission denied".to_owned(),
                    guidance: "Check the file permissions or run as an account with access; Alloto never elevates automatically."
                        .to_owned(),
                    original: None,
                },
                ErrorCode::Conflict => ErrorText {
                    title: "A conflict was detected".to_owned(),
                    guidance:
                        "Resolve the conflicting configuration or backup, then retry; other entries are never overwritten."
                            .to_owned(),
                    original: None,
                },
                ErrorCode::UnsafePath => ErrorText {
                    title: "The path is unsafe".to_owned(),
                    guidance:
                        "Make sure the configuration directory is not a symlink or shared path; choose a safe directory if needed."
                            .to_owned(),
                    original: None,
                },
                ErrorCode::UnsupportedReplace => ErrorText {
                    title: "Automatic replacement is unsupported".to_owned(),
                    guidance:
                        "This client version cannot be written automatically; follow the manual steps instead."
                            .to_owned(),
                    original: None,
                },
                ErrorCode::RecoveryRequired => ErrorText {
                    title: "Recovery is required first".to_owned(),
                    guidance:
                        "The previous write did not finish; restore the backup in Settings and try again."
                            .to_owned(),
                    original: None,
                },
                ErrorCode::Unknown => self.unknown_error(if detail.is_empty() {
                    "no further detail"
                } else {
                    detail
                }),
            },
        }
    }
}
