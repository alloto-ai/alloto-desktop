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

use super::contract::{ClientId, ErrorCode, Issue, Scope, Target};
use super::credentials::KeyEntryStatus;
use super::model::{ManualCopyUnavailable, ManualField, ModelKind, RowState, Screen, Tone};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    English,
    Chinese,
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
    Connecting => "Connecting", "正在连接";
    Paste => "Paste", "粘贴";
    LoadSavedKey => "Load saved key", "载入保存的 Key";
    CreateKey => "Create one", "去新建";
    ChangeKey => "Change", "更换";
    RemoveKey => "Remove", "删除";
    Rescan => "Scan again", "重新检测";
    Retry => "Retry", "重试";
    Replace => "Set up", "替换";
    Add => "Add", "添加";
    OpenAgain => "Open again", "再打开一次";
    ReplaceAgain => "Set up again", "重新替换";
    Undo => "Undo", "撤销";
    UndoAll => "Undo all", "全部撤销";
    ShowSteps => "Show steps", "查看步骤";
    Back => "Back", "返回";
    FilledIn => "Done", "我填好了";
    Copy => "Copy", "复制";
    CopyKey => "Copy key", "复制密钥";
    Copied => "Copied", "已复制";
    RefreshModels => "Refresh models", "刷新模型";
    Downloads => "Downloads", "下载页";
    Restore => "Restore", "还原";
    CheckForUpdates => "Check for updates", "检查更新";
    DownloadUpdate => "Download update", "下载更新";
    UpdateLater => "Later", "稍后";
    RestartToUpdate => "Restart to update", "重启以更新";
    Save => "Save", "保存";
    Discard => "Discard", "放弃";
    SelectAll => "Select all", "全选";
    SelectNone => "Clear", "全不选";
    SelectNew => "Select them", "全部勾上";
    IgnoreNew => "Ignore", "忽略";
    UpdateMenus => "Update menus", "更新菜单";
}

impl ButtonLabel {
    pub const fn text(self, language: Language) -> &'static str {
        match language {
            Language::English => self.english(),
            Language::Chinese => self.chinese(),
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
    /// Title and next step in one line, with the punctuation of the title's
    /// language.
    pub fn combined(&self) -> String {
        let colon = if self.title.is_ascii() { ": " } else { "：" };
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

    pub fn text(self, zh: &'static str, en: &'static str) -> &'static str {
        match self.language {
            Language::Chinese => zh,
            Language::English => en,
        }
    }

    /// Label shown only when the preview is launched with a `--scenario`
    /// development fixture. The product UI never explains that it is a trial.
    pub fn demo_data_badge(self) -> &'static str {
        self.text("演示数据", "Demo data")
    }

    // ---- shell -----------------------------------------------------------

    pub fn screen_title(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text("连接", "Connection"),
            Screen::Clients => self.text("客户端", "Clients"),
            Screen::Models => self.text("模型", "Models"),
            Screen::Steps => self.text("手动配置", "Manual setup"),
            Screen::Settings => self.text("设置", "Settings"),
        }
    }

    /// The row at the foot of the sidebar that opens the web console.
    pub fn console_link(self) -> &'static str {
        self.text("控制台", "Console")
    }

    pub fn connection_status(self, connected: bool, models: usize) -> String {
        match (connected, self.language) {
            (false, Language::Chinese) => "未连接".to_owned(),
            (false, Language::English) => "Not connected".to_owned(),
            (true, Language::Chinese) => format!("已连接 · {models} 个模型"),
            (true, Language::English) if models == 1 => "Connected · 1 model".to_owned(),
            (true, Language::English) => format!("Connected · {models} models"),
        }
    }

    // ---- key -------------------------------------------------------------

    pub fn connect_title(self) -> &'static str {
        self.text("连接 Alloto", "Connect Alloto")
    }

    pub fn key_label(self) -> &'static str {
        "API Key"
    }

    pub fn key_placeholder(self) -> &'static str {
        self.text("粘贴你的 API Key", "Paste your API key")
    }

    pub fn remember_label(self) -> &'static str {
        self.text("在这台电脑上记住", "Remember on this computer")
    }

    /// The row that says where the key is, when there is no choice about it.
    pub fn key_storage_heading(self) -> &'static str {
        self.text("Key 的保存位置", "Where the key is kept")
    }

    pub fn key_storage_system(self) -> &'static str {
        if self.is_windows() {
            self.text(
                "存在 Windows 凭据管理器里",
                "Kept in Windows Credential Manager",
            )
        } else {
            self.text("存在 macOS 钥匙串里", "Kept in the macOS Keychain")
        }
    }

    pub fn key_storage_not_remembered(self) -> &'static str {
        self.text("不会保存到这台电脑", "Not saved on this computer")
    }

    /// Remembering is off, but a key saved earlier is still in the store.
    pub fn key_storage_still_saved(self) -> &'static str {
        if self.is_windows() {
            self.text(
                "之前存的 Key 还在 Windows 凭据管理器里，用这个 Windows 账户运行的其他程序也可能读到。不需要时可以删除。",
                "The key saved earlier is still in Windows Credential Manager, and other programs running under this Windows account may be able to read it. Remove it if you no longer need it.",
            )
        } else {
            self.text(
                "之前存的 Key 还在 macOS 钥匙串里。不需要时可以删除。",
                "The key saved earlier is still in the macOS Keychain. Remove it if you no longer need it.",
            )
        }
    }

    pub fn key_storage_session(self) -> &'static str {
        self.text(
            "只在这次运行中使用，退出后需要重新输入",
            "Used only until you quit; enter it again next time",
        )
    }

    pub fn key_storage_unavailable(self) -> &'static str {
        self.text(
            "这台电脑用不了系统的密码存储",
            "The system credential store is not available on this computer",
        )
    }

    /// The exact approved Windows Credential Manager notice, shown where a key
    /// is in use and loads automatically.
    pub fn windows_key_storage_note(self) -> &'static str {
        self.text(
            "Key 存在 Windows 凭据管理器里，下次打开会自动载入。用这个 Windows 账户运行的其他程序也可能读到。",
            "Your key is stored in Windows Credential Manager and loads automatically next time. Other programs running under this Windows account may be able to read it.",
        )
    }

    /// Continue verified the key but could not store it. It never includes the
    /// key or any fragment of it.
    pub fn key_continue_unsaved_warning(self) -> &'static str {
        self.text(
            "这个 Key 没有存下来，下次打开时需要重新输入。",
            "This key was not saved. You will need to enter it again next time.",
        )
    }

    /// Why Alloto did not accept the key, and what to do about it.
    pub fn key_problem(self, issue: &Issue) -> String {
        match issue.code {
            ErrorCode::InvalidKey => self
                .text(
                    "这个 Key 无效。检查有没有复制完整，或者去控制台新建一个。",
                    "This key is not valid. Check that you copied all of it, or create a new one in the console.",
                )
                .to_owned(),
            ErrorCode::Network => self
                .text(
                    "连不上 Alloto。检查网络或代理后再试一次。",
                    "Could not reach Alloto. Check your connection or proxy, then try again.",
                )
                .to_owned(),
            ErrorCode::NoModels => self
                .text(
                    "这个 Key 没有可用的模型。确认套餐后再试一次。",
                    "This key has no available models. Check your plan, then try again.",
                )
                .to_owned(),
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
            KeyEntryStatus::Loading => (
                Tone::Quiet,
                self.text(
                    "正在读取存下的 Key。系统弹出提示时，请先允许。",
                    "Reading the saved key. If the system asks for permission, allow it first.",
                ),
            ),
            KeyEntryStatus::Saving => (
                Tone::Quiet,
                self.text(
                    "正在保存 Key。系统弹出提示时，请先允许。",
                    "Saving the key. If the system asks for permission, allow it first.",
                ),
            ),
            KeyEntryStatus::Removing => (
                Tone::Quiet,
                self.text("正在删除存下的 Key。", "Removing the saved key."),
            ),
            KeyEntryStatus::Loaded => (
                Tone::Quiet,
                self.text("已载入存下的 Key。", "The saved key is loaded."),
            ),
            KeyEntryStatus::Denied => (
                Tone::Bad,
                self.text(
                    "系统没有允许使用存下的 Key。再试一次，或者重新粘贴 Key。",
                    "The system did not allow access to the saved key. Try again, or paste the key.",
                ),
            ),
            KeyEntryStatus::InteractionRequired => (
                Tone::Warn,
                self.text(
                    "读取存下的 Key 需要你在系统里确认。点「载入保存的 Key」再试，或者重新粘贴。",
                    "The system needs your confirmation to read the saved key. Choose Load saved key, or paste the key.",
                ),
            ),
            KeyEntryStatus::Unavailable => (Tone::Warn, self.key_storage_unavailable()),
            KeyEntryStatus::Invalid(KeyIssue::Empty) => {
                (Tone::Bad, self.text("Key 不能为空。", "The key is empty."))
            }
            KeyEntryStatus::Invalid(KeyIssue::ControlCharacter) => (
                Tone::Bad,
                self.text(
                    "Key 里不能有换行。只复制 Key 那一行，再粘贴。",
                    "The key cannot contain a line break. Copy only the key, then paste it.",
                ),
            ),
            KeyEntryStatus::Invalid(KeyIssue::TooLong) => (
                Tone::Bad,
                self.text(
                    "这段文字太长，不是 API Key。",
                    "That text is too long to be an API key.",
                ),
            ),
            KeyEntryStatus::NothingToPaste => (
                Tone::Bad,
                self.text(
                    "剪贴板里没有文字。先复制 API Key，再粘贴。",
                    "There is no text on the clipboard. Copy your API key first, then paste it.",
                ),
            ),
            KeyEntryStatus::ManualFixtureOnly => (
                Tone::Bad,
                self.text(
                    "此手动测试窗口仅接受公开的测试 Key。",
                    "This manual test window accepts only its public fixture key.",
                ),
            ),
            KeyEntryStatus::Unsaved(CredentialError::AccessDenied) => (
                Tone::Bad,
                self.text(
                    "Key 没有存下来：系统没有允许。再试一次，或者关掉「在这台电脑上记住」。",
                    "The key was not saved because the system did not allow it. Try again, or turn off Remember on this computer.",
                ),
            ),
            KeyEntryStatus::Unsaved(_) => (
                Tone::Bad,
                self.text(
                    "Key 没有存下来。再试一次，或者关掉「在这台电脑上记住」。",
                    "The key was not saved. Try again, or turn off Remember on this computer.",
                ),
            ),
            KeyEntryStatus::Failed(_) => (
                Tone::Bad,
                self.text(
                    "没能读取存下的 Key。再试一次，或者重新粘贴 Key。",
                    "The saved key could not be read. Try again, or paste the key.",
                ),
            ),
        };
        Some((tone, text.to_owned()))
    }

    pub fn no_key_guidance(self) -> &'static str {
        self.text(
            "还没有可用的 Key。先在「连接」里填好。",
            "There is no usable key yet. Add one under Connection first.",
        )
    }

    /// Shown when this build cannot accept or validate a key.
    pub fn key_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本不能连接 Alloto。",
            "This build cannot connect to Alloto.",
        )
    }

    pub fn network_guidance(self) -> &'static str {
        self.text(
            "网络不通。检查网络或代理后重试。",
            "No network. Check the connection or proxy, then retry.",
        )
    }

    pub fn models_heading(self) -> &'static str {
        self.text("可用模型", "Models")
    }

    // ---- models ----------------------------------------------------------

    pub fn models_need_key(self) -> &'static str {
        self.text(
            "先在「连接」里填好 API Key，再选模型。",
            "Add your API key under Connection first.",
        )
    }

    pub fn menu_mode_heading(self) -> &'static str {
        self.text("菜单里显示", "Show in menus")
    }

    pub fn menu_mode_all(self) -> &'static str {
        self.text("全部模型", "All models")
    }

    pub fn menu_mode_only(self) -> &'static str {
        self.text("只显示选中的", "Only selected")
    }

    pub fn menu_mode_note(self, only: bool) -> &'static str {
        if only {
            self.text(
                "新上架的模型不会自动出现，会在这里提示。",
                "New models do not appear automatically. You will see them here first.",
            )
        } else {
            self.text(
                "新上架的模型会自动出现。",
                "New models appear automatically.",
            )
        }
    }

    pub fn models_find(self) -> &'static str {
        self.text("找模型", "Find a model")
    }

    pub fn models_not_found(self) -> &'static str {
        self.text("没有找到", "No match")
    }

    pub fn models_picked(self, count: usize) -> String {
        match self.language {
            _ if count == 0 => self.text("至少选一个", "Select at least one").to_owned(),
            Language::Chinese => format!("已选 {count}"),
            Language::English => format!("{count} selected"),
        }
    }

    pub fn model_kind(self, kind: ModelKind) -> &'static str {
        match kind {
            ModelKind::Claude => "Claude",
            ModelKind::Gpt => "GPT",
            ModelKind::DeepSeek => "DeepSeek",
            ModelKind::Other => self.text("其他", "Other"),
        }
    }

    pub fn model_new(self) -> &'static str {
        self.text("新", "New")
    }

    pub fn models_new(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!("有 {count} 个新模型，还没放进菜单。"),
            Language::English if count == 1 => "1 new model is not in your menus yet.".to_owned(),
            Language::English => format!("{count} new models are not in your menus yet."),
        }
    }

    /// Selected models that are no longer offered; `left` are.
    pub fn models_gone(self, gone: usize, left: usize) -> String {
        match (self.language, left) {
            (Language::Chinese, 0) => {
                "选中的模型都下架了，各客户端先显示全部。重新选一下。".to_owned()
            }
            (Language::English, 0) => {
                "None of the models you selected is available any more, so clients show all of them. Select again."
                    .to_owned()
            }
            (Language::Chinese, _) => {
                format!("选中的模型里有 {gone} 个已下架，客户端的菜单里可能还有。")
            }
            (Language::English, _) if gone == 1 => {
                "1 model you selected is no longer available, but menus may still list it."
                    .to_owned()
            }
            (Language::English, _) => format!(
                "{gone} models you selected are no longer available, but menus may still list them."
            ),
        }
    }

    pub fn models_not_saved(self) -> &'static str {
        self.text(
            "没能保存，各客户端的菜单没有改动。检查磁盘空间和文件权限后再试。",
            "This could not be saved, and no menu was changed. Check disk space and file permissions, then try again.",
        )
    }

    /// Saved while no client uses Alloto.
    pub fn models_saved(self) -> &'static str {
        self.text(
            "已保存。以后替换客户端时，按这份选择写入。",
            "Saved. Clients you set up later use this selection.",
        )
    }

    pub fn menus_updated(self, done: usize, failed: usize) -> String {
        let clients = |count: usize| {
            if count == 1 {
                "1 client".to_owned()
            } else {
                format!("{count} clients")
            }
        };
        match (self.language, done, failed) {
            (Language::Chinese, _, 0) => format!("已更新 {done} 个客户端。"),
            (Language::English, _, 0) => format!("{} updated.", clients(done)),
            (Language::Chinese, 0, _) => format!("{failed} 个客户端没更新。"),
            (Language::English, 0, _) => format!("{} not updated.", clients(failed)),
            (Language::Chinese, ..) => {
                format!("已更新 {done} 个客户端，{failed} 个没更新。")
            }
            (Language::English, ..) => {
                format!("{} updated, {failed} not updated.", clients(done))
            }
        }
    }

    /// Claude Desktop replaces a model that is not in its menu by the first one
    /// there, and may go on showing another name.
    pub fn with_earlier_sessions(self, updated: &str) -> String {
        match self.language {
            Language::Chinese => format!(
                "{updated}Claude 桌面端的旧会话如果用的是没选中的模型，请重选一次，不然会用菜单里的第一个。"
            ),
            Language::English => format!(
                "{updated} If an earlier Claude Desktop session used a model you left out, pick one again there. Until then it uses the first one in its menu."
            ),
        }
    }

    pub fn menus_heading(self) -> &'static str {
        self.text("各客户端的菜单", "Client menus")
    }

    pub fn menus_empty(self) -> &'static str {
        self.text("还没有客户端用 Alloto。", "No client uses Alloto yet.")
    }

    pub fn menu_count(self, count: usize, claude: bool) -> String {
        match (self.language, claude) {
            (Language::Chinese, false) => format!("{count} 个"),
            (Language::Chinese, true) => format!("{count} 个 Claude 模型"),
            (Language::English, false) if count == 1 => "1 model".to_owned(),
            (Language::English, false) => format!("{count} models"),
            (Language::English, true) if count == 1 => "1 Claude model".to_owned(),
            (Language::English, true) => format!("{count} Claude models"),
        }
    }

    pub fn menu_default(self, model: &str) -> String {
        match self.language {
            Language::Chinese => format!("默认 {model}"),
            Language::English => format!("default {model}"),
        }
    }

    /// Nothing that is selected fits this client.
    pub fn menu_everything(self, claude: bool) -> &'static str {
        if claude {
            self.text(
                "没选 Claude 模型，仍显示全部",
                "No Claude model selected, showing all",
            )
        } else {
            self.text(
                "没选它能用的模型，仍显示全部",
                "No selected model works here, showing all",
            )
        }
    }

    pub fn menu_no_claude(self) -> &'static str {
        self.text("套餐里没有 Claude 模型", "No Claude model in your plan")
    }

    pub fn menu_in_effect(self) -> &'static str {
        self.text("已生效", "in effect")
    }

    pub fn menu_after_restart(self) -> &'static str {
        self.text("重启后生效", "restart to apply")
    }

    /// The client has a step of its own left, which its row on the Clients page
    /// explains.
    pub fn menu_waits(self) -> &'static str {
        self.text("到「客户端」页完成", "finish under Clients")
    }

    pub fn menu_asleep(self) -> &'static str {
        self.text(
            "没更新。重试会启动这个发行版",
            "Not updated. Retry starts this distribution",
        )
    }

    /// The short reason beside Retry. The Clients page has the long one.
    pub fn menu_not_updated(self, issue: Option<&Issue>) -> String {
        let reason = match issue.map(|issue| issue.code) {
            Some(ErrorCode::FileBusy) => Some(("配置文件正被占用", "file in use")),
            Some(ErrorCode::PermissionDenied) => Some(("没有权限改配置文件", "no permission")),
            Some(ErrorCode::InvalidConfig) => {
                Some(("配置文件格式有误", "its settings file is malformed"))
            }
            Some(ErrorCode::Conflict) => Some(("和现有配置冲突", "conflicting settings")),
            Some(ErrorCode::Network) => Some(("没读到它的模型列表", "its model list was not read")),
            Some(ErrorCode::NoModels) => Some(("没有它能用的模型", "no model it can use")),
            _ => None,
        };
        match (self.language, reason) {
            (Language::Chinese, Some((reason, _))) => format!("没更新，{reason}"),
            (Language::Chinese, None) => "没更新，原因见「客户端」页".to_owned(),
            (Language::English, Some((_, reason))) => format!("Not updated: {reason}"),
            (Language::English, None) => "Not updated: see Clients".to_owned(),
        }
    }

    pub fn models_notes(self) -> [&'static str; 2] {
        [
            self.text(
                "只影响菜单。没选中的模型还能用，在客户端里直接填名字就行。",
                "This changes menus only. A model you leave out still works when you type its name in the client.",
            ),
            self.text(
                "以后再替换别的客户端，也按这份选择写入。手动配置的客户端不受影响。",
                "Clients you set up later use this selection too. Clients you configure by hand are not affected.",
            ),
        ]
    }

    // ---- preview scenarios -----------------------------------------------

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

    // ---- clients ---------------------------------------------------------

    pub fn client_name(self, client: ClientId) -> &'static str {
        match (self.language, client.as_str()) {
            // The registry holds the Chinese names of these two.
            (Language::English, "claude-desktop") => "Claude Desktop",
            // The app and the command line read one file, so they are one row.
            (Language::English, "codex") => "ChatGPT app / Codex",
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
        match (self.language, model) {
            (Language::Chinese, Some(model)) => {
                format!("新会话默认用 {model}（Alloto），其他模型在模型选择器里选。")
            }
            (Language::Chinese, None) => {
                "新会话默认用 Alloto，其他模型在模型选择器里选。".to_owned()
            }
            (Language::English, Some(model)) => format!(
                "New sessions use {model} (Alloto) by default. Pick other models in the model picker."
            ),
            (Language::English, None) => {
                "New sessions use Alloto by default. Pick other models in the model picker."
                    .to_owned()
            }
        }
    }

    pub fn scope_label(self, scope: &Scope) -> String {
        match scope {
            Scope::Native => self.text("本机", "This computer").to_owned(),
            Scope::Wsl { distro } => format!("WSL · {distro}"),
        }
    }

    /// The pill in a row. A client that is not set up has none: its button says
    /// so.
    pub fn row_state(self, state: RowState) -> Option<&'static str> {
        match state {
            RowState::NotWritten => None,
            // What is left to do is in the line under the name.
            RowState::Written | RowState::NeedsRestart => Some(self.text("已替换", "Written")),
            RowState::NeedsConfirmation => Some(self.text("等待确认", "Confirm in app")),
            RowState::Failed => Some(self.text("没换成", "Failed")),
        }
    }

    /// The pill in a client row. Zed and Cherry Studio have their own waiting
    /// state because the key is pasted there rather than written by Alloto.
    pub fn row_state_for(self, client: ClientId, state: RowState) -> Option<&'static str> {
        match (client.as_str(), state) {
            ("zed", RowState::NeedsConfirmation) => Some(self.zed_waiting_for_key()),
            ("cherry-studio", RowState::NeedsConfirmation) => {
                Some(self.cherry_studio_waiting_for_key())
            }
            _ => self.row_state(state),
        }
    }

    pub fn cherry_studio_waiting_for_key(self) -> &'static str {
        self.text("等待填密钥", "Waiting for key")
    }

    /// Adding Alloto a second time would mix the placeholder in with the key
    /// that is already there, so the line says when not to.
    pub fn cherry_studio_before_add(self) -> &'static str {
        self.text(
            "点“添加”后在 Cherry Studio 里确认。它里面已经有 Alloto 的，不用再添加，直接在那里换密钥。",
            "Choose Add, then confirm in Cherry Studio. If it already lists Alloto, change the key there instead.",
        )
    }

    /// Cherry Studio got a placeholder instead of a key. The names of its
    /// controls are the ones it shows.
    pub fn cherry_studio_after_add(self) -> &'static str {
        self.text(
            "确认添加后，把“API 密钥”里的占位文字换成你的密钥，再点“同步模型”，把要用的模型加进去。不想用了，在 Cherry Studio 里删掉 Alloto。",
            "After adding it, replace the placeholder under API Key with your key, then choose Sync models and add the ones you want. To remove it, delete Alloto in Cherry Studio.",
        )
    }

    /// Zed keeps the key in its own keychain. The row stays in this state
    /// until the user pastes the key there; copying or reopening does not
    /// prove the key was pasted.
    pub fn zed_waiting_for_key(self) -> &'static str {
        self.text("等待在 Zed 里填密钥", "Waiting for key in Zed")
    }

    /// Where the key copied for Zed is pasted.
    pub fn zed_paste_guidance(self) -> &'static str {
        self.text(
            "在 Zed 的 Settings（设置）→ AI → LLM Providers（模型服务商）→ Alloto 里粘贴。",
            "Paste it in Zed's Settings → AI → LLM Providers → Alloto.",
        )
    }

    /// Undo only restores settings.json; Zed keeps the pasted key itself.
    pub fn zed_undo_next_step(self) -> &'static str {
        self.text(
            "已把 settings.json 改回原来的。Zed 里存下的密钥要在 Zed 里自己删。",
            "settings.json is back to how it was. Delete the key stored in Zed yourself.",
        )
    }

    /// Shown under Antigravity before setup: its gateway replaces Google
    /// sign-in for the desktop app and agy, and admin settings or environment
    /// variables take precedence.
    pub fn antigravity_before_replace(self) -> &'static str {
        self.text(
            "替换后会启用 Alloto 网关，不能同时使用 Google 登录，桌面版和 agy 会一起切到 Alloto。管理员下发的 admin_settings.json 优先，有它时不会改；设了 AGY_LLM_GATEWAY_* 环境变量时以它为准。",
            "Setting this up turns on the Alloto gateway: you cannot use Google sign-in at the same time, and the desktop app and agy switch to Alloto together. An administrator's admin_settings.json takes precedence, and the app leaves everything alone when it is present; if AGY_LLM_GATEWAY_* environment variables are set, they take precedence.",
        )
    }

    /// Antigravity was left alone because an administrator's settings win.
    pub fn antigravity_admin_conflict(self) -> &'static str {
        self.text(
            "检测到管理员下发的 admin_settings.json，它的优先级更高，这次没有改动任何文件。请让管理员配置 Alloto，或移除这份文件后重试。",
            "An administrator's admin_settings.json takes precedence, so nothing was modified. Ask your administrator to configure Alloto, or remove that file and try again.",
        )
    }

    pub fn antigravity_undo_legacy(self, can_undo: bool) -> &'static str {
        if can_undo {
            self.text(
                "Antigravity 升级后不再读取旧版 settings.json，但旧版接入还留在该文件中。本次没有改动；请先点“撤销”，再重新替换。",
                "This Antigravity version no longer reads the older settings.json, but the previous setup is still saved there. Nothing was modified. Choose Undo first, then Replace again.",
            )
        } else {
            self.text(
                "Antigravity 升级后不再读取旧版 settings.json，但旧版接入还留在该文件中。本次没有改动，也未能验证可用的撤销备份。",
                "This Antigravity version no longer reads the older settings.json, but the previous setup is still saved there. Nothing was modified, and no Undo backup could be verified.",
            )
        }
    }

    /// Kimi Code refuses an Undo that would break the user's own entries.
    pub fn kimi_code_conflict(self) -> &'static str {
        self.text(
            "Kimi Code 的配置里还有你自己的条目在用 Alloto 的服务商，撤销会让它们失效，所以这次没有改动。",
            "Your own Kimi Code entries still use Alloto's provider, so Undo would break them; nothing was modified.",
        )
    }

    /// Grok Build refuses to write when an organization's requirements leave
    /// Alloto out.
    pub fn grok_build_conflict(self) -> &'static str {
        self.text(
            "企业的 requirements.toml 限制了可选模型，里面没有 Alloto，所以这次没有改动。",
            "Your organization's requirements.toml restricts the available models and does not include Alloto, so nothing was modified.",
        )
    }

    /// ZCode's directory lock is held by another writer until the wait times
    /// out. Alloto never removes a lock it did not create.
    pub fn zcode_lock_timeout(self) -> &'static str {
        self.text(
            "ZCode 正在使用这个文件，请退出 ZCode 后再试；这次没有改动。",
            "ZCode is using this file. Quit ZCode and try again; nothing was modified.",
        )
    }

    /// ZCode has not created its configuration folder yet. Alloto never
    /// creates ZCode's folders and changes no files in this case.
    pub fn zcode_folder_missing(self) -> &'static str {
        self.text(
            "ZCode 还没有创建配置目录。请先打开 ZCode 一次，再回来重试；Alloto 没有创建任何目录，也没有改动文件。",
            "ZCode has not created its configuration folder yet. Open ZCode once, then try again; Alloto did not create any folders or change any files.",
        )
    }

    /// The Alloto entry was edited in ZCode or ZCode's data folder moved after
    /// setup. Alloto leaves the files untouched and never undoes across
    /// folders.
    pub fn zcode_undo_entry_conflict(self) -> &'static str {
        self.text(
            "替换时写进 ZCode 的那一条后来被改过，或者 ZCode 的数据目录换了位置，所以这次没有改动任何文件。请到 ZCode 里删除 Alloto，再回来重新替换。",
            "The entry written during setup was changed in ZCode, or ZCode's data folder moved, so nothing was modified. Delete Alloto in ZCode, then choose Set up here again.",
        )
    }

    /// ZCode already has an Alloto provider entry that Alloto did not write.
    pub fn zcode_existing_provider_conflict(self) -> &'static str {
        self.text(
            "ZCode 里已经有一个不是 Alloto 写入的 Alloto 条目。请先在 ZCode 里删除或重命名这一条，再回来重试；这次没有改动。",
            "ZCode already has an Alloto entry that Alloto did not write. Delete or rename it in ZCode, then try again; nothing was modified.",
        )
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
        self.text("替换中", "Writing")
    }

    pub fn reopen_client(self) -> &'static str {
        self.text(
            "重新打开后就会用上 Alloto。",
            "Reopen it to start using Alloto.",
        )
    }

    /// The line after a successful write: what to do next in this client.
    /// Most clients ask for a reopen; some have their own step.
    pub fn replaced_hint(self, client: ClientId) -> &'static str {
        match client.as_str() {
            "openclaw" => self.text(
                "OpenClaw 正在运行的 Gateway 会自动重读。",
                "A running OpenClaw Gateway reloads it automatically.",
            ),
            "codebuddy" => self.text(
                "CodeBuddy 命令行版默认用 Alloto；桌面版要在模型菜单里选 Alloto 的模型。",
                "The CodeBuddy command line uses Alloto by default; in the desktop app, pick an Alloto model in its model menu.",
            ),
            "workbuddy" => self.text(
                "在 WorkBuddy 的模型菜单里选 Alloto 的模型。",
                "Pick an Alloto model in WorkBuddy's model menu.",
            ),
            "kilo-code" => self.restart_client(client, false),
            "qwen-code"
            | "copilot-cli"
            | "grok-build" => self.restart_client(client, false),
            "goose" => self.text(
                "重新打开 Goose 后生效。设了 GOOSE_PROVIDER 或 GOOSE_MODEL 环境变量时以它为准。",
                "Reopen Goose to apply it. If GOOSE_PROVIDER or GOOSE_MODEL is set in your environment, it takes precedence.",
            ),
            "strix" => self.text(
                "下次运行 Strix 时生效。终端里设了 STRIX_LLM、LLM_API_KEY、OPENAI_API_KEY 这类环境变量时，Strix 会改用它们。",
                "Applies the next time you run Strix. If your terminal sets variables such as STRIX_LLM, LLM_API_KEY or OPENAI_API_KEY, Strix uses those instead.",
            ),
            // ZCode reads the provider rule as it runs and Alloto never edits
            // the default model. Only the official chooser step is promised.
            "zcode" => self.text(
                "在 ZCode 的模型选择器里选 Alloto 的模型。",
                "Pick an Alloto model in ZCode's model picker.",
            ),
            _ => self.reopen_client(),
        }
    }

    /// The clients whose setup is still being checked against their real apps.
    pub fn experimental_setup_note(self) -> &'static str {
        self.text(
            "WorkBuddy、Zed、Antigravity 的替换还是实验功能，替换后请确认客户端里能看到 Alloto 的模型。",
            "Setup for WorkBuddy, Zed and Antigravity is still experimental. After setup, check that the client lists Alloto's models.",
        )
    }

    /// The key was changed or the models were refreshed after the write.
    pub fn write_again(self) -> &'static str {
        self.text(
            "Key 或模型更新过，重新替换一次才会用上。",
            "The key or the models changed. Set it up again to use them.",
        )
    }

    /// Codex names Alloto's model list and the file is unusable.
    pub fn codex_list_lost(self) -> &'static str {
        self.text(
            "模型列表文件丢了或坏了，Codex 现在打不开。点「替换」修好。",
            "Its model list is missing or damaged, so Codex does not start. Set it up to repair it.",
        )
    }

    /// Why OpenCode was left alone: what it has would hide Alloto.
    pub fn opencode_conflict(self) -> &'static str {
        self.text(
            "OpenCode 的配置里另有一个叫 alloto 的服务，或者限制了能用的服务。删掉那一项再重试，这次没有改动任何内容。",
            "OpenCode's settings already have a provider called alloto, or allow only certain providers. Remove that entry and retry; nothing was modified.",
        )
    }

    pub fn write_failure(self, issue: Option<&Issue>) -> String {
        match issue {
            Some(issue) if issue.code == ErrorCode::PermissionDenied => self
                .text(
                    "没有权限改这个文件。改好权限后重试，原文件没有动过。",
                    "No permission to change this file. Fix its permission and retry; nothing was modified.",
                )
                .to_owned(),
            // Only Claude Desktop turns down a key that has other models.
            Some(issue) if issue.code == ErrorCode::NoModels => self
                .text(
                    "这个 Key 的套餐里没有 Claude 模型，而它只能用 Claude 模型。原来的配置没有动过。",
                    "This key's plan has no Claude model, and this client works with nothing else. Nothing was modified.",
                )
                .to_owned(),
            Some(issue) => self.error(issue).combined(),
            None => self
                .text(
                    "没能写入配置文件。关掉这个客户端后重试。",
                    "The configuration file could not be written. Close the client and retry.",
                )
                .to_owned(),
        }
    }

    /// Codex is in the ChatGPT app and on the command line, which share one
    /// configuration. `chatgpt_app` says whether the app may be here.
    pub fn restart_client(self, client: ClientId, chatgpt_app: bool) -> &'static str {
        match (client.as_str(), chatgpt_app) {
            // A chat keeps the provider it was started with.
            ("codex", true) => self.text(
                "完全退出 ChatGPT 客户端再打开。新会话才用 Alloto，旧会话仍用原来的服务。",
                "Quit the ChatGPT app completely, then open it again. New sessions use Alloto; old ones keep their original service.",
            ),
            ("codex", false) => self.text(
                "退出 Codex 再打开。新会话才用 Alloto，旧会话仍用原来的服务。",
                "Quit Codex, then open it again. New sessions use Alloto; old ones keep their original service.",
            ),
            ("kilo-code", _) => self.text(
                "Kilo Code 命令行版要重启后才生效。",
                "Restart the Kilo Code command line to apply it.",
            ),
            ("qwen-code", _) => self.text(
                "重新打开 Qwen Code 后生效。进程环境变量里设了 ALLOTO_API_KEY 时以它为准。",
                "Reopen Qwen Code to apply it. If ALLOTO_API_KEY is set in your environment, it takes precedence.",
            ),
            ("copilot-cli", _) => self.text(
                "Copilot CLI 要重启后才生效。用 COPILOT_PROVIDER_* 环境变量接了别家时，写好这个文件后那些变量不再生效。",
                "Restart Copilot CLI to apply it. If you use COPILOT_PROVIDER_* environment variables for another provider, they stop taking effect once this file is set up.",
            ),
            ("grok-build", _) => self.text(
                "重新打开 Grok Build 后生效。登录 xAI 后，它自己的活动设置可能改掉默认模型；设了 GROK_DEFAULT_MODEL 环境变量时以它为准。",
                "Reopen Grok Build to apply it. After you sign in to xAI, its own campaigns may change the default model; if GROK_DEFAULT_MODEL is set in your environment, it takes precedence.",
            ),
            _ => self.text(
                "完全退出这个客户端，再打开后生效。",
                "Quit this client completely, then open it again to apply it.",
            ),
        }
    }

    /// The same, when the earlier sessions use Alloto too.
    pub fn restart_with_earlier_chats(self, chatgpt_app: bool) -> &'static str {
        if chatgpt_app {
            self.text(
                "完全退出 ChatGPT 客户端再打开，新旧会话都用 Alloto。",
                "Quit the ChatGPT app completely, then open it again. New and old sessions use Alloto.",
            )
        } else {
            self.text(
                "退出 Codex 再打开，新旧会话都用 Alloto。",
                "Quit Codex, then open it again. New and old sessions use Alloto.",
            )
        }
    }

    /// What has to be quit before its open sessions can change.
    fn codex_host(self, chatgpt_app: bool) -> &'static str {
        if chatgpt_app {
            self.text("ChatGPT 客户端", "the ChatGPT app")
        } else {
            self.text("Codex ", "Codex")
        }
    }

    pub fn earlier_chats(self) -> &'static str {
        self.text("旧会话也改用 Alloto", "Use Alloto for old sessions too")
    }

    pub fn earlier_chats_count(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!("{count} 个"),
            Language::English => count.to_string(),
        }
    }

    pub fn earlier_chats_stay(self) -> &'static str {
        self.text(
            "不勾选时，旧会话仍走原来的服务，用 ChatGPT 的额度。",
            "If this is off, old sessions stay on their original service and use your ChatGPT plan.",
        )
    }

    /// Codex replaces the early part of a long session with a summary only the
    /// service that wrote it can read.
    pub fn earlier_chats_move(self) -> &'static str {
        self.text(
            "聊天内容不动，撤销时放回原来的服务。很长的会话里，早先被 Codex 压缩掉的部分带不过来，模型会忘记。",
            "What you see in them stays the same, and Undo puts them back. In very long sessions, the parts Codex compacted earlier do not carry over, so the model forgets them.",
        )
    }

    /// `open` sessions are left until Codex no longer has them open.
    pub fn earlier_chats_moved(self, moved: usize, open: usize, chatgpt_app: bool) -> String {
        let host = self.codex_host(chatgpt_app);
        match (self.language, open) {
            (Language::Chinese, 0) => format!("已改 {moved} 个。"),
            (Language::Chinese, _) => {
                format!("已改 {moved} 个。还有 {open} 个正开着，退出 {host}后会自动接着改。")
            }
            (Language::English, 0) => format!("Changed: {moved}."),
            (Language::English, _) => {
                format!("Changed: {moved}. Still open: {open}. Quit {host} and they change too.")
            }
        }
    }

    pub fn earlier_chats_still_moved(self, open: usize, chatgpt_app: bool) -> String {
        let host = self.codex_host(chatgpt_app);
        match self.language {
            Language::Chinese => {
                format!("还有 {open} 个正开着，退出 {host}后会自动放回原来的服务。")
            }
            Language::English => format!(
                "Still open: {open}. Quit {host} and they go back to their original service."
            ),
        }
    }

    pub fn earlier_chats_failed(self) -> &'static str {
        self.text(
            "旧会话这次没改成。回到 Alloto 窗口时会再试。",
            "Old sessions could not be changed this time. Alloto tries again when you return to its window.",
        )
    }

    pub fn confirm_in_client(self) -> &'static str {
        self.text(
            "在这个客户端里确认导入后生效。",
            "Confirm the import in this client to apply it.",
        )
    }

    pub fn by_hand(self) -> &'static str {
        self.text("需要手动填写", "Set up by hand")
    }

    /// The line that opens the rest of the client list.
    pub fn others_summary(self, unsupported: usize, uninstalled: usize) -> String {
        match (self.language, unsupported, uninstalled) {
            (Language::Chinese, 0, _) => format!("另外 {uninstalled} 个没有检测到"),
            (Language::Chinese, _, 0) => format!("另外 {unsupported} 个暂不支持"),
            (Language::Chinese, _, _) => {
                format!("另外 {unsupported} 个暂不支持，{uninstalled} 个没有检测到")
            }
            (Language::English, 0, _) => format!("{uninstalled} more not found"),
            (Language::English, _, 0) => format!("{unsupported} more not supported yet"),
            (Language::English, _, _) => {
                format!("{unsupported} more not supported yet, {uninstalled} not found")
            }
        }
    }

    pub fn unsupported_heading(self) -> &'static str {
        self.text("暂不支持", "Not supported yet")
    }

    pub fn backup_note(self) -> &'static str {
        self.text(
            "替换前会先备份原文件，随时可以撤销。",
            "The original file is backed up first. You can undo at any time.",
        )
    }

    /// Claude Desktop lists the sessions of the account it is signed in to. It
    /// has no Chinese interface, so the Chinese text names its page in English.
    pub fn claude_desktop_note(self) -> &'static str {
        self.text(
            "Claude 桌面端切换后，看不到原来账号下的会话。要接着用，在它的 Settings → Import & export 里导入一份；原来的会话不会删，切回原来的登录还在。",
            "After switching, Claude Desktop does not show sessions from your original account. To go on with them, import a copy in its Settings → Import & export. Nothing is deleted; switch back to the original login and they are still there.",
        )
    }

    /// Codex lives in the ChatGPT app, which keeps its own account.
    pub fn codex_note(self) -> &'static str {
        self.text(
            "ChatGPT 客户端 / Codex：只有 Codex 改用 Alloto，ChatGPT 的登录和聊天不变。",
            "ChatGPT app / Codex: only Codex uses Alloto. Your ChatGPT login and chats stay as they are.",
        )
    }

    pub fn wsl_note(self, supported: bool) -> &'static str {
        if supported {
            self.text(
                "WSL 发行版那几行，替换的是装在里面的命令行工具。",
                "A row with a WSL distribution sets up the command-line tool installed inside it.",
            )
        } else {
            self.text(
                "WSL 发行版只是列出来，这个版本不会写入里面的配置。",
                "WSL distributions are listed only; this version does not write inside them.",
            )
        }
    }

    /// Under a cached WSL distribution row whose distribution is known not to
    /// be running: what is shown comes from the last time it was read. Only a
    /// row that can be written or undone says that action will start the named
    /// distribution.
    pub fn wsl_not_running_hint(self, can_start: bool) -> &'static str {
        if can_start {
            self.text(
                "发行版没有运行，显示的是上次看到的内容。点「替换」或「撤销」会启动它。",
                "This distribution is not running. Showing what was last seen; Replace or Undo will start it.",
            )
        } else {
            self.text(
                "发行版没有运行，显示的是上次看到的内容。",
                "This distribution is not running. Showing what was last seen.",
            )
        }
    }

    /// Under a cached WSL row whose distribution is not known to be stopped:
    /// the row is last-known evidence, not a fresh read of the distribution.
    pub fn wsl_last_known_hint(self) -> &'static str {
        self.text(
            "显示的是上次看到的内容，这一次没有重新读取发行版。",
            "Showing what was last seen; this check did not read inside the distribution.",
        )
    }

    pub fn clients_empty(self) -> &'static str {
        self.text(
            "没有找到能配置的客户端。装好后点标题旁边的刷新按钮。",
            "No supported client was found. Install one, then use the refresh button next to the title.",
        )
    }

    /// This platform has no supported install evidence at all.
    pub fn clients_no_detection(self) -> &'static str {
        self.text(
            "这个系统上还不能检测已安装的客户端。",
            "Installed clients cannot be detected on this system yet.",
        )
    }

    /// Some sources were readable but at least one was not.
    pub fn clients_partial(self) -> &'static str {
        self.text(
            "有些位置读取不到，列表可能不完整。",
            "Some locations could not be read, so the list may be incomplete.",
        )
    }

    pub fn not_connected_guidance(self) -> &'static str {
        self.text(
            "先在「连接」里填好 API Key，再替换。",
            "Add your API key under Connection first.",
        )
    }

    pub fn saved_key_guidance(self, issue: &Issue) -> String {
        match issue.code {
            ErrorCode::Network => self.text(
                "暂时连不上 Alloto。请检查网络或代理，然后在「连接」中重试。",
                "Could not reach Alloto. Check your network or proxy, then retry under Connection.",
            ).to_owned(),
            ErrorCode::NoModels => self.text(
                "这个 Key 没有可用的模型。请确认套餐，然后在「连接」中重试。",
                "This key has no available models. Check your plan, then retry under Connection.",
            ).to_owned(),
            _ => self.key_problem(issue),
        }
    }

    /// A client stopped being writable before the write began.
    pub fn client_changed_guidance(self) -> &'static str {
        self.text(
            "这个客户端刚刚变了，什么都没有改。点标题旁边的刷新按钮，再试一次。",
            "This client just changed, so nothing was written. Use the refresh button next to the title, then try again.",
        )
    }

    /// Shown when this platform or build cannot write client configuration.
    pub fn configure_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本不能写入配置，不会改动任何文件。",
            "This build cannot write client configuration and changes no file.",
        )
    }

    /// Shown when this platform or build cannot restore a backup.
    pub fn undo_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本不能撤销，没有改动任何文件。",
            "This build cannot undo; no file was changed.",
        )
    }

    pub fn undo_next_step(self) -> &'static str {
        self.text(
            "已换回原来的配置。客户端开着的话，重新打开后生效。",
            "The original configuration is back. Reopen the client if it is running.",
        )
    }

    /// The same, when old Codex sessions went back too.
    pub fn undo_next_step_with_chats(self, restored: usize) -> String {
        match self.language {
            Language::Chinese => format!(
                "已换回原来的配置，{restored} 个旧会话也放回了原来的服务。客户端开着的话，重新打开后生效。"
            ),
            Language::English => format!(
                "The original configuration is back, and so are your old sessions ({restored}). Reopen the client if it is running."
            ),
        }
    }

    /// The adapter did not report the requested target as undone.
    pub fn undo_nothing_changed(self) -> &'static str {
        self.text(
            "没有可以撤销的改动。",
            "There was nothing to undo; nothing changed.",
        )
    }

    // ---- manual steps ----------------------------------------------------

    pub fn manual_title(self, client: ClientId) -> String {
        let name = self.client_name(client);
        match self.language {
            Language::Chinese => format!("手动配置 {name}"),
            Language::English => format!("Set up {name}"),
        }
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
            "cursor" => self.text(
                "打开 Cursor，进入 Settings（设置）→ Models（模型）。",
                "Open Cursor and go to Settings → Models.",
            ),
            "cline" => self.text(
                "打开 Cline 的设置，API Provider（接口类型）选 OpenAI Compatible（兼容 OpenAI）。",
                "Open Cline settings and set API Provider to OpenAI Compatible.",
            ),
            "openhands" => self.text(
                "打开 OpenHands Agent Canvas 的 Settings（设置）→ LLM，添加 LLM 配置文件，名称填 Alloto。",
                "Open OpenHands Agent Canvas and go to Settings → LLM. Add an LLM profile and name it Alloto.",
            ),
            "zoo-code" => self.text(
                "打开 Zoo Code 的 Settings（设置）→ Providers（提供商），添加配置文件，名称填 Alloto，API Provider（API 提供商）选 OpenAI Compatible（兼容 OpenAI）。",
                "Open Zoo Code's Settings → Providers, add a profile named Alloto, and set API Provider to OpenAI Compatible.",
            ),
            "qoder" => self.text(
                "先登录 Qoder，官方只对 Individual plan（个人版）开放自带密钥。在 Qoder 里输入 /model，切到 Custom（自定义）标签页，选 Add custom model...（添加自定义模型）并回车。",
                "Sign in to Qoder first: BYOK is only available on the Individual plan. Enter /model in Qoder, switch to the Custom tab, choose Add custom model..., and press Enter.",
            ),
            _ => self.text(
                "打开 Cursor，进入 Settings（设置）→ Models（模型）。",
                "Open Cursor and go to Settings → Models.",
            ),
        };
        let second = match client.as_str() {
            "cursor" => self.text(
                "打开 Override OpenAI Base URL（覆盖 OpenAI 基础地址），填：",
                "Turn on Override OpenAI Base URL and enter:",
            ),
            "openhands" => {
                self.text("在 Advanced（高级）里填 Base URL（基础地址）：", "On the Advanced tab, enter the Base URL:")
            }
            "qoder" => self.text(
                "按向导里显示的选项选择 Provider（服务商）和模型类型，具体字段以你账号里实际显示的为准；出现 Base URL（基础地址）时填：",
                "Follow the wizard to choose the Provider and model type; the fields shown depend on your account. When it shows Base URL, fill in:",
            ),
            _ => self.text("在 Base URL（基础地址）里填：", "Fill in Base URL:"),
        };
        let third = match client.as_str() {
            "openhands" => self.text(
                "在 Advanced（高级）里把 Custom Model（自定义模型）填成 openai/ 加上这个模型 ID，填入你的 API Key；保存后设为当前使用。",
                "In Advanced, enter this model ID after openai/ as the Custom Model, enter your API key, save, and set the profile as active:",
            ),
            "zoo-code" => self.text(
                "填入你的 API Key，Model（模型）填下面的模型 ID 并选 Use custom（使用自定义），然后保存。",
                "Enter your API key, set Model to the model ID below and choose Use custom, then save.",
            ),
            "qoder" => self.text(
                "按向导填入你的 API Key，模型 ID 填这个；验证通过后保存，再在 /model → Custom（自定义）里选它：",
                "Enter your API key as prompted and use this model ID; once validation saves it, pick it under /model → Custom:",
            ),
            _ => self.text(
                "填入你的 API Key，再添加模型：",
                "Enter your API key, then add the model:",
            ),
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
            ManualField::Model => self.text("模型", "Model"),
        }
    }

    /// What the manual screen says instead of offering a value it cannot
    /// prove. Each reason has a concrete next step and none renders a
    /// placeholder address or token as real configuration.
    pub fn manual_copy_unavailable(self, reason: ManualCopyUnavailable) -> ErrorText {
        let (title, guidance) = match reason {
            ManualCopyUnavailable::DemoData => (
                self.text(
                    "演示数据不能作为可用配置",
                    "Demo data is not a usable configuration",
                ),
                self.text(
                    "请从普通启动连接 Alloto，再复制真实值。",
                    "Start the normal app and connect to Alloto before copying real values.",
                ),
            ),
            ManualCopyUnavailable::NoKey => (
                self.text("还没有可以填的值", "No values to copy yet"),
                self.text(
                    "先在「连接」里填好 API Key。",
                    "Add your API key under Connection first.",
                ),
            ),
            ManualCopyUnavailable::NoCatalog => (
                self.text("还没有可用模型", "No usable models yet"),
                self.text(
                    "在「连接」里换一个有可用模型的 Key。",
                    "Use a key with available models under Connection.",
                ),
            ),
            ManualCopyUnavailable::Offline => (
                self.text("当前离线", "You are offline"),
                self.text(
                    "网络恢复后，在「连接」里重新填一次 Key。",
                    "When the network is back, enter your key again under Connection.",
                ),
            ),
            ManualCopyUnavailable::NotWired => (
                self.text("这个版本没有服务地址", "This build has no service address"),
                self.text("请换用正式版本。", "Use a release build instead."),
            ),
            ManualCopyUnavailable::KeyNotCopyable => (
                self.text("Key 不会在这里显示", "The key is not shown here"),
                self.text(
                    "请从控制台复制你的 API Key。",
                    "Copy your API key from the console.",
                ),
            ),
        };
        ErrorText {
            title: title.to_owned(),
            guidance: guidance.to_owned(),
            original: None,
        }
    }

    // ---- settings --------------------------------------------------------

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

    pub fn settings_version_heading(self) -> &'static str {
        self.text("版本", "Version")
    }

    pub fn about_version(self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Shown when a settings switch has no durable store. An in-memory value
    /// must never be painted as a saved preference.
    pub fn settings_preferences_unavailable(self) -> &'static str {
        self.text(
            "这个版本还不能保存设置，没有改动。",
            "This build cannot save settings; nothing was changed.",
        )
    }

    /// Shown when reading or writing the saved switches failed.
    pub fn settings_preferences_failed(self) -> &'static str {
        self.text(
            "没能读取保存的设置，先使用默认值。",
            "The saved settings could not be read, so the defaults are in use.",
        )
    }

    /// Shown when a language or remember-key choice could not be stored.
    pub fn settings_preference_failed(self) -> &'static str {
        self.text(
            "设置没有保存，已保持原来的值。",
            "The setting was not saved; the previous value is unchanged.",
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
            "写入结果不确定，也没能重新读取。为了不覆盖磁盘上的值，设置暂时不能再改。",
            "The write result is unconfirmed and could not be re-read. Settings are locked so they cannot overwrite what is on disk.",
        )
    }

    /// Shown when this platform or build cannot persist the remember-key
    /// choice.
    pub fn settings_remember_unavailable(self) -> &'static str {
        self.text(
            "这台电脑上不能记住 Key。",
            "The key cannot be remembered on this computer.",
        )
    }

    /// Shown after an explicit removal of the saved fixed item.
    pub fn settings_key_removed(self) -> &'static str {
        self.text("存下的 Key 已删除。", "The saved key was removed.")
    }

    /// Shown when an explicit removal failed. The stored item may still exist.
    pub fn settings_key_remove_failed(self) -> &'static str {
        self.text(
            "没能删除存下的 Key，它可能还在。再试一次。",
            "The saved key could not be removed and may still exist. Try again.",
        )
    }

    // ---- model list ------------------------------------------------------

    /// Shown when this build cannot refresh the model list.
    pub fn sync_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本不能刷新模型。",
            "This build cannot refresh the models.",
        )
    }

    pub fn settings_sync_failed(self) -> &'static str {
        self.text(
            "没能刷新模型，列表保持不变。检查网络后再试一次。",
            "The models could not be refreshed; the list is unchanged. Check your connection and try again.",
        )
    }

    pub fn settings_sync_needs_key(self) -> &'static str {
        self.text(
            "先填好 API Key，再刷新模型。",
            "Add your API key before refreshing the models.",
        )
    }

    pub fn settings_sync_running(self) -> &'static str {
        self.text("正在刷新模型。", "Refreshing the models.")
    }

    /// Shown when another key operation already occupies the one request slot.
    pub fn settings_sync_busy(self) -> &'static str {
        self.text(
            "上一步还没有完成，稍后再刷新。",
            "The previous step is still running; refresh again in a moment.",
        )
    }

    pub fn settings_sync_automatic_unavailable(self) -> &'static str {
        self.text(
            "还不能在启动时自动刷新模型。",
            "Models cannot be refreshed automatically at launch yet.",
        )
    }

    // ---- updates ---------------------------------------------------------

    /// Shown when this build cannot check for a newer release.
    pub fn update_unavailable_guidance(self) -> &'static str {
        self.text(
            "这个版本不能自动更新，新版本在下载页。",
            "This build does not update itself. New versions are on the downloads page.",
        )
    }

    pub fn settings_update_heading(self) -> &'static str {
        self.text("更新", "Updates")
    }

    pub fn settings_auto_update(self) -> &'static str {
        self.text("自动更新", "Automatic updates")
    }

    pub fn settings_auto_update_note(self) -> &'static str {
        self.text(
            "新版本在后台下载，重启后生效。",
            "New versions download in the background and apply after a restart.",
        )
    }

    /// Above the restart button in the sidebar.
    pub fn update_ready(self) -> &'static str {
        self.text("新版本已就绪", "A new version is ready")
    }

    /// The installed version never changes when a step fails.
    fn update_failed(self, issue: &Issue) -> &'static str {
        match issue.code {
            ErrorCode::Network => self.text(
                "连不上下载服务器。检查网络后重试。",
                "Could not reach the download server. Check your connection, then try again.",
            ),
            ErrorCode::PermissionDenied => self.text(
                "没有权限替换 Alloto。请到下载页下载新版本，手动装上。",
                "Alloto could not be replaced without permission. Install the new version from the downloads page.",
            ),
            _ => self.text(
                "更新没有完成，现在的版本没有变。重试一次，或到下载页下载。",
                "The update did not finish and nothing changed. Try again, or use the downloads page.",
            ),
        }
    }

    pub fn update_state(self, state: &super::model::UpdateState) -> String {
        use super::model::UpdateState;
        match state {
            UpdateState::Idle => self.text("还没有检查。", "Not checked yet.").to_owned(),
            UpdateState::Unavailable => self.update_unavailable_guidance().to_owned(),
            UpdateState::Checking => self.text("正在检查…", "Checking…").to_owned(),
            UpdateState::UpToDate => self.text("已是最新。", "Up to date.").to_owned(),
            UpdateState::NoCompatibleRelease => self
                .text(
                    "有更新，但没有适用于这台设备和系统的版本。",
                    "An update exists, but none is compatible with this device and system.",
                )
                .to_owned(),
            UpdateState::Available(version) => match self.language {
                Language::Chinese => format!("发现新版本 {version}。"),
                Language::English => format!("Version {version} is available."),
            },
            UpdateState::Downloading { version, progress } => {
                self.update_downloading(version, *progress)
            }
            UpdateState::Staged(version) => match self.language {
                Language::Chinese => format!("新版本 {version} 已就绪，重启后生效。"),
                Language::English => {
                    format!("Version {version} is ready and applies after a restart.")
                }
            },
            UpdateState::Restarting => self
                .text(
                    "正在换成新版本，马上重新打开…",
                    "Installing the new version; Alloto reopens in a moment…",
                )
                .to_owned(),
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
            return match self.language {
                Language::Chinese => format!("正在下载 {version}…"),
                Language::English => format!("Downloading {version}…"),
            };
        }
        // Truncate: a rounded 99.6% must not paint as a completed 100% before
        // the verified package is ready.
        let percent = ((progress.fraction() * 100.0) as u32).min(100);
        match self.language {
            Language::Chinese => format!("正在下载 {version}（{percent}%）…"),
            Language::English => format!("Downloading {version} ({percent}%)…"),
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

    /// Shown for the moment between the replacement and this window closing.
    pub fn update_restart_requested_for(self, version: &str) -> String {
        match self.language {
            Language::Chinese => format!("正在重新打开 {version}…"),
            Language::English => format!("Reopening as version {version}…"),
        }
    }

    /// Shown after a requested restart is accepted by the backend.
    pub fn update_restart_succeeded(self) -> &'static str {
        self.text("正在重新打开 Alloto…", "Alloto is reopening…")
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

    // ---- backups ---------------------------------------------------------

    pub fn backups_heading(self) -> &'static str {
        self.text("备份", "Backups")
    }

    pub fn backup_empty(self) -> &'static str {
        self.text(
            "还没有备份。第一次替换前会自动创建一份。",
            "No backups yet. One is created before the first write.",
        )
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
        match self.language {
            Language::Chinese => {
                format!("{label} 已换回备份里的配置。客户端开着的话，重新打开后生效。")
            }
            Language::English => format!(
                "{label} uses the backed-up configuration again. Reopen the client if it is running."
            ),
        }
    }

    pub fn backup_restore_failed(self, label: &str, issue: &Issue) -> String {
        let error = self.error(issue).combined();
        match self.language {
            Language::Chinese => format!("{label} 的备份没有还原。{error}"),
            Language::English => format!("The backup for {label} was not restored. {error}"),
        }
    }

    pub fn backup_restore_nothing(self, label: &str) -> String {
        match self.language {
            Language::Chinese => format!("{label} 没有可以还原的改动。"),
            Language::English => format!("There was nothing to restore for {label}."),
        }
    }

    pub fn backup_refresh_failed(self, issue: &Issue) -> String {
        let error = self.error(issue).combined();
        match self.language {
            Language::Chinese => format!("没能刷新备份列表。{error}"),
            Language::English => format!("The backup list could not be refreshed. {error}"),
        }
    }

    // ---- errors ----------------------------------------------------------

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
        use alloto_core::setup::IssueReason;
        match issue.reason {
            Some(IssueReason::AntigravityAdminSettings) => return ErrorText {
                title: self.text("Antigravity 由管理员配置", "Antigravity is managed by an administrator").to_owned(),
                guidance: self.antigravity_admin_conflict().to_owned(),
                original: None,
            },
            Some(IssueReason::AntigravityGatewayCredentials) => return ErrorText {
                title: self.text(
                    "无法确认 Antigravity 网关和密钥匹配",
                    "Antigravity's gateway and key could not be verified as a pair",
                ).to_owned(),
                guidance: self.text(
                    "本次没有改动。请恢复配置中密钥原来对应的网关，或检查 AGY_LLM_GATEWAY_URL 和 AGY_LLM_GATEWAY_API_KEY：清除覆盖，或为指定网关提供对应的密钥后重试。",
                    "Nothing was modified. Restore the gateway that belongs to the configured key, or check AGY_LLM_GATEWAY_URL and AGY_LLM_GATEWAY_API_KEY: clear the overrides or supply a matching pair, then retry.",
                ).to_owned(),
                original: None,
            },
            _ => {}
        }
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
                    guidance: "上次写入未完成；先在「设置」里还原备份，再重试。".to_owned(),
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
            assert_eq!(
                copy.row_state_for(client("cherry-studio"), RowState::NeedsConfirmation),
                Some(copy.cherry_studio_waiting_for_key())
            );
            assert_ne!(
                copy.cherry_studio_before_add(),
                copy.cherry_studio_after_add()
            );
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
