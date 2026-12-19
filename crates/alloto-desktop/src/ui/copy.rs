//! Bilingual copy for the D2 trial UI.
//!
//! Rules from the milestone brief that are encoded here:
//!
//! * The language follows the operating system by default and can be pinned to
//!   Chinese or English in Settings.
//! * In the Chinese UI, English button names keep the English word and append
//!   the Chinese meaning in full-width parentheses, for example
//!   `Continue（继续）`. Product names and code identifiers are never suffixed.
//! * A known error is explained in the UI language only. Only an unknown error
//!   keeps its original text, prefixed with `未知错误：` in Chinese.
//! * Every error and every empty state carries a concrete next step.

use std::env;

use super::contract::{ClientId, ConfigureMethod, ErrorCode, Issue, Scope};
use super::model::Screen;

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

/// Resolve a POSIX locale tuple the same way the OS would for a desktop app.
///
/// `LC_ALL` wins over `LC_MESSAGES`, which wins over `LANG`. Anything that
/// starts with `zh` (for example `zh_CN.UTF-8` or `zh-Hans`) is Chinese;
/// everything else, including unset values, falls back to English.
pub fn detect_system_language_from_env(
    lang: Option<&str>,
    lc_all: Option<&str>,
    lc_messages: Option<&str>,
) -> Language {
    let selected = lc_all
        .filter(|value| !value.is_empty())
        .or_else(|| lc_messages.filter(|value| !value.is_empty()))
        .or_else(|| lang.filter(|value| !value.is_empty()));

    match selected {
        Some(value) if value.trim().to_ascii_lowercase().starts_with("zh") => Language::Chinese,
        _ => Language::English,
    }
}

/// Read the current process locale. Kept separate from the pure resolver so
/// tests never depend on the host's locale.
pub fn detect_system_language() -> Language {
    let lang = env::var("LANG").ok();
    let lc_all = env::var("LC_ALL").ok();
    let lc_messages = env::var("LC_MESSAGES").ok();
    detect_system_language_from_env(lang.as_deref(), lc_all.as_deref(), lc_messages.as_deref())
}

/// Every action label that is an English word in the source language.
///
/// The Chinese rendering appends the Chinese meaning in full-width
/// parentheses; product names are not routed through this enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonLabel {
    Continue,
    Configure,
    ConfigureSelected,
    Retry,
    Undo,
    UndoAll,
    Back,
    BackToResults,
    BackToClients,
    Copy,
    Refresh,
    Show,
    Hide,
    Expand,
    Collapse,
    Settings,
    SelectAll,
    Clear,
    ViewSteps,
    ChangeKey,
    UseDemoToken,
    OpenCherryStudio,
    RestartClaudeDesktop,
    SyncNow,
    CheckForUpdates,
    GetApiKey,
    Done,
    Close,
}

impl ButtonLabel {
    pub const fn english(self) -> &'static str {
        match self {
            Self::Continue => "Continue",
            Self::Configure => "Configure",
            Self::ConfigureSelected => "Configure selected",
            Self::Retry => "Retry",
            Self::Undo => "Undo",
            Self::UndoAll => "Undo all",
            Self::Back => "Back",
            Self::BackToResults => "Back to results",
            Self::BackToClients => "Back to clients",
            Self::Copy => "Copy",
            Self::Refresh => "Refresh",
            Self::Show => "Show",
            Self::Hide => "Hide",
            Self::Expand => "Expand",
            Self::Collapse => "Collapse",
            Self::Settings => "Settings",
            Self::SelectAll => "Select all",
            Self::Clear => "Clear",
            Self::ViewSteps => "View steps",
            Self::ChangeKey => "Change key",
            Self::UseDemoToken => "Use demo token",
            Self::OpenCherryStudio => "Open Cherry Studio",
            Self::RestartClaudeDesktop => "Restart Claude Desktop",
            Self::SyncNow => "Sync now",
            Self::CheckForUpdates => "Check for updates",
            Self::GetApiKey => "Get API key",
            Self::Done => "Done",
            Self::Close => "Close",
        }
    }

    pub const fn chinese(self) -> &'static str {
        match self {
            Self::Continue => "继续",
            Self::Configure => "配置",
            Self::ConfigureSelected => "配置选中的客户端",
            Self::Retry => "重试",
            Self::Undo => "撤销",
            Self::UndoAll => "全部撤销",
            Self::Back => "返回",
            Self::BackToResults => "返回结果",
            Self::BackToClients => "返回客户端",
            Self::Copy => "复制",
            Self::Refresh => "刷新",
            Self::Show => "显示",
            Self::Hide => "隐藏",
            Self::Expand => "展开",
            Self::Collapse => "收起",
            Self::Settings => "设置",
            Self::SelectAll => "全选",
            Self::Clear => "清除",
            Self::ViewSteps => "查看步骤",
            Self::ChangeKey => "更换 Key",
            Self::UseDemoToken => "使用演示 token",
            Self::OpenCherryStudio => "打开 Cherry Studio",
            Self::RestartClaudeDesktop => "重启 Claude 桌面端",
            Self::SyncNow => "立即同步",
            Self::CheckForUpdates => "检查更新",
            Self::GetApiKey => "获取 API Key",
            Self::Done => "完成",
            Self::Close => "关闭",
        }
    }

    pub fn text(self, language: Language) -> String {
        match language {
            Language::English => self.english().to_owned(),
            Language::Chinese => format!("{}（{}）", self.english(), self.chinese()),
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
}

impl Copy {
    pub fn new(language: Language) -> Self {
        Self { language }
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

    pub fn trial_badge(self) -> &'static str {
        self.text("界面试运行 · 假数据", "UI trial · fake data")
    }

    pub fn trial_note(self) -> &'static str {
        self.text(
            "视觉参考在当前账户下打不开，本界面按任务描述实现；截图保真度未核实。",
            "The visual reference is unavailable to this account, so this screen follows the written flow. Screenshot fidelity is unverified.",
        )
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
            Screen::Key => self.text("使用固定演示 token", "Use the fixed demo token"),
            Screen::Clients => self.text("选择要配置的客户端", "Choose clients to configure"),
            Screen::Results => self.text("配置结果（模拟）", "Configuration results (simulated)"),
            Screen::Steps => self.text(
                "Cursor 和 Cline 的手动配置预览",
                "Manual setup preview for Cursor and Cline",
            ),
            Screen::Settings => self.text("设置", "Settings"),
        }
    }

    pub fn screen_subtitle(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text(
                "本预览只使用固定演示 token，不读取真实 Key，也不访问网络。真实 Key 输入是后续集成。",
                "This preview uses a fixed demo token only. It does not read a real key or use the network. Real key input is a later integration.",
            ),
            Screen::Clients => self.text(
                "默认只显示已安装的客户端；未安装的收成一行，展开后可以看到完整名单。",
                "Only installed clients are shown by default; uninstalled ones are collapsed into one row you can expand.",
            ),
            Screen::Results => self.text(
                "以下是模拟结果，不会写入任何客户端、不会联网。需要重启或手动确认的客户端只记录提示。",
                "The results below are simulated: nothing is written to a client and no network is used. Restart and confirmation actions only record a notice.",
            ),
            Screen::Steps => self.text(
                "以下步骤和值都是固定演示数据；Base URL 指向不可解析的 example.invalid，不会写入客户端，也不会发起真实请求。",
                "The steps and values below are fixed demo data; the Base URL points at the non-resolving example.invalid domain. Nothing is written and no real request is made.",
            ),
            Screen::Settings => self.text(
                "Key、模型同步、更新、备份、语言和关于。",
                "Key, model sync, updates, backups, language, and about.",
            ),
        }
    }

    pub fn screen_kicker(self, screen: Screen) -> &'static str {
        match screen {
            Screen::Key => self.text("第 1 步 / 共 4 步", "Step 1 of 4"),
            Screen::Clients => self.text("第 2 步 / 共 4 步", "Step 2 of 4"),
            Screen::Results => self.text("第 3 步 / 共 4 步", "Step 3 of 4"),
            Screen::Steps => self.text("第 4 步 / 共 4 步", "Step 4 of 4"),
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
                "Alloto 会打开对方应用，由你确认导入。",
                "Alloto opens the other app and you confirm the import.",
            ),
            ConfigureMethod::Steps => self.text(
                "Alloto 不写配置，只显示步骤和要填的值。",
                "Alloto does not write this client; it shows steps and values.",
            ),
        }
    }

    pub fn scope_label(self, scope: &Scope) -> String {
        match scope {
            Scope::Native => self.text("本机", "This device").to_owned(),
            Scope::Wsl { distro } => format!("WSL · {distro}"),
        }
    }

    pub fn scope_note(self, scope: &Scope) -> &'static str {
        match scope {
            Scope::Native => self.text(
                "写入当前系统的用户配置目录。",
                "Writes to the current system's user configuration directory.",
            ),
            Scope::Wsl { .. } => self.text(
                "通过 \\\\wsl.localhost 写入该发行版内的配置。",
                "Writes inside this distribution through \\\\wsl.localhost.",
            ),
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
        self.text("固定演示 token", "Fixed demo token")
    }

    pub fn key_label(self) -> &'static str {
        self.text("演示 token", "Demo token")
    }

    pub fn key_placeholder(self) -> &'static str {
        self.text("固定演示 token（只读）", "Fixed demo token (read-only)")
    }

    pub fn key_guidance(self) -> &'static str {
        self.text(
            "本预览不会读取系统剪贴板或真实 Key。点 Use demo token（使用演示 token）继续。",
            "This preview never reads the OS clipboard or a real key. Choose Use demo token to continue.",
        )
    }

    pub fn key_storage_note(self) -> &'static str {
        self.text(
            "本预览不读取系统剪贴板、不写系统钥匙串、不保存 token。正式版由 D1 凭据模块接入 macOS 钥匙串或 Windows 凭据管理器。",
            "This preview never reads the OS clipboard, writes the keychain, or saves the token. The production build will use the D1 credential module for the macOS Keychain or Windows Credential Manager.",
        )
    }

    pub fn footer_storage_note(self) -> &'static str {
        self.text(
            "演示模式 · 不读剪贴板、不保存 token",
            "Demo mode · no clipboard read, no token storage",
        )
    }

    pub fn key_validation_note(self) -> &'static str {
        self.text(
            "演示 token 只触发一次模拟模型请求；同一次会话里后续模拟配置复用已验证的模型清单。",
            "The demo token triggers one simulated model request; later simulated configuration in the same session reuses the validated catalog.",
        )
    }

    pub fn no_key_guidance(self) -> &'static str {
        self.text(
            "本预览还没有验证演示 token。点 Use demo token（使用演示 token）继续；真实 Key 输入会在后续集成里接入。",
            "This preview has not validated the demo token yet. Choose Use demo token to continue; real key input arrives in a later integration.",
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
            "这是固定的离线演示场景，不会真的联网。要看正常流程，请用 --scenario full 重新启动预览。",
            "This is a fixed offline simulation and uses no network. To see the normal flow, relaunch the preview with --scenario full.",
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
                    "这是固定的失效 token 演示，不会真的验证。要用演示 token 走正常流程，请用 --scenario full 重新启动预览。",
                    "This is a fixed invalid-token simulation and does not validate anything. To use the demo token in the normal flow, relaunch the preview with --scenario full.",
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
                    "这是固定的无模型演示，不会真的请求套餐。要用演示 token 走正常流程，请用 --scenario full 重新启动预览。",
                    "This is a fixed no-models simulation and does not query a plan. To use the demo token in the normal flow, relaunch the preview with --scenario full.",
                )
                .to_owned(),
            original: None,
        }
    }

    pub fn results_simulated_note(self) -> &'static str {
        self.text(
            "模拟结果：不会写入任何客户端、不会联网；Restart 和 Cherry Studio 只记录提示。",
            "Simulated results: nothing is written, no network is used, and Restart/Cherry Studio only record a notice.",
        )
    }

    pub fn clients_empty_title(self) -> &'static str {
        self.text("没有检测到已安装的客户端", "No installed clients detected")
    }

    pub fn clients_empty_guidance(self) -> &'static str {
        self.text(
            "先安装一个受支持的客户端，再点 Refresh（刷新）。安装检测会看应用目录、卸载注册表和 PATH，不只看配置文件。你也可以展开未安装列表查看支持范围。",
            "Install a supported client, then choose Refresh. Detection checks app folders, the uninstall registry, and PATH, not only configuration files. You can also expand the uninstalled list to see what is supported.",
        )
    }

    pub fn installed_heading(self) -> &'static str {
        self.text("已安装", "Installed")
    }

    pub fn uninstalled_heading(self) -> &'static str {
        self.text("未安装", "Not installed")
    }

    pub fn uninstalled_summary(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!("另有 {count} 个未安装的客户端"),
            Language::English => format!("{count} more clients are not installed"),
        }
    }

    pub fn uninstalled_disclosure(self, count: usize) -> String {
        match self.language {
            Language::Chinese => format!(
                "默认只显示已安装的客户端。这里还有 {count} 个未安装；安装后点 Refresh（刷新）重新检测。"
            ),
            Language::English => format!(
                "Only installed clients are shown by default. {count} more are not installed; install one and choose Refresh to detect it."
            ),
        }
    }

    pub fn not_installed_note(self) -> &'static str {
        self.text(
            "未检测到安装。配置文件可能还没生成，所以不能只看配置文件判断。",
            "Not installed. A configuration file may not exist yet, so detection cannot rely on configuration files alone.",
        )
    }

    pub fn installed_note(self) -> &'static str {
        self.text("已安装", "Installed")
    }

    pub fn configured_note(self) -> &'static str {
        self.text("已配置", "Configured")
    }

    pub fn wsl_heading(self) -> &'static str {
        self.text("WSL2 发行版", "WSL2 distributions")
    }

    pub fn wsl_note(self) -> &'static str {
        self.text(
            "勾选发行版会一并配置装在 WSL2 里的命令行工具。",
            "Selecting a distribution also configures the command-line tool installed inside WSL2.",
        )
    }

    pub fn selection_summary(self, selected: usize, installed: usize) -> String {
        match self.language {
            Language::Chinese => {
                format!("已选 {selected} 个写入目标 · 已安装 {installed} 个客户端")
            }
            Language::English => {
                format!("{selected} write targets selected · {installed} clients installed")
            }
        }
    }

    pub fn no_selection_guidance(self) -> &'static str {
        self.text(
            "还没有选择客户端。勾选至少一个客户端或 WSL 发行版，再点 Configure selected（配置选中的客户端）。",
            "Nothing selected. Tick at least one client or WSL distribution, then choose Configure selected.",
        )
    }

    pub fn results_empty_title(self) -> &'static str {
        self.text("还没有配置结果", "No results yet")
    }

    pub fn results_empty_guidance(self) -> &'static str {
        self.text(
            "先在客户端列表选择要配置的客户端，再点 Configure selected（配置选中的客户端）。",
            "Choose clients on the client list, then use Configure selected.",
        )
    }

    pub fn results_summary(self, configured: usize, failed: usize, manual: usize) -> String {
        match self.language {
            Language::Chinese => {
                format!("已完成 {configured} 项 · 失败 {failed} 项 · 需手动 {manual} 项")
            }
            Language::English => {
                format!("{configured} completed · {failed} failed · {manual} need manual steps")
            }
        }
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
                "已写入。点 Restart Claude Desktop（重启 Claude 桌面端），或手动退出再打开。",
                "Written. Choose Restart Claude Desktop, or quit and reopen it yourself.",
            )
            .to_owned(),
            OutcomeStatus::ManualSteps => self.text(
                "Alloto 没有写这个客户端。点 View steps（查看步骤）预览手动配置流程。",
                "Alloto did not write this client. Choose View steps to preview the manual setup workflow.",
            )
            .to_owned(),
            OutcomeStatus::AwaitingConfirmation => self.text(
                "Alloto 会打开 Cherry Studio，请在对方应用里确认导入。",
                "Alloto opens Cherry Studio; confirm the import in that app.",
            )
            .to_owned(),
            OutcomeStatus::Failed => outcome
                .issue
                .as_ref()
                .map(|issue| self.error(issue).combined())
                .unwrap_or_else(|| {
                    self.text(
                        "写入失败。检查文件后点 Retry（重试）。",
                        "Write failed. Check the file and choose Retry.",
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

    pub fn backups_heading(self) -> &'static str {
        self.text("备份（模拟）", "Backups (simulated)")
    }

    pub fn backup_empty(self) -> &'static str {
        self.text(
            "还没有备份。第一次写入前会自动创建一份。",
            "No backups yet. One is created before the first write.",
        )
    }

    pub fn undo_note(self) -> &'static str {
        self.text(
            "模拟撤销会恢复该客户端写入前的模拟备份；每家可以单独撤销，也可以全部撤销。全部撤销由 D1 按记录的更改执行，不只是当前显示的行。",
            "Simulated undo restores that client's simulated pre-write backup. You can undo one client or all of them. Undo all follows D1's recorded changes, not only the rendered rows.",
        )
    }

    pub fn restart_note(self) -> &'static str {
        self.text(
            "重启操作只在本预览里记录，不会真的启动或关闭应用。",
            "The restart action is recorded in this preview only; it does not launch or close the app.",
        )
    }

    pub fn cherry_note(self) -> &'static str {
        self.text(
            "本预览不会真的打开 Cherry Studio 或系统深链接。",
            "This preview does not open Cherry Studio or an OS deep link.",
        )
    }

    pub fn steps_intro(self) -> &'static str {
        self.text(
            "下面的值都是固定演示数据；Base URL 指向不可解析的 example.invalid，不会写入 Cursor 或 Cline。",
            "The values below are fixed demo data; the Base URL points at the non-resolving example.invalid domain. Nothing is written to Cursor or Cline.",
        )
    }

    pub fn steps_no_key(self) -> &'static str {
        self.text(
            "本预览还没有验证演示 token。先回到连接页点 Use demo token（使用演示 token），再查看步骤。",
            "This preview has not validated the demo token yet. Return to the connect screen and choose Use demo token first.",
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
                "Cursor 设置里的 Models（模型）页是手动配置的入口。",
                "In Cursor, manual setup is on the Models page in Settings.",
            ),
            self.text(
                "此流程涉及 OpenAI API Key、Override OpenAI Base URL（自定义地址）和模型名。",
                "This workflow uses OpenAI API Key, Override OpenAI Base URL, and a model name.",
            ),
            self.text(
                "仅供预览：请勿粘贴或保存这些演示值到实际的 Cursor 设置中。",
                "Preview only: do not paste or save these demo values in Cursor.",
            ),
        ]
    }

    pub fn cline_steps(self) -> [&'static str; 3] {
        [
            self.text(
                "此流程在 Cline 设置中使用 OpenAI Compatible 作为 API Provider。",
                "In Cline settings, this workflow uses OpenAI Compatible as the API Provider.",
            ),
            self.text(
                "该提供方的配置包括 Base URL、API Key 和模型名。",
                "This provider has fields for a Base URL, an API key, and a model name.",
            ),
            self.text(
                "仅供预览：请勿粘贴或保存这些演示值到实际的 Cline 设置中。Alloto 目前不会自动写入 Cline 的配置。",
                "Preview only: do not paste or save these demo values in Cline. Alloto does not write Cline configuration yet.",
            ),
        ]
    }

    pub fn settings_key_heading(self) -> &'static str {
        self.text("演示 token", "Demo token")
    }

    pub fn settings_key_present(self) -> &'static str {
        self.text(
            "本次会话已有一个验证过的演示 token（仅在内存中）。",
            "A validated demo token is present for this session (memory only).",
        )
    }

    pub fn settings_key_missing(self) -> &'static str {
        self.text(
            "本次会话还没有验证过演示 token。回到连接页使用演示 token。",
            "No validated demo token in this session. Return to the connect screen and use the demo token.",
        )
    }

    pub fn settings_sync_heading(self) -> &'static str {
        self.text("同步新模型", "Sync new models")
    }

    pub fn settings_sync_note(self) -> &'static str {
        self.text(
            "开启后，启动时重新获取模拟模型清单；清单仍只请求一次。",
            "When on, the simulated model list is refreshed at launch; it is still fetched only once per refresh.",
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
            "正式版通过更新服务检查签名更新；本预览不发请求。",
            "The production build checks signed updates through the update service; this preview makes no request.",
        )
    }

    pub fn update_state(self, state: &super::model::UpdateState) -> String {
        use super::model::UpdateState;
        match state {
            UpdateState::Idle => self.text("还没有检查。", "Not checked yet.").to_owned(),
            UpdateState::Checking => self.text("正在检查…", "Checking…").to_owned(),
            UpdateState::UpToDate => self
                .text(
                    "已是最新（开发预览）。",
                    "Up to date (development preview).",
                )
                .to_owned(),
            UpdateState::Available(version) => match self.language {
                Language::Chinese => format!("发现新版本 {version}；本预览不会下载。"),
                Language::English => {
                    format!("Version {version} is available; this preview will not download it.")
                }
            },
            UpdateState::Failed(issue) => self.error(issue).combined(),
        }
    }

    pub fn settings_backup_heading(self) -> &'static str {
        self.text("备份（模拟）", "Backups (simulated)")
    }

    pub fn settings_language_heading(self) -> &'static str {
        self.text("语言", "Language")
    }

    pub fn language_setting_label(self, setting: LanguageSetting) -> &'static str {
        match setting {
            LanguageSetting::System => self.text("System（跟随系统）", "System"),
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
        "0.1.0-d2-preview"
    }

    pub fn about_lines(self) -> [&'static str; 3] {
        [
            self.text(
                "D2 界面试运行：只使用假数据，不写用户配置、不联网、不碰钥匙串。",
                "D2 UI trial: fake data only; no user configuration, network, or keychain access.",
            ),
            self.text(
                "GPUI 固定在上游提交 531fd5d；最低系统 macOS 12 / Windows 10 1903。",
                "GPUI is pinned to upstream commit 531fd5d; minimum systems are macOS 12 / Windows 10 1903.",
            ),
            self.text(
                "正式版会复用 cc-switch 和 magpie 的 MIT 代码并保留版权声明。",
                "The production build will reuse MIT-licensed cc-switch and magpie code with notices preserved.",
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
                    guidance: "演示 token 无效。点 Use demo token（使用演示 token）重新验证。".to_owned(),
                    original: None,
                },
                ErrorCode::Network => ErrorText {
                    title: "网络不通".to_owned(),
                    guidance: "检查网络或代理后重试；本预览可用 --scenario full 查看正常流程。".to_owned(),
                    original: None,
                },
                ErrorCode::NoModels => ErrorText {
                    title: "套餐里没有可用模型".to_owned(),
                    guidance: "确认套餐含模型后重试；本预览可用 --scenario full 跳过这个模拟失败。".to_owned(),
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
                    guidance: "The demo token is invalid. Choose Use demo token to validate again."
                        .to_owned(),
                    original: None,
                },
                ErrorCode::Network => ErrorText {
                    title: "No network".to_owned(),
                    guidance:
                        "Check the connection or proxy and retry; in this preview, --scenario full shows the normal flow."
                            .to_owned(),
                    original: None,
                },
                ErrorCode::NoModels => ErrorText {
                    title: "The plan has no available models".to_owned(),
                    guidance:
                        "Confirm the plan has models and retry; in this preview, --scenario full bypasses this simulated failure."
                            .to_owned(),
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
