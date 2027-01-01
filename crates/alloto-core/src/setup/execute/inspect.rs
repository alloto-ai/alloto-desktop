//! Local connection evidence. No request, login, client process or shell.
//! The only names that can cross this boundary are literals in this module.

use super::*;
use crate::setup::jsonc::{Doc, Kind};
use crate::setup::types::Endpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigStatus {
    Alloto,
    Other,
    Missing,
    Invalid,
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginStatus {
    NotChecked,
    Changed,
    FileMissing,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideSource {
    Shell,
    UserEnvironment,
    SystemEnvironment,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingOverride {
    pub source: OverrideSource,
    pub name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCheck {
    pub config: ConfigStatus,
    pub menu_broken: bool,
    pub config_changed: bool,
    pub login: LoginStatus,
    pub overrides: Vec<SettingOverride>,
    pub incomplete: bool,
}

impl ConnectionCheck {
    fn note(&mut self, source: OverrideSource, name: &'static str) {
        let setting = SettingOverride { source, name };
        if !self.overrides.contains(&setting) {
            self.overrides.push(setting);
        }
    }

    fn config_status(&mut self, context: &TargetContext) -> Result<ConfigStatus, Issue> {
        let path = adapters::config_path(context)
            .ok_or_else(|| Issue::code(ErrorCode::UnsupportedReplace))?;
        let Some(bytes) = fsops::read_optional(&path)? else {
            return Ok(ConfigStatus::Missing);
        };
        let text = adapters::decode_text_without_bom(&bytes)?;
        let alloto = if context.client.as_str() == "claude-code" {
            let doc = Doc::parse(&text).map_err(|_| Issue::code(ErrorCode::InvalidConfig))?;
            if !matches!(doc.get(&[]).map(|node| &node.kind), Some(Kind::Object(_)))
                || doc
                    .get(&["env"])
                    .is_some_and(|env| !matches!(env.kind, Kind::Object(_)))
            {
                return Ok(ConfigStatus::Invalid);
            }
            for &name in CLAUDE_CLIENT_OVERRIDES {
                if doc.get(&["env", name]).is_some() {
                    self.note(OverrideSource::Client, name);
                }
            }
            doc.get_str(&["env", "ANTHROPIC_BASE_URL"]) == Some(Endpoint::PRODUCTION)
        } else {
            let document = adapters::parse_codex_config(&text, &path)?;
            if adapters::check_codex_profile(&document, &path).is_err() {
                self.note(OverrideSource::Client, "profile");
            }
            self.menu_broken = adapters::codex_menu_broken(context, &document);
            // Current Codex writes leave the user's ChatGPT sign-in alone.
            // Its absence cannot be inferred from the legacy setup record.
            // Inspect only metadata. A file does not prove a valid session.
            if document
                .get("model_provider")
                .and_then(|item| item.as_str())
                == Some(adapters::CODEX_PROVIDER)
                && adapters::toml_item(&document, "model_providers.alloto.requires_openai_auth")
                    .and_then(|item| item.as_bool())
                    == Some(true)
                && let Some(path) = adapters::credential_path(context)
            {
                self.login = match std::fs::symlink_metadata(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        LoginStatus::FileMissing
                    }
                    Ok(meta) if meta.is_file() => LoginStatus::Unverified,
                    _ => {
                        self.incomplete = true;
                        LoginStatus::Unverified
                    }
                };
            }
            adapters::codex_points_at_alloto(&document)
        };
        Ok(if alloto {
            ConfigStatus::Alloto
        } else {
            ConfigStatus::Other
        })
    }
}

/// Inspect this exact native target only. WSL must never fall back to the
/// Windows user's settings or start a distribution to answer this question.
pub fn inspect_connection(target: &Target) -> Result<ConnectionCheck, ErrorCode> {
    if target.scope != Scope::Native || !matches!(target.client.as_str(), "claude-code" | "codex") {
        return Err(ErrorCode::UnsupportedReplace);
    }
    let context = inspection_context(target).map_err(|issue| issue.code)?;
    Ok(inspect_in(&context))
}

pub(super) fn inspect_in(context: &TargetContext) -> ConnectionCheck {
    let mut check = ConnectionCheck {
        config: ConfigStatus::Unreadable,
        menu_broken: false,
        config_changed: false,
        login: LoginStatus::NotChecked,
        overrides: Vec::new(),
        incomplete: false,
    };
    check.config = match check.config_status(context) {
        Ok(status) => status,
        Err(issue) if issue.code == ErrorCode::InvalidConfig => ConfigStatus::Invalid,
        Err(_) => ConfigStatus::Unreadable,
    };
    let store = Store::for_context(context);
    match store.load_record(&context.key()) {
        Ok(Some(record))
            if record.is_applied() && store.validate_record(context, &record).is_ok() =>
        {
            for file in &record.files {
                if file.credential {
                    if credential_state(file) != CredentialState::Ours
                        && check.login != LoginStatus::FileMissing
                    {
                        check.login = LoginStatus::Changed;
                    }
                } else {
                    match fsops::file_hash(&file.path()) {
                        Ok(hash) => check.config_changed |= hash != file.after(),
                        Err(_) => check.incomplete = true,
                    }
                }
            }
        }
        Ok(None) => {}
        _ => check.incomplete = true,
    }
    let names = if context.client.as_str() == "claude-code" {
        CLAUDE_NAMES
    } else {
        CODEX_NAMES
    };
    if context.platform == Platform::Windows {
        #[cfg(windows)]
        if !context.hosted {
            inspect_registry(names, &mut check);
        } else {
            check.incomplete = true;
        }
    } else {
        inspect_shell(&context.home, names, &mut check);
    }
    check
}

const CLAUDE_CLIENT_OVERRIDES: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
];
const CLAUDE_NAMES: &[&str] = &[
    "CLAUDE_CONFIG_DIR",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
];
const CODEX_NAMES: &[&str] = &[
    "CODEX_HOME",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
];

/// Look for simple persisted assignments, never inherited process variables.
/// A line is a possible override only. No evaluation or expansion is attempted.
fn assignment(line: &str) -> Option<&str> {
    let mut words = line.split_ascii_whitespace();
    let mut first = words.next()?;
    match first {
        "export" | "typeset" | "declare" | "set" => {
            let name = words.find(|word| !word.starts_with('-'))?;
            if first == "set" {
                return words.next().map(|_| name);
            }
            first = name;
        }
        _ => {}
    }
    first.split_once('=').map(|(name, _)| name)
}

fn inspect_shell(home: &Path, names: &[&'static str], check: &mut ConnectionCheck) {
    for file in [
        ".zshenv",
        ".zprofile",
        ".zshrc",
        ".zlogin",
        ".profile",
        ".bash_profile",
        ".bash_login",
        ".bashrc",
        ".config/fish/config.fish",
    ] {
        let path = home.join(file);
        let Ok(Some(bytes)) = fsops::read_optional(&path).map_err(|_| check.incomplete = true)
        else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            check.incomplete = true;
            continue;
        };
        for name in text.lines().filter_map(assignment) {
            if let Some(&known) = names.iter().find(|&&known| known == name) {
                check.note(OverrideSource::Shell, known);
            }
        }
    }
}

#[cfg(windows)]
fn inspect_registry(names: &[&'static str], check: &mut ConnectionCheck) {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        RegGetValueW,
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    for (hive, key, source) in [
        (
            HKEY_CURRENT_USER,
            "Environment",
            OverrideSource::UserEnvironment,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            OverrideSource::SystemEnvironment,
        ),
    ] {
        let key = wide(key);
        for &name in names {
            let mut size = 0;
            // Query presence only. Do not allocate a destination for the value.
            let result = unsafe {
                RegGetValueW(
                    hive,
                    key.as_ptr(),
                    wide(name).as_ptr(),
                    RRF_NOEXPAND | RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut size,
                )
            };
            match result {
                ERROR_SUCCESS => check.note(source, name),
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {}
                _ => check.incomplete = true,
            }
        }
    }
}
