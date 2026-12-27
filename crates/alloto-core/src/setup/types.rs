//! Public data types for the setup core.
//!
//! Nothing in this module ever serializes an API key. `ApiKey` deliberately
//! does not implement `Serialize`, and its `Debug` output is redacted.

use std::fmt;

use serde::Serialize;

use crate::CLIENTS;

// The setup core and the window share one read-only model transport. Re-export
// its public types so the setup surface keeps its established paths
// (`setup::ApiKey`, `setup::Catalog`, ...) without a second client or binding.
pub use crate::models::{ApiKey, Catalog, Endpoint, Model};

/// Current JSON schema version of the command-line report.
pub const SCHEMA_VERSION: u32 = 1;

/// Stable error codes shared by the CLI and GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidKey,
    Network,
    NoModels,
    InvalidConfig,
    FileBusy,
    PermissionDenied,
    Conflict,
    UnsafePath,
    UnsupportedReplace,
    RecoveryRequired,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidKey => "invalid_key",
            Self::Network => "network",
            Self::NoModels => "no_models",
            Self::InvalidConfig => "invalid_config",
            Self::FileBusy => "file_busy",
            Self::PermissionDenied => "permission_denied",
            Self::Conflict => "conflict",
            Self::UnsafePath => "unsafe_path",
            Self::UnsupportedReplace => "unsupported_replace",
            Self::RecoveryRequired => "recovery_required",
        }
    }
}

/// In-process detail for localizing a conflict without inspecting its message or path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueReason {
    CherryLayout,
    CherryConflict,
    CherryRunning,
    CherryCommitted,
    AntigravityAdminSettings,
    AntigravityUndoLegacy,
    AntigravityGatewayCredentials,
    /// ZCode has not created its data folder yet; open it once and retry.
    ZcodeDataDirectoryMissing,
    /// ZCode's undo target moved or its Alloto entry was edited.
    ZcodeUndoEntryConflict,
    /// A provider rule for Alloto exists but Alloto did not write it.
    ZcodeExistingProviderConflict,
}

/// A safe, serializable error. It never carries the key or file contents.
#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip)]
    pub reason: Option<IssueReason>,
}

impl Issue {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            path: None,
            line: None,
            reason: None,
        }
    }

    pub fn at_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn at_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    pub(crate) fn with_reason(mut self, reason: IssueReason) -> Self {
        self.reason = Some(reason);
        self
    }

    pub fn code(code: ErrorCode) -> Self {
        Self::new(code, default_message(code))
    }

    pub(crate) fn io(path: &std::path::Path, error: &std::io::Error) -> Self {
        let code = match error.kind() {
            std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            std::io::ErrorKind::WouldBlock => ErrorCode::FileBusy,
            _ => ErrorCode::PermissionDenied,
        };
        Self::new(code, error.to_string()).at_path(path.display().to_string())
    }

    /// Map a fixed, redacted transport error from the shared read-only model
    /// client onto the setup core's wider error surface. The message is already
    /// free of the key, endpoint, and response bytes, so it is carried as-is.
    pub(crate) fn from_models(issue: crate::models::Issue) -> Self {
        let code = match issue.code {
            crate::models::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
            crate::models::ErrorCode::Network => ErrorCode::Network,
            crate::models::ErrorCode::NoModels => ErrorCode::NoModels,
            crate::models::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
        };
        Self::new(code, issue.message)
    }
}

fn default_message(code: ErrorCode) -> String {
    match code {
        ErrorCode::InvalidKey => "The API key was rejected.",
        ErrorCode::Network => "The model list could not be reached.",
        ErrorCode::NoModels => "The account has no available models.",
        ErrorCode::InvalidConfig => "An existing configuration file is not valid.",
        ErrorCode::FileBusy => "A configuration file is being changed by another process.",
        ErrorCode::PermissionDenied => "A file or directory could not be read or written.",
        ErrorCode::Conflict => "The configuration changed after Alloto wrote it.",
        ErrorCode::UnsafePath => "The target path is not safe to write.",
        ErrorCode::UnsupportedReplace => "The platform cannot replace this file atomically.",
        ErrorCode::RecoveryRequired => "A previous write did not finish and needs review.",
    }
    .to_owned()
}

/// A client selected from the D0 registry. The string is always one of the
/// registered D0 ids.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ClientId(String);

impl ClientId {
    pub fn parse(value: &str) -> Result<Self, Issue> {
        if CLIENTS.iter().any(|client| client.id == value) {
            Ok(Self(value.to_owned()))
        } else {
            // The rejected value is deliberately not echoed: command-line
            // arguments must never come back verbatim in a report.
            Err(Issue::new(ErrorCode::InvalidConfig, "Unknown client id."))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn display_name(&self) -> &'static str {
        CLIENTS
            .iter()
            .find(|client| client.id == self.0)
            .map(|client| client.display_name)
            .unwrap_or("Unknown client")
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Where a client lives. WSL scopes parse and validate their distribution
/// name, but this batch resolves them only to a structured
/// `unsupported_replace` error; there is no native fallback.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    Native,
    Wsl { distro: String },
}

impl Scope {
    pub fn native() -> Self {
        Self::Native
    }

    /// Validate a WSL distribution name before any filesystem access, so an
    /// argument can never be echoed or used as a path. The name must be a
    /// single path component: no separators, no `..`, no control characters,
    /// and no leading dash.
    pub fn wsl(distro: impl Into<String>) -> Result<Self, Issue> {
        let distro = distro.into();
        let valid = !distro.is_empty()
            && distro.len() <= 64
            && !distro.starts_with('-')
            && distro
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
            && distro != "."
            && distro != "..";
        if !valid {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL distribution name is not valid.",
            ));
        }
        Ok(Self::Wsl { distro })
    }

    pub fn as_string(&self) -> String {
        match self {
            Self::Native => "native".to_owned(),
            Self::Wsl { distro } => format!("wsl:{distro}"),
        }
    }

    pub fn distro(&self) -> Option<&str> {
        match self {
            Self::Native => None,
            Self::Wsl { distro } => Some(distro),
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.as_string())
    }
}

/// One concrete client + scope to configure or undo.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub client: ClientId,
    pub scope: Scope,
}

impl Target {
    pub fn new(client: ClientId, scope: Scope) -> Self {
        Self { client, scope }
    }

    pub fn native(client: impl AsRef<str>) -> Result<Self, Issue> {
        Ok(Self::new(ClientId::parse(client.as_ref())?, Scope::Native))
    }

    pub fn wsl(client: impl AsRef<str>, distro: impl Into<String>) -> Result<Self, Issue> {
        Ok(Self::new(
            ClientId::parse(client.as_ref())?,
            Scope::wsl(distro)?,
        ))
    }
}

/// Undo input: explicit targets, or every target recorded by this app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    Targets(Vec<Target>),
    All,
}

/// An immutable reference to one exact applied backup record.
///
/// The mutation id names one recorded generation, and the target names the
/// exact client + scope. A request is accepted only while that same record is
/// still the current applied one; a later generation at the same client is a
/// different backup and must never be substituted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BackupRef {
    pub mutation_id: String,
    pub target: Target,
}

/// One currently eligible applied backup, safe to display before a restore.
///
/// `created_at` is the record's Unix nanosecond timestamp. `path` names the
/// immutable baseline (or the managed file when the client file did not exist
/// before Alloto wrote it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibleBackup {
    pub mutation_id: String,
    pub client_id: String,
    pub scope: String,
    pub path: String,
    pub created_at: u128,
}

impl EligibleBackup {
    pub fn reference(&self) -> Result<BackupRef, Issue> {
        let client = ClientId::parse(&self.client_id)?;
        let scope = match self.scope.strip_prefix("wsl:") {
            Some(distro) if !distro.is_empty() => Scope::Wsl {
                distro: distro.to_owned(),
            },
            Some(_) => return Err(Issue::code(ErrorCode::UnsafePath)),
            None => Scope::Native,
        };
        Ok(BackupRef {
            mutation_id: self.mutation_id.clone(),
            target: Target::new(client, scope),
        })
    }
}

/// A read-only inventory. Good entries are returned even when another record
/// could not be read or proved, so one damaged target cannot hide the rest.
#[derive(Debug, Clone, Default)]
pub struct BackupInventory {
    pub backups: Vec<EligibleBackup>,
    pub issues: Vec<Issue>,
}

/// How a client is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMode {
    /// Writes files; the client reads them without a restart.
    Automatic,
    /// Writes files and then needs a restart.
    RestartRequired,
    /// The user must confirm inside the client.
    ConfirmInClient,
    /// Alloto only shows the steps and values.
    ManualSteps,
}

/// Safe next actions shown to the user. No free-form text or secret values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    Restart,
    ConfirmInClient,
    ManualSteps,
}

/// Row state. `Configured` means Alloto's recorded files still match exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowState {
    Configured,
    NotInstalled,
    NotConfigured,
    NeedsRestart,
    ConfirmInClient,
    ManualSteps,
    Conflict,
    RecoveryRequired,
    Error,
}

/// One result row in the CLI/GUI report.
#[derive(Debug, Clone, Serialize)]
pub struct Row {
    pub client_id: String,
    pub scope: String,
    pub state: RowState,
    pub can_undo: bool,
    /// Set only after the journaled undo terminal verification and commit
    /// succeeded for this row. Never part of the CLI JSON schema.
    #[serde(skip)]
    pub undo_completed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<NextAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Issue>,
}

impl Row {
    pub fn new(client: &ClientId, scope: &Scope, state: RowState) -> Self {
        Self {
            client_id: client.as_str().to_owned(),
            scope: scope.as_string(),
            state,
            can_undo: false,
            undo_completed: false,
            next_action: None,
            error: None,
        }
    }

    pub fn with_action(mut self, action: NextAction) -> Self {
        self.next_action = Some(action);
        self
    }

    pub fn with_undo(mut self, can_undo: bool) -> Self {
        self.can_undo = can_undo;
        self
    }

    pub fn with_error(mut self, issue: Issue) -> Self {
        self.state = RowState::Error;
        self.error = Some(issue);
        self
    }
}

/// One JSON object for every command invocation.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub command: String,
    pub results: Vec<Row>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Issue>,
}

impl Report {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.into(),
            results: Vec::new(),
            error: None,
        }
    }

    pub fn with_results(command: impl Into<String>, results: Vec<Row>) -> Self {
        Self {
            results,
            ..Self::new(command)
        }
    }

    pub fn failed(command: impl Into<String>, issue: Issue) -> Self {
        Self {
            error: Some(issue),
            ..Self::new(command)
        }
    }

    /// The process exit status for the CLI: success means no top-level error
    /// and no row error.
    pub fn exit_code(&self) -> i32 {
        if self.error.is_some()
            || self
                .results
                .iter()
                .any(|row| row.error.is_some() || matches!(row.state, RowState::Error))
        {
            1
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_unknown_client_without_echoing_the_value() {
        let error = ClientId::parse("not-a-client --secret").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(!error.message.contains("not-a-client"));
    }

    #[test]
    fn key_parsing_trims_and_rejects_unsafe_header_bytes() {
        assert!(ApiKey::parse("  sk-test  ").is_ok());
        assert_eq!(
            ApiKey::parse("   ").unwrap_err().code,
            crate::models::ErrorCode::InvalidKey
        );
        for bad in [
            "sk test",
            "sk\ttest",
            "sk\ntest",
            "sk\rtest",
            "sk-\u{7f}",
            "sk-\u{e9}",
            "sk-\u{4e2d}",
        ] {
            let error = ApiKey::parse(bad.to_owned()).unwrap_err();
            assert_eq!(
                error.code,
                crate::models::ErrorCode::InvalidKey,
                "accepted {bad:?}"
            );
            assert!(!error.message.contains(bad), "echoed the key");
        }
        let long = "a".repeat(513);
        assert_eq!(
            ApiKey::parse(long).unwrap_err().code,
            crate::models::ErrorCode::InvalidKey
        );
        assert_eq!(
            format!("{:?}", ApiKey::parse("sk-test").unwrap()),
            "ApiKey(<redacted>)"
        );
    }

    #[test]
    fn a_catalog_is_bound_to_the_key_that_fetched_it() {
        let first = ApiKey::parse("sk-first").unwrap();
        let second = ApiKey::parse("sk-second").unwrap();
        let catalog = Catalog::new(
            vec![Model {
                id: "m1".to_owned(),
                name: None,
            }],
            Endpoint::production(),
            &first,
        );
        assert!(catalog.belongs_to(&first));
        assert!(!catalog.belongs_to(&second));
        assert_eq!(format!("{catalog:?}"), "Catalog { models: 1, .. }");
    }

    #[test]
    fn wsl_names_are_a_single_safe_component() {
        assert!(Scope::wsl("Ubuntu-22.04").is_ok());
        for bad in ["", "-x", "..", "a/b", "a\\b", "a"] {
            if bad == "a" {
                assert!(Scope::wsl(bad).is_ok());
            } else {
                assert!(Scope::wsl(bad).is_err(), "accepted {bad:?}");
            }
        }
        assert!(Scope::wsl("x\ny").is_err());
    }

    #[test]
    fn row_json_keys_are_unchanged_by_the_completion_signal() {
        let mut row = Row::new(
            &ClientId::parse("claude-code").unwrap(),
            &Scope::Native,
            RowState::NotConfigured,
        );
        let before = serde_json::to_value(&row).unwrap();
        assert_eq!(
            before,
            serde_json::json!({
                "client_id": "claude-code",
                "scope": "native",
                "state": "not_configured",
                "can_undo": false,
            })
        );
        row.undo_completed = true;
        assert_eq!(serde_json::to_value(&row).unwrap(), before);
    }

    #[test]
    fn report_exit_code_is_nonzero_for_errors() {
        assert_eq!(Report::new("status").exit_code(), 0);
        let mut row = Row::new(
            &ClientId::parse("claude-code").unwrap(),
            &Scope::Native,
            RowState::NotConfigured,
        );
        assert_eq!(
            Report::with_results("status", vec![row.clone()]).exit_code(),
            0
        );
        row.error = Some(Issue::code(ErrorCode::Conflict));
        assert_eq!(Report::with_results("status", vec![row]).exit_code(), 1);
        assert_eq!(
            Report::failed("configure", Issue::code(ErrorCode::Network)).exit_code(),
            1
        );
    }
}
