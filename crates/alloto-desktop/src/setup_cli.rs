//! `alloto-desktop configure|undo`: the native setup CLI entry points.
//!
//! A parsed request maps onto the established setup-core types:
//!
//! * `configure --client ID [--wsl DISTRO] --key-stdin` reads the key from
//!   standard input (never from an argument), fetches the model catalog, and
//!   configures the one requested target.
//! * `undo --client ID [--wsl DISTRO]` selects that one target; `undo --all`
//!   selects every target Alloto recorded.
//!
//! Two independent gates keep setup writes off in every shipped build: the
//! compile-time constant below, and the matching gate inside
//! `alloto_core::setup`. Both must open together in a reviewed change that also
//! lands the isolation and owner-only recovery evidence. While either gate is
//! closed, this command never reads standard input, opens a client
//! configuration file, starts a client, or touches the network, and a valid
//! request can never look like a successful setup.

use std::ffi::OsString;
use std::io::Read as _;

use alloto_core::models;
use alloto_core::setup::{self, ApiKey, ErrorCode, Issue, Report, Selection, Target};

use crate::cli::{self, Command, ConfigureRequest, UndoRequest};

const WRITES_DISABLED: &str =
    "Setup writes are disabled in this build; no configuration was read or changed.";

/// Whether this build may perform setup writes.
///
/// A compile-time constant rather than a runtime setting: no argument,
/// environment variable or user preference can turn it on. Enabling writes is
/// a reviewed source change that opens this gate, the gate inside
/// `alloto_core::setup`, and the evidence together.
const SETUP_WRITES_AVAILABLE: bool = false;

/// Flipping the constant alone fails to compile, so the live route and its
/// evidence cannot silently change the contract without this guard moving too.
const _: () = assert!(!SETUP_WRITES_AVAILABLE);

/// Run `configure` or `undo` with the arguments after the executable name.
pub fn run(args: &[OsString]) -> i32 {
    emit(report(args))
}

fn report(args: &[OsString]) -> Report {
    match cli::parse(args) {
        Ok(command) => dispatch(&command),
        Err(error) => Report::failed(
            error.command(),
            Issue::new(ErrorCode::InvalidConfig, error.message()),
        ),
    }
}

/// The only route a parsed request takes: the disabled report, or, when the
/// compile-time gate is opened by a reviewed change, the live setup core.
fn dispatch(command: &Command) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return unavailable(command);
    }
    perform(command)
}

/// The live route to `alloto_core::setup::{configure, undo}`. It is statically
/// unreachable while either compile-time gate is closed.
fn perform(command: &Command) -> Report {
    match command {
        Command::Configure(request) => configure(request),
        Command::Undo(request) => undo(request),
    }
}

fn configure(request: &ConfigureRequest) -> Report {
    // Validation is pure and happens before the key is read or any file is
    // touched, so an impossible request never consumes a secret.
    let target = match target(&request.client, request.wsl.as_deref()) {
        Ok(target) => target,
        Err(issue) => return Report::failed("configure", issue),
    };
    let key = match read_key() {
        Ok(key) => key,
        Err(issue) => return Report::failed("configure", issue),
    };
    let catalog = match setup::fetch_models(&key) {
        Ok(catalog) => catalog,
        Err(issue) => return Report::failed("configure", issue),
    };
    setup::configure(&key, &catalog, std::slice::from_ref(&target))
}

fn undo(request: &UndoRequest) -> Report {
    let selection = match selection(request) {
        Ok(selection) => selection,
        Err(issue) => return Report::failed("undo", issue),
    };
    setup::undo(selection)
}

/// Read the key from standard input, the only acquisition path the CLI
/// contract offers. `ApiKey::parse` clears the buffer whether it accepts or
/// rejects the value.
fn read_key() -> Result<ApiKey, Issue> {
    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw).map_err(|_| {
        Issue::new(
            ErrorCode::PermissionDenied,
            "The API key could not be read from standard input.",
        )
    })?;
    ApiKey::parse(raw).map_err(setup_issue)
}

/// Widen a fixed, redacted model-client error onto the setup report's code
/// set, matching the mapping the setup core applies to `fetch_models`. The
/// message is already free of the key and transport bytes, so it is carried
/// as-is.
fn setup_issue(issue: models::Issue) -> Issue {
    let code = match issue.code {
        models::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
        models::ErrorCode::Network => ErrorCode::Network,
        models::ErrorCode::NoModels => ErrorCode::NoModels,
        models::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
    };
    Issue::new(code, issue.message)
}

/// Map one parsed request onto a core target. The core validates the client id
/// and the WSL distribution before any filesystem access and never echoes a
/// rejected value.
fn target(client: &str, wsl: Option<&str>) -> Result<Target, Issue> {
    match wsl {
        Some(distro) => Target::wsl(client, distro),
        None => Target::native(client),
    }
}

/// `undo --all` stays one whole selection; `undo --client` is exactly one
/// explicit target, the same scope shape `status` reports rows in.
fn selection(request: &UndoRequest) -> Result<Selection, Issue> {
    match request {
        UndoRequest::All => Ok(Selection::All),
        UndoRequest::Client { client, wsl } => {
            Ok(Selection::Targets(vec![target(client, wsl.as_deref())?]))
        }
    }
}

/// The only route a parsed write request can take while writes are disabled.
fn unavailable(command: &Command) -> Report {
    let command = match command {
        Command::Configure(_) => "configure",
        Command::Undo(_) => "undo",
    };
    Report::failed(
        command,
        Issue::new(ErrorCode::PermissionDenied, WRITES_DISABLED),
    )
}

fn emit(report: Report) -> i32 {
    let code = report.exit_code();
    match serde_json::to_string(&report) {
        Ok(json) => {
            println!("{json}");
            code
        }
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::{report, selection, target};
    use crate::cli::UndoRequest;
    use alloto_core::setup::{ErrorCode, Selection, Target};
    use std::ffi::OsString;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_valid_configure_request_fails_without_reporting_success() {
        let report = report(&args(&[
            "configure",
            "--client",
            "claude-code",
            "--key-stdin",
        ]));

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.command, "configure");
        assert!(report.results.is_empty(), "no row may claim success");
        assert_eq!(report.exit_code(), 1);

        let issue = report
            .error
            .as_ref()
            .expect("the disabled guard reports an issue");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert_eq!(issue.message, super::WRITES_DISABLED);

        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains("claude-code"));
    }

    #[test]
    fn a_valid_undo_request_fails_without_reporting_success() {
        let report = report(&args(&["undo", "--all"]));

        assert_eq!(report.command, "undo");
        assert!(report.results.is_empty());
        assert_eq!(report.exit_code(), 1);
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("the disabled guard reports an issue")
                .code,
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn an_invalid_request_also_produces_one_redacted_failure() {
        let secret = "sk-not-a-real-key";
        let report = report(&args(&[
            "configure",
            "--client",
            "claude-code",
            "--key",
            secret,
            "--key-stdin",
        ]));

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.command, "configure");
        assert!(report.results.is_empty());
        assert_eq!(report.exit_code(), 1);
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("a parser issue is reported")
                .code,
            ErrorCode::InvalidConfig
        );

        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains(secret));
        assert!(!json.contains("claude-code"));
    }

    #[test]
    fn a_non_unicode_argument_cannot_be_echoed() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;

            let report = report(&[
                OsString::from("configure"),
                OsString::from("--client"),
                OsString::from_vec(vec![b'x', 0xff, b'y']),
                OsString::from("--key-stdin"),
            ]);

            assert_eq!(report.command, "configure");
            assert_eq!(report.exit_code(), 1);
            let json = serde_json::to_string(&report).expect("report serializes");
            assert!(!json.contains('\u{FFFD}'));
        }
    }

    #[test]
    fn configure_routes_to_one_native_target() {
        assert_eq!(
            target("claude-code", None).expect("valid target"),
            Target::native("claude-code").expect("registered client")
        );
        assert_eq!(
            target("codex", None).expect("valid target"),
            Target::native("codex").expect("registered client")
        );
    }

    #[test]
    fn configure_routes_to_one_wsl_target() {
        assert_eq!(
            target("codex", Some("Ubuntu")).expect("valid target"),
            Target::wsl("codex", "Ubuntu").expect("valid target")
        );
    }

    #[test]
    fn undo_all_routes_to_the_whole_selection() {
        assert_eq!(
            selection(&UndoRequest::All).expect("valid selection"),
            Selection::All
        );
    }

    #[test]
    fn undo_one_routes_to_exactly_one_target() {
        assert_eq!(
            selection(&UndoRequest::Client {
                client: "claude-code".to_owned(),
                wsl: None,
            })
            .expect("valid selection"),
            Selection::Targets(vec![
                Target::native("claude-code").expect("registered client")
            ])
        );
        assert_eq!(
            selection(&UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            })
            .expect("valid selection"),
            Selection::Targets(vec![Target::wsl("codex", "Ubuntu").expect("valid target")])
        );
    }

    #[test]
    fn an_unknown_client_is_rejected_without_echo() {
        let issue = target("not-a-client", None).expect_err("client must be registered");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.message, "Unknown client id.");
        assert!(!format!("{issue:?}").contains("not-a-client"));
    }

    #[test]
    fn an_unsafe_wsl_distribution_is_rejected_without_echo() {
        let issue = target("codex", Some("../escape")).expect_err("distro must be one component");
        assert_eq!(issue.code, ErrorCode::UnsafePath);
        assert!(!format!("{issue:?}").contains("../escape"));
    }

    #[test]
    fn a_disabled_request_does_not_run_target_validation() {
        // The gate must answer before any mapping, so an unrecognised client
        // cannot turn the disabled report into a validation report and reveal
        // whether a value would be accepted.
        let report = report(&args(&[
            "configure",
            "--client",
            "not-a-client",
            "--key-stdin",
        ]));

        let issue = report
            .error
            .as_ref()
            .expect("the disabled guard reports an issue");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert_eq!(issue.message, super::WRITES_DISABLED);
        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains("not-a-client"));
    }
}
