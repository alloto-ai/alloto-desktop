//! `alloto-desktop configure|undo`: setup writes are not available in this build.
//!
//! The arguments are parsed only so both a valid and an invalid request produce
//! one schema-v1 JSON report and a nonzero exit status. Setup writes stay
//! disabled until two independent results exist: the setup core is shown not to
//! mutate the host's real configuration, and recovery is owner-only. There is
//! deliberately no flag, environment variable, build feature or argument that
//! enables writes.
//!
//! While writes are disabled this command never reads standard input, opens a
//! client configuration file, starts a client, or touches the network. It also
//! never reports a configured row, so a valid request cannot look like a
//! successful setup.

use std::ffi::OsString;

use alloto_core::setup::{ErrorCode, Issue, Report};

use crate::cli::{self, Command};

const WRITES_DISABLED: &str =
    "Setup writes are disabled in this build; no configuration was read or changed.";

/// Whether this build may perform setup writes.
///
/// A compile-time constant rather than a runtime setting: no argument,
/// environment variable or user preference can turn it on. Turning writes on
/// requires a reviewed source change that also lands the isolation and
/// owner-only recovery evidence.
const SETUP_WRITES_AVAILABLE: bool = false;

/// Flipping the constant without replacing the disabled route would silently
/// change the contract, so it fails to compile instead.
const _: () = assert!(!SETUP_WRITES_AVAILABLE);

/// Run `configure` or `undo` with the arguments after the executable name.
pub fn run(args: &[OsString]) -> i32 {
    emit(report(args))
}

fn report(args: &[OsString]) -> Report {
    match cli::parse(args) {
        Ok(command) => unavailable(&command),
        Err(error) => Report::failed(
            error.command(),
            Issue::new(ErrorCode::InvalidConfig, error.message()),
        ),
    }
}

/// The only route a parsed write request can take in this build.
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
    use super::{SETUP_WRITES_AVAILABLE, report};
    use alloto_core::setup::ErrorCode;
    use std::ffi::OsString;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn writes_have_no_runtime_switch() {
        assert!(!SETUP_WRITES_AVAILABLE);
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
}
