//! `alloto-desktop status`: read-only install JSON report, no window.
//!
//! Detection covers application bundles, `PATH` command shims and VS Code
//! family extension directories on macOS/Linux, plus the Windows uninstall
//! registry, `PATH` and WSL2 distributions on Windows. `install::status` is the
//! cold CLI flavor: on Windows it completes one bounded WSL2 discovery cycle
//! (running list, then at most one probe per listed-running distribution) so a
//! cold invocation returns actual rows instead of an empty pre-refresh cache.
//! It probes only distributions a fresh running list names; a stopped
//! distribution is never started and only its retained last-known client ids
//! are shown. It never reads client configuration, starts a client or a
//! stopped distribution, touches the network, or writes to disk. Arguments are
//! only inspected for presence: rejected extras are never echoed, so a
//! non-Unicode argument cannot leak into the report.

use std::ffi::OsString;

use alloto_core::install::{ErrorCode, Issue, Report, status};

/// Run the status command with the arguments after `status`.
pub fn run(args: &[OsString]) -> i32 {
    let report = report_for_args(args);
    let code = report.exit_code();
    match report.to_json() {
        Ok(json) => {
            println!("{json}");
            code
        }
        Err(_) => 1,
    }
}

/// Build the report for the arguments after `status`. Extra arguments are
/// rejected without being echoed.
fn report_for_args(args: &[OsString]) -> Report {
    if args.is_empty() {
        status()
    } else {
        Report::failed(
            "status",
            Issue::new(ErrorCode::InvalidConfig, "status takes no arguments."),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_arguments_produce_the_fixture_free_error_envelope() {
        // No host facts are consulted, so this is deterministic on every
        // platform, including Windows.
        let report = report_for_args(&[OsString::from("unexpected")]);
        assert_eq!(report.exit_code(), 1);
        let json = report.to_json().expect("serialize");
        assert!(json.starts_with("{\"schema_version\":1,\"command\":\"status\""));
        assert!(json.contains("\"results\":[]"));
        assert!(json.contains("\"code\":\"invalid_config\""));
        assert!(!json.contains("unexpected"));
    }
}
