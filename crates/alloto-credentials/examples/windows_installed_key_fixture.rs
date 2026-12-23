//! Fixture-only helper for the hosted Windows installed-key startup trial.
//!
//! This is a nondefault example: product builds never compile or ship it. It
//! uses the real [`CredentialStore::native`] fixed product target
//! (`ai.alloto.desktop/api-key`) and nothing else, so the trial can seed and
//! clean up one per-run synthetic key A at the actual product entry.
//!
//! It refuses unless every hosted lane marker, the exact dispatch branch and
//! workflow, the explicit fixture opt-in, and positive run/attempt markers
//! match. The synthetic key A is derived from the run markers and never
//! printed. Only typed outcomes go to stdout or stderr.
//!
//! Rules enforced by the helper itself:
//!
//! * `preflight` succeeds only when the fixed product target is missing;
//! * `seed` requires the target to be missing before writing A, then verifies
//!   the read-back equals A;
//! * `verify-a` reports a match only when the stored value is exactly A;
//! * `delete-if-a` reads the stored value first and deletes only when it is
//!   exactly A; any other stored value is left untouched and refused.

use std::env;
use std::process::ExitCode;

use alloto_credentials::{
    ApiKey, CredentialError, CredentialStatus, CredentialStore, KeyIssue, ReadOutcome,
    RemoveOutcome,
};

const REPOSITORY: &str = "alloto-ai/alloto-desktop";
const WORKFLOW_NAME: &str = "desktop-packaging-prototype";
const DISPATCH_REF: &str = "refs/heads/desktop-verify/windows-installed-key-startup";
const WORKFLOW_REF: &str = "alloto-ai/alloto-desktop/.github/workflows/desktop-packaging-prototype.yml@refs/heads/desktop-verify/windows-installed-key-startup";
const FIXTURE_OPT_IN_ENV: &str = "ALLOTO_INSTALLED_KEY_FIXTURE";
const SYNTHETIC_KEY_PREFIX: &str = "alloto-synthetic-windows-installed-key-startup-a-";

#[derive(Clone, Copy)]
enum Command {
    Preflight,
    Seed,
    VerifyA,
    DeleteIfA,
}

#[derive(Debug)]
enum Failure {
    Usage,
    Refused(&'static str),
    Outcome(&'static str),
    Credential(CredentialError),
}

struct Context {
    arch: &'static str,
    run_id: u64,
    attempt: u64,
}

fn compiled_runner_arch() -> Option<&'static str> {
    if cfg!(all(
        target_os = "windows",
        target_pointer_width = "64",
        target_arch = "x86_64"
    )) {
        Some("X64")
    } else {
        None
    }
}

fn exact_env(name: &str, expected: &str) -> bool {
    env::var(name).as_deref() == Ok(expected)
}

fn run_marker(name: &str) -> Option<u64> {
    let value = env::var(name).ok()?;
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 20
        || bytes[0] == b'0'
        || !bytes.iter().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse::<u64>().ok().filter(|marker| *marker > 0)
}

fn validate_context() -> Result<Context, Failure> {
    let Some(arch) = compiled_runner_arch() else {
        return Err(Failure::Refused("unsupported-platform"));
    };
    if !exact_env(FIXTURE_OPT_IN_ENV, "1")
        || !exact_env("GITHUB_ACTIONS", "true")
        || !exact_env("RUNNER_ENVIRONMENT", "github-hosted")
        || !exact_env("RUNNER_OS", "Windows")
        || !exact_env("RUNNER_ARCH", arch)
        || !exact_env("GITHUB_REPOSITORY", REPOSITORY)
        || !exact_env("GITHUB_EVENT_NAME", "workflow_dispatch")
        || !exact_env("GITHUB_REF", DISPATCH_REF)
        || !exact_env("GITHUB_WORKFLOW", WORKFLOW_NAME)
        || !exact_env("GITHUB_WORKFLOW_REF", WORKFLOW_REF)
        || !env::var_os("RUNNER_TEMP").is_some_and(|value| !value.is_empty())
        || env::var_os("TART_CI").is_some()
    {
        return Err(Failure::Refused("not-approved-hosted-windows-lane"));
    }

    let run_id = run_marker("GITHUB_RUN_ID").ok_or(Failure::Refused("invalid-run-id"))?;
    let attempt =
        run_marker("GITHUB_RUN_ATTEMPT").ok_or(Failure::Refused("invalid-run-attempt"))?;
    Ok(Context {
        arch,
        run_id,
        attempt,
    })
}

fn parse_command() -> Result<Command, Failure> {
    let mut args = env::args_os();
    let _program = args.next();
    let Some(argument) = args.next() else {
        return Err(Failure::Usage);
    };
    if args.next().is_some() {
        return Err(Failure::Usage);
    }
    match argument.to_str() {
        Some("preflight") => Ok(Command::Preflight),
        Some("seed") => Ok(Command::Seed),
        Some("verify-a") => Ok(Command::VerifyA),
        Some("delete-if-a") => Ok(Command::DeleteIfA),
        _ => Err(Failure::Usage),
    }
}

fn fixture_key_from(run_id: u64, attempt: u64, arch: &str) -> Result<ApiKey, Failure> {
    ApiKey::parse(format!("{SYNTHETIC_KEY_PREFIX}{run_id}-{attempt}-{arch}"))
        .map_err(Failure::Credential)
}

fn same_key(actual: &ApiKey, expected: &ApiKey) -> bool {
    actual.expose() == expected.expose()
}

fn preflight(store: &CredentialStore) -> Result<&'static str, Failure> {
    match store.status().map_err(Failure::Credential)? {
        CredentialStatus::Missing => Ok("preflight=missing"),
        CredentialStatus::Present => Err(Failure::Outcome("preflight=present")),
    }
}

fn seed(store: &CredentialStore, key_a: &ApiKey) -> Result<&'static str, Failure> {
    match store.status().map_err(Failure::Credential)? {
        CredentialStatus::Missing => {}
        CredentialStatus::Present => return Err(Failure::Outcome("seed=expected-missing")),
    }

    store.store(key_a).map_err(Failure::Credential)?;
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Err(Failure::Outcome("seed=verify-missing")),
        ReadOutcome::Found(found) if same_key(&found, key_a) => Ok("seed=stored-and-verified"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("seed=verify-mismatch")),
    }
}

fn verify_a(store: &CredentialStore, key_a: &ApiKey) -> Result<&'static str, Failure> {
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Err(Failure::Outcome("verify-a=missing")),
        ReadOutcome::Found(found) if same_key(&found, key_a) => Ok("verify-a=match"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("verify-a=mismatch")),
    }
}

fn delete_if_a(store: &CredentialStore, key_a: &ApiKey) -> Result<&'static str, Failure> {
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => return Ok("delete-if-a=already-missing"),
        ReadOutcome::Found(found) if same_key(&found, key_a) => {}
        // CredDeleteW cannot compare and delete. Any other stored value is
        // left untouched and reported as a refusal, never deleted.
        ReadOutcome::Found(_) => return Err(Failure::Outcome("delete-if-a=not-a")),
    }

    match store.remove().map_err(Failure::Credential)? {
        RemoveOutcome::Removed => {}
        RemoveOutcome::Missing => return Err(Failure::Outcome("delete-if-a=not-removed")),
    }
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Ok("delete-if-a=removed-and-missing"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("delete-if-a=verify-present")),
    }
}

fn credential_error_tag(error: CredentialError) -> &'static str {
    match error {
        CredentialError::InvalidKey(KeyIssue::Empty) => "InvalidKey.Empty",
        CredentialError::InvalidKey(KeyIssue::ControlCharacter) => "InvalidKey.ControlCharacter",
        CredentialError::InvalidKey(KeyIssue::TooLong) => "InvalidKey.TooLong",
        CredentialError::InvalidStoredValue => "InvalidStoredValue",
        CredentialError::AccessDenied => "AccessDenied",
        CredentialError::InteractionRequired => "InteractionRequired",
        CredentialError::Unavailable => "Unavailable",
        CredentialError::WriteNotConfirmed => "WriteNotConfirmed",
        CredentialError::Platform { .. } => "Platform",
    }
}

fn run() -> Result<&'static str, Failure> {
    let command = parse_command()?;
    let context = validate_context()?;
    let key_a = fixture_key_from(context.run_id, context.attempt, context.arch)?;
    let store = CredentialStore::native().map_err(Failure::Credential)?;

    match command {
        Command::Preflight => preflight(&store),
        Command::Seed => seed(&store, &key_a),
        Command::VerifyA => verify_a(&store, &key_a),
        Command::DeleteIfA => delete_if_a(&store, &key_a),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(outcome) => {
            println!("{outcome}");
            ExitCode::SUCCESS
        }
        Err(Failure::Usage) => {
            eprintln!("refused=usage");
            ExitCode::from(2)
        }
        Err(Failure::Refused(reason)) => {
            eprintln!("refused={reason}");
            ExitCode::from(2)
        }
        Err(Failure::Outcome(outcome)) => {
            eprintln!("{outcome}");
            ExitCode::from(1)
        }
        Err(Failure::Credential(error)) => {
            eprintln!("credential_error={}", credential_error_tag(error));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_key_is_derived_only_from_run_markers_and_arch() {
        let key = fixture_key_from(51223260749, 2, "X64").expect("synthetic key");
        assert_eq!(
            key.expose(),
            "alloto-synthetic-windows-installed-key-startup-a-51223260749-2-X64"
        );
    }

    #[test]
    fn synthetic_key_shape_is_valid_for_every_runner_marker() {
        let key = fixture_key_from(u64::MAX, u64::MAX, "X64").expect("synthetic key");
        assert!(key.expose().len() <= 2560);
        assert!(key.expose().starts_with(SYNTHETIC_KEY_PREFIX));
        assert!(!key.expose().contains(char::is_whitespace));
    }
}
