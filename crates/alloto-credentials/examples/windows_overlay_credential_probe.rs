// Synthetic-only nonshipping probe: guard first; never print keys, hashes, or raw errors.

use std::env;
use std::process::ExitCode;

use alloto_credentials::{
    ApiKey, CredentialError, CredentialStatus, CredentialStore, KeyIssue, ReadOutcome,
    RemoveOutcome,
};

const REPOSITORY: &str = "alloto-ai/alloto-desktop";
const WORKFLOW_NAME: &str = "desktop-windows-native-install-layout";
const DISPATCH_REF: &str = "refs/heads/desktop-retention/windows-preferences-key-overlay";
const WORKFLOW_REF: &str = "alloto-ai/alloto-desktop/.github/workflows/desktop-windows-native-install-layout.yml@refs/heads/desktop-retention/windows-preferences-key-overlay";

#[derive(Clone, Copy)]
enum Command {
    Preflight,
    Seed,
    ReadOld,
    Replace,
    Remove,
    Cleanup,
}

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
    } else if cfg!(all(
        target_os = "windows",
        target_pointer_width = "64",
        target_arch = "aarch64"
    )) {
        Some("ARM64")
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
    if !exact_env("GITHUB_ACTIONS", "true")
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
        Some("read-old") => Ok(Command::ReadOld),
        Some("replace") => Ok(Command::Replace),
        Some("remove") => Ok(Command::Remove),
        Some("cleanup") => Ok(Command::Cleanup),
        _ => Err(Failure::Usage),
    }
}

fn fixture_key(context: &Context, variant: &str) -> Result<ApiKey, Failure> {
    ApiKey::parse(format!(
        "alloto-synthetic-windows-overlay-fixture-{variant}-{}-{}-{}",
        context.run_id, context.attempt, context.arch
    ))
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

fn seed(store: &CredentialStore, fixture_a: &ApiKey) -> Result<&'static str, Failure> {
    match store.status().map_err(Failure::Credential)? {
        CredentialStatus::Missing => {}
        CredentialStatus::Present => return Err(Failure::Outcome("seed=expected-missing")),
    }

    store.store(fixture_a).map_err(Failure::Credential)?;
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Err(Failure::Outcome("seed=verify-missing")),
        ReadOutcome::Found(found) if same_key(&found, fixture_a) => Ok("seed=stored-and-verified"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("seed=verify-mismatch")),
    }
}

fn read_old(store: &CredentialStore, fixture_a: &ApiKey) -> Result<&'static str, Failure> {
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Err(Failure::Outcome("read-old=missing")),
        ReadOutcome::Found(found) if same_key(&found, fixture_a) => Ok("read-old=match"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("read-old=mismatch")),
    }
}

fn replace(
    store: &CredentialStore,
    fixture_a: &ApiKey,
    fixture_b: &ApiKey,
) -> Result<&'static str, Failure> {
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => return Err(Failure::Outcome("replace=expected-a-missing")),
        ReadOutcome::Found(found) if same_key(&found, fixture_a) => {}
        ReadOutcome::Found(_) => return Err(Failure::Outcome("replace=expected-a-mismatch")),
    }

    store.store(fixture_b).map_err(Failure::Credential)?;
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Err(Failure::Outcome("replace=verify-b-missing")),
        ReadOutcome::Found(found) if same_key(&found, fixture_b) => {
            Ok("replace=stored-b-and-verified")
        }
        ReadOutcome::Found(_) => Err(Failure::Outcome("replace=verify-b-mismatch")),
    }
}

fn remove(store: &CredentialStore, fixture_b: &ApiKey) -> Result<&'static str, Failure> {
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => return Err(Failure::Outcome("remove=expected-b-missing")),
        ReadOutcome::Found(found) if same_key(&found, fixture_b) => {}
        ReadOutcome::Found(_) => return Err(Failure::Outcome("remove=expected-b-mismatch")),
    }

    match store.remove().map_err(Failure::Credential)? {
        RemoveOutcome::Removed => {}
        RemoveOutcome::Missing => return Err(Failure::Outcome("remove=not-removed")),
    }
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Ok("remove=removed-and-missing"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("remove=verify-present")),
    }
}

fn cleanup(
    store: &CredentialStore,
    fixture_a: &ApiKey,
    fixture_b: &ApiKey,
) -> Result<&'static str, Failure> {
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => return Ok("cleanup=already-missing"),
        ReadOutcome::Found(found) => {
            if !same_key(&found, fixture_a) && !same_key(&found, fixture_b) {
                return Err(Failure::Outcome("cleanup=unknown-entry"));
            }
        }
    }

    match store.remove().map_err(Failure::Credential)? {
        RemoveOutcome::Removed => {}
        RemoveOutcome::Missing => return Err(Failure::Outcome("cleanup=not-removed")),
    }
    match store.read().map_err(Failure::Credential)? {
        ReadOutcome::Missing => Ok("cleanup=removed-and-missing"),
        ReadOutcome::Found(_) => Err(Failure::Outcome("cleanup=verify-present")),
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
    let fixture_a = fixture_key(&context, "a")?;
    let fixture_b = fixture_key(&context, "b")?;
    let store = CredentialStore::native().map_err(Failure::Credential)?;

    match command {
        Command::Preflight => preflight(&store),
        Command::Seed => seed(&store, &fixture_a),
        Command::ReadOld => read_old(&store, &fixture_a),
        Command::Replace => replace(&store, &fixture_a, &fixture_b),
        Command::Remove => remove(&store, &fixture_b),
        Command::Cleanup => cleanup(&store, &fixture_a, &fixture_b),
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
