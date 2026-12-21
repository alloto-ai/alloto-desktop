//! Disposable-process helper for the native credential upgrade test.
//!
//! This example is not a product entry point. It refuses to run unless
//! `ALLOTO_CREDENTIAL_TEST_HELPER=1` is set on a GitHub-hosted runner or an
//! explicitly disposable Tart VM. Keys are read from standard input, never from
//! an argument, and the expected or stored key is never printed.
//!
//! ```text
//! printf '%s' "$SYNTHETIC_KEY" | keychain_probe create
//! printf '%s' "$SYNTHETIC_KEY" | keychain_probe read
//! printf '%s' "$SYNTHETIC_KEY" | keychain_probe read-noninteractive
//! keychain_probe status
//! keychain_probe remove
//! ```
//!
//! `read-noninteractive` exercises the product's startup/background path. With
//! `ALLOTO_EXPECT_DENIED=1` a typed refusal prints `DENIED` and exits 0, so the
//! forward cross-build check can require that the new build does not silently
//! read an item created by an older build.

use std::env;
use std::io::Read;
use std::process::{self, ExitCode};

use alloto_credentials::{
    ApiKey, CredentialError, CredentialStatus, CredentialStore, ReadOutcome, RemoveOutcome,
};
use security_framework::os::macos::keychain::SecKeychain;
use zeroize::Zeroize;

fn authorized() -> bool {
    if env::var("ALLOTO_CREDENTIAL_TEST_HELPER").as_deref() != Ok("1") {
        eprintln!("refusing to run: this helper is only for the native credential test");
        return false;
    }
    let hosted = env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
        && env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted");
    let disposable_vm =
        env::var("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM").as_deref() == Ok("1");
    if !(hosted || disposable_vm) {
        eprintln!("refusing to run outside a GitHub-hosted runner or a disposable Tart VM");
        return false;
    }
    true
}

fn read_secret_stdin() -> String {
    let mut value = String::new();
    std::io::stdin()
        .read_to_string(&mut value)
        .expect("read the synthetic key from stdin");
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    value
}

fn parse_key() -> ApiKey {
    let mut value = read_secret_stdin();
    match ApiKey::parse(value.clone()) {
        Ok(key) => {
            value.zeroize();
            key
        }
        Err(error) => {
            value.zeroize();
            eprintln!("invalid synthetic key: {error}");
            process::exit(2);
        }
    }
}

fn read_and_compare(store: &CredentialStore, expected: &str) -> ExitCode {
    match store.read() {
        Ok(ReadOutcome::Missing) => {
            println!("MISSING");
            ExitCode::from(10)
        }
        Ok(ReadOutcome::Found(found)) => {
            if found.expose() == expected {
                println!("MATCH");
                ExitCode::SUCCESS
            } else {
                println!("MISMATCH");
                ExitCode::from(11)
            }
        }
        Err(error) => {
            eprintln!("read failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn read_noninteractive_and_compare(store: &CredentialStore, expected: &str) -> ExitCode {
    let expect_denied = env::var("ALLOTO_EXPECT_DENIED").as_deref() == Ok("1");
    match store.read_noninteractive() {
        Err(CredentialError::AccessDenied | CredentialError::InteractionRequired)
            if expect_denied =>
        {
            println!("DENIED");
            ExitCode::SUCCESS
        }
        Ok(ReadOutcome::Missing) if expect_denied => {
            println!("MISSING");
            ExitCode::from(10)
        }
        Ok(ReadOutcome::Found(found)) if expect_denied => {
            drop(found);
            println!("UNEXPECTEDLY_ALLOWED");
            ExitCode::from(12)
        }
        Ok(ReadOutcome::Found(found)) => {
            if found.expose() == expected {
                println!("MATCH");
                ExitCode::SUCCESS
            } else {
                println!("MISMATCH");
                ExitCode::from(11)
            }
        }
        Ok(ReadOutcome::Missing) => {
            println!("MISSING");
            ExitCode::from(10)
        }
        Err(error) => {
            eprintln!("noninteractive read failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> ExitCode {
    if !authorized() {
        return ExitCode::from(2);
    }

    let _interaction = match SecKeychain::disable_user_interaction() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("could not disable keychain prompts: {error}");
            return ExitCode::FAILURE;
        }
    };

    let store = match CredentialStore::native() {
        Ok(store) => store,
        Err(error) => {
            eprintln!("could not open the native credential store: {error}");
            return ExitCode::FAILURE;
        }
    };

    let command = env::args().nth(1).unwrap_or_default();
    match command.as_str() {
        "create" | "replace" => {
            let key = parse_key();
            if let Err(error) = store.store(&key) {
                eprintln!("store failed: {error}");
                return ExitCode::FAILURE;
            }
            println!("STORED");
            read_and_compare(&store, key.expose())
        }
        "read" => {
            let mut expected = read_secret_stdin();
            let code = read_and_compare(&store, &expected);
            expected.zeroize();
            code
        }
        "read-noninteractive" => {
            let mut expected = read_secret_stdin();
            let code = read_noninteractive_and_compare(&store, &expected);
            expected.zeroize();
            code
        }
        "status" => match store.status() {
            Ok(CredentialStatus::Present) => {
                println!("PRESENT");
                ExitCode::SUCCESS
            }
            Ok(CredentialStatus::Missing) => {
                println!("MISSING");
                ExitCode::from(10)
            }
            Err(error) => {
                eprintln!("status failed: {error}");
                ExitCode::FAILURE
            }
        },
        "remove" => match store.remove() {
            Ok(RemoveOutcome::Removed) => {
                println!("REMOVED");
                ExitCode::SUCCESS
            }
            Ok(RemoveOutcome::Missing) => {
                println!("MISSING");
                ExitCode::from(10)
            }
            Err(error) => {
                eprintln!("remove failed: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: keychain_probe create|read|read-noninteractive|status|remove");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    run()
}
