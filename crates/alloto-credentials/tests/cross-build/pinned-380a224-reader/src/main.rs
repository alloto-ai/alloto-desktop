//! Read-only snapshot of the Alloto credential build at `380a224`.
//!
//! The current build creates the fixed macOS Keychain item with the default
//! app-bound access object. This pinned old build is a different binary, so it
//! must be denied (or require reauthorization) rather than reading the item.
//! The test is deliberately about denial, not upgrade compatibility.
//!
//! Provenance: `crates/alloto-credentials/src/{backend,secret,platform/macos}.rs`
//! at commit `380a224`, reduced to the read path. The service/account identity
//! and pinned user-domain default file keychain are unchanged.
//!
//! With `ALLOTO_EXPECT_DENIED=1` an `AccessDenied` or `InteractionRequired`
//! result prints `DENIED` and exits 0. A successful read prints
//! `UNEXPECTEDLY_ALLOWED` and exits 12, which fails the cross-build test.
//!
//! The cross-build check keeps prompts disabled. The explicit-reauthorization
//! trial sets `ALLOTO_ALLOW_INTERACTION=1` so this different build asks the
//! system to show its real authorization prompt. That option changes only the
//! process-wide interaction policy; the read path and pinned identity are
//! unchanged.

use std::env;
use std::io::Read;
use std::process::ExitCode;

use security_framework::base::Error as SecurityError;
use security_framework::item::{ItemClass, ItemSearchOptions};
use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
use security_framework_sys::base::{errSecAuthFailed, errSecIO, errSecItemNotFound};
use zeroize::Zeroize;

const SERVICE: &str = "ai.alloto.desktop";
const ACCOUNT: &str = "api-key";
const MAX_SECRET_BYTES: usize = 2560;

const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_READ_ONLY: i32 = -25292;
const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_DECODE: i32 = -26275;
const ERR_SEC_AUTH_FAILED: i32 = errSecAuthFailed;
const ERR_SEC_IO: i32 = errSecIO;

#[derive(Debug)]
enum CredentialError {
    InvalidStoredValue,
    AccessDenied,
    InteractionRequired,
    Unavailable,
    Platform { code: i64 },
}

struct PinnedReader {
    keychain: SecKeychain,
}

impl PinnedReader {
    fn new() -> Result<Self, CredentialError> {
        SecKeychain::default_for_domain(SecPreferencesDomain::User)
            .map(|keychain| Self { keychain })
            .map_err(map_error)
    }

    fn read(&self) -> Result<Option<String>, CredentialError> {
        let mut options = ItemSearchOptions::new();
        options
            .keychains(std::slice::from_ref(&self.keychain))
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(ACCOUNT)
            .load_data(true)
            .limit(1_i64);

        match options.search() {
            Ok(mut items) => match items.pop() {
                Some(security_framework::item::SearchResult::Data(bytes)) => {
                    match String::from_utf8(bytes) {
                        Ok(value) => match validate(&value) {
                            Ok(()) => Ok(Some(value)),
                            Err(()) => {
                                let mut value = value;
                                value.zeroize();
                                Err(CredentialError::InvalidStoredValue)
                            }
                        },
                        Err(error) => {
                            let mut invalid = error.into_bytes();
                            invalid.zeroize();
                            Err(CredentialError::InvalidStoredValue)
                        }
                    }
                }
                Some(_) | None => Err(CredentialError::InvalidStoredValue),
            },
            Err(error) if error.code() == errSecItemNotFound => Ok(None),
            Err(error) => Err(map_error(error)),
        }
    }
}

fn validate(value: &str) -> Result<(), ()> {
    if value.trim().is_empty()
        || value.chars().any(char::is_control)
        || value.len() > MAX_SECRET_BYTES
    {
        return Err(());
    }
    Ok(())
}

fn map_error(error: SecurityError) -> CredentialError {
    classify_status(error.code())
}

fn classify_status(code: i32) -> CredentialError {
    match code {
        ERR_SEC_AUTH_FAILED | ERR_SEC_USER_CANCELED | ERR_SEC_READ_ONLY => {
            CredentialError::AccessDenied
        }
        ERR_SEC_INTERACTION_NOT_ALLOWED => CredentialError::InteractionRequired,
        ERR_SEC_IO
        | ERR_SEC_NOT_AVAILABLE
        | ERR_SEC_NO_SUCH_KEYCHAIN
        | ERR_SEC_NO_DEFAULT_KEYCHAIN => CredentialError::Unavailable,
        code if code == errSecItemNotFound => CredentialError::Unavailable,
        ERR_SEC_DECODE => CredentialError::InvalidStoredValue,
        code => CredentialError::Platform {
            code: i64::from(code),
        },
    }
}

fn describe(error: &CredentialError) -> String {
    match error {
        CredentialError::InvalidStoredValue => "invalid stored value".to_owned(),
        CredentialError::AccessDenied => "access denied".to_owned(),
        CredentialError::InteractionRequired => "interaction required".to_owned(),
        CredentialError::Unavailable => "unavailable".to_owned(),
        CredentialError::Platform { code } => format!("platform status {code}"),
    }
}

fn authorized() -> bool {
    if env::var("ALLOTO_CREDENTIAL_TEST_HELPER").as_deref() != Ok("1") {
        eprintln!("refusing to run: this fixture is only for the native credential test");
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

fn read_expected() -> String {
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

fn run() -> ExitCode {
    if !authorized() {
        return ExitCode::from(2);
    }
    let expect_denied = env::var("ALLOTO_EXPECT_DENIED").as_deref() == Ok("1");
    let allow_interaction = env::var("ALLOTO_ALLOW_INTERACTION").as_deref() == Ok("1");
    if allow_interaction && expect_denied {
        eprintln!("ALLOTO_ALLOW_INTERACTION and ALLOTO_EXPECT_DENIED are mutually exclusive");
        return ExitCode::from(2);
    }
    // The interaction lock is process-wide and must outlive the read. Keeping
    // it in this binding restores the previous policy before process exit.
    let _interaction = if allow_interaction {
        None
    } else {
        match SecKeychain::disable_user_interaction() {
            Ok(lock) => Some(lock),
            Err(error) => {
                eprintln!("could not disable keychain prompts: {error}");
                return ExitCode::FAILURE;
            }
        }
    };
    let reader = match PinnedReader::new() {
        Ok(reader) => reader,
        Err(error) => {
            eprintln!(
                "could not open the pinned credential store: {}",
                describe(&error)
            );
            return ExitCode::FAILURE;
        }
    };
    let mut expected = read_expected();
    let result = match reader.read() {
        Err(error @ (CredentialError::AccessDenied | CredentialError::InteractionRequired))
            if expect_denied =>
        {
            println!("DENIED");
            let _ = error;
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("read failed: {}", describe(&error));
            ExitCode::FAILURE
        }
        Ok(Some(mut stored)) if expect_denied => {
            stored.zeroize();
            println!("UNEXPECTEDLY_ALLOWED");
            ExitCode::from(12)
        }
        Ok(None) if expect_denied => {
            println!("MISSING");
            ExitCode::from(10)
        }
        Ok(Some(mut stored)) => {
            let matches = stored == expected;
            stored.zeroize();
            if matches {
                println!("MATCH");
                ExitCode::SUCCESS
            } else {
                println!("MISMATCH");
                ExitCode::from(11)
            }
        }
        Ok(None) => {
            println!("MISSING");
            ExitCode::from(10)
        }
    };
    expected.zeroize();
    result
}

fn main() -> ExitCode {
    run()
}
