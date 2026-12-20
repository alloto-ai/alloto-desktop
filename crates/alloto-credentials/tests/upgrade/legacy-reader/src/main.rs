//! Read-only snapshot of the Alloto credential build at `380a224`.
//!
//! That build could only replace an existing macOS Keychain item; its `read`
//! path is the compatibility surface an upgraded installation must preserve.
//! This fixture is intentionally limited to reading the fixed item and
//! comparing it with a key supplied on standard input. It never stores,
//! deletes, prints a key, enumerates keychains, or falls back to a file.
//!
//! Provenance: `crates/alloto-credentials/src/{backend,secret,platform/macos}.rs`
//! at commit `380a224`, reduced to the read path. The service/account identity
//! and pinned user-domain default file keychain are unchanged.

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

struct LegacyReader {
    keychain: SecKeychain,
}

impl LegacyReader {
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
    let _interaction = match SecKeychain::disable_user_interaction() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("could not disable keychain prompts: {error}");
            return ExitCode::FAILURE;
        }
    };
    let reader = match LegacyReader::new() {
        Ok(reader) => reader,
        Err(error) => {
            eprintln!(
                "could not open the legacy credential store: {}",
                describe(&error)
            );
            return ExitCode::FAILURE;
        }
    };
    let mut expected = read_expected();
    let result = match reader.read() {
        Ok(Some(stored)) => {
            let matches = stored == expected;
            let mut stored = stored;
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
        Err(error) => {
            eprintln!("read failed: {}", describe(&error));
            ExitCode::FAILURE
        }
    };
    expected.zeroize();
    result
}

fn main() -> ExitCode {
    run()
}
