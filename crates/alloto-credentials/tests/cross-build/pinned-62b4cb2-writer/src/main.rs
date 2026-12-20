//! Write/read snapshot of the Alloto credential build at `62b4cb2`.
//!
//! The current build adds a noninteractive (startup/background) read. This
//! pinned old build is the prior app-bound writer: it creates the fixed item in
//! the temporary default keychain with the default Keychain access object. The
//! forward check creates the item with this build and then asks the current
//! build to read it without allowing an OS prompt. That read must be denied
//! rather than silently returning the old key, and the item must remain.
//!
//! Provenance: `crates/alloto-credentials/src/{backend,secret,platform/macos}.rs`
//! at commit `62b4cb2`, reduced to the create and read paths. The service/account
//! identity, pinned user-domain default file keychain, placeholder-then-password
//! create, and owning-keychain verification are unchanged.
//!
//! This is not a product entry point. It refuses to run unless
//! `ALLOTO_CREDENTIAL_TEST_HELPER=1` is set on a GitHub-hosted runner or an
//! explicitly disposable Tart VM. Keys are read from standard input and never
//! printed.

#![allow(unsafe_code)]

use std::env;
use std::ffi::{CStr, c_char};
use std::io::Read;
use std::process::ExitCode;
use std::ptr;

use core_foundation::base::TCFType;
use core_foundation_sys::base::OSStatus;
use security_framework::base::Error as SecurityError;
use security_framework::item::{ItemClass, ItemSearchOptions, SearchResult};
use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
use security_framework::os::macos::keychain_item::SecKeychainItem;
use security_framework_sys::base::{
    SecAccessRef, SecKeychainAttribute, SecKeychainAttributeList, SecKeychainItemRef,
    SecKeychainRef, errSecAuthFailed, errSecDuplicateItem, errSecIO, errSecItemNotFound,
};
use security_framework_sys::keychain::SecKeychainFindGenericPassword;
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
const ERR_SEC_DUPLICATE_ITEM: i32 = errSecDuplicateItem;
const ERR_SEC_IO: i32 = errSecIO;
const ERR_SEC_ITEM_NOT_FOUND: i32 = errSecItemNotFound;

const K_SEC_GENERIC_PASSWORD_ITEM_CLASS: u32 = 0x6765_6e70; // 'genp'
const K_SEC_SERVICE_ITEM_ATTR: u32 = 0x7376_6365; // 'svce'
const K_SEC_ACCOUNT_ITEM_ATTR: u32 = 0x6163_6374; // 'acct'

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainGetPath(
        keychain: SecKeychainRef,
        io_path_length: *mut u32,
        path_name: *mut c_char,
    ) -> OSStatus;
    fn SecKeychainItemCreateFromContent(
        item_class: u32,
        attr_list: *mut SecKeychainAttributeList,
        length: u32,
        data: *const std::ffi::c_void,
        keychain_ref: SecKeychainRef,
        initial_access: SecAccessRef,
        item_ref: *mut SecKeychainItemRef,
    ) -> OSStatus;
    fn SecKeychainItemCopyKeychain(
        item_ref: SecKeychainItemRef,
        keychain_ref: *mut SecKeychainRef,
    ) -> OSStatus;
}

#[derive(Debug)]
enum CredentialError {
    InvalidKey,
    InvalidStoredValue,
    AccessDenied,
    InteractionRequired,
    Unavailable,
    WriteNotConfirmed,
    Platform { code: i64 },
}

fn keychain_path(keychain: &SecKeychain) -> Result<String, CredentialError> {
    let mut buffer = vec![0u8; 4096];
    let mut length = u32::try_from(buffer.len()).map_err(|_| CredentialError::Unavailable)?;
    // SAFETY: `buffer` is a valid writable allocation of `length` bytes and the
    // keychain reference came from the safe wrapper.
    let status = unsafe {
        SecKeychainGetPath(
            keychain.as_concrete_TypeRef(),
            &mut length,
            buffer.as_mut_ptr().cast(),
        )
    };
    if status != 0 {
        return Err(classify_status(status));
    }
    let path = CStr::from_bytes_until_nul(&buffer).map_err(|_| CredentialError::Unavailable)?;
    path.to_str()
        .map(str::to_owned)
        .map_err(|_| CredentialError::Unavailable)
}

struct NativeBackend {
    keychain: SecKeychain,
    path: String,
}

impl NativeBackend {
    fn new() -> Result<Self, CredentialError> {
        // Pin the user-domain default file keychain; it does not rely on a
        // Data Protection Keychain entitlement.
        let keychain =
            SecKeychain::default_for_domain(SecPreferencesDomain::User).map_err(map_error)?;
        let path = keychain_path(&keychain)?;
        let backend = Self { keychain, path };
        backend.ensure_pinned_file()?;
        Ok(backend)
    }

    fn search_options(&self) -> ItemSearchOptions {
        let mut options = ItemSearchOptions::new();
        options
            .keychains(std::slice::from_ref(&self.keychain))
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(ACCOUNT)
            .cloud_sync(Some(false));
        options
    }

    fn ensure_pinned_is_default(&self) -> Result<(), CredentialError> {
        // This reads the process-visible default. The legacy Security
        // framework caches that preference for up to 30 seconds, so a change
        // made by another process may be observed late. The cached view still
        // names the pinned keychain, so a save stays on the pinned keychain
        // rather than following the new default.
        let current =
            SecKeychain::default_for_domain(SecPreferencesDomain::User).map_err(map_error)?;
        if !ptr::eq(
            current.as_concrete_TypeRef(),
            self.keychain.as_concrete_TypeRef(),
        ) || keychain_path(&current)? != self.path
        {
            return Err(CredentialError::Unavailable);
        }
        self.ensure_pinned_file()
    }

    fn ensure_pinned_file(&self) -> Result<(), CredentialError> {
        match std::fs::metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => Ok(()),
            _ => Err(CredentialError::Unavailable),
        }
    }

    fn ensure_item_pinned(&self, item: &SecKeychainItem) -> Result<(), CredentialError> {
        let mut owner = ptr::null_mut();
        // SAFETY: `item` is a live reference and `owner` is writable.
        let status = unsafe { SecKeychainItemCopyKeychain(item.as_concrete_TypeRef(), &mut owner) };
        if status != 0 {
            return Err(classify_status(status));
        }
        if owner.is_null() {
            return Err(CredentialError::WriteNotConfirmed);
        }
        // SAFETY: the successful copy returned a non-null retained keychain.
        let owner = unsafe { SecKeychain::wrap_under_create_rule(owner) };
        // Matching paths alone cannot establish ownership of a returned item.
        if !ptr::eq(
            owner.as_concrete_TypeRef(),
            self.keychain.as_concrete_TypeRef(),
        ) || keychain_path(&owner)? != self.path
        {
            return Err(CredentialError::WriteNotConfirmed);
        }
        self.ensure_pinned_file()
    }

    fn find_item(&self) -> Result<Option<SecKeychainItem>, CredentialError> {
        let mut item = ptr::null_mut();
        // SAFETY: the search is scoped to one live keychain, the identity
        // buffers are valid, and the two null outputs request no password.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                self.keychain.as_CFTypeRef(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                ACCOUNT.len() as u32,
                ACCOUNT.as_ptr().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            )
        };
        match status {
            ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            0 if item.is_null() => Err(CredentialError::Unavailable),
            // SAFETY: successful lookup returned a non-null retained item.
            0 => Ok(Some(unsafe {
                SecKeychainItem::wrap_under_create_rule(item)
            })),
            status => Err(classify_status(status)),
        }
    }

    fn add_placeholder(&self) -> Result<SecKeychainItem, CredentialError> {
        let mut attributes = [
            SecKeychainAttribute {
                tag: K_SEC_SERVICE_ITEM_ATTR,
                length: SERVICE.len() as u32,
                data: SERVICE.as_ptr().cast_mut().cast(),
            },
            SecKeychainAttribute {
                tag: K_SEC_ACCOUNT_ITEM_ATTR,
                length: ACCOUNT.len() as u32,
                data: ACCOUNT.as_ptr().cast_mut().cast(),
            },
        ];
        let mut attribute_list = SecKeychainAttributeList {
            count: attributes.len() as u32,
            attr: attributes.as_mut_ptr(),
        };
        let mut item = ptr::null_mut();
        // SAFETY: the attribute list and its data pointers stay alive for the
        // call, and `item` is writable. Null initial access selects the
        // default app-bound ACL. No secret is passed to the legacy add path.
        let status = unsafe {
            SecKeychainItemCreateFromContent(
                K_SEC_GENERIC_PASSWORD_ITEM_CLASS,
                &mut attribute_list,
                1,
                [0_u8].as_ptr().cast(),
                self.keychain.as_concrete_TypeRef(),
                ptr::null_mut(),
                &mut item,
            )
        };
        match status {
            // A duplicate after the pinned lookup found nothing proves no
            // ownership. Do not retry the lookup, update, or delete here.
            ERR_SEC_DUPLICATE_ITEM => Err(CredentialError::WriteNotConfirmed),
            0 if item.is_null() => Err(CredentialError::WriteNotConfirmed),
            // SAFETY: successful creation returned a non-null retained item.
            0 => Ok(unsafe { SecKeychainItem::wrap_under_create_rule(item) }),
            status => Err(classify_status(status)),
        }
    }

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
        self.ensure_pinned_is_default()?;
        let mut item = match self.find_item()? {
            Some(item) => item,
            None => {
                self.ensure_pinned_is_default()?;
                self.add_placeholder()?
            }
        };
        self.ensure_item_pinned(&item)?;
        item.set_password(key.expose().as_bytes())
            .map_err(map_error)
    }

    fn read(&self) -> Result<Option<String>, CredentialError> {
        self.ensure_pinned_file()?;
        let mut options = self.search_options();
        options.load_data(true).limit(1_i64);

        match options.search() {
            Ok(mut items) => match items.pop() {
                Some(SearchResult::Data(bytes)) => match String::from_utf8(bytes) {
                    Ok(value) => Ok(Some(value)),
                    Err(error) => {
                        let mut invalid = error.into_bytes();
                        invalid.zeroize();
                        Err(CredentialError::InvalidStoredValue)
                    }
                },
                Some(_) | None => Err(CredentialError::InvalidStoredValue),
            },
            Err(error) if error.code() == errSecItemNotFound => Ok(None),
            Err(error) => Err(map_error(error)),
        }
    }
}

struct ApiKey {
    value: String,
}

impl ApiKey {
    fn parse(mut value: String) -> Result<Self, CredentialError> {
        if validate(&value).is_err() {
            value.zeroize();
            return Err(CredentialError::InvalidKey);
        }
        Ok(Self { value })
    }

    fn expose(&self) -> &str {
        &self.value
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        self.value.zeroize();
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
        // A write targeting an item that disappeared fails closed.
        code if code == errSecItemNotFound => CredentialError::Unavailable,
        ERR_SEC_DECODE => CredentialError::InvalidStoredValue,
        code => CredentialError::Platform {
            code: i64::from(code),
        },
    }
}

fn describe(error: &CredentialError) -> String {
    match error {
        CredentialError::InvalidKey => "invalid synthetic key".to_owned(),
        CredentialError::InvalidStoredValue => "invalid stored value".to_owned(),
        CredentialError::AccessDenied => "access denied".to_owned(),
        CredentialError::InteractionRequired => "interaction required".to_owned(),
        CredentialError::Unavailable => "unavailable".to_owned(),
        CredentialError::WriteNotConfirmed => "write not confirmed".to_owned(),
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

fn read_and_compare(backend: &NativeBackend, expected: &str) -> ExitCode {
    match backend.read() {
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
        Err(error) => {
            eprintln!("read failed: {}", describe(&error));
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
    let backend = match NativeBackend::new() {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!(
                "could not open the pinned credential store: {}",
                describe(&error)
            );
            return ExitCode::FAILURE;
        }
    };

    let command = env::args().nth(1).unwrap_or_default();
    match command.as_str() {
        "create" => {
            let key = match ApiKey::parse(read_secret_stdin()) {
                Ok(key) => key,
                Err(error) => {
                    eprintln!("invalid synthetic key: {}", describe(&error));
                    return ExitCode::from(2);
                }
            };
            if let Err(error) = backend.store(&key) {
                eprintln!("store failed: {}", describe(&error));
                return ExitCode::FAILURE;
            }
            println!("STORED");
            read_and_compare(&backend, key.expose())
        }
        "read" => {
            let mut expected = read_secret_stdin();
            let code = read_and_compare(&backend, &expected);
            expected.zeroize();
            code
        }
        _ => {
            eprintln!("usage: pinned-62b4cb2-writer create|read");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    run()
}
