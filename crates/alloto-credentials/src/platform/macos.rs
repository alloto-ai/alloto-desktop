//! macOS Keychain backend.
//!
//! The user-domain default file keychain is resolved once when the backend is
//! created, and its path is recorded. Every query passes that exact
//! `SecKeychain`. No operation uses the default search list or the Data
//! Protection keychain.
//!
//! The item is created with the default Keychain access object. That object
//! trusts the current application, so the same build can read and replace the
//! key, while a different build is denied or requires reauthorization. This
//! crate does not create an "allow any application" ACL and does not claim a
//! seamless cross-build upgrade: after an update the user may need to
//! reauthorize or re-enter the key. Saving the key again makes the item anew
//! when this build cannot read the one it just updated.
//!
//! A first save creates a non-secret placeholder with the explicit keychain
//! reference. Only after verifying the returned item's owning keychain do we
//! set its password on that exact item. Ambiguous creation fails closed
//! without searching for, updating, or deleting an item as rollback.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char};
use std::ptr;

use core_foundation::base::TCFType;
use core_foundation_sys::base::OSStatus;
use security_framework::base::Error as SecurityError;
use security_framework::item::{ItemClass, ItemSearchOptions, SearchResult};
use security_framework::os::macos::keychain::{
    KeychainUserInteractionLock, SecKeychain, SecPreferencesDomain,
};
use security_framework::os::macos::keychain_item::SecKeychainItem;
use security_framework_sys::base::{
    SecAccessRef, SecKeychainAttribute, SecKeychainAttributeList, SecKeychainItemRef,
    SecKeychainRef, errSecAuthFailed, errSecDuplicateItem, errSecIO, errSecItemNotFound,
};
use security_framework_sys::keychain::SecKeychainFindGenericPassword;
use security_framework_sys::keychain_item::SecKeychainItemDelete;
use zeroize::Zeroize;

use crate::backend::{Backend, CredentialStatus, ReadOutcome, RemoveOutcome};
use crate::error::CredentialError;
use crate::secret::ApiKey;
use crate::{ACCOUNT, SERVICE};

// Security.framework status codes that are not re-exported by the current
// security-framework-sys crate. Values come from the Apple `SecBase.h` /
// `Security/SecBase.h` constants and are stable API.
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_READ_ONLY: i32 = -25292;
const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_DECODE: i32 = -26275;

// The sys crate names these in framework style; alias them so pattern matching
// follows Rust's upper-case constant convention.
const ERR_SEC_AUTH_FAILED: i32 = errSecAuthFailed;
const ERR_SEC_DUPLICATE_ITEM: i32 = errSecDuplicateItem;
const ERR_SEC_IO: i32 = errSecIO;
const ERR_SEC_ITEM_NOT_FOUND: i32 = errSecItemNotFound;

// `SecKeychainItemCreateFromContent` is not re-exported by
// security-framework-sys. It is the same explicit-keychain create path used by
// the `security` tool and accepts the default access object (`initialAccess`
// null), so it does not need an "allow any application" ACL.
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

pub(crate) struct NativeBackend<K = FileKeychain>(K);

pub(crate) struct FileKeychain {
    keychain: SecKeychain,
    path: String,
    account: &'static str,
}

impl NativeBackend {
    pub(crate) fn new() -> Result<Self, CredentialError> {
        Self::for_account(ACCOUNT)
    }

    pub(crate) fn cleanup() -> Result<Self, CredentialError> {
        Self::for_account("pending-browser-revocations")
    }

    pub(crate) fn replace_cleanup(&self, record: Option<&ApiKey>) -> Result<(), CredentialError> {
        let _guard = if self.0.interaction_allowed()? {
            Some(self.0.disable_interaction()?)
        } else {
            None
        };
        // Keep the previous item intact on an access failure. In particular
        // do not run the interactive login's cross-build ACL replacement.
        match record {
            Some(record) => self.0.store(record),
            None => self.0.remove().map(|_| ()),
        }
    }

    fn for_account(account: &'static str) -> Result<Self, CredentialError> {
        // Pin the user-domain default file keychain; it does not rely on a
        // Data Protection Keychain entitlement.
        let keychain =
            SecKeychain::default_for_domain(SecPreferencesDomain::User).map_err(map_error)?;
        let path = keychain_path(&keychain)?;
        let file = FileKeychain {
            keychain,
            path,
            account,
        };
        file.ensure_pinned_file()?;
        Ok(Self(file))
    }
}

impl FileKeychain {
    fn search_options(&self) -> ItemSearchOptions {
        let mut options = ItemSearchOptions::new();
        options
            .keychains(std::slice::from_ref(&self.keychain))
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(self.account)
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
                self.account.len() as u32,
                self.account.as_ptr().cast(),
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
                length: self.account.len() as u32,
                data: self.account.as_ptr().cast_mut().cast(),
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
}

impl Backend for FileKeychain {
    fn read(&self) -> Result<ReadOutcome, CredentialError> {
        self.ensure_pinned_file()?;
        let mut options = self.search_options();
        options.load_data(true).limit(1_i64);

        match options.search() {
            Ok(mut items) => match items.pop() {
                Some(SearchResult::Data(bytes)) => {
                    let value = match String::from_utf8(bytes) {
                        Ok(value) => value,
                        Err(error) => {
                            let mut invalid = error.into_bytes();
                            invalid.zeroize();
                            return Err(CredentialError::InvalidStoredValue);
                        }
                    };
                    ApiKey::from_stored(value).map(ReadOutcome::Found)
                }
                Some(_) | None => Err(CredentialError::InvalidStoredValue),
            },
            Err(error) if error.code() == errSecItemNotFound => Ok(ReadOutcome::Missing),
            Err(error) => Err(map_error(error)),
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

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        self.ensure_pinned_file()?;
        let Some(item) = self.find_item()? else {
            return Ok(RemoveOutcome::Missing);
        };
        self.ensure_item_pinned(&item)?;
        // SAFETY: this is the exact item in the verified pinned keychain;
        // the retained reference stays alive for the call.
        match unsafe { SecKeychainItemDelete(item.as_concrete_TypeRef()) } {
            0 => Ok(RemoveOutcome::Removed),
            ERR_SEC_ITEM_NOT_FOUND => Ok(RemoveOutcome::Missing),
            status => Err(classify_status(status)),
        }
    }

    fn status(&self) -> Result<CredentialStatus, CredentialError> {
        self.ensure_pinned_file()?;
        // Attributes-only query against the same explicit keychain: the
        // item's secret data is not requested or decrypted.
        let mut options = self.search_options();
        options.load_attributes(true).limit(1_i64);

        match options.search() {
            Ok(items) => Ok(if items.is_empty() {
                CredentialStatus::Missing
            } else {
                CredentialStatus::Present
            }),
            Err(error) if error.code() == errSecItemNotFound => Ok(CredentialStatus::Missing),
            Err(error) => Err(map_error(error)),
        }
    }
}

trait KeychainInteraction: Backend {
    type Guard;

    fn interaction_allowed(&self) -> Result<bool, CredentialError>;
    fn disable_interaction(&self) -> Result<Self::Guard, CredentialError>;
}

impl KeychainInteraction for FileKeychain {
    type Guard = KeychainUserInteractionLock;

    fn interaction_allowed(&self) -> Result<bool, CredentialError> {
        SecKeychain::user_interaction_allowed().map_err(map_error)
    }

    fn disable_interaction(&self) -> Result<Self::Guard, CredentialError> {
        SecKeychain::disable_user_interaction().map_err(map_error)
    }
}

impl<K: KeychainInteraction> Backend for NativeBackend<K> {
    fn read(&self) -> Result<ReadOutcome, CredentialError> {
        self.0.read()
    }

    fn read_noninteractive(&self) -> Result<ReadOutcome, CredentialError> {
        // Do not install a new guard when the caller already disabled prompts:
        // dropping it would restore interaction to "allowed".
        let _guard = if self.0.interaction_allowed()? {
            Some(self.0.disable_interaction()?)
        } else {
            None
        };
        self.read()
    }

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
        self.0.store(key)?;
        // Replacing the content keeps the item's access list. An item created
        // by a differently signed build does not list this one, so the key just
        // saved could never be loaded at startup. The save above succeeded, so
        // the keychain is unlocked and a refusal here is about that list: make
        // the item again, now owned by this build.
        if matches!(
            self.read_noninteractive(),
            Err(CredentialError::AccessDenied | CredentialError::InteractionRequired)
        ) {
            self.0.remove()?;
            self.0.store(key)?;
        }
        Ok(())
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        self.0.remove()
    }

    fn status(&self) -> Result<CredentialStatus, CredentialError> {
        self.0.status()
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CredentialStore, NATIVE_GATE, NATIVE_GATE_HELD};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, TryLockError};

    #[derive(Clone)]
    struct SyntheticKeychain {
        interaction_allowed: Arc<AtomicBool>,
        queries: Arc<Mutex<Vec<bool>>>,
    }

    struct RestoreInteraction(Arc<AtomicBool>);

    impl Drop for RestoreInteraction {
        fn drop(&mut self) {
            assert!(
                NATIVE_GATE_HELD.get(),
                "the gate must cover policy restoration"
            );
            self.0.store(true, Relaxed);
        }
    }

    impl KeychainInteraction for SyntheticKeychain {
        type Guard = RestoreInteraction;

        fn interaction_allowed(&self) -> Result<bool, CredentialError> {
            Ok(self.interaction_allowed.load(Relaxed))
        }

        fn disable_interaction(&self) -> Result<Self::Guard, CredentialError> {
            assert!(NATIVE_GATE_HELD.get(), "the gate must cover policy changes");
            assert!(self.interaction_allowed.swap(false, Relaxed));
            Ok(RestoreInteraction(Arc::clone(&self.interaction_allowed)))
        }
    }

    impl Backend for SyntheticKeychain {
        fn read(&self) -> Result<ReadOutcome, CredentialError> {
            assert!(
                NATIVE_GATE_HELD.get(),
                "the query must own the process gate"
            );
            assert!(matches!(
                NATIVE_GATE.try_lock(),
                Err(TryLockError::WouldBlock)
            ));
            let allowed = self.interaction_allowed.load(Relaxed);
            self.queries.lock().unwrap().push(allowed);
            if allowed {
                Ok(ReadOutcome::Missing)
            } else {
                Err(CredentialError::InteractionRequired)
            }
        }

        fn store(&self, _: &ApiKey) -> Result<(), CredentialError> {
            unreachable!("read-only fixture")
        }

        fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
            unreachable!("read-only fixture")
        }
    }

    #[test]
    fn noninteractive_query_suppresses_prompts_under_the_process_gate() {
        let keychain = SyntheticKeychain {
            interaction_allowed: Arc::new(AtomicBool::new(true)),
            queries: Arc::new(Mutex::new(Vec::new())),
        };
        let background = CredentialStore::with_backend(NativeBackend(keychain.clone()));
        let interactive = CredentialStore::with_backend(NativeBackend(keychain.clone()));

        assert!(matches!(
            background.read_noninteractive(),
            Err(CredentialError::InteractionRequired)
        ));
        assert!(!NATIVE_GATE_HELD.get());
        assert!(matches!(interactive.read(), Ok(ReadOutcome::Missing)));

        keychain.interaction_allowed.store(false, Relaxed);
        assert!(matches!(
            background.read_noninteractive(),
            Err(CredentialError::InteractionRequired)
        ));
        assert!(!keychain.interaction_allowed.load(Relaxed));
        assert_eq!(*keychain.queries.lock().unwrap(), [false, true, false]);
    }

    /// One item with an access list, as another build may have left it.
    #[derive(Clone)]
    struct OwnedItem {
        item: Arc<Mutex<Option<(String, bool)>>>,
        locked: bool,
        calls: Arc<Mutex<Vec<&'static str>>>,
    }

    impl OwnedItem {
        fn by_another_build(locked: bool) -> Self {
            Self {
                item: Arc::new(Mutex::new(Some(("old".to_owned(), false)))),
                locked,
                calls: Arc::default(),
            }
        }
    }

    impl KeychainInteraction for OwnedItem {
        type Guard = ();

        fn interaction_allowed(&self) -> Result<bool, CredentialError> {
            Ok(true)
        }

        fn disable_interaction(&self) -> Result<(), CredentialError> {
            Ok(())
        }
    }

    impl Backend for OwnedItem {
        fn read(&self) -> Result<ReadOutcome, CredentialError> {
            match &*self.item.lock().unwrap() {
                None => Ok(ReadOutcome::Missing),
                Some((_, false)) => Err(CredentialError::AccessDenied),
                Some((value, true)) => ApiKey::from_stored(value.clone()).map(ReadOutcome::Found),
            }
        }

        fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
            self.calls.lock().unwrap().push("store");
            if self.locked {
                return Err(CredentialError::InteractionRequired);
            }
            let mut item = self.item.lock().unwrap();
            let readable = item.as_ref().is_none_or(|(_, readable)| *readable);
            *item = Some((key.expose().to_owned(), readable));
            Ok(())
        }

        fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
            self.calls.lock().unwrap().push("remove");
            self.item.lock().unwrap().take();
            Ok(RemoveOutcome::Removed)
        }
    }

    #[test]
    fn saving_over_another_builds_item_leaves_a_key_this_build_can_load() {
        let item = OwnedItem::by_another_build(false);
        let store = CredentialStore::with_backend(NativeBackend(item.clone()));
        let key = ApiKey::parse("sk-synthetic-new-key".to_owned()).unwrap();
        for _ in 0..2 {
            store.store(&key).unwrap();
            let Ok(ReadOutcome::Found(found)) = store.read_noninteractive() else {
                panic!("the saved key must load without a prompt");
            };
            assert_eq!(found.expose(), key.expose());
        }
        // Only the first save had to make the item again.
        assert_eq!(
            *item.calls.lock().unwrap(),
            ["store", "remove", "store", "store"]
        );
    }

    #[test]
    fn a_failed_save_never_removes_the_existing_item() {
        let item = OwnedItem::by_another_build(true);
        let store = CredentialStore::with_backend(NativeBackend(item.clone()));
        let key = ApiKey::parse("sk-synthetic-new-key".to_owned()).unwrap();
        assert!(store.store(&key).is_err());
        assert_eq!(*item.calls.lock().unwrap(), ["store"]);
        assert!(item.item.lock().unwrap().is_some());
    }

    #[test]
    fn write_target_that_disappeared_is_unavailable() {
        assert_eq!(
            classify_status(errSecItemNotFound),
            CredentialError::Unavailable,
        );
    }

    #[test]
    fn classifies_known_keychain_statuses_without_touching_the_keychain() {
        assert_eq!(
            classify_status(errSecAuthFailed),
            CredentialError::AccessDenied
        );
        assert_eq!(
            classify_status(ERR_SEC_USER_CANCELED),
            CredentialError::AccessDenied
        );
        assert_eq!(
            classify_status(ERR_SEC_INTERACTION_NOT_ALLOWED),
            CredentialError::InteractionRequired
        );
        assert_eq!(
            classify_status(ERR_SEC_NO_DEFAULT_KEYCHAIN),
            CredentialError::Unavailable
        );
        assert_eq!(
            classify_status(ERR_SEC_DECODE),
            CredentialError::InvalidStoredValue
        );
        assert_eq!(
            classify_status(-9999),
            CredentialError::Platform { code: -9999 }
        );
    }
}
