//! macOS Keychain backend.
//!
//! The user-domain default file keychain is resolved once when the backend is
//! created, and its path is recorded. Every query passes that exact
//! `SecKeychain` via `kSecMatchSearchList`; creation passes it via
//! `kSecUseKeychain`. No operation uses the default search list, the Data
//! Protection keychain, another store, or a plaintext file.
//!
//! The item is created with the default Keychain access object. That object
//! trusts the current application, so the same build can read and replace the
//! key, while a different build is denied or requires reauthorization. This
//! crate does not create an "allow any application" ACL and does not claim a
//! seamless cross-build upgrade: after an update the user may need to
//! reauthorize or re-enter the key.
//!
//! Apple's legacy add path can fall back to the current default keychain when
//! the explicit keychain handle is no longer available. Before every create,
//! the recorded path is compared with the current default and the keychain
//! file is confirmed present; a mismatch or missing file fails closed without
//! writing. If a create still cannot be confirmed in the pinned keychain, the
//! fixed item is removed from the current default before the error is
//! returned. A failed replace never removes the prior value.

// This module owns one narrow FFI call: reading the pinned keychain path so a
// silent fallback can be detected before writing.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char};

use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use core_foundation_sys::base::OSStatus;
use security_framework::base::Error as SecurityError;
use security_framework::item::{
    ItemClass, ItemSearchOptions, ItemUpdateOptions, ItemUpdateValue, Location, SearchResult,
    update_item,
};
use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
use security_framework_sys::base::{
    SecAccessRef, SecKeychainAttribute, SecKeychainAttributeList, SecKeychainItemRef,
    SecKeychainRef, errSecAuthFailed, errSecDuplicateItem, errSecIO, errSecItemNotFound,
};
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
const ERR_SEC_IO: i32 = errSecIO;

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
    // SAFETY: on success Security.framework wrote a NUL-terminated path into
    // the buffer.
    let path = unsafe { CStr::from_ptr(buffer.as_ptr().cast()) };
    path.to_str()
        .map(str::to_owned)
        .map_err(|_| CredentialError::Unavailable)
}

pub(crate) struct NativeBackend {
    keychain: SecKeychain,
    path: String,
}

impl NativeBackend {
    pub(crate) fn new() -> Result<Self, CredentialError> {
        // Pin the user-domain default file keychain; it does not rely on a
        // Data Protection Keychain entitlement.
        let keychain =
            SecKeychain::default_for_domain(SecPreferencesDomain::User).map_err(map_error)?;
        let path = keychain_path(&keychain)?;
        Ok(Self { keychain, path })
    }

    fn search_options_for(keychain: &SecKeychain) -> ItemSearchOptions {
        let mut options = ItemSearchOptions::new();
        options
            .keychains(std::slice::from_ref(keychain))
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(ACCOUNT)
            .cloud_sync(Some(false));
        options
    }

    fn search_options(&self) -> ItemSearchOptions {
        Self::search_options_for(&self.keychain)
    }

    fn location(&self) -> Location {
        Location::FileKeychain(self.keychain.clone())
    }

    /// Refuse to write when the current user default no longer has the pinned
    /// path. This is the pre-write half of the no-silent-fallback rule.
    fn ensure_pinned_is_default(&self) -> Result<(), CredentialError> {
        let current =
            SecKeychain::default_for_domain(SecPreferencesDomain::User).map_err(map_error)?;
        if keychain_path(&current)? != self.path {
            return Err(CredentialError::Unavailable);
        }
        Ok(())
    }

    /// Refuse to write when the pinned keychain file is gone. Apple's legacy
    /// add path can fall back to the current default if the explicit keychain
    /// no longer exists; checking the file first keeps that case fail-closed.
    fn ensure_pinned_file(&self) -> Result<(), CredentialError> {
        match std::fs::metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => Ok(()),
            _ => Err(CredentialError::Unavailable),
        }
    }

    /// Confirm a newly created item, or remove the likely fallback item.
    ///
    /// A create path can only leave an unconfirmed item when the explicit
    /// keychain disappeared. The item is then in the current default keychain,
    /// so remove the fixed identity there before reporting failure.
    fn confirm_created(&self) -> Result<(), CredentialError> {
        match self.status() {
            Ok(CredentialStatus::Present) => Ok(()),
            Ok(CredentialStatus::Missing) => {
                self.remove_from_current_default();
                Err(CredentialError::WriteNotConfirmed)
            }
            Err(error) => {
                // The create may have fallen back to another store. Remove the
                // fixed identity from the current default before reporting the
                // failure, so no unconfirmed item is left behind silently.
                self.remove_from_current_default();
                Err(error)
            }
        }
    }

    /// Confirm a replace without touching the prior value on an anomaly.
    fn confirm_replaced(&self) -> Result<(), CredentialError> {
        match self.status()? {
            CredentialStatus::Present => Ok(()),
            CredentialStatus::Missing => Err(CredentialError::WriteNotConfirmed),
        }
    }

    fn remove_from_current_default(&self) {
        if let Ok(default) = SecKeychain::default_for_domain(SecPreferencesDomain::User) {
            let _ = Self::search_options_for(&default).delete();
        }
    }

    /// Create the fixed generic-password item in the pinned keychain with the
    /// default app-bound access object.
    ///
    /// `SecKeychainItemCreateFromContent` takes the keychain reference
    /// explicitly; unlike a dictionary `SecItemAdd`, the current default
    /// keychain cannot redirect the create to another store.
    fn add_item(&self, key: &ApiKey) -> Result<(), OSStatus> {
        let mut attributes = [
            SecKeychainAttribute {
                tag: K_SEC_SERVICE_ITEM_ATTR,
                length: u32::try_from(SERVICE.len()).map_err(|_| ERR_SEC_NOT_AVAILABLE)?,
                data: SERVICE.as_ptr().cast_mut().cast(),
            },
            SecKeychainAttribute {
                tag: K_SEC_ACCOUNT_ITEM_ATTR,
                length: u32::try_from(ACCOUNT.len()).map_err(|_| ERR_SEC_NOT_AVAILABLE)?,
                data: ACCOUNT.as_ptr().cast_mut().cast(),
            },
        ];
        let mut attribute_list = SecKeychainAttributeList {
            count: attributes.len() as u32,
            attr: attributes.as_mut_ptr(),
        };
        let length = u32::try_from(key.expose().len()).map_err(|_| ERR_SEC_NOT_AVAILABLE)?;
        // SAFETY: the attribute list, its data pointers, and the secret buffer
        // stay alive for the call. A null initial access selects the default
        // app-bound access object; a null item reference is ignored.
        let status = unsafe {
            SecKeychainItemCreateFromContent(
                K_SEC_GENERIC_PASSWORD_ITEM_CLASS,
                &mut attribute_list,
                length,
                key.expose().as_ptr().cast(),
                self.keychain.as_concrete_TypeRef(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    }
}

impl Backend for NativeBackend {
    fn read(&self) -> Result<ReadOutcome, CredentialError> {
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
        // Create only in the pinned file keychain. The explicit
        // `kSecUseKeychain` keeps the fixed Alloto item out of the default
        // search list and the Data Protection keychain. If the item already
        // exists, replace its data through the same explicit keychain.
        self.ensure_pinned_is_default()?;
        self.ensure_pinned_file()?;

        match self.add_item(key) {
            Ok(()) => self.confirm_created(),
            Err(status) if status == errSecDuplicateItem => {
                let mut update = ItemUpdateOptions::new();
                update
                    .set_value(ItemUpdateValue::Data(CFData::from_buffer(
                        key.expose().as_bytes(),
                    )))
                    .set_class(ItemClass::generic_password())
                    .set_location(self.location());
                update_item(&self.search_options(), &update).map_err(map_error)?;
                self.confirm_replaced()
            }
            Err(status) => Err(classify_status(status)),
        }
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        match self.search_options().delete() {
            Ok(()) => Ok(RemoveOutcome::Removed),
            Err(error) if error.code() == errSecItemNotFound => Ok(RemoveOutcome::Missing),
            Err(error) => Err(map_error(error)),
        }
    }

    fn status(&self) -> Result<CredentialStatus, CredentialError> {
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
        // A duplicate add followed by an update search that no longer finds
        // the fixed item (for example a concurrent removal) fails closed.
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

    #[test]
    fn duplicate_update_without_a_match_is_unavailable() {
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
