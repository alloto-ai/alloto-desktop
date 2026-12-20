//! macOS Keychain backend.
//!
//! The user-domain default file keychain is resolved once when the backend is
//! created. Every query passes that exact `SecKeychain` via `kSecMatchSearchList`;
//! creation passes it via `kSecUseKeychain`. No operation falls back to another
//! store or to a plaintext file. If the keychain cannot be resolved,
//! construction fails closed.
//!
//! The first-save item is created with an access object whose trusted
//! application list is empty, the same policy as `security add-generic-password
//! -A`. An unsigned app has no stable code identity across builds, so a
//! default ACL bound to the creating binary would ask for permission (or fail
//! closed when prompts are disabled) after every upgrade. The value is still
//! encrypted by the Keychain and readable only in the logged-in user's
//! session; there is no plaintext fallback.

// This module owns the two deliberately narrow FFI calls needed to create the
// fixed item with an "any application" access object. Everything else goes
// through the safe security-framework wrapper.
#![allow(unsafe_code)]

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFMutableDictionary;
use core_foundation::string::CFString;
use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetValueAtIndex, CFArrayRef};
use core_foundation_sys::base::{CFRelease, OSStatus};
use core_foundation_sys::string::CFStringRef;
use security_framework::base::Error as SecurityError;
use security_framework::item::{
    ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, ItemUpdateOptions, ItemUpdateValue,
    Location, SearchResult, update_item,
};
use security_framework::os::macos::access::SecAccess;
use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
use security_framework_sys::base::{
    SecAccessRef, errSecAuthFailed, errSecDuplicateItem, errSecIO, errSecItemNotFound,
};
use security_framework_sys::keychain_item::SecItemAdd;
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

// The access-object calls and `kSecAttrAccess` are not re-exported by
// security-framework-sys. This mirrors Apple's `create_access` in
// `SecurityTool/macOS/access_utils.c` for the `security add-generic-password -A`
// policy: modify the decryption ACL to have no application list and no
// passphrase requirement.
#[repr(C)]
struct AclKeychainPromptSelector {
    version: u16,
    flags: u16,
}

const ACL_KEYCHAIN_PROMPT_CURRENT_VERSION: u16 = 0x101;
const ACL_KEYCHAIN_PROMPT_REQUIRE_PASSPHRASE: u16 = 0x0001;
// CSSM_ACL_AUTHORIZATION_DECRYPT == CSSM_WORDID_DECRYPT == 24.
const ACL_AUTHORIZATION_DECRYPT: i32 = 24;

type SecAclRef = *mut std::ffi::c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrAccess: CFStringRef;
    fn SecAccessCreate(
        descriptor: CFStringRef,
        trustedlist: CFArrayRef,
        access_ref: *mut SecAccessRef,
    ) -> OSStatus;
    fn SecAccessCopySelectedACLList(
        access: SecAccessRef,
        action: i32,
        acl_list: *mut CFArrayRef,
    ) -> OSStatus;
    fn SecACLCopySimpleContents(
        acl: SecAclRef,
        application_list: *mut CFArrayRef,
        description: *mut CFStringRef,
        prompt_selector: *mut AclKeychainPromptSelector,
    ) -> OSStatus;
    fn SecACLSetSimpleContents(
        acl: SecAclRef,
        application_list: CFArrayRef,
        description: CFStringRef,
        prompt_selector: *const AclKeychainPromptSelector,
    ) -> OSStatus;
}

/// Create the access object used for the fixed Alloto item.
///
/// The decryption ACL is changed to "allow any application" without a
/// passphrase, matching `security add-generic-password -A`. A later Alloto build
/// at a different path or with a different ad-hoc signature can then read and
/// replace the key without a prompt. The item remains encrypted by the
/// Keychain and is readable only in the logged-in user's session.
fn allow_any_application_access() -> Result<SecAccess, OSStatus> {
    let descriptor = CFString::new("Alloto API key");
    let trusted: CFArray<CFType> = CFArray::from_CFTypes(&[]);
    let mut raw_access: SecAccessRef = std::ptr::null_mut();
    let status = unsafe {
        SecAccessCreate(
            descriptor.as_concrete_TypeRef(),
            trusted.as_concrete_TypeRef(),
            &mut raw_access,
        )
    };
    if status != 0 {
        return Err(status);
    }
    if raw_access.is_null() {
        return Err(ERR_SEC_NOT_AVAILABLE);
    }
    // SAFETY: `SecAccessCreate` returned success and a non-null create-rule
    // reference, which this wrapper now owns.
    let access = unsafe { SecAccess::wrap_under_create_rule(raw_access) };

    let mut acl_list: CFArrayRef = std::ptr::null();
    let status = unsafe {
        SecAccessCopySelectedACLList(
            access.as_concrete_TypeRef(),
            ACL_AUTHORIZATION_DECRYPT,
            &mut acl_list,
        )
    };
    if status != 0 {
        return Err(status);
    }
    if acl_list.is_null() || unsafe { CFArrayGetCount(acl_list) } == 0 {
        if !acl_list.is_null() {
            unsafe { CFRelease(acl_list.cast()) };
        }
        return Err(ERR_SEC_NOT_AVAILABLE);
    }

    let acl = unsafe { CFArrayGetValueAtIndex(acl_list, 0) }.cast_mut();
    let mut application_list: CFArrayRef = std::ptr::null();
    let mut prompt_description: CFStringRef = std::ptr::null();
    let mut selector = AclKeychainPromptSelector {
        version: ACL_KEYCHAIN_PROMPT_CURRENT_VERSION,
        flags: 0,
    };
    let status = unsafe {
        SecACLCopySimpleContents(
            acl,
            &mut application_list,
            &mut prompt_description,
            &mut selector,
        )
    };
    if status != 0 {
        unsafe {
            CFRelease(acl_list.cast());
            if !application_list.is_null() {
                CFRelease(application_list.cast());
            }
            if !prompt_description.is_null() {
                CFRelease(prompt_description.cast());
            }
        }
        return Err(status);
    }

    selector.flags &= !ACL_KEYCHAIN_PROMPT_REQUIRE_PASSPHRASE;
    let status =
        unsafe { SecACLSetSimpleContents(acl, std::ptr::null(), prompt_description, &selector) };
    unsafe {
        CFRelease(acl_list.cast());
        if !application_list.is_null() {
            CFRelease(application_list.cast());
        }
        if !prompt_description.is_null() {
            CFRelease(prompt_description.cast());
        }
    }
    if status != 0 {
        return Err(status);
    }
    Ok(access)
}

pub(crate) struct NativeBackend {
    keychain: SecKeychain,
}

impl NativeBackend {
    pub(crate) fn new() -> Result<Self, CredentialError> {
        // Pin the user-domain default file keychain; it does not rely on a
        // Data Protection Keychain entitlement.
        SecKeychain::default_for_domain(SecPreferencesDomain::User)
            .map(|keychain| Self { keychain })
            .map_err(map_error)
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

    fn location(&self) -> Location {
        Location::FileKeychain(self.keychain.clone())
    }

    /// Confirm that a just-created item is in the pinned keychain.
    ///
    /// Apple's legacy add path can fall back to the current default keychain
    /// only when the explicit keychain handle is no longer available. This
    /// check turns that unreachable-in-practice case into an explicit failure
    /// instead of a silent write to another keychain. It never reads the key.
    fn confirm_stored(&self) -> Result<(), CredentialError> {
        match self.status()? {
            CredentialStatus::Present => Ok(()),
            CredentialStatus::Missing => Err(CredentialError::WriteNotConfirmed),
        }
    }

    /// Add the fixed item with the "any application" access object.
    ///
    /// Returns the raw Security.framework status so `store` can distinguish a
    /// duplicate from a real failure without hiding the numeric code.
    fn add_item(&self, key: &ApiKey) -> Result<(), OSStatus> {
        let access = allow_any_application_access()?;
        let mut add = ItemAddOptions::new(ItemAddValue::Data {
            class: ItemClass::generic_password(),
            data: CFData::from_buffer(key.expose().as_bytes()),
        });
        add.set_service(SERVICE)
            .set_account_name(ACCOUNT)
            .set_location(self.location());

        #[allow(deprecated)]
        let base = add.to_dictionary();
        let mut attributes = CFMutableDictionary::from(&base);
        let access_key = unsafe { CFString::wrap_under_get_rule(kSecAttrAccess) };
        attributes.add(&access_key.as_CFTypeRef(), &access.as_CFTypeRef());

        // SAFETY: `attributes` is a complete SecItemAdd dictionary with a
        // retained CFString key and SecAccess value; no result pointer is read.
        let status = unsafe { SecItemAdd(attributes.as_concrete_TypeRef(), std::ptr::null_mut()) };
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
        match self.add_item(key) {
            Ok(()) => self.confirm_stored(),
            Err(status) if status == errSecDuplicateItem => {
                let mut update = ItemUpdateOptions::new();
                update
                    .set_value(ItemUpdateValue::Data(CFData::from_buffer(
                        key.expose().as_bytes(),
                    )))
                    .set_class(ItemClass::generic_password())
                    .set_location(self.location());
                update_item(&self.search_options(), &update).map_err(map_error)?;
                self.confirm_stored()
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
