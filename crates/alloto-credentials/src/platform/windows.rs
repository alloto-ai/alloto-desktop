//! Windows Credential Manager backend.
//!
//! The backend uses separate fixed generic targets for login and cleanup,
//! with `CRED_PERSIST_LOCAL_MACHINE` for the current machine and user. It
//! calls `CredReadW`, `CredWriteW`, and `CredDeleteW` for that target only in
//! the product; an ignored unit-test fixture uses a disjoint target instead.
//! This module never calls `CredEnumerateW` and never reads or deletes another
//! application's credential.
//!
//! A generic credential is scoped to the logged-in Windows user, not to an
//! application. Any process running as the same user could read or replace the
//! target, so this backend provides persistence, not app-bound isolation. There
//! is no migration from another store and no fallback.
//!
//! Any credential blob returned by `CredReadW` is scrubbed with `zeroize` when
//! its pointer and length are bounded and valid, then freed.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BUSY, ERROR_NO_SUCH_LOGON_SESSION, ERROR_NOT_ENOUGH_MEMORY,
    ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, GetLastError,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use zeroize::Zeroize;

use crate::backend::{Backend, CredentialStatus, ReadOutcome, RemoveOutcome};
use crate::error::{CredentialError, KeyIssue};
use crate::secret::{ApiKey, MAX_SECRET_BYTES};
use crate::{ACCOUNT, WINDOWS_TARGET};

#[cfg(test)]
mod native_test;

pub(crate) struct NativeBackend {
    target: &'static str,
    #[cfg(test)]
    test_target: Option<String>,
}

impl NativeBackend {
    pub(crate) fn new() -> Result<Self, CredentialError> {
        // Construction is inert. The fixed target is opened only by an
        // explicit read, status, save, or remove call.
        Ok(Self {
            target: WINDOWS_TARGET,
            #[cfg(test)]
            test_target: None,
        })
    }

    fn target(&self) -> &str {
        #[cfg(test)]
        if let Some(target) = &self.test_target {
            return target;
        }
        self.target
    }

    pub(crate) fn cleanup() -> Result<Self, CredentialError> {
        Ok(Self {
            target: "ai.alloto.desktop/pending-browser-revocations",
            #[cfg(test)]
            test_target: None,
        })
    }

    pub(crate) fn replace_cleanup(&self, record: Option<&ApiKey>) -> Result<(), CredentialError> {
        match record {
            Some(record) => self.store(record),
            None => self.remove().map(|_| ()),
        }
    }
}

impl Backend for NativeBackend {
    fn read(&self) -> Result<ReadOutcome, CredentialError> {
        let target = wide(self.target());
        let mut raw: *mut CREDENTIALW = ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return if code == ERROR_NOT_FOUND {
                Ok(ReadOutcome::Missing)
            } else {
                Err(map_win32_error(code))
            };
        }
        if raw.is_null() {
            return Err(CredentialError::InvalidStoredValue);
        }

        let mut guard = CredentialGuard::new(raw);
        guard.scrub_if_safe();
        let credential = guard.credential();
        let size = credential.CredentialBlobSize as usize;
        if credential.Type != CRED_TYPE_GENERIC
            || size == 0
            || size > MAX_SECRET_BYTES
            || credential.CredentialBlob.is_null()
        {
            return Err(CredentialError::InvalidStoredValue);
        }

        let bytes = unsafe { std::slice::from_raw_parts(credential.CredentialBlob, size) };
        let value = match String::from_utf8(bytes.to_vec()) {
            Ok(value) => value,
            Err(error) => {
                let mut invalid = error.into_bytes();
                invalid.zeroize();
                return Err(CredentialError::InvalidStoredValue);
            }
        };

        ApiKey::from_stored(value).map(ReadOutcome::Found)
    }

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
        let mut target = wide(self.target());
        let mut user = wide(ACCOUNT);
        let size = u32::try_from(key.expose().len())
            .map_err(|_| CredentialError::InvalidKey(KeyIssue::TooLong))?;

        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            CredentialBlobSize: size,
            CredentialBlob: key.expose().as_bytes().as_ptr().cast_mut(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: user.as_mut_ptr(),
            ..CREDENTIALW::default()
        };

        let ok = unsafe { CredWriteW(&credential, 0) };
        if ok == 0 {
            Err(map_win32_error(unsafe { GetLastError() }))
        } else {
            Ok(())
        }
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        let target = wide(self.target());
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok != 0 {
            return Ok(RemoveOutcome::Removed);
        }

        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_FOUND {
            Ok(RemoveOutcome::Missing)
        } else {
            Err(map_win32_error(code))
        }
    }

    fn status(&self) -> Result<CredentialStatus, CredentialError> {
        // Credential Manager has no metadata-only presence call. Read the
        // target and let the guard free the blob; never parse or expose
        // it here, so presence does not depend on the stored bytes being valid.
        let target = wide(self.target());
        let mut raw: *mut CREDENTIALW = ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return if code == ERROR_NOT_FOUND {
                Ok(CredentialStatus::Missing)
            } else {
                Err(map_win32_error(code))
            };
        }
        if raw.is_null() {
            return Err(CredentialError::InvalidStoredValue);
        }
        let mut guard = CredentialGuard::new(raw);
        guard.scrub_if_safe();
        Ok(CredentialStatus::Present)
    }
}

/// Frees the buffer returned by `CredReadW` and scrubs a bounded plaintext
/// blob first, even if a later step unwinds.
struct CredentialGuard {
    raw: *mut CREDENTIALW,
    scrub: Option<(*mut u8, usize)>,
}

impl CredentialGuard {
    fn new(raw: *mut CREDENTIALW) -> Self {
        Self { raw, scrub: None }
    }

    fn credential(&self) -> &CREDENTIALW {
        // SAFETY: callers construct the guard only from a successful
        // `CredReadW`, which returns a non-null, valid credential pointer.
        unsafe { &*self.raw }
    }

    /// Mark the blob for zeroization only when both its pointer and length are
    /// safe to touch. Oversized or null blobs are freed without a manual write.
    fn scrub_if_safe(&mut self) {
        let credential = self.credential();
        let size = credential.CredentialBlobSize as usize;
        let blob = credential.CredentialBlob;
        if size > 0 && size <= MAX_SECRET_BYTES && !blob.is_null() {
            self.scrub = Some((blob, size));
        }
    }
}

impl Drop for CredentialGuard {
    fn drop(&mut self) {
        if let Some((blob, size)) = self.scrub.take() {
            // SAFETY: `scrub_if_safe` set this only for a non-null pointer with
            // a bounded length returned by `CredReadW`; the buffer is writable
            // and still owned by the credential until `CredFree` below.
            unsafe { std::slice::from_raw_parts_mut(blob, size).zeroize() };
        }
        if !self.raw.is_null() {
            // SAFETY: `raw` came from `CredReadW` and is freed exactly once.
            unsafe { CredFree(self.raw as *const c_void) };
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn map_win32_error(code: u32) -> CredentialError {
    match code {
        ERROR_ACCESS_DENIED => CredentialError::AccessDenied,
        ERROR_NO_SUCH_LOGON_SESSION
        | ERROR_BUSY
        | ERROR_NOT_ENOUGH_MEMORY
        | ERROR_NOT_SUPPORTED => CredentialError::Unavailable,
        code => CredentialError::Platform {
            code: i64::from(code),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construction_is_available_without_touching_credential_manager() {
        let backend = NativeBackend::new().expect("inert native backend");
        assert_eq!(backend.target(), "ai.alloto.desktop/api-key");
    }

    #[test]
    fn identity_is_null_terminated_utf16() {
        assert_ne!(NativeBackend::cleanup().unwrap().target(), WINDOWS_TARGET);
        let encoded = wide(WINDOWS_TARGET);
        assert_eq!(encoded.last(), Some(&0));
        assert_eq!(
            String::from_utf16(&encoded[..encoded.len() - 1]).expect("UTF-16 target"),
            WINDOWS_TARGET
        );
    }

    #[test]
    fn classifies_known_win32_statuses_without_touching_credential_manager() {
        assert_eq!(
            map_win32_error(ERROR_ACCESS_DENIED),
            CredentialError::AccessDenied
        );
        assert_eq!(
            map_win32_error(ERROR_NO_SUCH_LOGON_SESSION),
            CredentialError::Unavailable
        );
        assert_eq!(map_win32_error(ERROR_BUSY), CredentialError::Unavailable);
        assert_eq!(
            map_win32_error(ERROR_NOT_FOUND),
            CredentialError::Platform { code: 1168 }
        );
        assert_eq!(
            map_win32_error(1234),
            CredentialError::Platform { code: 1234 }
        );
    }
}
