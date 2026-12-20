//! Alloto-only credential storage for the Alloto API key.
//!
//! The crate has one fixed identity and one native store per supported
//! platform:
//!
//! | Platform | Native store | Identity |
//! | --- | --- | --- |
//! | macOS | pinned user-domain default file Keychain | service [`SERVICE`], account [`ACCOUNT`] |
//! | Windows | disabled by default; the generic target is per-user, not app-isolated | target `ai.alloto.desktop/api-key` |
//!
//! There is no file, environment-variable, CLI-argument, or alternate-store
//! fallback. On other targets construction fails closed with
//! [`CredentialError::Unavailable`]. The backend never enumerates keychains,
//! reads an official client's credential, validates the key over the network,
//! or writes user/client configuration.
//!
//! On macOS the user-domain default file keychain is resolved once during
//! [`CredentialStore::native`], and its path is recorded. Queries and
//! creation pass that exact `SecKeychain`; they do not use the default
//! keychain search list or the Data Protection keychain. A missing keychain
//! fails closed.
//!
//! The macOS item is created with the default Keychain access object, which
//! trusts the current application. The same build can read and replace the
//! key, but a different build is denied or requires reauthorization. This
//! crate does not create an "allow any application" ACL and does not claim a
//! seamless cross-build upgrade: after an app update the user may need to
//! authorize the item again or re-enter the key. A failed replace never
//! deletes the previous item.
//!
//! [`CredentialStore::read_noninteractive`] is the startup/background read: it
//! temporarily disables Keychain user interaction for one query, returns
//! [`CredentialError::InteractionRequired`] or [`CredentialError::AccessDenied`]
//! when the item is locked or this build is unauthorized, and leaves the
//! stored item unchanged. [`CredentialStore::read`] is the interactive read and
//! may show the system prompt, so it must follow an explicit user action such
//! as "Load" or "Authorize". Neither method writes or falls back.
//!
//! Before a macOS save, the current user default must match the pinned
//! keychain and its file must still exist. The legacy Security framework
//! caches the user-domain default for a short interval (currently 30
//! seconds), so a change made by another process may not be visible until
//! then; while the cached view still names the pinned keychain the save stays
//! on that keychain and never switches to the new default. First save creates
//! a non-secret placeholder; only the exact item verified to belong to the
//! pinned keychain receives the key. If ownership cannot be confirmed, the
//! backend returns an error without looking for or deleting a rollback target.
//! There is no plaintext fallback.
//!
//! Windows Credential Manager generic credentials are scoped to the logged-in
//! user, not to an application. Until Alloto has a packaged/signed app identity
//! with app-bound protection, [`CredentialStore::native`] fails closed on
//! Windows and does not persist a key.
//!
//! # Blocking and GPUI integration
//!
//! Every method is synchronous and may block while the operating system shows
//! an unlock prompt. It must not run inside a GPUI render or update closure.
//! The D1 adapter should:
//!
//! 1. Keep one `Arc<CredentialStore>` and call it from a background task
//!    (`cx.background_executor()` or equivalent), then deliver the typed result
//!    back to the foreground through a channel.
//! 2. Serialize read/store/remove/status work. One process-wide gate serializes
//!    every native call across all stores and is held until the macOS
//!    interaction policy has been restored, because that policy is
//!    process-global. Keep one `Arc<CredentialStore>`; a second store in the
//!    same process waits on the same gate instead of running concurrently.
//! 3. Never call a store method from a nested callback, prompt handler, or
//!    `Drop` implementation that might run while another store call is in
//!    flight. That is the reentrancy rule; the gate does not make nested calls
//!    on the same thread safe.
//! 4. Treat [`CredentialError::InteractionRequired`] as "ask the user to unlock
//!    and retry later", not as a reason to read a file or fall back. Treat
//!    [`CredentialError::AccessDenied`] as a refusal or cancelled prompt; on a
//!    different app build it can mean the user must reauthorize or re-enter the
//!    key. On Windows, [`CredentialError::Unavailable`] from
//!    [`CredentialStore::native`] means persistent storage is intentionally
//!    disabled.
//!
//! # Secret handling
//!
//! The only long-lived in-memory secret this crate exposes is [`ApiKey`]. It
//! has a redacted `Debug`, no serialization, and zeroizes on drop. `ReadOutcome`
//! also has a redacted `Debug` because it contains `ApiKey`. Native APIs may
//! create short-lived copies internally; Windows buffers are scrubbed before
//! they are freed. Never put the result of [`ApiKey::expose`] in logs, reports,
//! errors, environment variables, or files.

#![warn(missing_docs)]
// Native calls outside the safe wrapper crates live in platform modules
// that opt in explicitly with `#![allow(unsafe_code)]`.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

mod backend;
mod error;
mod platform;
mod secret;

use std::sync::{Mutex, MutexGuard};

use backend::Backend;

pub use backend::{CredentialStatus, ReadOutcome, RemoveOutcome};
pub use error::{CredentialError, KeyIssue};
pub use secret::{ApiKey, MAX_SECRET_BYTES};

/// Fixed Keychain service / Credential Manager target prefix.
///
/// This identity belongs to Alloto only. Do not derive it from a client name,
/// a URL, an account name, or user input.
pub const SERVICE: &str = "ai.alloto.desktop";

/// Fixed Keychain account / Credential Manager user name.
pub const ACCOUNT: &str = "api-key";

/// Windows Credential Manager target. Kept separate so the unit test can
/// prove it equals `SERVICE/ACCOUNT`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) const WINDOWS_TARGET: &str = "ai.alloto.desktop/api-key";

/// Serializes every native credential operation in this process.
///
/// macOS Keychain interaction policy (`SecKeychain::disable_user_interaction`)
/// is process-wide, not per-store: a background read that disables prompts
/// would otherwise make an interactive read or save on another store fail
/// closed. The gate is therefore a single process-wide mutex shared by every
/// [`CredentialStore`], and it is held until the backend has restored the
/// previous policy.
static NATIVE_GATE: Mutex<()> = Mutex::new(());

fn lock_native() -> MutexGuard<'static, ()> {
    // A panic in a backend must not permanently brick every credential store.
    NATIVE_GATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The single Alloto API key store.
///
/// All methods block. Every store in the process acquires the same
/// process-wide gate. See the crate documentation for the GPUI/D1 background
/// and reentrancy rules.
pub struct CredentialStore {
    backend: Box<dyn Backend>,
}

impl CredentialStore {
    /// Create the store for the current platform.
    ///
    /// On macOS this resolves the user-domain default file keychain once,
    /// records its path, and fails closed if it is unavailable. It does not
    /// read, store, or delete a key. On Windows and on any other target it
    /// fails closed with [`CredentialError::Unavailable`].
    pub fn native() -> Result<Self, CredentialError> {
        Ok(Self {
            backend: Box::new(platform::NativeBackend::new()?),
        })
    }

    /// Read the fixed Alloto API key, or report that it is absent.
    ///
    /// Missing is an outcome, not an error. No fallback store is consulted.
    ///
    /// This call may show the operating-system authorization prompt on macOS
    /// (for example when a different app build created the item). Call it only
    /// after an explicit user action. For automatic load at startup use
    /// [`read_noninteractive`](Self::read_noninteractive).
    pub fn read(&self) -> Result<ReadOutcome, CredentialError> {
        let _gate = lock_native();
        self.backend.read()
    }

    /// Read the fixed Alloto API key without allowing an OS prompt.
    ///
    /// This is the method for an automatic load at startup or any other
    /// background path. On macOS it temporarily disables Keychain user
    /// interaction for this one query and restores the previous policy before
    /// returning. The process-wide gate is held until that restoration, so no
    /// other store can read or write while prompts are disabled. If the item is
    /// locked, or this app build is not authorized to decrypt it, the call
    /// returns [`CredentialError::InteractionRequired`] or
    /// [`CredentialError::AccessDenied`]; the stored item is left unchanged and
    /// the user can then choose to authorize access or re-enter the key.
    ///
    /// If interaction was already disabled by the caller, this method leaves it
    /// disabled. Missing and found remain outcomes, not errors. There is no
    /// fallback store and nothing is written.
    pub fn read_noninteractive(&self) -> Result<ReadOutcome, CredentialError> {
        let _gate = lock_native();
        self.backend.read_noninteractive()
    }

    /// Store (or replace) only the Alloto API key under the fixed identity.
    ///
    /// On macOS the first call creates generic-password item
    /// `ai.alloto.desktop` / `api-key` in the pinned user-domain default file
    /// keychain with the default app-bound access object; later calls replace
    /// that item. A different app build may be denied or require
    /// reauthorization; the caller must then ask the user to allow access or
    /// re-enter the key.
    ///
    /// If the operating system cannot create or update the item, the call
    /// returns a typed error and never writes a file, an environment variable,
    /// or another store. An unconfirmed create may leave a non-secret
    /// placeholder, but never triggers a delete or writes the API key to an
    /// unverified item. A failed replace does not delete the previous item.
    ///
    /// This does not validate the key against a server and does not write any
    /// user or client configuration.
    pub fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
        let _gate = lock_native();
        self.backend.store(key)
    }

    /// Delete only the fixed Alloto API key.
    ///
    /// Missing is an outcome, not an error.
    pub fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        let _gate = lock_native();
        self.backend.remove()
    }

    /// Check whether the fixed Alloto key exists without returning it.
    ///
    /// On macOS this uses an attributes-only Keychain query. On Windows the
    /// persistent backend is disabled by default; if a future build enables it,
    /// the fixed blob is read into the OS buffer and immediately freed without
    /// parsing or exposing it.
    pub fn status(&self) -> Result<CredentialStatus, CredentialError> {
        let _gate = lock_native();
        self.backend.status()
    }

    #[cfg(test)]
    fn with_backend(backend: impl Backend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use zeroize::Zeroize;

    use super::*;

    #[derive(Default)]
    struct MockState {
        value: Option<String>,
    }

    impl Drop for MockState {
        fn drop(&mut self) {
            if let Some(value) = &mut self.value {
                value.zeroize();
            }
        }
    }

    #[derive(Clone, Default)]
    struct Mock {
        state: Arc<Mutex<MockState>>,
        calls: Arc<Mutex<Vec<&'static str>>>,
        failure: Arc<Mutex<Option<CredentialError>>>,
    }

    impl Mock {
        fn log(&self, call: &'static str) {
            self.calls.lock().expect("mock calls").push(call);
        }

        fn fail_next(&self, error: CredentialError) {
            *self.failure.lock().expect("mock failure") = Some(error);
        }

        fn take_failure(&self) -> Option<CredentialError> {
            self.failure.lock().expect("mock failure").take()
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().expect("mock calls").clone()
        }
    }

    impl Backend for Mock {
        fn read(&self) -> Result<ReadOutcome, CredentialError> {
            self.log("read");
            if let Some(error) = self.take_failure() {
                return Err(error);
            }
            let state = self.state.lock().expect("mock state");
            match &state.value {
                Some(value) => ApiKey::from_stored(value.clone()).map(ReadOutcome::Found),
                None => Ok(ReadOutcome::Missing),
            }
        }

        fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
            self.log("store");
            if let Some(error) = self.take_failure() {
                return Err(error);
            }
            let mut state = self.state.lock().expect("mock state");
            if let Some(previous) = &mut state.value {
                previous.zeroize();
            }
            state.value = Some(key.expose().to_owned());
            Ok(())
        }

        fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
            self.log("remove");
            if let Some(error) = self.take_failure() {
                return Err(error);
            }
            let removed = self.state.lock().expect("mock state").value.take();
            match removed {
                Some(mut value) => {
                    value.zeroize();
                    Ok(RemoveOutcome::Removed)
                }
                None => Ok(RemoveOutcome::Missing),
            }
        }

        fn status(&self) -> Result<CredentialStatus, CredentialError> {
            self.log("status");
            if let Some(error) = self.take_failure() {
                return Err(error);
            }
            let present = self.state.lock().expect("mock state").value.is_some();
            Ok(if present {
                CredentialStatus::Present
            } else {
                CredentialStatus::Missing
            })
        }
    }

    fn key(value: &str) -> ApiKey {
        ApiKey::parse(value).expect("test key")
    }

    #[test]
    fn fixed_identity_is_alloto_only() {
        assert_eq!(SERVICE, "ai.alloto.desktop");
        assert_eq!(ACCOUNT, "api-key");
        assert_eq!(format!("{SERVICE}/{ACCOUNT}"), WINDOWS_TARGET);
    }

    #[test]
    fn missing_read_and_status_are_outcomes() {
        let mock = Mock::default();
        let store = CredentialStore::with_backend(mock.clone());

        assert!(matches!(store.read(), Ok(ReadOutcome::Missing)));
        assert_eq!(store.status().expect("status"), CredentialStatus::Missing);
        assert_eq!(mock.calls(), ["read", "status"]);
    }

    #[test]
    fn noninteractive_read_uses_the_same_outcome_contract() {
        let mock = Mock::default();
        let store = CredentialStore::with_backend(mock.clone());
        let api_key = key("alloto-unit-test-key");

        assert!(matches!(
            store.read_noninteractive(),
            Ok(ReadOutcome::Missing)
        ));

        store.store(&api_key).expect("store");
        match store.read_noninteractive().expect("noninteractive read") {
            ReadOutcome::Found(found) => assert!(
                found.expose() == api_key.expose(),
                "noninteractive read returned a different key"
            ),
            ReadOutcome::Missing => panic!("stored key was not found without prompts"),
        }
        assert_eq!(mock.calls(), ["read", "store", "read"]);

        mock.fail_next(CredentialError::InteractionRequired);
        assert_eq!(
            store.read_noninteractive().map(|_| ()),
            Err(CredentialError::InteractionRequired)
        );
    }

    #[test]
    fn store_read_status_remove_contract() {
        let mock = Mock::default();
        let store = CredentialStore::with_backend(mock.clone());
        let api_key = key("alloto-unit-test-key");

        store.store(&api_key).expect("store");
        assert_eq!(store.status().expect("status"), CredentialStatus::Present);

        match store.read().expect("read") {
            ReadOutcome::Found(found) => {
                assert!(
                    found.expose() == api_key.expose(),
                    "stored key did not match"
                )
            }
            ReadOutcome::Missing => panic!("stored key was not found"),
        }

        assert_eq!(store.remove().expect("remove"), RemoveOutcome::Removed);
        assert!(matches!(store.read(), Ok(ReadOutcome::Missing)));
        assert_eq!(
            store.remove().expect("remove again"),
            RemoveOutcome::Missing
        );
        assert_eq!(
            mock.calls(),
            ["store", "status", "read", "remove", "read", "remove"]
        );
    }

    #[test]
    fn failed_replace_keeps_the_previous_value() {
        let mock = Mock::default();
        let store = CredentialStore::with_backend(mock.clone());
        let first = key("alloto-unit-test-key-one");
        let second = key("alloto-unit-test-key-two");

        store.store(&first).expect("first store");
        mock.fail_next(CredentialError::InteractionRequired);
        assert_eq!(
            store.store(&second),
            Err(CredentialError::InteractionRequired)
        );
        assert_eq!(store.status().expect("status"), CredentialStatus::Present);

        match store.read().expect("read") {
            ReadOutcome::Found(found) => {
                assert!(
                    found.expose() == first.expose(),
                    "failed replace changed the key"
                )
            }
            ReadOutcome::Missing => panic!("failed replace removed the previous key"),
        }
    }

    #[test]
    fn typed_errors_are_secret_free() {
        let secret = "fake-secret-for-redaction-test";
        let errors = [
            CredentialError::InvalidKey(KeyIssue::TooLong),
            CredentialError::InvalidStoredValue,
            CredentialError::AccessDenied,
            CredentialError::InteractionRequired,
            CredentialError::Unavailable,
            CredentialError::WriteNotConfirmed,
            CredentialError::Platform { code: -25308 },
        ];

        for error in errors {
            let debug = format!("{error:?}");
            let display = error.to_string();
            assert!(!debug.contains(secret));
            assert!(!display.contains(secret));
        }
    }

    #[test]
    fn backend_errors_are_returned_unchanged() {
        let mock = Mock::default();
        let store = CredentialStore::with_backend(mock.clone());

        mock.fail_next(CredentialError::Unavailable);
        assert_eq!(store.status(), Err(CredentialError::Unavailable));

        mock.fail_next(CredentialError::AccessDenied);
        assert_eq!(store.remove(), Err(CredentialError::AccessDenied));

        mock.fail_next(CredentialError::InteractionRequired);
        assert_eq!(
            store.read().map(|_| ()),
            Err(CredentialError::InteractionRequired)
        );

        mock.fail_next(CredentialError::Platform { code: -25308 });
        assert_eq!(
            store.store(&key("alloto-unit-test-key")),
            Err(CredentialError::Platform { code: -25308 })
        );
    }

    #[test]
    fn store_is_send_and_sync_for_background_callers() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<CredentialStore>();
        assert_send_sync::<ApiKey>();
        assert_send_sync::<CredentialError>();
    }

    fn parse_error(value: impl Into<String>) -> CredentialError {
        ApiKey::parse(value).expect_err("invalid key")
    }

    #[test]
    fn api_key_rejects_empty_control_and_oversized_values() {
        assert_eq!(
            parse_error(""),
            CredentialError::InvalidKey(KeyIssue::Empty)
        );
        assert_eq!(
            parse_error("   "),
            CredentialError::InvalidKey(KeyIssue::Empty)
        );
        assert_eq!(
            parse_error("key\nvalue"),
            CredentialError::InvalidKey(KeyIssue::ControlCharacter)
        );
        assert_eq!(
            parse_error("key\0value"),
            CredentialError::InvalidKey(KeyIssue::ControlCharacter)
        );
        assert_eq!(
            parse_error("a".repeat(MAX_SECRET_BYTES + 1)),
            CredentialError::InvalidKey(KeyIssue::TooLong)
        );
        assert!(ApiKey::parse("a".repeat(MAX_SECRET_BYTES)).is_ok());
    }

    #[test]
    fn debug_output_never_contains_the_secret() {
        let api_key = key("alloto-unit-test-key");
        let debug = format!("{api_key:?}");
        assert!(!debug.contains(api_key.expose()));
        assert_eq!(debug, "ApiKey(<redacted>)");

        let outcome = ReadOutcome::Found(key("alloto-unit-test-key"));
        let debug = format!("{outcome:?}");
        assert!(!debug.contains("alloto-unit-test-key"));
        assert!(debug.contains("<redacted>"));
    }

    fn native_gate_is_free() -> bool {
        match NATIVE_GATE.try_lock() {
            Ok(guard) => {
                drop(guard);
                true
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                drop(poisoned.into_inner());
                true
            }
            Err(std::sync::TryLockError::WouldBlock) => false,
        }
    }

    /// Synthetic model of the process-wide macOS interaction policy.
    ///
    /// The real backend installs the no-prompt policy inside
    /// `read_noninteractive` and restores it before returning. The store must
    /// hold the process-wide gate for that entire window.
    struct BackgroundRead {
        entered: Mutex<Option<Sender<()>>>,
        release: Mutex<Option<Receiver<()>>>,
        policy: Arc<AtomicBool>,
        log: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Backend for BackgroundRead {
        fn read(&self) -> Result<ReadOutcome, CredentialError> {
            unreachable!("the background test backend only serves noninteractive reads")
        }

        fn read_noninteractive(&self) -> Result<ReadOutcome, CredentialError> {
            self.log.lock().expect("log").push("background-enter");
            assert!(
                self.policy.load(Ordering::SeqCst),
                "the background read must start with interaction allowed"
            );
            self.policy.store(false, Ordering::SeqCst);
            if let Some(entered) = self.entered.lock().expect("entered").take() {
                entered.send(()).expect("signal background entry");
            }
            self.release
                .lock()
                .expect("release")
                .take()
                .expect("release sender")
                .recv()
                .expect("wait for release");
            self.policy.store(true, Ordering::SeqCst);
            self.log.lock().expect("log").push("background-exit");
            Ok(ReadOutcome::Missing)
        }

        fn store(&self, _key: &ApiKey) -> Result<(), CredentialError> {
            unreachable!("the background test backend never stores")
        }

        fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
            unreachable!("the background test backend never removes")
        }
    }

    struct InteractiveRead {
        policy: Arc<AtomicBool>,
        observed: Arc<Mutex<Option<bool>>>,
        log: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Backend for InteractiveRead {
        fn read(&self) -> Result<ReadOutcome, CredentialError> {
            self.log.lock().expect("log").push("interactive-enter");
            *self.observed.lock().expect("observed") = Some(self.policy.load(Ordering::SeqCst));
            Ok(ReadOutcome::Missing)
        }

        fn store(&self, _key: &ApiKey) -> Result<(), CredentialError> {
            unreachable!("the interactive test backend never stores")
        }

        fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
            unreachable!("the interactive test backend never removes")
        }
    }

    #[test]
    fn process_gate_serializes_stores_and_restores_policy_before_release() {
        let policy = Arc::new(AtomicBool::new(true));
        let log = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::new(Mutex::new(None));

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let background = CredentialStore::with_backend(BackgroundRead {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
            policy: Arc::clone(&policy),
            log: Arc::clone(&log),
        });
        let interactive = CredentialStore::with_backend(InteractiveRead {
            policy: Arc::clone(&policy),
            observed: Arc::clone(&observed),
            log: Arc::clone(&log),
        });

        let background_thread = thread::spawn(move || background.read_noninteractive());
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the background read must enter its backend");
        assert!(
            !native_gate_is_free(),
            "the process-wide gate must be held for the whole native query"
        );
        assert!(
            !policy.load(Ordering::SeqCst),
            "the background query must have installed the no-prompt policy"
        );

        let (started_tx, started_rx) = mpsc::channel();
        let interactive_thread = thread::spawn(move || {
            started_tx
                .send(())
                .expect("signal before the interactive call");
            interactive.read()
        });
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the interactive call must start");
        // The background backend still holds the gate here, so a correct
        // process-wide gate cannot let the interactive backend run. Bounded
        // only to give the spawned thread time to reach the gate; this is a
        // negative check, so a slow runner cannot make it fail spuriously.
        thread::sleep(Duration::from_millis(500));
        assert!(
            !log.lock().expect("log").contains(&"interactive-enter"),
            "an interactive read on another store overlapped the background query"
        );
        assert!(
            observed.lock().expect("observed").is_none(),
            "the interactive backend must not run while interaction is disabled"
        );

        release_tx.send(()).expect("release the background query");
        background_thread
            .join()
            .expect("background thread")
            .expect("background read");
        interactive_thread
            .join()
            .expect("interactive thread")
            .expect("interactive read");

        assert!(
            policy.load(Ordering::SeqCst),
            "the background query must restore interaction before releasing the gate"
        );
        assert_eq!(
            *observed.lock().expect("observed"),
            Some(true),
            "the interactive read must observe the restored policy"
        );
        assert_eq!(
            log.lock().expect("log").as_slice(),
            ["background-enter", "background-exit", "interactive-enter"],
            "the background query must finish and restore policy before the interactive read starts"
        );
    }
}
