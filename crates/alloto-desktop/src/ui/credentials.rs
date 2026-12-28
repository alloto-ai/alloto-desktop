//! Explicit Key entry and credential status for the ordinary launch.
//!
//! On macOS, an ordinary window may attempt exactly one non-interactive read of
//! the saved key at startup when a readable stored remember-key preference is
//! on. On Windows the same one startup read runs when a readable preference
//! record either leaves the choice unset (the Windows default is on) or sets it
//! on, and never runs when an explicit off is stored or the preference choice
//! cannot be loaded. That read asks the platform not to show a prompt. It never
//! retries by itself; on macOS denial or required interaction leaves the stored
//! item untouched and offers only an explicit retry or entering a new key,
//! while on Windows a missing, unreadable or invalid stored item leaves the key
//! blank without a startup error. Reading interactively and saving remain
//! explicit user actions. Startup read, explicit read, and save all run on the
//! background executor through one reused store. Only one request is in flight
//! at a time; a result that belongs to an older request is released without
//! being applied.
//!
//! A successful startup read and the Continue button use the same read-only
//! model-list check off the UI thread. Each check has its own request id and
//! key revision, so a late result for a replaced key is discarded. Explicit
//! loads wait for Continue, and saves never trigger a second check.
//!
//! Replacing a key that a platform persists requires a successful explicit Test
//! of the current draft revision. Test itself never writes. A failed Test, a
//! Test for an earlier revision, or a newer Test still in flight keeps Save
//! unavailable, so an unverified draft cannot overwrite the stored key.
//!
//! The Settings sync uses the same read-only transport against the current
//! active key, with its own request id and key revision. It never reads the
//! store by itself and never uses a draft that was not saved or loaded.
//!
//! The draft and active secret live here, outside the cloned and debuggable
//! [`super::model::UiState`]. Both are zeroized on drop, have no `Debug` or
//! `Clone`, and are never serialized. The field only ever shows a fixed mask;
//! the custom-drawn field installs no native text-input handler, so the
//! platform accessibility tree never receives the plaintext. Pasting is a
//! single explicit action that accepts one plain-text line.
//!
//! macOS uses the fixed Alloto Keychain item and Windows uses the fixed
//! current-user Credential Manager generic target from `alloto-credentials`.
//! Neither substitutes a file or another store. Windows persistence is scoped
//! to the Windows account, not to the app, so it is not an isolation guarantee.
//! Deleting the saved key is an explicit Settings action on both platforms; it
//! calls only the same fixed item remove operation and never logs or prints the
//! secret. A reopened window performs the one non-interactive startup read
//! described above when its platform policy allows it: both platforms need a
//! readable preference record, macOS needs remember on, and Windows defaults it
//! on when a readable record has no stored choice yet. An explicit off or an
//! unreadable, corrupt, or unbound preference choice fails closed with no
//! startup read.

#[cfg(any(target_os = "macos", target_os = "windows", test))]
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use zeroize::Zeroize;

#[cfg(any(target_os = "macos", target_os = "windows"))]
use alloto_credentials::CredentialStore;
use alloto_credentials::{ApiKey, CredentialError, KeyIssue, MAX_SECRET_BYTES, RemoveOutcome};

use super::contract::{ApiKey as UiApiKey, Issue as UiIssue, KeyValidation, KeyValidator};
use super::credential_recovery::{
    RecoveryAction, RecoveryOperation, RecoveryPolicy, RecoveryReadKind,
};
#[cfg(feature = "test-endpoint")]
use super::ordinary::MANUAL_WINDOW_FIXTURE_KEY;

/// The fixed mask drawn for any non-empty key. Its length never reveals the
/// secret's length or any of its characters.
pub const KEY_MASK: &str = "••••••••";

/// Whether the current build can persist the key, accepts it for this run only,
/// or has no usable credential service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CredentialAvailability {
    /// A native credential store is available: the macOS Keychain item or the
    /// Windows current-user Credential Manager generic target. Windows is
    /// per-user persistence, not app-bound isolation.
    Persistent,
    /// The key is kept for this process only and is not persisted. This is the
    /// explicit test-endpoint/synthetic fallback, not the Windows product path.
    SessionOnly,
    /// No credential path exists in this build. Nothing is substituted.
    #[default]
    Unavailable,
}

/// The credential result shown on the Key screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyEntryStatus {
    /// No explicit load or save has happened in this session.
    Idle,
    /// A startup or explicit read is in flight.
    Loading,
    Saving,
    /// An explicit removal of the saved fixed item is in flight.
    Removing,
    /// The stored key was read and is available for this run.
    Loaded,
    /// The explicit save finished, the stored value is active, and the draft was
    /// cleared.
    Saved,
    /// The fixed Alloto item does not exist.
    Missing,
    /// The native service refused access, or the user did not approve a prompt.
    /// The native API cannot reliably distinguish a refusal from a cancelled
    /// prompt, so the UI says exactly that instead of claiming a cancellation.
    Denied,
    /// The platform needs an extra user step before it can return the saved
    /// key. A background read cannot tell a true lock from a build that needs
    /// authorization, so the UI offers an explicit load or a new key without
    /// claiming either cause.
    InteractionRequired,
    /// No credential service is available in this build.
    Unavailable,
    /// The candidate was rejected before any store call.
    Invalid(KeyIssue),
    /// An explicit paste found no text on the clipboard. The draft is unchanged.
    NothingToPaste,
    /// The manual acceptance window rejected input outside its public fixture.
    ManualFixtureOnly,
    /// A save failed. The previous active and stored key are unchanged, and the
    /// masked draft is retained for an explicit retry.
    Unsaved(CredentialError),
    /// The key is active for this process only; it was not persisted.
    SessionOnly,
    /// Any other secret-free credential failure.
    Failed(CredentialError),
}

/// Why an attempted edit did not change the draft. No secret is included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEditError {
    /// The candidate was empty, too long, or contained a control character.
    Invalid(KeyIssue),
    ManualFixtureOnly,
    /// A save is in flight. Writing must finish before the draft can change, so
    /// the UI cannot create overlapping or stale write results.
    Busy,
}

/// Blocking credential operations. Production calls one reused
/// [`alloto_credentials::CredentialStore`]; tests inject an in-memory fake so
/// no native store, clipboard, network, or user home is touched.
pub trait CredentialApi: Send + Sync {
    fn availability(&self) -> CredentialAvailability;

    /// Interactive read. It may cause the operating system to ask the user to
    /// unlock the store or allow access, so call it only after an explicit user
    /// action.
    fn read(&self) -> Result<Option<ApiKey>, CredentialError>;

    /// Read without allowing an operating-system prompt.
    ///
    /// This is the startup/background contract. An implementation that cannot
    /// suppress interaction must fail closed instead of falling back to
    /// [`Self::read`].
    fn read_noninteractive(&self) -> Result<Option<ApiKey>, CredentialError>;

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError>;

    /// Delete only the fixed Alloto item. Missing is an outcome, not an error.
    fn remove(&self) -> Result<RemoveOutcome, CredentialError>;

    /// Independent of the saved login. Cleanup must never fall back to the
    /// login item, an interactive read or the ordinary preferences file.
    fn read_cleanup(&self) -> Result<Option<ApiKey>, CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn write_cleanup(&self, _record: Option<&ApiKey>) -> Result<(), CredentialError> {
        Err(CredentialError::Unavailable)
    }
}

/// Production credentials. Construction is cheap and does not touch the native
/// store: macOS and Windows create and keep one store on the first explicit
/// operation. Each target compiles only its own backend.
pub fn platform_credentials() -> Arc<dyn CredentialApi> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        Arc::new(NativeCredentials::default())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Arc::new(UnavailableCredentials)
    }
}

/// Keep a successful initialization, but let a failed one be tried again.
///
/// Native store construction can fail for a transient reason. Caching that
/// failure would make every later user-triggered retry fail without touching
/// the platform. Only a constructed value is stored here.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn cache_only_success<T, E>(
    slot: &OnceLock<T>,
    init: impl FnOnce() -> Result<T, E>,
) -> Result<&T, E> {
    if let Some(value) = slot.get() {
        return Ok(value);
    }
    let value = init()?;
    // Another thread may have won the race. Either way the slot now holds a
    // successfully constructed value.
    let _ = slot.set(value);
    Ok(slot.get().expect("a successful value was just initialized"))
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[derive(Default)]
struct NativeCredentials {
    store: OnceLock<CredentialStore>,
    cleanup: OnceLock<alloto_credentials::CleanupStore>,
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl NativeCredentials {
    fn store(&self) -> Result<&CredentialStore, CredentialError> {
        cache_only_success(&self.store, CredentialStore::native)
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl CredentialApi for NativeCredentials {
    fn availability(&self) -> CredentialAvailability {
        CredentialAvailability::Persistent
    }

    fn read(&self) -> Result<Option<ApiKey>, CredentialError> {
        read_outcome(self.store()?.read()?)
    }

    fn read_noninteractive(&self) -> Result<Option<ApiKey>, CredentialError> {
        read_outcome(self.store()?.read_noninteractive()?)
    }

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
        self.store()?.store(key)
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        self.store()?.remove()
    }

    fn read_cleanup(&self) -> Result<Option<ApiKey>, CredentialError> {
        let store = cache_only_success(&self.cleanup, alloto_credentials::CleanupStore::native)?;
        read_outcome(store.read()?)
    }

    fn write_cleanup(&self, record: Option<&ApiKey>) -> Result<(), CredentialError> {
        cache_only_success(&self.cleanup, alloto_credentials::CleanupStore::native)?.replace(record)
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn read_outcome(
    outcome: alloto_credentials::ReadOutcome,
) -> Result<Option<ApiKey>, CredentialError> {
    match outcome {
        alloto_credentials::ReadOutcome::Found(key) => Ok(Some(key)),
        alloto_credentials::ReadOutcome::Missing => Ok(None),
    }
}

#[cfg(any(test, feature = "test-endpoint"))]
pub(super) struct SessionOnlyCredentials;

#[cfg(any(test, feature = "test-endpoint"))]
impl CredentialApi for SessionOnlyCredentials {
    fn availability(&self) -> CredentialAvailability {
        CredentialAvailability::SessionOnly
    }

    fn read(&self) -> Result<Option<ApiKey>, CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn read_noninteractive(&self) -> Result<Option<ApiKey>, CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn store(&self, _key: &ApiKey) -> Result<(), CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        Err(CredentialError::Unavailable)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
struct UnavailableCredentials;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl CredentialApi for UnavailableCredentials {
    fn availability(&self) -> CredentialAvailability {
        CredentialAvailability::Unavailable
    }

    fn read(&self) -> Result<Option<ApiKey>, CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn read_noninteractive(&self) -> Result<Option<ApiKey>, CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn store(&self, _key: &ApiKey) -> Result<(), CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        Err(CredentialError::Unavailable)
    }
}

/// A zeroizing secret buffer with no `Debug`, `Clone`, or serialization.
struct SecretBuffer {
    value: String,
}

impl SecretBuffer {
    fn new() -> Self {
        Self {
            value: String::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    fn len(&self) -> usize {
        self.value.len()
    }

    fn push(&mut self, value: &str) {
        self.value.push_str(value);
    }

    fn pop(&mut self) {
        self.value.pop();
    }

    fn clear(&mut self) {
        self.value.zeroize();
    }

    fn candidate(&self) -> String {
        // Match the model request parser so Save stores exactly what Test sent.
        self.value.trim().to_owned()
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InFlight {
    Load {
        generation: u64,
        operation: RecoveryOperation,
    },
    Save(u64),
    Remove(u64),
}

/// The private draft and active secret held by [`super::model::UiSession`].
///
/// This type deliberately does not implement `Debug` or `Clone`.
pub struct KeyEntry {
    api: Arc<dyn CredentialApi>,
    availability: CredentialAvailability,
    draft: SecretBuffer,
    active: Option<ApiKey>,
    #[cfg(feature = "test-endpoint")]
    manual_fixture_only: bool,
    status: KeyEntryStatus,
    recovery: RecoveryPolicy,
    generation: u64,
    /// The revision of the draft that a successful explicit Test accepted.
    /// A replacement on a persistent platform requires this to still match.
    validated_revision: Option<u64>,
    in_flight: Option<InFlight>,
    validation_request: u64,
    validation_in_flight: bool,
    sync_request: u64,
    sync_in_flight: bool,
}

impl KeyEntry {
    pub fn new(api: Arc<dyn CredentialApi>) -> Self {
        let availability = api.availability();
        Self {
            api,
            availability,
            draft: SecretBuffer::new(),
            active: None,
            #[cfg(feature = "test-endpoint")]
            manual_fixture_only: false,
            status: if availability == CredentialAvailability::Unavailable {
                KeyEntryStatus::Unavailable
            } else {
                KeyEntryStatus::Idle
            },
            recovery: RecoveryPolicy::new(availability),
            generation: 0,
            validated_revision: None,
            in_flight: None,
            validation_request: 0,
            validation_in_flight: false,
            sync_request: 0,
            sync_in_flight: false,
        }
    }

    #[cfg(feature = "test-endpoint")]
    pub(super) fn manual_fixture() -> Self {
        Self {
            manual_fixture_only: true,
            ..Self::new(Arc::new(SessionOnlyCredentials))
        }
    }

    pub fn availability(&self) -> CredentialAvailability {
        self.availability
    }

    pub fn status(&self) -> &KeyEntryStatus {
        &self.status
    }

    pub fn can_accept_input(&self) -> bool {
        self.availability != CredentialAvailability::Unavailable
    }

    /// Editing is allowed during a read so the read can be made stale, but not
    /// during a write: a started store call (save or remove) must finish before
    /// the draft can change or another write can overlap it.
    pub fn accepts_edits(&self) -> bool {
        self.can_accept_input() && !self.is_writing()
    }

    pub fn is_saving(&self) -> bool {
        matches!(self.in_flight, Some(InFlight::Save(_)))
    }

    pub fn is_removing(&self) -> bool {
        matches!(self.in_flight, Some(InFlight::Remove(_)))
    }

    /// True while either credential write (save or remove) is in flight.
    pub fn is_writing(&self) -> bool {
        self.is_saving() || self.is_removing()
    }

    /// Whether the explicit Change Key action may start.
    ///
    /// A save or remove already writing the fixed item must finish first, so a
    /// navigation away cannot invalidate its result mid-flight or discard the
    /// key state it is about to establish.
    pub fn can_change_key(&self) -> bool {
        !self.is_writing()
    }

    /// Whether the explicit Settings action may delete the saved fixed item.
    ///
    /// Only a persistent platform with an active key can remove. A draft or
    /// any credential/validation/sync operation in flight keeps this false, so
    /// a removal can never overlap another store call or discard unsaved input.
    pub fn can_remove(&self) -> bool {
        self.availability == CredentialAvailability::Persistent
            && self.has_active()
            && !self.has_draft()
            && self.in_flight.is_none()
            && !self.validation_in_flight
            && !self.sync_in_flight
    }

    pub fn has_draft(&self) -> bool {
        !self.draft.is_empty()
    }

    pub fn has_active(&self) -> bool {
        self.active.is_some()
    }

    /// A replacement draft can be valid even though saving it failed.
    pub(crate) fn active_matches(&self, candidate: &str) -> bool {
        self.active
            .as_ref()
            .is_some_and(|key| key.expose() == candidate)
    }

    pub fn is_pending(&self) -> bool {
        self.in_flight.is_some()
    }

    pub(crate) fn reading_startup_key(&self) -> bool {
        matches!(self.in_flight, Some(InFlight::Load { operation, .. })
            if operation.kind() == RecoveryReadKind::WithoutPrompt)
    }

    /// True while a model-list check is in flight.
    pub fn is_validating(&self) -> bool {
        self.validation_in_flight
    }

    /// True while a Settings model-list sync is in flight.
    pub fn is_syncing(&self) -> bool {
        self.sync_in_flight
    }

    /// The current key revision. It changes on every accepted edit, rejected
    /// input, load, save, clear, and Change Key, so evidence can be bound to it.
    pub(crate) fn revision(&self) -> u64 {
        self.generation
    }

    /// Whether the explicit Test action may start. It needs a private draft or
    /// an active key, no credential operation in flight, and no check already
    /// running. It does not depend on a previous save or load result.
    pub fn can_start_test(&self) -> bool {
        self.can_accept_input()
            && self.in_flight.is_none()
            && !self.validation_in_flight
            && !self.sync_in_flight
            && (self.has_usable_draft() || (!self.has_draft() && self.has_active()))
    }

    /// Whether the explicit Save action may start.
    ///
    /// A persistent platform keeps the old stored key until a save succeeds, so
    /// replacing it needs a successful explicit Test of this exact draft
    /// revision. Session-only input is kept in memory for this run and replaces
    /// no stored item, so it is not gated on Test. The Test itself never writes,
    /// and a failed, stale, or still-running Test leaves this `false`.
    pub fn can_save(&self) -> bool {
        if !self.accepts_edits() || self.in_flight.is_some() || !self.has_usable_draft() {
            return false;
        }
        self.availability == CredentialAvailability::SessionOnly || self.current_is_validated()
    }

    fn has_usable_draft(&self) -> bool {
        #[cfg(feature = "test-endpoint")]
        if self.manual_fixture_only {
            return self.draft.value == MANUAL_WINDOW_FIXTURE_KEY;
        }
        self.has_draft()
    }

    /// Whether the current draft or active key already has an accepted Test
    /// for this exact revision. Editing, clearing, or replacing the key moves
    /// the revision, so older evidence never qualifies.
    pub(crate) fn current_is_validated(&self) -> bool {
        !self.validation_in_flight && self.validated_revision == Some(self.generation)
    }

    /// Adopt the exact active key as validated after a successful Continue
    /// save of the same verified draft. The caller binds this to the save
    /// revision; an explicit Save still drops its Test evidence.
    pub(crate) fn mark_current_validated(&mut self) {
        if self.active.is_some() && !self.has_draft() && !self.validation_in_flight {
            self.validated_revision = Some(self.generation);
        }
    }

    /// Adopt the exact retained draft as validated after a failed Continue
    /// save of that same verified draft. Editing still clears this evidence;
    /// an explicit Save failure still drops it.
    pub(crate) fn mark_current_draft_validated(&mut self) {
        if self.has_draft() && !self.is_writing() && !self.validation_in_flight {
            self.validated_revision = Some(self.generation);
        }
    }

    /// How many characters the private draft holds. Only the input field uses
    /// it, to draw one dot per typed character; no other view may show it.
    pub fn draft_chars(&self) -> usize {
        self.draft.value.chars().count()
    }

    /// Say that an explicit paste had nothing to paste. Nothing else changes:
    /// the draft, any accepted Test, and a running read all stay as they are.
    pub fn note_nothing_to_paste(&mut self) {
        if self.accepts_edits() && self.in_flight.is_none() {
            self.status = KeyEntryStatus::NothingToPaste;
        }
    }

    /// The rendering of a non-empty draft or active secret outside the field.
    pub fn mask(&self) -> Option<&'static str> {
        (self.has_draft() || self.has_active()).then_some(KEY_MASK)
    }

    fn edit_started(&mut self) {
        // Every accepted edit starts a new key revision. A read or model check
        // that belongs to the previous revision must be ignored when it lands,
        // even if its result says the old key was fine.
        self.invalidate_pending_read();
        self.abandon_validation();
        self.abandon_sync();
        self.validated_revision = None;
        self.generation = self.generation.wrapping_add(1);
        if !matches!(self.status, KeyEntryStatus::Unsaved(_)) {
            self.status = KeyEntryStatus::Idle;
        }
    }

    /// Mark an occupied native read stale without releasing its slot.
    ///
    /// The operating-system call cannot be cancelled, so a completion still
    /// has to arrive before another read may start. The stale completion is
    /// released and discarded by [`Self::apply`]; it never writes or prompts.
    fn invalidate_pending_read(&mut self) {
        if let Some(InFlight::Load { operation, .. }) = self.in_flight {
            let _ = self.recovery.invalidate(operation);
        }
    }

    /// Discard any in-flight model check so a replacement, clear, load or save
    /// cannot let its late result describe the old key.
    pub(crate) fn abandon_validation(&mut self) {
        self.validated_revision = None;
        if self.validation_in_flight {
            self.validation_request = self.validation_request.wrapping_add(1);
            self.validation_in_flight = false;
        }
    }

    /// Discard an in-flight Settings sync for the same reason as a Test.
    pub(crate) fn abandon_sync(&mut self) {
        if self.sync_in_flight {
            self.sync_request = self.sync_request.wrapping_add(1);
            self.sync_in_flight = false;
        }
    }

    /// Withdraw evidence without changing the active key. Used when the user
    /// asks to change keys or starts a new explicit request.
    pub(crate) fn invalidate_validation(&mut self) {
        self.invalidate_pending_read();
        self.abandon_validation();
        self.abandon_sync();
        self.generation = self.generation.wrapping_add(1);
        // A superseded read keeps its native slot until its completion arrives,
        // but the screen must not keep claiming that a result is still coming.
        if matches!(self.status, KeyEntryStatus::Loading) {
            self.status = KeyEntryStatus::Idle;
        }
    }

    fn busy(&self) -> Result<(), KeyEditError> {
        Err(KeyEditError::Busy)
    }

    fn reject(&mut self, issue: KeyIssue) -> Result<(), KeyEditError> {
        // The newer validation error supersedes a pending load, even when
        // the rejected input did not change the draft.
        self.edit_started();
        self.status = KeyEntryStatus::Invalid(issue);
        Err(KeyEditError::Invalid(issue))
    }

    #[cfg(feature = "test-endpoint")]
    fn reject_non_fixture(&mut self) -> Result<(), KeyEditError> {
        self.edit_started();
        self.status = KeyEntryStatus::ManualFixtureOnly;
        Err(KeyEditError::ManualFixtureOnly)
    }

    pub fn append_text(&mut self, text: &str) -> Result<(), KeyEditError> {
        if !self.can_accept_input() {
            return self.reject(KeyIssue::Empty);
        }
        if self.is_writing() {
            return self.busy();
        }
        if text.chars().any(char::is_control) {
            return self.reject(KeyIssue::ControlCharacter);
        }
        if self.draft.len() + text.len() > MAX_SECRET_BYTES {
            return self.reject(KeyIssue::TooLong);
        }
        if text.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "test-endpoint")]
        if self.manual_fixture_only
            && !MANUAL_WINDOW_FIXTURE_KEY
                .strip_prefix(self.draft.value.as_str())
                .is_some_and(|remaining| remaining.starts_with(text))
        {
            return self.reject_non_fixture();
        }
        self.edit_started();
        self.draft.push(text);
        Ok(())
    }

    pub fn backspace(&mut self) -> bool {
        if !self.accepts_edits() || self.draft.value.is_empty() {
            return false;
        }
        self.edit_started();
        self.draft.pop();
        true
    }

    pub fn clear_draft(&mut self) -> bool {
        if !self.accepts_edits() {
            return false;
        }
        self.edit_started();
        self.draft.clear();
        true
    }

    /// Replace the draft with one explicit plain-text paste.
    ///
    /// White space and line ends around the key are dropped: copying a line
    /// from a terminal or a file usually brings one along, and Save and Test
    /// already ignore it. A paste with a line break inside is rejected as a
    /// whole, never partially appended or retained.
    pub fn paste_text(&mut self, text: &str) -> Result<(), KeyEditError> {
        let text = text.trim();
        if !self.can_accept_input() {
            return self.reject(KeyIssue::Empty);
        }
        if self.is_writing() {
            return self.busy();
        }
        #[cfg(feature = "test-endpoint")]
        if self.manual_fixture_only && text != MANUAL_WINDOW_FIXTURE_KEY {
            return self.reject_non_fixture();
        }
        if text.is_empty() {
            return self.reject(KeyIssue::Empty);
        }
        if text.chars().any(char::is_control) {
            return self.reject(KeyIssue::ControlCharacter);
        }
        if text.len() > MAX_SECRET_BYTES {
            return self.reject(KeyIssue::TooLong);
        }
        self.edit_started();
        self.draft.clear();
        self.draft.push(text);
        Ok(())
    }

    /// Drop the draft without waiting for a check of it.
    pub(crate) fn drop_draft(&mut self) {
        self.invalidate_validation();
        if !self.is_writing() {
            self.draft.clear();
        }
    }

    /// Forget a key that no store holds.
    pub(crate) fn drop_active(&mut self) {
        self.invalidate_validation();
        if !self.is_writing() {
            self.active = None;
            self.status = KeyEntryStatus::Idle;
        }
    }

    /// Start the one startup, non-interactive saved-key read for this window.
    ///
    /// The caller decides whether the startup attempt is allowed (both
    /// platforms require a readable preference record; macOS needs remember on,
    /// while Windows defaults it on for a readable record with no stored choice
    /// and honors an explicit off). This method itself only enforces the
    /// credential rules: a persistent store, no draft, and no read or write
    /// already in flight. A started read consumes the one automatic attempt; a
    /// failure or a stale completion never starts another.
    #[must_use = "the returned read must run and its completion must be applied; dropping it leaves the store occupied"]
    pub fn begin_startup_load(&mut self) -> Option<CredentialJob> {
        if !self.can_accept_input() || self.in_flight.is_some() || self.has_draft() {
            return None;
        }
        let operation = self.recovery.begin_automatic_load()?;
        self.abandon_validation();
        self.abandon_sync();
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        self.in_flight = Some(InFlight::Load {
            generation,
            operation,
        });
        self.status = KeyEntryStatus::Loading;
        Some(CredentialJob::Load {
            generation,
            api: Arc::clone(&self.api),
            read: RecoveryReadKind::WithoutPrompt,
        })
    }

    pub fn begin_load(&mut self) -> Option<CredentialJob> {
        if !self.can_accept_input() || self.in_flight.is_some() || self.has_draft() {
            return None;
        }
        let operation = self
            .recovery
            .begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)?;
        self.abandon_validation();
        self.abandon_sync();
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        self.in_flight = Some(InFlight::Load {
            generation,
            operation,
        });
        self.status = KeyEntryStatus::Loading;
        Some(CredentialJob::Load {
            generation,
            api: Arc::clone(&self.api),
            read: RecoveryReadKind::UserAction,
        })
    }

    pub fn begin_save(&mut self) -> Option<CredentialJob> {
        if !self.can_save() {
            return None;
        }

        // A real save attempt supersedes Test evidence even if parsing rejects it.
        self.invalidate_validation();
        let key = match ApiKey::parse(self.draft.candidate()) {
            Ok(key) => key,
            Err(CredentialError::InvalidKey(issue)) => {
                self.status = KeyEntryStatus::Invalid(issue);
                return None;
            }
            Err(error) => {
                self.status = KeyEntryStatus::Failed(error);
                return None;
            }
        };

        let generation = self.generation;
        if self.availability == CredentialAvailability::SessionOnly {
            self.draft.clear();
            self.active = Some(key);
            self.status = KeyEntryStatus::SessionOnly;
            return None;
        }

        self.in_flight = Some(InFlight::Save(generation));
        self.status = KeyEntryStatus::Saving;
        Some(CredentialJob::Save {
            generation,
            api: Arc::clone(&self.api),
            key,
        })
    }

    /// Start one explicit removal of the saved fixed item.
    ///
    /// A removal is a write, so it serializes with reads and saves. It
    /// withdraws any pending Test or Settings sync first, because a late
    /// result must not describe a deleted key.
    pub fn begin_remove(&mut self) -> Option<CredentialJob> {
        if !self.can_remove() {
            return None;
        }
        self.invalidate_validation();
        let generation = self.generation;
        self.in_flight = Some(InFlight::Remove(generation));
        self.status = KeyEntryStatus::Removing;
        Some(CredentialJob::Remove {
            generation,
            api: Arc::clone(&self.api),
        })
    }

    pub fn apply(&mut self, outcome: CredentialOutcome) -> bool {
        self.apply_with_quiet_startup(outcome, false)
    }

    /// Apply one background outcome, optionally treating a failed automatic
    /// startup read as the normal blank state.
    ///
    /// Windows Credential Manager has no per-item prompt, so a missing,
    /// unreadable, or invalid stored key during the one startup read must not
    /// surface a startup error. The explicit Load action keeps reporting its
    /// typed failure, and macOS keeps its existing Keychain statuses. A newer
    /// edit still makes the startup result stale and is never overwritten.
    pub fn apply_with_quiet_startup(
        &mut self,
        outcome: CredentialOutcome,
        quiet_startup: bool,
    ) -> bool {
        match outcome {
            CredentialOutcome::Load { generation, result } => {
                let operation = match self.in_flight {
                    Some(InFlight::Load {
                        generation: pending_generation,
                        operation,
                    }) if pending_generation == generation => operation,
                    _ => return false,
                };
                // The native call cannot be cancelled. Deliver every matching
                // completion exactly once, even when an edit or replacement
                // already made its result stale.
                self.in_flight = None;
                self.validated_revision = None;
                let accepted = self.recovery.complete(operation, &result);
                if self.generation != generation || accepted.is_none() {
                    // Release only the pending slot; preserve newer UI state.
                    return false;
                }
                let quiet_startup =
                    quiet_startup && operation.kind() == RecoveryReadKind::WithoutPrompt;
                match result {
                    Ok(Some(key)) => {
                        self.active = Some(key);
                        self.status = KeyEntryStatus::Loaded;
                    }
                    Ok(None) => {
                        self.status = KeyEntryStatus::Missing;
                    }
                    Err(_) if quiet_startup => {
                        self.status = KeyEntryStatus::Missing;
                    }
                    Err(CredentialError::AccessDenied) => {
                        self.status = KeyEntryStatus::Denied;
                    }
                    Err(CredentialError::InteractionRequired) => {
                        self.status = KeyEntryStatus::InteractionRequired;
                    }
                    Err(CredentialError::Unavailable) => {
                        self.status = KeyEntryStatus::Unavailable;
                    }
                    Err(error) => {
                        self.status = KeyEntryStatus::Failed(error);
                    }
                }
                true
            }
            CredentialOutcome::Save { generation, result } => {
                if self.in_flight != Some(InFlight::Save(generation)) {
                    return false;
                }
                // Do not invalidate a save result for this live session.
                self.in_flight = None;
                match result {
                    Ok(()) => {
                        // Keep the same secret that was sent, without asking
                        // the store to hand it back. The draft remains until
                        // this point so a failure can retain it.
                        match ApiKey::parse(self.draft.candidate()) {
                            Ok(key) => {
                                self.draft.clear();
                                self.active = Some(key);
                                self.status = KeyEntryStatus::Saved;
                            }
                            Err(error) => {
                                self.status = KeyEntryStatus::Failed(error);
                            }
                        }
                    }
                    Err(error) => {
                        // The previous active and stored key stay untouched;
                        // the masked draft stays for an explicit retry.
                        self.status = KeyEntryStatus::Unsaved(error);
                    }
                }
                true
            }
            CredentialOutcome::Remove { generation, result } => {
                if self.in_flight != Some(InFlight::Remove(generation)) {
                    return false;
                }
                self.in_flight = None;
                match result {
                    Ok(RemoveOutcome::Removed | RemoveOutcome::Missing) => {
                        // Removing the stored item also drops this run's active
                        // copy, so Settings cannot keep implying that a key is
                        // available after the user deleted it.
                        self.active = None;
                        self.status = KeyEntryStatus::Missing;
                    }
                    Err(error) => {
                        // The stored item may still exist; keep the active copy
                        // and report the secret-free failure.
                        self.status = KeyEntryStatus::Failed(error);
                    }
                }
                true
            }
        }
    }

    /// The key an explicit Test would use: the private unsaved draft when
    /// present, otherwise the active key. Returns a transient copy for one call
    /// and never stores it in the session or any cloneable state.
    pub(crate) fn test_candidate(&self) -> Option<UiApiKey> {
        if self.has_draft() {
            self.has_usable_draft()
                .then(|| UiApiKey::new(self.draft.candidate()))
        } else {
            self.active
                .as_ref()
                .map(|key| UiApiKey::new(key.expose().to_owned()))
        }
    }

    /// Start exactly one explicit Test check. A private draft is validated
    /// first and is not moved, saved, or used to change the active key. When
    /// there is no draft, the explicitly loaded/active key is checked. A
    /// credential operation or another Test in flight starts nothing, so a
    /// repeated submission cannot issue a second GET.
    pub(crate) fn begin_test(
        &mut self,
        validator: Arc<dyn KeyValidator>,
    ) -> Option<KeyValidationJob> {
        if self.validation_in_flight || self.sync_in_flight || self.in_flight.is_some() {
            return None;
        }
        let key = self.test_candidate()?;
        // Until this newer check succeeds, the draft must not unlock Save.
        self.validated_revision = None;
        self.validation_request = self.validation_request.wrapping_add(1);
        self.validation_in_flight = true;
        Some(KeyValidationJob {
            request: self.validation_request,
            revision: self.generation,
            key,
            validator,
        })
    }

    /// Accept a Test result only when both its request id and key revision
    /// still match. A late result for a replaced or edited key is discarded
    /// without touching the current request.
    pub(crate) fn apply_validation(
        &mut self,
        outcome: KeyValidationOutcome,
    ) -> Option<AcceptedKeyValidation> {
        if !self.validation_in_flight || outcome.request != self.validation_request {
            return None;
        }
        self.validation_in_flight = false;
        if outcome.revision != self.generation {
            // A late result for an earlier edit must never unlock this draft.
            self.validated_revision = None;
            return None;
        }
        self.validated_revision = outcome.result.is_ok().then_some(outcome.revision);
        Some(AcceptedKeyValidation {
            request: outcome.request,
            revision: outcome.revision,
            result: outcome.result,
        })
    }

    /// Read the model list again for the key in use: the verified key the user
    /// is connected with, saved or not, or else the loaded one. A draft that
    /// was never verified is not used. The same serialization as Test applies:
    /// no credential operation, Test, or sync may already be in flight.
    pub(crate) fn begin_sync(
        &mut self,
        validator: Arc<dyn KeyValidator>,
    ) -> Option<KeyValidationJob> {
        if self.sync_in_flight || self.validation_in_flight || self.in_flight.is_some() {
            return None;
        }
        let key = if self.current_is_validated() {
            self.test_candidate()?
        } else {
            UiApiKey::new(self.active.as_ref()?.expose().to_owned())
        };
        self.sync_request = self.sync_request.wrapping_add(1);
        self.sync_in_flight = true;
        Some(KeyValidationJob {
            request: self.sync_request,
            revision: self.generation,
            key,
            validator,
        })
    }

    /// Accept a sync result only when both its request id and key revision still
    /// match. A late result for a replaced or edited key is discarded and a new
    /// sync started after the switch is unaffected.
    pub(crate) fn apply_sync(
        &mut self,
        outcome: KeyValidationOutcome,
    ) -> Option<Result<KeyValidation, UiIssue>> {
        if !self.sync_in_flight || outcome.request != self.sync_request {
            return None;
        }
        self.sync_in_flight = false;
        if outcome.revision != self.generation {
            return None;
        }
        Some(outcome.result)
    }
}

/// A Test result accepted for the current request and key revision.
pub(crate) struct AcceptedKeyValidation {
    pub request: u64,
    pub revision: u64,
    pub result: Result<KeyValidation, UiIssue>,
}

/// One model-list check for a specific key revision. The secret stays in this
/// job until the background executor drops it; the job has no `Debug` output.
pub struct KeyValidationJob {
    request: u64,
    revision: u64,
    key: UiApiKey,
    validator: Arc<dyn KeyValidator>,
}

impl KeyValidationJob {
    /// Blocking check, run by the caller on a background executor.
    pub fn execute(self) -> KeyValidationOutcome {
        let result = self.validator.validate(&self.key);
        KeyValidationOutcome {
            request: self.request,
            revision: self.revision,
            result,
        }
    }
}

/// The secret-free result the background check sends back to the view.
pub struct KeyValidationOutcome {
    request: u64,
    revision: u64,
    result: Result<KeyValidation, UiIssue>,
}

/// A credential operation that the view runs on the background executor.
pub enum CredentialJob {
    Load {
        generation: u64,
        api: Arc<dyn CredentialApi>,
        read: RecoveryReadKind,
    },
    Save {
        generation: u64,
        api: Arc<dyn CredentialApi>,
        key: ApiKey,
    },
    Remove {
        generation: u64,
        api: Arc<dyn CredentialApi>,
    },
}

impl CredentialJob {
    pub async fn execute(self) -> CredentialOutcome {
        match self {
            Self::Load {
                generation,
                api,
                read,
            } => CredentialOutcome::Load {
                generation,
                result: match read {
                    RecoveryReadKind::WithoutPrompt => api.read_noninteractive(),
                    RecoveryReadKind::UserAction => api.read(),
                },
            },
            Self::Save {
                generation,
                api,
                key,
            } => CredentialOutcome::Save {
                generation,
                result: api.store(&key),
            },
            Self::Remove { generation, api } => CredentialOutcome::Remove {
                generation,
                result: api.remove(),
            },
        }
    }
}

/// The secret-free result the background task sends back to the view.
pub enum CredentialOutcome {
    Load {
        generation: u64,
        result: Result<Option<ApiKey>, CredentialError>,
    },
    Save {
        generation: u64,
        result: Result<(), CredentialError>,
    },
    Remove {
        generation: u64,
        result: Result<RemoveOutcome, CredentialError>,
    },
}

/// An in-memory, test-only credential API.
///
/// It never touches the native keychain, the user's home, the network, or the
/// clipboard. Tests use it to prove the startup non-interactive read, explicit
/// lifecycle, failure retention, the synthetic session-only fallback used by
/// test-endpoint builds, and that a launch without an allowed remember
/// preference never calls the store.
#[derive(Default)]
pub struct SyntheticCredentials {
    state: Mutex<SyntheticState>,
    cleanup: Mutex<Option<ApiKey>>,
    availability: Mutex<CredentialAvailability>,
    failure: Mutex<Option<CredentialError>>,
    calls: Mutex<Vec<&'static str>>,
    read_threads: Mutex<Vec<ThreadId>>,
    store_threads: Mutex<Vec<ThreadId>>,
}

#[derive(Default)]
struct SyntheticState {
    value: Option<String>,
}

impl Drop for SyntheticState {
    fn drop(&mut self) {
        if let Some(value) = &mut self.value {
            value.zeroize();
        }
    }
}

impl SyntheticCredentials {
    pub fn persistent(value: Option<&str>) -> Self {
        let credentials = Self::default();
        *credentials
            .availability
            .lock()
            .expect("synthetic availability") = CredentialAvailability::Persistent;
        credentials.state.lock().expect("synthetic state").value = value.map(str::to_owned);
        credentials
    }

    pub fn session_only() -> Self {
        let credentials = Self::default();
        *credentials
            .availability
            .lock()
            .expect("synthetic availability") = CredentialAvailability::SessionOnly;
        credentials
    }

    pub fn unavailable() -> Self {
        let credentials = Self::default();
        *credentials
            .availability
            .lock()
            .expect("synthetic availability") = CredentialAvailability::Unavailable;
        credentials
    }

    pub fn fail_next(&self, error: CredentialError) {
        *self.failure.lock().expect("synthetic failure") = Some(error);
    }

    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().expect("synthetic calls").clone()
    }

    pub fn read_threads(&self) -> Vec<ThreadId> {
        self.read_threads
            .lock()
            .expect("synthetic read threads")
            .clone()
    }

    pub fn store_threads(&self) -> Vec<ThreadId> {
        self.store_threads
            .lock()
            .expect("synthetic store threads")
            .clone()
    }

    /// Compare without returning the stored value.
    pub fn stored_matches(&self, candidate: &str) -> bool {
        self.state
            .lock()
            .expect("synthetic state")
            .value
            .as_deref()
            .is_some_and(|value| value == candidate)
    }

    pub fn stored_is_some(&self) -> bool {
        self.state.lock().expect("synthetic state").value.is_some()
    }

    fn take_failure(&self) -> Option<CredentialError> {
        self.failure.lock().expect("synthetic failure").take()
    }

    fn log(&self, call: &'static str) {
        self.calls.lock().expect("synthetic calls").push(call);
    }

    fn read_call(&self, call: &'static str) -> Result<Option<ApiKey>, CredentialError> {
        self.log(call);
        self.read_threads
            .lock()
            .expect("synthetic read threads")
            .push(std::thread::current().id());
        if let Some(error) = self.take_failure() {
            return Err(error);
        }
        let value = self.state.lock().expect("synthetic state").value.clone();
        value.map(ApiKey::parse).transpose()
    }
}

impl CredentialApi for SyntheticCredentials {
    fn read_cleanup(&self) -> Result<Option<ApiKey>, CredentialError> {
        self.cleanup
            .lock()
            .unwrap()
            .as_ref()
            .map(|record| ApiKey::parse(record.expose()))
            .transpose()
    }

    fn write_cleanup(&self, record: Option<&ApiKey>) -> Result<(), CredentialError> {
        *self.cleanup.lock().unwrap() = record
            .map(|value| ApiKey::parse(value.expose()))
            .transpose()?;
        Ok(())
    }

    fn availability(&self) -> CredentialAvailability {
        *self.availability.lock().expect("synthetic availability")
    }

    fn read(&self) -> Result<Option<ApiKey>, CredentialError> {
        self.read_call("read")
    }

    fn read_noninteractive(&self) -> Result<Option<ApiKey>, CredentialError> {
        self.read_call("read_noninteractive")
    }

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError> {
        self.log("store");
        self.store_threads
            .lock()
            .expect("synthetic store threads")
            .push(std::thread::current().id());
        if let Some(error) = self.take_failure() {
            return Err(error);
        }
        let mut state = self.state.lock().expect("synthetic state");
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
        let removed = self.state.lock().expect("synthetic state").value.take();
        match removed {
            Some(mut value) => {
                value.zeroize();
                Ok(RemoveOutcome::Removed)
            }
            None => Ok(RemoveOutcome::Missing),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn key(value: &str) -> ApiKey {
        ApiKey::parse(value).expect("test key")
    }

    struct AcceptingValidator;

    impl KeyValidator for AcceptingValidator {
        fn validate(&self, _key: &UiApiKey) -> Result<KeyValidation, UiIssue> {
            Ok(KeyValidation {
                catalog: super::super::contract::Catalog {
                    models: vec![super::super::contract::Model {
                        id: "test-model".to_owned(),
                        display_name: "Test Model".to_owned(),
                    }],
                },
                shared_catalog: None,
                endpoint: None,
            })
        }
    }

    struct RejectingValidator;

    impl KeyValidator for RejectingValidator {
        fn validate(&self, _key: &UiApiKey) -> Result<KeyValidation, UiIssue> {
            Err(UiIssue::new(super::super::contract::ErrorCode::InvalidKey))
        }
    }

    /// Run one accepted Test of the current draft and return whether its
    /// result was a success for this revision.
    fn validate_draft(entry: &mut KeyEntry, validator: Arc<dyn KeyValidator>) -> bool {
        let job = entry.begin_test(validator).expect("Test starts");
        entry
            .apply_validation(job.execute())
            .is_some_and(|accepted| accepted.result.is_ok())
    }

    #[test]
    fn platform_credentials_follow_the_compiled_target_policy() {
        let api = platform_credentials();
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        assert_eq!(api.availability(), CredentialAvailability::Persistent);
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        assert_eq!(api.availability(), CredentialAvailability::Unavailable);
        // Selecting the platform backend is inert; the test performs no read or
        // write here.
    }

    #[test]
    fn startup_and_idle_do_not_touch_the_store() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let entry = KeyEntry::new(api.clone());

        assert!(api.calls().is_empty());
        assert_eq!(entry.status(), &KeyEntryStatus::Idle);
        assert!(entry.mask().is_none());
    }

    #[test]
    fn startup_read_is_noninteractive_exactly_once_and_explicit_retry_is_interactive() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-startup-key")));
        let mut entry = KeyEntry::new(api.clone());

        let job = entry.begin_startup_load().expect("startup read starts");
        let CredentialJob::Load {
            generation, read, ..
        } = job
        else {
            panic!("expected a load job");
        };
        assert_eq!(read, RecoveryReadKind::WithoutPrompt);
        assert!(entry.is_pending());
        assert!(
            entry.begin_startup_load().is_none(),
            "the startup read is attempted once"
        );
        assert!(
            entry.begin_load().is_none(),
            "an explicit read cannot overlap the startup read"
        );

        let result = api.read_noninteractive();
        assert!(entry.apply(CredentialOutcome::Load { generation, result }));
        assert_eq!(entry.status(), &KeyEntryStatus::Loaded);
        assert_eq!(api.calls(), ["read_noninteractive"]);
        assert!(
            entry.begin_startup_load().is_none(),
            "success does not schedule another automatic read"
        );

        let job = entry.begin_load().expect("explicit retry starts");
        let CredentialJob::Load {
            generation, read, ..
        } = job
        else {
            panic!("expected a load job");
        };
        assert_eq!(read, RecoveryReadKind::UserAction);
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert_eq!(api.calls(), ["read_noninteractive", "read"]);
        assert_eq!(entry.status(), &KeyEntryStatus::Loaded);
    }

    #[test]
    fn startup_denial_preserves_the_store_and_never_loops_or_writes() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-startup-key")));
        let mut entry = KeyEntry::new(api.clone());

        let job = entry.begin_startup_load().expect("startup read starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        api.fail_next(CredentialError::AccessDenied);
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read_noninteractive(),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Denied);
        assert!(api.stored_matches("stored-startup-key"));
        assert!(!api.calls().contains(&"store"));
        assert_eq!(api.calls(), ["read_noninteractive"]);
        assert!(
            entry.begin_startup_load().is_none(),
            "denial must not loop on a startup read"
        );

        // Entering a new key remains available. It is an explicit draft/save
        // flow, so the recovery read path writes nothing.
        entry
            .paste_text("replacement-startup-key")
            .expect("new draft");
        assert!(entry.has_draft());
        assert!(api.stored_matches("stored-startup-key"));

        entry.clear_draft();
        let job = entry.begin_load().expect("explicit retry starts");
        let CredentialJob::Load {
            generation, read, ..
        } = job
        else {
            panic!("expected a load job");
        };
        assert_eq!(read, RecoveryReadKind::UserAction);
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Loaded);
        assert_eq!(api.calls(), ["read_noninteractive", "read"]);
        assert!(api.stored_matches("stored-startup-key"));
    }

    #[test]
    fn an_edit_during_startup_keeps_the_store_occupied_until_the_stale_result_arrives() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-startup-key")));
        let mut entry = KeyEntry::new(api.clone());

        let job = entry.begin_startup_load().expect("startup read starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        entry.append_text("new-draft").expect("edit");
        assert_eq!(entry.status(), &KeyEntryStatus::Idle);
        assert!(
            entry.is_pending(),
            "the native read still occupies the store"
        );
        assert!(
            entry.begin_startup_load().is_none(),
            "no second automatic read may start"
        );
        assert!(
            entry.begin_load().is_none(),
            "no explicit read may overlap the occupied native call"
        );

        assert!(!entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read_noninteractive(),
        }));
        assert!(!entry.is_pending(), "the completion releases the slot");
        assert_eq!(entry.status(), &KeyEntryStatus::Idle);
        assert!(entry.has_draft());
        assert_eq!(api.calls(), ["read_noninteractive"]);
        assert!(!api.calls().contains(&"store"));
        assert!(api.stored_matches("stored-startup-key"));
    }

    #[test]
    fn explicit_load_reports_loaded_and_fixed_masks() {
        let api = Arc::new(SyntheticCredentials::persistent(Some(
            "stored-test-key-value",
        )));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.is_pending());
        assert!(
            api.calls().is_empty(),
            "load must be dispatched, not inline"
        );

        let result = api.read();
        assert!(entry.apply(CredentialOutcome::Load { generation, result }));
        assert_eq!(entry.status(), &KeyEntryStatus::Loaded);
        assert_eq!(entry.mask(), Some(KEY_MASK));
        assert_eq!(KEY_MASK.chars().count(), 8);
    }

    #[test]
    fn authorized_missing_denied_interaction_required_and_unavailable_stay_distinct() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut denied = KeyEntry::new(api.clone());
        let job = denied.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        api.fail_next(CredentialError::AccessDenied);
        assert!(denied.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert_eq!(denied.status(), &KeyEntryStatus::Denied);

        let mut missing = KeyEntry::new(Arc::new(SyntheticCredentials::persistent(None)));
        let job = missing.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(missing.apply(CredentialOutcome::Load {
            generation,
            result: Ok(None),
        }));
        assert_eq!(missing.status(), &KeyEntryStatus::Missing);

        let mut unavailable = KeyEntry::new(Arc::new(SyntheticCredentials::unavailable()));
        assert_eq!(unavailable.status(), &KeyEntryStatus::Unavailable);
        assert!(unavailable.begin_load().is_none());

        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut interaction = KeyEntry::new(api.clone());
        let job = interaction.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        api.fail_next(CredentialError::InteractionRequired);
        assert!(interaction.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert_eq!(interaction.status(), &KeyEntryStatus::InteractionRequired);
    }

    #[test]
    fn failed_save_keeps_old_active_and_stored_key_and_retains_draft() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-old-key")));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Loaded);

        entry.paste_text("replacement-key").expect("paste");
        assert!(validate_draft(&mut entry, Arc::new(AcceptingValidator)));
        assert!(entry.can_save(), "a successful Test unlocks Save");
        api.fail_next(CredentialError::AccessDenied);
        let job = entry.begin_save().expect("save starts");
        let CredentialJob::Save { generation, .. } = job else {
            panic!("expected a save job");
        };
        assert!(entry.apply(CredentialOutcome::Save {
            generation,
            result: api.store(&key("replacement-key")),
        }));

        assert!(
            matches!(
                entry.status(),
                KeyEntryStatus::Unsaved(CredentialError::AccessDenied)
            ),
            "save failure must be shown as unsaved: {:?}",
            entry.status()
        );
        assert!(entry.has_active(), "the old active key must remain");
        assert!(entry.has_draft(), "the masked retry draft must remain");
        assert!(api.stored_matches("stored-old-key"));
    }

    #[test]
    fn successful_retry_replaces_the_stored_key() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-old-key")));
        let mut entry = KeyEntry::new(api.clone());
        entry.paste_text("replacement-key").expect("paste");
        assert!(validate_draft(&mut entry, Arc::new(AcceptingValidator)));
        let job = entry.begin_save().expect("save starts");
        let CredentialJob::Save { generation, .. } = job else {
            panic!("expected a save job");
        };
        assert!(entry.apply(CredentialOutcome::Save {
            generation,
            result: api.store(&key("replacement-key")),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Saved);
        assert!(!entry.has_draft());
        assert!(api.stored_matches("replacement-key"));
    }

    #[test]
    fn explicit_remove_deletes_only_the_active_fixed_item() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert!(entry.can_remove(), "a loaded persistent key can be removed");

        let job = entry.begin_remove().expect("remove starts");
        assert!(entry.is_removing());
        let CredentialJob::Remove { generation, .. } = job else {
            panic!("expected a remove job");
        };
        assert!(entry.apply(CredentialOutcome::Remove {
            generation,
            result: api.remove(),
        }));

        assert_eq!(entry.status(), &KeyEntryStatus::Missing);
        assert!(!entry.has_active(), "the run's active copy is cleared too");
        assert!(!api.stored_is_some(), "the fixed item was deleted");
        assert_eq!(api.calls(), ["read", "remove"]);
    }

    #[test]
    fn failed_remove_keeps_the_active_and_stored_key() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));

        api.fail_next(CredentialError::AccessDenied);
        let job = entry.begin_remove().expect("remove starts");
        let CredentialJob::Remove { generation, .. } = job else {
            panic!("expected a remove job");
        };
        assert!(entry.apply(CredentialOutcome::Remove {
            generation,
            result: api.remove(),
        }));

        assert_eq!(
            entry.status(),
            &KeyEntryStatus::Failed(CredentialError::AccessDenied)
        );
        assert!(entry.has_active(), "the previous active key stays in use");
        assert!(api.stored_is_some(), "the stored item was not deleted");
    }

    #[test]
    fn remove_needs_an_active_persistent_key_and_no_draft() {
        let session_only = Arc::new(SyntheticCredentials::session_only());
        assert!(!KeyEntry::new(session_only).can_remove());

        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut entry = KeyEntry::new(api.clone());
        assert!(!entry.can_remove(), "nothing active yet");
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        entry.paste_text("replacement").expect("paste");
        assert!(
            !entry.can_remove(),
            "an unsaved draft must not be discarded by removal"
        );
        assert!(entry.begin_remove().is_none());
    }

    #[test]
    fn synthetic_session_only_never_calls_a_store() {
        let api = Arc::new(SyntheticCredentials::session_only());
        let mut entry = KeyEntry::new(api.clone());
        assert!(entry.begin_startup_load().is_none());
        assert!(entry.begin_load().is_none());
        entry.paste_text("session-key").expect("paste");
        assert!(entry.begin_save().is_none());
        assert_eq!(entry.status(), &KeyEntryStatus::SessionOnly);
        assert!(entry.has_active());
        assert!(!entry.has_draft());
        assert!(api.calls().is_empty(), "session-only must not persist");
    }

    #[test]
    fn synthetic_session_only_test_failure_keeps_the_run_key_without_store_access() {
        let api = Arc::new(SyntheticCredentials::session_only());
        let mut entry = KeyEntry::new(api.clone());
        entry.paste_text("session-key").expect("draft");

        assert!(!validate_draft(&mut entry, Arc::new(RejectingValidator)));
        assert!(
            entry.can_save(),
            "a session-only key is kept for this run and needs no Test gate"
        );
        assert!(entry.begin_save().is_none());
        assert_eq!(entry.status(), &KeyEntryStatus::SessionOnly);
        assert!(entry.has_active());
        assert!(!entry.has_draft());
        assert!(api.calls().is_empty(), "nothing may be persisted");
    }

    #[test]
    fn a_started_save_blocks_edits_until_the_backend_result_returns() {
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut entry = KeyEntry::new(api.clone());
        entry.paste_text("first-key").expect("paste");
        assert!(validate_draft(&mut entry, Arc::new(AcceptingValidator)));
        let job = entry.begin_save().expect("save starts");
        let CredentialJob::Save { generation, .. } = job else {
            panic!("expected a save job");
        };

        assert!(entry.is_saving());
        assert!(!entry.accepts_edits());
        assert_eq!(entry.append_text("x"), Err(KeyEditError::Busy));
        assert_eq!(entry.paste_text("other-key"), Err(KeyEditError::Busy));
        assert!(!entry.backspace());
        assert!(!entry.clear_draft());
        assert!(entry.begin_save().is_none(), "no overlapping save");
        assert!(entry.begin_load().is_none(), "read must wait for the write");
        assert!(entry.has_draft());
        assert!(
            api.calls().is_empty(),
            "the fake store is only called by the test's explicit result"
        );

        // The UI cannot cancel the write. Applying its result always updates
        // the active key and clears the draft.
        assert!(entry.apply(CredentialOutcome::Save {
            generation,
            result: Ok(()),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Saved);
        assert!(!entry.has_draft());
        assert!(entry.has_active());
        assert!(entry.accepts_edits());
    }

    #[test]
    fn a_started_remove_blocks_edits_and_change_key_until_the_result_returns() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));

        let job = entry.begin_remove().expect("remove starts");
        let CredentialJob::Remove { generation, .. } = job else {
            panic!("expected a remove job");
        };
        assert!(entry.is_removing());
        assert!(entry.is_writing());
        assert!(!entry.accepts_edits());
        assert!(!entry.can_change_key());
        assert_eq!(entry.append_text("x"), Err(KeyEditError::Busy));
        assert_eq!(entry.paste_text("other-key"), Err(KeyEditError::Busy));
        assert!(
            entry.begin_save().is_none(),
            "a save must wait for the remove"
        );
        assert!(
            entry.begin_load().is_none(),
            "a read must wait for the remove"
        );
        assert!(entry.begin_remove().is_none(), "no overlapping remove");
        assert!(entry.begin_test(Arc::new(AcceptingValidator)).is_none());
        assert!(entry.has_active());
        assert!(!entry.has_draft());

        // The failure still releases the write so editing can resume.
        api.fail_next(CredentialError::AccessDenied);
        assert!(entry.apply(CredentialOutcome::Remove {
            generation,
            result: api.remove(),
        }));
        assert_eq!(
            entry.status(),
            &KeyEntryStatus::Failed(CredentialError::AccessDenied)
        );
        assert!(entry.has_active());
        assert!(entry.accepts_edits());
        assert!(entry.can_change_key());
    }

    #[test]
    fn requests_are_serialized_and_stale_results_are_ignored() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-test-key")));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("first load");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(entry.begin_load().is_none(), "second load must wait");
        assert!(entry.begin_save().is_none(), "save must wait");

        // Editing while a request is pending makes that request stale.
        entry.append_text("x").expect("edit");
        assert!(!entry.apply(CredentialOutcome::Load {
            generation,
            result: Ok(Some(key("stored-test-key"))),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Idle);
        assert!(entry.mask().is_some());
    }

    #[test]
    fn stale_load_only_releases_pending_slot_after_a_new_validation_error() {
        for draft in [None, Some("legitimate-draft")] {
            let mut entry = KeyEntry::new(Arc::new(SyntheticCredentials::persistent(None)));
            let Some(CredentialJob::Load { generation, .. }) = entry.begin_load() else {
                panic!("expected a load job");
            };
            if let Some(text) = draft {
                entry.paste_text(text).expect("valid draft");
            }
            let issue = KeyIssue::ControlCharacter;
            assert_eq!(
                entry.paste_text("one\ntwo"),
                Err(KeyEditError::Invalid(issue))
            );
            assert!(!entry.apply(CredentialOutcome::Load {
                generation,
                result: Ok(Some(key("stored-test-key"))),
            }));
            assert!(!entry.is_pending());
            assert_eq!(entry.status(), &KeyEntryStatus::Invalid(issue));
            assert_eq!(entry.has_draft(), draft.is_some());
            assert!(!entry.has_active());
        }
    }

    #[test]
    fn persistent_save_requires_a_successful_test_of_the_current_draft() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-old-key")));
        let mut entry = KeyEntry::new(api.clone());
        entry.paste_text("replacement-key").expect("draft");

        assert!(
            !entry.can_save(),
            "an untested draft cannot replace the key"
        );
        assert!(entry.begin_save().is_none());
        assert!(api.calls().is_empty(), "a blocked Save performs no I/O");

        assert!(validate_draft(&mut entry, Arc::new(AcceptingValidator)));
        assert!(
            api.calls().is_empty(),
            "Test never reads or writes the credential store"
        );
        assert!(entry.can_save(), "the accepted Test unlocks this revision");

        let job = entry.begin_save().expect("save starts after the Test");
        let CredentialJob::Save { generation, .. } = job else {
            panic!("expected a save job");
        };
        assert!(entry.apply(CredentialOutcome::Save {
            generation,
            result: api.store(&key("replacement-key")),
        }));
        assert_eq!(entry.status(), &KeyEntryStatus::Saved);
        assert!(api.stored_matches("replacement-key"));
    }

    #[test]
    fn failed_and_stale_tests_never_unlock_save_and_edits_relock_it() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-old-key")));
        let mut entry = KeyEntry::new(api.clone());
        entry.paste_text("replacement-key").expect("draft");

        assert!(!validate_draft(&mut entry, Arc::new(RejectingValidator)));
        assert!(!entry.can_save(), "a failed Test must not unlock Save");
        assert!(entry.begin_save().is_none());

        let stale = entry
            .begin_test(Arc::new(AcceptingValidator))
            .expect("Test starts");
        entry.append_text("x").expect("edit supersedes the Test");
        assert!(entry.apply_validation(stale.execute()).is_none());
        assert!(!entry.can_save(), "a stale Test must not unlock Save");
        assert!(entry.begin_save().is_none());

        assert!(validate_draft(&mut entry, Arc::new(AcceptingValidator)));
        assert!(entry.can_save());
        entry.backspace();
        assert!(
            !entry.can_save(),
            "editing after the Test requires a new Test"
        );
        assert!(entry.begin_save().is_none());
        assert!(!api.calls().contains(&"store"));
        assert!(api.stored_matches("stored-old-key"));
    }

    #[test]
    fn invalidation_resets_visible_loading_but_keeps_the_native_slot_occupied() {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-old-key")));
        let mut entry = KeyEntry::new(api.clone());
        let job = entry.begin_load().expect("load starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert_eq!(entry.status(), &KeyEntryStatus::Loading);

        entry.invalidate_validation();
        assert_eq!(
            entry.status(),
            &KeyEntryStatus::Idle,
            "the screen must not keep claiming a stale read is still coming"
        );
        assert!(
            entry.is_pending(),
            "the native call still occupies the one read slot"
        );
        assert!(entry.begin_load().is_none());
        assert!(entry.begin_startup_load().is_none());

        assert!(!entry.apply(CredentialOutcome::Load {
            generation,
            result: api.read(),
        }));
        assert!(!entry.is_pending());
        assert_eq!(entry.status(), &KeyEntryStatus::Idle);
        assert!(api.stored_matches("stored-old-key"));
    }

    #[test]
    fn native_initialization_failure_is_not_cached_but_success_is() {
        let slot = OnceLock::new();
        let attempts = AtomicUsize::new(0);
        let init = || {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(CredentialError::Unavailable)
            } else {
                Ok(41_u32)
            }
        };

        assert_eq!(
            cache_only_success(&slot, init),
            Err(CredentialError::Unavailable),
            "a failed native initialization stays retryable"
        );
        assert_eq!(
            cache_only_success(&slot, init),
            Ok::<&u32, CredentialError>(&41)
        );
        assert_eq!(
            cache_only_success(&slot, || {
                panic!("a successful native store must be reused")
            }),
            Ok::<&u32, CredentialError>(&41)
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn paste_drops_the_white_space_around_a_copied_line() {
        for copied in ["copied-key", "copied-key\n", " \tcopied-key\r\n"] {
            let mut entry = KeyEntry::new(Arc::new(SyntheticCredentials::persistent(None)));
            entry.paste_text(copied).expect("one copied line");
            assert_eq!(entry.draft_chars(), "copied-key".len(), "{copied:?}");
        }
    }

    #[test]
    fn paste_accepts_only_one_plain_line_and_never_partially_applies() {
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut entry = KeyEntry::new(api);
        assert_eq!(
            entry.paste_text("line-one\nline-two"),
            Err(KeyEditError::Invalid(KeyIssue::ControlCharacter))
        );
        assert!(!entry.has_draft(), "a rejected paste must append nothing");
        assert_eq!(
            entry.status(),
            &KeyEntryStatus::Invalid(KeyIssue::ControlCharacter)
        );

        entry.paste_text("single-line-key").expect("plain paste");
        assert!(entry.has_draft());
        assert_eq!(entry.mask(), Some(KEY_MASK));

        let oversized = "a".repeat(MAX_SECRET_BYTES + 1);
        assert_eq!(
            entry.paste_text(&oversized),
            Err(KeyEditError::Invalid(KeyIssue::TooLong))
        );
        assert!(
            entry.has_draft(),
            "a rejected oversized paste must not clear the previous draft"
        );
    }
}
