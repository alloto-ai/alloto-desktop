//! Pure recovery policy for reusing the saved Alloto API key.
//!
//! The ordinary window may try to reuse the saved key without showing an
//! operating-system prompt. When that silent read cannot return the key, the
//! window must distinguish only the cases the platform can actually tell
//! apart, must not loop on system prompts, and must not delete or overwrite the
//! stored item. This module is the pure decision layer for that flow.
//!
//! It owns no secret, performs no I/O, and writes nothing. It emits two read
//! operations only:
//!
//! * [`RecoveryOperation::ReadWithoutPrompt`] for the one automatic background
//!   read (`read_noninteractive` once that lands from K/#43),
//! * [`RecoveryOperation::ReadWithUserAction`] for one interactive read
//!   (`read`) that only follows an explicit user action.
//!
//! It also reports whether user authorization is still required, so silent
//! reuse, recovery after an explicit authorization, and unreadable results
//! stay separate in the UI and in acceptance evidence. The J integrator embeds
//! this policy in the existing credential lifecycle; it is not a second app
//! state, session, writer, or source of truth for a draft or secret.
//!
//! # Do not claim more than the platform knows
//!
//! * [`CredentialError::AccessDenied`] can mean a refusal, a prompt the user
//!   did not approve, or an item this build is not authorized to read. There is
//!   one [`RecoveryState::Denied`] state; do not split it into "refused" and
//!   "cancelled".
//! * [`CredentialError::InteractionRequired`] from a background read can mean a
//!   locked keychain or an item this build is not yet authorized to decrypt.
//!   There is one [`RecoveryState::Locked`] state; offer the explicit
//!   authorize/retry and enter-new-key actions without claiming which cause
//!   applies.
//! * On Windows persistent storage is disabled. [`CredentialAvailability::
//!   SessionOnly`] never starts a read and never offers a stored-key
//!   authorization action; the key stays for this run only.
//! * A platform with no credential path ([`CredentialAvailability::Unavailable`])
//!   never starts a read or accepts input through this policy.
//!
//! # Prompt-loop and write rules
//!
//! * The automatic read is allowed exactly once per policy instance and only
//!   from [`RecoveryState::Unchecked`]. A failure never schedules another
//!   automatic read.
//! * An interactive read is allowed only from
//!   [`RecoveryPolicy::begin_user_action`] with
//!   [`RecoveryAction::AuthorizeOrRetrySavedKey`]. While one read is in
//!   flight, another cannot start.
//! * [`RecoveryAction::EnterNewKey`] produces no store operation here. It hands
//!   the user to the existing draft and explicit save flow, which validates
//!   before replacing. Recovery never deletes or overwrites on denial.
//! * Stale or duplicate completions are ignored by ticket and read kind, so a
//!   late result cannot make the policy start or accept another prompt.

use alloto_credentials::{ApiKey, CredentialError};

use super::credentials::{CredentialAvailability, KeyEntryStatus};

/// Which stored-key read an operation permits.
///
/// This is a contract for the J integration: map
/// [`RecoveryReadKind::WithoutPrompt`] to the non-interactive native read and
/// [`RecoveryReadKind::UserAction`] to the interactive read. Never map a
/// background operation to the interactive read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReadKind {
    /// Automatic/background read. It must not show an operating-system prompt.
    WithoutPrompt,
    /// Interactive read that follows an explicit user action. This is the only
    /// kind that may show the operating-system prompt.
    UserAction,
}

/// One read the caller must execute off the UI thread.
///
/// Both variants are read-only. There is deliberately no remove, store, or
/// replace operation in the recovery path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryOperation {
    /// Run the non-interactive read (`read_noninteractive`). It must never be
    /// wired to the interactive `read`.
    ReadWithoutPrompt {
        /// Opaque request id used to accept only this read's completion.
        ticket: u64,
    },
    /// Run the interactive read (`read`) because the user explicitly asked to
    /// authorize or retry the saved key. It may show the operating-system
    /// prompt.
    ReadWithUserAction {
        /// Opaque request id used to accept only this read's completion.
        ticket: u64,
    },
}

impl RecoveryOperation {
    /// Which read contract this operation carries.
    pub fn kind(self) -> RecoveryReadKind {
        match self {
            Self::ReadWithoutPrompt { .. } => RecoveryReadKind::WithoutPrompt,
            Self::ReadWithUserAction { .. } => RecoveryReadKind::UserAction,
        }
    }

    /// The request id this operation was issued with.
    pub fn ticket(self) -> u64 {
        match self {
            Self::ReadWithoutPrompt { ticket } | Self::ReadWithUserAction { ticket } => ticket,
        }
    }
}

/// The stored-key state that the ordinary window can show.
///
/// Only distinctions the native platform can actually make are represented.
/// There is no "cancelled prompt", "refused", "locked-but-not-unauthorized", or
/// "unauthorized-but-not-locked" variant because the platform cannot
/// distinguish those cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryState {
    /// No stored-key read has started in this window.
    Unchecked,
    /// The one automatic non-interactive read is in flight. This operation
    /// cannot show an operating-system prompt.
    ReadingWithoutPrompt,
    /// An interactive read requested by the user is in flight. It may show the
    /// operating-system prompt.
    ReadingWithUserAction,
    /// The key was loaded by the automatic read without user interaction
    /// (silent reuse).
    LoadedSilently,
    /// The key was loaded by an interactive read the user explicitly requested
    /// (recovery after authorization).
    LoadedAfterAuthorization,
    /// No Alloto item is stored.
    Absent,
    /// The system denied access or its prompt was not approved. A refusal and a
    /// cancelled prompt are indistinguishable. The stored item is retained.
    Denied,
    /// The store needs interaction: it is locked, or this build is not yet
    /// authorized to decrypt the item. A background read cannot tell those
    /// apart. The stored item is retained.
    Locked,
    /// The credential service is unavailable in this session. On a persistent
    /// platform this can be a read-time failure; [`RecoveryPolicy::availability`]
    /// still reports the platform capability.
    Unavailable,
    /// Any other typed credential failure, preserved exactly as returned. The
    /// stored item is retained.
    Failed(CredentialError),
    /// This platform is session-only (Windows): no store is read, nothing is
    /// persisted, and the key is used for this run only.
    SessionOnly,
}

/// Explicit choices the recovery UI may offer.
///
/// There is deliberately no delete or replace action. Entering a new key goes
/// through the existing draft and explicit save flow, which validates before
/// replacing; recovery itself only ever reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    /// The user explicitly chose to load, authorize, retry, or unlock the saved
    /// key. This is the only action that may start an interactive read.
    AuthorizeOrRetrySavedKey,
    /// The user chose to type a new key instead. The recovery policy emits no
    /// store operation for this; the existing explicit save flow handles it and
    /// the stored item is not deleted or overwritten here.
    EnterNewKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingRead {
    kind: RecoveryReadKind,
    ticket: u64,
}

/// Pure state and action policy for stored-key recovery.
///
/// This type is `Copy` and contains no secret. It is meant to be embedded in
/// the existing credential lifecycle so the UI has one source of truth for
/// which read may run and which recovery actions are valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryPolicy {
    availability: CredentialAvailability,
    state: RecoveryState,
    automatic_started: bool,
    pending: Option<PendingRead>,
    resume_state: Option<RecoveryState>,
    next_ticket: u64,
}

impl RecoveryPolicy {
    /// Start from the compiled platform capability without touching a store.
    pub fn new(availability: CredentialAvailability) -> Self {
        let state = match availability {
            CredentialAvailability::Persistent => RecoveryState::Unchecked,
            CredentialAvailability::SessionOnly => RecoveryState::SessionOnly,
            CredentialAvailability::Unavailable => RecoveryState::Unavailable,
        };
        Self {
            availability,
            state,
            automatic_started: false,
            pending: None,
            resume_state: None,
            next_ticket: 0,
        }
    }

    /// The platform capability this policy was created with.
    pub fn availability(&self) -> CredentialAvailability {
        self.availability
    }

    /// The current stored-key state.
    pub fn state(&self) -> RecoveryState {
        self.state
    }

    /// The read that is in flight, if any.
    pub fn in_flight(&self) -> Option<RecoveryReadKind> {
        self.pending.map(|pending| pending.kind)
    }

    /// True when the silent load could not read the key and only an explicit
    /// user authorization, unlock, or retry can recover it.
    ///
    /// The acceptance report lists these results separately from silent reuse
    /// and from a successful read after authorization.
    pub fn requires_user_authorization(&self) -> bool {
        matches!(self.state, RecoveryState::Denied | RecoveryState::Locked)
    }

    /// Project the recovery state onto the existing Key status used by the
    /// current view.
    ///
    /// Both in-flight kinds map to [`KeyEntryStatus::Loading`]; use
    /// [`RecoveryState`] to word the automatic read without claiming that an
    /// operating-system prompt can appear.
    pub fn status(&self) -> KeyEntryStatus {
        match self.state {
            RecoveryState::Unchecked => KeyEntryStatus::Idle,
            RecoveryState::ReadingWithoutPrompt | RecoveryState::ReadingWithUserAction => {
                KeyEntryStatus::Loading
            }
            RecoveryState::LoadedSilently | RecoveryState::LoadedAfterAuthorization => {
                KeyEntryStatus::Loaded
            }
            RecoveryState::Absent => KeyEntryStatus::Missing,
            RecoveryState::Denied => KeyEntryStatus::Denied,
            RecoveryState::Locked => KeyEntryStatus::Locked,
            RecoveryState::Unavailable => KeyEntryStatus::Unavailable,
            RecoveryState::Failed(error) => KeyEntryStatus::Failed(error),
            RecoveryState::SessionOnly => KeyEntryStatus::SessionOnly,
        }
    }

    /// Whether the UI may offer this explicit user action in the current
    /// state.
    ///
    /// `AuthorizeOrRetrySavedKey` needs a persistent store and no read in
    /// flight. `EnterNewKey` is the existing input/save flow, so it is offered
    /// whenever this build can accept a key at all; it never emits a store
    /// operation from this policy.
    pub fn offers(&self, action: RecoveryAction) -> bool {
        match action {
            RecoveryAction::AuthorizeOrRetrySavedKey => {
                self.availability == CredentialAvailability::Persistent && !self.state.is_reading()
            }
            RecoveryAction::EnterNewKey => self.availability != CredentialAvailability::Unavailable,
        }
    }

    /// Start the one automatic, non-interactive read for this window.
    ///
    /// It is available only on a persistent platform and only once, from
    /// [`RecoveryState::Unchecked`]. A failure never causes another automatic
    /// read. The caller must run the returned operation off the UI thread and
    /// deliver its completion to [`Self::apply`].
    #[must_use = "the returned read must run and its completion must be applied; dropping it leaves the policy reading"]
    pub fn begin_automatic_load(&mut self) -> Option<RecoveryOperation> {
        if self.availability != CredentialAvailability::Persistent
            || self.state != RecoveryState::Unchecked
            || self.automatic_started
            || self.pending.is_some()
        {
            return None;
        }

        let ticket = self.issue_ticket();
        self.automatic_started = true;
        self.resume_state = Some(self.state);
        self.pending = Some(PendingRead {
            kind: RecoveryReadKind::WithoutPrompt,
            ticket,
        });
        self.state = RecoveryState::ReadingWithoutPrompt;
        Some(RecoveryOperation::ReadWithoutPrompt { ticket })
    }

    /// Handle one explicit user action.
    ///
    /// Only [`RecoveryAction::AuthorizeOrRetrySavedKey`] can start a read; it
    /// starts exactly one interactive read and cannot overlap another read.
    /// [`RecoveryAction::EnterNewKey`] always returns `None` here because the
    /// recovery path never writes: the caller opens the existing draft/save
    /// flow instead, without deleting or overwriting the stored item.
    #[must_use = "an interactive read must run and its completion must be applied; dropping it leaves the policy reading"]
    pub fn begin_user_action(&mut self, action: RecoveryAction) -> Option<RecoveryOperation> {
        let RecoveryAction::AuthorizeOrRetrySavedKey = action else {
            return None;
        };
        if !self.offers(action) || self.pending.is_some() {
            return None;
        }

        let ticket = self.issue_ticket();
        self.resume_state = Some(self.state);
        self.pending = Some(PendingRead {
            kind: RecoveryReadKind::UserAction,
            ticket,
        });
        self.state = RecoveryState::ReadingWithUserAction;
        Some(RecoveryOperation::ReadWithUserAction { ticket })
    }

    /// Accept the completion of the exact read this policy issued.
    ///
    /// Returns `false` for a stale, duplicated, wrong-kind, or fabricated
    /// operation without changing any state. A successful background read
    /// becomes [`RecoveryState::LoadedSilently`]; a successful interactive read
    /// becomes [`RecoveryState::LoadedAfterAuthorization`] so silent reuse and
    /// authorization recovery stay separate.
    #[must_use = "a false return means the completion was stale or did not belong to this policy"]
    pub fn apply(
        &mut self,
        operation: RecoveryOperation,
        result: &Result<Option<ApiKey>, CredentialError>,
    ) -> bool {
        let expected_state = match operation.kind() {
            RecoveryReadKind::WithoutPrompt => RecoveryState::ReadingWithoutPrompt,
            RecoveryReadKind::UserAction => RecoveryState::ReadingWithUserAction,
        };
        let expected_pending = PendingRead {
            kind: operation.kind(),
            ticket: operation.ticket(),
        };
        if self.state != expected_state || self.pending != Some(expected_pending) {
            return false;
        }

        self.pending = None;
        self.resume_state = None;
        self.state = match result {
            Ok(Some(_)) => match operation.kind() {
                RecoveryReadKind::WithoutPrompt => RecoveryState::LoadedSilently,
                RecoveryReadKind::UserAction => RecoveryState::LoadedAfterAuthorization,
            },
            Ok(None) => RecoveryState::Absent,
            Err(CredentialError::AccessDenied) => RecoveryState::Denied,
            Err(CredentialError::InteractionRequired) => RecoveryState::Locked,
            Err(CredentialError::Unavailable) => RecoveryState::Unavailable,
            Err(error) => RecoveryState::Failed(*error),
        };
        true
    }

    /// Abandon one in-flight read whose result must no longer be applied.
    ///
    /// This is for a superseded read (for example, an edit or newer request
    /// made it stale). It makes no store call and does not restart the
    /// automatic read. Returns `false` when the operation no longer matches the
    /// pending read; the state is unchanged in that case.
    #[must_use = "a false return means the operation was already stale"]
    pub fn abandon(&mut self, operation: RecoveryOperation) -> bool {
        let expected_pending = PendingRead {
            kind: operation.kind(),
            ticket: operation.ticket(),
        };
        if self.pending != Some(expected_pending) {
            return false;
        }

        self.pending = None;
        self.state = self.resume_state.take().unwrap_or(RecoveryState::Unchecked);
        true
    }

    fn issue_ticket(&mut self) -> u64 {
        self.next_ticket = self.next_ticket.wrapping_add(1);
        self.next_ticket
    }
}

impl RecoveryState {
    fn is_reading(self) -> bool {
        matches!(
            self,
            Self::ReadingWithoutPrompt | Self::ReadingWithUserAction
        )
    }
}
