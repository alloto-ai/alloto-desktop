//! Pure policy for reusing the saved Alloto API key.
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
//! * [`RecoveryReadKind::WithoutPrompt`] for the one automatic startup read
//!   (`CredentialStore::read_noninteractive`),
//! * [`RecoveryReadKind::UserAction`] for one interactive read (`read`) that
//!   only follows an explicit user action.
//!
//! # Not a second key-entry state
//!
//! The existing [`KeyEntry`](super::credentials::KeyEntry) remains the single
//! source of truth for the visible status, the draft, and the active secret.
//! This policy deliberately does not keep a parallel `RecoveryState`, last
//! result, or projected status: it tracks only the two facts the key-entry
//! lifecycle cannot infer by itself:
//!
//! * whether the one startup non-interactive read has been consumed, and
//! * whether a native read still occupies the credential store.
//!
//! [`RecoveryOutcome`] is a classification a caller applies to the existing
//! lifecycle; it is not stored here. The ordinary Key lifecycle embeds this
//! policy and keeps the visible status, draft, and active secret in the one
//! [`KeyEntry`](super::credentials::KeyEntry). It is not a second app state,
//! session, writer, or source of truth for a draft or secret.
//!
//! # Do not claim more than the platform knows
//!
//! * [`CredentialError::AccessDenied`] can mean a refusal, a prompt the user did
//!   not approve, or an item this build is not authorized to read. There is one
//!   [`RecoveryOutcome::Denied`] outcome; do not split it into "refused" and
//!   "cancelled".
//! * [`CredentialError::InteractionRequired`] from a background read can mean a
//!   locked keychain or an item this build is not yet authorized to decrypt.
//!   There is one [`RecoveryOutcome::InteractionRequired`] outcome, and it is
//!   deliberately not named "locked": the policy never claims that a true lock
//!   was observed. Offer the explicit authorize/retry and enter-new-key actions
//!   without asserting which cause applies.
//! * A successful explicit read is not proof that a prompt appeared or that
//!   authorization was granted. A retry may succeed silently, for example after
//!   a transient failure. [`RecoveryOutcome::LoadedOnExplicitRead`] therefore
//!   reports only that the read the user asked for succeeded, and acceptance
//!   evidence must not record it as "authorized".
//! * [`CredentialAvailability::SessionOnly`] is the synthetic/test-endpoint
//!   fallback. It never starts a read and never offers a stored-key
//!   authorization action; the key stays for this run only. Windows now reports
//!   [`CredentialAvailability::Persistent`] with the fixed current-user
//!   Credential Manager target.
//! * A platform with no credential path ([`CredentialAvailability::Unavailable`])
//!   never starts a read or accepts input through this policy.
//!
//! # Prompt-loop and write rules
//!
//! * The automatic read is allowed exactly once per policy instance and only on
//!   a persistent platform. A failure, an invalidation, or a stale completion
//!   never schedules another automatic read.
//! * An interactive read is allowed only from
//!   [`RecoveryPolicy::begin_user_action`] with
//!   [`RecoveryAction::AuthorizeOrRetrySavedKey`]. Any read, automatic or
//!   explicit, consumes the one startup attempt, so an explicit read that
//!   happens first prevents a later silent one.
//! * While one native read is in flight, another cannot start.
//! * A native read cannot be cancelled. When a new draft or a rejected input
//!   supersedes it, [`RecoveryPolicy::invalidate`] marks its result stale but
//!   keeps the store occupied until the completion is delivered through
//!   [`RecoveryPolicy::complete`]. No new read may start in the meantime.
//! * A stale or rejected completion is never applied: it releases the occupied
//!   slot and reports nothing. It cannot erase the stored item, write, or show
//!   another prompt, because the policy has no store, remove, or prompt
//!   operation at all.
//! * [`RecoveryAction::EnterNewKey`] produces no store operation here. It hands
//!   the user to the existing draft and explicit save flow, which validates
//!   before replacing. Recovery never deletes or overwrites on denial.

use alloto_credentials::{ApiKey, CredentialError};

use super::credentials::CredentialAvailability;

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
        /// Request id used to accept only this read's completion.
        ticket: u64,
    },
    /// Run the interactive read (`read`) because the user explicitly asked to
    /// authorize or retry the saved key. It may show the operating-system
    /// prompt.
    ReadWithUserAction {
        /// Request id used to accept only this read's completion.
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

/// How a completed read should be applied to the existing key-entry lifecycle.
///
/// This is a classification, not stored state. The caller applies it to the
/// current [`KeyEntry`](super::credentials::KeyEntry) status and must word it
/// no more strongly than the variant allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// The one automatic startup read returned the key without user
    /// interaction (silent reuse).
    LoadedSilently,
    /// An interactive read the user explicitly requested returned the key.
    ///
    /// This proves only that the read succeeded. It does not prove that a
    /// prompt was shown or that a new authorization was granted; a retry can
    /// succeed silently.
    LoadedOnExplicitRead,
    /// No Alloto item is stored.
    Absent,
    /// The system denied access or its prompt was not approved. A refusal and a
    /// cancelled prompt are indistinguishable. The stored item is retained.
    Denied,
    /// The store needs user interaction: it is locked, or this build is not yet
    /// authorized to decrypt the item. A background read cannot tell those
    /// apart, so this is not proof of a true lock. The stored item is retained.
    InteractionRequired,
    /// The credential service is unavailable in this session. On a persistent
    /// platform this can be a read-time failure;
    /// [`RecoveryPolicy::availability`] still reports the platform capability.
    Unavailable,
    /// Any other typed credential failure, preserved exactly as returned. The
    /// stored item is retained.
    Failed(CredentialError),
}

impl RecoveryOutcome {
    /// True when the result means only an explicit user authorization, unlock,
    /// or retry can recover the stored key.
    ///
    /// The acceptance report lists these results separately from silent reuse
    /// and from an explicit read that succeeded.
    pub fn requires_user_authorization(self) -> bool {
        matches!(self, Self::Denied | Self::InteractionRequired)
    }

    fn from_result(
        kind: RecoveryReadKind,
        result: &Result<Option<ApiKey>, CredentialError>,
    ) -> Self {
        match result {
            Ok(Some(_)) => match kind {
                RecoveryReadKind::WithoutPrompt => Self::LoadedSilently,
                RecoveryReadKind::UserAction => Self::LoadedOnExplicitRead,
            },
            Ok(None) => Self::Absent,
            Err(CredentialError::AccessDenied) => Self::Denied,
            Err(CredentialError::InteractionRequired) => Self::InteractionRequired,
            Err(CredentialError::Unavailable) => Self::Unavailable,
            Err(error) => Self::Failed(*error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingRead {
    kind: RecoveryReadKind,
    ticket: u64,
    /// The completion must still be delivered, but its result must not be
    /// applied. The native call itself cannot be cancelled.
    stale: bool,
}

/// Pure state and action policy for stored-key recovery.
///
/// This type is `Copy` and contains no secret. It is meant to be embedded in
/// the existing credential lifecycle. It holds only the startup latch and the
/// native-read occupancy; the key-entry lifecycle keeps the visible status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryPolicy {
    availability: CredentialAvailability,
    startup_consumed: bool,
    pending: Option<PendingRead>,
    next_ticket: u64,
}

impl RecoveryPolicy {
    /// Start from the compiled platform capability without touching a store.
    pub fn new(availability: CredentialAvailability) -> Self {
        Self {
            availability,
            startup_consumed: false,
            pending: None,
            next_ticket: 0,
        }
    }

    /// The platform capability this policy was created with.
    pub fn availability(&self) -> CredentialAvailability {
        self.availability
    }

    /// The read that still occupies the native credential store, if any.
    ///
    /// An invalidated read stays here until its completion is delivered with
    /// [`Self::complete`], because the operating-system call cannot be
    /// cancelled. The caller must not start another native read while this is
    /// `Some`, even though the result will not be applied.
    pub fn in_flight(&self) -> Option<RecoveryReadKind> {
        self.pending.map(|pending| pending.kind)
    }

    /// Whether the UI may offer this explicit user action right now.
    ///
    /// `AuthorizeOrRetrySavedKey` needs a persistent store and no native read
    /// occupying the store. `EnterNewKey` is the existing input/save flow, so
    /// it is offered whenever this build can accept a key at all; it never
    /// emits a store operation from this policy.
    pub fn offers(&self, action: RecoveryAction) -> bool {
        match action {
            RecoveryAction::AuthorizeOrRetrySavedKey => {
                self.availability == CredentialAvailability::Persistent && self.pending.is_none()
            }
            RecoveryAction::EnterNewKey => self.availability != CredentialAvailability::Unavailable,
        }
    }

    /// Start the one startup, non-interactive read for this window.
    ///
    /// It is available only on a persistent platform and only once. A failure,
    /// invalidation, or stale completion never causes another automatic read.
    /// The caller must run the returned operation off the UI thread and deliver
    /// its completion to [`Self::complete`].
    #[must_use = "the returned read must run and its completion must be applied; dropping it leaves the store occupied"]
    pub fn begin_automatic_load(&mut self) -> Option<RecoveryOperation> {
        if self.availability != CredentialAvailability::Persistent
            || self.startup_consumed
            || self.pending.is_some()
        {
            return None;
        }

        let operation = RecoveryOperation::ReadWithoutPrompt {
            ticket: self.issue_ticket(),
        };
        self.startup_consumed = true;
        self.pending = Some(PendingRead {
            kind: operation.kind(),
            ticket: operation.ticket(),
            stale: false,
        });
        Some(operation)
    }

    /// Handle one explicit user action.
    ///
    /// Only [`RecoveryAction::AuthorizeOrRetrySavedKey`] can start a read; it
    /// starts exactly one interactive read and cannot overlap another read.
    /// Any started read consumes the one startup attempt.
    /// [`RecoveryAction::EnterNewKey`] always returns `None` here because the
    /// recovery path never writes: the caller opens the existing draft/save
    /// flow instead, without deleting or overwriting the stored item.
    #[must_use = "an interactive read must run and its completion must be applied; dropping it leaves the store occupied"]
    pub fn begin_user_action(&mut self, action: RecoveryAction) -> Option<RecoveryOperation> {
        let RecoveryAction::AuthorizeOrRetrySavedKey = action else {
            // Entering a new key belongs to the existing draft/save flow. The
            // recovery path emits no store operation and never starts a read
            // for it.
            return None;
        };
        if !self.offers(action) {
            return None;
        }

        let operation = RecoveryOperation::ReadWithUserAction {
            ticket: self.issue_ticket(),
        };
        self.startup_consumed = true;
        self.pending = Some(PendingRead {
            kind: operation.kind(),
            ticket: operation.ticket(),
            stale: false,
        });
        Some(operation)
    }

    /// Mark an occupied read as superseded without releasing the store.
    ///
    /// Call this when a new draft or a rejected input makes the read's result
    /// irrelevant. The native call keeps running; the store stays occupied
    /// until [`Self::complete`] receives its completion. This makes no store
    /// call, never erases the saved item, never writes, and never starts another
    /// prompt. Returns `false` when the operation no longer matches an
    /// un-invalidated read; nothing changes in that case.
    #[must_use = "a false return means the operation was already stale or is not the occupied read"]
    pub fn invalidate(&mut self, operation: RecoveryOperation) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.kind != operation.kind() || pending.ticket != operation.ticket() || pending.stale
        {
            return false;
        }

        pending.stale = true;
        true
    }

    /// Accept the completion of the exact read this policy issued.
    ///
    /// Returns `None` for a stale, duplicated, wrong-kind, or fabricated
    /// operation. A stale completion still releases the occupied store, but its
    /// result is discarded. A live completion releases the store and reports the
    /// [`RecoveryOutcome`] the caller applies to the current key-entry status.
    #[must_use = "a None return means the completion was stale, duplicated, or did not belong to this policy"]
    pub fn complete(
        &mut self,
        operation: RecoveryOperation,
        result: &Result<Option<ApiKey>, CredentialError>,
    ) -> Option<RecoveryOutcome> {
        let pending = self.pending?;
        if pending.kind != operation.kind() || pending.ticket != operation.ticket() {
            return None;
        }

        self.pending = None;
        if pending.stale {
            return None;
        }

        Some(RecoveryOutcome::from_result(operation.kind(), result))
    }

    fn issue_ticket(&mut self) -> u64 {
        // Tickets are only matched against the one pending read. Wrapping is
        // harmless because the read kind is checked too.
        self.next_ticket = self.next_ticket.wrapping_add(1);
        self.next_ticket
    }
}
