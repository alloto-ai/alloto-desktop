//! Pure transaction sequencing over one injected storage boundary.
//!
//! This module owns no filesystem, process, credential, restart, or native
//! writer code. [`TransactionStore`] is implemented by an in-memory double in
//! these tests only. A transaction can run only with a [`BackendLease`], and
//! there is deliberately no non-test constructor for one.
//!
//! The sequence is:
//!
//! 1. reopen the active target;
//! 2. plan the edit with the pure byte-preserving editor;
//! 3. for an annotated catalog replacement only, stage a distinguishable
//!    field-only undo receipt bound to the target's identity, incarnation,
//!    owner, and committed key/account revisions, then compare-and-swap the
//!    whole document and its live undo pointer together. Staging appends
//!    without changing the pointer;
//! 4. report a rejected commit without writing and return an opaque recovery
//!    handle for an uncertain commit. Both outcomes leave every staged receipt
//!    in place.
//!
//! An unannotated successful catalog never writes the list. If and only if the
//! exact current field bytes, the same target binding, the live committed
//! receipt, and the complete bounded, cycle-free ancestry prove the field was
//! app-owned, one restore compare-and-swap returns the original absence or
//! exact prior user bytes. Any stale, staged-only, ABA, value-only, or
//! incomplete ancestry is a no-op with no write or restart signal.
//!
//! Restore requires the live receipt and its exact written field bytes. It
//! preserves unrelated edits and makes the predecessor receipt live again in
//! the same CAS. Recovery uses the last committed transaction ID to distinguish
//! landed from not landed, and does not guess after an intervening commit.

use super::json::{self, FieldSnapshot};
use super::{Error, ErrorCode, PlannedEdit, plan_edit_detailed};
use crate::models::Catalog;

/// A hostile or corrupt receipt store must not make ancestry validation loop.
/// The synthetic store only appends one receipt per real edit, so this is far
/// beyond any real chain while keeping the walk bounded.
const MAX_RECEIPT_ANCESTRY: usize = 256;

/// Test-only real-disk round trip over the fixed synthetic tree. It is
/// compiled only for the private nondefault `d-disk-trial` feature on macOS,
/// has no production call site and fails closed at runtime outside a
/// GitHub-hosted runner with a synthetic `HOME`.
#[cfg(all(test, feature = "d-disk-trial", target_os = "macos"))]
mod disk_trial;

/// The proof of which target a transaction may touch.
///
/// The revisions are backend-issued identifiers, not credential bytes. The
/// opaque `inferenceGatewayApiKey` is never part of this binding.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct TargetBinding {
    /// The active profile's stable identity (Claude Desktop's `appliedId`).
    pub(crate) identity: String,
    /// A backend generation for the profile slot. It changes when the slot is
    /// recreated, not when the document text is edited.
    pub(crate) incarnation: u64,
    /// The account that owns the profile slot.
    pub(crate) owner: String,
    /// The committed gateway key revision. Never the key itself.
    pub(crate) key_revision: u64,
    /// The committed account revision.
    pub(crate) account_revision: u64,
}

/// A store-issued, single-use transaction ID. For an apply, also its receipt ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct TransactionId(u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct UndoState {
    live_receipt: Option<TransactionId>,
    last_commit: Option<TransactionId>,
}

impl UndoState {
    fn committed(id: TransactionId, live_receipt: Option<TransactionId>) -> Self {
        Self {
            live_receipt,
            last_commit: Some(id),
        }
    }
}

/// A reopened target: the binding, exact document bytes and authoritative undo.
///
/// The store returns these as one snapshot, never paired from different reads.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) binding: TargetBinding,
    pub(crate) bytes: Vec<u8>,
    pub(crate) undo: UndoState,
}

/// The private, field-only undo receipt.
///
/// It carries the previous field bytes or absence and the exact bytes written.
/// The predecessor is captured from the live pointer, never by field value.
///
/// It deliberately has no `Debug` or `Display` implementation: the only raw
/// bytes it can contain are the owned `inferenceModels` value, never a whole
/// profile and never the opaque profile key.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Receipt {
    id: TransactionId,
    predecessor: Option<TransactionId>,
    pub(crate) binding: TargetBinding,
    pub(crate) previous: FieldSnapshot,
    pub(crate) written: Vec<u8>,
}

/// What a conditional replacement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Commit {
    /// The original snapshot matched and both document and undo state changed.
    Committed,
    /// The original snapshot differed or the transaction was otherwise rejected.
    Rejected,
    /// The write may or may not have happened. The undo receipt must be kept.
    Uncertain,
}

/// Whether the catalog produced work for this transaction.
pub(crate) enum ApplyOutcome {
    /// No catalog replacement is needed. An unannotated catalog with no proven
    /// app-owned field is also an unchanged no-op: nothing was backed up,
    /// written, or scheduled for a restart.
    NoChange,
    /// The document was replaced and this receipt can restore the field.
    Applied(Receipt),
    /// An unannotated catalog proved the field was app-owned and one restore
    /// compare-and-swap put back the exact original absence or user bytes.
    Restored,
    /// The compare-and-swap found a different target or original document.
    /// Nothing was written, and any earlier undo receipt is untouched.
    Rejected,
    /// The compare-and-swap may have written. This opaque handle can recover
    /// both the landed and not-landed outcomes without exposing profile bytes.
    Uncertain(Recovery),
    /// An app-owned restore may have written. Its opaque handle resolves both
    /// outcomes through the existing restore recovery, without another write.
    RestoreUncertain(Box<RestoreRecovery>),
}

impl ApplyOutcome {
    /// Whether this outcome staged a new undo receipt. A rejected or uncertain
    /// apply has staged a receipt too, even though the live target still needs
    /// its earlier undo. A restore uses an existing receipt and stages none.
    pub(crate) fn should_backup(&self) -> bool {
        matches!(self, Self::Applied(_) | Self::Rejected | Self::Uncertain(_))
    }

    /// Whether this outcome is known to have changed the profile.
    pub(crate) fn should_write(&self) -> bool {
        matches!(self, Self::Applied(_) | Self::Restored)
    }

    /// Whether this outcome should recommend a Claude Desktop restart. Only a
    /// confirmed actual field change qualifies; a rejection, uncertainty, or
    /// idempotent no-op does not.
    pub(crate) fn should_restart(&self) -> bool {
        matches!(self, Self::Applied(_) | Self::Restored)
    }
}

/// An opaque handle for an apply whose commit could not be proven.
///
/// Pass it to [`recover`] to find which undo receipt applies to the live target.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Recovery(PendingChange);

#[derive(Clone, PartialEq, Eq)]
struct PendingChange {
    /// The persisted receipt this change is based on. For an apply it is the
    /// staged receipt; for a restore it is the live receipt whose written
    /// bytes are being undone.
    receipt: Receipt,
    /// The exact field snapshot expected when a restore lands. For an apply
    /// this is the receipt's previous value; for an original restore it is the
    /// root receipt's previous absence or user bytes.
    restored_previous: FieldSnapshot,
    /// The exact non-absent field bytes expected when a restore did not land.
    written: Vec<u8>,
    before: UndoState,
    after: UndoState,
}

impl PendingChange {
    fn reopen<S: TransactionStore + ?Sized>(&self, store: &mut S) -> Result<(Target, bool), Error> {
        let target = store.read_target()?;
        if target.binding != self.receipt.binding {
            return Err(Error::new(ErrorCode::StaleTarget));
        }
        let landed = if target.undo == self.after {
            true
        } else if target.undo == self.before {
            false
        } else {
            return Err(Error::new(ErrorCode::CommitUncertain));
        };
        require_persisted(store, &self.receipt)?;
        Ok((target, landed))
    }
}

/// Which staged undo receipt applies after an uncertain apply.
pub(crate) enum RecoveryOutcome {
    /// The attempted write landed. This receipt restores the field it wrote.
    Applied(Receipt),
    /// The attempted write did not land. `Some` is the prior usable undo, if
    /// one exists; the live field is unchanged.
    NotApplied(Option<Receipt>),
}

/// What a restore did without carrying any profile bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RestoreOutcome {
    /// The previous field bytes or absence were put back.
    Restored,
    /// The field was already absent. No write or prior restore is inferred.
    AlreadyAbsent,
    /// The restore may have landed. Its opaque handle can resolve either case.
    Uncertain(Box<RestoreRecovery>),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RestoreRecovery(PendingChange);

impl std::fmt::Debug for RestoreRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RestoreRecovery(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreRecoveryOutcome {
    Restored,
    NotRestored,
}

/// The explicit capability required before any transaction runs.
///
/// There is no non-test constructor. A synthetic lease proves only that an
/// in-memory fixture supplied the injected boundary; it is not evidence that a
/// native writer, a restart path, or any runtime code is safe. Adding a
/// production constructor or call site requires a separately proven backend.
pub(crate) struct BackendLease {
    _sealed: (),
}

#[cfg(test)]
impl BackendLease {
    pub(crate) fn synthetic() -> Self {
        Self { _sealed: () }
    }
}

/// The one injected storage boundary for pure transaction sequencing.
///
/// Implementations must be fail-closed. In particular, `compare_and_swap` must
/// re-check the entire target snapshot before replacing it, and must return
/// [`Commit::Uncertain`] rather than guessing when the outcome is not proven.
/// The production value for this trait does not exist in this slice.
pub(crate) trait TransactionStore {
    /// Reopen the active target atomically with its exact bytes and undo state
    /// for that binding.
    /// Unrelated edits may preserve undo state. An out-of-band owned field edit
    /// must invalidate the live pointer and change its token, even for an ABA.
    fn read_target(&mut self) -> Result<Target, Error>;

    /// Allocate a fresh ID in this store, never reused even on rejection.
    fn next_transaction_id(&mut self) -> Result<TransactionId, Error>;

    /// Durably stage the field-only undo receipt before any replacement.
    ///
    /// Staging must append rather than replace an earlier receipt for the same
    /// binding. A rejected or uncertain attempt must leave every earlier usable
    /// receipt intact.
    fn stage_backup(&mut self, receipt: &Receipt) -> Result<(), Error>;

    /// Reopen an immutable staged receipt by its exact ID, not by value.
    fn lookup_backup(&mut self, id: TransactionId) -> Result<Option<Receipt>, Error>;

    /// Atomically compare the entire `expected` snapshot, then replace both
    /// the document and its undo state. Never publish a pointer at staging time.
    ///
    /// `Rejected` means nothing was written. `Uncertain` means the write may
    /// have happened; neither document nor undo state may land alone, and no
    /// part of the attempt may still publish after a subsequent `read_target`.
    fn compare_and_swap(&mut self, expected: &Target, bytes: Vec<u8>, undo: UndoState) -> Commit;
}

/// Plan and apply one successfully validated catalog through the injected
/// boundary.
///
/// * An annotated catalog stages a field-only receipt and conditionally
///   replaces the document. A no-op returns before any staging or write.
/// * An unannotated catalog never writes the catalog list. If the live
///   committed receipt, exact current field bytes, target binding, and full
///   bounded, cycle-free ancestry prove the field is app-owned, one restore
///   compare-and-swap returns it to the original absence or exact user bytes.
///   Any doubt is an unchanged no-op with no write or restart signal.
///
/// The caller must supply a catalog fetched successfully for the key/account
/// revision in the target binding. A transport, invalid-response, or
/// empty-response error never produces a [`Catalog`] and therefore cannot
/// reach this decision.
pub(crate) fn apply<S: TransactionStore + ?Sized>(
    _lease: &BackendLease,
    store: &mut S,
    catalog: &Catalog,
) -> Result<ApplyOutcome, Error> {
    let target = store.read_target()?;
    match plan_edit_detailed(&target.bytes, catalog)? {
        PlannedEdit::NoChange => Ok(ApplyOutcome::NoChange),
        PlannedEdit::Unannotated => restore_app_owned(store, target),
        PlannedEdit::Replaced(edited) => apply_replacement(store, target, edited),
    }
}

fn apply_replacement<S: TransactionStore + ?Sized>(
    store: &mut S,
    target: Target,
    edited: json::EditedConfig,
) -> Result<ApplyOutcome, Error> {
    let json::EditedConfig {
        bytes,
        previous,
        new_value,
    } = edited;
    // The editor only plans a replacement for a non-equivalent field, but a
    // byte-identical result must never be reported as a real change.
    if bytes == target.bytes {
        return Ok(ApplyOutcome::NoChange);
    }
    let receipt = Receipt {
        id: store.next_transaction_id()?,
        predecessor: target.undo.live_receipt,
        binding: target.binding.clone(),
        previous,
        written: new_value,
    };
    store.stage_backup(&receipt)?;
    let after = UndoState::committed(receipt.id, Some(receipt.id));
    match store.compare_and_swap(&target, bytes, after) {
        Commit::Committed => Ok(ApplyOutcome::Applied(receipt)),
        Commit::Rejected => Ok(ApplyOutcome::Rejected),
        Commit::Uncertain => Ok(ApplyOutcome::Uncertain(Recovery(PendingChange {
            receipt: receipt.clone(),
            restored_previous: receipt.previous.clone(),
            written: receipt.written.clone(),
            before: target.undo,
            after,
        }))),
    }
}

/// Restore a proven app-owned field to the snapshot before the first app edit.
///
/// This is the same receipt/CAS engine as [`restore`], but in one CAS to the
/// original absence or exact prior user bytes. Every provenance doubt returns
/// [`ApplyOutcome::NoChange`] without staging, writing, or recommending a
/// restart. Storage read failures and a rejected CAS still surface as errors.
fn restore_app_owned<S: TransactionStore + ?Sized>(
    store: &mut S,
    target: Target,
) -> Result<ApplyOutcome, Error> {
    let Some(live_id) = target.undo.live_receipt else {
        return Ok(ApplyOutcome::NoChange);
    };
    // A live receipt without a commit token is not an engine-issued state.
    if target.undo.last_commit.is_none() {
        return Ok(ApplyOutcome::NoChange);
    }
    let Some(live) = store.lookup_backup(live_id)? else {
        return Ok(ApplyOutcome::NoChange);
    };
    if live.id != live_id || live.binding != target.binding {
        return Ok(ApplyOutcome::NoChange);
    }
    let current = owned_field(&target.bytes)?;
    if !current.present || current.bytes != live.written {
        return Ok(ApplyOutcome::NoChange);
    }
    let Some(previous) = original_snapshot(store, &live, &target.binding)? else {
        return Ok(ApplyOutcome::NoChange);
    };
    let written = live.written.clone();
    let restored = json::restore_inference_models(&target.bytes, &previous, &written)?;
    if restored.outcome != json::RestoreOutcome::Restored || restored.bytes == target.bytes {
        return Ok(ApplyOutcome::NoChange);
    }
    let after = UndoState::committed(store.next_transaction_id()?, None);
    match store.compare_and_swap(&target, restored.bytes, after) {
        Commit::Committed => Ok(ApplyOutcome::Restored),
        Commit::Rejected => Err(Error::new(ErrorCode::CommitRejected)),
        Commit::Uncertain => Ok(ApplyOutcome::RestoreUncertain(Box::new(RestoreRecovery(
            PendingChange {
                receipt: live,
                restored_previous: previous,
                written,
                before: target.undo,
                after,
            },
        )))),
    }
}

/// Validate the complete live receipt ancestry and return its original field
/// snapshot.
///
/// `None` means provenance is not proven: a missing, stale, staged-only,
/// binding-mismatched, incomplete, cyclic, or overlong chain, or an invalid
/// root snapshot. Value equality alone is never accepted; every link must be
/// the exact persisted receipt, in binding, with the predecessor's written
/// bytes equal to this receipt's previous bytes. Every receipt's written value
/// and every present previous value must also be a complete JSON array, the
/// only shape this slice can record.
fn original_snapshot<S: TransactionStore + ?Sized>(
    store: &mut S,
    live: &Receipt,
    binding: &TargetBinding,
) -> Result<Option<FieldSnapshot>, Error> {
    let mut current = live.clone();
    let mut seen = Vec::new();
    loop {
        if seen.contains(&current.id) {
            return Ok(None);
        }
        seen.push(current.id);
        if seen.len() > MAX_RECEIPT_ANCESTRY {
            return Ok(None);
        }
        if current.binding != *binding {
            return Ok(None);
        }
        match store.lookup_backup(current.id)? {
            Some(persisted) if persisted == current => {}
            _ => return Ok(None),
        }
        if json::validate_array(&current.written).is_err() {
            return Ok(None);
        }
        if current.previous.present {
            if json::validate_array(&current.previous.bytes).is_err() {
                return Ok(None);
            }
        } else if !current.previous.bytes.is_empty() {
            return Ok(None);
        }
        match current.predecessor {
            Some(previous_id) => {
                // A receipt with a predecessor wrote after a present field.
                if !current.previous.present {
                    return Ok(None);
                }
                let Some(previous) = store.lookup_backup(previous_id)? else {
                    return Ok(None);
                };
                if previous.id != previous_id
                    || previous.binding != *binding
                    || previous.written != current.previous.bytes
                {
                    return Ok(None);
                }
                current = previous;
            }
            None => return Ok(Some(current.previous)),
        }
    }
}

/// Reopen an uncertain apply and report which staged undo receipt applies.
///
/// The authoritative commit token must identify either the attempt or the
/// state it observed before CAS. The field bytes are checked only for conflicts.
pub(crate) fn recover<S: TransactionStore + ?Sized>(
    _lease: &BackendLease,
    store: &mut S,
    recovery: &Recovery,
) -> Result<RecoveryOutcome, Error> {
    let (target, landed) = recovery.0.reopen(store)?;
    let pending = &recovery.0;
    let current = owned_field(&target.bytes)?;
    if landed {
        if !current.present || current.bytes != pending.written {
            return Err(Error::new(ErrorCode::StaleField));
        }
        return Ok(RecoveryOutcome::Applied(pending.receipt.clone()));
    }
    if current != pending.restored_previous {
        return Err(Error::new(ErrorCode::StaleField));
    }
    Ok(RecoveryOutcome::NotApplied(prior_receipt(
        store,
        &pending.receipt,
    )?))
}

/// Reopen the target and its persisted receipt, then conditionally restore only
/// the owned field.
///
/// A changed target binding is [`ErrorCode::StaleTarget`]. A field that no
/// longer equals the written bytes is [`ErrorCode::StaleField`]. Neither case
/// writes, and the undo receipt is kept. Unrelated later edits are preserved by
/// the field-only restore. A rejected or uncertain conditional replacement is
/// reported distinctly and also keeps the undo receipt.
pub(crate) fn restore<S: TransactionStore + ?Sized>(
    _lease: &BackendLease,
    store: &mut S,
    receipt: &Receipt,
) -> Result<RestoreOutcome, Error> {
    let target = store.read_target()?;
    if target.binding != receipt.binding {
        return Err(Error::new(ErrorCode::StaleTarget));
    }
    require_persisted(store, receipt)?;
    let restored =
        json::restore_inference_models(&target.bytes, &receipt.previous, &receipt.written)?;
    match restored.outcome {
        json::RestoreOutcome::Retained => Err(Error::new(ErrorCode::StaleField)),
        json::RestoreOutcome::AlreadyAbsent => Ok(RestoreOutcome::AlreadyAbsent),
        json::RestoreOutcome::Restored => {
            if target.undo.live_receipt != Some(receipt.id) {
                return Err(Error::new(ErrorCode::StaleBackup));
            }
            prior_receipt(store, receipt)?;
            let after = UndoState::committed(store.next_transaction_id()?, receipt.predecessor);
            match store.compare_and_swap(&target, restored.bytes, after) {
                Commit::Committed => Ok(RestoreOutcome::Restored),
                Commit::Rejected => Err(Error::new(ErrorCode::CommitRejected)),
                Commit::Uncertain => Ok(RestoreOutcome::Uncertain(Box::new(RestoreRecovery(
                    PendingChange {
                        receipt: receipt.clone(),
                        restored_previous: receipt.previous.clone(),
                        written: receipt.written.clone(),
                        before: target.undo,
                        after,
                    },
                )))),
            }
        }
    }
}

/// Reopen an uncertain restore without making any further writes.
pub(crate) fn recover_restore<S: TransactionStore + ?Sized>(
    _lease: &BackendLease,
    store: &mut S,
    recovery: &RestoreRecovery,
) -> Result<RestoreRecoveryOutcome, Error> {
    let (target, landed) = recovery.0.reopen(store)?;
    let pending = &recovery.0;
    let current = owned_field(&target.bytes)?;
    if landed {
        if current != pending.restored_previous {
            return Err(Error::new(ErrorCode::StaleField));
        }
        prior_receipt(store, &pending.receipt)?;
        Ok(RestoreRecoveryOutcome::Restored)
    } else if current.present && current.bytes == pending.written {
        Ok(RestoreRecoveryOutcome::NotRestored)
    } else {
        Err(Error::new(ErrorCode::StaleField))
    }
}

fn require_persisted<S: TransactionStore + ?Sized>(
    store: &mut S,
    receipt: &Receipt,
) -> Result<(), Error> {
    if store.lookup_backup(receipt.id)?.as_ref() != Some(receipt) {
        return Err(Error::new(ErrorCode::StaleBackup));
    }
    Ok(())
}

fn prior_receipt<S: TransactionStore + ?Sized>(
    store: &mut S,
    receipt: &Receipt,
) -> Result<Option<Receipt>, Error> {
    let Some(id) = receipt.predecessor else {
        return Ok(None);
    };
    let prior = store
        .lookup_backup(id)?
        .ok_or_else(|| Error::new(ErrorCode::StaleBackup))?;
    if prior.id != id
        || prior.binding != receipt.binding
        || !receipt.previous.present
        || prior.written != receipt.previous.bytes
    {
        return Err(Error::new(ErrorCode::StaleBackup));
    }
    Ok(Some(prior))
}

/// Read only the owned field's exact raw value, or its absence.
fn owned_field(bytes: &[u8]) -> Result<FieldSnapshot, Error> {
    let parsed = json::parse_object(bytes)?;
    let field = match parsed
        .members
        .iter()
        .find(|member| member.key == json::INFERENCE_MODELS)
    {
        Some(member) => {
            FieldSnapshot::present(bytes[member.value_start..member.value_end].to_vec())
        }
        None => FieldSnapshot::absent(),
    };
    Ok(field)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::models::{ApiKey, Catalog, Endpoint, Model, RowMetadata};

    use super::*;

    fn catalog(ids: &[&str]) -> Catalog {
        let key = ApiKey::parse("sk-test").unwrap();
        let models = ids
            .iter()
            .map(|id| Model {
                id: (*id).to_owned(),
                name: None,
            })
            .collect();
        let mut metadata = vec![RowMetadata::default(); ids.len()];
        if let Some(index) = ids.iter().position(|id| {
            id.strip_prefix("claude-")
                .is_some_and(|rest| !rest.is_empty())
        }) {
            metadata[index].behaves_as = Some("claude-official".to_owned());
        }
        Catalog::new_with_metadata(models, metadata, Endpoint::production(), &key)
    }

    fn plain_catalog(ids: &[&str]) -> Catalog {
        let key = ApiKey::parse("sk-test").unwrap();
        let models = ids
            .iter()
            .map(|id| Model {
                id: (*id).to_owned(),
                name: None,
            })
            .collect();
        Catalog::new(models, Endpoint::production(), &key)
    }

    /// The exact bytes the annotated catalog helper writes.
    fn written(ids: &[&str]) -> Vec<u8> {
        let entries: Vec<String> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                if index == 0 {
                    format!(r#"{{"behavesAs":"claude-official","name":"{id}"}}"#)
                } else {
                    format!(r#""{id}""#)
                }
            })
            .collect();
        format!("[{}]", entries.join(",")).into_bytes()
    }

    fn binding() -> TargetBinding {
        TargetBinding {
            identity: "active".to_owned(),
            incarnation: 7,
            owner: "account-a".to_owned(),
            key_revision: 11,
            account_revision: 13,
        }
    }

    fn lease() -> BackendLease {
        BackendLease::synthetic()
    }

    fn applied(outcome: ApplyOutcome) -> Receipt {
        match outcome {
            ApplyOutcome::Applied(receipt) => receipt,
            _ => panic!("expected an applied transaction"),
        }
    }

    fn uncertain(outcome: ApplyOutcome) -> Recovery {
        match outcome {
            ApplyOutcome::Uncertain(recovery) => recovery,
            _ => panic!("expected an uncertain transaction"),
        }
    }

    fn assert_no_change(outcome: &ApplyOutcome) {
        assert!(matches!(outcome, ApplyOutcome::NoChange));
        assert!(!outcome.should_backup());
        assert!(!outcome.should_write());
        assert!(!outcome.should_restart());
    }

    fn assert_restored(outcome: &ApplyOutcome) {
        assert!(matches!(outcome, ApplyOutcome::Restored));
        assert!(!outcome.should_backup());
        assert!(outcome.should_write());
        assert!(outcome.should_restart());
    }

    fn apply_ok(store: &mut MemoryStore, ids: &[&str]) -> Receipt {
        applied(apply(&lease(), store, &catalog(ids)).expect("apply must succeed"))
    }

    fn apply_error(result: Result<ApplyOutcome, Error>) -> Error {
        match result {
            Ok(_) => panic!("expected an apply error"),
            Err(error) => error,
        }
    }

    fn recover_error(result: Result<RecoveryOutcome, Error>) -> Error {
        match result {
            Ok(_) => panic!("expected a recovery error"),
            Err(error) => error,
        }
    }

    fn second_apply_uncertain(landed: bool) -> (MemoryStore, Receipt, Recovery) {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["old"],"keep":1}"#);
        let first = apply_ok(&mut store, &["claude-b"]);
        store.commit = Commit::Uncertain;
        store.apply_on_uncertain = landed;
        let recovery = uncertain(apply(&lease(), &mut store, &catalog(&["claude-c"])).unwrap());
        (store, first, recovery)
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Race {
        None,
        Binding,
        Document,
        Undo,
    }

    struct MemoryStore {
        target: Target,
        backups: Vec<Receipt>,
        sequence: Vec<&'static str>,
        stage_calls: usize,
        cas_calls: usize,
        race: Race,
        commit: Commit,
        apply_on_uncertain: bool,
        fail_read: bool,
        fail_stage: bool,
        fail_lookup: bool,
    }

    impl MemoryStore {
        fn new(bytes: &[u8]) -> Self {
            Self {
                target: Target {
                    binding: binding(),
                    bytes: bytes.to_vec(),
                    undo: UndoState {
                        live_receipt: None,
                        last_commit: None,
                    },
                },
                backups: Vec::new(),
                sequence: Vec::new(),
                stage_calls: 0,
                cas_calls: 0,
                race: Race::None,
                commit: Commit::Committed,
                apply_on_uncertain: false,
                fail_read: false,
                fail_stage: false,
                fail_lookup: false,
            }
        }
    }

    impl TransactionStore for MemoryStore {
        fn read_target(&mut self) -> Result<Target, Error> {
            self.sequence.push("read_target");
            if self.fail_read {
                return Err(Error::new(ErrorCode::StorageUnavailable));
            }
            Ok(self.target.clone())
        }

        fn next_transaction_id(&mut self) -> Result<TransactionId, Error> {
            static NEXT_ID: AtomicU64 = AtomicU64::new(1);
            NEXT_ID
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map(TransactionId)
                .map_err(|_| Error::new(ErrorCode::StorageUnavailable))
        }

        fn stage_backup(&mut self, receipt: &Receipt) -> Result<(), Error> {
            self.sequence.push("stage_backup");
            self.stage_calls += 1;
            if self.fail_stage {
                return Err(Error::new(ErrorCode::StorageUnavailable));
            }
            self.backups.push(receipt.clone());
            Ok(())
        }

        fn lookup_backup(&mut self, id: TransactionId) -> Result<Option<Receipt>, Error> {
            self.sequence.push("lookup_backup");
            if self.fail_lookup {
                return Err(Error::new(ErrorCode::StorageUnavailable));
            }
            Ok(self
                .backups
                .iter()
                .find(|receipt| receipt.id == id)
                .cloned())
        }

        fn compare_and_swap(
            &mut self,
            expected: &Target,
            bytes: Vec<u8>,
            undo: UndoState,
        ) -> Commit {
            self.sequence.push("compare_and_swap");
            self.cas_calls += 1;
            match self.race {
                Race::Binding => self.target.binding.identity.push_str("-raced"),
                Race::Document => self.target.bytes.push(b'\n'),
                Race::Undo => {
                    let external_change = self.next_transaction_id().unwrap();
                    self.target.undo = UndoState::committed(external_change, None);
                }
                Race::None => {}
            }
            self.race = Race::None;
            if self.target != *expected && self.commit == Commit::Committed {
                return Commit::Rejected;
            }
            if self.target == *expected
                && (self.commit == Commit::Committed
                    || (self.commit == Commit::Uncertain && self.apply_on_uncertain))
            {
                self.target = Target {
                    binding: expected.binding.clone(),
                    bytes,
                    undo,
                };
            }
            self.commit
        }
    }

    #[test]
    fn no_change_and_zero_eligible_do_not_back_up_or_write() {
        for (profile, ids) in [
            (
                br#"{"inferenceModels":[{"behavesAs":"claude-official","name":"claude-a"}],"keep":1}"#
                    .as_slice(),
                &["claude-a"][..],
            ),
            (
                br#"{"inferenceModels":["claude-old"]}"#.as_slice(),
                &["gpt-5"][..],
            ),
        ] {
            let mut store = MemoryStore::new(profile);
            let outcome = apply(&lease(), &mut store, &catalog(ids)).unwrap();
            assert!(matches!(outcome, ApplyOutcome::NoChange));
            assert!(!outcome.should_backup());
            assert!(!outcome.should_write());
            assert!(!outcome.should_restart());
            assert_eq!(store.sequence, ["read_target"]);
            assert_eq!(store.stage_calls, 0);
            assert_eq!(store.cas_calls, 0);
            assert!(store.backups.is_empty());
            assert!(store.target.bytes == profile);
        }
    }

    #[test]
    fn apply_persists_field_absence_and_written_value_before_replacement() {
        let mut store = MemoryStore::new(br#"{"keep":true}"#);
        let receipt = apply_ok(&mut store, &["claude-a", "claude-b"]);
        assert_eq!(
            store.sequence,
            ["read_target", "stage_backup", "compare_and_swap"]
        );
        assert_eq!(store.stage_calls, 1);
        assert_eq!(store.cas_calls, 1);
        assert_eq!(store.backups.len(), 1);
        let backup = store.backups.first().expect("backup");
        assert!(backup == &receipt);
        assert!(!receipt.previous.present);
        assert!(receipt.previous.bytes.is_empty());
        assert!(receipt.written == written(&["claude-a", "claude-b"]));
        let expected = format!(
            "{{\"keep\":true,\"inferenceModels\":{}}}",
            String::from_utf8(receipt.written.clone()).unwrap()
        );
        assert!(store.target.bytes == expected.as_bytes());
    }

    #[test]
    fn apply_persists_previous_field_and_preserves_unrelated_bytes() {
        let original = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped-secret",
  "inferenceModels": [ "old-model" ],
  "keep": 1
}"#;
        let mut store = MemoryStore::new(original);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        assert!(receipt.previous.present);
        assert!(receipt.previous.bytes == br#"[ "old-model" ]"#);
        assert!(receipt.written == written(&["claude-new"]));
        assert_eq!(store.backups.len(), 1);
        let backup = store.backups.first().expect("backup");
        assert!(backup.previous.bytes == br#"[ "old-model" ]"#);
        assert!(receipt.binding == store.target.binding);
        let expected = format!(
            "{{\n  \"inferenceGatewayApiKey\": \"opaque-wrapped-secret\",\n  \"inferenceModels\": {},\n  \"keep\": 1\n}}",
            String::from_utf8(receipt.written.clone()).unwrap()
        );
        assert!(store.target.bytes == expected.as_bytes());
        let secret = b"opaque-wrapped-secret";
        for bytes in [&receipt.previous.bytes, &receipt.written, &backup.written] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }

    #[test]
    fn a_read_or_stage_failure_stops_before_any_write() {
        let original = br#"{"inferenceModels":["old"],"keep":1}"#;

        let mut store = MemoryStore::new(original);
        store.fail_read = true;
        let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-new"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.stage_calls, 0);
        assert_eq!(store.cas_calls, 0);
        assert!(store.backups.is_empty());

        let mut store = MemoryStore::new(original);
        store.fail_stage = true;
        let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-new"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.cas_calls, 0);
        assert!(store.backups.is_empty());
        assert!(store.target.bytes == original);
    }

    #[test]
    fn a_changed_target_before_cas_is_rejected_and_keeps_the_backup() {
        for race in [Race::Binding, Race::Document, Race::Undo] {
            let original = br#"{"inferenceModels":["old"],"keep":1}"#;
            let mut store = MemoryStore::new(original);
            store.race = race;
            let outcome = apply(&lease(), &mut store, &catalog(&["claude-new"])).unwrap();
            assert!(matches!(outcome, ApplyOutcome::Rejected));
            assert!(outcome.should_backup());
            assert!(!outcome.should_write());
            assert!(!outcome.should_restart());
            assert_eq!(store.backups.len(), 1);
            assert_eq!(store.cas_calls, 1);
        }
    }

    #[test]
    fn an_uncertain_first_commit_is_recoverable_and_keeps_the_backup() {
        let original = br#"{"inferenceModels":["old"],"keep":1}"#;
        let mut store = MemoryStore::new(original);
        store.commit = Commit::Uncertain;
        let outcome = apply(&lease(), &mut store, &catalog(&["claude-new"])).unwrap();
        assert!(outcome.should_backup());
        assert!(!outcome.should_write());
        assert!(!outcome.should_restart());
        let recovery = uncertain(outcome);
        assert_eq!(store.backups.len(), 1);
        assert!(store.target.bytes == original);
        match recover(&lease(), &mut store, &recovery).unwrap() {
            RecoveryOutcome::NotApplied(None) => {}
            _ => panic!("first uncertain apply has no prior undo"),
        }
    }

    #[test]
    fn a_second_apply_rejection_keeps_the_prior_undo() {
        let original = br#"{"inferenceModels":["old"],"keep":1}"#;
        let mut store = MemoryStore::new(original);
        let first = apply_ok(&mut store, &["claude-b"]);
        let b_state = store.target.bytes.clone();
        store.commit = Commit::Rejected;
        let outcome = apply(&lease(), &mut store, &catalog(&["claude-c"])).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Rejected));
        assert_eq!(store.backups.len(), 2);
        assert!(store.backups[0] == first);
        assert!(store.backups[1].previous.bytes == written(&["claude-b"]));
        assert!(store.backups[1].written == written(&["claude-c"]));
        assert!(store.target.bytes == b_state);

        store.commit = Commit::Committed;
        let outcome = restore(&lease(), &mut store, &first).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == original);
    }

    #[test]
    fn rejected_same_value_does_not_hide_the_live_predecessor() {
        let original = br#"{"inferenceModels":["claude-a"],"keep":1}"#;
        let b_value = written(&["claude-b"]);
        let c_value = written(&["claude-c"]);
        let b_state = format!(
            "{{\"inferenceModels\":{},\"keep\":1}}",
            String::from_utf8(b_value.clone()).unwrap()
        )
        .into_bytes();
        let c_state = format!(
            "{{\"inferenceModels\":{},\"keep\":1}}",
            String::from_utf8(c_value.clone()).unwrap()
        )
        .into_bytes();
        let mut store = MemoryStore::new(original);
        let ab = apply_ok(&mut store, &["claude-b"]);
        let bc = apply_ok(&mut store, &["claude-c"]);

        store.commit = Commit::Rejected;
        let rejected = apply(&lease(), &mut store, &catalog(&["claude-b"])).unwrap();
        assert!(matches!(rejected, ApplyOutcome::Rejected));
        assert!(store.target.bytes == c_state);
        let cb = store.backups[2].clone();

        store.commit = Commit::Committed;
        assert_eq!(
            restore(&lease(), &mut store, &bc).unwrap(),
            RestoreOutcome::Restored
        );
        assert!(store.target.bytes == b_state);

        store.commit = Commit::Uncertain;
        let bd = uncertain(apply(&lease(), &mut store, &catalog(&["claude-d"])).unwrap());
        assert!(store.target.bytes == b_state);
        let cas_before = store.cas_calls;
        let recovered = match recover(&lease(), &mut store, &bd).unwrap() {
            RecoveryOutcome::NotApplied(Some(receipt)) => receipt,
            _ => panic!("expected the committed A to B receipt"),
        };
        assert!(
            recovered == ab,
            "rejected C to B masked the real predecessor"
        );
        assert_eq!(
            restore(&lease(), &mut store, &cb).unwrap_err().code(),
            ErrorCode::StaleBackup
        );
        assert_eq!(store.cas_calls, cas_before);

        store.commit = Commit::Committed;
        assert_eq!(
            restore(&lease(), &mut store, &recovered).unwrap(),
            RestoreOutcome::Restored
        );
        assert!(store.target.bytes == original);
        assert_eq!(store.backups.len(), 4);
        assert!(store.backups[0] == ab && store.backups[1] == bc && store.backups[2] == cb);
    }

    #[test]
    fn an_uncertain_apply_cannot_claim_a_later_identical_commit() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["claude-a"]}"#);
        store.commit = Commit::Uncertain;
        let pending = uncertain(apply(&lease(), &mut store, &catalog(&["claude-b"])).unwrap());
        store.commit = Commit::Committed;
        let later = apply_ok(&mut store, &["claude-b"]);

        let error = recover_error(recover(&lease(), &mut store, &pending));
        assert_eq!(error.code(), ErrorCode::CommitUncertain);
        let stale = store.backups[0].clone();
        assert_eq!(
            restore(&lease(), &mut store, &stale).unwrap_err().code(),
            ErrorCode::StaleBackup
        );
        assert_eq!(
            restore(&lease(), &mut store, &later).unwrap(),
            RestoreOutcome::Restored
        );
        let error = recover_error(recover(&lease(), &mut store, &pending));
        assert_eq!(
            error.code(),
            ErrorCode::CommitUncertain,
            "returning to A does not restore the old commit token"
        );
    }

    #[test]
    fn a_second_apply_stage_failure_keeps_the_prior_undo() {
        let original = br#"{"inferenceModels":["old"],"keep":1}"#;
        let mut store = MemoryStore::new(original);
        let first = apply_ok(&mut store, &["claude-b"]);
        let b_state = store.target.bytes.clone();
        store.fail_stage = true;
        let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-c"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.backups.len(), 1);
        assert!(store.backups[0] == first);
        assert!(store.target.bytes == b_state);

        store.fail_stage = false;
        let outcome = restore(&lease(), &mut store, &first).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == original);
    }

    #[test]
    fn an_uncertain_second_apply_that_did_not_land_recovers_the_prior_undo() {
        let (mut store, first, recovery) = second_apply_uncertain(false);
        let b_state = store.target.bytes.clone();
        assert_eq!(store.backups.len(), 2);
        assert!(store.backups[0] == first);
        let retry = uncertain(apply(&lease(), &mut store, &catalog(&["claude-c"])).unwrap());
        assert!(store.backups[1].id != store.backups[2].id);
        let cas_before = store.cas_calls;
        for pending in [&recovery, &retry] {
            match recover(&lease(), &mut store, pending).unwrap() {
                RecoveryOutcome::NotApplied(Some(receipt)) => assert!(receipt == first),
                _ => panic!("expected the prior undo"),
            }
        }
        assert_eq!(store.cas_calls, cas_before);
        assert!(store.target.bytes == b_state);
        assert_eq!(store.backups.len(), 3);

        store.commit = Commit::Committed;
        let outcome = restore(&lease(), &mut store, &first).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == br#"{"inferenceModels":["old"],"keep":1}"#);
    }

    #[test]
    fn an_uncertain_second_apply_that_landed_recovers_its_own_undo() {
        let (mut store, first, recovery) = second_apply_uncertain(true);
        let c_state = store.target.bytes.clone();
        assert_eq!(store.backups.len(), 2);
        let cas_before = store.cas_calls;
        let second = match recover(&lease(), &mut store, &recovery).unwrap() {
            RecoveryOutcome::Applied(receipt) => receipt,
            _ => panic!("expected the landed undo"),
        };
        assert_eq!(store.cas_calls, cas_before);
        assert!(store.target.bytes == c_state);
        assert!(second.previous.bytes == written(&["claude-b"]));
        assert!(second.written == written(&["claude-c"]));

        store.commit = Commit::Committed;
        let outcome = restore(&lease(), &mut store, &second).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        let b_state = format!(
            "{{\"inferenceModels\":{},\"keep\":1}}",
            String::from_utf8(written(&["claude-b"])).unwrap()
        )
        .into_bytes();
        assert!(store.target.bytes == b_state);
        let outcome = restore(&lease(), &mut store, &first).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == br#"{"inferenceModels":["old"],"keep":1}"#);
    }

    #[test]
    fn recovery_aborts_on_a_stale_field_or_target() {
        let (mut store, _, recovery) = second_apply_uncertain(false);
        store.target.bytes = br#"{"inferenceModels":["later"],"keep":1}"#.to_vec();
        let cas_before = store.cas_calls;
        let error = recover_error(recover(&lease(), &mut store, &recovery));
        assert_eq!(error.code(), ErrorCode::StaleField);
        assert_eq!(store.cas_calls, cas_before);
        assert_eq!(store.backups.len(), 2);

        let (mut store, _, recovery) = second_apply_uncertain(false);
        store.target.binding.owner.push_str("-other");
        let error = recover_error(recover(&lease(), &mut store, &recovery));
        assert_eq!(error.code(), ErrorCode::StaleTarget);
        assert_eq!(store.backups.len(), 2);
    }

    #[test]
    fn restore_reopens_and_preserves_unrelated_later_edits() {
        let original = b"{\n  \"keep\": 1,\n  \"inferenceModels\": [ \"old\" ]\n}";
        let mut store = MemoryStore::new(original);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        let needle = b"\"keep\": 1";
        let replacement = b"\"keep\": 2";
        let index = store
            .target
            .bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("later unrelated edit fixture");
        store
            .target
            .bytes
            .splice(index..index + needle.len(), replacement.iter().copied());
        let outcome = restore(&lease(), &mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == b"{\n  \"keep\": 2,\n  \"inferenceModels\": [ \"old\" ]\n}");
        assert!(!store.backups.is_empty());
        assert_eq!(store.cas_calls, 2);
    }

    #[test]
    fn restore_of_an_absent_field_keeps_later_edits_and_is_idempotent() {
        let original = br#"{"keep":1}"#;
        let mut store = MemoryStore::new(original);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        store.target.bytes = [
            br#"{"keep":2,"inferenceModels":"#.as_slice(),
            &receipt.written,
            b"}",
        ]
        .concat();
        let outcome = restore(&lease(), &mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == br#"{"keep":2}"#);
        let cas_after_first = store.cas_calls;

        let outcome = restore(&lease(), &mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::AlreadyAbsent);
        assert_eq!(store.cas_calls, cas_after_first);
        assert!(!store.backups.is_empty());
    }

    #[test]
    fn restore_aborts_on_a_later_field_edit_and_keeps_the_backup() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["old"],"keep":1}"#);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        let cas_after_apply = store.cas_calls;
        store.target.bytes = br#"{"inferenceModels":["later"],"keep":1}"#.to_vec();
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        assert_eq!(error.code(), ErrorCode::StaleField);
        assert_eq!(store.cas_calls, cas_after_apply);
        assert!(!store.backups.is_empty());
        assert!(store.target.bytes == br#"{"inferenceModels":["later"],"keep":1}"#);
    }

    #[test]
    fn restore_aborts_on_every_changed_target_component() {
        let mutations: [fn(&mut TargetBinding); 5] = [
            |binding| binding.identity.push_str("-other"),
            |binding| binding.incarnation += 1,
            |binding| binding.owner.push_str("-other"),
            |binding| binding.key_revision += 1,
            |binding| binding.account_revision += 1,
        ];
        for mutate in mutations {
            let mut store = MemoryStore::new(br#"{"inferenceModels":["old"]}"#);
            let receipt = apply_ok(&mut store, &["claude-new"]);
            let cas_after_apply = store.cas_calls;
            mutate(&mut store.target.binding);
            let error = restore(&lease(), &mut store, &receipt).unwrap_err();
            assert_eq!(error.code(), ErrorCode::StaleTarget);
            assert_eq!(store.cas_calls, cas_after_apply);
            assert!(!store.backups.is_empty());
        }
    }

    #[test]
    fn restore_requires_the_persisted_backup_to_match_the_receipt() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["old"]}"#);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        let cas_after_apply = store.cas_calls;
        store.backups[0].previous = FieldSnapshot::absent();
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        assert_eq!(error.code(), ErrorCode::StaleBackup);
        assert_eq!(store.cas_calls, cas_after_apply);
        assert!(!store.backups.is_empty());
    }

    #[test]
    fn uncertain_restore_reports_recoverable_outcomes() {
        for landed in [false, true] {
            let original = br#"{"inferenceModels":["claude-a"]}"#;
            let b_state = format!(
                "{{\"inferenceModels\":{}}}",
                String::from_utf8(written(&["claude-b"])).unwrap()
            )
            .into_bytes();
            let c_state = format!(
                "{{\"inferenceModels\":{}}}",
                String::from_utf8(written(&["claude-c"])).unwrap()
            )
            .into_bytes();
            let mut store = MemoryStore::new(original);
            let ab = apply_ok(&mut store, &["claude-b"]);
            let bc = apply_ok(&mut store, &["claude-c"]);
            store.commit = Commit::Uncertain;
            store.apply_on_uncertain = landed;
            let RestoreOutcome::Uncertain(pending) = restore(&lease(), &mut store, &bc).unwrap()
            else {
                panic!("restore must return a recovery handle");
            };
            let cas_before = store.cas_calls;
            let recovered = recover_restore(&lease(), &mut store, &pending).unwrap();
            assert_eq!(store.cas_calls, cas_before);
            store.commit = Commit::Committed;
            if landed {
                assert_eq!(recovered, RestoreRecoveryOutcome::Restored);
                assert!(store.target.bytes == b_state);
            } else {
                assert_eq!(recovered, RestoreRecoveryOutcome::NotRestored);
                assert!(store.target.bytes == c_state);
                assert_eq!(
                    restore(&lease(), &mut store, &bc).unwrap(),
                    RestoreOutcome::Restored
                );
                let error = recover_restore(&lease(), &mut store, &pending).unwrap_err();
                assert_eq!(error.code(), ErrorCode::CommitUncertain);
            }
            assert_eq!(
                restore(&lease(), &mut store, &ab).unwrap(),
                RestoreOutcome::Restored
            );
            assert!(store.target.bytes == original);
            assert_eq!(store.backups.len(), 2);
            assert!(store.backups[0] == ab && store.backups[1] == bc);
        }
    }

    #[test]
    fn restore_rejects_a_race_after_reopen_and_keeps_the_backup() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["old"],"keep":1}"#);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        store.race = Race::Binding;
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        assert_eq!(error.code(), ErrorCode::CommitRejected);
        assert!(!store.backups.is_empty());
    }

    #[test]
    fn errors_render_no_profile_or_field_bytes() {
        let original = br#"{"inferenceGatewayApiKey":"opaque-wrapped-secret","inferenceModels":["old-model"]}"#;
        let mut store = MemoryStore::new(original);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        store.target.bytes = br#"{"inferenceGatewayApiKey":"opaque-wrapped-secret","inferenceModels":["later-model"]}"#.to_vec();
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        let debug = format!("{error:?}");
        let display = format!("{error}");
        for forbidden in [
            "opaque-wrapped-secret",
            "old-model",
            "later-model",
            "claude-new",
        ] {
            assert!(!debug.contains(forbidden));
            assert!(!display.contains(forbidden));
        }

        let secret = b"opaque-wrapped-secret";
        for bytes in [&receipt.previous.bytes, &receipt.written] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }

    #[test]
    fn an_unannotated_catalog_with_no_app_receipt_is_unchanged() {
        for profile in [
            br#"{"keep":1}"#.as_slice(),
            br#"{"inferenceModels": [ "user-model" ],"keep":1}"#.as_slice(),
        ] {
            for catalog in [
                plain_catalog(&["gpt-5"]),
                plain_catalog(&["claude-a", "claude-b"]),
            ] {
                let mut store = MemoryStore::new(profile);
                let outcome = apply(&lease(), &mut store, &catalog).unwrap();
                assert_no_change(&outcome);
                assert_eq!(store.sequence, ["read_target"]);
                assert_eq!(store.stage_calls, 0);
                assert_eq!(store.cas_calls, 0);
                assert!(store.backups.is_empty());
                assert!(store.target.bytes == profile);
            }
        }
    }

    #[test]
    fn app_owned_absence_restores_the_original_absence_and_is_idempotent() {
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        let receipt = apply_ok(&mut store, &["claude-a", "claude-b"]);
        assert!(!receipt.previous.present);

        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_restored(&outcome);
        assert!(store.target.bytes == br#"{"keep":1}"#);
        assert_eq!(store.stage_calls, 1);
        assert_eq!(store.cas_calls, 2);
        assert!(store.backups.len() == 1);
        assert!(store.backups[0] == receipt);
        assert!(store.target.undo.live_receipt.is_none());

        let cas_after = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_after);
        assert_eq!(store.stage_calls, 1);
        assert_eq!(store.backups.len(), 1);
        assert!(store.target.bytes == br#"{"keep":1}"#);
    }

    #[test]
    fn app_owned_user_bytes_restore_exactly_and_preserve_unrelated_fields() {
        let original = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped",
  "inferenceModels": [ "user-model-\uD83D\uDE00" ],
  "keep": 1
}"#;
        let mut store = MemoryStore::new(original);
        apply_ok(&mut store, &["claude-a"]);
        let needle = b"\"keep\": 1";
        let replacement = b"\"keep\": 2";
        let index = store
            .target
            .bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("later unrelated edit fixture");
        store
            .target
            .bytes
            .splice(index..index + needle.len(), replacement.iter().copied());

        let outcome = apply(&lease(), &mut store, &plain_catalog(&["claude-a"])).unwrap();
        assert_restored(&outcome);
        let expected = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped",
  "inferenceModels": [ "user-model-\uD83D\uDE00" ],
  "keep": 2
}"#;
        assert!(store.target.bytes == expected);
        assert_eq!(store.stage_calls, 1);
        assert_eq!(store.cas_calls, 2);
        assert_eq!(store.backups.len(), 1);
    }

    #[test]
    fn zero_eligible_claude_rows_counts_as_unannotated_and_restores() {
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_restored(&outcome);
        assert!(store.target.bytes == br#"{"keep":1}"#);
        assert_eq!(store.cas_calls, 2);
    }

    #[test]
    fn multiple_receipts_restore_once_to_the_root_snapshot() {
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        let first = apply_ok(&mut store, &["claude-a"]);
        let second = apply_ok(&mut store, &["claude-b"]);
        assert!(second.predecessor == Some(first.id));
        assert!(second.previous.bytes == first.written);
        assert_eq!(store.backups.len(), 2);
        assert_eq!(store.cas_calls, 2);

        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_restored(&outcome);
        assert!(store.target.bytes == br#"{"keep":1}"#);
        assert_eq!(store.cas_calls, 3);
        assert_eq!(store.stage_calls, 2);
        assert_eq!(store.backups.len(), 2);
        assert!(store.backups[0] == first && store.backups[1] == second);
        assert!(store.target.undo.live_receipt.is_none());
    }

    #[test]
    fn a_rejected_attempts_staged_receipt_is_not_cleanup_provenance() {
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        let committed = apply_ok(&mut store, &["claude-a"]);
        store.commit = Commit::Rejected;
        let rejected = apply(&lease(), &mut store, &catalog(&["claude-b"])).unwrap();
        assert!(matches!(rejected, ApplyOutcome::Rejected));
        assert_eq!(store.backups.len(), 2);
        assert!(store.backups[0] == committed);
        assert!(store.backups[1].predecessor == Some(committed.id));

        store.commit = Commit::Committed;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_restored(&outcome);
        assert!(store.target.bytes == br#"{"keep":1}"#);
        assert_eq!(store.backups.len(), 2);
        assert_eq!(store.stage_calls, 2);
        assert_eq!(store.cas_calls, 3);
    }

    #[test]
    fn value_only_or_staged_receipts_are_never_provenance() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["claude-a"]}"#);
        store.backups.push(Receipt {
            id: TransactionId(99),
            predecessor: None,
            binding: binding(),
            previous: FieldSnapshot::absent(),
            written: br#"["claude-a"]"#.to_vec(),
        });
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, 0);
        assert_eq!(store.stage_calls, 0);
        assert!(store.target.bytes == br#"{"inferenceModels":["claude-a"]}"#);
    }

    #[test]
    fn stale_exact_bytes_binding_or_receipt_are_unchanged() {
        // The live pointer exists but the current raw field bytes differ, even
        // when the parsed value is equivalent.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        store.target.bytes = br#"{"keep":1,"inferenceModels":[ {"behavesAs":"claude-official","name":"claude-a"} ]}"#.to_vec();
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);
        assert_eq!(store.backups.len(), 1);

        // An out-of-band removal leaves the live receipt, but the field is no
        // longer the exact bytes it wrote.
        store.target.bytes = br#"{"keep":1}"#.to_vec();
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);
        assert_eq!(store.backups.len(), 1);

        // Every binding component must match the live receipt.
        let mutations: [fn(&mut TargetBinding); 5] = [
            |binding| binding.identity.push_str("-other"),
            |binding| binding.incarnation += 1,
            |binding| binding.owner.push_str("-other"),
            |binding| binding.key_revision += 1,
            |binding| binding.account_revision += 1,
        ];
        for mutate in mutations {
            let mut store = MemoryStore::new(br#"{"keep":1}"#);
            apply_ok(&mut store, &["claude-a"]);
            let cas_before = store.cas_calls;
            mutate(&mut store.target.binding);
            let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
            assert_no_change(&outcome);
            assert_eq!(store.cas_calls, cas_before);
            assert_eq!(store.backups.len(), 1);
        }

        // A live pointer whose persisted receipt is gone or altered is stale.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        store.backups.clear();
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);

        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        store.backups[0].written.push(b' ');
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);
    }

    #[test]
    fn incomplete_broken_or_cyclic_ancestry_is_unchanged() {
        // Missing root receipt.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        apply_ok(&mut store, &["claude-b"]);
        store.backups.remove(0);
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);

        // A predecessor's written bytes no longer match this receipt's previous.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        apply_ok(&mut store, &["claude-b"]);
        store.backups[0].written.push(b' ');
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);

        // A predecessor exists while this receipt's previous field was absent.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        apply_ok(&mut store, &["claude-b"]);
        store.backups[1].previous = FieldSnapshot::absent();
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);

        // A cycle must terminate without a write.
        let first_written = written(&["claude-a"]);
        let second_written = written(&["claude-b"]);
        let first_id = TransactionId(101);
        let second_id = TransactionId(102);
        let first = Receipt {
            id: first_id,
            predecessor: Some(second_id),
            binding: binding(),
            previous: FieldSnapshot::present(second_written.clone()),
            written: first_written.clone(),
        };
        let second = Receipt {
            id: second_id,
            predecessor: Some(first_id),
            binding: binding(),
            previous: FieldSnapshot::present(first_written),
            written: second_written.clone(),
        };
        let profile = format!(
            "{{\"inferenceModels\":{}}}",
            String::from_utf8(second_written).unwrap()
        );
        let mut store = MemoryStore::new(profile.as_bytes());
        store.backups = vec![second, first];
        store.target.undo = UndoState::committed(second_id, Some(second_id));
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, 0);
    }

    #[test]
    fn an_invalid_root_snapshot_is_not_provenance() {
        for previous in [br#"{"user":true}"#.as_slice(), br#"["\uD800"]"#] {
            let written = written(&["claude-a"]);
            let receipt = Receipt {
                id: TransactionId(201),
                predecessor: None,
                binding: binding(),
                previous: FieldSnapshot::present(previous.to_vec()),
                written: written.clone(),
            };
            let profile = format!(
                "{{\"inferenceModels\":{}}}",
                String::from_utf8(written).unwrap()
            );
            let mut store = MemoryStore::new(profile.as_bytes());
            store.backups = vec![receipt];
            store.target.undo = UndoState::committed(TransactionId(201), Some(TransactionId(201)));

            let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
            assert_eq!(store.cas_calls, 0, "restored invalid root snapshot");
            assert_no_change(&outcome);
            assert_eq!(store.stage_calls, 0);
            assert!(store.target.bytes == profile.as_bytes());
        }
    }

    #[test]
    fn an_invalid_intermediate_written_value_is_not_provenance() {
        for first_written in [br#"{"not":"array"}"#.as_slice(), br#"[{"name":"\uDC00"}]"#] {
            let live_written = written(&["claude-a"]);
            let first = Receipt {
                id: TransactionId(202),
                predecessor: None,
                binding: binding(),
                previous: FieldSnapshot::absent(),
                written: first_written.to_vec(),
            };
            let live = Receipt {
                id: TransactionId(203),
                predecessor: Some(TransactionId(202)),
                binding: binding(),
                previous: FieldSnapshot::present(first_written.to_vec()),
                written: live_written.clone(),
            };
            let profile = format!(
                "{{\"inferenceModels\":{}}}",
                String::from_utf8(live_written).unwrap()
            );
            let mut store = MemoryStore::new(profile.as_bytes());
            store.backups = vec![first, live];
            store.target.undo = UndoState::committed(TransactionId(203), Some(TransactionId(203)));

            let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
            assert_eq!(store.cas_calls, 0, "invalid intermediate array");
            assert_no_change(&outcome);
            assert_eq!(store.stage_calls, 0);
            assert!(store.target.bytes == profile.as_bytes());
        }
    }

    #[test]
    fn overlong_ancestry_is_bounded_and_unchanged() {
        let mut backups: Vec<Receipt> = Vec::new();
        for index in 1..=257u64 {
            let id = TransactionId(index);
            let previous = match backups.last() {
                Some(previous) => FieldSnapshot::present(previous.written.clone()),
                None => FieldSnapshot::absent(),
            };
            let written = format!("[\"claude-m-{index}\"]").into_bytes();
            backups.push(Receipt {
                id,
                predecessor: (index > 1).then_some(TransactionId(index - 1)),
                binding: binding(),
                previous,
                written,
            });
        }
        let last = backups.last().expect("chain");
        let last_id = last.id;
        let last_written = last.written.clone();
        let profile = format!(
            "{{\"inferenceModels\":{}}}",
            String::from_utf8(last_written).unwrap()
        );
        let mut store = MemoryStore::new(profile.as_bytes());
        store.backups = backups;
        store.target.undo = UndoState::committed(last_id, Some(last_id));
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, 0);
    }

    #[test]
    fn an_aba_or_wrong_live_pointer_is_unchanged() {
        // The owned value still matches an app receipt, but the external edit
        // replaced the commit token. Exact bytes alone are not provenance.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        store.target.undo = UndoState::committed(TransactionId(999), None);
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);

        // A live pointer to an older receipt cannot claim the newer bytes.
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        let first = apply_ok(&mut store, &["claude-a"]);
        apply_ok(&mut store, &["claude-b"]);
        store.target.undo = UndoState::committed(first.id, Some(first.id));
        let cas_before = store.cas_calls;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_no_change(&outcome);
        assert_eq!(store.cas_calls, cas_before);
    }

    #[test]
    fn a_read_or_lookup_error_stops_before_cleanup() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["claude-a"]}"#);
        store.fail_read = true;
        let error = apply_error(apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.stage_calls, 0);
        assert_eq!(store.cas_calls, 0);

        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        store.fail_lookup = true;
        let error = apply_error(apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.stage_calls, 1);
        assert_eq!(store.cas_calls, 1);
        assert_eq!(store.backups.len(), 1);
    }

    #[test]
    fn a_rejected_cleanup_cas_errors_without_writing_or_restart() {
        let mut store = MemoryStore::new(br#"{"keep":1}"#);
        apply_ok(&mut store, &["claude-a"]);
        let before = store.target.bytes.clone();
        store.commit = Commit::Rejected;
        let error = apply_error(apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])));
        assert_eq!(error.code(), ErrorCode::CommitRejected);
        assert!(store.target.bytes == before);
        assert_eq!(store.stage_calls, 1);
        assert_eq!(store.cas_calls, 2);
        assert_eq!(store.backups.len(), 1);

        store.commit = Commit::Committed;
        let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
        assert_restored(&outcome);
        assert!(store.target.bytes == br#"{"keep":1}"#);
    }

    #[test]
    fn an_uncertain_cleanup_uses_the_existing_restore_recovery() {
        for landed in [false, true] {
            let mut store = MemoryStore::new(br#"{"keep":1}"#);
            apply_ok(&mut store, &["claude-a"]);
            let applied_state = store.target.bytes.clone();
            store.commit = Commit::Uncertain;
            store.apply_on_uncertain = landed;
            let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
            assert!(!outcome.should_backup());
            assert!(!outcome.should_write());
            assert!(!outcome.should_restart());
            let ApplyOutcome::RestoreUncertain(pending) = outcome else {
                panic!("expected a cleanup restore recovery");
            };
            assert!(!pending.0.receipt.written.is_empty());
            let cas_before = store.cas_calls;
            let recovered = recover_restore(&lease(), &mut store, &pending).unwrap();
            assert_eq!(store.cas_calls, cas_before);
            assert_eq!(store.backups.len(), 1);

            if landed {
                assert_eq!(recovered, RestoreRecoveryOutcome::Restored);
                assert!(store.target.bytes == br#"{"keep":1}"#);
            } else {
                assert_eq!(recovered, RestoreRecoveryOutcome::NotRestored);
                assert!(store.target.bytes == applied_state);
                store.commit = Commit::Committed;
                let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
                assert_restored(&outcome);
                assert!(store.target.bytes == br#"{"keep":1}"#);
            }

            store.commit = Commit::Committed;
            let outcome = apply(&lease(), &mut store, &plain_catalog(&["gpt-5"])).unwrap();
            assert_no_change(&outcome);
        }
    }
}
