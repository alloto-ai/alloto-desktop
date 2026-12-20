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
//! 3. for a real replacement only, persist a field-only undo receipt bound to
//!    the target's identity, incarnation, owner, and committed key/account
//!    revisions, then compare-and-swap the whole document;
//! 4. map a rejected or uncertain commit to a distinct error and leave the
//!    persisted receipt in place.
//!
//! Restore reopens both the target and the persisted receipt, proves the
//! binding, and replaces only the owned field if it still contains the exact
//! bytes this transaction wrote. Unrelated later edits are preserved by the
//! byte-preserving editor. A changed field or target aborts without a write and
//! leaves the undo receipt for inspection.

use super::json::{self, FieldSnapshot};
use super::{EditOutcome, Error, ErrorCode, plan_edit};
use crate::models::Catalog;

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

/// A reopened target: the binding and the exact document bytes it described.
///
/// A storage implementation returns both values as one proof, so they cannot be
/// paired from different reads.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) binding: TargetBinding,
    pub(crate) bytes: Vec<u8>,
}

/// The private, field-only undo receipt.
///
/// It carries the previous field bytes or absence and the exact bytes written.
/// It deliberately has no `Debug` or `Display` implementation: the only raw
/// bytes it can contain are the owned `inferenceModels` value, never a whole
/// profile and never the opaque profile key.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub(crate) binding: TargetBinding,
    pub(crate) previous: FieldSnapshot,
    pub(crate) written: Vec<u8>,
}

/// What a conditional replacement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Commit {
    /// The binding and original document matched and `new_bytes` was written.
    Committed,
    /// The binding or original document differed; nothing was written.
    Rejected,
    /// The write may or may not have happened. The undo receipt must be kept.
    Uncertain,
}

/// Whether the catalog produced work for this transaction.
pub(crate) enum ApplyOutcome {
    /// No eligible Claude rows or the existing ordered ids already match.
    /// Nothing was backed up, written, or scheduled for a restart.
    NoChange,
    /// The document was replaced and this receipt can restore the field.
    Applied(Receipt),
}

impl ApplyOutcome {
    /// Whether this outcome persisted an undo receipt.
    pub(crate) fn should_backup(&self) -> bool {
        matches!(self, Self::Applied(_))
    }

    /// Whether this outcome replaced the profile.
    pub(crate) fn should_write(&self) -> bool {
        matches!(self, Self::Applied(_))
    }

    /// Whether this outcome should recommend a Claude Desktop restart.
    pub(crate) fn should_restart(&self) -> bool {
        matches!(self, Self::Applied(_))
    }
}

/// What a restore did without carrying any profile bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreOutcome {
    /// The previous field bytes or absence were put back.
    Restored,
    /// The field was already absent and had been absent before the write.
    AlreadyAbsent,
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
/// re-check the exact binding and original document immediately before it
/// writes, and must return [`Commit::Uncertain`] rather than guessing when the
/// outcome is not proven. The production value for this trait does not exist in
/// this slice.
pub(crate) trait TransactionStore {
    /// Reopen the active target and return its binding with its exact bytes.
    fn read_target(&mut self) -> Result<Target, Error>;

    /// Durably persist the field-only undo receipt before any replacement.
    fn persist_backup(&mut self, receipt: &Receipt) -> Result<(), Error>;

    /// Reopen the persisted undo receipt for this exact target binding.
    fn read_backup(&mut self, binding: &TargetBinding) -> Result<Receipt, Error>;

    /// Atomically compare the target binding and the exact original document
    /// bytes with `expected`, then replace the document with `new_bytes`.
    ///
    /// `Rejected` means nothing was written. `Uncertain` means the write may
    /// have happened and the caller must keep the undo receipt.
    fn compare_and_swap(&mut self, expected: &Target, new_bytes: &[u8]) -> Commit;
}

/// Plan and apply one catalog edit through the injected boundary.
///
/// A no-op returns before any backup or write. A real replacement persists the
/// field-only receipt first and only then conditionally replaces the document.
/// A rejected or uncertain commit is a distinct error; in both cases the
/// persisted receipt is left in place.
///
/// The caller must supply a catalog fetched for the key/account revision in
/// the target binding. This pure slice cannot re-derive that binding without
/// the opaque key.
pub(crate) fn apply<S: TransactionStore + ?Sized>(
    _lease: &BackendLease,
    store: &mut S,
    catalog: &Catalog,
) -> Result<ApplyOutcome, Error> {
    let target = store.read_target()?;
    let edited = match plan_edit(&target.bytes, catalog)? {
        EditOutcome::NoChange => return Ok(ApplyOutcome::NoChange),
        EditOutcome::Replaced(edited) => edited,
    };
    let json::EditedConfig {
        bytes,
        previous,
        new_value,
    } = edited;
    let receipt = Receipt {
        binding: target.binding.clone(),
        previous,
        written: new_value,
    };
    store.persist_backup(&receipt)?;
    match store.compare_and_swap(&target, &bytes) {
        Commit::Committed => Ok(ApplyOutcome::Applied(receipt)),
        Commit::Rejected => Err(Error::new(ErrorCode::CommitRejected)),
        Commit::Uncertain => Err(Error::new(ErrorCode::CommitUncertain)),
    }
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
    let persisted = store.read_backup(&target.binding)?;
    if persisted.binding != receipt.binding
        || persisted.previous != receipt.previous
        || persisted.written != receipt.written
    {
        return Err(Error::new(ErrorCode::StaleBackup));
    }
    let restored =
        json::restore_inference_models(&target.bytes, &persisted.previous, &persisted.written)?;
    match restored.outcome {
        json::RestoreOutcome::Retained => Err(Error::new(ErrorCode::StaleField)),
        json::RestoreOutcome::AlreadyAbsent => Ok(RestoreOutcome::AlreadyAbsent),
        json::RestoreOutcome::Restored => match store.compare_and_swap(&target, &restored.bytes) {
            Commit::Committed => Ok(RestoreOutcome::Restored),
            Commit::Rejected => Err(Error::new(ErrorCode::CommitRejected)),
            Commit::Uncertain => Err(Error::new(ErrorCode::CommitUncertain)),
        },
    }
}

#[cfg(test)]
mod tests {
    use crate::models::{ApiKey, Endpoint, Model};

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
        Catalog::new(models, Endpoint::production(), &key)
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
            ApplyOutcome::NoChange => panic!("expected an applied transaction"),
        }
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

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Race {
        None,
        Binding,
        Document,
    }

    struct MemoryStore {
        target: Target,
        backup: Option<Receipt>,
        sequence: Vec<&'static str>,
        persist_calls: usize,
        cas_calls: usize,
        race: Race,
        commit: Commit,
        fail_read: bool,
        fail_persist: bool,
    }

    impl MemoryStore {
        fn new(bytes: &[u8]) -> Self {
            Self {
                target: Target {
                    binding: binding(),
                    bytes: bytes.to_vec(),
                },
                backup: None,
                sequence: Vec::new(),
                persist_calls: 0,
                cas_calls: 0,
                race: Race::None,
                commit: Commit::Committed,
                fail_read: false,
                fail_persist: false,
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

        fn persist_backup(&mut self, receipt: &Receipt) -> Result<(), Error> {
            self.sequence.push("persist_backup");
            self.persist_calls += 1;
            if self.fail_persist {
                return Err(Error::new(ErrorCode::StorageUnavailable));
            }
            self.backup = Some(receipt.clone());
            Ok(())
        }

        fn read_backup(&mut self, binding: &TargetBinding) -> Result<Receipt, Error> {
            self.sequence.push("read_backup");
            match &self.backup {
                Some(receipt) if &receipt.binding == binding => Ok(receipt.clone()),
                Some(_) => Err(Error::new(ErrorCode::StaleBackup)),
                None => Err(Error::new(ErrorCode::StorageUnavailable)),
            }
        }

        fn compare_and_swap(&mut self, expected: &Target, new_bytes: &[u8]) -> Commit {
            self.sequence.push("compare_and_swap");
            self.cas_calls += 1;
            match self.race {
                Race::Binding => self.target.binding.identity.push_str("-raced"),
                Race::Document => self.target.bytes.push(b'\n'),
                Race::None => {}
            }
            self.race = Race::None;
            if self.commit == Commit::Uncertain {
                return Commit::Uncertain;
            }
            if self.target.binding != expected.binding || self.target.bytes != expected.bytes {
                return Commit::Rejected;
            }
            self.target.bytes = new_bytes.to_vec();
            Commit::Committed
        }
    }

    #[test]
    fn no_change_and_zero_eligible_do_not_back_up_or_write() {
        for (profile, ids) in [
            (
                br#"{"inferenceModels":["claude-a"],"keep":1}"#.as_slice(),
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
            assert_eq!(store.persist_calls, 0);
            assert_eq!(store.cas_calls, 0);
            assert!(store.backup.is_none());
            assert!(store.target.bytes == profile);
        }
    }

    #[test]
    fn apply_persists_field_absence_and_written_value_before_replacement() {
        let mut store = MemoryStore::new(br#"{"keep":true}"#);
        let receipt = apply_ok(&mut store, &["claude-a", "claude-b"]);
        assert_eq!(
            store.sequence,
            ["read_target", "persist_backup", "compare_and_swap"]
        );
        assert_eq!(store.persist_calls, 1);
        assert_eq!(store.cas_calls, 1);
        let backup = store.backup.as_ref().expect("backup");
        assert!(backup == &receipt);
        assert!(!receipt.previous.present);
        assert!(receipt.previous.bytes.is_empty());
        assert!(receipt.written == br#"["claude-a","claude-b"]"#);
        assert!(
            store.target.bytes == br#"{"keep":true,"inferenceModels":["claude-a","claude-b"]}"#
        );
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
        assert!(receipt.written == br#"["claude-new"]"#);
        let backup = store.backup.as_ref().expect("backup");
        assert!(backup.previous.bytes == br#"[ "old-model" ]"#);
        assert!(receipt.binding == store.target.binding);
        assert!(
            store.target.bytes
                == br#"{
  "inferenceGatewayApiKey": "opaque-wrapped-secret",
  "inferenceModels": ["claude-new"],
  "keep": 1
}"#
        );
        let secret = b"opaque-wrapped-secret";
        for bytes in [&receipt.previous.bytes, &receipt.written, &backup.written] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }

    #[test]
    fn a_read_or_backup_failure_stops_before_any_write() {
        let original = br#"{"inferenceModels":["old"],"keep":1}"#;

        let mut store = MemoryStore::new(original);
        store.fail_read = true;
        let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-new"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.persist_calls, 0);
        assert_eq!(store.cas_calls, 0);
        assert!(store.backup.is_none());

        let mut store = MemoryStore::new(original);
        store.fail_persist = true;
        let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-new"])));
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
        assert_eq!(store.cas_calls, 0);
        assert!(store.backup.is_none());
        assert!(store.target.bytes == original);
    }

    #[test]
    fn a_changed_target_before_cas_is_rejected_and_keeps_the_backup() {
        for race in [Race::Binding, Race::Document] {
            let original = br#"{"inferenceModels":["old"],"keep":1}"#;
            let mut store = MemoryStore::new(original);
            store.race = race;
            let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-new"])));
            assert_eq!(error.code(), ErrorCode::CommitRejected);
            assert!(store.backup.is_some());
            assert_eq!(store.cas_calls, 1);
        }
    }

    #[test]
    fn an_uncertain_commit_is_distinct_and_keeps_the_backup() {
        let original = br#"{"keep":1}"#;
        let mut store = MemoryStore::new(original);
        store.commit = Commit::Uncertain;
        let error = apply_error(apply(&lease(), &mut store, &catalog(&["claude-new"])));
        assert_eq!(error.code(), ErrorCode::CommitUncertain);
        assert!(error.code() != ErrorCode::CommitRejected);
        assert!(store.backup.is_some());
        assert!(store.target.bytes == original);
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
        assert!(store.backup.is_some());
        assert_eq!(store.cas_calls, 2);
    }

    #[test]
    fn restore_of_an_absent_field_keeps_later_edits_and_is_idempotent() {
        let original = br#"{"keep":1}"#;
        let mut store = MemoryStore::new(original);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        store.target.bytes = br#"{"keep":2,"inferenceModels":["claude-new"]}"#.to_vec();
        let outcome = restore(&lease(), &mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == br#"{"keep":2}"#);
        let cas_after_first = store.cas_calls;

        let outcome = restore(&lease(), &mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::AlreadyAbsent);
        assert_eq!(store.cas_calls, cas_after_first);
        assert!(store.backup.is_some());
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
        assert!(store.backup.is_some());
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
            assert!(store.backup.is_some());
        }
    }

    #[test]
    fn restore_requires_the_persisted_backup_to_match_the_receipt() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["old"]}"#);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        let cas_after_apply = store.cas_calls;
        store.backup.as_mut().expect("backup").written = br#"["tampered"]"#.to_vec();
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        assert_eq!(error.code(), ErrorCode::StaleBackup);
        assert_eq!(store.cas_calls, cas_after_apply);
        assert!(store.backup.is_some());
    }

    #[test]
    fn restore_uncertainty_keeps_undo_and_can_be_retried() {
        let original = br#"{"inferenceModels":["old"],"keep":1}"#;
        let mut store = MemoryStore::new(original);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        store.commit = Commit::Uncertain;
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        assert_eq!(error.code(), ErrorCode::CommitUncertain);
        assert!(store.backup.is_some());
        assert!(store.target.bytes != original);

        store.commit = Commit::Committed;
        let outcome = restore(&lease(), &mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert!(store.target.bytes == original);
        assert!(store.backup.is_some());
    }

    #[test]
    fn restore_rejects_a_race_after_reopen_and_keeps_the_backup() {
        let mut store = MemoryStore::new(br#"{"inferenceModels":["old"],"keep":1}"#);
        let receipt = apply_ok(&mut store, &["claude-new"]);
        store.race = Race::Binding;
        let error = restore(&lease(), &mut store, &receipt).unwrap_err();
        assert_eq!(error.code(), ErrorCode::CommitRejected);
        assert!(store.backup.is_some());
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
}
