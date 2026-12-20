//! The injection seam between the pure profile editor and a filesystem writer.
//!
//! `ConfigStore` is deliberately narrow: read the current active profile and
//! replace it with a byte-for-byte compare-and-swap. Tests use an in-memory
//! implementation. The production writer lives in `native` and is not wired to
//! any caller until an isolated write test proves the host boundary.
//!
//! A backup is the previous `inferenceModels` field only. It is not a whole
//! profile copy and cannot restore unrelated members.

use super::json::{self, FieldSnapshot, RestoreOutcome};
use super::{Error, ErrorCode, ModelRow};

/// The active profile's id and exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveProfile {
    pub id: String,
    pub bytes: Vec<u8>,
}

/// The minimum capability a writer must provide.
///
/// `replace_active` must re-check that the active id and bytes still equal
/// `expected` immediately before replacing, then durably back up
/// `previous_field` and atomically replace the profile with `new_bytes`.
pub trait ConfigStore {
    /// Read `_meta.json`, prove exactly one active profile, and read that
    /// profile. The implementation must reject symlinks and files outside the
    /// allowlisted library.
    fn read_active(&self) -> Result<ActiveProfile, Error>;

    /// Compare-and-swap the active profile.
    fn replace_active(
        &mut self,
        expected: &ActiveProfile,
        new_bytes: &[u8],
        previous_field: &FieldSnapshot,
    ) -> Result<(), Error>;
}

/// A receipt that lets a later call restore the previous field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The profile id the write applied to.
    pub profile_id: String,
    /// The field bytes or absence to put back.
    pub previous_field: FieldSnapshot,
    /// The exact value bytes written, used to detect later edits.
    pub written_field: Vec<u8>,
}

/// The result of an apply attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The profile already contained these exact value bytes.
    NoChange,
    /// The profile was replaced and can be restored with this receipt.
    Applied(Receipt),
}

/// Write the chosen models to the already-active profile.
///
/// Returns [`ApplyOutcome::NoChange`] without calling the writer when the
/// resulting profile bytes would be identical, so callers do not prompt for a
/// restart when the list did not change.
pub fn apply_models<S: ConfigStore + ?Sized>(
    store: &mut S,
    rows: &[ModelRow],
) -> Result<ApplyOutcome, Error> {
    let active = store.read_active()?;
    let edited = json::replace_inference_models(&active.bytes, rows)?;
    if edited.bytes == active.bytes {
        return Ok(ApplyOutcome::NoChange);
    }
    store.replace_active(&active, &edited.bytes, &edited.previous)?;
    Ok(ApplyOutcome::Applied(Receipt {
        profile_id: active.id,
        previous_field: edited.previous,
        written_field: edited.new_value,
    }))
}

/// Restore the field from a receipt if it still holds exactly what was written.
///
/// A changed profile id is [`ErrorCode::StaleProfile`]. A later edit to the
/// owned field is [`RestoreOutcome::Retained`] and no write is attempted.
/// Unrelated edits are preserved because only the field span is replaced.
pub fn restore_models<S: ConfigStore + ?Sized>(
    store: &mut S,
    receipt: &Receipt,
) -> Result<RestoreOutcome, Error> {
    let active = store.read_active()?;
    if active.id != receipt.profile_id {
        return Err(Error::new(ErrorCode::StaleProfile));
    }
    let restored = json::restore_inference_models(
        &active.bytes,
        &receipt.previous_field,
        &receipt.written_field,
    )?;
    if restored.outcome == RestoreOutcome::Restored {
        let backup = FieldSnapshot::present(receipt.written_field.clone());
        store.replace_active(&active, &restored.bytes, &backup)?;
    }
    Ok(restored.outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Write {
        bytes: Vec<u8>,
        previous: FieldSnapshot,
    }

    struct MemoryStore {
        active: ActiveProfile,
        writes: Vec<Write>,
        refuse: bool,
    }

    impl MemoryStore {
        fn new(profile: &[u8]) -> Self {
            Self {
                active: ActiveProfile {
                    id: "active-profile".to_owned(),
                    bytes: profile.to_vec(),
                },
                writes: Vec::new(),
                refuse: false,
            }
        }
    }

    impl ConfigStore for MemoryStore {
        fn read_active(&self) -> Result<ActiveProfile, Error> {
            Ok(self.active.clone())
        }

        fn replace_active(
            &mut self,
            expected: &ActiveProfile,
            new_bytes: &[u8],
            previous_field: &FieldSnapshot,
        ) -> Result<(), Error> {
            if self.refuse {
                return Err(Error::new(ErrorCode::Io));
            }
            if self.active != *expected {
                return Err(Error::new(ErrorCode::StaleProfile));
            }
            self.writes.push(Write {
                bytes: new_bytes.to_vec(),
                previous: previous_field.clone(),
            });
            self.active.bytes = new_bytes.to_vec();
            Ok(())
        }
    }

    fn row(name: &str) -> ModelRow {
        ModelRow {
            name: name.to_owned(),
            behaves_as: None,
            label_override: None,
        }
    }

    #[test]
    fn apply_backs_up_the_previous_absence_and_a_second_apply_is_a_no_op() {
        let mut store = MemoryStore::new(b"{\n  \"keep\": true\n}");
        let first = apply_models(&mut store, &[row("claude-opus-5-5")]).unwrap();
        let ApplyOutcome::Applied(receipt) = first else {
            panic!("first apply must write");
        };
        assert_eq!(receipt.profile_id, "active-profile");
        assert_eq!(receipt.previous_field, FieldSnapshot::absent());
        assert_eq!(store.writes.len(), 1);
        assert_eq!(store.writes[0].previous, FieldSnapshot::absent());

        let second = apply_models(&mut store, &[row("claude-opus-5-5")]).unwrap();
        assert_eq!(second, ApplyOutcome::NoChange);
        assert_eq!(store.writes.len(), 1);
    }

    #[test]
    fn apply_backs_up_existing_field_bytes_and_restore_puts_them_back() {
        let original = b"{\"inferenceModels\":[\"old\"],\"keep\":1}";
        let mut store = MemoryStore::new(original);
        let receipt = match apply_models(&mut store, &[row("new")]).unwrap() {
            ApplyOutcome::Applied(receipt) => receipt,
            other => panic!("expected a write, got {other:?}"),
        };
        assert_eq!(
            receipt.previous_field,
            FieldSnapshot::present(br#"["old"]"#.to_vec())
        );
        assert_eq!(store.writes.len(), 1);
        assert_eq!(
            store.writes[0].previous,
            FieldSnapshot::present(br#"["old"]"#.to_vec())
        );

        let outcome = restore_models(&mut store, &receipt).unwrap();
        assert_eq!(outcome, RestoreOutcome::Restored);
        assert_eq!(store.active.bytes, original);
        assert_eq!(store.writes.len(), 2);
        assert_eq!(
            store.writes[1].previous,
            FieldSnapshot::present(br#"["new"]"#.to_vec())
        );
    }

    #[test]
    fn restore_keeps_unrelated_edits_and_detects_stale_ids() {
        let mut store = MemoryStore::new(b"{\"keep\":1}");
        let receipt = match apply_models(&mut store, &[row("new")]).unwrap() {
            ApplyOutcome::Applied(receipt) => receipt,
            other => panic!("expected a write, got {other:?}"),
        };
        let mut later = store.active.bytes.clone();
        let needle = b"\"keep\":1";
        let replacement = b"\"keep\":2";
        let index = later
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap();
        later.splice(index..index + needle.len(), replacement.iter().copied());
        store.active.bytes = later;

        assert_eq!(
            restore_models(&mut store, &receipt).unwrap(),
            RestoreOutcome::Restored
        );
        assert!(
            store
                .active
                .bytes
                .windows(8)
                .any(|window| window == b"\"keep\":2")
        );

        store.active.id = "some-other-profile".to_owned();
        assert_eq!(
            restore_models(&mut store, &receipt).unwrap_err().code(),
            ErrorCode::StaleProfile
        );
    }

    #[test]
    fn restore_retains_a_later_edit_to_the_owned_field_without_writing() {
        let mut store = MemoryStore::new(b"{}");
        let receipt = match apply_models(&mut store, &[row("new")]).unwrap() {
            ApplyOutcome::Applied(receipt) => receipt,
            other => panic!("expected a write, got {other:?}"),
        };
        let later = match apply_models(&mut store, &[row("other")]).unwrap() {
            ApplyOutcome::Applied(_) => store.active.bytes.clone(),
            other => panic!("expected a write, got {other:?}"),
        };
        let writes = store.writes.len();
        assert_eq!(
            restore_models(&mut store, &receipt).unwrap(),
            RestoreOutcome::Retained
        );
        assert_eq!(store.writes.len(), writes);
        assert_eq!(store.active.bytes, later);
    }

    #[test]
    fn a_writer_failure_leaves_the_receipt_unused_and_propagates() {
        let mut store = MemoryStore::new(b"{}");
        store.refuse = true;
        assert_eq!(
            apply_models(&mut store, &[row("new")]).unwrap_err().code(),
            ErrorCode::Io
        );
        assert!(store.writes.is_empty());
    }

    #[test]
    fn zero_models_are_refused_before_any_write() {
        let mut store = MemoryStore::new(b"{}");
        assert_eq!(
            apply_models(&mut store, &[]).unwrap_err().code(),
            ErrorCode::NoModels
        );
        assert!(store.writes.is_empty());
    }
}
