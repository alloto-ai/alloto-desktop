//! Pure Claude Desktop `inferenceModels` profile edit and field restore.
//!
//! This slice is deliberately private and inert: it has no filesystem, profile
//! eligibility, process, or native writer code. It owns only:
//!
//! * a byte-preserving replacement of the single `inferenceModels` member,
//!   leaving every unrelated byte - including an opaque wrapped
//!   `inferenceGatewayApiKey` - untouched;
//! * a field-only, conflict-aware in-memory restore that keeps later edits;
//! * integration with the catalog helper's exact ordered-entry plan;
//! * pure transaction sequencing over one injected storage boundary, with
//!   append-only field-only undo receipts, an opaque uncertainty recovery
//!   handle, and an explicit restart signal. The synthetic store and lease are
//!   test-only; no production backend exists in this slice.
//!
//! The catalog helper (`crate::models::plan_inference_models`) owns model
//! selection. A successful catalog is unannotated - and the transaction layer
//! never writes it - when it has no eligible canonical `claude-` row with a
//! valid, explicit `behaves_as` anywhere, including zero eligible Claude rows.
//! An unannotated catalog may restore a field only when the exact current
//! bytes, target binding, live committed receipt, and full bounded ancestry
//! prove it was app-owned. Equivalent existing strings or objects with unknown
//! metadata and formatting are `Unchanged`, and both unannotated cases are a
//! no-op without a proven restore; none of these writes a catalog list or
//! signals a restart.

#![allow(dead_code)]

mod error;
mod json;
mod transition;

use crate::models::{Catalog, InferenceModelsUpdate, plan_inference_models};

pub(crate) use error::{Error, ErrorCode};

/// What the caller should do with the profile.
pub(crate) enum EditOutcome {
    /// No catalog replacement is needed: either the existing ordered entries
    /// already match, or the successful catalog is unannotated. Nothing is
    /// written here and no restart is recommended.
    NoChange,
    /// The owned member was replaced; the receipt-like fields allow a restore.
    Replaced(json::EditedConfig),
}

impl EditOutcome {
    /// Whether this outcome should write the profile.
    pub(crate) fn should_write(&self) -> bool {
        matches!(self, Self::Replaced(_))
    }

    /// Whether this outcome should recommend a Claude Desktop restart.
    pub(crate) fn should_restart(&self) -> bool {
        matches!(self, Self::Replaced(_))
    }
}

/// The internal planning result, before it is narrowed for [`plan_edit`].
///
/// The transaction layer needs to distinguish an unannotated successful
/// catalog from a matching one: the former never writes, but may restore a
/// proven app-owned field; the latter is a plain no-op.
pub(crate) enum PlannedEdit {
    NoChange,
    Unannotated,
    Replaced(json::EditedConfig),
}

/// Plan and apply the byte-preserving edit for one already-read profile.
///
/// The existing owned value is parsed and compared with the catalog helper's
/// ordered-ID plan before any replacement is serialized. Equivalent strings or
/// objects with unknown metadata/formatting stay untouched. This compatibility
/// entry point collapses the unannotated policy to [`EditOutcome::NoChange`];
/// the transaction layer uses [`plan_edit_detailed`] to distinguish it.
pub(crate) fn plan_edit(profile: &[u8], catalog: &Catalog) -> Result<EditOutcome, Error> {
    Ok(match plan_edit_detailed(profile, catalog)? {
        PlannedEdit::Replaced(edited) => EditOutcome::Replaced(edited),
        PlannedEdit::NoChange | PlannedEdit::Unannotated => EditOutcome::NoChange,
    })
}

pub(crate) fn plan_edit_detailed(profile: &[u8], catalog: &Catalog) -> Result<PlannedEdit, Error> {
    let parsed = json::parse_object(profile)?;
    let existing = parsed
        .members
        .iter()
        .find(|member| member.key == json::INFERENCE_MODELS);
    let existing_value = match existing {
        Some(member) => {
            if !member.is_array {
                return Err(Error::new(ErrorCode::InferenceModelsNotArray));
            }
            Some(
                serde_json::from_slice::<serde_json::Value>(
                    &profile[member.value_start..member.value_end],
                )
                .map_err(|_| Error::new(ErrorCode::InvalidJson))?,
            )
        }
        None => None,
    };
    match plan_inference_models(catalog, existing_value.as_ref()) {
        InferenceModelsUpdate::NoEligibleModels | InferenceModelsUpdate::NoExplicitAnnotation => {
            Ok(PlannedEdit::Unannotated)
        }
        InferenceModelsUpdate::Unchanged => Ok(PlannedEdit::NoChange),
        InferenceModelsUpdate::Replace(models) => {
            let replacement = serde_json::to_vec(&models.to_json())
                .map_err(|_| Error::new(ErrorCode::InvalidJson))?;
            Ok(PlannedEdit::Replaced(json::replace_inference_models(
                profile,
                &replacement,
            )?))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::models::{ApiKey, Catalog, Endpoint, Model, RowMetadata};

    use super::json;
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

    fn replaced(outcome: EditOutcome) -> json::EditedConfig {
        match outcome {
            EditOutcome::Replaced(edited) => edited,
            EditOutcome::NoChange => panic!("expected a replacement"),
        }
    }

    fn error_code(result: Result<EditOutcome, Error>) -> ErrorCode {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(error) => error.code(),
        }
    }

    #[test]
    fn equivalent_strings_and_objects_with_metadata_are_a_no_op() {
        let existing = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped",
  "inferenceModels": [
    {"name": "claude-a", "behavesAs": "claude-official", "extra": {"nested": true}},
    "claude-b"
  ]
}"#;
        let outcome = plan_edit(existing, &catalog(&["claude-a", "claude-b"])).unwrap();
        assert!(matches!(outcome, EditOutcome::NoChange));
        assert!(!outcome.should_write());
        assert!(!outcome.should_restart());
    }

    #[test]
    fn zero_eligible_models_leave_the_existing_list_untouched() {
        let existing = br#"{"inferenceModels":["claude-old"]}"#;
        let outcome = plan_edit(existing, &catalog(&["gpt-5", "claude-", "Claude-opus"])).unwrap();
        assert!(matches!(outcome, EditOutcome::NoChange));
        assert!(!outcome.should_write());
        assert!(!outcome.should_restart());
    }

    #[test]
    fn eligible_but_unannotated_rows_plan_no_edit() {
        let existing = br#"{"inferenceModels":["claude-old"]}"#;
        let key = ApiKey::parse("sk-test").unwrap();
        let plain = Catalog::new(
            vec![Model {
                id: "claude-a".to_owned(),
                name: None,
            }],
            Endpoint::production(),
            &key,
        );
        let outcome = plan_edit(existing, &plain).unwrap();
        assert!(matches!(outcome, EditOutcome::NoChange));
        assert!(!outcome.should_write());
        assert!(!outcome.should_restart());
    }

    #[test]
    fn a_changed_order_replaces_only_the_owned_member() {
        let original = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped",
  "inferenceModels" : [ "claude-b", {"name":"claude-a","extra":"keep? no"} ],
  "tail": true
}"#;
        let edited = replaced(plan_edit(original, &catalog(&["claude-a", "claude-b"])).unwrap());
        assert!(edited.previous.present);
        assert!(
            edited.new_value
                == br#"[{"behavesAs":"claude-official","name":"claude-a"},"claude-b"]"#
        );
        assert!(
            edited.bytes
                == br#"{
  "inferenceGatewayApiKey": "opaque-wrapped",
  "inferenceModels" : [{"behavesAs":"claude-official","name":"claude-a"},"claude-b"],
  "tail": true
}"#
        );
        assert!(
            !edited
                .bytes
                .windows(10)
                .any(|window| window == b"supports1m")
        );
        assert!(
            !edited
                .bytes
                .windows(11)
                .any(|window| window == b"labelOverride")
        );
    }

    #[test]
    fn a_missing_member_is_inserted_as_annotated_and_plain_entries() {
        let original = b"{\n  \"keep\": true\n}";
        let edited = replaced(plan_edit(original, &catalog(&["claude-a", "claude-b"])).unwrap());
        assert!(!edited.previous.present);
        assert!(edited.previous.bytes.is_empty());
        assert!(
            edited.new_value
                == br#"[{"behavesAs":"claude-official","name":"claude-a"},"claude-b"]"#
        );
        assert!(
            edited.bytes
                == b"{\n  \"keep\": true,\"inferenceModels\":[{\"behavesAs\":\"claude-official\",\"name\":\"claude-a\"},\"claude-b\"]\n}"
        );
        assert!(
            !edited
                .bytes
                .windows(11)
                .any(|window| window == b"labelOverride")
        );
    }

    #[test]
    fn an_existing_non_array_field_is_refused_without_serializing() {
        let original = br#"{"inferenceModels":{"name":"claude-a"}}"#;
        assert_eq!(
            error_code(plan_edit(original, &catalog(&["claude-a"]))),
            ErrorCode::InferenceModelsNotArray
        );
    }

    #[test]
    fn malformed_or_duplicate_root_fields_are_refused() {
        assert_eq!(
            error_code(plan_edit(b"[]", &catalog(&["claude-a"]))),
            ErrorCode::RootNotObject
        );
        assert_eq!(
            error_code(plan_edit(
                br#"{"inferenceModels":["claude-a"],"inferenceModels":["claude-b"]}"#,
                &catalog(&["claude-a"])
            )),
            ErrorCode::DuplicateKey
        );
    }

    #[test]
    fn restore_after_edit_keeps_unrelated_later_edits() {
        let original = b"{\n  \"keep\": 1,\n  \"inferenceModels\": [\"claude-b\",\"claude-a\"]\n}";
        let edited = replaced(plan_edit(original, &catalog(&["claude-a", "claude-b"])).unwrap());
        let mut later = edited.bytes.clone();
        let needle = b"\"keep\": 1";
        let replacement = b"\"keep\": 2";
        let index = later
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap();
        later.splice(index..index + needle.len(), replacement.iter().copied());
        let restored =
            json::restore_inference_models(&later, &edited.previous, &edited.new_value).unwrap();
        assert_eq!(restored.outcome, json::RestoreOutcome::Restored);
        assert!(
            restored
                .bytes
                .windows(9)
                .any(|window| window == b"\"keep\": 2")
        );
        assert!(
            restored.bytes
                == b"{\n  \"keep\": 2,\n  \"inferenceModels\": [\"claude-b\",\"claude-a\"]\n}"
        );
    }

    #[test]
    fn no_change_has_no_replacement_payload() {
        let existing =
            br#"{"inferenceModels":[{"name":"claude-a","behavesAs":"claude-official"}]}"#;
        let outcome = plan_edit(existing, &catalog(&["claude-a"])).unwrap();
        assert!(!outcome.should_write());
        assert!(!outcome.should_restart());
    }
}
