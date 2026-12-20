//! Claude Desktop `inferenceModels` mapping.
//!
//! This is deliberately pure: it never reads or writes a file, never talks to
//! the network, and never invents a row, a display name, a `behavesAs` target,
//! or a `supports1m` flag. The transaction layer owns backing up, atomically
//! replacing only `inferenceModels`, and prompting for a restart.
//!
//! Eligibility is decided only by the catalog model id: exactly a canonical
//! `claude-` id. A non-prefix alias with a valid `behaves_as` annotation, such
//! as the gateway's `ca1-messages-legacy`, is parsed and retained on the
//! [`Catalog`] but is never published here.
//!
//! Publication requires at least one eligible row anywhere in the catalog with
//! an explicit, canonical `behaves_as` annotation. With no such annotation -
//! including a successful catalog with zero eligible Claude rows - the catalog
//! is unannotated: this mapping never writes, and the transaction layer may
//! restore a proven app-owned previous field. Scanning is complete before the
//! 200-row selection so a late annotation is not missed; when no annotated row
//! is in the first 200, one slot is reserved for the first later annotated
//! row while catalog order is kept. An annotated row becomes an object so
//! Claude Desktop can keep the visible id while speaking the official model.
//! The object's label comes only from the exact gateway `display_name` (never
//! the generic model name), and is omitted when the gateway sent none. Every
//! other selected eligible row stays a plain string.

use std::collections::HashSet;

use serde_json::Value;

use super::types::Catalog;

/// Claude Desktop's schema limit for `inferenceModels`.
pub const INFERENCE_MODELS_LIMIT: usize = 200;

/// One published `inferenceModels` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InferenceModel {
    /// The visible, canonical `claude-` catalog id.
    name: String,
    /// The optional official model the visible id behaves as.
    behaves_as: Option<String>,
    /// The exact gateway display name to show, only when `behaves_as` is set.
    label_override: Option<String>,
}

impl InferenceModel {
    /// A plain entry is a bare string. An annotated entry is an object that
    /// carries only this mapping's owned fields; `supports1m` is never added.
    fn to_json(&self) -> Value {
        let Some(behaves_as) = &self.behaves_as else {
            return Value::String(self.name.clone());
        };
        let mut object = serde_json::Map::new();
        object.insert("name".to_owned(), Value::String(self.name.clone()));
        object.insert("behavesAs".to_owned(), Value::String(behaves_as.clone()));
        if let Some(label) = &self.label_override {
            object.insert("labelOverride".to_owned(), Value::String(label.clone()));
        }
        Value::Object(object)
    }
}

/// The ordered Claude model entries to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceModels(Vec<InferenceModel>);

impl InferenceModels {
    /// Build the list only from a catalog that contains at least one eligible
    /// explicit `behaves_as` annotation anywhere. `None` means unannotated:
    /// zero eligible Claude rows and eligible rows without a valid annotation
    /// are both never an instruction to write or clear the existing list.
    pub fn from_catalog(catalog: &Catalog) -> Option<Self> {
        let rows = eligible_rows(catalog);
        has_explicit_annotation(&rows).then(|| Self(select_rows(&rows)))
    }

    /// The exact ordered visible ids.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|entry| entry.name.as_str())
    }

    /// Serialize in order. Selected eligible rows without an explicit
    /// annotation are plain strings; an annotated row is an object. No
    /// `supports1m` is written.
    pub fn to_json(&self) -> Value {
        Value::Array(self.0.iter().map(InferenceModel::to_json).collect())
    }
}

/// What the transaction layer should do with `inferenceModels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InferenceModelsUpdate {
    /// A successful catalog with zero eligible Claude rows. This is
    /// unannotated: never write the existing list from the catalog.
    NoEligibleModels,
    /// Eligible Claude rows exist, but none carries a valid, explicit
    /// `behaves_as` annotation anywhere. This is unannotated too: never write.
    NoExplicitAnnotation,
    /// The existing entries already represent the same ordered entries. Leave
    /// them untouched, including any object metadata.
    Unchanged,
    /// Replace the whole value with this list.
    Replace(InferenceModels),
}

impl InferenceModelsUpdate {
    /// A replacement is the only outcome that should write the file.
    pub fn should_write(&self) -> bool {
        matches!(self, Self::Replace(_))
    }

    /// The exact JSON value to assign, when a write is needed.
    pub fn replacement(&self) -> Option<Value> {
        match self {
            Self::Replace(models) => Some(models.to_json()),
            Self::NoEligibleModels | Self::NoExplicitAnnotation | Self::Unchanged => None,
        }
    }

    /// Whether a successful catalog is unannotated. The transaction layer may
    /// restore a proven app-owned field, but it must never write this list.
    pub fn is_unannotated(&self) -> bool {
        matches!(self, Self::NoEligibleModels | Self::NoExplicitAnnotation)
    }
}

/// The literal prefix and every remaining hyphen-separated token are exact.
/// No provider namespace, substring, case variant, punctuation, or unicode is
/// accepted. Model families and version numbers are intentionally not listed
/// here: the gateway, not this desktop mapping, owns that vocabulary.
fn is_canonical_claude_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("claude-") else {
        return false;
    };
    !rest.is_empty()
        && rest.split('-').all(|token| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9'))
        })
}

/// Extract every eligible Claude row in catalog order, deduplicated by the
/// first occurrence and deliberately not capped. The complete scan is what
/// makes a late annotation observable before the 200-row selection.
///
/// Only the catalog id decides eligibility. A `behaves_as` annotation is used
/// only when it is itself canonical; otherwise the row stays a plain string.
/// The annotation and the label are never inferred from a generic model name
/// or an unrelated alias: the label comes only from the exact `display_name`.
fn eligible_rows(catalog: &Catalog) -> Vec<InferenceModel> {
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for (index, model) in catalog.models().iter().enumerate() {
        if !is_canonical_claude_id(&model.id) || !seen.insert(model.id.as_str()) {
            continue;
        }
        let metadata = catalog.metadata().get(index);
        let behaves_as = metadata
            .and_then(|metadata| metadata.behaves_as.as_deref())
            .filter(|target| is_canonical_claude_id(target))
            .map(str::to_owned);
        // The label is the exact gateway `display_name`, never the generic
        // UI name. It is only meaningful on an annotated row and is omitted
        // when the gateway sent no display name.
        let label_override = behaves_as.as_ref().and_then(|_| {
            metadata
                .and_then(|metadata| metadata.display_name.as_ref())
                .filter(|display_name| !display_name.trim().is_empty())
                .cloned()
        });
        entries.push(InferenceModel {
            name: model.id.clone(),
            behaves_as,
            label_override,
        });
    }
    entries
}

fn has_explicit_annotation(rows: &[InferenceModel]) -> bool {
    rows.iter().any(|row| row.behaves_as.is_some())
}

/// Select at most 200 eligible rows, preserving catalog order.
///
/// Normally this is the first 200 rows. The exceptional case is an annotation
/// that exists only after those 200: reserving its slot means keeping the
/// first 199 rows and appending the first later annotated row, which is still
/// catalog order. Callers only reach selection when an annotation exists.
fn select_rows(rows: &[InferenceModel]) -> Vec<InferenceModel> {
    if rows.len() <= INFERENCE_MODELS_LIMIT {
        return rows.to_vec();
    }
    if has_explicit_annotation(&rows[..INFERENCE_MODELS_LIMIT]) {
        return rows[..INFERENCE_MODELS_LIMIT].to_vec();
    }
    let Some(late) = rows[INFERENCE_MODELS_LIMIT..]
        .iter()
        .position(|row| row.behaves_as.is_some())
        .map(|offset| INFERENCE_MODELS_LIMIT + offset)
    else {
        return rows[..INFERENCE_MODELS_LIMIT].to_vec();
    };
    let mut selected = rows[..INFERENCE_MODELS_LIMIT - 1].to_vec();
    selected.push(rows[late].clone());
    selected
}

/// Extract the ids that this mapping would publish. An unannotated successful
/// catalog publishes no ids, whether it had zero eligible Claude rows or only
/// plain eligible rows.
pub fn eligible_inference_model_ids(catalog: &Catalog) -> Vec<String> {
    InferenceModels::from_catalog(catalog)
        .map(|models| models.ids().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Whether one existing entry represents the expected entry.
///
/// The visible `name` always has to match. Extra object fields are preserved,
/// so a truly equivalent object is left untouched. When the expected entry
/// carries owned fields, those are part of the comparison:
///
/// * an annotated expected entry needs an object with the same `behavesAs`;
/// * when the expected entry has a label, the existing `labelOverride` must
///   match as well.
///
/// A plain expected entry keeps matching a string or an object whose `name`
/// matches, including objects that already carry metadata this mapping does
/// not own for that row.
fn entry_matches(entry: &Value, expected: &InferenceModel) -> bool {
    if let Value::String(id) = entry {
        return expected.behaves_as.is_none() && id == &expected.name;
    }
    let Value::Object(map) = entry else {
        return false;
    };
    if map.get("name").and_then(Value::as_str) != Some(expected.name.as_str()) {
        return false;
    }
    let Some(behaves_as) = &expected.behaves_as else {
        return true;
    };
    if map.get("behavesAs").and_then(Value::as_str) != Some(behaves_as.as_str()) {
        return false;
    }
    match &expected.label_override {
        Some(label) => map.get("labelOverride").and_then(Value::as_str) == Some(label.as_str()),
        None => true,
    }
}

/// Whether existing `inferenceModels` entries represent the same ordered
/// entries. A missing or non-string `name`, a different count, a different
/// order, or a mismatched owned `behavesAs`/`labelOverride` is not equivalent,
/// so the caller rewrites rather than silently keeping an invalid list.
pub fn inference_models_match(existing: Option<&Value>, models: &InferenceModels) -> bool {
    let Some(Value::Array(entries)) = existing else {
        return false;
    };
    entries.len() == models.0.len()
        && entries
            .iter()
            .zip(models.0.iter())
            .all(|(entry, expected)| entry_matches(entry, expected))
}

/// Pure plan for the transaction layer.
pub fn plan_inference_models(catalog: &Catalog, existing: Option<&Value>) -> InferenceModelsUpdate {
    let rows = eligible_rows(catalog);
    if rows.is_empty() {
        return InferenceModelsUpdate::NoEligibleModels;
    }
    if !has_explicit_annotation(&rows) {
        return InferenceModelsUpdate::NoExplicitAnnotation;
    }
    let models = InferenceModels(select_rows(&rows));
    if inference_models_match(existing, &models) {
        InferenceModelsUpdate::Unchanged
    } else {
        InferenceModelsUpdate::Replace(models)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::models::{ApiKey, Endpoint, Model};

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

    /// Each row is `(id, generic name, exact display_name, optional behaves_as)`.
    type MetadataRow<'a> = (&'a str, Option<&'a str>, Option<&'a str>, Option<&'a str>);

    fn catalog_with_metadata(rows: &[MetadataRow<'_>]) -> Catalog {
        let key = ApiKey::parse("sk-test").unwrap();
        let mut models = Vec::new();
        let mut metadata = Vec::new();
        for (id, name, display_name, behaves_as) in rows {
            models.push(Model {
                id: (*id).to_owned(),
                name: name.map(str::to_owned),
            });
            metadata.push(crate::models::types::RowMetadata {
                behaves_as: behaves_as.map(str::to_owned),
                display_name: display_name.map(str::to_owned),
            });
        }
        Catalog::new_with_metadata(models, metadata, Endpoint::production(), &key)
    }

    fn catalog_with_first_annotation(ids: &[&str]) -> Catalog {
        let annotated = ids
            .iter()
            .position(|id| is_canonical_claude_id(id))
            .unwrap_or(0);
        let rows: Vec<MetadataRow<'_>> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                (
                    *id,
                    None,
                    None,
                    (index == annotated).then_some("claude-official"),
                )
            })
            .collect();
        catalog_with_metadata(&rows)
    }

    /// A lower-level fixture for matcher/serializer tests that do not need to
    /// exercise the publication gate.
    fn models(ids: &[&str]) -> InferenceModels {
        InferenceModels(
            ids.iter()
                .map(|id| InferenceModel {
                    name: (*id).to_owned(),
                    behaves_as: None,
                    label_override: None,
                })
                .collect(),
        )
    }

    #[test]
    fn accepts_only_canonical_lowercase_claude_ids() {
        let accepted = [
            "claude-a",
            "claude-0",
            "claude-opus-5-5-eco",
            "claude-sonnet-4-6",
            "claude-3-5-haiku-20241022",
        ];
        let rejected = [
            "",
            "claude",
            "claude-",
            "claude--opus",
            "claude-opus-",
            "claude-Opus-5-5",
            "Claude-opus-5-5",
            "claude-opus_5",
            "claude-opus.5",
            "claude-opus/5",
            "claude:opus-5",
            "claude opus-5",
            " claude-opus-5",
            "claude-opus-5 ",
            "claude-opus-5\n",
            "anthropic/claude-opus-5",
            "openai/claude-opus-5",
            "myclaude-opus-5",
            "claude-opus-5[1m]",
            "claude-opus-5-é",
            "claude-opus-５",
        ];
        let ids: Vec<&str> = accepted.iter().chain(rejected.iter()).copied().collect();
        assert_eq!(
            eligible_inference_model_ids(&catalog_with_first_annotation(&ids)),
            accepted,
            "the literal prefix and hyphen-separated lowercase tokens are exact"
        );
    }

    #[test]
    fn deduplicates_stably_and_keeps_the_first_200_eligible_rows() {
        let mut ids = vec![
            "not-claude".to_owned(),
            "claude-first".to_owned(),
            "Claude-second".to_owned(),
            "claude-first".to_owned(),
        ];
        for index in 0..205 {
            ids.push(format!("claude-m-{index}"));
        }
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let catalog = catalog_with_first_annotation(&ids);

        let got = eligible_inference_model_ids(&catalog);
        assert_eq!(got.len(), INFERENCE_MODELS_LIMIT);
        assert_eq!(got[0], "claude-first");
        assert_eq!(got[1], "claude-m-0");
        assert_eq!(got[199], "claude-m-198");
        assert!(!got.iter().any(|id| id == "Claude-second"));
        assert!(!got.iter().any(|id| id == "not-claude"));
    }

    #[test]
    fn eligibility_uses_the_catalog_id_not_the_display_name() {
        let catalog = catalog_with_metadata(&[
            ("claude-a", Some("Display A"), None, Some("claude-official")),
            ("gpt-5", Some("claude-b"), None, None),
        ]);

        assert_eq!(eligible_inference_model_ids(&catalog), ["claude-a"]);
    }

    #[test]
    fn serializes_plain_strings_without_extra_fields() {
        let models = models(&["claude-a", "claude-b"]);
        let value = models.to_json();

        assert_eq!(value, json!(["claude-a", "claude-b"]));
        let text = value.to_string();
        assert!(!text.contains("supports1m"));
        assert!(!text.contains("behavesAs"));
        assert!(!text.contains("labelOverride"));
    }

    #[test]
    fn annotated_eligible_rows_become_objects_with_the_exact_display_label() {
        let catalog = catalog_with_metadata(&[
            (
                "claude-a",
                Some("Generic A"),
                Some("Alpha"),
                Some("claude-official"),
            ),
            ("claude-b", Some("Generic B"), Some("Beta"), None),
        ]);
        let models = InferenceModels::from_catalog(&catalog).unwrap();

        assert_eq!(
            models.to_json(),
            json!([
                {"name": "claude-a", "behavesAs": "claude-official", "labelOverride": "Alpha"},
                "claude-b",
            ])
        );
        assert!(!models.to_json().to_string().contains("supports1m"));
    }

    #[test]
    fn both_generic_name_and_display_name_use_only_the_display_name() {
        let catalog = catalog_with_metadata(&[(
            "claude-a",
            Some("Generic A"),
            Some("Exact Label"),
            Some("claude-b"),
        )]);
        let models = InferenceModels::from_catalog(&catalog).unwrap();

        assert_eq!(
            models.to_json(),
            json!([{
                "name": "claude-a",
                "behavesAs": "claude-b",
                "labelOverride": "Exact Label"
            }])
        );
        assert!(
            !models.to_json().to_string().contains("Generic A"),
            "the generic UI name must never become the label override"
        );
    }

    #[test]
    fn non_claude_ids_with_behaves_as_are_never_published() {
        let catalog = catalog_with_metadata(&[
            (
                "ca1-messages-legacy",
                Some("Served Legacy"),
                Some("Served Legacy"),
                Some("claude-opus-5-5"),
            ),
            (
                "gpt-6.1-sol",
                Some("GPT 6.1 Sol"),
                Some("GPT 6.1 Sol"),
                Some("claude-sonnet-5-5"),
            ),
            (
                "claude-opus-5-5",
                Some("Claude Opus 5.5"),
                Some("Claude Opus 5.5"),
                Some("claude-official"),
            ),
        ]);

        assert_eq!(eligible_inference_model_ids(&catalog), ["claude-opus-5-5"]);
        assert_eq!(
            InferenceModels::from_catalog(&catalog).unwrap().to_json(),
            json!([{
                "name": "claude-opus-5-5",
                "behavesAs": "claude-official",
                "labelOverride": "Claude Opus 5.5"
            }])
        );
        assert!(
            !InferenceModels::from_catalog(&catalog)
                .unwrap()
                .to_json()
                .to_string()
                .contains("messages-legacy")
        );
    }

    #[test]
    fn a_noncanonical_behaves_as_is_ignored_and_the_row_stays_plain() {
        let catalog = catalog_with_metadata(&[
            (
                "claude-a",
                Some("Generic A"),
                Some("Alpha"),
                Some("ca1-messages-legacy"),
            ),
            (
                "claude-b",
                Some("Generic B"),
                Some("Beta"),
                Some("Claude-Upper"),
            ),
            (
                "claude-c",
                Some("Generic C"),
                Some("Gamma"),
                Some("claude-"),
            ),
            ("claude-d", Some("Generic D"), Some("Delta"), Some("")),
            ("claude-anchor", None, None, Some("claude-official")),
        ]);

        assert_eq!(
            InferenceModels::from_catalog(&catalog).unwrap().to_json(),
            json!([
                "claude-a",
                "claude-b",
                "claude-c",
                "claude-d",
                {"name": "claude-anchor", "behavesAs": "claude-official"}
            ])
        );
        assert!(
            !InferenceModels::from_catalog(&catalog)
                .unwrap()
                .to_json()
                .to_string()
                .contains("Generic")
        );
    }

    #[test]
    fn name_without_display_name_annotates_without_a_label() {
        // A generic `name` must not stand in for the exact `display_name`.
        let catalog =
            catalog_with_metadata(&[("claude-a", Some("Generic A"), None, Some("claude-b"))]);
        let models = InferenceModels::from_catalog(&catalog).unwrap();

        assert_eq!(
            models.to_json(),
            json!([{"name": "claude-a", "behavesAs": "claude-b"}])
        );
        assert!(!models.to_json().to_string().contains("labelOverride"));
    }

    #[test]
    fn matcher_treats_string_and_name_entries_with_the_same_order_as_equivalent() {
        let models = models(&["claude-a", "claude-b"]);
        for existing in [
            json!(["claude-a", "claude-b"]),
            json!([{"name": "claude-a"}, "claude-b"]),
            json!(["claude-a", {"name": "claude-b"}]),
            json!([{"name": "claude-a"}, {"name": "claude-b"}]),
            json!([{"name": "claude-a", "extra": "x"}, "claude-b"]),
            json!(["claude-a", {"name": "claude-b", "extra": {"nested": 1}}]),
            json!(["claude-a", {"name": "claude-b", "behavesAs": "claude-old"}]),
        ] {
            assert!(
                inference_models_match(Some(&existing), &models),
                "expected equivalent: {existing}"
            );
        }

        for existing in [
            json!(["claude-b", "claude-a"]),
            json!(["claude-a"]),
            json!(["claude-a", "claude-b", "claude-c"]),
            json!(["claude-a", "claude-b", "claude-b"]),
            json!(["claude-a", "claude-a"]),
            json!([]),
            json!("claude-a"),
            json!({"name": "claude-a"}),
            json!([{"name": "claude-a"}, {"id": "claude-b"}]),
            json!(["claude-a", null]),
        ] {
            assert!(
                !inference_models_match(Some(&existing), &models),
                "expected mismatch: {existing}"
            );
        }
        assert!(!inference_models_match(None, &models));
    }

    #[test]
    fn annotated_plan_requires_matching_behaves_as_and_label() {
        let catalog = catalog_with_metadata(&[(
            "claude-a",
            Some("Generic A"),
            Some("Alpha"),
            Some("claude-b"),
        )]);
        let models = InferenceModels::from_catalog(&catalog).unwrap();

        for existing in [
            json!([{"name": "claude-a", "behavesAs": "claude-b", "labelOverride": "Alpha"}]),
            json!([{
                "name": "claude-a",
                "behavesAs": "claude-b",
                "labelOverride": "Alpha",
                "extra": {"keep": true}
            }]),
        ] {
            assert!(
                inference_models_match(Some(&existing), &models),
                "expected equivalent: {existing}"
            );
        }

        for existing in [
            json!(["claude-a"]),
            json!([{"name": "claude-a"}]),
            json!([{"name": "claude-a", "behavesAs": "claude-c", "labelOverride": "Alpha"}]),
            json!([{"name": "claude-a", "behavesAs": "claude-b", "labelOverride": "Other"}]),
            json!([{"name": "claude-a", "behavesAs": "claude-b"}]),
        ] {
            assert!(
                !inference_models_match(Some(&existing), &models),
                "expected mismatch: {existing}"
            );
        }
    }

    #[test]
    fn an_expected_entry_without_a_label_preserves_an_existing_label() {
        let catalog =
            catalog_with_metadata(&[("claude-a", Some("Generic A"), None, Some("claude-b"))]);
        let models = InferenceModels::from_catalog(&catalog).unwrap();
        let existing =
            json!([{"name": "claude-a", "behavesAs": "claude-b", "labelOverride": "Old"}]);

        assert!(inference_models_match(Some(&existing), &models));
    }

    #[test]
    fn malformed_entries_are_not_silently_equivalent() {
        let models = models(&["claude-a"]);
        for existing in [
            json!([{"NAME": "claude-a"}]),
            json!([{"name": 7}]),
            json!([{"name": null}]),
            json!([{}]),
            json!([[]]),
            json!([7]),
            json!([null]),
        ] {
            assert!(
                !inference_models_match(Some(&existing), &models),
                "expected invalid entry to force a rewrite: {existing}"
            );
        }
    }

    #[test]
    fn existing_object_metadata_is_unchanged_when_ordered_names_match() {
        let catalog = catalog_with_first_annotation(&["claude-a", "claude-b"]);
        let existing = json!([
            {
                "name": "claude-a",
                "behavesAs": "claude-official",
                "extra": "keep",
                "nested": {"flag": true}
            },
            {"name": "claude-b", "extra": [1, 2]}
        ]);
        let before = existing.clone();

        let update = plan_inference_models(&catalog, Some(&existing));
        assert_eq!(update, InferenceModelsUpdate::Unchanged);
        assert!(!update.should_write());
        assert_eq!(update.replacement(), None);
        assert_eq!(existing, before, "matching metadata must be left untouched");
    }

    #[test]
    fn zero_eligible_is_distinct_and_never_requests_clearing() {
        let empty = catalog(&["gpt-5", "claude-", "Claude-opus", "qwen-3"]);
        let existing = json!(["claude-old"]);

        let update = plan_inference_models(&empty, Some(&existing));
        assert_eq!(update, InferenceModelsUpdate::NoEligibleModels);
        assert!(update.is_unannotated());
        assert!(!update.should_write());
        assert_eq!(update.replacement(), None);
        assert_eq!(
            plan_inference_models(&empty, None),
            InferenceModelsUpdate::NoEligibleModels
        );
    }

    #[test]
    fn eligible_rows_without_a_valid_explicit_annotation_are_unannotated() {
        let plain = catalog(&["claude-a", "claude-b"]);
        for existing in [None, Some(json!(["claude-a", "claude-b"]))] {
            let update = plan_inference_models(&plain, existing.as_ref());
            assert_eq!(update, InferenceModelsUpdate::NoExplicitAnnotation);
            assert!(update.is_unannotated());
            assert!(!update.should_write());
            assert_eq!(update.replacement(), None);
        }

        // A non-prefix alias annotation is not an eligible annotation.
        let alias_only = catalog_with_metadata(&[
            ("ca1-messages-legacy", None, None, Some("claude-official")),
            ("claude-a", None, None, None),
        ]);
        assert_eq!(
            plan_inference_models(&alias_only, None),
            InferenceModelsUpdate::NoExplicitAnnotation
        );
        assert_eq!(
            eligible_inference_model_ids(&alias_only),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_late_annotation_reserves_one_slot_and_keeps_catalog_order() {
        let ids: Vec<String> = (0..205).map(|index| format!("claude-m-{index}")).collect();

        let late_rows: Vec<MetadataRow<'_>> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                (
                    id.as_str(),
                    None,
                    None,
                    (index == 203).then_some("claude-official"),
                )
            })
            .collect();
        let late = catalog_with_metadata(&late_rows);
        let models = InferenceModels::from_catalog(&late).unwrap();
        let expected: Vec<String> = (0..199)
            .map(|index| format!("claude-m-{index}"))
            .chain(["claude-m-203".to_owned()])
            .collect();
        assert_eq!(
            models.ids().map(str::to_owned).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            models.to_json().as_array().unwrap().len(),
            INFERENCE_MODELS_LIMIT
        );
        assert_eq!(
            models.to_json()[INFERENCE_MODELS_LIMIT - 1],
            json!({"name": "claude-m-203", "behavesAs": "claude-official"})
        );

        // An annotation inside the first 200 keeps the normal first-200 order.
        let early_rows: Vec<MetadataRow<'_>> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                (
                    id.as_str(),
                    None,
                    None,
                    (index == 5 || index == 203).then_some("claude-official"),
                )
            })
            .collect();
        let early = catalog_with_metadata(&early_rows);
        let models = InferenceModels::from_catalog(&early).unwrap();
        assert_eq!(
            models.ids().map(str::to_owned).collect::<Vec<_>>(),
            ids[..INFERENCE_MODELS_LIMIT].to_vec()
        );
    }

    #[test]
    fn plan_is_a_no_op_only_for_identical_ordered_entries() {
        let catalog = catalog_with_first_annotation(&["claude-a", "claude-b"]);
        let same = json!([
            {"name": "claude-a", "behavesAs": "claude-official"},
            "claude-b"
        ]);

        let unchanged = plan_inference_models(&catalog, Some(&same));
        assert_eq!(unchanged, InferenceModelsUpdate::Unchanged);
        assert!(!unchanged.should_write());
        assert_eq!(unchanged.replacement(), None);

        let missing = plan_inference_models(&catalog, None);
        assert!(missing.should_write());
        assert_eq!(
            missing.replacement(),
            Some(json!([
                {"name": "claude-a", "behavesAs": "claude-official"},
                "claude-b"
            ]))
        );

        for changed in [
            json!([]),
            json!(["claude-a"]),
            json!(["claude-b", "claude-a"]),
            json!([{"name": "claude-a"}]),
            json!([{"name": "claude-a"}, {"name": "claude-c", "extra": "x"}]),
        ] {
            let update = plan_inference_models(&catalog, Some(&changed));
            assert!(
                matches!(update, InferenceModelsUpdate::Replace(_)),
                "expected replacement for {changed}, got {update:?}"
            );
        }
    }

    #[test]
    fn replacing_an_annotated_row_writes_owned_fields() {
        let catalog = catalog_with_metadata(&[(
            "claude-a",
            Some("Generic A"),
            Some("Alpha"),
            Some("claude-b"),
        )]);
        let update = plan_inference_models(&catalog, Some(&json!(["claude-a"])));

        let InferenceModelsUpdate::Replace(models) = update else {
            panic!("expected a replacement");
        };
        assert_eq!(
            models.to_json(),
            json!([{"name": "claude-a", "behavesAs": "claude-b", "labelOverride": "Alpha"}])
        );
        assert!(!models.to_json().to_string().contains("supports1m"));
    }
}
