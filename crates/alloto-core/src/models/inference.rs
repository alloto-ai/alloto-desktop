//! Claude Desktop `inferenceModels` base mapping.
//!
//! This is deliberately pure: it never reads or writes a file, never talks to
//! the network, and never invents a display name, `behavesAs` value, or
//! `supports1m` flag. The transaction layer owns backing up, atomically
//! replacing only `inferenceModels`, and prompting for a restart.

use std::collections::HashSet;

use serde_json::Value;

use super::types::Catalog;

/// Claude Desktop's schema limit for `inferenceModels`.
pub const INFERENCE_MODELS_LIMIT: usize = 200;

/// The ordered Claude model ids to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceModels(Vec<String>);

impl InferenceModels {
    /// Build the base list from the catalog's ids in catalog order. `None`
    /// means no eligible Claude row; it is never an instruction to clear the
    /// existing list.
    pub fn from_catalog(catalog: &Catalog) -> Option<Self> {
        let ids = eligible_inference_model_ids(catalog);
        if ids.is_empty() {
            None
        } else {
            Some(Self(ids))
        }
    }

    /// The exact ordered ids for `inferenceModels`.
    pub fn ids(&self) -> &[String] {
        &self.0
    }

    /// Serialize to plain strings. The base mapping writes no object fields,
    /// so no `supports1m`, `behavesAs`, or `labelOverride` can appear.
    pub fn to_json(&self) -> Value {
        Value::Array(self.0.iter().cloned().map(Value::String).collect())
    }
}

/// What the transaction layer should do with `inferenceModels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InferenceModelsUpdate {
    /// No eligible Claude rows. Leave the existing value untouched.
    NoEligibleModels,
    /// The existing entries already represent the same ordered ids. Leave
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
            Self::NoEligibleModels | Self::Unchanged => None,
        }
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

/// Extract canonical `claude-` ids in catalog order, deduplicated and capped.
pub fn eligible_inference_model_ids(catalog: &Catalog) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for model in catalog.models() {
        if ids.len() == INFERENCE_MODELS_LIMIT {
            break;
        }
        if !is_canonical_claude_id(&model.id) || !seen.insert(model.id.as_str()) {
            continue;
        }
        ids.push(model.id.clone());
    }
    ids
}

/// A base entry is a string id or an object whose `name` is a string. Other
/// object fields are ignored so existing metadata is preserved, but a
/// missing or non-string `name` is invalid.
fn entry_id(entry: &Value) -> Option<&str> {
    match entry {
        Value::String(id) => Some(id),
        Value::Object(map) => map.get("name").and_then(Value::as_str),
        _ => None,
    }
}

/// Whether existing `inferenceModels` entries represent the same ordered ids.
///
/// A string entry and an object whose `name` is a string are equivalent;
/// other object fields are ignored. A missing or non-string name, a different
/// count, a duplicate, or a different order is not equivalent, so the caller
/// rewrites rather than silently keeping an invalid list.
pub fn inference_models_match(existing: Option<&Value>, models: &InferenceModels) -> bool {
    let Some(Value::Array(entries)) = existing else {
        return false;
    };
    entries.len() == models.0.len()
        && entries
            .iter()
            .zip(models.0.iter())
            .all(|(entry, id)| entry_id(entry) == Some(id.as_str()))
}

/// Pure plan for the transaction layer.
pub fn plan_inference_models(catalog: &Catalog, existing: Option<&Value>) -> InferenceModelsUpdate {
    let Some(models) = InferenceModels::from_catalog(catalog) else {
        return InferenceModelsUpdate::NoEligibleModels;
    };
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

    fn models(ids: &[&str]) -> InferenceModels {
        InferenceModels::from_catalog(&catalog(ids)).unwrap()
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
            eligible_inference_model_ids(&catalog(&ids)),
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

        let got = eligible_inference_model_ids(&catalog(&ids));
        assert_eq!(got.len(), INFERENCE_MODELS_LIMIT);
        assert_eq!(got[0], "claude-first");
        assert_eq!(got[1], "claude-m-0");
        assert_eq!(got[199], "claude-m-198");
        assert!(!got.iter().any(|id| id == "Claude-second"));
        assert!(!got.iter().any(|id| id == "not-claude"));
    }

    #[test]
    fn eligibility_uses_the_catalog_id_not_the_display_name() {
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = Catalog::new(
            vec![
                Model {
                    id: "claude-a".to_owned(),
                    name: Some("Display A".to_owned()),
                },
                Model {
                    id: "gpt-5".to_owned(),
                    name: Some("claude-b".to_owned()),
                },
            ],
            Endpoint::production(),
            &key,
        );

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
    fn matcher_treats_string_and_name_entries_with_the_same_order_as_equivalent() {
        let models = models(&["claude-a", "claude-b"]);
        for existing in [
            json!(["claude-a", "claude-b"]),
            json!([{"name": "claude-a"}, "claude-b"]),
            json!(["claude-a", {"name": "claude-b"}]),
            json!([{"name": "claude-a"}, {"name": "claude-b"}]),
            json!([{"name": "claude-a", "extra": "x"}, "claude-b"]),
            json!(["claude-a", {"name": "claude-b", "extra": {"nested": 1}}]),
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
        let catalog = catalog(&["claude-a", "claude-b"]);
        let existing = json!([
            {"name": "claude-a", "extra": "keep", "nested": {"flag": true}},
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
        assert!(!update.should_write());
        assert_eq!(update.replacement(), None);
        assert_eq!(
            plan_inference_models(&empty, None),
            InferenceModelsUpdate::NoEligibleModels
        );
    }

    #[test]
    fn plan_is_a_no_op_only_for_identical_ordered_ids() {
        let catalog = catalog(&["claude-a", "claude-b"]);
        let same = json!([{"name": "claude-a"}, "claude-b"]);

        let unchanged = plan_inference_models(&catalog, Some(&same));
        assert_eq!(unchanged, InferenceModelsUpdate::Unchanged);
        assert!(!unchanged.should_write());
        assert_eq!(unchanged.replacement(), None);

        let missing = plan_inference_models(&catalog, None);
        assert!(missing.should_write());
        assert_eq!(missing.replacement(), Some(json!(["claude-a", "claude-b"])));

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
}
