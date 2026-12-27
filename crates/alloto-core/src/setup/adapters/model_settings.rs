//! The catalog has ids and display names, but no local model settings.
//! Match only within the named provider. Never carry over URLs, protocols,
//! headers, credentials, executable options, or a model absent from the menu.

use super::{Doc, ErrorCode, Issue, ManagedField, jsonc_parse_issue, managed, managed_value_hash};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const SETTINGS: &str = "alloto.modelSettings";
const KEY: &str = "alloto.apiKey";
type Settings = BTreeMap<String, Value>;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Format {
    OpenCode,
    Pi,
    Zed,
}

fn conflict() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "The model settings are ambiguous; nothing was changed.",
    )
}

fn string_list(value: &Value) -> Result<Value, Issue> {
    if !value
        .as_array()
        .is_some_and(|xs| xs.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty())))
    {
        return Err(conflict());
    }
    Ok(value.clone())
}

pub(super) fn limit(value: &Value) -> Option<u64> {
    value.as_u64().filter(|v| *v > 0 && *v <= u32::MAX as u64)
}

pub(super) fn carry_limits(previous: &Value, target: &mut Value, names: &[&str]) {
    for &name in names {
        if let Some(value) = limit(&previous[name]) {
            target[name] = json!(value);
        }
    }
}

pub(super) fn carry_toml_limits(
    previous: &dyn toml_edit::TableLike,
    target: &mut toml_edit::Table,
    names: &[&str],
) {
    for &name in names {
        if let Some(value) = previous
            .get(name)
            .and_then(toml_edit::Item::as_integer)
            .filter(|v| (1..=i64::from(u32::MAX)).contains(v))
        {
            target[name] = toml_edit::value(value);
        }
    }
}

impl Format {
    fn rows(self) -> &'static str {
        if self == Self::Zed {
            "available_models"
        } else {
            "models"
        }
    }

    fn id(self) -> &'static str {
        if self == Self::Zed { "name" } else { "id" }
    }

    fn fields(self, id: &str, row: &Value) -> Result<Value, Issue> {
        let mut fields = json!({});
        match self {
            Self::OpenCode => {
                let native = id.starts_with("gpt-") || id.starts_with("claude-");
                if let Some(v) = row.get("attachment")
                    && !(native && v == true)
                {
                    fields["attachment"] = Value::Bool(v.as_bool().ok_or_else(conflict)?);
                }
                if let Some(v) = row.get("modalities") {
                    let mut modes = json!({});
                    for k in ["input", "output"] {
                        if let Some(xs) = v.get(k) {
                            modes[k] = string_list(xs)?;
                        }
                    }
                    if modes == json!({}) {
                        return Err(conflict());
                    }
                    if !native || modes != json!({"input":["text","image"],"output":["text"]}) {
                        fields["modalities"] = modes;
                    }
                }
            }
            Self::Pi => {
                if let Some(v) = row.get("input") {
                    fields["input"] = string_list(v)?;
                }
            }
            Self::Zed => {
                if let Some(v) = row.pointer("/capabilities/images") {
                    fields["capabilities"] = json!({"images":v.as_bool().ok_or_else(conflict)?});
                }
            }
        }
        let (container, names) = match self {
            Self::OpenCode => ("limit", ["context", "output"]),
            Self::Pi => ("", ["contextWindow", "maxTokens"]),
            Self::Zed => ("", ["max_tokens", "max_output_tokens"]),
        };
        let limits = if container.is_empty() {
            row
        } else {
            &row[container]
        };
        for (k, default) in names.into_iter().zip([200_000, 32_000]) {
            if let Some(v) = limit(&limits[k])
                && v != default
            {
                if container.is_empty() {
                    fields[k] = json!(v)
                } else {
                    fields[container][k] = json!(v)
                }
            }
        }
        Ok(fields)
    }

    fn extract(self, provider: &Value) -> Result<Settings, Issue> {
        let mut result = Settings::new();
        let mut seen = std::collections::HashSet::new();
        let mut add = |id: &str, row: &Value| -> Result<(), Issue> {
            if !seen.insert(id.to_owned()) {
                return Err(conflict());
            }
            let fields = self.fields(id, row)?;
            if fields.as_object().is_some_and(|m| !m.is_empty()) {
                result.insert(id.to_owned(), fields);
            }
            Ok(())
        };
        let models = &provider[self.rows()];
        if self == Self::OpenCode {
            if let Some(rows) = models.as_object() {
                for (id, row) in rows {
                    add(id, row)?;
                }
            }
        } else if let Some(rows) = models.as_array() {
            for row in rows {
                if let Some(id) = row[self.id()].as_str() {
                    add(id, row)?;
                }
            }
        }
        Ok(result)
    }

    fn apply(self, provider: &mut Value, settings: &Settings) {
        if settings.is_empty() {
            return;
        }
        fn overlay(row: &mut Value, fields: &Value) {
            let Some(values) = fields.as_object() else {
                return;
            };
            if !row.is_object() {
                return;
            }
            for (k, v) in values {
                if let Some(nested) = v.as_object() {
                    if row.get(k).is_some_and(|old| !old.is_object()) {
                        continue;
                    }
                    for (name, value) in nested {
                        row[k][name] = value.clone();
                    }
                } else {
                    row[k] = v.clone();
                }
            }
        }
        let Some(models) = provider.get_mut(self.rows()) else {
            return;
        };
        if self == Self::OpenCode {
            if let Some(rows) = models.as_object_mut() {
                for (id, fields) in settings {
                    if let Some(row) = rows.get_mut(id) {
                        overlay(row, fields);
                    }
                }
            }
        } else if let Some(rows) = models.as_array_mut() {
            for row in rows {
                if let Some(fields) = row[self.id()].as_str().and_then(|id| settings.get(id)) {
                    overlay(row, fields);
                }
            }
        }
    }

    fn base(self, provider: &Value) -> Option<&str> {
        match self {
            Self::OpenCode => provider.pointer("/options/baseURL")?.as_str(),
            Self::Pi => provider["baseUrl"].as_str(),
            Self::Zed => provider["api_url"].as_str(),
        }
    }

    pub(super) fn carry(self, doc: &Doc, path: &[&str], provider: &mut Value) -> Result<(), Issue> {
        if doc.get(path).is_some() {
            let prior = doc.value_at(path).ok_or_else(conflict)?;
            if self.base(&prior) == self.base(provider) {
                self.apply(provider, &self.extract(&prior)?);
            }
        }
        Ok(())
    }

    /// New records bind what we actually emitted. Older versions emitted
    /// only defaults, so any override on an old record is a later edit.
    pub(super) fn receipt(self, provider: &Value) -> Result<[ManagedField; 2], Issue> {
        let key = if self == Self::OpenCode {
            &provider["options"]["apiKey"]
        } else {
            &provider["apiKey"]
        };
        Ok([
            managed(SETTINGS, &fingerprint(&self.extract(provider)?)),
            managed(KEY, key.as_str().ok_or_else(conflict)?),
        ])
    }

    /// The caller has verified the endpoint. When the user added settings
    /// after setup, undo must not delete them with the generated provider.
    pub(super) fn restore(
        self,
        doc: &mut Doc,
        path: &[&str],
        before: Option<&Doc>,
        managed: &[ManagedField],
    ) -> Result<(), Issue> {
        let current = doc.value_at(path).ok_or_else(conflict)?;
        let settings = self.extract(&current)?;
        let changed = managed
            .iter()
            .find(|f| f.path == SETTINGS)
            .map_or(!settings.is_empty(), |f| {
                f.value_hash != managed_value_hash(&fingerprint(&settings))
            });
        if changed && !settings.is_empty() {
            if let Some(mut previous) = before.and_then(|d| d.value_at(path)) {
                if self.base(&previous) == self.base(&current) {
                    self.apply(&mut previous, &settings);
                    return doc.set(path, &previous).map_err(jsonc_parse_issue);
                }
            } else {
                // No previous provider. Leave the edited model declarations,
                // but take back our credential and let the caller undo defaults.
                let mut key = path.to_vec();
                if self == Self::OpenCode {
                    key.push("options");
                }
                key.push("apiKey");
                if let Some(value) = doc.get_str(&key)
                    && managed
                        .iter()
                        .find(|f| f.path == KEY)
                        .is_none_or(|f| f.value_hash == managed_value_hash(value))
                {
                    doc.remove(&key).map_err(jsonc_parse_issue)?;
                }
                return Ok(());
            }
        }
        doc.put_back(path, before).map_err(jsonc_parse_issue)
    }
}

fn fingerprint(settings: &Settings) -> String {
    serde_json::to_string(settings).expect("JSON model settings")
}
