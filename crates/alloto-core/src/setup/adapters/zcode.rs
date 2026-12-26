//! ZCode: Alloto's provider in `~/.zcode/v2/provider_config.json`.
//!
//! ZCode v4.0.0 keeps personal providers in
//! `<dataBaseDir>/.zcode/v2/provider_config.json`. The desktop app may move the
//! data folder in Settings; the only supported bootstrap is
//! `~/.zcode/v2/setting.json` with a non-blank absolute `dataBaseDir` string.
//! Nothing else moves the file, and Alloto never creates a missing folder.
//!
//! The file is strict JSON. `schemaVersion` must be the official literal 1,
//! `config` may only hold the four official members, `providerConfigRules`
//! carries `providerRules`, and `modelConfigRules` must carry both
//! `providerModelRules` and `manualProviderModelRules`. A leading BOM, a
//! comment, a trailing comma or any other shape ZCode's `JSON.parse` and
//! schemas refuse is a conflict with no byte changed.
//!
//! Alloto writes exactly one entry into `providerRules`, in the official
//! encoder's key order and with no extra field:
//! `{providerId, providerName, enabled, config:{group, access:{type, apiKey},
//! api:{type, baseUrl}, personalModelIds, modelOrder}}`. The user's
//! `providerOrder`, `modelConfigRules`, `defaultModelSelection` and every other
//! provider stay byte-for-byte as they were.
//!
//! Undo proves one full-entry receipt. The entry is removed only while its
//! canonical value still matches what Alloto wrote; a changed address, key,
//! header, model list or any other field leaves the exact current bytes and
//! guides the user to delete Alloto inside ZCode. Only the exact bytes Alloto
//! applied are restored from the immutable baseline, so the result is
//! byte-exact; any later edit, even whitespace, indentation, CRLF or a final
//! newline alone, splices the owned entry (and only its separator) out of the
//! live bytes instead.
//!
//! ZCode serialises writers with a `<file>.lock` directory holding
//! `owner-<token>.json` (`{pid,createdAt,token}`). Alloto follows that protocol
//! with an eight-second bounded wait. A foreign lock, even a stale one, is
//! never reclaimed or modified; cleanup only removes the owner file and
//! directory this process proves it created.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use super::super::fsops::{self, ContentHash, DirectoryIdentity, ObjectIdentity};
use super::super::jsonc::{Doc, Kind, ParseError};
use super::super::paths::{TargetContext, is_link};
use super::super::store::{
    BuddyEntry, BuddyOwnership, FileRecord, ManagedField, ManagedFormat, Record, managed_value_hash,
};
use super::super::types::{ErrorCode, Issue, IssueReason};
use super::{Plan, PlannedWrite, Wire};

pub(crate) const CLIENT_ID: &str = "zcode";

const PROVIDER: &str = "alloto";
const PROVIDER_NAME: &str = "Alloto";
const GROUP: &str = "standard-personal";
const ACCESS_TYPE: &str = "api-key";
const API_TYPE: &str = "openai-chat-completions";
const SCHEMA_VERSION: u64 = 1;

const PROVIDER_RULES_PATH: [&str; 3] = ["config", "providerConfigRules", "providerRules"];
const FIELD_OWNERSHIP: &str = "providerRules.alloto";
const OWNERSHIP_VERSION: u8 = 1;

const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(8);
const LOCK_RETRY_DELAYS_MS: [u64; 5] = [25, 50, 100, 200, 400];

fn conflict(message: impl Into<String>, reason: Option<IssueReason>) -> Issue {
    let issue = Issue::new(ErrorCode::Conflict, message);
    match reason {
        Some(reason) => issue.with_reason(reason),
        None => issue,
    }
}

fn at(path: &Path, message: impl Into<String>, reason: Option<IssueReason>) -> Issue {
    conflict(message, reason).at_path(path.display().to_string())
}

fn at_optional(
    path: Option<&Path>,
    message: impl Into<String>,
    reason: Option<IssueReason>,
) -> Issue {
    match path {
        Some(path) => at(path, message, reason),
        None => conflict(message, reason),
    }
}

fn invalid_json(path: Option<&Path>) -> Issue {
    let mut issue = conflict(
        "ZCode's provider config is not valid strict JSON; nothing was changed.",
        None,
    );
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

fn invalid_bom(path: Option<&Path>) -> Issue {
    let mut issue = conflict(
        "ZCode's provider config starts with a byte-order mark, which its JSON parser rejects; nothing was changed.",
        None,
    );
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

fn invalid_utf8(path: Option<&Path>) -> Issue {
    let mut issue = conflict(
        "ZCode's provider config is not valid UTF-8; nothing was changed.",
        None,
    );
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

fn schema_conflict(path: Option<&Path>, detail: impl AsRef<str>) -> Issue {
    let mut issue = conflict(
        format!(
            "ZCode's provider config is not a valid v1 personal config ({}); nothing was changed.",
            detail.as_ref()
        ),
        None,
    );
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

fn entry_changed(path: Option<&Path>) -> Issue {
    at_optional(
        path,
        "Alloto's ZCode provider entry changed after Alloto wrote it; nothing was changed. Delete Alloto in ZCode, then try again.",
        Some(IssueReason::ZcodeUndoEntryConflict),
    )
}

fn unmanaged_entry(path: Option<&Path>) -> Issue {
    at_optional(
        path,
        "ZCode already has an Alloto entry that Alloto did not write. Delete or rename that entry in ZCode, then try again; nothing was changed.",
        Some(IssueReason::ZcodeExistingProviderConflict),
    )
}

pub(crate) fn folder_not_opened(path: &Path) -> Issue {
    at(
        path,
        "ZCode has not created its configuration folder yet. Open ZCode once, then try again; Alloto will not create it.",
        Some(IssueReason::ZcodeDataDirectoryMissing),
    )
}

pub(crate) fn data_dir_moved(path: &Path) -> Issue {
    at(
        path,
        "ZCode's data folder moved after Alloto wrote its provider config. Nothing was changed; delete Alloto in ZCode and add it again.",
        Some(IssueReason::ZcodeUndoEntryConflict),
    )
}

fn unproven_volume(path: &Path) -> Issue {
    at(
        path,
        "ZCode's data folder is on a different volume from Alloto's rollback folder, or its volume cannot be proven, so a written entry could not be undone. Nothing was changed.",
        None,
    )
}

/// Undo removes Alloto's file by moving it into Alloto's private rollback
/// directory on the same filesystem (same-device rename only; there is no
/// cross-volume copy/delete fallback). A data folder on another volume, or
/// one whose volume cannot be proven, would make Configure leave an entry
/// Undo can never take back — for an existing provider config and for an
/// absent one alike. Refuse that layout read-only, before any lock, state
/// entry or staging exists.
fn check_rollback_volume(context: &TargetContext, config: &Path) -> Result<(), Issue> {
    let Some(parent) = config.parent() else {
        return Err(Issue::code(ErrorCode::UnsafePath));
    };
    let chain = fsops::capture_directory_chain(parent)?;
    let Some(target_device) = chain.last().map(|entry| entry.device) else {
        return Err(unproven_volume(config));
    };
    let state_device = state_volume_device(&context.state_root)?;
    if state_device != Some(target_device) {
        return Err(unproven_volume(config));
    }
    Ok(())
}

/// The device of the nearest existing directory at or above `path`. A missing
/// state root (first Configure) resolves to the folder that will hold it; any
/// other failure to pin the chain leaves the volume unproven.
fn volume_device(path: &Path) -> Result<Option<u64>, Issue> {
    let mut current = path;
    loop {
        match std::fs::symlink_metadata(current) {
            Ok(_) => {
                let chain = fsops::capture_directory_chain(current)?;
                return Ok(chain.last().map(|entry| entry.device));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => match current.parent() {
                Some(parent) => current = parent,
                None => return Ok(None),
            },
            Err(error) => return Err(Issue::io(current, &error)),
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_STATE_VOLUME: std::cell::RefCell<Option<Option<u64>>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only, thread-local override of the state volume observed by one test's
/// own thread (tests run on separate threads, so nothing leaks between them).
#[cfg(test)]
pub(crate) struct TestStateVolume;

#[cfg(test)]
impl TestStateVolume {
    pub(crate) fn force(value: Option<Option<u64>>) -> Self {
        TEST_STATE_VOLUME.with(|slot| *slot.borrow_mut() = value);
        Self
    }
}

#[cfg(test)]
impl Drop for TestStateVolume {
    fn drop(&mut self) {
        TEST_STATE_VOLUME.with(|slot| *slot.borrow_mut() = None);
    }
}

fn state_volume_device(state_root: &Path) -> Result<Option<u64>, Issue> {
    #[cfg(test)]
    {
        let forced = TEST_STATE_VOLUME.with(|slot| *slot.borrow());
        if let Some(forced) = forced {
            return Ok(forced);
        }
    }
    volume_device(state_root)
}

// ---------------------------------------------------------------------------
// File discovery
// ---------------------------------------------------------------------------

fn default_config_path(base: &Path) -> PathBuf {
    base.join(".zcode").join("v2").join("provider_config.json")
}

pub(crate) fn bootstrap_settings_path(context: &TargetContext) -> PathBuf {
    context.home.join(".zcode").join("v2").join("setting.json")
}

fn safe_data_base_dir(text: &str) -> Option<PathBuf> {
    if text.contains('\0') {
        return None;
    }
    let path = PathBuf::from(text);
    let absolute = path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir));
    absolute.then_some(path)
}

/// Resolve the provider file from only the official bootstrap `setting.json`
/// shape. An absent, unreadable, invalid or unusable setting falls back to the
/// home folder exactly as ZCode's early bootstrap does.
pub(crate) fn resolve_provider_path(context: &TargetContext) -> PathBuf {
    let settings = bootstrap_settings_path(context);
    let read = || -> Option<PathBuf> {
        let metadata = std::fs::symlink_metadata(&settings).ok()?;
        if is_link(&metadata) || !metadata.is_file() {
            return None;
        }
        let bytes = std::fs::read(&settings).ok()?;
        if bytes.len() > 1_048_576 {
            return None;
        }
        let text = std::str::from_utf8(&bytes).ok()?;
        let value = serde_json::from_str::<Value>(text).ok()?;
        let data_base_dir = value.as_object()?.get("dataBaseDir")?.as_str()?.trim();
        if data_base_dir.is_empty() {
            return None;
        }
        safe_data_base_dir(data_base_dir)
    };
    read()
        .map(|base| default_config_path(&base))
        .unwrap_or_else(|| default_config_path(&context.home))
}

/// The exact file Alloto reads and writes.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    context.zcode_provider_config_path()
}

pub(super) fn paths(context: &TargetContext) -> [PathBuf; 1] {
    [path(context)]
}

// ---------------------------------------------------------------------------
// Strict JSON and the official v1 stored schema
// ---------------------------------------------------------------------------

fn strict_value(bytes: &[u8], path: Option<&Path>) -> Result<Value, Issue> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(invalid_bom(path));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid_utf8(path))?;
    serde_json::from_str(text).map_err(|_| invalid_json(path))
}

fn object<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{what} is not an object"))
}

fn require_keys(
    map: &Map<String, Value>,
    required: &[&str],
    allowed: &[&str],
    what: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{what} has an unsupported field \"{key}\""));
        }
    }
    for key in required {
        if !map.contains_key(*key) {
            return Err(format!("{what} is missing \"{key}\""));
        }
    }
    Ok(())
}

fn schema_one(value: &Value) -> bool {
    value.as_u64() == Some(SCHEMA_VERSION)
        || value
            .as_f64()
            .is_some_and(|number| number == SCHEMA_VERSION as f64)
}

fn nonempty_string(value: &Value) -> bool {
    value.as_str().is_some_and(|text| !text.is_empty())
}

/// The stored provider-config schema ZCode v4.0.0 parses before it reads any
/// personal provider. Only the fixed outer shape is checked here; every
/// user-owned rule and model entry is left byte-for-byte alone.
fn validate_config(value: &Value) -> Result<(), String> {
    let root = object(value, "the root")?;
    require_keys(
        root,
        &["schemaVersion", "config"],
        &["schemaVersion", "config"],
        "the root",
    )?;
    if !schema_one(root.get("schemaVersion").expect("required")) {
        return Err("schemaVersion is not 1".to_owned());
    }
    let config = object(root.get("config").expect("required"), "config")?;
    require_keys(
        config,
        &["providerConfigRules", "modelConfigRules"],
        &[
            "providerOrder",
            "providerConfigRules",
            "modelConfigRules",
            "defaultModelSelection",
        ],
        "config",
    )?;
    if let Some(order) = config.get("providerOrder") {
        let order = order
            .as_array()
            .ok_or_else(|| "providerOrder is not an array".to_owned())?;
        if order.iter().any(|item| !nonempty_string(item)) {
            return Err("providerOrder has an empty or non-string id".to_owned());
        }
    }
    let provider_rules = object(
        config.get("providerConfigRules").expect("required"),
        "providerConfigRules",
    )?;
    require_keys(
        provider_rules,
        &["providerRules"],
        &["providerRules"],
        "providerConfigRules",
    )?;
    let rules = provider_rules
        .get("providerRules")
        .and_then(Value::as_array)
        .ok_or_else(|| "providerRules is not an array".to_owned())?;
    let mut seen = std::collections::BTreeSet::new();
    for rule in rules {
        let rule = object(rule, "a provider rule")?;
        let provider_id = rule
            .get("providerId")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| "a provider rule has no non-empty providerId".to_owned())?;
        if !seen.insert(provider_id) {
            return Err(format!(
                "providerRules has a duplicate providerId \"{provider_id}\""
            ));
        }
    }
    let model_rules = object(
        config.get("modelConfigRules").expect("required"),
        "modelConfigRules",
    )?;
    require_keys(
        model_rules,
        &["providerModelRules", "manualProviderModelRules"],
        &["providerModelRules", "manualProviderModelRules"],
        "modelConfigRules",
    )?;
    if !model_rules
        .get("providerModelRules")
        .is_some_and(Value::is_array)
        || !model_rules
            .get("manualProviderModelRules")
            .is_some_and(Value::is_array)
    {
        return Err("modelConfigRules is missing one of its two arrays".to_owned());
    }
    Ok(())
}

fn strict_checked(bytes: &[u8], path: Option<&Path>) -> Result<Value, Issue> {
    let value = strict_value(bytes, path)?;
    validate_config(&value).map_err(|detail| schema_conflict(path, detail))?;
    Ok(value)
}

fn canon(value: &Value) -> String {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    serde_json::to_string(&sorted).expect("JSON serialization cannot fail")
}

fn entry_hash(rule: &Value) -> String {
    managed_value_hash(&canon(rule))
}

fn proof_key() -> String {
    managed_value_hash(&format!("zcode-entry-v1\0{PROVIDER}"))
}

fn ownership_seal(ownership: &BuddyOwnership, applied: ContentHash) -> String {
    let manifest =
        serde_json::to_string(ownership).expect("the ownership manifest has only fixed fields");
    managed_value_hash(&format!("zcode-ownership\0{}\0{manifest}", applied.hex()))
}

fn ownership_entry(ownership: &BuddyOwnership) -> Option<&BuddyEntry> {
    if ownership.version != OWNERSHIP_VERSION || ownership.entries.len() != 1 {
        return None;
    }
    let entry = ownership.entries.first()?;
    let lowercase = |value: &str| {
        ContentHash::parse(value).is_some() && !value.bytes().any(|byte| byte.is_ascii_uppercase())
    };
    if entry.id_hash != proof_key()
        || !lowercase(&entry.id_hash)
        || !lowercase(&entry.entry_hash)
        || entry.added_available
    {
        return None;
    }
    Some(entry)
}

fn managed_valid(managed: &[ManagedField]) -> bool {
    matches!(managed, [field] if field.path == FIELD_OWNERSHIP)
}

pub(in crate::setup) fn ownership_record_valid(
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
    after: Option<ContentHash>,
) -> bool {
    let Some(_entry) = ownership_entry(ownership) else {
        return false;
    };
    let Some(after) = after else {
        return false;
    };
    managed_valid(managed) && managed[0].value_hash == ownership_seal(ownership, after)
}

pub(in crate::setup) fn missing_ownership() -> Issue {
    conflict(
        "ZCode's saved setup does not prove ownership of its provider entry. Restore the unchanged file first; nothing was changed.",
        None,
    )
}

fn alloto_rules(value: &Value) -> Vec<&Value> {
    value
        .get("config")
        .and_then(|config| config.get("providerConfigRules"))
        .and_then(|rules| rules.get("providerRules"))
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter(|rule| rule.get("providerId").and_then(Value::as_str) == Some(PROVIDER))
                .collect()
        })
        .unwrap_or_default()
}

fn owned_rule<'a>(value: &'a Value, ownership: &BuddyOwnership) -> Result<&'a Value, Issue> {
    let entry = ownership_entry(ownership).ok_or_else(missing_ownership)?;
    let rules = alloto_rules(value);
    let [rule] = rules.as_slice() else {
        return Err(missing_ownership());
    };
    if entry_hash(rule) != entry.entry_hash {
        return Err(missing_ownership());
    }
    Ok(rule)
}

// ---------------------------------------------------------------------------
// Official encoder rendering
// ---------------------------------------------------------------------------

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization cannot fail")
}

fn render_model_ids(indent: &str, ids: &[String]) -> String {
    if ids.is_empty() {
        return "[]".to_owned();
    }
    let child = format!("{indent}  ");
    let mut out = String::from("[");
    for (index, id) in ids.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str(&child);
        out.push_str(&json_string(id));
    }
    out.push('\n');
    out.push_str(indent);
    out.push(']');
    out
}

/// One provider rule in the official v4.0.0 encoder's key order.
fn render_provider_rule(wire: &Wire<'_>, base: &str, indent: String) -> String {
    let child = format!("{indent}  ");
    let grand = format!("{child}  ");
    let great = format!("{grand}  ");
    let ids: Vec<String> = wire.models.iter().map(|model| model.id.clone()).collect();
    let personal = render_model_ids(&grand, &ids);
    format!(
        concat!(
            "{{\n",
            "{child}\"providerId\": {provider_id},\n",
            "{child}\"providerName\": {provider_name},\n",
            "{child}\"enabled\": true,\n",
            "{child}\"config\": {{\n",
            "{grand}\"group\": {group},\n",
            "{grand}\"access\": {{\n",
            "{great}\"type\": {access_type},\n",
            "{great}\"apiKey\": {api_key}\n",
            "{grand}}},\n",
            "{grand}\"api\": {{\n",
            "{great}\"type\": {api_type},\n",
            "{great}\"baseUrl\": {base_url}\n",
            "{grand}}},\n",
            "{grand}\"personalModelIds\": {personal},\n",
            "{grand}\"modelOrder\": {order}\n",
            "{child}}}\n",
            "{indent}}}"
        ),
        child = child,
        grand = grand,
        great = great,
        indent = indent,
        provider_id = json_string(PROVIDER),
        provider_name = json_string(PROVIDER_NAME),
        group = json_string(GROUP),
        access_type = json_string(ACCESS_TYPE),
        api_key = json_string(wire.key.expose()),
        api_type = json_string(API_TYPE),
        base_url = json_string(base),
        personal = personal,
        order = personal,
    )
}

fn new_shell() -> String {
    concat!(
        "{\n",
        "  \"schemaVersion\": 1,\n",
        "  \"config\": {\n",
        "    \"providerConfigRules\": {\n",
        "      \"providerRules\": []\n",
        "    },\n",
        "    \"modelConfigRules\": {\n",
        "      \"providerModelRules\": [],\n",
        "      \"manualProviderModelRules\": []\n",
        "    }\n",
        "  }\n",
        "}\n"
    )
    .to_owned()
}

fn check_parent(config: &Path) -> Result<(), Issue> {
    let parent = config
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() && !is_link(&metadata) => Ok(()),
        Ok(_) => Err(at(
            parent,
            "ZCode's configuration folder is not a real directory; nothing was changed.",
            None,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(folder_not_opened(parent))
        }
        Err(error) => Err(Issue::io(parent, &error)),
    }
}

fn check_leaf(path: &Path) -> Result<(), Issue> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if is_link(&metadata) {
                return Err(at(
                    path,
                    "ZCode's provider config is a symbolic link; nothing was changed.",
                    None,
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.is_file() && metadata.nlink() != 1 {
                    return Err(at(
                        path,
                        "ZCode's provider config is a hard link; nothing was changed.",
                        None,
                    ));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Issue::io(path, &error)),
    }
}

fn mapped_snapshot(path: &Path) -> Result<super::Snapshot, Issue> {
    check_leaf(path)?;
    super::load_snapshot(path, "{}\n").map_err(|issue| {
        if matches!(issue.code, ErrorCode::UnsafePath | ErrorCode::InvalidConfig) {
            at(
                path,
                "ZCode's provider config is not a readable regular JSON file; nothing was changed.",
                None,
            )
        } else {
            issue
        }
    })
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

fn existing_file<'a>(existing: Option<&'a Record>, path: &Path) -> Option<&'a FileRecord> {
    existing?.files.iter().find(|file| {
        file.managed_format == ManagedFormat::ZCode && fsops::same_path(&file.path(), path)
    })
}

fn validate_catalog(wire: &Wire<'_>) -> Result<(), Issue> {
    wire.primary_model()?;
    if wire.models.iter().any(|model| model.id.is_empty()) {
        return Err(conflict(
            "The Alloto model list has an empty model id; nothing was changed.",
            None,
        ));
    }
    Ok(())
}

fn owned_existing_rule<'a>(
    value: &'a Value,
    file: Option<&FileRecord>,
) -> Result<Option<&'a Value>, Issue> {
    let rules = alloto_rules(value);
    if rules.is_empty() {
        return Ok(None);
    }
    let [rule] = rules.as_slice() else {
        return Err(unmanaged_entry(None));
    };
    let ownership = file
        .and_then(|file| file.buddy_ownership.as_ref())
        .ok_or_else(|| unmanaged_entry(None))?;
    let valid_receipt =
        file.is_some_and(|file| ownership_record_valid(ownership, &file.managed, file.after()));
    let entry = ownership_entry(ownership).ok_or_else(|| unmanaged_entry(None))?;
    if !valid_receipt {
        return Err(unmanaged_entry(None));
    }
    if entry_hash(rule) != entry.entry_hash {
        return Err(entry_changed(None));
    }
    Ok(Some(rule))
}

pub(super) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    // A read-only path to the same planner, with the store record consulted
    // only to recognise an entry Alloto itself wrote earlier. A record that no
    // longer matches this exact file (for example after a ZCode data folder
    // move) is not carried forward here. Nothing here creates a lock folder,
    // state entry or transaction.
    let store = super::super::store::Store::for_context(context);
    let existing = store
        .load_record(&context.key())
        .ok()
        .flatten()
        .filter(|record| record.is_applied() && store.validate_record(context, record).is_ok());
    plan_with_record(context, wire, existing.as_ref()).map(|_| ())
}

#[cfg(test)]
pub(super) fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    plan_with_record(context, wire, None)
}

pub(super) fn plan_with_record(
    context: &TargetContext,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    validate_catalog(wire)?;
    let config = path(context);
    check_parent(&config)?;
    check_rollback_volume(context, &config)?;
    let base = wire.openai_base();
    if let Some(record) = existing
        && let Some(recorded) = record
            .files
            .iter()
            .find(|file| file.managed_format == ManagedFormat::ZCode)
        && !fsops::same_path(&recorded.path(), &config)
    {
        return Err(data_dir_moved(&config));
    }

    let snapshot = mapped_snapshot(&config)?;
    if snapshot.raw.is_some() && snapshot.style.bom {
        return Err(invalid_bom(Some(&config)));
    }
    let existed = snapshot.raw.is_some();
    let value = if let Some(raw) = snapshot.raw.as_deref() {
        strict_checked(raw, Some(&config))?
    } else {
        strict_checked(new_shell().as_bytes(), Some(&config))?
    };
    let file = existing_file(existing, &config);
    let owned = owned_existing_rule(&value, file)?;

    let source = if existed {
        snapshot.text.clone()
    } else {
        new_shell()
    };
    let mut document = Doc::parse(&source).map_err(|error| edit_conflict(Some(&config), error))?;
    let render = |indent: String| render_provider_rule(wire, &base, indent);
    match owned {
        Some(_) => {
            let index = document
                .array_items(&PROVIDER_RULES_PATH)
                .and_then(|rules| {
                    rules.iter().position(|node| {
                        let Kind::Object(members) = &node.kind else {
                            return false;
                        };
                        members.iter().any(|member| {
                            member.key == "providerId"
                                && matches!(&member.value.kind, Kind::String(id) if id == PROVIDER)
                        })
                    })
                })
                .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
            document
                .set_index_rendered(&PROVIDER_RULES_PATH, index, render)
                .map_err(|error| edit_conflict(Some(&config), error))?;
        }
        None => document
            .push_rendered(&PROVIDER_RULES_PATH, render)
            .map_err(|error| edit_conflict(Some(&config), error))?,
    }
    let bytes = encode(&document);

    let planned = strict_checked(&bytes, Some(&config))?;
    let rules = alloto_rules(&planned);
    let [rule] = rules.as_slice() else {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "The planned ZCode provider rule could not be verified; nothing was changed.",
        ));
    };
    let ownership = BuddyOwnership {
        version: OWNERSHIP_VERSION,
        entries: vec![BuddyEntry {
            id_hash: proof_key(),
            entry_hash: entry_hash(rule),
            added_available: false,
        }],
    };
    let after = fsops::hash_bytes(&bytes);
    let managed = vec![ManagedField {
        path: FIELD_OWNERSHIP.to_owned(),
        value_hash: ownership_seal(&ownership, after),
    }];
    Ok(Plan {
        writes: vec![PlannedWrite {
            path: config,
            bytes,
            private: true,
            expected: snapshot.hash,
            expected_identity: snapshot.identity,
            source: snapshot.source.clone(),
            input: snapshot.raw.clone(),
            opaque: false,
            format: ManagedFormat::ZCode,
            managed,
            buddy_ownership: Some(ownership),
        }],
        opaque_moves: Vec::new(),
    })
}

fn edit_conflict(path: Option<&Path>, error: ParseError) -> Issue {
    let mut issue = conflict(
        format!(
            "ZCode's provider config could not be edited safely ({}); nothing was changed.",
            error.message
        ),
        None,
    )
    .at_line(error.line);
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

fn encode(document: &Doc) -> Vec<u8> {
    let mut text = document.source().to_owned();
    if !text.ends_with('\n') {
        text.push_str(document.newline());
    }
    text.into_bytes()
}

// ---------------------------------------------------------------------------
// Address discovery and undo
// ---------------------------------------------------------------------------

pub(super) fn address(context: &TargetContext) -> Option<String> {
    let path = path(context);
    let bytes = fsops::read_optional(&path).ok()??;
    let value = strict_checked(&bytes, None).ok()?;
    let rules = alloto_rules(&value);
    let [rule] = rules.as_slice() else {
        return None;
    };
    rule.get("config")?
        .get("api")?
        .get("baseUrl")?
        .as_str()
        .map(str::to_owned)
}

fn current_document(bytes: &[u8]) -> Result<(Value, Doc), Issue> {
    let value = strict_value(bytes, None).map_err(|_| entry_changed(None))?;
    validate_config(&value).map_err(|_| entry_changed(None))?;
    let text = std::str::from_utf8(bytes).expect("strict JSON is UTF-8");
    let document = Doc::parse(text).map_err(|_| entry_changed(None))?;
    Ok((value, document))
}

fn empty_shell(value: &Value) -> bool {
    let shell = json!({
        "schemaVersion": SCHEMA_VERSION,
        "config": {
            "providerConfigRules": { "providerRules": [] },
            "modelConfigRules": {
                "providerModelRules": [],
                "manualProviderModelRules": [],
            }
        }
    });
    canon(value) == canon(&shell)
}

/// Take Alloto's one provider entry, and only its own separator, back out of
/// the live document. The remaining bytes are re-validated as a complete v1
/// stored config before they are used. Nothing outside the owned entry is
/// rewritten: whitespace, indentation, CRLF line endings, the final-newline
/// state and every unrelated value stay exactly as the live file has them.
fn splice(document: Doc) -> Result<(Vec<u8>, Value), Issue> {
    let bytes = document.source().as_bytes().to_vec();
    let value = strict_value(&bytes, None).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    validate_config(&value).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    Ok((bytes, value))
}

/// Remove Alloto's one provider entry from the recorded file.
///
/// Only the exact bytes Alloto originally applied (proven by the recorded
/// after hash) may return the immutable baseline. Any later edit, including a
/// whitespace-, indentation-, CRLF- or final-newline-only edit, is spliced
/// from the live bytes so the user's own bytes are never replaced.
pub(in crate::setup) fn restore_file(
    current: &[u8],
    baseline: Option<&[u8]>,
    file: &FileRecord,
) -> Result<Option<Vec<u8>>, Issue> {
    let ownership = file
        .buddy_ownership
        .as_ref()
        .ok_or_else(missing_ownership)?;
    if !ownership_record_valid(ownership, &file.managed, file.after()) {
        return Err(missing_ownership());
    }
    let entry = ownership_entry(ownership).ok_or_else(missing_ownership)?;
    let (value, mut document) = current_document(current)?;
    let rules = document
        .array_items(&PROVIDER_RULES_PATH)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let indexes: Vec<(usize, Value)> = rules
        .iter()
        .enumerate()
        .filter_map(|(index, node)| {
            let raw = document.source().get(node.start..node.end)?;
            let value = serde_json::from_str::<Value>(raw).ok()?;
            (value.get("providerId").and_then(Value::as_str) == Some(PROVIDER))
                .then_some((index, value))
        })
        .collect();
    let record_path = Path::new(&file.path);
    let exactly_applied = file
        .after()
        .is_some_and(|after| fsops::hash_bytes(current) == after);
    match indexes.as_slice() {
        [] => {
            if baseline.is_none() && empty_shell(&value) {
                return Ok(None);
            }
            Ok(Some(current.to_vec()))
        }
        [(index, rule)] => {
            if entry_hash(rule) != entry.entry_hash {
                return Err(entry_changed(Some(record_path)));
            }
            if let Some(original) = baseline {
                let value = strict_value(original, None).map_err(|_| {
                    Issue::new(
                        ErrorCode::Conflict,
                        "The recorded original ZCode provider config cannot be read; nothing was changed.",
                    )
                })?;
                validate_config(&value).map_err(|_| {
                    Issue::new(
                        ErrorCode::Conflict,
                        "The recorded original ZCode provider config is not a valid v1 personal config; nothing was changed.",
                    )
                })?;
                if !alloto_rules(&value).is_empty() {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                }
                if exactly_applied {
                    // The live file is byte-for-byte what Alloto wrote: the
                    // immutable baseline returns exactly.
                    return Ok(Some(original.to_vec()));
                }
            }
            document
                .remove_index(&PROVIDER_RULES_PATH, *index)
                .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
            let (bytes, value) = splice(document)?;
            if exactly_applied && baseline.is_none() && empty_shell(&value) {
                // Alloto created the file and nothing else writes to it now.
                return Ok(None);
            }
            Ok(Some(bytes))
        }
        _ => Err(entry_changed(Some(record_path))),
    }
}

/// Validate the recorded bytes while unchanged: the one owned entry must still
/// be present with the exact digest Alloto wrote.
pub(in crate::setup) fn validate_file_applied(
    bytes: &[u8],
    file: &FileRecord,
) -> Result<(), Issue> {
    let ownership = file
        .buddy_ownership
        .as_ref()
        .ok_or_else(missing_ownership)?;
    if !ownership_record_valid(ownership, &file.managed, file.after()) {
        return Err(missing_ownership());
    }
    let value = strict_value(bytes, None).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    validate_config(&value).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    owned_rule(&value, ownership).map(|_| ()).map_err(|issue| {
        if issue.code == ErrorCode::Conflict {
            Issue::code(ErrorCode::RecoveryRequired)
        } else {
            issue
        }
    })
}

/// Generic entry point for the shared `restore_managed` table. ZCode's entry
/// needs the record's receipt, so the executor calls [`restore_file`].
pub(super) fn restore(
    _current: &[u8],
    _baseline: Option<&[u8]>,
    _managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    Err(Issue::code(ErrorCode::RecoveryRequired))
}

// ---------------------------------------------------------------------------
// ZCode `<file>.lock` directory lock
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LockPurpose {
    Configure,
    Existing,
}

static LOCK_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unix_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn lock_path(config: &Path) -> PathBuf {
    let mut name = config.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn lock_token() -> String {
    let pid = std::process::id();
    let created_at = unix_epoch_ms();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    let count = LOCK_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{pid}-{created_at}-{nanos:x}{count:x}")
}

fn lock_owner_payload(pid: u32, created_at: u64, token: &str) -> String {
    format!("{{\"pid\":{pid},\"createdAt\":{created_at},\"token\":\"{token}\"}}\n")
}

fn lock_busy(lock_dir: &Path) -> Issue {
    Issue::new(
        ErrorCode::FileBusy,
        "ZCode's configuration lock is held by another writer. Quit ZCode and try again; nothing was changed.",
    )
    .at_path(lock_dir.display().to_string())
}

fn folder_missing_for_existing(path: &Path) -> Issue {
    at(
        path,
        "ZCode's data folder is missing or moved; open ZCode once or delete Alloto in ZCode, then try again; nothing was changed.",
        Some(IssueReason::ZcodeDataDirectoryMissing),
    )
}

#[cfg(unix)]
fn create_lock_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_lock_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

fn owner_entries(dir: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        let is_owner = name
            .to_str()
            .is_some_and(|name| name.starts_with("owner-") && name.ends_with(".json"));
        if is_owner {
            names.push(name);
        }
    }
    Ok(names)
}

fn same_directory_chain(dir: &Path, expected: &[DirectoryIdentity]) -> bool {
    fsops::capture_directory_chain(dir)
        .map(|current| current == expected)
        .unwrap_or(false)
}

fn owner_is_ours(owner_path: &Path, identity: ObjectIdentity, payload: &str) -> bool {
    match fsops::read_optional_captured(owner_path) {
        Ok(Some(captured)) => captured.identity == identity && captured.bytes == payload.as_bytes(),
        _ => false,
    }
}

fn sole_owner(names: &[std::ffi::OsString], owner_name: &std::ffi::OsStr) -> bool {
    matches!(names, [name] if name == owner_name)
}

fn cleanup_own_claim(
    dir: &Path,
    chain: &[DirectoryIdentity],
    owner_path: &Path,
    owner_identity: ObjectIdentity,
    payload: &str,
) {
    if !same_directory_chain(dir, chain) {
        return;
    }
    if owner_is_ours(owner_path, owner_identity, payload) {
        let _ = fsops::remove_object_if_matches(owner_path, owner_identity);
    }
    if same_directory_chain(dir, chain) {
        let _ = std::fs::remove_dir(dir);
    }
}

/// One held `<file>.lock` directory. Dropping it removes only the owner file
/// and directory this guard proved it created.
#[derive(Debug)]
pub(super) struct Lock {
    dir: PathBuf,
    owner_path: PathBuf,
    owner_name: std::ffi::OsString,
    owner_identity: ObjectIdentity,
    chain: Vec<DirectoryIdentity>,
    payload: String,
}

impl Lock {
    fn release(&self) {
        // The lock directory must still be the same object, and the owner file
        // must still carry this process's exact claim. A foreign or replaced
        // lock is never touched.
        if !same_directory_chain(&self.dir, &self.chain) {
            return;
        }
        if !owner_is_ours(&self.owner_path, self.owner_identity, &self.payload) {
            return;
        }
        if !owner_entries(&self.dir).is_ok_and(|names| sole_owner(&names, &self.owner_name)) {
            return;
        }
        if fsops::remove_object_if_matches(&self.owner_path, self.owner_identity).unwrap_or(false)
            && same_directory_chain(&self.dir, &self.chain)
        {
            let _ = std::fs::remove_dir(&self.dir);
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.release();
    }
}

enum TryLock {
    Acquired(Lock),
    Busy,
    Io(Issue),
}

enum OwnerCreate {
    Created(ObjectIdentity),
    Busy,
    Io(Issue),
}

fn create_owner(path: &Path, payload: &str) -> OwnerCreate {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return OwnerCreate::Busy;
        }
        Err(error) => return OwnerCreate::Io(Issue::io(path, &error)),
    };
    let identity = match fsops::descriptor_identity(&file, path) {
        Ok(identity) => identity,
        Err(issue) => {
            drop(file);
            let _ = std::fs::remove_file(path);
            return OwnerCreate::Io(issue);
        }
    };
    if let Err(error) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_data())
    {
        drop(file);
        let _ = fsops::remove_object_if_matches(path, identity);
        return OwnerCreate::Io(Issue::io(path, &error));
    }
    OwnerCreate::Created(identity)
}

fn try_acquire_once(config: &Path, owner_name: &str, payload: &str) -> TryLock {
    let dir = lock_path(config);
    match create_lock_dir(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return TryLock::Busy;
        }
        Err(error) => return TryLock::Io(Issue::io(&dir, &error)),
    }
    let chain = match fsops::capture_directory_chain(&dir) {
        Ok(chain) => chain,
        Err(issue) => {
            // Without the directory identity proof no cleanup is safe.
            return TryLock::Io(issue);
        }
    };
    let owner_path = dir.join(owner_name);
    let owner_identity = match create_owner(&owner_path, payload) {
        OwnerCreate::Created(identity) => identity,
        OwnerCreate::Busy => {
            // Another writer raced into the freshly created directory. Its
            // claim is not ours; leave both it and the directory alone.
            return TryLock::Busy;
        }
        OwnerCreate::Io(issue) => {
            if same_directory_chain(&dir, &chain) {
                let _ = std::fs::remove_dir(&dir);
            }
            return TryLock::Io(issue);
        }
    };
    let owner_file = std::ffi::OsStr::new(owner_name);
    let acquired = same_directory_chain(&dir, &chain)
        && owner_entries(&dir).is_ok_and(|names| sole_owner(&names, owner_file))
        && owner_is_ours(&owner_path, owner_identity, payload);
    if !acquired {
        cleanup_own_claim(&dir, &chain, &owner_path, owner_identity, payload);
        return TryLock::Busy;
    }
    TryLock::Acquired(Lock {
        dir,
        owner_path,
        owner_name: std::ffi::OsString::from(owner_name),
        owner_identity,
        chain,
        payload: payload.to_owned(),
    })
}

fn acquire(config: &Path, timeout: Duration) -> Result<Lock, Issue> {
    let token = lock_token();
    let owner_name = format!("owner-{token}.json");
    let payload = lock_owner_payload(std::process::id(), unix_epoch_ms(), &token);
    let started = Instant::now();
    let mut attempt = 0usize;
    loop {
        match try_acquire_once(config, &owner_name, &payload) {
            TryLock::Acquired(lock) => return Ok(lock),
            TryLock::Io(issue) => return Err(issue),
            TryLock::Busy => {
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    return Err(lock_busy(&lock_path(config)));
                }
                let delay = LOCK_RETRY_DELAYS_MS[attempt.min(LOCK_RETRY_DELAYS_MS.len() - 1)];
                attempt += 1;
                let remaining = timeout.saturating_sub(elapsed);
                std::thread::sleep(Duration::from_millis(delay).min(remaining));
            }
        }
    }
}

fn lock_config(
    config: &Path,
    roots: &[PathBuf],
    purpose: LockPurpose,
    timeout: Duration,
) -> Result<Lock, Issue> {
    super::super::paths::ensure_safe_path(roots, config)?;
    let parent = config
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() && !is_link(&metadata) => {}
        Ok(_) => {
            return Err(at(
                parent,
                "ZCode's configuration folder is not a real directory; nothing was changed.",
                None,
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(match purpose {
                LockPurpose::Configure => folder_not_opened(parent),
                LockPurpose::Existing => folder_missing_for_existing(config),
            });
        }
        Err(error) => return Err(Issue::io(parent, &error)),
    }
    let lock_dir = lock_path(config);
    super::super::paths::ensure_generated_sibling_path(config, &lock_dir)?;
    acquire(config, timeout)
}

/// Acquire ZCode's native `<file>.lock` directory for a whole transaction.
/// The caller keeps the guard alive across its final read, conflict check and
/// commit. A missing folder is never created.
pub(super) fn lock(context: &TargetContext, purpose: LockPurpose) -> Result<Lock, Issue> {
    let config = path(context);
    let roots = context.allowed_roots();
    let lock = lock_config(&config, &roots, purpose, LOCK_WAIT_TIMEOUT)?;
    // The folder was read before the wait for the lock, and ZCode may have
    // moved its data since. The lock lives inside the folder, so once this
    // holds the folder cannot be swapped for an empty one unnoticed.
    if !fsops::same_path(&resolve_provider_path(context), &config) {
        return Err(at(
            &config,
            "ZCode's data folder changed while Alloto was starting. Nothing was changed; try again.",
            None,
        ));
    }
    Ok(lock)
}

#[cfg(test)]
fn lock_with_timeout(
    context: &TargetContext,
    purpose: LockPurpose,
    timeout: Duration,
) -> Result<Lock, Issue> {
    let config = path(context);
    let roots = context.allowed_roots();
    lock_config(&config, &roots, purpose, timeout)
}

#[cfg(test)]
mod tests;
