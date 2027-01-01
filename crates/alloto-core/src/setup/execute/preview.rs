//! A view of the native undo plan. The window receives only role and field
//! names. The generation and captures stay private, in memory, until consent.

use super::*;
use crate::setup::{jsonc::Doc, lock::SetupLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreAction {
    Restore,
    Remove,
    Keep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreItem {
    Config,
    ModelList,
    Login,
    OtherSettings,
    Field(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreChange {
    pub action: RestoreAction,
    pub item: RestoreItem,
}

#[derive(PartialEq, Eq)]
struct Capture {
    index: usize,
    object: fsops::ObjectIdentity,
    mode: u32,
    input: fsops::ContentHash,
    output: Option<fsops::ContentHash>,
}

/// Sealed, deliberately neither serializable nor constructible by the UI.
/// It contains no user configuration, API key, or credential bytes.
#[derive(PartialEq, Eq)]
pub struct RestorePreview {
    backup: BackupRef,
    policy: UndoPolicy,
    record_hash: fsops::ContentHash,
    captures: Vec<Capture>,
    login: Option<fsops::FileIdentity>,
    changes: Vec<RestoreChange>,
}

impl std::fmt::Debug for RestorePreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestorePreview")
            .field("changes", &self.changes)
            .finish_non_exhaustive()
    }
}

impl RestorePreview {
    pub fn changes(&self) -> &[RestoreChange] {
        &self.changes
    }

    pub fn is_exact(&self) -> bool {
        self.policy == UndoPolicy::ExactOnly
    }

    /// The dialog can check its own selection without receiving the stored
    /// generation, paths or file identities.
    pub fn matches(&self, target: &Target, exact: Option<&str>) -> bool {
        self.backup.target == *target
            && self.is_exact() == exact.is_some()
            && exact.is_none_or(|id| id == self.backup.mutation_id)
    }
}

/// An unsupported scope or adapter must be identified before any IO.
pub fn has_restore_preview(target: &Target) -> bool {
    target.scope == Scope::Native && matches!(target.client.as_str(), "claude-code" | "codex")
}

/// A row uses merge-aware undo. A Settings backup supplies its immutable
/// mutation id and must meet the stricter exact-restore contract.
/// Only explicitly unsupported targets return None. A failure to prove a
/// supported target is an error and must never allow an unpreviewed retry.
pub fn preview_restore(
    target: &Target,
    exact: Option<&str>,
) -> Result<Option<RestorePreview>, ErrorCode> {
    if !has_restore_preview(target) {
        return Ok(None);
    }
    if !SETUP_WRITES_AVAILABLE || !mutations_supported() {
        return Err(ErrorCode::UnsupportedReplace);
    }
    let context = inspection_context(target).map_err(|issue| issue.code)?;
    preview_in(&context, exact)
        .map(Some)
        .map_err(|issue| issue.code)
}

/// A conflict here means the approved preview is obsolete. The caller must
/// offer a new preview and obtain a new confirmation. A journaled operation
/// always returns its own report, even if the actual write failed.
pub fn confirm_restore(preview: &RestorePreview) -> Result<Report, ErrorCode> {
    if !SETUP_WRITES_AVAILABLE || !mutations_supported() {
        return Err(ErrorCode::UnsupportedReplace);
    }
    let context = inspection_context(&preview.backup.target).map_err(|issue| issue.code)?;
    confirm_in(&context, preview).map_err(|issue| issue.code)
}

pub(super) fn preview_in(
    context: &TargetContext,
    exact: Option<&str>,
) -> Result<RestorePreview, Issue> {
    let store = Store::for_context(context);
    let record = current_record(context, &store, exact)?;
    let policy = if exact.is_some() {
        UndoPolicy::ExactOnly
    } else {
        UndoPolicy::AllowMerge
    };
    let effective = without_lost_credential(&record);
    let plans = read_plan(context, &store, &record, &effective, policy)?;
    describe(context, &record, &effective, policy, &plans)
}

fn current_record(
    context: &TargetContext,
    store: &Store,
    expected: Option<&str>,
) -> Result<Record, Issue> {
    if store.pending_target_keys()?.contains(&context.key()) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let record = store
        .load_record(&context.key())?
        .ok_or_else(stale_backup)?;
    if !record.is_applied()
        || !valid_mutation_id(&record.mutation_id)
        || expected.is_some_and(|id| id != record.mutation_id)
    {
        return Err(stale_backup());
    }
    store.validate_record(context, &record)?;
    Ok(record)
}

fn read_plan<'a>(
    context: &TargetContext,
    store: &Store,
    original: &Record,
    record: &'a Record,
    policy: UndoPolicy,
) -> Result<UndoFiles<'a>, Issue> {
    // Even if the client deleted a managed file, its retained baseline
    // must still be intact. A different official login is never ours.
    let baseline = if policy == UndoPolicy::ExactOnly {
        original
    } else {
        record
    };
    if !store.verify_eligible_baseline(baseline)? {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    match plan_undo(record, context, store, policy, &Default::default())? {
        UndoPlan::Ready(files) => Ok(files),
        UndoPlan::Conflict(row) => Err(row.error.unwrap_or_else(stale_backup)),
    }
}

pub(super) fn confirm_in(
    context: &TargetContext,
    approved: &RestorePreview,
) -> Result<Report, Issue> {
    let store = Store::for_context(context);
    let mut lock = SetupLock::acquire(&context.state_root, Vec::new())?;
    let expected = Some(approved.backup.mutation_id.as_str());
    let record = current_record(context, &store, expected)?;
    lock.add_paths(record_paths(&record))?;
    let _client_locks = adapters::lock_client(context)?;
    let record = current_record(context, &store, expected)?;
    let effective = without_lost_credential(&record);
    let plans = read_plan(context, &store, &record, &effective, approved.policy)?;
    if &describe(context, &record, &effective, approved.policy, &plans)? != approved {
        return Err(stale_backup());
    }
    // No second lookup or re-plan between approval and staging. Existing
    // descriptor, hash and parent checks also guard later concurrent edits.
    let row = commit_undo_plan(&effective, context, &store, plans).unwrap_or_else(|issue| {
        Row::new(&context.client, &context.scope, RowState::Error).with_error(issue)
    });
    Ok(Report::with_results("undo", vec![row]))
}

fn describe(
    context: &TargetContext,
    original: &Record,
    record: &Record,
    policy: UndoPolicy,
    plans: &UndoFiles<'_>,
) -> Result<RestorePreview, Issue> {
    let mut captures = Vec::new();
    let mut changes = Vec::new();
    let mut login = None;
    if let Some(path) = adapters::credential_path(context) {
        // A metadata-only identity tracks a login change without opening auth
        // for its contents, including a newer login omitted by legacy undo.
        match std::fs::symlink_metadata(&path) {
            Ok(_) => login = Some(fsops::identity(&path)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Issue::io(&path, &error)),
        }
        let action = if !record.opaque.is_empty() {
            RestoreAction::Restore
        } else if record.files.iter().any(|file| file.credential) {
            RestoreAction::Remove
        } else {
            RestoreAction::Keep
        };
        changes.push(RestoreChange {
            action,
            item: RestoreItem::Login,
        });
    }
    for (index, file) in record.files.iter().enumerate() {
        if file.credential {
            continue;
        }
        let item = if context.client.as_str() == "codex"
            && file.path() == adapters::codex_menu_path(context)
        {
            RestoreItem::ModelList
        } else {
            RestoreItem::Config
        };
        let Some((
            _,
            _,
            UndoFilePlan::Config {
                captured,
                current_hash,
                restore,
            },
        )) = plans.iter().find(|(i, _, _)| *i == index)
        else {
            // An absent file stays absent on merge-aware undo.
            changes.push(RestoreChange {
                action: RestoreAction::Keep,
                item,
            });
            continue;
        };
        let output = match restore {
            Restore::Exact(bytes) | Restore::Merged(bytes) => Some(bytes.as_slice()),
            Restore::Absent => None,
            Restore::Opaque => return Err(Issue::code(ErrorCode::RecoveryRequired)),
        };
        captures.push(Capture {
            index,
            object: captured.identity,
            mode: captured.mode,
            input: *current_hash,
            output: output.map(fsops::hash_bytes),
        });
        let Some(bytes) = output else {
            changes.push(RestoreChange {
                action: RestoreAction::Remove,
                item,
            });
            continue;
        };
        // Both Exact and Merged publish a new file and set its mode, even
        // when the current bytes already match the planned output.
        if item == RestoreItem::Config && bytes != captured.bytes {
            let before = changes.len();
            describe_fields(context, file, &captured.bytes, bytes, &mut changes)?;
            if before == changes.len() {
                changes.push(RestoreChange {
                    action: RestoreAction::Restore,
                    item,
                });
            }
            if matches!(restore, Restore::Merged(_)) {
                changes.push(RestoreChange {
                    action: RestoreAction::Keep,
                    item: RestoreItem::OtherSettings,
                });
            }
        } else {
            changes.push(RestoreChange {
                action: RestoreAction::Restore,
                item,
            });
        }
    }
    let record_bytes =
        serde_json::to_vec(original).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    Ok(RestorePreview {
        backup: BackupRef {
            target: Target::new(context.client.clone(), context.scope.clone()),
            mutation_id: original.mutation_id.clone(),
        },
        policy,
        record_hash: fsops::hash_bytes(&record_bytes),
        captures,
        login,
        changes,
    })
}

// Compare the actual output of the shared planner. Never use arbitrary
// property names, provider names or locators taken from a record as UI text.
fn describe_fields(
    context: &TargetContext,
    file: &FileRecord,
    current: &[u8],
    restored: &[u8],
    changes: &mut Vec<RestoreChange>,
) -> Result<(), Issue> {
    let mut field = |name: &'static str, equal: bool, present: bool| {
        if !equal || file.managed.iter().any(|f| f.path == name) {
            let action = if equal {
                RestoreAction::Keep
            } else if present {
                RestoreAction::Restore
            } else {
                RestoreAction::Remove
            };
            changes.push(RestoreChange {
                action,
                item: RestoreItem::Field(name),
            });
        }
    };
    let current = adapters::decode_text_without_bom(current)?;
    let restored = adapters::decode_text_without_bom(restored)?;
    if context.client.as_str() == "claude-code" {
        let parse = |text: &str| {
            Doc::parse(if text.trim().is_empty() { "{}" } else { text })
                .map_err(|_| Issue::code(ErrorCode::InvalidConfig))
        };
        let old = parse(&current)?;
        let new = parse(&restored)?;
        for name in [
            "env.ANTHROPIC_BASE_URL",
            "env.ANTHROPIC_AUTH_TOKEN",
            "env.ANTHROPIC_API_KEY",
            "env.CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY",
            "env.ALLOTO_MANAGED",
            "modelPicker",
        ] {
            let path = name.split('.').collect::<Vec<_>>();
            let a = old.get(&path).map(|n| &old.source()[n.start..n.end]);
            let b = new.get(&path).map(|n| &new.source()[n.start..n.end]);
            field(name, a == b, b.is_some());
        }
    } else {
        let old = adapters::parse_codex_config(&current, &file.path())?;
        let new = adapters::parse_codex_config(&restored, &file.path())?;
        for name in [
            "model_provider",
            "model_providers.alloto",
            "model",
            "model_catalog_json",
            "openai_base_url",
            adapters::CODEX_SUBAGENT_REASONING_EFFORT_PATH,
        ]
        .into_iter()
        .chain(adapters::CODEX_MODEL_REFERENCE_PATHS)
        {
            let a = adapters::toml_item(&old, name);
            let b = adapters::toml_item(&new, name);
            field(
                name,
                a.map(ToString::to_string) == b.map(ToString::to_string),
                b.is_some(),
            );
        }
    }
    Ok(())
}
