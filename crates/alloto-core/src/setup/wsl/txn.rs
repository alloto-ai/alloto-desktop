//! Scoped WSL2 transaction engine.
//!
//! Every mutation is bound to one distribution registration GUID and one exact
//! logical/physical location per file before a byte is published. The durable
//! journal line carries the complete pending binding. Recovery only completes
//! or reverses state proven with those identities; anything ambiguous stays
//! pending with `RecoveryRequired` and is never overwritten.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::{
    WslBackendKind, WslBackupRef, WslDirId, WslDistro, WslDistroRef, WslFileBinding, WslLocation,
    WslObjectRef, WslRecordBinding, WslStat, WslWorld, displaced_name, hash_hex,
    host_id_for_identity, leaf_name, location_key, logical_key, owner_only_mode, parent_of,
    safe_mode, stage_name, supports_client,
};
use crate::setup::adapters::{self, Plan};
use crate::setup::execute::{self, Baseline, Restore, RestoreDecision, UndoPolicy, at_file};
use crate::setup::fsops::{self, ContentHash};
use crate::setup::store::{FileRecord, ManagedFormat, Record, Store, new_mutation_id, now_nanos};
use crate::setup::types::{ErrorCode, Issue, Row, RowState, Scope};

fn recovery() -> Issue {
    Issue::code(ErrorCode::RecoveryRequired)
}

fn conflict(message: &'static str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

/// WSL setup plans from the Linux defaults only. The host or distribution
/// environment cannot move a WSL client directory, and the native context is
/// never reused.
fn check_wsl_context(context: &crate::setup::paths::TargetContext) -> Result<(), Issue> {
    if !matches!(context.scope, Scope::Wsl { .. })
        || context.platform != crate::setup::paths::Platform::Linux
        || !context.dirs.is_empty()
    {
        return Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL setup uses Linux default locations only; no environment override or native layout is used.",
        ));
    }
    Ok(())
}

fn join_physical(target_physical: &str, name: &str) -> Option<String> {
    let parent = parent_of(target_physical)?;
    let separator = if target_physical.contains('\\') {
        '\\'
    } else {
        '/'
    };
    Some(format!("{parent}{separator}{name}"))
}

fn hashes_equal(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) => ContentHash::parse(a).is_some() && a == b,
        (None, None) => true,
        _ => false,
    }
}

fn same_location(left: &WslLocation, right: &WslLocation) -> bool {
    left.backend == right.backend
        && location_key(left) == location_key(right)
        && left.logical == right.logical
}

fn existing_for_logical<'a>(existing: Option<&'a Record>, logical: &str) -> Option<&'a FileRecord> {
    existing.and_then(|record| record.files.iter().find(|file| file.path == logical))
}

fn existing_binding<'a>(existing: Option<&'a Record>, logical: &str) -> Option<&'a WslFileBinding> {
    existing
        .and_then(|record| record.wsl.as_ref())
        .and_then(|binding| binding.files.iter().find(|file| file.logical == logical))
}

/// Collect every physical and logical key already owned by an active or
/// pending record other than the target being mutated.
fn owned_keys(
    store: &Store,
    world: &dyn WslWorld,
    skip_target: &str,
    compare_drives: bool,
) -> Result<BTreeMap<String, String>, Issue> {
    let mut keys = BTreeMap::new();
    let mut add_record = |record: &Record| -> Result<(), Issue> {
        if record.target_key == skip_target {
            return Ok(());
        }
        if let Some(binding) = &record.wsl {
            for file in &binding.files {
                keys.insert(
                    logical_key(&binding.distro.name, &file.logical),
                    record.target_key.clone(),
                );
                let location = file.location();
                let physical = if compare_drives && file.backend == WslBackendKind::WindowsDrive {
                    world.host_collision_keys(&location)?
                } else {
                    vec![world.host_key(&location)]
                };
                keys.extend(
                    physical
                        .into_iter()
                        .map(|key| (key, record.target_key.clone())),
                );
            }
        } else {
            for path in record
                .files
                .iter()
                .map(|file| &file.path)
                .chain(record.opaque.iter().map(|item| &item.path))
                .map(Path::new)
            {
                if let Some(key) = world.native_key(path) {
                    let physical = if compare_drives && key.starts_with("drive:") {
                        world.native_collision_keys(path)?
                    } else {
                        vec![key]
                    };
                    keys.extend(
                        physical
                            .into_iter()
                            .map(|key| (key, record.target_key.clone())),
                    );
                }
            }
        }
        Ok(())
    };
    let records = store.list_records()?;
    for record in &records {
        add_record(record)?;
    }
    for record in store.pending_records()? {
        add_record(&record)?;
    }
    Ok(keys)
}

/// Reject a WSL DrvFS destination that is (or safely resolves to) any
/// native supported-client configuration path, even when no native record
/// exists. Unknown native root or alias proof fails closed.
fn check_protected_native_destinations(
    world: &dyn WslWorld,
    candidates: &[(String, WslLocation)],
) -> Result<(), Issue> {
    if !candidates
        .iter()
        .any(|(_, loc)| loc.backend == WslBackendKind::WindowsDrive)
    {
        return Ok(());
    }
    let protected = world.protected_native_paths()?;
    if protected.is_empty() {
        return Ok(());
    }
    let mut keys = BTreeSet::new();
    for path in &protected {
        keys.extend(world.native_collision_keys(path)?);
    }
    for (logical, location) in candidates {
        if location.backend != WslBackendKind::WindowsDrive {
            continue;
        }
        let candidate_keys = world.host_collision_keys(location)?;
        if candidate_keys.iter().any(|key| keys.contains(key)) {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "This WSL path overlaps a native supported client configuration; nothing was changed.",
            )
            .at_path(logical.clone()));
        }
    }
    Ok(())
}

fn check_collisions(
    store: &Store,
    world: &dyn WslWorld,
    distro: &WslDistro,
    target_key: &str,
    candidates: &[(String, WslLocation)],
) -> Result<(), Issue> {
    let compare_drives = candidates
        .iter()
        .any(|(_, loc)| loc.backend == WslBackendKind::WindowsDrive);
    let owned = owned_keys(store, world, target_key, compare_drives)?;
    let mut batch = BTreeSet::new();
    for (logical, location) in candidates {
        let logical = logical_key(&distro.name, logical);
        let mut keys: BTreeSet<_> = world.host_collision_keys(location)?.into_iter().collect();
        keys.insert(logical);
        for key in keys {
            if let Some(owner) = owned.get(&key) {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    format!(
                        "This WSL path is already owned by another Alloto target ({owner}); nothing was changed."
                    ),
                )
                .at_path(location.physical.clone()));
            }
            if !batch.insert(key) {
                return Err(Issue::new(
                    ErrorCode::InvalidConfig,
                    "The WSL plan names the same physical or logical file twice; nothing was changed.",
                )
                .at_path(location.physical.clone()));
            }
        }
    }
    Ok(())
}

struct PlannedFile {
    logical: String,
    location: WslLocation,
    source: Option<WslStat>,
    source_bytes: Option<Vec<u8>>,
    source_hash: Option<String>,
}

fn plan_files(
    world: &dyn WslWorld,
    distro: &WslDistro,
    context: &crate::setup::paths::TargetContext,
    plan: &Plan,
) -> Result<Vec<PlannedFile>, Issue> {
    if plan.writes.is_empty() || !plan.opaque_moves.is_empty() {
        return Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "Credential replacement is not supported in WSL setup; nothing was changed.",
        ));
    }
    let home_prefix = format!("{}/", distro.home);
    let mut files = Vec::with_capacity(plan.writes.len());
    let mut logical_seen = BTreeSet::new();
    for write in &plan.writes {
        if write.opaque {
            return Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "Credential replacement is not supported in WSL setup; nothing was changed.",
            ));
        }
        let logical = world.logical_of_view(distro, &write.path)?;
        if !super::valid_logical(&logical)
            || !logical.starts_with(&home_prefix)
            || logical.contains(".alloto-wsl-")
        {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL plan names a path outside the distribution home; nothing was changed.",
            )
            .at_path(logical.clone()));
        }
        if context.client.as_str() == "antigravity" && !super::antigravity_logical_allowed(&logical)
        {
            return Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "Only Antigravity's command-line shared config is supported in WSL; the legacy desktop file is never written there.",
            )
            .at_path(logical.clone()));
        }
        if !logical_seen.insert(logical.clone()) {
            return Err(Issue::new(
                ErrorCode::InvalidConfig,
                "The WSL plan names the same file twice; nothing was changed.",
            )
            .at_path(logical.clone()));
        }
        let location = world.resolve(distro, &logical)?;
        if !super::valid_host_path(&location.physical) || location.logical != logical {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL path did not resolve to a usable physical location; nothing was changed.",
            )
            .at_path(logical.clone()));
        }
        let source = world.stat(distro, &location)?;
        let (source_bytes, source_hash) = match (&source, &write.expected) {
            (Some(stat), Some(expected)) => {
                let bytes = world.read(distro, &location, stat)?;
                let hash = fsops::hash_bytes(&bytes);
                if hash != *expected {
                    return Err(conflict(
                        "The WSL file changed after Alloto read it; nothing was changed.",
                    )
                    .at_path(logical.clone()));
                }
                (Some(bytes), Some(hash.hex()))
            }
            (None, None) => (None, None),
            _ => {
                return Err(conflict(
                    "The WSL file changed after Alloto read it; nothing was changed.",
                )
                .at_path(logical.clone()));
            }
        };
        files.push(PlannedFile {
            logical,
            location,
            source,
            source_bytes,
            source_hash,
        });
    }
    Ok(files)
}

/// Validate every file of a planned WSL write together before any stage or
/// journal entry exists. Entry receipts are checked per file; Hermes Agent and
/// omp also have a two-file routing rule that must hold for the projected pair.
fn validate_planned_pair(
    context: &crate::setup::paths::TargetContext,
    planned: &[PlannedFile],
    plan: &Plan,
    logical_home: &str,
) -> Result<(), Issue> {
    let bytes_for = |suffix: &str| -> Option<&[u8]> {
        planned
            .iter()
            .zip(&plan.writes)
            .find(|(file, _)| file.logical.ends_with(suffix))
            .map(|(_, write)| write.bytes.as_slice())
    };
    match context.client.as_str() {
        "hermes-agent" => {
            let config = bytes_for("/config.yaml").ok_or_else(recovery)?;
            let env = bytes_for("/.env").ok_or_else(recovery)?;
            let config_write = planned
                .iter()
                .zip(&plan.writes)
                .find(|(file, _)| file.logical.ends_with("/config.yaml"))
                .map(|(_, write)| write)
                .ok_or_else(recovery)?;
            let env_write = planned
                .iter()
                .zip(&plan.writes)
                .find(|(file, _)| file.logical.ends_with("/.env"))
                .map(|(_, write)| write)
                .ok_or_else(recovery)?;
            let paths = [
                Path::new(
                    planned
                        .iter()
                        .find(|file| file.logical.ends_with("/config.yaml"))
                        .map(|file| file.logical.as_str())
                        .unwrap_or("/config.yaml"),
                ),
                Path::new(
                    planned
                        .iter()
                        .find(|file| file.logical.ends_with("/.env"))
                        .map(|file| file.logical.as_str())
                        .unwrap_or("/.env"),
                ),
            ];
            if planned.len() != 2 {
                return Err(recovery());
            }
            adapters::hermes::validate_applied_pair(
                paths,
                [config, env],
                [&config_write.managed, &env_write.managed],
            )
        }
        "omp" => {
            if planned.len() != 2 {
                return Err(recovery());
            }
            let pair = adapters::omp::projected_pair_from_wsl_record(
                planned.iter().map(|file| file.logical.as_str()),
            )
            .ok_or_else(recovery)?;
            let directory = format!("{logical_home}/.omp/agent");
            if pair.iter().any(|logical| {
                !super::valid_logical(logical)
                    || parent_of(logical) != Some(directory.as_str())
                    || logical.contains(".alloto-wsl-")
            }) {
                return Err(recovery());
            }
            let bytes_for = |logical: &str| -> Result<&[u8], Issue> {
                planned
                    .iter()
                    .zip(&plan.writes)
                    .find(|(file, _)| file.logical == logical)
                    .map(|(_, write)| write.bytes.as_slice())
                    .ok_or_else(recovery)
            };
            adapters::omp::validate_final_files(
                Some(bytes_for(pair[0])?),
                Some(bytes_for(pair[1])?),
            )
        }
        _ => Ok(()),
    }
}

/// Exact owned fresh Goose provider folder proof for one configured record.
/// The directories a planning proof may observe created between planning and
/// publication are limited to the fixed Goose provider folder of this client,
/// and the observed folder identity must equal the recorded immediate parent
/// directory identity of the provider file whose owner-only stage created it.
fn fresh_goose_provider_dir(
    context: &crate::setup::paths::TargetContext,
    record: &Record,
) -> Option<(PathBuf, String)> {
    if record.client_id != "goose" {
        return None;
    }
    let binding = record.wsl.as_ref()?;
    let expected = format!(
        "{}/.config/goose/custom_providers/alloto.json",
        binding.logical_home
    );
    let provider = binding.files.iter().find(|file| file.logical == expected)?;
    provider.stage.as_ref()?;
    let directory_id = provider.parents.last()?.id.clone();
    let directory = context
        .home
        .join(".config")
        .join("goose")
        .join("custom_providers");
    Some((directory, directory_id))
}

fn goose_provider_view_dir(context: &crate::setup::paths::TargetContext) -> PathBuf {
    context
        .home
        .join(".config")
        .join("goose")
        .join("custom_providers")
}

/// Prove Goose's provider folder state for a meaningful WSL undo: the one
/// bounded listing proof must also pass the same sibling rule as planning.
fn prove_goose_for_undo(
    world: &dyn WslWorld,
    distro: &WslDistro,
    context: &crate::setup::paths::TargetContext,
) -> Result<Option<fsops::GooseProvidersListing>, Issue> {
    let listing = world.goose_custom_providers(distro)?;
    adapters::goose::validate_wsl_sibling_listing(&listing, &goose_provider_view_dir(context))?;
    Ok(listing)
}

/// Re-prove the exact Goose provider folder listing immediately before any
/// undo rename. Any change to the directory identity, a leaf identity, mode,
/// kind, name or captured content digest refuses with zero target writes.
fn recheck_goose_for_undo(
    world: &dyn WslWorld,
    distro: &WslDistro,
    expected: &Option<fsops::GooseProvidersListing>,
) -> Result<(), Issue> {
    let current = world.goose_custom_providers(distro)?;
    if current != *expected {
        return Err(conflict(
            "The WSL Goose provider folder changed after Alloto checked it; nothing was changed.",
        ));
    }
    Ok(())
}

/// Prove the two fixed Antigravity machine facts are absent in the
/// distribution before planning output or an undo rename.
fn prove_antigravity_for_undo(world: &dyn WslWorld, distro: &WslDistro) -> Result<(), Issue> {
    adapters::antigravity::check_wsl_admin_present(
        world.antigravity_admin_settings_present(distro)?,
    )?;
    adapters::antigravity::wsl_gateway_env(world.antigravity_gateway_env_presence(distro)?)?;
    Ok(())
}

/// Configure one WSL target against an explicit world. The caller holds the
/// global setup lock; the world resolves the distro freshly for this explicit
/// action (`action_may_start = true` is only ever passed here, from an
/// explicit Replace).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn configure_world(
    context: &crate::setup::paths::TargetContext,
    store: &Store,
    plan: Plan,
    existing: Option<&Record>,
    world: &dyn WslWorld,
) -> Result<Record, Issue> {
    configure_world_checked(context, store, plan, existing, world, None)
}

/// Configure one WSL target and, when a planning read recorder is supplied,
/// prove the whole planning read set is unchanged immediately before the first
/// publish. A changed planning read fails with zero target writes and cleans up
/// any reserved stages and the pending journal line.
pub(crate) fn configure_world_checked(
    context: &crate::setup::paths::TargetContext,
    store: &Store,
    plan: Plan,
    existing: Option<&Record>,
    world: &dyn WslWorld,
    recorded: Option<&super::RecordingReads<'_>>,
) -> Result<Record, Issue> {
    let distro_name = context
        .scope
        .distro()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    check_wsl_context(context)?;
    if !supports_client(context.client.as_str()) || !adapters::implemented(&context.client) {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "This client is not supported yet.",
        ));
    }
    let distro = world.distro(distro_name, true)?;
    if distro.name != distro_name {
        return Err(recovery());
    }
    let distro_ref = WslDistroRef::new(&distro.name, &distro.registration_guid)?;
    if let Some(record) = existing
        && (!record.is_applied()
            || store.validate_record(context, record).is_err()
            || record
                .wsl
                .as_ref()
                .is_none_or(|binding| binding.distro != distro_ref))
    {
        return Err(recovery());
    }
    let planned = plan_files(world, &distro, context, &plan)?;
    for write in &plan.writes {
        adapters::validate_receipt_write(write)?;
    }
    validate_planned_pair(context, &planned, &plan, &distro.home)?;
    let candidates: Vec<_> = planned
        .iter()
        .map(|file| (file.logical.clone(), file.location.clone()))
        .collect();
    check_protected_native_destinations(world, &candidates)?;
    check_collisions(store, world, &distro, &context.key(), &candidates)?;

    // Baselines are decided with the same rule as native writes, using the
    // already verified WSL source bytes.
    let mut model_undo = None;
    let mut baselines: Vec<Baseline> = Vec::with_capacity(planned.len());
    for (index, file) in planned.iter().enumerate() {
        let write = &plan.writes[index];
        let previous = existing_for_logical(existing, &file.logical);
        let baseline = execute::baseline_for(previous, write, model_undo.as_ref())?;
        if let (Some(prev), Some(input)) = (previous, write.input.as_deref())
            && prev.managed_format == ManagedFormat::CodeBuddy
            && Path::new(&prev.path)
                .file_name()
                .is_some_and(|name| name == "models.json")
        {
            let original = match &baseline {
                Baseline::Carried => execute::recorded_baseline(prev)?,
                Baseline::Fresh(bytes) => Some(bytes.clone()),
                Baseline::Absent => None,
            };
            model_undo = Some(adapters::codebuddy::ModelUndo::between(
                input,
                original.as_deref(),
            )?);
        }
        baselines.push(baseline);
    }

    let mutation_id = new_mutation_id();
    let mut files = Vec::with_capacity(planned.len());
    let mut bindings = Vec::with_capacity(planned.len());
    for (index, (file, write)) in planned.iter().zip(&plan.writes).enumerate() {
        let leaf = leaf_name(&file.location.physical)
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?
            .to_owned();
        let stage_ref_name = stage_name(&mutation_id, index, &leaf);
        let stage_stat = world.create_stage(&distro, &file.location, &stage_ref_name)?;
        if !stage_stat.valid()
            || !owner_only_mode(stage_stat.mode)
            || stage_stat.mode & 0o777 != 0o600
        {
            return Err(Issue::new(
                ErrorCode::PermissionDenied,
                "The WSL stage file is not owner-only; nothing was changed.",
            ));
        }
        let stage_path = join_physical(&file.location.physical, &stage_ref_name)
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let stage = WslObjectRef {
            path: stage_path,
            stat: stage_stat.clone(),
        };
        let displaced = if let Some(source) = &file.source {
            let name = displaced_name(&mutation_id, index, &leaf);
            let path = join_physical(&file.location.physical, &name)
                .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
            let displaced_loc = world.location(&distro, &path, file.location.backend)?;
            if world.stat(&distro, &displaced_loc)?.is_some() {
                return Err(conflict(
                    "A retained displaced name already exists beside the WSL file; nothing was changed.",
                )
                .at_path(file.logical.clone()));
            }
            Some(WslObjectRef {
                path,
                stat: source.clone(),
            })
        } else {
            None
        };
        let parents = world.parents(&distro, &file.location)?;
        if parents.is_empty() || !parents.iter().all(WslDirId::valid) {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL parent directory chain could not be verified; nothing was changed.",
            ));
        }
        let previous = existing_for_logical(existing, &file.logical);
        let baseline = baselines.get(index).cloned().unwrap_or(Baseline::Absent);
        let (baseline_existed, baseline_backup, baseline_hash, baseline_identity, baseline_mode) =
            match (baseline, previous) {
                (Baseline::Carried, Some(prev)) => (
                    prev.existed,
                    prev.backup.clone(),
                    prev.before_hash.clone(),
                    prev.backup_identity.clone(),
                    existing_binding(existing, &file.logical).and_then(|bound| bound.baseline_mode),
                ),
                (Baseline::Fresh(bytes), _) => {
                    let backup =
                        store.write_baseline(&context.key(), &mutation_id, index, &bytes)?;
                    let identity = fsops::object_identity(&backup)?.to_json();
                    let mode = existing_binding(existing, &file.logical)
                        .and_then(|bound| bound.baseline_mode)
                        .or_else(|| file.source.as_ref().map(|stat| stat.mode))
                        .filter(|mode| safe_mode(*mode))
                        .unwrap_or(0o600);
                    (
                        true,
                        Some(backup.display().to_string()),
                        Some(fsops::hash_bytes(&bytes).hex()),
                        Some(identity),
                        Some(mode),
                    )
                }
                _ => (false, None, None, None, None),
            };
        let backup_ref = match (&baseline_backup, &baseline_identity) {
            (Some(path), Some(identity)) => Some(WslBackupRef {
                path: path.clone(),
                id: host_id_for_identity(identity)
                    .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?,
            }),
            _ => None,
        };
        let rollback = match &file.source_bytes {
            Some(bytes) => {
                let path = store.write_rollback(&context.key(), &mutation_id, index, bytes)?;
                let identity = fsops::object_identity(&path)?.to_json();
                let id = host_id_for_identity(&identity)
                    .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
                (
                    Some(path.display().to_string()),
                    Some(fsops::hash_bytes(bytes).hex()),
                    Some(identity),
                    Some(WslBackupRef {
                        path: path.display().to_string(),
                        id,
                    }),
                )
            }
            None => (None, None, None, None),
        };
        let after_hash = fsops::hash_bytes(&write.bytes).hex();
        let pre_mode = file.source.as_ref().map(|stat| stat.mode);
        bindings.push(WslFileBinding {
            logical: file.logical.clone(),
            physical: file.location.physical.clone(),
            backend: file.location.backend,
            parents,
            source: file.source.clone(),
            stage: Some(stage),
            displaced,
            after: None,
            backup: backup_ref,
            rollback_backup: rollback.3,
            before_hash: baseline_hash.clone(),
            after_hash: Some(after_hash.clone()),
            rollback_hash: file.source_hash.clone(),
            pre_mode,
            baseline_mode,
            rollback_mode: pre_mode,
            after_mode: Some(0o600),
        });
        files.push(FileRecord {
            path: file.logical.clone(),
            private: write.private,
            existed: baseline_existed,
            backup: baseline_backup,
            before_hash: baseline_hash,
            after_hash: Some(after_hash),
            after_identity: None,
            rollback_existed: rollback.0.is_some(),
            rollback_backup: rollback.0,
            rollback_hash: rollback.1,
            rollback_identity: None,
            credential: false,
            source_absent: file.source.is_none(),
            before_identity: None,
            stage_path: None,
            stage_identity: None,
            restore_stage_path: None,
            restore_stage_identity: None,
            parents: Vec::new(),
            backup_identity: baseline_identity,
            rollback_backup_identity: rollback.2,
            mode: None,
            baseline_mode: None,
            pre_mode: None,
            rollback_mode: None,
            after_mode: None,
            displacement_parents: Vec::new(),
            managed_format: write.format,
            managed: write.managed.clone(),
            buddy_ownership: write.buddy_ownership.clone(),
        });
    }

    let mut record = Record {
        schema_version: 2,
        target_key: context.key(),
        client_id: context.client.as_str().to_owned(),
        scope: context.scope.as_string(),
        mutation_id: mutation_id.clone(),
        undo_of: None,
        operation: "configure".to_owned(),
        status: "pending".to_owned(),
        phase: "staged".to_owned(),
        created_at: now_nanos(),
        rollback_dir: None,
        files,
        opaque: Vec::new(),
        wsl: Some(WslRecordBinding {
            version: 1,
            distro: distro_ref,
            logical_home: distro.home.clone(),
            files: bindings,
        }),
    };
    if let Err(issue) = store.validate_record(context, &record) {
        cleanup_reserved_stages(world, &distro, &record);
        return Err(issue);
    }
    store.journal_begin(&record)?;

    let fill_result = (|| -> Result<(), Issue> {
        for (index, write) in plan.writes.iter().enumerate() {
            let binding = record
                .wsl
                .as_mut()
                .and_then(|binding| binding.files.get_mut(index))
                .ok_or_else(recovery)?;
            let stage = binding.stage.as_ref().ok_or_else(recovery)?.clone();
            let filled = world.fill_stage(&distro, &stage, &write.bytes)?;
            if filled.id != stage.stat.id
                || !owner_only_mode(filled.mode)
                || filled.mode != stage.stat.mode
            {
                return Err(recovery());
            }
            let stage_loc = world.location(&distro, &stage.path, binding.backend)?;
            let bytes = world.read(&distro, &stage_loc, &filled)?;
            if Some(hash_hex(&bytes).as_str()) != binding.after_hash.as_deref() {
                return Err(recovery());
            }
            binding.stage.as_mut().ok_or_else(recovery)?.stat.mode = filled.mode;
        }
        record.phase = "written".to_owned();
        store.validate_record(context, &record)?;
        store.journal_begin(&record)?;
        Ok(())
    })();
    if let Err(issue) = fill_result {
        // Nothing was published yet: remove only the exact reserved stages and
        // abandon the pending journal entry.
        let cleanup = cleanup_reserved_stages(world, &distro, &record);
        if cleanup {
            let _ = store.journal_abort(&mutation_id, &record.target_key);
            return Err(issue);
        }
        return Err(recovery());
    }

    if let Some(recorded) = recorded {
        let revalidated = match fresh_goose_provider_dir(context, &record) {
            Some((directory, directory_id)) => recorded.revalidate_with_fresh_goose_dir(Some((
                directory.as_path(),
                directory_id.as_str(),
            ))),
            None => recorded.revalidate(),
        };
        if let Err(issue) = revalidated {
            // The planning read set is stale: nothing was published, so remove
            // the reserved stages and abandon the pending journal line with zero
            // target writes.
            if cleanup_reserved_stages(world, &distro, &record) {
                let _ = store.journal_abort(&mutation_id, &record.target_key);
                return Err(issue);
            }
            return Err(recovery());
        }
    }

    let mut published = 0usize;
    for index in 0..record.files.len() {
        let result = publish_file(world, &distro, &mut record, index);
        match result {
            Ok(()) => published += 1,
            Err(issue) => {
                if published == 0 {
                    // The first file failed before any rename: safe to clean up.
                    if world_proves_source(world, &distro, &record, index)
                        && cleanup_reserved_stages(world, &distro, &record)
                    {
                        let _ = store.journal_abort(&mutation_id, &record.target_key);
                        return Err(issue);
                    }
                    return Err(recovery());
                }
                // At least one rename happened: the pending journal record owns
                // the state until an explicit action recovers it.
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "A WSL write stopped after a rename; the target is pending recovery.",
                ));
            }
        }
    }

    let mut applied = record.clone();
    applied.status = "applied".to_owned();
    applied.phase = "applied".to_owned();
    store.validate_record(context, &applied)?;
    store.save_record(&applied)?;
    verify_terminal(world, &distro, &applied)?;
    cleanup_displaced(world, &distro, &applied)?;
    store.journal_commit(&mutation_id, &context.key())?;
    Ok(applied)
}

fn world_proves_source(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &Record,
    index: usize,
) -> bool {
    let Some(binding) = record.wsl.as_ref().and_then(|wsl| wsl.files.get(index)) else {
        return false;
    };
    let location = binding.location();
    let Ok(fresh) = world.resolve(distro, &binding.logical) else {
        return false;
    };
    if !same_location(&fresh, &location) {
        return false;
    }
    let Ok(parents) = world.parents(distro, &location) else {
        return false;
    };
    if parents != binding.parents {
        return false;
    }
    let Ok(current) = world.stat(distro, &location) else {
        return false;
    };
    if current != binding.source {
        return false;
    }
    let Some(displaced) = &binding.displaced else {
        return binding.stage.as_ref().is_none_or(|stage| {
            world
                .location(distro, &stage.path, binding.backend)
                .ok()
                .and_then(|loc| world.stat(distro, &loc).ok().flatten())
                .is_some_and(|stat| stat == stage.stat)
        });
    };
    world
        .location(distro, &displaced.path, binding.backend)
        .ok()
        .and_then(|loc| world.stat(distro, &loc).ok().flatten())
        .is_none()
}

fn object_has_hash(
    world: &dyn WslWorld,
    distro: &WslDistro,
    location: &WslLocation,
    stat: &WslStat,
    expected: Option<&str>,
) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    ContentHash::parse(expected).is_some()
        && world
            .read(distro, location, stat)
            .ok()
            .is_some_and(|bytes| hash_hex(&bytes) == expected)
}

fn cleanup_reserved_stages(world: &dyn WslWorld, distro: &WslDistro, record: &Record) -> bool {
    let Some(binding) = &record.wsl else {
        return true;
    };
    let mut ok = true;
    for file in &binding.files {
        let Some(stage) = &file.stage else {
            continue;
        };
        let Ok(loc) = world.location(distro, &stage.path, file.backend) else {
            ok = false;
            continue;
        };
        match world.stat(distro, &loc) {
            Ok(None) => {}
            Ok(Some(stat)) if stat == stage.stat => {
                // Remove only the exact reserved stage while its bytes are
                // still either empty (never filled) or exactly the planned
                // payload. A stable-identity in-place edit is preserved.
                let intact = world
                    .read(distro, &loc, &stage.stat)
                    .ok()
                    .is_some_and(|bytes| {
                        bytes.is_empty()
                            || file
                                .after_hash
                                .as_deref()
                                .is_some_and(|expected| hash_hex(&bytes) == expected)
                    });
                if !intact || world.remove_if_match(distro, &loc, &stage.stat).is_err() {
                    ok = false;
                }
            }
            _ => ok = false,
        }
    }
    ok
}

fn cleanup_displaced(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &Record,
) -> Result<(), Issue> {
    let Some(binding) = &record.wsl else {
        return Ok(());
    };
    for file in &binding.files {
        let Some(displaced) = &file.displaced else {
            continue;
        };
        let Ok(loc) = world.location(distro, &displaced.path, file.backend) else {
            return Err(recovery());
        };
        match world.stat(distro, &loc) {
            Ok(None) => {}
            Ok(Some(stat)) if stat == displaced.stat => {
                let hash = file
                    .rollback_hash
                    .as_deref()
                    .and_then(ContentHash::parse)
                    .ok_or_else(recovery)?;
                world.remove_retained(distro, &loc, &displaced.stat, hash).map_err(|issue| {
                    if issue.code == ErrorCode::RecoveryRequired {
                        issue
                    } else {
                        Issue::new(
                            ErrorCode::RecoveryRequired,
                            "The retained WSL original could not be safely cleaned up; the target is pending recovery.",
                        )
                        .at_path(loc.physical.clone())
                    }
                })?;
            }
            Ok(Some(_)) => {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The retained WSL original object was replaced; it was kept untouched and the target is pending recovery.",
                ));
            }
            Err(_) => return Err(recovery()),
        }
    }
    Ok(())
}

/// A moved original no longer matches its journaled source bytes. Keep the
/// changed object: put it back under the original name only when that name is
/// demonstrably free and the no-clobber rename succeeds; otherwise leave it at
/// the displaced name and report that recovery is required.
fn restore_changed_original(
    world: &dyn WslWorld,
    distro: &WslDistro,
    location: &WslLocation,
    displaced_loc: &WslLocation,
    logical: &str,
) -> Issue {
    let restored = (|| -> Result<bool, Issue> {
        if world.stat(distro, location)?.is_some() {
            return Ok(false);
        }
        let Some(current) = world.stat(distro, displaced_loc)? else {
            return Ok(false);
        };
        world.rename_no_replace(distro, displaced_loc, location, &current)?;
        Ok(world.stat(distro, location)?.as_ref() == Some(&current))
    })()
    .unwrap_or(false);
    if restored {
        Issue::new(
            ErrorCode::Conflict,
            "The WSL file changed while Alloto was replacing it; its changed bytes were put back and no Alloto change was made.",
        )
        .at_path(logical.to_owned())
    } else {
        Issue::new(
            ErrorCode::RecoveryRequired,
            "The WSL file changed while Alloto was replacing it and could not be put back; the target is pending recovery.",
        )
        .at_path(logical.to_owned())
    }
}

/// Publish one already-filled stage. Every step before the first rename is
/// proven against the journaled source; after the first rename an error is
/// always ambiguous and returned as `RecoveryRequired`.
fn publish_file(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &mut Record,
    index: usize,
) -> Result<(), Issue> {
    let binding = record
        .wsl
        .as_ref()
        .and_then(|wsl| wsl.files.get(index))
        .cloned()
        .ok_or_else(recovery)?;
    let location = binding.location();
    // Revalidate the distribution registration immediately before any rename:
    // a re-registered or different instance must never receive this publish.
    {
        let stored = record.wsl.as_ref().ok_or_else(recovery)?;
        let fresh = world.distro(&stored.distro.name, false).map_err(|_| {
            conflict(
                "The WSL distribution is no longer the verified registration; nothing was changed.",
            )
            .at_path(binding.logical.clone())
        })?;
        if fresh.name != stored.distro.name
            || super::canonical_guid(&fresh.registration_guid).as_deref()
                != Some(stored.distro.registration_guid.as_str())
            || fresh.home != stored.logical_home
        {
            return Err(conflict(
                "The WSL distribution registration changed before publication; nothing was changed.",
            )
            .at_path(binding.logical.clone()));
        }
    }
    let fresh = world.resolve(distro, &binding.logical)?;
    if !same_location(&fresh, &location) {
        return Err(
            conflict("The WSL path now resolves somewhere else; nothing was changed.")
                .at_path(binding.logical.clone()),
        );
    }
    let parents = world.parents(distro, &location)?;
    if parents != binding.parents {
        return Err(conflict(
            "The WSL parent directory changed after Alloto resolved it; nothing was changed.",
        )
        .at_path(binding.logical.clone()));
    }
    let current = world.stat(distro, &location)?;
    if current != binding.source {
        return Err(conflict(
            "The WSL file changed before Alloto could replace it; nothing was changed.",
        )
        .at_path(binding.logical.clone()));
    }
    if let Some(source) = &binding.source {
        let bytes = world.read(distro, &location, source)?;
        if !hashes_equal(
            Some(hash_hex(&bytes).as_str()),
            binding.rollback_hash.as_deref(),
        ) {
            return Err(conflict(
                "The WSL file changed before Alloto could replace it; nothing was changed.",
            )
            .at_path(binding.logical.clone()));
        }
    }
    let stage = binding.stage.clone();
    let after_hash = binding.after_hash.clone();
    if let Some(stage) = &stage {
        let stage_loc = world.location(distro, &stage.path, binding.backend)?;
        if world.stat(distro, &stage_loc)? != Some(stage.stat.clone()) {
            return Err(conflict(
                "The WSL stage file changed before publication; nothing was changed.",
            )
            .at_path(binding.logical.clone()));
        }
        let stage_bytes = world.read(distro, &stage_loc, &stage.stat)?;
        if !hashes_equal(Some(hash_hex(&stage_bytes).as_str()), after_hash.as_deref()) {
            return Err(recovery());
        }
    }
    if let Some(displaced) = &binding.displaced {
        let displaced_loc = world.location(distro, &displaced.path, binding.backend)?;
        if world.stat(distro, &displaced_loc)?.is_some() {
            return Err(conflict(
                "A retained displaced name already exists beside the WSL file; nothing was changed.",
            )
            .at_path(binding.logical.clone()));
        }
    }

    // From here on a rename may occur: any failure leaves the journal pending.
    let outcome = (|| -> Result<WslStat, Issue> {
        if let (Some(source), Some(displaced)) = (&binding.source, &binding.displaced) {
            let displaced_loc = world.location(distro, &displaced.path, binding.backend)?;
            world.rename_no_replace(distro, &location, &displaced_loc, source)?;
            let moved = world.stat(distro, &displaced_loc)?;
            if moved.as_ref() != Some(&displaced.stat) || world.stat(distro, &location)?.is_some() {
                return Err(restore_changed_original(
                    world,
                    distro,
                    &location,
                    &displaced_loc,
                    &binding.logical,
                ));
            }
            // Immediately prove the moved original still has the exact source
            // bytes, not only the same identity and mode. An in-place edit
            // between the pre-check and the rename must be kept, never
            // covered or later deleted.
            let intact = object_has_hash(
                world,
                distro,
                &displaced_loc,
                &displaced.stat,
                binding.rollback_hash.as_deref(),
            );
            if !intact {
                return Err(restore_changed_original(
                    world,
                    distro,
                    &location,
                    &displaced_loc,
                    &binding.logical,
                ));
            }
        }
        let Some(stage) = &stage else {
            // Restoring absence (undo of a newly created file): the target is
            // now absent after moving the source aside.
            if world.stat(distro, &location)?.is_some() {
                return Err(recovery());
            }
            return Ok(WslStat {
                id: String::new(),
                mode: 0,
            });
        };
        let stage_loc = world.location(distro, &stage.path, binding.backend)?;
        world.rename_no_replace(distro, &stage_loc, &location, &stage.stat)?;
        let published = world.stat(distro, &location)?;
        let published = published.ok_or_else(recovery)?;
        if published.id != stage.stat.id {
            return Err(recovery());
        }
        world.sync_parent(distro, &location)?;
        let expected_mode = binding.after_mode.ok_or_else(recovery)?;
        let tightened = if record.operation == "configure" {
            // Tighten through WSL even when the owner-only stage mode is
            // already 0600, so the permission step is proven every time.
            world.chmod_owner_only(distro, &location, &published)?
        } else {
            world.chmod_mode(distro, &location, &published, expected_mode)?
        };
        if tightened.id != stage.stat.id
            || tightened.mode != expected_mode
            || !safe_mode(tightened.mode)
            || (record.operation == "configure" && !owner_only_mode(tightened.mode))
        {
            return Err(recovery());
        }
        // The published bytes must still be exactly the planned payload; a
        // concurrent stable-identity edit is never mistaken for our stage.
        let published_bytes = world
            .read(distro, &location, &tightened)
            .map_err(|_| recovery())?;
        if !hashes_equal(
            Some(hash_hex(&published_bytes).as_str()),
            after_hash.as_deref(),
        ) {
            return Err(recovery());
        }
        world.sync_parent(distro, &location)?;
        Ok(tightened)
    })();
    match outcome {
        Ok(stat) => {
            let entry = record
                .wsl
                .as_mut()
                .and_then(|wsl| wsl.files.get_mut(index))
                .ok_or_else(recovery)?;
            entry.after = if stage.is_some() { Some(stat) } else { None };
            Ok(())
        }
        Err(issue) => Err(issue),
    }
}

fn verify_terminal(world: &dyn WslWorld, distro: &WslDistro, record: &Record) -> Result<(), Issue> {
    let binding = record.wsl.as_ref().ok_or_else(recovery)?;
    if binding.distro.name != distro.name
        || binding.distro.registration_guid
            != super::canonical_guid(&distro.registration_guid).unwrap_or_default()
    {
        return Err(recovery());
    }
    let mut bytes_by_logical: BTreeMap<&str, Option<Vec<u8>>> = BTreeMap::new();
    for (index, (file, bound)) in record.files.iter().zip(&binding.files).enumerate() {
        let location = bound.location();
        let fresh = world.resolve(distro, &bound.logical)?;
        if !same_location(&fresh, &location) {
            return Err(recovery());
        }
        let parents = world.parents(distro, &location)?;
        if parents != bound.parents {
            return Err(recovery());
        }
        let current = world.stat(distro, &location)?;
        let bytes = match (&bound.after, &bound.after_hash) {
            (Some(after), Some(expected_hash)) => {
                let stat = current.as_ref().ok_or_else(recovery)?;
                if stat != after || !safe_mode(stat.mode) {
                    return Err(recovery());
                }
                if record.operation == "configure" && !owner_only_mode(stat.mode) {
                    return Err(recovery());
                }
                let bytes = world.read(distro, &location, stat)?;
                if hash_hex(&bytes) != *expected_hash {
                    return Err(recovery());
                }
                Some(bytes)
            }
            (None, None) => {
                if current.is_some() {
                    return Err(recovery());
                }
                None
            }
            _ => return Err(recovery()),
        };
        // Baseline proof on the host private state.
        if file.existed {
            let backup = file.backup_path().ok_or_else(recovery)?;
            let identity = file.backup_identity_value().ok_or_else(recovery)?;
            let hash = file.before().ok_or_else(recovery)?;
            if !fsops::verify_identity_and_hash(&backup, identity, hash)? {
                return Err(recovery());
            }
        }
        // Per-file receipts (shared with native validation).
        if let Some(bytes) = &bytes {
            let checked = match file.managed_format {
                ManagedFormat::QwenCode => adapters::qwen::validate_file_applied(bytes, file),
                ManagedFormat::GrokBuild => adapters::grok::validate_file_applied(bytes, file),
                ManagedFormat::KimiCode => adapters::kimi::validate_file_applied(bytes, file),
                ManagedFormat::Goose => adapters::goose::validate_file_applied(bytes, file),
                _ => Ok(()),
            };
            checked.map_err(|_| {
                Issue::code(ErrorCode::RecoveryRequired).at_path(bound.logical.clone())
            })?;
        }
        bytes_by_logical.insert(bound.logical.as_str(), bytes);
        let _ = index;
    }
    validate_final_together(distro, record, &bytes_by_logical)?;
    Ok(())
}

/// The recorded omp `[models, roles]` logical paths. The caller has already
/// validated the record identity and WSL binding; this adds omp's exact
/// allowlisted basenames and its one allowed logical agent directory, so a
/// missing, duplicate, mismatched or out-of-scope pairing fails closed.
pub(super) fn omp_record_pair(binding: &WslRecordBinding) -> Result<[&str; 2], Issue> {
    if binding.files.len() != 2 {
        return Err(recovery());
    }
    let pair = adapters::omp::projected_pair_from_wsl_record(
        binding.files.iter().map(|file| file.logical.as_str()),
    )
    .ok_or_else(recovery)?;
    let directory = format!("{}/.omp/agent", binding.logical_home);
    for logical in pair {
        if !super::valid_logical(logical)
            || parent_of(logical) != Some(directory.as_str())
            || logical.contains(".alloto-wsl-")
        {
            return Err(recovery());
        }
    }
    Ok(pair)
}

fn validate_final_together(
    distro: &WslDistro,
    record: &Record,
    bytes_by_logical: &BTreeMap<&str, Option<Vec<u8>>>,
) -> Result<(), Issue> {
    let binding = record.wsl.as_ref().ok_or_else(recovery)?;
    let bytes_for = |suffix: &str| -> Option<Option<&[u8]>> {
        binding
            .files
            .iter()
            .find(|file| file.logical.ends_with(suffix))
            .map(|file| {
                bytes_by_logical
                    .get(file.logical.as_str())
                    .and_then(|b| b.as_deref())
            })
    };
    match record.client_id.as_str() {
        "hermes-agent" => {
            let config = bytes_for("/config.yaml").ok_or_else(recovery)?;
            let env = bytes_for("/.env").ok_or_else(recovery)?;
            if config.is_none() && env.is_none() {
                return Ok(());
            }
            let paths = [
                Path::new(&binding.files[0].logical),
                Path::new(&binding.files[1].logical),
            ];
            if record.operation == "configure" {
                let (Some(config), Some(env)) = (config, env) else {
                    return Err(recovery());
                };
                let config_file = &record.files[0];
                let env_file = &record.files[1];
                adapters::hermes::validate_applied_pair(
                    paths,
                    [config, env],
                    [&config_file.managed, &env_file.managed],
                )
            } else {
                adapters::hermes::validate_undo_pair(paths, [config, env])
            }
            .map_err(|issue| Issue::new(ErrorCode::RecoveryRequired, issue.message))
        }
        "omp" => {
            let [models_path, roles_path] = omp_record_pair(binding)?;
            let models = bytes_by_logical
                .get(models_path)
                .ok_or_else(recovery)?
                .as_deref();
            let roles = bytes_by_logical
                .get(roles_path)
                .ok_or_else(recovery)?
                .as_deref();
            adapters::omp::validate_final_files(models, roles)
                .map_err(|issue| Issue::new(ErrorCode::RecoveryRequired, issue.message))
        }
        _ => {
            let _ = distro;
            Ok(())
        }
    }
}

/// Undo one applied WSL target against an explicit world (explicit per-row
/// Undo or exact restore action; `action_may_start = true`).
pub(crate) fn undo_world(
    context: &crate::setup::paths::TargetContext,
    store: &Store,
    active: &Record,
    policy: UndoPolicy,
    world: &dyn WslWorld,
    _antigravity_env: &adapters::antigravity::GatewayEnv,
) -> Result<Row, Issue> {
    check_wsl_context(context)?;
    let client = context.client.clone();
    let scope = context.scope.clone();
    store.validate_record(context, active)?;
    if !active.is_applied() {
        return Err(recovery());
    }
    let binding = active.wsl.as_ref().ok_or_else(recovery)?;
    let distro = world.distro(&binding.distro.name, true)?;
    if WslDistroRef::new(&distro.name, &distro.registration_guid)? != binding.distro {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The WSL distribution registration changed; nothing was changed.",
        ));
    }
    let conflict_row = |issue: Issue| -> Row {
        if policy == UndoPolicy::ExactOnly {
            Row::new(&client, &scope, RowState::Error).with_error(issue)
        } else {
            let mut row = Row::new(&client, &scope, RowState::Conflict).with_undo(true);
            row.error = Some(issue);
            row
        }
    };
    let changed = || {
        Issue::new(
            ErrorCode::Conflict,
            "The WSL file changed after Alloto wrote it; nothing was changed.",
        )
    };
    let protected_candidates: Vec<_> = binding
        .files
        .iter()
        .map(|bound| (bound.logical.clone(), bound.location()))
        .collect();
    if let Err(issue) =
        check_protected_native_destinations(world, &protected_candidates).and_then(|()| {
            check_collisions(store, world, &distro, &context.key(), &protected_candidates)
        })
    {
        return Ok(conflict_row(issue));
    }
    // A WSL undo proves the distribution's own machine facts before planning
    // any output: Goose's provider folder siblings through the one bounded
    // listing proof, and Antigravity's admin file plus both gateway environment
    // overrides as proven absent booleans. Unknown answers fail closed.
    let goose_before = if active.client_id == "goose" {
        match prove_goose_for_undo(world, &distro, context) {
            Ok(listing) => Some(listing),
            Err(issue) => return Ok(conflict_row(issue)),
        }
    } else {
        None
    };
    if active.client_id == "antigravity"
        && let Err(issue) = prove_antigravity_for_undo(world, &distro)
    {
        return Ok(conflict_row(issue));
    }
    // The distribution-side proof proved both overrides absent, so the
    // effective override set for output safety is the empty one.
    let antigravity_env = adapters::antigravity::GatewayEnv::default();

    // Re-resolve every recorded logical path under the lock and require the
    // exact physical location and parent identities recorded at configure.
    // A retargeted or detached link is refused, never replaced blindly.
    for bound in &binding.files {
        let location = bound.location();
        let fresh = world.resolve(&distro, &bound.logical).map_err(|_| {
            Issue::new(
                ErrorCode::Conflict,
                "A recorded WSL path can no longer be resolved; nothing was changed.",
            )
            .at_path(bound.logical.clone())
        })?;
        if !same_location(&fresh, &location) {
            return Ok(conflict_row(
                Issue::new(
                    ErrorCode::Conflict,
                    "A recorded WSL path now resolves to a different location; nothing was changed.",
                )
                .at_path(bound.logical.clone()),
            ));
        }
        let parents = world.parents(&distro, &location)?;
        if parents != bound.parents {
            return Ok(conflict_row(
                Issue::new(
                    ErrorCode::Conflict,
                    "A recorded WSL parent directory changed; nothing was changed.",
                )
                .at_path(bound.logical.clone()),
            ));
        }
    }

    struct UndoFile {
        logical: String,
        location: WslLocation,
        source: WslStat,
        source_bytes: Vec<u8>,
        source_hash: String,
        restore: Restore,
        active_file: FileRecord,
        active_binding: WslFileBinding,
    }
    let mut buddy_models = adapters::codebuddy::ModelUndo::default();
    let mut planned: Vec<UndoFile> = Vec::new();
    for (file, bound) in active.files.iter().zip(&binding.files) {
        let location = bound.location();
        let current = world.stat(&distro, &location)?;
        let baseline = execute::recorded_baseline(file)?;
        let Some(stat) = current else {
            if policy == UndoPolicy::ExactOnly {
                return Ok(conflict_row(changed().at_path(bound.logical.clone())));
            }
            if file.managed_format == ManagedFormat::Antigravity
                && let Err(issue) = adapters::antigravity::check_undo_output(
                    None,
                    None,
                    &file.managed,
                    &antigravity_env,
                )
            {
                return Ok(conflict_row(at_file(issue, file)));
            }
            // The user removed this file; there is nothing of Alloto's left.
            continue;
        };
        let bytes = world.read(&distro, &location, &stat)?;
        let current_hash = fsops::hash_bytes(&bytes);
        if policy == UndoPolicy::ExactOnly && Some(current_hash) != file.after() {
            return Ok(conflict_row(changed().at_path(bound.logical.clone())));
        }
        let decision = execute::decide_config_restore(
            file,
            &bytes,
            current_hash,
            baseline.as_deref(),
            policy,
            &buddy_models,
        )?;
        let restore = match decision {
            RestoreDecision::Conflict(issue) => return Ok(conflict_row(issue)),
            RestoreDecision::Plan(restore) => restore,
        };
        let output_bytes = match &restore {
            Restore::Exact(bytes) | Restore::Merged(bytes) => Some(bytes.as_slice()),
            Restore::Absent => None,
            Restore::Opaque => return Err(recovery()),
        };
        if file.managed_format == ManagedFormat::Antigravity
            && let Err(issue) = adapters::antigravity::check_undo_output(
                Some(&bytes),
                output_bytes,
                &file.managed,
                &antigravity_env,
            )
        {
            return Ok(conflict_row(at_file(issue, file)));
        }
        if file.managed_format == ManagedFormat::CodeBuddy
            && leaf_name(&file.path) == Some("models.json")
        {
            buddy_models = adapters::codebuddy::ModelUndo::between(&bytes, output_bytes)?;
        }
        planned.push(UndoFile {
            logical: bound.logical.clone(),
            location,
            source: stat,
            source_bytes: bytes,
            source_hash: current_hash.hex(),
            restore,
            active_file: file.clone(),
            active_binding: bound.clone(),
        });
    }

    // Validate the projected pair bytes together before staging either file.
    let mut final_bytes: BTreeMap<&str, Option<&[u8]>> = BTreeMap::new();
    for item in &planned {
        let bytes = match &item.restore {
            Restore::Exact(bytes) | Restore::Merged(bytes) => Some(bytes.as_slice()),
            Restore::Absent => None,
            Restore::Opaque => return Err(recovery()),
        };
        final_bytes.insert(item.logical.as_str(), bytes);
    }
    for bound in &binding.files {
        final_bytes.entry(bound.logical.as_str()).or_insert(None);
    }
    if matches!(active.client_id.as_str(), "hermes-agent" | "omp") {
        match active.client_id.as_str() {
            "hermes-agent" => {
                let paths = [
                    Path::new(&binding.files[0].logical),
                    Path::new(&binding.files[1].logical),
                ];
                let bytes = [
                    final_bytes
                        .get(binding.files[0].logical.as_str())
                        .copied()
                        .flatten(),
                    final_bytes
                        .get(binding.files[1].logical.as_str())
                        .copied()
                        .flatten(),
                ];
                if let Err(issue) = adapters::hermes::validate_undo_pair(paths, bytes) {
                    return Ok(conflict_row(at_file(
                        issue,
                        &binding_file(&binding.files[0]),
                    )));
                }
            }
            "omp" => {
                let [models_path, roles_path] = omp_record_pair(binding)?;
                let models = *final_bytes.get(models_path).ok_or_else(recovery)?;
                let roles = *final_bytes.get(roles_path).ok_or_else(recovery)?;
                if let Err(issue) = adapters::omp::validate_final_files(models, roles) {
                    return Ok(conflict_row(issue));
                }
            }
            _ => return Err(recovery()),
        }
    }

    let mutation_id = new_mutation_id();
    let mut files = Vec::with_capacity(planned.len());
    let mut bindings = Vec::with_capacity(planned.len());
    for (new_index, item) in planned.iter().enumerate() {
        let leaf = leaf_name(&item.location.physical)
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?
            .to_owned();
        let (restore_bytes, after_hash, after_mode) = match &item.restore {
            Restore::Exact(bytes) => {
                let mode = item
                    .active_binding
                    .baseline_mode
                    .filter(|mode| safe_mode(*mode))
                    .unwrap_or(0o600);
                if !world.can_restore_mode(mode) {
                    return Ok(conflict_row(Issue::new(
                        ErrorCode::UnsupportedReplace,
                        "The WSL backend cannot restore the recorded original file mode; nothing was changed.",
                    )));
                }
                (Some(bytes.clone()), Some(hash_hex(bytes)), Some(mode))
            }
            Restore::Merged(bytes) => (Some(bytes.clone()), Some(hash_hex(bytes)), Some(0o600)),
            Restore::Absent => (None, None, None),
            Restore::Opaque => return Err(recovery()),
        };
        let stage = if let Some(bytes) = &restore_bytes {
            let name = stage_name(&mutation_id, new_index, &leaf);
            let stat = world.create_stage(&distro, &item.location, &name)?;
            if !stat.valid() || !owner_only_mode(stat.mode) || stat.mode & 0o777 != 0o600 {
                return Err(Issue::new(
                    ErrorCode::PermissionDenied,
                    "The WSL stage file is not owner-only; nothing was changed.",
                ));
            }
            let path = join_physical(&item.location.physical, &name)
                .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
            let stage = WslObjectRef { path, stat };
            let filled = world.fill_stage(&distro, &stage, bytes)?;
            if filled.id != stage.stat.id || !owner_only_mode(filled.mode) {
                return Err(recovery());
            }
            let stage_loc = world.location(&distro, &stage.path, item.location.backend)?;
            let readback = world.read(&distro, &stage_loc, &filled)?;
            if Some(hash_hex(&readback).as_str()) != after_hash.as_deref() {
                return Err(recovery());
            }
            Some(WslObjectRef {
                path: stage.path,
                stat: filled,
            })
        } else {
            None
        };
        let displaced_path = join_physical(
            &item.location.physical,
            &displaced_name(&mutation_id, new_index, &leaf),
        )
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let displaced_loc = world.location(&distro, &displaced_path, item.location.backend)?;
        if world.stat(&distro, &displaced_loc)?.is_some() {
            return Err(conflict(
                "A retained displaced name already exists beside the WSL file; nothing was changed.",
            ));
        }
        let rollback =
            store.write_rollback(&context.key(), &mutation_id, new_index, &item.source_bytes)?;
        let rollback_identity = fsops::object_identity(&rollback)?.to_json();
        let rollback_id = host_id_for_identity(&rollback_identity)
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        let displaced = WslObjectRef {
            path: displaced_path,
            stat: item.source.clone(),
        };
        bindings.push(WslFileBinding {
            logical: item.logical.clone(),
            physical: item.location.physical.clone(),
            backend: item.location.backend,
            parents: item.active_binding.parents.clone(),
            source: Some(item.source.clone()),
            stage,
            displaced: Some(displaced),
            after: None,
            backup: item.active_binding.backup.clone(),
            rollback_backup: Some(WslBackupRef {
                path: rollback.display().to_string(),
                id: rollback_id,
            }),
            before_hash: item.active_file.before_hash.clone(),
            after_hash,
            rollback_hash: Some(item.source_hash.clone()),
            pre_mode: Some(item.source.mode),
            baseline_mode: item.active_binding.baseline_mode,
            rollback_mode: Some(item.source.mode),
            after_mode,
        });
        files.push(FileRecord {
            path: item.logical.clone(),
            private: item.active_file.private,
            existed: item.active_file.existed,
            backup: item.active_file.backup.clone(),
            before_hash: item.active_file.before_hash.clone(),
            after_hash: bindings.last().and_then(|b| b.after_hash.clone()),
            after_identity: None,
            rollback_existed: true,
            rollback_backup: Some(rollback.display().to_string()),
            rollback_hash: Some(item.source_hash.clone()),
            rollback_identity: None,
            credential: false,
            source_absent: false,
            before_identity: None,
            stage_path: None,
            stage_identity: None,
            restore_stage_path: None,
            restore_stage_identity: None,
            parents: Vec::new(),
            backup_identity: item.active_file.backup_identity.clone(),
            rollback_backup_identity: Some(rollback_identity),
            mode: None,
            baseline_mode: None,
            pre_mode: None,
            rollback_mode: None,
            after_mode: None,
            displacement_parents: Vec::new(),
            managed_format: ManagedFormat::None,
            managed: Vec::new(),
            buddy_ownership: None,
        });
    }

    let mut undo_record = Record {
        schema_version: 2,
        target_key: active.target_key.clone(),
        client_id: active.client_id.clone(),
        scope: active.scope.clone(),
        mutation_id: mutation_id.clone(),
        undo_of: Some(active.mutation_id.clone()),
        operation: "undo".to_owned(),
        status: "pending".to_owned(),
        phase: "staged".to_owned(),
        created_at: now_nanos(),
        rollback_dir: None,
        files,
        opaque: Vec::new(),
        wsl: Some(WslRecordBinding {
            version: 1,
            distro: binding.distro.clone(),
            logical_home: binding.logical_home.clone(),
            files: bindings,
        }),
    };
    if let Err(issue) = store.validate_record(context, &undo_record) {
        cleanup_reserved_stages(world, &distro, &undo_record);
        return Err(issue);
    }
    if let Err(issue) = store.journal_begin(&undo_record) {
        cleanup_reserved_stages(world, &distro, &undo_record);
        return Err(issue);
    }
    // The undo record is journaled as "written" right away because stages
    // were filled before the durable begin line above; mark the phase to keep
    // validation explicit.
    undo_record.phase = "written".to_owned();
    if let Err(issue) = store
        .validate_record(context, &undo_record)
        .and_then(|()| store.journal_begin(&undo_record))
    {
        if cleanup_reserved_stages(world, &distro, &undo_record) {
            let _ = store.journal_abort(&mutation_id, &undo_record.target_key);
        }
        return Err(issue);
    }
    // Revalidate the distribution-side machine facts immediately before the
    // first undo rename. A sibling or override that appeared (or changed)
    // since planning refuses with zero target writes and cleans up stages.
    let recheck = if let Some(expected) = goose_before.as_ref() {
        recheck_goose_for_undo(world, &distro, expected)
    } else if active.client_id == "antigravity" {
        prove_antigravity_for_undo(world, &distro)
    } else {
        Ok(())
    };
    if let Err(issue) = recheck {
        let cleaned = cleanup_reserved_stages(world, &distro, &undo_record);
        let _ = store.journal_abort(&mutation_id, &undo_record.target_key);
        if cleaned {
            return Ok(conflict_row(issue));
        }
        return Err(recovery());
    }
    let mut published = 0usize;
    // As in the native undo: a file that goes away goes last.
    let mut order: Vec<usize> = (0..undo_record.files.len()).collect();
    order.sort_by_key(|index| undo_record.files[*index].after_hash.is_none());
    for index in order {
        match publish_file(world, &distro, &mut undo_record, index) {
            Ok(()) => published += 1,
            Err(issue) => {
                if published == 0
                    && world_proves_source(world, &distro, &undo_record, index)
                    && cleanup_reserved_stages(world, &distro, &undo_record)
                {
                    let _ = store.journal_abort(&mutation_id, &undo_record.target_key);
                    return Err(issue);
                }
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "A WSL undo stopped after a rename; the target is pending recovery.",
                ));
            }
        }
    }
    verify_terminal(world, &distro, &undo_record)?;
    store.archive_wsl_undo(&undo_record)?;
    cleanup_displaced(world, &distro, &undo_record)?;
    store.journal_commit(&mutation_id, &undo_record.target_key)?;
    let mut row = Row::new(&client, &scope, RowState::NotConfigured);
    row.undo_completed = true;
    Ok(row)
}

fn binding_file(bound: &WslFileBinding) -> FileRecord {
    FileRecord {
        path: bound.logical.clone(),
        ..FileRecord::default()
    }
}

/// Recover one pending WSL mutation for this target under an explicit action
/// (`action_may_start = true`). Completes forward when every file is proven
/// forward-compatible, otherwise reverses only proven partial state; anything
/// else stays pending with `RecoveryRequired`.
pub(crate) fn recover_pending_world(
    context: &crate::setup::paths::TargetContext,
    store: &Store,
    world: &dyn WslWorld,
) -> Result<(), Issue> {
    check_wsl_context(context)?;
    let pending: Vec<Record> = store
        .pending_records()?
        .into_iter()
        .filter(|record| record.target_key == context.key() && record.scope.starts_with("wsl:"))
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let distro_name = context
        .scope
        .distro()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let distro = world.distro(distro_name, true)?;
    let distro_ref = WslDistroRef::new(&distro.name, &distro.registration_guid)?;
    for record in pending {
        if !record.scope.ends_with(distro_name) {
            return Err(recovery());
        }
        store.validate_record(context, &record)?;
        let binding = record.wsl.as_ref().ok_or_else(recovery)?;
        if binding.distro != distro_ref {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The WSL distribution registration changed while a change was pending; nothing was changed.",
            ));
        }
        let protected_candidates: Vec<_> = binding
            .files
            .iter()
            .map(|bound| (bound.logical.clone(), bound.location()))
            .collect();
        check_protected_native_destinations(world, &protected_candidates)?;
        check_collisions(store, world, &distro, &context.key(), &protected_candidates)?;
        recover_record(world, &distro, store, context, &record)?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FilePhase {
    /// Target holds exactly our published stage object with the recorded
    /// bytes and final (or repairable owner-only) mode.
    Published,
    /// Nothing has been renamed yet; the stage is exact and filled.
    PrePublish,
    /// The source was displaced but the stage has not been renamed yet.
    MidRename,
    /// Target holds our stage object, but only reversing is safe.
    ReversiblePublished,
    Unknown,
}

struct Observed {
    location: WslLocation,
    target: Option<WslStat>,
    displaced: Option<WslStat>,
    displaced_loc: Option<WslLocation>,
    stage: Option<WslStat>,
    stage_loc: Option<WslLocation>,
}

fn observe(world: &dyn WslWorld, distro: &WslDistro, bound: &WslFileBinding) -> Option<Observed> {
    let location = bound.location();
    let fresh = world.resolve(distro, &bound.logical).ok()?;
    if !same_location(&fresh, &location) {
        return None;
    }
    let parents = world.parents(distro, &location).ok()?;
    if parents != bound.parents {
        return None;
    }
    let target = world.stat(distro, &location).ok()?;
    let (displaced_loc, displaced) = match &bound.displaced {
        Some(displaced) => {
            let loc = world
                .location(distro, &displaced.path, bound.backend)
                .ok()?;
            let stat = world.stat(distro, &loc).ok()?;
            (Some(loc), stat)
        }
        None => (None, None),
    };
    let (stage_loc, stage) = match &bound.stage {
        Some(stage) => {
            let loc = world.location(distro, &stage.path, bound.backend).ok()?;
            (Some(loc.clone()), world.stat(distro, &loc).ok()?)
        }
        None => (None, None),
    };
    Some(Observed {
        location,
        target,
        displaced,
        displaced_loc,
        stage,
        stage_loc,
    })
}

fn stage_exact_filled(
    world: &dyn WslWorld,
    distro: &WslDistro,
    bound: &WslFileBinding,
    obs: &Observed,
) -> bool {
    let (Some(stage), Some(stat), Some(loc), Some(expected)) =
        (&bound.stage, &obs.stage, &obs.stage_loc, &bound.after_hash)
    else {
        return false;
    };
    if stat != &stage.stat {
        return false;
    }
    world
        .read(distro, loc, stat)
        .ok()
        .is_some_and(|bytes| hash_hex(&bytes) == *expected)
}

/// Whether the displaced original is present with its exact recorded identity
/// and still hashes to the journaled source bytes.
fn displaced_exact_original(
    world: &dyn WslWorld,
    distro: &WslDistro,
    bound: &WslFileBinding,
    obs: &Observed,
) -> bool {
    let (Some(displaced), Some(stat), Some(loc)) =
        (&bound.displaced, &obs.displaced, &obs.displaced_loc)
    else {
        return false;
    };
    stat == &displaced.stat
        && object_has_hash(
            world,
            distro,
            loc,
            &displaced.stat,
            bound.rollback_hash.as_deref(),
        )
}

fn displaced_matches_or_cleaned(
    world: &dyn WslWorld,
    distro: &WslDistro,
    bound: &WslFileBinding,
    obs: &Observed,
) -> bool {
    match (&bound.displaced, &obs.displaced) {
        (None, None) => true,
        (Some(_), Some(_)) => displaced_exact_original(world, distro, bound, obs),
        (Some(_), None) => true,
        _ => false,
    }
}

fn classify_file(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &Record,
    index: usize,
) -> FilePhase {
    let Some(bound) = record.wsl.as_ref().and_then(|wsl| wsl.files.get(index)) else {
        return FilePhase::Unknown;
    };
    let Some(obs) = observe(world, distro, bound) else {
        return FilePhase::Unknown;
    };
    let stage_id = bound.stage.as_ref().map(|stage| stage.stat.id.as_str());
    // Terminal published state (including a pending journal record whose
    // `after` was never written yet).
    if let (Some(stat), Some(expected), Some(stage_id)) = (&obs.target, &bound.after_hash, stage_id)
        && stat.id == stage_id
        && displaced_matches_or_cleaned(world, distro, bound, &obs)
    {
        let owner_tight = owner_only_mode(stat.mode);
        let mode_ok = Some(stat.mode) == bound.after_mode && safe_mode(stat.mode);
        let repairable =
            record.operation == "configure" && owner_tight && bound.after_mode == Some(0o600);
        let content_ok = world
            .read(distro, &obs.location, stat)
            .ok()
            .is_some_and(|bytes| hash_hex(&bytes) == *expected);
        if content_ok && (mode_ok || repairable) {
            return FilePhase::Published;
        }
        if content_ok {
            // A mode other than the planned one: reversing our exact object is
            // the only safe option.
            return FilePhase::ReversiblePublished;
        }
    }
    // Undo of a file Alloto created left the target absent.
    if record.operation == "undo"
        && bound.after_hash.is_none()
        && bound.after.is_none()
        && bound.stage.is_none()
        && obs.target.is_none()
        && displaced_matches_or_cleaned(world, distro, bound, &obs)
    {
        return FilePhase::Published;
    }
    let target_is_source = match &bound.source {
        Some(stat) => {
            obs.target.as_ref() == Some(stat)
                && world
                    .read(distro, &obs.location, stat)
                    .ok()
                    .is_some_and(|bytes| {
                        bound
                            .rollback_hash
                            .as_deref()
                            .is_some_and(|expected| hash_hex(&bytes) == expected)
                    })
        }
        None => obs.target.is_none(),
    };
    let displaced_absent = obs.displaced.is_none();
    if target_is_source
        && displaced_absent
        && match (&bound.stage, &obs.stage) {
            (None, None) => bound.after_hash.is_none(),
            (Some(_), Some(_)) => stage_exact_filled(world, distro, bound, &obs),
            _ => false,
        }
    {
        return FilePhase::PrePublish;
    }
    // Crash between the displace rename and the stage rename: target absent,
    // the source is retained under the displaced name and the stage is exact.
    if obs.target.is_none()
        && bound.source.is_some()
        && displaced_exact_original(world, distro, bound, &obs)
        && stage_exact_filled(world, distro, bound, &obs)
    {
        return FilePhase::MidRename;
    }
    // Reversible published: target still holds our exact stage object and the
    // source is retained (or there was no source), but forward is not allowed.
    if let (Some(stat), Some(stage_id), Some(expected)) = (&obs.target, stage_id, &bound.after_hash)
        && stat.id == stage_id
        && world
            .read(distro, &obs.location, stat)
            .ok()
            .is_some_and(|bytes| hash_hex(&bytes) == *expected)
        && match &bound.displaced {
            Some(_) => displaced_exact_original(world, distro, bound, &obs),
            None => bound.source.is_none() && obs.displaced.is_none(),
        }
    {
        return FilePhase::ReversiblePublished;
    }
    // Undo of a newly created file: target absent and source displaced (or
    // already cleaned), nothing staged.
    if record.operation == "undo"
        && bound.after_hash.is_none()
        && bound.after.is_none()
        && bound.stage.is_none()
        && obs.target.is_none()
        && displaced_exact_original(world, distro, bound, &obs)
    {
        return FilePhase::ReversiblePublished;
    }
    FilePhase::Unknown
}

fn complete_published(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &mut Record,
    index: usize,
    obs: &Observed,
) -> Result<(), Issue> {
    let bound = record
        .wsl
        .as_ref()
        .and_then(|wsl| wsl.files.get(index))
        .cloned()
        .ok_or_else(recovery)?;
    let stat = obs.target.clone().ok_or_else(recovery)?;
    let after_mode = bound.after_mode.ok_or_else(recovery)?;
    if !object_has_hash(
        world,
        distro,
        &obs.location,
        &stat,
        bound.after_hash.as_deref(),
    ) {
        return Err(recovery());
    }
    let final_stat = if record.operation == "configure" {
        world.chmod_owner_only(distro, &obs.location, &stat)?
    } else {
        world.chmod_mode(distro, &obs.location, &stat, after_mode)?
    };
    if final_stat.id != stat.id || final_stat.mode != after_mode || !safe_mode(final_stat.mode) {
        return Err(recovery());
    }
    if record.operation == "configure" && !owner_only_mode(final_stat.mode) {
        return Err(recovery());
    }
    record
        .wsl
        .as_mut()
        .and_then(|wsl| wsl.files.get_mut(index))
        .ok_or_else(recovery)?
        .after = Some(final_stat);
    Ok(())
}

fn complete_mid_rename(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &mut Record,
    index: usize,
) -> Result<(), Issue> {
    let bound = record
        .wsl
        .as_ref()
        .and_then(|wsl| wsl.files.get(index))
        .cloned()
        .ok_or_else(recovery)?;
    let Some(obs) = observe(world, distro, &bound) else {
        return Err(recovery());
    };
    if observe(world, distro, &bound).is_none() {
        return Err(recovery());
    }
    let stage = bound.stage.as_ref().ok_or_else(recovery)?;
    let stage_loc = obs.stage_loc.as_ref().ok_or_else(recovery)?;
    if obs.target.is_some()
        || !displaced_exact_original(world, distro, &bound, &obs)
        || !stage_exact_filled(world, distro, &bound, &obs)
    {
        return Err(recovery());
    }
    world.rename_no_replace(distro, stage_loc, &obs.location, &stage.stat)?;
    let published = world.stat(distro, &obs.location)?.ok_or_else(recovery)?;
    if published.id != stage.stat.id {
        return Err(recovery());
    }
    world.sync_parent(distro, &obs.location)?;
    let after_mode = bound.after_mode.ok_or_else(recovery)?;
    let final_stat = if record.operation == "configure" {
        world.chmod_owner_only(distro, &obs.location, &published)?
    } else {
        world.chmod_mode(distro, &obs.location, &published, after_mode)?
    };
    if final_stat.id != stage.stat.id
        || final_stat.mode != after_mode
        || !safe_mode(final_stat.mode)
        || (record.operation == "configure" && !owner_only_mode(final_stat.mode))
    {
        return Err(recovery());
    }
    if !object_has_hash(
        world,
        distro,
        &obs.location,
        &final_stat,
        bound.after_hash.as_deref(),
    ) {
        return Err(recovery());
    }
    world.sync_parent(distro, &obs.location)?;
    record
        .wsl
        .as_mut()
        .and_then(|wsl| wsl.files.get_mut(index))
        .ok_or_else(recovery)?
        .after = Some(final_stat);
    Ok(())
}

fn reverse_record(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &Record,
    phases: &[FilePhase],
) -> Result<(), Issue> {
    let binding = record.wsl.as_ref().ok_or_else(recovery)?;
    for (index, bound) in binding.files.iter().enumerate() {
        let location = bound.location();
        let target = world.stat(distro, &location)?;
        if matches!(
            phases[index],
            FilePhase::ReversiblePublished | FilePhase::Published
        ) {
            match &target {
                Some(stat) => {
                    let stage_id = bound.stage.as_ref().map(|stage| stage.stat.id.as_str());
                    if stage_id == Some(stat.id.as_str()) {
                        if !object_has_hash(
                            world,
                            distro,
                            &location,
                            stat,
                            bound.after_hash.as_deref(),
                        ) {
                            return Err(recovery());
                        }
                        world.remove_if_match(distro, &location, stat)?;
                        if world.stat(distro, &location)?.is_some() {
                            return Err(recovery());
                        }
                    } else if obs_target_is_source(world, distro, bound, &location, stat) {
                        // Already at the pre-transaction source; nothing to remove.
                    } else if !(record.operation == "undo"
                        && bound.after_hash.is_none()
                        && bound.stage.is_none())
                    {
                        return Err(recovery());
                    }
                }
                None => {
                    if record.operation != "undo"
                        && !(phases[index] == FilePhase::MidRename
                            || bound.displaced.as_ref().is_some_and(|displaced| {
                                world
                                    .location(distro, &displaced.path, bound.backend)
                                    .ok()
                                    .is_some_and(|loc| {
                                        world.stat(distro, &loc).ok().flatten().as_ref()
                                            == Some(&displaced.stat)
                                            && object_has_hash(
                                                world,
                                                distro,
                                                &loc,
                                                &displaced.stat,
                                                bound.rollback_hash.as_deref(),
                                            )
                                    })
                            }))
                    {
                        return Err(recovery());
                    }
                }
            }
        }
        if phases[index] == FilePhase::MidRename && world.stat(distro, &location)?.is_some() {
            return Err(recovery());
        }
        if let Some(displaced) = &bound.displaced {
            let displaced_loc = world.location(distro, &displaced.path, bound.backend)?;
            match world.stat(distro, &displaced_loc)? {
                Some(stat) if stat == displaced.stat => {
                    // Preserve a changed displaced original: only exact source
                    // bytes may be renamed back, and only onto a free name.
                    if !object_has_hash(
                        world,
                        distro,
                        &displaced_loc,
                        &displaced.stat,
                        bound.rollback_hash.as_deref(),
                    ) || world.stat(distro, &location)?.is_some()
                    {
                        return Err(recovery());
                    }
                    world.rename_no_replace(distro, &displaced_loc, &location, &displaced.stat)?;
                    let restored = world.stat(distro, &location)?;
                    if restored != bound.source
                        || !match &restored {
                            Some(stat) => {
                                world
                                    .read(distro, &location, stat)
                                    .ok()
                                    .is_some_and(|bytes| {
                                        bound
                                            .rollback_hash
                                            .as_deref()
                                            .is_some_and(|expected| hash_hex(&bytes) == expected)
                                    })
                            }
                            None => false,
                        }
                    {
                        return Err(recovery());
                    }
                }
                Some(_) => return Err(recovery()),
                None => {
                    if phases[index] == FilePhase::MidRename {
                        return Err(recovery());
                    }
                }
            }
        }
        if let Some(stage) = &bound.stage {
            let stage_loc = world.location(distro, &stage.path, bound.backend)?;
            match world.stat(distro, &stage_loc)? {
                Some(stat) if stat == stage.stat => {
                    if !object_has_hash(
                        world,
                        distro,
                        &stage_loc,
                        &stage.stat,
                        bound.after_hash.as_deref(),
                    ) {
                        return Err(recovery());
                    }
                    world.remove_if_match(distro, &stage_loc, &stage.stat)?;
                }
                Some(_) => return Err(recovery()),
                None => {}
            }
        }
        let final_target = world.stat(distro, &location)?;
        if final_target != bound.source {
            return Err(recovery());
        }
        if let (Some(stat), Some(expected)) = (&final_target, &bound.rollback_hash)
            && !world
                .read(distro, &location, stat)
                .ok()
                .is_some_and(|bytes| hash_hex(&bytes) == *expected)
        {
            return Err(recovery());
        }
    }
    Ok(())
}

fn obs_target_is_source(
    world: &dyn WslWorld,
    distro: &WslDistro,
    bound: &WslFileBinding,
    location: &WslLocation,
    stat: &WslStat,
) -> bool {
    if bound.source.as_ref() != Some(stat) {
        return false;
    }
    bound.rollback_hash.as_deref().is_some_and(|expected| {
        world
            .read(distro, location, stat)
            .ok()
            .is_some_and(|bytes| hash_hex(&bytes) == expected)
    })
}

/// Whether a file classified as fully Published can still be reversed safely:
/// its source is retained beside it (or it had no source), the target is our
/// exact stage object with the recorded bytes, and no earlier cleanup removed
/// the displaced original.
fn reverse_safe(world: &dyn WslWorld, distro: &WslDistro, bound: &WslFileBinding) -> bool {
    let Some(obs) = observe(world, distro, bound) else {
        return false;
    };
    if bound.displaced.is_some() && !displaced_exact_original(world, distro, bound, &obs) {
        return false;
    }
    match (&obs.target, bound.after_hash.as_deref()) {
        (Some(stat), Some(expected)) => {
            bound
                .stage
                .as_ref()
                .is_some_and(|stage| stat.id == stage.stat.id)
                && world
                    .read(distro, &obs.location, stat)
                    .ok()
                    .is_some_and(|bytes| hash_hex(&bytes) == expected)
        }
        (None, None) => record_undo_absent_shape(bound),
        _ => false,
    }
}

fn record_undo_absent_shape(bound: &WslFileBinding) -> bool {
    bound.after_hash.is_none() && bound.stage.is_none()
}

/// Validate the bytes a pending omp record will hold after forward completion
/// before recovery renames or chmods anything. Paths come from the originally
/// recorded binding (already identity and logical-directory validated); bytes
/// come from the exact staged or published objects through the WSL world.
fn validate_recovery_pair(
    world: &dyn WslWorld,
    distro: &WslDistro,
    record: &Record,
    phases: &[FilePhase],
) -> Result<(), Issue> {
    if record.client_id != "omp" {
        return Ok(());
    }
    let binding = record.wsl.as_ref().ok_or_else(recovery)?;
    let [models_path, roles_path] = omp_record_pair(binding)?;
    let mut projected: BTreeMap<&str, Option<Vec<u8>>> = BTreeMap::new();
    for (index, bound) in binding.files.iter().enumerate() {
        if bound.logical != models_path && bound.logical != roles_path {
            return Err(recovery());
        }
        let phase = phases.get(index).copied().ok_or_else(recovery)?;
        let obs = observe(world, distro, bound).ok_or_else(recovery)?;
        let bytes = match phase {
            FilePhase::Published => match (&bound.after_hash, &obs.target) {
                (Some(expected), Some(stat)) => {
                    let bytes = world.read(distro, &obs.location, stat)?;
                    if hash_hex(&bytes) != *expected {
                        return Err(recovery());
                    }
                    Some(bytes)
                }
                (None, None) => None,
                _ => return Err(recovery()),
            },
            FilePhase::PrePublish | FilePhase::MidRename => {
                match (&bound.after_hash, &bound.stage, &obs.stage, &obs.stage_loc) {
                    (Some(expected), Some(stage), Some(stat), Some(location))
                        if stat == &stage.stat =>
                    {
                        let bytes = world.read(distro, location, stat)?;
                        if hash_hex(&bytes) != *expected {
                            return Err(recovery());
                        }
                        Some(bytes)
                    }
                    (None, None, None, _) => None,
                    _ => return Err(recovery()),
                }
            }
            _ => return Err(recovery()),
        };
        projected.insert(bound.logical.as_str(), bytes);
    }
    let models = projected.get(models_path).ok_or_else(recovery)?.as_deref();
    let roles = projected.get(roles_path).ok_or_else(recovery)?.as_deref();
    adapters::omp::validate_final_files(models, roles).map_err(|_| recovery())
}

fn recover_record(
    world: &dyn WslWorld,
    distro: &WslDistro,
    store: &Store,
    context: &crate::setup::paths::TargetContext,
    record: &Record,
) -> Result<(), Issue> {
    if record.client_id == "omp" {
        let binding = record.wsl.as_ref().ok_or_else(recovery)?;
        omp_record_pair(binding)?;
    }
    let count = record.files.len();
    let phases: Vec<FilePhase> = (0..count)
        .map(|index| classify_file(world, distro, record, index))
        .collect();
    let all_forward = phases.iter().all(|phase| {
        matches!(
            phase,
            FilePhase::Published | FilePhase::PrePublish | FilePhase::MidRename
        )
    });
    if all_forward {
        validate_recovery_pair(world, distro, record, &phases)?;
    }
    let reverse_allowed = |phases: &[FilePhase], record: &Record| -> bool {
        let Some(binding) = &record.wsl else {
            return false;
        };
        phases.iter().enumerate().all(|(index, phase)| match phase {
            FilePhase::PrePublish | FilePhase::MidRename | FilePhase::ReversiblePublished => true,
            FilePhase::Published => binding
                .files
                .get(index)
                .is_some_and(|bound| reverse_safe(world, distro, bound)),
            FilePhase::Unknown => false,
        })
    };
    let all_reverse = reverse_allowed(&phases, record);
    if !all_forward && !all_reverse {
        return Err(recovery());
    }
    if all_forward {
        // Completing a pending publication is still a publication: re-prove
        // the distribution-side protective facts before any forward rename.
        match record.client_id.as_str() {
            "goose" => {
                prove_goose_for_undo(world, distro, context)?;
            }
            "antigravity" => {
                prove_antigravity_for_undo(world, distro)?;
            }
            _ => {}
        }
    }
    let mut record = record.clone();
    if all_forward {
        let attempt = (|| -> Result<(), Issue> {
            for (index, phase) in phases.iter().enumerate() {
                match phase {
                    FilePhase::PrePublish => publish_file(world, distro, &mut record, index)?,
                    FilePhase::MidRename => complete_mid_rename(world, distro, &mut record, index)?,
                    FilePhase::Published => {
                        let bound = record
                            .wsl
                            .as_ref()
                            .and_then(|wsl| wsl.files.get(index))
                            .cloned()
                            .ok_or_else(recovery)?;
                        if bound.after.is_none() {
                            let obs = observe(world, distro, &bound).ok_or_else(recovery)?;
                            complete_published(world, distro, &mut record, index, &obs)?;
                        }
                    }
                    _ => return Err(recovery()),
                }
            }
            verify_terminal(world, distro, &record)?;
            if record.operation == "configure" {
                let mut applied = record.clone();
                applied.status = "applied".to_owned();
                applied.phase = "applied".to_owned();
                store.validate_record(context, &applied)?;
                store.save_record(&applied)?;
                verify_terminal(world, distro, &applied)?;
            } else {
                store.archive_wsl_undo(&record)?;
            }
            Ok(())
        })();
        if attempt.is_ok() {
            // After terminal publication and record save/archive, a refused
            // cleanup is not authority to reverse or abort the journal.
            cleanup_displaced(world, distro, &record)?;
            store.journal_commit(&record.mutation_id, &record.target_key)?;
            return Ok(());
        }
        // Forward repair failed; fall through to reverse only when every file
        // is still provably reversible after the failure.
    }
    let phases_now: Vec<FilePhase> = (0..count)
        .map(|index| classify_file(world, distro, &record, index))
        .collect();
    if !reverse_allowed(&phases_now, &record) {
        return Err(recovery());
    }
    reverse_record(world, distro, &record, &phases_now)?;
    store.journal_abort(&record.mutation_id, &record.target_key)?;
    Ok(())
}

/// Exact selected restore for one explicit WSL backup reference. Refuses a
/// pending mutation rather than recovering or guessing, and restores only the
/// named current applied generation.
pub(crate) fn restore_world(
    context: &crate::setup::paths::TargetContext,
    store: &Store,
    mutation_id: &str,
    world: &dyn WslWorld,
    antigravity_env: &adapters::antigravity::GatewayEnv,
) -> Result<Row, Issue> {
    if !store.pending_records()?.is_empty()
        && store
            .pending_records()?
            .iter()
            .any(|record| record.target_key == context.key())
    {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "An unfinished change still owns this WSL target; nothing was changed.",
        ));
    }
    let active = store.load_record(&context.key())?.ok_or_else(|| {
        conflict("The selected WSL backup is no longer current; nothing was changed.")
    })?;
    if active.mutation_id != mutation_id || !active.is_applied() {
        return Err(conflict(
            "The selected WSL backup is no longer current; nothing was changed.",
        ));
    }
    store.validate_record(context, &active)?;
    if !store.verify_eligible_baseline(&active)? {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The retained WSL backup no longer matches its record; nothing was changed.",
        ));
    }
    undo_world(
        context,
        store,
        &active,
        UndoPolicy::ExactOnly,
        world,
        antigravity_env,
    )
}

/// Status rows for WSL targets derived only from the private state directory:
/// no distribution is started and no WSL file is read. Pending or unprovable
/// records are shown as `RecoveryRequired`; applied proven records are shown
/// as configured with Undo available. Installed-and-not-configured WSL rows
/// come from the last-seen probe cache, which this engine does not own.
pub(crate) fn status_rows(state_root: &Path) -> Vec<Row> {
    let store = Store::new(state_root);
    let Ok((records, _issues)) = store.list_records_collected() else {
        return Vec::new();
    };
    let pending = store.pending_target_keys().unwrap_or_default();
    let pending_records = store.pending_records().unwrap_or_default();
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for record in records.into_iter().filter(|record| record.wsl.is_some()) {
        seen.insert(record.target_key.clone());
        let Some(client) = crate::setup::types::ClientId::parse(&record.client_id).ok() else {
            continue;
        };
        let Ok(scope) = Scope::wsl(
            record
                .scope
                .strip_prefix("wsl:")
                .unwrap_or_default()
                .to_owned(),
        ) else {
            continue;
        };
        if pending.contains(&record.target_key) || !record.is_applied() {
            let mut row = Row::new(&client, &scope, RowState::RecoveryRequired);
            row.error = Some(recovery());
            rows.push(row);
            continue;
        }
        let Ok(context) = super::offline_context(&record, state_root) else {
            continue;
        };
        if store.validate_record(&context, &record).is_err()
            || !store.verify_eligible_baseline(&record).unwrap_or(false)
        {
            let mut row = Row::new(&client, &scope, RowState::RecoveryRequired);
            row.error = Some(recovery());
            rows.push(row);
            continue;
        }
        let mut row = Row::new(&client, &scope, RowState::Configured).with_undo(true);
        if let Some(action) = adapters::default_action(&context) {
            row = row.with_action(action);
        }
        rows.push(row);
    }
    // A pending WSL mutation with no active target record still owns its row:
    // show RecoveryRequired without starting or reading the distribution.
    for record in pending_records.into_iter().filter(|record| {
        record.wsl.is_some()
            && record.scope.starts_with("wsl:")
            && !seen.contains(&record.target_key)
    }) {
        let Ok(client) = crate::setup::types::ClientId::parse(&record.client_id) else {
            continue;
        };
        let Ok(scope) = Scope::wsl(
            record
                .scope
                .strip_prefix("wsl:")
                .unwrap_or_default()
                .to_owned(),
        ) else {
            continue;
        };
        let mut row = Row::new(&client, &scope, RowState::RecoveryRequired);
        row.error = Some(recovery());
        rows.push(row);
    }
    rows.sort_by(|left, right| {
        left.client_id
            .cmp(&right.client_id)
            .then_with(|| left.scope.cmp(&right.scope))
    });
    rows
}

/// Unused placeholder to keep the import surface explicit in non-test builds.
#[allow(dead_code)]
fn _unused_types(_: ManagedFormat) {}
