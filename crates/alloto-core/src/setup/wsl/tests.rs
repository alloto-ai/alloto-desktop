use super::synthetic::SyntheticWorld;
use super::*;
use crate::setup::adapters::{self, Wire};
use crate::setup::execute::{self, UndoPolicy, test_tempdir};
use crate::setup::fsops;
use crate::setup::lock::SetupLock;
use crate::setup::paths::read_view::WorldReads;
use crate::setup::paths::{Platform, TargetContext};
use crate::setup::store::{FileRecord, Record, Store};
use crate::setup::types::{
    ApiKey, Catalog, ClientId, Endpoint, ErrorCode, IssueReason, Model, Row, RowState, Scope,
    Selection, Target,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const UBUNTU_GUID: &str = "12345678-1234-5678-9abc-123456789abc";
const DEBIAN_GUID: &str = "abcdef01-2345-6789-abcd-ef0123456789";
const HOME: &str = "/home/alloto-wsl-fixture";
const HOME2: &str = "/home/{{USERNAME_cogjvfbj2v4rr4qfbe4ibrturi}}";

fn recovery() -> Issue {
    Issue::code(ErrorCode::RecoveryRequired)
}

struct Fixture {
    _temp: tempfile::TempDir,
    world: SyntheticWorld,
    state: PathBuf,
}

fn fixture() -> Fixture {
    let temp = test_tempdir();
    let world = SyntheticWorld::new(temp.path());
    world.add_distro("Ubuntu", UBUNTU_GUID, HOME, false);
    let state = temp.path().join("state");
    Fixture {
        _temp: temp,
        world,
        state,
    }
}

fn wsl_context(world: &SyntheticWorld, distro: &str, client: &str, state: &Path) -> TargetContext {
    TargetContext {
        client: ClientId::parse(client).expect("client"),
        scope: Scope::wsl(distro).expect("scope"),
        home: world.view_home(distro),
        state_root: state.to_path_buf(),
        platform: Platform::Linux,
        dirs: BTreeMap::new(),
        hosted: false,
    }
}

fn key() -> ApiKey {
    ApiKey::parse("sk-wsl-synthetic-secret-123").expect("key")
}

fn catalog(key: &ApiKey) -> Catalog {
    Catalog::new(
        vec![Model {
            id: "claude-sonnet-4-5".to_owned(),
            name: None,
        }],
        Endpoint::production(),
        key,
    )
}

fn plan_for(
    context: &TargetContext,
    key: &ApiKey,
    catalog: &Catalog,
    existing: Option<&Record>,
) -> Result<adapters::Plan, Issue> {
    let wire = Wire {
        key,
        endpoint: catalog.endpoint(),
        models: catalog.models(),
        menu: None,
    };
    adapters::plan_with_record(context, &wire, existing)
}

fn configure(
    world: &SyntheticWorld,
    context: &TargetContext,
    state: &Path,
    key: &ApiKey,
    catalog: &Catalog,
    existing: Option<&Record>,
) -> Result<Record, Issue> {
    let store = Store::new(state);
    let plan = plan_for(context, key, catalog, existing)?;
    let _lock = SetupLock::acquire(state, Vec::<PathBuf>::new())?;
    super::configure_world(context, &store, plan, existing, world)
}

fn wire_for<'a>(key: &'a ApiKey, catalog: &'a Catalog) -> Wire<'a> {
    Wire {
        key,
        endpoint: catalog.endpoint(),
        models: catalog.models(),
        menu: None,
    }
}

/// Plan against one explicit world through the operation-scoped read view and
/// recorded proof, then run the checked transaction with that recorder.
fn configure_with_view(
    world: &SyntheticWorld,
    context: &TargetContext,
    state: &Path,
    key: &ApiKey,
    catalog: &Catalog,
    existing: Option<&Record>,
) -> Result<Record, Issue> {
    let distro = world.distro("Ubuntu", true)?;
    let reads = WorldReads::new(world, &distro);
    let recorded = super::RecordingReads::new(&reads);
    let plan = adapters::plan_with_view(context, &wire_for(key, catalog), existing, &recorded)?;
    let store = Store::new(state);
    let _lock = SetupLock::acquire(state, Vec::<PathBuf>::new())?;
    super::configure_world_checked(context, &store, plan, existing, world, Some(&recorded))
}

fn plan_with_view_reads(
    world: &SyntheticWorld,
    context: &TargetContext,
    key: &ApiKey,
    catalog: &Catalog,
    existing: Option<&Record>,
) -> Result<adapters::Plan, Issue> {
    let distro = world.distro("Ubuntu", true)?;
    let reads = WorldReads::new(world, &distro);
    let recorded = super::RecordingReads::new(&reads);
    adapters::plan_with_view(context, &wire_for(key, catalog), existing, &recorded)
}

fn undo(
    world: &SyntheticWorld,
    context: &TargetContext,
    state: &Path,
    policy: UndoPolicy,
) -> Result<Row, Issue> {
    let store = Store::new(state);
    let _lock = SetupLock::acquire(state, Vec::<PathBuf>::new())?;
    super::recover_pending_world(context, &store, world)?;
    let active = store.load_record(&context.key())?.ok_or_else(recovery)?;
    super::undo_world(
        context,
        &store,
        &active,
        policy,
        world,
        &adapters::antigravity::GatewayEnv::default(),
    )
}

fn alloto_leftovers(directory: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".alloto-wsl-"))
        .collect()
}

fn claude_logical() -> String {
    format!("{HOME}/.claude/settings.json")
}

fn pi_logicals() -> [String; 2] {
    [
        format!("{HOME}/.pi/agent/models.json"),
        format!("{HOME}/.pi/agent/settings.json"),
    ]
}

fn omp_alternate_logicals() -> [String; 2] {
    [
        format!("{HOME}/.omp/agent/models.yaml"),
        format!("{HOME}/.omp/agent/config.yaml"),
    ]
}

#[test]
fn wsl_scope_matrix_is_closed_and_keeps_native_policy() {
    for client in CLIENTS {
        assert!(supports_client(client), "{client}");
    }
    for excluded in [
        "claude-desktop",
        crate::setup::DSH_CLIENT_ID,
        "workbuddy",
        "zed",
        "cursor",
        "cline",
        "qoder",
    ] {
        assert!(
            !supports_client(excluded),
            "{excluded} must not be in WSL scope"
        );
        let error = crate::setup::supported(
            &Target::wsl(excluded, "Ubuntu").expect("scope validates first"),
        )
        .expect_err("excluded WSL client");
        assert_eq!(error.code, ErrorCode::InvalidConfig, "{excluded}");
    }
    for client in adapters::IMPLEMENTED {
        assert!(
            crate::setup::supported(&Target::native(client).expect("native")).is_ok(),
            "native {client} unchanged"
        );
    }
    assert!(
        crate::setup::supported(&Target::native("cursor").expect("native")).is_err(),
        "native unsupported client unchanged"
    );
    assert!(matches!(
        crate::setup::supported(&Target::wsl("claude-code", "Ubuntu").expect("valid")),
        Ok(())
    ));
    assert!(Target::wsl("claude-code", "bad/name").is_err());
    assert!(Target::wsl("claude-code", "-start").is_err());
    assert!(antigravity_logical_allowed(
        "/home/x/.gemini/config/config.json"
    ));
    assert!(!antigravity_logical_allowed(
        "/home/x/.antigravity/settings.json"
    ));
    assert!(Scope::wsl("Bad Name").is_err());
    assert!(Scope::wsl("Ubuntu-22.04").is_ok());
}

#[test]
fn unpaired_production_world_refuses_the_logical_leaf_through_the_world_trait() {
    // Cross-check through the WslWorld trait wrapper rather than the inherent
    // transport helper: an unpaired production world refuses the explicit
    // logical leaf on every platform and never answers from a host spelling.
    // The trait delegation in `impl WslWorld for WindowsWslWorld` must call
    // the transport's verified leaf probe for this to answer a paired world.
    let world = WindowsWslWorld::new();
    let distro = WslDistro {
        name: "Ubuntu".to_owned(),
        registration_guid: UBUNTU_GUID.to_owned(),
        home: HOME.to_owned(),
    };
    let leaf = format!("{HOME}/.openclaw/openclaw.json");
    for result in [
        WslWorld::probe_logical_leaf(&world, &distro, &leaf),
        WslWorld::probe_logical_leaf(&world, &distro, "/etc/openclaw/openclaw.json"),
        WslWorld::probe_logical_leaf(&world, &distro, "relative/openclaw.json"),
    ] {
        let error = result.expect_err("unpaired world must refuse the logical leaf");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
    }
}

#[test]
fn configure_binds_identity_and_undo_restores_exact_bytes() {
    let f = fixture();
    let original = b"{\"env\":{\"FOO\":\"bar\"},\"keep\":true}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);

    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    assert!(f.world.is_running("Ubuntu"));
    assert_eq!(f.world.started(), vec!["Ubuntu".to_owned()]);
    assert!(active.is_applied());
    let binding = active.wsl.as_ref().expect("wsl binding");
    assert_eq!(binding.version, 1);
    assert_eq!(binding.distro.name, "Ubuntu");
    assert_eq!(binding.distro.registration_guid, UBUNTU_GUID);
    assert_eq!(binding.logical_home, HOME);
    let bound = &binding.files[0];
    assert_eq!(bound.logical, claude_logical());
    assert_eq!(
        bound.physical,
        r"\\wsl.localhost\Ubuntu\home\alloto-wsl-fixture\.claude\settings.json"
    );
    assert_eq!(bound.backend, WslBackendKind::WslShare);
    assert!(!bound.parents.is_empty());
    assert!(bound.parents.iter().all(WslDirId::valid));
    assert!(bound.source.is_some());
    assert!(bound.stage.is_some());
    assert_eq!(
        bound.displaced.as_ref().map(|d| &d.stat),
        bound.source.as_ref()
    );
    assert!(bound.after.is_some());
    assert_eq!(bound.after.as_ref().map(|a| a.mode), Some(0o600));
    assert!(bound.backup.is_some());
    assert_eq!(bound.before_hash, Some(fsops::hash_bytes(&original).hex()));
    assert_eq!(
        bound.after_hash,
        Some(fsops::hash_bytes(&f.world.read_file("Ubuntu", &claude_logical()).unwrap()).hex())
    );
    let applied_bytes = f.world.read_file("Ubuntu", &claude_logical()).unwrap();
    assert!(String::from_utf8_lossy(&applied_bytes).contains("api.alloto.ai"));
    assert_ne!(applied_bytes, original);
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());

    // The key never reaches the record or the journal.
    let record_json = serde_json::to_string(&active).unwrap();
    assert!(!record_json.contains("sk-wsl-synthetic-secret-123"));
    let journal = std::fs::read_to_string(Store::new(&f.state).journal_path()).unwrap();
    assert!(!journal.contains("sk-wsl-synthetic-secret-123"));

    // Reconfigure carries the original baseline forward in one transaction.
    let store = Store::new(&f.state);
    let again = configure(
        &f.world,
        &context,
        &f.state,
        &key,
        &catalog,
        store.load_record(&context.key()).unwrap().as_ref(),
    )
    .expect("reconfigure");
    assert_eq!(
        again.wsl.as_ref().unwrap().files[0].before_hash,
        Some(fsops::hash_bytes(&original).hex())
    );

    // Passive status rows never start or read the distribution.
    f.world.set_running("Ubuntu", false);
    f.world.clear_started();
    let rows = status_rows(&f.state);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].scope, "wsl:Ubuntu");
    assert_eq!(rows[0].state, RowState::Configured);
    assert!(rows[0].can_undo);
    assert!(f.world.started().is_empty());
    assert!(!f.world.is_running("Ubuntu"));

    // Explicit Undo may start the chosen stopped distribution and restore the
    // original bytes exactly, archiving the active record.
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert!(row.undo_completed);
    assert_eq!(f.world.started(), vec!["Ubuntu".to_owned()]);
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original.clone())
    );
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());
    assert!(status_rows(&f.state).is_empty());
}

#[test]
fn symlink_to_windows_drive_writes_real_file_and_keeps_link() {
    let f = fixture();
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    // The adapter-visible logical path and the real Windows-drive target both
    // carry the same original bytes.
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let drive_relative = "Users/dt/.claude/settings.json";
    f.world.write_drive_file(drive_relative, &original, 0o600);
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        "/mnt/c/Users/dt/.claude",
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let bound = &active.wsl.as_ref().unwrap().files[0];
    assert_eq!(bound.backend, WslBackendKind::WindowsDrive);
    assert_eq!(bound.physical, r"C:\Users\dt\.claude\settings.json");
    let written = f.world.read_drive_file(drive_relative).expect("drive file");
    assert!(String::from_utf8_lossy(&written).contains("api.alloto.ai"));
    // The write went to the real target, not through the link path.
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original.clone())
    );
    assert_eq!(
        f.world
            .link_target("Ubuntu", &format!("{HOME}/.claude"))
            .as_deref(),
        Some("/mnt/c/Users/dt/.claude")
    );
    assert!(alloto_leftovers(&f.world.drive_local("Users/dt/.claude")).is_empty());

    undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(f.world.read_drive_file(drive_relative), Some(original));
    assert_eq!(
        f.world
            .link_target("Ubuntu", &format!("{HOME}/.claude"))
            .as_deref(),
        Some("/mnt/c/Users/dt/.claude")
    );
    assert!(alloto_leftovers(&f.world.drive_local("Users/dt/.claude")).is_empty());
}

#[test]
fn symlink_elsewhere_in_distro_writes_resolved_share_path_and_keeps_link() {
    let f = fixture();
    let original = b"model = \"old-model\"\n".to_vec();
    let logical = format!("{HOME}/.codex/config.toml");
    let real = "/opt/codex-real/config.toml".to_owned();
    f.world.write_file("Ubuntu", &logical, &original, 0o600);
    f.world.write_file("Ubuntu", &real, &original, 0o600);
    f.world
        .link("Ubuntu", &format!("{HOME}/.codex"), "/opt/codex-real");
    let context = wsl_context(&f.world, "Ubuntu", "codex", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let bound = &active.wsl.as_ref().unwrap().files[0];
    assert_eq!(bound.backend, WslBackendKind::WslShare);
    assert_eq!(
        bound.physical,
        r"\\wsl.localhost\Ubuntu\opt\codex-real\config.toml"
    );
    assert_eq!(bound.logical, logical);
    let written = f.world.read_file("Ubuntu", &real).expect("real target");
    assert!(String::from_utf8_lossy(&written).contains("alloto"));
    assert_eq!(
        f.world.read_file("Ubuntu", &logical),
        Some(original.clone())
    );
    assert_eq!(
        f.world
            .link_target("Ubuntu", &format!("{HOME}/.codex"))
            .as_deref(),
        Some("/opt/codex-real")
    );
    assert!(
        alloto_leftovers(&f.world.distro_root_local("Ubuntu").join("opt/codex-real")).is_empty()
    );

    undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(f.world.read_file("Ubuntu", &real), Some(original));
    assert_eq!(
        f.world
            .link_target("Ubuntu", &format!("{HOME}/.codex"))
            .as_deref(),
        Some("/opt/codex-real")
    );
    assert!(
        alloto_leftovers(&f.world.distro_root_local("Ubuntu").join("opt/codex-real")).is_empty()
    );
}

/// Everything a client reads or writes has to be in the fixed probe, or the
/// real distribution refuses it. A file added later and not listed fails here.
#[test]
fn every_wsl_client_is_set_up_again_and_undone_through_the_fixed_probe() {
    for client in crate::wsl::CLIENTS.iter().filter(|client| client.writable) {
        let id = client.client_id;
        let f = fixture();
        let context = wsl_context(&f.world, "Ubuntu", id, &f.state);
        let key = key();
        let catalog = catalog(&key).with_client_lists(None, Some(Vec::new()));
        let menu =
            crate::setup::menu::menu_for(id, &catalog, &crate::setup::ModelChoice::All).unwrap();
        let mut existing: Option<Record> = None;
        for _ in 0..2 {
            let wire = Wire {
                menu: Some(&menu),
                ..wire_for(&key, &catalog)
            };
            let distro = f.world.distro("Ubuntu", true).expect("distro");
            let reads = WorldReads::new(&f.world, &distro);
            let recorded = super::RecordingReads::new(&reads);
            let plan = adapters::plan_with_view(&context, &wire, existing.as_ref(), &recorded)
                .unwrap_or_else(|issue| panic!("{id} plan: {issue:?}"));
            let store = Store::new(&f.state);
            let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
            let record = super::configure_world_checked(
                &context,
                &store,
                plan,
                existing.as_ref(),
                &f.world,
                Some(&recorded),
            )
            .unwrap_or_else(|issue| panic!("{id} configure: {issue:?}"));
            existing = Some(record);
        }
        undo(&f.world, &context, &f.state, UndoPolicy::ExactOnly)
            .unwrap_or_else(|issue| panic!("{id} undo: {issue:?}"));
    }
}

/// Codex inside the distribution opens the list by the path its settings name,
/// and does not start without it.
#[test]
fn the_codex_list_lands_beside_its_settings_and_goes_with_undo() {
    for linked in [false, true] {
        let f = fixture();
        let own = b"model = \"old-model\"\n".to_vec();
        let logical = format!("{HOME}/.codex");
        let real = if linked {
            f.world
                .write_file("Ubuntu", "/opt/codex-real/config.toml", &own, 0o600);
            f.world.link("Ubuntu", &logical, "/opt/codex-real");
            "/opt/codex-real".to_owned()
        } else {
            logical.clone()
        };
        f.world
            .write_file("Ubuntu", &format!("{logical}/config.toml"), &own, 0o600);
        let context = wsl_context(&f.world, "Ubuntu", "codex", &f.state);
        let key = key();
        let catalog = catalog(&key).with_client_lists(None, Some(Vec::new()));
        let menu = crate::setup::menu::menu_for("codex", &catalog, &crate::setup::ModelChoice::All)
            .unwrap();
        let store = Store::new(&f.state);
        let read = |name: &str| f.world.read_file("Ubuntu", &format!("{real}/{name}"));
        // Twice: setting it up again finds its own list there.
        let mut existing: Option<Record> = None;
        for _ in 0..2 {
            let wire = Wire {
                menu: Some(&menu),
                ..wire_for(&key, &catalog)
            };
            let distro = f.world.distro("Ubuntu", true).expect("distro");
            let reads = WorldReads::new(&f.world, &distro);
            let plan =
                adapters::plan_with_view(&context, &wire, existing.as_ref(), &reads).expect("plan");
            let record =
                super::configure_world(&context, &store, plan, existing.as_ref(), &f.world)
                    .expect("configure");
            existing = Some(record);
            assert_eq!(read("alloto-models.json"), menu.codex, "linked: {linked}");
            let config = String::from_utf8(read("config.toml").unwrap()).unwrap();
            // The test world shows Linux files at a folder of its own, which on
            // Windows is spelled with backslashes; Codex is told slashes.
            let shown = context.home.join(".codex").join("alloto-models.json");
            let shown = shown.to_str().unwrap().replace('\\', "/");
            let named = format!("model_catalog_json = \"{shown}\"");
            assert!(config.contains(&named), "{config}");
        }
        undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
        assert_eq!(read("alloto-models.json"), None, "linked: {linked}");
        assert_eq!(read("config.toml"), Some(own));
    }
}

/// The same Codex model-reference cleanup and undo run inside WSL through the
/// shared adapter and restore path.
#[test]
fn codex_wsl_cleans_model_choices_outside_its_menu_and_undo_restores_the_original() {
    let f = fixture();
    let own = "# mine\nmodel = \"old-model\"\nreview_model = \"retired-review-model\"\n\n[agents]\ndefault_subagent_model = \"retired-subagent-model\"\ndefault_subagent_reasoning_effort = \"ultra\"\nmax_threads = 2\n";
    let logical = format!("{HOME}/.codex");
    f.world.write_file(
        "Ubuntu",
        &format!("{logical}/config.toml"),
        own.as_bytes(),
        0o600,
    );
    let context = wsl_context(&f.world, "Ubuntu", "codex", &f.state);
    let key = key();
    let catalog = Catalog::new(
        vec![Model {
            id: "fable-wsl-agent".to_owned(),
            name: None,
        }],
        Endpoint::production(),
        &key,
    )
    .with_client_lists(None, Some(Vec::new()));
    let menu =
        crate::setup::menu::menu_for("codex", &catalog, &crate::setup::ModelChoice::All).unwrap();
    let store = Store::new(&f.state);
    let read = |name: &str| f.world.read_file("Ubuntu", &format!("{logical}/{name}"));
    let mut existing: Option<Record> = None;
    for _ in 0..2 {
        let wire = Wire {
            menu: Some(&menu),
            ..wire_for(&key, &catalog)
        };
        let distro = f.world.distro("Ubuntu", true).expect("distro");
        let reads = WorldReads::new(&f.world, &distro);
        let plan =
            adapters::plan_with_view(&context, &wire, existing.as_ref(), &reads).expect("plan");
        let record = super::configure_world(&context, &store, plan, existing.as_ref(), &f.world)
            .expect("configure");
        existing = Some(record);
        let config = String::from_utf8(read("config.toml").unwrap()).unwrap();
        assert!(!config.contains("retired-review-model"), "{config}");
        assert!(!config.contains("retired-subagent-model"), "{config}");
        assert!(!config.contains("ultra"), "{config}");
        assert!(config.contains("max_threads = 2"), "{config}");
    }
    undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(read("config.toml"), Some(own.as_bytes().to_vec()));
}

#[test]
fn collisions_with_other_distro_and_native_absent_targets_are_rejected() {
    let f = fixture();
    f.world.add_distro("Debian", DEBIAN_GUID, HOME2, true);
    let original = b"model = \"shared\"\n".to_vec();
    // Ubuntu codex config lives on the shared Windows drive.
    f.world.write_file(
        "Ubuntu",
        &format!("{HOME}/.codex/config.toml"),
        &original,
        0o600,
    );
    f.world
        .write_drive_file("shared/config.toml", &original, 0o600);
    f.world
        .link("Ubuntu", &format!("{HOME}/.codex"), "/mnt/c/shared");
    // Debian's codex config resolves to the same physical drive file.
    f.world.write_file(
        "Debian",
        &format!("{HOME2}/.codex/config.toml"),
        &original,
        0o600,
    );
    f.world
        .link("Debian", &format!("{HOME2}/.codex"), "/mnt/c/shared");
    let key = key();
    let catalog = catalog(&key);
    let ubuntu = wsl_context(&f.world, "Ubuntu", "codex", &f.state);
    configure(&f.world, &ubuntu, &f.state, &key, &catalog, None).expect("ubuntu configure");
    let after_ubuntu = f.world.read_drive_file("shared/config.toml").unwrap();

    let debian = wsl_context(&f.world, "Debian", "codex", &f.state);
    let error = configure(&f.world, &debian, &f.state, &key, &catalog, None)
        .expect_err("other distro alias must collide");
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(
        f.world.read_drive_file("shared/config.toml"),
        Some(after_ubuntu)
    );
    assert!(
        Store::new(&f.state)
            .load_record(&debian.key())
            .unwrap()
            .is_none()
    );

    // Absent WSL target vs an existing native record on the same canonical
    // parent+leaf Windows path.
    let f2 = fixture();
    f2.world.add_distro("Debian", DEBIAN_GUID, HOME2, true);
    f2.world.link(
        "Ubuntu",
        &format!("{HOME}/.codex"),
        "/mnt/c/shared-absent/.codex",
    );
    let store = Store::new(&f2.state);
    store.ensure_dirs().unwrap();
    let native = Record {
        schema_version: 2,
        target_key: "codex@native".to_owned(),
        client_id: "codex".to_owned(),
        scope: "native".to_owned(),
        mutation_id: "native-active".to_owned(),
        operation: "configure".to_owned(),
        status: "applied".to_owned(),
        phase: "applied".to_owned(),
        files: vec![FileRecord {
            path: r"C:\shared-absent\.codex\config.toml".to_owned(),
            ..FileRecord::default()
        }],
        ..Record::default()
    };
    store.save_record(&native).unwrap();
    let ubuntu = wsl_context(&f2.world, "Ubuntu", "codex", &f2.state);
    let error = configure(&f2.world, &ubuntu, &f2.state, &key, &catalog, None)
        .expect_err("native alias must collide");
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(
        !f2.world
            .drive_local("shared-absent/.codex/config.toml")
            .exists()
    );
    assert!(store.load_record(&ubuntu.key()).unwrap().is_none());
}

#[test]
fn pending_record_alias_also_blocks_a_configure() {
    let f = fixture();
    let original = b"{\"env\":{}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let pi_models = format!("{HOME}/.pi/agent/models.json");
    f.world.write_file("Ubuntu", &pi_models, &original, 0o600);
    // The pi models leaf is a link to the exact claude file.
    f.world.link("Ubuntu", &pi_models, &claude_logical());
    let key = key();
    let catalog = catalog(&key);
    let claude = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let active = configure(&f.world, &claude, &f.state, &key, &catalog, None).expect("claude");
    let store = Store::new(&f.state);
    let mut pending = active.clone();
    pending.mutation_id = "pending-other".to_owned();
    pending.status = "pending".to_owned();
    pending.phase = "written".to_owned();
    pending.target_key = "other@wsl:Ubuntu".to_owned();
    store.journal_begin(&pending).unwrap();
    let pi = wsl_context(&f.world, "Ubuntu", "pi", &f.state);
    let error = configure(&f.world, &pi, &f.state, &key, &catalog, None)
        .expect_err("pending alias must collide");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
}

#[test]
fn failure_after_rename_stays_pending_until_explicit_recovery_proves_done() {
    let f = fixture();
    let original = b"{\"env\":{\"A\":\"B\"}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    f.world.take_fault_chmod(true);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("chmod failure after rename");
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert_eq!(store.pending_records().unwrap().len(), 1);
    let published = f.world.read_file("Ubuntu", &claude_logical()).unwrap();
    assert!(String::from_utf8_lossy(&published).contains("api.alloto.ai"));

    // Passive views and generic store recovery never start or change anything.
    f.world.set_running("Ubuntu", false);
    f.world.clear_started();
    let rows = status_rows(&f.state);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, RowState::RecoveryRequired);
    assert_eq!(
        store
            .recover_target(&context)
            .expect_err("generic recovery refuses")
            .code,
        ErrorCode::RecoveryRequired
    );
    assert!(f.world.started().is_empty());
    assert_eq!(store.pending_records().unwrap().len(), 1);

    // The next explicit action proves the published state and finishes.
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    super::recover_pending_world(&context, &store, &f.world).expect("explicit recovery");
    assert_eq!(f.world.started(), vec!["Ubuntu".to_owned()]);
    let active = store.load_record(&context.key()).unwrap().expect("applied");
    assert!(active.is_applied());
    assert!(store.pending_records().unwrap().is_empty());
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(published)
    );
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());
    drop(_lock);

    undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original)
    );
}

#[test]
fn partial_configure_reverses_only_proven_state_and_refuses_unknown() {
    // Partial publication of a two-file client (pi): file 1 is published,
    // file 2 fails before its rename.
    let run = |ambiguous: bool| {
        let f = fixture();
        let [models, settings] = pi_logicals();
        let original_models = b"{\"keep\":\"models\"}\n".to_vec();
        let original_settings = b"{\"keep\":\"settings\"}\n".to_vec();
        f.world
            .write_file("Ubuntu", &models, &original_models, 0o600);
        f.world
            .write_file("Ubuntu", &settings, &original_settings, 0o600);
        let context = wsl_context(&f.world, "Ubuntu", "pi", &f.state);
        let key = key();
        let catalog = catalog(&key);
        // First file does two renames (displace, publish); fail the second
        // file's first rename.
        f.world.fail_rename_at(Some(2));
        let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
            .expect_err("partial configure");
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        let store = Store::new(&f.state);
        assert_eq!(store.pending_records().unwrap().len(), 1);
        assert!(f.world.read_file("Ubuntu", &models).unwrap() != original_models);
        assert_eq!(
            f.world.read_file("Ubuntu", &settings),
            Some(original_settings.clone())
        );
        if ambiguous {
            // An unexpected later write to the second file makes neither
            // forward completion nor reversal provable.
            f.world
                .write_file("Ubuntu", &settings, b"{\"user\":\"changed\"}\n", 0o600);
        } else {
            // Force the forward attempt to fail before the second file rename,
            // so the engine reverses the already-published first file exactly.
            f.world.take_fault_rename(true);
        }
        let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
        let outcome = super::recover_pending_world(&context, &store, &f.world);
        drop(_lock);
        (
            f,
            context,
            store,
            models,
            settings,
            original_models,
            original_settings,
            outcome,
        )
    };

    let (f, _context, store, models, settings, original_models, original_settings, outcome) =
        run(false);
    outcome.expect("proven partial state reverses");
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(original_models));
    assert_eq!(
        f.world.read_file("Ubuntu", &settings),
        Some(original_settings)
    );
    assert!(store.pending_records().unwrap().is_empty());
    assert!(store.load_record("pi@wsl:Ubuntu").unwrap().is_none());
    assert!(
        alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.pi/agent"))).is_empty()
    );

    let (f, _context, store, models, settings, original_models, _original_settings, outcome) =
        run(true);
    assert_eq!(
        outcome.expect_err("ambiguous state").code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_ne!(
        f.world.read_file("Ubuntu", &models).unwrap(),
        original_models
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &settings),
        Some(b"{\"user\":\"changed\"}\n".to_vec())
    );
}

#[test]
fn undo_merges_later_user_edits_and_exact_restore_refuses_changes() {
    let f = fixture();
    let original = b"{\"env\":{\"FOO\":\"bar\"},\"user\":1}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    // The user adds an unrelated setting after Alloto wrote the file.
    let edited = String::from_utf8(f.world.read_file("Ubuntu", &claude_logical()).unwrap())
        .unwrap()
        .replacen('{', "{\"later\":true,", 1)
        .into_bytes();
    f.world
        .write_file("Ubuntu", &claude_logical(), &edited, 0o600);

    // Exact selected restore refuses the later edit without changing a byte.
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let _ = super::recover_pending_world(&context, &store, &f.world);
    let row = super::restore_world(
        &context,
        &store,
        &active.mutation_id,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("exact restore reports a conflict row");
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.expect("conflict").code, ErrorCode::Conflict);
    drop(_lock);
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(edited.clone())
    );

    // Field-level Undo keeps the later edit and removes Alloto's fields.
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("merged undo");
    assert_eq!(row.state, RowState::NotConfigured);
    let restored = f.world.read_file("Ubuntu", &claude_logical()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&restored).unwrap();
    assert_eq!(value.pointer("/user"), Some(&serde_json::json!(1)));
    assert_eq!(value.pointer("/later"), Some(&serde_json::json!(true)));
    assert_eq!(value.pointer("/env/FOO"), Some(&serde_json::json!("bar")));
    assert!(value.pointer("/env/ANTHROPIC_AUTH_TOKEN").is_none());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());
}

#[test]
fn exact_restore_of_an_unchanged_record_returns_original_bytes() {
    let f = fixture();
    let original = b"{\"env\":{}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let row = super::restore_world(
        &context,
        &store,
        &active.mutation_id,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("exact restore");
    assert_eq!(row.state, RowState::NotConfigured);
    assert!(row.undo_completed);
    drop(_lock);
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original)
    );
    assert!(store.load_record(&context.key()).unwrap().is_none());
}

#[test]
fn binding_validation_rejects_tampered_identity_mode_and_legacy_paths() {
    let f = fixture();
    let original = b"{\"env\":{}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let store = Store::new(&f.state);
    assert!(store.validate_record(&context, &active).is_ok());

    let mut malformed_guid = active.clone();
    malformed_guid
        .wsl
        .as_mut()
        .unwrap()
        .distro
        .registration_guid = "not-a-guid".to_owned();
    assert_eq!(
        store
            .validate_record(&context, &malformed_guid)
            .unwrap_err()
            .code,
        ErrorCode::RecoveryRequired
    );

    let mut wrong_mode = active.clone();
    wrong_mode.wsl.as_mut().unwrap().files[0]
        .after
        .as_mut()
        .unwrap()
        .mode = 0o644;
    assert!(store.validate_record(&context, &wrong_mode).is_err());

    let mut wrong_phys = active.clone();
    wrong_phys.wsl.as_mut().unwrap().files[0].physical =
        r"\\wsl.localhost\Debian\home\alloto-wsl-fixture\.claude\settings.json".to_owned();
    assert!(store.validate_record(&context, &wrong_phys).is_err());

    let mut legacy = active.clone();
    legacy.client_id = "antigravity".to_owned();
    legacy.files[0].path = format!("{HOME}/.antigravity/settings.json");
    let bound = legacy.wsl.as_mut().unwrap();
    bound.files[0].logical = legacy.files[0].path.clone();
    bound.files[0].physical =
        r"\\wsl.localhost\Ubuntu\home\alloto-wsl-fixture\.antigravity\settings.json".to_owned();
    let legacy_context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    assert!(store.validate_record(&legacy_context, &legacy).is_err());

    // A re-registered distribution with the same name and another GUID is a
    // different distribution: the explicit Undo refuses before any change.
    let before = f.world.read_file("Ubuntu", &claude_logical()).unwrap();
    f.world.re_register("Ubuntu", DEBIAN_GUID);
    let error = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge)
        .expect_err("registration changed");
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(f.world.read_file("Ubuntu", &claude_logical()), Some(before));

    let mut native_with_wsl = active.clone();
    native_with_wsl.scope = "native".to_owned();
    native_with_wsl.target_key = "claude-code@native".to_owned();
    let native_context = execute::test_context(
        "claude-code",
        &f.world.view_home("Ubuntu"),
        &f.state,
        Platform::MacOs,
    );
    assert!(
        store
            .validate_record(&native_context, &native_with_wsl)
            .is_err()
    );
}

#[test]
fn group_undo_and_inventory_never_resolve_or_touch_wsl() {
    let f = fixture();
    let original = b"{\"env\":{}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    f.world.set_running("Ubuntu", false);
    f.world.clear_started();
    let configured = f.world.read_file("Ubuntu", &claude_logical()).unwrap();

    // `undo --all` reports the WSL row untouched and never resolves/starts it.
    let report = execute::undo_internal_at_for_test(Selection::All, f.state.clone(), &|target| {
        panic!("group undo must not resolve {target:?}")
    });
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].scope, "wsl:Ubuntu");
    assert_eq!(
        report.results[0].error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::UnsupportedReplace)
    );

    // Offline inventory lists the eligible WSL backup without touching the
    // distribution.
    let inventory = execute::backup_inventory_in_for_test(&f.state, |_| {
        panic!("inventory must not resolve a WSL target")
    });
    assert!(inventory.issues.is_empty(), "{:?}", inventory.issues);
    assert_eq!(inventory.backups.len(), 1);
    assert_eq!(inventory.backups[0].client_id, "claude-code");
    assert_eq!(inventory.backups[0].scope, "wsl:Ubuntu");
    assert!(f.world.started().is_empty());
    assert!(!f.world.is_running("Ubuntu"));
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(configured)
    );
}

#[test]
fn a_wsl_record_without_its_binding_is_recovery_only() {
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let store = Store::new(&f.state);
    store.ensure_dirs().unwrap();
    let record = Record {
        schema_version: 2,
        target_key: context.key(),
        client_id: "claude-code".to_owned(),
        scope: "wsl:Ubuntu".to_owned(),
        mutation_id: "m1".to_owned(),
        operation: "configure".to_owned(),
        status: "pending".to_owned(),
        phase: "staged".to_owned(),
        files: vec![FileRecord {
            path: claude_logical(),
            ..FileRecord::default()
        }],
        ..Record::default()
    };
    assert_eq!(
        store.validate_record(&context, &record).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
}

#[test]
fn retargeted_or_detached_link_is_never_replaced_blindly() {
    let f = fixture();
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let drive_relative = "Users/dt/.claude/settings.json";
    f.world.write_drive_file(drive_relative, &original, 0o600);
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        "/mnt/c/Users/dt/.claude",
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let configured = f.world.read_drive_file(drive_relative).unwrap();
    // The link now points somewhere else: Undo must refuse and change nothing
    // in either the old or the new target.
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        "/mnt/c/Users/dt/.other-claude",
    );
    f.world
        .write_drive_file("Users/dt/.other-claude/settings.json", &original, 0o600);
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    super::recover_pending_world(&context, &store, &f.world).expect("no pending work");
    let active = store.load_record(&context.key()).unwrap().unwrap();
    let row = super::undo_world(
        &context,
        &store,
        &active,
        UndoPolicy::AllowMerge,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    assert!(row.can_undo);
    drop(_lock);
    assert_eq!(f.world.read_drive_file(drive_relative), Some(configured));
    assert_eq!(
        f.world
            .read_drive_file("Users/dt/.other-claude/settings.json"),
        Some(original)
    );
    assert!(store.load_record(&context.key()).unwrap().is_some());
}

#[test]
fn public_wsl_routing_stays_scoped_and_never_falls_back_to_native() {
    // The shared pure policy accepts the settled command-line clients whose
    // reads are routed through the injected read view for a WSL scope, refuses
    // the still-closed IDs with a structured refusal before any action could
    // start, and never converts a WSL target into native.
    for client in CLIENTS {
        assert!(
            adapters::wsl_view_ready(client),
            "routed WSL client {client}"
        );
        assert!(
            crate::setup::supported(&Target::wsl(client, "Ubuntu").expect("valid scope")).is_ok(),
            "routed WSL client {client}"
        );
    }
    for excluded in ["cursor", "claude-desktop", "workbuddy", "zed"] {
        let error =
            crate::setup::supported(&Target::wsl(excluded, "Ubuntu").expect("scope is valid"))
                .expect_err("excluded WSL client");
        assert_eq!(error.code, ErrorCode::InvalidConfig, "{excluded}");
    }
    assert_eq!(
        Target::wsl("claude-code", "bad/name")
            .expect_err("unsafe distro name")
            .code,
        ErrorCode::UnsafePath
    );

    // An explicit per-row WSL selection reported without an action world stays
    // on its own scope, is refused structurally, and never calls the native
    // resolver or starts a distribution.
    let f = fixture();
    let report = execute::undo_internal_at_for_test(
        Selection::Targets(vec![Target::wsl("claude-code", "Ubuntu").expect("scope")]),
        f.state.clone(),
        &|target| panic!("a WSL target must not resolve as native: {target:?}"),
    );
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].scope, "wsl:Ubuntu");
    assert_eq!(report.results[0].state, RowState::Error);
    assert_eq!(
        report.results[0].error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::UnsupportedReplace)
    );
    assert!(f.world.started().is_empty());
    assert!(!f.world.is_running("Ubuntu"));
}

#[test]
fn shadowed_wsl_plan_path_fails_before_any_write() {
    let f = fixture();
    let original = b"{\"keep\":\"models\"}\n".to_vec();
    let [models, settings] = pi_logicals();
    // Both files are seeded with the same original bytes so a naive plan would
    // match both expected hashes; the second path is a link shadowing the
    // first, so both resolve to the same physical object.
    f.world.write_file("Ubuntu", &models, &original, 0o600);
    f.world.write_file("Ubuntu", &settings, &original, 0o600);
    f.world.link("Ubuntu", &settings, &models);
    let context = wsl_context(&f.world, "Ubuntu", "pi", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("shadowed plan path must fail");
    assert_eq!(error.code, ErrorCode::InvalidConfig, "{error:?}");
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(original.clone()));
    assert_eq!(
        f.world.link_target("Ubuntu", &settings).as_deref(),
        Some(models.as_str()),
        "the user's link is never replaced or removed"
    );
    assert!(
        alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.pi/agent"))).is_empty()
    );
}

#[test]
fn stale_plan_proof_refuses_with_zero_writes() {
    let f = fixture();
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    // Plan against the original bytes, then change the source before commit.
    let plan = plan_for(&context, &key, &catalog, None).expect("plan");
    let changed = b"{\"env\":{\"NEW\":\"2\"}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &changed, 0o600);
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::configure_world(&context, &store, plan, None, &f.world)
        .expect_err("stale plan proof must refuse");
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(changed),
        "the user's later bytes are untouched"
    );
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());
}

#[test]
fn reregistered_distribution_before_publish_writes_nothing() {
    let f = fixture();
    let original = b"{\"env\":{\"FOO\":\"bar\"}}\n".to_vec();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    // Re-register the distribution under another GUID after the stage exists
    // but before any publish rename.
    f.world.re_register_on_next_fill(DEBIAN_GUID);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("re-registration before publish must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original),
        "the published target is unchanged"
    );
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());
}

#[test]
fn omp_wsl_alternate_yaml_configures_and_exact_undo_restores_both_files() {
    let f = fixture();
    let [models, config] = omp_alternate_logicals();
    let original_models =
        b"# models keep\nproviders:\n  other:\n    baseUrl: https://other.example.invalid/v1\n"
            .to_vec();
    let original_config =
        b"# config keep\ntheme: dark\nmodelRoles:\n  smol: other/small\n".to_vec();
    f.world
        .write_file("Ubuntu", &models, &original_models, 0o600);
    f.world
        .write_file("Ubuntu", &config, &original_config, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    assert!(active.is_applied());
    let binding = active.wsl.as_ref().expect("wsl binding");
    assert_eq!(
        binding
            .files
            .iter()
            .map(|file| file.logical.as_str())
            .collect::<Vec<_>>(),
        vec![models.as_str(), config.as_str()]
    );
    let configured_models = f.world.read_file("Ubuntu", &models).unwrap();
    let configured_config = f.world.read_file("Ubuntu", &config).unwrap();
    assert!(String::from_utf8_lossy(&configured_models).contains("api.alloto.ai"));
    assert!(String::from_utf8_lossy(&configured_config).contains("alloto/claude-sonnet-4-5"));
    assert!(
        f.world
            .read_file("Ubuntu", &format!("{HOME}/.omp/agent/models.yml"))
            .is_none()
    );
    assert!(
        f.world
            .read_file("Ubuntu", &format!("{HOME}/.omp/agent/config.yml"))
            .is_none()
    );

    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    super::recover_pending_world(&context, &store, &f.world).expect("no pending work");
    let row = super::undo_world(
        &context,
        &store,
        &active,
        UndoPolicy::ExactOnly,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("exact undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert!(row.undo_completed);
    drop(_lock);
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(original_models));
    assert_eq!(f.world.read_file("Ubuntu", &config), Some(original_config));
    assert!(
        f.world
            .read_file("Ubuntu", &format!("{HOME}/.omp/agent/models.yml"))
            .is_none()
    );
    assert!(
        f.world
            .read_file("Ubuntu", &format!("{HOME}/.omp/agent/config.yml"))
            .is_none()
    );
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(
        alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.omp/agent"))).is_empty()
    );
}

#[test]
fn omp_wsl_undo_preserves_later_roles_and_refuses_stranded_roles_without_writes() {
    let seed_and_configure = || {
        let f = fixture();
        let [models, config] = omp_alternate_logicals();
        let original_models =
            b"# models keep\nproviders:\n  other:\n    baseUrl: https://other.example.invalid/v1\n"
                .to_vec();
        let original_config =
            b"# config keep\ntheme: dark\nmodelRoles:\n  smol: other/small\n".to_vec();
        f.world
            .write_file("Ubuntu", &models, &original_models, 0o600);
        f.world
            .write_file("Ubuntu", &config, &original_config, 0o600);
        let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
        let key = key();
        let catalog = catalog(&key);
        configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
        (f, context, models, config, original_models)
    };

    // A later user role that references another provider stays during merged
    // undo while both alternate-suffix files restore under their own paths.
    let (f, context, models, config, original_models) = seed_and_configure();
    let configured = String::from_utf8(f.world.read_file("Ubuntu", &config).unwrap()).unwrap();
    let with_later = configured.replacen("modelRoles:\n", "modelRoles:\n  slow: other/slow\n", 1);
    f.world
        .write_file("Ubuntu", &config, with_later.as_bytes(), 0o600);
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("merged undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert!(row.undo_completed);
    let restored = String::from_utf8(f.world.read_file("Ubuntu", &config).unwrap()).unwrap();
    assert!(restored.contains("slow: other/slow"), "{restored}");
    assert!(restored.contains("smol: other/small"), "{restored}");
    assert!(!restored.contains("alloto/"), "{restored}");
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(original_models));

    // A later role that points at an Alloto model would be stranded once undo
    // restores the original models file: refuse the final pair with no writes.
    let (f, context, models, config, _original_models) = seed_and_configure();
    let configured = String::from_utf8(f.world.read_file("Ubuntu", &config).unwrap()).unwrap();
    let stranded = configured.replacen(
        "modelRoles:\n",
        "modelRoles:\n  slow: alloto/claude-sonnet-4-5\n",
        1,
    );
    f.world
        .write_file("Ubuntu", &config, stranded.as_bytes(), 0o600);
    let before_models = f.world.read_file("Ubuntu", &models).unwrap();
    let before_config = f.world.read_file("Ubuntu", &config).unwrap();
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    assert!(row.can_undo);
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(before_models));
    assert_eq!(f.world.read_file("Ubuntu", &config), Some(before_config));
    assert!(
        Store::new(&f.state)
            .load_record(&context.key())
            .unwrap()
            .is_some()
    );
}

#[test]
fn omp_wsl_exact_restore_refuses_changed_file_or_path_with_no_writes() {
    let seed_and_configure = || {
        let f = fixture();
        let [models, config] = omp_alternate_logicals();
        let original_models =
            b"# models keep\nproviders:\n  other:\n    baseUrl: https://other.example.invalid/v1\n"
                .to_vec();
        let original_config =
            b"# config keep\ntheme: dark\nmodelRoles:\n  smol: other/small\n".to_vec();
        f.world
            .write_file("Ubuntu", &models, &original_models, 0o600);
        f.world
            .write_file("Ubuntu", &config, &original_config, 0o600);
        let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
        let key = key();
        let catalog = catalog(&key);
        let active =
            configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
        (f, context, active, models, config)
    };

    // One sibling changed after configure: exact restore must leave both
    // files exactly as they are now.
    let (f, context, active, models, config) = seed_and_configure();
    let before_models = f.world.read_file("Ubuntu", &models).unwrap();
    let configured = String::from_utf8(f.world.read_file("Ubuntu", &config).unwrap()).unwrap();
    let edited = format!("{configured}# later user edit\n");
    f.world
        .write_file("Ubuntu", &config, edited.as_bytes(), 0o600);
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let row = super::undo_world(
        &context,
        &store,
        &active,
        UndoPolicy::ExactOnly,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("error row");
    assert_eq!(row.state, RowState::Error);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    drop(_lock);
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(before_models));
    assert_eq!(
        f.world.read_file("Ubuntu", &config),
        Some(edited.into_bytes())
    );
    assert!(
        Store::new(&f.state)
            .load_record(&context.key())
            .unwrap()
            .is_some()
    );

    // One recorded path now resolves across a retargeted link: refuse both
    // files with zero writes instead of crossing the changed path.
    let (f, context, active, models, config) = seed_and_configure();
    let before_models = f.world.read_file("Ubuntu", &models).unwrap();
    let before_config = f.world.read_file("Ubuntu", &config).unwrap();
    let outside = "/opt/omp-config.yaml";
    let outside_bytes = b"theme: outside\n".to_vec();
    f.world.write_file("Ubuntu", outside, &outside_bytes, 0o600);
    f.world.link("Ubuntu", &config, outside);
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let row = super::undo_world(
        &context,
        &store,
        &active,
        UndoPolicy::ExactOnly,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("error row");
    assert_eq!(row.state, RowState::Error);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    drop(_lock);
    assert_eq!(f.world.read_file("Ubuntu", &models), Some(before_models));
    assert_eq!(f.world.read_file("Ubuntu", &config), Some(before_config));
    assert_eq!(f.world.read_file("Ubuntu", outside), Some(outside_bytes));
    assert_eq!(
        f.world.link_target("Ubuntu", &config).as_deref(),
        Some(outside)
    );
}

#[test]
fn omp_wsl_tampered_record_pair_fails_closed_before_undo_writes() {
    // Wrong logical directory: the pair still resolves to the same physical
    // files through a link, but one is outside omp's recorded agent directory.
    // It is another client's file, so the distribution does answer for it.
    let f = fixture();
    let [models, config] = omp_alternate_logicals();
    let original_models =
        b"# models keep\nproviders:\n  other:\n    baseUrl: https://other.example.invalid/v1\n"
            .to_vec();
    let original_config =
        b"# config keep\ntheme: dark\nmodelRoles:\n  smol: other/small\n".to_vec();
    f.world
        .write_file("Ubuntu", &models, &original_models, 0o600);
    f.world
        .write_file("Ubuntu", &config, &original_config, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let configured_models = f.world.read_file("Ubuntu", &models).unwrap();
    let configured_config = f.world.read_file("Ubuntu", &config).unwrap();
    let other = format!("{HOME}/.hermes");
    let other_config = format!("{other}/config.yaml");
    f.world
        .link("Ubuntu", &other, &format!("{HOME}/.omp/agent"));
    let mut tampered = active.clone();
    let roles = tampered
        .files
        .iter()
        .position(|file| file.path == config)
        .unwrap();
    tampered.files[roles].path = other_config.clone();
    tampered.wsl.as_mut().unwrap().files[roles].logical = other_config;
    let store = Store::new(&f.state);
    store.save_record(&tampered).unwrap();
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::undo_world(
        &context,
        &store,
        &tampered,
        UndoPolicy::ExactOnly,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect_err("wrong scope must fail closed");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    assert_eq!(
        f.world.read_file("Ubuntu", &models),
        Some(configured_models)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &config),
        Some(configured_config)
    );
    let agent_dir = format!("{HOME}/.omp/agent");
    assert_eq!(
        f.world.link_target("Ubuntu", &other).as_deref(),
        Some(agent_dir.as_str())
    );

    // Missing roles half: a one-file omp record must not undo only models.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &models, &original_models, 0o600);
    f.world
        .write_file("Ubuntu", &config, &original_config, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let configured_models = f.world.read_file("Ubuntu", &models).unwrap();
    let configured_config = f.world.read_file("Ubuntu", &config).unwrap();
    let mut missing = active.clone();
    missing.files.truncate(1);
    missing.wsl.as_mut().unwrap().files.truncate(1);
    let store = Store::new(&f.state);
    store.save_record(&missing).unwrap();
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::undo_world(
        &context,
        &store,
        &missing,
        UndoPolicy::ExactOnly,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect_err("missing half must fail closed");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    assert_eq!(
        f.world.read_file("Ubuntu", &models),
        Some(configured_models)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &config),
        Some(configured_config)
    );
}

#[test]
fn omp_wsl_recovery_validates_recorded_pair_before_any_mutation() {
    let f = fixture();
    let [models, config] = omp_alternate_logicals();
    let original_models =
        b"# models keep\nproviders:\n  other:\n    baseUrl: https://other.example.invalid/v1\n"
            .to_vec();
    let original_config =
        b"# config keep\ntheme: dark\nmodelRoles:\n  smol: other/small\n".to_vec();
    f.world
        .write_file("Ubuntu", &models, &original_models, 0o600);
    f.world
        .write_file("Ubuntu", &config, &original_config, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let configured_models = f.world.read_file("Ubuntu", &models).unwrap();
    let configured_config = f.world.read_file("Ubuntu", &config).unwrap();

    let other = format!("{HOME}/other");
    f.world
        .link("Ubuntu", &other, &format!("{HOME}/.omp/agent"));
    let mut pending = active.clone();
    pending.status = "pending".to_owned();
    pending.phase = "written".to_owned();
    for (index, bound) in pending.wsl.as_mut().unwrap().files.iter_mut().enumerate() {
        bound.after = None;
        let logical = format!("{other}/{}", super::leaf_name(&bound.logical).unwrap());
        pending.files[index].path = logical.clone();
        bound.logical = logical;
    }
    let store = Store::new(&f.state);
    store.journal_begin(&pending).unwrap();
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::recover_pending_world(&context, &store, &f.world)
        .expect_err("tampered pending pair must fail closed");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_eq!(
        f.world.read_file("Ubuntu", &models),
        Some(configured_models)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &config),
        Some(configured_config)
    );
}

#[test]
fn omp_wsl_record_pair_fails_closed_on_missing_duplicate_mismatched_and_wrong_scope() {
    let f = fixture();
    let [models, config] = omp_alternate_logicals();
    f.world
        .write_file("Ubuntu", &models, b"theme: dark\n", 0o600);
    f.world
        .write_file("Ubuntu", &config, b"theme: dark\n", 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "omp", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let binding = active.wsl.as_ref().unwrap();
    assert_eq!(
        super::txn::omp_record_pair(binding).expect("exact alternate pair"),
        [models.as_str(), config.as_str()]
    );

    let mut reversed = binding.clone();
    reversed.files.reverse();
    assert_eq!(
        super::txn::omp_record_pair(&reversed).expect("order independent"),
        [models.as_str(), config.as_str()]
    );

    let mut missing = binding.clone();
    missing.files.pop();
    assert_eq!(
        super::txn::omp_record_pair(&missing).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );

    let mut duplicate = binding.clone();
    duplicate.files[1].logical = format!("{HOME}/.omp/agent/models.yml");
    assert_eq!(
        super::txn::omp_record_pair(&duplicate).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );

    let mut extra = binding.clone();
    let mut third = binding.files[0].clone();
    third.logical = format!("{HOME}/.omp/agent/models.yml");
    extra.files.push(third);
    assert_eq!(
        super::txn::omp_record_pair(&extra).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );

    let mut mismatched = binding.clone();
    mismatched.files[0].logical = format!("{HOME}/other/models.yaml");
    assert_eq!(
        super::txn::omp_record_pair(&mismatched).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );

    let mut wrong_scope = binding.clone();
    for (index, name) in ["models.yaml", "config.yaml"].into_iter().enumerate() {
        wrong_scope.files[index].logical = format!("{HOME}/other/{name}");
    }
    assert_eq!(
        super::txn::omp_record_pair(&wrong_scope).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );

    let mut wrong_home = binding.clone();
    wrong_home.logical_home = HOME2.to_owned();
    assert_eq!(
        super::txn::omp_record_pair(&wrong_home).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );

    let mut wrong_name = binding.clone();
    wrong_name.files[0].logical = format!("{HOME}/.omp/agent/models.json");
    assert_eq!(
        super::txn::omp_record_pair(&wrong_name).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
}

#[test]
fn planning_read_set_change_before_publish_writes_nothing() {
    let f = fixture();
    let original = b"model = \"old\"\n".to_vec();
    let config = format!("{HOME}/.codex/config.toml");
    let auth = format!("{HOME}/.codex/auth.json");
    f.world.write_file("Ubuntu", &config, &original, 0o600);
    f.world.write_file(
        "Ubuntu",
        &auth,
        b"{\"auth_mode\":\"chatgpt\",\"tokens\":{\"access_token\":\"OAUTH-MATERIAL\"}}",
        0o600,
    );
    // The synthetic mirror context is what the world maps to the Linux home for
    // the operation-scoped read view.
    let context = wsl_context(&f.world, "Ubuntu", "codex", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let wire = Wire {
        key: &key,
        endpoint: catalog.endpoint(),
        models: catalog.models(),
        menu: None,
    };
    let distro = f.world.distro("Ubuntu", true).expect("distro");
    let reads = crate::setup::paths::read_view::WorldReads::new(&f.world, &distro);
    let recorded = super::RecordingReads::new(&reads);
    let plan = adapters::plan_with_view(&context, &wire, None, &recorded).expect("plan");
    // Change a file the planner read only for its sign-in kind (auth.json) so
    // the planning read set is stale even though the planned config is intact.
    f.world.write_file(
        "Ubuntu",
        &auth,
        b"{\"auth_mode\":\"apikey\",\"OPENAI_API_KEY\":\"synthetic\"}",
        0o600,
    );
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error =
        super::configure_world_checked(&context, &store, plan, None, &f.world, Some(&recorded))
            .expect_err("stale planning read set must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", &config),
        Some(original),
        "the target config is unchanged"
    );
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.codex"))).is_empty());
}

// ---------------------------------------------------------------------------
// Protective WSL proofs: Goose provider folder, Grok system policy and
// Antigravity administrator/gateway environment facts.
// ---------------------------------------------------------------------------

fn goose_config_logical() -> String {
    format!("{HOME}/.config/goose/config.yaml")
}

fn goose_dir_logical() -> String {
    format!("{HOME}/.config/goose/custom_providers")
}

fn goose_provider_logical() -> String {
    format!("{HOME}/.config/goose/custom_providers/alloto.json")
}

fn grok_config_logical() -> String {
    format!("{HOME}/.grok/config.toml")
}

fn antigravity_new_logical() -> String {
    format!("{HOME}/.gemini/config/config.json")
}

const GROK_SYSTEM_POLICY: &str = "/etc/grok/requirements.toml";
const ANTIGRAVITY_ADMIN: &str = "/etc/antigravity/admin_settings.json";

#[test]
fn goose_wsl_fresh_provider_folder_configures_and_undoes_with_owned_stage_proof() {
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    let k = key();
    let c = catalog(&k);
    let record = configure_with_view(&f.world, &context, &f.state, &k, &c, None)
        .expect("fresh Goose folder configures through the owned stage proof");
    assert_eq!(record.client_id, "goose");
    assert_eq!(record.files.len(), 2);
    let config = f
        .world
        .read_file("Ubuntu", &goose_config_logical())
        .expect("config");
    let provider = f
        .world
        .read_file("Ubuntu", &goose_provider_logical())
        .expect("provider");
    assert!(String::from_utf8_lossy(&config).contains("alloto"));
    assert!(String::from_utf8_lossy(&provider).contains("\"alloto\""));
    assert!(
        alloto_leftovers(
            &f.world
                .view_path("Ubuntu", &format!("{HOME}/.config/goose"))
        )
        .is_empty()
    );
    assert!(
        alloto_leftovers(&f.world.view_path("Ubuntu", &goose_dir_logical())).is_empty(),
        "generated names leave no .json stage behind"
    );

    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert_eq!(f.world.read_file("Ubuntu", &goose_config_logical()), None);
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &goose_dir_logical())).is_empty());
}

#[test]
fn goose_wsl_preserves_user_siblings_and_refuses_conflicting_or_unsafe_ones() {
    // A valid sibling provider is preserved through configure and undo.
    let f = fixture();
    let sibling = format!("{}/other.json", goose_dir_logical());
    let sibling_bytes = b"{\n  \"name\": \"other\",\n  \"models\": []\n}\n".to_vec();
    f.world
        .write_file("Ubuntu", &sibling, &sibling_bytes, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    let k = key();
    let c = catalog(&k);
    configure_with_view(&f.world, &context, &f.state, &k, &c, None)
        .expect("valid sibling provider does not block Goose setup");
    assert_eq!(
        f.world.read_file("Ubuntu", &sibling),
        Some(sibling_bytes.clone())
    );
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert_eq!(f.world.read_file("Ubuntu", &sibling), Some(sibling_bytes));
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
    assert_eq!(f.world.read_file("Ubuntu", &goose_config_logical()), None);

    // A sibling claiming Alloto's provider id refuses before any write.
    let f = fixture();
    let takeover = format!("{}/takeover.json", goose_dir_logical());
    let takeover_bytes = b"{\"name\":\"alloto\"}\n".to_vec();
    f.world
        .write_file("Ubuntu", &takeover, &takeover_bytes, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    let error = plan_with_view_reads(&f.world, &context, &k, &c, None)
        .expect_err("a sibling claiming alloto must conflict");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(f.world.read_file("Ubuntu", &takeover), Some(takeover_bytes));
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
    assert_eq!(f.world.read_file("Ubuntu", &goose_config_logical()), None);
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &goose_dir_logical())).is_empty());

    // A malformed sibling JSON file refuses the plan.
    let f = fixture();
    let broken = format!("{}/broken.json", goose_dir_logical());
    f.world.write_file("Ubuntu", &broken, b"not json", 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    assert_eq!(
        plan_with_view_reads(&f.world, &context, &k, &c, None)
            .expect_err("malformed sibling")
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &broken),
        Some(b"not json".to_vec())
    );
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);

    // An unsafe provider name refuses while preserving the user's file. The
    // synthetic distro lives on the host filesystem, and Windows cannot store
    // this name there.
    #[cfg(unix)]
    {
        let f = fixture();
        let unsafe_name = format!("{}/bad:name.json", goose_dir_logical());
        f.world
            .write_file("Ubuntu", &unsafe_name, b"{\"name\":\"other\"}", 0o600);
        let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
        assert_eq!(
            plan_with_view_reads(&f.world, &context, &k, &c, None)
                .expect_err("unsafe sibling name")
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            f.world.read_file("Ubuntu", &unsafe_name),
            Some(b"{\"name\":\"other\"}".to_vec())
        );
        assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
    }

    // A provider folder reached through a recorded link is refused, never
    // enumerated as if it were the real folder.
    let f = fixture();
    let real_dir = format!("{HOME}/.config/goose/real-providers");
    f.world.write_file(
        "Ubuntu",
        &format!("{real_dir}/other.json"),
        b"{\"name\":\"other\"}",
        0o600,
    );
    f.world.write_file(
        "Ubuntu",
        &format!("{}/README.md", goose_dir_logical()),
        b"keep\n",
        0o600,
    );
    f.world.link("Ubuntu", &goose_dir_logical(), &real_dir);
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    assert_eq!(
        plan_with_view_reads(&f.world, &context, &k, &c, None)
            .expect_err("linked provider folder")
            .code,
        ErrorCode::UnsafePath
    );
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
}

#[test]
fn goose_wsl_stale_or_changed_provider_folder_writes_nothing() {
    let k = key();
    let c = catalog(&k);

    // Fresh folder absent at planning, but a sibling appears while stages are
    // created: the recorded absence no longer holds and nothing publishes.
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    f.world
        .inject_goose_sibling_on_next_stage(b"{\"name\":\"other\"}\n");
    let error = configure_with_view(&f.world, &context, &f.state, &k, &c, None)
        .expect_err("non-empty folder created after planning must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    let injected = format!("{}/sibling.json", goose_dir_logical());
    assert_eq!(
        f.world.read_file("Ubuntu", &injected),
        Some(b"{\"name\":\"other\"}\n".to_vec()),
        "the user's later sibling is preserved"
    );
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
    assert_eq!(f.world.read_file("Ubuntu", &goose_config_logical()), None);
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &goose_dir_logical())).is_empty());
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());

    // Existing sibling changes between planning and publication: the content
    // digest proof is stale and nothing is written.
    let f = fixture();
    let sibling = format!("{}/other.json", goose_dir_logical());
    f.world
        .write_file("Ubuntu", &sibling, b"{\"name\":\"other\"}\n", 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    let distro = f.world.distro("Ubuntu", true).expect("distro");
    let reads = WorldReads::new(&f.world, &distro);
    let recorded = super::RecordingReads::new(&reads);
    let plan =
        adapters::plan_with_view(&context, &wire_for(&k, &c), None, &recorded).expect("goose plan");
    let edited = b"{\"name\":\"other\",\"models\":[\"x\"]}\n".to_vec();
    f.world.write_file("Ubuntu", &sibling, &edited, 0o600);
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error =
        super::configure_world_checked(&context, &store, plan, None, &f.world, Some(&recorded))
            .expect_err("changed sibling digest must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(f.world.read_file("Ubuntu", &sibling), Some(edited));
    assert_eq!(f.world.read_file("Ubuntu", &goose_provider_logical()), None);
    assert_eq!(f.world.read_file("Ubuntu", &goose_config_logical()), None);
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &goose_dir_logical())).is_empty());
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
}

#[test]
fn goose_wsl_undo_refuses_a_conflicting_sibling_and_a_folder_change_before_publish() {
    let k = key();
    let c = catalog(&k);

    // A sibling claiming alloto added after configure blocks undo and keeps
    // the applied files and the user's sibling unchanged.
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    configure_with_view(&f.world, &context, &f.state, &k, &c, None).expect("configure");
    let applied_config = f
        .world
        .read_file("Ubuntu", &goose_config_logical())
        .unwrap();
    let applied_provider = f
        .world
        .read_file("Ubuntu", &goose_provider_logical())
        .unwrap();
    let evil = format!("{}/evil.json", goose_dir_logical());
    f.world
        .write_file("Ubuntu", &evil, b"{\"name\":\"alloto\"}\n", 0o600);
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &evil),
        Some(b"{\"name\":\"alloto\"}\n".to_vec())
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &goose_config_logical()),
        Some(applied_config)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &goose_provider_logical()),
        Some(applied_provider)
    );
    assert!(
        Store::new(&f.state)
            .load_record(&context.key())
            .unwrap()
            .is_some()
    );

    // A sibling appearing after undo's first proof but before the first
    // publication rename is caught by the immediate recheck; nothing is
    // published, both files stay applied and stages are cleaned up.
    let f = fixture();
    let baseline = b"GOOSE_PROVIDER: old\n".to_vec();
    f.world
        .write_file("Ubuntu", &goose_config_logical(), &baseline, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "goose", &f.state);
    configure_with_view(&f.world, &context, &f.state, &k, &c, None).expect("configure");
    let applied_config = f
        .world
        .read_file("Ubuntu", &goose_config_logical())
        .unwrap();
    let applied_provider = f
        .world
        .read_file("Ubuntu", &goose_provider_logical())
        .unwrap();
    assert_ne!(applied_config, baseline);
    f.world
        .inject_goose_sibling_on_next_stage(b"{\"name\":\"other\"}\n");
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    let injected = format!("{}/sibling.json", goose_dir_logical());
    assert_eq!(
        f.world.read_file("Ubuntu", &injected),
        Some(b"{\"name\":\"other\"}\n".to_vec())
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &goose_config_logical()),
        Some(applied_config)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &goose_provider_logical()),
        Some(applied_provider)
    );
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &goose_dir_logical())).is_empty());
    assert!(
        alloto_leftovers(
            &f.world
                .view_path("Ubuntu", &format!("{HOME}/.config/goose"))
        )
        .is_empty()
    );
    let store = Store::new(&f.state);
    assert!(store.pending_records().unwrap().is_empty());
    assert!(store.load_record(&context.key()).unwrap().is_some());
}

#[test]
fn grok_wsl_system_policy_is_proven_and_never_written() {
    let k = key();
    let c = catalog(&k);

    // Allowed policy: the fixed system file is read through its dedicated
    // guard, parsed by the existing parser, never rewritten, and a fresh
    // config target is written only in the home folder.
    let f = fixture();
    let allowed = b"[models]\nallowed_models = [\"claude-*\"]\n".to_vec();
    f.world
        .write_file("Ubuntu", GROK_SYSTEM_POLICY, &allowed, 0o644);
    let context = wsl_context(&f.world, "Ubuntu", "grok-build", &f.state);
    let plan = plan_with_view_reads(&f.world, &context, &k, &c, None).expect("allowed policy");
    assert_eq!(plan.writes.len(), 1);
    assert!(plan.writes[0].path.ends_with(".grok/config.toml"));
    assert!(
        plan.writes
            .iter()
            .all(|write| !write.path.to_string_lossy().starts_with("/etc")),
        "no system path is ever planned"
    );
    configure_with_view(&f.world, &context, &f.state, &k, &c, None).expect("configure");
    assert_eq!(
        f.world.read_file("Ubuntu", GROK_SYSTEM_POLICY),
        Some(allowed)
    );
    assert!(
        f.world
            .read_file("Ubuntu", &grok_config_logical())
            .is_some()
    );
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert_eq!(f.world.read_file("Ubuntu", &grok_config_logical()), None);
    assert_eq!(
        f.world.read_file("Ubuntu", GROK_SYSTEM_POLICY),
        Some(b"[models]\nallowed_models = [\"claude-*\"]\n".to_vec())
    );

    // Proven absence is accepted, not treated as unreadable.
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "grok-build", &f.state);
    configure_with_view(&f.world, &context, &f.state, &k, &c, None)
        .expect("absent system policy is fine");
    assert_eq!(f.world.read_file("Ubuntu", GROK_SYSTEM_POLICY), None);
    assert!(
        f.world
            .read_file("Ubuntu", &grok_config_logical())
            .is_some()
    );

    // A pinning policy conflicts before any write and stays byte-exact.
    let f = fixture();
    let pinned = b"[models]\ndefault = \"other\"\n".to_vec();
    f.world
        .write_file("Ubuntu", GROK_SYSTEM_POLICY, &pinned, 0o644);
    let context = wsl_context(&f.world, "Ubuntu", "grok-build", &f.state);
    let error = plan_with_view_reads(&f.world, &context, &k, &c, None)
        .expect_err("pinned default must conflict");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", GROK_SYSTEM_POLICY),
        Some(pinned)
    );
    assert_eq!(f.world.read_file("Ubuntu", &grok_config_logical()), None);

    // A linked system policy is refused as unreadable, never followed.
    let f = fixture();
    f.world
        .write_file("Ubuntu", "/etc/grok/other.toml", b"[models]\n", 0o644);
    f.world
        .link("Ubuntu", GROK_SYSTEM_POLICY, "/etc/grok/other.toml");
    let context = wsl_context(&f.world, "Ubuntu", "grok-build", &f.state);
    let error = plan_with_view_reads(&f.world, &context, &k, &c, None)
        .expect_err("linked system policy must fail closed");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(f.world.read_file("Ubuntu", &grok_config_logical()), None);

    // Digest or type change after planning refuses before publication with
    // zero target writes and no leftovers.
    let f = fixture();
    f.world.write_file(
        "Ubuntu",
        GROK_SYSTEM_POLICY,
        b"[models]\nallowed_models = [\"claude-*\"]\n",
        0o644,
    );
    let context = wsl_context(&f.world, "Ubuntu", "grok-build", &f.state);
    let distro = f.world.distro("Ubuntu", true).expect("distro");
    let reads = WorldReads::new(&f.world, &distro);
    let recorded = super::RecordingReads::new(&reads);
    let plan =
        adapters::plan_with_view(&context, &wire_for(&k, &c), None, &recorded).expect("grok plan");
    let changed = b"[models]\nallowed_models = [\"gpt-*\"]\n".to_vec();
    f.world
        .write_file("Ubuntu", GROK_SYSTEM_POLICY, &changed, 0o644);
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error =
        super::configure_world_checked(&context, &store, plan, None, &f.world, Some(&recorded))
            .expect_err("changed digest must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", GROK_SYSTEM_POLICY),
        Some(changed)
    );
    assert_eq!(f.world.read_file("Ubuntu", &grok_config_logical()), None);
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.grok"))).is_empty());
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());

    // Type change to a link after planning also fails closed with zero writes.
    let f = fixture();
    f.world
        .write_file("Ubuntu", GROK_SYSTEM_POLICY, b"[models]\n", 0o644);
    f.world
        .write_file("Ubuntu", "/etc/grok/other.toml", b"[models]\n", 0o644);
    let context = wsl_context(&f.world, "Ubuntu", "grok-build", &f.state);
    let distro = f.world.distro("Ubuntu", true).expect("distro");
    let reads = WorldReads::new(&f.world, &distro);
    let recorded = super::RecordingReads::new(&reads);
    let plan =
        adapters::plan_with_view(&context, &wire_for(&k, &c), None, &recorded).expect("grok plan");
    f.world
        .link("Ubuntu", GROK_SYSTEM_POLICY, "/etc/grok/other.toml");
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error =
        super::configure_world_checked(&context, &store, plan, None, &f.world, Some(&recorded))
            .expect_err("changed type must refuse");
    assert_eq!(error.code, ErrorCode::UnsafePath, "{error:?}");
    assert_eq!(f.world.read_file("Ubuntu", &grok_config_logical()), None);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
}

#[test]
fn antigravity_wsl_uses_only_new_config_and_proves_admin_and_env_absence() {
    use crate::setup::fsops::AntigravityGatewayEnvPresence;
    let k = key();
    let c = catalog(&k);
    let legacy = format!("{HOME}/.antigravity/settings.json");

    // Positive: only the new agy config path is written; undo removes it.
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    let plan = plan_with_view_reads(&f.world, &context, &k, &c, None).expect("antigravity plan");
    assert_eq!(plan.writes.len(), 1);
    assert!(plan.writes[0].path.ends_with(".gemini/config/config.json"));
    assert!(
        plan.writes
            .iter()
            .all(|write| !write.path.to_string_lossy().contains(".antigravity")),
        "the legacy desktop file is never planned"
    );
    configure_with_view(&f.world, &context, &f.state, &k, &c, None).expect("configure");
    let applied = f
        .world
        .read_file("Ubuntu", &antigravity_new_logical())
        .expect("config");
    let text = String::from_utf8_lossy(&applied).into_owned();
    assert!(text.contains("\"gateway\"") && text.contains("\"models\""));
    assert_eq!(f.world.read_file("Ubuntu", &legacy), None);
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        None
    );
    assert_eq!(f.world.read_file("Ubuntu", &legacy), None);

    // Present admin settings file refuses as a conflict with its reason.
    let f = fixture();
    f.world
        .write_file("Ubuntu", ANTIGRAVITY_ADMIN, b"{}", 0o644);
    let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    let error =
        plan_with_view_reads(&f.world, &context, &k, &c, None).expect_err("admin settings present");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(error.reason, Some(IssueReason::AntigravityAdminSettings));
    assert_eq!(
        f.world.read_file("Ubuntu", ANTIGRAVITY_ADMIN),
        Some(b"{}".to_vec())
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        None
    );
    assert_eq!(f.world.read_file("Ubuntu", &legacy), None);

    // Present or unprovable environment override answers fail closed without
    // values; only both booleans proven absent are accepted.
    for (presence, expected) in [
        (
            AntigravityGatewayEnvPresence::Present {
                url: true,
                api_key: false,
            },
            ErrorCode::Conflict,
        ),
        (
            AntigravityGatewayEnvPresence::Present {
                url: false,
                api_key: true,
            },
            ErrorCode::Conflict,
        ),
        (
            AntigravityGatewayEnvPresence::Unsupported,
            ErrorCode::UnsupportedReplace,
        ),
    ] {
        let f = fixture();
        f.world.set_antigravity_gateway_env(presence);
        let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
        let error = plan_with_view_reads(&f.world, &context, &k, &c, None)
            .expect_err("present/unsupported env must fail closed");
        assert_eq!(error.code, expected, "{presence:?}");
        assert_eq!(
            f.world.read_file("Ubuntu", &antigravity_new_logical()),
            None
        );
        assert_eq!(f.world.read_file("Ubuntu", &legacy), None);
    }

    // Admin or env change after planning is caught before publication.
    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    f.world.inject_admin_present_on_next_stage();
    let error = configure_with_view(&f.world, &context, &f.state, &k, &c, None)
        .expect_err("admin appearing before publish must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", ANTIGRAVITY_ADMIN),
        Some(b"{}\n".to_vec())
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        None
    );
    assert!(
        alloto_leftovers(
            &f.world
                .view_path("Ubuntu", &format!("{HOME}/.gemini/config"))
        )
        .is_empty()
    );
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());

    let f = fixture();
    let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    f.world
        .inject_gateway_env_on_next_stage(AntigravityGatewayEnvPresence::Present {
            url: true,
            api_key: false,
        });
    let error = configure_with_view(&f.world, &context, &f.state, &k, &c, None)
        .expect_err("env appearing before publish must refuse");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        None
    );
    assert!(
        alloto_leftovers(
            &f.world
                .view_path("Ubuntu", &format!("{HOME}/.gemini/config"))
        )
        .is_empty()
    );
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
}

#[test]
fn antigravity_wsl_undo_requires_admin_and_env_absent_before_output_and_publish() {
    use crate::setup::fsops::AntigravityGatewayEnvPresence;
    let k = key();
    let c = catalog(&k);
    let baseline = b"{\n  \"userSettings\": {\"keep\": true}\n}\n".to_vec();

    // Admin present at undo planning refuses; the applied file stays exact.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &antigravity_new_logical(), &baseline, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    configure_with_view(&f.world, &context, &f.state, &k, &c, None).expect("configure");
    let applied = f
        .world
        .read_file("Ubuntu", &antigravity_new_logical())
        .unwrap();
    f.world
        .write_file("Ubuntu", ANTIGRAVITY_ADMIN, b"{}", 0o644);
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().and_then(|issue| issue.reason),
        Some(IssueReason::AntigravityAdminSettings)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        Some(applied.clone())
    );
    assert_eq!(
        f.world.read_file("Ubuntu", ANTIGRAVITY_ADMIN),
        Some(b"{}".to_vec())
    );
    assert!(
        Store::new(&f.state)
            .load_record(&context.key())
            .unwrap()
            .is_some()
    );

    // Remove the admin file; a present env override now refuses undo the same
    // way, preserving both files.
    let admin_view = f.world.view_path("Ubuntu", ANTIGRAVITY_ADMIN);
    std::fs::remove_file(&admin_view).unwrap();
    f.world
        .set_antigravity_gateway_env(AntigravityGatewayEnvPresence::Present {
            url: false,
            api_key: true,
        });
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        Some(applied)
    );
    assert!(
        Store::new(&f.state)
            .load_record(&context.key())
            .unwrap()
            .is_some()
    );

    // With admin absent and both overrides absent, undo restores the baseline.
    f.world
        .set_antigravity_gateway_env(AntigravityGatewayEnvPresence::Absent);
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(row.state, RowState::NotConfigured);
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        Some(baseline.clone())
    );
    assert!(
        Store::new(&f.state)
            .load_record(&context.key())
            .unwrap()
            .is_none()
    );

    // Admin appearing after undo planning but before publication is caught by
    // the immediate recheck: no rename, applied bytes stay, stages cleaned.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &antigravity_new_logical(), &baseline, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "antigravity", &f.state);
    configure_with_view(&f.world, &context, &f.state, &k, &c, None).expect("configure");
    let applied = f
        .world
        .read_file("Ubuntu", &antigravity_new_logical())
        .unwrap();
    f.world.inject_admin_present_on_next_stage();
    let row = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", &antigravity_new_logical()),
        Some(applied)
    );
    assert_eq!(
        f.world.read_file("Ubuntu", ANTIGRAVITY_ADMIN),
        Some(b"{}\n".to_vec())
    );
    assert!(
        alloto_leftovers(
            &f.world
                .view_path("Ubuntu", &format!("{HOME}/.gemini/config"))
        )
        .is_empty()
    );
    let store = Store::new(&f.state);
    assert!(store.pending_records().unwrap().is_empty());
    assert!(store.load_record(&context.key()).unwrap().is_some());
}

#[test]
fn generated_wsl_stage_and_displaced_names_are_never_goose_json() {
    // Goose enumerates every `.json` leaf in custom_providers; a generated
    // stage beside alloto.json must therefore never carry a `.json` extension.
    let stage = super::stage_name("abc123", 1, "alloto.json");
    assert!(stage.ends_with(".json.part"), "{stage}");
    assert!(!stage.ends_with(".json"));
    assert!(super::valid_generated_name(
        &stage,
        ".alloto-wsl-stage-",
        "abc123",
        1,
        "alloto.json"
    ));
    let old_json = ".alloto-wsl-stage-abc123-1-alloto.json";
    assert!(!super::valid_generated_name(
        old_json,
        ".alloto-wsl-stage-",
        "abc123",
        1,
        "alloto.json"
    ));
    let displaced = super::displaced_name("abc123", 1, "alloto.json");
    assert!(displaced.ends_with(".json.part"), "{displaced}");
    assert!(super::valid_generated_name(
        &displaced,
        ".alloto-wsl-displaced-",
        "abc123",
        1,
        "alloto.json"
    ));
    assert!(!super::displaced_name("abc123", 0, "config.yaml").ends_with(".json"));
}

#[test]
fn unpaired_production_world_refuses_every_protective_delegate_through_the_world_trait() {
    let world = WindowsWslWorld::new();
    let distro = WslDistro {
        name: "Ubuntu".to_owned(),
        registration_guid: UBUNTU_GUID.to_owned(),
        home: HOME.to_owned(),
    };
    for result in [
        WslWorld::goose_custom_providers(&world, &distro).map(|_| ()),
        WslWorld::grok_system_requirements(&world, &distro).map(|_| ()),
        WslWorld::antigravity_admin_settings_present(&world, &distro).map(|_| ()),
        WslWorld::antigravity_gateway_env_presence(&world, &distro).map(|_| ()),
    ] {
        assert_eq!(
            result.expect_err("unpaired world must refuse").code,
            ErrorCode::UnsupportedReplace
        );
    }
}

fn pending_displaced_physical(store: &Store, index: usize) -> String {
    store.pending_records().unwrap()[0]
        .wsl
        .as_ref()
        .unwrap()
        .files[index]
        .displaced
        .as_ref()
        .unwrap()
        .path
        .clone()
}

fn drive_config_relative(user: &str, client_dir: &str) -> String {
    format!("Users/{user}/{client_dir}/settings.json")
}

fn drive_config_target(user: &str, client_dir: &str) -> String {
    format!("/mnt/c/Users/{user}/{client_dir}")
}

#[test]
fn drvfs_native_supported_config_is_rejected_without_a_native_record() {
    let native_user = "native-user";
    let native_home = format!(r"C:\Users\{native_user}");
    let key = key();
    let catalog = catalog(&key);

    // A never-managed native client config that exists: no native record is
    // present, yet the WSL DrvFS destination aliases its exact path.
    let f = fixture();
    f.world.set_native_home(Some(&native_home));
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    f.world.write_drive_file(
        &drive_config_relative(native_user, ".claude"),
        &original,
        0o600,
    );
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        &drive_config_target(native_user, ".claude"),
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("native protected path must collide without a native record");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world
            .read_drive_file(&drive_config_relative(native_user, ".claude")),
        Some(original)
    );
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(
        alloto_leftovers(&f.world.drive_local(&format!("Users/{native_user}/.claude"))).is_empty()
    );

    // Absent native config leaf behind a safely resolved existing parent, and
    // a case/separator spelling alias of that protected native path.
    let f = fixture();
    f.world.set_native_home(Some(&native_home));
    let parent = f
        .world
        .drive_local(&format!("Users/{native_user}/.pi/agent"));
    std::fs::create_dir_all(&parent).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.pi/agent"),
        &format!("/mnt/c/USERS/{}/.PI/AGENT", native_user.to_uppercase()),
    );
    let context = wsl_context(&f.world, "Ubuntu", "pi", &f.state);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("absent protected native leaf must collide");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert!(
        !f.world
            .drive_local(&format!("Users/{native_user}/.pi/agent/models.json"))
            .exists()
    );
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(
        alloto_leftovers(
            &f.world
                .drive_local(&format!("Users/{native_user}/.pi/agent"))
        )
        .is_empty()
    );

    // A logical leaf link to another supported native client's config file is
    // also rejected as an alias of that protected path.
    let f = fixture();
    f.world.set_native_home(Some(&native_home));
    f.world.link(
        "Ubuntu",
        &claude_logical(),
        &format!("/mnt/c/Users/{}/.codex/config.toml", native_user),
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("cross-client protected native alias must collide");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());

    // A real Windows-parent alias (a directory symlink under the synthetic
    // drive) that resolves to the protected parent is also rejected.
    #[cfg(unix)]
    {
        let f = fixture();
        f.world.set_native_home(Some(&native_home));
        let protected_parent = f.world.drive_local(&format!("Users/{native_user}/.claude"));
        std::fs::create_dir_all(&protected_parent).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&protected_parent, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let alias = f.world.drive_local("alias-claude");
        std::os::unix::fs::symlink(&protected_parent, &alias).unwrap();
        f.world
            .link("Ubuntu", &format!("{HOME}/.claude"), "/mnt/c/alias-claude");
        let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
        let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
            .expect_err("aliased protected native parent must collide");
        assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
        let store = Store::new(&f.state);
        assert!(store.load_record(&context.key()).unwrap().is_none());
        assert!(store.pending_records().unwrap().is_empty());
        assert!(!protected_parent.join("settings.json").exists());
    }

    // The native path, not the WSL path, may be the alias.
    #[cfg(unix)]
    {
        let f = fixture();
        f.world.set_native_home(Some(&native_home));
        let direct = f.world.drive_local("elsewhere");
        std::fs::create_dir_all(&direct).unwrap();
        let alias = f.world.drive_local(&format!("Users/{native_user}/.codex"));
        std::fs::create_dir_all(alias.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&direct, alias).unwrap();
        f.world
            .link("Ubuntu", &format!("{HOME}/.codex"), "/mnt/c/elsewhere");
        let context = wsl_context(&f.world, "Ubuntu", "codex", &f.state);
        let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
            .expect_err("the native alias owns the absent Codex destination");
        assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
        assert!(!direct.join("config.toml").exists());
        assert!(Store::new(&f.state).pending_records().unwrap().is_empty());
    }

    // Positive control: a DrvFS destination whose user profile is not the
    // native root still configures and undoes normally.
    let f = fixture();
    f.world.set_native_home(Some(&native_home));
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    let other_user = "other-user";
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    f.world.write_drive_file(
        &drive_config_relative(other_user, ".claude"),
        &original,
        0o600,
    );
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        &drive_config_target(other_user, ".claude"),
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect("unrelated drive target configures");
    undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(
        f.world
            .read_drive_file(&drive_config_relative(other_user, ".claude")),
        Some(original)
    );
}

#[test]
fn wsl_undo_and_recovery_also_refuse_a_native_protected_destination() {
    let f = fixture();
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    let late_user = "late-user";
    let drive_relative = drive_config_relative(late_user, ".claude");
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    f.world.write_drive_file(&drive_relative, &original, 0o600);
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        &drive_config_target(late_user, ".claude"),
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let configured = f.world.read_drive_file(&drive_relative).unwrap();

    // The native profile now names this physical path: Undo must refuse with
    // zero writes and keep the active record.
    f.world
        .set_native_home(Some(&format!(r"C:\Users\{late_user}")));
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let row = super::undo_world(
        &context,
        &store,
        &active,
        UndoPolicy::AllowMerge,
        &f.world,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .expect("conflict row");
    assert_eq!(row.state, RowState::Conflict);
    assert_eq!(
        row.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    drop(_lock);
    assert_eq!(f.world.read_drive_file(&drive_relative), Some(configured));
    assert!(store.load_record(&context.key()).unwrap().is_some());

    // Same for explicit pending recovery: the pending record stays pending and
    // the configured target is untouched.
    let f2 = fixture();
    let pending_user = "pending-user";
    let pending_relative = drive_config_relative(pending_user, ".claude");
    f2.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    f2.world
        .write_drive_file(&pending_relative, &original, 0o600);
    f2.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        &drive_config_target(pending_user, ".claude"),
    );
    let context2 = wsl_context(&f2.world, "Ubuntu", "claude-code", &f2.state);
    f2.world.take_fault_chmod(true);
    let error = configure(&f2.world, &context2, &f2.state, &key, &catalog, None)
        .expect_err("pending after chmod failure");
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    let published = f2.world.read_drive_file(&pending_relative).unwrap();
    f2.world
        .set_native_home(Some(&format!(r"C:\Users\{pending_user}")));
    let store2 = Store::new(&f2.state);
    let _lock = SetupLock::acquire(&f2.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::recover_pending_world(&context2, &store2, &f2.world)
        .expect_err("protected destination blocks recovery");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    drop(_lock);
    assert_eq!(f2.world.read_drive_file(&pending_relative), Some(published));
    assert_eq!(store2.pending_records().unwrap().len(), 1);
}

#[test]
fn native_guard_protects_effective_codex_home_but_hosted_uses_only_defaults() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let override_dir = temp.path().join("custom-codex");
    let resolve = |hosted| {
        super::protected_native_paths_with_env(
            &home,
            &home.join("state"),
            Platform::Windows,
            hosted,
            |name| (name == "CODEX_HOME").then(|| override_dir.as_os_str().to_owned()),
        )
        .unwrap()
    };
    let native = resolve(false);
    for leaf in ["config.toml", "auth.json"] {
        assert!(native.contains(&home.join(".codex").join(leaf)));
        assert!(native.contains(&override_dir.join(leaf)));
    }
    let hosted = super::protected_native_paths_with_env(
        &home,
        &home.join("state"),
        Platform::Windows,
        true,
        |_| panic!("hosted must not consult the process environment"),
    )
    .unwrap();
    assert!(hosted.contains(&home.join(".codex").join("config.toml")));
    assert!(!hosted.contains(&override_dir.join("config.toml")));
}

#[test]
fn native_guard_rejects_active_and_pending_wsl_authorities_and_aliases() {
    let native_user = "native-guard-user";
    let f = fixture();
    f.world
        .set_native_home(Some(&format!(r"C:\Users\{native_user}")));
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    let wsl_user = "wsl-owned-user";
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    f.world.write_drive_file(
        &drive_config_relative(wsl_user, ".claude"),
        &original,
        0o600,
    );
    f.world.link(
        "Ubuntu",
        &format!("{HOME}/.claude"),
        &drive_config_target(wsl_user, ".claude"),
    );
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    let catalog = catalog(&key);
    let active = configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    let store = Store::new(&f.state);

    let physical = format!(r"C:\Users\{wsl_user}\.claude\settings.json");
    assert_eq!(
        active.wsl.as_ref().unwrap().files[0].physical,
        physical,
        "active binding"
    );
    for (index, alias) in [
        physical.clone(),
        physical
            .replace(r"C:\Users\", "c:/USERS/")
            .replace(".claude", ".CLAUDE")
            .replace("settings.json", "SETTINGS.JSON"),
        format!(r"\\?\{}", physical),
        format!("{}\\", physical),
    ]
    .into_iter()
    .enumerate()
    {
        match super::check_native_paths_against_wsl_with(&store, &[PathBuf::from(&alias)], |_| {
            Ok(Vec::new())
        }) {
            Ok(()) => panic!("alias {index} not blocked: {alias:?}"),
            Err(error) => assert_eq!(error.code, ErrorCode::Conflict, "{alias}: {error:?}"),
        }
    }
    super::check_native_paths_against_wsl_with(
        &store,
        &[PathBuf::from(format!(
            r"C:\Users\{native_user}\.codex\config.toml"
        ))],
        |_| Ok(Vec::new()),
    )
    .expect("an unrelated native path is not blocked");

    // A pending WSL authority also blocks the same physical path.
    let mut pending = active.clone();
    pending.mutation_id = "pending-wsl-authority".to_owned();
    pending.status = "pending".to_owned();
    pending.phase = "written".to_owned();
    pending.target_key = "pending@wsl:Ubuntu".to_owned();
    let pending_user = "pending-owned-user";
    pending.wsl.as_mut().unwrap().files[0].physical =
        format!(r"C:\Users\{pending_user}\.claude\settings.json");
    store.journal_begin(&pending).unwrap();
    let error = super::check_native_paths_against_wsl_with(
        &store,
        &[PathBuf::from(format!(
            "c:/users/{pending_user}/.claude/settings.json"
        ))],
        |_| Ok(Vec::new()),
    )
    .expect_err("pending WSL authority must block native");
    assert_eq!(error.code, ErrorCode::Conflict);

    #[cfg(unix)]
    {
        let parent = f
            .world
            .drive_local(&format!("Users/{pending_user}/.claude"));
        std::fs::create_dir_all(&parent).unwrap();
        let alias = f.world.drive_local("native-parent-alias");
        std::os::unix::fs::symlink(&parent, &alias).unwrap();
        assert!(!parent.join("settings.json").exists());
        let error = super::check_native_paths_against_wsl_with(
            &store,
            &[PathBuf::from(r"C:\native-parent-alias\settings.json")],
            |path| {
                let physical = path.to_str().unwrap().to_owned();
                f.world.host_collision_keys(&WslLocation {
                    logical: String::new(),
                    physical,
                    backend: WslBackendKind::WindowsDrive,
                })
            },
        )
        .expect_err("an absent leaf through a native parent alias is WSL-owned");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!parent.join("settings.json").exists());
    }
}

#[test]
fn in_place_edit_at_displace_rename_is_preserved_for_replace_and_undo() {
    let key = key();
    let catalog = catalog(&key);
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    let edited = b"{\"user\":\"edited-at-rename\"}\n".to_vec();

    // Replace: the source gains new bytes in place after the pre-check but
    // before the displace rename. The changed file is put back, not covered.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    f.world.mutate_next_rename(&edited);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("changed original at rename must not be replaced");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(edited.clone())
    );
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());

    // Undo: the published file gains new bytes in place before its displace
    // rename. The edit is put back and the active record is kept.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    f.world.mutate_next_rename(&edited);
    let error = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge)
        .expect_err("changed published file at undo rename must not be replaced");
    assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
    assert_eq!(f.world.read_file("Ubuntu", &claude_logical()), Some(edited));
    let store = Store::new(&f.state);
    assert!(store.load_record(&context.key()).unwrap().is_some());
    assert!(store.pending_records().unwrap().is_empty());
}

#[test]
fn partial_recovery_refuses_a_changed_displaced_original() {
    let key = key();
    let catalog = catalog(&key);
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    let edited = b"{\"user\":\"edited-after-displace\"}\n".to_vec();

    // Replace: the stage rename fails after the source was displaced. A later
    // stable-identity edit of the displaced original must not be completed
    // forward or deleted.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    f.world.fail_rename_at(Some(1));
    let error =
        configure(&f.world, &context, &f.state, &key, &catalog, None).expect_err("partial replace");
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    let store = Store::new(&f.state);
    let displaced = pending_displaced_physical(&store, 0);
    f.world.write_physical_in_place(&displaced, &edited);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::recover_pending_world(&context, &store, &f.world)
        .expect_err("changed displaced original must stay pending");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error:?}");
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_eq!(f.world.read_physical(&displaced), Some(edited.clone()));
    assert_eq!(f.world.read_file("Ubuntu", &claude_logical()), None);
    assert_eq!(
        alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).len(),
        2,
        "the changed displaced original and reserved stage are kept"
    );

    // Undo: same proof after the undo displace rename.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    f.world.fail_rename_at(Some(1));
    let error =
        undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect_err("partial undo");
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    let store = Store::new(&f.state);
    let displaced = pending_displaced_physical(&store, 0);
    f.world.write_physical_in_place(&displaced, &edited);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::recover_pending_world(&context, &store, &f.world)
        .expect_err("changed displaced original must stay pending");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error:?}");
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_eq!(f.world.read_physical(&displaced), Some(edited));
    assert_eq!(f.world.read_file("Ubuntu", &claude_logical()), None);
    assert!(store.load_record(&context.key()).unwrap().is_some());
}

#[test]
fn cleanup_preserves_a_retained_original_edited_at_delete() {
    let f = fixture();
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n";
    let edited = b"{\"env\":{\"OLD\":\"2\"}}\n";
    f.world
        .write_file("Ubuntu", &claude_logical(), original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let key = key();
    f.world.mutate_next_remove(edited);
    let error = configure(&f.world, &context, &f.state, &key, &catalog(&key), None)
        .expect_err("the newly edited retained original must not be removed");
    let store = Store::new(&f.state);
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_eq!(
        f.world
            .read_physical(&pending_displaced_physical(&store, 0)),
        Some(edited.to_vec())
    );
}

#[test]
fn replace_and_undo_on_a_share_finish_without_leftovers_or_pending_recovery() {
    let f = fixture();
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n";
    f.world
        .write_file("Ubuntu", &claude_logical(), original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    let folder = f.world.view_path("Ubuntu", &format!("{HOME}/.claude"));
    let key = key();
    let store = Store::new(&f.state);

    configure(&f.world, &context, &f.state, &key, &catalog(&key), None).expect("replace");
    assert_ne!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original.to_vec())
    );
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&folder).is_empty());

    undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge).expect("undo");
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original.to_vec())
    );
    assert!(store.pending_records().unwrap().is_empty());
    assert!(alloto_leftovers(&folder).is_empty());
}

#[test]
fn cleanup_refuses_a_changed_displaced_original_for_replace_and_undo() {
    let key = key();
    let catalog = catalog(&key);
    let original = b"{\"env\":{\"OLD\":\"1\"}}\n".to_vec();
    let edited = b"{\"user\":\"edited-before-cleanup\"}\n".to_vec();

    // Replace cleanup retained the source after a failed removal; the user
    // then edits that retained object in place. Recovery keeps it.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    f.world.take_fault_remove(true);
    let error = configure(&f.world, &context, &f.state, &key, &catalog, None)
        .expect_err("cleanup removal failure");
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    let store = Store::new(&f.state);
    assert_eq!(store.pending_records().unwrap().len(), 1);
    let displaced = pending_displaced_physical(&store, 0);
    let configured = f.world.read_file("Ubuntu", &claude_logical()).unwrap();
    f.world.write_physical_in_place(&displaced, &edited);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::recover_pending_world(&context, &store, &f.world)
        .expect_err("changed retained source must stay pending");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error:?}");
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_eq!(f.world.read_physical(&displaced), Some(edited.clone()));
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(configured)
    );
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).len() == 1);

    // Positive control: an unchanged retained source is cleaned by the next
    // explicit action.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    f.world.take_fault_remove(true);
    assert_eq!(
        configure(&f.world, &context, &f.state, &key, &catalog, None)
            .expect_err("cleanup removal failure")
            .code,
        ErrorCode::RecoveryRequired
    );
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    super::recover_pending_world(&context, &store, &f.world).expect("unchanged cleanup recovers");
    drop(_lock);
    assert!(store.pending_records().unwrap().is_empty());
    assert!(
        store
            .load_record(&context.key())
            .unwrap()
            .is_some_and(|r| r.is_applied())
    );
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());

    // Undo cleanup: the retained published generation changed before cleanup
    // is kept, and the restored original target is untouched.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    f.world.take_fault_remove(true);
    let error = undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge)
        .expect_err("undo cleanup removal failure");
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    let store = Store::new(&f.state);
    assert_eq!(store.pending_records().unwrap().len(), 1);
    let displaced = pending_displaced_physical(&store, 0);
    f.world.write_physical_in_place(&displaced, &edited);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    let error = super::recover_pending_world(&context, &store, &f.world)
        .expect_err("changed retained undo source must stay pending");
    drop(_lock);
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error:?}");
    assert_eq!(store.pending_records().unwrap().len(), 1);
    assert_eq!(f.world.read_physical(&displaced), Some(edited));
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original.clone())
    );

    // Positive control: unchanged undo cleanup finishes on the next explicit
    // action even though the active record was already archived.
    let f = fixture();
    f.world
        .write_file("Ubuntu", &claude_logical(), &original, 0o600);
    let context = wsl_context(&f.world, "Ubuntu", "claude-code", &f.state);
    configure(&f.world, &context, &f.state, &key, &catalog, None).expect("configure");
    f.world.take_fault_remove(true);
    assert_eq!(
        undo(&f.world, &context, &f.state, UndoPolicy::AllowMerge)
            .expect_err("undo cleanup removal failure")
            .code,
        ErrorCode::RecoveryRequired
    );
    let store = Store::new(&f.state);
    let _lock = SetupLock::acquire(&f.state, Vec::<PathBuf>::new()).unwrap();
    super::recover_pending_world(&context, &store, &f.world)
        .expect("unchanged undo cleanup recovers");
    drop(_lock);
    assert!(store.pending_records().unwrap().is_empty());
    assert!(store.load_record(&context.key()).unwrap().is_none());
    assert_eq!(
        f.world.read_file("Ubuntu", &claude_logical()),
        Some(original)
    );
    assert!(alloto_leftovers(&f.world.view_path("Ubuntu", &format!("{HOME}/.claude"))).is_empty());
}
