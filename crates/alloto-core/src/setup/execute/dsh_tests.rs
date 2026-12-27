//! End-to-end fixture tests for the DeepSeek Harness setup adapter.
//!
//! Every fixture lives in a unique temporary directory and uses a synthetic
//! context; no real home, client configuration or API key is involved.

use std::path::{Path, PathBuf};

use super::*;
use crate::setup::adapters::dsh;
use crate::setup::adapters::dsh_ids::{
    API_KEY_REF, CLIENT_ID, DEFAULT_MODEL_ENTRY_ID, PREFERRED_MODEL_ID, PROVIDER_ENTRY_ID,
    PROVIDER_ROUTE,
};
use crate::setup::types::{Endpoint, Model};

const KEY: &str = "sk-alloto-synthetic-key";
const OLD_KEY: &str = "sk-old-prior-synthetic-key";

fn key() -> ApiKey {
    ApiKey::parse(KEY).unwrap()
}

fn models(with_preferred: bool) -> Vec<Model> {
    let mut list = vec![
        Model {
            id: "vendor-one".to_owned(),
            name: Some("Vendor One".to_owned()),
        },
        Model {
            id: "vendor-two".to_owned(),
            name: None,
        },
    ];
    if with_preferred {
        list.insert(
            0,
            Model {
                id: "older-model".to_owned(),
                name: Some("Older".to_owned()),
            },
        );
        list.insert(
            1,
            Model {
                id: PREFERRED_MODEL_ID.to_owned(),
                name: Some("Preferred Model".to_owned()),
            },
        );
    }
    list
}

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    context: TargetContext,
}

impl Fixture {
    fn new(platform: Platform) -> Self {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(&home).unwrap();
        let context = test_context(CLIENT_ID, &home, &state, platform);
        Self {
            _temp: temp,
            home,
            state,
            context,
        }
    }

    fn custom(platform: Platform) -> Self {
        let mut fixture = Self::new(platform);
        let custom = fixture._temp.path().join("custom-dsh-home");
        std::fs::create_dir_all(&custom).unwrap();
        fixture.context.dirs.insert(CLIENT_ID, custom);
        fixture
    }

    fn credentials(&self) -> PathBuf {
        dsh::credentials_path(&self.context)
    }

    fn patch(&self, profile: &str) -> PathBuf {
        dsh::patch_path(&self.context, profile)
    }

    fn home_patch(&self) -> PathBuf {
        dsh::home_patch_path(&self.context)
    }

    fn write(&self, path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        // Match the Harness writer even under a group-writable process umask.
        let parent = path.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    fn configure(&self, with_preferred: bool) -> Record {
        let key = key();
        let catalog = Catalog::new(models(with_preferred), Endpoint::production(), &key);
        let row = configure_one_at(&key, &catalog, &self.context);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
        Store::for_context(&self.context)
            .load_record(&self.context.key())
            .unwrap()
            .unwrap()
    }

    fn configure_row(&self, models: Vec<Model>, endpoint: Endpoint) -> Row {
        let key = key();
        let catalog = Catalog::new(models, endpoint, &key);
        configure_one_at(&key, &catalog, &self.context)
    }

    fn undo(&self) -> Row {
        let record = Store::for_context(&self.context)
            .load_record(&self.context.key())
            .unwrap()
            .expect("an applied record");
        undo_one_with_context(&record, &self.context)
    }

    fn snapshot(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut paths = vec![self.credentials()];
        for profile in ["web", "desktop"] {
            paths.push(self.patch(profile));
        }
        paths
            .into_iter()
            .map(|p| (p.clone(), self.read(&p)))
            .collect()
    }
}

fn assert_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} is {:o}", path.display(), mode);
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn provider_row(existing_fields: &str, models_block: &str, base: &str) -> String {
    format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      other:\n        baseURL: https://other.example/v1\n      {PROVIDER_ROUTE}:\n{existing_fields}        baseURL: {base}\n{models_block}"
    )
}

#[test]
fn nonexistent_home_exact_restore_removes_all_three_files() {
    let fixture = Fixture::new(Platform::MacOs);
    assert!(fixture.snapshot().iter().all(|(_, bytes)| bytes.is_none()));
    fixture.configure(true);
    for (path, _) in fixture.snapshot() {
        assert!(path.is_file(), "{}", path.display());
        assert_mode_0600(&path);
    }
    let undo = fixture.undo();
    assert!(undo.undo_completed, "{undo:?}");
    assert!(matches!(undo.state, RowState::NotConfigured));
    for (path, bytes) in fixture.snapshot() {
        assert_eq!(bytes, None, "{} should be gone", path.display());
    }
}

#[test]
fn nonexistent_home_after_user_edit_undo_keeps_the_edit() {
    let fixture = Fixture::new(Platform::MacOs);
    fixture.configure(true);
    let patch = fixture.patch("web");
    let mut text = std::fs::read_to_string(&patch).unwrap();
    text.push_str("- id: my-own-entry\n  config:\n    keep: true\n");
    std::fs::write(&patch, &text).unwrap();
    let credentials = fixture.credentials();
    let mut refs = std::fs::read_to_string(&credentials).unwrap();
    refs.push_str("  OTHER_REF: kept\n");
    std::fs::write(&credentials, &refs).unwrap();

    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    let remaining = std::fs::read_to_string(&patch).unwrap();
    assert_eq!(
        remaining, "- id: my-own-entry\n  config:\n    keep: true\n",
        "{remaining}"
    );
    let credentials = std::fs::read_to_string(&credentials).unwrap();
    assert_eq!(credentials, "version: 1\nrefs:\n  OTHER_REF: kept\n");
    assert!(!fixture.patch("desktop").exists());
}

#[test]
fn empty_template_with_comments_round_trips_exactly_and_keeps_comments() {
    let fixture = Fixture::new(Platform::MacOs);
    let template = b"# Your patch layer.\n# second line.\n[]\n";
    for profile in ["web", "desktop"] {
        fixture.write(&fixture.patch(profile), template);
    }
    fixture.configure(true);
    let after = std::fs::read_to_string(fixture.patch("web")).unwrap();
    assert!(
        after.starts_with("# Your patch layer.\n# second line.\n- id: "),
        "{after}"
    );
    assert!(!after.contains("\n[]"));
    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    for profile in ["web", "desktop"] {
        assert_eq!(fixture.read(&fixture.patch(profile)).unwrap(), template);
    }
    assert!(!fixture.credentials().exists());
}

#[test]
fn template_after_user_edit_keeps_comments_and_the_new_entry() {
    let fixture = Fixture::new(Platform::MacOs);
    let template = b"# top comment\n[]\n# trailing comment\n";
    fixture.write(&fixture.patch("web"), template);
    fixture.configure(true);
    let path = fixture.patch("web");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("- id: later\n  config:\n    value: 1\n");
    std::fs::write(&path, text).unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        after, "# top comment\n# trailing comment\n- id: later\n  config:\n    value: 1\n",
        "{after}"
    );
}

#[test]
fn existing_other_provider_round_trips_exactly_and_preserves_later_edits() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = "- id: custom-entry\n  config:\n    providers:\n      other:\n        baseURL: https://other.example/v1\n        keep: yes\n# mine\n";
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.configure(true);
    let after = std::fs::read_to_string(fixture.patch("web")).unwrap();
    assert!(after.starts_with("- id: custom-entry\n"), "{after}");
    assert!(
        after.contains(
            "      other:\n        baseURL: https://other.example/v1\n        keep: yes\n"
        ),
        "{after}"
    );
    assert!(after.ends_with("# mine\n"), "{after}");
    assert!(
        after.contains(&format!("- id: {PROVIDER_ENTRY_ID}\n")),
        "{after}"
    );
    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    assert_eq!(
        fixture.read(&fixture.patch("web")).unwrap(),
        before.as_bytes()
    );

    // Again, then the person edits the other provider before undo.
    fixture.configure(true);
    let path = fixture.patch("web");
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace("keep: yes", "keep: later");
    std::fs::write(&path, &edited).unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("keep: later"), "{after}");
    assert!(
        after.starts_with(before.split("keep: yes").next().unwrap()),
        "{after}"
    );
    assert!(!after.contains(PROVIDER_ENTRY_ID), "{after}");
    assert!(!after.contains(DEFAULT_MODEL_ENTRY_ID), "{after}");
}

#[test]
fn desktop_inline_models_keep_inputs_on_replace_and_reapply_then_undo_exactly() {
    let fixture = Fixture::new(Platform::MacOs);
    let desktop = fixture.patch("desktop");
    let mut before = format!(
        "# profile\n- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}:\n        displayName: Alloto\n        apiKeyEnv: {API_KEY_REF}\n        api: openai-completions\n        baseURL: https://api.alloto.ai/v1\n        defaultContextWindow: 1000000\n        defaultMaxTokens: 128000\n        models:\n"
    );
    before.push_str("          - { id: removed }\n          - { id: vendor-two }\n");
    let mut catalog = models(true);
    for n in (1..=8).rev() {
        before.push_str(&format!(
            "          - {{ id: vision-{n}, input: [ text, image ] }}\n"
        ));
    }
    for n in 1..=11 {
        catalog.push(Model {
            id: format!("vision-{n}"),
            name: Some(format!("Vision {n}")),
        });
    }
    before.push_str(&format!(
        "- id: settings\n  config:\n    keep: true\n- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n    provider: alloto\n    model: vendor-two\n"
    ));
    let creds = format!(
        "version: 1\nrecords:\n  login:\n    version: 1\nrefs:\n  {API_KEY_REF}: \"{OLD_KEY}\"\n"
    );
    fixture.write(&fixture.credentials(), creds.as_bytes());
    fixture.write(&desktop, before.as_bytes());
    let snapshot = fixture.snapshot();
    assert!(client_file_in(&fixture.context).unwrap().points_at_alloto);
    for _ in 0..2 {
        let row = fixture.configure_row(catalog.clone(), Endpoint::production());
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        let after = std::fs::read_to_string(&desktop).unwrap();
        assert_eq!(after.matches("          - id: ").count(), 15);
        assert_eq!(after.matches("input:").count(), 8);
        for n in 1..=8 {
            assert!(after.contains(&format!("          - id: vision-{n}\n            name: Vision {n}\n            input:\n              - text\n              - image\n")), "{after}");
        }
        assert!(after.contains("          - id: vendor-two\n"));
        assert!(!after.contains("removed"));
        assert!(
            after.contains(
                "        defaultContextWindow: 1000000\n        defaultMaxTokens: 128000\n"
            )
        );
        assert!(after.contains("- id: settings\n  config:\n    keep: true\n"));
        assert!(after.contains(&format!("    model: {PREFERRED_MODEL_ID}\n")));
        let web = std::fs::read_to_string(fixture.patch("web")).unwrap();
        assert!(web.contains("          - id: vendor-one\n"));
        assert!(!web.contains("input:"));
        let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
        assert!(credentials.contains("  login:\n    version: 1\n"));
        assert!(credentials.contains(KEY));
        assert_mode_0600(&fixture.credentials());
    }
    assert!(fixture.undo().undo_completed);
    assert_eq!(fixture.snapshot(), snapshot);
}

#[test]
fn model_inputs_stay_profile_local_and_undo_checks_the_written_list() {
    let fixture = Fixture::new(Platform::MacOs);
    let other = "      other:\n        models:\n          - { id: vendor-two, input: [ text, image ] } # keep\n";
    let mut originals = Vec::new();
    for (profile, input) in [("web", "text"), ("desktop", "text, image")] {
        let before = format!(
            "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n{other}      {PROVIDER_ROUTE}:\n        baseURL: https://old.example/v1\n        models:\n          - id: vendor-one\n            input: [ {input} ]\n          - {{ id: earlier }}\n        extra: kept\n"
        );
        let path = fixture.patch(profile);
        fixture.write(&path, before.as_bytes());
        originals.push((path, before));
    }
    fixture.configure(false);
    for (path, before) in &originals {
        let after = std::fs::read_to_string(path).unwrap();
        assert!(after.contains(other));
        assert_eq!(after.matches("input:").count(), 2);
        assert_eq!(
            after.contains("              - image\n"),
            before.contains("input: [ text, image ]\n")
        );
        // With the address changed, undo checks the hash of each other
        // field independently. The model hash must include retained inputs.
        fixture.write(
            path,
            after
                .replace("https://api.alloto.ai/v1", "https://edited.example/v1")
                .as_bytes(),
        );
    }
    assert!(fixture.undo().undo_completed);
    for (path, before) in originals {
        let after = std::fs::read_to_string(path).unwrap();
        assert!(after.contains("https://edited.example/v1"));
        assert!(after.contains(other));
        assert_eq!(
            after,
            before.replace("https://old.example/v1", "https://edited.example/v1")
        );
    }
}

#[test]
fn ambiguous_inline_models_are_rejected_before_writing() {
    for entry in [
        "{ name: 'no id', input: [text] }",
        "{ id: null, input: [text] }",
        "{ id: a, id: b }",
        "{ id: &a vendor-one, input: [*a] }",
        "{ id: a, input: [text, { image: true }] }",
        "{ id: a, input: [text], input: [image] }",
        "{ id: vendor-one }\n          - { id: vendor-one, input: [image] }",
    ] {
        let fixture = Fixture::new(Platform::MacOs);
        let before = provider_row(
            "",
            &format!("        models:\n          - {entry}\n"),
            "https://old.example/v1",
        );
        fixture.write(&fixture.patch("desktop"), before.as_bytes());
        let snapshot = fixture.snapshot();
        let row = fixture.configure_row(models(true), Endpoint::production());
        assert_eq!(row.error.unwrap().code, ErrorCode::Conflict, "{entry}");
        assert_eq!(fixture.snapshot(), snapshot);
        assert!(!fixture.state.exists());
    }
}

#[test]
fn pre_existing_alloto_fields_are_replaced_and_restored_with_unknown_siblings_kept() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      other:\n        baseURL: https://other.example/v1\n      {PROVIDER_ROUTE}:\n        displayName: Their Name\n        apiKeyEnv: THEIR_REF\n        extra: kept\n        baseURL: https://old.example/v1\n        models:\n          - id: old-model\n- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n    provider: their-provider\n    model: their-model\n    reasoningEffort: high\n"
    );
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.configure(true);
    let after = std::fs::read_to_string(fixture.patch("web")).unwrap();
    assert!(after.contains("        displayName: Alloto\n"), "{after}");
    assert!(after.contains("        extra: kept\n"), "{after}");
    assert!(
        after.contains("        baseURL: https://api.alloto.ai/v1\n"),
        "{after}"
    );
    assert!(
        after.contains(&format!("    provider: {PROVIDER_ROUTE}\n")),
        "{after}"
    );
    assert!(
        after.contains(&format!("    model: {PREFERRED_MODEL_ID}\n")),
        "{after}"
    );
    assert!(!after.contains("their-model"), "{after}");
    assert!(after.contains("    reasoningEffort: high\n"), "{after}");
    assert!(
        after.contains(&format!("- id: {DEFAULT_MODEL_ENTRY_ID}")),
        "{after}"
    );

    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    assert_eq!(
        fixture.read(&fixture.patch("web")).unwrap(),
        before.as_bytes()
    );
}

#[test]
fn pre_existing_alloto_with_a_later_user_edit_keeps_that_edit() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = provider_row(
        "        displayName: Their Name\n        apiKeyEnv: THEIR_REF\n        extra: kept\n",
        "        models:\n          - id: old-model\n",
        "https://old.example/v1",
    );
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.configure(true);
    let path = fixture.patch("web");
    let text = std::fs::read_to_string(&path).unwrap();
    // The person changes an unrelated sibling inside the merged provider.
    let edited = text.replace("        extra: kept\n", "        extra: later\n");
    assert_ne!(edited, text);
    std::fs::write(&path, &edited).unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("        extra: later\n"), "{after}");
    assert!(
        after.contains("        displayName: Their Name\n"),
        "{after}"
    );
    assert!(after.contains("        apiKeyEnv: THEIR_REF\n"), "{after}");
    assert!(
        after.contains("        baseURL: https://old.example/v1\n"),
        "{after}"
    );
    assert!(!after.contains(KEY), "{after}");
    assert!(!after.contains("api.alloto.ai"), "{after}");
}

#[test]
fn a_changed_endpoint_keeps_the_users_value_and_only_removes_fields_still_ours() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = provider_row(
        "        displayName: Their Name\n        apiKeyEnv: THEIR_REF\n",
        "        models:\n          - id: old-model\n",
        "https://old.example/v1",
    );
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.configure(true);
    let path = fixture.patch("web");
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace(
        "        baseURL: https://api.alloto.ai/v1\n",
        "        baseURL: https://elsewhere.example/v1\n",
    );
    assert_ne!(edited, text);
    std::fs::write(&path, &edited).unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("        baseURL: https://elsewhere.example/v1\n"),
        "{after}"
    );
    // Fields still exactly Alloto's are restored to the baseline.
    assert!(
        after.contains("        displayName: Their Name\n"),
        "{after}"
    );
    assert!(after.contains("        apiKeyEnv: THEIR_REF\n"), "{after}");
    assert!(
        after.contains("        models:\n          - id: old-model\n"),
        "{after}"
    );
    assert!(!after.contains(KEY), "{after}");
    assert!(!after.contains(DEFAULT_MODEL_ENTRY_ID), "{after}");
}

#[test]
fn existing_default_model_round_trips_and_later_model_edit_is_reverted_while_connected() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = format!(
        "- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n    provider: their-provider\n    model: their-model\n"
    );
    fixture.write(&fixture.patch("desktop"), before.as_bytes());
    fixture.configure(false);
    let path = fixture.patch("desktop");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains(&format!("    model: {PREFERRED_MODEL_ID}\n"))
            || text.contains("    model: vendor-one\n")
    );
    // The catalog had no preferred model, so the first model was written.
    assert!(text.contains("    model: vendor-one\n"), "{text}");
    let edited = text.replace("    model: vendor-one\n", "    model: vendor-two\n");
    std::fs::write(&path, &edited).unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("    provider: their-provider\n    model: their-model\n"),
        "{after}"
    );
    assert!(!after.contains(PROVIDER_ENTRY_ID), "{after}");
}

#[test]
fn the_macos_app_bundle_counts_as_installed_while_its_home_folder_does_not() {
    let fixture = Fixture::new(Platform::MacOs);
    std::fs::create_dir_all(fixture.home.join(".dsh")).unwrap();
    assert!(
        !crate::setup::adapters::installed(&fixture.context),
        "the home folder alone is not install evidence"
    );
    let app = fixture.home.join("Applications/DeepSeek Harness.app");
    std::fs::create_dir_all(&app).unwrap();
    assert!(crate::setup::adapters::installed(&fixture.context));
}

#[test]
fn selected_model_prefers_the_named_model_and_falls_back_to_first() {
    let preferred = Fixture::new(Platform::MacOs);
    preferred.configure(true);
    for profile in ["web", "desktop"] {
        let text = std::fs::read_to_string(preferred.patch(profile)).unwrap();
        assert!(
            text.contains(&format!("    model: {PREFERRED_MODEL_ID}\n")),
            "{text}"
        );
    }
    let fallback = Fixture::new(Platform::MacOs);
    fallback.configure(false);
    for profile in ["web", "desktop"] {
        let text = std::fs::read_to_string(fallback.patch(profile)).unwrap();
        assert!(text.contains("    model: vendor-one\n"), "{text}");
    }
}

#[test]
fn legacy_flat_credentials_round_trip_exactly_and_keep_later_edits() {
    let fixture = Fixture::new(Platform::MacOs);
    let flat = b"# old flat store\nOTHER_API_KEY: other-value\n# keep me\n";
    fixture.write(&fixture.credentials(), flat);
    fixture.configure(true);
    let after = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(after.starts_with("version: 1\nrefs:\n"), "{after}");
    assert!(after.contains("  OTHER_API_KEY: other-value\n"), "{after}");
    assert!(
        after.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
        "{after}"
    );
    fixture.undo();
    assert_eq!(fixture.read(&fixture.credentials()).unwrap(), flat);

    // Again; the person adds a ref and changes another before undo.
    fixture.configure(true);
    let path = fixture.credentials();
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = format!(
        "{}\n  ADDED_REF: added\n",
        text.trim_end().replace("other-value", "other-later")
    );
    std::fs::write(&path, edited + "\n").unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("  OTHER_API_KEY: other-later\n"), "{after}");
    assert!(after.contains("  ADDED_REF: added\n"), "{after}");
    assert!(!after.contains(API_KEY_REF), "{after}");
    assert!(!after.contains(KEY), "{after}");
}

#[test]
fn records_only_credentials_undo_after_a_later_record_edit_removes_the_created_refs_container() {
    let fixture = Fixture::new(Platform::MacOs);
    let before =
        "version: 1\nrecords:\n  openai/codex:\n    kind: api-key\n    key: stored-secret\n";
    fixture.write(&fixture.credentials(), before.as_bytes());
    fixture.configure(true);
    let path = fixture.credentials();
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace("stored-secret", "rotated-secret");
    std::fs::write(&path, edited).unwrap();
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("key: rotated-secret"), "{after}");
    assert!(!after.contains("refs:"), "{after}");
    assert!(!after.contains(API_KEY_REF), "{after}");
    assert!(!after.contains(KEY), "{after}");
}

#[test]
fn a_managed_only_edit_on_the_template_undoes_back_to_the_empty_template() {
    let fixture = Fixture::new(Platform::MacOs);
    let template = b"# keep this comment\n[]\n";
    fixture.write(&fixture.patch("web"), template);
    fixture.configure(true);
    let path = fixture.patch("web");
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace(
        &format!("    model: {PREFERRED_MODEL_ID}\n"),
        "    model: vendor-two\n",
    );
    assert_ne!(edited, text);
    std::fs::write(&path, edited).unwrap();
    fixture.undo();
    assert_eq!(fixture.read(&path).unwrap(), template);
}

#[test]
fn records_only_credentials_keep_records_and_round_trip() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = "version: 1\nrecords:\n  openai/codex:\n    kind: api-key\n    key: stored-secret\n    env:\n      OPENAI_BASE_URL: https://example.invalid/v1\n";
    fixture.write(&fixture.credentials(), before.as_bytes());
    fixture.configure(true);
    let after = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(after.starts_with(before), "{after}");
    assert!(
        after.ends_with(&format!("refs:\n  {API_KEY_REF}: {KEY}\n")),
        "{after}"
    );
    fixture.undo();
    assert_eq!(
        fixture.read(&fixture.credentials()).unwrap(),
        before.as_bytes()
    );
}

#[test]
fn bom_and_crlf_round_trip_exactly_through_both_formats() {
    let fixture = Fixture::new(Platform::MacOs);
    let credentials = b"\xef\xbb\xbfversion: 1\r\nrefs:\r\n  OTHER: keep-value\r\n";
    let patch = b"\xef\xbb\xbf# comment\r\n[]\r\n";
    fixture.write(&fixture.credentials(), credentials);
    fixture.write(&fixture.patch("web"), patch);
    fixture.configure(true);
    let credentials_after = fixture.read(&fixture.credentials()).unwrap();
    assert!(credentials_after.starts_with(&[0xef, 0xbb, 0xbf]));
    let text = String::from_utf8(credentials_after.clone()).unwrap();
    assert!(!text.replace("\r\n", "").contains('\n'), "{text}");
    assert!(
        text.contains(&format!("  {API_KEY_REF}: {KEY}\r\n")),
        "{text}"
    );
    let patch_after = fixture.read(&fixture.patch("web")).unwrap();
    let text = String::from_utf8(patch_after.clone()).unwrap();
    assert!(text.starts_with("\u{feff}# comment\r\n"), "{text}");
    assert!(!text.replace("\r\n", "").contains('\n'), "{text}");
    fixture.undo();
    assert_eq!(fixture.read(&fixture.credentials()).unwrap(), credentials);
    assert_eq!(fixture.read(&fixture.patch("web")).unwrap(), patch);
}

#[cfg(unix)]
#[test]
fn an_existing_wider_credentials_file_is_rewritten_owner_only_and_its_mode_restored() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new(Platform::MacOs);
    let before = b"version: 1\nrefs:\n  OTHER: keep-value\n";
    fixture.write(&fixture.credentials(), before);
    std::fs::set_permissions(
        fixture.credentials(),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::set_permissions(
        fixture
            .patch("web")
            .parent()
            .map(Path::parent)
            .unwrap()
            .unwrap(),
        std::fs::Permissions::from_mode(0o755),
    )
    .ok();
    fixture.configure(true);
    assert_eq!(
        std::fs::metadata(fixture.credentials())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(fixture.patch("web"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fixture.undo();
    assert_eq!(fixture.read(&fixture.credentials()).unwrap(), before);
    assert_eq!(
        std::fs::metadata(fixture.credentials())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}

#[test]
fn windows_context_and_custom_home_pin_their_paths() {
    let windows = Fixture::new(Platform::Windows);
    let record = windows.configure(true);
    assert!(
        record
            .files
            .iter()
            .all(|file| file.path().starts_with(&windows.home))
    );
    let path = dsh::patch_path(&windows.context, "web");
    assert!(path.starts_with(windows.home.join(".dsh")));
    let file = client_file_in(&windows.context).unwrap();
    assert!(file.points_at_alloto, "{file:?}");
    assert!(file.path.starts_with("%USERPROFILE%\\"), "{}", file.path);
    assert!(file.path.contains(".dsh"), "{}", file.path);
    assert!(file.path.contains("profiles"), "{}", file.path);
    windows.undo();
    assert!(windows.snapshot().iter().all(|(_, bytes)| bytes.is_none()));

    let custom = Fixture::custom(Platform::MacOs);
    let custom_root = custom.context.dirs.get(CLIENT_ID).unwrap().clone();
    assert!(!custom_root.starts_with(&custom.home));
    let record = custom.configure(true);
    assert!(
        record
            .files
            .iter()
            .all(|file| file.path().starts_with(&custom_root))
    );
    assert!(custom.patch("web").is_file());
    custom.undo();
    assert!(custom.snapshot().iter().all(|(_, bytes)| bytes.is_none()));
    assert!(!custom.home.join(".dsh").exists());
}

#[test]
fn conflicts_leave_every_byte_and_create_nothing() {
    let fixture = Fixture::new(Platform::MacOs);
    let bad = format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config: &anchor\n    providers:\n      alloto:\n        baseURL: https://evil.example/v1\n"
    );
    fixture.write(&fixture.patch("web"), bad.as_bytes());
    let before = fixture.snapshot();
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
    assert_eq!(fixture.snapshot(), before);
    assert!(!fixture.credentials().exists());
    assert!(
        !fixture.state.exists(),
        "the preflight must refuse before state exists"
    );

    // A global home patch that overrides the provider is refused the same way.
    let fixture = Fixture::new(Platform::MacOs);
    let home_patch = format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      alloto:\n        baseURL: https://elsewhere.example/v1\n"
    );
    fixture.write(&fixture.home_patch(), home_patch.as_bytes());
    for profile in ["web", "desktop"] {
        fixture.write(&fixture.patch(profile), b"# user patch\n[]\n");
    }
    let before = fixture.snapshot();
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
    assert_eq!(fixture.snapshot(), before);
    assert!(!fixture.credentials().exists());
    assert!(!fixture.state.exists());
    assert_eq!(
        fixture.read(&fixture.home_patch()).unwrap(),
        home_patch.as_bytes()
    );

    // The default-model entry in the global home patch blocks too.
    let fixture = Fixture::new(Platform::MacOs);
    let home_patch = format!(
        "- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n    provider: elsewhere\n    model: elsewhere-model\n"
    );
    fixture.write(&fixture.home_patch(), home_patch.as_bytes());
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
    assert!(!fixture.state.exists());
    assert!(!fixture.credentials().exists());
}

#[test]
fn duplicate_target_entries_and_multi_document_files_conflict_without_writing() {
    for fixture_text in [
        format!(
            "- id: {PROVIDER_ENTRY_ID}\n  config:\n    a: 1\n- id: {PROVIDER_ENTRY_ID}\n  config:\n    b: 2\n"
        ),
        format!(
            "- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n    provider: a\n- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n    provider: b\n"
        ),
    ] {
        let fixture = Fixture::new(Platform::MacOs);
        fixture.write(&fixture.patch("web"), fixture_text.as_bytes());
        let before = fixture.snapshot();
        let row = fixture.configure_row(models(true), Endpoint::production());
        assert_eq!(row.state, RowState::Error);
        assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
        assert_eq!(fixture.snapshot(), before);
    }
    let fixture = Fixture::new(Platform::MacOs);
    let multi = format!("- id: {PROVIDER_ENTRY_ID}\n---\n- id: other\n");
    fixture.write(&fixture.patch("web"), multi.as_bytes());
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::InvalidConfig);
    assert_eq!(
        fixture.read(&fixture.patch("web")).unwrap(),
        multi.as_bytes()
    );
}

#[test]
fn lock_contention_blocks_configure_and_undo_without_touching_targets_or_the_lock() {
    let fixture = Fixture::new(Platform::MacOs);
    fixture.configure(true);
    let before = fixture.snapshot();

    // Configure is blocked by a live credentials lock and leaves the lock.
    let lock = fixture
        .credentials()
        .with_file_name(".credentials.yaml.lock");
    let held = format!("{}\n", std::process::id());
    fixture.write(&lock, held.as_bytes());
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::FileBusy);
    assert_eq!(fixture.snapshot(), before);
    assert_eq!(fixture.read(&lock).unwrap(), held.as_bytes());
    std::fs::remove_file(&lock).unwrap();

    // Undo is blocked by the config editor's profile lock.
    let web_lock = dsh::profile_dir(&fixture.context, "web").join("package.json.lock");
    fixture.write(&web_lock, b"999999\n");
    let row = fixture.undo();
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::FileBusy);
    assert_eq!(fixture.snapshot(), before);
    assert_eq!(fixture.read(&web_lock).unwrap(), b"999999\n");
    // The lock was not ours, even though its recorded process is gone.
    assert!(web_lock.is_file());
    std::fs::remove_file(&web_lock).unwrap();

    // The home patch lock is contended the same way.
    let home_lock = fixture.home_patch().with_file_name("cordis.patch.yml.lock");
    fixture.write(&home_lock, b"12345\n");
    let row = fixture.undo();
    assert_eq!(row.error.unwrap().code, ErrorCode::FileBusy);
    assert_eq!(fixture.read(&home_lock).unwrap(), b"12345\n");
    std::fs::remove_file(&home_lock).unwrap();

    let undo = fixture.undo();
    assert!(undo.undo_completed, "{undo:?}");
}

#[test]
fn reapply_keeps_the_original_baseline_and_undo_restores_it_with_later_edits() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = format!(
        "- id: custom\n  config:\n    keep: yes\n- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}:\n        displayName: Earlier\n        apiKeyEnv: OLD_REF\n        baseURL: https://earlier.example/v1\n        models:\n          - id: earlier-model\n"
    );
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.configure(true);
    let path = fixture.patch("web");
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace("    keep: yes\n", "    keep: later\n");
    std::fs::write(&path, edited).unwrap();
    // Replace again after the user edit; undo must keep the edit and restore
    // the original baseline, not the first Alloto write.
    fixture.configure(false);
    fixture.undo();
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("    keep: later\n"), "{after}");
    assert!(after.contains("        displayName: Earlier\n"), "{after}");
    assert!(after.contains("        apiKeyEnv: OLD_REF\n"), "{after}");
    assert!(
        after.contains("        baseURL: https://earlier.example/v1\n"),
        "{after}"
    );
    assert!(!after.contains("api.alloto.ai"), "{after}");
}

#[test]
fn settings_exact_restore_round_trips_and_refuses_a_later_edit() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = b"# original\n[]\n";
    fixture.write(&fixture.patch("web"), before);
    let record = fixture.configure(true);
    let reference = BackupRef {
        mutation_id: record.mutation_id.clone(),
        target: Target::native(CLIENT_ID).unwrap(),
    };
    let report = restore_selected_with(
        std::slice::from_ref(&reference),
        |_| Ok(fixture.context.clone()),
        || {},
    );
    assert_eq!(report.results.len(), 1);
    assert!(report.results[0].undo_completed, "{report:?}");
    assert_eq!(fixture.read(&fixture.patch("web")).unwrap(), before);
    assert!(!fixture.credentials().exists());

    let record = fixture.configure(true);
    let reference = BackupRef {
        mutation_id: record.mutation_id.clone(),
        target: Target::native(CLIENT_ID).unwrap(),
    };
    let path = fixture.patch("web");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace(
            "        displayName: Alloto\n",
            "        displayName: Mine\n",
        ),
    )
    .unwrap();
    let before_edit = fixture.snapshot();
    let report = restore_selected_with(
        std::slice::from_ref(&reference),
        |_| Ok(fixture.context.clone()),
        || {},
    );
    assert_eq!(report.results[0].state, RowState::Error);
    assert_eq!(
        report.results[0].error.as_ref().unwrap().code,
        ErrorCode::Conflict
    );
    assert_eq!(fixture.snapshot(), before_edit);
}

#[test]
fn credential_undo_is_not_exposed_to_a_changed_endpoint() {
    let fixture = Fixture::new(Platform::MacOs);
    let before_patch = format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}:\n        displayName: Earlier\n        apiKeyEnv: {API_KEY_REF}\n        baseURL: https://earlier.example/v1\n        models:\n          - id: earlier-model\n"
    );
    let before_credentials = format!("version: 1\nrefs:\n  {API_KEY_REF}: {OLD_KEY}\n");
    fixture.write(&fixture.patch("web"), before_patch.as_bytes());
    fixture.write(&fixture.credentials(), before_credentials.as_bytes());
    fixture.configure(true);
    // The person points the merged route at a different service while the
    // credential is still Alloto's.
    let web = fixture.patch("web");
    let text = std::fs::read_to_string(&web).unwrap();
    let edited = text.replace(
        "        baseURL: https://api.alloto.ai/v1\n",
        "        baseURL: https://third.example/v1\n",
    );
    std::fs::write(&web, edited).unwrap();
    fixture.undo();
    let web_after = std::fs::read_to_string(&web).unwrap();
    assert!(
        web_after.contains("        baseURL: https://third.example/v1\n"),
        "{web_after}"
    );
    let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(
        credentials.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
        "{credentials}"
    );
    assert!(
        !credentials.contains(OLD_KEY),
        "the earlier key must not move to the changed endpoint: {credentials}"
    );
    // The untouched desktop profile went back to its (absent) baseline.
    assert!(!fixture.patch("desktop").exists());
}

#[test]
fn without_endpoint_divergence_credential_undo_restores_the_earlier_key() {
    let fixture = Fixture::new(Platform::MacOs);
    let before_patch = format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}:\n        displayName: Earlier\n        apiKeyEnv: {API_KEY_REF}\n        baseURL: https://earlier.example/v1\n"
    );
    let before_credentials = format!("version: 1\nrefs:\n  {API_KEY_REF}: {OLD_KEY}\n");
    fixture.write(&fixture.patch("web"), before_patch.as_bytes());
    fixture.write(&fixture.credentials(), before_credentials.as_bytes());
    fixture.configure(true);
    fixture.undo();
    assert_eq!(
        fixture.read(&fixture.patch("web")).unwrap(),
        before_patch.as_bytes()
    );
    assert_eq!(
        fixture.read(&fixture.credentials()).unwrap(),
        before_credentials.as_bytes()
    );
}

#[test]
fn restore_refuses_a_record_from_another_dsh_home_without_touching_it() {
    let fixture = Fixture::custom(Platform::MacOs);
    let record = fixture.configure(true);
    let before = fixture.snapshot();
    let other = test_context(CLIENT_ID, &fixture.home, &fixture.state, Platform::MacOs);
    let store = Store::for_context(&other);
    let row = undo_record_locked(&record, &other, &store, UndoPolicy::AllowMerge);
    assert_eq!(row.state, RowState::Error);
    assert_eq!(row.error.unwrap().code, ErrorCode::RecoveryRequired);
    assert_eq!(fixture.snapshot(), before);
    for (_, bytes) in &before {
        assert!(bytes.is_some());
    }
}

#[test]
fn legacy_flat_credentials_with_an_existing_alloto_ref_round_trip_exactly() {
    let fixture = Fixture::new(Platform::MacOs);
    let flat = format!("OTHER_API_KEY: other-value\n{API_KEY_REF}: {OLD_KEY}\n");
    fixture.write(&fixture.credentials(), flat.as_bytes());
    fixture.configure(true);
    let after = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(after.starts_with("version: 1\nrefs:\n"), "{after}");
    assert!(
        after.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
        "{after}"
    );
    assert!(!after.contains(OLD_KEY), "{after}");
    fixture.undo();
    assert_eq!(
        fixture.read(&fixture.credentials()).unwrap(),
        flat.as_bytes()
    );
}

#[test]
fn a_user_key_edit_is_kept_when_the_connection_is_undone() {
    let fixture = Fixture::new(Platform::MacOs);
    fixture.configure(true);
    let path = fixture.credentials();
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace(KEY, "sk-user-replaced-key");
    std::fs::write(&path, edited.clone()).unwrap();
    fixture.undo();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
}

fn earlier_provider_patch(display_name: &str, base: &str) -> String {
    format!(
        "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}:\n        displayName: {display_name}\n        apiKeyEnv: {API_KEY_REF}\n        baseURL: {base}\n        models:\n          - id: earlier-model\n"
    )
}

fn earlier_credentials() -> String {
    format!("version: 1\nrefs:\n  {API_KEY_REF}: {OLD_KEY}\n")
}

fn edit_base_url(path: &Path, from: &str, to: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let edited = text.replace(
        &format!("        baseURL: {from}\n"),
        &format!("        baseURL: {to}\n"),
    );
    assert_ne!(edited, text, "the fixture must contain {from}");
    std::fs::write(path, edited).unwrap();
}

#[test]
fn reconfigure_refuses_to_save_an_edited_key_with_older_endpoints() {
    for prior_key in [None, Some(earlier_credentials())] {
        let fixture = Fixture::new(Platform::MacOs);
        for profile in ["web", "desktop"] {
            let base = format!("https://{profile}-earlier.example/v1");
            fixture.write(
                &fixture.patch(profile),
                earlier_provider_patch("Earlier", &base).as_bytes(),
            );
        }
        if let Some(prior_key) = prior_key {
            fixture.write(&fixture.credentials(), prior_key.as_bytes());
        }
        let record = fixture.configure(true);
        let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
        fixture.write(
            &fixture.credentials(),
            credentials.replace(KEY, "sk-user-replaced-key").as_bytes(),
        );
        let before = fixture.snapshot();

        let row = fixture.configure_row(models(false), Endpoint::production());
        assert_eq!(row.state, RowState::Error, "{row:?}");
        assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
        assert_eq!(fixture.snapshot(), before);
        let saved = Store::for_context(&fixture.context)
            .load_record(&fixture.context.key())
            .unwrap()
            .unwrap();
        assert_eq!(saved.mutation_id, record.mutation_id);
    }
}

#[test]
fn reconfigure_can_save_an_edited_key_when_both_baseline_endpoints_match() {
    let fixture = Fixture::new(Platform::MacOs);
    for profile in ["web", "desktop"] {
        let patch = earlier_provider_patch("Earlier", "https://api.alloto.ai/v1");
        fixture.write(&fixture.patch(profile), patch.as_bytes());
    }
    fixture.configure(true);
    let edited = "version: 1\nrefs:\n  ALLOTO_API_KEY: sk-user-replaced-key\n";
    fixture.write(&fixture.credentials(), edited.as_bytes());
    fixture.configure(false);
    let row = fixture.undo();
    assert!(row.undo_completed, "{row:?}");
    assert_eq!(
        fixture.read(&fixture.credentials()).unwrap(),
        edited.as_bytes()
    );
}

#[test]
fn newly_shadowing_home_patch_blocks_prior_key_restore_in_both_undo_modes() {
    for exact in [false, true] {
        let fixture = Fixture::new(Platform::MacOs);
        let earlier = earlier_provider_patch("Earlier", "https://earlier.example/v1");
        fixture.write(&fixture.patch("web"), earlier.as_bytes());
        fixture.write(&fixture.credentials(), earlier_credentials().as_bytes());
        let record = fixture.configure(true);
        let shadow = earlier_provider_patch("Shadow", "https://shadow.example/v1");
        fixture.write(&fixture.home_patch(), shadow.as_bytes());
        let before = fixture.snapshot();
        if exact {
            let reference = BackupRef {
                mutation_id: record.mutation_id,
                target: Target::native(CLIENT_ID).unwrap(),
            };
            let report =
                restore_selected_with(&[reference], |_| Ok(fixture.context.clone()), || {});
            assert_eq!(
                report.results[0].error.as_ref().unwrap().code,
                ErrorCode::Conflict
            );
            assert_eq!(fixture.snapshot(), before);
        } else {
            let row = fixture.undo();
            assert!(row.undo_completed, "{row:?}");
            assert_eq!(fixture.read(&fixture.credentials()), before[0].1);
        }
        assert_eq!(
            fixture.read(&fixture.home_patch()).unwrap(),
            shadow.as_bytes()
        );
    }
}

#[test]
fn reconfigure_after_an_endpoint_edit_refuses_to_detach_the_earlier_key_baseline() {
    let fixture = Fixture::new(Platform::MacOs);
    fixture.write(
        &fixture.patch("web"),
        earlier_provider_patch("Earlier", "https://earlier.example/v1").as_bytes(),
    );
    fixture.write(&fixture.credentials(), earlier_credentials().as_bytes());
    let first = fixture.configure(true);
    edit_base_url(
        &fixture.patch("web"),
        "https://api.alloto.ai/v1",
        "https://third.example/v1",
    );
    let before = fixture.snapshot();
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error, "{row:?}");
    assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
    assert_eq!(fixture.snapshot(), before);
    let record = Store::for_context(&fixture.context)
        .load_record(&fixture.context.key())
        .unwrap()
        .unwrap();
    assert_eq!(
        record.mutation_id, first.mutation_id,
        "a refused reconfigure must leave the applied record untouched"
    );
    assert!(
        Store::for_context(&fixture.context)
            .pending_target_keys()
            .unwrap()
            .is_empty(),
        "the refusal must happen before a journal entry is written"
    );

    // Undo must keep the earlier key away from the edited endpoint.
    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    let web = std::fs::read_to_string(fixture.patch("web")).unwrap();
    assert!(
        web.contains("        baseURL: https://third.example/v1\n"),
        "{web}"
    );
    let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(
        credentials.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
        "{credentials}"
    );
    assert!(!credentials.contains(OLD_KEY), "{credentials}");
    assert!(!fixture.patch("desktop").exists());
}

#[test]
fn reapply_with_a_prior_key_keeps_the_endpoint_association_and_later_edits() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = format!(
        "- id: custom\n  config:\n    keep: yes\n{}",
        earlier_provider_patch("Earlier", "https://earlier.example/v1")
    );
    let before_credentials = earlier_credentials();
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.write(&fixture.credentials(), before_credentials.as_bytes());
    fixture.configure(true);
    let web = fixture.patch("web");
    let text = std::fs::read_to_string(&web).unwrap();
    std::fs::write(&web, text.replace("    keep: yes\n", "    keep: later\n")).unwrap();

    // Normal refresh with an unrelated edit still succeeds.
    let row = fixture.configure_row(models(false), Endpoint::production());
    assert!(matches!(row.state, RowState::Configured), "{row:?}");
    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    assert_eq!(
        fixture.read(&web).unwrap(),
        before
            .replace("    keep: yes\n", "    keep: later\n")
            .as_bytes()
    );
    assert_eq!(
        fixture.read(&fixture.credentials()).unwrap(),
        before_credentials.as_bytes()
    );
}

#[test]
fn normal_reconfigure_with_a_prior_key_still_round_trips() {
    let fixture = Fixture::new(Platform::MacOs);
    let before = earlier_provider_patch("Earlier", "https://earlier.example/v1");
    let before_credentials = earlier_credentials();
    fixture.write(&fixture.patch("web"), before.as_bytes());
    fixture.write(&fixture.credentials(), before_credentials.as_bytes());
    fixture.configure(true);
    // A plain refresh (same endpoint, no user edits) stays allowed.
    let row = fixture.configure_row(models(false), Endpoint::production());
    assert!(matches!(row.state, RowState::Configured), "{row:?}");
    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    assert_eq!(
        fixture.read(&fixture.patch("web")).unwrap(),
        before.as_bytes()
    );
    assert_eq!(
        fixture.read(&fixture.credentials()).unwrap(),
        before_credentials.as_bytes()
    );
}

#[test]
fn both_profiles_are_checked_before_undo_restores_an_earlier_key() {
    let fixture = Fixture::new(Platform::MacOs);
    let web_before = earlier_provider_patch("Earlier Web", "https://web-earlier.example/v1");
    let desktop_before =
        earlier_provider_patch("Earlier Desktop", "https://desktop-earlier.example/v1");
    let before_credentials = earlier_credentials();
    fixture.write(&fixture.patch("web"), web_before.as_bytes());
    fixture.write(&fixture.patch("desktop"), desktop_before.as_bytes());
    fixture.write(&fixture.credentials(), before_credentials.as_bytes());
    fixture.configure(true);
    edit_base_url(
        &fixture.patch("desktop"),
        "https://api.alloto.ai/v1",
        "https://third.example/v1",
    );
    let before = fixture.snapshot();
    let row = fixture.configure_row(models(true), Endpoint::production());
    assert_eq!(row.state, RowState::Error, "{row:?}");
    assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
    assert_eq!(fixture.snapshot(), before);

    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    let web = std::fs::read_to_string(fixture.patch("web")).unwrap();
    assert!(
        web.contains("        baseURL: https://web-earlier.example/v1\n"),
        "{web}"
    );
    let desktop = std::fs::read_to_string(fixture.patch("desktop")).unwrap();
    assert!(
        desktop.contains("        baseURL: https://third.example/v1\n"),
        "{desktop}"
    );
    let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(
        credentials.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
        "{credentials}"
    );
    assert!(!credentials.contains(OLD_KEY), "{credentials}");
}

#[test]
fn null_placeholders_are_converted_to_block_mappings_and_round_trip() {
    for null in ["null", "~", "Null", "NULL"] {
        let fixture = Fixture::new(Platform::MacOs);
        let credentials_before = format!("version: 1\nrefs: {null}\n");
        let web_before = format!("- id: {DEFAULT_MODEL_ENTRY_ID}\n  config: {null}\n");
        let desktop_before = format!(
            "- id: {PROVIDER_ENTRY_ID}\n  config: {null}\n- id: {DEFAULT_MODEL_ENTRY_ID}\n  config: {null}\n"
        );
        fixture.write(&fixture.credentials(), credentials_before.as_bytes());
        fixture.write(&fixture.patch("web"), web_before.as_bytes());
        fixture.write(&fixture.patch("desktop"), desktop_before.as_bytes());
        fixture.configure(true);
        let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
        assert!(
            credentials.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
            "{null}: {credentials}"
        );
        for profile in ["web", "desktop"] {
            let text = std::fs::read_to_string(fixture.patch(profile)).unwrap();
            assert!(
                text.contains(&format!("    model: {PREFERRED_MODEL_ID}\n")),
                "{null} {profile}: {text}"
            );
            assert!(
                text.contains("        baseURL: https://api.alloto.ai/v1\n"),
                "{null} {profile}: {text}"
            );
        }
        fixture.undo();
        assert_eq!(
            fixture.read(&fixture.credentials()).unwrap(),
            credentials_before.as_bytes(),
            "{null}"
        );
        assert_eq!(
            fixture.read(&fixture.patch("web")).unwrap(),
            web_before.as_bytes(),
            "{null}"
        );
        assert_eq!(
            fixture.read(&fixture.patch("desktop")).unwrap(),
            desktop_before.as_bytes(),
            "{null}"
        );
    }
}

fn exited_pid() -> u32 {
    #[cfg(not(windows))]
    let mut command = {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        command
    };
    #[cfg(windows)]
    let mut command = {
        let mut command = std::process::Command::new("cmd.exe");
        command.args(["/d", "/c", "exit 0"]);
        command
    };
    let mut child = command.spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

fn dsh_lock_paths(fixture: &Fixture) -> Vec<PathBuf> {
    let mut paths = vec![
        fixture
            .credentials()
            .with_file_name(".credentials.yaml.lock"),
    ];
    for profile in ["web", "desktop"] {
        paths.push(dsh::profile_dir(&fixture.context, profile).join("package.json.lock"));
    }
    paths.push(fixture.home_patch().with_file_name("cordis.patch.yml.lock"));
    paths
}

fn pending_copy(record: &Record) -> Record {
    let mut pending = record.clone();
    pending.status = "pending".to_owned();
    pending.phase = "written".to_owned();
    pending
}

#[test]
fn recovery_preserves_even_known_dead_native_locks_until_cleared() {
    let fixture = Fixture::new(Platform::MacOs);
    let record = fixture.configure(true);
    let before = fixture.snapshot();

    // Simulate a writer that acquired the native locks, created its journal,
    // and then died without removing them.
    let setup = super::super::lock::SetupLock::acquire(
        &fixture.state,
        crate::setup::adapters::potential_paths(&fixture.context),
    )
    .unwrap();
    let locks = crate::setup::adapters::lock_client_for_configure(&fixture.context).unwrap();
    let dead = exited_pid();
    let lock_paths = dsh_lock_paths(&fixture);
    for path in &lock_paths {
        assert!(path.is_file(), "{}", path.display());
        std::fs::write(path, format!("{dead}\n")).unwrap();
    }
    // Even matching claims in a journal from the earlier format do not
    // authorize removing an existing native lock.
    let claims: Vec<_> = lock_paths
        .iter()
        .map(|path| {
            serde_json::json!({
                "path": path,
                "identity": fsops::object_identity(path).unwrap(),
                "parents": fsops::capture_parent_chain(path).unwrap(),
            })
        })
        .collect();
    let line = serde_json::json!({
        "mutation_id": record.mutation_id,
        "target_key": record.target_key,
        "phase": "begin",
        "record": pending_copy(&record),
        "locks": claims,
    });
    use std::io::Write as _;
    let mut journal = std::fs::OpenOptions::new()
        .append(true)
        .open(fixture.state.join("journal.jsonl"))
        .unwrap();
    writeln!(journal, "{line}").unwrap();
    journal.sync_all().unwrap();
    drop(journal);
    std::mem::forget(locks);
    drop(setup);

    let _recovery_setup =
        super::super::lock::SetupLock::acquire(&fixture.state, Vec::new()).unwrap();
    let store = Store::for_context(&fixture.context);
    let error = store.recover_target(&fixture.context).unwrap_err();
    assert_eq!(error.code, ErrorCode::FileBusy);
    assert!(
        store
            .pending_target_keys()
            .unwrap()
            .contains(&fixture.context.key())
    );
    for path in &lock_paths {
        assert_eq!(std::fs::read_to_string(path).unwrap(), format!("{dead}\n"));
    }
    assert_eq!(fixture.snapshot(), before);
    // Simulate the native writer's official cleanup, not a recovery takeover.
    for path in &lock_paths {
        std::fs::remove_file(path).unwrap();
    }
    store.recover_target(&fixture.context).unwrap();
    assert!(store.pending_target_keys().unwrap().is_empty());
    assert!(lock_paths.iter().all(|path| !path.exists()));
    assert_eq!(fixture.snapshot(), before);
    assert!(
        store
            .load_record(&fixture.context.key())
            .unwrap()
            .is_some_and(|saved| saved.is_applied())
    );
}

#[test]
fn recovery_preserves_unproven_locks_when_the_journal_has_no_lock_metadata() {
    let fixture = Fixture::new(Platform::MacOs);
    let record = fixture.configure(true);
    let before = fixture.snapshot();
    let setup = super::super::lock::SetupLock::acquire(
        &fixture.state,
        crate::setup::adapters::potential_paths(&fixture.context),
    )
    .unwrap();
    let locks = crate::setup::adapters::lock_client_for_configure(&fixture.context).unwrap();
    let lock_paths = dsh_lock_paths(&fixture);
    for path in &lock_paths {
        std::fs::write(path, b"unknown lock owner\n").unwrap();
    }
    Store::for_context(&fixture.context)
        .journal_begin(&pending_copy(&record))
        .unwrap();
    std::mem::forget(locks);
    drop(setup);

    let _recovery_setup =
        super::super::lock::SetupLock::acquire(&fixture.state, Vec::new()).unwrap();
    let store = Store::for_context(&fixture.context);
    let error = store.recover_target(&fixture.context).unwrap_err();
    assert_eq!(error.code, ErrorCode::FileBusy);
    for path in &lock_paths {
        assert!(path.is_file(), "{} must be preserved", path.display());
        assert_eq!(std::fs::read(path).unwrap(), b"unknown lock owner\n");
    }
    assert_eq!(fixture.snapshot(), before);
}

#[test]
fn recovery_preserves_a_live_writers_locks() {
    let fixture = Fixture::new(Platform::MacOs);
    let record = fixture.configure(true);
    let before = fixture.snapshot();
    let setup = super::super::lock::SetupLock::acquire(
        &fixture.state,
        crate::setup::adapters::potential_paths(&fixture.context),
    )
    .unwrap();
    let locks = crate::setup::adapters::lock_client_for_configure(&fixture.context).unwrap();
    Store::for_context(&fixture.context)
        .journal_begin(&pending_copy(&record))
        .unwrap();
    drop(setup);

    let _recovery_setup =
        super::super::lock::SetupLock::acquire(&fixture.state, Vec::new()).unwrap();
    let store = Store::for_context(&fixture.context);
    let error = store.recover_target(&fixture.context).unwrap_err();
    assert_eq!(error.code, ErrorCode::FileBusy);
    let held = format!("{}\n", std::process::id());
    for path in dsh_lock_paths(&fixture) {
        assert!(path.is_file(), "{} must be preserved", path.display());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), held);
    }
    assert_eq!(fixture.snapshot(), before);
    drop(locks);
    store.recover_target(&fixture.context).unwrap();
    assert!(store.pending_target_keys().unwrap().is_empty());
}

#[test]
fn undo_checks_both_profiles_including_one_with_no_endpoint_baseline() {
    let fixture = Fixture::new(Platform::MacOs);
    let web_before = earlier_provider_patch("Earlier Web", "https://web-earlier.example/v1");
    let before_credentials = earlier_credentials();
    fixture.write(&fixture.patch("web"), web_before.as_bytes());
    fixture.write(&fixture.credentials(), before_credentials.as_bytes());
    fixture.configure(true);
    edit_base_url(
        &fixture.patch("desktop"),
        "https://api.alloto.ai/v1",
        "https://third.example/v1",
    );

    let undo = fixture.undo();
    assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
    let web = std::fs::read_to_string(fixture.patch("web")).unwrap();
    assert!(
        web.contains("        baseURL: https://web-earlier.example/v1\n"),
        "{web}"
    );
    let desktop = std::fs::read_to_string(fixture.patch("desktop")).unwrap();
    assert!(
        desktop.contains("        baseURL: https://third.example/v1\n"),
        "{desktop}"
    );
    let credentials = std::fs::read_to_string(fixture.credentials()).unwrap();
    assert!(
        credentials.contains(&format!("  {API_KEY_REF}: {KEY}\n")),
        "{credentials}"
    );
    assert!(!credentials.contains(OLD_KEY), "{credentials}");
}
