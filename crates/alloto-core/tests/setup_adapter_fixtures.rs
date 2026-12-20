//! Structural coverage for the synthetic 4B adapter fixtures.
//!
//! The cases in `tests/fixtures/setup-adapters` are illustrative preparation
//! for batch 4B. They do not run an adapter and they are not real client
//! output. This test keeps the collection honest: every case is labelled
//! synthetic, uses a registered client id and the plan's setup mode, has a
//! consistent before/expected tree, reuses the slice-1 V samples, and covers
//! the five named adapter gaps (OpenCode 2.x, Kilo filename, Roo staged
//! import, CodeBuddy availableModels, WorkBuddy edition ambiguity).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use alloto_core::CLIENTS;
use serde_json::Value;

const REFERENCE_COMMIT: &str = "1e9f01c";
const SYNTHETIC_KEY: &str = "SYNTHETIC-NOT-A-KEY";

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_root() -> PathBuf {
    manifest_dir().join("tests/fixtures/setup-adapters")
}

fn repo_root() -> PathBuf {
    manifest_dir()
        .parent()
        .and_then(Path::parent)
        .expect("alloto-core is inside the repository")
        .to_path_buf()
}

fn case_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(fixture_root())
        .expect("fixture root must exist")
        .map(|entry| entry.expect("fixture entry").path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn files_under(root: &Path) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    if !root.exists() {
        return files;
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in
            fs::read_dir(&dir).unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        {
            let path = entry.expect("fixture entry").path();
            let metadata = fs::symlink_metadata(&path).expect("fixture metadata");
            assert!(
                !metadata.file_type().is_symlink(),
                "fixture must not be a symlink: {}",
                path.display()
            );
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                let relative = path.strip_prefix(root).expect("path is under root");
                files.insert(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    files
}

fn text_field<'a>(case: &'a Value, case_dir: &Path, key: &str) -> &'a str {
    case.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| panic!("{}: missing string field {key}", case_dir.display()))
}

fn string_array<'a>(case: &'a Value, case_dir: &Path, key: &str) -> Vec<&'a str> {
    match case.get(key) {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .unwrap_or_else(|| panic!("{}: {key} must be an array", case_dir.display()))
            .iter()
            .map(|item| {
                item.as_str()
                    .unwrap_or_else(|| panic!("{}: {key} must contain strings", case_dir.display()))
            })
            .collect(),
    }
}

fn expected_setup_mode(client_id: &str) -> &'static str {
    match client_id {
        "claude-desktop" => "restart-required",
        "cherry-studio" => "confirm-in-client",
        "cursor" | "cline" => "manual-steps",
        _ => "automatic",
    }
}

fn check_tree(tree: &Path, require_strict_models_json: bool) {
    for relative in files_under(tree) {
        let path = tree.join(&relative);
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        assert!(
            matches!(extension, "json" | "jsonc"),
            "unexpected fixture extension: {}",
            path.display()
        );

        let text = fs::read_to_string(&path).expect("fixture is UTF-8");
        for forbidden in ["api.alloto.ai", "sk-", "BEGIN PRIVATE KEY"] {
            assert!(
                !text.contains(forbidden),
                "{} contains forbidden text {forbidden:?}",
                path.display()
            );
        }
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("\"apiKey\"") || trimmed.starts_with("api_key:") {
                assert!(
                    line.contains(SYNTHETIC_KEY),
                    "{} has a non-synthetic credential line",
                    path.display()
                );
            }
        }
        if extension == "jsonc" {
            assert!(
                text.contains("Synthetic"),
                "{} is not labelled synthetic",
                path.display()
            );
        }
        if require_strict_models_json && path.file_name().is_some_and(|name| name == "models.json")
        {
            serde_json::from_str::<Value>(&text)
                .unwrap_or_else(|error| panic!("{} is not strict JSON: {error}", path.display()));
        }
    }
}

#[test]
fn synthetic_adapter_fixtures_are_consistent_and_cover_known_gaps() {
    let registered: BTreeSet<&str> = CLIENTS.iter().map(|client| client.id).collect();
    assert_eq!(registered.len(), 13, "the D0 registry has thirteen clients");

    let dirs = case_dirs();
    assert!(
        !dirs.is_empty(),
        "no fixture cases under {}",
        fixture_root().display()
    );

    let mut covered_clients = BTreeSet::new();
    let mut results = BTreeSet::new();
    let mut reused_samples = BTreeSet::new();
    let mut workbuddy_cases = 0usize;

    for dir in &dirs {
        let case_path = dir.join("case.json");
        assert!(
            case_path.is_file(),
            "{} is missing case.json",
            dir.display()
        );
        let case: Value =
            serde_json::from_str(&fs::read_to_string(&case_path).expect("read case.json"))
                .unwrap_or_else(|error| {
                    panic!("{} is not valid JSON: {error}", case_path.display())
                });

        assert_eq!(
            case.get("schema_version").and_then(Value::as_u64),
            Some(1),
            "{}",
            dir.display()
        );
        assert_eq!(
            case.get("synthetic").and_then(Value::as_bool),
            Some(true),
            "{}",
            dir.display()
        );

        let client_id = text_field(&case, dir, "client_id");
        assert!(
            registered.contains(client_id),
            "{}: unknown client id {client_id}",
            dir.display()
        );
        assert!(
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(client_id)),
            "{}: case directory must start with {client_id}",
            dir.display()
        );

        assert_eq!(
            text_field(&case, dir, "setup_mode"),
            expected_setup_mode(client_id),
            "{}",
            dir.display()
        );
        assert!(
            matches!(
                text_field(&case, dir, "platform"),
                "macos" | "windows" | "linux"
            ),
            "{}",
            dir.display()
        );
        assert_eq!(
            text_field(&case, dir, "scope"),
            "native",
            "{}",
            dir.display()
        );
        assert!(
            text_field(&case, dir, "notes")
                .to_lowercase()
                .contains("synthetic"),
            "{}: notes must label the case synthetic",
            dir.display()
        );

        let provenance = case
            .get("provenance")
            .unwrap_or_else(|| panic!("{}: missing provenance", dir.display()));
        assert_eq!(
            provenance.get("reference_commit").and_then(Value::as_str),
            Some(REFERENCE_COMMIT),
            "{}",
            dir.display()
        );
        assert!(
            provenance
                .get("reference_path")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty()),
            "{}: provenance.reference_path is empty",
            dir.display()
        );
        let v_sample = provenance
            .get("v_sample")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{}: missing provenance.v_sample", dir.display()));
        assert!(
            repo_root().join(v_sample).is_file(),
            "{}: missing reused V sample {v_sample}",
            dir.display()
        );

        let reuses = string_array(&case, dir, "reuses");
        assert!(!reuses.is_empty(), "{}: reuses is empty", dir.display());
        for sample in reuses {
            assert!(
                repo_root().join(sample).is_file(),
                "{}: missing reused sample {sample}",
                dir.display()
            );
            reused_samples.insert(sample.to_owned());
        }

        let result = text_field(&case, dir, "expected_result");
        let before = files_under(&dir.join("before"));
        let expected = files_under(&dir.join("expected"));
        assert!(!before.is_empty(), "{}: empty before tree", dir.display());
        for absent in string_array(&case, dir, "expected_absent") {
            assert!(
                !expected.contains(absent),
                "{}: expected_absent path {absent} is present in expected/",
                dir.display()
            );
        }

        match result {
            "write" => assert!(
                !expected.is_empty(),
                "{}: write case has no expected files",
                dir.display()
            ),
            "failure" => {
                assert!(
                    expected.is_empty(),
                    "{}: failure case must not have expected files",
                    dir.display()
                );
                let kind = case
                    .get("failure")
                    .and_then(|failure| failure.get("kind"))
                    .and_then(Value::as_str);
                assert!(
                    kind.is_some_and(|kind| !kind.is_empty()),
                    "{}: failure.kind is missing",
                    dir.display()
                );
            }
            "ambiguous" => {
                assert!(
                    expected.is_empty(),
                    "{}: ambiguous case must not have expected files",
                    dir.display()
                );
                assert!(
                    !text_field(&case, dir, "ambiguity").trim().is_empty(),
                    "{}: ambiguity is empty",
                    dir.display()
                );
            }
            other => panic!("{}: unexpected expected_result {other}", dir.display()),
        }

        if client_id == "roo-code" {
            assert_eq!(
                text_field(&case, dir, "confirmation"),
                "staged-only",
                "{}: Roo Code must stay staged-only",
                dir.display()
            );
        }
        if client_id == "workbuddy" {
            workbuddy_cases += 1;
        }

        let require_strict_models_json = result == "write";
        check_tree(&dir.join("before"), require_strict_models_json);
        check_tree(&dir.join("expected"), require_strict_models_json);

        covered_clients.insert(client_id.to_owned());
        results.insert(result.to_owned());
    }

    for client in [
        "opencode",
        "kilo-code",
        "roo-code",
        "codebuddy",
        "workbuddy",
    ] {
        assert!(
            covered_clients.contains(client),
            "no fixture case covers {client}"
        );
    }
    for sample in [
        "opencode.jsonc",
        "kilo.jsonc",
        "roo-settings.json",
        "codebuddy-models.json",
        "workbuddy-models.json",
    ] {
        let suffix = format!("/{sample}");
        assert!(
            reused_samples.iter().any(|path| path.ends_with(&suffix)),
            "no case reuses the V sample {sample}"
        );
    }
    assert!(
        results.contains("failure"),
        "at least one failure sample is required"
    );
    assert!(
        results.contains("ambiguous"),
        "the WorkBuddy ambiguity sample is required"
    );
    assert!(
        workbuddy_cases >= 3,
        "WorkBuddy needs global-only, CN-only, and ambiguous cases"
    );
}
