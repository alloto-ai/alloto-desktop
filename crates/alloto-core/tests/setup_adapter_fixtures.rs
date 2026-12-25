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
        .filter(|path| path.is_dir() && !is_historical_case(path))
        .collect();
    dirs.sort();
    dirs
}

/// A superseded sample kept only as a historical input record. It is excluded
/// from the current write/failure contract and checked on its own below.
fn is_historical_case(dir: &Path) -> bool {
    fs::read_to_string(dir.join("case.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|case| case.get("historical").and_then(Value::as_bool))
        == Some(true)
}

fn read_case(dir: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(dir.join("case.json")).expect("read case.json"))
        .unwrap_or_else(|error| panic!("{} is not valid JSON: {error}", dir.display()))
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).expect("read JSON fixture"))
        .unwrap_or_else(|error| panic!("{} is not valid JSON: {error}", path.display()))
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
        "cherry-studio" | "zed" => "confirm-in-client",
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
            matches!(extension, "json" | "jsonc" | "toml"),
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
    assert_eq!(
        registered.len(),
        CLIENTS.len(),
        "the registry has unique ids"
    );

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
        !results.contains("ambiguous"),
        "no current fixture expects ambiguous behavior"
    );
    assert!(
        workbuddy_cases >= 4,
        "WorkBuddy needs CN-only, global-only, both-editions, and no-confirmed-edition cases"
    );
    for (case, result) in [
        ("workbuddy-cn-only", "write"),
        ("workbuddy-global-only", "write"),
        ("workbuddy-both-editions", "write"),
        ("workbuddy-no-confirmed-edition", "failure"),
    ] {
        let value = read_case(&fixture_root().join(case));
        assert_eq!(
            value.get("expected_result").and_then(Value::as_str),
            Some(result),
            "{case}"
        );
    }
}

/// The Kilo filename case used to record a failure. Kilo Code now updates a
/// lone `kilo.json` in place, so the fixture carries a complete expected
/// projection: Alloto's provider and default model are added, the user's
/// existing settings stay, and no second file is created.
#[test]
fn kilo_json_fixture_describes_an_in_place_alloto_write() {
    let case_dir = fixture_root().join("kilo-code-json-filename");
    let case: Value =
        serde_json::from_str(&fs::read_to_string(case_dir.join("case.json")).unwrap()).unwrap();
    assert_eq!(case["client_id"], "kilo-code");
    assert_eq!(case["setup_mode"], "automatic");
    assert_eq!(case["expected_result"], "write");
    assert_eq!(
        case["expected_absent"],
        serde_json::json!([".config/kilo/kilo.jsonc"])
    );
    assert!(case.get("failure").is_none());

    let before = case_dir.join("before/.config/kilo");
    assert!(before.join("kilo.json").is_file());
    assert!(!before.join("kilo.jsonc").exists());
    let expected_dir = case_dir.join("expected/.config/kilo");
    assert!(
        !expected_dir.join("kilo.jsonc").exists(),
        "the expected tree must not create kilo.jsonc"
    );
    let expected: Value =
        serde_json::from_str(&fs::read_to_string(expected_dir.join("kilo.json")).unwrap()).unwrap();
    assert_eq!(expected["$schema"], "https://app.kilo.ai/config.json");
    assert_eq!(expected["theme"], "light");
    assert_eq!(expected["provider"]["keep"]["name"], "Keep");
    assert_eq!(expected["model"], "alloto/deepseek-sample");

    let provider = &expected["provider"]["alloto"];
    assert_eq!(provider["name"], "Alloto");
    assert_eq!(provider["npm"], "@ai-sdk/openai-compatible");
    assert_eq!(
        provider["options"]["baseURL"],
        "https://api.example.invalid/v1"
    );
    assert_eq!(provider["options"]["apiKey"], SYNTHETIC_KEY);
    let models = provider["models"].as_object().expect("model map");
    let mut ids: Vec<&str> = models.keys().map(String::as_str).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["claude-sample", "deepseek-sample", "gpt-sample"]);
    for (id, model) in models {
        assert!(model["name"].as_str().is_some(), "{id}");
        assert_eq!(model["limit"]["context"], 200_000, "{id}");
        assert_eq!(model["limit"]["output"], 32_000, "{id}");
    }
    assert_eq!(
        models["claude-sample"]["provider"]["npm"],
        "@ai-sdk/anthropic"
    );
    assert_eq!(models["gpt-sample"]["provider"]["npm"], "@ai-sdk/openai");
    assert!(models["deepseek-sample"].get("provider").is_none());
}

/// The settled WorkBuddy decision: an explicit override or confirmed edition
/// folders are written (both when both exist), and no confirmed edition is an
/// actionable no-write failure. The superseded ambiguity sample stays only as
/// historical input reused by the adapter test.
#[test]
fn workbuddy_fixtures_reflect_the_settled_edition_decision() {
    let both = fixture_root().join("workbuddy-both-editions");
    for (edition, own_id, other_id) in [
        (".workbuddy", "user-model-cn", "user-model-global"),
        (".workbuddy-ai", "user-model-global", "user-model-cn"),
    ] {
        let before = read_json(&both.join("before").join(edition).join("models.json"));
        let expected = read_json(&both.join("expected").join(edition).join("models.json"));
        assert_eq!(
            before["models"].as_array().map(Vec::len),
            Some(1),
            "{edition}"
        );
        let entries = expected["models"].as_array().expect("models array");
        let ids: Vec<&str> = entries
            .iter()
            .map(|entry| entry["id"].as_str().expect("model id"))
            .collect();
        assert_eq!(
            ids,
            [own_id, "alloto-sample-model", "alloto-sample-model-2"],
            "{edition}"
        );
        assert!(
            !ids.contains(&other_id),
            "{edition} must keep only its own edition's user model"
        );
        for entry in entries.iter().filter(|entry| entry["vendor"] == "Alloto") {
            assert_eq!(
                entry["url"], "https://api.example.invalid/v1/chat/completions",
                "{edition}"
            );
            assert_eq!(entry["apiKey"], SYNTHETIC_KEY, "{edition}");
            assert_eq!(entry["maxInputTokens"], 200_000, "{edition}");
            assert_eq!(entry["maxOutputTokens"], 32_000, "{edition}");
            assert_eq!(entry["supportsToolCall"], true, "{edition}");
        }
    }

    let none = fixture_root().join("workbuddy-no-confirmed-edition");
    let case = read_case(&none);
    assert_eq!(case["expected_result"], "failure");
    assert_eq!(case["failure"]["kind"], "no_confirmed_edition");
    assert_eq!(
        case["expected_absent"],
        serde_json::json!([".workbuddy/models.json", ".workbuddy-ai/models.json"])
    );
    assert!(
        !none.join("expected").exists(),
        "a failure case must not carry expected output"
    );
    assert!(!none.join("before/.workbuddy").exists());
    assert!(!none.join("before/.workbuddy-ai").exists());

    let historical_dir = fixture_root().join("workbuddy-edition-ambiguous");
    assert!(
        is_historical_case(&historical_dir),
        "the superseded sample must be marked historical"
    );
    let historical = read_case(&historical_dir);
    assert!(
        historical["notes"]
            .as_str()
            .is_some_and(|notes| notes.contains("Superseded")),
        "historical notes must say the sample is superseded"
    );
    for edition in [".workbuddy", ".workbuddy-ai"] {
        assert!(
            historical_dir
                .join("before")
                .join(edition)
                .join("models.json")
                .is_file(),
            "the adapter test still reuses the historical before tree"
        );
    }
}
