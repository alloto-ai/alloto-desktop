//! Regression cases through the same configure and undo transactions as the desktop.
use super::*;

fn round_trip(client: &str, path: &str, text: &str) {
    let mut f = Fixture::new(client);
    f.put(path, text);
    f.context = crate::setup::paths::with_zcode_provider_path(f.context).unwrap();
    f.write_ok(&catalog());
    f.write_ok(&catalog());
    f.undo();
    assert_eq!(f.text(path), text, "{client}: {path}");
}

#[test]
fn inline_collections_survive_reapply_and_undo() {
    for (client, path, text) in [
        (
            "hermes-agent",
            ".hermes/config.yaml",
            "model: {provider: other, default: other-model}\nproviders: {other: {name: Other}}\n",
        ),
        ("omp", ".omp/agent/config.yml", "modelRoles: {} # empty\r\n"),
        (
            "omp",
            ".omp/agent/config.yml",
            "modelRoles: {smol: 'other/小模型', slow: other/b,} # note\r\n",
        ),
        (
            "omp",
            ".omp/agent/models.yml",
            "providers: {other: {baseUrl: https://other.example.invalid/v1, models: [{id: other}]}}\n",
        ),
        (
            "hermes-agent",
            ".hermes/config.yaml",
            "providers:\n  other:\n    name: Other\n    api: https://other.example.invalid/v1\n    key_env: OTHER_KEY\n    transport: chat_completions\n    models: [other-model]\n",
        ),
        (
            "hermes-agent",
            ".hermes/config.yaml",
            "custom_providers:\n  - {name: Legacy, base_url: https://legacy.example.invalid/v1, key_env: LEGACY_KEY}\n",
        ),
        (
            "hermes-agent",
            ".hermes/config.yaml",
            "custom_providers: []\n",
        ),
        (
            "omp",
            ".omp/agent/models.yml",
            "providers:\n  other:\n    name: Other\n    baseUrl: https://other.example.invalid/v1\n    api: openai-completions\n    apiKey: SYNTHETIC-OTHER-KEY\n    models:\n      - {id: other-model, name: Other Model}\n",
        ),
        (
            "omp",
            ".omp/agent/config.yml",
            "modelRoles: {default: old/model} # role\n",
        ),
        (
            "omp",
            ".omp/agent/config.yml",
            "modelRoles: {smol: other/other-model}\n",
        ),
        ("omp", ".omp/agent/config.yml", "theme: {dark: titanium}\n"),
        (
            "goose",
            ".config/goose/config.yaml",
            "active_provider: other\nproviders:\n  other: {enabled: true, model: other-model, configured: true}\n",
        ),
        ("goose", ".config/goose/config.yaml", "extensions: {}\n"),
        ("kimi-code", ".kimi-code/config.toml", "providers = {}\n"),
        ("kimi-code", ".kimi-code/config.toml", "models = {}\n"),
        ("grok-build", ".grok/config.toml", "model = {}\n"),
        ("grok-build", ".grok/config.toml", "models = {}\n"),
        (
            "codex",
            ".codex/config.toml",
            "model_providers = { other = { name = \"Other\", base_url = \"https://other.example.invalid/v1\" } }\n",
        ),
        (
            "goose",
            ".config/goose/config.yaml",
            "providers: {other: {enabled: true}}\n",
        ),
        (
            "kimi-code",
            ".kimi-code/config.toml",
            "providers = { other = { type = \"openai\" } }\nmodels = { work = {provider = \"other\", model = \"x\"} }\n",
        ),
        (
            "grok-build",
            ".grok/config.toml",
            "model = {mine = {model = \"mine\", base_url = \"https://other.example.invalid/v1\"}}\n",
        ),
    ] {
        round_trip(client, path, text);
    }
}

#[test]
fn escaped_supplementary_characters_are_valid_in_client_settings() {
    for (client, path, plain) in [
        (
            "claude-code",
            CLAUDE,
            r#"{"env":{"EXAMPLE_LABEL":"work🚀"}}"#,
        ),
        (
            "claude-desktop",
            "Library/Application Support/Claude-3p/configLibrary/_meta.json",
            r#"{"appliedId":"work","entries":[{"id":"work","name":"work🚀"}]}"#,
        ),
        (
            "opencode",
            ".config/opencode/opencode.jsonc",
            r#"{"provider":{"other":{"name":"work🚀","models":{}}}}"#,
        ),
        (
            "kilo-code",
            ".config/kilo/kilo.jsonc",
            r#"{"provider":{"other":{"name":"work🚀","models":{}}}}"#,
        ),
        (
            "pi",
            ".pi/agent/models.json",
            r#"{"providers":{"other":{"name":"work🚀","baseUrl":"https://other.example.invalid/v1","api":"openai-completions","apiKey":"SYNTHETIC-OTHER-KEY","models":[{"id":"other","name":"Other"}]}}}"#,
        ),
        (
            "openclaw",
            ".openclaw/openclaw.json",
            r#"{"models":{"providers":{"other":{"baseUrl":"https://other.example.invalid/v1","models":[{"id":"other","name":"work🚀"}]}}}}"#,
        ),
        (
            "zed",
            ".config/zed/settings.json",
            r#"{"language_models":{"openai_compatible":{"Other":{"api_url":"https://other.example.invalid/v1","available_models":[{"name":"other","display_name":"work🚀","max_tokens":2048}]}}}}"#,
        ),
        (
            "qwen-code",
            ".qwen/settings.json",
            r#"{"env":{"EXAMPLE_LABEL":"work🚀"}}"#,
        ),
        (
            "copilot-cli",
            ".copilot/settings.json",
            r#"{"model":"other/work🚀"}"#,
        ),
        (
            "strix",
            ".strix/cli-config.json",
            r#"{"env":{"EXAMPLE_LABEL":"work🚀"}}"#,
        ),
        (
            "antigravity",
            ".gemini/config/config.json",
            r#"{"models":{"list":[{"modelId":"other","displayName":"work🚀"}],"defaultModelId":"other"}}"#,
        ),
        (
            "zcode",
            ".zcode/v2/provider_config.json",
            r#"{"schemaVersion":1,"config":{"providerConfigRules":{"providerRules":[{"providerId":"other","providerName":"work🚀"}]},"modelConfigRules":{"providerModelRules":[],"manualProviderModelRules":[]}}}"#,
        ),
        (
            "codebuddy",
            ".codebuddy/models.json",
            r#"{"models":[{"id":"mine","name":"work🚀","vendor":"other","url":"https://other.example.invalid/v1","apiKey":"SYNTHETIC-OTHER-KEY"}]}"#,
        ),
        (
            "workbuddy",
            ".workbuddy/models.json",
            r#"{"models":[{"id":"mine","name":"work🚀","vendor":"other","url":"https://other.example.invalid/v1","apiKey":"SYNTHETIC-OTHER-KEY"}]}"#,
        ),
    ] {
        let escaped = plain.replace('🚀', r"\ud83d\ude80");
        assert_eq!(
            serde_json::from_str::<Value>(&escaped).unwrap(),
            serde_json::from_str::<Value>(plain).unwrap()
        );
        round_trip(client, path, &escaped);
    }
}

#[test]
fn model_inputs_survive_reapply_and_undo_without_leaving_the_setup_key() {
    let sample = "vision-sample";
    let c = Catalog::new(
        vec![Model {
            id: sample.to_owned(),
            name: Some("Vision".to_owned()),
        }],
        Endpoint::production(),
        &key(),
    );
    for (client, path, prefix, field, custom) in [
        (
            "opencode",
            ".config/opencode/opencode.jsonc",
            "/provider",
            "/models/vision-sample/modalities",
            json!({"input":["text","image"],"output":["text"]}),
        ),
        (
            "kilo-code",
            ".config/kilo/kilo.jsonc",
            "/provider",
            "/models/vision-sample/modalities",
            json!({"input":["text","image"],"output":["text"]}),
        ),
        (
            "openclaw",
            ".openclaw/openclaw.json",
            "/models/providers",
            "/models/0/input",
            json!(["text", "image"]),
        ),
        (
            "pi",
            ".pi/agent/models.json",
            "/providers",
            "/models/0/input",
            json!(["text", "image"]),
        ),
    ] {
        let seed = Fixture::new(client);
        seed.write_ok(&c);
        let mut other = seed
            .json(path)
            .pointer(&format!("{prefix}/alloto"))
            .unwrap()
            .clone();
        let (parent, k) = field.rsplit_once('/').unwrap();
        other.pointer_mut(parent).unwrap()[k] = custom.clone();
        if prefix == "/provider" {
            other["options"]["baseURL"] = json!("https://other.example.invalid/v1");
            other["options"]["apiKey"] = json!("SYNTHETIC-NONALLOTO");
        } else {
            other["baseUrl"] = json!("https://other.example.invalid/v1");
            other["apiKey"] = json!("SYNTHETIC-NONALLOTO");
        }

        // Also cover the original incident's order: the model and its
        // input declaration exist before the desktop has any receipt.
        let existing = Fixture::new(client);
        let mut original = seed.json(path);
        let target = format!("{prefix}/alloto{field}");
        let entry = format!("{prefix}/alloto{parent}");
        original.pointer_mut(&entry).unwrap()[k] = custom.clone();
        original.pointer_mut(&entry).unwrap()["headers"] = json!({"x-private":"DO-NOT-COPY"});
        let source = serde_json::to_string_pretty(&original).unwrap();
        existing.put(path, &source);
        for _ in 0..2 {
            existing.write_ok(&c);
            assert_eq!(
                existing.json(path).pointer(&target),
                Some(&custom),
                "{client}"
            );
            assert!(!existing.text(path).contains("DO-NOT-COPY"), "{client}");
        }
        existing.undo();
        assert_eq!(existing.text(path), source, "{client}");

        for reapply in [false, true] {
            let f = Fixture::new(client);
            let mut baseline = match prefix {
                "/provider" => json!({"provider":{}}),
                "/providers" => json!({"providers":{}}),
                _ => json!({"models":{"providers":{}}}),
            };
            baseline.pointer_mut(prefix).unwrap()["other"] = other.clone();
            f.put(path, &baseline.to_string());
            f.write_ok(&c);
            let mut cfg = f.json(path);
            assert!(cfg.pointer(&target).is_none(), "{client}");
            cfg.pointer_mut(&entry).unwrap()[k] = custom.clone();
            f.put(path, &serde_json::to_string_pretty(&cfg).unwrap());
            if reapply {
                f.write_ok(&c);
                assert_eq!(f.json(path).pointer(&target), Some(&custom), "{client}");
            }
            f.undo();
            let end = f.json(path);
            assert_eq!(end.pointer(&target), Some(&custom), "{client}");
            assert_eq!(end.pointer(&format!("{prefix}/other")), Some(&other));
            assert!(!f.text(path).contains(key().expose()), "{client}");
            assert!(
                !client_file_in(&f.context).unwrap().points_at_alloto,
                "{client}"
            );
            f.write_ok(&c);
            assert!(
                client_file_in(&f.context).unwrap().points_at_alloto,
                "{client}"
            );
            assert_eq!(f.json(path).pointer(&target), Some(&custom), "{client}");
            f.undo();
            assert!(
                !client_file_in(&f.context).unwrap().points_at_alloto,
                "{client}"
            );

            // A manual selection may use credentials outside the model file.
            let mut selected = f.json(path);
            match client {
                "pi" => f.put(".pi/agent/settings.json", r#"{"defaultProvider":"alloto"}"#),
                "openclaw" => {
                    selected["agents"]["defaults"]["model"] = if reapply {
                        json!({"primary":"alloto/vision-sample"})
                    } else {
                        json!("alloto/vision-sample")
                    }
                }
                _ => selected["model"] = json!("alloto/vision-sample"),
            }
            f.put(path, &selected.to_string());
            assert!(
                client_file_in(&f.context).unwrap().points_at_alloto,
                "{client}"
            );
        }
    }
}

#[test]
fn omp_keeps_image_input_by_id_and_does_not_copy_other_provider_fields() {
    let f = Fixture::new("omp");
    let path = ".omp/agent/models.yml";
    let before = "providers:\n  alloto:\n    baseUrl: https://api.alloto.ai/v1\n    models:\n      - {id: gpt-6-sol, input: [text, image]}\n      - id: claude-opus-5-5\n        input:\n          - text\n        apiKey: DO-NOT-COPY\n";
    f.put(path, before);
    for _ in 0..2 {
        f.write_ok(&catalog());
        let text = f.text(path);
        assert!(!text.contains("DO-NOT-COPY"));
        let models = crate::setup::yaml::parse(&text)
            .unwrap()
            .root
            .lookup(&["providers", "alloto", "models"])
            .unwrap()
            .as_sequence()
            .unwrap()
            .clone();
        for row in models.items {
            let id = &row.node.lookup(&["id"]).unwrap().as_scalar().unwrap().value;
            let input = row.node.lookup(&["input"]).map(|list| {
                list.as_sequence()
                    .unwrap()
                    .items
                    .iter()
                    .map(|v| v.node.as_scalar().unwrap().value.as_str())
                    .collect::<Vec<_>>()
            });
            match id.as_str() {
                "gpt-6-sol" => assert_eq!(input, Some(vec!["text", "image"])),
                "claude-opus-5-5" => assert_eq!(input, Some(vec!["text"])),
                _ => assert!(input.is_none()),
            }
        }
    }
    f.undo();
    assert_eq!(f.text(path), before);
}

#[test]
fn zed_keeps_image_support_on_the_same_model() {
    let f = Fixture::new("zed");
    let path = ".config/zed/settings.json";
    f.write_ok(&catalog());
    let mut cfg = f.json(path);
    let p = "/language_models/openai_compatible/Alloto/available_models";
    let models = cfg.pointer_mut(p).unwrap().as_array_mut().unwrap();
    models.reverse();
    assert_eq!(models[0]["name"], "gpt-6-sol");
    models[0]["capabilities"]["images"] = json!(true);
    f.put(path, &cfg.to_string());
    f.write_ok(&catalog());
    let out = f.json(path);
    for m in out.pointer(p).unwrap().as_array().unwrap() {
        assert_eq!(
            m["capabilities"]["images"] == true,
            m["name"] == "gpt-6-sol"
        );
    }
    f.undo();
    let undone = f.json(path);
    assert_eq!(undone.pointer(p), cfg.pointer(p));
    assert!(undone.pointer("/agent/default_model").is_none());
}

/// Exercise the actual file each adapter emits, including its own field
/// ordering and protocol selection. A reapply must not reset a local window.
#[test]
fn context_limits_follow_the_same_model_through_reapply() {
    for (client, path) in [
        ("omp", ".omp/agent/models.yml"),
        ("opencode", ".config/opencode/opencode.jsonc"),
        ("kilo-code", ".config/kilo/kilo.jsonc"),
        ("openclaw", ".openclaw/openclaw.json"),
        ("pi", ".pi/agent/models.json"),
        ("zed", ".config/zed/settings.json"),
        ("codebuddy", ".codebuddy/models.json"),
        ("workbuddy", ".workbuddy/models.json"),
        ("copilot-cli", ".copilot/providers.json"),
        ("antigravity", ".gemini/config/config.json"),
        ("goose", ".config/goose/custom_providers/alloto.json"),
        ("qwen-code", ".qwen/settings.json"),
        ("grok-build", ".grok/config.toml"),
        ("kimi-code", ".kimi-code/config.toml"),
    ] {
        let seed = Fixture::new(client);
        if client == "workbuddy" {
            std::fs::create_dir_all(seed.path(".workbuddy")).unwrap();
        }
        seed.write_ok(&catalog());
        let before = seed.text(path);
        let edited = before.replacen("200000", "123457", 1);
        assert_ne!(before, edited, "{client}");
        for previous_setup in [false, true] {
            let f = Fixture::new(client);
            if previous_setup {
                if client == "workbuddy" {
                    std::fs::create_dir_all(f.path(".workbuddy")).unwrap();
                }
                f.write_ok(&catalog());
            }
            f.put(path, &edited);
            if previous_setup && matches!(client, "goose" | "kimi-code") {
                // These two adapters cannot prove ownership of an edited
                // provider or a referenced alias. Keep that safety barrier.
                let row = f.write(&catalog());
                assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
                assert_eq!(f.text(path), edited);
                continue;
            }
            f.write_ok(&catalog());
            assert_eq!(
                f.text(path).matches("123457").count(),
                1,
                "{client} previous={previous_setup}"
            );
            f.write_ok(&catalog());
            assert_eq!(f.text(path).matches("123457").count(), 1, "{client} second");
            f.undo();
            assert!(f.text(path).contains("123457"), "{client} undo");
        }
    }
}

#[test]
fn unsafe_or_ambiguous_input_settings_cannot_be_copied() {
    let f = Fixture::new("pi");
    let path = ".pi/agent/models.json";
    for rows in [
        json!([{"id":"gpt-6-sol","input":["text",{"broken":true}]}]),
        json!([{"id":"gpt-6-sol","input":["image"]},{"id":"gpt-6-sol","input":["text"]}]),
    ] {
        let body =
            json!({"providers":{"alloto":{"baseUrl":"https://api.alloto.ai/v1","models":rows}}})
                .to_string();
        f.put(path, &body);
        assert_eq!(f.write(&catalog()).error.unwrap().code, ErrorCode::Conflict);
        assert_eq!(f.text(path), body);
        assert!(!f.path(".pi/agent/settings.json").exists());
    }
}
