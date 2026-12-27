use super::*;
use crate::models::{ApiKey, Endpoint, Model};

const BASE: &str = r#"{"openai-chat-completions":{"baseUrl":"http://127.0.0.1:47812/v1"}}"#;
const OLD: &str = r#"[{"id":"28a0f105-1406-4e32-b080-dd9f076f3dd3","key":"REPLACE-WITH-YOUR-ALLOTO-KEY","isEnabled":true}]"#;

// Minimal in-memory relations, not a substitute for the versioned schema
// fingerprint. These tests never open a user's files or start Cherry.
fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON;
        CREATE TABLE user_provider(provider_id TEXT PRIMARY KEY, preset_provider_id TEXT,name TEXT,logo_key TEXT,
            endpoint_configs TEXT,default_chat_endpoint TEXT,api_keys TEXT,auth_config TEXT,provider_settings TEXT,
            is_enabled INTEGER,order_key TEXT,created_at INTEGER,updated_at INTEGER);
        CREATE TABLE user_model(id TEXT PRIMARY KEY,provider_id TEXT REFERENCES user_provider(provider_id) ON DELETE CASCADE,
            model_id TEXT,name TEXT,capabilities TEXT,input_modalities TEXT,output_modalities TEXT,supports_streaming INTEGER,
            is_enabled INTEGER,order_key TEXT,created_at INTEGER,updated_at INTEGER, UNIQUE(provider_id,model_id));
        CREATE TABLE provider_logo_file_ref(source_id TEXT);
        CREATE TABLE assistant(model_id TEXT REFERENCES user_model(id) ON DELETE SET NULL);
        CREATE TABLE message(model_id TEXT);
        CREATE TABLE agent(model TEXT, small_model TEXT, plan_model TEXT);
        CREATE TABLE agent_session(model TEXT);
        CREATE TABLE agent_session_message(model_id TEXT REFERENCES user_model(id) ON DELETE SET NULL, body TEXT);
        CREATE TABLE knowledge_base(embedding_model_id TEXT,rerank_model_id TEXT REFERENCES user_model(id) ON DELETE RESTRICT);
        CREATE TABLE preference(value TEXT);
        INSERT INTO user_provider(provider_id,name,api_keys) VALUES('other','Other','do-not-touch');
        INSERT INTO user_model(id,provider_id,model_id) VALUES('other::first','other','first');
    ").unwrap();
    db
}

fn write(db: &Connection, secret: &str, ids: &[&str]) -> Result<(), Issue> {
    let models = ids
        .iter()
        .map(|id| Model {
            id: (*id).into(),
            name: None,
        })
        .collect::<Vec<_>>();
    let wire = Wire {
        key: &ApiKey::parse(secret).unwrap(),
        endpoint: &Endpoint::test_loopback(47812).unwrap(),
        models: &models,
        menu: None,
    };
    install(db, &wire, BASE)
}

fn placeholder(db: &Connection) {
    db.execute("INSERT INTO user_provider(provider_id,name,endpoint_configs,default_chat_endpoint,api_keys,is_enabled,updated_at)
        VALUES ('alloto','Alloto',?,?,?,0,123)",params![BASE,ENDPOINT,OLD]).unwrap();
}

fn stored(db: &Connection) -> String {
    db.query_row(
        "SELECT api_keys FROM user_provider WHERE provider_id='alloto'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn new_provider_rotates_once_and_undo_only_removes_managed_rows() {
    let db = fixture();
    let before = snapshot(&db).unwrap();
    assert!(original(&db, BASE).unwrap().is_none());
    write(&db, "synthetic-first", &["first", "second"]).unwrap();
    let added = snapshot(&db).unwrap();
    assert_ne!(before, added);
    assert!(stored(&db).contains("synthetic-first"));
    assert!(original(&db, BASE).is_err());
    write(&db, "synthetic-replacement", &["second"]).unwrap();
    let keys: serde_json::Value = serde_json::from_str(&stored(&db)).unwrap();
    assert_eq!(keys.as_array().unwrap().len(), 1);
    assert_eq!(keys[0]["key"], "synthetic-replacement");
    assert_eq!(ids(&db).unwrap(), ["alloto::second"]);
    assert_ne!(snapshot(&db).unwrap(), added);
    assert!(restore(&db, None).unwrap() == Phase::Original);
    assert_eq!(snapshot(&db).unwrap(), before);
    assert!(db.prepare("SELECT 1 FROM user_provider JOIN user_model USING(provider_id) WHERE provider_id='other' AND api_keys='do-not-touch' AND id='other::first'").unwrap().exists([]).unwrap());
}

#[test]
fn strict_placeholder_round_trip_rejects_keys_and_unknown_fields() {
    let db = fixture();
    placeholder(&db);
    let before = snapshot(&db).unwrap();
    let old = original(&db, BASE).unwrap().unwrap();
    assert!(original(&db, "different endpoint").is_err());
    write(&db, "synthetic-example", &["first"]).unwrap();
    assert!(!stored(&db).contains(PLACEHOLDER));
    assert!(restore(&db, Some(&old)).unwrap() == Phase::Original);
    assert_eq!(snapshot(&db).unwrap(), before);
    for malformed in [
        OLD.replace(PLACEHOLDER, "manual-key"),
        OLD.replace(
            "28a0f105-1406-4e32-b080-dd9f076f3dd3",
            "sk-synthetic-private",
        ),
        OLD.replace("28a0f105", "28A0F105"),
        OLD.replace("true", "false"),
        OLD.replace("true", r#"true,"extra":42"#),
        format!("[{0},{0}]", &OLD[1..OLD.len() - 1]),
        "[]".into(),
    ] {
        db.execute(
            "UPDATE user_provider SET api_keys=? WHERE provider_id='alloto'",
            [&malformed],
        )
        .unwrap();
        assert!(original(&db, BASE).is_err());
        assert_eq!(stored(&db), malformed);
    }
}

#[test]
fn chat_and_settings_references_survive_model_changes_and_undo() {
    let db = fixture();
    write(
        &db,
        "synthetic-example",
        &["first", "second", "third", "unlinked"],
    )
    .unwrap();
    db.execute_batch(
        "INSERT INTO agent_session_message VALUES('alloto::first','intact');
        INSERT INTO knowledge_base VALUES (NULL,'alloto::second');
        INSERT INTO preference VALUES ('[\"alloto::third\"]');",
    )
    .unwrap();
    write(&db, "synthetic-second", &["other"]).unwrap();
    assert!(restore(&db, None).unwrap() == Phase::Disabled);
    assert_eq!(stored(&db), "[]");
    assert!(
        !db.prepare("SELECT 1 FROM user_provider WHERE provider_id='alloto' AND is_enabled")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert_eq!(ids(&db).unwrap().len(), 3);
    assert!(
        db.prepare(
            "SELECT 1 FROM agent_session_message WHERE model_id='alloto::first' AND body='intact'"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
    integrity(&db).unwrap();
    write(&db, "synthetic-third", &["first"]).unwrap();
    assert!(stored(&db).contains("synthetic-third"));
    assert!(linked(&db, "alloto::first").unwrap());
}

#[test]
fn receipt_recognizes_both_commit_outcomes_but_refuses_manual_changes() {
    let db = fixture();
    let from = State {
        phase: Phase::Original,
        hash: snapshot(&db).unwrap(),
    };
    write(&db, "synthetic-example", &["first"]).unwrap();
    let to = State {
        phase: Phase::Active,
        hash: snapshot(&db).unwrap(),
    };
    let mut receipt = Receipt {
        database: ObjectIdentity {
            device: 1,
            inode: 2,
        },
        original: None,
        from: Some(from),
        to,
    };
    let previous = receipt.from.as_ref().unwrap().hash.clone();
    assert!(receipt.phase(&previous).unwrap() == Phase::Original);
    assert!(receipt.phase(&receipt.to.hash).unwrap() == Phase::Active);
    receipt.from = None;
    let bytes = receipt.encode().unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("synthetic-example"));
    let receipt = Receipt::decode(&bytes).unwrap();
    assert!(receipt.phase(&previous).is_err());
    for edit in [
        "UPDATE user_model SET name='other' WHERE provider_id='alloto'",
        "UPDATE user_provider SET api_keys='manual-key' WHERE provider_id='alloto'",
        "UPDATE user_provider SET endpoint_configs='changed' WHERE provider_id='alloto'",
    ] {
        let tx = db.unchecked_transaction().unwrap();
        tx.execute(edit, []).unwrap();
        assert!(receipt.phase(&snapshot(&tx).unwrap()).is_err());
        tx.rollback().unwrap();
    }
}

#[test]
fn reject_drift_and_roll_back_partial_writes() {
    let mut db = fixture();
    assert_ne!(schema(&db).unwrap(), SCHEMA);
    assert!(verify_schema(&db, SCHEMA).is_err());
    let before = snapshot(&db).unwrap();
    {
        let tx = db.transaction().unwrap();
        assert!(write(&tx, "synthetic-example", &["first", "first"]).is_err());
    }
    assert_eq!(snapshot(&db).unwrap(), before);
    let baseline = schema(&db).unwrap();
    db.execute_batch("CREATE TRIGGER extra AFTER INSERT ON user_provider BEGIN UPDATE user_provider SET name='changed' WHERE provider_id='other'; END;").unwrap();
    assert_ne!(schema(&db).unwrap(), baseline);
    let tx = db.transaction().unwrap();
    assert!(write(&tx, "synthetic-example", &["first"]).is_err());
    tx.rollback().unwrap();
    assert_eq!(snapshot(&db).unwrap(), before);
    assert!(
        db.prepare("SELECT 1 FROM user_provider WHERE name='Other'")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn valid_fractional_order_even_across_base62_boundaries() {
    for (n, expected) in [
        (0, "a0"),
        (61, "az"),
        (62, "b00"),
        (3905, "bzz"),
        (3906, "c000"),
    ] {
        assert_eq!(model_order(n).unwrap(), expected);
    }
}

#[test]
fn escaped_preferences_survive_refresh_and_undo() {
    let db = fixture();
    write(&db, "synthetic-first", &["org/first", "second", "unused"]).unwrap();
    db.execute(
        "INSERT INTO preference VALUES (?)",
        [r#"{"model":"alloto::org\/first","\u0061lloto::second":true}"#],
    )
    .unwrap();
    write(&db, "synthetic-next", &["other"]).unwrap();
    assert!(restore(&db, None).unwrap() == Phase::Disabled);
    assert_eq!(stored(&db), "[]");
    assert_eq!(ids(&db).unwrap().len(), 2);
}

#[test]
fn added_logo_keeps_its_provider_but_not_the_key() {
    let db = fixture();
    write(&db, "synthetic-first", &["first"]).unwrap();
    db.execute("INSERT INTO provider_logo_file_ref VALUES ('alloto')", [])
        .unwrap();
    assert!(restore(&db, None).unwrap() == Phase::Disabled);
    assert_eq!(stored(&db), "[]");
    assert!(ids(&db).unwrap().is_empty());
    assert!(
        db.prepare("SELECT 1 FROM provider_logo_file_ref WHERE source_id='alloto'")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn a_non_boolean_original_cannot_be_restored_exactly() {
    let db = fixture();
    placeholder(&db);
    db.execute(
        "UPDATE user_provider SET is_enabled=2 WHERE provider_id='alloto'",
        [],
    )
    .unwrap();
    assert!(original(&db, BASE).is_err());
}

#[test]
fn only_pending_rotation_recognizes_the_previous_active_key() {
    let db = fixture();
    placeholder(&db);
    let original = original(&db, BASE).unwrap();
    write(&db, "synthetic-old", &["first"]).unwrap();
    let prior = snapshot(&db).unwrap();
    write(&db, "synthetic-new", &["first"]).unwrap();
    let mut receipt = Receipt {
        database: ObjectIdentity {
            device: 1,
            inode: 2,
        },
        original,
        from: Some(State {
            phase: Phase::Active,
            hash: prior.clone(),
        }),
        to: State {
            phase: Phase::Active,
            hash: snapshot(&db).unwrap(),
        },
    };
    let mut restored = Receipt::decode(&receipt.encode().unwrap()).unwrap();
    assert!(restored.phase(&prior).unwrap() == Phase::Active);
    restored.from = None;
    assert!(restored.phase(&prior).is_err());
    let bytes = restored.encode().unwrap();
    let plain = String::from_utf8_lossy(&bytes);
    for forbidden in ["synthetic-old", "synthetic-new", PLACEHOLDER, "api_keys"] {
        assert!(!plain.contains(forbidden));
    }
    // Losing the original would make undo delete a provider it did not create.
    let mut damaged: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    damaged[0]["original"] = serde_json::Value::Null;
    assert!(Receipt::decode(&serde_json::to_vec(&damaged).unwrap()).is_err());
    assert!(Receipt::decode(&bytes[..bytes.len() - 1]).is_err());
    receipt.original.as_mut().unwrap().id = "sk-synthetic".into();
    assert!(Receipt::decode(&receipt.encode().unwrap()).is_err());
    receipt.to.phase = Phase::Disabled;
    assert!(receipt.active());
    receipt.from = None;
    assert!(!receipt.active());
}

#[test]
fn split_preference_fields_and_plain_values_are_respected() {
    let db = fixture();
    write(&db, "synthetic-new", &["first", "second", "third"]).unwrap();
    db.execute_batch(r#"INSERT INTO preference VALUES ('{"providerId":"alloto","modelId":"first"}'), ('alloto::second'), ('plain text'), ('{"providerId":"other","modelId":"third"}')"#).unwrap();
    assert!(restore(&db, None).unwrap() == Phase::Disabled);
    let ids = ids(&db).unwrap();
    assert_eq!(ids.len(), 2);
    assert!(!ids.iter().any(|id| id == "alloto::third"));
    assert_eq!(stored(&db), "[]");
}

#[test]
fn cleanup_failure_does_not_claim_the_database_is_unchanged() {
    let err = finish(fixture(), Err(conflict())).unwrap_err();
    assert_eq!(err.reason, Some(IssueReason::CherryCommitted));
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
#[ignore = "writes files; runs only with proven OS-level isolation"]
fn reject_public_or_aliased_undo_receipts() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let temp = super::super::execute::isolated_mutation_test_tempdir();
    let dir = temp.path().join("private");
    fsops::ensure_private_dirs(&dir).unwrap();
    let path = dir.join(RECEIPT);
    fsops::replace_locked_state(&path, b"private", None).unwrap();
    assert_eq!(
        fsops::read_private_receipt(&path).unwrap().unwrap(),
        b"private"
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fsops::read_private_receipt(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&path, dir.join("alias")).unwrap();
    assert!(fsops::read_private_receipt(&path).is_err());
}
