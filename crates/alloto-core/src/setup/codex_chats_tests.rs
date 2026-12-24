use super::*;
use crate::setup::execute::{test_context, test_tempdir};
use crate::setup::paths::Platform;

const ON_ALLOTO: &str = "model = \"alloto-model\"\nmodel_provider = \"alloto\"\n";
const BEFORE: &str = "2026-12-01T00:00:00.000Z";
const AFTER: &str = "2099-01-01T00:00:00.000Z";

struct Codex {
    _directory: tempfile::TempDir,
    context: TargetContext,
    home: PathBuf,
}

impl Codex {
    fn new() -> Self {
        let directory = test_tempdir();
        let home = directory.path().join("home").join(".codex");
        fs::create_dir_all(home.join("sessions")).unwrap();
        fs::create_dir_all(home.join("thread-writer-locks")).unwrap();
        fs::write(home.join("thread-writer-locks/.coordination.lock"), "").unwrap();
        let context = test_context(
            "codex",
            &directory.path().join("home"),
            &directory.path().join("state"),
            Platform::current(),
        );
        let codex = Self {
            _directory: directory,
            context,
            home,
        };
        codex
            .database()
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL,
                 updated_at INTEGER NOT NULL, source TEXT NOT NULL, model_provider TEXT NOT NULL,
                 model TEXT, history_mode TEXT NOT NULL DEFAULT 'legacy');",
            )
            .unwrap();
        codex
    }

    fn database(&self) -> Connection {
        Connection::open(self.home.join("state_5.sqlite")).unwrap()
    }

    fn file(&self, id: &str) -> PathBuf {
        self.home
            .join("sessions")
            .join(format!("rollout-{id}.jsonl"))
    }

    fn chat(&self, id: &str, provider: &str, model: &str) {
        self.chat_with(id, provider, model, "vscode", "paginated");
    }

    fn chat_with(&self, id: &str, provider: &str, model: &str, source: &str, mode: &str) {
        fs::write(self.file(id), first_line(None)).unwrap();
        self.database()
            .execute(
                "INSERT INTO threads VALUES (?1, ?2, 1000, ?3, ?4, ?5, ?6)",
                (id, self.file(id).to_str(), source, provider, model, mode),
            )
            .unwrap();
    }

    fn row(&self, id: &str) -> (String, String) {
        self.database()
            .query_row(
                "SELECT model_provider, model FROM threads WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    fn select(&self, config: &str) {
        fs::write(self.home.join("config.toml"), config).unwrap();
    }

    fn follow(&self) -> ChatSync {
        self.select(ON_ALLOTO);
        set_follow(&self.context, true, vec!["shared-model".into()]).unwrap();
        sync(&self.context).unwrap()
    }

    /// What Codex does to a chat that goes on: more lines and a later time.
    fn goes_on(&self, id: &str, lines: &str) {
        let mut file = OpenOptions::new().append(true).open(self.file(id)).unwrap();
        file.write_all(lines.as_bytes()).unwrap();
        self.database()
            .execute(
                "UPDATE threads SET updated_at = 99999999999 WHERE id = ?1",
                [id],
            )
            .unwrap();
    }
}

fn first_line(continues: Option<&str>) -> String {
    let base = continues.map_or("null".to_owned(), |id| {
        format!(r#"{{"thread_id":"{id}","end_byte_offset":10}}"#)
    });
    format!(
        "{{\"timestamp\":\"{BEFORE}\",\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{{\"model_provider\":\"openai\",\"history_base\":{base}}}}}\n"
    )
}

fn reasoning(at: &str) -> String {
    format!(
        "{{\"timestamp\":\"{at}\",\"ordinal\":1,\"type\":\"response_item\",\"payload\":{{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[],\"encrypted_content\":\"gAAAA\"}}}}\n"
    )
}

/// A message that only talks about reasoning.
fn message(at: &str) -> String {
    format!(
        "{{\"timestamp\":\"{at}\",\"ordinal\":2,\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"\\\"payload\\\":{{\\\"type\\\":\\\"reasoning\\\"\"}}]}}}}\n"
    )
}

#[test]
fn moves_the_earlier_chats_and_puts_exactly_those_back() {
    let codex = Codex::new();
    codex.chat("own-model", "openai", "gpt-old");
    codex.chat("shared", "openai", "shared-model");
    codex.chat_with(
        "helper",
        "openai",
        "gpt-old",
        "{\"subagent\":{\"other\":\"guardian\"}}",
        "paginated",
    );
    codex.chat("relay", "someone-else", "x");
    codex.chat_with("legacy", "openai", "gpt-old", "cli", "legacy");
    codex.chat("started-here", "alloto", "alloto-model");

    let found = survey(&codex.context).unwrap();
    assert_eq!((found.follow, found.original, found.moved), (false, 2, 0));

    let done = codex.follow();
    assert_eq!((done.moved, done.waiting), (2, 0));
    let row = |provider: &str, model: &str| (provider.to_owned(), model.to_owned());
    // Codex would ask Alloto for the chat's own model, which this key lacks.
    assert_eq!(codex.row("own-model"), row("alloto", "alloto-model"));
    assert_eq!(codex.row("shared"), row("alloto", "shared-model"));
    assert_eq!(codex.row("helper"), row("alloto", "alloto-model"));
    assert_eq!(codex.row("relay"), row("someone-else", "x"));
    assert_eq!(codex.row("legacy"), row("openai", "gpt-old"));
    let found = survey(&codex.context).unwrap();
    assert_eq!((found.follow, found.original, found.moved), (true, 0, 2));

    codex.select("");
    let done = sync(&codex.context).unwrap();
    assert_eq!((done.restored, done.waiting), (2, 0));
    assert_eq!(codex.row("own-model"), row("openai", "gpt-old"));
    assert_eq!(codex.row("shared"), row("openai", "shared-model"));
    assert_eq!(codex.row("helper"), row("openai", "gpt-old"));
    assert_eq!(codex.row("started-here"), row("alloto", "alloto-model"));
    assert_eq!(sync(&codex.context).unwrap(), ChatSync::default());
}

#[test]
fn does_nothing_unless_it_is_asked_to() {
    let codex = Codex::new();
    codex.chat("old", "openai", "gpt-old");
    codex.select(ON_ALLOTO);
    assert_eq!(sync(&codex.context).unwrap(), ChatSync::default());
    set_follow(&codex.context, false, Vec::new()).unwrap();
    assert_eq!(sync(&codex.context).unwrap(), ChatSync::default());
    assert_eq!(codex.row("old").0, "openai");
    assert!(!ledger_path(&codex.context).exists());
}

#[test]
fn turning_it_off_puts_the_chats_back_while_codex_stays_on_alloto() {
    let codex = Codex::new();
    codex.chat("old", "openai", "gpt-old");
    codex.follow();
    set_follow(&codex.context, false, Vec::new()).unwrap();
    assert_eq!(sync(&codex.context).unwrap().restored, 1);
    assert_eq!(codex.row("old").0, "openai");
}

#[test]
fn leaves_an_open_chat_for_the_next_time() {
    let codex = Codex::new();
    codex.chat("OPEN", "openai", "gpt-old");
    codex.chat("quiet", "openai", "gpt-old");
    let lock = File::create(codex.home.join("thread-writer-locks/open.lock")).unwrap();
    lock.lock().unwrap();
    let done = codex.follow();
    assert_eq!((done.moved, done.waiting), (1, 1));
    assert_eq!(codex.row("OPEN").0, "openai");
    lock.unlock().unwrap();
    let done = sync(&codex.context).unwrap();
    assert_eq!((done.moved, done.waiting), (1, 0));

    lock.lock().unwrap();
    codex.select("");
    let done = sync(&codex.context).unwrap();
    assert_eq!((done.restored, done.waiting), (1, 1));
    assert_eq!(codex.row("OPEN").0, "alloto");
    lock.unlock().unwrap();
    assert_eq!(sync(&codex.context).unwrap().restored, 1);
    assert_eq!(codex.row("OPEN").0, "openai");
}

#[test]
fn retires_only_the_reasoning_added_on_alloto() {
    let codex = Codex::new();
    for id in ["plain", "packed", "unused"] {
        codex.chat(id, "openai", "gpt-old");
        fs::write(
            codex.file(id),
            first_line(None) + &reasoning(BEFORE) + &message(BEFORE),
        )
        .unwrap();
    }
    codex.follow();
    let added = reasoning(AFTER) + &message(AFTER) + "{\"timestamp\":\"torn \"reasoning\"";
    codex.goes_on("plain", &added);
    codex.goes_on("packed", &added);
    let before = fs::read(codex.file("plain")).unwrap();
    let modified = fs::metadata(codex.file("plain"))
        .unwrap()
        .modified()
        .unwrap();
    let packed = codex.home.join("sessions/rollout-packed.jsonl.zst");
    let bytes = ruzstd::encoding::compress_to_vec(
        before.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    fs::write(&packed, bytes).unwrap();
    fs::remove_file(codex.file("packed")).unwrap();
    let unused = fs::read(codex.file("unused")).unwrap();

    codex.select("");
    assert_eq!(sync(&codex.context).unwrap().restored, 3);

    let expected = first_line(None)
        + &reasoning(BEFORE)
        + &message(BEFORE)
        + &added.replacen("\"type\":\"reasoning\"", "\"type\":\"alloto_rs\"", 1);
    let after = fs::read(codex.file("plain")).unwrap();
    assert_eq!(String::from_utf8(after.clone()).unwrap(), expected);
    assert_eq!(after.len(), before.len());
    let kept = fs::metadata(codex.file("plain"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(kept, modified);
    assert_eq!(fs::read(codex.file("packed")).unwrap(), after);
    assert!(!packed.exists());
    assert_eq!(fs::read(codex.file("unused")).unwrap(), unused);
    assert_eq!(
        fs::read_dir(codex.home.join("sessions")).unwrap().count(),
        3
    );
}

#[test]
fn follows_a_chat_into_the_file_it_continues() {
    let codex = Codex::new();
    codex.chat("base", "openai", "gpt-old");
    codex.chat("later", "openai", "gpt-old");
    fs::write(codex.file("later"), first_line(Some("base"))).unwrap();
    codex.follow();
    codex.goes_on("base", &reasoning(AFTER));
    codex.goes_on("later", &message(AFTER));
    codex.select("");
    assert_eq!(sync(&codex.context).unwrap().restored, 2);
    let base = fs::read_to_string(codex.file("base")).unwrap();
    assert!(base.contains("alloto_rs") && !base.contains("\"type\":\"reasoning\""));
}

#[test]
fn never_opens_a_chat_file_outside_codex() {
    let codex = Codex::new();
    codex.chat("old", "openai", "gpt-old");
    codex.follow();
    let outside = codex.home.join("elsewhere.jsonl");
    let text = first_line(None) + &reasoning(AFTER);
    fs::write(&outside, &text).unwrap();
    codex
        .database()
        .execute(
            "UPDATE threads SET rollout_path = ?1, updated_at = 99999999999",
            [outside.to_str()],
        )
        .unwrap();
    codex.select("");
    assert_eq!(
        sync(&codex.context).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(codex.row("old").0, "alloto");
    assert_eq!(fs::read_to_string(&outside).unwrap(), text);
    assert!(load(&codex.context).unwrap().0.chats.contains_key("old"));
}

#[test]
fn an_interrupted_move_loses_nothing() {
    let codex = Codex::new();
    codex.chat("old", "openai", "gpt-old");
    codex.follow();
    // The list was written, the database was not.
    codex
        .database()
        .execute("UPDATE threads SET model_provider = 'openai'", [])
        .unwrap();
    codex.select("");
    assert_eq!(sync(&codex.context).unwrap(), ChatSync::default());
    assert!(load(&codex.context).unwrap().0.chats.is_empty());
    assert_eq!(codex.row("old").0, "openai");
}

#[test]
fn leaves_a_codex_it_does_not_know_alone() {
    let codex = Codex::new();
    codex.chat("old", "openai", "gpt-old");
    codex.follow();
    codex.select("model_provider = ");
    assert_eq!(
        sync(&codex.context).unwrap_err().code,
        ErrorCode::InvalidConfig
    );
    assert_eq!(codex.row("old").0, "alloto");

    let newer = Connection::open(codex.home.join("state_6.sqlite")).unwrap();
    newer
        .execute_batch("CREATE TABLE threads (id TEXT, model_provider TEXT)")
        .unwrap();
    codex.select(ON_ALLOTO);
    assert_eq!(survey(&codex.context), None);

    let empty = test_tempdir();
    let context = test_context(
        "codex",
        empty.path(),
        &empty.path().join("state"),
        Platform::current(),
    );
    assert_eq!(survey(&context), None);
}

#[test]
fn a_profile_that_picks_another_service_counts_as_leaving() {
    let codex = Codex::new();
    codex.chat("old", "openai", "gpt-old");
    codex.follow();
    codex.select(&format!(
        "profile = \"work\"\n{ON_ALLOTO}\n[profiles.work]\nmodel_provider = \"other\"\n"
    ));
    assert_eq!(sync(&codex.context).unwrap().restored, 1);
}

#[test]
fn writes_a_time_the_way_codex_does() {
    assert_eq!(timestamp(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(timestamp(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(timestamp(1_798_084_525_123), "2026-12-24T03:55:25.123Z");
    assert_eq!(timestamp(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
}
