//! Codex chats from before Alloto.
//!
//! Codex keeps the provider of every chat in its state database and goes on
//! with a chat on that provider, whatever `config.toml` says now. Setting up
//! Alloto therefore only reaches new chats. When the user asks for it, this
//! module moves the earlier ones by changing that one name, and puts exactly
//! those back when Codex leaves Alloto again.
//!
//! - A chat is listed in Alloto's own file before it is moved, so one that was
//!   moved can always be found again. Chats started on Alloto are never listed.
//! - Codex holds a lock for every chat it has open. Those are left for the next
//!   [`sync`], as Codex would write its own provider back.
//! - Reasoning is sealed by the service that produced it. OpenAI refuses a chat
//!   that carries reasoning from elsewhere, so what was added on Alloto is
//!   retired in the chat's file before the chat goes back.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use memchr::memmem;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};

use super::adapters;
use super::fsops;
use super::lock::SetupLock;
use super::paths::TargetContext;
use super::types::{ErrorCode, Issue};

/// Codex's built-in provider, which a `config.toml` without one selects.
const ORIGINAL: &str = "openai";
const ALLOTO: &str = adapters::CODEX_PROVIDER;

/// What Codex writes for a reasoning item, and a name it does not know. Codex
/// skips an unknown item when it sends a chat. Both are the same length:
/// Codex finds its place in these files by byte.
const REASONING: &[u8] = br#""payload":{"type":"reasoning""#;
const RETIRED: &[u8] = br#""payload":{"type":"alloto_rs""#;

/// A chat can continue another one's file. This only ends a damaged loop.
const MAX_FILES: usize = 64;

/// The chats a user sees, without the ones Codex starts for its own helpers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EarlierChats {
    /// Whether earlier chats should be on Alloto while Codex is.
    pub follow: bool,
    /// Chats still on Codex's built-in provider.
    pub original: usize,
    /// Chats Alloto has moved.
    pub moved: usize,
}

/// What one [`sync`] did, counted like [`EarlierChats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChatSync {
    pub moved: usize,
    pub restored: usize,
    /// Chats left for the next time, because Codex has them open.
    pub waiting: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Ledger {
    follow: bool,
    /// The models of the key Codex was set up with.
    models: Vec<String>,
    chats: BTreeMap<String, MovedChat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MovedChat {
    model: Option<String>,
    /// Milliseconds since the epoch.
    moved_at: u64,
}

struct Chat {
    id: String,
    model: Option<String>,
    path: PathBuf,
    updated_at: i64,
    visible: bool,
}

/// `None` when this Codex has no chats Alloto can move: it is not installed,
/// has not been used, or is too old to keep a chat's provider in its database.
pub(super) fn survey(context: &TargetContext) -> Option<EarlierChats> {
    let database = open(context).ok()??;
    let (ledger, _) = load(context).ok()?;
    let count = |provider, listed: bool| {
        let chats = chats_on(&database, provider).ok()?;
        Some(
            chats
                .iter()
                .filter(|chat| chat.visible && (!listed || ledger.chats.contains_key(&chat.id)))
                .count(),
        )
    };
    Some(EarlierChats {
        follow: ledger.follow,
        original: count(ORIGINAL, false)?,
        moved: count(ALLOTO, true)?,
    })
}

/// Remember the choice made with a write. [`sync`] acts on it.
pub(super) fn set_follow(
    context: &TargetContext,
    follow: bool,
    models: Option<Vec<String>>,
) -> Result<(), Issue> {
    let _lock = SetupLock::acquire(&context.state_root, Vec::new())?;
    let (mut ledger, stored) = load(context)?;
    if !follow && stored.is_none() {
        return Ok(());
    }
    ledger.follow = follow;
    if let Some(models) = models {
        ledger.models = models;
    }
    save(context, &ledger, stored)
}

/// Bring the chats in line with the choice and with what Codex uses now.
pub(super) fn sync(context: &TargetContext) -> Result<ChatSync, Issue> {
    if load(context)?.1.is_none() {
        return Ok(ChatSync::default());
    }
    let _lock = SetupLock::acquire(&context.state_root, Vec::new())?;
    let (ledger, stored) = load(context)?;
    let Some(mut database) = open(context)? else {
        return Ok(ChatSync::default());
    };
    let selected = adapters::codex_selection(context)?;
    if ledger.follow && selected.provider.as_deref() == Some(ALLOTO) {
        move_over(context, &mut database, ledger, stored, selected.model)
    } else {
        put_back(context, &mut database, ledger, stored)
    }
}

fn move_over(
    context: &TargetContext,
    database: &mut Connection,
    mut ledger: Ledger,
    stored: Option<fsops::ContentHash>,
    selected_model: Option<String>,
) -> Result<ChatSync, Issue> {
    let read = |database: &Connection| {
        chats_on(database, ORIGINAL).map_err(|error| failed(context, &error))
    };
    if read(database)?.is_empty() {
        return Ok(ChatSync::default());
    }
    // Read again once no chat can go on in between.
    let writers = Writers::hold(&adapters::codex_home(context))?;
    let chats = read(database)?;
    let mut done = ChatSync::default();
    let moved_at = now_millis();
    let mut changes = Vec::new();
    for chat in chats {
        if writers.has(&chat.id) {
            done.waiting += usize::from(chat.visible);
            continue;
        }
        done.moved += usize::from(chat.visible);
        // Codex goes on with the chat's own model, which the key may not have.
        let model = match &chat.model {
            Some(model) if !ledger.models.contains(model) => {
                selected_model.clone().or(Some(model.clone()))
            }
            model => model.clone(),
        };
        ledger.chats.insert(
            chat.id.clone(),
            MovedChat {
                model: chat.model,
                moved_at,
            },
        );
        changes.push((chat.id, model));
    }
    if changes.is_empty() {
        return Ok(done);
    }
    save(context, &ledger, stored)?;
    relabel(database, ORIGINAL, ALLOTO, &changes).map_err(|error| failed(context, &error))?;
    Ok(done)
}

fn put_back(
    context: &TargetContext,
    database: &mut Connection,
    mut ledger: Ledger,
    stored: Option<fsops::ContentHash>,
) -> Result<ChatSync, Issue> {
    if ledger.chats.is_empty() {
        return Ok(ChatSync::default());
    }
    let home = adapters::codex_home(context);
    let writers = Writers::hold(&home)?;
    let on_alloto = chats_on(database, ALLOTO).map_err(|error| failed(context, &error))?;
    let mut left = BTreeMap::new();
    let mut done = ChatSync::default();
    let mut unreadable = None;
    let mut changes = Vec::new();
    for chat in on_alloto {
        let Some(moved) = ledger.chats.get(&chat.id) else {
            continue;
        };
        let used = chat.updated_at >= (moved.moved_at / 1000) as i64;
        let ready = if writers.has(&chat.id) {
            Ok(false)
        } else if used {
            retire_reasoning(&home, database, &chat, moved.moved_at, &writers)
        } else {
            Ok(true)
        };
        match ready {
            Ok(true) => {
                done.restored += usize::from(chat.visible);
                changes.push((chat.id, moved.model.clone()));
            }
            Ok(false) => {
                done.waiting += usize::from(chat.visible);
                left.insert(chat.id, moved.clone());
            }
            Err(error) => {
                unreadable.get_or_insert_with(|| Issue::io(&chat.path, &error));
                left.insert(chat.id, moved.clone());
            }
        }
    }
    relabel(database, ALLOTO, ORIGINAL, &changes).map_err(|error| failed(context, &error))?;
    drop(writers);
    // A listed chat that is no longer on Alloto was deleted or moved by others.
    ledger.chats = left;
    save(context, &ledger, stored)?;
    match unreadable {
        Some(issue) => Err(issue),
        None => Ok(done),
    }
}

fn relabel(
    database: &mut Connection,
    from: &str,
    to: &str,
    changes: &[(String, Option<String>)],
) -> rusqlite::Result<()> {
    let transaction = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut update = transaction.prepare(
            "UPDATE threads SET model_provider = ?1, model = ?2
             WHERE id = ?3 AND model_provider = ?4 AND history_mode = 'paginated'",
        )?;
        for (id, model) in changes {
            update.execute((to, model, id, from))?;
        }
    }
    transaction.commit()
}

fn chats_on(database: &Connection, provider: &str) -> rusqlite::Result<Vec<Chat>> {
    let mut select = database.prepare(
        "SELECT id, model, rollout_path, updated_at, source LIKE '{%' FROM threads
         WHERE model_provider = ?1 AND history_mode = 'paginated'",
    )?;
    let rows = select.query_map([provider], |row| {
        Ok(Chat {
            id: row.get(0)?,
            model: row.get(1)?,
            path: PathBuf::from(row.get::<_, String>(2)?),
            updated_at: row.get(3)?,
            visible: !row.get::<_, bool>(4)?,
        })
    })?;
    rows.collect()
}

/// Codex's current state database, if it is one whose chats can be moved.
fn open(context: &TargetContext) -> Result<Option<Connection>, Issue> {
    let home = adapters::codex_home(context);
    let directory = adapters::codex_selection(context)?
        .database_home
        .unwrap_or(home);
    // Codex starts a new file for a new layout and leaves the old one behind.
    let newest = fs::read_dir(&directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let number = name
                .to_str()?
                .strip_prefix("state_")?
                .strip_suffix(".sqlite")?;
            Some((number.parse::<u32>().ok()?, entry.path()))
        })
        .max();
    let Some((_, path)) = newest else {
        return Ok(None);
    };
    let connect = || -> rusqlite::Result<Option<Connection>> {
        let database = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        database.busy_timeout(Duration::from_secs(5))?;
        let known: i64 = database.query_row(
            "SELECT count(*) FROM pragma_table_info('threads') WHERE name IN
             ('id', 'model', 'model_provider', 'rollout_path', 'updated_at', 'source', 'history_mode')",
            [],
            |row| row.get(0),
        )?;
        Ok((known == 7).then_some(database))
    };
    connect().map_err(|error| failed(context, &error))
}

fn failed(context: &TargetContext, error: &rusqlite::Error) -> Issue {
    let busy = matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    );
    Issue::new(
        if busy {
            ErrorCode::FileBusy
        } else {
            ErrorCode::InvalidConfig
        },
        "Codex's list of chats could not be read or changed.",
    )
    .at_path(adapters::codex_home(context).display().to_string())
}

/// Keeps Codex from opening a chat while its provider changes.
///
/// Every Codex takes `.coordination.lock` before it locks the chat it opens,
/// so holding that one keeps new writers out and leaves the open chats
/// readable from their locks. Codex waits up to 30 seconds for it.
struct Writers {
    open: HashSet<String>,
    _coordination: Option<File>,
}

impl Writers {
    fn hold(home: &Path) -> Result<Self, Issue> {
        let directory = home.join("thread-writer-locks");
        let path = directory.join(".coordination.lock");
        let coordination = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => file,
            // No Codex has opened a chat here since it began to lock them.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    open: HashSet::new(),
                    _coordination: None,
                });
            }
            Err(error) => return Err(Issue::io(&path, &error)),
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while let Err(error) = coordination.try_lock() {
            match error {
                TryLockError::WouldBlock if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                TryLockError::WouldBlock => {
                    return Err(Issue::new(
                        ErrorCode::FileBusy,
                        "Codex is opening or closing a chat. Try again in a moment.",
                    ));
                }
                TryLockError::Error(error) => return Err(Issue::io(&path, &error)),
            }
        }
        let mut open = HashSet::new();
        for entry in fs::read_dir(&directory).map_err(|error| Issue::io(&directory, &error))? {
            let entry = entry.map_err(|error| Issue::io(&directory, &error))?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".lock")) else {
                continue;
            };
            if id == ".coordination" {
                continue;
            }
            let free = OpenOptions::new()
                .read(true)
                .write(true)
                .open(entry.path())
                .is_ok_and(|file| file.try_lock().is_ok());
            if !free {
                open.insert(id.to_ascii_lowercase());
            }
        }
        Ok(Self {
            open,
            _coordination: Some(coordination),
        })
    }

    fn has(&self, id: &str) -> bool {
        self.open.contains(&id.to_ascii_lowercase())
    }
}

/// Retire the reasoning added to a chat since `moved_at`, in its own file and
/// in the files it continues. `false` when Codex has one of those open.
fn retire_reasoning(
    home: &Path,
    database: &Connection,
    chat: &Chat,
    moved_at: u64,
    writers: &Writers,
) -> io::Result<bool> {
    let since = timestamp(moved_at);
    let moved = UNIX_EPOCH + Duration::from_millis(moved_at);
    let mut next = Some(chat.path.clone());
    let mut files = Vec::new();
    while let Some(path) = next.take() {
        let Some(path) = chat_file(home, &path)? else {
            break;
        };
        if files.len() == MAX_FILES || files.contains(&path) {
            break;
        }
        // Written for the last time before the move, like all it continues.
        if fs::metadata(&path)?.modified()? < moved {
            break;
        }
        if let Some(base) = continued_chat(&path)? {
            if writers.has(&base) {
                return Ok(false);
            }
            next = database
                .query_row(
                    "SELECT rollout_path FROM threads WHERE id = ?1",
                    [&base],
                    |row| row.get::<_, String>(0),
                )
                .ok()
                .map(PathBuf::from);
        }
        files.push(path);
    }
    for path in files {
        if is_packed(&path) {
            let plain = unpack(&path)?;
            retire_in(&plain, &since)?;
            fs::rename(&plain, path.with_extension(""))?;
            fs::remove_file(&path)?;
        } else {
            retire_in(&path, &since)?;
        }
    }
    Ok(true)
}

/// The file of a chat, which Codex packs once the chat has been quiet for a
/// while. Only a file in Codex's own chat folders is ever opened.
fn chat_file(home: &Path, recorded: &Path) -> io::Result<Option<PathBuf>> {
    let mut packed = recorded.as_os_str().to_owned();
    packed.push(".zst");
    let Some(path) = [recorded.to_path_buf(), PathBuf::from(packed)]
        .into_iter()
        .find(|path| path.is_file())
    else {
        return Ok(None);
    };
    let path = path.canonicalize()?;
    let inside = ["sessions", "archived_sessions"].iter().any(|folder| {
        home.join(folder)
            .canonicalize()
            .is_ok_and(|folder| path.starts_with(folder))
    });
    if inside {
        Ok(Some(path))
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the chat is kept outside Codex's folders",
        ))
    }
}

fn is_packed(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension == "zst")
}

fn reader(path: &Path) -> io::Result<Box<dyn Read>> {
    let file = File::open(path)?;
    if !is_packed(path) {
        return Ok(Box::new(file));
    }
    ruzstd::decoding::StreamingDecoder::new(BufReader::new(file))
        .map(|decoder| Box::new(decoder) as Box<dyn Read>)
        .map_err(io::Error::other)
}

/// The id of the chat whose file this one continues.
fn continued_chat(path: &Path) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    BufReader::new(reader(path)?).read_until(b'\n', &mut line)?;
    let line: serde_json::Value = serde_json::from_slice(&line)?;
    Ok(line["payload"]["history_base"]["thread_id"]
        .as_str()
        .map(str::to_owned))
}

fn unpack(path: &Path) -> io::Result<PathBuf> {
    let mut name = path.as_os_str().to_owned();
    name.push(".alloto.tmp");
    let plain = PathBuf::from(name);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&plain)?;
    io::copy(&mut reader(path)?, &mut file)?;
    file.set_modified(fs::metadata(path)?.modified()?)?;
    file.sync_all()?;
    Ok(plain)
}

fn retire_in(path: &Path, since: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let modified = file.metadata()?.modified()?;
    let mut places = Vec::new();
    {
        let mut lines = BufReader::new(&file);
        let mut line = Vec::new();
        let mut start = 0u64;
        while lines.read_until(b'\n', &mut line)? > 0 {
            if let Some(at) = added_reasoning(&line, since)? {
                places.push(start + at as u64);
            }
            start += line.len() as u64;
            line.clear();
        }
    }
    if places.is_empty() {
        return Ok(());
    }
    for place in places {
        file.seek(SeekFrom::Start(place))?;
        file.write_all(RETIRED)?;
    }
    file.set_modified(modified)?;
    file.sync_all()
}

/// Where a line names itself a reasoning item, if it is one from `since` on.
fn added_reasoning(line: &[u8], since: &str) -> io::Result<Option<usize>> {
    #[derive(Deserialize)]
    struct Line<'a> {
        timestamp: &'a str,
        r#type: &'a str,
        payload: Payload,
    }
    #[derive(Deserialize)]
    struct Payload {
        r#type: Option<String>,
    }
    let marker = br#""reasoning""#;
    if memmem::find(line, marker).is_none() {
        return Ok(None);
    }
    // A torn last line is not one Codex reads either.
    let Ok(parsed) = serde_json::from_slice::<Line>(line) else {
        return Ok(None);
    };
    if parsed.r#type != "response_item"
        || parsed.payload.r#type.as_deref() != Some("reasoning")
        || parsed.timestamp < since
    {
        return Ok(None);
    }
    memmem::find(line, REASONING)
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown chat layout"))
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// The way Codex writes a time, which sorts as text.
fn timestamp(millis: u64) -> String {
    let seconds = millis / 1000;
    let (mut day, mut year) = (seconds / 86_400, 1970);
    let leap = |year: u64| {
        (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
    };
    while day >= 365 + u64::from(leap(year)) {
        day -= 365 + u64::from(leap(year));
        year += 1;
    }
    let mut month = 1;
    for length in [
        31,
        28 + u64::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
    ] {
        if day < length {
            break;
        }
        day -= length;
        month += 1;
    }
    format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        day + 1,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
        millis % 1000
    )
}

fn ledger_path(context: &TargetContext) -> PathBuf {
    context.state_root.join("codex-chats.json")
}

fn load(context: &TargetContext) -> Result<(Ledger, Option<fsops::ContentHash>), Issue> {
    let path = ledger_path(context);
    let Some(bytes) = fsops::read_optional(&path)? else {
        return Ok((Ledger::default(), None));
    };
    let ledger = serde_json::from_slice(&bytes).map_err(|_| {
        Issue::new(
            ErrorCode::RecoveryRequired,
            "Alloto's list of moved Codex chats cannot be read.",
        )
        .at_path(path.display().to_string())
    })?;
    Ok((ledger, Some(fsops::hash_bytes(&bytes))))
}

fn save(
    context: &TargetContext,
    ledger: &Ledger,
    stored: Option<fsops::ContentHash>,
) -> Result<(), Issue> {
    let bytes = serde_json::to_vec(ledger)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
    fsops::replace_locked_state(&ledger_path(context), &bytes, stored)
}

#[cfg(test)]
#[path = "codex_chats_tests.rs"]
mod tests;
