//! Cherry Studio owns a shared SQLite database. Never replace that file or
//! back up conversations and other providers' secrets. Only a new provider
//! or the exact legacy placeholder can become managed. All changes to Cherry
//! are one transaction. The private receipt contains no working credential.
mod platform;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

use super::{
    adapters::Wire,
    fsops::{self, ObjectIdentity},
    lock::SetupLock,
    paths::{self, TargetContext},
    store::Store,
    types::{ErrorCode, Issue, IssueReason, NextAction, Row, RowState, Scope},
};

pub(super) const ID: &str = "cherry-studio";
const ENDPOINT: &str = "openai-chat-completions";
const PLACEHOLDER: &str = "REPLACE-WITH-YOUR-ALLOTO-KEY";
// Signed 2.2.12 on macOS and Windows. user_version is zero in both.
// Digest of ordered (type, name, tbl_name, sql) rows encoded as JSON.
const SCHEMA: &str = "213e63d83d3b1dc0dd001e800021d1ebbad20a6ecbfea8d8152ce1407ff0e1db";
const MIGRATION: &str = "6a2e31a843ae150a71b3a25418bdbea5d9914e5de487d4960aa06766632037d2";
const RECEIPT: &str = "cherry-studio-v1.json";

fn layout() -> Issue {
    Issue::new(
        ErrorCode::InvalidConfig,
        "Open Cherry Studio 2.2.12 once, then quit it. Only its default database is supported.",
    )
    .with_reason(IssueReason::CherryLayout)
}

fn busy() -> Issue {
    Issue::new(
        ErrorCode::FileBusy,
        "Quit Cherry Studio completely, including its tray process.",
    )
    .with_reason(IssueReason::CherryRunning)
}

fn conflict() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "The Alloto provider, its models or the database changed. Check the provider in Cherry Studio.",
    ).with_reason(IssueReason::CherryConflict)
}

fn committed() -> Issue {
    Issue::new(
        ErrorCode::RecoveryRequired,
        "The database was updated, but cleanup could not be confirmed. Check the key in Cherry Studio before retrying.",
    ).with_reason(IssueReason::CherryCommitted)
}

fn sql(e: rusqlite::Error) -> Issue {
    use rusqlite::ErrorCode::*;
    match e.sqlite_error_code() {
        Some(DatabaseBusy | DatabaseLocked) => busy(),
        Some(ConstraintViolation) => conflict(),
        Some(ReadOnly | PermissionDenied | CannotOpen | DiskFull) => {
            Issue::code(ErrorCode::PermissionDenied)
        }
        _ => layout(),
    }
}

pub(super) fn database(ctx: &TargetContext) -> PathBuf {
    ctx.app_support()
        .join("CherryStudio/Data/cherrystudio.sqlite")
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Original,
    Active,
    Disabled,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    hash: String,
    phase: Phase,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Placeholder {
    id: String,
    enabled: bool,
    updated: i64,
}

/// Both possible outcomes are durable before COMMIT. After a crash only
/// an exact match of these rows on this database can authorize another edit.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    database: ObjectIdentity,
    original: Option<Placeholder>,
    from: Option<State>,
    to: State,
}
impl Receipt {
    fn phase(&self, hash: &str) -> Result<Phase, Issue> {
        if hash == self.to.hash {
            Ok(self.to.phase)
        } else if let Some(before) = &self.from
            && hash == before.hash
        {
            Ok(before.phase)
        } else {
            Err(conflict())
        }
    }

    fn active(&self) -> bool {
        self.to.phase == Phase::Active
            || self.from.as_ref().is_some_and(|s| s.phase == Phase::Active)
    }

    // Detect damaged receipts, including a missing original placeholder.
    // This checksum is not authentication. The file and parent must be private.
    fn encode(&self) -> Result<Vec<u8>, Issue> {
        let payload = serde_json::to_vec(self).map_err(|_| conflict())?;
        let checksum = fsops::hash_bytes(&payload).hex();
        serde_json::to_vec(&(self, checksum)).map_err(|_| conflict())
    }

    fn decode(bytes: &[u8]) -> Result<Self, Issue> {
        let (receipt, _): (Self, String) = serde_json::from_slice(bytes).map_err(|_| conflict())?;
        if receipt.encode()? != bytes {
            return Err(conflict());
        }
        if let Some(old) = &receipt.original {
            legacy_keys(&old.id)?;
        }
        Ok(receipt)
    }
}

fn read_receipt(root: &Path) -> Result<Option<(Receipt, fsops::ContentHash)>, Issue> {
    let Some(bytes) = fsops::read_private_receipt(&root.join(RECEIPT))? else {
        return Ok(None);
    };
    let receipt = Receipt::decode(&bytes)?;
    Ok(Some((receipt, fsops::hash_bytes(&bytes))))
}

pub(super) fn tracked(root: &Path) -> bool {
    // A damaged record must surface as an error during group undo.
    match read_receipt(root) {
        Ok(Some((receipt, _))) => receipt.active(),
        Ok(None) => false,
        Err(_) => true,
    }
}

pub(super) fn configured(ctx: &TargetContext) -> bool {
    let Ok(Some((r, _))) = read_receipt(&ctx.state_root) else {
        return false;
    };
    let path = database(ctx);
    if paths::ensure_safe_path(&ctx.allowed_roots(), &path).is_err()
        || fsops::object_identity(&path).ok() != Some(r.database)
    {
        return false;
    }
    // Status is passive. Never create SQLite sidecars or recover a WAL.
    // With Cherry running use the last saved state. Every mutation checks
    // the actual fingerprint under the exclusive lock.
    if sidecars(&path, None).is_err() {
        return r.active();
    }
    let Some(name) = path.to_str() else {
        return false;
    };
    let name = name
        .replace('%', "%25")
        .replace('?', "%3f")
        .replace('#', "%23");
    #[cfg(windows)]
    let name = format!("/{}", name.replace('\\', "/"));
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_URI;
    let Ok(db) = Connection::open_with_flags(format!("file:{name}?immutable=1"), flags) else {
        return false;
    };
    db.pragma_update(None, "trusted_schema", false).is_ok()
        && schema(&db).is_ok_and(|value| value == SCHEMA)
        && snapshot(&db)
            .and_then(|hash| r.phase(&hash))
            .is_ok_and(|phase| phase == Phase::Active)
}

// Apple SQLite can leave an empty WAL and its shared-memory index after
// closing the last connection. Never remove them by hand. Only a writer
// may proceed, after checking the same ownership, link and ACL rules as
// the main file. SQLite must still grant an exclusive lock.
fn sidecars(path: &Path, profile: Option<&Path>) -> Result<(), Issue> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let path = PathBuf::from(name);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Ok(meta)
                if meta.is_file()
                    && matches!((suffix, meta.len()), ("-wal", 0) | ("-shm", 32768)) =>
            {
                fsops::verify_profile_database(profile.ok_or_else(busy)?, &path)?;
            }
            _ => return Err(busy()),
        }
    }
    Ok(())
}

fn schema(db: &Connection) -> Result<String, Issue> {
    let mut stmt = db
        .prepare(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema
         WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name LIMIT 1024",
        )
        .map_err(sql)?;
    type Entry = (String, String, String, Option<String>);
    let rows: Vec<Entry> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(sql)?
        .collect::<Result<_, _>>()
        .map_err(sql)?;
    Ok(fsops::hash_bytes(&serde_json::to_vec(&rows).map_err(|_| layout())?).hex())
}

fn verify_schema(db: &Connection, expected: &str) -> Result<(), Issue> {
    if schema(db)? != expected {
        return Err(layout());
    }
    let journal: String = db
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(sql)?;
    let known_migration:bool=db.query_row(
        "SELECT hash=? AND created_at=1798105414017 FROM __drizzle_migrations ORDER BY rowid DESC LIMIT 1",
        [MIGRATION], |r|r.get(0)
    ).map_err(sql)?;
    if journal != "wal" || !known_migration {
        return Err(layout());
    }
    integrity(db)
}

fn integrity(db: &Connection) -> Result<(), Issue> {
    if db
        .query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))
        .map_err(sql)?
        != "ok"
        || db
            .prepare("PRAGMA foreign_key_check")
            .map_err(sql)?
            .exists([])
            .map_err(sql)?
    {
        return Err(layout());
    }
    Ok(())
}

// Include even fields we don't set. Don't retain a copy of the secret in
// the receipt or stringify SQLite errors that could carry user data.
fn snapshot(db: &Connection) -> Result<String, Issue> {
    let mut h = Sha256::new();
    for table in ["user_provider", "user_model"] {
        h.update(table.as_bytes());
        let mut stmt = db
            .prepare(&format!(
                "SELECT * FROM {table} WHERE provider_id='alloto' ORDER BY 1"
            ))
            .map_err(sql)?;
        let n = stmt.column_count();
        let mut rows = stmt.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            use rusqlite::types::ValueRef;
            for i in 0..n {
                match row.get_ref(i).map_err(sql)? {
                    ValueRef::Null => h.update([0]),
                    ValueRef::Integer(v) => {
                        h.update([1]);
                        h.update(v.to_le_bytes());
                    }
                    ValueRef::Text(v) => {
                        h.update([2]);
                        h.update((v.len() as u64).to_le_bytes());
                        h.update(v);
                    }
                    _ => return Err(conflict()),
                }
            }
        }
    }
    Ok(fsops::ContentHash(h.finalize().into()).hex())
}

// Cherry 2.2.12 creates exactly this entry on legacy import. Reconstruct
// it from a canonical UUID rather than copying arbitrary API key JSON.
fn legacy_keys(id: &str) -> Result<String, Issue> {
    let uuid = uuid::Uuid::try_parse(id).map_err(|_| conflict())?;
    if uuid.get_version_num() != 4
        || uuid.get_variant() != uuid::Variant::RFC4122
        || uuid.to_string() != id
    {
        return Err(conflict());
    }
    Ok(format!(
        r#"[{{"id":"{id}","key":"{PLACEHOLDER}","isEnabled":true}}]"#
    ))
}

fn placeholder_id(text: &str) -> Result<String, Issue> {
    #[derive(Deserialize)]
    struct Entry<'a> {
        id: &'a str,
    }
    let [key]: [Entry; 1] = serde_json::from_str(text).map_err(|_| conflict())?;
    if legacy_keys(key.id)? != text {
        return Err(conflict());
    }
    Ok(key.id.to_owned())
}

fn original(db: &Connection, endpoint: &str) -> Result<Option<Placeholder>, Issue> {
    let has_dependents = db
        .prepare(
            "SELECT 1 FROM user_model WHERE provider_id='alloto'
         UNION ALL SELECT 1 FROM provider_logo_file_ref WHERE source_id='alloto'",
        )
        .map_err(sql)?
        .exists([])
        .map_err(sql)?;
    if has_dependents {
        return Err(conflict());
    }
    let row = db
        .query_row(
            "SELECT name='Alloto' AND preset_provider_id IS NULL AND logo_key IS NULL
            AND auth_config IS NULL AND provider_settings IS NULL AND default_chat_endpoint=? AND is_enabled IN (0,1),
            endpoint_configs,api_keys,is_enabled,updated_at
         FROM user_provider WHERE provider_id='alloto'",
            [ENDPOINT],
            |r| {
                Ok((
                    r.get::<_, bool>(0)?,
                    r.get::<_, String>(1)?,
                    Zeroizing::new(r.get::<_, String>(2)?),
                    r.get(3)?,
                    r.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|_| conflict())?;
    let Some((plain, config, keys, enabled, updated)) = row else {
        return Ok(None);
    };
    if !plain || config != endpoint {
        return Err(conflict());
    }
    Ok(Some(Placeholder {
        id: placeholder_id(&keys)?,
        enabled,
        updated,
    }))
}

// Preferences may store a qualified ID as JSON text, an object key,
// or separate provider and model IDs. Decode escapes before comparing.
fn preference_uses(db: &Connection, id: &str) -> Result<bool, Issue> {
    db.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM preference AS p
            WHERE p.value = ?1 OR (?1 != 'alloto' AND instr(p.value, ?1)>0)
            UNION ALL
            SELECT 1 FROM preference AS p, json_tree(CASE WHEN json_valid(p.value) THEN p.value END) AS j
            WHERE j.atom = ?1 OR j.key = ?1
               OR ((j.atom = ?2 OR j.key = ?2) AND EXISTS (
                   SELECT 1 FROM json_tree(p.value) AS provider
                   WHERE provider.atom = 'alloto' OR provider.key = 'alloto'
               ))
        )",
        params![id, id.strip_prefix("alloto::")],
        |r| r.get(0),
    ).map_err(sql)
}

fn linked(db: &Connection, id: &str) -> Result<bool, Issue> {
    if preference_uses(db, id)? {
        return Ok(true);
    }
    db.query_row(
        "SELECT EXISTS (
        SELECT 1 FROM assistant WHERE model_id=?1 UNION ALL
        SELECT 1 FROM message WHERE model_id=?1 UNION ALL
        SELECT 1 FROM agent WHERE model=?1 OR small_model=?1 OR plan_model=?1 UNION ALL
        SELECT 1 FROM agent_session WHERE model=?1 UNION ALL
        SELECT 1 FROM agent_session_message WHERE model_id=?1 UNION ALL
        SELECT 1 FROM knowledge_base WHERE embedding_model_id=?1 OR rerank_model_id=?1
    )",
        [id],
        |r| r.get(0),
    )
    .map_err(sql)
}

fn ids(db: &Connection) -> Result<Vec<String>, Issue> {
    db.prepare("SELECT id FROM user_model WHERE provider_id='alloto'")
        .map_err(sql)?
        .query_map([], |r| r.get(0))
        .map_err(sql)?
        .collect::<Result<_, _>>()
        .map_err(sql)
}

fn change(db: &Connection, query: &str, args: impl rusqlite::Params) -> Result<(), Issue> {
    let count = db.total_changes();
    if db.execute(query, args).map_err(sql)? != 1 || db.total_changes() - count != 1 {
        return Err(conflict());
    }
    Ok(())
}

fn timestamp() -> Result<i64, Issue> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| layout())?
        .as_millis()
        .try_into()
        .map_err(|_| layout())
}

// Cherry uses fractional indexing. These are the consecutive integer
// positions a0..az, b00..bzz, c000..czzz in its base-62 alphabet.
fn model_order(mut position: usize) -> Result<String, Issue> {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut span = 62;
    for prefix in b'a'..=b'c' {
        if position < span {
            let mut order = String::from(prefix as char);
            while span > 1 {
                span /= 62;
                order.push(DIGITS[(position / span) % 62] as char);
            }
            return Ok(order);
        }
        position -= span;
        span *= 62;
    }
    Err(conflict())
}

fn install(db: &Connection, wire: &Wire<'_>, endpoint: &str) -> Result<(), Issue> {
    wire.primary_model()?;
    let now = timestamp()?;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry<'a> {
        id: String,
        key: &'a str,
        is_enabled: bool,
    }
    let keys = Zeroizing::new(
        serde_json::to_string(&[Entry {
            id: uuid::Uuid::new_v4().to_string(),
            key: wire.key.expose(),
            is_enabled: true,
        }])
        .map_err(|_| layout())?,
    );
    change(
        db,
        "INSERT INTO user_provider(provider_id,name,endpoint_configs,default_chat_endpoint,
            api_keys,is_enabled,order_key,created_at,updated_at)
        VALUES('alloto','Alloto',?1,?2,?3,1,'Zz',?4,?4)
        ON CONFLICT(provider_id) DO UPDATE SET api_keys=?3,is_enabled=1,updated_at=?4
        WHERE endpoint_configs=?1 AND default_chat_endpoint=?2 AND auth_config IS NULL AND provider_settings IS NULL",
        params![endpoint, ENDPOINT, keys.as_str(), now],
    )?;
    let mut previous: std::collections::HashSet<_> = ids(db)?.into_iter().collect();
    for (i, m) in wire.models.iter().enumerate() {
        let id = format!("alloto::{}", m.id);
        let name = m.name.as_deref().filter(|s| !s.is_empty()).unwrap_or(&m.id);
        let order = model_order(i)?;
        if previous.remove(&id) {
            change(
                db,
                "UPDATE user_model SET name=?,is_enabled=1,order_key=?,updated_at=? WHERE id=? AND provider_id='alloto'",
                params![name, order, now, id],
            )?;
        } else {
            change(
                db,
                "INSERT INTO user_model(id,provider_id,model_id,name,capabilities,input_modalities,
                    output_modalities,supports_streaming,is_enabled,order_key,created_at,updated_at)
                VALUES(?1,'alloto',?2,?3,'[]','[\"text\"]','[\"text\"]',1,1,?4,?5,?5)",
                params![id, m.id, name, order, now],
            )?;
        }
    }
    for id in previous {
        let query = if linked(db, &id)? {
            "UPDATE user_model SET is_enabled=0 WHERE id=? AND provider_id='alloto'"
        } else {
            "DELETE FROM user_model WHERE id=? AND provider_id='alloto'"
        };
        change(db, query, [id])?;
    }
    Ok(())
}

fn restore(db: &Connection, old: Option<&Placeholder>) -> Result<Phase, Issue> {
    let mut keep = db
        .prepare("SELECT 1 FROM provider_logo_file_ref WHERE source_id='alloto'")
        .map_err(sql)?
        .exists([])
        .map_err(sql)?
        || preference_uses(db, "alloto")?;
    for id in ids(db)? {
        if linked(db, &id)? {
            keep = true;
            continue;
        }
        change(
            db,
            "DELETE FROM user_model WHERE id=? AND provider_id='alloto'",
            [id],
        )?;
    }
    if keep {
        change(
            db,
            "UPDATE user_provider SET api_keys='[]',is_enabled=0,updated_at=? WHERE provider_id='alloto'",
            [timestamp()?],
        )?;
        return Ok(Phase::Disabled);
    }
    if let Some(old) = old {
        change(
            db,
            "UPDATE user_provider SET api_keys=?,is_enabled=?,updated_at=? WHERE provider_id='alloto'",
            params![legacy_keys(&old.id)?, old.enabled, old.updated],
        )?;
    } else {
        change(
            db,
            "DELETE FROM user_provider WHERE provider_id='alloto'",
            [],
        )?;
    }
    Ok(Phase::Original)
}

fn apply(
    ctx: &TargetContext,
    wire: Option<&Wire<'_>>,
    expected_schema: &str,
) -> Result<bool, Issue> {
    if ctx.scope != Scope::Native || ctx.client.as_str() != ID {
        return Err(layout());
    }
    let prior = read_receipt(&ctx.state_root)?;
    if wire.is_none() && prior.is_none() {
        return Ok(false);
    }
    platform::check(ctx)?;
    let path = database(ctx);
    paths::ensure_safe_path(&ctx.allowed_roots(), &path)?;
    let profile = ctx.app_support().join("CherryStudio");
    if !path.is_file() {
        return Err(layout());
    }
    let parents = fsops::capture_parent_chain(&path)?;
    let identity = fsops::object_identity(&path)?;
    let verify_target = || {
        fsops::verify_parent_chain(&parents)?;
        if !fsops::object_identity_matches(&path, identity)? {
            return Err(conflict());
        }
        Ok(())
    };
    sidecars(&path, Some(&profile))?;
    fsops::verify_profile_database(&profile, &path)?;
    verify_target()?;
    let mut db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(sql)?;
    db.busy_timeout(Duration::ZERO).map_err(sql)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
         PRAGMA foreign_keys=ON;
         PRAGMA secure_delete=ON;
         PRAGMA temp_store=MEMORY;
         PRAGMA locking_mode=EXCLUSIVE;
         PRAGMA synchronous=FULL;",
    )
    .map_err(sql)?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)
        .map_err(sql)?;
    verify_target()?;
    verify_schema(&tx, expected_schema)?;
    let hash = snapshot(&tx)?;
    let mut original_entry = None;
    let mut phase = Phase::Original;
    let mut previous = None;
    if let Some((receipt, digest)) = prior {
        if receipt.database != identity {
            return Err(conflict());
        }
        phase = receipt.phase(&hash)?;
        original_entry = receipt.original;
        previous = Some(digest);
    }
    let new = if let Some(wire) = wire {
        let endpoint = serde_json::json!({(ENDPOINT):{"baseUrl":wire.openai_base()}}).to_string();
        if phase == Phase::Original {
            original_entry = original(&tx, &endpoint)?;
        }
        install(&tx, wire, &endpoint)?;
        Phase::Active
    } else {
        if phase != Phase::Active {
            return Ok(false);
        }
        restore(&tx, original_entry.as_ref())?
    };
    integrity(&tx)?;
    let mut receipt = Receipt {
        database: identity,
        original: original_entry,
        from: Some(State { hash, phase }),
        to: State {
            hash: snapshot(&tx)?,
            phase: new,
        },
    };
    let pending = receipt.encode()?;
    Store::for_context(ctx).ensure_dirs()?;
    platform::check(ctx)?;
    verify_target()?;
    let marker = ctx.state_root.join(RECEIPT);
    fsops::replace_locked_state(&marker, &pending, previous)?;
    verify_target()?;
    tx.commit().map_err(sql)?;
    // A completed rotation must never authorize deleting a user's later
    // restoration of the old rows. Retain both hashes only across a crash.
    receipt.from = None;
    let settled = receipt.encode().map_err(|_| committed())?;
    let finalized =
        fsops::replace_locked_state(&marker, &settled, Some(fsops::hash_bytes(&pending)));
    finish(db, finalized)?;
    // A failed cleanup can only leave a settled, inactive receipt.
    if new == Phase::Original
        && let Ok(id) = fsops::object_identity(&marker)
        && fsops::file_hash(&marker).ok().flatten() == Some(fsops::hash_bytes(&settled))
    {
        let _ = fsops::remove_object_if_matches(&marker, id);
    }
    Ok(true)
}

fn finish(db: Connection, finalized: Result<(), Issue>) -> Result<(), Issue> {
    let checkpoint: i64 = db
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .map_err(|_| committed())?;
    if checkpoint != 0 || finalized.is_err() {
        return Err(committed());
    }
    db.close().map_err(|_| committed())
}

pub(super) fn run(ctx: &TargetContext, lock: &mut SetupLock, wire: Option<&Wire<'_>>) -> Row {
    let row = |s| Row::new(&ctx.client, &ctx.scope, s);
    let result = lock
        .add_paths([database(ctx), ctx.state_root.join(RECEIPT)])
        .and_then(|()| apply(ctx, wire, SCHEMA));
    match result {
        Ok(true) if wire.is_some() => row(RowState::Configured)
            .with_undo(true)
            .with_action(NextAction::Restart),
        Ok(changed) => {
            let mut r = row(RowState::NotConfigured);
            r.undo_completed = changed;
            r
        }
        Err(issue) => row(RowState::Error)
            .with_undo(tracked(&ctx.state_root))
            .with_error(issue),
    }
}

#[cfg(test)]
mod tests;
