//! A browser key remains the responsibility of this computer until the
//! service confirms its revocation. The only durable copy of the queue is a
//! separate native credential. It is never a source of login credentials.

use std::sync::Mutex;

use alloto_credentials::{ApiKey as Secret, CredentialError};
use zeroize::Zeroizing;

use super::*;

type Result<T> = std::result::Result<T, CredentialError>;

/// An empty list of process IDs means that the write still needs confirmation.
/// Nonempty IDs identify the readers of the old configuration when it changed.
struct PreviousLogin {
    key: Zeroizing<String>,
    /// The intended successor, or None once the switch is confirmed.
    successor: Option<String>,
    targets: BTreeMap<Target, Vec<u32>>,
}

#[derive(Default)]
pub(super) struct Cleanup {
    store: Option<Arc<dyn CredentialApi>>,
    /// Opening the change page alone does not create a durable revocation.
    source: Option<PreviousLogin>,
    pending: Vec<PreviousLogin>,
    resume: bool,
    dirty: bool,
    unreadable: bool,
    busy: bool,
    deferred: bool,
    /// Writes from the login and cleanup workers can finish in either order.
    sequence: u64,
    written: Arc<Mutex<u64>>,
}

// Keep secrets borrowed from the protected buffer while decoding. The type
// carrying a live key has no Debug, Clone or general serialization interface.
type SavedTarget = (String, Option<String>, Vec<u32>);
type SavedLogin<'a> = (&'a str, Option<String>, Vec<SavedTarget>);

fn decode(secret: &Secret) -> Result<Vec<PreviousLogin>> {
    let invalid = CredentialError::InvalidStoredValue;
    let (1, entries): (u8, Vec<SavedLogin<'_>>) =
        serde_json::from_str(secret.expose()).map_err(|_| invalid)?
    else {
        return Err(invalid);
    };
    let mut pending = Vec::new();
    for (key, successor, clients) in entries {
        if key.is_empty() || (successor.is_none() && !clients.is_empty()) {
            return Err(invalid);
        }
        let mut targets = BTreeMap::new();
        for (id, distro, readers) in clients {
            let client = ClientId::from_stable_id(&id).ok_or(invalid)?;
            let scope = distro.map_or(Scope::Native, Scope::wsl);
            if targets.insert(Target { client, scope }, readers).is_some() {
                return Err(invalid);
            }
        }
        pending.push(PreviousLogin {
            key: Zeroizing::new(key.to_owned()),
            successor,
            targets,
        });
    }
    Ok(pending)
}

fn encode(pending: &[PreviousLogin]) -> Result<Option<Secret>> {
    if pending.is_empty() {
        return Ok(None);
    }
    let entries: Vec<_> = pending
        .iter()
        .map(|login| {
            let clients: Vec<_> = login
                .targets
                .iter()
                .map(|(target, readers)| {
                    let distro = match &target.scope {
                        Scope::Native => None,
                        Scope::Wsl { distro } => Some(distro),
                    };
                    (target.client.as_str(), distro, readers)
                })
                .collect();
            (login.key.as_str(), &login.successor, clients)
        })
        .collect();
    let buffer =
        serde_json::to_string(&(1, entries)).map_err(|_| CredentialError::InvalidStoredValue)?;
    Secret::parse(buffer).map(Some)
}

impl Cleanup {
    fn protect(&mut self, current: &str) {
        let before = self.pending.len();
        self.pending.retain(|old| old.key.as_str() != current);
        self.dirty |= self.pending.len() != before;
    }

    fn replace(&mut self, new: &str) {
        self.protect(new);
        let Some(previous) = self.source.take() else {
            return;
        };
        if previous.key.as_str() == new {
            return;
        }
        let successor = fingerprint(new);
        // A second switch may start while the first is still pending.
        for old in &mut self.pending {
            if old.successor.is_some() {
                old.successor = Some(successor.clone());
            }
        }
        self.pending.push(PreviousLogin {
            successor: Some(successor),
            ..previous
        });
        self.dirty = true;
    }

    /// A later snapshot always includes earlier changes. Never resurrect a
    /// completed entry when a delayed worker gets the native gate last.
    fn checkpoint(&mut self) -> Option<Job<Result<()>>> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        let store = self.store.clone()?;
        let unreadable = self.unreadable;
        let snapshot = encode(&self.pending);
        self.sequence += 1;
        let sequence = self.sequence;
        let written = self.written.clone();
        Some(Box::new(move || {
            let mut latest = written.lock().map_err(|_| CredentialError::Unavailable)?;
            if *latest >= sequence {
                return Ok(());
            }
            if unreadable {
                return Err(CredentialError::Unavailable);
            }
            store.write_cleanup(snapshot?.as_ref())?;
            *latest = sequence;
            Ok(())
        }))
    }
}

pub(crate) struct CleanupRead(Result<Vec<PreviousLogin>>);
pub(crate) struct CleanupResult {
    retired: Vec<String>,
    failed: bool,
    write_failed: bool,
}

impl UiSession {
    pub(in crate::ui::model) fn attach_cleanup(&mut self, api: &Arc<dyn CredentialApi>) {
        if self.can_sign_in() && api.availability() == CredentialAvailability::Persistent {
            self.sign_in.cleanup.store = Some(api.clone());
        }
    }

    pub(crate) fn read_cleanup(&self) -> Option<Job<CleanupRead>> {
        let store = self.sign_in.cleanup.store.clone()?;
        Some(Box::new(move || {
            CleanupRead(
                store
                    .read_cleanup()
                    .and_then(|stored| stored.as_ref().map_or_else(|| Ok(Vec::new()), decode)),
            )
        }))
    }

    pub(crate) fn cleanup_loaded(&mut self, read: CleanupRead) {
        let queue = &mut self.sign_in.cleanup;
        queue.unreadable = read.0.is_err();
        if let Ok(entries) = read.0 {
            for entry in entries {
                if !queue.pending.iter().any(|old| old.key == entry.key) {
                    queue.pending.push(entry);
                }
            }
            queue.resume = true;
        }
    }

    pub(crate) fn cleanup_unreadable(&self) -> bool {
        self.sign_in.cleanup.unreadable
    }

    pub(super) fn remember_browser_login(&mut self) {
        if !self.signed_in() {
            return;
        }
        let Some(key) = self.key_entry.as_ref().and_then(KeyEntry::test_candidate) else {
            return;
        };
        self.sign_in.cleanup.source = Some(PreviousLogin {
            key: Zeroizing::new(key.expose().to_owned()),
            successor: None,
            targets: self
                .targets_set_up()
                .into_iter()
                .map(|target| (target, Vec::new()))
                .collect(),
        });
    }

    /// Write ahead of replacing/removing the saved credential. Never use
    /// a manually supplied key as a source for the cleanup queue.
    pub(crate) fn prepare_cleanup(&mut self, job: &CredentialJob) -> Option<Job<Result<()>>> {
        let queue = &mut self.sign_in.cleanup;
        match job {
            CredentialJob::Save { key, .. } => queue.replace(key.expose()),
            CredentialJob::Remove { .. } => {}
            CredentialJob::Load { .. } => return None,
        }
        queue.checkpoint()
    }

    pub(in crate::ui::model) fn protect_pasted_key(&mut self) {
        if let Some(key) = self.key_entry.as_ref().and_then(KeyEntry::test_candidate) {
            let queue = &mut self.sign_in.cleanup;
            queue.protect(key.expose());
            if queue
                .source
                .as_ref()
                .is_some_and(|old| old.key.as_str() == key.expose())
            {
                queue.source = None;
            }
            // Pasting a key is never proof that this computer issued it.
            self.sign_in.account = None;
        }
    }

    pub(super) fn queue_logout(&mut self, restored: bool) {
        self.remember_browser_login();
        if restored {
            // A successful bulk undo covers the rows in its report. A row
            // missing from today's inventory is not evidence of a switch.
            let report = self.state.results.as_ref();
            for old in &mut self.sign_in.cleanup.pending {
                old.targets.retain(|target, _| {
                    !report
                        .and_then(|r| r.outcome_for(target))
                        .is_some_and(|row| {
                            row.status == OutcomeStatus::Undone && row.issue.is_none()
                        })
                });
                if old.targets.is_empty() {
                    old.successor = None;
                }
            }
        }
        let queue = &mut self.sign_in.cleanup;
        if let Some(mut login) = queue.source.take() {
            login.targets.clear();
            queue.protect(&login.key);
            queue.pending.push(login);
        }
        queue.dirty |= !queue.pending.is_empty();
        queue.deferred = false;
    }

    /// Only resume a write on the exact saved successor and a target that is
    /// still configured. Never recreate a client the customer removed.
    pub(crate) fn resume_pending_writes(&mut self) -> Vec<Target> {
        if !self.connected() || !std::mem::take(&mut self.sign_in.cleanup.resume) {
            return Vec::new();
        }
        let Some(current) = self.key_fingerprint() else {
            return Vec::new();
        };
        let mut writes = Vec::new();
        for old in &self.sign_in.cleanup.pending {
            if old.successor.as_ref() != Some(&current) {
                continue;
            }
            for (target, readers) in &old.targets {
                if readers.is_empty()
                    && target.scope.is_native()
                    && self.set_up_on_disk(target)
                    && self.can_write(target)
                    && !self.key_pending(target)
                    && !writes.contains(target)
                {
                    writes.push(target.clone());
                }
            }
        }
        writes
    }

    pub(in crate::ui::model) fn awaiting_restart(&self, target: &Target) -> bool {
        self.sign_in
            .cleanup
            .pending
            .iter()
            .any(|old| old.targets.get(target).is_some_and(|ids| !ids.is_empty()))
    }

    /// None means there is no reliable evidence yet. A successful write
    /// or restore is complete only when no old process is still reading it.
    fn readers_after_change(&self, target: &Target) -> Option<Vec<u32>> {
        let row = self.outcome(target)?;
        let written = matches!(
            row.status,
            OutcomeStatus::Configured | OutcomeStatus::NeedsRestart
        ) && self.written_with.get(target) == Some(&self.evidence_request)
            && !self.key_pending(target);
        if row.issue.is_some() || (!written && row.status != OutcomeStatus::Undone) {
            return None;
        }
        if let Some(app) = self.app_of(target)
            && !self.is_settled(target)
        {
            return self.app_control()?.running_ids(app);
        }
        Some(Vec::new())
    }

    fn confirm_switches(&mut self) {
        if !self.connected() {
            return;
        }
        let Some(key) = self.key_entry.as_ref().and_then(KeyEntry::test_candidate) else {
            return;
        };
        self.sign_in.cleanup.replace(key.expose());
        let current = fingerprint(key.expose());
        let mut pending = std::mem::take(&mut self.sign_in.cleanup.pending);
        let mut changed = false;
        for old in &mut pending {
            if old.successor.as_ref() != Some(&current) {
                continue;
            }
            old.targets.retain(|target, readers| {
                if readers.is_empty() {
                    let Some(ids) = self.readers_after_change(target) else {
                        return true;
                    };
                    *readers = ids;
                    changed = true;
                    return !readers.is_empty();
                }
                // After a relaunch a current scan may no longer identify the
                // desktop program. Still check every reader recorded earlier.
                let app = crate::ui::apps::app_of(target, false);
                let now = app.and_then(|app| self.app_control()?.running_ids(app));
                let waiting = now.is_none_or(|ids| readers.iter().any(|pid| ids.contains(pid)));
                changed |= !waiting;
                waiting
            });
            if old.targets.is_empty() {
                old.successor = None;
                changed = true;
            }
        }
        self.sign_in.cleanup.pending = pending;
        self.sign_in.cleanup.dirty |= changed;
    }

    pub fn previous_login_active(&self) -> bool {
        let queue = &self.sign_in.cleanup;
        !queue.pending.is_empty() || queue.unreadable || queue.dirty
    }

    pub(crate) fn allow_cleanup_retry(&mut self) {
        self.sign_in.cleanup.deferred = false;
    }

    pub(crate) fn cleanup_write_failed(&mut self) {
        self.sign_in.cleanup.dirty = true;
        self.sign_in.cleanup.deferred = true;
        self.note_key_still_works();
    }

    /// Only one network batch at a time. Keep every item until its own
    /// successful sign-out (including an already-revoked response).
    pub(crate) fn retire_previous_logins(&mut self) -> Option<Job<CleanupResult>> {
        let api = self.sign_in.api.clone()?;
        if self.key_entry_is_pending() || self.sign_in.cleanup.unreadable {
            return None;
        }
        self.confirm_switches();
        let current = self.key_fingerprint();
        let queue = &mut self.sign_in.cleanup;
        if queue.busy {
            return None;
        }
        let keys: Vec<_> = queue
            .pending
            .iter()
            .filter(|old| {
                !queue.deferred
                    && old.successor.is_none()
                    && old.targets.is_empty()
                    && Some(fingerprint(&old.key)) != current
                    && !self
                        .key_entry
                        .as_ref()
                        .is_some_and(|entry| entry.active_matches(&old.key))
            })
            .map(|old| old.key.clone())
            .collect();
        let checkpoint = queue.checkpoint();
        if keys.is_empty() && checkpoint.is_none() {
            return None;
        }
        queue.busy = true;
        Some(Box::new(move || {
            let mut result = CleanupResult {
                retired: Vec::new(),
                failed: false,
                write_failed: false,
            };
            if checkpoint.is_some_and(|save| save().is_err()) {
                result.write_failed = true;
                return result;
            }
            for key in keys {
                if api.sign_out(&ApiKey::new(key.as_str())).is_ok() {
                    result.retired.push(fingerprint(&key));
                } else {
                    result.failed = true;
                }
            }
            result
        }))
    }

    pub(crate) fn cleanup_completed(&mut self, result: CleanupResult) -> bool {
        let queue = &mut self.sign_in.cleanup;
        queue.busy = false;
        if result.write_failed {
            self.cleanup_write_failed();
            return false;
        }
        queue
            .pending
            .retain(|old| !result.retired.contains(&fingerprint(&old.key)));
        queue.dirty |= !result.retired.is_empty();
        queue.deferred |= result.failed;
        if result.failed {
            self.note_key_still_works();
        } else if queue.pending.is_empty()
            && self.sign_in.notice == Some(SignInNotice::KeyStillWorks)
        {
            self.sign_in.notice = None;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::credentials::SyntheticCredentials;

    #[test]
    fn delayed_checkpoint_cannot_bring_back_a_completed_revocation() {
        let store = Arc::new(SyntheticCredentials::persistent(Some("pasted")));
        let mut queue = Cleanup {
            store: Some(store.clone()),
            source: Some(PreviousLogin {
                key: Zeroizing::new("browser".to_owned()),
                successor: None,
                targets: BTreeMap::new(),
            }),
            ..Cleanup::default()
        };
        queue.replace("replacement");
        let delayed = queue.checkpoint().unwrap();
        queue.pending.clear();
        queue.dirty = true;
        queue.checkpoint().unwrap()().unwrap();
        delayed().unwrap();
        assert!(store.read_cleanup().unwrap().is_none());
        assert!(store.stored_matches("pasted"));
    }

    #[test]
    fn unknown_or_inconsistent_cleanup_records_cannot_authorize_retirement() {
        for record in [
            "pasted",
            r#"[2,[["browser",null,[]]]]"#,
            r#"[1,[["browser",null,[["claude-desktop",null,[]]]]]]"#,
            r#"[1,[["browser","successor",[["unknown-client",null,[]]]]]]"#,
        ] {
            assert!(decode(&Secret::parse(record).unwrap()).is_err());
        }
    }
}
