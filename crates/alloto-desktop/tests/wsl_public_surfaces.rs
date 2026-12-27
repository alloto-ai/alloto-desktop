//! Synthetic public-surface proofs for WSL rows in the client window.
//!
//! These tests never read a real client, start a distribution, touch a
//! credential, or reach the network. They model the status snapshot and setup
//! routes a WSL-aware core will supply, so the window's policy is proven before
//! the backend is bound:
//!
//! * a stopped distribution keeps the existing `WSL · distro` row layout and
//!   shows last-known evidence plus the localized "not running" hint;
//! * only the core-allowed client + distribution scopes get actions;
//! * passive status, Rescan, native writes and bulk Undo route no WSL target;
//! * an explicit Replace or Undo on a WSL row routes only that named target;
//! * a WSL failure never falls back to the native row.

#[path = "../src/ui/mod.rs"]
mod ui;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use ui::contract::{
    ApiKey, Capabilities, Catalog, ClientId, ClientStatus, ConfigureMethod, CoreApi, ErrorCode,
    InstallDetection, Issue, KeyValidation, Model, NetworkState, OutcomeStatus, Report, Scope,
    Selection, Target, TargetOutcome,
};
use ui::copy::{ButtonLabel, Copy, Language};
use ui::model::{RowState, Screen, Tone, UiSession};

fn claude_code() -> ClientId {
    ClientId::from_static("claude-code")
}

fn opencode() -> ClientId {
    ClientId::from_static("opencode")
}

fn codex() -> ClientId {
    ClientId::from_static("codex")
}

fn cursor() -> ClientId {
    ClientId::from_static("cursor")
}

fn ubuntu() -> Target {
    Target::wsl(claude_code(), "Ubuntu-22.04")
}

fn debian() -> Target {
    Target::wsl(claude_code(), "Debian")
}

fn stale_opencode() -> Target {
    Target::wsl(opencode(), "Debian")
}

fn cached_opencode() -> Target {
    Target::wsl(opencode(), "Ubuntu-22.04")
}

fn stale_unsupported() -> Target {
    Target::wsl(claude_code(), "Ubuntu-24.04")
}

fn native_claude() -> Target {
    Target::native(claude_code())
}

fn native_codex() -> Target {
    Target::native(codex())
}

/// The status snapshot a WSL-aware core supplies: Claude Code is installed
/// natively and in two distributions, one running (`Debian`) and one stopped
/// with last-known evidence (`Ubuntu-22.04`). OpenCode was seen only inside a
/// stopped distribution. Codex is native only; Cursor is manual steps.
fn wsl_status() -> Report {
    Report {
        key_present: false,
        network: NetworkState::Unknown,
        clients: vec![
            ClientStatus {
                client: claude_code(),
                installed: true,
                method: ConfigureMethod::Automatic,
                scopes: vec![
                    Scope::Native,
                    Scope::wsl("Ubuntu-22.04"),
                    Scope::wsl("Debian"),
                    Scope::wsl("Ubuntu-24.04"),
                ],
                configured: false,
                config_path: Some("~/.claude/settings.json".to_owned()),
                menu_broken: false,
                command_line_only: false,
                last_known_scopes: vec![Scope::wsl("Ubuntu-22.04"), Scope::wsl("Ubuntu-24.04")],
                wsl_not_running_scopes: vec![
                    Scope::wsl("Ubuntu-22.04"),
                    Scope::wsl("Ubuntu-24.04"),
                ],
            },
            ClientStatus {
                client: opencode(),
                installed: true,
                method: ConfigureMethod::Automatic,
                scopes: vec![Scope::wsl("Debian"), Scope::wsl("Ubuntu-22.04")],
                configured: false,
                config_path: None,
                menu_broken: false,
                command_line_only: false,
                // Debian is stopped; Ubuntu-22.04 is only cached evidence (its
                // running state is not claimed by a passive read).
                last_known_scopes: vec![Scope::wsl("Debian"), Scope::wsl("Ubuntu-22.04")],
                wsl_not_running_scopes: vec![Scope::wsl("Debian")],
            },
            ClientStatus {
                client: codex(),
                installed: true,
                method: ConfigureMethod::Automatic,
                scopes: vec![Scope::Native],
                configured: false,
                config_path: Some("~/.codex/config.toml".to_owned()),
                menu_broken: false,
                command_line_only: true,
                last_known_scopes: Vec::new(),
                wsl_not_running_scopes: Vec::new(),
            },
            ClientStatus {
                client: cursor(),
                installed: true,
                method: ConfigureMethod::Steps,
                scopes: vec![Scope::Native],
                configured: false,
                config_path: None,
                menu_broken: false,
                command_line_only: false,
                last_known_scopes: Vec::new(),
                wsl_not_running_scopes: Vec::new(),
            },
        ],
        outcomes: Vec::new(),
        backups: Vec::new(),
        issue: None,
        install_detection: InstallDetection::Supported,
    }
}

fn target_name(target: &Target) -> String {
    match &target.scope {
        Scope::Native => format!("{}@native", target.client.as_str()),
        Scope::Wsl { distro } => format!("{}@wsl:{distro}", target.client.as_str()),
    }
}

#[derive(Default)]
struct WslLog {
    /// Every route the core was asked to perform. Passive reads say `status`.
    events: Vec<String>,
    selections: Vec<Selection>,
}

/// A synthetic core whose support policy is explicit and recorded. It touches
/// no file, credential, WSL distribution, or socket.
struct WslSurfaceCore {
    status: Report,
    supported: BTreeSet<Target>,
    fail_configure: Option<ErrorCode>,
    log: Rc<RefCell<WslLog>>,
}

impl WslSurfaceCore {
    fn new(log: Rc<RefCell<WslLog>>, fail_configure: Option<ErrorCode>) -> Self {
        let supported = BTreeSet::from([native_claude(), ubuntu(), native_codex()]);
        Self {
            status: wsl_status(),
            supported,
            fail_configure,
            log,
        }
    }

    fn base(&self) -> Report {
        let mut report = self.status.clone();
        report.key_present = true;
        report
    }
}

impl CoreApi for WslSurfaceCore {
    fn status(&self) -> Report {
        self.log.borrow_mut().events.push("status".to_owned());
        self.status.clone()
    }

    fn fetch_models(&mut self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        Ok(KeyValidation {
            catalog: Catalog {
                models: vec![Model {
                    id: "test-model".to_owned(),
                    display_name: "Test Model".to_owned(),
                }],
            },
            shared_catalog: Some(alloto_core::models::Catalog::unbound(vec![
                alloto_core::models::Model {
                    id: "claude-test".to_owned(),
                    name: None,
                },
            ])),
            endpoint: None,
        })
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, targets: &[Target]) -> Report {
        let mut log = self.log.borrow_mut();
        log.events.push(format!(
            "configure:{}",
            targets
                .iter()
                .map(target_name)
                .collect::<Vec<_>>()
                .join(",")
        ));
        drop(log);
        let outcomes = targets
            .iter()
            .map(|target| match self.fail_configure {
                Some(code) => TargetOutcome {
                    target: target.clone(),
                    status: OutcomeStatus::Failed,
                    issue: Some(Issue::new(code)),
                    backup: None,
                    note: None,
                    can_undo: false,
                },
                None => TargetOutcome {
                    target: target.clone(),
                    status: OutcomeStatus::Configured,
                    issue: None,
                    backup: None,
                    note: None,
                    can_undo: true,
                },
            })
            .collect();
        Report {
            outcomes,
            issue: None,
            ..self.base()
        }
    }

    fn undo(&mut self, selection: Selection) -> Report {
        let mut log = self.log.borrow_mut();
        if selection.all_recorded_changes {
            log.events.push("undo:all".to_owned());
        } else {
            log.events.push(format!(
                "undo:targets:{}",
                selection
                    .targets
                    .iter()
                    .map(target_name)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        log.selections.push(selection.clone());
        drop(log);
        let outcomes = if selection.all_recorded_changes {
            Vec::new()
        } else {
            selection
                .targets
                .iter()
                .map(|target| TargetOutcome {
                    target: target.clone(),
                    status: OutcomeStatus::Undone,
                    issue: None,
                    backup: None,
                    note: None,
                    can_undo: false,
                })
                .collect()
        };
        Report {
            outcomes,
            issue: None,
            ..self.base()
        }
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.supported.contains(target)
    }

    fn sync_earlier_chats(
        &mut self,
        _follow: Option<bool>,
        _catalog: Option<&alloto_core::models::Catalog>,
    ) -> Result<ui::contract::ChatSync, Issue> {
        self.log
            .borrow_mut()
            .events
            .push("sync-earlier-chats".to_owned());
        Ok(Default::default())
    }

    fn save_model_choice(&mut self, _: &alloto_core::setup::ModelChoice) -> Result<(), Issue> {
        self.log.borrow_mut().events.push("save".to_owned());
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            // The synthetic core accepts the presentation catalog from the
            // explicit test key; no real handoff or keychain is involved.
            demo_token: true,
            configure: true,
            undo: true,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }
}

fn session(
    language: Language,
    fail_configure: Option<ErrorCode>,
) -> (UiSession, Rc<RefCell<WslLog>>) {
    let log = Rc::new(RefCell::new(WslLog::default()));
    let core = WslSurfaceCore::new(log.clone(), fail_configure);
    let mut session = UiSession::new(Box::new(core), language);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("synthetic model validation");
    (session, log)
}

fn snapshot(session: &UiSession) -> Vec<String> {
    session.text_snapshot()
}

#[test]
fn stopped_wsl_row_keeps_its_layout_and_shows_the_bilingual_not_running_hint() {
    let chinese = Copy::new(Language::Chinese);
    let english = Copy::new(Language::English);
    let zh_hint = chinese.wsl_not_running_hint(true);
    let en_hint = english.wsl_not_running_hint(true);
    let zh_quiet = chinese.wsl_not_running_hint(false);
    let en_quiet = english.wsl_not_running_hint(false);
    let zh_seen = chinese.wsl_last_known_hint();
    let en_seen = english.wsl_last_known_hint();
    assert!(zh_hint.contains("发行版没有运行"));
    assert!(en_hint.contains("distribution is not running"));
    assert!(zh_hint.contains("启动"));
    assert!(en_hint.contains("start it"));
    assert!(!zh_quiet.contains("启动"));
    assert!(!en_quiet.contains("start it"));
    assert_ne!(zh_quiet, zh_hint);
    assert!(zh_seen.contains("上次看到"));
    assert!(en_seen.contains("last seen"));
    assert!(!zh_seen.contains("没有运行"));
    assert!(!en_seen.contains("not running"));

    for &language in Language::ALL {
        let copy = Copy::new(language);
        let hint = copy.wsl_not_running_hint(true);
        let quiet_hint = copy.wsl_not_running_hint(false);
        let seen_hint = copy.wsl_last_known_hint();
        assert!(hint.contains(ButtonLabel::Replace.text(language)));
        assert!(hint.contains(ButtonLabel::Undo.text(language)));
        let (session, _log) = session(language, None);
        assert!(
            session.is_last_known_scope(&ubuntu()),
            "a stopped distribution with saved evidence stays last-known"
        );
        assert!(session.is_wsl_not_running_scope(&ubuntu()));
        assert!(!session.is_last_known_scope(&debian()));
        assert!(!session.is_wsl_not_running_scope(&debian()));
        assert!(session.is_last_known_scope(&stale_opencode()));
        assert!(session.is_wsl_not_running_scope(&stale_opencode()));
        assert!(session.is_last_known_scope(&cached_opencode()));
        assert!(
            !session.is_wsl_not_running_scope(&cached_opencode()),
            "a cached row is not called stopped without the safe list saying so"
        );
        assert!(session.is_last_known_scope(&stale_unsupported()));
        assert!(session.is_wsl_not_running_scope(&stale_unsupported()));

        // The existing row layout is reused exactly: `Client · WSL · distro`.
        let label = session.target_label(&ubuntu());
        assert_eq!(label, "Claude Code · WSL · Ubuntu-22.04");
        assert!(label.contains(&copy.scope_label(&Scope::wsl("Ubuntu-22.04"))));
        assert_eq!(
            copy.scope_label(&Scope::wsl("Ubuntu-22.04")),
            "WSL · Ubuntu-22.04"
        );

        let lines = snapshot(&session);
        assert!(
            lines.contains(&format!(
                "{label} — {}",
                ButtonLabel::Replace.text(language)
            )),
            "the stale row keeps its Replace action: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| line == hint),
            "the supported stale row shows the start hint: {lines:?}"
        );

        let status = session.status_for(claude_code()).expect("claude status");
        assert_eq!(
            session.row_detail(status, &ubuntu()),
            Some((Tone::Quiet, hint.to_owned()))
        );
        assert!(
            session.row_detail(status, &debian()).is_none(),
            "a running distribution has no not-running hint"
        );

        let opencode_status = session.status_for(opencode()).expect("opencode status");
        assert_eq!(
            session.row_detail(opencode_status, &stale_opencode()),
            Some((Tone::Quiet, quiet_hint.to_owned())),
            "an unsupported stale row explains the stale view without promising a start"
        );
        assert!(
            !quiet_hint.contains(ButtonLabel::Replace.text(language)),
            "the quiet hint does not offer an action that is not there"
        );
        // The same unsupported stale scope is visible on a client row that
        // also has a native (supported) scope, with no button and no promise
        // to start anything.
        let unsupported_label = session.target_label(&stale_unsupported());
        assert_eq!(unsupported_label, "Claude Code · WSL · Ubuntu-24.04");
        assert!(lines.contains(&format!(
            "{unsupported_label} — {}",
            copy.unsupported_heading()
        )));
        assert!(
            lines.iter().any(|line| line == quiet_hint),
            "the visible unsupported stale row shows the quiet bilingual hint: {lines:?}"
        );
        assert_eq!(
            session.row_detail(status, &stale_unsupported()),
            Some((Tone::Quiet, quiet_hint.to_owned()))
        );
        assert_eq!(
            session.row_detail(opencode_status, &cached_opencode()),
            Some((Tone::Quiet, seen_hint.to_owned())),
            "a cached row whose distribution is not confirmed stopped only says what was last seen"
        );
    }
}

#[test]
fn running_wsl_rows_are_current_and_never_fall_back_to_the_native_config() {
    let (mut session, log) = session(Language::English, None);
    log.borrow_mut().events.clear();

    // A running distribution from this scan's fresh probe is current, not
    // last-known and not marked as stopped, while the stopped distribution is
    // last-known with the not-running marker.
    assert!(!session.is_last_known_scope(&debian()));
    assert!(!session.is_wsl_not_running_scope(&debian()));
    assert!(session.is_last_known_scope(&ubuntu()));
    assert!(session.is_wsl_not_running_scope(&ubuntu()));

    // Model the host's native Claude Code file being configured and carrying a
    // host path: that evidence must never leak into a WSL row or its detail.
    let status = session
        .state
        .status
        .clients
        .iter_mut()
        .find(|status| status.client == claude_code())
        .expect("claude status");
    status.configured = true;
    status.config_path = Some("~/.claude/settings.json".to_owned());

    let status = session.status_for(claude_code()).expect("claude status");
    assert_eq!(
        session.row_state(&debian()),
        RowState::NotWritten,
        "the host's configured native file is not WSL evidence"
    );
    assert_eq!(
        session.row_detail(status, &debian()),
        None,
        "a current WSL row shows no host config path and no stale hint"
    );
    let label = session.target_label(&debian());
    assert_eq!(label, "Claude Code · WSL · Debian");
    let copy = Copy::new(Language::English);
    assert!(
        !session
            .text_snapshot()
            .iter()
            .any(|line| line.contains("~/.claude/settings.json") && line.contains("Debian")),
        "the host config path is never shown on a WSL row"
    );
    assert!(
        !copy.wsl_last_known_hint().contains("not running"),
        "the last-known wording stays distinct from the stopped marker"
    );
    assert!(
        log.borrow().events.is_empty(),
        "display reads route nothing"
    );
}

#[test]
fn reopened_wsl_undo_uses_only_its_exact_record_not_the_native_config() {
    let (mut session, log) = session(Language::English, None);
    log.borrow_mut().events.clear();

    // Native config evidence and a native backup must never make a WSL row
    // look written. Both WSL rows stay unwritten without their own record.
    let status = session
        .state
        .status
        .clients
        .iter_mut()
        .find(|status| status.client == claude_code())
        .expect("claude status");
    status.configured = true;
    status.config_path = Some("~/.claude/settings.json".to_owned());
    let native_backup = ui::contract::Backup {
        reference: ui::contract::BackupRef {
            mutation_id: "native-generation".to_owned(),
            target: native_claude(),
        },
        path: "~/.alloto/backups/claude-code/native/baseline".to_owned(),
        created_at: "2026-12-26 10:00".to_owned(),
    };
    session.state.status.backups.push(native_backup);
    assert_eq!(session.row_state(&ubuntu()), RowState::NotWritten);
    assert_eq!(session.row_state(&debian()), RowState::NotWritten);
    assert!(!session.can_undo(&ubuntu()));
    assert!(!session.can_undo(&debian()));

    // The exact applied record for the named client + distribution row is the
    // only evidence for that row; the other distribution is unaffected.
    let wsl_backup = ui::contract::Backup {
        reference: ui::contract::BackupRef {
            mutation_id: "wsl-generation".to_owned(),
            target: ubuntu(),
        },
        path: "~/.alloto/backups/claude-code/wsl-Ubuntu-22.04/baseline".to_owned(),
        created_at: "2026-12-26 10:01".to_owned(),
    };
    session.state.status.backups.push(wsl_backup.clone());
    assert_eq!(session.row_state(&ubuntu()), RowState::Written);
    assert!(session.can_undo(&ubuntu()));
    assert_eq!(
        session.write_label(&ubuntu()),
        Some(ButtonLabel::ReplaceAgain),
        "a reopened row can be set up again as well as undone"
    );
    assert_eq!(
        session.row_state(&debian()),
        RowState::NotWritten,
        "another distribution's row is never written from this record"
    );
    assert!(!session.can_undo(&debian()));
    assert_eq!(
        session.row_state(&native_claude()),
        RowState::Written,
        "the native row keeps its own native evidence"
    );

    // The explicit row Undo routes only this exact WSL target and its own sync
    // exclusion (no native Codex call is part of the synthetic core's route).
    log.borrow_mut().events.clear();
    session.undo_target(ubuntu());
    assert_eq!(
        log.borrow().events,
        vec!["undo:targets:claude-code@wsl:Ubuntu-22.04", "status"],
        "reopened WSL Undo sends the exact named row, never native and never a native Codex sync"
    );
    assert_eq!(
        session.row_state(&ubuntu()),
        RowState::NotWritten,
        "the undone exact target is not left looking written after the status refresh"
    );
    assert!(
        session.state.status.backups.is_empty(),
        "the synthetic refreshed status is reused"
    );
}

#[test]
fn exact_wsl_settings_restore_never_syncs_native_codex_chats() {
    let (mut session, log) = session(Language::English, None);
    log.borrow_mut().events.clear();
    let backup = ui::contract::Backup {
        reference: ui::contract::BackupRef {
            mutation_id: "wsl-generation".to_owned(),
            target: ubuntu(),
        },
        path: "~/.alloto/backups/claude-code/wsl-Ubuntu-22.04/baseline".to_owned(),
        created_at: "2026-12-26 10:01".to_owned(),
    };
    session.restore_backup(backup);
    assert!(
        !log.borrow()
            .events
            .iter()
            .any(|event| event == "sync-earlier-chats"),
        "an exact WSL restore must not touch unrelated native Codex chats: {:?}",
        log.borrow().events
    );
    assert!(
        log.borrow().selections.iter().all(|selection| selection
            .targets
            .iter()
            .all(|target| { target.scope == Scope::wsl("Ubuntu-22.04") })),
        "the exact WSL backup target is never rewritten as native"
    );
}

#[test]
fn wsl_actions_are_only_offered_for_the_core_allowed_scoped_cli_rows() {
    let (mut session, log) = session(Language::Chinese, None);
    assert_eq!(
        session
            .writable_clients()
            .iter()
            .flat_map(|status| status.scopes.iter().map(move |scope| Target {
                client: status.client,
                scope: scope.clone(),
            }))
            .filter(|target| session.is_setup_supported(target))
            .collect::<Vec<_>>(),
        vec![native_claude(), ubuntu(), native_codex()],
        "only the native rows and the core-allowed WSL client scope get actions"
    );

    for target in [debian(), stale_opencode()] {
        assert!(!session.is_setup_supported(&target));
        assert_eq!(session.row_state(&target), RowState::NotWritten);
        assert!(session.write_target(&target).is_none());
    }
    assert!(
        log.borrow().events.iter().all(|event| event == "status"),
        "a refused WSL row performs no write: {:?}",
        log.borrow().events
    );

    let cursor_status = session.status_for(cursor()).expect("cursor status");
    assert_eq!(session.client_method(cursor_status), ConfigureMethod::Steps);
    assert!(!session.is_setup_supported(&Target::native(cursor())));
    assert!(!session.is_setup_supported(&Target::native(ClientId::from_static("claude-desktop"))));
    assert_eq!(session.write_label(&ubuntu()), Some(ButtonLabel::Replace));
    assert!(session.can_write(&ubuntu()));
}

#[test]
fn passive_status_rescan_and_bulk_undo_route_no_wsl_target() {
    let (mut session, log) = session(Language::Chinese, None);
    log.borrow_mut().events.clear();

    session.rescan();
    session.rescan();
    session.refresh_status();
    assert_eq!(
        log.borrow().events,
        vec![
            "status",
            "sync-earlier-chats",
            "status",
            "sync-earlier-chats",
            "status"
        ],
        "passive reads and rescans only read status plus the existing native Codex chat sync; no WSL target is routed"
    );
    assert!(log.borrow().selections.is_empty());

    log.borrow_mut().events.clear();
    session.undo_all();
    assert_eq!(
        log.borrow().events,
        vec!["undo:all", "status", "sync-earlier-chats"],
        "bulk undo is one whole selection, never per-distribution targets; an empty report keeps the existing native sync"
    );
    let selection = log.borrow().selections[0].clone();
    assert!(selection.all_recorded_changes);
    assert!(selection.targets.is_empty());
    assert!(selection.backups.is_empty());

    log.borrow_mut().events.clear();
    assert!(session.write_target(&native_codex()).is_some());
    assert_eq!(
        log.borrow().events,
        vec!["configure:codex@native", "status", "sync-earlier-chats"],
        "a native write keeps its native Codex chat sync and never touches a WSL scope"
    );

    log.borrow_mut().events.clear();
    session.undo_target(native_codex());
    assert_eq!(
        log.borrow().events,
        vec!["undo:targets:codex@native", "status", "sync-earlier-chats"],
        "a native undo keeps its native Codex chat sync and never touches a WSL scope"
    );
    let selection = log.borrow().selections[1].clone();
    assert!(!selection.all_recorded_changes);
    assert_eq!(selection.targets, vec![native_codex()]);

    let events = log.borrow().events.clone();
    assert!(!events.iter().any(|event| event.contains("wsl:")));
}

#[test]
fn explicit_wsl_replace_and_undo_route_only_the_named_distribution() {
    let (mut session, log) = session(Language::Chinese, None);
    log.borrow_mut().events.clear();

    let routed = session
        .write_target(&ubuntu())
        .expect("named WSL row routes");
    assert_eq!(
        log.borrow().events,
        vec!["configure:claude-code@wsl:Ubuntu-22.04", "status"],
        "Replace sends only the named distribution; no native target is substituted"
    );
    assert!(
        !log.borrow()
            .events
            .iter()
            .any(|event| event.contains("native"))
    );
    assert_eq!(
        routed.outcome_for(&ubuntu()).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert!(routed.outcome_for(&native_claude()).is_none());
    assert!(routed.outcome_for(&debian()).is_none());
    assert_eq!(session.row_state(&ubuntu()), RowState::Written);
    assert!(session.can_undo(&ubuntu()));
    assert_eq!(session.row_state(&native_claude()), RowState::NotWritten);

    log.borrow_mut().events.clear();
    session.undo_target(ubuntu());
    assert_eq!(
        log.borrow().events,
        vec!["undo:targets:claude-code@wsl:Ubuntu-22.04", "status"],
        "Undo sends only the named distribution and never syncs native Codex chats"
    );
    let selection = log.borrow().selections[0].clone();
    assert_eq!(selection.targets, vec![ubuntu()]);
    assert!(!selection.all_recorded_changes);
    let report = session.state.results.as_ref().expect("results");
    assert_eq!(
        report.outcome_for(&ubuntu()).map(|outcome| outcome.status),
        Some(OutcomeStatus::Undone)
    );
    assert!(
        report.outcome_for(&native_claude()).is_none(),
        "no native row is written or undone as a fallback"
    );
}

#[test]
fn a_wsl_failure_stays_on_the_named_row_without_a_native_fallback() {
    let (mut session, log) = session(Language::Chinese, Some(ErrorCode::PermissionDenied));
    log.borrow_mut().events.clear();

    let routed = session
        .write_target(&ubuntu())
        .expect("named WSL row routes");
    assert_eq!(
        log.borrow().events,
        vec!["configure:claude-code@wsl:Ubuntu-22.04", "status"]
    );
    assert_eq!(
        routed.outcome_for(&ubuntu()).map(|outcome| outcome.status),
        Some(OutcomeStatus::Failed)
    );
    assert_eq!(
        routed
            .outcome_for(&ubuntu())
            .and_then(|outcome| outcome.issue.as_ref())
            .map(|issue| issue.code),
        Some(ErrorCode::PermissionDenied)
    );
    assert!(routed.outcome_for(&native_claude()).is_none());
    assert_eq!(session.row_state(&ubuntu()), RowState::Failed);
    assert_eq!(session.row_state(&native_claude()), RowState::NotWritten);

    let status = session.status_for(claude_code()).expect("claude status");
    let (tone, text) = session
        .row_detail(status, &ubuntu())
        .expect("the failed row explains itself");
    assert_eq!(tone, Tone::Bad);
    assert!(!text.contains("上次看到的内容"));
    assert!(!text.contains("last seen"));
}

#[test]
fn saving_models_never_starts_a_distribution_and_its_retry_does() {
    let (mut session, log) = session(Language::Chinese, None);
    for target in [native_claude(), ubuntu()] {
        session.write_target(&target).expect("both rows are set up");
    }
    session.set_screen(Screen::Models);
    session.set_models_only(true);
    log.borrow_mut().events.clear();

    let writes = session.save_models();
    assert_eq!(writes, [native_claude()]);
    for target in &writes {
        session.write_target(target).expect("the write is routed");
    }
    let row = |session: &UiSession, target: &Target| {
        let rows = session.menu_rows();
        rows.into_iter().find(|row| row.target == *target)
    };
    let stopped = row(&session, &ubuntu()).expect("the stopped row stays listed");
    assert!(stopped.retry);
    assert_eq!(stopped.text, "没更新。重试会启动这个发行版");
    assert_eq!(
        session.menus_result(),
        Some((Tone::Warn, "已更新 1 个客户端，1 个没更新。".to_owned()))
    );
    let routes = |log: &Rc<RefCell<WslLog>>| {
        let events = log.borrow().events.clone();
        let wanted = |event: &String| event != "status" && event != "sync-earlier-chats";
        events.into_iter().filter(wanted).collect::<Vec<_>>()
    };
    assert_eq!(routes(&log), ["save", "configure:claude-code@native"]);

    session
        .write_target(&ubuntu())
        .expect("the retry is routed");
    assert_eq!(
        routes(&log).last().map(String::as_str),
        Some("configure:claude-code@wsl:Ubuntu-22.04")
    );
    assert!(!row(&session, &ubuntu()).expect("row").retry);
}
