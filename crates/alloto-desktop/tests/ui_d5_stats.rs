//! D5 acceptance evidence: a report has one mutually exclusive status per
//! client + scope, and the client list says the same as the report the user
//! actually received.
//!
//! This module is deliberately separate from `ui_logic.rs` so the D5 proof can
//! land while D2 still owns that file. It uses only the public UI session and
//! fake adapter; it never touches a real client, clipboard, keychain or service.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

#[path = "../src/ui/mod.rs"]
mod ui;

use ui::contract::{ClientId, OutcomeStatus, Report, Target, TargetOutcome};
use ui::copy::Language;
use ui::mock::{FakeCore, FakeStats, Scenario};
use ui::model::{RowState, Screen, UiSession};

/// Press the button of every client this build writes, from top to bottom.
fn write_all(session: &mut UiSession) -> Option<&Report> {
    let mut routed = false;
    for target in writable_targets(session) {
        routed |= session.write_target(&target).is_some();
    }
    session.state.results.as_ref().filter(|_| routed)
}

fn writable_targets(session: &UiSession) -> Vec<Target> {
    session
        .writable_clients()
        .into_iter()
        .flat_map(|status| {
            status.scopes.iter().map(|scope| Target {
                client: status.client,
                scope: scope.clone(),
            })
        })
        .filter(|target| session.is_setup_supported(target))
        .collect()
}

fn session_with_key(scenario: Scenario) -> (UiSession, Rc<RefCell<FakeStats>>) {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(scenario, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session
        .submit_key()
        .expect("the fake adapter validates this test key");
    (session, stats)
}

fn status_counts(report: &Report) -> (usize, usize, usize, usize, usize, usize, usize) {
    let configured = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::Configured)
        .count();
    let needs_restart = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::NeedsRestart)
        .count();
    let failed = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::Failed)
        .count();
    let manual = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::ManualSteps)
        .count();
    let awaiting = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::AwaitingConfirmation)
        .count();
    let undone = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::Undone)
        .count();
    let skipped = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == OutcomeStatus::Skipped)
        .count();
    (
        configured,
        needs_restart,
        failed,
        manual,
        awaiting,
        undone,
        skipped,
    )
}

fn outcome_for(target: Target, status: OutcomeStatus) -> TargetOutcome {
    TargetOutcome {
        target,
        status,
        issue: None,
        backup: None,
        note: None,
        can_undo: matches!(
            status,
            OutcomeStatus::Configured | OutcomeStatus::NeedsRestart
        ),
    }
}

/// Assert the shared statistics, the rendered row set and the text snapshot are
/// one view of the same report. Each status owns exactly one row and each
/// client + scope appears once.
fn assert_rows_and_report_agree(session: &UiSession) -> Report {
    let report = session
        .state
        .results
        .as_ref()
        .expect("the screen must have a report to render")
        .clone();
    let stats = report.stats();
    let copy = session.copy();

    let unique: BTreeSet<Target> = report
        .outcomes
        .iter()
        .map(|outcome| outcome.target.clone())
        .collect();
    assert_eq!(
        unique.len(),
        report.outcomes.len(),
        "one row per client + scope; duplicates would make the detail disagree with the summary"
    );

    let (configured, needs_restart, failed, manual, awaiting, undone, skipped) =
        status_counts(&report);
    assert_eq!(
        stats.configured,
        configured + needs_restart,
        "needs-restart rows count as configured, never as a second category"
    );
    assert_eq!(stats.needs_restart, needs_restart);
    assert_eq!(stats.failed, failed);
    assert_eq!(stats.manual, manual);
    assert_eq!(stats.awaiting, awaiting);
    assert_eq!(stats.undone, undone);
    assert_eq!(stats.skipped, skipped);
    assert_eq!(
        stats.total(),
        configured + needs_restart + failed + manual + awaiting + undone + skipped,
        "every row belongs to exactly one exclusive status"
    );
    assert_eq!(
        stats.total(),
        report.outcomes.len(),
        "the summary total is the rendered row count"
    );

    // The list shows one row for each supported client and place, and that row
    // says what the report says.
    let snapshot = session.text_snapshot();
    for outcome in &report.outcomes {
        if !session.is_setup_supported(&outcome.target) {
            continue;
        }
        let expected = match outcome.status {
            OutcomeStatus::Configured => RowState::Written,
            OutcomeStatus::NeedsRestart => RowState::NeedsRestart,
            OutcomeStatus::AwaitingConfirmation => RowState::NeedsConfirmation,
            OutcomeStatus::Failed => RowState::Failed,
            OutcomeStatus::ManualSteps | OutcomeStatus::Undone | OutcomeStatus::Skipped => {
                RowState::NotWritten
            }
        };
        assert_eq!(session.row_state(&outcome.target), expected);
        let words: Vec<&str> = copy
            .row_state_for(outcome.target.client, expected)
            .into_iter()
            .chain(
                session
                    .write_label(&outcome.target)
                    .map(|label| label.text(copy.language)),
            )
            .collect();
        let row = format!(
            "{} — {}",
            session.target_label(&outcome.target),
            words.join(" · ")
        );
        assert_eq!(
            snapshot.iter().filter(|line| **line == row).count(),
            1,
            "{row} must appear once: {snapshot:?}"
        );
    }

    report
}

#[test]
fn an_unsupported_client_cannot_fabricate_an_awaiting_report() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    assert!(
        session.write_target(&cherry).is_none(),
        "Cherry Studio is not a supported write target"
    );
    assert_eq!(stats.borrow().configure_calls, 0);
    assert!(session.state.results.is_none());
    assert_eq!(session.state.screen, Screen::Clients);
}

#[test]
fn default_supported_targets_match_rows_and_snapshot() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let report = write_all(&mut session).expect("full report").clone();
    let stats = report.stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting,
        ),
        (5, 5, 0, 0, 0)
    );
    assert_eq!(stats.needs_restart, 1);

    let checked = assert_rows_and_report_agree(&session);
    assert_eq!(checked.outcomes.len(), 5);
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("claude-code")))
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("claude-desktop")))
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::NeedsRestart)
    );
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("codex")))
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("opencode")))
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("kilo-code")))
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(
        checked.outcome_for(&Target::native(ClientId::from_static("cherry-studio"))),
        None,
        "unsupported rows are never routed"
    );
}

#[test]
fn mixed_failure_keeps_each_failed_row_exclusive() {
    let (mut session, _) = session_with_key(Scenario::PartialFailure);
    write_all(&mut session).expect("partial-failure report");
    let stats = session.state.results.as_ref().expect("results").stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting,
        ),
        (5, 3, 2, 0, 0)
    );
    assert_rows_and_report_agree(&session);
}

#[test]
fn retry_replaces_only_the_retried_row() {
    let (mut session, _) = session_with_key(Scenario::Full);
    write_all(&mut session).expect("full report");
    let codex = Target::native(ClientId::from_static("codex"));

    {
        let report = session.state.results.as_mut().expect("results");
        let row = report
            .outcomes
            .iter_mut()
            .find(|outcome| outcome.target == codex)
            .expect("codex row");
        row.status = OutcomeStatus::Failed;
        row.can_undo = false;
    }
    let failed_stats = session.state.results.as_ref().expect("results").stats();
    assert_eq!((failed_stats.total(), failed_stats.failed), (5, 1));
    assert_rows_and_report_agree(&session);

    session.write_target(&codex).expect("a report");
    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.outcomes.len(), 5);
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_rows_and_report_agree(&session);
}

#[test]
fn undo_moves_only_the_selected_row() {
    let (mut session, _) = session_with_key(Scenario::Full);
    write_all(&mut session).expect("full report");
    let codex = Target::native(ClientId::from_static("codex"));
    let before = session.state.results.as_ref().expect("results").stats();

    session.undo_target(codex.clone());
    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.outcomes.len(), 5);
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Undone)
    );
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.can_undo),
        Some(false)
    );
    let after = report.stats();
    assert_eq!(after.total(), before.total());
    assert_eq!(after.configured + 1, before.configured);
    assert_eq!(after.undone, 1);
    assert_rows_and_report_agree(&session);
}

#[test]
fn every_status_has_one_owner_in_the_rows_and_snapshot() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let claude = ClientId::from_static("claude-code");
    let report = Report {
        outcomes: vec![
            outcome_for(Target::native(claude), OutcomeStatus::Configured),
            outcome_for(
                Target::wsl(claude, "Ubuntu-22.04"),
                OutcomeStatus::NeedsRestart,
            ),
            outcome_for(Target::wsl(claude, "Debian"), OutcomeStatus::ManualSteps),
            outcome_for(
                Target::native(ClientId::from_static("cherry-studio")),
                OutcomeStatus::AwaitingConfirmation,
            ),
            outcome_for(
                Target::native(ClientId::from_static("codex")),
                OutcomeStatus::Failed,
            ),
            outcome_for(
                Target::native(ClientId::from_static("opencode")),
                OutcomeStatus::Undone,
            ),
            outcome_for(
                Target::native(ClientId::from_static("cline")),
                OutcomeStatus::Skipped,
            ),
        ],
        ..Report::default()
    };
    session.state.results = Some(report);
    session.set_screen(Screen::Clients);

    let checked = assert_rows_and_report_agree(&session);
    let stats = checked.stats();
    assert_eq!(stats.total(), 7);
    assert_eq!(stats.configured, 2, "configured includes need-restart");
    assert_eq!(stats.needs_restart, 1);
    assert_eq!(stats.skipped, 1);
    assert_eq!(stats.undone, 1);
}
