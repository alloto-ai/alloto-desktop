//! D5 acceptance evidence: the results screen may only show one mutually
//! exclusive count per client + scope, and the subtitle, rows and plain-text
//! snapshot must agree with the report the user actually received.
//!
//! This module is deliberately separate from `ui_logic.rs` so the D5 proof can
//! land while D2 still owns that file. It uses only the public UI session and
//! fake adapter; it never touches a real client, clipboard, keychain or service.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

#[path = "../src/ui/mod.rs"]
mod ui;

use ui::contract::{ClientId, OutcomeStatus, Report, Target, TargetOutcome};
use ui::copy::Language;
use ui::mock::{FakeCore, FakeStats, Scenario};
use ui::model::{Screen, UiSession};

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
fn assert_rows_and_summary_agree(session: &UiSession) -> Report {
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

    let summary = copy.results_summary(&stats);
    for fragment in [
        format!("共 {} 项目标", stats.total()),
        format!("完成 {} 项", stats.configured),
        format!("失败 {} 项", stats.failed),
        format!("需手动 {} 项", stats.manual),
        format!("待确认 {} 项", stats.awaiting),
    ] {
        assert!(
            summary.contains(&fragment),
            "summary must expose {fragment}: {summary}"
        );
    }
    if stats.undone > 0 {
        assert!(
            summary.contains(&format!("已撤销 {} 项", stats.undone)),
            "summary must expose undone rows: {summary}"
        );
    }
    if stats.skipped > 0 {
        assert!(
            summary.contains(&format!("已跳过 {} 项", stats.skipped)),
            "summary must expose skipped rows: {summary}"
        );
    }

    let snapshot = session.text_snapshot();
    assert!(
        snapshot.iter().any(|line| line == &summary),
        "the text snapshot must contain the exact subtitle: {summary}"
    );

    let mut expected_rows: BTreeMap<String, usize> = BTreeMap::new();
    for outcome in &report.outcomes {
        let row = format!(
            "{} — {}",
            copy.client_name(outcome.target.client),
            copy.result_status(outcome.status)
        );
        *expected_rows.entry(row).or_default() += 1;
    }
    let mut rendered_rows: BTreeMap<String, usize> = BTreeMap::new();
    for line in &snapshot {
        if expected_rows.contains_key(line) {
            *rendered_rows.entry(line.clone()).or_default() += 1;
        }
    }
    assert_eq!(
        rendered_rows, expected_rows,
        "every report row must appear in the snapshot with its own status"
    );
    assert_eq!(
        rendered_rows.values().sum::<usize>(),
        report.outcomes.len(),
        "the snapshot row count must equal the summary total"
    );

    report
}

#[test]
fn unsupported_cherry_only_selection_cannot_fabricate_an_awaiting_report() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let cherry = ClientId::from_static("cherry-studio");

    session.clear_selection();
    session.toggle_client(cherry);
    assert_eq!(
        session.selected_target_count(),
        0,
        "Cherry Studio is not a supported write target"
    );

    assert!(
        session.configure().is_none(),
        "an unsupported selection must not produce a report"
    );
    assert_eq!(stats.borrow().configure_calls, 0);
    assert!(session.state.results.is_none());
    assert_eq!(session.state.screen, Screen::Clients);
}

#[test]
fn empty_selection_never_fabricates_a_zero_result_report() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.clear_selection();
    assert_eq!(session.selected_target_count(), 0);

    assert!(session.configure().is_none(), "empty selection cannot run");
    assert!(
        session.state.results.is_none(),
        "a refused action must not create result rows"
    );
    assert_eq!(session.state.screen, Screen::Clients);

    let clients = session.text_snapshot();
    assert!(
        clients
            .iter()
            .any(|line| line == session.copy().no_selection_guidance()),
        "the client screen must say what to select: {clients:?}"
    );

    session.set_screen(Screen::Results);
    let results = session.text_snapshot();
    assert!(
        results
            .iter()
            .any(|line| line == session.copy().results_empty_title()),
        "the results screen keeps its empty state: {results:?}"
    );
    assert!(
        !results.iter().any(|line| line.contains("项目标")),
        "no summary may be invented for a request that never ran: {results:?}"
    );
}

#[test]
fn default_supported_targets_match_rows_summary_and_snapshot() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let report = session.configure().expect("full report").clone();
    let stats = report.stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting,
        ),
        (2, 2, 0, 0, 0)
    );
    assert_eq!(stats.needs_restart, 0);

    let checked = assert_rows_and_summary_agree(&session);
    assert_eq!(checked.outcomes.len(), 2);
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("claude-code")))
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(
        checked
            .outcome_for(&Target::native(ClientId::from_static("codex")))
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
    session.configure().expect("partial-failure report");
    let stats = session.state.results.as_ref().expect("results").stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting,
        ),
        (2, 1, 1, 0, 0)
    );
    assert_rows_and_summary_agree(&session);
}

#[test]
fn retry_replaces_only_the_retried_row_and_the_summary_follows() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.configure().expect("full report");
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
    assert_eq!((failed_stats.total(), failed_stats.failed), (2, 1));
    assert_rows_and_summary_agree(&session);

    session.retry_target(codex.clone());
    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_rows_and_summary_agree(&session);
}

#[test]
fn undo_moves_only_the_selected_row_and_the_summary_follows() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.configure().expect("full report");
    let codex = Target::native(ClientId::from_static("codex"));
    let before = session.state.results.as_ref().expect("results").stats();

    session.undo_target(codex.clone());
    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.outcomes.len(), 2);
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
    assert_rows_and_summary_agree(&session);
}

#[test]
fn every_status_has_one_owner_in_the_rows_summary_and_snapshot() {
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
    session.set_screen(Screen::Results);

    let checked = assert_rows_and_summary_agree(&session);
    let stats = checked.stats();
    assert_eq!(stats.total(), 7);
    assert_eq!(stats.configured, 2, "configured includes need-restart");
    assert_eq!(stats.needs_restart, 1);
    assert_eq!(stats.skipped, 1);
    assert_eq!(stats.undone, 1);
    let summary = session.copy().results_summary(&stats);
    assert!(summary.contains("已撤销 1 项"), "{summary}");
    assert!(summary.contains("已跳过 1 项"), "{summary}");
}
