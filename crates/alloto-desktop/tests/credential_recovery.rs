//! Standalone tests for the pure stored-key recovery policy.
//!
//! `src/ui/credential_recovery.rs` is not wired into `src/ui/mod.rs` yet:
//! shared UI files are owned by the J integrator. Including the module by path
//! keeps it compiled and tested without editing any shared file. When J adds
//! `pub mod credential_recovery;` under `src/ui/`, the same module is compiled
//! by the library target.
//!
//! These tests use only the existing desktop credential enums and the inert
//! `SyntheticCredentials` fake. They never touch a native keychain, the user's
//! home, a real user configuration, the network, or the clipboard.

mod credentials {
    pub use alloto_desktop::ui::credentials::CredentialAvailability;
}

#[path = "../src/ui/credential_recovery.rs"]
mod credential_recovery;

use std::sync::Arc;

use alloto_credentials::{ApiKey, CredentialError};
use alloto_desktop::ui::credentials::{
    CredentialApi, CredentialAvailability, SyntheticCredentials,
};

use credential_recovery::{
    RecoveryAction, RecoveryOperation, RecoveryOutcome, RecoveryPolicy, RecoveryReadKind,
};

type ReadResult = Result<Option<ApiKey>, CredentialError>;

fn found() -> ReadResult {
    Ok(Some(
        ApiKey::parse("alloto-recovery-test-key").expect("test key"),
    ))
}

fn missing() -> ReadResult {
    Ok(None)
}

fn failed(error: CredentialError) -> ReadResult {
    Err(error)
}

fn start_automatic(policy: &mut RecoveryPolicy) -> RecoveryOperation {
    policy
        .begin_automatic_load()
        .expect("automatic load starts")
}

fn start_authorize(policy: &mut RecoveryPolicy) -> RecoveryOperation {
    policy
        .begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)
        .expect("explicit read starts")
}

fn start_authorize_or_none(policy: &mut RecoveryPolicy) -> Option<RecoveryOperation> {
    policy.begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)
}

#[test]
fn startup_read_runs_once_and_only_on_a_persistent_platform() {
    let api = Arc::new(SyntheticCredentials::persistent(Some(
        "stored-recovery-key",
    )));
    let mut policy = RecoveryPolicy::new(api.availability());

    assert_eq!(policy.availability(), CredentialAvailability::Persistent);
    assert_eq!(policy.in_flight(), None);
    assert!(policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
    assert!(policy.offers(RecoveryAction::EnterNewKey));

    let automatic = start_automatic(&mut policy);
    assert_eq!(automatic.kind(), RecoveryReadKind::WithoutPrompt);
    assert_eq!(
        policy.in_flight(),
        Some(RecoveryReadKind::WithoutPrompt),
        "the automatic read is the noninteractive contract"
    );
    assert!(
        !policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey),
        "no second read or prompt may overlap the automatic read"
    );
    assert!(
        policy.offers(RecoveryAction::EnterNewKey),
        "the user may still choose to type a new key"
    );
    assert!(policy.begin_automatic_load().is_none());
    assert!(start_authorize_or_none(&mut policy).is_none());

    assert_eq!(
        policy.complete(automatic, &api.read()),
        Some(RecoveryOutcome::LoadedSilently)
    );
    assert_eq!(api.calls(), ["read"], "exactly one native read ran");
    assert_eq!(policy.in_flight(), None);
    assert!(
        policy.begin_automatic_load().is_none(),
        "the startup read is attempted once and never retried"
    );

    let explicit = start_authorize(&mut policy);
    assert_eq!(explicit.kind(), RecoveryReadKind::UserAction);
    assert_eq!(
        policy.complete(explicit, &api.read()),
        Some(RecoveryOutcome::LoadedOnExplicitRead)
    );
    assert_eq!(api.calls(), ["read", "read"]);
    assert!(policy.begin_automatic_load().is_none());
}

#[test]
fn an_explicit_read_before_startup_consumes_the_single_startup_attempt() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let explicit = start_authorize(&mut policy);

    assert_eq!(
        policy.complete(explicit, &found()),
        Some(RecoveryOutcome::LoadedOnExplicitRead)
    );
    assert!(
        policy.begin_automatic_load().is_none(),
        "a later silent read must not follow an explicit one"
    );
}

#[test]
fn session_only_and_unavailable_never_read_or_offer_stored_key_authorization() {
    let cases = [
        (CredentialAvailability::SessionOnly, true, false),
        (CredentialAvailability::Unavailable, false, false),
    ];

    for (availability, can_enter_key, can_authorize) in cases {
        let api = Arc::new(match availability {
            CredentialAvailability::SessionOnly => SyntheticCredentials::session_only(),
            _ => SyntheticCredentials::unavailable(),
        });
        let mut policy = RecoveryPolicy::new(availability);
        assert_eq!(policy.in_flight(), None);
        assert_eq!(
            policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey),
            can_authorize
        );
        assert_eq!(policy.offers(RecoveryAction::EnterNewKey), can_enter_key);
        assert!(policy.begin_automatic_load().is_none());
        assert!(start_authorize_or_none(&mut policy).is_none());
        assert!(
            policy
                .begin_user_action(RecoveryAction::EnterNewKey)
                .is_none()
        );
        assert_eq!(
            policy.complete(RecoveryOperation::ReadWithoutPrompt { ticket: 1 }, &found()),
            None
        );
        assert_eq!(policy.in_flight(), None);
        assert!(
            api.calls().is_empty(),
            "a non-persistent platform must not touch a credential store"
        );
    }
}

#[test]
fn completed_reads_keep_platform_answers_distinct() {
    let background_cases = [
        (found(), RecoveryOutcome::LoadedSilently),
        (missing(), RecoveryOutcome::Absent),
        (
            failed(CredentialError::AccessDenied),
            RecoveryOutcome::Denied,
        ),
        (
            failed(CredentialError::InteractionRequired),
            RecoveryOutcome::InteractionRequired,
        ),
        (
            failed(CredentialError::Unavailable),
            RecoveryOutcome::Unavailable,
        ),
        (
            failed(CredentialError::InvalidStoredValue),
            RecoveryOutcome::Failed(CredentialError::InvalidStoredValue),
        ),
        (
            failed(CredentialError::Platform { code: -25308 }),
            RecoveryOutcome::Failed(CredentialError::Platform { code: -25308 }),
        ),
    ];

    for (result, expected) in background_cases {
        let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
        let operation = start_automatic(&mut policy);
        assert_eq!(policy.complete(operation, &result), Some(expected));
        assert_eq!(policy.in_flight(), None);
    }

    let explicit_cases = [
        (found(), RecoveryOutcome::LoadedOnExplicitRead),
        (missing(), RecoveryOutcome::Absent),
        (
            failed(CredentialError::AccessDenied),
            RecoveryOutcome::Denied,
        ),
        (
            failed(CredentialError::InteractionRequired),
            RecoveryOutcome::InteractionRequired,
        ),
        (
            failed(CredentialError::Unavailable),
            RecoveryOutcome::Unavailable,
        ),
    ];

    for (result, expected) in explicit_cases {
        let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
        let operation = start_authorize(&mut policy);
        assert_eq!(policy.complete(operation, &result), Some(expected));
        assert_eq!(
            policy.complete(operation, &result),
            None,
            "a duplicate completion must not be accepted"
        );
    }
}

#[test]
fn denied_and_interaction_required_need_explicit_action_but_stay_distinct() {
    let mut denied = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let operation = start_automatic(&mut denied);
    assert_eq!(
        denied.complete(operation, &failed(CredentialError::AccessDenied)),
        Some(RecoveryOutcome::Denied)
    );

    let mut interaction = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let operation = start_automatic(&mut interaction);
    let interaction_outcome = interaction
        .complete(operation, &failed(CredentialError::InteractionRequired))
        .expect("interaction outcome");

    assert_eq!(interaction_outcome, RecoveryOutcome::InteractionRequired);
    assert_ne!(
        interaction_outcome,
        RecoveryOutcome::Denied,
        "denial and required interaction are different platform answers"
    );
    assert_ne!(
        interaction_outcome,
        RecoveryOutcome::Failed(CredentialError::InteractionRequired),
        "the neutral outcome must not be confused with a generic failure"
    );
    assert!(interaction_outcome.requires_user_authorization());
    assert!(RecoveryOutcome::Denied.requires_user_authorization());
    for outcome in [
        RecoveryOutcome::Absent,
        RecoveryOutcome::Unavailable,
        RecoveryOutcome::LoadedSilently,
        RecoveryOutcome::LoadedOnExplicitRead,
    ] {
        assert!(!outcome.requires_user_authorization());
    }
}

#[test]
fn explicit_success_does_not_claim_a_prompt_or_authorization() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let operation = start_authorize(&mut policy);
    let outcome = policy
        .complete(operation, &found())
        .expect("explicit read outcome");

    assert_eq!(outcome, RecoveryOutcome::LoadedOnExplicitRead);
    assert_ne!(outcome, RecoveryOutcome::LoadedSilently);
    assert!(
        !outcome.requires_user_authorization(),
        "the key is now loaded; success does not prove the user authorized anything"
    );
}

#[test]
fn an_invalidated_read_keeps_the_native_slot_until_its_completion_is_delivered() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let background = start_automatic(&mut policy);

    assert!(policy.invalidate(background));
    assert_eq!(
        policy.in_flight(),
        Some(RecoveryReadKind::WithoutPrompt),
        "the operating-system read cannot be cancelled and still occupies the store"
    );
    assert!(
        !policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey),
        "no new native read or prompt may start while the stale read is occupied"
    );
    assert!(policy.begin_automatic_load().is_none());
    assert!(start_authorize_or_none(&mut policy).is_none());
    assert!(
        !policy.invalidate(background),
        "the same read cannot be invalidated twice"
    );

    assert_eq!(
        policy.complete(background, &found()),
        None,
        "a stale result is released but never applied"
    );
    assert_eq!(policy.in_flight(), None);
    assert!(policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
    assert!(
        policy.begin_automatic_load().is_none(),
        "invalidating must not restart the one automatic attempt even after release"
    );

    let explicit = start_authorize(&mut policy);
    assert_eq!(explicit.kind(), RecoveryReadKind::UserAction);
    assert_eq!(
        policy.complete(explicit, &found()),
        Some(RecoveryOutcome::LoadedOnExplicitRead)
    );
}

#[test]
fn invalidating_a_nonmatching_read_changes_nothing() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let background = start_automatic(&mut policy);

    assert!(!policy.invalidate(RecoveryOperation::ReadWithoutPrompt {
        ticket: background.ticket().wrapping_add(1),
    }));
    assert!(!policy.invalidate(RecoveryOperation::ReadWithUserAction {
        ticket: background.ticket(),
    }));
    assert_eq!(
        policy.in_flight(),
        Some(RecoveryReadKind::WithoutPrompt),
        "the real read is still live and not stale"
    );

    assert_eq!(
        policy.complete(background, &found()),
        Some(RecoveryOutcome::LoadedSilently),
        "the unmatched invalidations left the live completion acceptable"
    );
}

#[test]
fn rejected_or_invalidated_read_never_erases_writes_reprompts_or_applies_a_stale_result() {
    let api = Arc::new(SyntheticCredentials::persistent(Some(
        "stored-recovery-key",
    )));
    let mut policy = RecoveryPolicy::new(api.availability());
    let background = start_automatic(&mut policy);

    // A new draft/rejected input supersedes the automatic read.
    assert!(policy.invalidate(background));
    assert!(
        api.calls().is_empty(),
        "invalidation must not issue another read or prompt"
    );
    assert!(api.stored_matches("stored-recovery-key"));

    // The already-running native read finally completes. Its result is stale.
    let stale_result = api.read();
    assert_eq!(policy.complete(background, &stale_result), None);
    assert_eq!(api.calls(), ["read"]);
    assert!(
        !api.calls().contains(&"store"),
        "the recovery path must never overwrite the stored item"
    );
    // The policy and the credential API expose no remove operation at all, so
    // invalidating a read cannot erase the item.
    assert!(api.stored_matches("stored-recovery-key"));
    assert!(api.stored_is_some());
    assert!(policy.begin_automatic_load().is_none());
    assert!(start_authorize_or_none(&mut policy).is_some());
}

#[test]
fn wrong_kind_and_duplicate_completions_are_ignored_without_releasing_the_slot() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let background = start_automatic(&mut policy);

    assert_eq!(
        policy.complete(
            RecoveryOperation::ReadWithoutPrompt {
                ticket: background.ticket().wrapping_add(1),
            },
            &found()
        ),
        None
    );
    assert_eq!(
        policy.complete(
            RecoveryOperation::ReadWithUserAction {
                ticket: background.ticket(),
            },
            &found()
        ),
        None
    );
    assert_eq!(
        policy.in_flight(),
        Some(RecoveryReadKind::WithoutPrompt),
        "a fabricated completion must not release the occupied read"
    );

    assert_eq!(
        policy.complete(background, &found()),
        Some(RecoveryOutcome::LoadedSilently)
    );
    assert_eq!(policy.complete(background, &missing()), None);
    assert_eq!(policy.in_flight(), None);
}

#[test]
fn windows_session_only_never_touches_the_native_store() {
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut policy = RecoveryPolicy::new(api.availability());

    assert_eq!(policy.availability(), CredentialAvailability::SessionOnly);
    assert!(!policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
    assert!(policy.offers(RecoveryAction::EnterNewKey));

    assert!(policy.begin_automatic_load().is_none());
    assert!(start_authorize_or_none(&mut policy).is_none());
    assert!(
        policy
            .begin_user_action(RecoveryAction::EnterNewKey)
            .is_none()
    );
    assert_eq!(
        policy.complete(RecoveryOperation::ReadWithoutPrompt { ticket: 1 }, &found()),
        None
    );
    assert_eq!(policy.in_flight(), None);
    assert!(api.calls().is_empty());
}
