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
    pub use alloto_desktop::ui::credentials::{CredentialAvailability, KeyEntryStatus};
}

#[path = "../src/ui/credential_recovery.rs"]
mod credential_recovery;

use std::sync::Arc;

use alloto_credentials::{ApiKey, CredentialError};
use alloto_desktop::ui::credentials::{
    CredentialApi, CredentialAvailability, KeyEntryStatus, SyntheticCredentials,
};

use credential_recovery::{
    RecoveryAction, RecoveryOperation, RecoveryPolicy, RecoveryReadKind, RecoveryState,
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

#[test]
fn automatic_load_is_one_noninteractive_read_only_when_starting_unchecked() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    assert_eq!(policy.state(), RecoveryState::Unchecked);
    assert_eq!(policy.status(), KeyEntryStatus::Idle);
    assert_eq!(policy.in_flight(), None);
    assert!(!policy.requires_user_authorization());
    assert!(policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
    assert!(policy.offers(RecoveryAction::EnterNewKey));

    let operation = start_automatic(&mut policy);
    assert_eq!(operation.kind(), RecoveryReadKind::WithoutPrompt);
    assert_eq!(
        policy.in_flight(),
        Some(RecoveryReadKind::WithoutPrompt),
        "the automatic read is the noninteractive contract"
    );
    assert_eq!(policy.state(), RecoveryState::ReadingWithoutPrompt);
    assert_eq!(policy.status(), KeyEntryStatus::Loading);
    assert!(
        !policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey),
        "no second read or prompt may overlap the automatic read"
    );
    assert!(
        policy.offers(RecoveryAction::EnterNewKey),
        "the user may still choose to type a new key"
    );
    assert!(policy.begin_automatic_load().is_none());
    assert!(
        policy
            .begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)
            .is_none()
    );

    assert!(policy.apply(operation, &found()));
    assert_eq!(policy.state(), RecoveryState::LoadedSilently);
    assert_eq!(policy.status(), KeyEntryStatus::Loaded);
    assert!(!policy.requires_user_authorization());
    assert!(
        policy.begin_automatic_load().is_none(),
        "the automatic read is attempted once and never retried"
    );
}

#[test]
fn session_only_and_unavailable_never_read_or_offer_stored_key_authorization() {
    let cases = [
        (
            CredentialAvailability::SessionOnly,
            RecoveryState::SessionOnly,
            KeyEntryStatus::SessionOnly,
            true,
        ),
        (
            CredentialAvailability::Unavailable,
            RecoveryState::Unavailable,
            KeyEntryStatus::Unavailable,
            false,
        ),
    ];

    for (availability, expected_state, expected_status, can_enter_key) in cases {
        let mut policy = RecoveryPolicy::new(availability);
        assert_eq!(policy.state(), expected_state);
        assert_eq!(policy.status(), expected_status);
        assert_eq!(policy.in_flight(), None);
        assert!(!policy.requires_user_authorization());
        assert!(!policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
        assert_eq!(policy.offers(RecoveryAction::EnterNewKey), can_enter_key);
        assert!(policy.begin_automatic_load().is_none());
        assert!(
            policy
                .begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)
                .is_none()
        );
        assert!(
            policy
                .begin_user_action(RecoveryAction::EnterNewKey)
                .is_none()
        );
        assert!(!policy.apply(RecoveryOperation::ReadWithoutPrompt { ticket: 1 }, &found()));
        assert_eq!(policy.state(), expected_state);
    }
}

#[test]
fn background_results_keep_absent_denied_locked_and_failure_distinct() {
    let cases = [
        (
            found(),
            RecoveryState::LoadedSilently,
            KeyEntryStatus::Loaded,
            false,
        ),
        (
            missing(),
            RecoveryState::Absent,
            KeyEntryStatus::Missing,
            false,
        ),
        (
            failed(CredentialError::AccessDenied),
            RecoveryState::Denied,
            KeyEntryStatus::Denied,
            true,
        ),
        (
            failed(CredentialError::InteractionRequired),
            RecoveryState::Locked,
            KeyEntryStatus::Locked,
            true,
        ),
        (
            failed(CredentialError::Unavailable),
            RecoveryState::Unavailable,
            KeyEntryStatus::Unavailable,
            false,
        ),
        (
            failed(CredentialError::InvalidStoredValue),
            RecoveryState::Failed(CredentialError::InvalidStoredValue),
            KeyEntryStatus::Failed(CredentialError::InvalidStoredValue),
            false,
        ),
        (
            failed(CredentialError::Platform { code: -25308 }),
            RecoveryState::Failed(CredentialError::Platform { code: -25308 }),
            KeyEntryStatus::Failed(CredentialError::Platform { code: -25308 }),
            false,
        ),
    ];

    for (result, expected_state, expected_status, needs_authorization) in cases {
        let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
        let operation = start_automatic(&mut policy);
        assert!(policy.apply(operation, &result));
        assert_eq!(policy.state(), expected_state);
        assert_eq!(policy.status(), expected_status);
        assert_eq!(
            policy.requires_user_authorization(),
            needs_authorization,
            "the acceptance report must list authorization cases separately"
        );
        assert_eq!(policy.in_flight(), None);
    }

    assert_ne!(
        RecoveryState::Denied,
        RecoveryState::Locked,
        "denial and a locked/unauthorized store are different platform answers"
    );
    assert_ne!(
        RecoveryState::Absent,
        RecoveryState::Denied,
        "an absent item must not be reported as denied"
    );
}

#[test]
fn denied_or_locked_silent_load_offers_explicit_reads_but_never_retries_itself() {
    let cases = [
        (CredentialError::AccessDenied, RecoveryState::Denied),
        (CredentialError::InteractionRequired, RecoveryState::Locked),
    ];

    for (error, expected_state) in cases {
        let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
        let background = start_automatic(&mut policy);
        assert!(policy.apply(background, &failed(error)));
        assert_eq!(policy.state(), expected_state);
        assert!(policy.requires_user_authorization());
        assert!(policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
        assert!(policy.offers(RecoveryAction::EnterNewKey));

        // No automatic retry, and entering a new key emits no store operation.
        assert!(policy.begin_automatic_load().is_none());
        assert!(
            policy
                .begin_user_action(RecoveryAction::EnterNewKey)
                .is_none()
        );

        let retry = start_authorize(&mut policy);
        assert_eq!(retry.kind(), RecoveryReadKind::UserAction);
        assert_eq!(policy.state(), RecoveryState::ReadingWithUserAction);
        assert_eq!(policy.in_flight(), Some(RecoveryReadKind::UserAction));
        assert_eq!(policy.status(), KeyEntryStatus::Loading);
        assert!(!policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
        assert!(
            policy
                .begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)
                .is_none()
        );
        assert!(policy.begin_automatic_load().is_none());

        assert!(policy.apply(retry, &failed(error)));
        assert_eq!(policy.state(), expected_state);
        assert!(policy.requires_user_authorization());
        assert!(
            !policy.apply(retry, &found()),
            "a duplicate completion must not change state"
        );
        assert_eq!(policy.state(), expected_state);
        assert!(policy.begin_automatic_load().is_none());

        let retry_again = start_authorize(&mut policy);
        assert_ne!(
            retry_again.ticket(),
            retry.ticket(),
            "only a fresh user action issues a new ticket"
        );
    }
}

#[test]
fn explicit_reads_are_classified_separately_and_never_claim_silent_reuse() {
    let cases = [
        (
            found(),
            RecoveryState::LoadedAfterAuthorization,
            KeyEntryStatus::Loaded,
            false,
        ),
        (
            missing(),
            RecoveryState::Absent,
            KeyEntryStatus::Missing,
            false,
        ),
        (
            failed(CredentialError::AccessDenied),
            RecoveryState::Denied,
            KeyEntryStatus::Denied,
            true,
        ),
        (
            failed(CredentialError::InteractionRequired),
            RecoveryState::Locked,
            KeyEntryStatus::Locked,
            true,
        ),
        (
            failed(CredentialError::Unavailable),
            RecoveryState::Unavailable,
            KeyEntryStatus::Unavailable,
            false,
        ),
        (
            failed(CredentialError::InvalidStoredValue),
            RecoveryState::Failed(CredentialError::InvalidStoredValue),
            KeyEntryStatus::Failed(CredentialError::InvalidStoredValue),
            false,
        ),
    ];

    for (result, expected_state, expected_status, needs_authorization) in cases {
        let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
        let operation = start_authorize(&mut policy);
        assert_eq!(operation.kind(), RecoveryReadKind::UserAction);
        assert!(policy.apply(operation, &result));
        assert_eq!(policy.state(), expected_state);
        assert_eq!(policy.status(), expected_status);
        assert_eq!(policy.requires_user_authorization(), needs_authorization);
        assert_ne!(policy.state(), RecoveryState::LoadedSilently);
    }

    let mut silent = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let operation = start_automatic(&mut silent);
    assert!(silent.apply(operation, &found()));
    assert_eq!(silent.state(), RecoveryState::LoadedSilently);
    assert_ne!(silent.state(), RecoveryState::LoadedAfterAuthorization);
    assert!(!silent.requires_user_authorization());
}

#[test]
fn stale_wrong_kind_and_duplicate_completions_are_ignored_without_clearing_the_current_read() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let background = start_automatic(&mut policy);

    assert!(!policy.apply(
        RecoveryOperation::ReadWithoutPrompt {
            ticket: background.ticket().wrapping_add(1),
        },
        &found()
    ));
    assert!(!policy.apply(
        RecoveryOperation::ReadWithUserAction {
            ticket: background.ticket(),
        },
        &found()
    ));
    assert_eq!(policy.state(), RecoveryState::ReadingWithoutPrompt);

    assert!(policy.apply(background, &failed(CredentialError::AccessDenied)));
    assert_eq!(policy.state(), RecoveryState::Denied);

    let explicit = start_authorize(&mut policy);
    assert!(
        !policy.apply(background, &found()),
        "an old background completion must not clear the interactive read"
    );
    assert_eq!(policy.state(), RecoveryState::ReadingWithUserAction);
    assert!(policy.apply(explicit, &found()));
    assert_eq!(policy.state(), RecoveryState::LoadedAfterAuthorization);

    assert!(!policy.apply(explicit, &missing()));
    assert_eq!(policy.state(), RecoveryState::LoadedAfterAuthorization);
}

#[test]
fn abandoning_a_superseded_read_restores_the_prior_state_without_repeating_the_automatic_read() {
    let mut policy = RecoveryPolicy::new(CredentialAvailability::Persistent);
    let background = start_automatic(&mut policy);

    assert!(!policy.abandon(RecoveryOperation::ReadWithUserAction {
        ticket: background.ticket(),
    }));
    assert_eq!(policy.in_flight(), Some(RecoveryReadKind::WithoutPrompt));

    assert!(policy.abandon(background));
    assert_eq!(policy.state(), RecoveryState::Unchecked);
    assert_eq!(policy.in_flight(), None);
    assert!(!policy.abandon(background));
    assert!(!policy.apply(background, &found()));
    assert_eq!(policy.state(), RecoveryState::Unchecked);
    assert!(
        policy.begin_automatic_load().is_none(),
        "abandoning a read must not restart the one automatic attempt"
    );

    let explicit = start_authorize(&mut policy);
    assert!(policy.apply(explicit, &failed(CredentialError::AccessDenied)));
    assert_eq!(policy.state(), RecoveryState::Denied);

    let retry = start_authorize(&mut policy);
    assert!(policy.abandon(retry));
    assert_eq!(policy.state(), RecoveryState::Denied);
    assert!(policy.requires_user_authorization());
    assert_eq!(policy.in_flight(), None);
}

#[test]
fn denied_reads_against_the_existing_credential_fake_never_store_or_remove() {
    let api = Arc::new(SyntheticCredentials::persistent(Some(
        "stored-recovery-key",
    )));
    let mut policy = RecoveryPolicy::new(api.availability());
    assert_eq!(policy.availability(), CredentialAvailability::Persistent);

    let background = start_automatic(&mut policy);
    api.fail_next(CredentialError::AccessDenied);
    assert!(policy.apply(background, &api.read()));
    assert_eq!(policy.state(), RecoveryState::Denied);
    assert_eq!(api.calls(), ["read"]);
    assert!(api.stored_matches("stored-recovery-key"));
    assert!(api.stored_is_some());

    let retry = start_authorize(&mut policy);
    api.fail_next(CredentialError::InteractionRequired);
    assert!(policy.apply(retry, &api.read()));
    assert_eq!(policy.state(), RecoveryState::Locked);
    assert_eq!(api.calls(), ["read", "read"]);
    assert!(api.stored_matches("stored-recovery-key"));

    let retry = start_authorize(&mut policy);
    assert!(policy.apply(retry, &api.read()));
    assert_eq!(policy.state(), RecoveryState::LoadedAfterAuthorization);
    assert_eq!(api.calls(), ["read", "read", "read"]);
    assert!(api.stored_matches("stored-recovery-key"));
    assert!(
        !api.calls().contains(&"store"),
        "the recovery path must never overwrite the stored item"
    );
}

#[test]
fn windows_session_only_uses_no_store_calls_and_never_offers_authorization() {
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut policy = RecoveryPolicy::new(api.availability());
    assert_eq!(policy.state(), RecoveryState::SessionOnly);
    assert_eq!(policy.status(), KeyEntryStatus::SessionOnly);
    assert!(!policy.offers(RecoveryAction::AuthorizeOrRetrySavedKey));
    assert!(policy.offers(RecoveryAction::EnterNewKey));

    assert!(policy.begin_automatic_load().is_none());
    assert!(
        policy
            .begin_user_action(RecoveryAction::AuthorizeOrRetrySavedKey)
            .is_none()
    );
    assert!(
        policy
            .begin_user_action(RecoveryAction::EnterNewKey)
            .is_none()
    );
    assert!(!policy.apply(RecoveryOperation::ReadWithoutPrompt { ticket: 1 }, &found()));
    assert_eq!(policy.state(), RecoveryState::SessionOnly);
    assert!(api.calls().is_empty());
}
