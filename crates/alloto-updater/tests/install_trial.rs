//! Install-trial seam: guarded verified handoff, scoped staging, previous
//! version retention, synthetic startup failure/rollback, and explicit
//! platform boundaries.
//!
//! The crate never executes an installer, activates a release, or launches a
//! process. These tests exercise only the filesystem state machine in an
//! isolated temporary root.

mod support;

use std::fs;

use alloto_updater::{
    Arch, CatalogStateStore, CheckOutcome, Error, InstallTrial, LastAcceptedCatalog, MACOS_MINIMUM,
    Os, Sha256Digest, StageOutcome, Target, TrialError, UpdateKey, UpdateTrust, VerifiedUpdate,
    WINDOWS_MINIMUM, select_update, verify_catalog,
};
use support::{
    TempRoot, artifact_signed_with, envelope, payload, release, signing_key, update_key, version,
};

fn verified_update(os: Os, arch: Arch, release_version: &str) -> VerifiedUpdate {
    let minimum_os = match os {
        Os::Macos => MACOS_MINIMUM,
        Os::Windows => WINDOWS_MINIMUM,
    };
    let payload_bytes = format!("inert {os}/{arch} payload for {release_version}").into_bytes();
    let file_name = match os {
        Os::Macos => "Alloto-installer.dmg",
        Os::Windows => "Alloto-installer.exe",
    };
    let parsed = version(release_version);
    let artifact = artifact_signed_with(
        os,
        arch,
        minimum_os,
        &parsed,
        file_name,
        &payload_bytes,
        &signing_key(),
    );
    let catalog = verify_catalog(
        &envelope(&payload(7, vec![release(parsed, vec![artifact])])),
        &update_key(),
    )
    .expect("valid single-release test catalog");
    let plan = select_update(
        &catalog,
        Target::new(os, arch, minimum_os),
        &UpdateTrust::new(version("0.1.0"), None),
    )
    .expect("selection succeeds")
    .expect("an update exists");
    VerifiedUpdate::new(plan, payload_bytes, &update_key()).expect("verified handoff")
}

fn payload_path(
    root: &std::path::Path,
    release_version: &str,
    file_name: &str,
) -> std::path::PathBuf {
    root.join("payloads").join(release_version).join(file_name)
}

fn size_and_digest(path: &std::path::Path) -> (u64, String) {
    let bytes = fs::read(path).expect("read staged payload");
    (
        bytes.len() as u64,
        alloto_updater::Sha256Digest::of(&bytes).to_hex(),
    )
}

#[test]
fn staging_retains_the_active_version_until_verified_startup() {
    let root = TempRoot::new("install-retain");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");

    let first = verified_update(Os::Macos, Arch::Aarch64, "0.3.0");
    let StageOutcome::Staged(staged) = trial.stage(&first).expect("stage first install") else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert!(!staged.already_staged);
    assert_eq!(staged.size, first.bytes().len() as u64);
    assert_eq!(
        staged.sha256.to_hex(),
        alloto_updater::Sha256Digest::of(first.bytes()).to_hex()
    );

    let confirmation = trial.confirm_startup().expect("first startup verifies");
    assert_eq!(confirmation.active.version, version("0.3.0"));
    assert_eq!(confirmation.previous_retained, None);
    let first_payload = payload_path(&trial_root, "0.3.0", "Alloto-installer.dmg");

    let second = verified_update(Os::Macos, Arch::Aarch64, "0.4.0");
    let StageOutcome::Staged(staged) = trial.stage(&second).expect("stage update") else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert!(!staged.already_staged);
    assert_eq!(
        trial.state().active.as_ref().expect("active").version,
        version("0.3.0")
    );
    assert_eq!(
        trial.state().pending.as_ref().expect("pending").version,
        version("0.4.0")
    );
    assert_eq!(trial.state().previous, None);
    assert!(
        first_payload.is_file(),
        "the active version must stay on disk while a new version is pending"
    );

    let confirmation = trial.confirm_startup().expect("second startup verifies");
    assert_eq!(confirmation.active.version, version("0.4.0"));
    assert_eq!(
        confirmation
            .previous_retained
            .expect("previous retained")
            .version,
        version("0.3.0")
    );
    assert!(first_payload.is_file(), "the previous version is retained");
    let second_payload = payload_path(&trial_root, "0.4.0", "Alloto-installer.dmg");
    assert!(second_payload.is_file());

    let removed = trial.discard_previous().expect("discard previous");
    assert_eq!(removed.expect("previous existed").version, version("0.3.0"));
    assert!(
        !first_payload.exists(),
        "discarding removes the previous payload"
    );
    assert!(
        second_payload.is_file(),
        "discarding the previous version must never remove the active one"
    );
    assert!(trial.state().previous.is_none());
}

#[test]
fn a_failed_startup_rolls_back_to_the_retained_version_and_allows_retry() {
    let root = TempRoot::new("install-rollback");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let installed = verified_update(Os::Macos, Arch::X86_64, "0.3.0");
    trial.stage(&installed).expect("stage installed version");
    trial.confirm_startup().expect("installed version starts");
    let installed_payload = payload_path(&trial_root, "0.3.0", "Alloto-installer.dmg");
    let installed_digest = size_and_digest(&installed_payload);

    let update = verified_update(Os::Macos, Arch::X86_64, "0.4.0");
    trial.stage(&update).expect("stage update");

    // Synthetic startup failure: the new version did not prove that it can run.
    let rollback = trial
        .rollback_failed_startup()
        .expect("a failed startup may be rolled back");
    assert_eq!(
        rollback
            .restored
            .expect("the installed version is restored")
            .version,
        version("0.3.0")
    );
    assert_eq!(rollback.cleared_pending.version, version("0.4.0"));
    assert_eq!(
        trial.state().active.as_ref().expect("active").version,
        version("0.3.0")
    );
    assert!(trial.state().pending.is_none());
    assert_eq!(
        size_and_digest(&installed_payload),
        installed_digest,
        "the previous version's payload must be byte-for-byte intact after rollback"
    );

    // Retrying the exact same verified update is allowed after the rollback.
    let StageOutcome::Staged(retried) = trial.stage(&update).expect("retry the same update") else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert!(!retried.already_staged);
    let confirmation = trial.confirm_startup().expect("retried startup verifies");
    assert_eq!(confirmation.active.version, version("0.4.0"));
    assert_eq!(
        confirmation.previous_retained.expect("previous").version,
        version("0.3.0")
    );
}

#[test]
fn trial_state_survives_reopening_between_stage_and_startup() {
    let root = TempRoot::new("install-reopen");
    let trial_root = root.join("trial");
    let update = verified_update(Os::Macos, Arch::Aarch64, "0.3.0");
    {
        let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
        trial.stage(&update).expect("stage");
    }

    let mut reopened = InstallTrial::open(&trial_root).expect("reopen trial root");
    assert_eq!(
        reopened
            .state()
            .pending
            .as_ref()
            .expect("pending survives")
            .version,
        version("0.3.0")
    );
    let confirmation = reopened
        .confirm_startup()
        .expect("startup after a restart verifies");
    assert_eq!(confirmation.active.version, version("0.3.0"));
    drop(reopened);

    let reopened = InstallTrial::open(&trial_root).expect("reopen again");
    assert_eq!(
        reopened.state().active.as_ref().expect("active").version,
        version("0.3.0")
    );
    assert!(reopened.state().pending.is_none());
}

#[test]
fn an_exact_restage_is_idempotent_but_a_different_pending_version_conflicts() {
    let root = TempRoot::new("install-idempotent");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let update = verified_update(Os::Macos, Arch::Aarch64, "0.4.0");

    trial.stage(&update).expect("stage update");
    let StageOutcome::Staged(again) = trial.stage(&update).expect("exact restage") else {
        panic!("macOS staging outcome");
    };
    assert!(
        again.already_staged,
        "the exact same pending artifact is a retry"
    );
    assert_eq!(
        trial.state().pending.as_ref().expect("pending").generation,
        7
    );

    let different = verified_update(Os::Macos, Arch::Aarch64, "0.5.0");
    let error = trial
        .stage(&different)
        .expect_err("a different pending artifact must not replace the staged one");
    assert!(
        matches!(error, TrialError::PendingConflict { .. }),
        "{error:?}"
    );
    assert_eq!(
        trial.state().pending.as_ref().expect("pending").version,
        version("0.4.0")
    );
    assert!(
        !payload_path(&trial_root, "0.5.0", "Alloto-installer.dmg").exists(),
        "a rejected stage must not write a payload"
    );
}

#[test]
fn staging_the_active_version_again_is_refused() {
    let root = TempRoot::new("install-active");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let update = verified_update(Os::Macos, Arch::Aarch64, "0.3.0");
    trial.stage(&update).expect("stage");
    trial.confirm_startup().expect("startup");

    let error = trial
        .stage(&update)
        .expect_err("the active version is not a new install");
    assert!(
        matches!(&error, TrialError::AlreadyActive { version: active } if active == &support::version("0.3.0")),
        "{error:?}"
    );
}

#[test]
fn a_tampered_pending_payload_is_refused_at_verified_startup() {
    let root = TempRoot::new("install-tamper");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let update = verified_update(Os::Macos, Arch::Aarch64, "0.4.0");
    trial.stage(&update).expect("stage");
    let payload_path = payload_path(&trial_root, "0.4.0", "Alloto-installer.dmg");

    let mut bytes = fs::read(&payload_path).expect("read staged payload");
    let last = bytes.last_mut().expect("non-empty payload");
    *last ^= 0x01;
    fs::write(&payload_path, &bytes).expect("tamper with the staged payload");

    let error = trial
        .confirm_startup()
        .expect_err("a tampered staged payload must not be activated");
    assert!(
        matches!(error, TrialError::PayloadMismatch { .. }),
        "{error:?}"
    );
    assert!(
        trial.state().pending.is_some(),
        "state stays pending (fail closed)"
    );

    // Re-staging the same verified update repairs the staged bytes.
    let StageOutcome::Staged(repaired) = trial.stage(&update).expect("restage") else {
        panic!("macOS staging outcome");
    };
    assert!(!repaired.already_staged, "a tampered payload is rewritten");
    trial.confirm_startup().expect("repaired payload starts");
}

#[test]
fn windows_is_verified_staging_with_an_explicit_handoff_and_no_rollback_claim() {
    let root = TempRoot::new("install-windows");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let update = verified_update(Os::Windows, Arch::X86_64, "0.4.0");

    let StageOutcome::HandoffOnly(handoff) = trial.stage(&update).expect("stage windows update")
    else {
        panic!("Windows staging must be handoff-only in this trial");
    };
    assert_eq!(handoff.version, version("0.4.0"));
    assert_eq!(handoff.os, Os::Windows);
    assert!(handoff.payload_path.is_file());
    assert_eq!(
        size_and_digest(&handoff.payload_path),
        (handoff.size, handoff.sha256.to_hex())
    );

    let error = trial
        .confirm_startup()
        .expect_err("Windows startup transactions are not proven");
    assert!(
        matches!(
            error,
            TrialError::PlatformTransactionsUnproven {
                os: Os::Windows,
                ..
            }
        ),
        "{error:?}"
    );
    let error = trial
        .rollback_failed_startup()
        .expect_err("Windows rollback is not proven");
    assert!(
        matches!(
            error,
            TrialError::PlatformTransactionsUnproven {
                os: Os::Windows,
                ..
            }
        ),
        "{error:?}"
    );

    assert!(trial.state().active.is_none(), "no activation is claimed");
    assert!(
        trial.state().pending.is_some(),
        "the verified staging stays recorded"
    );
    assert_eq!(
        trial.discard_previous().expect("no previous on Windows"),
        None
    );
}

#[test]
fn the_trial_root_is_scoped_and_refuses_existing_missing_or_symlinked_roots() {
    let root = TempRoot::new("install-root");
    let trial_root = root.join("trial");
    InstallTrial::create(&trial_root).expect("create");
    let error = InstallTrial::create(&trial_root).expect_err("an existing root is refused");
    assert!(matches!(error, TrialError::RootExists { .. }), "{error:?}");

    let missing = root.join("missing");
    let error = InstallTrial::open(&missing).expect_err("a missing root is refused");
    assert!(matches!(error, TrialError::MissingRoot { .. }), "{error:?}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::fs::symlink;

        let mode = fs::metadata(&trial_root)
            .expect("root metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "the trial root must be owner-only");

        let link = root.join("link");
        symlink(&trial_root, &link).expect("create a symlinked root");
        let error = InstallTrial::open(&link).expect_err("a symlinked root is refused");
        assert!(matches!(error, TrialError::InvalidRoot { .. }), "{error:?}");
    }
}

#[test]
fn a_corrupt_trial_state_fails_closed() {
    let root = TempRoot::new("install-corrupt");
    let trial_root = root.join("trial");
    let trial = InstallTrial::create(&trial_root).expect("create");
    drop(trial);
    fs::write(trial_root.join("state.json"), b"not json").expect("corrupt the trial state");

    let error = InstallTrial::open(&trial_root).expect_err("corrupt state must fail closed");
    assert!(matches!(error, TrialError::Corrupt { .. }), "{error:?}");
}

#[test]
fn only_verified_bytes_can_reach_the_staging_seam() {
    let update = verified_update(Os::Macos, Arch::Aarch64, "0.4.0");
    let plan = update.plan().clone();

    let mut tampered = update.bytes().to_vec();
    let last = tampered.last_mut().expect("non-empty payload");
    *last ^= 0x01;
    let error = VerifiedUpdate::new(plan.clone(), tampered, &update_key())
        .expect_err("unverified bytes must not become a handoff");
    assert!(matches!(error, Error::ArtifactDigestMismatch), "{error:?}");

    let wrong_key = UpdateKey::from_bytes([0x11; 32]).expect("well-formed other key");
    let error = VerifiedUpdate::new(plan, update.bytes().to_vec(), &wrong_key)
        .expect_err("another key must not verify");
    assert!(
        matches!(error, Error::ArtifactSignatureInvalid),
        "{error:?}"
    );

    assert!(
        VerifiedUpdate::from_outcome(CheckOutcome::NoUpdate, &update_key())
            .expect("no update is not an error")
            .is_none()
    );
}

#[test]
fn missing_operations_are_explicit_errors() {
    let root = TempRoot::new("install-empty");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");

    let error = trial.confirm_startup().expect_err("nothing is staged yet");
    assert!(matches!(error, TrialError::NoPendingInstall), "{error:?}");
    let error = trial
        .rollback_failed_startup()
        .expect_err("nothing is staged yet");
    assert!(matches!(error, TrialError::NoPendingInstall), "{error:?}");
    assert_eq!(trial.state().active, None);
    assert_eq!(trial.state().previous, None);
}

#[test]
fn an_install_rollback_does_not_clear_the_accepted_manifest_identity() {
    let root = TempRoot::new("install-state-rollback");
    let store = CatalogStateStore::new(root.join("update-state.json"));
    store
        .record(LastAcceptedCatalog::new(
            7,
            Sha256Digest::of(b"accepted catalog bytes"),
        ))
        .expect("record the accepted manifest");

    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let installed = verified_update(Os::Macos, Arch::Aarch64, "0.3.0");
    trial.stage(&installed).expect("stage installed version");
    trial.confirm_startup().expect("installed version starts");

    let update = verified_update(Os::Macos, Arch::Aarch64, "0.4.0");
    trial.stage(&update).expect("stage update");
    trial
        .rollback_failed_startup()
        .expect("simulated startup failure rolls back");

    let recorded = store.load().expect("load").expect("state survives");
    assert_eq!(
        recorded.generation(),
        7,
        "an install rollback must not clear the durable manifest identity"
    );
}
