//! Dormant Windows NSIS install/restart lifecycle model.
//!
//! These tests are pure and mock-driven. They never create a real installer,
//! launch a helper or installer, open a real process, read a real account, or
//! touch the user's home or application directory.

mod support;

use alloto_updater::{
    Arch, CatalogState, Os, Sha256Digest, Target, UpdateTrust, VerifiedUpdate,
    WINDOWS_BINDING_SCHEMA, WINDOWS_INSTALL_DIRECTORY_NAME, WINDOWS_INSTALLED_EXECUTABLE_NAME,
    WINDOWS_MINIMUM, WINDOWS_NSIS_SILENT_ARGS, WINDOWS_UPDATE_HELPER_NAME, WindowsAppAction,
    WindowsAppHandoff, WindowsAppHandoffState, WindowsBindingOutcome, WindowsHandoffLayout,
    WindowsHelperArming, WindowsHelperLifecycle, WindowsHelperPhase, WindowsHelperPlan,
    WindowsHelperReadyEvidence, WindowsHelperStep, WindowsInstallFacts, WindowsInstallPin,
    WindowsInstalledExecutableEvidence, WindowsInstallerEvidence, WindowsInstallerExit,
    WindowsLifecycleEntry, WindowsLifecycleEnvironment, WindowsLifecycleInputs,
    WindowsLifecycleNotStarted, WindowsLifecycleOutcome, WindowsLifecycleRefusal,
    WindowsLifecycleRequest, WindowsLifecycleStart, WindowsLifecycleUnavailable,
    WindowsOldAppExitObservation, WindowsOldAppHandleEvidence, WindowsProcessIdentity,
    WindowsStartedProcessEvidence, bind_windows_update, prepare_windows_lifecycle, select_update,
    verify_catalog, windows_lifecycle_availability,
};
use serde_json::json;
use support::{
    artifact_signed_with, binding_envelope, envelope, payload, release, sha256_hex, signing_key,
    update_key, version,
};

const INSTALLER_BYTES: &[u8] = b"MZ inert Windows NSIS installer bytes for Alloto 0.4.0";
const OLD_EXE_BYTES: &[u8] = b"MZ inert currently installed Alloto executable bytes 0.3.0";
const NEW_EXE_BYTES: &[u8] = b"MZ inert expected target-version Alloto executable bytes 0.4.0";
const HELPER_BYTES: &[u8] = b"MZ inert differently named update helper bytes";
const LOCAL_APP_DATA: &str = r"C:\Users\{{USERNAME_0lrgx6btd1lyfz2g8t3be1vci}}\AppData\Local";

fn facts() -> WindowsInstallFacts {
    WindowsInstallFacts {
        local_app_data: LOCAL_APP_DATA.to_owned(),
        install_location: format!(r"{LOCAL_APP_DATA}\{WINDOWS_INSTALL_DIRECTORY_NAME}"),
        current_executable: format!(
            r"{LOCAL_APP_DATA}\{WINDOWS_INSTALL_DIRECTORY_NAME}\{WINDOWS_INSTALLED_EXECUTABLE_NAME}"
        ),
        arch: Arch::X86_64,
        version: version("0.3.0"),
    }
}

fn bound_update() -> alloto_updater::VerifiedWindowsUpdate {
    let parsed = version("0.4.0");
    let path = "v0.4.0/windows/x86_64/Alloto-windows-x86_64.exe";
    let artifact = artifact_signed_with(
        Os::Windows,
        Arch::X86_64,
        WINDOWS_MINIMUM,
        &parsed,
        "Alloto-windows-x86_64.exe",
        INSTALLER_BYTES,
        &signing_key(),
    );
    let catalog = verify_catalog(
        &envelope(&payload(7, vec![release(parsed, vec![artifact])])),
        &update_key(),
    )
    .expect("valid inert Windows catalog");
    let plan = select_update(
        &catalog,
        Target::new(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM),
        &UpdateTrust::new(version("0.3.0"), None),
    )
    .expect("selection succeeds")
    .expect("an update exists");
    let verified = VerifiedUpdate::new(plan, INSTALLER_BYTES.to_vec(), &update_key())
        .expect("verified handoff");
    let binding_payload = serde_json::to_vec(&json!({
        "schema": WINDOWS_BINDING_SCHEMA,
        "version": "0.4.0",
        "os": "windows",
        "arch": "x86_64",
        "path": path,
        "size": INSTALLER_BYTES.len() as u64,
        "sha256": sha256_hex(INSTALLER_BYTES),
        "installedExeSha256": sha256_hex(NEW_EXE_BYTES),
    }))
    .expect("binding payload JSON");
    let descriptor = binding_envelope(&binding_payload);
    match bind_windows_update(verified, Some(&descriptor), &update_key()).expect("binding succeeds")
    {
        WindowsBindingOutcome::Verified(bound) => *bound,
        other => panic!("expected verified Windows binding, got {other:?}"),
    }
}

fn macos_plan() -> alloto_updater::UpdatePlan {
    let parsed = version("0.4.0");
    let artifact = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        alloto_updater::MACOS_MINIMUM,
        &parsed,
        "Alloto-macos-aarch64.dmg",
        b"inert macOS payload",
        &signing_key(),
    );
    let catalog = verify_catalog(
        &envelope(&payload(7, vec![release(parsed, vec![artifact])])),
        &update_key(),
    )
    .expect("valid inert macOS catalog");
    select_update(
        &catalog,
        Target::new(Os::Macos, Arch::Aarch64, alloto_updater::MACOS_MINIMUM),
        &UpdateTrust::new(version("0.3.0"), None),
    )
    .expect("selection succeeds")
    .expect("an update exists")
}

fn acceptance() -> CatalogState {
    CatalogState::new(7, Sha256Digest::of(b"accepted catalog payload"))
}

fn enabled() -> WindowsLifecycleEnvironment {
    WindowsLifecycleEnvironment {
        production_trust: true,
        directory_durability_proven: true,
        helper_shipped: true,
    }
}

fn old_process() -> WindowsProcessIdentity {
    WindowsProcessIdentity::new(4321, 133_000_000_000_000_000, &facts().current_executable)
        .expect("valid old app process")
}

fn helper_sha256() -> Sha256Digest {
    Sha256Digest::of(HELPER_BYTES)
}

fn prepare_with(
    entry: WindowsLifecycleEntry,
    environment: WindowsLifecycleEnvironment,
    facts: &WindowsInstallFacts,
    process: &WindowsProcessIdentity,
) -> Result<WindowsLifecycleStart, WindowsLifecycleRefusal> {
    let current = version("0.3.0");
    let inputs = WindowsLifecycleInputs {
        environment,
        acceptance: acceptance(),
        current_version: &current,
        facts,
        process,
        helper_sha256: helper_sha256(),
    };
    prepare_windows_lifecycle(entry, &inputs)
}

fn prepare_request() -> Box<WindowsLifecycleRequest> {
    let facts = facts();
    let process = old_process();
    match prepare_with(
        WindowsLifecycleEntry::Verified(Box::new(bound_update())),
        enabled(),
        &facts,
        &process,
    ) {
        Ok(WindowsLifecycleStart::Prepared(request)) => request,
        Ok(_) => panic!("expected a prepared lifecycle"),
        Err(error) => panic!("expected a prepared lifecycle, got {error}"),
    }
}

fn helper_process_for(plan: &WindowsHelperPlan) -> WindowsProcessIdentity {
    WindowsProcessIdentity::new(9876, 133_000_000_000_000_001, plan.helper_path())
        .expect("valid helper process")
}

fn installer_evidence(plan: &WindowsHelperPlan) -> WindowsInstallerEvidence {
    WindowsInstallerEvidence {
        installer_path: plan.installer_path().to_owned(),
        installer_size: plan.installer_size(),
        installer_sha256: plan.installer_sha256(),
        read_from_exact_path_handle: true,
        pinned_against_replacement: true,
    }
}

fn arming(plan: &WindowsHelperPlan) -> WindowsHelperArming {
    WindowsHelperArming {
        holds_serialization: true,
        competing_processes: false,
        old_app_handle: WindowsOldAppHandleEvidence {
            identity: plan.old_app_process().clone(),
            owned_handle: true,
            wait_uses_handle_only: true,
        },
    }
}

fn exit_observation(plan: &WindowsHelperPlan) -> WindowsOldAppExitObservation {
    WindowsOldAppExitObservation {
        identity: plan.old_app_process().clone(),
        wait_returned_from_owned_handle: true,
    }
}

fn lifecycle_at_installer_running(plan: WindowsHelperPlan) -> WindowsHelperLifecycle {
    let helper = helper_process_for(&plan);
    let mut lifecycle =
        WindowsHelperLifecycle::begin(plan.clone(), &helper, &installer_evidence(&plan))
            .expect("helper handoff begins");
    lifecycle.arm(&arming(&plan)).expect("helper arms");
    let step = lifecycle
        .old_app_exited(&exit_observation(&plan))
        .expect("old app exit observed on owned handle");
    assert!(matches!(step, WindowsHelperStep::RunInstaller { .. }));
    lifecycle
}

fn lifecycle_at_installer_exited(plan: WindowsHelperPlan) -> WindowsHelperLifecycle {
    let mut lifecycle = lifecycle_at_installer_running(plan);
    let step = lifecycle
        .installer_exited(WindowsInstallerExit { exit_code: 0 })
        .expect("installer exited successfully");
    assert!(matches!(
        step,
        WindowsHelperStep::VerifyInstalledExecutable { .. }
    ));
    lifecycle
}

fn verified_new_executable(plan: &WindowsHelperPlan) -> WindowsInstalledExecutableEvidence {
    WindowsInstalledExecutableEvidence {
        executable_path: plan.current_executable().to_owned(),
        sha256: Some(plan.expected_installed_exe_sha256()),
        read_from_exact_path_handle: true,
        pinned_against_replacement: true,
    }
}

fn lifecycle_at_new_executable_verified(plan: WindowsHelperPlan) -> WindowsHelperLifecycle {
    let mut lifecycle = lifecycle_at_installer_exited(plan.clone());
    let step = lifecycle
        .installed_executable_observed(&verified_new_executable(&plan))
        .expect("new executable observed");
    assert!(matches!(
        step,
        WindowsHelperStep::StartOrdinaryProcess { .. }
    ));
    lifecycle
}

#[test]
fn lifecycle_is_explicitly_unavailable_in_this_build() {
    assert_eq!(
        windows_lifecycle_availability(),
        Err(WindowsLifecycleUnavailable::ProductionTrustAbsent),
        "this build ships no production key, no durability proof, and no helper"
    );

    let gate = |production_trust, directory_durability_proven, helper_shipped| {
        WindowsLifecycleEnvironment {
            production_trust,
            directory_durability_proven,
            helper_shipped,
        }
        .check()
    };
    assert_eq!(
        gate(false, true, true),
        Err(WindowsLifecycleUnavailable::ProductionTrustAbsent)
    );
    assert_eq!(
        gate(true, false, true),
        Err(WindowsLifecycleUnavailable::DirectoryDurabilityUnproven)
    );
    assert_eq!(
        gate(true, true, false),
        Err(WindowsLifecycleUnavailable::HelperNotShipped)
    );
    assert_eq!(gate(true, true, true), Ok(()));
}

#[test]
fn disabled_missing_and_tampered_updates_never_prepare_or_launch() {
    let facts = facts();
    let process = old_process();

    for entry in [
        WindowsLifecycleEntry::Disabled(WindowsLifecycleUnavailable::ProductionTrustAbsent),
        WindowsLifecycleEntry::Disabled(WindowsLifecycleUnavailable::DirectoryDurabilityUnproven),
        WindowsLifecycleEntry::Disabled(WindowsLifecycleUnavailable::HelperNotShipped),
    ] {
        let start = prepare_with(entry, enabled(), &facts, &process).expect("not an error");
        assert!(matches!(
            start,
            WindowsLifecycleStart::NotStarted(WindowsLifecycleNotStarted::Disabled(_))
        ));
    }

    let start = prepare_with(
        WindowsLifecycleEntry::ArtifactUnavailable,
        enabled(),
        &facts,
        &process,
    )
    .expect("404 is not an error");
    assert!(matches!(
        start,
        WindowsLifecycleStart::NotStarted(WindowsLifecycleNotStarted::ArtifactUnavailable)
    ));

    let start = prepare_with(
        WindowsLifecycleEntry::IntegrityFailure,
        enabled(),
        &facts,
        &process,
    )
    .expect("tamper is not an error");
    assert!(matches!(
        start,
        WindowsLifecycleStart::NotStarted(WindowsLifecycleNotStarted::IntegrityFailure)
    ));

    for (environment, expected) in [
        (
            WindowsLifecycleEnvironment {
                production_trust: false,
                directory_durability_proven: true,
                helper_shipped: true,
            },
            WindowsLifecycleUnavailable::ProductionTrustAbsent,
        ),
        (
            WindowsLifecycleEnvironment {
                production_trust: true,
                directory_durability_proven: false,
                helper_shipped: true,
            },
            WindowsLifecycleUnavailable::DirectoryDurabilityUnproven,
        ),
        (
            WindowsLifecycleEnvironment {
                production_trust: true,
                directory_durability_proven: true,
                helper_shipped: false,
            },
            WindowsLifecycleUnavailable::HelperNotShipped,
        ),
    ] {
        let start = prepare_with(
            WindowsLifecycleEntry::Verified(Box::new(bound_update())),
            environment,
            &facts,
            &process,
        )
        .expect("disabled is not an error");
        assert!(matches!(
            start,
            WindowsLifecycleStart::NotStarted(WindowsLifecycleNotStarted::Disabled(reason))
                if reason == expected
        ));
    }
}

#[test]
fn pinned_install_identity_accepts_only_exact_location_executable_arch_and_version() {
    let facts = facts();
    let process = old_process();
    let request = prepare_request();
    assert_eq!(request.version(), &version("0.4.0"));
    assert_eq!(request.arch(), Arch::X86_64);
    assert_eq!(request.generation(), 7);
    assert_eq!(request.acceptance(), acceptance());
    assert_eq!(
        request.install_pin().install_location(),
        facts.install_location
    );
    assert_eq!(
        request.install_pin().current_executable(),
        facts.current_executable
    );
    assert_eq!(request.install_pin().arch(), Arch::X86_64);
    assert_eq!(request.install_pin().version(), &version("0.3.0"));
    assert_eq!(request.old_app_process(), &process);
    assert_eq!(request.helper_sha256(), helper_sha256());
    assert_eq!(request.installer_size(), INSTALLER_BYTES.len() as u64);
    assert_eq!(
        request.installer_sha256(),
        Sha256Digest::of(INSTALLER_BYTES)
    );
    assert_eq!(
        request.expected_installed_exe_sha256(),
        Sha256Digest::of(NEW_EXE_BYTES)
    );
    assert_eq!(
        request.handoff_layout().helper_path(),
        format!(
            r"{LOCAL_APP_DATA}\AllotoData\desktop\updater\handoff\{WINDOWS_UPDATE_HELPER_NAME}"
        )
    );

    let unknown_identity = |mutated: WindowsInstallFacts, process: &WindowsProcessIdentity| {
        let start = prepare_with(
            WindowsLifecycleEntry::Verified(Box::new(bound_update())),
            enabled(),
            &mutated,
            process,
        )
        .expect("identity mismatch is manual guidance, not an error");
        let WindowsLifecycleStart::NotStarted(WindowsLifecycleNotStarted::ManualReinstall(
            guidance,
        )) = start
        else {
            panic!("expected manual reinstall guidance");
        };
        assert_eq!(
            guidance.reason(),
            alloto_updater::ManualReinstallReason::UnknownInstallIdentity
        );
        assert!(guidance.preserves_settings_and_key());
        assert!(!guidance.automatic_rollback_claimed());
        assert!(!guidance.modifies_unrelated_files());
        assert!(guidance.message().contains("official Alloto installer"));
        assert!(guidance.message().contains("settings"));
        assert!(guidance.message().contains("Key"));
    };

    let mut custom_location = facts.clone();
    custom_location.install_location = format!(r"{LOCAL_APP_DATA}\AllotoCustom");
    custom_location.current_executable =
        format!(r"{LOCAL_APP_DATA}\AllotoCustom\{WINDOWS_INSTALLED_EXECUTABLE_NAME}");
    unknown_identity(custom_location, &process);

    let mut other_executable = facts.clone();
    other_executable.current_executable =
        format!(r"{LOCAL_APP_DATA}\{WINDOWS_INSTALL_DIRECTORY_NAME}\other.exe");
    unknown_identity(other_executable, &process);

    let mut wrong_arch = facts.clone();
    wrong_arch.arch = Arch::Aarch64;
    unknown_identity(wrong_arch, &process);

    let mut wrong_version = facts.clone();
    wrong_version.version = version("0.2.0");
    unknown_identity(wrong_version, &process);

    let mut relative_local = facts.clone();
    relative_local.local_app_data = r"relative\Local".to_owned();
    unknown_identity(relative_local, &process);

    let other_process = WindowsProcessIdentity::new(
        4321,
        133_000_000_000_000_000,
        &format!(r"{LOCAL_APP_DATA}\{WINDOWS_INSTALL_DIRECTORY_NAME}\other.exe"),
    )
    .expect("valid process identity");
    let error = prepare_with(
        WindowsLifecycleEntry::Verified(Box::new(bound_update())),
        enabled(),
        &facts,
        &other_process,
    )
    .expect_err("the process image must be the pinned installed executable");
    assert_eq!(error, WindowsLifecycleRefusal::ProcessImageMismatch);

    let error = WindowsInstallPin::pin(&facts, &macos_plan(), &version("0.3.0"))
        .expect_err("a non-Windows target cannot be pinned");
    assert_eq!(error, WindowsLifecycleRefusal::NonWindowsTarget);

    let mut already_newer = facts.clone();
    already_newer.version = version("0.4.0");
    let plan = prepare_request().bound_update().plan().clone();
    let error = WindowsInstallPin::pin(&already_newer, &plan, &version("0.4.0"))
        .expect_err("an equal version is not strictly newer");
    assert_eq!(error, WindowsLifecycleRefusal::NotNewerVersion);
}

#[test]
fn handoff_layout_is_private_differently_named_and_outside_install() {
    let facts = facts();
    let layout = WindowsHandoffLayout::pin(&facts, "Alloto-windows-x86_64.exe")
        .expect("valid private handoff layout");
    assert_eq!(
        layout.handoff_root(),
        format!(r"{LOCAL_APP_DATA}\AllotoData\desktop\updater\handoff")
    );
    assert_eq!(
        layout.helper_path(),
        format!(
            r"{LOCAL_APP_DATA}\AllotoData\desktop\updater\handoff\{WINDOWS_UPDATE_HELPER_NAME}"
        )
    );
    assert_eq!(
        layout.installer_path(),
        format!(r"{LOCAL_APP_DATA}\AllotoData\desktop\updater\handoff\Alloto-windows-x86_64.exe")
    );
    assert_ne!(
        WINDOWS_UPDATE_HELPER_NAME.to_ascii_lowercase(),
        WINDOWS_INSTALLED_EXECUTABLE_NAME.to_ascii_lowercase()
    );
    let install_prefix =
        format!(r"{LOCAL_APP_DATA}\{WINDOWS_INSTALL_DIRECTORY_NAME}\").to_ascii_lowercase();
    assert!(
        !layout
            .handoff_root()
            .to_ascii_lowercase()
            .starts_with(&install_prefix)
    );
    assert!(
        !layout
            .helper_path()
            .to_ascii_lowercase()
            .starts_with(&install_prefix)
    );
    assert!(
        !layout
            .installer_path()
            .to_ascii_lowercase()
            .starts_with(&install_prefix)
    );

    for bad in [
        "",
        ".exe",
        "installer.msi",
        r"..\installer.exe",
        r"sub\installer.exe",
        "installer.exe.",
        "installer.exe ",
        "CON.exe",
        "nul.exe",
        WINDOWS_UPDATE_HELPER_NAME,
        WINDOWS_INSTALLED_EXECUTABLE_NAME,
    ] {
        let error = WindowsHandoffLayout::pin(&facts, bad)
            .expect_err("unsafe or colliding installer name must be refused");
        assert_eq!(
            error,
            WindowsLifecycleRefusal::InvalidInstallerName,
            "{bad:?}"
        );
    }

    let mut overlapping = facts.clone();
    overlapping.install_location = format!(r"{LOCAL_APP_DATA}\AllotoData");
    let error = WindowsHandoffLayout::pin(&overlapping, "Alloto-windows-x86_64.exe")
        .expect_err("handoff must stay outside the install location");
    assert_eq!(error, WindowsLifecycleRefusal::HandoffPathOverlapsInstall);
}

#[test]
fn app_exits_cleanly_only_after_exact_helper_ready() {
    let request = prepare_request();
    let plan = request.helper_plan();
    let helper = helper_process_for(&plan);
    let mut app = WindowsAppHandoff::prepare(*request);
    assert_eq!(
        app.state(),
        WindowsAppHandoffState::WaitingForExactHelperReady
    );
    assert_eq!(app.action(), WindowsAppAction::WaitForExactHelperReady);

    let valid = WindowsHelperReadyEvidence {
        helper_process: helper.clone(),
        helper_sha256: helper_sha256(),
        holds_serialization: true,
        competing_processes: false,
        waits_on_owned_old_app_handle: true,
    };

    let mut wrong_image = valid.clone();
    wrong_image.helper_process = old_process();
    assert_eq!(
        app.helper_ready(&wrong_image),
        Err(WindowsLifecycleRefusal::HelperIdentityMismatch)
    );

    let mut wrong_digest = valid.clone();
    wrong_digest.helper_sha256 = Sha256Digest::of(b"substituted helper");
    assert_eq!(
        app.helper_ready(&wrong_digest),
        Err(WindowsLifecycleRefusal::HelperIdentityMismatch)
    );

    let mut same_pid = valid.clone();
    same_pid.helper_process =
        WindowsProcessIdentity::new(4321, 133_000_000_000_000_001, plan.helper_path())
            .expect("valid helper-shaped process");
    assert_eq!(
        app.helper_ready(&same_pid),
        Err(WindowsLifecycleRefusal::HelperIdentityMismatch)
    );

    let mut no_serialization = valid.clone();
    no_serialization.holds_serialization = false;
    assert_eq!(
        app.helper_ready(&no_serialization),
        Err(WindowsLifecycleRefusal::SerializationNotHeld)
    );

    let mut competing = valid.clone();
    competing.competing_processes = true;
    assert_eq!(
        app.helper_ready(&competing),
        Err(WindowsLifecycleRefusal::CompetingProcessDetected)
    );

    let mut no_handle = valid.clone();
    no_handle.waits_on_owned_old_app_handle = false;
    assert_eq!(
        app.helper_ready(&no_handle),
        Err(WindowsLifecycleRefusal::ProcessHandleNotOwned)
    );
    assert_eq!(
        app.state(),
        WindowsAppHandoffState::WaitingForExactHelperReady,
        "refused readiness must keep the app running"
    );

    assert_eq!(
        app.helper_ready(&valid),
        Ok(WindowsAppAction::ExitCleanly {
            helper_process: helper.clone()
        })
    );
    assert_eq!(app.state(), WindowsAppHandoffState::ExitCleanly);
    assert_eq!(
        app.action(),
        WindowsAppAction::ExitCleanly {
            helper_process: helper
        }
    );
    assert_eq!(
        app.helper_ready(&valid),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent)
    );
    assert_eq!(app.abort(), Err(WindowsLifecycleRefusal::OutOfOrderEvent));

    let mut aborted = WindowsAppHandoff::prepare(*prepare_request());
    assert_eq!(aborted.abort(), Ok(WindowsAppAction::Aborted));
    assert_eq!(aborted.action(), WindowsAppAction::Aborted);
    assert_eq!(
        aborted.helper_ready(&valid),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent)
    );
}

#[test]
fn helper_requires_exact_pinned_handles_serialization_and_owned_handle() {
    let plan = prepare_request().helper_plan();
    assert_eq!(plan.version(), &version("0.4.0"));
    assert_eq!(plan.arch(), Arch::X86_64);
    assert_eq!(plan.generation(), 7);
    assert_eq!(plan.install_location(), facts().install_location);
    assert_eq!(plan.current_executable(), facts().current_executable);
    assert_eq!(
        plan.installer_path(),
        format!(r"{LOCAL_APP_DATA}\AllotoData\desktop\updater\handoff\Alloto-windows-x86_64.exe")
    );
    assert_eq!(plan.installer_size(), INSTALLER_BYTES.len() as u64);
    assert_eq!(plan.installer_sha256(), Sha256Digest::of(INSTALLER_BYTES));
    assert_eq!(
        plan.expected_installed_exe_sha256(),
        Sha256Digest::of(NEW_EXE_BYTES)
    );
    assert_eq!(plan.helper_sha256(), helper_sha256());
    assert_eq!(plan.old_app_process(), &old_process());

    let helper = helper_process_for(&plan);
    let installer = installer_evidence(&plan);

    let wrong_helper =
        WindowsProcessIdentity::new(9876, 133_000_000_000_000_001, plan.current_executable())
            .expect("valid installed-exe process");
    assert_eq!(
        WindowsHelperLifecycle::begin(plan.clone(), &wrong_helper, &installer)
            .expect_err("helper image must be the helper path"),
        WindowsLifecycleRefusal::HelperIdentityMismatch
    );
    let same_pid = WindowsProcessIdentity::new(
        plan.old_app_process().pid(),
        133_000_000_000_000_001,
        plan.helper_path(),
    )
    .expect("valid helper-shaped process");
    assert_eq!(
        WindowsHelperLifecycle::begin(plan.clone(), &same_pid, &installer)
            .expect_err("helper must be a distinct process"),
        WindowsLifecycleRefusal::HelperIdentityMismatch
    );

    for mutated in [
        WindowsInstallerEvidence {
            installer_path: format!(r"{LOCAL_APP_DATA}\other-installer.exe"),
            ..installer.clone()
        },
        WindowsInstallerEvidence {
            installer_size: installer.installer_size + 1,
            ..installer.clone()
        },
        WindowsInstallerEvidence {
            installer_sha256: Sha256Digest::of(b"other installer"),
            ..installer.clone()
        },
    ] {
        assert_eq!(
            WindowsHelperLifecycle::begin(plan.clone(), &helper, &mutated)
                .expect_err("installer evidence must match the bound installer"),
            WindowsLifecycleRefusal::InstallerIdentityMismatch
        );
    }
    for mutated in [
        WindowsInstallerEvidence {
            read_from_exact_path_handle: false,
            ..installer.clone()
        },
        WindowsInstallerEvidence {
            pinned_against_replacement: false,
            ..installer.clone()
        },
    ] {
        assert_eq!(
            WindowsHelperLifecycle::begin(plan.clone(), &helper, &mutated)
                .expect_err("installer handle must be pinned against replacement"),
            WindowsLifecycleRefusal::InstallerHandleNotPinned
        );
    }

    let mut lifecycle = WindowsHelperLifecycle::begin(plan.clone(), &helper, &installer)
        .expect("valid helper handoff begins");
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::HandoffVerified);
    assert_eq!(
        lifecycle
            .old_app_exited(&exit_observation(&plan))
            .expect_err("cannot wait before arming"),
        WindowsLifecycleRefusal::OutOfOrderEvent
    );
    assert_eq!(
        lifecycle
            .installer_exited(WindowsInstallerExit { exit_code: 0 })
            .expect_err("cannot exit before the installer runs"),
        WindowsLifecycleRefusal::OutOfOrderEvent
    );

    let valid_arming = arming(&plan);
    assert_eq!(
        lifecycle.arm(&WindowsHelperArming {
            holds_serialization: false,
            ..valid_arming.clone()
        }),
        Err(WindowsLifecycleRefusal::SerializationNotHeld)
    );
    assert_eq!(
        lifecycle.arm(&WindowsHelperArming {
            competing_processes: true,
            ..valid_arming.clone()
        }),
        Err(WindowsLifecycleRefusal::CompetingProcessDetected)
    );
    let mut wrong_handle = valid_arming.clone();
    wrong_handle.old_app_handle.identity = WindowsProcessIdentity::new(
        plan.old_app_process().pid(),
        plan.old_app_process().creation_time() + 1,
        plan.current_executable(),
    )
    .expect("valid process identity");
    assert_eq!(
        lifecycle.arm(&wrong_handle),
        Err(WindowsLifecycleRefusal::ProcessIdentityMismatch)
    );
    let mut unowned = valid_arming.clone();
    unowned.old_app_handle.owned_handle = false;
    assert_eq!(
        lifecycle.arm(&unowned),
        Err(WindowsLifecycleRefusal::ProcessHandleNotOwned)
    );
    let mut pid_wait = valid_arming.clone();
    pid_wait.old_app_handle.wait_uses_handle_only = false;
    assert_eq!(
        lifecycle.arm(&pid_wait),
        Err(WindowsLifecycleRefusal::ProcessHandleNotOwned)
    );

    let step = lifecycle.arm(&valid_arming).expect("helper arms");
    assert_eq!(
        step,
        WindowsHelperStep::SignalReady {
            old_app_process: plan.old_app_process().clone()
        }
    );
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::ReadySignaled);
    assert_eq!(
        lifecycle.arm(&valid_arming),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent)
    );

    let mut wrong_exit = exit_observation(&plan);
    wrong_exit.identity = WindowsProcessIdentity::new(
        plan.old_app_process().pid(),
        plan.old_app_process().creation_time() + 1,
        plan.current_executable(),
    )
    .expect("valid process identity");
    assert_eq!(
        lifecycle.old_app_exited(&wrong_exit),
        Err(WindowsLifecycleRefusal::ProcessIdentityMismatch)
    );
    let mut not_handle_wait = exit_observation(&plan);
    not_handle_wait.wait_returned_from_owned_handle = false;
    assert_eq!(
        lifecycle.old_app_exited(&not_handle_wait),
        Err(WindowsLifecycleRefusal::ProcessHandleNotOwned)
    );

    let step = lifecycle
        .old_app_exited(&exit_observation(&plan))
        .expect("owned handle signaled");
    assert_eq!(
        step,
        WindowsHelperStep::RunInstaller {
            installer_path: plan.installer_path().to_owned(),
            silent_args: ["/S", "/NS"],
        }
    );
    assert_eq!(WINDOWS_NSIS_SILENT_ARGS, ["/S", "/NS"]);
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::InstallerRunning);
}

#[test]
fn installer_exit_and_same_path_new_exe_digest_gate_ordinary_launch() {
    let plan = prepare_request().helper_plan();

    let mut failed = lifecycle_at_installer_running(plan.clone());
    let step = failed
        .installer_exited(WindowsInstallerExit { exit_code: 1 })
        .expect("installer exit is handled");
    let WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance)) = step
    else {
        panic!("a failed installer must produce manual reinstall guidance");
    };
    assert_eq!(
        guidance.reason(),
        alloto_updater::ManualReinstallReason::InstallerFailed
    );
    assert!(guidance.message().contains("official Alloto installer"));
    assert!(!guidance.automatic_rollback_claimed());
    assert_eq!(failed.phase(), WindowsHelperPhase::ManualReinstall);

    let mut lifecycle = lifecycle_at_installer_exited(plan.clone());
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::InstallerExited);

    let valid = verified_new_executable(&plan);
    for mutated in [
        WindowsInstalledExecutableEvidence {
            read_from_exact_path_handle: false,
            ..valid.clone()
        },
        WindowsInstalledExecutableEvidence {
            pinned_against_replacement: false,
            ..valid.clone()
        },
    ] {
        assert_eq!(
            lifecycle.installed_executable_observed(&mutated),
            Err(WindowsLifecycleRefusal::InstalledExecutableHandleNotPinned)
        );
    }

    let mut wrong_path_lifecycle = lifecycle_at_installer_exited(plan.clone());
    let step = wrong_path_lifecycle
        .installed_executable_observed(&WindowsInstalledExecutableEvidence {
            executable_path: format!(
                r"{LOCAL_APP_DATA}\{WINDOWS_INSTALL_DIRECTORY_NAME}\other.exe"
            ),
            ..valid.clone()
        })
        .expect("wrong path is manual guidance");
    assert!(matches!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance))
            if guidance.reason() == alloto_updater::ManualReinstallReason::PartialInstall
    ));

    let mut missing_lifecycle = lifecycle_at_installer_exited(plan.clone());
    let step = missing_lifecycle
        .installed_executable_observed(&WindowsInstalledExecutableEvidence {
            sha256: None,
            ..valid.clone()
        })
        .expect("unknown identity is manual guidance");
    assert!(matches!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance))
            if guidance.reason() == alloto_updater::ManualReinstallReason::PartialInstall
    ));

    assert_ne!(
        Sha256Digest::of(OLD_EXE_BYTES),
        Sha256Digest::of(NEW_EXE_BYTES)
    );
    let mut old_bytes_lifecycle = lifecycle_at_installer_exited(plan.clone());
    let step = old_bytes_lifecycle
        .installed_executable_observed(&WindowsInstalledExecutableEvidence {
            sha256: Some(Sha256Digest::of(OLD_EXE_BYTES)),
            ..valid.clone()
        })
        .expect("old executable is manual guidance");
    assert!(matches!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance))
            if guidance.reason()
                == alloto_updater::ManualReinstallReason::InstalledExecutableMismatch
    ));

    let step = lifecycle
        .installed_executable_observed(&valid)
        .expect("exact new executable starts the ordinary process");
    assert_eq!(
        step,
        WindowsHelperStep::StartOrdinaryProcess {
            executable_path: plan.current_executable().to_owned(),
        }
    );
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::NewExecutableVerified);

    let started = WindowsStartedProcessEvidence {
        process: WindowsProcessIdentity::new(
            5555,
            133_000_000_000_000_002,
            plan.current_executable(),
        )
        .expect("valid new process"),
        launched_from_verified_path: true,
    };
    let mut wrong_image = lifecycle_at_new_executable_verified(plan.clone());
    let step = wrong_image
        .ordinary_process_started(&WindowsStartedProcessEvidence {
            launched_from_verified_path: false,
            ..started.clone()
        })
        .expect("unverified launch is manual guidance");
    assert!(matches!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance))
            if guidance.reason() == alloto_updater::ManualReinstallReason::RelaunchFailed
    ));

    let mut relaunch_failed = lifecycle_at_new_executable_verified(plan.clone());
    let step = relaunch_failed
        .relaunch_failed()
        .expect("relaunch failure handled");
    assert!(matches!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance))
            if guidance.reason() == alloto_updater::ManualReinstallReason::RelaunchFailed
    ));

    let step = lifecycle
        .ordinary_process_started(&started)
        .expect("new ordinary process starts");
    assert_eq!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::Updated {
            version: version("0.4.0")
        })
    );
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::Completed);
    assert_eq!(
        lifecycle.ordinary_process_started(&started),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent)
    );
}

#[test]
fn partial_install_unknown_identity_gives_manual_official_reinstall_guidance() {
    let plan = prepare_request().helper_plan();

    let mut before_installer = lifecycle_at_installer_running(plan.clone());
    assert!(matches!(
        before_installer.installer_exited(WindowsInstallerExit { exit_code: 0 }),
        Ok(WindowsHelperStep::VerifyInstalledExecutable { .. })
    ));
    let mut early = WindowsHelperLifecycle::begin(
        plan.clone(),
        &helper_process_for(&plan),
        &installer_evidence(&plan),
    )
    .expect("begin");
    assert_eq!(
        early.partial_or_unknown_identity(),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent),
        "partial install is only a post-installer outcome"
    );

    let mut after_exit = lifecycle_at_installer_exited(plan.clone());
    let step = after_exit
        .partial_or_unknown_identity()
        .expect("partial install after installer exit");
    let WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance)) = step
    else {
        panic!("partial install must produce manual reinstall guidance");
    };
    assert_eq!(
        guidance.reason(),
        alloto_updater::ManualReinstallReason::PartialInstall
    );
    assert!(guidance.preserves_settings_and_key());
    assert!(!guidance.automatic_rollback_claimed());
    assert!(!guidance.modifies_unrelated_files());
    let message = guidance.message();
    assert!(message.contains("official Alloto installer for Windows"));
    assert!(message.contains("official Alloto release source"));
    assert!(message.contains("settings and saved Key"));
    assert!(message.contains("does not roll back automatically"));
    assert!(message.contains("does not modify unrelated files"));
    assert_eq!(after_exit.phase(), WindowsHelperPhase::ManualReinstall);
    assert_eq!(
        after_exit.partial_or_unknown_identity(),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent)
    );

    let mut after_verify = lifecycle_at_new_executable_verified(plan.clone());
    let step = after_verify
        .partial_or_unknown_identity()
        .expect("unknown identity after verification");
    assert!(matches!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(guidance))
            if guidance.reason() == alloto_updater::ManualReinstallReason::PartialInstall
    ));
}

#[test]
fn installer_launch_failed_stops_before_install_without_rollback_claim() {
    let plan = prepare_request().helper_plan();
    let mut lifecycle = lifecycle_at_installer_running(plan);
    let step = lifecycle
        .installer_launch_failed()
        .expect("launch failure is handled");
    assert_eq!(
        step,
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::StoppedBeforeInstall(
            WindowsLifecycleRefusal::InstallerLaunchFailed
        ))
    );
    assert_eq!(lifecycle.phase(), WindowsHelperPhase::Stopped);
    assert_eq!(
        lifecycle.installer_exited(WindowsInstallerExit { exit_code: 0 }),
        Err(WindowsLifecycleRefusal::OutOfOrderEvent)
    );
}

#[test]
fn process_identity_requires_pid_creation_time_and_canonical_image() {
    for (pid, creation, image) in [
        (0, 1, r"C:\Alloto\alloto-desktop.exe"),
        (1, 0, r"C:\Alloto\alloto-desktop.exe"),
        (1, 1, r"relative\alloto-desktop.exe"),
        (1, 1, r"\\server\share\alloto-desktop.exe"),
        (1, 1, r"C:\Alloto\..\Other\alloto-desktop.exe"),
    ] {
        assert_eq!(
            WindowsProcessIdentity::new(pid, creation, image),
            Err(WindowsLifecycleRefusal::InvalidProcessIdentity),
            "{pid}/{creation}/{image:?}"
        );
    }
}
