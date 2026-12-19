mod support;

use alloto_updater::{
    Arch, Error, MACOS_MINIMUM, Os, OsVersion, ReleaseSources, Target, UpdateTrust,
    VerifiedCatalog, WINDOWS_MINIMUM, select_update, verify_catalog,
};
use support::{artifact, envelope, payload, release, update_key, version};

fn catalog(generation: u64, releases: Vec<alloto_updater::Release>) -> VerifiedCatalog {
    verify_catalog(&envelope(&payload(generation, releases)), &update_key())
        .expect("valid test catalog")
}

fn mac_release(version_value: &str, minimum: OsVersion) -> alloto_updater::Release {
    let version = version(version_value);
    release(
        version.clone(),
        vec![artifact(Os::Macos, Arch::Aarch64, minimum, &version)],
    )
}

fn mac_target(os_version: OsVersion) -> Target {
    Target::new(Os::Macos, Arch::Aarch64, os_version)
}

#[test]
fn selects_highest_compatible_newer_release() {
    let catalog = catalog(
        7,
        vec![
            mac_release("0.1.0", MACOS_MINIMUM),
            mac_release("0.2.0", MACOS_MINIMUM),
            mac_release("0.3.0", MACOS_MINIMUM),
        ],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);

    let plan = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("an update exists");

    assert_eq!(plan.generation(), 7);
    assert_eq!(plan.version(), &version("0.3.0"));
    assert_eq!(plan.target(), mac_target(MACOS_MINIMUM));
    assert_eq!(
        plan.artifact().path,
        "v0.3.0/macos/aarch64/Alloto-macos-aarch64.dmg"
    );
    assert_eq!(
        plan.artifact().sha256.to_hex(),
        support::sha256_hex(support::ARTIFACT_BYTES)
    );
}

#[test]
fn stays_when_installed_version_is_already_latest() {
    let catalog = catalog(
        7,
        vec![
            mac_release("0.1.0", MACOS_MINIMUM),
            mac_release("0.3.0", MACOS_MINIMUM),
        ],
    );
    let trust = UpdateTrust::new(version("0.3.0"), None);

    assert!(
        select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
            .expect("selection succeeds")
            .is_none()
    );
}

#[test]
fn stays_when_every_catalog_release_is_older() {
    let catalog = catalog(7, vec![mac_release("0.1.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("1.0.0"), None);

    assert!(
        select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
            .expect("selection succeeds")
            .is_none()
    );
}

#[test]
fn treats_a_stable_release_as_newer_than_the_same_prerelease() {
    let catalog = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.2.0-beta.1"), None);

    let plan = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("stable 0.2.0 is newer than 0.2.0-beta.1");
    assert_eq!(plan.version(), &version("0.2.0"));
}

#[test]
fn old_system_stops_at_the_last_compatible_release() {
    let catalog = catalog(
        7,
        vec![
            mac_release("0.1.0", MACOS_MINIMUM),
            mac_release("0.2.0", MACOS_MINIMUM),
            mac_release("0.3.0", OsVersion::new(12, 1, 0, 0)),
        ],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);

    let plan = select_update(&catalog, mac_target(OsVersion::new(12, 0, 0, 0)), &trust)
        .expect("selection succeeds")
        .expect("0.2.0 is still compatible");
    assert_eq!(plan.version(), &version("0.2.0"));
    assert_eq!(plan.artifact().minimum_os, MACOS_MINIMUM);
}

#[test]
fn exact_macos_floor_is_compatible() {
    let catalog = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.1.0"), None);

    assert!(
        select_update(&catalog, mac_target(OsVersion::new(12, 0, 0, 0)), &trust)
            .expect("selection succeeds")
            .is_some()
    );
}

#[test]
fn host_below_the_macos_floor_gets_no_update() {
    let catalog = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.1.0"), None);

    assert!(
        select_update(&catalog, mac_target(OsVersion::new(11, 9, 9, 0)), &trust)
            .expect("selection succeeds")
            .is_none()
    );
}

#[test]
fn exact_windows_floor_is_compatible() {
    let release_version = version("0.2.0");
    let catalog = catalog(
        7,
        vec![release(
            release_version.clone(),
            vec![artifact(
                Os::Windows,
                Arch::X86_64,
                WINDOWS_MINIMUM,
                &release_version,
            )],
        )],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);

    let target = Target::new(Os::Windows, Arch::X86_64, OsVersion::new(10, 0, 18362, 0));
    assert!(
        select_update(&catalog, target, &trust)
            .expect("selection succeeds")
            .is_some()
    );
}

#[test]
fn host_below_the_windows_floor_gets_no_update() {
    let release_version = version("0.2.0");
    let catalog = catalog(
        7,
        vec![release(
            release_version.clone(),
            vec![artifact(
                Os::Windows,
                Arch::X86_64,
                WINDOWS_MINIMUM,
                &release_version,
            )],
        )],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);
    let target = Target::new(Os::Windows, Arch::X86_64, OsVersion::new(10, 0, 18361, 0));

    assert!(
        select_update(&catalog, target, &trust)
            .expect("selection succeeds")
            .is_none()
    );
}

#[test]
fn skips_a_newer_release_without_the_host_architecture() {
    let arm_version = version("0.1.0");
    let intel_version = version("0.2.0");
    let catalog = catalog(
        7,
        vec![
            release(
                arm_version.clone(),
                vec![artifact(
                    Os::Macos,
                    Arch::Aarch64,
                    MACOS_MINIMUM,
                    &arm_version,
                )],
            ),
            release(
                intel_version.clone(),
                vec![artifact(
                    Os::Macos,
                    Arch::X86_64,
                    MACOS_MINIMUM,
                    &intel_version,
                )],
            ),
        ],
    );
    let trust = UpdateTrust::new(version("0.0.1"), None);

    let plan = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("0.1.0 is compatible");
    assert_eq!(plan.version(), &version("0.1.0"));
}

#[test]
fn skips_releases_for_another_operating_system() {
    let release_version = version("0.2.0");
    let catalog = catalog(
        7,
        vec![release(
            release_version.clone(),
            vec![artifact(
                Os::Windows,
                Arch::Aarch64,
                WINDOWS_MINIMUM,
                &release_version,
            )],
        )],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);

    assert!(
        select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
            .expect("selection succeeds")
            .is_none()
    );
}

#[test]
fn selects_windows_arm64() {
    let release_version = version("0.2.0");
    let catalog = catalog(
        7,
        vec![release(
            release_version.clone(),
            vec![artifact(
                Os::Windows,
                Arch::Aarch64,
                WINDOWS_MINIMUM,
                &release_version,
            )],
        )],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);
    let target = Target::new(Os::Windows, Arch::Aarch64, WINDOWS_MINIMUM);

    let plan = select_update(&catalog, target, &trust)
        .expect("selection succeeds")
        .expect("windows arm64 update exists");
    assert_eq!(plan.target().arch, Arch::Aarch64);
}

#[test]
fn equal_generation_with_exact_payload_is_idempotent() {
    let catalog = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.1.0"), Some(catalog.acceptance()));

    let plan = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("the same accepted catalog is idempotent")
        .expect("an update exists");
    assert_eq!(plan.version(), &version("0.2.0"));
    assert_eq!(plan.generation(), 7);
}

#[test]
fn equal_generation_with_different_payload_is_rejected() {
    let first = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let second = catalog(
        7,
        vec![
            mac_release("0.2.0", MACOS_MINIMUM),
            mac_release("0.2.1", MACOS_MINIMUM),
        ],
    );
    let trust = UpdateTrust::new(version("0.1.0"), Some(first.acceptance()));

    let error = select_update(&second, mac_target(MACOS_MINIMUM), &trust)
        .expect_err("same generation with different bytes must fail");
    assert!(
        matches!(error, Error::ReplayConflict { generation: 7 }),
        "{error:?}"
    );
}

#[test]
fn older_generation_is_rejected() {
    let catalog = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let mut accepted = catalog.acceptance();
    accepted.generation = 8;
    let trust = UpdateTrust::new(version("0.1.0"), Some(accepted));

    let error = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect_err("older generation must fail");
    assert!(
        matches!(
            error,
            Error::Replay {
                generation: 7,
                last_accepted: 8
            }
        ),
        "{error:?}"
    );
}

#[test]
fn accepts_a_generation_newer_than_last_accepted() {
    let previous = catalog(7, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let catalog = catalog(8, vec![mac_release("0.2.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.1.0"), Some(previous.acceptance()));

    assert!(
        select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
            .expect("new generation is accepted")
            .is_some()
    );
}

#[test]
fn catalog_url_is_the_fixed_primary_location() {
    assert_eq!(
        alloto_updater::CATALOG_URL,
        "https://dl.alloto.ai/desktop/latest.json"
    );
}

#[test]
fn downloads_primary_then_the_same_artifact_from_github() {
    let catalog = catalog(7, vec![mac_release("0.3.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.1.0"), None);
    let plan = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("an update exists");
    let sources = ReleaseSources::new("alloto-labs", "alloto-desktop").expect("valid repo");

    let targets = sources.download_targets(&plan);
    assert_eq!(targets.len(), 2);
    assert_eq!(
        targets[0].url,
        "https://dl.alloto.ai/desktop/v0.3.0/macos/aarch64/Alloto-macos-aarch64.dmg"
    );
    assert_eq!(
        targets[1].url,
        "https://github.com/alloto-labs/alloto-desktop/releases/download/v0.3.0/Alloto-macos-aarch64.dmg"
    );
    assert_eq!(targets[0].source, alloto_updater::DownloadSource::Primary);
    assert_eq!(
        targets[1].source,
        alloto_updater::DownloadSource::GitHubFallback
    );
}

#[test]
fn retry_only_uses_the_mirror_for_the_same_selected_artifact() {
    let catalog = catalog(
        7,
        vec![
            mac_release("0.2.0", MACOS_MINIMUM),
            mac_release("0.3.0", MACOS_MINIMUM),
        ],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);
    let plan = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("an update exists");
    let sources = ReleaseSources::new("alloto-labs", "alloto-desktop").expect("valid repo");

    let retries = sources.retry_targets(&plan);
    assert_eq!(retries.len(), 1);
    assert_eq!(
        retries[0].source,
        alloto_updater::DownloadSource::GitHubFallback
    );
    assert!(retries[0].url.contains("/v0.3.0/"));
    assert!(retries[0].url.ends_with("/Alloto-macos-aarch64.dmg"));
    assert!(!retries[0].url.contains("v0.2.0"));
}

#[test]
fn selection_is_repeatable_and_never_mutates_the_plan() {
    let catalog = catalog(7, vec![mac_release("0.3.0", MACOS_MINIMUM)]);
    let trust = UpdateTrust::new(version("0.1.0"), None);
    let first = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("an update exists");
    let second = select_update(&catalog, mac_target(MACOS_MINIMUM), &trust)
        .expect("selection succeeds")
        .expect("an update exists");

    assert_eq!(first.version(), second.version());
    assert_eq!(first.artifact().path, second.artifact().path);
    assert_eq!(first.artifact().sha256, second.artifact().sha256);
    assert_eq!(first.artifact().signature, second.artifact().signature);
}

#[test]
fn rejects_unsafe_github_repository_names() {
    for (owner, repo) in [
        ("", "alloto-desktop"),
        ("../evil", "alloto-desktop"),
        ("alloto-labs", "../alloto-desktop"),
        ("alloto/labs", "alloto-desktop"),
        ("alloto-labs", "alloto/desktop"),
        ("-alloto", "alloto-desktop"),
        ("alloto-", "alloto-desktop"),
        ("alloto--labs", "alloto-desktop"),
        ("alloto labs", "alloto-desktop"),
        ("alloto-labs", ".hidden"),
        ("alloto-labs", "alloto-desktop.."),
        ("alloto-labs", "alloto desktop"),
    ] {
        assert!(
            ReleaseSources::new(owner, repo).is_err(),
            "{owner:?}/{repo:?} must be rejected"
        );
    }
}

#[test]
fn accepts_ordinary_github_repository_names() {
    for (owner, repo) in [
        ("alloto-labs", "alloto-desktop"),
        ("Alloto-Labs", "alloto.desktop"),
        ("alloto-labs2", "alloto_desktop"),
        ("a", "repo"),
    ] {
        assert!(
            ReleaseSources::new(owner, repo).is_ok(),
            "{owner:?}/{repo:?} must be accepted"
        );
    }
}

#[test]
fn both_architectures_select_at_their_platform_floor() {
    let release_version = version("0.3.0");
    let catalog = catalog(
        7,
        vec![release(
            release_version.clone(),
            vec![
                artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &release_version),
                artifact(Os::Macos, Arch::X86_64, MACOS_MINIMUM, &release_version),
                artifact(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM, &release_version),
                artifact(
                    Os::Windows,
                    Arch::Aarch64,
                    WINDOWS_MINIMUM,
                    &release_version,
                ),
            ],
        )],
    );
    let trust = UpdateTrust::new(version("0.1.0"), None);

    for target in [
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM),
        Target::new(Os::Macos, Arch::X86_64, MACOS_MINIMUM),
        Target::new(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM),
        Target::new(Os::Windows, Arch::Aarch64, WINDOWS_MINIMUM),
    ] {
        let plan = select_update(&catalog, target, &trust)
            .expect("selection succeeds")
            .expect("update exists at the floor");
        assert_eq!(plan.target(), target);
        assert_eq!(plan.artifact().minimum_os, target.os.minimum_supported());
    }
}
