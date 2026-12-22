"""Offline tests for the signed-archive lane's pair facts and archive retention.

Nothing here runs a packaging command, installs a package, or launches an
application. The build_pair helper is exercised on temporary directories and
the facts generator only reads a manifest written by ``build_pair.py``.
"""

from __future__ import annotations

import hashlib
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
OVERLAY = REPO_ROOT / "scripts" / "upgrade-tests" / "macos-overlay"
sys.path.insert(0, str(OVERLAY))

import archive_input  # noqa: E402
import build_pair  # noqa: E402

RUN_ID = "9876543210"
ATTEMPT = "2"
OLD_COMMIT = "a" * 40
NEW_COMMIT = "b" * 64
OLD_DMG = "Alloto-old-0.1.0-aaaaaaaaaaaa-aarch64.dmg"
NEW_ARCHIVE = "Alloto_0.1.1_aarch64.app.tar.gz"


def sample_manifest() -> dict:
    return {
        "kind": "alloto-macos-overlay-inputs",
        "schema": 1,
        "old": {
            "version": "0.1.0",
            "commit": OLD_COMMIT,
            "dmg": OLD_DMG,
            "dmg_bytes": 4096,
            "dmg_sha256": "1a" * 32,
            "app_executable_sha256": "2b" * 32,
        },
        "new": {
            "version": "0.1.1",
            "commit": NEW_COMMIT,
            "dmg": "Alloto-new-0.1.1-bbbbbbbbbbbb-aarch64.dmg",
            "dmg_bytes": 5120,
            "dmg_sha256": "3c" * 32,
            "app_executable_sha256": "4d" * 32,
            "artifact_arch": "aarch64",
            "archive": NEW_ARCHIVE,
            "archive_bytes": 6401259,
            "archive_sha256": "5e" * 32,
            "archive_executable_sha256": "4d" * 32,
        },
    }


def expected_facts() -> dict:
    return {
        "schema": "alloto-hosted-macos-archive-input/v1",
        "source": "reviewed-regular-build-pair",
        "run": {
            "repository": "alloto-ai/alloto-desktop",
            "workflow": "desktop-hosted-arm64-acceptance",
            "id": RUN_ID,
            "attempt": ATTEMPT,
        },
        "old": {
            "version": "0.1.0",
            "commit": OLD_COMMIT,
            "dmg": {"file_name": OLD_DMG, "sha256": "1a" * 32, "size": 4096},
        },
        "new": {
            "version": "0.1.1",
            "commit": NEW_COMMIT,
            "dmg": {
                "file_name": "Alloto-new-0.1.1-bbbbbbbbbbbb-aarch64.dmg",
                "sha256": "3c" * 32,
                "size": 5120,
                "executable_sha256": "4d" * 32,
                "artifact_arch": "aarch64",
            },
            "archive": {
                "file_name": NEW_ARCHIVE,
                "sha256": "5e" * 32,
                "size": 6401259,
                "executable_sha256": "4d" * 32,
            },
        },
    }


class FactsTests(unittest.TestCase):
    def build(self, manifest: dict | None = None) -> dict:
        return archive_input.archive_input_facts(
            sample_manifest() if manifest is None else manifest,
            run_id=RUN_ID,
            run_attempt=ATTEMPT,
        )

    def test_a_retained_pair_is_converted_to_the_exact_trial_facts(self) -> None:
        self.assertEqual(self.build(), expected_facts())

    def test_the_manifest_kind_and_schema_are_enforced(self) -> None:
        bad = sample_manifest()
        bad["kind"] = "alloto-macos-hosted-pair-inputs"
        with self.assertRaises(SystemExit):
            self.build(bad)
        bad = sample_manifest()
        bad["schema"] = 2
        with self.assertRaises(SystemExit):
            self.build(bad)

    def test_a_legacy_pair_without_the_retained_archive_is_refused(self) -> None:
        for key in ("archive", "archive_bytes", "archive_sha256",
                    "archive_executable_sha256"):
            with self.subTest(key=key):
                bad = sample_manifest()
                del bad["new"][key]
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_the_archive_executable_must_be_the_reviewed_normal_digest(self) -> None:
        bad = sample_manifest()
        bad["new"]["archive_executable_sha256"] = "6" * 64
        with self.assertRaises(SystemExit):
            self.build(bad)

    def test_digests_are_full_lowercase_sha256(self) -> None:
        for side, key in (
            ("old", "dmg_sha256"),
            ("new", "dmg_sha256"),
            ("new", "archive_sha256"),
            ("new", "app_executable_sha256"),
        ):
            with self.subTest(side=side, key=key):
                bad = sample_manifest()
                bad[side][key] = bad[side][key].upper()
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_commits_are_full_lowercase_git_ids(self) -> None:
        for side, value in (("old", "a" * 39), ("new", "B" * 64), ("new", "z" * 40)):
            with self.subTest(side=side, value=value):
                bad = sample_manifest()
                bad[side]["commit"] = value
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_sizes_are_positive_decimal_byte_counts(self) -> None:
        for side, key, value in (
            ("old", "dmg_bytes", 0),
            ("new", "archive_bytes", -1),
            ("new", "archive_bytes", True),
            ("new", "archive_bytes", "6401259"),
        ):
            with self.subTest(side=side, key=key, value=value):
                bad = sample_manifest()
                bad[side][key] = value
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_package_names_must_be_plain_named_archives(self) -> None:
        for side, key, value in (
            ("old", "dmg", "../Alloto.dmg"),
            ("old", "dmg", "/tmp/Alloto.dmg"),
            ("old", "dmg", ""),
            ("old", "dmg", "Alloto_0.1.0_aarch64.app.tar.gz"),
            ("new", "dmg", "../Alloto.dmg"),
            ("new", "dmg", "/tmp/Alloto.dmg"),
            ("new", "dmg", ""),
            ("new", "archive", "Alloto_0.1.1_aarch64.dmg"),
            ("new", "archive", "a/b.app.tar.gz"),
            ("new", "archive", ".hidden.app.tar.gz"),
        ):
            with self.subTest(side=side, key=key, value=value):
                bad = sample_manifest()
                bad[side][key] = value
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_the_new_dmg_must_name_its_reviewed_commit_and_architecture(self) -> None:
        for mutation in (
            lambda m: m["new"].update(artifact_arch="universal"),
            lambda m: m["new"].update(
                artifact_arch="x64"),  # name still ends -aarch64.dmg
            lambda m: m["new"].update(
                dmg="Alloto-new-0.1.1-cccccccccccc-aarch64.dmg"),
            lambda m: m["new"].update(
                dmg="Alloto-new-0.1.1-bbbbbbbbbbbb-x64.dmg"),
        ):
            with self.subTest(mutation=mutation):
                bad = sample_manifest()
                mutation(bad)
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_the_pair_must_be_distinct_and_ascending(self) -> None:
        for mutation in (
            lambda m: m["new"].update(commit=m["old"]["commit"]),
            lambda m: m["new"].update(version=m["old"]["version"]),
            lambda m: m["new"].update(version="0.0.9"),
            lambda m: m["old"].update(version="0.1.2"),
            lambda m: m["new"].update(dmg_sha256=m["old"]["dmg_sha256"]),
            lambda m: m["new"].update(dmg=m["old"]["dmg"]),
            lambda m: m["new"].update(
                app_executable_sha256=m["old"]["app_executable_sha256"],
                archive_executable_sha256=m["old"]["app_executable_sha256"],
            ),
        ):
            with self.subTest(mutation=mutation):
                bad = sample_manifest()
                mutation(bad)
                with self.assertRaises(SystemExit):
                    self.build(bad)

    def test_run_identity_must_be_numeric(self) -> None:
        for run_id, attempt in (("", ATTEMPT), (RUN_ID, ""), ("abc", ATTEMPT),
                                (RUN_ID, "-2"), ("0", ATTEMPT)):
            with self.subTest(run_id=run_id, attempt=attempt):
                with self.assertRaises(SystemExit):
                    archive_input.archive_input_facts(
                        sample_manifest(), run_id=run_id, run_attempt=attempt
                    )

    def test_versions_must_be_stable_three_part(self) -> None:
        for value in ("0.1", "0.1.1-beta", "v0.1.1", "0.1.1.1"):
            with self.subTest(value=value):
                bad = sample_manifest()
                bad["new"]["version"] = value
                with self.assertRaises(SystemExit):
                    self.build(bad)


class CliTests(unittest.TestCase):
    def write_manifest(self, directory: Path) -> Path:
        path = directory / "manifest.json"
        path.write_text(json.dumps(sample_manifest()), encoding="utf-8")
        return path

    def run_cli(self, *args: str):
        return archive_input.main(list(args))

    def test_the_cli_writes_private_facts_and_refuses_an_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            manifest = self.write_manifest(directory)
            output = directory / "facts.json"
            self.assertEqual(self.run_cli(
                "--manifest", str(manifest),
                "--run-id", RUN_ID,
                "--run-attempt", ATTEMPT,
                "--output", str(output),
            ), 0)
            self.assertEqual(
                stat.S_IMODE(output.stat().st_mode) & 0o777, 0o600
            )
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")),
                             expected_facts())
            with self.assertRaises(SystemExit):
                self.run_cli(
                    "--manifest", str(manifest),
                    "--run-id", RUN_ID,
                    "--run-attempt", ATTEMPT,
                    "--output", str(output),
                )

    def test_the_cli_refuses_a_missing_or_symlinked_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            output = directory / "facts.json"
            with self.assertRaises(SystemExit):
                self.run_cli("--manifest", str(directory / "missing.json"),
                             "--run-id", RUN_ID, "--run-attempt", ATTEMPT,
                             "--output", str(output))
            real = self.write_manifest(directory)
            link = directory / "link.json"
            link.symlink_to(real)
            with self.assertRaises(SystemExit):
                self.run_cli("--manifest", str(link), "--run-id", RUN_ID,
                             "--run-attempt", ATTEMPT, "--output", str(output))


class ArchitectureNormalizationTests(unittest.TestCase):
    def test_each_native_name_maps_to_one_macho_and_artifact_name(self) -> None:
        self.assertEqual(
            build_pair.hosted_architecture("arm64"),
            {"native": "arm64", "macho": "arm64", "artifact": "aarch64"},
        )
        self.assertEqual(
            build_pair.hosted_architecture("x86_64"),
            {"native": "x86_64", "macho": "x86_64", "artifact": "x64"},
        )
        self.assertEqual(build_pair.hosted_architecture("aarch64")["native"], "arm64")

    def test_an_unknown_host_architecture_is_refused(self) -> None:
        for machine in ("powerpc", "i386", ""):
            with self.subTest(machine=machine):
                with self.assertRaises(SystemExit):
                    build_pair.hosted_architecture(machine)

    def test_the_artifact_suffix_must_be_a_known_native_name(self) -> None:
        self.assertEqual(
            build_pair.artifact_suffix("Alloto_0.1.1_aarch64.dmg", "0.1.1", ".dmg"),
            "aarch64",
        )
        self.assertEqual(
            build_pair.artifact_suffix("Alloto_0.1.1_x64.app.tar.gz", "0.1.1",
                                       ".app.tar.gz"),
            "x64",
        )
        for name, version, ending in (
            ("Alloto_0.1.1_universal.dmg", "0.1.1", ".dmg"),
            ("Alloto_0.1.1_aarch64.dmg", "0.1.1", ".app.tar.gz"),
            ("Other_0.1.1_x64.dmg", "0.1.1", ".dmg"),
            ("Alloto_0.1.1_x64.dmg", "0.1.0", ".dmg"),
        ):
            with self.subTest(name=name):
                with self.assertRaises(SystemExit):
                    build_pair.artifact_suffix(name, version, ending)

    def test_exactly_one_matching_artifact_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            (out / "Alloto_0.1.1_x64.dmg").write_bytes(b"dmg")
            self.assertEqual(
                build_pair.single_artifact(
                    list(out.glob("Alloto_0.1.1_*.dmg")), "DMG"
                ).name,
                "Alloto_0.1.1_x64.dmg",
            )
            (out / "Alloto_0.1.1_aarch64.dmg").write_bytes(b"dmg")
            with self.assertRaises(SystemExit):
                build_pair.single_artifact(
                    list(out.glob("Alloto_0.1.1_*.dmg")), "DMG"
                )


class RetainArchiveTests(unittest.TestCase):
    def test_the_packagers_actual_archive_is_copied_and_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            out = directory / "out"
            out.mkdir()
            output = directory / "output"
            output.mkdir()
            payload = b"real gzip payload\n"
            (out / NEW_ARCHIVE).write_bytes(payload)
            record = build_pair.retain_updater_archive(
                out, "0.1.1", output, "e" * 64
            )
            self.assertEqual(record["archive"], NEW_ARCHIVE)
            self.assertEqual(record["archive_bytes"], len(payload))
            self.assertEqual(record["archive_sha256"],
                             hashlib.sha256(payload).hexdigest())
            self.assertEqual(record["archive_executable_sha256"], "e" * 64)
            copied = output / NEW_ARCHIVE
            self.assertEqual(copied.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o600)

    def test_a_missing_symlinked_or_existing_archive_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            out = directory / "out"
            out.mkdir()
            output = directory / "output"
            output.mkdir()
            with self.assertRaises(SystemExit):
                build_pair.retain_updater_archive(out, "0.1.1", output, "e" * 64)
            real = directory / "real.tar.gz"
            real.write_bytes(b"payload")
            (out / NEW_ARCHIVE).symlink_to(real)
            with self.assertRaises(SystemExit):
                build_pair.retain_updater_archive(out, "0.1.1", output, "e" * 64)
            (out / NEW_ARCHIVE).unlink()
            (out / NEW_ARCHIVE).write_bytes(b"payload")
            (output / NEW_ARCHIVE).write_bytes(b"stale")
            with self.assertRaises(SystemExit):
                build_pair.retain_updater_archive(out, "0.1.1", output, "e" * 64)

    def test_the_retained_archive_must_match_the_native_artifact_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            out = directory / "out"
            out.mkdir()
            output = directory / "output"
            output.mkdir()
            x64 = "Alloto_0.1.1_x64.app.tar.gz"
            (out / x64).write_bytes(b"payload")
            record = build_pair.retain_updater_archive(
                out, "0.1.1", output, "e" * 64, artifact_arch="x64"
            )
            self.assertEqual(record["archive"], x64)
            self.assertEqual(record["archive_arch"], "x64")
            (out / x64).unlink()
            (out / NEW_ARCHIVE).write_bytes(b"payload")
            with self.assertRaises(SystemExit):
                build_pair.retain_updater_archive(
                    out, "0.1.1", output, "e" * 64, artifact_arch="x64"
                )

    def test_the_retain_flag_is_opt_in_and_defaults_off(self) -> None:
        self.assertFalse(build_pair.parse_args(["--output", "out"]).retain_archive)
        self.assertTrue(
            build_pair.parse_args(["--output", "out", "--retain-archive"]).retain_archive
        )


class VersionStampTests(unittest.TestCase):
    def test_only_workspace_versioned_members_are_stamped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            (source / "crates" / "follows").mkdir(parents=True)
            (source / "crates" / "updater").mkdir(parents=True)
            (source / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\n'
                'members = ["crates/follows"]\nexclude = ["crates/updater"]\n\n'
                '[workspace.package]\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (source / "crates" / "follows" / "Cargo.toml").write_text(
                '[package]\nname = "follows"\nversion.workspace = true\n',
                encoding="utf-8",
            )
            (source / "crates" / "updater" / "Cargo.toml").write_text(
                '[package]\nname = "alloto-updater"\nversion = "0.1.0"\n[workspace]\n',
                encoding="utf-8",
            )
            lock = (
                'version = 4\n\n'
                '[[package]]\nname = "follows"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "alloto-updater"\nversion = "0.1.0"\n'
            )
            patched, count = build_pair.patch_local_lock_packages(
                lock, "0.1.0", "0.1.1", build_pair.workspace_versioned_packages(source)
            )
            self.assertEqual(count, 1)
            self.assertIn('name = "follows"\nversion = "0.1.1"', patched)
            self.assertIn('name = "alloto-updater"\nversion = "0.1.0"', patched)


if __name__ == "__main__":
    unittest.main()
