#!/usr/bin/env python3
"""Offline tests for the Windows two-version overlay build helper."""

from __future__ import annotations

import io
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
REPO_ROOT = NATIVE_DIR.parents[3]
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import build_overlay_pair as build  # noqa: E402
import overlay_contract as overlay  # noqa: E402

CARGO_TOML = """\
[workspace]
members = [
    "crates/alloto-core",
    "crates/alloto-credentials",
    "crates/alloto-desktop",
]
exclude = ["crates/alloto-updater"]

[workspace.package]
version = "0.1.0"
edition = "2024"
"""

CARGO_LOCK = """\
version = 4

[[package]]
name = "alloto-core"
version = "0.1.0"

[[package]]
name = "alloto-credentials"
version = "0.1.0"

[[package]]
name = "gpui"
version = "0.1.0"
source = "git+https://example.invalid/gpui"

[[package]]
name = "alloto-desktop"
version = "0.1.0"
dependencies = [
 "alloto-core 0.1.0",
 "alloto-credentials 0.1.0",
 "alloto-updater 0.1.0",
 "gpui",
]

[[package]]
name = "alloto-updater"
version = "0.1.0"
dependencies = [
 "alloto-core 0.1.0",
]
"""

PACKAGER_TOML = """\
productName = "Alloto"
version = "0.1.0"
formats = ["nsis"]
"""

MACOS_PACKAGER_TOML = """\
productName = "Alloto"
version = "0.1.0"
formats = ["app", "dmg"]
"""


class VersionInjectionTests(unittest.TestCase):
    def make_tree(self) -> Path:
        root = Path(tempfile.mkdtemp(prefix="alloto-overlay-build-"))
        self.addCleanup(__import__("shutil").rmtree, root, ignore_errors=True)
        (root / "packaging" / "windows").mkdir(parents=True)
        (root / "packaging" / "macos").mkdir(parents=True)
        (root / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
        (root / "Cargo.lock").write_text(CARGO_LOCK, encoding="utf-8")
        for name in ("alloto-core", "alloto-credentials", "alloto-desktop"):
            member = root / "crates" / name
            member.mkdir(parents=True)
            (member / "Cargo.toml").write_text(
                f'[package]\nname = "{name}"\nversion.workspace = true\n', encoding="utf-8"
            )
        updater = root / "crates" / "alloto-updater"
        updater.mkdir(parents=True)
        (updater / "Cargo.toml").write_text(
            '[package]\nname = "alloto-updater"\nversion = "0.1.0"\n[workspace]\n',
            encoding="utf-8",
        )
        (root / "packaging" / "windows" / "Packager.toml").write_text(
            PACKAGER_TOML, encoding="utf-8"
        )
        (root / "packaging" / "macos" / "Packager.toml").write_text(
            MACOS_PACKAGER_TOML, encoding="utf-8"
        )
        return root

    def test_injects_the_reviewed_new_version_into_the_snapshot_only(self) -> None:
        root = self.make_tree()
        record = build.inject_version(root, "0.1.1")
        self.assertEqual(record["tracked_base_version"], "0.1.0")
        self.assertEqual(record["injected_version"], "0.1.1")
        self.assertEqual(record["lock_packages_patched"], 3)
        self.assertEqual(record["workspace_inherited_packages"], ["alloto-core", "alloto-credentials", "alloto-desktop"])
        self.assertIn('version = "0.1.1"', (root / "Cargo.toml").read_text(encoding="utf-8"))
        lock = (root / "Cargo.lock").read_text(encoding="utf-8")
        for name in ("alloto-core", "alloto-credentials", "alloto-desktop"):
            self.assertIn(f'name = "{name}"\nversion = "0.1.1"', lock)
        # A sourced dependency is never rewritten.
        self.assertIn(
            'name = "gpui"\nversion = "0.1.0"', lock
        )
        # The excluded alloto-updater workspace keeps its explicit version and
        # its dependency references, while references to inherited packages move.
        self.assertIn('name = "alloto-updater"\nversion = "0.1.0"', lock)
        self.assertIn(' "alloto-updater 0.1.0",', lock)
        self.assertNotIn('alloto-updater 0.1.1', lock)
        self.assertIn(' "alloto-core 0.1.1",', lock)
        self.assertIn(' "alloto-credentials 0.1.1",', lock)
        self.assertEqual(
            record["independent_lock_packages"],
            [{"name": "alloto-updater", "version": "0.1.0"}],
        )
        self.assertIn(
            'version = "0.1.1"',
            (root / "packaging" / "windows" / "Packager.toml").read_text(encoding="utf-8"),
        )
        # The unchanged guarded Windows packager validates both packaging
        # configs, so the disposable snapshot must version-stamp both.
        self.assertIn(
            'version = "0.1.1"',
            (root / "packaging" / "macos" / "Packager.toml").read_text(encoding="utf-8"),
        )
        self.assertEqual(
            record["patched"],
            ["Cargo.toml", "Cargo.lock", "packaging/windows/Packager.toml", "packaging/macos/Packager.toml"],
        )

    def test_real_repository_snapshot_stamps_three_members_and_keeps_updater(self) -> None:
        import shutil
        import tomllib

        root = Path(tempfile.mkdtemp(prefix="alloto-overlay-real-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for relative in (
            "Cargo.toml",
            "Cargo.lock",
            "crates/alloto-core/Cargo.toml",
            "crates/alloto-credentials/Cargo.toml",
            "crates/alloto-desktop/Cargo.toml",
            "crates/alloto-updater/Cargo.toml",
            "packaging/windows/Packager.toml",
            "packaging/macos/Packager.toml",
        ):
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / relative, target)
        updater_before = (root / "crates/alloto-updater/Cargo.toml").read_bytes()
        record = build.inject_version(root, "0.1.1")
        self.assertEqual(
            record["workspace_inherited_packages"],
            ["alloto-core", "alloto-credentials", "alloto-desktop"],
        )
        self.assertEqual(record["lock_packages_patched"], 3)
        lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
        local = {p["name"]: p for p in lock["package"] if "source" not in p}
        for name in ("alloto-core", "alloto-credentials", "alloto-desktop"):
            self.assertEqual(local[name]["version"], "0.1.1")
        self.assertEqual(local["alloto-updater"]["version"], "0.1.0")
        self.assertEqual((root / "crates/alloto-updater/Cargo.toml").read_bytes(), updater_before)
        for relative in ("packaging/windows/Packager.toml", "packaging/macos/Packager.toml"):
            self.assertEqual(tomllib.loads((root / relative).read_text(encoding="utf-8"))["version"], "0.1.1")

    def test_refuses_when_either_packager_template_has_no_version(self) -> None:
        for relative in ("packaging/windows/Packager.toml", "packaging/macos/Packager.toml"):
            with self.subTest(relative=relative):
                root = self.make_tree()
                (root / relative).write_text('productName = "Alloto"\n', encoding="utf-8")
                with self.assertRaises(build.BuildRefused):
                    build.inject_version(root, "0.1.1")

    def test_same_version_is_a_noop_for_the_tracked_old_side(self) -> None:
        root = self.make_tree()
        record = build.inject_version(root, "0.1.0")
        self.assertEqual(record["tracked_base_version"], "0.1.0")
        self.assertEqual(record["injected_version"], "0.1.0")
        self.assertGreaterEqual(record["lock_packages_patched"], 1)

    def test_rejects_non_semver_versions(self) -> None:
        for version in ("", "v0.1.1", "0.1", "0.1.1/../../x"):
            with self.subTest(version=version):
                with self.assertRaises(build.BuildRefused):
                    build.inject_version(self.make_tree(), version)


class TarSafetyTests(unittest.TestCase):
    def test_rejects_symlinks_and_parent_escapes(self) -> None:
        for member in ("symlink", "escape"):
            with self.subTest(member=member), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "snapshot.tar"
                with tarfile.open(archive, "w") as tar:
                    if member == "symlink":
                        info = tarfile.TarInfo("link")
                        info.type = tarfile.SYMTYPE
                        info.linkname = "/etc/passwd"
                        tar.addfile(info)
                    else:
                        info = tarfile.TarInfo("../escape")
                        info.size = 1
                        tar.addfile(info, io.BytesIO(b"x"))
                with self.assertRaises(build.BuildRefused):
                    build.extract_tar(archive, root / "out")


class BranchSourceTests(unittest.TestCase):
    def test_branch_mode_archives_the_same_pinned_main_source_twice(self) -> None:
        reviewed = "a" * 64
        environment = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": overlay.TRUSTED_REPOSITORY,
            "GITHUB_REF": overlay.PREFERENCES_KEY_REF,
            "GITHUB_SHA": reviewed,
            "GITHUB_WORKFLOW": overlay.WORKFLOW_NAME,
            "GITHUB_WORKFLOW_REF": overlay.expected_workflow_ref(overlay.PREFERENCES_KEY_REF),
            "GITHUB_EVENT_NAME": "workflow_dispatch",
        }
        calls: list[tuple[str, str, str]] = []

        def fake_side(repo, ref, version, target, work, logs, side):
            calls.append((side, ref, version))
            return {
                "ref": ref,
                "version": version,
                "installer": {"sha256": "1" * 64 if side == "old" else "2" * 64},
                "staged_binary": {"sha256": "3" * 64 if side == "old" else "4" * 64},
            }

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                patch.object(build.trial, "hosted_runner_errors", return_value=[]),
                patch.object(build.overlay, "git_head", return_value=reviewed),
                patch.object(build, "build_side", side_effect=fake_side),
                patch.object(build, "move_packager_cache_aside", return_value=None),
                patch.object(
                    build.trial,
                    "WindowsBackend",
                    return_value=type(
                        "Probe",
                        (),
                        {
                            "packager_probe": lambda self: {
                                "tool_path": r"C:\tool\cargo-packager.exe",
                                "tool_version": overlay.base.PINNED_TOOL_VERSION,
                                "tool_probe_exit_code": 0,
                            }
                        },
                    )(),
                ),
                patch.object(build.overlay, "build_errors", return_value=[]) as checked,
                patch.dict(os.environ, environment, clear=True),
            ):
                manifest = build.build_pair(
                    REPO_ROOT,
                    "windows-x64",
                    root / "work",
                    root / "manifest.json",
                    reviewed_sha=reviewed,
                    mode=overlay.MODE_PREFERENCES_KEY,
                )
        self.assertEqual(
            calls,
            [
                ("old", overlay.PREFERENCES_KEY_SOURCE_REF, "0.1.0"),
                ("new", overlay.PREFERENCES_KEY_SOURCE_REF, "0.1.1"),
            ],
        )
        self.assertEqual(manifest["mode"], overlay.MODE_PREFERENCES_KEY)
        self.assertEqual(manifest["source_ref"], overlay.PREFERENCES_KEY_SOURCE_REF)
        self.assertEqual(manifest["reviewed_sha"], reviewed)
        self.assertEqual(checked.call_args.kwargs["mode"], overlay.MODE_PREFERENCES_KEY)

    def test_historical_mode_keeps_the_old_and_new_refs(self) -> None:
        reviewed = "b" * 64
        self.assertEqual(
            build.source_refs_for_mode(overlay.MODE_HISTORICAL, reviewed),
            (overlay.OLD_REF, reviewed),
        )
        self.assertEqual(
            build.source_refs_for_mode(overlay.MODE_PREFERENCES_KEY, reviewed),
            (overlay.PREFERENCES_KEY_SOURCE_REF, overlay.PREFERENCES_KEY_SOURCE_REF),
        )


class StaticContractTests(unittest.TestCase):
    def test_reuses_the_guarded_packaging_path_and_external_rebuild(self) -> None:
        source = (NATIVE_DIR / "build_overlay_pair.py").read_text(encoding="utf-8")
        self.assertIn("scripts/release/package-windows.ps1", source)
        self.assertIn("external_nsis.py", source)
        self.assertIn('"--target"', source)
        self.assertIn('f"{side}-src"', source)
        self.assertIn('"old"', source)
        self.assertIn('"new"', source)
        self.assertIn("cargo-packager", source)

    def test_default_refs_match_the_reviewed_pair(self) -> None:
        self.assertEqual(build.overlay.OLD_REF, overlay.OLD_REF)
        self.assertEqual(build.overlay.OLD_VERSION, "0.1.0")
        self.assertEqual(build.overlay.NEW_VERSION, "0.1.1")

    def test_refuses_off_windows(self) -> None:
        with patch.object(build.trial, "is_windows_host", return_value=False), __import__(
            "contextlib"
        ).redirect_stderr(io.StringIO()):
            code = build.main(
                [
                    "--target",
                    "windows-x64",
                    "--work",
                    tempfile.mkdtemp(prefix="alloto-overlay-unused-"),
                    "--output",
                    tempfile.mktemp(prefix="alloto-overlay-manifest-"),
                    "--reviewed-sha",
                    "0" * 64,
                ]
            )
        self.assertEqual(code, 1)

    def test_refuses_off_the_hosted_lane(self) -> None:
        with patch.object(
            build.trial, "hosted_runner_errors", return_value=["not hosted"]
        ), tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(build.BuildRefused, "not hosted"):
                build.build_pair(
                    Path(directory), "windows-x64", Path(directory) / "work",
                    Path(directory) / "manifest.json",
                    reviewed_sha="0" * 64,
                )

    def test_refuses_a_reviewed_sha_that_is_not_the_checked_out_head(self) -> None:
        environment = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": overlay.TRUSTED_REPOSITORY,
            "GITHUB_REF": overlay.TRUSTED_REFS[0],
            "GITHUB_SHA": "0" * 64,
        }
        with patch.object(
            build.trial, "hosted_runner_errors", return_value=[]
        ), patch.dict(os.environ, environment), tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(build.BuildRefused, "checked-out HEAD .* is not the reviewed dispatch SHA"):
                build.build_pair(
                    REPO_ROOT,
                    "windows-x64",
                    Path(directory) / "work",
                    Path(directory) / "manifest.json",
                    reviewed_sha="0" * 64,
                )

    def test_requires_the_reviewed_dispatch_sha_on_the_command_line(self) -> None:
        with patch.object(build.trial, "is_windows_host", return_value=False), __import__(
            "contextlib"
        ).redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                build.main(
                    [
                        "--target",
                        "windows-x64",
                        "--work",
                        tempfile.mkdtemp(prefix="alloto-overlay-unused-"),
                        "--output",
                        tempfile.mktemp(prefix="alloto-overlay-manifest-"),
                    ]
                )

    def test_static_contract_requires_the_hosted_guard(self) -> None:
        source = (NATIVE_DIR / "build_overlay_pair.py").read_text(encoding="utf-8")
        self.assertIn("trial.hosted_runner_errors()", source)
        self.assertIn("overlay.dispatch_binding_errors(", source)
        self.assertIn('"--reviewed-sha"', source)
        self.assertIn('"reviewed_sha": reviewed_sha', source)
        self.assertIn("plugin_digest_lines", source)
        self.assertIn('"--github-summary"', source)
        self.assertLess(
            source.index("runner_errors = trial.hosted_runner_errors()"),
            source.index("old = build_side(repo"),
        )


if __name__ == "__main__":
    unittest.main()
