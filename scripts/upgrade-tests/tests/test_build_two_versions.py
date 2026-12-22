from __future__ import annotations

import copy
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import build_two_versions as builder  # noqa: E402
import upgrade_matrix as um  # noqa: E402


class VersionPatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)

    def _repo(self, *, with_workspace_version: bool = True, lock_has_local: bool = True) -> Path:
        repo = self.base / "repo"
        (repo / "packaging" / "macos").mkdir(parents=True)
        (repo / "packaging" / "windows").mkdir(parents=True)
        version_section = '[workspace.package]\nversion = "0.1.0"\nedition = "2024"\n'
        (repo / "Cargo.toml").write_text(
            "[workspace]\nresolver = \"2\"\n\n" + (version_section if with_workspace_version else ""),
            encoding="utf-8",
        )
        local_block = (
            '[[package]]\nname = "alloto-core"\nversion = "0.1.0"\ndependencies = []\n\n'
            '[[package]]\nname = "alloto-desktop"\nversion = "0.1.0"\n\n'
        )
        registry_block = (
            '[[package]]\nname = "serde"\nversion = "0.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "00"\n\n'
            '[[package]]\nname = "other-local"\nversion = "0.0.0"\n'
        )
        (repo / "Cargo.lock").write_text(
            "version = 4\n\n" + (local_block if lock_has_local else "") + registry_block,
            encoding="utf-8",
        )
        for name in ("macos", "windows"):
            (repo / "packaging" / name / "Packager.toml").write_text(
                'productName = "Alloto"\nversion = "0.1.0"\nidentifier = "ai.alloto.desktop"\n',
                encoding="utf-8",
            )
        return repo

    def test_patch_updates_workspace_lock_and_packaging_only(self) -> None:
        repo = self._repo()
        builder.patch_versions(repo, "0.1.1")
        cargo = (repo / "Cargo.toml").read_text(encoding="utf-8")
        lock = (repo / "Cargo.lock").read_text(encoding="utf-8")
        self.assertIn('[workspace.package]\nversion = "0.1.1"', cargo)
        self.assertIn('name = "alloto-core"\nversion = "0.1.1"', lock)
        self.assertIn('name = "alloto-desktop"\nversion = "0.1.1"', lock)
        self.assertIn('name = "serde"\nversion = "0.1.0"', lock)
        self.assertIn('name = "other-local"\nversion = "0.0.0"', lock)
        for name in ("macos", "windows"):
            self.assertIn('version = "0.1.1"', (repo / "packaging" / name / "Packager.toml").read_text())
        # Applying the same injection again is idempotent.
        builder.patch_versions(repo, "0.1.1")
        self.assertIn('[workspace.package]\nversion = "0.1.1"', (repo / "Cargo.toml").read_text(encoding="utf-8"))

    def test_missing_workspace_version_is_rejected(self) -> None:
        repo = self._repo(with_workspace_version=False)
        with self.assertRaises(um.HarnessError):
            builder.patch_versions(repo, "0.1.1")

    def test_missing_local_lock_package_is_rejected(self) -> None:
        repo = self._repo(lock_has_local=False)
        with self.assertRaises(um.HarnessError):
            builder.patch_versions(repo, "0.1.1")

    def test_only_workspace_versioned_members_are_stamped(self) -> None:
        repo = self._repo()
        (repo / "crates" / "follows").mkdir(parents=True)
        (repo / "crates" / "independent").mkdir(parents=True)
        (repo / "crates" / "follows" / "Cargo.toml").write_text(
            '[package]\nname = "follows"\nversion.workspace = true\n', encoding="utf-8"
        )
        (repo / "crates" / "independent" / "Cargo.toml").write_text(
            '[package]\nname = "independent"\nversion = "0.1.0"\n', encoding="utf-8"
        )
        (repo / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/follows", "crates/independent"]\n\n'
            '[workspace.package]\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )
        lock = (repo / "Cargo.lock").read_text(encoding="utf-8")
        lock += '[[package]]\nname = "follows"\nversion = "0.1.0"\n\n'
        lock += '[[package]]\nname = "independent"\nversion = "0.1.0"\n\n'
        (repo / "Cargo.lock").write_text(lock, encoding="utf-8")

        builder.patch_versions(repo, "0.1.1")
        patched = (repo / "Cargo.lock").read_text(encoding="utf-8")
        self.assertIn('name = "follows"\nversion = "0.1.1"', patched)
        self.assertIn('name = "independent"\nversion = "0.1.0"', patched)
        # Members that are not declared in this fixture are left alone too.
        self.assertIn('name = "alloto-core"\nversion = "0.1.0"', patched)


class SafeExtractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)

    def test_parent_traversal_is_rejected(self) -> None:
        tar_path = self.base / "evil.tar"
        info = tarfile.TarInfo("../evil.txt")
        data = b"nope"
        info.size = len(data)
        with tarfile.open(tar_path, "w") as archive:
            archive.addfile(info, io.BytesIO(data))
        destination = self.base / "dest"
        destination.mkdir()
        with self.assertRaises(um.HarnessError):
            builder.safe_extract(tar_path, destination)
        self.assertFalse((self.base / "evil.txt").exists())

    def test_symlink_member_is_rejected(self) -> None:
        tar_path = self.base / "link.tar"
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/tmp/elsewhere"
        with tarfile.open(tar_path, "w") as archive:
            archive.addfile(info)
        destination = self.base / "dest"
        destination.mkdir()
        with self.assertRaises(um.HarnessError):
            builder.safe_extract(tar_path, destination)
        self.assertFalse((destination / "link").exists())

    def test_regular_file_is_extracted_with_mode(self) -> None:
        tar_path = self.base / "ok.tar"
        info = tarfile.TarInfo("scripts/run.sh")
        data = b"#!/bin/sh\n"
        info.size = len(data)
        info.mode = 0o755
        with tarfile.open(tar_path, "w") as archive:
            archive.addfile(info, io.BytesIO(data))
        destination = self.base / "dest"
        destination.mkdir()
        builder.safe_extract(tar_path, destination)
        extracted = destination / "scripts" / "run.sh"
        self.assertEqual(extracted.read_bytes(), data)
        self.assertEqual(extracted.stat().st_mode & 0o777, 0o755)


class GuardTests(unittest.TestCase):
    def test_runner_target_matching(self) -> None:
        um.check_runner_target("macos-arm64", "Darwin", "arm64")
        um.check_runner_target("macos-x64", "Darwin", "x86_64")
        um.check_runner_target("windows-x64", "Windows", "AMD64")
        um.check_runner_target("windows-x64", "Windows", "x86_64")
        um.check_runner_target("windows-arm64", "Windows", "ARM64")
        for target, system, machine in (
            ("macos-arm64", "Darwin", "x86_64"),
            ("macos-arm64", "Windows", "ARM64"),
            ("windows-arm64", "Windows", "AMD64"),
            ("windows-x64", "Darwin", "x86_64"),
        ):
            with self.assertRaises(um.HarnessError):
                um.check_runner_target(target, system, machine)

    def test_hosted_guard_rejects_non_actions_self_hosted_and_pr_refs(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.ensure_hosted({})
        with self.assertRaises(um.HarnessError):
            um.ensure_hosted({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"})
        with self.assertRaises(um.HarnessError):
            um.ensure_hosted(
                {
                    "GITHUB_ACTIONS": "true",
                    "RUNNER_ENVIRONMENT": "github-hosted",
                    "GITHUB_HEAD_REF": "feature",
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                }
            )
        with self.assertRaises(um.HarnessError):
            um.ensure_hosted(
                {
                    "GITHUB_ACTIONS": "true",
                    "RUNNER_ENVIRONMENT": "github-hosted",
                    "GITHUB_EVENT_NAME": "pull_request",
                }
            )
        um.ensure_hosted(
            {
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
            }
        )


class BuildEvidenceValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)

    def _evidence(self) -> dict:
        return {
            "schema": 1,
            "kind": um.BUILD_EVIDENCE_KIND,
            "status": "built-not-installed",
            "target": "macos-arm64",
            "old": {
                "requested_ref": "a" * 64,
                "version": "0.1.0",
                "payload": "Alloto_0.1.0_aarch64.app.tar.gz",
                "payload_sha256": "1" * 64,
                "payload_bytes": 1,
            },
            "new": {
                "requested_ref": "b" * 64,
                "version": "0.1.1",
                "payload": "Alloto_0.1.1_aarch64.app.tar.gz",
                "payload_sha256": "2" * 64,
                "payload_bytes": 1,
            },
            "installed": False,
            "launched": False,
            "upgraded": False,
            "non_claims": ["not installed"],
        }

    def test_well_formed_build_evidence_is_accepted(self) -> None:
        self.assertEqual(um.validate_build_evidence(self._evidence(), self.matrix), [])

    def test_installed_or_identical_versions_are_rejected(self) -> None:
        evidence = self._evidence()
        evidence["installed"] = True
        evidence["new"]["version"] = "0.1.0"
        errors = um.validate_build_evidence(evidence, self.matrix)
        self.assertTrue(any("installed must be false" in error for error in errors), errors)
        self.assertTrue(any("versions must differ" in error for error in errors), errors)

    def test_payload_name_must_match_target_and_version(self) -> None:
        evidence = self._evidence()
        evidence["new"]["payload"] = "wrong.exe"
        errors = um.validate_build_evidence(evidence, self.matrix)
        self.assertTrue(any("payload must be" in error for error in errors), errors)


class BuildSideEvidenceValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)

    def _side(self, side: str) -> dict:
        version = self.matrix[side]["version"]
        requested_ref = self.matrix["old"]["ref"] if side == "old" else "b" * 64
        return {
            "schema": 1,
            "kind": um.BUILD_SIDE_EVIDENCE_KIND,
            "status": "built-not-installed",
            "target": "macos-arm64",
            "side": side,
            "requested_ref": requested_ref,
            "version": version,
            "payload": um.payload_name("macos-arm64", version),
            "payload_sha256": "1" * 64,
            "payload_bytes": 1,
            "installed": False,
            "launched": False,
            "upgraded": False,
            "non_claims": ["not installed"],
        }

    def test_each_side_evidence_is_accepted(self) -> None:
        self.assertEqual(um.validate_build_side_evidence(self._side("old"), self.matrix), [])
        self.assertEqual(um.validate_build_side_evidence(self._side("new"), self.matrix), [])

    def test_wrong_side_version_is_rejected(self) -> None:
        side = self._side("new")
        side["version"] = self.matrix["old"]["version"]
        side["payload"] = um.payload_name("macos-arm64", side["version"])
        errors = um.validate_build_side_evidence(side, self.matrix)
        self.assertTrue(any("expected matrix.new.version" in error for error in errors), errors)


class FakeBuildFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.repo = self.base / "fake-repo"
        self.repo.mkdir()
        (self.repo / "packaging" / "macos").mkdir(parents=True)
        (self.repo / "packaging" / "windows").mkdir(parents=True)
        (self.repo / "scripts" / "release").mkdir(parents=True)
        (self.repo / "Cargo.toml").write_text(
            '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )
        (self.repo / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "alloto-core"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        for name in ("macos", "windows"):
            (self.repo / "packaging" / name / "Packager.toml").write_text(
                'productName = "Alloto"\nversion = "0.1.0"\n', encoding="utf-8"
            )
        (self.repo / "scripts" / "release" / "package-macos.sh").write_text(
            """#!/usr/bin/env bash
set -euo pipefail
version=$(sed -nE 's/^version = "([^"]+)"$/\\1/p' packaging/macos/Packager.toml | head -1)
out="target/packager/macos-test/out"
mkdir -p "$out/Alloto.app/Contents"
printf 'payload-%s' "$version" >"$out/Alloto_${version}_aarch64.app.tar.gz"
cat >"$out/Alloto.app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>${version}</string></dict></plist>
PLIST
""",
            encoding="utf-8",
        )
        os.chmod(self.repo / "scripts" / "release" / "package-macos.sh", 0o755)
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "test(upgrade): old snapshot",
            ],
            cwd=self.repo,
            check=True,
        )
        self.old_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.repo, text=True).strip()
        (self.repo / "VERSION-NOTE").write_text("new candidate\n", encoding="utf-8")
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "test(upgrade): new snapshot",
            ],
            cwd=self.repo,
            check=True,
        )
        self.matrix = {
            "old": {"ref": self.old_sha, "version": "0.1.0"},
            "new": {"ref": "HEAD", "version": "0.1.1"},
        }

    def test_fake_build_sides_pair_into_built_not_installed_evidence(self) -> None:
        old_root = um.check_root(self.base / "alloto-upgrade-v-fake-old", local=True, create=True)
        new_root = um.check_root(self.base / "alloto-upgrade-v-fake-new", local=True, create=True)
        with mock.patch.object(builder.um, "ensure_hosted"), mock.patch.object(builder.um, "check_runner_target"):
            old = builder.build_side(self.matrix, "macos-arm64", "old", old_root, None, repo=self.repo)
            new = builder.build_side(self.matrix, "macos-arm64", "new", new_root, None, repo=self.repo)
        self.assertEqual(old["side"], "old")
        self.assertEqual(new["side"], "new")
        self.assertEqual(old["version"], "0.1.0")
        self.assertEqual(new["version"], "0.1.1")
        self.assertEqual(old["app_version_witness"], "CFBundleShortVersionString=0.1.0")
        self.assertEqual(new["app_version_witness"], "CFBundleShortVersionString=0.1.1")
        self.assertNotEqual(old["payload_sha256"], new["payload_sha256"])
        for side in (old, new):
            self.assertFalse(side["installed"])
            self.assertFalse(side["launched"])
            self.assertFalse(side["upgraded"])
            self.assertEqual(um.validate_build_side_evidence(side, self.matrix), [])
        paired = builder.pair_build_evidence(old, new, self.matrix, "macos-arm64")
        self.assertEqual(paired["status"], "built-not-installed")
        self.assertEqual(um.validate_build_evidence(paired, self.matrix), [])
        old_evidence = um.load_json(old_root / "build-evidence-macos-arm64-old.json")
        self.assertEqual(um.validate_build_side_evidence(old_evidence, self.matrix), [])


class BuildEnvTests(unittest.TestCase):
    def test_app_home_is_isolated_but_toolchain_homes_are_preserved(self) -> None:
        base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, base, True)
        original_home = base / "original-home"
        with mock.patch.dict(
            os.environ,
            {"HOME": str(original_home), "PATH": os.environ.get("PATH", "")},
            clear=True,
        ):
            env = builder._build_env(base / "work")
        self.assertEqual(env["HOME"], str(base / "work" / "home"))
        self.assertEqual(env["RUSTUP_HOME"], str(original_home / ".rustup"))
        self.assertEqual(env["CARGO_HOME"], str(original_home / ".cargo"))
        self.assertNotIn("CARGO_PACKAGER_SIGN_PRIVATE_KEY", env)
        self.assertNotIn("CARGO_BUILD_TARGET", env)


class PlanAndScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)

    def test_plan_only_writes_planned_not_built(self) -> None:
        root = um.check_root(self.base / "alloto-upgrade-v-plan", local=True, create=True)
        plan = builder.build_plan_only(self.matrix, "macos-arm64", root, None)
        self.assertEqual(plan["status"], "planned-not-built")
        self.assertTrue((root / "build-plan.json").is_file())
        self.assertFalse((root / "workspace").exists())

    def test_builder_source_never_installs_or_launches(self) -> None:
        source = (HERE.parent / "build_two_versions.py").read_text(encoding="utf-8")
        for forbidden in ("hdiutil", "screencapture", "Start-Process", "/Applications"):
            self.assertNotIn(forbidden, source)
        self.assertIn("package-macos.sh", source)
        self.assertIn("package-windows.ps1", source)

    def test_build_plan_is_not_mutated_by_recording(self) -> None:
        before = copy.deepcopy(self.matrix)
        evidence = self.base / "evidence.json"
        um.record(
            self.matrix,
            evidence,
            target="macos-x64",
            mode="manual-overlay",
            check="settings",
            status="blocked",
            reason="no overlay helper",
        )
        self.assertEqual(self.matrix, before)


if __name__ == "__main__":
    unittest.main()
