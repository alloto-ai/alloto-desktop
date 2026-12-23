"""Offline tests for the GitHub-hosted macOS ARM64 signed-trial adapter.

Nothing here runs on a GitHub runner, mounts a DMG, launches an application, or
reads a user profile. Marker and scratch proofs are pure environment checks; the
probe test replaces ``sw_vers``/``launchctl``/disk usage with fakes; and the
phase tests reuse the base driver's fake-operation seams.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[4]
DRIVER = REPO_ROOT / "scripts" / "release" / "upgrade" / "macos_hosted_signed_trial.py"


def load_module():
    spec = importlib.util.spec_from_file_location(
        "alloto_macos_hosted_signed_trial", DRIVER
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_module()


def make_workspace(case: unittest.TestCase) -> Path:
    workspace = Path(tempfile.mkdtemp(prefix="alloto-hosted-trial-"))
    case.addCleanup(shutil.rmtree, workspace, True)
    return workspace


def stage_file(workspace: Path, payload: bytes = b"fake staged dmg\n",
               name: str = "staged.dmg") -> Path:
    path = workspace / name
    path.write_bytes(payload)
    os.chmod(path, 0o600)
    return path


def hosted_environ(runner_temp: Path, source: Path, **overrides) -> dict:
    environ = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
        "RUNNER_ARCH": "ARM64",
        "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
        "GITHUB_RUN_ID": "9876543210",
        "GITHUB_RUN_ATTEMPT": "2",
        "GITHUB_JOB": "hosted-arm64-apply",
        "GITHUB_WORKFLOW": "desktop-hosted-arm64-acceptance",
        "RUNNER_NAME": "GitHub Actions 7",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_WORKSPACE": str(source),
    }
    for name, value in overrides.items():
        if value is None:
            environ.pop(name, None)
        else:
            environ[name] = value
    return environ


class HostMarkerTests(unittest.TestCase):
    def setUp(self):
        base = make_workspace(self)
        self.runner_temp = base / "work" / "_temp"
        self.source = base / "work" / "alloto-desktop" / "alloto-desktop"
        self.runner_temp.mkdir(parents=True)
        self.source.mkdir(parents=True)

    def test_all_positive_hosted_markers_are_proven(self):
        record = MODULE.hosted_marker_proof(
            hosted_environ(self.runner_temp, self.source)
        )
        self.assertEqual(record["kind"], "github-hosted")
        self.assertEqual(record["repository"], "alloto-ai/alloto-desktop")
        self.assertEqual(record["run_id"], "9876543210")
        self.assertEqual(record["run_attempt"], "2")
        self.assertEqual(record["job"], "hosted-arm64-apply")
        self.assertEqual(record["runner_arch"], "ARM64")
        self.assertEqual(record["native_arch"], "arm64")
        self.assertEqual(record["macho_arch"], "arm64")
        self.assertEqual(record["artifact_arch"], "aarch64")
        self.assertIn("RUNNER_ENVIRONMENT=github-hosted", record["proof"])

    def test_the_intel_runner_names_normalize_to_the_same_slice(self):
        record = MODULE.hosted_marker_proof(
            hosted_environ(self.runner_temp, self.source, RUNNER_ARCH="X64")
        )
        self.assertEqual(record["runner_arch"], "X64")
        self.assertEqual(record["native_arch"], "x86_64")
        self.assertEqual(record["macho_arch"], "x86_64")
        self.assertEqual(record["artifact_arch"], "x64")

    def test_each_marker_must_be_present_and_exact(self):
        environ = hosted_environ(self.runner_temp, self.source)
        cases = {
            "GITHUB_ACTIONS": None,
            "RUNNER_ENVIRONMENT": "self-hosted",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "POWERPC",
            "GITHUB_REPOSITORY": "someone/else",
            "GITHUB_RUN_ID": "not-a-run",
            "GITHUB_RUN_ATTEMPT": "",
            "GITHUB_JOB": "bad job name",
            "RUNNER_TEMP": "relative/temp",
            "GITHUB_WORKSPACE": "relative/source",
        }
        for name, value in cases.items():
            with self.subTest(marker=name):
                candidate = dict(environ)
                if value is None:
                    candidate.pop(name, None)
                else:
                    candidate[name] = value
                with self.assertRaises(MODULE.DriverError) as raised:
                    MODULE.hosted_marker_proof(candidate)
                self.assertIn(name, str(raised.exception))

    def test_the_tart_guest_marker_is_refused(self):
        environ = hosted_environ(self.runner_temp, self.source, TART_CI="1")
        with self.assertRaises(MODULE.DriverError) as raised:
            MODULE.hosted_marker_proof(environ)
        self.assertIn("TART_CI", str(raised.exception))
        # A non-Tart value of the same variable is not a marker and is ignored.
        environ["TART_CI"] = "0"
        self.assertEqual(
            MODULE.hosted_marker_proof(environ)["kind"], "github-hosted"
        )

    def test_a_local_shell_without_hosted_markers_is_refused(self):
        self.assertRaises(
            MODULE.DriverError,
            MODULE.hosted_marker_proof,
            {"TART_CI": "0", "GITHUB_ACTIONS": "false"},
        )
        self.assertRaises(MODULE.DriverError, MODULE.hosted_marker_proof, {})


class ScratchContainmentTests(unittest.TestCase):
    def setUp(self):
        base = make_workspace(self)
        self.runner_temp = base / "work" / "_temp"
        self.source = base / "work" / "alloto-desktop" / "alloto-desktop"
        self.runner_temp.mkdir(parents=True)
        self.source.mkdir(parents=True)

    def scratch(self, workspace: Path) -> dict:
        return MODULE.hosted_scratch_proof(
            workspace, hosted_environ(self.runner_temp, self.source)
        )

    def test_two_distinct_lanes_inside_runner_temp_are_accepted(self):
        success = self.runner_temp / "lane-success" / "workspace"
        failure = self.runner_temp / "lane-failure" / "workspace"
        for lane in (success, failure):
            lane.mkdir(parents=True)
        first = self.scratch(success)
        second = self.scratch(failure)
        self.assertEqual(first["runner_temp"], str(self.runner_temp.resolve()))
        self.assertEqual(first["source"], str(self.source.resolve()))
        self.assertNotEqual(first["workspace"], second["workspace"])

    def test_runner_temp_itself_an_outsider_and_source_scratch_are_refused(self):
        outsider = self.runner_temp.parent / "elsewhere"
        inside_source = self.source / "lane"
        for label, workspace in (
            ("runner-temp", self.runner_temp),
            ("outsider", outsider),
            ("source", self.source),
            ("inside-source", inside_source),
        ):
            with self.subTest(label=label):
                # The path relationship is purely lexical here; no directory
                # needs to exist so a refusal cannot be avoided by a missing one.
                with self.assertRaises(MODULE.DriverError):
                    self.scratch(workspace)


class LocalProofTests(unittest.TestCase):
    def proof(self, **overrides):
        values = {
            "machine": "arm64",
            "os_version": "15.1",
            "os_build": "24B83",
            "gui_available": True,
            "free_bytes": 20 * 1024 * 1024 * 1024,
        }
        values.update(overrides)
        return MODULE.hosted_local_proof(**values)

    def test_arm64_gui_and_free_space_are_proven(self):
        record = self.proof()
        self.assertEqual(record["arch"], "arm64")
        self.assertEqual(record["macho_arch"], "arm64")
        self.assertEqual(record["artifact_arch"], "aarch64")
        self.assertEqual(record["os"], "15.1")
        self.assertTrue(record["gui_session"])

    def test_intel_and_matching_expected_machine_are_proven(self):
        record = self.proof(machine="x86_64", expected_machine="x86_64")
        self.assertEqual(record["arch"], "x86_64")
        self.assertEqual(record["macho_arch"], "x86_64")
        self.assertEqual(record["artifact_arch"], "x64")

    def test_wrong_arch_old_os_no_gui_or_low_space_is_refused(self):
        cases = (
            {"machine": "powerpc"},
            {"machine": "x86_64", "expected_machine": "arm64"},
            {"os_version": "11.7.10"},
            {"os_version": "unknown"},
            {"gui_available": False},
            {"free_bytes": MODULE.SIGNED.MIN_FREE_BYTES - 1},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(MODULE.DriverError):
                    self.proof(**overrides)


class HostedRunnerProbeTests(unittest.TestCase):
    def setUp(self):
        base = make_workspace(self)
        self.runner_temp = base / "work" / "_temp"
        self.source = base / "work" / "alloto-desktop" / "alloto-desktop"
        self.workspace = self.runner_temp / "lane-success"
        for path in (self.workspace, self.source):
            path.mkdir(parents=True)
        self.environ = hosted_environ(self.runner_temp, self.source)

    def probes(self, *, gui_returncode: int = 0, machine: str = "arm64",
               free: int = 20 * 1024 * 1024 * 1024):
        def must(command, **_kwargs):
            if command == ["sw_vers", "-productVersion"]:
                return types.SimpleNamespace(stdout="15.1\n")
            if command == ["sw_vers", "-buildVersion"]:
                return types.SimpleNamespace(stdout="24B83\n")
            if command == ["stat", "-f", "%Su", "/dev/console"]:
                return types.SimpleNamespace(stdout="runner\n")
            raise AssertionError(f"unexpected command: {command}")

        def result(command, **_kwargs):
            self.assertEqual(command[:2], ["launchctl", "print"])
            return types.SimpleNamespace(returncode=gui_returncode, stdout="", stderr="")

        return [
            mock.patch.object(MODULE.SIGNED.HELPERS, "must", side_effect=must),
            mock.patch.object(MODULE.SIGNED.HELPERS, "result", side_effect=result),
            mock.patch.object(MODULE.platform, "machine", return_value=machine),
            mock.patch.object(MODULE.shutil, "disk_usage",
                              return_value=types.SimpleNamespace(free=free)),
        ]

    def test_hosted_runner_record_combines_markers_scratch_and_probes(self):
        patches = self.probes()
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        record = MODULE.verify_hosted_runner(self.workspace, self.environ)
        self.assertEqual(record["kind"], "github-hosted")
        self.assertEqual(record["run_id"], "9876543210")
        self.assertEqual(record["workspace"], str(self.workspace.resolve()))
        self.assertEqual(record["os"], "15.1")
        self.assertEqual(record["console_user"], "runner")
        self.assertTrue(record["gui_session"])
        self.assertIn("RUNNER_TEMP", record["proof"])

    def test_no_gui_session_or_wrong_arch_is_refused(self):
        for label, probes in (
            ("gui", self.probes(gui_returncode=1)),
            ("arch", self.probes(machine="x86_64")),
        ):
            with self.subTest(label=label):
                for patch in probes:
                    patch.start()
                try:
                    with self.assertRaises(MODULE.DriverError):
                        MODULE.verify_hosted_runner(self.workspace, self.environ)
                finally:
                    for patch in probes:
                        patch.stop()

    def test_missing_runner_temp_is_refused_before_any_probe(self):
        missing = self.runner_temp / "missing"
        environ = hosted_environ(missing, self.source)
        with mock.patch.object(MODULE.SIGNED.HELPERS, "must") as must:
            with self.assertRaises(MODULE.DriverError):
                MODULE.verify_hosted_runner(missing / "lane", environ)
        must.assert_not_called()


class ContractTests(unittest.TestCase):
    def arguments(self, workspace: Path, staged: Path, **overrides) -> list[str]:
        values = {
            "--phase": "apply",
            "--staged-dmg": str(staged),
            "--staged-sha256": hashlib.sha256(staged.read_bytes()).hexdigest(),
            "--staged-size": str(staged.stat().st_size),
            "--workspace": str(workspace),
            "--expected-version": "0.1.72",
        }
        values.update(overrides)
        argv: list[str] = []
        for name, value in values.items():
            if value is True:
                argv.append(name)
            elif value is not None:
                argv.extend([name, str(value)])
        return argv

    def test_base_driver_is_loaded_read_only_without_bytecode(self):
        directory = make_workspace(self)
        helper = directory / "base_driver.py"
        helper.write_text("VALUE = 42\n", encoding="utf-8")
        before = sorted(entry.name for entry in directory.iterdir())
        loaded = MODULE.load_base_driver(helper)
        self.assertEqual(loaded.VALUE, 42)
        self.assertFalse((directory / "__pycache__").exists())
        self.assertEqual(sorted(entry.name for entry in directory.iterdir()), before)

    def test_cli_keeps_the_base_arguments_and_exactly_one_staged_input(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        args = MODULE.SIGNED.parse_args(self.arguments(workspace, staged))
        self.assertEqual(args.phase, "apply")
        self.assertEqual(args.expected_version, "0.1.72")
        self.assertEqual(args.staged_size, staged.stat().st_size)
        both = MODULE.SIGNED.parse_args(
            self.arguments(workspace, staged, **{"--staged-archive": str(staged)})
        )
        with self.assertRaises(MODULE.DriverError):
            MODULE.HostedTrial(both)

    def test_common_evidence_is_labelled_hosted_and_has_no_tart_guest(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        trial = MODULE.HostedTrial(
            MODULE.SIGNED.parse_args(self.arguments(workspace, staged,
                                                    **{"--phase": "bootstrap"}))
        )
        trial.guest = {"kind": "github-hosted", "run_id": "1"}
        result = trial.common("bootstrap", "ready", "0.1.0", "a" * 64, {"pid": 7})
        self.assertEqual(result["kind"], MODULE.KIND)
        self.assertNotIn("guest", result)
        self.assertEqual(result["host"], {"kind": "github-hosted", "run_id": "1"})

    def test_verify_guest_attaches_the_local_apfs_volume_proof(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        trial = MODULE.HostedTrial(
            MODULE.SIGNED.parse_args(self.arguments(workspace, staged,
                                                    **{"--phase": "bootstrap"}))
        )
        host = {"kind": "github-hosted", "run_id": "1", "job": "j",
                "arch": "arm64", "proof": "markers"}
        volume = {
            "root": {"FilesystemType": "apfs", "MountPoint": "/",
                     "DeviceIdentifier": "disk3s1s1",
                     "APFSContainerReference": "disk3"},
            "workspace": {"FilesystemType": "apfs", "MountPoint": "/System/Volumes/Data",
                          "DeviceIdentifier": "disk3s5",
                          "APFSContainerReference": "disk3"},
        }
        with mock.patch.object(MODULE, "verify_hosted_runner", return_value=host) as check:
            with mock.patch.object(MODULE.SIGNED.MacSignedTrial,
                                   "prove_workspace_volume", return_value=volume):
                trial.verify_guest()
        check.assert_called_once_with(trial.workspace)
        self.assertEqual(trial.guest["workspace_volume"]["apfs_container"], "disk3")
        self.assertIn("APFS container of /", trial.guest["proof"])
        self.assertTrue(trial.lines)


class RetentionSeedTests(unittest.TestCase):
    def home(self) -> Path:
        root = make_workspace(self).resolve()
        home = root / "home"
        (home / "Library" / "Application Support").mkdir(parents=True)
        os.chmod(home, 0o700)
        return home

    def seed(self, home: Path) -> dict:
        return MODULE.seed_native_preferences(home)

    def test_the_seed_is_the_pinned_v1_record_at_the_approved_path(self):
        home = self.home()
        record = self.seed(home)
        path = home / "Library" / "Application Support" / "Alloto" / "desktop" / "preferences"
        self.assertEqual(record["path"], str(path))
        self.assertEqual(record["values"], MODULE.RETENTION_VALUES)
        self.assertEqual(record["file_mode"], "0600")
        self.assertEqual(record["sha256"],
                         hashlib.sha256(MODULE.RETENTION_SEED).hexdigest())
        self.assertTrue(record["root_absent_before"])
        self.assertEqual(
            [entry["mode"] for entry in record["dir_chain"][-2:]],
            ["0700", "0700"],
        )
        self.assertEqual(
            [entry["path"] for entry in record["created_identity"]],
            ["Alloto", "desktop", MODULE.PREFERENCES_FILE],
        )
        self.assertEqual(record["identity"]["inode"], path.stat().st_ino)
        self.assertEqual(record["root"]["inode"],
                         (home / "Library" / "Application Support" / "Alloto").stat().st_ino)
        info = path.stat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(path.read_bytes(), MODULE.RETENTION_SEED)
        self.assertFalse((home / "Library" / "Application Support" / "Alloto"
                          / "desktop" / MODULE.PREFERENCES_LOCK).exists())

    def test_the_alloto_root_must_be_absent_and_a_foreign_tree_is_untouched(self):
        home = self.home()
        alloto = home / "Library" / "Application Support" / "Alloto"
        alloto.mkdir()
        (alloto / "keep").write_text("foreign\n", encoding="utf-8")
        with self.assertRaises(MODULE.DriverError):
            self.seed(home)
        self.assertEqual((alloto / "keep").read_text(encoding="utf-8"), "foreign\n")

    def test_an_occupied_empty_or_byte_identical_profile_is_never_cleaned(self):
        for label, populate in (
            ("empty-root", lambda alloto: None),
            ("identical-record", lambda alloto: self.populate_identical(alloto)),
        ):
            with self.subTest(label=label):
                home = self.home()
                alloto = home / "Library" / "Application Support" / "Alloto"
                alloto.mkdir()
                populate(alloto)
                before = self.tree_witness(alloto)
                with self.assertRaises(MODULE.DriverError):
                    self.seed(home)
                self.assertTrue(alloto.is_dir(), "the occupied root must survive")
                self.assertEqual(self.tree_witness(alloto), before)

    def test_a_preferences_collision_preserves_the_existing_inode(self):
        home = self.home()
        path = MODULE.preferences_path(home)
        open_file = os.open
        foreign_inode = None

        def occupied(name, flags, mode=0o777, *, dir_fd=None):
            nonlocal foreign_inode
            if flags & os.O_CREAT and dir_fd is not None:
                self.populate_identical(path.parent.parent)
                foreign_inode = path.stat().st_ino
            return open_file(name, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(os, "open", side_effect=occupied):
            with self.assertRaises(MODULE.DriverError):
                self.seed(home)
        self.assertIsNotNone(foreign_inode)
        self.assertEqual(path.stat().st_ino, foreign_inode)
        self.assertEqual(path.read_bytes(), MODULE.RETENTION_SEED)

    def test_a_failed_seed_sync_rolls_back_even_a_partial_write(self):
        for target in ("file", "directory"):
            with self.subTest(target=target):
                home = self.home()
                path = MODULE.preferences_path(home)
                sync = os.fsync

                def failed_sync(fd):
                    info = os.fstat(fd)
                    if target == "file" and stat.S_ISREG(info.st_mode):
                        os.ftruncate(fd, 1)
                        raise OSError("seed sync failed")
                    if target == "directory" and path.parent.is_dir() and (
                        info.st_ino == path.parent.stat().st_ino
                    ):
                        raise OSError("seed sync failed")
                    sync(fd)

                with mock.patch.object(os, "fsync", side_effect=failed_sync):
                    with self.assertRaisesRegex(OSError, "seed sync failed"):
                        self.seed(home)
                self.assertFalse(path.parent.parent.exists())

    def test_readback_refuses_a_replaced_preferences_inode(self):
        home = self.home()
        path = MODULE.preferences_path(home)
        sync = os.fsync
        replacement = home / "replacement"
        replacement.write_bytes(MODULE.RETENTION_SEED)
        replacement.chmod(0o600)
        foreign_inode = replacement.stat().st_ino

        def sync_with_replacement(fd):
            if replacement.exists() and path.exists() and (
                os.fstat(fd).st_ino == path.parent.stat().st_ino
            ):
                os.replace(replacement, path)
            sync(fd)

        with mock.patch.object(os, "fsync", side_effect=sync_with_replacement):
            with self.assertRaises(MODULE.DriverError):
                self.seed(home)
        self.assertEqual(path.stat().st_ino, foreign_inode)

    def populate_identical(self, alloto: Path) -> None:
        desktop = alloto / "desktop"
        desktop.mkdir(mode=0o700, exist_ok=True)
        path = desktop / MODULE.PREFERENCES_FILE
        path.write_bytes(MODULE.RETENTION_SEED)
        os.chmod(path, 0o600)

    def tree_witness(self, root: Path) -> dict:
        witness = {}
        for current, dirs, files in os.walk(root):
            for name in sorted(dirs + files):
                path = Path(current) / name
                info = path.lstat()
                witness[str(path.relative_to(root))] = (
                    info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns
                )
        return witness

    def test_a_second_lane_can_seed_independently_after_own_cleanup(self):
        home = self.home()
        first = self.seed(home)
        record = MODULE.cleanup_native_preferences(home, first["sha256"])
        self.assertTrue(record["paths_absent_after"])
        self.assertFalse((home / "Library" / "Application Support" / "Alloto").exists())
        second = self.seed(home)
        self.assertEqual(second["sha256"], first["sha256"])
        self.assertEqual(second["values"], first["values"])

    def seed_with_checkpoint(self, home: Path) -> tuple[dict, Path]:
        workspace = Path(make_workspace(self)).resolve()
        record = self.seed(home)
        payload = MODULE.checkpoint_record(
            home, workspace, "bootstrap", "old-bootstrap", record
        )
        MODULE.write_retention_checkpoint(workspace, payload)
        return record, workspace

    def test_the_next_phase_loads_the_same_record_without_rewriting_it(self):
        home = self.home()
        seeded, workspace = self.seed_with_checkpoint(home)
        loaded = MODULE.load_native_preferences(home, workspace)
        self.assertEqual(loaded["sha256"], seeded["sha256"])
        self.assertEqual(loaded["values"], MODULE.RETENTION_VALUES)
        self.assertEqual(loaded["file_mode"], "0600")
        self.assertFalse(loaded["root_absent_before"])
        self.assertEqual(loaded["identity"], seeded["identity"])
        self.assertEqual(loaded["root"], seeded["root"])
        self.assertEqual(loaded["desktop"], seeded["desktop"])
        self.assertEqual(
            loaded["checkpoint"], str(MODULE.retention_checkpoint_path(workspace))
        )
        path = home / "Library" / "Application Support" / "Alloto" / "desktop" / "preferences"
        self.assertEqual(path.read_bytes(), MODULE.RETENTION_SEED)
        MODULE.cleanup_native_preferences(home, seeded["sha256"], ownership=seeded)
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_native_preferences(home, workspace)

    def test_a_missing_or_unknown_checkpoint_is_refused_without_adopting(self):
        home = self.home()
        seeded = self.seed(home)
        empty = Path(make_workspace(self)).resolve()
        with self.assertRaises(MODULE.DriverError) as missing:
            MODULE.load_native_preferences(home, empty)
        self.assertIn(MODULE.RETENTION_CHECKPOINT, str(missing.exception))
        foreign = Path(make_workspace(self)).resolve()
        payload = MODULE.checkpoint_record(
            home, foreign, "bootstrap", "old-bootstrap", seeded
        )
        payload["workspace"] = "/somewhere/else"
        MODULE.write_retention_checkpoint(foreign, payload)
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_native_preferences(home, foreign)

    def test_reuse_and_cleanup_refuse_a_replaced_file_identity(self):
        home = self.home()
        seeded, workspace = self.seed_with_checkpoint(home)
        path = home / "Library" / "Application Support" / "Alloto" / "desktop" / "preferences"
        replacement = path.parent / "replacement"
        replacement.write_bytes(MODULE.RETENTION_SEED)
        os.chmod(replacement, 0o600)
        os.replace(replacement, path)
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_native_preferences(home, workspace)
        with self.assertRaises(MODULE.DriverError):
            MODULE.cleanup_native_preferences(
                home, seeded["sha256"], ownership=seeded
            )
        self.assertEqual(path.read_bytes(), MODULE.RETENTION_SEED)

    def test_a_no_write_relaunch_must_keep_the_exact_file_identity(self):
        home = self.home()
        seeded = self.seed(home)
        rechecked = MODULE.recheck_native_preferences(
            home, seeded["sha256"], seeded["identity"]
        )
        self.assertEqual(rechecked["identity"], seeded["identity"])
        path = home / "Library" / "Application Support" / "Alloto" / "desktop" / "preferences"
        replacement = path.parent / "replacement"
        replacement.write_bytes(MODULE.RETENTION_SEED)
        os.chmod(replacement, 0o600)
        os.replace(replacement, path)
        with self.assertRaises(MODULE.DriverError):
            MODULE.recheck_native_preferences(
                home, seeded["sha256"], seeded["identity"]
            )

    def test_reuse_refuses_an_extra_entry_in_the_seeded_desktop(self):
        home = self.home()
        seeded, workspace = self.seed_with_checkpoint(home)
        desktop = home / "Library" / "Application Support" / "Alloto" / "desktop"
        (desktop / "unexpected").write_text("x", encoding="utf-8")
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_native_preferences(home, workspace)

    def test_cleanup_refuses_changed_bytes_permissions_and_extra_entries(self):
        for mutation in ("bytes", "mode", "extra"):
            with self.subTest(mutation=mutation):
                home = self.home()
                record = self.seed(home)
                path = home / "Library" / "Application Support" / "Alloto" / "desktop" / "preferences"
                if mutation == "bytes":
                    path.write_bytes(MODULE.RETENTION_SEED + b"auto_update = true\n")
                elif mutation == "mode":
                    path.chmod(0o644)
                else:
                    (path.parent / "unexpected").write_text("x", encoding="utf-8")
                with self.assertRaises(MODULE.DriverError):
                    MODULE.cleanup_native_preferences(home, record["sha256"])
                self.assertTrue(path.exists(), "refused cleanup must not delete evidence")

    def test_the_documented_sibling_lock_is_the_only_extra_entry_removed(self):
        home = self.home()
        record = self.seed(home)
        desktop = home / "Library" / "Application Support" / "Alloto" / "desktop"
        lock = desktop / MODULE.PREFERENCES_LOCK
        lock.write_bytes(b"")
        os.chmod(lock, 0o600)
        cleanup = MODULE.cleanup_native_preferences(home, record["sha256"])
        self.assertTrue(cleanup["paths_absent_after"])
        self.assertIn(MODULE.PREFERENCES_LOCK, cleanup["removed"])
        self.assertFalse((desktop / "preferences").exists())

    def test_symlinked_or_existing_roots_are_refused_before_any_write(self):
        home = self.home()
        alloto = home / "Library" / "Application Support" / "Alloto"
        target = home / "elsewhere"
        target.mkdir()
        alloto.symlink_to(target, target_is_directory=True)
        with self.assertRaises(MODULE.DriverError):
            self.seed(home)
        self.assertEqual(sorted(entry.name for entry in target.iterdir()), [])

    def test_the_seed_parser_refuses_any_non_pinned_record(self):
        MODULE.parse_retention_seed(MODULE.RETENTION_SEED)
        for payload in (
            MODULE.RETENTION_SEED.replace(b"chinese", b"english"),
            MODULE.RETENTION_SEED.replace(b"remember_key = false", b"remember_key = true"),
            MODULE.RETENTION_SEED.replace(b"target_scope = native", b"target_scope = wsl:x"),
            MODULE.RETENTION_SEED + b"keep_me = true\n",
            MODULE.RETENTION_SEED.replace(b"\n", b"\r\n"),
            b"version = 1\n",
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.parse_retention_seed(payload)

    def test_ocr_classification_is_exact_and_reports_missing_as_unproven(self):
        # The windows before and after the redesign.
        for title, action in zip(MODULE.CHINESE_TITLES, ("去新建", "获取密钥"), strict=True):
            with self.subTest(title=title):
                witness = MODULE.ocr_language_witness(
                    [{"text": title}, {"text": "继续"}, {"text": action}])
                self.assertEqual(witness["verdict"], "proven")
                self.assertEqual(witness["chinese"], [title, "继续", action])
        english = MODULE.ocr_language_witness([{"text": MODULE.ENGLISH_TITLE},
                                               {"text": "Continue"}])
        self.assertEqual(english["verdict"], "contradicted")
        self.assertIn(MODULE.ENGLISH_TITLE, english["english"])
        empty = MODULE.ocr_language_witness([])
        self.assertEqual(empty["verdict"], "unproven")
        other = MODULE.ocr_language_witness([{"text": "Preferences"}])
        self.assertEqual(other["verdict"], "unproven")
        substring = MODULE.ocr_language_witness([
            {"text": f"{MODULE.CHINESE_TITLE} extra"}
        ])
        self.assertEqual(substring["verdict"], "unproven")


class AccountHomeTests(unittest.TestCase):
    def test_the_inherited_home_must_be_the_literal_canonical_passwd_home(self):
        root = make_workspace(self).resolve()
        passwd_home = root / "passwd-home"
        other_home = root / "other-home"
        for path in (passwd_home, other_home):
            path.mkdir(mode=0o700)
        account = types.SimpleNamespace(pw_dir=str(passwd_home))
        with mock.patch.object(MODULE.pwd, "getpwuid", return_value=account):
            with mock.patch.dict(os.environ, {"HOME": str(passwd_home)}, clear=False):
                self.assertEqual(MODULE.resolve_account_home(), passwd_home)
            with mock.patch.dict(os.environ, {"HOME": str(other_home)}, clear=False):
                with self.assertRaises(MODULE.DriverError) as raised:
                    MODULE.resolve_account_home()
                self.assertIn("inherited HOME", str(raised.exception))
            with mock.patch.dict(os.environ, {"HOME": ""}, clear=False):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.resolve_account_home()

    def test_equivalent_home_spellings_and_symlink_aliases_are_refused(self):
        root = make_workspace(self).resolve()
        home = root / "account" / "home"
        home.mkdir(parents=True, mode=0o700)
        alias = root / "alias"
        alias.symlink_to(home.parent, target_is_directory=True)
        for passwd, inherited in (
            (str(home), str(alias / "home")),
            (str(home), str(home) + "/."),
            (str(home), str(home) + "/"),
            (str(alias / "home"), str(alias / "home")),
            (str(home) + "/", str(home)),
        ):
            with self.subTest(passwd=passwd, inherited=inherited), \
                    mock.patch.object(MODULE.pwd, "getpwuid",
                                      return_value=types.SimpleNamespace(pw_dir=passwd)), \
                    mock.patch.dict(os.environ, {"HOME": inherited}):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.resolve_account_home()


class RetentionContractTests(unittest.TestCase):
    def arguments(self, workspace: Path, staged: Path) -> list[str]:
        return [
            "--phase", "bootstrap",
            "--staged-dmg", str(staged),
            "--staged-sha256", hashlib.sha256(staged.read_bytes()).hexdigest(),
            "--staged-size", str(staged.stat().st_size),
            "--workspace", str(workspace),
            "--expected-version", "0.1.0",
        ]

    def test_the_retention_flag_is_opt_in_and_does_not_change_base_arguments(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        base = MODULE.parse_hosted_args(self.arguments(workspace, staged))
        self.assertFalse(base.retention_seed)
        self.assertEqual(base.phase, "bootstrap")
        retained = MODULE.parse_hosted_args(
            self.arguments(workspace, staged) + ["--retention-seed"]
        )
        self.assertTrue(retained.retention_seed)
        self.assertEqual(retained.expected_version, "0.1.0")

    def test_the_hosted_bundle_slice_follows_the_runner_architecture(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        args = MODULE.parse_hosted_args(
            self.arguments(workspace, staged) + ["--retention-seed"]
        )
        trial = MODULE.HostedTrial(args)
        trial.guest = {"macho_arch": "x86_64"}
        self.assertEqual(trial.expected_executable_architectures(), ["x86_64"])
        trial.guest = {"macho_arch": "arm64"}
        self.assertEqual(trial.expected_executable_architectures(), ["arm64"])

    def test_bootstrap_persists_seed_ownership_before_the_launch_phase(self):
        workspace = make_workspace(self).resolve()
        home = workspace / "account-home"
        (home / "Library" / "Application Support").mkdir(parents=True)
        trial = MODULE.HostedTrial(MODULE.parse_hosted_args(
            self.arguments(workspace, stage_file(workspace)) + ["--retention-seed"]
        ))
        checkpoint = workspace / "retention-seed-checkpoint.json"

        def bootstrap():
            self.assertTrue(checkpoint.is_file(), "seed ownership must precede launch")
            record = json.loads(checkpoint.read_text(encoding="utf-8"))
            self.assertEqual(record["workspace"], str(workspace))
            self.assertEqual(record["account"]["home"], str(home))
            self.assertEqual(record["account"]["uid"], os.geteuid())
            self.assertEqual(record["file"]["inode"], MODULE.preferences_path(home).stat().st_ino)
            raise MODULE.DriverError("simulated launch failure")

        with mock.patch.object(trial, "verify_guest"), \
                mock.patch.object(trial, "retention_home", return_value=home), \
                mock.patch.object(MODULE.SIGNED, "prove_local_apfs_volume",
                                  return_value={"workspace": {"FilesystemType": "apfs"}}), \
                mock.patch.object(trial, "home_snapshot"), \
                mock.patch.object(trial, "network_control"), \
                mock.patch.object(trial, "bootstrap", side_effect=bootstrap):
            with self.assertRaisesRegex(MODULE.DriverError, "simulated launch failure"):
                trial.run()

    def test_the_historical_tart_path_keeps_its_arm64_default(self):
        self.assertEqual(
            MODULE.SIGNED.HELPERS.Trial.expected_executable_architectures(None),
            ["arm64"],
        )

    def test_a_timed_out_window_capture_is_missing_evidence_not_a_crash(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        trial = MODULE.HostedTrial(
            MODULE.parse_hosted_args(self.arguments(workspace, staged))
        )
        with mock.patch.object(
            MODULE.SIGNED.HELPERS, "result",
            side_effect=subprocess.TimeoutExpired("screencapture", 30),
        ):
            record = trial.try_screenshot(123, "42", "unit")
        self.assertIs(record["ok"], False)
        self.assertIn("screenshot unavailable", record["error"])

    def test_a_contradicted_english_window_is_recorded_not_fatal(self):
        workspace = make_workspace(self).resolve()
        trial = MODULE.HostedTrial(
            MODULE.parse_hosted_args(self.arguments(workspace, stage_file(workspace)))
        )
        source = trial.root / "shots" / "apply.png"
        source.parent.mkdir(parents=True)
        source.write_bytes(b"png bytes\n")
        trial.shots_dir.mkdir(parents=True)
        record = {
            "pid": 4242,
            "window": {"window_id": "7"},
            "environment_mode": "native",
            "environment_witness": {"HOME": "/Users/runner"},
        }
        screenshot = {"ok": True, "dimensions": "900x700", "bytes": 10,
                      "sha256": "a" * 64}
        record["screenshot"] = screenshot
        scaled = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        ocr = types.SimpleNamespace(
            returncode=0, stderr="",
            stdout=json.dumps([{"text": MODULE.ENGLISH_TITLE},
                               {"text": "Continue"}]),
        )
        with mock.patch.object(MODULE.SIGNED.HELPERS, "result",
                               side_effect=[scaled, ocr]), \
                mock.patch.object(MODULE.HostedTrial, "swift_env", return_value={}):
            trial.capture_retention_window("apply", "0.1.0", record)
        witness = trial.retention_windows[MODULE.ROLES[trial.phase]]
        self.assertEqual(witness["ocr"]["verdict"], "contradicted")
        self.assertIn(MODULE.ENGLISH_TITLE, witness["ocr"]["english"])
        self.assertIn("Continue", witness["ocr"]["english"])
        self.assertEqual(witness["pid"], 4242)
        self.assertEqual(witness["screenshot"], screenshot)


class MainTests(unittest.TestCase):
    def arguments(self, workspace: Path, staged: Path) -> list[str]:
        return [
            "--phase", "bootstrap",
            "--staged-dmg", str(staged),
            "--staged-sha256", hashlib.sha256(staged.read_bytes()).hexdigest(),
            "--staged-size", str(staged.stat().st_size),
            "--workspace", str(workspace),
            "--expected-version", "0.1.0",
        ]

    def test_non_hosted_environment_is_refused_before_any_write(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        stdout = io.StringIO()
        stderr = io.StringIO()
        environment = {"TART_CI": "0", "GITHUB_ACTIONS": "false",
                       "RUNNER_ENVIRONMENT": ""}
        with mock.patch.dict(os.environ, environment, clear=False):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = MODULE.main(self.arguments(workspace, staged))
        self.assertEqual(code, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["kind"], MODULE.KIND)
        self.assertEqual(result["status"], "failed")
        self.assertIn("GITHUB_ACTIONS", result["error"])
        self.assertFalse((workspace / "scratch").exists())
        self.assertFalse((workspace / "trial-state.json").exists())
        self.assertEqual(
            sorted(entry.name for entry in workspace.iterdir()), [staged.name]
        )

    def test_success_prints_only_machine_json_and_cleans_up(self):
        class Stub:
            cleaned = False

            def __init__(self, args):
                self.args = args

            def run(self):
                return {
                    "schema": MODULE.SIGNED.SCHEMA,
                    "kind": MODULE.KIND,
                    "phase": self.args.phase,
                    "status": "ready",
                    "verified_version": "0.1.0",
                }

            def cleanup(self):
                Stub.cleaned = True

        workspace = make_workspace(self)
        staged = stage_file(workspace)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(MODULE, "HostedTrial", Stub):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = MODULE.main(self.arguments(workspace, staged))
        self.assertEqual(code, 0)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["kind"], MODULE.KIND)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(stderr.getvalue(), "")
        self.assertTrue(Stub.cleaned)

    def test_failure_prints_hosted_failed_json_and_exits_nonzero(self):
        class Stub:
            def __init__(self, args):
                pass

            def run(self):
                raise MODULE.DriverError("readiness was not proven")

            def cleanup(self):
                pass

        workspace = make_workspace(self)
        staged = stage_file(workspace)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(MODULE, "HostedTrial", Stub):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = MODULE.main(self.arguments(workspace, staged))
        self.assertEqual(code, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["kind"], MODULE.KIND)
        self.assertEqual(result["status"], "failed")
        self.assertIn("readiness", result["error"])


class PrebuiltHostedHelperTests(unittest.TestCase):
    def arguments(self, workspace: Path, staged: Path, **overrides) -> list[str]:
        values = {
            "--phase": "fail",
            "--staged-archive": str(staged),
            "--staged-sha256": hashlib.sha256(staged.read_bytes()).hexdigest(),
            "--staged-size": str(staged.stat().st_size),
            "--expected-executable-sha256": "c" * 64,
            "--workspace": str(workspace),
            "--expected-version": "0.1.72",
        }
        values.update(overrides)
        argv: list[str] = []
        for name, value in values.items():
            if value is True:
                argv.append(name)
            elif value is not None:
                argv.extend([name, str(value)])
        return argv

    def helper(self, workspace: Path, name: str) -> Path:
        path = workspace / name
        path.write_bytes(b"#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o700)
        return path

    def test_prebuilt_helpers_run_directly_and_never_use_the_swift_runtime(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace, name="Alloto_0.1.72_aarch64.app.tar.gz")
        window = self.helper(workspace, "window-id")
        foreground = self.helper(workspace, "window-foreground")
        ocr = self.helper(workspace, "ocr-text")
        args = MODULE.parse_hosted_args(self.arguments(
            workspace, staged,
            **{"--window-id": str(window),
               "--window-foreground": str(foreground),
               "--ocr-helper": str(ocr)},
        ))
        trial = MODULE.HostedTrial(args)
        self.assertTrue(trial.prebuilt_native_helpers)
        self.assertEqual(trial.swift_command(trial.window_helper), [str(window)])
        self.assertEqual(trial.swift_command(trial.ocr_helper), [str(ocr)])

    def test_the_historical_source_helpers_keep_the_interpreter_default(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace, name="Alloto_0.1.72_aarch64.app.tar.gz")
        trial = MODULE.HostedTrial(
            MODULE.parse_hosted_args(self.arguments(workspace, staged))
        )
        self.assertFalse(trial.prebuilt_native_helpers)
        self.assertEqual(
            trial.swift_command(trial.window_helper),
            [str(MODULE.SIGNED.HELPERS.XCRUN), "swift", str(trial.window_helper)],
        )

    def test_prebuilt_helpers_must_be_supplied_together(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace, name="Alloto_0.1.72_aarch64.app.tar.gz")
        with self.assertRaises(MODULE.DriverError):
            MODULE.HostedTrial(MODULE.parse_hosted_args(self.arguments(
                workspace, staged,
                **{"--window-id": str(self.helper(workspace, "window-id"))},
            )))

    def test_the_external_launcher_exits_23_without_touching_the_signed_bundle(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace, name="Alloto_0.1.72_aarch64.app.tar.gz")
        args = MODULE.parse_hosted_args(self.arguments(
            workspace, staged,
            **{"--external-launcher-failure": True},
        ))
        trial = MODULE.HostedTrial(args)
        trial.ensure_dirs()
        executable = trial.install_app / "Contents" / "MacOS" / "alloto-desktop"
        executable.parent.mkdir(parents=True)
        executable.write_bytes(b"signed executable bytes")
        original = executable.read_bytes()

        class FakeProcess:
            pid = 4242

            def wait(self, timeout=None):
                return 23

            def poll(self):
                return 23

        fingerprint = {
            "exists": True, "sha256": "a" * 64, "count": 5,
            "root": {"device": 1, "inode": 2},
        }
        with mock.patch.object(MODULE.SIGNED.HELPERS, "tree_fingerprint",
                               return_value=fingerprint) as fingerprint_call, \
                mock.patch.object(trial, "inspect_app",
                                  return_value={"executable_sha256": "c" * 64}), \
                mock.patch.object(trial, "proven_absent_window",
                                  return_value={"result": "absent", "exit_code": 3,
                                                "lookup": "no on-screen layer-0 window owned by pid"}):
            with mock.patch.object(MODULE.subprocess, "Popen",
                                   return_value=FakeProcess()) as popen:
                record = trial.controlled_failure("unit")
        self.assertEqual(record["exit_code"], 23)
        self.assertEqual(record["fault_injection"], "external-launcher-exit-23")
        self.assertTrue(record["external_launcher_fault"])
        self.assertFalse(record["product_crash"])
        self.assertFalse(record["signed_artifact_modified"])
        self.assertTrue(record["signed_artifact_intact"])
        self.assertEqual(record["signed_bundle_tree_sha256_before"], "a" * 64)
        self.assertEqual(record["signed_bundle_tree_sha256_after"], "a" * 64)
        self.assertEqual(fingerprint_call.call_count, 2)
        for call in fingerprint_call.call_args_list:
            self.assertTrue(call.kwargs["content"])
        self.assertEqual(executable.read_bytes(), original)
        command = popen.call_args.args[0]
        self.assertIn("external-launcher", " ".join(command))
        self.assertNotIn(str(executable), command)

    def test_a_changed_bundle_content_after_the_launcher_fault_is_refused(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace, name="Alloto_0.1.72_aarch64.app.tar.gz")
        args = MODULE.parse_hosted_args(self.arguments(
            workspace, staged,
            **{"--external-launcher-failure": True},
        ))
        trial = MODULE.HostedTrial(args)
        trial.ensure_dirs()
        executable = trial.install_app / "Contents" / "MacOS" / "alloto-desktop"
        executable.parent.mkdir(parents=True)
        executable.write_bytes(b"signed executable bytes")

        class FakeProcess:
            pid = 4242

            def wait(self, timeout=None):
                return 23

        fingerprints = [
            {"exists": True, "sha256": "a" * 64, "count": 5,
             "root": {"device": 1, "inode": 2}},
            {"exists": True, "sha256": "b" * 64, "count": 5,
             "root": {"device": 1, "inode": 2}},
        ]
        with mock.patch.object(MODULE.SIGNED.HELPERS, "tree_fingerprint",
                               side_effect=fingerprints), \
                mock.patch.object(trial, "inspect_app",
                                  return_value={"executable_sha256": "c" * 64}), \
                mock.patch.object(trial, "proven_absent_window",
                                  return_value={"result": "absent", "exit_code": 3,
                                                "lookup": "absent"}):
            with mock.patch.object(MODULE.subprocess, "Popen",
                                   return_value=FakeProcess()):
                with self.assertRaisesRegex(MODULE.DriverError, "changed"):
                    trial.controlled_failure("unit")

    def test_the_external_launcher_requires_the_signed_executable_digest(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace, name="Alloto_0.1.72_aarch64.app.tar.gz")
        args = MODULE.parse_hosted_args(self.arguments(
            workspace, staged,
            **{"--expected-executable-sha256": None,
               "--external-launcher-failure": True},
        ))
        trial = MODULE.HostedTrial(args)
        with self.assertRaises(MODULE.DriverError):
            trial.controlled_failure("unit")


if __name__ == "__main__":
    unittest.main()
