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
        self.assertIn("RUNNER_ENVIRONMENT=github-hosted", record["proof"])

    def test_each_marker_must_be_present_and_exact(self):
        environ = hosted_environ(self.runner_temp, self.source)
        cases = {
            "GITHUB_ACTIONS": None,
            "RUNNER_ENVIRONMENT": "self-hosted",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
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
        self.assertEqual(record["os"], "15.1")
        self.assertTrue(record["gui_session"])

    def test_wrong_arch_old_os_no_gui_or_low_space_is_refused(self):
        cases = (
            {"machine": "x86_64"},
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
            if value is not None:
                argv.extend([name, value])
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


if __name__ == "__main__":
    unittest.main()
