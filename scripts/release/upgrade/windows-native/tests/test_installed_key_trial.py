#!/usr/bin/env python3
"""Offline orchestration tests for the installed-key trial runner.

A fake backend records the side-effect order and produces typed observations;
no Windows API, installer, credential, preference directory, or process runs.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import installed_key_contract as contract  # noqa: E402
import installed_key_visual as visual  # noqa: E402
import run_installed_key_trial as runner  # noqa: E402

REVIEWED = "1" * 64
KNOWN = r"C:\Users\runneradmin\AppData\Local"
DEFAULT_ROOT = KNOWN + r"\Alloto"
DATA_ROOT = KNOWN + r"\AllotoData\desktop"
CONFIG = {"version": "0.1.0", "productName": "Alloto"}
EVIDENCE_WIDTH = 64
EVIDENCE_HEIGHT = 40
EVIDENCE_PNG = visual.encode_client_png(
    {
        "width": EVIDENCE_WIDTH,
        "height": EVIDENCE_HEIGHT,
        "bgra": bytes([10, 20, 30, 255]) * (EVIDENCE_WIDTH * EVIDENCE_HEIGHT),
    }
)


def fake_pe() -> bytes:
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", data, 0x44, 0x8664)
    return bytes(data)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


EVIDENCE_SHA = sha256(EVIDENCE_PNG)


class FakeBackend:
    def __init__(self, *, fail_unproven: bool = False) -> None:
        self.events: list[tuple] = []
        self.seeded = False
        self.remember = "unset"
        self.locked = False
        self.prefs: bytes | None = None
        self.fail_unproven = fail_unproven
        self.next_pid = 4000
        self.active_pids: list[int] = []
        self.firewall_rules: set[str] = set()
        self.add_egress_error: Exception | None = None
        self.remove_egress_error: Exception | None = None
        self.witness_error: Exception | None = None
        self.stop_error: Exception | None = None
        self.unstoppable_pids: set[int] = set()

    def os_info(self) -> dict:
        return {"platform": "Windows", "machine": "AMD64"}

    def resolve_known_folder(self, folder_id: str = "") -> str:
        return KNOWN

    def env_local_appdata(self) -> str:
        return KNOWN

    def registry_keys(self) -> dict:
        return {"saved_location_key_exists": False, "uninstall_key_exists": False}

    def start_menu_destinations(self, product_name: str) -> list[str]:
        return []

    def redirected_install_paths(self, paths: list[str]) -> list[str]:
        return []

    def path_lexists(self, path: str) -> bool:
        return False

    def matching_processes(self) -> list[dict]:
        return []

    def sleep(self, seconds: float) -> None:
        return None

    def run_installer(self, installer: str, args: list[str]) -> tuple[int, None]:
        self.events.append(("install", tuple(args)))
        return 0, None

    def read_registry_views(self) -> dict:
        view = {
            "uninstall_key_exists": True,
            "install_location_raw": DEFAULT_ROOT,
            "uninstall_string_raw": f'"{DEFAULT_ROOT}\\uninstall.exe"',
            "display_version": "0.1.0",
            "display_name": "Alloto",
            "saved_location_key_exists": True,
            "saved_location_raw": DEFAULT_ROOT,
        }
        return {"view64": dict(view), "view32": dict(view)}

    def snapshot_install_files(self, root: str) -> dict:
        return {
            "root": root,
            "root_exists": True,
            "app_exe_exists": True,
            "app_exe_sha256": STAGED_SHA,
            "app_exe_pe_machine": "x64",
            "uninstaller_exists": True,
            "uninstaller_sha256": "7" * 64,
            "uninstaller_modified_ns": 123,
        }

    def file_sha256(self, path: str) -> str:
        return STAGED_SHA

    def add_egress_block(self, program: str, rule_name: str) -> dict:
        self.events.append(("egress_add", rule_name, program))
        self.firewall_rules.add(rule_name)
        if self.add_egress_error is not None:
            raise self.add_egress_error
        return {
            "rule_name": rule_name,
            "program": program,
            "direction": "Outbound",
            "action": "Block",
            "created_before_first_launch": True,
            "verified": True,
        }

    def remove_egress_block(self, rule_name: str, program: str) -> dict:
        self.events.append(("egress_remove", rule_name, program))
        if self.remove_egress_error is not None:
            raise self.remove_egress_error
        self.firewall_rules.discard(rule_name)
        return {"removed": True, "verified_absent": True}

    def ensure_preferences_root(self, data_root) -> None:
        self.events.append(("prefs_root",))

    def write_preferences_file(self, prefs_path, payload: bytes) -> dict:
        if b"remember_key = true" in payload:
            self.remember = "on"
        elif b"remember_key = false" in payload:
            self.remember = "off"
        else:
            self.remember = "unset"
        self.prefs = payload
        self.events.append(("prefs_write", self.remember))
        return self.snapshot_file(str(prefs_path))

    def remove_preferences_file(self, prefs_path) -> None:
        if self.prefs is not None:
            self.events.append(("prefs_remove",))
        self.prefs = None

    def remove_preferences_root(self, data_root) -> dict:
        return {"root_removed": True, "parent_removed": True}

    def lock_preferences_exclusive(self, prefs_path) -> dict:
        self.locked = True
        self.events.append(("lock",))
        return {"handle": 42, "exclusive_verified": True}

    def unlock_preferences(self, handle: int) -> None:
        self.locked = False
        self.events.append(("unlock",))

    def snapshot_file(self, path: str) -> dict:
        if self.prefs is None:
            return {"exists": False, "sha256": None, "bytes": None}
        return {"exists": True, "sha256": sha256(self.prefs), "bytes": len(self.prefs)}

    def run_helper(self, helper_path: Path, command: str) -> dict:
        """Emit the fixture helper's exact stdout and adapt it like the backend."""
        stdout = ""
        if command == "preflight":
            if not self.seeded:
                stdout, exit_code = "preflight=missing\n", 0
            else:
                exit_code = 1
        elif command == "seed":
            if self.seeded:
                exit_code = 1
            else:
                self.seeded = True
                stdout, exit_code = "seed=stored-and-verified\n", 0
        elif command == "verify-a":
            if self.seeded:
                stdout, exit_code = "verify-a=match\n", 0
            else:
                exit_code = 1
        elif command == "delete-if-a":
            if self.seeded:
                self.seeded = False
                stdout, exit_code = "delete-if-a=removed-and-missing\n", 0
            else:
                stdout, exit_code = "delete-if-a=already-missing\n", 0
        else:
            exit_code = 2
        outcome = (
            contract.canonical_helper_outcome(command, stdout)
            if exit_code == 0
            else None
        )
        self.events.append(("helper", command, outcome))
        return {"command": command, "exit_code": exit_code, "outcome": outcome}

    def start_ordinary(self, exe_path: str) -> dict:
        self.next_pid += 1
        self.active_pids.append(self.next_pid)
        self.events.append(("start", self.next_pid, self.remember, self.locked, self.seeded))
        return {"pid": self.next_pid}

    def wait_visible_window(self, pid: int, timeout_seconds: float) -> dict:
        return {
            "found": True,
            "hwnd": 7000 + pid,
            "pid": pid,
            "title": contract.ORDINARY_WINDOW_TITLE,
            "visible": True,
        }

    def capture_startup_evidence(self, pid: int, hwnd: int, title: str, destination: Path) -> dict:
        if self.witness_error is not None:
            raise self.witness_error
        if self.fail_unproven:
            self.events.append(("capture_unproven", destination.name))
            return {
                "captured": False,
                "captured_before_stop": False,
                "pid": pid,
                "hwnd": hwnd,
                "title": title,
                "mechanism": contract.WITNESS_MECHANISM,
                "attempts": 1,
                "attempt_results": ["window_occluded"],
                "settle_seconds": contract.READINESS_SETTLE_SECONDS,
                "attempt_interval_seconds": contract.READINESS_ATTEMPT_INTERVAL,
                "foreground": False,
                "covered": True,
                "width": None,
                "height": None,
                "scale": None,
                "png_width": None,
                "png_height": None,
                "client": None,
                "visible_rect": None,
                "file": None,
                "bytes": None,
                "sha256": None,
                "reason": "window_occluded",
            }
        destination.write_bytes(EVIDENCE_PNG)
        self.events.append(("capture", destination.name))
        return {
            "captured": True,
            "captured_before_stop": True,
            "pid": pid,
            "hwnd": hwnd,
            "title": title,
            "mechanism": contract.WITNESS_MECHANISM,
            "attempts": 2,
            "attempt_results": ["window_occluded", "captured"],
            "settle_seconds": contract.READINESS_SETTLE_SECONDS,
            "attempt_interval_seconds": contract.READINESS_ATTEMPT_INTERVAL,
            "foreground": True,
            "covered": False,
            "width": EVIDENCE_WIDTH,
            "height": EVIDENCE_HEIGHT,
            "scale": 1.0,
            "png_width": EVIDENCE_WIDTH,
            "png_height": EVIDENCE_HEIGHT,
            "client": {
                "left": 20,
                "top": 40,
                "width": EVIDENCE_WIDTH,
                "height": EVIDENCE_HEIGHT,
            },
            "visible_rect": {
                "left": 20,
                "top": 40,
                "right": 20 + EVIDENCE_WIDTH,
                "bottom": 40 + EVIDENCE_HEIGHT,
            },
            "file": destination.name,
            "bytes": len(EVIDENCE_PNG),
            "sha256": EVIDENCE_SHA,
            "reason": "captured_verified_client",
        }

    def stop_ordinary(self, pid: int) -> dict:
        if self.stop_error is not None:
            self.events.append(("stop", pid, None))
            raise self.stop_error
        if pid in self.unstoppable_pids:
            self.events.append(("stop", pid, False))
            return {"terminated": False, "exit_code": None}
        self.active_pids.remove(pid)
        self.events.append(("stop", pid, True))
        return {"terminated": True, "exit_code": 1}


INSTALLER_BYTES = b"synthetic-installer-bytes"
STAGED_BYTES = b"synthetic-staged-binary-bytes"
INSTALLER_SHA = sha256(INSTALLER_BYTES)
STAGED_SHA = sha256(STAGED_BYTES)


class RunnerFlowTests(unittest.TestCase):
    def _setup(self, temporary: Path) -> tuple[Path, Path, Path, FakeBackend]:
        temp_root = temporary / "temp"
        temp_root.mkdir()
        repo_root = temporary / "repo"
        (repo_root / "packaging" / "windows").mkdir(parents=True)
        (repo_root / "packaging" / "windows" / "Packager.toml").write_text(
            'productName = "Alloto"\nversion = "0.1.0"\nformats = ["nsis"]\n'
            "[nsis]\ninstallMode = \"currentUser\"\n",
            encoding="utf-8",
        )
        (repo_root / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8"
        )
        helper_path = (
            repo_root
            / "target"
            / contract.RUST_TARGET
            / "debug"
            / "examples"
            / contract.FIXTURE_EXE_NAME
        )
        helper_path.parent.mkdir(parents=True)
        helper_bytes = fake_pe()
        helper_path.write_bytes(helper_bytes)
        build = temp_root / "build"
        build.mkdir()
        installer = build / "alloto-desktop_0.1.0_x64-setup.exe"
        installer.write_bytes(INSTALLER_BYTES)
        staged = build / "staged-alloto-desktop.exe"
        staged.write_bytes(STAGED_BYTES)
        manifest = {
            "schema": contract.BUILD_SCHEMA,
            "synthetic": True,
            "installed": False,
            "launched": False,
            "reviewed_sha": REVIEWED,
            "product": {
                "archive_sha": contract.PRODUCT_ARCHIVE_SHA,
                "resolved_commit": contract.PRODUCT_ARCHIVE_SHA,
                "is_ancestor_of_harness": True,
                "separate_from_harness": True,
                "snapshot_path": str(temp_root / "product-src"),
                "package_script": "scripts/release/package-windows.ps1",
                "package_exit_code": 0,
                "rebuild_script": "scripts/release/upgrade/windows-native/external_nsis.py",
                "rebuild_exit_code": 0,
                "version": "0.1.0",
                "installer": {
                    "path": str(installer),
                    "name": installer.name,
                    "bytes": len(INSTALLER_BYTES),
                    "sha256": INSTALLER_SHA,
                },
                "installer_sha256": INSTALLER_SHA,
                "staged_binary": {
                    "path": str(staged),
                    "sha256": STAGED_SHA,
                    "pe_machine": "x64",
                },
                "crate_archive_sha256": "5" * 64,
                "template_sha256": "6" * 64,
                "external_build": {},
            },
            "helper": {
                "crate_name": "fixture-crate",
                "example": contract.FIXTURE_EXAMPLE,
                "feature": contract.FIXTURE_FEATURE,
                "path": str(helper_path),
                "sha256": sha256(helper_bytes),
                "pe_machine": "x64",
                "source_sha": REVIEWED,
            },
            "tool": {"path": "cargo-packager", "version": "cargo-packager 0.11.8"},
        }
        manifest_dir = temp_root / "manifest"
        manifest_dir.mkdir()
        manifest_path = manifest_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        observation_path = temp_root / "observation" / "observation.json"
        return repo_root, manifest_path, observation_path, FakeBackend()

    def _patches(self, temp_root: Path):
        return [
            mock.patch.object(contract, "git_head", return_value=REVIEWED),
            mock.patch.object(contract, "git_status_clean", return_value=True),
            mock.patch.object(contract, "dispatch_binding_errors", return_value=[]),
            mock.patch.object(contract, "product_archive_binding_errors", return_value=[]),
            mock.patch.object(runner.trial, "hosted_runner_errors", return_value=[]),
            mock.patch.object(runner.trial, "_observation_temp_root", return_value=temp_root),
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_REF": contract.HARNESS_BRANCH_REF,
                    "GITHUB_WORKFLOW": contract.WORKFLOW_NAME,
                    "GITHUB_WORKFLOW_REF": contract.WORKFLOW_REF,
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_REPOSITORY": contract.TRUSTED_REPOSITORY,
                    "GITHUB_RUN_ID": "12345",
                    "GITHUB_RUN_ATTEMPT": "1",
                },
            ),
        ]

    def _run(
        self,
        repo_root: Path,
        manifest_path: Path,
        observation_path: Path,
        backend: FakeBackend,
        temp_root: Path,
    ) -> tuple[dict, list[str]]:
        patches = self._patches(temp_root)
        for patcher in patches:
            patcher.start()
        try:
            return runner.run_trial(
                repo_root,
                REVIEWED,
                manifest_path,
                observation_path,
                temp_root / "evidence",
                backend,
            )
        finally:
            for patcher in reversed(patches):
                patcher.stop()

    def test_happy_path_runner_and_automated_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            temp_root = temp / "temp"
            evidence_dir = temp_root / "evidence"
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                observation, errors = runner.run_trial(
                    repo_root,
                    REVIEWED,
                    manifest_path,
                    observation_path,
                    evidence_dir,
                    backend,
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(errors, [], observation.get("aborted"))
            verdict_errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence_dir,
                temp_root=temp_root,
            )
            self.assertEqual(verdict_errors, [])
            self.assertEqual(verdict["verdict"], "SETUP_OK")
            self.assertEqual(verdict["key_state"], "待人工目视，未判定 Key 状态")
            self.assertEqual(
                [entry["name"] for entry in observation["scenarios"]],
                list(contract.SCENARIO_NAMES),
            )
            self.assertEqual(
                sorted(path.name for path in evidence_dir.iterdir()),
                sorted(contract.EVIDENCE_FILE_NAMES),
            )
            self.assertEqual(
                observation["evidence"]["files"], list(contract.EVIDENCE_FILE_NAMES)
            )
            self.assertEqual(
                observation["evidence"]["directory"], str(evidence_dir)
            )
            events = backend.events
            names = [event[0] for event in events]
            # Egress block is added before the first launch and removed after
            # the last stop; the lock brackets the locked_prefs launch.
            self.assertLess(names.index("egress_add"), names.index("start"))
            self.assertGreater(names.index("egress_remove"), len(names) - 1 - names[::-1].index("stop"))
            # Each scenario captures exactly one PNG before its exact-PID stop.
            captures = [event for event in events if event[0] == "capture"]
            self.assertEqual(
                [event[1] for event in captures],
                list(contract.EVIDENCE_FILE_NAMES),
            )
            for index, event in enumerate(events):
                if event[0] == "capture":
                    next_stop = next(
                        later for later in events[index + 1 :] if later[0] == "stop"
                    )
                    self.assertEqual(next_stop[2], True)
            starts = [index for index, event in enumerate(events) if event[0] == "start"]
            lock_index = names.index("lock")
            unlock_index = names.index("unlock")
            locked_start = next(
                index for index in starts if events[index][1] == 4000 + 5
            )
            self.assertLess(lock_index, locked_start)
            self.assertGreater(unlock_index, locked_start)
            # Seed happened only after the missing preflight, and cleanup
            # deleted only exact A and confirmed the final missing state.
            helper_events = [event for event in events if event[0] == "helper"]
            commands = [event[1] for event in helper_events]
            self.assertEqual(commands[0], "preflight")
            seed_index = commands.index("seed")
            self.assertEqual(set(commands[:seed_index]), {"preflight"})
            self.assertIn("verify-a", commands[seed_index:])
            self.assertEqual(commands[-2], "delete-if-a")
            self.assertEqual(commands[-1], "preflight")
            self.assertFalse(backend.seeded)
            self.assertEqual(backend.active_pids, [])
            self.assertTrue(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(observation["cleanup"]["credential_deleted_only_if_a"])

    def test_unproven_capture_fails_but_still_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.fail_unproven = True
            temp_root = temp / "temp"
            evidence_dir = temp_root / "evidence"
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                observation, errors = runner.run_trial(
                    repo_root,
                    REVIEWED,
                    manifest_path,
                    observation_path,
                    evidence_dir,
                    backend,
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertTrue(any("unproven" in error for error in errors), errors)
            verdict_errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence_dir,
                temp_root=temp_root,
            )
            self.assertEqual(verdict["verdict"], "FAIL")
            self.assertTrue(any("unproven" in error for error in verdict_errors))
            self.assertEqual(list(evidence_dir.iterdir()), [])
            self.assertFalse(backend.seeded)
            self.assertIn("egress_remove", [event[0] for event in backend.events])
            self.assertTrue(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(observation["cleanup"]["credential_deleted_only_if_a"])

    def test_egress_verification_failure_still_removes_owned_rule(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.add_egress_error = runner.TrialRefused(
                "egress block verification failed"
            )
            observation, errors = self._run(
                repo_root, manifest_path, observation_path, backend, temp / "temp"
            )
            names = [event[0] for event in backend.events]
            self.assertIn("egress_add", names)
            self.assertIn("egress_remove", names)
            self.assertNotIn("start", names)
            remove_event = next(
                event for event in backend.events if event[0] == "egress_remove"
            )
            self.assertEqual(remove_event[1], "alloto-installed-key-startup-12345-1")
            self.assertEqual(remove_event[2], DEFAULT_ROOT + r"\alloto-desktop.exe")
            self.assertEqual(backend.firewall_rules, set())
            self.assertTrue(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(
                any("egress block verification failed" in error for error in errors),
                errors,
            )

    def test_witness_failure_stops_owned_pid_before_egress_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.witness_error = RuntimeError("capture boom")
            observation, errors = self._run(
                repo_root, manifest_path, observation_path, backend, temp / "temp"
            )
            names = [event[0] for event in backend.events]
            self.assertIn("stop", names)
            self.assertLess(names.index("stop"), names.index("egress_remove"))
            self.assertEqual(backend.active_pids, [])
            self.assertEqual(backend.firewall_rules, set())
            self.assertTrue(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(any("capture boom" in error for error in errors), errors)

    def test_unproven_stop_retains_egress_block_until_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.unstoppable_pids.add(4001)
            observation, errors = self._run(
                repo_root, manifest_path, observation_path, backend, temp / "temp"
            )
            names = [event[0] for event in backend.events]
            self.assertNotIn("egress_remove", names)
            self.assertIn("alloto-installed-key-startup-12345-1", backend.firewall_rules)
            self.assertEqual(backend.active_pids, [4001])
            self.assertFalse(observation["egress_block"]["removed_after"])
            self.assertFalse(observation["egress_block"]["removed_verified"])
            self.assertFalse(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(
                any(
                    "not confirmed stopped" in error or "retained" in error
                    for error in errors
                ),
                errors,
            )

    def test_stop_exception_retains_egress_block_until_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.stop_error = RuntimeError("stop failed")
            observation, errors = self._run(
                repo_root, manifest_path, observation_path, backend, temp / "temp"
            )
            names = [event[0] for event in backend.events]
            self.assertNotIn("egress_remove", names)
            self.assertEqual(backend.active_pids, [4001])
            self.assertIn("alloto-installed-key-startup-12345-1", backend.firewall_rules)
            self.assertFalse(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(
                any(
                    "not confirmed stopped" in error or "retained" in error
                    for error in errors
                ),
                errors,
            )

    def test_nonempty_evidence_directory_refuses_before_any_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            temp_root = temp / "temp"
            evidence_dir = temp_root / "evidence"
            evidence_dir.mkdir(parents=True)
            (evidence_dir / "stale.png").write_bytes(b"stale")
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                with self.assertRaises(runner.TrialRefused):
                    runner.run_trial(
                        repo_root,
                        REVIEWED,
                        manifest_path,
                        observation_path,
                        evidence_dir,
                        backend,
                    )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(backend.events, [])
            self.assertEqual(
                sorted(path.name for path in evidence_dir.iterdir()), ["stale.png"]
            )

    def test_evidence_directory_outside_runner_temp_refuses_before_any_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            temp_root = temp / "temp"
            outside = temp / "outside-evidence"
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                with self.assertRaises(runner.TrialRefused):
                    runner.run_trial(
                        repo_root,
                        REVIEWED,
                        manifest_path,
                        observation_path,
                        outside,
                        backend,
                    )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(backend.events, [])
            self.assertFalse(outside.exists())

    def test_precondition_failure_refuses_before_any_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.path_lexists = lambda path: True  # existing AllotoData/install
            temp_root = temp / "temp"
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                with self.assertRaises(runner.TrialRefused):
                    runner.run_trial(
                        repo_root,
                        REVIEWED,
                        manifest_path,
                        observation_path,
                        temp_root / "evidence",
                        backend,
                    )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(backend.events, [])
            self.assertTrue(observation_path.is_file())
            written = json.loads(observation_path.read_text(encoding="utf-8"))
            self.assertIn("precondition failed", written["aborted"])


class BackendAdapterTests(unittest.TestCase):
    def test_add_egress_block_creates_and_verifies_owned_exact_app_rule(self) -> None:
        backend = runner.InstalledKeyBackend()
        program = r"C:\Users\trial\AppData\Local\Alloto\alloto-desktop.exe"
        parsed = {
            "rule_name": "alloto-installed-key-startup-1-1",
            "rule_count": 1,
            "direction": "Outbound",
            "action": "Block",
            "enabled": "True",
            "description": runner.EGRESS_RULE_DESCRIPTION,
            "program": program,
            "filter_count": 1,
        }
        with mock.patch.object(
            backend, "_pwsh_json", return_value=parsed
        ) as powershell:
            result = backend.add_egress_block(
                program, "alloto-installed-key-startup-1-1"
            )
        self.assertTrue(result["verified"])
        script, env_extra, _label = powershell.call_args.args
        self.assertEqual(
            env_extra,
            {
                "ALLOTO_EGRESS_RULE": "alloto-installed-key-startup-1-1",
                "ALLOTO_EGRESS_PROGRAM": program,
            },
        )
        self.assertIn('if ($existing.Count -ne 0) { throw "rule already exists" }', script)
        self.assertIn(
            f'-Description "{runner.EGRESS_RULE_DESCRIPTION}"', script
        )
        self.assertIn("-Direction Outbound", script)
        self.assertIn("-Action Block", script)

    def test_real_run_helper_adapter_maps_seed_stdout_to_runner_token(self) -> None:
        backend = runner.InstalledKeyBackend()
        completed = mock.Mock(
            returncode=0,
            stdout="seed=stored-and-verified\n",
            stderr="",
        )
        with mock.patch.object(runner.subprocess, "run", return_value=completed):
            record = backend.run_helper(Path("helper.exe"), "seed")
        self.assertEqual(record["exit_code"], 0)
        self.assertEqual(record["outcome"], "stored-and-verified")

    def test_remove_egress_block_only_targets_the_owned_exact_program_rule(self) -> None:
        backend = runner.InstalledKeyBackend()
        program = r"C:\Users\trial\AppData\Local\Alloto\alloto-desktop.exe"
        calls: list[tuple[str, dict[str, str], str]] = []

        def fake_powershell(script: str, env_extra: dict[str, str], label: str) -> dict:
            calls.append((script, env_extra, label))
            return {
                "rule_name": "alloto-installed-key-startup-1-1",
                "program": program,
                "owned_found": 1,
                "removed": True,
                "verified_absent": True,
                "foreign_rules_untouched": 0,
            }

        with mock.patch.object(
            backend, "_pwsh_json", side_effect=fake_powershell
        ):
            result = backend.remove_egress_block(
                "alloto-installed-key-startup-1-1", program
            )
        self.assertEqual(result["verified_absent"], True)
        script, env_extra, _label = calls[0]
        self.assertEqual(
            env_extra,
            {
                "ALLOTO_EGRESS_RULE": "alloto-installed-key-startup-1-1",
                "ALLOTO_EGRESS_PROGRAM": program,
            },
        )
        self.assertIn("Get-NetFirewallApplicationFilter", script)
        self.assertIn("Remove-NetFirewallRule", script)
        self.assertNotIn("Remove-NetFirewallRule -DisplayName", script)
        self.assertIn("foreign_rules_untouched", script)
        self.assertIn(runner.EGRESS_RULE_DESCRIPTION, script)

    def test_firewall_provider_query_failure_never_verifies_absent(self) -> None:
        backend = runner.InstalledKeyBackend()
        program = r"C:\Users\trial\AppData\Local\Alloto\alloto-desktop.exe"
        rule_name = "alloto-installed-key-startup-1-1"
        failed = runner.subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout=json.dumps({
                "rule_name": rule_name,
                "program": program,
                "owned_found": 0,
                "removed": False,
                "verified_absent": True,
                "foreign_rules_untouched": 0,
            }),
            stderr="firewall provider query failed",
        )
        with (
            mock.patch.object(runner.shutil, "which", return_value="pwsh"),
            mock.patch.object(runner.subprocess, "run", return_value=failed) as run,
        ):
            with self.assertRaisesRegex(runner.TrialRefused, "firewall provider query failed"):
                backend.remove_egress_block(rule_name, program)
            run.return_value = runner.subprocess.CompletedProcess([], 0, failed.stdout, "")
            self.assertTrue(backend.remove_egress_block(rule_name, program)["verified_absent"])
        script = run.call_args.args[0][-1]
        # Check the emitted provider command as well as the subprocess error boundary.
        self.assertNotIn("SilentlyContinue", script)
        self.assertIn("Get-NetFirewallRule -ErrorAction Stop | Where-Object", script)
        self.assertIn("[string]::Equals([string]$_.DisplayName, $rule,", script)
        self.assertIn("Get-NetFirewallApplicationFilter -ErrorAction Stop", script)
        remove = script.index("$before | Remove-NetFirewallRule")
        self.assertLess(script.index("$all = @(& $findNamedRules)"), remove)
        self.assertGreater(script.index("$remaining = @(& $findNamedRules)"), remove)
        self.assertIn("verified_absent = ($remaining.Count -eq 0)", script)

    def test_remove_egress_block_reports_foreign_same_name_rule_without_touching(self) -> None:
        backend = runner.InstalledKeyBackend()
        program = r"C:\Users\trial\AppData\Local\Alloto\alloto-desktop.exe"
        parsed = {
            "rule_name": "alloto-installed-key-startup-1-1",
            "program": program,
            "owned_found": 0,
            "removed": False,
            "verified_absent": True,
            "foreign_rules_untouched": 1,
        }
        with mock.patch.object(
            backend, "_pwsh_json", return_value=parsed
        ):
            with self.assertRaises(runner.TrialRefused):
                backend.remove_egress_block("alloto-installed-key-startup-1-1", program)


class EvidenceBackendTests(unittest.TestCase):
    def _bitmap(self) -> dict:
        return {
            "captured": True,
            "width": EVIDENCE_WIDTH,
            "height": EVIDENCE_HEIGHT,
            "scale": 1.0,
            "bgra": bytes([10, 20, 30, 255]) * (EVIDENCE_WIDTH * EVIDENCE_HEIGHT),
            "foreground": True,
            "covered": False,
            "client": {
                "left": 20,
                "top": 40,
                "width": EVIDENCE_WIDTH,
                "height": EVIDENCE_HEIGHT,
            },
            "visible_rect": {
                "left": 20,
                "top": 40,
                "right": 20 + EVIDENCE_WIDTH,
                "bottom": 40 + EVIDENCE_HEIGHT,
            },
        }

    def test_capture_startup_evidence_retries_then_saves_one_verified_png(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary = os.path.realpath(temporary)
            destination = Path(temporary) / "remember_on.png"
            backend = runner.InstalledKeyBackend()
            results = [
                {"captured": False, "reason": "window_occluded"},
                {"captured": False, "reason": "window_not_foreground"},
                self._bitmap(),
            ]
            sleeps: list[float] = []
            with (
                mock.patch.object(backend, "sleep", side_effect=sleeps.append),
                mock.patch.object(
                    backend, "capture_client_pixels", side_effect=results
                ),
            ):
                record = backend.capture_startup_evidence(
                    4001, 7001, contract.ORDINARY_WINDOW_TITLE, destination
                )
            self.assertEqual(sleeps, [3.0, 0.7, 0.7])
            self.assertTrue(record["captured"])
            self.assertEqual(record["attempts"], 3)
            self.assertEqual(
                record["attempt_results"],
                ["window_occluded", "window_not_foreground", "captured"],
            )
            self.assertEqual(record["file"], "remember_on.png")
            payload = destination.read_bytes()
            self.assertEqual(record["bytes"], len(payload))
            self.assertEqual(record["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(visual.png_dimensions(payload), (EVIDENCE_WIDTH, EVIDENCE_HEIGHT))
            self.assertEqual(record["png_width"], EVIDENCE_WIDTH)
            self.assertEqual(record["png_height"], EVIDENCE_HEIGHT)
            self.assertEqual(sorted(path.name for path in Path(temporary).iterdir()), ["remember_on.png"])

    def test_capture_startup_evidence_leaves_no_file_when_occluded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "absent_entry.png"
            backend = runner.InstalledKeyBackend()
            with (
                mock.patch.object(backend, "sleep"),
                mock.patch.object(
                    backend,
                    "capture_client_pixels",
                    return_value={"captured": False, "reason": "window_occluded"},
                ),
            ):
                record = backend.capture_startup_evidence(
                    4001, 7001, contract.ORDINARY_WINDOW_TITLE, destination
                )
            self.assertFalse(record["captured"])
            self.assertEqual(record["reason"], "window_occluded")
            self.assertEqual(record["attempts"], contract.CAPTURE_ATTEMPTS_MAX)
            self.assertEqual(
                record["attempt_results"],
                ["window_occluded"] * contract.CAPTURE_ATTEMPTS_MAX,
            )
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_capture_startup_evidence_refuses_existing_destination(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "explicit_off.png"
            destination.write_bytes(b"existing")
            backend = runner.InstalledKeyBackend()
            with (
                mock.patch.object(backend, "sleep"),
                mock.patch.object(
                    backend, "capture_client_pixels", return_value=self._bitmap()
                ),
            ):
                record = backend.capture_startup_evidence(
                    4001, 7001, contract.ORDINARY_WINDOW_TITLE, destination
                )
            self.assertFalse(record["captured"])
            self.assertEqual(record["reason"], "evidence_write_failed:TrialRefused")
            self.assertEqual(destination.read_bytes(), b"existing")


class CaptureIntegrityTests(unittest.TestCase):
    def _capture(
        self, *, before=7001, after=7001, foreground=7001,
        overlay_rect=(27, 47, 30, 50), next_hwnd=7001,
    ) -> tuple[dict, bool]:
        hwnd, pid, title = 7001, 4001, contract.ORDINARY_WINDOW_TITLE

        def put(ref, **fields):
            for name, value in fields.items():
                setattr(ref._obj, name, value)
            return 1

        pixels = ctypes.create_string_buffer(100 * 100 * 4)
        gdi32 = mock.Mock()
        gdi32.BitBlt.return_value = True
        gdi32.GdiFlush.return_value = True
        gdi32.CreateDIBSection.side_effect = lambda *args: put(
            args[3], value=ctypes.addressof(pixels)
        )
        user32 = mock.Mock()
        user32.GetWindowThreadProcessId.side_effect = lambda _hwnd, out: put(out, value=pid)
        user32.GetWindowTextLengthW.return_value = len(title)
        user32.GetWindowTextW.side_effect = lambda _hwnd, buf, _size: setattr(buf, "value", title)
        user32.IsWindow.return_value = True
        user32.IsWindowVisible.return_value = True
        user32.IsIconic.return_value = False
        user32.GetClientRect.side_effect = lambda _hwnd, out: put(out, right=100, bottom=100)
        user32.ClientToScreen.side_effect = lambda _hwnd, out: put(out, x=20, y=40)
        user32.GetDpiForWindow.return_value = 96
        user32.GetSystemMetrics.side_effect = {76: 0, 77: 0, 78: 1920, 79: 1080}.__getitem__
        user32.GetForegroundWindow.return_value = foreground
        # The old sample grid never hit this 3x3 overlay.
        user32.WindowFromPoint.return_value = hwnd
        user32.GetAncestor.return_value = hwnd
        user32.GetTopWindow.side_effect = lambda _: after if gdi32.BitBlt.called else before
        user32.GetWindow.return_value = next_hwnd

        def get_window_rect(_hwnd, out):
            if overlay_rect is None:
                return 0
            left, top, right, bottom = overlay_rect
            return put(out, left=left, top=top, right=right, bottom=bottom)

        user32.GetWindowRect.side_effect = get_window_rect
        backend = runner.InstalledKeyBackend()
        with (
            mock.patch.object(runner, "os", SimpleNamespace(name="nt")),
            mock.patch.object(ctypes, "WinDLL", side_effect=[user32, gdi32], create=True),
        ):
            captured = backend.capture_client_pixels(pid, hwnd, title)
        return captured, gdi32.BitBlt.called

    def test_small_topmost_overlay_blocks_capture_before_or_after_bitblt(self) -> None:
        for before, after, blitted in [(7002, 7001, False), (7001, 7002, True)]:
            with self.subTest(before=before, after=after):
                record, called = self._capture(before=before, after=after)
                self.assertEqual(record, {"captured": False, "reason": "window_occluded"})
                self.assertEqual(called, blitted)

    def test_window_touching_the_edge_does_not_cover_the_client(self) -> None:
        record, _ = self._capture(before=7002, after=7002, overlay_rect=(5, 47, 20, 50))
        self.assertTrue(record["captured"])
        self.assertTrue(record["foreground"])
        self.assertFalse(record["covered"])

    def test_ambiguous_z_order_or_rectangle_rejects_capture(self) -> None:
        for options in (
            {"before": 0},
            {"before": 7002, "next_hwnd": 7002, "overlay_rect": (1, 1, 2, 2)},
            {"before": 7002, "overlay_rect": None},
        ):
            with self.subTest(options=options):
                record, called = self._capture(**options)
                self.assertFalse(record["captured"])
                self.assertFalse(called)

    def test_capture_requires_exact_foreground_hwnd(self) -> None:
        for foreground in (None, 7002):
            with self.subTest(foreground=foreground):
                record, called = self._capture(foreground=foreground)
                self.assertEqual(record, {"captured": False, "reason": "window_not_foreground"})
                self.assertFalse(called)


class TrialConsoleTests(unittest.TestCase):
    def test_main_ok_stdout_is_ascii_under_cp1252_and_reports_pending_token(self) -> None:
        observation = {
            "scenarios": [
                {
                    "name": "remember_on",
                    "expected": "loaded",
                    "witness": {
                        "captured": True,
                        "reason": "captured_verified_client",
                        "attempts": 1,
                        "file": "remember_on.png",
                        "bytes": 123,
                        "width": 64,
                        "height": 40,
                    },
                }
            ]
        }
        stdout_buffer = io.BytesIO()
        stderr_buffer = io.BytesIO()
        stdout = io.TextIOWrapper(
            stdout_buffer, encoding="cp1252", errors="strict", newline="\n"
        )
        stderr = io.TextIOWrapper(
            stderr_buffer, encoding="cp1252", errors="strict", newline="\n"
        )
        with (
            mock.patch.object(runner.trial, "is_windows_host", return_value=True),
            mock.patch.object(runner, "run_trial", return_value=(observation, [])),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = runner.main(
                [
                    "--reviewed-sha",
                    REVIEWED,
                    "--manifest",
                    "manifest.json",
                    "--observation",
                    "observation.json",
                    "--evidence-dir",
                    "evidence",
                ]
            )
            stdout.flush()
            stderr.flush()
        self.assertEqual(code, 0)
        text = stdout_buffer.getvalue().decode("ascii")
        self.assertIn("scenario  remember_on", text)
        self.assertIn("key_state=human_review_pending", text)
        self.assertNotIn("\\u", text)
        self.assertNotIn("待", text)
        self.assertEqual(stderr_buffer.getvalue(), b"")


class DiagnosticLineTests(unittest.TestCase):
    def test_scenario_diagnostic_is_capture_provenance_only(self) -> None:
        scenario = {
            "name": "remember_on",
            "expected": "loaded",
            "witness": {
                "captured": False,
                "reason": "window_occluded",
                "attempts": 24,
                "file": None,
                "bytes": None,
                "width": None,
                "height": None,
            },
        }
        line = runner._scenario_diagnostic(scenario)
        self.assertIn("expected_for_human masked loaded state", line)
        self.assertIn("captured False", line)
        self.assertIn("reason window_occluded", line)
        self.assertIn("attempts 24", line)
        self.assertNotIn("verdict", line.lower())
        self.assertNotIn("border_state", line.lower())
        self.assertNotIn("value_pattern", line.lower())
        self.assertNotIn("bgra", line.lower())
        self.assertNotIn("base64", line.lower())


if __name__ == "__main__":
    unittest.main()
