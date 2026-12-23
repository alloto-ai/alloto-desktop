#!/usr/bin/env python3
"""Offline orchestration tests for the installed-key trial runner.

A fake backend records the side-effect order and produces typed observations;
no Windows API, installer, credential, preference directory, or process runs.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import installed_key_contract as contract  # noqa: E402
import run_installed_key_trial as runner  # noqa: E402

REVIEWED = "1" * 64
KNOWN = r"C:\Users\runneradmin\AppData\Local"
DEFAULT_ROOT = KNOWN + r"\Alloto"
DATA_ROOT = KNOWN + r"\AllotoData\desktop"
CONFIG = {"version": "0.1.0", "productName": "Alloto"}


def fake_pe() -> bytes:
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", data, 0x44, 0x8664)
    return bytes(data)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
        return {
            "rule_name": rule_name,
            "program": program,
            "direction": "Outbound",
            "action": "Block",
            "created_before_first_launch": True,
            "verified": True,
        }

    def remove_egress_block(self, rule_name: str) -> dict:
        self.events.append(("egress_remove", rule_name))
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
        if command == "preflight":
            outcome = "missing" if not self.seeded else "present"
            exit_code = 0 if outcome == "missing" else 1
        elif command == "seed":
            if self.seeded:
                outcome, exit_code = None, 1
            else:
                self.seeded = True
                outcome, exit_code = "stored-and-verified", 0
        elif command == "verify-a":
            outcome, exit_code = ("match", 0) if self.seeded else (None, 1)
        elif command == "delete-if-a":
            if self.seeded:
                self.seeded = False
                outcome, exit_code = "removed-and-missing", 0
            else:
                outcome, exit_code = "already-missing", 0
        else:
            outcome, exit_code = None, 2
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

    def observe_startup_witness(self, pid: int, hwnd: int, title: str) -> dict:
        if self.fail_unproven:
            verdict, reason, border, value = (
                "unproven",
                "background_mismatch",
                "not_found",
                "unclassified",
            )
            attempts = ["unproven", "unproven"]
            stable = False
        else:
            loaded = self.seeded and not self.locked and self.remember in ("on", "unset")
            if loaded:
                verdict, reason, border, value = (
                    "loaded",
                    "loaded_masked_key",
                    "loaded",
                    "masked_key",
                )
            else:
                verdict, reason, border, value = (
                    "blank",
                    "blank_placeholder",
                    "blank",
                    "placeholder",
                )
            attempts = [verdict, verdict]
            stable = True
        return {
            "captured": True,
            "pixels_in_memory": True,
            "image_written": False,
            "captured_before_stop": True,
            "pid": pid,
            "hwnd": hwnd,
            "title": title,
            "mechanism": contract.WITNESS_MECHANISM,
            "attempts": len(attempts),
            "attempt_verdicts": attempts,
            "stable": stable,
            "verdict": verdict,
            "reason": reason,
            "theme": "light",
            "border_state": border,
            "value_pattern": value,
            "metrics": {
                "helper_ink_pixels": 120,
                "value_cluster_count": 8 if value == "masked_key" else 6,
            },
            "capture": {"width": 1080, "height": 700, "scale": 1.0, "foreground": True},
        }

    def stop_ordinary(self, pid: int) -> dict:
        self.active_pids.remove(pid)
        self.events.append(("stop", pid))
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

    def test_happy_path_runner_and_independent_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            temp_root = temp / "temp"
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                observation, errors = runner.run_trial(
                    repo_root, REVIEWED, manifest_path, observation_path, backend
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(errors, [], observation.get("aborted"))
            verdict_errors, verdict = contract.evaluate(
                observation, CONFIG, reviewed_sha=REVIEWED
            )
            self.assertEqual(verdict_errors, [])
            self.assertEqual(verdict["verdict"], "PASS")
            self.assertEqual(
                [entry["name"] for entry in observation["scenarios"]],
                list(contract.SCENARIO_NAMES),
            )
            events = backend.events
            names = [event[0] for event in events]
            # Egress block is added before the first launch and removed after
            # the last stop; the lock brackets the locked_prefs launch.
            self.assertLess(names.index("egress_add"), names.index("start"))
            self.assertGreater(names.index("egress_remove"), len(names) - 1 - names[::-1].index("stop"))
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

    def test_unproven_witness_fails_but_still_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(os.path.realpath(temporary))
            repo_root, manifest_path, observation_path, backend = self._setup(temp)
            backend.fail_unproven = True
            temp_root = temp / "temp"
            patches = self._patches(temp_root)
            for patcher in patches:
                patcher.start()
            try:
                observation, errors = runner.run_trial(
                    repo_root, REVIEWED, manifest_path, observation_path, backend
                )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            verdict_errors, verdict = contract.evaluate(
                observation, CONFIG, reviewed_sha=REVIEWED
            )
            self.assertEqual(verdict["verdict"], "FAIL")
            self.assertTrue(any("unproven" in error for error in verdict_errors))
            self.assertFalse(backend.seeded)
            self.assertIn("egress_remove", [event[0] for event in backend.events])
            self.assertTrue(observation["cleanup"]["egress_rule_removed"])
            self.assertTrue(observation["cleanup"]["credential_deleted_only_if_a"])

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
                        repo_root, REVIEWED, manifest_path, observation_path, backend
                    )
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(backend.events, [])
            self.assertTrue(observation_path.is_file())
            written = json.loads(observation_path.read_text(encoding="utf-8"))
            self.assertIn("precondition failed", written["aborted"])


if __name__ == "__main__":
    unittest.main()
