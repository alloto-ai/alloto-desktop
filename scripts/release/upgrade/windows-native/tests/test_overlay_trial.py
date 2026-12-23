#!/usr/bin/env python3
"""Offline orchestration tests for the Windows two-version overlay trial."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
REPO_ROOT = NATIVE_DIR.parents[3]
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import layout_contract as contract  # noqa: E402
import overlay_contract as overlay  # noqa: E402
import run_overlay_trial as trial  # noqa: E402
from test_overlay_contract import (  # noqa: E402
    BRANCH_ENV,
    CONFIG,
    DEFAULT_ROOT,
    KNOWN,
    PNG_BYTES,
    PNG_HEIGHT,
    PNG_WIDTH,
    REVIEWED_SHA,
    TRUSTED_ENV,
    make_external_build,
)

CONFIG = contract.load_config()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeOverlayBackend:
    """Deterministic stand-in for WindowsOverlayBackend; no install or GUI."""

    def __init__(
        self,
        manifest: dict,
        *,
        data_parent_exists: bool = False,
        default_root_exists: bool = False,
        saved_key_exists: bool = False,
        uninstall_key_exists: bool = False,
        start_menu: list[str] | None = None,
        redirected: list[str] | None = None,
        window_found: bool = True,
        window_title: str = overlay.ORDINARY_WINDOW_TITLE,
        terminated: bool = True,
        fail_step: str | None = None,
        nonzero_step: str | None = None,
        matching: list[dict] | None = None,
        matching_after_launch: list[dict] | None = None,
        process_enumeration_failed: bool = False,
        capture_fails: bool = False,
        settings_exists: bool = False,
    ) -> None:
        self.manifest = manifest
        self.data_parent_exists = data_parent_exists
        self.settings_exists = settings_exists
        self.default_root_exists = default_root_exists
        self.saved_key_exists = saved_key_exists
        self.uninstall_key_exists = uninstall_key_exists
        self.start_menu = list(start_menu or [])
        self.redirected = list(redirected or [])
        self.window_found = window_found
        self.window_title = window_title
        self.terminated = terminated
        self.fail_step = fail_step
        self.nonzero_step = nonzero_step
        self.matching = list(matching or [])
        self.matching_after_launch = matching_after_launch
        self.process_enumeration_failed = process_enumeration_failed
        self.launched = False
        self.saved_root: str | None = None
        self.current_side: str | None = None
        self.install_calls: list[tuple[str, list[str]]] = []
        self.settings_bytes: bytes | None = None
        self.started: list[tuple[str, str]] = []
        self.stopped: list[int] = []
        self.capture_fails = capture_fails
        self.capture_calls: list[tuple[int, int, str, str]] = []
        self.next_pid = 1000
        self.clock = 1.0

    def matching_processes(self) -> list[dict] | None:
        if self.launched and self.matching_after_launch is not None:
            return [dict(entry) for entry in self.matching_after_launch]
        if self.process_enumeration_failed:
            return None
        return [dict(entry) for entry in self.matching]

    def os_info(self) -> dict:
        return {
            "platform": "Windows",
            "machine": "ARM64" if self.manifest["arch"] == "arm64" else "AMD64",
            "release": "10",
            "python": "3.12.10",
        }

    def resolve_known_folder(self) -> str:
        return KNOWN

    def env_local_appdata(self) -> str:
        return KNOWN

    def path_lexists(self, path: str) -> bool:
        if self.data_parent_exists and path == KNOWN + r"\AllotoData":
            return True
        if self.default_root_exists and path == DEFAULT_ROOT:
            return True
        if self.settings_exists and path == KNOWN + r"\AllotoData\desktop\preferences":
            return True
        return False

    def registry_keys(self) -> dict:
        return {
            "saved_location_key_exists": self.saved_key_exists,
            "uninstall_key_exists": self.uninstall_key_exists,
            "views": {},
        }

    def start_menu_destinations(self, product_name: str) -> list[str]:
        return list(self.start_menu)

    def redirected_install_paths(self, paths: list[str]) -> list[str]:
        return list(self.redirected)

    def read_registry_views(self) -> dict:
        empty = {
            "uninstall_key_exists": False,
            "install_location_raw": None,
            "uninstall_string_raw": None,
            "display_version": None,
            "display_name": None,
            "saved_location_key_exists": False,
            "saved_location_raw": None,
        }
        if self.saved_root is None or self.current_side is None:
            return {"view64": dict(empty), "view32": dict(empty)}
        version = self.manifest[self.current_side]["version"]
        populated = {
            "uninstall_key_exists": True,
            "install_location_raw": f'"{self.saved_root}"',
            "uninstall_string_raw": f'"{self.saved_root}\\uninstall.exe"',
            "display_version": version,
            "display_name": "Alloto",
            "saved_location_key_exists": True,
            "saved_location_raw": self.saved_root,
        }
        return {"view64": populated, "view32": dict(empty)}

    def run_installer(self, installer: str, args: list[str]) -> tuple[int | None, str | None]:
        side = next(
            key for key in ("old", "new") if self.manifest[key]["installer"]["path"] == installer
        )
        name = "old_install" if side == "old" else "new_overlay"
        self.install_calls.append((name, list(args)))
        self.current_side = side
        self.saved_root = DEFAULT_ROOT
        if name == self.nonzero_step:
            return 1, None
        if name == self.fail_step:
            return None, "simulated installer failure"
        return 0, None

    def snapshot_install_files(self, root: str) -> dict:
        if self.saved_root is None or self.current_side is None:
            return {
                "root": root,
                "root_exists": False,
                "app_exe_exists": False,
                "app_exe_sha256": None,
                "app_exe_pe_machine": None,
                "uninstaller_exists": False,
                "uninstaller_sha256": None,
                "uninstaller_modified_ns": None,
            }
        staged = self.manifest[self.current_side]["staged_binary"]
        return {
            "root": root,
            "root_exists": True,
            "app_exe_exists": True,
            "app_exe_sha256": staged["sha256"],
            "app_exe_pe_machine": staged["pe_machine"],
            "uninstaller_exists": True,
            "uninstaller_sha256": "9" * 64,
            "uninstaller_modified_ns": 1_000_000_000,
        }

    def pe_arch(self, path: str) -> str | None:
        return self.manifest["arch"]

    def file_sha256(self, path: str) -> str | None:
        candidate = Path(path)
        if candidate.is_file():
            return _sha(candidate.read_bytes())
        if self.current_side is None:
            return None
        return self.manifest[self.current_side]["staged_binary"]["sha256"]

    def create_settings(self, settings_path: str, payload: bytes) -> None:
        if self.data_parent_exists:
            raise AssertionError("settings must not be created when AllotoData exists")
        self.settings_bytes = payload

    def snapshot_file(self, path: str) -> dict:
        if self.settings_bytes is None:
            return {"exists": False, "sha256": None, "bytes": None}
        return {
            "exists": True,
            "sha256": _sha(self.settings_bytes),
            "bytes": len(self.settings_bytes),
        }

    def start_ordinary(self, exe_path: str) -> dict:
        self.started.append((exe_path, self.current_side or ""))
        self.launched = True
        self.next_pid += 1
        return {"pid": self.next_pid}

    def wait_visible_window(self, pid: int, timeout_seconds: float) -> dict:
        if not self.window_found:
            return {"found": False, "hwnd": None, "pid": pid, "title": None, "visible": False}
        return {
            "found": True,
            "hwnd": 7000 + pid,
            "pid": pid,
            "title": self.window_title,
            "visible": True,
        }

    def capture_window(self, hwnd: int, pid: int, title: str, output_path: str) -> dict:
        self.capture_calls.append((hwnd, pid, title, output_path))
        if self.capture_fails:
            raise trial.TrialRefused("simulated capture failure")
        data = PNG_BYTES
        Path(output_path).write_bytes(data)
        return {
            "captured": True,
            "filename": Path(output_path).name,
            "png_sha256": _sha(data),
            "png_bytes": len(data),
            "width": PNG_WIDTH,
            "height": PNG_HEIGHT,
            "rect": {
                "left": 100,
                "top": 100,
                "right": 100 + PNG_WIDTH,
                "bottom": 100 + PNG_HEIGHT,
                "width": PNG_WIDTH,
                "height": PNG_HEIGHT,
            },
            "window_rect": {
                "left": 100,
                "top": 100,
                "right": 100 + PNG_WIDTH,
                "bottom": 100 + PNG_HEIGHT,
                "width": PNG_WIDTH,
                "height": PNG_HEIGHT,
            },
            "virtual_screen": {
                "left": 0,
                "top": 0,
                "right": 1920,
                "bottom": 1080,
                "width": 1920,
                "height": 1080,
            },
            "fully_onscreen": True,
            "hwnd": hwnd,
            "pid": pid,
            "title": title,
            "visible": True,
            "owned_by_pid": True,
            "live": True,
            "captured_before_stop": True,
            "mechanism": overlay.WINDOW_CAPTURE_MECHANISM,
            "cropped_to_hwnd": True,
            "human_visual_review": overlay.HUMAN_REVIEW_PENDING,
            "language_claim": overlay.LANGUAGE_CLAIM_PENDING,
        }

    def stop_ordinary(self, pid: int) -> dict:
        self.stopped.append(pid)
        return {"terminated": self.terminated, "exit_code": 0 if self.terminated else None}

    def now(self) -> float:
        self.clock += 1.0
        return self.clock

    def sleep(self, seconds: float) -> None:
        pass


def _pe_bytes(arch: str) -> bytes:
    machine = 0x8664 if arch == "x64" else 0xAA64
    header = bytearray(0x40 + 6)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    header[0x40:0x44] = b"PE\0\0"
    header[0x44:0x46] = machine.to_bytes(2, "little")
    return bytes(header) + b"payload"


def make_real_manifest(root: Path, arch: str = "x64", target: str = "windows-x64") -> dict:
    scratch = root / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    sides = {}
    for side, version, ref in (
        ("old", overlay.OLD_VERSION, overlay.OLD_REF),
        ("new", overlay.NEW_VERSION, REVIEWED_SHA),
    ):
        directory = scratch / side
        directory.mkdir()
        installer_bytes = f"{side}-installer".encode()
        staged_bytes = _pe_bytes(arch) + side.encode()
        installer = directory / f"alloto-desktop_{version}_{arch}-setup.exe"
        staged = directory / "alloto-desktop.exe"
        installer.write_bytes(installer_bytes)
        staged.write_bytes(staged_bytes)
        sides[side] = {
            "ref": ref,
            "version": version,
            "installer": {
                "path": str(installer),
                "name": installer.name,
                "bytes": len(installer_bytes),
                "sha256": _sha(installer_bytes),
            },
            "staged_binary": {
                "path": str(staged),
                "sha256": _sha(staged_bytes),
                "pe_machine": arch,
            },
            "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
            "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
            "external_build": make_external_build(version, _sha(installer_bytes), arch),
        }
    manifest = {
        "schema": overlay.BUILD_SCHEMA,
        "target": target,
        "arch": arch,
        "tool": {"path": r"C:\tool\cargo-packager.exe", "version": contract.PINNED_TOOL_VERSION},
        "reviewed_sha": REVIEWED_SHA,
        "old": sides["old"],
        "new": sides["new"],
        "old_cache_moved_to": None,
        "non_claims": [],
    }
    path = scratch / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def make_branch_real_manifest(root: Path, arch: str = "x64", target: str = "windows-x64") -> dict:
    manifest = make_real_manifest(root, arch, target)
    manifest["mode"] = overlay.MODE_PREFERENCES_KEY
    manifest["source_ref"] = overlay.PREFERENCES_KEY_SOURCE_REF
    for side in ("old", "new"):
        manifest[side]["ref"] = overlay.PREFERENCES_KEY_SOURCE_REF
    path = root / "scratch" / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def fake_helper_runner(fail_command: str | None = None):
    outcomes = {
        "preflight": "missing",
        "seed": "seeded",
        "read-old": "match",
        "replace": "replaced",
        "remove": "removed",
        "cleanup": "clean",
    }
    clock = [100.0]

    def run(helper_path, command, *, timeout=120):
        started = clock[0]
        clock[0] += 2.0
        if command == fail_command:
            return {
                "command": command,
                "exit_code": 1,
                "outcome": None,
                "started_unix": started,
                "finished_unix": started + 1.0,
            }
        return {
            "command": command,
            "exit_code": 0,
            "outcome": outcomes[command],
            "started_unix": started,
            "finished_unix": started + 1.0,
        }

    return run


FAKE_HELPER = {
    "example": overlay.CREDENTIAL_HELPER_EXAMPLE,
    "filename": overlay.CREDENTIAL_HELPER_FILENAME,
    "path": r"C:\repo\target\x86_64-pc-windows-msvc\debug\examples\windows_overlay_credential_probe.exe",
    "sha256": "b" * 64,
    "pe_machine": "x64",
    "source_sha": REVIEWED_SHA,
}


class WindowsOverlayBackendTests(unittest.TestCase):
    def test_reads_the_installed_executable_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            exe = Path(directory) / "alloto-desktop.exe"
            backend = trial.WindowsOverlayBackend()
            self.assertIsNone(backend.file_sha256(str(exe)))
            exe.write_bytes(b"abc")
            self.assertEqual(
                backend.file_sha256(str(exe)),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )

    def test_toolhelp_requires_a_complete_process_list(self) -> None:
        for first, image, next_error, expected in (
            (False, "other.exe", 18, None),
            (True, "other.exe", 5, None),
            (True, "alloto-desktop.exe", 5, None),
            (True, "other.exe", None, None),
            (True, "other.exe", 18, []),
            (True, "ALLOTO-DESKTOP.EXE", 18, [{"pid": 123, "image": "ALLOTO-DESKTOP.EXE"}]),
        ):
            with self.subTest(first=first, image=image, next_error=next_error):
                last_error = 18  # A stale ERROR_NO_MORE_FILES must not count as fresh.

                def set_last_error(value):
                    nonlocal last_error
                    last_error = value

                def first_entry(_snapshot, entry):
                    entry._obj.szExeFile = image
                    entry._obj.th32ProcessID = 123
                    return first

                def next_entry(_snapshot, _entry):
                    if next_error is not None:
                        set_last_error(next_error)
                    return False

                kernel32 = SimpleNamespace(
                    CreateToolhelp32Snapshot=Mock(return_value=1),
                    Process32FirstW=Mock(side_effect=first_entry),
                    Process32NextW=Mock(side_effect=next_entry),
                    CloseHandle=Mock(),
                )
                backend = trial.WindowsOverlayBackend()
                with (
                    patch.object(trial, "os", SimpleNamespace(name="nt")),
                    patch.object(ctypes, "WinDLL", return_value=kernel32, create=True) as load,
                    patch.object(ctypes, "get_last_error", lambda: last_error, create=True),
                    patch.object(ctypes, "set_last_error", set_last_error, create=True),
                ):
                    actual = backend.matching_processes()
                kernel32.CloseHandle.assert_called_once_with(1)
                load.assert_called_once_with("kernel32", use_last_error=True)
                self.assertEqual(actual, expected)


class HelperOutputTests(unittest.TestCase):
    def test_accepts_only_exact_helper_stdout_per_command(self) -> None:
        cases = (
            ("preflight", "preflight=missing\n", "missing"),
            ("preflight", "preflight=missing\r\n", "missing"),
            ("seed", "seed=stored-and-verified\n", "seeded"),
            ("read-old", "read-old=match\n", "match"),
            ("replace", "replace=stored-b-and-verified\n", "replaced"),
            ("remove", "remove=removed-and-missing\n", "removed"),
            ("cleanup", "cleanup=already-missing\n", "clean"),
            ("cleanup", "cleanup=removed-and-missing\n", "clean"),
        )
        for command, output, expected in cases:
            with self.subTest(command=command, output=output):
                self.assertEqual(trial.canonical_helper_outcome(command, output), expected)

    def test_refuses_unknown_or_contradictory_helper_output(self) -> None:
        for command, output in (
            ("preflight", "PRESENT"),
            ("preflight", "OK"),
            ("preflight", ""),
            ("preflight", "preflight=present\n"),
            ("preflight", "preflight=missing\nextra\n"),
            ("preflight", '{"command":"preflight","outcome":"missing"}'),
            ("preflight", "PREFLIGHT_MISSING"),
            ("seed", "MISSING"),
            ("seed", "SEEDED_A"),
            ("seed", "STORED"),
            ("seed", "seed=verify-mismatch\n"),
            ("read-old", "MISMATCH"),
            ("read-old", "READ_OLD_MATCH"),
            ("replace", "UNKNOWN"),
            ("replace", "ok"),
            ("replace", "replace=verify-b-mismatch\n"),
            ("remove", "PRESENT"),
            ("remove", "MISSING"),
            ("remove", "remove=expected-b-missing\n"),
            ("cleanup", "ERROR"),
            ("cleanup", "cleanup=unknown-entry\n"),
            ("cleanup", '{"ok":true}'),
            ("unknown", "MISSING"),
        ):
            with self.subTest(command=command, output=output):
                self.assertIsNone(trial.canonical_helper_outcome(command, output))


class HelperProvenanceTests(unittest.TestCase):
    def test_binds_helper_to_exact_trial_target_path_pe_and_head(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = (
                root
                / "target"
                / overlay.RUST_TARGETS["windows-x64"]
                / "debug"
                / "examples"
                / overlay.CREDENTIAL_HELPER_FILENAME
            )
            helper.parent.mkdir(parents=True)
            helper.write_bytes(_pe_bytes("x64"))
            with patch.object(overlay, "git_head", return_value=REVIEWED_SHA):
                info = trial.helper_provenance(
                    root, helper, "windows-x64", REVIEWED_SHA
                )
            self.assertEqual(info["pe_machine"], "x64")
            self.assertEqual(info["source_sha"], REVIEWED_SHA)
            self.assertEqual(info["filename"], overlay.CREDENTIAL_HELPER_FILENAME)
            with patch.object(overlay, "git_head", return_value=REVIEWED_SHA):
                with self.assertRaises(trial.TrialRefused):
                    trial.helper_provenance(root, root / "elsewhere.exe", "windows-x64", REVIEWED_SHA)
                with self.assertRaises(trial.TrialRefused):
                    trial.helper_provenance(root, helper, "windows-arm64", REVIEWED_SHA)


class HostedGuardTests(unittest.TestCase):
    def test_refuses_off_the_hosted_lane_before_any_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = make_real_manifest(root)
            observation = root / "fresh" / "observation.json"

            class Refusing(FakeOverlayBackend):
                def resolve_known_folder(self) -> str:  # pragma: no cover - must not run
                    raise AssertionError("account lookup must not run off the hosted lane")

            for environ in (
                {},
                {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"},
                {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
            ):
                with self.subTest(environ=environ), patch.dict(os.environ, environ, clear=True):
                    with self.assertRaises(trial.TrialRefused):
                        trial.run_overlay(
                            REPO_ROOT,
                            "windows-x64",
                            root / "scratch" / "manifest.json",
                            observation,
                            Refusing(manifest),
                            reviewed_sha=REVIEWED_SHA,
                        )
                    self.assertFalse(observation.parent.exists())


class OverlayRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="alloto-overlay-trial-"))
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        environ = patch.dict(
            os.environ,
            {
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_TEMP": str(self.directory),
                **TRUSTED_ENV,
            },
        )
        environ.start()
        self.addCleanup(environ.stop)
        self.manifest = make_real_manifest(self.directory)
        self.manifest_path = self.directory / "scratch" / "manifest.json"
        self.observation_path = self.directory / "fresh" / "observation.json"

    def run_fake(self, backend: FakeOverlayBackend) -> tuple[dict, list[str]]:
        return trial.run_overlay(
            REPO_ROOT,
            "windows-x64",
            self.manifest_path,
            self.observation_path,
            backend,
            reviewed_sha=REVIEWED_SHA,
        )

    def run_branch_fake(
        self,
        backend: FakeOverlayBackend,
        *,
        helper_runner=None,
        helper_info=None,
        evidence_dir: Path | None = None,
        observation_path: Path | None = None,
        manifest_path: Path | None = None,
    ) -> tuple[dict, list[str]]:
        evidence = evidence_dir or (self.directory / "evidence-branch")
        observation = observation_path or (self.directory / "fresh-branch" / "observation.json")
        manifest = manifest_path or self.manifest_path
        runner = helper_runner or fake_helper_runner()
        with (
            patch.dict(os.environ, BRANCH_ENV, clear=False),
            patch.object(trial, "helper_provenance", return_value=helper_info or FAKE_HELPER),
            patch.object(trial, "_run_helper_command", side_effect=runner),
        ):
            return trial.run_overlay(
                REPO_ROOT,
                "windows-x64",
                manifest,
                observation,
                backend,
                reviewed_sha=REVIEWED_SHA,
                mode=overlay.MODE_PREFERENCES_KEY,
                helper_path=Path(
                    r"C:\repo\target\x86_64-pc-windows-msvc\debug\examples\windows_overlay_credential_probe.exe"
                ),
                evidence_dir=evidence,
            )

    def make_branch_manifest_path(self, name: str = "branch") -> Path:
        root = self.directory / name
        root.mkdir()
        manifest = make_branch_real_manifest(root)
        self.branch_manifest = manifest
        return root / "scratch" / "manifest.json"

    def test_complete_overlay_passes_the_contract(self) -> None:
        backend = FakeOverlayBackend(self.manifest)
        observation, run_errors = self.run_fake(backend)
        self.assertEqual(run_errors, [])
        self.assertEqual([step["name"] for step in observation["steps"]], list(overlay.STEP_ORDER))
        self.assertEqual(backend.install_calls, [("old_install", ["/S", "/NS"]), ("new_overlay", ["/S", "/NS"])])
        self.assertEqual(len(backend.started), 2)
        self.assertEqual(len(backend.stopped), 2)
        errors, _facts, _notes = overlay.evaluate(observation, CONFIG, reviewed_sha=REVIEWED_SHA)
        self.assertEqual(errors, [])

    def test_arm64_overlay_passes(self) -> None:
        arm_root = self.directory / "arm"
        arm_root.mkdir()
        manifest = make_real_manifest(arm_root, "arm64", "windows-arm64")
        manifest_path = arm_root / "scratch" / "manifest.json"
        observation_path = arm_root / "fresh" / "observation.json"
        backend = FakeOverlayBackend(manifest)
        observation, run_errors = trial.run_overlay(
            REPO_ROOT,
            "windows-arm64",
            manifest_path,
            observation_path,
            backend,
            reviewed_sha=REVIEWED_SHA,
        )
        self.assertEqual(run_errors, [])
        errors, _facts, _notes = overlay.evaluate(observation, CONFIG, reviewed_sha=REVIEWED_SHA)
        self.assertEqual(errors, [])

    def test_existing_data_root_refuses_before_writes(self) -> None:
        backend = FakeOverlayBackend(self.manifest, data_parent_exists=True)
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(backend)
        self.assertEqual(backend.install_calls, [])
        self.assertIsNone(backend.settings_bytes)
        written = json.loads(self.observation_path.read_text(encoding="utf-8"))
        self.assertIn("precondition failed", written["aborted"])

    def test_existing_registry_key_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(FakeOverlayBackend(self.manifest, saved_key_exists=True))

    def test_existing_start_menu_destination_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(
                FakeOverlayBackend(
                    self.manifest, start_menu=[KNOWN + r"\Start Menu\Programs\Alloto.lnk"]
                )
            )

    def test_redirected_path_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(FakeOverlayBackend(self.manifest, redirected=[DEFAULT_ROOT]))

    def test_preexisting_matching_process_refuses_before_any_install(self) -> None:
        backend = FakeOverlayBackend(
            self.manifest,
            matching=[
                {
                    "pid": 4321,
                    "image": "alloto-desktop.exe",
                    "path": DEFAULT_ROOT + r"\alloto-desktop.exe",
                }
            ],
        )
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(backend)
        self.assertEqual(backend.install_calls, [])
        self.assertEqual(backend.started, [])
        written = json.loads(self.observation_path.read_text(encoding="utf-8"))
        self.assertIn("no_matching_alloto_process", written["aborted"])

    def test_uncertain_process_enumeration_refuses_before_any_install(self) -> None:
        backend = FakeOverlayBackend(self.manifest, process_enumeration_failed=True)
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(backend)
        self.assertEqual(backend.install_calls, [])
        self.assertEqual(backend.started, [])
        written = json.loads(self.observation_path.read_text(encoding="utf-8"))
        self.assertIn("no_matching_alloto_process", written["aborted"])

    def test_unconfirmed_old_stop_blocks_the_overlay(self) -> None:
        backend = FakeOverlayBackend(self.manifest, terminated=False)
        observation, run_errors = self.run_fake(backend)
        self.assertTrue(any("not terminated" in error for error in run_errors), run_errors)
        self.assertEqual([step["name"] for step in observation["steps"]], ["old_install", "old_launch"])
        self.assertEqual(backend.install_calls, [("old_install", ["/S", "/NS"])])
        self.assertEqual(len(backend.started), 1)

    def test_a_process_appearing_after_launch_blocks_the_overlay(self) -> None:
        backend = FakeOverlayBackend(
            self.manifest,
            matching_after_launch=[
                {
                    "pid": 5555,
                    "image": "alloto-desktop.exe",
                    "path": DEFAULT_ROOT + r"\alloto-desktop.exe",
                }
            ],
        )
        observation, run_errors = self.run_fake(backend)
        self.assertTrue(any("new_overlay" in error for error in run_errors), run_errors)
        self.assertEqual([step["name"] for step in observation["steps"]], ["old_install", "old_launch"])
        self.assertEqual(backend.install_calls, [("old_install", ["/S", "/NS"])])
        self.assertEqual(backend.stopped, [1001])

    def test_manifest_digest_mismatch_refuses_before_install(self) -> None:
        installer = Path(self.manifest["old"]["installer"]["path"])
        installer.write_bytes(b"tampered")
        backend = FakeOverlayBackend(self.manifest)
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(backend)
        self.assertEqual(backend.install_calls, [])

    def test_a_missing_visible_window_fails_without_hiding_observations(self) -> None:
        backend = FakeOverlayBackend(self.manifest, window_found=False)
        observation, run_errors = self.run_fake(backend)
        self.assertTrue(any("visible window" in error for error in run_errors), run_errors)
        written = json.loads(self.observation_path.read_text(encoding="utf-8"))
        self.assertEqual(len(written["steps"]), 4)
        errors, _facts, _notes = overlay.evaluate(written, CONFIG, reviewed_sha=REVIEWED_SHA)
        self.assertTrue(any("no ordinary visible window" in error for error in errors), errors)

    def test_nonzero_old_install_stops_before_launch(self) -> None:
        backend = FakeOverlayBackend(self.manifest, nonzero_step="old_install")
        observation, run_errors = self.run_fake(backend)
        self.assertTrue(any("did not exit 0" in error for error in run_errors), run_errors)
        self.assertEqual(backend.started, [])
        self.assertEqual([step["name"] for step in observation["steps"]], ["old_install"])

    def test_no_step_passes_r_or_d(self) -> None:
        backend = FakeOverlayBackend(self.manifest)
        self.run_fake(backend)
        for _name, args in backend.install_calls:
            self.assertNotIn("/R", args)
            self.assertFalse(any(argument.startswith("/D=") for argument in args))

    def test_refuses_on_a_non_windows_host(self) -> None:
        err = __import__("io").StringIO()
        with patch.object(trial.trial, "is_windows_host", return_value=False), __import__(
            "contextlib"
        ).redirect_stderr(err):
            code = trial.main(
                [
                    "--target",
                    "windows-x64",
                    "--manifest",
                    str(self.manifest_path),
                    "--observation",
                    str(self.observation_path),
                    "--reviewed-sha",
                    REVIEWED_SHA,
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("native Windows", err.getvalue())
        self.assertFalse(self.observation_path.exists())

    def test_static_contract_of_the_overlay_runner(self) -> None:
        source = (NATIVE_DIR / "run_overlay_trial.py").read_text(encoding="utf-8")
        self.assertIn("SHGetKnownFolderPath", source)
        self.assertIn("EnumWindows", source)
        self.assertIn("GetWindowThreadProcessId", source)
        self.assertIn("IsWindowVisible", source)
        self.assertIn("CreateToolhelp32Snapshot", source)
        self.assertIn("matching_processes", source)
        # Only the owned Popen handle may be stopped; no arbitrary process mutation.
        for forbidden in ("TerminateProcess", "taskkill", "os.kill", "psutil"):
            self.assertNotIn(forbidden, source)
        self.assertNotRegex(source, r"(?i)\bLOCALAPPDATA\b\s*=")
        self.assertIn("trial.hosted_runner_errors()", source)
        self.assertLess(
            source.index("runner_errors = trial.hosted_runner_errors()"),
            source.index("known_raw = backend.resolve_known_folder()"),
        )
        self.assertIn('["/S", "/NS"]', source)
        self.assertNotIn('"/R"', source)
        self.assertNotIn('"/D=', source)
        for required in (
            "CopyFromScreen",
            "IsWindowVisible",
            "GetWindowThreadProcessId",
            "GetWindowRect",
            "Assert-LiveWindow",
            "CREDENTIAL_HELPER_EXAMPLE",
            "canonical_helper_outcome",
            "ACTUAL_PREFERENCES_KIND",
            "WINDOW_CAPTURE_FILENAME",
        ):
            self.assertIn(required, source)
        for forbidden in ("SendInput", "mouse_event", "keybd_event", "Vision", "OCR", "test-endpoint"):
            self.assertNotIn(forbidden, source)

    def test_branch_complete_overlay_passes_contract_and_writes_evidence(self) -> None:
        manifest_path = self.make_branch_manifest_path()
        backend = FakeOverlayBackend(self.branch_manifest)
        observation, run_errors = self.run_branch_fake(
            backend, manifest_path=manifest_path
        )
        self.assertEqual(run_errors, [])
        self.assertEqual([step["name"] for step in observation["steps"]], list(overlay.STEP_ORDER))
        self.assertEqual(
            backend.install_calls,
            [("old_install", ["/S", "/NS"]), ("new_overlay", ["/S", "/NS"])],
        )
        self.assertEqual(observation["mode"], overlay.MODE_PREFERENCES_KEY)
        self.assertEqual(observation["settings"]["payload_kind"], overlay.ACTUAL_PREFERENCES_KIND)
        self.assertEqual(observation["settings"]["existed_before"], False)
        self.assertEqual(
            observation["settings"]["initial_sha256"],
            observation["settings"]["final_sha256"],
        )
        self.assertEqual(
            [item["name"] for item in observation["credential"]["commands"]],
            [item["name"] for item in overlay.CREDENTIAL_COMMANDS],
        )
        self.assertTrue(observation["credential"]["preflight_before_mutation"])
        self.assertEqual(len(backend.capture_calls), 1)
        self.assertNotIn("window_capture", observation["steps"][1]["launch"])
        capture = observation["steps"][3]["launch"]["window_capture"]
        self.assertEqual(capture["pid"], observation["steps"][3]["launch"]["pid"])
        self.assertEqual(capture["hwnd"], observation["steps"][3]["launch"]["visible_window"]["hwnd"])
        self.assertEqual(capture["human_visual_review"], overlay.HUMAN_REVIEW_PENDING)
        self.assertEqual(capture["language_claim"], overlay.LANGUAGE_CLAIM_PENDING)
        self.assertEqual(capture["post_stop_sha256"], capture["png_sha256"])
        errors, facts, notes = overlay.evaluate(
            observation,
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )
        self.assertEqual(errors, [])
        self.assertTrue(any("actual-v1" in fact for fact in facts), facts)
        self.assertTrue(any("no UI Key recovery" in note for note in notes), notes)
        evidence = self.directory / "evidence-branch"
        self.assertEqual(sorted(path.name for path in evidence.iterdir()), sorted([overlay.WINDOW_CAPTURE_FILENAME, overlay.EVIDENCE_FILENAME]))
        self.assertEqual(overlay.verify_evidence_dir(evidence, observation), [])
        metadata = json.loads((evidence / overlay.EVIDENCE_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(metadata["window"]["png_sha256"], capture["png_sha256"])
        self.assertEqual(metadata["window"]["human_visual_review"], overlay.HUMAN_REVIEW_PENDING)
        self.assertEqual(metadata["window"]["language_claim"], overlay.LANGUAGE_CLAIM_PENDING)

    def test_branch_preflight_failure_aborts_before_seed_or_cleanup(self) -> None:
        manifest_path = self.make_branch_manifest_path("branch-preflight")
        backend = FakeOverlayBackend(self.branch_manifest)
        observation, run_errors = self.run_branch_fake(
            backend,
            helper_runner=fake_helper_runner(fail_command="preflight"),
            manifest_path=manifest_path,
        )
        self.assertTrue(any("credential preflight" in error for error in run_errors), run_errors)
        self.assertEqual([step["name"] for step in observation["steps"]], ["old_install"])
        self.assertEqual(
            [item["name"] for item in observation["credential"]["commands"]], ["preflight"]
        )
        self.assertFalse(observation["credential"]["preflight_before_mutation"])
        self.assertEqual(backend.started, [])
        self.assertEqual(backend.capture_calls, [])
        self.assertFalse((self.directory / "evidence-branch" / overlay.EVIDENCE_FILENAME).exists())

    def test_branch_refuses_an_existing_preferences_file_without_overwriting(self) -> None:
        manifest_path = self.make_branch_manifest_path("branch-existing")
        backend = FakeOverlayBackend(self.branch_manifest, settings_exists=True)
        with self.assertRaisesRegex(trial.TrialRefused, "already exists"):
            self.run_branch_fake(backend, manifest_path=manifest_path)
        self.assertEqual(backend.install_calls, [])
        self.assertEqual(backend.started, [])
        self.assertIsNone(backend.settings_bytes)

    def test_branch_capture_failure_stops_exact_pid_and_cleans_fixture(self) -> None:
        manifest_path = self.make_branch_manifest_path("branch-capture")
        backend = FakeOverlayBackend(self.branch_manifest, capture_fails=True)
        observation, run_errors = self.run_branch_fake(
            backend, manifest_path=manifest_path
        )
        self.assertTrue(any("window capture failed" in error for error in run_errors), run_errors)
        self.assertEqual(len(backend.capture_calls), 1)
        self.assertEqual(len(backend.stopped), 2)
        self.assertEqual(observation["steps"][3]["name"], "new_launch")
        self.assertNotIn("window_capture", observation["steps"][3]["launch"])
        self.assertEqual(observation["credential"]["commands"][-1]["name"], "cleanup")
        self.assertEqual(observation["credential"]["commands"][-1]["outcome"], "clean")
        self.assertFalse((self.directory / "evidence-branch" / overlay.EVIDENCE_FILENAME).exists())
        errors, _facts, _notes = overlay.evaluate(
            observation,
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )
        self.assertTrue(errors)

    def test_branch_requires_helper_and_evidence_dir_before_account_state(self) -> None:
        manifest_path = self.make_branch_manifest_path("branch-helper")
        with patch.dict(os.environ, BRANCH_ENV, clear=False):
            with self.assertRaisesRegex(trial.TrialRefused, "--helper"):
                trial.run_overlay(
                    REPO_ROOT,
                    "windows-x64",
                    manifest_path,
                    self.directory / "fresh-branch" / "observation.json",
                    FakeOverlayBackend(self.branch_manifest),
                    reviewed_sha=REVIEWED_SHA,
                    mode=overlay.MODE_PREFERENCES_KEY,
                )


if __name__ == "__main__":
    unittest.main()
