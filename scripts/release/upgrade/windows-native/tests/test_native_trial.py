#!/usr/bin/env python3
"""Offline orchestration tests for the Windows-native trial (fake native backend)."""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import layout_contract as contract  # noqa: E402
import preflight_windows as preflight  # noqa: E402
import run_native_trial as trial  # noqa: E402
from test_layout_contract import PLUGIN_DIGESTS  # noqa: E402

CONFIG = contract.load_config()
REPO_ROOT = TESTS_DIR.parents[4]
KNOWN = r"C:\Users\trial\AppData\Local"
DEFAULT_ROOT = KNOWN + r"\Alloto"
DATA_ROOT = KNOWN + r"\AllotoData\desktop"
CUSTOM_ROOT = r"D:\a\_temp\alloto-native-custom-install\Alloto"
STAGED_SHA = "2" * 64
INSTALLER_SHA = "1" * 64
EXTERNAL_BUILD = {
    "schema": contract.NSIS_EXTERNAL_BUILD_SCHEMA,
    "mode": contract.EXTERNAL_NSIS_MODE,
    "installer_name": f"alloto-desktop_{CONFIG['version']}_x64-setup.exe",
    "compiler": {
        "path": contract.NSIS_IMAGE_MAKENSIS,
        "version": "v3.10",
        "probe_exit_code": 0,
        "fallback_to_cargo_packager_toolchain": False,
    },
    "plugin_search": {
        "mechanism": "!addplugindir",
        "directory": KNOWN + r"\.cargo-packager\NSIS\Plugins\x86-unicode",
        "sha256": dict(PLUGIN_DIGESTS),
    },
    "rendered_template": {
        "path": (
            r"C:\repo\target\packager\windows-fake\out\.cargo-packager\nsis\x64"
            r"\installer.nsi"
        ),
        "sha256": "5" * 64,
    },
    "cargo_packager_built": {
        "name": f"alloto-desktop_{CONFIG['version']}_x64-setup.exe",
        "sha256": "6" * 64,
        "bytes": 8123456,
        "quarantined_path": (
            r"C:\repo\target\packager\windows-fake\out\.cargo-packager\nsis\x64"
            r"\cargo-packager-built"
        ),
    },
    "rebuilt": {
        "name": f"alloto-desktop_{CONFIG['version']}_x64-setup.exe",
        "sha256": INSTALLER_SHA,
        "bytes": 8123456,
    },
}


def enable_fixture_pins(test: unittest.TestCase) -> None:
    # Pins are committed as None; tests that exercise pin enforcement install
    # deterministic fixture digests. The hosted gate itself no longer refuses.
    test.enterContext(patch.dict(contract.NSIS_PLUGIN_PINS, PLUGIN_DIGESTS))


def _key(raw: str) -> tuple[str, ...]:
    return contract.parse_windows_path(raw, "fake path").key


class FakeBackend:
    """A deterministic stand-in for WindowsBackend; no filesystem or registry."""

    def __init__(
        self,
        *,
        known: str = KNOWN,
        env: str | None = KNOWN,
        custom: str = CUSTOM_ROOT,
        data_parent_exists: bool = False,
        default_root_exists: bool = False,
        custom_parent_exists: bool = False,
        saved_key_exists: bool = False,
        uninstall_key_exists: bool = False,
        default_view_key_exists: bool = False,
        start_menu_destinations: list[str] | None = None,
        redirected_paths: list[str] | None = None,
        nonzero_step: str | None = None,
        error_step: str | None = None,
    ) -> None:
        self.known = known
        self.env = env
        self.custom = custom
        self.data_parent_exists = data_parent_exists
        self.default_root_exists = default_root_exists
        self.custom_parent_exists = custom_parent_exists
        self.saved_key_exists = saved_key_exists
        self.uninstall_key_exists = uninstall_key_exists
        self.default_view_key_exists = default_view_key_exists
        self.start_menu = list(start_menu_destinations or [])
        self.redirected = list(redirected_paths or [])
        self.nonzero_step = nonzero_step
        self.error_step = error_step
        self.saved_root: str | None = None
        self.installs: dict[tuple[str, ...], dict[str, object]] = {}
        self.witness_bytes: bytes | None = None
        self.external_build: dict[str, object] = copy.deepcopy(EXTERNAL_BUILD)
        self.sleeps: list[float] = []
        self.run_calls: list[tuple[str, list[str]]] = []
        self.clock_ns = 1_000_000_000
        self.clock = 1_000.0

    def os_info(self) -> dict[str, object]:
        return {"platform": "Windows", "machine": "AMD64", "release": "10", "python": "3.12.10"}

    def packager_probe(self) -> dict[str, object]:
        return {
            "tool_path": r"C:\hostedtoolcache\cargo-packager.exe",
            "tool_version": contract.PINNED_TOOL_VERSION,
            "tool_probe_exit_code": 0,
        }

    def packaging_inputs(self, repo_root: Path, target: str) -> dict[str, object]:
        arch = {"windows-x64": "x64", "windows-arm64": "arm64"}[target]
        name = f"alloto-desktop_{CONFIG['version']}_{arch}-setup.exe"
        return {
            "installer": {
                "path": rf"C:\repo\target\packager\windows-fake\out\{name}",
                "name": name,
                "bytes": 8123456,
                "sha256": INSTALLER_SHA,
                "staged_binary_path": r"C:\repo\target\packager\windows-fake\bin\alloto-desktop.exe",
                "staged_binary_sha256": STAGED_SHA,
            },
            "external_build": self.external_build,
            "crate_archive_path": r"C:\cargo\registry\cache\index\cargo-packager-0.11.8.crate",
            "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
            "template_path": r"C:\cargo\registry\src\index\cargo-packager-0.11.8\src\package\nsis\installer.nsi",
            "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
        }

    def resolve_known_folder(self) -> str:
        return self.known

    def nsis_plugin_digests(self, local_app_data: str) -> dict[str, str]:
        return dict(PLUGIN_DIGESTS)

    def nsis_preference(self) -> dict[str, object]:
        return {
            "preferred_order": ["image", "choco"],
            "image_makensis": contract.NSIS_IMAGE_MAKENSIS,
            "image_present": True,
            "choco_package": contract.PINNED_CHOCO_NSIS_PACKAGE,
            "choco_version": contract.PINNED_CHOCO_NSIS_VERSION,
            "cargo_packager_external_input": contract.CARGO_PACKAGER_EXTERNAL_NSIS_SUPPORTED,
            "compiler_selection": contract.EXTERNAL_NSIS_MODE,
        }

    def env_local_appdata(self) -> str | None:
        return self.env

    def custom_target(self) -> str:
        return self.custom

    def path_lexists(self, path: str) -> bool:
        key = _key(path)
        existing = set()
        if self.data_parent_exists:
            existing.add(_key(str(contract.parse_windows_path(DATA_ROOT, "data").parent)))
        if self.default_root_exists:
            existing.add(_key(DEFAULT_ROOT))
        if self.custom_parent_exists:
            existing.add(_key(str(contract.parse_windows_path(self.custom, "custom").parent)))
        return key in existing

    def registry_keys(self) -> dict[str, object]:
        saved = self.saved_key_exists or self.default_view_key_exists
        uninstall = self.uninstall_key_exists or self.default_view_key_exists
        return {
            "saved_location_key_exists": saved,
            "uninstall_key_exists": uninstall,
            "views": {
                "default": {
                    "saved_location_key_exists": self.default_view_key_exists,
                    "uninstall_key_exists": self.default_view_key_exists,
                },
                "view64": {
                    "saved_location_key_exists": self.saved_key_exists,
                    "uninstall_key_exists": self.uninstall_key_exists,
                },
                "view32": {
                    "saved_location_key_exists": False,
                    "uninstall_key_exists": False,
                },
            },
        }

    def start_menu_destinations(self, product_name: str) -> list[str]:
        return list(self.start_menu)

    def redirected_install_paths(self, paths: list[str]) -> list[str]:
        return list(self.redirected)

    def create_witness(
        self, data_parent: str, data_root: str, witness_path: str, payload: bytes
    ) -> None:
        if self.data_parent_exists:
            raise AssertionError("create_witness must not run when AllotoData exists")
        self.witness_bytes = payload

    def snapshot_witness(self, witness_path: str) -> dict[str, object]:
        if self.witness_bytes is None:
            return {"exists": False, "sha256": None, "bytes": None}
        import hashlib

        return {
            "exists": True,
            "sha256": hashlib.sha256(self.witness_bytes).hexdigest(),
            "bytes": len(self.witness_bytes),
        }

    def run_installer(self, installer: str, args: list[str]) -> tuple[int | None, str | None]:
        step_names = ["default_install", "default_overwrite", "custom_install", "custom_overwrite"]
        index = len(self.run_calls)
        name = step_names[index]
        self.run_calls.append((name, list(args)))
        custom_value = next(
            (argument[len("/D=") :] for argument in args if argument.startswith("/D=")),
            None,
        )
        target = custom_value or self.saved_root or DEFAULT_ROOT
        self.clock_ns += 1_000_000_000
        self.installs[_key(target)] = {"root": target, "mtime": self.clock_ns}
        self.saved_root = target
        if name == self.nonzero_step:
            return 1, None
        if name == self.error_step:
            return None, "simulated installer failure"
        return 0, None

    def read_registry_views(self) -> dict[str, dict[str, object]]:
        empty = {
            "uninstall_key_exists": False,
            "install_location_raw": None,
            "uninstall_string_raw": None,
            "display_version": None,
            "display_name": None,
            "saved_location_key_exists": False,
            "saved_location_raw": None,
        }
        if self.saved_root is None:
            return {"view64": dict(empty), "view32": dict(empty)}
        populated = {
            "uninstall_key_exists": True,
            "install_location_raw": f'"{self.saved_root}"',
            "uninstall_string_raw": f'"{self.saved_root}\\uninstall.exe"',
            "display_version": CONFIG["version"],
            "display_name": "Alloto",
            "saved_location_key_exists": True,
            "saved_location_raw": self.saved_root,
        }
        return {"view64": populated, "view32": dict(empty)}

    def snapshot_install_files(self, root: str) -> dict[str, object]:
        state = self.installs.get(_key(root))
        if state is None:
            return {
                "root": root,
                "root_exists": False,
                "app_exe_exists": False,
                "app_exe_sha256": None,
                "uninstaller_exists": False,
                "uninstaller_sha256": None,
                "uninstaller_modified_ns": None,
            }
        return {
            "root": root,
            "root_exists": True,
            "app_exe_exists": True,
            "app_exe_sha256": STAGED_SHA,
            "uninstaller_exists": True,
            "uninstaller_sha256": "4" * 64,
            "uninstaller_modified_ns": state["mtime"],
        }

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)

    def now(self) -> float:
        self.clock += 0.5
        return self.clock


class AcceptancePolicyTests(unittest.TestCase):
    """The hosted run supersedes the old NSIS provenance gate."""

    def test_readiness_prefers_image_then_choco_and_never_refuses(self) -> None:
        policy = contract.trial_readiness()
        self.assertEqual(policy["preferred_order"], ["image", "choco"])
        self.assertEqual(policy["choco_package"], "nsis")
        self.assertFalse(policy["cargo_packager_external_input"])
        self.assertEqual(policy["trial_compiler_selection"], contract.EXTERNAL_NSIS_MODE)
        self.assertIn("!addplugindir", policy["residual_blocker"])

    def test_committed_pins_still_validate_crate_and_template(self) -> None:
        errors = contract.packager_digest_errors(
            {
                "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
                "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
                "nsis_plugin_sha256": dict(PLUGIN_DIGESTS),
            }
        )
        self.assertEqual(errors, [])

    def test_committed_unpinned_plugins_accept_observed_digests(self) -> None:
        # The committed pins are None; observed plugin bytes are recorded, not
        # turned into a trust claim, so a complete observation still passes.
        self.assertTrue(all(pin is None for pin in contract.NSIS_PLUGIN_PINS.values()))
        errors = contract.packager_digest_errors(
            {
                "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
                "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
                "nsis_plugin_sha256": dict(PLUGIN_DIGESTS),
            }
        )
        self.assertEqual(errors, [])


class NativeTrialTests(unittest.TestCase):
    def setUp(self) -> None:
        environ = patch.dict(
            os.environ,
            {
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_TEMP": str(Path(tempfile.gettempdir())),
            },
        )
        environ.start()
        self.addCleanup(environ.stop)

        enable_fixture_pins(self)

    def test_refuses_outside_the_hosted_lane_before_reading_any_account_state(self) -> None:
        backend = FakeBackend()
        for method in (
            "resolve_known_folder",
            "registry_keys",
            "start_menu_destinations",
            "redirected_install_paths",
            "packaging_inputs",
            "nsis_plugin_digests",
            "packager_probe",
            "create_witness",
            "run_installer",
        ):
            self.enterContext(
                patch.object(
                    backend,
                    method,
                    side_effect=AssertionError(f"must not call {method} off the hosted lane"),
                )
            )
        directory = tempfile.mkdtemp(prefix="alloto-native-hosted-guard-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        observation_path = Path(directory) / "observation.json"
        cases = (
            (
                {"RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": directory},
                "GitHub Actions",
            ),
            (
                {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": directory},
                "github-hosted",
            ),
            (
                {
                    "GITHUB_ACTIONS": "true",
                    "RUNNER_ENVIRONMENT": "self-hosted",
                    "RUNNER_TEMP": directory,
                },
                "github-hosted",
            ),
            (
                {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
                "RUNNER_TEMP",
            ),
        )
        for environ, needle in cases:
            with self.subTest(needle=needle), patch.dict(os.environ, environ, clear=True):
                with self.assertRaisesRegex(trial.TrialRefused, needle):
                    trial.run_trial(REPO_ROOT, "windows-x64", observation_path, backend)
                self.assertFalse(observation_path.exists())

    def run_fake(self, backend: FakeBackend | None = None) -> tuple[dict, list[str], FakeBackend, Path]:
        backend = backend or FakeBackend()
        directory = tempfile.mkdtemp(prefix="alloto-native-test-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        observation_path = Path(directory) / "observation.json"
        observation, errors = trial.run_trial(
            REPO_ROOT, "windows-x64", observation_path, backend
        )
        return observation, errors, backend, observation_path

    def test_full_trial_observes_both_roots_and_passes_the_contract(self) -> None:
        observation, errors, backend, observation_path = self.run_fake()
        self.assertEqual(errors, [])
        self.assertTrue(observation_path.is_file())
        self.assertEqual(
            [step["name"] for step in observation["steps"]],
            list(contract.STEP_ORDER),
        )
        self.assertEqual(observation["steps"][0]["observed_install_root"], DEFAULT_ROOT)
        self.assertEqual(observation["steps"][1]["observed_install_root"], DEFAULT_ROOT)
        self.assertEqual(observation["steps"][2]["observed_install_root"], CUSTOM_ROOT)
        self.assertEqual(observation["steps"][3]["observed_install_root"], CUSTOM_ROOT)
        self.assertEqual(backend.run_calls[2][1], ["/S", "/NS", f"/D={CUSTOM_ROOT}"])
        self.assertEqual(backend.run_calls[3][1], ["/S", "/NS"])
        self.assertEqual(len(backend.sleeps), 2)
        self.assertTrue(backend.sleeps[0] >= 1.0)
        provisioning = observation["nsis_provisioning"]
        self.assertEqual(provisioning["preferred_order"], ["image", "choco"])
        self.assertEqual(provisioning["compiler_selection"], contract.EXTERNAL_NSIS_MODE)
        self.assertFalse(provisioning["cargo_packager_external_input"])
        self.assertIn("!addplugindir", provisioning["residual_plugin_gap"])
        self.assertEqual(provisioning["external_build"], backend.external_build)
        verdict_errors, _facts, _notes = contract.evaluate(observation, CONFIG)
        self.assertEqual(verdict_errors, [])

    def test_declared_input_mismatch_refuses_before_output_or_install(self) -> None:
        backend = FakeBackend()
        for method, field, value, diagnostic in (
            ("packaging_inputs", "crate_archive_sha256", "f" * 64, "crate archive digest"),
            ("packaging_inputs", "template_sha256", None, "NSIS installer template digest"),
            ("packager_probe", "tool_version", "cargo-packager 0.11.9", "tool version"),
            ("packager_probe", "tool_probe_exit_code", 1, "did not exit 0"),
        ):
            observed = {
                "packaging_inputs": backend.packaging_inputs(REPO_ROOT, "windows-x64"),
                "packager_probe": backend.packager_probe(),
                "nsis_plugin_digests": backend.nsis_plugin_digests(KNOWN),
            }[method]
            observed[field] = value
            with self.subTest(method=method, field=field), tempfile.TemporaryDirectory() as directory, patch.object(
                backend, method, return_value=observed
            ):
                output = Path(directory) / "fresh" / "observation.json"
                with self.assertRaisesRegex(trial.TrialRefused, diagnostic):
                    trial.run_trial(REPO_ROOT, "windows-x64", output, backend)
                self.assertFalse(output.parent.exists())
                self.assertIsNone(backend.witness_bytes)
                self.assertEqual(backend.run_calls, [])

    def test_preconditions_refuse_before_creating_or_installing(self) -> None:
        backend = FakeBackend(data_parent_exists=True)
        backend.witness_bytes = None
        directory = tempfile.mkdtemp(prefix="alloto-native-test-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        observation_path = Path(directory) / "observation.json"
        with self.assertRaises(trial.TrialRefused):
            trial.run_trial(REPO_ROOT, "windows-x64", observation_path, backend)
        self.assertEqual(backend.run_calls, [])
        self.assertIsNone(backend.witness_bytes)
        written = json.loads(observation_path.read_text(encoding="utf-8"))
        self.assertIn("precondition failed", written["aborted"])
        verdict_errors, _facts, _notes = contract.evaluate(written, CONFIG)
        self.assertEqual(len(verdict_errors), 1)
        self.assertIn("trial aborted", verdict_errors[0])

    def test_existing_default_install_root_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(FakeBackend(default_root_exists=True))

    def test_existing_registry_key_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(FakeBackend(saved_key_exists=True))

    def test_registry_key_in_default_view_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(FakeBackend(default_view_key_exists=True))

    def test_existing_start_menu_destination_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(
                FakeBackend(
                    start_menu_destinations=[KNOWN + r"\Start Menu\Programs\Alloto.lnk"]
                )
            )

    def test_redirected_install_path_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(
                FakeBackend(redirected_paths=[KNOWN + r"\AllotoData"])
            )

    def test_custom_target_overlapping_data_root_refuses_before_write(self) -> None:
        backend = FakeBackend(custom=DATA_ROOT + r"\Alloto")
        directory = tempfile.mkdtemp(prefix="alloto-native-test-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        observation_path = Path(directory) / "observation.json"
        with self.assertRaises(trial.TrialRefused):
            trial.run_trial(REPO_ROOT, "windows-x64", observation_path, backend)
        self.assertEqual(backend.run_calls, [])
        self.assertFalse(observation_path.exists())

    def test_custom_target_containing_data_root_refuses(self) -> None:
        with self.assertRaises(trial.TrialRefused):
            self.run_fake(FakeBackend(custom=KNOWN + r"\AllotoData"))

    def test_nonzero_installer_exit_stops_and_is_rejected(self) -> None:
        observation, errors, _backend, _path = self.run_fake(
            FakeBackend(nonzero_step="default_overwrite")
        )
        self.assertTrue(errors)
        self.assertEqual(
            [step["name"] for step in observation["steps"]],
            ["default_install", "default_overwrite"],
        )
        verdict_errors, _facts, _notes = contract.evaluate(observation, CONFIG)
        self.assertTrue(verdict_errors)

    def test_installer_error_stops_and_is_rejected(self) -> None:
        observation, errors, _backend, _path = self.run_fake(
            FakeBackend(error_step="custom_install")
        )
        self.assertTrue(errors)
        self.assertEqual(
            [step["name"] for step in observation["steps"]],
            ["default_install", "default_overwrite", "custom_install"],
        )
        self.assertEqual(
            observation["steps"][2]["error"], "simulated installer failure"
        )

    def test_witness_payload_is_explicitly_test_only(self) -> None:
        payload = trial._witness_payload("0123456789abcdef0123456789abcdef")
        document = json.loads(payload)
        self.assertIs(document["synthetic"], True)
        self.assertIn("never real user data", document["note"])
        self.assertEqual(document["nonce"], "0123456789abcdef0123456789abcdef")

    def test_sha256_file_matches_hashlib(self) -> None:
        import hashlib

        directory = tempfile.mkdtemp(prefix="alloto-native-hash-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        path = Path(directory) / "payload.bin"
        path.write_bytes(b"alloto witness bytes")
        self.assertEqual(trial.sha256_file(path), hashlib.sha256(path.read_bytes()).hexdigest())

    def test_choose_registry_root_requires_agreeing_views(self) -> None:
        empty = {
            "uninstall_key_exists": False,
            "install_location_raw": None,
            "uninstall_string_raw": None,
            "display_version": None,
            "display_name": None,
            "saved_location_key_exists": False,
            "saved_location_raw": None,
        }
        populated = dict(empty)
        populated.update(
            {
                "uninstall_key_exists": True,
                "install_location_raw": f'"{DEFAULT_ROOT}"',
                "uninstall_string_raw": f'"{DEFAULT_ROOT}\\uninstall.exe"',
                "display_version": CONFIG["version"],
                "saved_location_key_exists": True,
                "saved_location_raw": DEFAULT_ROOT,
            }
        )
        root, view = trial.choose_registry_root({"view64": populated, "view32": empty})
        self.assertEqual(root, DEFAULT_ROOT)
        self.assertEqual(view, "view64")
        other = dict(populated)
        other["install_location_raw"] = f'"{CUSTOM_ROOT}"'
        root, view = trial.choose_registry_root({"view64": populated, "view32": other})
        self.assertIsNone(root)
        self.assertIsNone(view)

    def test_platform_guard_refuses_on_non_windows(self) -> None:
        if sys.platform == "win32":
            self.skipTest("this guard is for development hosts")
        directory = tempfile.mkdtemp(prefix="alloto-native-guard-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        observation_path = Path(directory) / "observation.json"
        err = StringIO()
        with redirect_stderr(err):
            code = trial.main(
                ["--target", "windows-x64", "--observation", str(observation_path)]
            )
        self.assertEqual(code, 1)
        self.assertIn("native Windows", err.getvalue())
        self.assertFalse(observation_path.exists())

    def test_rebuild_evidence_plugin_digests_are_logged_not_matched(self) -> None:
        # No reviewed upstream SHA-256 pin exists, so a differing evidence digest
        # is an observation, not a refusal.
        backend = FakeBackend()
        backend.external_build["plugin_search"]["sha256"] = {
            path: "0" * 64 for path in PLUGIN_DIGESTS
        }
        directory = tempfile.mkdtemp(prefix="alloto-native-evidence-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        observation_path = Path(directory) / "observation.json"
        observation, run_errors = trial.run_trial(
            REPO_ROOT, "windows-x64", observation_path, backend
        )
        self.assertEqual(run_errors, [])
        self.assertEqual(
            observation["packager"]["nsis_plugin_sha256"], dict(PLUGIN_DIGESTS)
        )
        self.assertEqual(
            observation["nsis_provisioning"]["external_build"]["plugin_search"]["sha256"],
            {path: "0" * 64 for path in PLUGIN_DIGESTS},
        )

    def test_missing_plugin_bytes_are_recorded_as_none_without_a_gate(self) -> None:
        local_app_data = Path(tempfile.mkdtemp(prefix="alloto-plugin-cache-"))
        self.addCleanup(shutil.rmtree, local_app_data, ignore_errors=True)
        digests = trial.WindowsBackend().nsis_plugin_digests(str(local_app_data))
        self.assertEqual(digests, {path: None for path in PLUGIN_DIGESTS})

    def test_step_plan_never_auto_runs_the_app(self) -> None:
        for name, args, _settle in trial.STEP_PLAN:
            if args is not None:
                self.assertNotIn("/R", args, name)

    def test_static_contract_of_the_native_runner(self) -> None:
        source = (NATIVE_DIR / "run_native_trial.py").read_text(encoding="utf-8")
        self.assertIn("SHGetKnownFolderPath", source)
        self.assertIn("FOLDERID_LOCAL_APPDATA", source)
        self.assertNotRegex(source, r"(?i)\bLOCALAPPDATA\b\s*=")
        self.assertIn("if not is_windows_host()", source)
        self.assertIn('os.environ.get("GITHUB_ACTIONS") != "true"', source)
        self.assertIn('os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"', source)
        self.assertLess(
            source.index("runner_errors = hosted_runner_errors()"),
            source.index("known_raw = backend.resolve_known_folder()"),
        )
        self.assertIn("O_EXCL", source)
        self.assertIn("O_NOFOLLOW", source)
        self.assertIn("start_menu_destinations", source)
        self.assertIn("redirected_component", source)


class PreflightTests(unittest.TestCase):
    """The read-only lane must not require pins or reach package/install writes."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="alloto-preflight-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        environ = patch.dict(
            os.environ,
            {
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_TEMP": str(self.root),
            },
        )
        environ.start()
        self.addCleanup(environ.stop)
        self.output = self.root / "fresh" / "preflight.json"

    def _run(
        self, backend: FakeBackend | None = None
    ) -> tuple[dict[str, object], list[str], FakeBackend]:
        backend = backend or FakeBackend()
        for method in (
            "packaging_inputs",
            "nsis_plugin_digests",
            "packager_probe",
            "create_witness",
            "run_installer",
        ):
            self.enterContext(
                patch.object(
                    backend,
                    method,
                    side_effect=AssertionError(f"preflight must not call {method}"),
                )
            )
        observation, errors = preflight.run_preflight(
            REPO_ROOT, self.output, backend
        )
        return observation, errors, backend

    def test_clean_host_writes_only_a_read_only_witness(self) -> None:
        observation, errors, backend = self._run()
        self.assertEqual(errors, [])
        self.assertTrue(self.output.is_file())
        self.assertEqual(backend.witness_bytes, None)
        self.assertEqual(backend.run_calls, [])
        self.assertIs(observation["package_bytes_read"], False)
        self.assertIs(observation["installer_executed"], False)
        self.assertIs(observation["runtime_app_launched"], False)
        self.assertIs(observation["install_or_data_created"], False)
        self.assertIs(observation["clean"], True)
        self.assertEqual(observation["known_folder"]["path"], KNOWN)
        self.assertEqual(observation["runner"]["runner_environment"], "github-hosted")
        self.assertEqual(observation["derived"]["default_install_root"], DEFAULT_ROOT)
        self.assertEqual(observation["derived"]["data_root"], DATA_ROOT)
        self.assertEqual(observation["paths"]["data_parent"]["exists"], False)
        self.assertEqual(observation["paths"]["custom_target"]["exists"], False)
        written = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(preflight.evaluate_preflight(written), [])
        self.assertIn("not install-layout evidence", preflight.render_summary(written, []))

    def test_existing_default_or_custom_location_is_recorded_and_refused(self) -> None:
        for backend, needle in (
            (FakeBackend(default_root_exists=True), "default_install_root_absent"),
            (FakeBackend(custom_parent_exists=True), "custom_target_parent_absent"),
        ):
            with self.subTest(needle=needle):
                if self.output.parent.exists():
                    shutil.rmtree(self.output.parent)
                observation, errors, _backend = self._run(backend)
                self.assertTrue(any(needle in error for error in errors), errors)
                self.assertIs(observation["clean"], False)
                self.assertTrue(self.output.is_file())

    def test_existing_registry_or_start_menu_state_is_refused(self) -> None:
        for backend in (
            FakeBackend(saved_key_exists=True),
            FakeBackend(uninstall_key_exists=True),
            FakeBackend(default_view_key_exists=True),
            FakeBackend(
                start_menu_destinations=[KNOWN + r"\Start Menu\Programs\Alloto.lnk"]
            ),
        ):
            with self.subTest(backend=backend):
                if self.output.parent.exists():
                    shutil.rmtree(self.output.parent)
                _observation, errors, _backend = self._run(backend)
                self.assertTrue(errors)

    def test_redirected_path_is_refused(self) -> None:
        _observation, errors, _backend = self._run(
            FakeBackend(redirected_paths=[KNOWN + r"\AllotoData"])
        )
        self.assertTrue(any("redirected" in error for error in errors), errors)

    def test_environment_decoy_cannot_move_the_derived_paths(self) -> None:
        observation, errors, _backend = self._run(
            FakeBackend(env=r"D:\decoy\Local")
        )
        self.assertEqual(errors, [])
        self.assertEqual(observation["known_folder"]["path"], KNOWN)
        self.assertEqual(observation["derived"]["default_install_root"], DEFAULT_ROOT)
        self.assertIn("differs from native", observation["env_note"])
        self.assertNotIn(r"D:\decoy", json.dumps(observation["derived"]))

    def test_hosted_lane_is_required_before_collection(self) -> None:
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            with self.assertRaisesRegex(preflight.PreflightRefused, "GitHub Actions"):
                preflight.run_preflight(
                    REPO_ROOT, self.output, FakeBackend(), require_hosted_runner=True
                )
        self.assertFalse(self.output.parent.exists())

    def test_hosted_lane_requires_github_hosted_runner_environment(self) -> None:
        for value in (None, "", "self-hosted"):
            with self.subTest(value=value):
                env = {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": str(self.root)}
                if value is not None:
                    env["RUNNER_ENVIRONMENT"] = value
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(
                        preflight.PreflightRefused, "github-hosted"
                    ):
                        preflight.run_preflight(
                            REPO_ROOT, self.output, FakeBackend(), require_hosted_runner=True
                        )
                self.assertFalse(self.output.parent.exists())

    def test_caller_cannot_supply_a_summary_path(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            preflight.parse_args(
                ["--observation", "x", "--github-summary", "somewhere.json"]
            )

    def test_main_emits_the_report_for_the_workflow_step_summary(self) -> None:
        with patch.object(preflight, "is_windows_host", return_value=True), patch.object(
            preflight, "run_preflight", return_value=({}, [])
        ):
            out = StringIO()
            with redirect_stdout(out):
                code = preflight.main(["--observation", str(self.output)])
        self.assertEqual(code, 0)
        self.assertIn("### Windows native host preflight", out.getvalue())
        self.assertIn("Verdict: CLEAN", out.getvalue())
        self.assertFalse(self.output.exists())

    def test_direct_platform_guard_refuses_on_non_windows(self) -> None:
        if sys.platform == "win32":
            self.skipTest("this guard is for development hosts")
        err = StringIO()
        with redirect_stderr(err):
            code = preflight.main(["--observation", str(self.output)])
        self.assertEqual(code, 1)
        self.assertIn("native Windows", err.getvalue())
        self.assertFalse(self.output.exists())

    def test_source_has_no_package_installer_or_data_write_call(self) -> None:
        source = (NATIVE_DIR / "preflight_windows.py").read_text(encoding="utf-8")
        for forbidden in (
            "packaging_inputs",
            "nsis_plugin_digests",
            "packager_probe",
            "run_installer",
            "create_witness",
            "package-windows.ps1",
            "alloto-desktop_",
        ):
            self.assertNotIn(forbidden, source)
        self.assertIn("FOLDERID_LOCAL_APPDATA", source)
        self.assertIn("package_bytes_read", source)


class ObservationPathTests(unittest.TestCase):
    """The observation write must be confined, fresh and exclusive on refusal too."""

    def setUp(self) -> None:
        enable_fixture_pins(self)
        self.temp_root = Path(tempfile.gettempdir())
        environ = patch.dict(os.environ, {"RUNNER_TEMP": str(self.temp_root)})
        environ.start()
        self.addCleanup(environ.stop)
        self.root = Path(tempfile.mkdtemp(prefix="alloto-observe-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def _refuse(self, path: Path, backend: FakeBackend | None = None) -> FakeBackend:
        backend = backend or FakeBackend()
        with self.assertRaises(trial.TrialRefused):
            trial.run_trial(REPO_ROOT, "windows-x64", path, backend)
        return backend

    def test_outside_the_runner_temp_root_is_refused(self) -> None:
        outside = REPO_ROOT / "observation-should-not-exist.json"
        self.addCleanup(outside.unlink, missing_ok=True)
        backend = self._refuse(outside)
        self.assertEqual(backend.run_calls, [])
        self.assertFalse(outside.exists())

    def test_existing_output_is_not_overwritten(self) -> None:
        path = self.root / "observation.json"
        path.write_text("sentinel")
        self._refuse(path)
        self.assertEqual(path.read_text(), "sentinel")

    def test_non_empty_directory_is_not_treated_as_fresh(self) -> None:
        directory = self.root / "alloto-windows-native"
        directory.mkdir()
        (directory / "keep.txt").write_text("keep")
        self._refuse(directory / "observation.json")
        self.assertEqual((directory / "keep.txt").read_text(), "keep")
        self.assertFalse((directory / "observation.json").exists())

    @unittest.skipIf(sys.platform == "win32", "symlink fixtures require Windows privileges")
    def test_existing_symlink_output_is_not_followed(self) -> None:
        target = self.root / "target.json"
        target.write_text("sentinel")
        link = self.root / "observation.json"
        link.symlink_to(target)
        self._refuse(link)
        self.assertEqual(target.read_text(), "sentinel")
        self.assertTrue(os.path.islink(link))

    @unittest.skipIf(sys.platform == "win32", "symlink fixtures require Windows privileges")
    def test_symlinked_parent_must_not_escape_the_temp_root(self) -> None:
        outside = Path(tempfile.mkdtemp(prefix="alloto-outside-"))
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        escaped = self.root / "escaped"
        escaped.symlink_to(outside, target_is_directory=True)
        self._refuse(escaped / "observation.json")
        self.assertEqual(list(outside.iterdir()), [])


class PackagingInputTests(unittest.TestCase):
    def make_attempt(self) -> dict[str, object]:
        directory = tempfile.mkdtemp(prefix="alloto-native-inputs-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        repo = Path(directory) / "repo"
        (repo / "packaging" / "windows").mkdir(parents=True)
        shutil.copyfile(REPO_ROOT / "Cargo.toml", repo / "Cargo.toml")
        shutil.copyfile(
            REPO_ROOT / "packaging" / "windows" / "Packager.toml",
            repo / "packaging" / "windows" / "Packager.toml",
        )
        attempt = repo / "target" / "packager" / "windows-fake"
        (attempt / "out").mkdir(parents=True)
        (attempt / "bin").mkdir()
        version = CONFIG["version"]
        installer = attempt / "out" / f"alloto-desktop_{version}_x64-setup.exe"
        installer.write_bytes(b"synthetic external-compiler build")
        staged = attempt / "bin" / "alloto-desktop.exe"
        staged.write_bytes(b"synthetic staged binary")
        cargo_home = Path(directory) / "cargo"
        crate = cargo_home / "registry" / "cache" / "index" / "cargo-packager-0.11.8.crate"
        crate.parent.mkdir(parents=True)
        crate.write_bytes(b"synthetic crate")
        template = (
            cargo_home
            / "registry"
            / "src"
            / "index"
            / "cargo-packager-0.11.8"
            / "src"
            / "package"
            / "nsis"
            / "installer.nsi"
        )
        template.parent.mkdir(parents=True)
        template.write_bytes(b"synthetic template")
        intermediates = attempt / "out" / ".cargo-packager"
        rendered = intermediates / "nsis" / "x64" / "installer.nsi"
        rendered.parent.mkdir(parents=True)
        rendered.write_bytes(b"\xff\xfe" + b"synthetic rendered script".decode("ascii").encode("utf-16-le"))
        quarantined = (
            intermediates
            / "nsis"
            / "x64"
            / contract.CARGO_PACKAGER_BUILT_DIR
            / installer.name
        )
        quarantined.parent.mkdir()
        quarantined.write_bytes(b"synthetic cargo-packager build")
        rebuilt_sha = trial.sha256_file(installer)
        evidence = {
            "schema": contract.NSIS_EXTERNAL_BUILD_SCHEMA,
            "mode": contract.EXTERNAL_NSIS_MODE,
            "installer_name": installer.name,
            "compiler": {
                "path": contract.NSIS_IMAGE_MAKENSIS,
                "version": "v3.10",
                "probe_exit_code": 0,
                "fallback_to_cargo_packager_toolchain": False,
            },
            "plugin_search": {
                "mechanism": "!addplugindir",
                "directory": r"C:\Local\.cargo-packager\NSIS\Plugins\x86-unicode",
                "sha256": dict(PLUGIN_DIGESTS),
            },
            "rendered_template": {
                "path": r"C:\repo\target\packager\windows-fake\out\.cargo-packager\nsis\x64\installer.nsi",
                "sha256": trial.sha256_file(rendered),
            },
            "cargo_packager_built": {
                "name": installer.name,
                "sha256": trial.sha256_file(quarantined),
                "bytes": quarantined.stat().st_size,
                "quarantined_path": r"C:\repo\target\packager\windows-fake\out\.cargo-packager\nsis\x64\cargo-packager-built\x",
            },
            "rebuilt": {
                "name": installer.name,
                "sha256": rebuilt_sha,
                "bytes": installer.stat().st_size,
            },
        }
        return {
            "repo": repo,
            "installer": installer,
            "staged": staged,
            "crate": crate,
            "template": template,
            "intermediates": intermediates,
            "evidence": evidence,
            "cargo_home": cargo_home,
        }

    def write_evidence(self, fixture: dict[str, object], evidence: object) -> None:
        (fixture["intermediates"] / contract.EXTERNAL_BUILD_EVIDENCE_NAME).write_text(
            json.dumps(evidence), encoding="utf-8"
        )

    def test_reads_plugin_bytes_from_native_cache_and_records_missing_as_none(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            local_app_data = Path(directory).resolve()
            cache = local_app_data / ".cargo-packager"
            for relative in PLUGIN_DIGESTS:
                plugin = cache / relative
                plugin.parent.mkdir(parents=True, exist_ok=True)
                plugin.write_bytes(plugin.name.encode())
            backend = trial.WindowsBackend(cargo_home=local_app_data / "unused")
            with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data / "wrong")}):
                self.assertEqual(backend.nsis_plugin_digests(str(local_app_data)), PLUGIN_DIGESTS)
            missing = "NSIS/Plugins/x86-unicode/ApplicationID.dll"
            (cache / missing).unlink()
            digests = backend.nsis_plugin_digests(str(local_app_data))
            self.assertIsNone(digests[missing])
            self.assertEqual(
                digests["NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll"],
                PLUGIN_DIGESTS["NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll"],
            )

    def test_locate_inputs_from_a_fresh_attempt_and_cargo_registry(self) -> None:
        fixture = self.make_attempt()
        self.write_evidence(fixture, fixture["evidence"])

        backend = trial.WindowsBackend(cargo_home=fixture["cargo_home"])
        inputs = backend.packaging_inputs(fixture["repo"], "windows-x64")
        self.assertEqual(inputs["installer"]["name"], fixture["installer"].name)
        self.assertEqual(inputs["installer"]["bytes"], len(fixture["installer"].read_bytes()))
        self.assertEqual(
            inputs["installer"]["staged_binary_sha256"],
            trial.sha256_file(fixture["staged"]),
        )
        self.assertEqual(inputs["crate_archive_sha256"], trial.sha256_file(fixture["crate"]))
        self.assertEqual(inputs["template_sha256"], trial.sha256_file(fixture["template"]))
        self.assertEqual(inputs["external_build"], fixture["evidence"])

    def test_missing_rebuild_evidence_fails_closed(self) -> None:
        fixture = self.make_attempt()
        backend = trial.WindowsBackend(cargo_home=fixture["cargo_home"])
        with self.assertRaisesRegex(trial.TrialRefused, "rebuild evidence"):
            backend.packaging_inputs(fixture["repo"], "windows-x64")

    def test_installer_that_is_not_the_rebuild_fails_closed(self) -> None:
        fixture = self.make_attempt()
        evidence = copy.deepcopy(fixture["evidence"])
        evidence["rebuilt"]["sha256"] = "0" * 64
        self.write_evidence(fixture, evidence)
        backend = trial.WindowsBackend(cargo_home=fixture["cargo_home"])
        with self.assertRaisesRegex(trial.TrialRefused, "not the external-compiler rebuild"):
            backend.packaging_inputs(fixture["repo"], "windows-x64")

    def test_missing_attempt_fails_closed(self) -> None:
        directory = tempfile.mkdtemp(prefix="alloto-native-missing-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        repo = Path(directory) / "repo"
        (repo / "packaging" / "windows").mkdir(parents=True)
        shutil.copyfile(REPO_ROOT / "Cargo.toml", repo / "Cargo.toml")
        shutil.copyfile(
            REPO_ROOT / "packaging" / "windows" / "Packager.toml",
            repo / "packaging" / "windows" / "Packager.toml",
        )
        backend = trial.WindowsBackend(cargo_home=Path(directory) / "cargo")
        with self.assertRaises(trial.TrialRefused):
            backend.packaging_inputs(repo, "windows-x64")


if __name__ == "__main__":
    unittest.main()
