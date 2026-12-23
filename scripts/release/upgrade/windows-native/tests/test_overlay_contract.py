#!/usr/bin/env python3
"""Offline contract and verdict tests for the Windows two-version overlay trial."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
REPO_ROOT = NATIVE_DIR.parents[3]
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import layout_contract as contract  # noqa: E402
import overlay_contract as overlay  # noqa: E402

CONFIG = contract.load_config()
KNOWN = r"C:\Users\trial\AppData\Local"
DEFAULT_ROOT = KNOWN + r"\Alloto"
DATA_ROOT = KNOWN + r"\AllotoData\desktop"
SETTINGS = DATA_ROOT + r"\preferences"
OLD_REF = overlay.OLD_REF
REVIEWED_SHA = subprocess.run(
    ["git", "-C", str(REPO_ROOT), "rev-parse", "--verify", "HEAD"],
    capture_output=True,
    text=True,
    check=True,
).stdout.strip()
TRUSTED_ENV = {
    "GITHUB_REPOSITORY": overlay.TRUSTED_REPOSITORY,
    "GITHUB_REF": "refs/heads/desktop-retention/round6-windows-overlay",
    "GITHUB_SHA": REVIEWED_SHA,
}
OLD_INSTALLER_SHA = "1" * 64
NEW_INSTALLER_SHA = "2" * 64
OLD_STAGED_SHA = "3" * 64
NEW_STAGED_SHA = "4" * 64
SETTINGS_PAYLOAD = overlay.settings_payload("0" * 32)
SETTINGS_SHA = hashlib.sha256(SETTINGS_PAYLOAD).hexdigest()
ACTUAL_PAYLOAD = overlay.actual_preferences_payload()
ACTUAL_SHA = hashlib.sha256(ACTUAL_PAYLOAD).hexdigest()


def make_png(width: int, height: int, *, idat_payload: bytes | None = None) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    raw = (b"\x00" + b"\x00" * (width * 4)) * height
    compressed = zlib.compress(raw) if idat_payload is None else idat_payload
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", compressed)
        + chunk(b"IEND", b"")
    )


PNG_WIDTH = 2
PNG_HEIGHT = 2
PNG_BYTES = make_png(PNG_WIDTH, PNG_HEIGHT)
PNG_SHA = hashlib.sha256(PNG_BYTES).hexdigest()
BRANCH_ENV = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_REPOSITORY": overlay.TRUSTED_REPOSITORY,
    "GITHUB_REF": overlay.PREFERENCES_KEY_REF,
    "GITHUB_SHA": REVIEWED_SHA,
    "GITHUB_WORKFLOW": overlay.WORKFLOW_NAME,
    "GITHUB_WORKFLOW_REF": overlay.expected_workflow_ref(overlay.PREFERENCES_KEY_REF),
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "Windows",
    "RUNNER_ARCH": "X64",
}


def make_external_build(version: str, installer_sha: str, arch: str = "x64") -> dict:
    name = f"alloto-desktop_{version}_{arch}-setup.exe"
    return {
        "schema": contract.NSIS_EXTERNAL_BUILD_SCHEMA,
        "mode": contract.EXTERNAL_NSIS_MODE,
        "installer_name": name,
        "compiler": {
            "path": contract.NSIS_IMAGE_MAKENSIS,
            "version": "v3.10",
            "probe_exit_code": 0,
            "fallback_to_cargo_packager_toolchain": False,
        },
        "plugin_search": {
            "mechanism": "!addplugindir",
            "directory": KNOWN + r"\.cargo-packager\NSIS\Plugins\x86-unicode",
            "sha256": {
                path: "5" * 64 for path in contract.NSIS_PLUGIN_PINS
            },
        },
        "rendered_template": {
            "path": rf"C:\repo\target\packager\windows-fake\out\.cargo-packager\nsis\{arch}\installer.nsi",
            "sha256": "6" * 64,
        },
        "cargo_packager_built": {
            "name": name,
            "sha256": "7" * 64,
            "bytes": 8000000,
            "quarantined_path": rf"C:\repo\target\packager\windows-fake\out\.cargo-packager\nsis\{arch}\cargo-packager-built",
        },
        "rebuilt": {"name": name, "sha256": installer_sha, "bytes": 8100000},
    }


def make_manifest(
    arch: str = "x64",
    target: str = "windows-x64",
    old_version: str = overlay.OLD_VERSION,
    new_version: str = overlay.NEW_VERSION,
) -> dict:
    return {
        "schema": overlay.BUILD_SCHEMA,
        "target": target,
        "arch": arch,
        "tool": {"path": r"C:\tool\cargo-packager.exe", "version": contract.PINNED_TOOL_VERSION},
        "reviewed_sha": REVIEWED_SHA,
        "old": {
            "ref": OLD_REF,
            "version": old_version,
            "installer": {
                "path": rf"C:\scratch\old\alloto-desktop_{old_version}_{arch}-setup.exe",
                "name": f"alloto-desktop_{old_version}_{arch}-setup.exe",
                "bytes": 8100000,
                "sha256": OLD_INSTALLER_SHA,
            },
            "staged_binary": {
                "path": r"C:\scratch\old\bin\alloto-desktop.exe",
                "sha256": OLD_STAGED_SHA,
                "pe_machine": arch,
            },
            "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
            "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
            "external_build": make_external_build(old_version, OLD_INSTALLER_SHA, arch),
        },
        "new": {
            "ref": REVIEWED_SHA,
            "version": new_version,
            "installer": {
                "path": rf"C:\scratch\new\alloto-desktop_{new_version}_{arch}-setup.exe",
                "name": f"alloto-desktop_{new_version}_{arch}-setup.exe",
                "bytes": 8200000,
                "sha256": NEW_INSTALLER_SHA,
            },
            "staged_binary": {
                "path": r"C:\scratch\new\bin\alloto-desktop.exe",
                "sha256": NEW_STAGED_SHA,
                "pe_machine": arch,
            },
            "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
            "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
            "external_build": make_external_build(new_version, NEW_INSTALLER_SHA, arch),
        },
        "old_cache_moved_to": r"C:\scratch\old-cache",
        "non_claims": [],
    }


def registry(version: str, root: str) -> dict:
    return {
        "view64": {
            "uninstall_key_exists": True,
            "install_location_raw": f'"{root}"',
            "uninstall_string_raw": f'"{root}\\uninstall.exe"',
            "display_version": version,
            "display_name": "Alloto",
            "saved_location_key_exists": True,
            "saved_location_raw": root,
        },
        "view32": {
            "uninstall_key_exists": False,
            "install_location_raw": None,
            "uninstall_string_raw": None,
            "display_version": None,
            "display_name": None,
            "saved_location_key_exists": False,
            "saved_location_raw": None,
        },
    }


def settings_snapshot() -> dict:
    return {"exists": True, "sha256": SETTINGS_SHA, "bytes": len(SETTINGS_PAYLOAD)}


def install_files(sha: str, arch: str = "x64") -> dict:
    return {
        "root": DEFAULT_ROOT,
        "root_exists": True,
        "app_exe_exists": True,
        "app_exe_sha256": sha,
        "app_exe_pe_machine": arch,
        "uninstaller_exists": True,
        "uninstaller_sha256": "8" * 64,
        "uninstaller_modified_ns": 1_000_000_000,
    }


def launch(pid: int, sha: str, arch: str = "x64") -> dict:
    return {
        "pid": pid,
        "exe_path": DEFAULT_ROOT + r"\alloto-desktop.exe",
        "exe_sha256": sha,
        "exe_pe_machine": arch,
        "ordinary": True,
        "probe": False,
        "visible_window": {
            "found": True,
            "hwnd": 4242,
            "pid": pid,
            "title": overlay.ORDINARY_WINDOW_TITLE,
            "visible": True,
        },
        "stop": {"terminated": True, "exit_code": 1},
    }


def make_observation(
    arch: str = "x64",
    target: str = "windows-x64",
    old_version: str = overlay.OLD_VERSION,
    new_version: str = overlay.NEW_VERSION,
) -> dict:
    manifest = make_manifest(arch, target, old_version, new_version)
    return {
        "schema": overlay.SCHEMA,
        "synthetic": True,
        "runtime_app_launched": True,
        "target": target,
        "os": {
            "platform": "Windows",
            "machine": "ARM64" if arch == "arm64" else "AMD64",
            "release": "10",
        },
        "build": manifest,
        "known_folder": {"folder_id": contract.FOLDERID_LOCAL_APPDATA, "path": KNOWN},
        "env_local_appdata": KNOWN,
        "data_root": {"path": DATA_ROOT, "existed_before": False},
        "settings": {
            "path": SETTINGS,
            "synthetic": True,
            "nonce": "0" * 32,
            "initial_sha256": SETTINGS_SHA,
            "initial_bytes": len(SETTINGS_PAYLOAD),
        },
        "preconditions": {
            "data_parent_absent": True,
            "default_install_root_absent": True,
            "alloto_location_key_absent": True,
            "alloto_uninstall_key_absent": True,
            "start_menu_destinations_absent": True,
            "install_paths_not_redirected": True,
            "no_matching_alloto_process": True,
        },
        "redirected_paths": [],
        "steps": [
            {
                "name": "old_install",
                "args": ["/S", "/NS"],
                "exit_code": 0,
                "error": None,
                "started_unix": 1.0,
                "finished_unix": 2.0,
                "registry": registry(old_version, DEFAULT_ROOT),
                "observed_install_root": DEFAULT_ROOT,
                "observed_registry_view": "view64",
                "install_files": install_files(OLD_STAGED_SHA, arch),
                "settings": settings_snapshot(),
            },
            {
                "name": "old_launch",
                "launch": launch(100, OLD_STAGED_SHA, arch),
                "settings": settings_snapshot(),
            },
            {
                "name": "new_overlay",
                "args": ["/S", "/NS"],
                "exit_code": 0,
                "error": None,
                "started_unix": 3.0,
                "finished_unix": 4.0,
                "registry": registry(new_version, DEFAULT_ROOT),
                "observed_install_root": DEFAULT_ROOT,
                "observed_registry_view": "view64",
                "install_files": install_files(NEW_STAGED_SHA, arch),
                "settings": settings_snapshot(),
            },
            {
                "name": "new_launch",
                "launch": launch(200, NEW_STAGED_SHA, arch),
                "settings": settings_snapshot(),
            },
        ],
    }


def actual_settings_snapshot() -> dict:
    return {"exists": True, "sha256": ACTUAL_SHA, "bytes": len(ACTUAL_PAYLOAD)}


def make_capture(arch: str = "x64", pid: int = 200, hwnd: int = 4242) -> dict:
    return {
        "captured": True,
        "filename": overlay.WINDOW_CAPTURE_FILENAME,
        "png_sha256": PNG_SHA,
        "png_bytes": len(PNG_BYTES),
        "post_stop_sha256": PNG_SHA,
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
        "virtual_screen": {"left": 0, "top": 0, "right": 1920, "bottom": 1080, "width": 1920, "height": 1080},
        "fully_onscreen": True,
        "hwnd": hwnd,
        "pid": pid,
        "title": overlay.ORDINARY_WINDOW_TITLE,
        "visible": True,
        "owned_by_pid": True,
        "live": True,
        "captured_before_stop": True,
        "mechanism": overlay.WINDOW_CAPTURE_MECHANISM,
        "cropped_to_hwnd": True,
        "human_visual_review": overlay.HUMAN_REVIEW_PENDING,
        "language_claim": overlay.LANGUAGE_CLAIM_PENDING,
    }


def make_credential(arch: str = "x64", target: str = "windows-x64") -> dict:
    commands = []
    for index, expected in enumerate(overlay.CREDENTIAL_COMMANDS):
        item = {
            **expected,
            "exit_code": 0,
            "started_unix": 100.0 + index * 10,
            "finished_unix": 101.0 + index * 10,
        }
        if expected["name"] == "cleanup":
            item["exact_fixture_only"] = True
        commands.append(item)
    return {
        "fixture": "synthetic-windows-overlay",
        "target": overlay.CREDENTIAL_FIXED_TARGET,
        "preflight_before_mutation": True,
        "helper": {
            "example": overlay.CREDENTIAL_HELPER_EXAMPLE,
            "filename": overlay.CREDENTIAL_HELPER_FILENAME,
            "path": rf"C:\repo\target\{overlay.RUST_TARGETS[target]}\debug\examples\{overlay.CREDENTIAL_HELPER_FILENAME}",
            "sha256": "b" * 64,
            "pe_machine": arch,
            "source_sha": REVIEWED_SHA,
        },
        "guard": {
            "actions": "true",
            "workflow": overlay.WORKFLOW_NAME,
            "workflow_ref": overlay.expected_workflow_ref(overlay.PREFERENCES_KEY_REF),
            "repository": overlay.TRUSTED_REPOSITORY,
            "ref": overlay.PREFERENCES_KEY_REF,
            "sha": REVIEWED_SHA,
            "runner_environment": "github-hosted",
            "runner_os": "Windows",
            "runner_arch": overlay.RUNNER_ARCH[target],
        },
        "commands": commands,
    }


def make_branch_manifest(arch: str = "x64", target: str = "windows-x64") -> dict:
    manifest = make_manifest(arch, target)
    manifest["mode"] = overlay.MODE_PREFERENCES_KEY
    manifest["source_ref"] = overlay.PREFERENCES_KEY_SOURCE_REF
    for side in ("old", "new"):
        manifest[side]["ref"] = overlay.PREFERENCES_KEY_SOURCE_REF
    return manifest


def make_branch_observation(arch: str = "x64", target: str = "windows-x64") -> dict:
    observation = make_observation(arch, target)
    observation["mode"] = overlay.MODE_PREFERENCES_KEY
    observation["build"] = make_branch_manifest(arch, target)
    observation["settings"].update(
        {
            "initial_sha256": ACTUAL_SHA,
            "initial_bytes": len(ACTUAL_PAYLOAD),
            "payload_kind": overlay.ACTUAL_PREFERENCES_KIND,
            "existed_before": False,
            "final_sha256": ACTUAL_SHA,
        }
    )
    for step in observation["steps"]:
        step["settings"] = actual_settings_snapshot()
    observation["steps"][3]["launch"]["window_capture"] = make_capture(arch)
    observation["credential"] = make_credential(arch, target)
    return observation


class PeArchitectureTests(unittest.TestCase):
    def test_parses_x64_and_arm64_headers_without_loading_the_image(self) -> None:
        for machine, expected in ((0x8664, "x64"), (0xAA64, "arm64")):
            header = bytearray(0x40 + 4 + 2)
            header[0:2] = b"MZ"
            header[0x3C:0x40] = (0x40).to_bytes(4, "little")
            header[0x40:0x44] = b"PE\0\0"
            header[0x44:0x46] = machine.to_bytes(2, "little")
            self.assertEqual(overlay.pe_arch_from_bytes(bytes(header)), expected)
        self.assertIsNone(overlay.pe_arch_from_bytes(b"not a pe"))
        self.assertIsNone(overlay.pe_arch_from_bytes(b"MZ" + b"\0" * 62))

    def test_writes_the_planned_synthetic_record(self) -> None:
        payload = overlay.settings_payload("a" * 32).decode("utf-8")
        for line in overlay.SETTINGS_SCHEMA_LINES:
            self.assertIn(line, payload.splitlines())
        self.assertIn("synthetic_trial = true", payload)
        self.assertNotIn("#", payload)

    def test_branch_seed_is_the_exact_actual_v1_utf8_record(self) -> None:
        expected = (
            "version = 1\n"
            "language = chinese\n"
            "sync_new_models = false\n"
            "auto_update = false\n"
            "remember_key = false\n"
            "selected_model =\n"
            "target_scope = native\n"
        ).encode("utf-8")
        self.assertEqual(overlay.settings_payload("a" * 32, overlay.MODE_PREFERENCES_KEY), expected)
        self.assertEqual(overlay.actual_preferences_payload(), expected)
        self.assertNotIn(b"synthetic_trial", expected)
        self.assertFalse(expected.startswith(b"\xef\xbb\xbf"))


class BuildManifestTests(unittest.TestCase):
    def test_valid_pair_passes(self) -> None:
        self.assertEqual(overlay.build_errors(make_manifest(), "windows-x64", reviewed_sha=REVIEWED_SHA), [])

    def test_arm64_pair_uses_arm64_names_and_pe(self) -> None:
        manifest = make_manifest("arm64", "windows-arm64")
        self.assertEqual(overlay.build_errors(manifest, "windows-arm64", reviewed_sha=REVIEWED_SHA), [])
        self.assertIn("_arm64-setup.exe", manifest["new"]["installer"]["name"])

    def test_rejects_identical_sides(self) -> None:
        manifest = make_manifest()
        manifest["new"]["ref"] = manifest["old"]["ref"]
        self.assertTrue(
            any("distinct reviewed commits" in error for error in overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA))
        )

    def test_rejects_mismatched_pe_architecture(self) -> None:
        manifest = make_manifest()
        manifest["new"]["staged_binary"]["pe_machine"] = "arm64"
        errors = overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA)
        self.assertTrue(any("target architecture" in error for error in errors), errors)

    def test_rejects_cargo_packagers_own_build(self) -> None:
        manifest = make_manifest()
        manifest["old"]["external_build"]["rebuilt"]["sha256"] = "9" * 64
        errors = overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA)
        self.assertTrue(any("not the external-compiler rebuild" in error for error in errors), errors)

    def test_rejects_unpinned_crate_or_template(self) -> None:
        manifest = make_manifest()
        manifest["old"]["crate_archive_sha256"] = "0" * 64
        manifest["new"]["template_sha256"] = "0" * 64
        errors = overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA)
        self.assertTrue(any("crate archive" in error for error in errors), errors)
        self.assertTrue(any("template digest" in error for error in errors), errors)

    def test_rejects_a_self_reported_new_ref(self) -> None:
        manifest = make_manifest()
        manifest["new"]["ref"] = "b" * 40
        errors = overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA)
        self.assertTrue(any("reviewed dispatch SHA" in error for error in errors), errors)

    def test_rejects_a_different_old_ref(self) -> None:
        manifest = make_manifest()
        manifest["old"]["ref"] = "9" * 64
        errors = overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA)
        self.assertTrue(any("pinned reviewed old commit" in error for error in errors), errors)

    def test_rejects_a_manifest_that_does_not_record_the_dispatch(self) -> None:
        for recorded in (None, "0" * 64):
            with self.subTest(recorded=recorded):
                manifest = make_manifest()
                manifest["reviewed_sha"] = recorded
                errors = overlay.build_errors(manifest, "windows-x64", reviewed_sha=REVIEWED_SHA)
                self.assertTrue(any("reviewed dispatch SHA" in error for error in errors), errors)


class BranchBuildManifestTests(unittest.TestCase):
    def test_branch_manifest_requires_the_pinned_source_twice(self) -> None:
        manifest = make_branch_manifest()
        self.assertEqual(
            overlay.build_errors(
                manifest,
                "windows-x64",
                reviewed_sha=REVIEWED_SHA,
                mode=overlay.MODE_PREFERENCES_KEY,
            ),
            [],
        )

    def test_branch_manifest_rejects_wrong_source_ref_or_mode(self) -> None:
        for mutate, needle in (
            (lambda m: m["old"].__setitem__("ref", overlay.OLD_REF), "pinned reviewed main source"),
            (lambda m: m["new"].__setitem__("ref", "d" * 64), "pinned reviewed main source"),
            (lambda m: m.pop("mode"), "build.mode"),
            (lambda m: m.__setitem__("source_ref", "0" * 64), "build.source_ref"),
        ):
            with self.subTest(needle=needle):
                manifest = make_branch_manifest()
                mutate(manifest)
                errors = overlay.build_errors(
                    manifest,
                    "windows-x64",
                    reviewed_sha=REVIEWED_SHA,
                    mode=overlay.MODE_PREFERENCES_KEY,
                )
                self.assertTrue(any(needle in error for error in errors), errors)

    def test_mode_mismatch_is_refused_both_ways(self) -> None:
        historical = make_manifest()
        self.assertTrue(
            any(
                "build.mode" in error
                for error in overlay.build_errors(
                    historical,
                    "windows-x64",
                    reviewed_sha=REVIEWED_SHA,
                    mode=overlay.MODE_PREFERENCES_KEY,
                )
            )
        )
        branch = make_branch_manifest()
        self.assertTrue(
            any(
                "historical/default" in error
                for error in overlay.build_errors(
                    branch, "windows-x64", reviewed_sha=REVIEWED_SHA
                )
            )
        )


class PluginDigestTests(unittest.TestCase):
    def test_publishes_each_observed_digest_without_gating(self) -> None:
        side = make_manifest()["old"]
        lines = overlay.plugin_digest_lines("old", side)
        self.assertEqual(len(lines), len(contract.NSIS_PLUGIN_PINS))
        for line in lines:
            self.assertIn("old plugin", line)
            self.assertIn("5" * 64, line)
            self.assertIn("not a pass gate", line)

        errors, facts, _notes = overlay.evaluate(
            make_observation(), CONFIG, reviewed_sha=REVIEWED_SHA
        )
        self.assertEqual(errors, [])
        self.assertTrue(
            any("nsis_tauri_utils.dll" in fact and "observed" in fact for fact in facts), facts
        )

    def test_missing_plugin_bytes_is_not_a_gate(self) -> None:
        observation = make_observation()
        del observation["build"]["old"]["external_build"]["plugin_search"]["sha256"]
        observation["build"]["new"]["external_build"]["plugin_search"]["sha256"] = None
        errors, facts, _notes = overlay.evaluate(
            observation, CONFIG, reviewed_sha=REVIEWED_SHA
        )
        self.assertEqual(errors, [])
        self.assertFalse(any("plugin" in fact for fact in facts), facts)


class DispatchBindingTests(unittest.TestCase):
    def test_requires_a_full_lowercase_reviewed_commit(self) -> None:
        for sha in ("", "a" * 39, "A" * 64, REVIEWED_SHA[:-1], "main", None):
            with self.subTest(sha=sha):
                self.assertTrue(overlay.dispatch_binding_errors(sha, TRUSTED_ENV), sha)

    def test_accepts_the_runner_identity_on_main_or_the_approved_branch(self) -> None:
        for ref in overlay.TRUSTED_REFS:
            with self.subTest(ref=ref):
                environ = {**TRUSTED_ENV, "GITHUB_REF": ref}
                self.assertEqual(
                    overlay.dispatch_binding_errors(REVIEWED_SHA, environ, head=REVIEWED_SHA), []
                )

    def test_rejects_a_self_reported_runner_identity(self) -> None:
        cases = {
            "GITHUB_SHA": {"GITHUB_SHA": "0" * 64},
            "GITHUB_REPOSITORY": {"GITHUB_REPOSITORY": "someone/fork"},
            "GITHUB_REF": {"GITHUB_REF": "refs/heads/unreviewed-feature"},
        }
        for field, override in cases.items():
            with self.subTest(field=field):
                errors = overlay.dispatch_binding_errors(REVIEWED_SHA, {**TRUSTED_ENV, **override})
                self.assertTrue(any(field in error for error in errors), errors)
        for field in ("GITHUB_SHA", "GITHUB_REPOSITORY", "GITHUB_REF"):
            with self.subTest(missing=field):
                environ = {key: value for key, value in TRUSTED_ENV.items() if key != field}
                self.assertTrue(overlay.dispatch_binding_errors(REVIEWED_SHA, environ))

    def test_rejects_a_checked_out_head_that_is_not_the_reviewed_sha(self) -> None:
        errors = overlay.dispatch_binding_errors(REVIEWED_SHA, TRUSTED_ENV, head="0" * 64)
        self.assertTrue(any("HEAD" in error for error in errors), errors)


class BranchDispatchBindingTests(unittest.TestCase):
    def test_accepts_only_the_exact_isolated_branch_workflow_identity(self) -> None:
        self.assertEqual(
            overlay.dispatch_binding_errors(
                REVIEWED_SHA,
                BRANCH_ENV,
                head=REVIEWED_SHA,
                mode=overlay.MODE_PREFERENCES_KEY,
            ),
            [],
        )

    def test_rejects_main_other_ref_and_workflow_identity(self) -> None:
        cases = {
            "GITHUB_REF": {"GITHUB_REF": "refs/heads/main"},
            "GITHUB_WORKFLOW": {"GITHUB_WORKFLOW": "other-workflow"},
            "GITHUB_WORKFLOW_REF": {
                "GITHUB_WORKFLOW_REF": overlay.expected_workflow_ref("refs/heads/main")
            },
            "GITHUB_EVENT_NAME": {"GITHUB_EVENT_NAME": "push"},
            "GITHUB_REPOSITORY": {"GITHUB_REPOSITORY": "someone/fork"},
            "GITHUB_SHA": {"GITHUB_SHA": "0" * 64},
        }
        for field, override in cases.items():
            with self.subTest(field=field):
                errors = overlay.dispatch_binding_errors(
                    REVIEWED_SHA,
                    {**BRANCH_ENV, **override},
                    head=REVIEWED_SHA,
                    mode=overlay.MODE_PREFERENCES_KEY,
                )
                self.assertTrue(any(field in error for error in errors), errors)

    def test_historical_mode_cannot_run_on_the_experiment_branch(self) -> None:
        errors = overlay.dispatch_binding_errors(
            REVIEWED_SHA, BRANCH_ENV, head=REVIEWED_SHA, mode=overlay.MODE_HISTORICAL
        )
        self.assertTrue(any("GITHUB_REF" in error for error in errors), errors)


class VerdictTests(unittest.TestCase):
    def errors(self, mutate) -> tuple[list[str], list[str], list[str]]:
        observation = make_observation()
        mutate(observation)
        return overlay.evaluate(observation, CONFIG, reviewed_sha=REVIEWED_SHA)

    def assert_rejected(self, mutate, needle: str) -> None:
        errors, _facts, _notes = self.errors(mutate)
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_complete_observation_passes(self) -> None:
        errors, facts, notes = overlay.evaluate(make_observation(), CONFIG, reviewed_sha=REVIEWED_SHA)
        self.assertEqual(errors, [])
        self.assertTrue(any("old_launch" in fact and "ordinary pid" in fact for fact in facts), facts)
        self.assertTrue(any("not app-level settings" in note for note in notes), notes)

    def test_requires_the_ordinary_app_to_be_launched(self) -> None:
        def mutate(observation):
            observation["runtime_app_launched"] = False

        self.assert_rejected(mutate, "must launch")

    def test_rejects_a_probe_launch(self) -> None:
        def mutate(observation):
            observation["steps"][1]["launch"]["probe"] = True

        self.assert_rejected(mutate, "probe build/arguments must not be used")

    def test_rejects_a_non_ordinary_window_title(self) -> None:
        def mutate(observation):
            observation["steps"][3]["launch"]["visible_window"]["title"] = overlay.PROBE_WINDOW_TITLE

        self.assert_rejected(mutate, "ordinary")

    def test_rejects_a_missing_visible_window(self) -> None:
        def mutate(observation):
            observation["steps"][1]["launch"]["visible_window"]["found"] = False

        self.assert_rejected(mutate, "no ordinary visible window")

    def test_rejects_a_different_registered_version(self) -> None:
        def mutate(observation):
            observation["steps"][2]["registry"]["view64"]["display_version"] = "0.0.9"

        self.assert_rejected(mutate, "DisplayVersion")

    def test_rejects_a_different_overlay_path(self) -> None:
        def mutate(observation):
            other = KNOWN + r"\Elsewhere\Alloto"
            observation["steps"][2]["observed_install_root"] = other
            observation["steps"][2]["registry"] = registry(overlay.NEW_VERSION, other)
            observation["steps"][2]["install_files"]["root"] = other

        self.assert_rejected(mutate, "same-path overlay")

    def test_rejects_a_different_installed_executable(self) -> None:
        def mutate(observation):
            observation["steps"][2]["install_files"]["app_exe_sha256"] = OLD_STAGED_SHA

        self.assert_rejected(mutate, "staged digest")

    def test_rejects_a_changed_settings_digest(self) -> None:
        def mutate(observation):
            observation["steps"][2]["settings"]["sha256"] = "9" * 64

        self.assert_rejected(mutate, "settings digest changed")

    def test_rejects_a_missing_settings_file(self) -> None:
        def mutate(observation):
            observation["steps"][1]["settings"]["exists"] = False

        self.assert_rejected(mutate, "settings file is missing")

    def test_rejects_a_settings_path_outside_the_data_root(self) -> None:
        def mutate(observation):
            observation["settings"]["path"] = DEFAULT_ROOT + r"\preferences"

        self.assert_rejected(mutate, "strictly inside the data root")

    def test_rejects_a_settings_path_nested_below_the_data_root(self) -> None:
        def mutate(observation):
            observation["settings"]["path"] = DATA_ROOT + r"\not-the-app-file\preferences"

        self.assert_rejected(mutate, "exact native preferences path")

    def test_rejects_d_r_or_r_arguments(self) -> None:
        for args in (["/S", "/R"], ["/S", "/NS", "/D=C:\\elsewhere"], ["/S"]):
            with self.subTest(args=args):

                def mutate(observation, args=args):
                    observation["steps"][2]["args"] = args

                self.assert_rejected(mutate, "silent install arguments")

    def test_rejects_a_failed_precondition(self) -> None:
        def mutate(observation):
            observation["preconditions"]["default_install_root_absent"] = False

        self.assert_rejected(mutate, "precondition 'default_install_root_absent'")

    def test_rejects_an_unconfirmed_alloto_process_precondition(self) -> None:
        def mutate(observation):
            observation["preconditions"]["no_matching_alloto_process"] = False

        self.assert_rejected(mutate, "precondition 'no_matching_alloto_process'")

    def test_process_image_matching_is_case_insensitive_and_exact(self) -> None:
        for name in ("alloto-desktop.exe", "Alloto-Desktop.EXE"):
            self.assertTrue(overlay.process_image_matches(name), name)
        for name in ("alloto-desktop", "alloto-desktop.exe.bak", "other.exe", None, ""):
            self.assertFalse(overlay.process_image_matches(name), name)

    def test_rejects_a_mismatched_host_architecture(self) -> None:
        def mutate(observation):
            observation["os"]["machine"] = "ARM64"

        self.assert_rejected(mutate, "does not match target")

    def test_arm64_target_passes(self) -> None:
        errors, _facts, _notes = overlay.evaluate(
            make_observation("arm64", "windows-arm64"), CONFIG, reviewed_sha=REVIEWED_SHA
        )
        self.assertEqual(errors, [])

    def test_aborted_observation_fails(self) -> None:
        def mutate(observation):
            observation["aborted"] = "precondition failed"

        self.assert_rejected(mutate, "trial aborted")


class BranchVerdictTests(unittest.TestCase):
    def errors(self, mutate) -> tuple[list[str], list[str], list[str]]:
        observation = make_branch_observation()
        mutate(observation)
        return overlay.evaluate(
            observation,
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )

    def assert_rejected(self, mutate, needle: str) -> None:
        errors, _facts, _notes = self.errors(mutate)
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_complete_branch_observation_passes_with_pending_human_review(self) -> None:
        errors, facts, notes = overlay.evaluate(
            make_branch_observation(),
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )
        self.assertEqual(errors, [])
        self.assertTrue(any("actual-v1" in fact for fact in facts), facts)
        self.assertTrue(any("human visual review pending" in fact for fact in facts), facts)
        self.assertTrue(any("no UI Key recovery" in note for note in notes), notes)
        summary = overlay.render_summary(
            "windows-x64", facts, notes, errors, overlay.MODE_PREFERENCES_KEY
        )
        self.assertIn("branch experiment", summary)
        self.assertIn("Language remains pending human visual review", summary)
        self.assertIn("UI Key recovery/read/write is not claimed", summary)

    def test_arm64_branch_observation_passes(self) -> None:
        errors, _facts, _notes = overlay.evaluate(
            make_branch_observation("arm64", "windows-arm64"),
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )
        self.assertEqual(errors, [])

    def test_branch_rejects_a_preferences_path_nested_below_the_native_data_root(self) -> None:
        self.assert_rejected(
            lambda o: o["settings"].__setitem__(
                "path", DATA_ROOT + r"\not-the-app-file\preferences"
            ),
            "exact native preferences path",
        )

    def test_branch_accepts_case_normalized_exact_preferences_path(self) -> None:
        observation = make_branch_observation()
        observation["settings"]["path"] = (DATA_ROOT + r"\PREFERENCES").lower()
        errors, _facts, _notes = overlay.evaluate(
            observation,
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )
        self.assertEqual(errors, [])

    def test_branch_mode_requires_the_exact_actual_preferences_seed(self) -> None:
        def legacy_payload(observation):
            observation["settings"]["initial_sha256"] = SETTINGS_SHA
            observation["settings"]["initial_bytes"] = len(SETTINGS_PAYLOAD)
            observation["settings"]["final_sha256"] = SETTINGS_SHA

        self.assert_rejected(legacy_payload, "actual-v1 payload digest")
        self.assert_rejected(
            lambda o: o["settings"].__setitem__("payload_kind", "synthetic-legacy"),
            "payload_kind",
        )
        self.assert_rejected(
            lambda o: o["settings"].__setitem__("existed_before", True),
            "created only when absent",
        )
        self.assert_rejected(
            lambda o: o["settings"].__setitem__("final_sha256", "9" * 64),
            "final_sha256",
        )

    def test_branch_settings_digest_must_survive_every_step(self) -> None:
        self.assert_rejected(
            lambda o: o["steps"][2]["settings"].__setitem__("sha256", "9" * 64),
            "settings digest changed",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["settings"].__setitem__("exists", False),
            "settings file is missing",
        )

    def test_branch_requires_one_new_launch_capture_and_forbids_old_capture(self) -> None:
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"].pop("window_capture"),
            "new-window PNG was not captured",
        )
        self.assert_rejected(
            lambda o: o["steps"][1]["launch"].__setitem__("window_capture", make_capture(pid=100)),
            "old launch must not produce a second image",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"]["window_capture"].__setitem__("hwnd", 1),
            "window capture hwnd",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"]["window_capture"].__setitem__("pid", 999),
            "window capture pid",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"]["window_capture"].__setitem__(
                "post_stop_sha256", "9" * 64
            ),
            "captured PNG digest changed",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"]["window_capture"].__setitem__(
                "human_visual_review", "proven"
            ),
            "human_visual_review",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"]["window_capture"].__setitem__(
                "language_claim", "chinese-verified"
            ),
            "language_claim",
        )
        self.assert_rejected(
            lambda o: o["steps"][3]["launch"]["window_capture"].__setitem__(
                "mechanism", "BitBlt"
            ),
            "CopyFromScreen",
        )

    def test_branch_credential_lifecycle_must_be_exact_and_ordered(self) -> None:
        self.assert_rejected(lambda o: o.pop("credential"), "credential")
        self.assert_rejected(
            lambda o: o["credential"].__setitem__("preflight_before_mutation", False),
            "preflight_before_mutation",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"][0].__setitem__("outcome", "present"),
            "credential.preflight.outcome",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"].pop(3),
            "exactly 7 helper invocations",
        )
        def swap(o):
            o["credential"]["commands"][2], o["credential"]["commands"][3] = (
                o["credential"]["commands"][3],
                o["credential"]["commands"][2],
            )

        self.assert_rejected(swap, "credential.read_old_before_overlay.phase")
        self.assert_rejected(
            lambda o: o["credential"]["commands"][2].__setitem__("outcome", "missing"),
            "credential.read_old_before_overlay.outcome",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"][3].__setitem__("outcome", "missing"),
            "credential.read_old_after_overlay.outcome",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"][4].__setitem__("outcome", "match"),
            "credential.replace.outcome",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"][5].__setitem__("outcome", "present"),
            "credential.remove.outcome",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"][6].__setitem__("exact_fixture_only", False),
            "exact_fixture_only",
        )
        self.assert_rejected(
            lambda o: o["credential"]["commands"][4].__setitem__("exit_code", 1),
            "credential.replace: helper exit code",
        )

    def test_branch_credential_helper_and_guard_must_match_exact_trial(self) -> None:
        self.assert_rejected(
            lambda o: o["credential"]["helper"].__setitem__("pe_machine", "arm64"),
            "helper.pe_machine",
        )
        self.assert_rejected(
            lambda o: o["credential"]["helper"].__setitem__("source_sha", "0" * 64),
            "helper.source_sha",
        )
        self.assert_rejected(
            lambda o: o["credential"]["helper"].__setitem__("path", r"C:\elsewhere\probe.exe"),
            "credential.helper.path",
        )
        self.assert_rejected(
            lambda o: o["credential"]["guard"].__setitem__("runner_arch", "ARM64"),
            "credential.guard.runner_arch",
        )
        self.assert_rejected(
            lambda o: o["credential"]["guard"].__setitem__("ref", "refs/heads/main"),
            "credential.guard.ref",
        )
        self.assert_rejected(
            lambda o: o["credential"]["guard"].__setitem__("workflow", "other"),
            "credential.guard.workflow",
        )

    def test_branch_and_historical_observations_do_not_cross_modes(self) -> None:
        historical = make_observation()
        errors, _facts, _notes = overlay.evaluate(
            historical,
            CONFIG,
            reviewed_sha=REVIEWED_SHA,
            mode=overlay.MODE_PREFERENCES_KEY,
        )
        self.assertTrue(any("observation.mode" in error for error in errors), errors)
        branch = make_branch_observation()
        errors, _facts, _notes = overlay.evaluate(
            branch, CONFIG, reviewed_sha=REVIEWED_SHA
        )
        self.assertTrue(any("observation.mode" in error for error in errors), errors)


class EvidenceTests(unittest.TestCase):
    def write_evidence(
        self, root: Path, observation: dict, png_bytes: bytes = PNG_BYTES
    ) -> Path:
        directory = root / "evidence"
        directory.mkdir()
        (directory / overlay.WINDOW_CAPTURE_FILENAME).write_bytes(png_bytes)
        (directory / overlay.EVIDENCE_FILENAME).write_text(
            json.dumps(overlay.build_evidence_metadata(observation), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return directory

    def observation_with_png(self, png_bytes: bytes) -> dict:
        observation = make_branch_observation()
        capture = observation["steps"][3]["launch"]["window_capture"]
        digest = hashlib.sha256(png_bytes).hexdigest()
        capture["png_sha256"] = digest
        capture["post_stop_sha256"] = digest
        capture["png_bytes"] = len(png_bytes)
        return observation

    def test_metadata_is_allowlisted_and_verifies_exact_png_digest(self) -> None:
        observation = make_branch_observation()
        metadata = overlay.build_evidence_metadata(observation)
        self.assertEqual(metadata["window"]["png_sha256"], PNG_SHA)
        self.assertEqual(metadata["window"]["human_visual_review"], overlay.HUMAN_REVIEW_PENDING)
        self.assertEqual(metadata["window"]["language_claim"], overlay.LANGUAGE_CLAIM_PENDING)
        self.assertEqual(metadata["preferences"]["payload_kind"], overlay.ACTUAL_PREFERENCES_KIND)
        serialized = json.dumps(metadata)
        for forbidden in ("stdout", "stderr", "synthetic-key", "api_key"):
            self.assertNotIn(forbidden, serialized)
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.write_evidence(Path(directory), observation)
            self.assertEqual(overlay.verify_evidence_dir(evidence, observation), [])

    def test_rejects_unreadable_png_even_with_matching_digest(self) -> None:
        cases = {
            "magic_and_text": b"\x89PNG\r\n\x1a\nsynthetic-crop-fixture",
            "bad_idat": make_png(
                PNG_WIDTH, PNG_HEIGHT, idat_payload=b"not-a-zlib-stream"
            ),
        }
        for label, png_bytes in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                observation = self.observation_with_png(png_bytes)
                evidence = self.write_evidence(Path(directory), observation, png_bytes)
                errors = overlay.verify_evidence_dir(evidence, observation)
                self.assertTrue(any("decodable PNG" in error for error in errors), errors)

    def test_rejects_valid_png_with_wrong_crop_dimensions(self) -> None:
        for width, height in ((PNG_WIDTH + 1, PNG_HEIGHT), (PNG_WIDTH, PNG_HEIGHT + 1)):
            with self.subTest(width=width, height=height), tempfile.TemporaryDirectory() as directory:
                png_bytes = make_png(width, height)
                observation = self.observation_with_png(png_bytes)
                evidence = self.write_evidence(Path(directory), observation, png_bytes)
                errors = overlay.verify_evidence_dir(evidence, observation)
                self.assertTrue(any("dimensions" in error for error in errors), errors)

    def test_rejects_changed_digest_extra_png_or_extra_metadata_fields(self) -> None:
        observation = make_branch_observation()
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.write_evidence(Path(directory), observation)
            (evidence / overlay.WINDOW_CAPTURE_FILENAME).write_bytes(b"changed")
            errors = overlay.verify_evidence_dir(evidence, observation)
            self.assertTrue(any("digest" in error for error in errors), errors)
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.write_evidence(Path(directory), observation)
            (evidence / "second.png").write_bytes(PNG_BYTES)
            errors = overlay.verify_evidence_dir(evidence, observation)
            self.assertTrue(any("exactly one PNG" in error for error in errors), errors)
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.write_evidence(Path(directory), observation)
            metadata_path = evidence / overlay.EVIDENCE_FILENAME
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["unexpected"] = "not allowed"
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
            errors = overlay.verify_evidence_dir(evidence, observation)
            self.assertTrue(any("allowlisted" in error for error in errors), errors)


class CliTests(unittest.TestCase):
    def run_verdict(self, *arguments: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(NATIVE_DIR / "overlay_contract.py"),
                *arguments,
            ],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, **TRUSTED_ENV, **(env or {})},
        )

    def test_summary_appends_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            observation = root / "observation.json"
            observation.write_text(json.dumps(make_observation()), encoding="utf-8")
            summary = root / "summary.md"
            result = self.run_verdict(
                "--reviewed-sha",
                REVIEWED_SHA,
                "--observation",
                str(observation),
                "--github-summary",
                str(summary),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Verdict: PASS", summary.read_text(encoding="utf-8"))
            self.assertIn(REVIEWED_SHA, summary.read_text(encoding="utf-8"))

    def test_failed_observation_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            observation = Path(directory) / "observation.json"
            bad = make_observation()
            bad["runtime_app_launched"] = False
            observation.write_text(json.dumps(bad), encoding="utf-8")
            result = self.run_verdict(
                "--reviewed-sha", REVIEWED_SHA, "--observation", str(observation)
            )
            self.assertEqual(result.returncode, 1)

    def test_refuses_a_dispatch_sha_that_is_not_the_runner_sha(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            observation = Path(directory) / "observation.json"
            observation.write_text(json.dumps(make_observation()), encoding="utf-8")
            result = self.run_verdict(
                "--reviewed-sha",
                "0" * 64,
                "--observation",
                str(observation),
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("GITHUB_SHA", result.stderr)

    def test_bind_dispatch_mode_checks_the_runner_identity(self) -> None:
        result = self.run_verdict("--bind-dispatch", "--reviewed-sha", REVIEWED_SHA)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(REVIEWED_SHA, result.stdout)
        rejected = self.run_verdict(
            "--bind-dispatch",
            "--reviewed-sha",
            REVIEWED_SHA,
            env={"GITHUB_REF": "refs/heads/unreviewed-feature"},
        )
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("GITHUB_REF", rejected.stderr)

    def test_branch_verdict_requires_and_rehashes_the_evidence_dir(self) -> None:
        observation = make_branch_observation()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            observation_path = root / "observation.json"
            observation_path.write_text(json.dumps(observation), encoding="utf-8")
            evidence = root / "evidence"
            evidence.mkdir()
            png = evidence / overlay.WINDOW_CAPTURE_FILENAME
            png.write_bytes(PNG_BYTES)
            metadata = evidence / overlay.EVIDENCE_FILENAME
            metadata.write_text(
                json.dumps(overlay.build_evidence_metadata(observation), indent=2, sort_keys=True),
                encoding="utf-8",
            )
            summary = root / "summary.md"
            result = self.run_verdict(
                "--mode",
                overlay.MODE_PREFERENCES_KEY,
                "--reviewed-sha",
                REVIEWED_SHA,
                "--observation",
                str(observation_path),
                "--evidence-dir",
                str(evidence),
                "--github-summary",
                str(summary),
                env=BRANCH_ENV,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Verdict: PASS", summary.read_text(encoding="utf-8"))
            self.assertIn("Language remains pending human visual review", result.stdout)
            missing_dir = self.run_verdict(
                "--mode",
                overlay.MODE_PREFERENCES_KEY,
                "--reviewed-sha",
                REVIEWED_SHA,
                "--observation",
                str(observation_path),
                env=BRANCH_ENV,
            )
            self.assertEqual(missing_dir.returncode, 1)
            self.assertIn("--evidence-dir", missing_dir.stdout + missing_dir.stderr)
            png.write_bytes(b"changed")
            changed = self.run_verdict(
                "--mode",
                overlay.MODE_PREFERENCES_KEY,
                "--reviewed-sha",
                REVIEWED_SHA,
                "--observation",
                str(observation_path),
                "--evidence-dir",
                str(evidence),
                env=BRANCH_ENV,
            )
            self.assertEqual(changed.returncode, 1)
            self.assertIn("digest", changed.stdout)

    def test_branch_bind_dispatch_accepts_only_the_exact_branch(self) -> None:
        result = self.run_verdict(
            "--mode",
            overlay.MODE_PREFERENCES_KEY,
            "--bind-dispatch",
            "--reviewed-sha",
            REVIEWED_SHA,
            env=BRANCH_ENV,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mode=preferences-key-overlay", result.stdout)
        rejected = self.run_verdict(
            "--mode",
            overlay.MODE_PREFERENCES_KEY,
            "--bind-dispatch",
            "--reviewed-sha",
            REVIEWED_SHA,
            env={**BRANCH_ENV, "GITHUB_REF": "refs/heads/main"},
        )
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("GITHUB_REF", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
