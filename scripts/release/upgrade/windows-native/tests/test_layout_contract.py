#!/usr/bin/env python3
"""Offline tests for the pure Windows install-layout contract and verdict."""

from __future__ import annotations

import copy
import hashlib
import json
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

CONFIG = contract.load_config()

KNOWN = r"C:\Users\trial\AppData\Local"
DEFAULT_ROOT = KNOWN + r"\Alloto"
DATA_ROOT = KNOWN + r"\AllotoData\desktop"
CUSTOM_ROOT = r"D:\a\_temp\alloto-native-custom-install\Alloto"
WITNESS = DATA_ROOT + "\\" + contract.WITNESS_FILENAME
INSTALLER_SHA = "1" * 64
STAGED_SHA = "2" * 64
WITNESS_SHA = "3" * 64
WITNESS_BYTES = 173
PLUGIN_DIGESTS = {
    f"NSIS/Plugins/x86-unicode/{name}": hashlib.sha256(name.encode()).hexdigest()
    for name in ("nsis_tauri_utils.dll", "ApplicationID.dll")
}
INSTALLER_NAME = "alloto-desktop_0.1.0_x64-setup.exe"
ATTEMPT = r"C:\repo\target\packager\windows-abc"
RENDERED_TEMPLATE = ATTEMPT + r"\out\.cargo-packager\nsis\x64\installer.nsi"
PLUGIN_DIR = KNOWN + r"\.cargo-packager\NSIS\Plugins\x86-unicode"
CARGO_PACKAGER_BUILT_SHA = "6" * 64


def make_external_build() -> dict[str, object]:
    return {
        "schema": contract.NSIS_EXTERNAL_BUILD_SCHEMA,
        "mode": contract.EXTERNAL_NSIS_MODE,
        "installer_name": INSTALLER_NAME,
        "compiler": {
            "path": contract.NSIS_IMAGE_MAKENSIS,
            "version": "v3.10",
            "probe_exit_code": 0,
            "fallback_to_cargo_packager_toolchain": False,
        },
        "plugin_search": {
            "mechanism": "!addplugindir",
            "directory": PLUGIN_DIR,
            "sha256": dict(PLUGIN_DIGESTS),
        },
        "rendered_template": {"path": RENDERED_TEMPLATE, "sha256": "5" * 64},
        "cargo_packager_built": {
            "name": INSTALLER_NAME,
            "sha256": CARGO_PACKAGER_BUILT_SHA,
            "bytes": 8123456,
            "quarantined_path": (
                ATTEMPT
                + r"\out\.cargo-packager\nsis\x64\cargo-packager-built"
                + "\\"
                + INSTALLER_NAME
            ),
        },
        "rebuilt": {"name": INSTALLER_NAME, "sha256": INSTALLER_SHA, "bytes": 8123456},
    }


def observation_view(root: str) -> dict[str, object]:
    return {
        "uninstall_key_exists": True,
        "install_location_raw": f'"{root}"',
        "uninstall_string_raw": f'"{root}\\uninstall.exe"',
        "display_version": CONFIG["version"],
        "display_name": "Alloto",
        "saved_location_key_exists": True,
        "saved_location_raw": root,
    }


def empty_view() -> dict[str, object]:
    return {
        "uninstall_key_exists": False,
        "install_location_raw": None,
        "uninstall_string_raw": None,
        "display_version": None,
        "display_name": None,
        "saved_location_key_exists": False,
        "saved_location_raw": None,
    }


def make_step(
    name: str,
    root: str,
    mtime: int,
    *,
    args: list[str] | None = None,
    witness_sha: str = WITNESS_SHA,
    witness_bytes: int = WITNESS_BYTES,
    app_sha: str = STAGED_SHA,
    exit_code: int = 0,
    error: str | None = None,
) -> dict[str, object]:
    if args is None:
        args = (
            ["/S", "/NS", f"/D={CUSTOM_ROOT}"]
            if name == "custom_install"
            else ["/S", "/NS"]
        )
    return {
        "name": name,
        "args": list(args),
        "exit_code": exit_code,
        "error": error,
        "started_unix": float(mtime),
        "finished_unix": float(mtime) + 1.0,
        "registry": {"view64": observation_view(root), "view32": empty_view()},
        "observed_install_root": root,
        "observed_registry_view": "view64",
        "install_files": {
            "root": root,
            "root_exists": True,
            "app_exe_exists": True,
            "app_exe_sha256": app_sha,
            "uninstaller_exists": True,
            "uninstaller_sha256": "4" * 64,
            "uninstaller_modified_ns": mtime,
        },
        "witness": {
            "exists": True,
            "sha256": witness_sha,
            "bytes": witness_bytes,
        },
    }


def make_observation() -> dict[str, object]:
    return {
        "schema": contract.SCHEMA,
        "synthetic": True,
        "runtime_app_launched": False,
        "target": "windows-x64",
        "os": {"platform": "Windows", "machine": "AMD64", "release": "10", "python": "3.12.10"},
        "packager": {
            "tool_path": r"C:\hostedtoolcache\cargo-packager.exe",
            "tool_version": contract.PINNED_TOOL_VERSION,
            "tool_probe_exit_code": 0,
            "crate_archive_path": r"C:\Users\trial\.cargo\registry\cache\index\cargo-packager-0.11.8.crate",
            "crate_archive_sha256": contract.PINNED_CRATE_SHA256,
            "template_path": r"C:\Users\trial\.cargo\registry\src\index\cargo-packager-0.11.8\src\package\nsis\installer.nsi",
            "template_sha256": contract.PINNED_NSIS_TEMPLATE_SHA256,
            "nsis_plugin_sha256": dict(PLUGIN_DIGESTS),
        },
        "installer": {
            "path": ATTEMPT + "\\out\\" + INSTALLER_NAME,
            "name": INSTALLER_NAME,
            "bytes": 8123456,
            "sha256": INSTALLER_SHA,
            "staged_binary_path": ATTEMPT + r"\bin\alloto-desktop.exe",
            "staged_binary_sha256": STAGED_SHA,
        },
        "known_folder": {"folder_id": contract.FOLDERID_LOCAL_APPDATA, "path": KNOWN},
        "env_local_appdata": KNOWN,
        "nsis_provisioning": {
            "preferred_order": ["image", "choco"],
            "image_makensis": contract.NSIS_IMAGE_MAKENSIS,
            "image_present": True,
            "choco_package": "nsis",
            "choco_version": "3.10.0",
            "cargo_packager_external_input": False,
            "compiler_selection": contract.EXTERNAL_NSIS_MODE,
            "external_build": make_external_build(),
            "residual_plugin_gap": contract.NSIS_EXTERNAL_NSIS_BLOCKER,
        },
        "data_root": {"path": DATA_ROOT, "existed_before": False, "created": True},
        "witness": {
            "path": WITNESS,
            "nonce": "0123456789abcdef0123456789abcdef",
            "initial_sha256": WITNESS_SHA,
            "initial_bytes": WITNESS_BYTES,
        },
        "custom_target": CUSTOM_ROOT,
        "preconditions": {name: True for name in contract.REQUIRED_PRECONDITIONS},
        "steps": [
            make_step("default_install", DEFAULT_ROOT, 1_000_000_000),
            make_step("default_overwrite", DEFAULT_ROOT, 2_000_000_000),
            make_step("custom_install", CUSTOM_ROOT, 3_000_000_000),
            make_step("custom_overwrite", CUSTOM_ROOT, 4_000_000_000),
        ],
    }


def step(observation: dict[str, object], name: str) -> dict[str, object]:
    for entry in observation["steps"]:  # type: ignore[union-attr]
        if isinstance(entry, dict) and entry.get("name") == name:
            return entry
    raise AssertionError(f"step {name!r} is missing")


class WindowsPathTests(unittest.TestCase):
    def test_accepts_forward_slashes_and_is_case_insensitive(self) -> None:
        parsed = contract.parse_windows_path(
            r"c:/Users/trial/AppData/Local", "path"
        )
        self.assertEqual(parsed.parts[0], "C:")
        self.assertTrue(
            contract.same_path(parsed, contract.parse_windows_path(KNOWN, "known"))
        )
        self.assertEqual(str(parsed), r"C:\Users\trial\AppData\Local")

    def test_sibling_roots_do_not_overlap(self) -> None:
        """A string prefix must never turn AllotoData into a child of Alloto."""
        default = contract.parse_windows_path(DEFAULT_ROOT, "default")
        data = contract.parse_windows_path(DATA_ROOT, "data")
        self.assertFalse(contract.paths_overlap(default, data))
        self.assertFalse(contract.paths_overlap(data, default))
        self.assertFalse(
            contract.paths_overlap(
                contract.parse_windows_path(r"C:\x\Alloto", "a"),
                contract.parse_windows_path(r"C:\x\Alloto2", "b"),
            )
        )

    def test_overlap_detects_equality_and_both_directions(self) -> None:
        parent = contract.parse_windows_path(r"C:\x\Alloto", "parent")
        child = contract.parse_windows_path(r"C:\x\Alloto\desktop", "child")
        self.assertTrue(contract.paths_overlap(parent, parent))
        self.assertTrue(contract.paths_overlap(parent, child))
        self.assertTrue(contract.paths_overlap(child, parent))

    def test_rejects_relative_unc_tokens_and_ambiguous_components(self) -> None:
        for raw in (
            r"AllotoData\desktop",
            r"\\server\share\Alloto",
            r"C:relative",
            r"C:\x\..\y",
            r"C:\x\.\y",
            r"%LOCALAPPDATA%\AllotoData\desktop",
            r"C:\x\desktop\\",
            r"C:\x\Alloto.",
            r"C:\x\Alloto ",
            r"C:\x\CON",
        ):
            with self.subTest(raw=raw), self.assertRaises(contract.ContractError):
                contract.parse_windows_path(raw, "path")

    def test_registry_quotes_are_stripped_but_embedded_quotes_are_rejected(self) -> None:
        parsed = contract.unquote_registry_path(f'"{DEFAULT_ROOT}"', "InstallLocation")
        self.assertTrue(
            contract.same_path(parsed, contract.parse_windows_path(DEFAULT_ROOT, "path"))
        )
        with self.assertRaises(contract.ContractError):
            contract.unquote_registry_path(f'"{DEFAULT_ROOT}', "InstallLocation")
        with self.assertRaises(contract.ContractError):
            contract.unquote_registry_path(f'"{DEFAULT_ROOT}\\a"b"', "InstallLocation")

    def test_start_menu_destinations_cover_silent_and_gui_writes(self) -> None:
        root = KNOWN + r"\Start Menu\Programs"
        destinations = contract.start_menu_destinations(root, "Alloto")
        self.assertEqual(
            destinations,
            (
                root + r"\Alloto.lnk",
                root + r"\Alloto",
                root + r"\Alloto\Alloto.lnk",
            ),
        )


class ProvenanceTests(unittest.TestCase):
    """Upstream identities stay documented; the hosted gate is superseded."""

    def test_upstream_records_publish_no_sha256_pin(self) -> None:
        self.assertEqual(
            contract.NSIS_PLUGIN_PINS,
            {
                "NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll": None,
                "NSIS/Plugins/x86-unicode/ApplicationID.dll": None,
            },
        )
        for path, record in contract.NSIS_PLUGIN_PROVENANCE.items():
            self.assertIsNone(record["upstream_sha256"], path)
            self.assertIn("upstream", record)
        application_id = contract.NSIS_PLUGIN_PROVENANCE[
            "NSIS/Plugins/x86-unicode/ApplicationID.dll"
        ]
        self.assertIsNone(application_id["upstream_sha1"])
        self.assertIn(
            "ad7e5084c69342d8f9fa7c66c6a135ca04e3c284", application_id["upstream"]
        )
        self.assertIn(
            "826d39332614fbeefc9dbdbcb8c7ffa38a20af34", application_id["upstream"]
        )
        tauri_utils = contract.NSIS_PLUGIN_PROVENANCE[
            "NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll"
        ]
        self.assertEqual(
            tauri_utils["upstream_sha1"].lower(),
            "53a7cfaeb6a4a9653d6d5fbff02a3c3b8720130a",
        )
        self.assertIsNone(contract.NSIS_TOOLCHAIN_PROVENANCE["upstream_sha256"])
        self.assertEqual(
            contract.NSIS_TOOLCHAIN_PROVENANCE["upstream_sha1"].lower(),
            "586855a743a6e0ade203d8758af303a48ee0716b",
        )

    def test_readiness_reports_image_then_choco_without_refusing(self) -> None:
        policy = contract.trial_readiness()
        self.assertEqual(policy["preferred_order"], ["image", "choco"])
        self.assertFalse(policy["cargo_packager_external_input"])
        self.assertEqual(policy["trial_compiler_selection"], contract.EXTERNAL_NSIS_MODE)
        self.assertIn("!addplugindir", policy["residual_blocker"])
        self.assertIn("cargo-packager 0.11.8", policy["residual_blocker"])
        self.assertIn("ApplicationID.dll", policy["residual_blocker"])
        self.assertIn("nsis_tauri_utils.dll", policy["residual_blocker"])
        self.assertIn("Production packaging", policy["residual_blocker"])

    def test_provenance_gaps_stay_documented_but_do_not_gate(self) -> None:
        text = "\n".join(contract.provenance_gaps())
        for needle in (
            "ApplicationID.dll",
            "nsis_tauri_utils.dll",
            "nsis-3.09.zip",
            "ad7e5084c69342d8f9fa7c66c6a135ca04e3c284",
            "c3a4447060a260c5e4e09d94284948c4f864da02",
            "no upstream digest",
        ):
            self.assertIn(needle, text)
        # Reporting the gaps is diagnostic only; readiness itself never refuses.
        self.assertIsInstance(contract.trial_readiness(), dict)


class VerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(patch.dict(contract.NSIS_PLUGIN_PINS, PLUGIN_DIGESTS))

    def errors(self, mutate) -> tuple[list[str], list[str], list[str]]:
        observation = make_observation()
        mutate(observation)
        return contract.evaluate(observation, CONFIG)

    def assert_rejected(self, mutate, needle: str) -> None:
        errors, _facts, _notes = self.errors(mutate)
        self.assertTrue(errors)
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_good_observation_passes(self) -> None:
        errors, facts, notes = contract.evaluate(make_observation(), CONFIG)
        self.assertEqual(errors, [])
        self.assertTrue(any("native expected default install root" in fact for fact in facts))
        self.assertTrue(any("native expected private data root" in fact for fact in facts))
        self.assertFalse(any("differs" in note for note in notes))

    def test_environment_difference_is_recorded_not_used(self) -> None:
        def mutate(observation):
            observation["env_local_appdata"] = r"D:\decoy\Local"

        errors, _facts, notes = self.errors(mutate)
        self.assertEqual(errors, [])
        self.assertTrue(any("differs from the native" in note for note in notes))

    def test_env_lookalike_cannot_move_the_default_root(self) -> None:
        def mutate(observation):
            observation["env_local_appdata"] = r"D:\decoy\Local"
            for name in ("default_install", "default_overwrite"):
                entry = step(observation, name)
                entry["observed_install_root"] = r"D:\decoy\Local\Alloto"
                entry["registry"] = {
                    "view64": observation_view(r"D:\decoy\Local\Alloto"),
                    "view32": empty_view(),
                }
                entry["install_files"]["root"] = r"D:\decoy\Local\Alloto"  # type: ignore[index]

        self.assert_rejected(mutate, "actual install root")
        self.assert_rejected(mutate, "not the expected native known folder + productName")

    def test_data_root_must_be_native_known_folder_path(self) -> None:
        def mutate(observation):
            observation["data_root"]["path"] = r"D:\decoy\Local\AllotoData\desktop"  # type: ignore[index]

        self.assert_rejected(mutate, "is not the native known-folder path")

    def test_custom_root_inside_data_root_is_rejected(self) -> None:
        def mutate(observation):
            inside = DATA_ROOT + r"\Alloto"
            observation["custom_target"] = inside
            for name in ("custom_install", "custom_overwrite"):
                entry = step(observation, name)
                entry["observed_install_root"] = inside
                entry["registry"] = {
                    "view64": observation_view(inside),
                    "view32": empty_view(),
                }
                entry["install_files"]["root"] = inside  # type: ignore[index]

        self.assert_rejected(mutate, "overlaps the data root")

    def test_custom_root_containing_data_root_is_rejected(self) -> None:
        def mutate(observation):
            parent = KNOWN + r"\AllotoData"
            observation["custom_target"] = parent
            for name in ("custom_install", "custom_overwrite"):
                entry = step(observation, name)
                entry["observed_install_root"] = parent
                entry["registry"] = {
                    "view64": observation_view(parent),
                    "view32": empty_view(),
                }
                entry["install_files"]["root"] = parent  # type: ignore[index]

        self.assert_rejected(mutate, "overlaps the data root")

    def test_witness_must_stay_inside_data_root(self) -> None:
        def mutate(observation):
            moved = DEFAULT_ROOT + "\\" + contract.WITNESS_FILENAME
            observation["witness"]["path"] = moved  # type: ignore[index]

        self.assert_rejected(mutate, "strictly inside the data root")

    def test_witness_removed_after_default_overwrite(self) -> None:
        def mutate(observation):
            step(observation, "default_overwrite")["witness"] = {
                "exists": False,
                "sha256": None,
                "bytes": None,
            }

        self.assert_rejected(mutate, "witness is missing")

    def test_witness_modified_after_custom_overwrite(self) -> None:
        def mutate(observation):
            step(observation, "custom_overwrite")["witness"] = {
                "exists": True,
                "sha256": "9" * 64,
                "bytes": WITNESS_BYTES,
            }

        self.assert_rejected(mutate, "witness digest changed")

    def test_overwrite_must_advance_the_installer_owned_uninstaller(self) -> None:
        def mutate(observation):
            step(observation, "default_overwrite")["install_files"][  # type: ignore[index]
                "uninstaller_modified_ns"
            ] = 1_000_000_000

        self.assert_rejected(mutate, "did not advance")

    def test_custom_overwrite_must_not_pass_D(self) -> None:
        def mutate(observation):
            step(observation, "custom_overwrite")["args"] = [
                "/S",
                "/NS",
                f"/D={CUSTOM_ROOT}",
            ]

        self.assert_rejected(mutate, "expected silent install arguments")

    def test_auto_run_R_is_rejected(self) -> None:
        def mutate(observation):
            step(observation, "default_install")["args"] = ["/S", "/NS", "/R"]

        self.assert_rejected(mutate, "/R is never allowed")

    def test_nonzero_installer_exit_is_rejected(self) -> None:
        def mutate(observation):
            step(observation, "default_install")["exit_code"] = 1

        self.assert_rejected(mutate, "exit code is 1")

    def test_installed_executable_must_match_staged_packaged_binary(self) -> None:
        def mutate(observation):
            step(observation, "default_install")["install_files"]["app_exe_sha256"] = "9" * 64  # type: ignore[index]

        self.assert_rejected(mutate, "does not match the staged packaged binary")

    def test_saved_location_and_install_location_must_agree(self) -> None:
        def mutate(observation):
            step(observation, "default_install")["registry"]["view64"][  # type: ignore[index]
                "saved_location_raw"
            ] = r"C:\other\Alloto"

        self.assert_rejected(mutate, "saved location")

    def test_display_version_must_match_the_packaged_version(self) -> None:
        def mutate(observation):
            step(observation, "default_install")["registry"]["view64"][  # type: ignore[index]
                "display_version"
            ] = "0.0.9"

        self.assert_rejected(mutate, "DisplayVersion")

    def test_pinned_packager_facts_are_required(self) -> None:
        def mutate(observation):
            observation["packager"]["template_sha256"] = "0" * 64  # type: ignore[index]

        self.assert_rejected(mutate, "NSIS installer template digest")

    def test_observation_without_plugin_digests_still_passes_and_is_logged(self) -> None:
        def mutate(observation):
            del observation["packager"]["nsis_plugin_sha256"]

        errors, _facts, notes = self.errors(mutate)
        self.assertEqual(errors, [])
        self.assertTrue(
            any("plugin digests were not observed" in note for note in notes), notes
        )

    def test_installer_must_be_the_external_compiler_rebuild(self) -> None:
        def mutate(observation):
            observation["installer"]["sha256"] = CARGO_PACKAGER_BUILT_SHA  # type: ignore[index]

        self.assert_rejected(mutate, "not the external-compiler rebuild")

    def test_installed_installer_must_not_be_cargo_packagers_own_build(self) -> None:
        def mutate(observation):
            built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
            built["cargo_packager_built"]["sha256"] = INSTALLER_SHA  # type: ignore[index]

        self.assert_rejected(mutate, "cargo-packager's own build")

    def test_observation_must_record_the_trial_only_compiler_selection(self) -> None:
        def mutate(observation):
            observation["nsis_provisioning"]["compiler_selection"] = "cargo-packager-bundled"  # type: ignore[index]

        self.assert_rejected(mutate, "compiler_selection")

    def test_external_build_evidence_is_required(self) -> None:
        def mutate(observation):
            del observation["nsis_provisioning"]["external_build"]  # type: ignore[index]

        self.assert_rejected(mutate, "external_build")

    def test_compiler_must_be_the_image_or_pinned_choco_makensis(self) -> None:
        def mutate(observation):
            built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
            built["compiler"]["path"] = r"C:\Users\trial\.cargo-packager\NSIS\makensis.exe"  # type: ignore[index]

        self.assert_rejected(mutate, "must be the image or pinned Chocolatey makensis")

    def test_unknown_compiler_version_is_rejected(self) -> None:
        for version in ("v4.0", "v3", "banana", ""):
            with self.subTest(version=version):

                def mutate(observation, version=version):
                    built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
                    built["compiler"]["version"] = version  # type: ignore[index]

                self.assert_rejected(mutate, "makensis version")

    def test_fallback_to_the_private_downloaded_compiler_is_rejected(self) -> None:
        def mutate(observation):
            built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
            built["compiler"]["fallback_to_cargo_packager_toolchain"] = True  # type: ignore[index]

        self.assert_rejected(mutate, "cargo-packager's downloaded compiler")

    def test_plugin_search_must_use_addplugindir(self) -> None:
        def mutate(observation):
            built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
            built["plugin_search"]["mechanism"] = "copied-into-image"  # type: ignore[index]

        self.assert_rejected(mutate, "!addplugindir")

    def test_plugin_search_must_point_at_the_cargo_packager_cache(self) -> None:
        def mutate(observation):
            built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
            built["plugin_search"]["directory"] = r"C:\other\plugins"  # type: ignore[index]

        self.assert_rejected(mutate, ".cargo-packager\\NSIS\\Plugins\\x86-unicode")

    def test_evidence_plugin_digests_are_observed_not_a_match_gate(self) -> None:
        def mutate(observation):
            built = observation["nsis_provisioning"]["external_build"]  # type: ignore[index]
            built["plugin_search"]["sha256"] = {  # type: ignore[index]
                path: "0" * 64 for path in PLUGIN_DIGESTS
            }

        errors, _facts, notes = self.errors(mutate)
        self.assertEqual(errors, [])
        self.assertTrue(
            any("different trial-only plugin digests" in note for note in notes), notes
        )

    def test_pinned_compiler_build_is_reported_as_a_fact(self) -> None:
        errors, facts, _notes = contract.evaluate(make_observation(), CONFIG)
        self.assertEqual(errors, [])
        self.assertTrue(
            any("compiled by v3.10" in fact and "!addplugindir" in fact for fact in facts),
            facts,
        )
        self.assertTrue(
            any("quarantined and not installed" in fact for fact in facts), facts
        )

    def test_unpinned_plugin_digests_are_observed_but_not_a_trust_claim(self) -> None:
        observation = make_observation()
        with patch.dict(
            contract.NSIS_PLUGIN_PINS,
            {path: None for path in contract.NSIS_PLUGIN_PINS},
        ):
            errors, facts, notes = contract.evaluate(observation, CONFIG)
        self.assertEqual(errors, [])
        self.assertTrue(any("no committed SHA-256 pin" in note for note in notes), notes)
        self.assertFalse(
            any("plugin digests matched the committed pins" in fact for fact in facts),
            facts,
        )

    def test_missing_observed_plugin_digest_is_logged_not_required(self) -> None:
        observation = make_observation()
        del observation["packager"]["nsis_plugin_sha256"]  # type: ignore[index]
        with patch.dict(
            contract.NSIS_PLUGIN_PINS,
            {path: None for path in contract.NSIS_PLUGIN_PINS},
        ):
            errors, _facts, notes = contract.evaluate(observation, CONFIG)
        self.assertEqual(errors, [])
        self.assertTrue(
            any("not observed" in note for note in notes), notes
        )

    def test_mismatched_pin_is_not_reported_as_matched(self) -> None:
        def mutate(observation):
            observation["packager"]["template_sha256"] = "0" * 64  # type: ignore[index]

        errors, facts, _notes = self.errors(mutate)
        self.assertTrue(errors)
        self.assertFalse(any("matched the committed pins" in fact for fact in facts))

    def test_mismatched_executable_is_not_reported_as_matched(self) -> None:
        def mutate(observation):
            step(observation, "default_install")["install_files"][  # type: ignore[index]
                "app_exe_sha256"
            ] = "9" * 64

        errors, facts, _notes = self.errors(mutate)
        self.assertTrue(errors)
        self.assertFalse(any("installed executable matched" in fact for fact in facts))

    def test_packaged_installer_name_must_match_target(self) -> None:
        def mutate(observation):
            observation["installer"]["name"] = "alloto-desktop_0.1.0_arm64-setup.exe"  # type: ignore[index]

        self.assert_rejected(mutate, "is not the packaged")

    def test_preconditions_must_be_true(self) -> None:
        def mutate(observation):
            observation["preconditions"]["data_parent_absent"] = False  # type: ignore[index]

        self.assert_rejected(mutate, "touched unproven state")

    def test_runtime_app_launch_is_rejected(self) -> None:
        def mutate(observation):
            observation["runtime_app_launched"] = True

        self.assert_rejected(mutate, "must not be launched")

    def test_missing_step_is_rejected(self) -> None:
        def mutate(observation):
            observation["steps"].pop()  # type: ignore[union-attr]

        self.assert_rejected(mutate, "steps must be exactly")

    def test_aborted_observation_is_reported_without_noise(self) -> None:
        def mutate(observation):
            observation["aborted"] = "precondition failed: data_parent_absent"
            observation["steps"] = []

        errors, _facts, _notes = self.errors(mutate)
        self.assertEqual(len(errors), 1)
        self.assertIn("trial aborted", errors[0])

    def test_summary_keeps_pass_and_pending_claims_separate(self) -> None:
        errors, facts, notes = contract.evaluate(make_observation(), CONFIG)
        summary = contract.render_summary("windows-x64", facts, notes, errors)
        self.assertIn("Verdict: PASS", summary)
        self.assertIn("Not claimed / pending", summary)
        self.assertIn("never launched", summary)
        self.assertNotIn("Verdict: FAIL", summary)


class CliTests(unittest.TestCase):
    def test_check_trial_readiness_reports_policy_and_exits_zero(self) -> None:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = contract.main(["--check-trial-readiness"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("superseded", out.getvalue())
        self.assertIn("cargo-packager", out.getvalue())

    def test_cli_writes_summary_and_returns_zero_for_good_observation(self) -> None:
        self.enterContext(patch.dict(contract.NSIS_PLUGIN_PINS, PLUGIN_DIGESTS))
        with tempfile.TemporaryDirectory() as directory:
            observation = Path(directory) / "observation.json"
            observation.write_text(json.dumps(make_observation()), encoding="utf-8")
            summary = Path(directory) / "summary.md"
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = contract.main(
                    ["--observation", str(observation), "--github-summary", str(summary)]
                )
            self.assertEqual(code, 0, err.getvalue())
            text = summary.read_text(encoding="utf-8")
            self.assertIn("Verdict: PASS", text)
            self.assertIn("PASS", out.getvalue())

    def test_cli_fails_closed_when_observation_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.json"
            summary = Path(directory) / "summary.md"
            err = StringIO()
            with redirect_stderr(err):
                code = contract.main(
                    ["--observation", str(missing), "--github-summary", str(summary)]
                )
            self.assertEqual(code, 1)
            self.assertIn("cannot read observation", err.getvalue())
            self.assertIn("Verdict: FAIL", summary.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
