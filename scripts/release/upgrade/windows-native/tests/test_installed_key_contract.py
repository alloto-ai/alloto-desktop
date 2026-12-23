#!/usr/bin/env python3
"""Offline tests for the installed-key startup contract and automated verdict."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import installed_key_contract as contract  # noqa: E402
import installed_key_visual as visual  # noqa: E402

REVIEWED = "1" * 64
HELPER_SHA = "2" * 64
INSTALLER_SHA = "3" * 64
STAGED_SHA = "4" * 64
KNOWN = r"C:\Users\runneradmin\AppData\Local"
DEFAULT_ROOT = KNOWN + r"\Alloto"
DATA_ROOT = KNOWN + r"\AllotoData\desktop"
DATA_PARENT = KNOWN + r"\AllotoData"
PREFS = DATA_ROOT + r"\preferences"
CONFIG = {"version": "0.1.0", "productName": "Alloto"}
EVIDENCE_WIDTH = 64
EVIDENCE_HEIGHT = 40


def evidence_png_bytes() -> bytes:
    return visual.encode_client_png(
        {
            "width": EVIDENCE_WIDTH,
            "height": EVIDENCE_HEIGHT,
            "bgra": bytes([10, 20, 30, 255]) * (EVIDENCE_WIDTH * EVIDENCE_HEIGHT),
        }
    )


PNG_BYTES = evidence_png_bytes()
PNG_SHA = hashlib.sha256(PNG_BYTES).hexdigest()


def write_evidence_dir(root: Path) -> Path:
    evidence = root / "evidence"
    evidence.mkdir()
    for name in contract.EVIDENCE_FILE_NAMES:
        (evidence / name).write_bytes(PNG_BYTES)
    return evidence


def valid_helper() -> dict:
    return {
        "crate_name": "alloto-credentials",
        "example": contract.FIXTURE_EXAMPLE,
        "feature": contract.FIXTURE_FEATURE,
        "path": r"C:\actions-runner\_work\alloto-desktop\alloto-desktop\target"
        r"\x86_64-pc-windows-msvc\debug\examples\windows_installed_key_fixture.exe",
        "sha256": HELPER_SHA,
        "pe_machine": "x64",
        "source_sha": REVIEWED,
    }


def valid_build() -> dict:
    return {
        "schema": contract.BUILD_SCHEMA,
        "synthetic": True,
        "installed": False,
        "launched": False,
        "reviewed_sha": REVIEWED,
        "product": {
            "archive_sha": contract.PRODUCT_ARCHIVE_SHA,
            "resolved_commit": contract.PRODUCT_ARCHIVE_SHA,
            "commit_subject": "fix(desktop): fail closed on unreadable preferences",
            "is_ancestor_of_harness": True,
            "separate_from_harness": True,
            "snapshot_path": r"C:\runner\product-src",
            "package_script": "scripts/release/package-windows.ps1",
            "package_exit_code": 0,
            "rebuild_script": "scripts/release/upgrade/windows-native/external_nsis.py",
            "rebuild_exit_code": 0,
            "version": "0.1.0",
            "installer": {
                "path": r"C:\runner\installer.exe",
                "name": "alloto-desktop_0.1.0_x64-setup.exe",
                "bytes": 12345,
                "sha256": INSTALLER_SHA,
            },
            "installer_sha256": INSTALLER_SHA,
            "staged_binary": {
                "path": r"C:\runner\alloto-desktop.exe",
                "sha256": STAGED_SHA,
                "pe_machine": "x64",
            },
            "crate_archive_sha256": "5" * 64,
            "template_sha256": "6" * 64,
            "external_build": {},
        },
        "helper": valid_helper(),
        "tool": {"path": r"C:\cargo\cargo-packager.exe", "version": "cargo-packager 0.11.8"},
    }


def _credential_commands() -> list[dict]:
    commands = [
        {"phase": "before:absent_entry", "command": "preflight", "outcome": "missing", "exit_code": 0},
        {"phase": "after:absent_entry", "command": "preflight", "outcome": "missing", "exit_code": 0},
    ]
    for scenario in contract.SCENARIOS:
        if scenario["credential"] == "seeded_a":
            commands.append(
                {
                    "phase": f"before:{scenario['name']}",
                    "command": "verify-a",
                    "outcome": "match",
                    "exit_code": 0,
                }
            )
            commands.append(
                {
                    "phase": f"after:{scenario['name']}",
                    "command": "verify-a",
                    "outcome": "match",
                    "exit_code": 0,
                }
            )
    return commands


def valid_observation(evidence_dir: Path) -> dict:
    scenarios = []
    for index, scenario in enumerate(contract.SCENARIOS):
        digest = contract.preferences_digest(scenario["remember"])
        pid = 4000 + index
        hwnd = 5000 + index
        before = {
            "command": "preflight" if scenario["credential"] == "missing" else "verify-a",
            "outcome": "missing" if scenario["credential"] == "missing" else "match",
            "exit_code": 0,
        }
        scenarios.append(
            {
                "name": scenario["name"],
                "expected": scenario["expect"],
                "preferences": {
                    "remember": scenario["remember"],
                    "safe_flags": dict(contract.SAFE_FLAGS),
                    "payload_sha256": digest["sha256"],
                    "payload_bytes": digest["bytes"],
                    "exclusive_lock": scenario["exclusive_lock"],
                    "exclusive_lock_verified": scenario["exclusive_lock"],
                    "before_sha256": digest["sha256"],
                    "after_sha256": digest["sha256"],
                    "unchanged": True,
                },
                "credential_before": dict(before),
                "launch": {
                    "pid": pid,
                    "exe_path": DEFAULT_ROOT + r"\alloto-desktop.exe",
                    "exe_sha256": STAGED_SHA,
                    "ordinary": True,
                    "probe": False,
                    "args": [],
                    "env_flags": ["LANG=en_US.UTF-8"],
                    "visible_window": {
                        "found": True,
                        "hwnd": hwnd,
                        "pid": pid,
                        "title": contract.ORDINARY_WINDOW_TITLE,
                        "visible": True,
                    },
                },
                "witness": {
                    "captured": True,
                    "captured_before_stop": True,
                    "pid": pid,
                    "hwnd": hwnd,
                    "title": contract.ORDINARY_WINDOW_TITLE,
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
                    "file": contract.evidence_file_name(scenario["name"]),
                    "bytes": len(PNG_BYTES),
                    "sha256": PNG_SHA,
                    "reason": "captured_verified_client",
                },
                "stop": {"terminated": True, "exit_code": 1},
                "credential_after": dict(before),
                "post_preferences_unchanged": True,
            }
        )
    return {
        "schema": contract.SCHEMA,
        "synthetic": True,
        "target": contract.TARGET,
        "runner": contract.RUNNER_OS,
        "os": {"platform": "Windows"},
        "aborted": None,
        "harness": {
            "reviewed_sha": REVIEWED,
            "head": REVIEWED,
            "branch_ref": contract.HARNESS_BRANCH_REF,
            "workflow_name": contract.WORKFLOW_NAME,
            "workflow_ref": contract.WORKFLOW_REF,
            "workflow_dispatch": True,
            "repository": contract.TRUSTED_REPOSITORY,
            "clean_tree": True,
            "helper": valid_helper(),
        },
        "product": {
            "archive_sha": contract.PRODUCT_ARCHIVE_SHA,
            "resolved_commit": contract.PRODUCT_ARCHIVE_SHA,
            "is_ancestor_of_harness": True,
            "separate_from_harness": True,
            "version": "0.1.0",
            "installer": {
                "path": r"C:\runner\installer.exe",
                "name": "alloto-desktop_0.1.0_x64-setup.exe",
                "bytes": 12345,
                "sha256": INSTALLER_SHA,
            },
            "staged_binary": {
                "path": r"C:\runner\alloto-desktop.exe",
                "sha256": STAGED_SHA,
                "pe_machine": "x64",
            },
            "package_exit_code": 0,
            "rebuild_exit_code": 0,
            "crate_archive_sha256": "5" * 64,
            "template_sha256": "6" * 64,
            "installed_exe_sha256": STAGED_SHA,
            "installed_exe_pe_machine": "x64",
            "known_folder": KNOWN,
            "env_local_appdata": KNOWN,
            "default_install_root": DEFAULT_ROOT,
            "data_root": DATA_ROOT,
            "data_parent": DATA_PARENT,
            "registry": {
                "observed_install_root": DEFAULT_ROOT,
                "observed_registry_view": "view64",
                "display_version": "0.1.0",
                "display_name": "Alloto",
            },
        },
        "preconditions": {name: True for name in contract.REQUIRED_PRECONDITIONS},
        "install": {"args": ["/S", "/NS"], "exit_code": 0, "error": None},
        "egress_block": {
            "rule_name": "alloto-installed-key-startup-1-1",
            "program": DEFAULT_ROOT + r"\alloto-desktop.exe",
            "direction": "Outbound",
            "action": "Block",
            "created_before_first_launch": True,
            "verified": True,
            "active_during_all_launches": True,
            "removed_after": True,
            "removed_verified": True,
            "safe_flags": dict(contract.SAFE_FLAGS),
        },
        "credential": {
            "target": contract.CREDENTIAL_TARGET,
            "helper": valid_helper(),
            "preflight_before_seed": {"command": "preflight", "outcome": "missing", "exit_code": 0},
            "seed": {"command": "seed", "outcome": "stored-and-verified", "exit_code": 0},
            "commands": _credential_commands(),
            "cleanup_delete_if_a": {
                "command": "delete-if-a",
                "outcome": "removed-and-missing",
                "exit_code": 0,
            },
            "final_preflight": {"command": "preflight", "outcome": "missing", "exit_code": 0},
        },
        "preferences": {
            "path": PREFS,
            "initial_root_absent": True,
            "root_created_by_trial": True,
            "cleanup_removed": True,
        },
        "evidence": {
            "directory": str(evidence_dir),
            "files": list(contract.EVIDENCE_FILE_NAMES),
            "human_review": contract.HUMAN_KEY_STATE,
            "mechanism": contract.WITNESS_MECHANISM,
        },
        "scenarios": scenarios,
        "cleanup": {
            "credential_deleted_only_if_a": True,
            "credential_target_missing_after": True,
            "preferences_removed": True,
            "egress_rule_removed": True,
        },
    }


def binding_env(**overrides: str) -> dict[str, str]:
    environ = {
        "GITHUB_SHA": REVIEWED,
        "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": contract.HARNESS_BRANCH_REF,
        "GITHUB_WORKFLOW": "desktop-packaging-prototype",
        "GITHUB_WORKFLOW_REF": contract.WORKFLOW_REF,
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Windows",
        "RUNNER_ARCH": "X64",
        "RUNNER_TEMP": r"C:\runner\temp",
    }
    environ.update(overrides)
    return environ


class PreferencesPayloadTests(unittest.TestCase):
    def test_actual_flat_v1_payloads(self) -> None:
        self.assertEqual(
            contract.preferences_payload("on"),
            b"version = 1\nlanguage = english\nsync_new_models = false\n"
            b"auto_update = false\nremember_key = true\n",
        )
        self.assertEqual(
            contract.preferences_payload("off"),
            b"version = 1\nlanguage = english\nsync_new_models = false\n"
            b"auto_update = false\nremember_key = false\n",
        )
        self.assertEqual(
            contract.preferences_payload("unset"),
            b"version = 1\nlanguage = english\nsync_new_models = false\n"
            b"auto_update = false\n",
        )
        with self.assertRaises(contract.InstalledKeyContractError):
            contract.preferences_payload("maybe")

    def test_digests_match_payloads(self) -> None:
        for mode in ("on", "off", "unset"):
            payload = contract.preferences_payload(mode)
            digest = contract.preferences_digest(mode)
            self.assertEqual(digest["bytes"], len(payload))
            self.assertEqual(len(digest["sha256"]), 64)


class HelperOutcomeTests(unittest.TestCase):
    def test_only_exact_stdout_lines_are_accepted(self) -> None:
        self.assertEqual(contract.canonical_helper_outcome("preflight", "preflight=missing\n"), "missing")
        self.assertEqual(
            contract.canonical_helper_outcome("seed", "seed=stored-and-verified\n"),
            "stored-and-verified",
        )
        self.assertEqual(contract.canonical_helper_outcome("verify-a", "verify-a=match\n"), "match")
        self.assertEqual(
            contract.canonical_helper_outcome(
                "delete-if-a", "delete-if-a=removed-and-missing\n"
            ),
            "removed-and-missing",
        )
        self.assertIsNone(contract.canonical_helper_outcome("preflight", "preflight=missing\n\n"))
        self.assertIsNone(contract.canonical_helper_outcome("preflight", "missing\n"))
        self.assertIsNone(contract.canonical_helper_outcome("seed", "seed=verify-mismatch\n"))
        self.assertIsNone(contract.canonical_helper_outcome("unknown", "preflight=missing\n"))

    def test_helper_stderr_allowlist_rejects_unknown_text(self) -> None:
        self.assertTrue(contract.helper_stderr_is_typed("seed=expected-missing\n"))
        self.assertTrue(
            contract.helper_stderr_is_typed("credential_error=AccessDenied\nrefused=usage\n")
        )
        self.assertFalse(contract.helper_stderr_is_typed(""))
        self.assertFalse(
            contract.helper_stderr_is_typed(
                "alloto-synthetic-windows-installed-key-startup-a-1-1-X64\n"
            )
        )


class DispatchBindingTests(unittest.TestCase):
    def test_valid_binding_passes(self) -> None:
        self.assertEqual(
            contract.dispatch_binding_errors(REVIEWED, binding_env(), REVIEWED, clean_tree=True),
            [],
        )

    def test_binding_rejects_wrong_identity_or_head(self) -> None:
        cases = [
            ({"GITHUB_REF": "refs/heads/main"}, "GITHUB_REF"),
            ({"GITHUB_WORKFLOW_REF": contract.WORKFLOW_REF.replace("desktop-packaging-prototype", "ci")}, "GITHUB_WORKFLOW_REF"),
            ({"GITHUB_WORKFLOW": "ci"}, "GITHUB_WORKFLOW"),
            ({"GITHUB_REPOSITORY": "other/repo"}, "GITHUB_REPOSITORY"),
            ({"GITHUB_EVENT_NAME": "push"}, "GITHUB_EVENT_NAME"),
            ({"GITHUB_SHA": "9" * 64}, "GITHUB_SHA"),
            ({"RUNNER_OS": "macOS"}, "RUNNER_OS"),
            ({"RUNNER_ENVIRONMENT": "self-hosted"}, "RUNNER_ENVIRONMENT"),
            ({"RUNNER_ARCH": "ARM64"}, "RUNNER_ARCH"),
            ({"RUNNER_TEMP": ""}, "RUNNER_TEMP"),
        ]
        for overrides, needle in cases:
            with self.subTest(overrides=overrides):
                errors = contract.dispatch_binding_errors(
                    REVIEWED, binding_env(**overrides), REVIEWED, clean_tree=True
                )
                self.assertTrue(any(needle in error for error in errors), errors)

    def test_binding_rejects_dirty_tree_wrong_head_and_same_product_sha(self) -> None:
        self.assertTrue(
            contract.dispatch_binding_errors(REVIEWED, binding_env(), REVIEWED, clean_tree=False)
        )
        self.assertTrue(
            contract.dispatch_binding_errors(REVIEWED, binding_env(), "9" * 64, clean_tree=True)
        )
        self.assertTrue(
            contract.dispatch_binding_errors(
                contract.PRODUCT_ARCHIVE_SHA,
                binding_env(GITHUB_SHA=contract.PRODUCT_ARCHIVE_SHA),
                contract.PRODUCT_ARCHIVE_SHA,
                clean_tree=True,
            )
        )
        self.assertTrue(contract.dispatch_binding_errors("abc", binding_env(), REVIEWED, clean_tree=True))


class GitHelperTests(unittest.TestCase):
    def test_git_helpers_in_a_disposable_repository(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            git = ["git", "-C", str(repo)]
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(
                git
                + [
                    "-c",
                    "user.name=trial",
                    "-c",
                    "user.email=trial@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--allow-empty",
                    "-q",
                    "-m",
                    "test(trial): one",
                ],
                check=True,
            )
            first = contract.git_head(repo)
            self.assertIsNotNone(first)
            self.assertTrue(contract.git_status_clean(repo))
            subprocess.run(
                git
                + [
                    "-c",
                    "user.name=trial",
                    "-c",
                    "user.email=trial@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--allow-empty",
                    "-q",
                    "-m",
                    "test(trial): two",
                ],
                check=True,
            )
            second = contract.git_head(repo)
            self.assertNotEqual(first, second)
            self.assertEqual(contract.git_resolve_commit(repo, first), first)
            self.assertTrue(contract.git_is_ancestor(repo, first, second))
            self.assertFalse(contract.git_is_ancestor(repo, second, first))
            (repo / "dirty.txt").write_text("x", encoding="utf-8")
            self.assertFalse(contract.git_status_clean(repo))


class BuildManifestTests(unittest.TestCase):
    def test_valid_manifest_passes(self) -> None:
        self.assertEqual(
            contract.build_errors(valid_build(), reviewed_sha=REVIEWED, config=CONFIG), []
        )

    def test_manifest_mutations_fail(self) -> None:
        cases = []
        manifest = valid_build()
        manifest["product"]["archive_sha"] = "9" * 64
        cases.append((manifest, "exact product archive SHA"))
        manifest = valid_build()
        manifest["product"]["is_ancestor_of_harness"] = False
        cases.append((manifest, "is_ancestor_of_harness"))
        manifest = valid_build()
        manifest["helper"]["source_sha"] = "9" * 64
        cases.append((manifest, "source_sha"))
        manifest = valid_build()
        manifest["helper"]["pe_machine"] = "arm64"
        cases.append((manifest, "pe_machine"))
        manifest = valid_build()
        manifest["installed"] = True
        cases.append((manifest, "installed=false"))
        manifest = valid_build()
        manifest["product"]["installer"]["name"] = "other.exe"
        cases.append((manifest, "installer.name"))
        manifest = valid_build()
        manifest["tool"]["version"] = "cargo-packager 0.11.7"
        cases.append((manifest, "build.tool.version"))
        manifest = valid_build()
        manifest["product"]["staged_binary"]["sha256"] = "not-a-digest"
        cases.append((manifest, "staged_binary.sha256"))
        for mutated, needle in cases:
            with self.subTest(needle=needle):
                errors = contract.build_errors(mutated, reviewed_sha=REVIEWED, config=CONFIG)
                self.assertTrue(any(needle in error for error in errors), errors)

    def test_manifest_rejects_forbidden_markers(self) -> None:
        manifest = valid_build()
        manifest["product"]["snapshot_path"] = r"C:\runner\shot.png"
        errors = contract.build_errors(manifest, reviewed_sha=REVIEWED, config=CONFIG)
        self.assertTrue(any("forbidden marker" in error for error in errors), errors)


class VerdictTests(unittest.TestCase):
    def _valid(self, root: Path) -> tuple[dict, Path]:
        evidence = write_evidence_dir(root)
        return valid_observation(evidence), evidence

    def test_valid_observation_is_setup_ok_and_never_judges_key_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, evidence = self._valid(root)
            errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence,
                temp_root=root,
            )
            self.assertEqual(errors, [])
            self.assertEqual(verdict["verdict"], "SETUP_OK")
            self.assertEqual(verdict["automated_setup"], "passed")
            self.assertEqual(verdict["key_state"], "待人工目视，未判定 Key 状态")
            self.assertEqual(
                [entry["name"] for entry in verdict["scenarios"]],
                list(contract.SCENARIO_NAMES),
            )
            self.assertEqual(
                [entry["file"] for entry in verdict["scenarios"]],
                list(contract.EVIDENCE_FILE_NAMES),
            )
            self.assertEqual(
                [entry["expected_label"] for entry in verdict["scenarios"]],
                [scenario["expect_label"] for scenario in contract.SCENARIOS],
            )
            # A solid single-color PNG passes the automated setup verdict:
            # no pixel content is interpreted and no Key state is judged.
            self.assertTrue(all(entry["captured"] is True for entry in verdict["scenarios"]))

    def test_missing_evidence_directory_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, _evidence = self._valid(root)
            errors, verdict = contract.evaluate(
                observation, CONFIG, reviewed_sha=REVIEWED, temp_root=root
            )
            self.assertEqual(verdict["verdict"], "FAIL")
            self.assertTrue(any("evidence directory is required" in error for error in errors), errors)

    def test_unproven_capture_never_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, evidence = self._valid(root)
            observation["scenarios"][1]["witness"].update(
                {
                    "captured": False,
                    "reason": "window_occluded",
                    "attempt_results": ["window_occluded"],
                    "attempts": 1,
                    "file": None,
                    "bytes": None,
                    "sha256": None,
                }
            )
            errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence,
                temp_root=root,
            )
            self.assertEqual(verdict["verdict"], "FAIL")
            self.assertTrue(any("unproven" in error for error in errors), errors)

    def test_evidence_directory_must_be_confined_to_runner_temp(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, evidence = self._valid(root)
            other_root = root / "other"
            other_root.mkdir()
            errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence,
                temp_root=other_root,
            )
            self.assertEqual(verdict["verdict"], "FAIL")
            self.assertTrue(
                any("not confined" in error for error in errors), errors
            )

    def test_observation_mutations_fail(self) -> None:
        mutations: list[tuple[object, str]] = []

        def add(mutator, needle: str) -> None:
            mutations.append((mutator, needle))

        add(lambda o, e: o.update({"aborted": "install failed"}), "aborted")
        add(lambda o, e: o["harness"].update({"reviewed_sha": "9" * 64}), "reviewed_sha")
        add(lambda o, e: o["harness"].update({"clean_tree": False}), "clean_tree")
        add(lambda o, e: o["harness"]["helper"].update({"source_sha": "9" * 64}), "source_sha")
        add(lambda o, e: o["product"].update({"archive_sha": "9" * 64}), "product.archive_sha")
        add(lambda o, e: o["product"].update({"separate_from_harness": False}), "separate_from_harness")
        add(lambda o, e: o["product"].update({"installed_exe_sha256": "9" * 64}), "installed_exe_sha256")
        add(lambda o, e: o["product"]["registry"].update({"observed_install_root": r"C:\Other\Alloto"}), "observed_install_root")
        add(lambda o, e: o["preconditions"].update({"data_parent_absent": False}), "data_parent_absent")
        add(lambda o, e: o["install"].update({"args": ["/S", "/NS", "/R"]}), "install.args")
        add(lambda o, e: o["egress_block"].update({"verified": False}), "egress_block.verified")
        add(lambda o, e: o["egress_block"].update({"removed_verified": False}), "removed_verified")
        add(lambda o, e: o["egress_block"].update({"safe_flags": {"sync_new_models": True, "auto_update": False}}), "safe_flags")
        add(lambda o, e: o["credential"]["preflight_before_seed"].update({"outcome": "present"}), "preflight")
        add(lambda o, e: o["credential"]["seed"].update({"outcome": "seeded"}), "seed")
        add(lambda o, e: o["credential"]["commands"][2].update({"outcome": "missing"}), "verify-a")
        add(lambda o, e: o["credential"]["cleanup_delete_if_a"].update({"outcome": "already-missing"}), "credential cleanup")
        add(lambda o, e: o["credential"]["final_preflight"].update({"outcome": "present"}), "final preflight")
        add(lambda o, e: o["preferences"].update({"path": r"C:\Other\preferences"}), "preferences.path")
        add(lambda o, e: o["preferences"].update({"cleanup_removed": False}), "cleanup_removed")
        add(lambda o, e: o["scenarios"].pop(), "planned order")
        add(lambda o, e: o["scenarios"][0]["preferences"].update({"unchanged": False}), "preferences changed")
        add(lambda o, e: o["scenarios"][1]["preferences"].update({"payload_sha256": "9" * 64}), "preferences payload digest")
        add(lambda o, e: o["scenarios"][2]["preferences"].update({"safe_flags": {"sync_new_models": False, "auto_update": True}}), "safe flags")
        add(lambda o, e: o["scenarios"][4]["preferences"].update({"exclusive_lock_verified": False}), "exclusive_lock_verified")
        add(lambda o, e: o["scenarios"][0]["credential_after"].update({"outcome": "match"}), "credential after launch")
        add(lambda o, e: o["scenarios"][1]["launch"].update({"args": ["--probe"]}), "launch arguments")
        add(lambda o, e: o["scenarios"][1]["launch"].update({"probe": True}), "ordinary zero-argument")
        add(lambda o, e: o["scenarios"][1]["launch"]["visible_window"].update({"title": contract.PROBE_WINDOW_TITLE}), "window title")
        add(lambda o, e: o["scenarios"][1]["launch"]["visible_window"].update({"pid": 9999}), "bound to the launched PID")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"captured_before_stop": False}), "before the exact-PID stop")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"foreground": False}), "foreground window")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"covered": True}), "unobstructed")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"settle_seconds": 0}), "readiness settle wait")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"attempt_interval_seconds": 0}), "readiness retry interval")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"attempt_results": ["window_occluded"]}), "final capture attempt")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"attempt_results": ["raw pixels"]}), "unknown result token")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"file": "other.png"}), "evidence file")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"bytes": 0}), "byte count")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"sha256": "9" * 64}), "sha256")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"pid": 9999}), "bound to the launched PID")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"mechanism": "other"}), "mechanism")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"png_width": 1}), "PNG dimensions")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"scale": 9.0}), "capture scale")
        add(lambda o, e: o["scenarios"][1]["witness"]["visible_rect"].update({"right": 21}), "captured client crop")
        add(lambda o, e: o["scenarios"][1]["witness"]["visible_rect"].update({"left": 0}), "outside the app client area")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"client": None}), "client")
        add(lambda o, e: o["scenarios"][1]["stop"].update({"terminated": False}), "not terminated")
        add(lambda o, e: o["cleanup"].update({"egress_rule_removed": False}), "egress_rule_removed")
        add(lambda o, e: o["cleanup"].update({"credential_deleted_only_if_a": False}), "credential_deleted_only_if_a")
        add(lambda o, e: o["evidence"].update({"human_review": "judged"}), "human_review")
        add(lambda o, e: o["evidence"].update({"files": list(contract.EVIDENCE_FILE_NAMES[:-1])}), "exact five")
        add(lambda o, e: o["evidence"].update({"directory": str(e.parent / "other")}), "validated evidence directory")
        add(lambda o, e: (e / contract.EVIDENCE_FILE_NAMES[0]).unlink(), "missing")
        add(lambda o, e: (e / "extra.png").write_bytes(PNG_BYTES), "exactly the five planned PNG files")
        add(lambda o, e: (e / contract.EVIDENCE_FILE_NAMES[0]).write_bytes(b""), "empty or out of bounds")
        add(lambda o, e: (e / contract.EVIDENCE_FILE_NAMES[0]).write_bytes(b"not a png"), "sha256")
        add(lambda o, e: (e / contract.EVIDENCE_FILE_NAMES[0]).write_bytes(PNG_BYTES[:-4]), "not a readable PNG")
        add(lambda o, e: o.update({"note": contract.SYNTHETIC_KEY_PREFIX + "1-1-X64"}), "forbidden marker")
        add(lambda o, e: o["product"].update({"artifact": "window.png"}), "unexpected PNG marker")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"raw": "bgra-bytes"}), "forbidden marker")
        add(lambda o, e: o["scenarios"][1]["witness"].update({"raw": "image_base64"}), "forbidden marker")

        for mutator, needle in mutations:
            with self.subTest(needle=needle):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    observation, evidence = self._valid(root)
                    mutator(observation, evidence)
                    errors, verdict = contract.evaluate(
                        observation,
                        CONFIG,
                        reviewed_sha=REVIEWED,
                        evidence_dir=evidence,
                        temp_root=root,
                    )
                    self.assertEqual(verdict["verdict"], "FAIL")
                    self.assertTrue(any(needle in error for error in errors), errors)

    def test_summary_records_human_review_pending_and_expected_states(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, evidence = self._valid(root)
            errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence,
                temp_root=root,
            )
            self.assertEqual(errors, [])
            summary = contract.render_summary(verdict, observation)
            self.assertIn("Windows installed-key startup trial", summary)
            self.assertIn("remember_on", summary)
            self.assertIn("masked loaded state", summary)
            self.assertIn("blank placeholder", summary)
            self.assertIn("待人工目视，未判定 Key 状态", summary)
            self.assertIn("absent_entry.png", summary)
            self.assertIn("SETUP_OK", summary)
            self.assertIn("automated setup verified: **yes**", summary)
            self.assertIn("manual visual review: **pending**", summary)
            self.assertIn("Inspect the five evidence PNGs", summary)
            self.assertNotIn("uploaded", summary.lower())
            for forbidden in ("bgra", "image_base64", contract.SYNTHETIC_KEY_PREFIX):
                self.assertNotIn(forbidden, summary.lower())

    def test_failed_summary_claims_only_supported_diagnostics_and_manual_pending(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, evidence = self._valid(root)
            observation["scenarios"][1]["witness"].update(
                {
                    "captured": False,
                    "reason": "window_occluded",
                    "attempt_results": ["window_occluded"],
                    "attempts": 1,
                    "file": None,
                    "bytes": None,
                    "sha256": None,
                }
            )
            errors, verdict = contract.evaluate(
                observation,
                CONFIG,
                reviewed_sha=REVIEWED,
                evidence_dir=evidence,
                temp_root=root,
            )
            self.assertEqual(verdict["verdict"], "FAIL")
            summary = contract.render_summary(verdict, observation)
            self.assertIn("automated setup verified: **no**", summary)
            self.assertIn("manual visual review: **pending**", summary)
            self.assertIn("待人工目视，未判定 Key 状态", summary)
            self.assertIn("Failures:", summary)
            self.assertIn("unproven", summary)
            lowered = summary.lower()
            self.assertNotIn("uploaded", lowered)
            for unsupported in (
                "observed only on this fresh",
                "was installed silently",
                "synthetic key a was seeded",
                "deleted only when exactly a",
                "preferences record was seeded",
                "each launch was the ordinary",
            ):
                self.assertNotIn(unsupported, lowered)

    def test_verdict_console_is_ascii_under_cp1252_stdout_with_utf8_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observation, evidence = self._valid(root)
            observation_path = root / "observation.json"
            observation_path.write_text(json.dumps(observation), encoding="utf-8")
            summary_path = root / "summary.md"
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(NATIVE_DIR / "installed_key_contract.py"),
                    "--reviewed-sha",
                    REVIEWED,
                    "--observation",
                    str(observation_path),
                    "--evidence-dir",
                    str(evidence),
                    "--github-summary",
                    str(summary_path),
                ],
                capture_output=True,
                env={
                    **os.environ,
                    "PYTHONIOENCODING": "cp1252",
                    "RUNNER_TEMP": str(root),
                },
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode("cp1252", "replace"))
            stdout = result.stdout.decode("ascii")
            self.assertIn("verdict=SETUP_OK", stdout)
            self.assertIn("key_state=human_review_pending", stdout)
            self.assertNotIn("\\u", stdout)
            self.assertNotIn("待", stdout)
            self.assertIn(
                "待人工目视，未判定 Key 状态", summary_path.read_text(encoding="utf-8")
            )

    def test_unreadable_observation_console_and_summary_are_truthful_under_cp1252(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            summary_path = root / "summary.md"
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(NATIVE_DIR / "installed_key_contract.py"),
                    "--reviewed-sha",
                    REVIEWED,
                    "--observation",
                    str(root / "missing-observation.json"),
                    "--evidence-dir",
                    str(root / "evidence"),
                    "--github-summary",
                    str(summary_path),
                ],
                capture_output=True,
                env={
                    **os.environ,
                    "PYTHONIOENCODING": "cp1252",
                    "RUNNER_TEMP": str(root),
                },
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"UnicodeEncodeError", result.stderr)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("automated setup verified: **no**", summary)
            self.assertIn("manual visual review: **pending**", summary)
            self.assertIn("待人工目视，未判定 Key 状态", summary)
            self.assertIn("no automated installed-key startup result is claimed", summary)
            self.assertNotIn("uploaded", summary.lower())

    def test_evidence_file_names_are_the_exact_five_scenarios(self) -> None:
        self.assertEqual(
            contract.EVIDENCE_FILE_NAMES,
            (
                "absent_entry.png",
                "remember_on.png",
                "remember_unset.png",
                "explicit_off.png",
                "locked_prefs.png",
            ),
        )
        for name in contract.SCENARIO_NAMES:
            self.assertEqual(contract.evidence_file_name(name), f"{name}.png")
        with self.assertRaises(contract.InstalledKeyContractError):
            contract.evidence_file_name("other")


if __name__ == "__main__":
    unittest.main()
