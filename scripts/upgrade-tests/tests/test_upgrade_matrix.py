from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import upgrade_matrix as um  # noqa: E402


class MatrixValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)

    def test_committed_matrix_is_valid_and_installed_cells_are_blocked(self) -> None:
        self.assertEqual(len(self.matrix["targets"]), 4)
        self.assertEqual(len(self.matrix["modes"]), 4)
        self.assertEqual(len(self.matrix["cells"]), 16)
        self.assertNotEqual(self.matrix["old"]["version"], self.matrix["new"]["version"])
        for cell in self.matrix["cells"]:
            self.assertEqual(cell["status"], "blocked")
            self.assertTrue(cell["reason"].strip())
        self.assertEqual(self.matrix["builds"]["status"], "pending")
        self.assertEqual(len(self.matrix["failure_modes"]), 7)
        for mode in self.matrix["failure_modes"]:
            self.assertEqual(mode["status"], "blocked")
            self.assertTrue(mode["reason"].strip())
        self.assertNotIn("passed", {cell["status"] for cell in self.matrix["cells"]})

    def test_equal_versions_are_rejected(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["new"]["version"] = broken["old"]["version"]
        errors = um.validate_matrix(broken)
        self.assertTrue(any("must differ" in error for error in errors), errors)

    def test_missing_cell_is_rejected(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"].pop()
        errors = um.validate_matrix(broken)
        self.assertTrue(any("missing cell" in error for error in errors), errors)
        self.assertTrue(any("exactly 16 cells" in error for error in errors), errors)

    def test_duplicate_cell_is_rejected(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"].append(copy.deepcopy(broken["cells"][0]))
        errors = um.validate_matrix(broken)
        self.assertTrue(any("duplicate cell" in error for error in errors), errors)

    def test_passed_status_is_refused_even_with_url_and_version(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"][0]["status"] = "passed"
        broken["cells"][0]["run_url"] = "https://github.com/alloto-ai/alloto-desktop/actions/runs/1"
        broken["cells"][0]["startup_version"] = broken["new"]["version"]
        errors = um.validate_matrix(broken)
        self.assertTrue(any("cannot be 'passed'" in error for error in errors), errors)

    def test_blocked_without_reason_is_rejected(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"][0]["reason"] = " "
        errors = um.validate_matrix(broken)
        self.assertTrue(any("needs a reason" in error for error in errors), errors)

    def test_secret_marker_is_rejected(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"][0]["reason"] = "looks like " + "sk" + "-ant-" + "test"
        errors = um.validate_matrix(broken)
        self.assertTrue(any("secret-like marker" in error for error in errors), errors)

    def test_failure_modes_must_be_complete_and_known(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["failure_modes"].pop()
        errors = um.validate_matrix(broken)
        self.assertTrue(any("missing failure modes" in error for error in errors), errors)
        broken = copy.deepcopy(self.matrix)
        broken["failure_modes"][0]["id"] = "unknown-failure"
        errors = um.validate_matrix(broken)
        self.assertTrue(any("unknown failure mode" in error for error in errors), errors)

    def test_unknown_target_and_mode_are_rejected(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["targets"][0]["id"] = "linux-x64"
        broken["modes"][0]["id"] = "auto-magic"
        errors = um.validate_matrix(broken)
        self.assertTrue(any("unknown target id" in error for error in errors), errors)
        self.assertTrue(any("unknown mode id" in error for error in errors), errors)


class RootSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)

    def test_root_must_stay_under_system_temp_in_local_mode(self) -> None:
        outside = Path.cwd() / f"alloto-upgrade-v-{secrets.token_hex(4)}"
        with self.assertRaises(um.HarnessError):
            um.check_root(outside, local=True, create=False)
        self.assertFalse(outside.exists())

    def test_root_must_have_expected_prefix(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.check_root(self.base / "wrong-name", local=True, create=False)

    def test_symlink_root_is_rejected(self) -> None:
        real = self.base / "real"
        real.mkdir()
        link = self.base / "alloto-upgrade-v-link"
        try:
            link.symlink_to(real, target_is_directory=True)
        except OSError as exc:  # pragma: no cover - Windows without symlink privilege
            self.skipTest(f"symlinks unavailable: {exc}")
        with self.assertRaises(um.HarnessError):
            um.check_root(link, local=True, create=False)

    def test_nonempty_root_is_rejected(self) -> None:
        root = self.base / "alloto-upgrade-v-nonempty"
        root.mkdir()
        (root / "leftover.txt").write_text("x", encoding="utf-8")
        with self.assertRaises(um.HarnessError):
            um.check_root(root, local=True, create=False)

    def test_filesystem_root_is_rejected(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.check_root(Path(Path.cwd().anchor), local=True, create=False)


class PrepareTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.root = self.base / "alloto-upgrade-v-prepare"
        self.sentinel = self.base / "home-sentinel"
        self.sentinel.mkdir()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)

    def test_prepare_writes_only_under_root_and_verifies_test_signature(self) -> None:
        root = um.check_root(self.root, local=True, create=True)
        with mock.patch.dict(os.environ, {"HOME": str(self.sentinel)}, clear=False):
            run = um.prepare(self.matrix, root, local=True)
        self.assertTrue(run["test_signature_verified"])
        self.assertTrue(run["local_only"])
        self.assertEqual(list(self.sentinel.iterdir()), [])

        key_path = root / "baseline" / "synthetic-api-key.txt"
        self.assertTrue(key_path.is_file())
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        key_value = key_path.read_text(encoding="utf-8").strip()
        self.assertTrue(key_value.startswith("alloto-synthetic-not-a-key-"))
        self.assertNotIn(key_value, (root / "witness" / "witness.json").read_text(encoding="utf-8"))

        manifest = json.loads((root / "witness" / "local-manifest.json").read_text(encoding="utf-8"))
        signature = manifest.pop("test_signature")
        key = bytes.fromhex((root / "witness" / "test-signature.key").read_text(encoding="utf-8").strip())
        expected = hmac.new(key, um.canonical_json_bytes(manifest), hashlib.sha256).hexdigest()
        self.assertTrue(hmac.compare_digest(expected, signature["value"]))
        self.assertEqual(signature["kind"], "hmac-sha256-test-witness-not-updater-ed25519")
        self.assertTrue(signature["verified"])

        existing = json.loads((root / "baseline" / "existing.json").read_text(encoding="utf-8"))
        self.assertEqual(existing["synthetic_api_key_sha256"], hashlib.sha256(key_value.encode()).hexdigest())
        empty = json.loads((root / "baseline" / "empty.json").read_text(encoding="utf-8"))
        self.assertFalse(empty["saved_key"])

        plan = json.loads((root / "witness" / "build-plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["status"], "planned-not-built")
        self.assertTrue(plan["distinct_versions"])
        for entry in plan["payloads"]:
            self.assertNotEqual(entry["old"], entry["new"])

        witness = json.loads((root / "witness" / "witness.json").read_text(encoding="utf-8"))
        self.assertFalse(witness["real_client_config_written"])
        self.assertFalse(witness["installed_upgrade_attempted"])

    def test_prepare_rejects_unknown_target(self) -> None:
        root = um.check_root(self.root, local=True, create=True)
        with self.assertRaises(um.HarnessError):
            um.prepare(self.matrix, root, local=True, target_id="linux-x64")


class RecordAndRenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="alloto-upgrade-v-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)
        self.evidence = self.base / "evidence.json"

    def test_blocked_record_round_trips_and_does_not_mutate_matrix(self) -> None:
        um.record(
            self.matrix,
            self.evidence,
            target="macos-arm64",
            mode="auto-update-restart",
            status="blocked",
            reason="still waiting for U/I/J",
            run_url=None,
            startup_version=None,
            artifact_url=None,
        )
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])
        reread = um._load_valid_matrix(um.DEFAULT_MATRIX)
        cell = next(
            cell for cell in reread["cells"] if cell["target"] == "macos-arm64" and cell["mode"] == "auto-update-restart"
        )
        self.assertEqual(cell["status"], "blocked")

    def test_record_refuses_passed_even_with_url_and_matching_semver(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-arm64",
                mode="auto-update-restart",
                status="passed",
                reason=None,
                run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
                startup_version=self.matrix["new"]["version"],
                artifact_url=None,
            )
        self.assertFalse(self.evidence.exists())

    def test_failed_requires_run_url(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-x64",
                mode="interrupted-recovery",
                status="failed",
                reason="replacement failed",
                run_url=None,
                startup_version=None,
                artifact_url=None,
            )
        um.record(
            self.matrix,
            self.evidence,
            target="macos-x64",
            mode="interrupted-recovery",
            status="failed",
            reason="replacement failed",
            run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/9",
            startup_version=None,
            artifact_url=None,
        )

    def test_passed_is_never_rendered_and_evidence_rejects_it(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"][0]["status"] = "passed"
        broken["cells"][0]["run_url"] = "https://github.com/alloto-ai/alloto-desktop/actions/runs/123"
        broken["cells"][0]["startup_version"] = self.matrix["new"]["version"]
        markdown = um.render_markdown(broken, None)
        self.assertNotIn("passed", markdown)
        self.assertIn("blocked (not verifiable)", markdown)

        evidence = {
            "schema": um.SCHEMA,
            "kind": um.EVIDENCE_KIND,
            "cells": {
                "macos-arm64|auto-update-restart": {
                    "status": "passed",
                    "run_url": "https://github.com/alloto-ai/alloto-desktop/actions/runs/123",
                    "startup_version": self.matrix["new"]["version"],
                }
            },
            "builds": {},
        }
        errors = um.validate_evidence(evidence, self.matrix)
        self.assertTrue(any("cannot be 'passed'" in error for error in errors), errors)

    def test_record_rejects_unknown_cell(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="linux-x64",
                mode="auto-update-restart",
                status="blocked",
                reason="nope",
                run_url=None,
                startup_version=None,
                artifact_url=None,
            )

    def test_render_marks_pending_build_and_local_only(self) -> None:
        markdown = um.render_markdown(self.matrix, None, local=True)
        self.assertIn("LOCAL HARNESS RUN", markdown)
        self.assertIn("blocked", markdown)
        self.assertIn("pending", markdown)
        self.assertIn("not claimed", markdown)
        self.assertIn("Planned failure injection", markdown)
        self.assertIn("offline", markdown)
        self.assertIn("No installed package was launched", markdown)


class PlanTests(unittest.TestCase):
    def test_plan_has_distinct_payload_names_for_all_targets(self) -> None:
        matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)
        plan = um.build_plan(matrix)
        self.assertTrue(plan["distinct_versions"])
        self.assertEqual(len(plan["payloads"]), 4)
        for entry in plan["payloads"]:
            self.assertNotEqual(entry["old"], entry["new"])
            self.assertIn(matrix["old"]["version"], entry["old"])
            self.assertIn(matrix["new"]["version"], entry["new"])


if __name__ == "__main__":
    unittest.main()
