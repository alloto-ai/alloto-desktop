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

OLD_REF = "a" * 40
NEW_REF = "b" * 40


def hosted_evidence() -> dict:
    return {
        "kind": "hosted-actions",
        "run_url": "https://github.com/alloto-ai/alloto-desktop/actions/runs/50809380157",
        "source": {"old_ref": OLD_REF, "new_ref": NEW_REF},
    }


def local_evidence() -> dict:
    return {
        "kind": "local-path",
        "path": "artifacts/macos-overlay-item1.rbgCHN6X",
        "artifact": "tart-trial/guest/macos-overlay-trial/evidence.json",
        "source": {"old_ref": OLD_REF, "new_ref": NEW_REF, "harness_ref": "c" * 40},
    }


def passing_check(evidence: dict | None = None) -> dict:
    return {"status": "passed", "evidence": evidence or hosted_evidence()}


def reauth_key() -> dict:
    return {
        "status": "passed-reauth",
        "evidence": local_evidence(),
        "old_item_present": True,
        "prompt": "authorization",
        "denial_preserves_old": True,
        "silent": False,
        "manual_prompt": True,
        "production_inputs": False,
    }


def silent_key() -> dict:
    return {
        "status": "passed",
        "evidence": hosted_evidence(),
        "old_item_present": True,
        "prompt": "none",
        "denial_preserves_old": True,
        "silent": True,
        "manual_prompt": False,
        "production_inputs": False,
    }


def fully_passed_cell(matrix: dict, index: int, key: dict | None = None) -> dict:
    cell = matrix["cells"][index]
    cell["checks"] = {
        "settings": passing_check(),
        "key": key or silent_key(),
        "install-relaunch": passing_check(),
    }
    cell["status"] = "passed-reauth" if (key or silent_key())["status"] == "passed-reauth" else "passed"
    cell.pop("reason", None)
    return cell


class MatrixValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.matrix = um._load_valid_matrix(um.DEFAULT_MATRIX)

    def test_committed_matrix_is_valid_and_all_cells_remain_blocked(self) -> None:
        self.assertEqual(len(self.matrix["targets"]), 4)
        self.assertEqual(len(self.matrix["modes"]), 4)
        self.assertEqual(len(self.matrix["cells"]), 16)
        self.assertNotEqual(self.matrix["old"]["version"], self.matrix["new"]["version"])
        for cell in self.matrix["cells"]:
            self.assertEqual(cell["status"], "blocked")
            self.assertTrue(cell["reason"].strip())
            self.assertEqual(set(cell["checks"]), set(um.CHECK_IDS))
            for check_id in um.CHECK_IDS:
                self.assertIn(cell["checks"][check_id]["status"], um.VALID_CHECK_STATUSES)
        self.assertEqual(self.matrix["builds"]["status"], "pending")
        self.assertEqual(len(self.matrix["failure_modes"]), 7)
        for mode in self.matrix["failure_modes"]:
            self.assertEqual(mode["status"], "blocked")
            self.assertTrue(mode["reason"].strip())
        self.assertNotIn("passed", {cell["status"] for cell in self.matrix["cells"]})
        self.assertEqual(
            self.matrix["constraints"],
            {
                "production_user_data": False,
                "manual_authorization_separate": True,
                "system_prompt": "manual",
            },
        )

    def test_committed_matrix_records_partial_evidence_without_whole_cell_passes(self) -> None:
        by_key = {
            (cell["target"], cell["mode"]): cell for cell in self.matrix["cells"]
        }
        self.assertEqual(
            by_key[("macos-arm64", "manual-overlay")]["checks"]["settings"]["status"], "passed"
        )
        self.assertEqual(
            by_key[("macos-arm64", "manual-overlay")]["checks"]["install-relaunch"]["status"], "passed"
        )
        self.assertEqual(
            by_key[("macos-arm64", "auto-update-restart")]["checks"]["install-relaunch"]["status"],
            "passed",
        )
        self.assertEqual(
            by_key[("macos-arm64", "interrupted-recovery")]["checks"]["install-relaunch"]["status"],
            "passed",
        )
        for cell in self.matrix["cells"]:
            self.assertEqual(cell["checks"]["key"]["status"], "blocked")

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

    def test_passed_status_requires_all_checks_and_evidence(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["cells"][0]["status"] = "passed"
        errors = um.validate_matrix(broken)
        self.assertTrue(any("status must be 'blocked'" in error for error in errors), errors)

    def test_cell_passes_when_all_three_checks_have_exact_evidence(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, 0)
        self.assertEqual(um.validate_matrix(matrix), [])

    def test_passed_reauth_key_is_distinct_and_rendered(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, 0, key=reauth_key())
        self.assertEqual(cell["status"], "passed-reauth")
        self.assertEqual(um.validate_matrix(matrix), [])
        markdown = um.render_markdown(matrix, None)
        self.assertIn("通过（需重新授权）", markdown)

    def test_key_reauth_requires_old_item_and_denial_proof(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        key = reauth_key()
        key["denial_preserves_old"] = False
        fully_passed_cell(matrix, 0, key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("denial preserves the old Key" in error for error in errors), errors)

        matrix = copy.deepcopy(self.matrix)
        key = reauth_key()
        key["old_item_present"] = False
        fully_passed_cell(matrix, 0, key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("old Key item is still present" in error for error in errors), errors)

    def test_key_prompt_cannot_be_recorded_as_silent_pass(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["prompt"] = "authorization"
        fully_passed_cell(matrix, 0, key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("must be 'passed-reauth'" in error for error in errors), errors)

    def test_key_pass_rejects_production_inputs(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["production_inputs"] = True
        fully_passed_cell(matrix, 0, key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("production user input" in error for error in errors), errors)

    def test_hosted_evidence_requires_exact_actions_run_url(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, 0)
        cell["checks"]["settings"]["evidence"]["run_url"] = "https://github.com/alloto-ai/alloto-desktop"
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("exact HTTPS GitHub Actions run URL" in error for error in errors), errors)

    def test_local_evidence_requires_relative_path_and_exact_source(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, 0)
        evidence = cell["checks"]["settings"]["evidence"]
        evidence["kind"] = "local-path"
        evidence.pop("run_url", None)
        evidence["path"] = "/tmp/evidence"
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("relative evidence path" in error for error in errors), errors)

        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, 0)
        cell["checks"]["settings"]["evidence"]["source"]["new_ref"] = OLD_REF
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("must differ" in error for error in errors), errors)

    def test_evidence_must_carry_one_form_and_both_commits(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, 0)
        cell["checks"]["settings"]["evidence"]["source"].pop("new_ref")
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("source.new_ref" in error for error in errors), errors)

    def test_post_upgrade_undo_cannot_pass_while_write_gate_is_closed(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        index = next(
            i
            for i, cell in enumerate(matrix["cells"])
            if cell["mode"] == "post-upgrade-undo"
        )
        cell = fully_passed_cell(matrix, index)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("setup-write-gate is closed" in error for error in errors), errors)
        self.assertEqual(cell["status"], "passed")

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

    def test_blocked_check_record_round_trips_and_does_not_mutate_matrix(self) -> None:
        um.record(
            self.matrix,
            self.evidence,
            target="macos-arm64",
            mode="auto-update-restart",
            check="settings",
            status="blocked",
            reason="still waiting for hosted Settings evidence",
        )
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])
        self.assertEqual(
            recorded["cells"]["macos-arm64|auto-update-restart"]["checks"]["settings"]["status"],
            "blocked",
        )
        reread = um._load_valid_matrix(um.DEFAULT_MATRIX)
        cell = next(
            cell for cell in reread["cells"] if cell["target"] == "macos-arm64" and cell["mode"] == "auto-update-restart"
        )
        self.assertEqual(cell["status"], "blocked")

    def test_record_passed_check_needs_exact_evidence_and_source(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-arm64",
                mode="manual-overlay",
                check="settings",
                status="passed",
            )
        self.assertFalse(self.evidence.exists())
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-arm64",
                mode="manual-overlay",
                check="settings",
                status="passed",
                run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
            )
        um.record(
            self.matrix,
            self.evidence,
            target="macos-arm64",
            mode="manual-overlay",
            check="settings",
            status="passed",
            run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
            source_old_ref=OLD_REF,
            source_new_ref=NEW_REF,
        )
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])
        cell = recorded["cells"]["macos-arm64|manual-overlay"]
        self.assertEqual(cell["status"], "blocked")
        self.assertEqual(cell["checks"]["settings"]["status"], "passed")

    def test_record_passed_reauth_key_requires_manual_prompt_and_denial_proof(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-arm64",
                mode="manual-overlay",
                check="key",
                status="passed-reauth",
                run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
                source_old_ref=OLD_REF,
                source_new_ref=NEW_REF,
                prompt="authorization",
                old_item_present=True,
            )
        um.record(
            self.matrix,
            self.evidence,
            target="macos-arm64",
            mode="manual-overlay",
            check="key",
            status="passed-reauth",
            run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
            source_old_ref=OLD_REF,
            source_new_ref=NEW_REF,
            prompt="authorization",
            old_item_present=True,
            denial_preserves_old=True,
            manual_prompt=True,
        )
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])
        key = recorded["cells"]["macos-arm64|manual-overlay"]["checks"]["key"]
        self.assertEqual(key["status"], "passed-reauth")
        self.assertTrue(key["manual_prompt"])
        self.assertFalse(key["silent"])
        self.assertFalse(key["production_inputs"])

    def test_record_failed_check_requires_evidence(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-x64",
                mode="interrupted-recovery",
                check="install-relaunch",
                status="failed",
                reason="replacement failed",
            )
        um.record(
            self.matrix,
            self.evidence,
            target="macos-x64",
            mode="interrupted-recovery",
            check="install-relaunch",
            status="failed",
            reason="replacement failed",
            run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/9",
            source_old_ref=OLD_REF,
            source_new_ref=NEW_REF,
        )
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])

    def test_record_refuses_undo_pass_while_write_gate_is_closed(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-arm64",
                mode="post-upgrade-undo",
                check="settings",
                status="passed",
                run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
                source_old_ref=OLD_REF,
                source_new_ref=NEW_REF,
            )

    def test_evidence_status_must_match_merged_checks(self) -> None:
        evidence = {
            "schema": um.SCHEMA,
            "kind": um.EVIDENCE_KIND,
            "cells": {
                "macos-arm64|auto-update-restart": {
                    "status": "passed",
                    "checks": {
                        "settings": {
                            "status": "passed",
                            "evidence": hosted_evidence(),
                        }
                    },
                }
            },
            "builds": {},
        }
        errors = um.validate_evidence(evidence, self.matrix)
        self.assertTrue(any("must be 'blocked'" in error for error in errors), errors)

    def test_render_shows_distinct_reauth_label_and_check_totals(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, 0, key=reauth_key())
        markdown = um.render_markdown(matrix, None)
        self.assertIn("通过（需重新授权）", markdown)
        self.assertIn("| Settings |", markdown)
        self.assertIn("| Key |", markdown)
        self.assertIn("| install/relaunch |", markdown)
        self.assertIn("URL https://github.com/alloto-ai/alloto-desktop/actions/runs/50809380157", markdown)

    def test_record_rejects_unknown_cell(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="linux-x64",
                mode="auto-update-restart",
                check="settings",
                status="blocked",
                reason="nope",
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
