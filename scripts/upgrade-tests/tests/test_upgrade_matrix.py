from __future__ import annotations

import copy
import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import upgrade_matrix as um  # noqa: E402

OLD_REF = "a" * 40
NEW_REF = "b" * 40
HOSTED_50949185554_OLD = "0a8c74bd95e721a84d4cab3c0bef606118d9ece9a831fdbaebe3e32edaf67a5f"
HOSTED_50949185554_NEW = "75d85af85ed9d92486022a5187c6bf045c3e7caa2a1b4120563b2b4bbc61bf51"
HOSTED_50949185554_URL = "https://github.com/alloto-ai/alloto-desktop/actions/runs/50949185554"
HOSTED_50967979897_OLD = HOSTED_50949185554_OLD
HOSTED_50967979897_NEW = "eaae0c646f69823c494c7d8e14dd7e35021ab563cd447b1608cefc5063cfd6e4"
HOSTED_50967979897_URL = "https://github.com/alloto-ai/alloto-desktop/actions/runs/50967979897"
HOSTED_51054669860_OLD = HOSTED_50949185554_OLD
HOSTED_51054669860_NEW = "7c39d64ab578eddb3adf7260afe9128d36a8ffb784b9d59a677e8b98da98c307"
HOSTED_51054669860_URL = "https://github.com/alloto-ai/alloto-desktop/actions/runs/51054669860"
HOSTED_50929679660_OLD = "9beb297645ec7c97485bffe08283dfecc159bec6cf58e1a4010a649f36ebaeb3"
HOSTED_50929679660_NEW = "981822abc82a8499c6479e30e07be558e0b892a7c156a285b8c0e565f49fb113"
HOSTED_50929679660_URL = "https://github.com/alloto-ai/alloto-desktop/actions/runs/50929679660"
HOSTED_51223260749_URL = "https://github.com/alloto-ai/alloto-desktop/actions/runs/51223260749"
HOSTED_51223260749_REF = "5a3f4639fd841da91439c7899a88cc916418309f7dd3333cc04b96881436b408"
HOSTED_51223260749_HARNESS = "bf521dfd1e530234437d714a2bae1ee59e3a49f8baf51c5f9366c823f74de010"
GATE_BASELINE_REF = "e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0"
CLOSED_GATE = {"post-upgrade-undo": {"gate": "setup-write-gate", "open": False}}
WINDOWS_MANUAL_CELLS = {("windows-x64", "manual-overlay"), ("windows-arm64", "manual-overlay")}


def hosted_evidence(old_ref: str = OLD_REF, new_ref: str = NEW_REF) -> dict:
    return {
        "kind": "hosted-actions",
        "run_url": "https://github.com/alloto-ai/alloto-desktop/actions/runs/50809380157",
        "source": {"old_ref": old_ref, "new_ref": new_ref},
    }


def stamped_source() -> dict:
    return {"ref": OLD_REF, "old_version": "0.1.0", "new_version": "0.1.1", "harness_ref": "c" * 40}


def legacy_windows_manual_matrix(matrix: dict) -> dict:
    """Committed Windows manual-overlay cells before run 51223260749 was recorded."""
    legacy = copy.deepcopy(matrix)
    for target in ("windows-x64", "windows-arm64"):
        cell = legacy["cells"][cell_index(legacy, target, "manual-overlay")]
        cell["status"] = "pending"
        cell["reason"] = f"{target} manual-overlay: legacy 50929679660 install pass, Settings/Key pending"
        cell["checks"] = {
            "settings": {"status": "blocked", "reason": "legacy 50929679660 did not prove application Settings"},
            "key": {"status": "blocked", "reason": "legacy 50929679660 did not prove Key"},
            "install-relaunch": {
                "status": "passed",
                "evidence": {
                    "kind": "hosted-actions",
                    "run_url": HOSTED_50929679660_URL,
                    "source": {
                        "old_ref": HOSTED_50929679660_OLD,
                        "new_ref": HOSTED_50929679660_NEW,
                    },
                },
                "reason": "legacy 50929679660 same-path install and relaunch",
            },
        }
    return legacy


def key_probe(**overrides) -> dict:
    probe = {
        "kind": "signed-isolated-probes",
        "identifier": "ai.alloto.desktop.keychain-test",
        "signed_old": True,
        "signed_new": True,
        "same_synthetic_item": True,
        "removal_absent": True,
    }
    probe.update(overrides)
    return probe


def cell_index(matrix: dict, target: str, mode: str) -> int:
    return next(
        index
        for index, cell in enumerate(matrix["cells"])
        if cell["target"] == target and cell["mode"] == mode
    )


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


def silent_key(evidence: dict | None = None, *, probe: bool = True) -> dict:
    key = {
        "status": "passed",
        "evidence": evidence or hosted_evidence(),
        "old_item_present": True,
        "prompt": "none",
        "denial_preserves_old": True,
        "silent": True,
        "manual_prompt": False,
        "production_inputs": False,
    }
    if probe:
        key["key_probe"] = key_probe()
    return key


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

    def test_committed_matrix_passes_only_two_windows_manual_cells(self) -> None:
        self.assertEqual(len(self.matrix["targets"]), 4)
        self.assertEqual(len(self.matrix["modes"]), 4)
        self.assertEqual(len(self.matrix["cells"]), 16)
        self.assertNotEqual(self.matrix["old"]["version"], self.matrix["new"]["version"])
        statuses = [cell["status"] for cell in self.matrix["cells"]]
        self.assertEqual(statuses.count("pending"), 13)
        self.assertEqual(statuses.count("blocked"), 1)
        self.assertEqual(statuses.count("failed"), 0)
        self.assertEqual(statuses.count("passed"), 2)
        self.assertEqual(statuses.count("passed-reauth"), 0)
        for cell in self.matrix["cells"]:
            self.assertTrue(cell["reason"].strip())
            self.assertEqual(set(cell["checks"]), set(um.CHECK_IDS))
            for check_id in um.CHECK_IDS:
                self.assertIn(cell["checks"][check_id]["status"], um.VALID_CHECK_STATUSES)
            derived = um.derive_cell_status(cell["checks"], cell["mode"])
            self.assertEqual(cell["status"], derived)
            if (cell["target"], cell["mode"]) == ("macos-x64", "manual-overlay"):
                self.assertEqual(cell["status"], "blocked")
                self.assertIsNone(um.common_source_pair(cell["checks"]))
                for check_id in um.CHECK_IDS:
                    self.assertEqual(cell["checks"][check_id]["status"], "passed")
            elif (cell["target"], cell["mode"]) in WINDOWS_MANUAL_CELLS:
                self.assertEqual(cell["status"], "passed")
                for check_id in um.CHECK_IDS:
                    self.assertEqual(cell["checks"][check_id]["status"], "passed")
            else:
                self.assertEqual(cell["status"], "pending")
            if cell["mode"] == "post-upgrade-undo":
                self.assertIn("主基线 #97", cell["reason"])
                self.assertIn("SETUP_WRITES_AVAILABLE=true", cell["reason"])
                self.assertNotIn("gate 仍为 false", cell["reason"])
        self.assertEqual(self.matrix["builds"]["status"], "pending")
        self.assertEqual(len(self.matrix["failure_modes"]), 7)
        for mode in self.matrix["failure_modes"]:
            self.assertEqual(mode["status"], "blocked")
            self.assertTrue(mode["reason"].strip())
        self.assertEqual(
            self.matrix["constraints"],
            {
                "production_user_data": False,
                "manual_authorization_separate": True,
                "system_prompt": "manual",
            },
        )

    def test_setup_write_gate_baseline_records_main_97_open_with_both_flags(self) -> None:
        baseline = um.SETUP_WRITE_GATE_BASELINE
        self.assertEqual(baseline["pr"], 97)
        self.assertEqual(baseline["ref"], GATE_BASELINE_REF)
        self.assertIs(baseline["core_setup_writes_available"], True)
        self.assertIs(baseline["desktop_cli_setup_writes_available"], True)
        self.assertTrue(um.MODE_GATES["post-upgrade-undo"]["open"])

    def test_committed_matrix_records_hosted_macos_lane_evidence_without_whole_cell_passes(self) -> None:
        by_key = {
            (cell["target"], cell["mode"]): cell for cell in self.matrix["cells"]
        }
        settings = by_key[("macos-arm64", "manual-overlay")]["checks"]["settings"]
        self.assertEqual(settings["status"], "passed")
        self.assertEqual(settings["evidence"]["kind"], "hosted-actions")
        self.assertEqual(settings["evidence"]["run_url"], HOSTED_50949185554_URL)
        self.assertEqual(settings["evidence"]["source"]["old_ref"], HOSTED_50949185554_OLD)
        self.assertEqual(settings["evidence"]["source"]["new_ref"], HOSTED_50949185554_NEW)
        self.assertIn("OCR", settings["reason"])
        self.assertIn("连接你的 Alloto 账号", settings["reason"])
        self.assertIn("71d56f7", settings["reason"])
        x64_manual = by_key[("macos-x64", "manual-overlay")]["checks"]["settings"]
        self.assertEqual(x64_manual["status"], "passed")
        self.assertEqual(x64_manual["evidence"]["kind"], "hosted-actions")
        self.assertEqual(x64_manual["evidence"]["run_url"], HOSTED_50967979897_URL)
        self.assertEqual(x64_manual["evidence"]["source"]["old_ref"], HOSTED_50967979897_OLD)
        self.assertEqual(x64_manual["evidence"]["source"]["new_ref"], HOSTED_50967979897_NEW)
        self.assertIn("人工", x64_manual["reason"])
        self.assertIn("OCR", x64_manual["reason"])
        self.assertIn("unproven", x64_manual["reason"])
        x64_cell = by_key[("macos-x64", "manual-overlay")]
        self.assertEqual(x64_cell["status"], "blocked")
        self.assertIn("不同 exact pair", x64_cell["reason"])
        self.assertIn("Key", x64_cell["reason"])
        x64_key = x64_cell["checks"]["key"]
        self.assertEqual(x64_key["status"], "passed")
        self.assertEqual(x64_key["evidence"]["kind"], "hosted-actions")
        self.assertEqual(x64_key["evidence"]["run_url"], HOSTED_51054669860_URL)
        self.assertEqual(x64_key["evidence"]["source"]["old_ref"], HOSTED_51054669860_OLD)
        self.assertEqual(x64_key["evidence"]["source"]["new_ref"], HOSTED_51054669860_NEW)
        self.assertTrue(x64_key["old_item_present"])
        self.assertTrue(x64_key["silent"])
        self.assertEqual(x64_key["prompt"], "none")
        self.assertFalse(x64_key["manual_prompt"])
        self.assertFalse(x64_key["production_inputs"])
        probe = x64_key["key_probe"]
        self.assertEqual(probe["identifier"], "ai.alloto.desktop.keychain-test")
        for field in um.KEY_PROBE_FIELDS:
            self.assertIs(probe[field], True)
        self.assertIn("静默", x64_key["reason"])
        self.assertIn("absence verified", x64_key["reason"])
        self.assertIn("51054669860", x64_key["reason"])
        for target in ("macos-arm64", "macos-x64"):
            manual = by_key[(target, "manual-overlay")]["checks"]["install-relaunch"]
            self.assertEqual(manual["status"], "passed")
            if target == "macos-arm64":
                self.assertEqual(manual["evidence"]["run_url"], HOSTED_50949185554_URL)
                self.assertEqual(manual["evidence"]["source"]["old_ref"], HOSTED_50949185554_OLD)
                self.assertEqual(manual["evidence"]["source"]["new_ref"], HOSTED_50949185554_NEW)
            else:
                self.assertEqual(manual["evidence"]["run_url"], HOSTED_50967979897_URL)
                self.assertEqual(manual["evidence"]["source"]["old_ref"], HOSTED_50967979897_OLD)
                self.assertEqual(manual["evidence"]["source"]["new_ref"], HOSTED_50967979897_NEW)
            for mode in ("auto-update-restart", "interrupted-recovery"):
                check = by_key[(target, mode)]["checks"]["install-relaunch"]
                self.assertEqual(check["status"], "pending")
                self.assertNotIn("evidence", check)
                supplemental = check["supplemental_evidence"]
                self.assertEqual(supplemental["run_url"], HOSTED_50949185554_URL)
                self.assertEqual(supplemental["source"]["old_ref"], HOSTED_50949185554_OLD)
                self.assertEqual(supplemental["source"]["new_ref"], HOSTED_50949185554_NEW)
                self.assertIn("script", supplemental["scope"])
                self.assertIn("product-owned", supplemental["scope"])
                self.assertIn("脚本", check["reason"])
                self.assertIn("产品", check["reason"])
                self.assertIn("check/download/install/restart/recovery", check["reason"])
        for mode in ("auto-update-restart", "interrupted-recovery"):
            arm = by_key[("macos-arm64", mode)]["checks"]["settings"]
            x64 = by_key[("macos-x64", mode)]["checks"]["settings"]
            self.assertEqual(arm["status"], "pending")
            self.assertNotIn("evidence", arm)
            self.assertEqual(arm["supplemental_evidence"]["run_url"], HOSTED_50949185554_URL)
            self.assertEqual(arm["supplemental_evidence"]["source"]["old_ref"], HOSTED_50949185554_OLD)
            self.assertEqual(arm["supplemental_evidence"]["source"]["new_ref"], HOSTED_50949185554_NEW)
            self.assertIn("脚本", arm["reason"])
            self.assertEqual(x64["status"], "blocked")
            self.assertIn("6803ddc754598de020e9c61d4f7f7bcc08eab1d8b8c299f2ce4cbb2f889c9018", x64["reason"])
            self.assertIn("OCR", x64["reason"])
            self.assertIn("unproven", x64["reason"])
            self.assertNotIn("evidence", x64)
            self.assertEqual(x64["supplemental_evidence"]["run_url"], HOSTED_50949185554_URL)
            self.assertEqual(x64["supplemental_evidence"]["source"]["old_ref"], HOSTED_50949185554_OLD)
            self.assertEqual(x64["supplemental_evidence"]["source"]["new_ref"], HOSTED_50949185554_NEW)
        for target in ("macos-arm64", "macos-x64"):
            for mode in ("auto-update-restart", "interrupted-recovery"):
                cell = by_key[(target, mode)]
                self.assertIn("脚本", cell["reason"])
                self.assertIn("产品", cell["reason"])
                for check_id in ("settings", "install-relaunch"):
                    self.assertNotIn(
                        cell["checks"][check_id]["status"], {"passed", "passed-reauth"}
                    )
        for cell in self.matrix["cells"]:
            if not cell["target"].startswith("macos-"):
                continue
            if (cell["target"], cell["mode"]) == ("macos-x64", "manual-overlay"):
                self.assertEqual(cell["checks"]["key"]["status"], "passed")
            else:
                self.assertEqual(cell["checks"]["key"]["status"], "blocked")
            self.assertNotEqual(cell["status"], "passed-reauth")

    def test_committed_matrix_records_macos_signing_status_without_extra_cells(self) -> None:
        self.assertEqual(len(self.matrix["cells"]), 16)
        signing = self.matrix["signing"]
        self.assertEqual(set(signing), {"macos-arm64", "macos-x64"})
        arm = signing["macos-arm64"]
        self.assertEqual(arm["status"], "blocked")
        self.assertIs(arm["apple_signed"], False)
        self.assertIs(arm["notarized"], False)
        self.assertIn("ARM64", arm["reason"])
        self.assertIn("#90", arm["reason"])
        self.assertIn("签名", arm["reason"])
        x64 = signing["macos-x64"]
        self.assertEqual(x64["status"], "passed")
        self.assertIs(x64["apple_signed"], True)
        self.assertIs(x64["notarized"], True)
        self.assertEqual(x64["gatekeeper"], "assessments_enabled")
        self.assertEqual(x64["gatekeeper_assessment"], "notarized_developer_id")
        self.assertEqual(x64["evidence"]["kind"], "hosted-actions")
        self.assertEqual(x64["evidence"]["run_url"], HOSTED_51054669860_URL)
        self.assertEqual(x64["evidence"]["source"]["old_ref"], HOSTED_51054669860_OLD)
        self.assertEqual(x64["evidence"]["source"]["new_ref"], HOSTED_51054669860_NEW)
        self.assertIn("macos-signing", x64["reason"])
        self.assertIn("Developer ID", x64["reason"])
        self.assertIn("公证", x64["reason"])
        self.assertIn("Gatekeeper", x64["reason"])
        self.assertIn("failure", x64["reason"])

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
        self.assertTrue(any("status must be 'pending'" in error for error in errors), errors)

    def test_cell_passes_when_all_three_checks_share_one_exact_pair(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, cell_index(matrix, "macos-arm64", "manual-overlay"))
        self.assertEqual(um.validate_matrix(matrix), [])

    def test_whole_cell_pass_allows_local_and_hosted_checks_with_the_same_pair(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        index = cell_index(matrix, "macos-arm64", "manual-overlay")
        fully_passed_cell(matrix, index, key=silent_key(local_evidence()))
        cell = matrix["cells"][index]
        cell["checks"]["settings"]["evidence"] = local_evidence()
        cell["checks"]["install-relaunch"]["evidence"] = hosted_evidence()
        self.assertEqual(um.validate_matrix(matrix), [])

    def test_whole_cell_pass_requires_one_common_old_new_pair(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        index = cell_index(matrix, "macos-arm64", "manual-overlay")
        fully_passed_cell(matrix, index)
        cell = matrix["cells"][index]
        cell["checks"]["key"]["evidence"] = hosted_evidence(OLD_REF, "e" * 40)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("one exact old/new pair" in error for error in errors), errors)
        self.assertEqual(um.derive_cell_status(cell["checks"], cell["mode"]), "blocked")

    def test_same_source_version_stamps_must_match_matrix_on_each_check(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        index = cell_index(matrix, "windows-x64", "manual-overlay")
        cell = fully_passed_cell(matrix, index, key=silent_key(probe=False))
        for check in cell["checks"].values():
            check["evidence"]["source"] = stamped_source()
        self.assertEqual(um.validate_matrix(matrix), [])

        for label, source in (
            ("missing old stamp", {k: v for k, v in stamped_source().items() if k != "old_version"}),
            ("missing new stamp", {k: v for k, v in stamped_source().items() if k != "new_version"}),
            ("equal stamps", dict(stamped_source(), new_version="0.1.0")),
            ("reversed stamps", dict(stamped_source(), old_version="0.1.1", new_version="0.1.0")),
            ("different matrix version", dict(stamped_source(), new_version="0.1.2")),
            ("abbreviated SHA", dict(stamped_source(), ref=OLD_REF[:7])),
            ("harness as source", dict(stamped_source(), ref="c" * 40)),
            ("mixed source fields", dict(stamped_source(), old_ref=OLD_REF, new_ref=NEW_REF)),
            ("legacy equal refs", {"old_ref": OLD_REF, "new_ref": OLD_REF}),
            ("legacy harness as source", {"old_ref": OLD_REF, "new_ref": NEW_REF, "harness_ref": NEW_REF}),
        ):
            with self.subTest(label=label):
                # Even agreement across all checks cannot make an invalid source a pass.
                for check in cell["checks"].values():
                    check["evidence"]["source"] = source
                self.assertTrue(um.validate_matrix(matrix))
                imported = {"schema": 1, "kind": um.EVIDENCE_KIND, "cells": {"windows-x64|manual-overlay": cell}}
                self.assertTrue(um.validate_evidence(imported, self.matrix))

    def test_whole_cell_requires_one_source_sha_and_does_not_mix_pairing_forms(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        index = cell_index(matrix, "windows-x64", "manual-overlay")
        cell = fully_passed_cell(matrix, index, key=silent_key(probe=False))
        for check in cell["checks"].values():
            check["evidence"]["source"] = stamped_source()
        for other in (dict(stamped_source(), ref=NEW_REF), hosted_evidence()["source"]):
            with self.subTest(other=other):
                cell["checks"]["key"]["evidence"]["source"] = other
                self.assertEqual(um.derive_cell_status(cell["checks"], cell["mode"]), "blocked")
                self.assertTrue(um.validate_matrix(matrix))
                imported = {"schema": 1, "kind": um.EVIDENCE_KIND, "cells": {"windows-x64|manual-overlay": cell}}
                self.assertTrue(um.validate_evidence(imported, self.matrix))

    def test_bound_hosted_run_requires_known_installer_source_and_harness(self) -> None:
        good_source = {
            "ref": HOSTED_51223260749_REF,
            "old_version": "0.1.0",
            "new_version": "0.1.1",
            "harness_ref": HOSTED_51223260749_HARNESS,
        }
        for label, source in (
            ("omitted harness", {k: v for k, v in good_source.items() if k != "harness_ref"}),
            (
                "harness as installer source and omitted harness",
                {
                    k: v
                    for k, v in good_source.items()
                    if k != "harness_ref"
                }
                | {"ref": HOSTED_51223260749_HARNESS},
            ),
            ("wrong installer source", dict(good_source, ref=OLD_REF)),
            ("wrong harness", dict(good_source, harness_ref="c" * 64)),
            (
                "legacy distinct refs",
                {"old_ref": HOSTED_50929679660_OLD, "new_ref": HOSTED_50929679660_NEW},
            ),
        ):
            with self.subTest(label=label):
                matrix = copy.deepcopy(self.matrix)
                cell = matrix["cells"][cell_index(matrix, "windows-x64", "manual-overlay")]
                for check in cell["checks"].values():
                    check["evidence"]["source"] = copy.deepcopy(source)
                errors = um.validate_matrix(matrix)
                self.assertTrue(any("51223260749" in error for error in errors), errors)
                imported = {
                    "schema": 1,
                    "kind": um.EVIDENCE_KIND,
                    "cells": {"windows-x64|manual-overlay": copy.deepcopy(cell)},
                    "builds": {},
                }
                errors = um.validate_evidence(imported, self.matrix)
                self.assertTrue(any("51223260749" in error for error in errors), errors)

        mixed_case_url = HOSTED_51223260749_URL.replace("alloto-ai/alloto-desktop", "Alloto-AI/Alloto-Desktop")
        for run_url in (HOSTED_51223260749_URL + "/attempts/2", mixed_case_url, mixed_case_url + "/attempts/2"):
            with self.subTest(run_url=run_url):
                matrix = copy.deepcopy(self.matrix)
                cell = matrix["cells"][cell_index(matrix, "windows-x64", "manual-overlay")]
                for check in cell["checks"].values():
                    check["evidence"]["run_url"] = run_url
                self.assertEqual(um.validate_matrix(matrix), [])

                for check in cell["checks"].values():
                    source = check["evidence"]["source"]
                    source["ref"] = source.pop("harness_ref")
                errors = "\n".join(um.validate_matrix(matrix))
                for field in ("ref", "harness_ref"):
                    self.assertRegex(errors, rf"\.source\.{field} must be .* for bound hosted run 51223260749")

    def test_passed_reauth_key_is_distinct_and_rendered(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=reauth_key())
        self.assertEqual(cell["status"], "passed-reauth")
        self.assertEqual(um.validate_matrix(matrix), [])
        markdown = um.render_markdown(matrix, None)
        self.assertIn("通过（需重新授权）", markdown)

    def test_key_reauth_requires_old_item_and_denial_proof(self) -> None:
        index = cell_index(self.matrix, "windows-x64", "manual-overlay")
        matrix = copy.deepcopy(self.matrix)
        key = reauth_key()
        key["denial_preserves_old"] = False
        fully_passed_cell(matrix, index, key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("denial preserves the old Key" in error for error in errors), errors)

        matrix = copy.deepcopy(self.matrix)
        key = reauth_key()
        key["old_item_present"] = False
        fully_passed_cell(matrix, index, key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("old Key item is still present" in error for error in errors), errors)

    def test_key_prompt_cannot_be_recorded_as_silent_pass(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["prompt"] = "authorization"
        fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("must be 'passed-reauth'" in error for error in errors), errors)

    def test_silent_key_pass_requires_the_old_item(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["old_item_present"] = False
        fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("old Key item is still present" in error for error in errors), errors)

    def test_passed_reauth_is_key_only(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=reauth_key())
        cell["checks"]["settings"]["status"] = "passed-reauth"
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("belongs only to the Key check" in error for error in errors), errors)

    def test_windows_key_silent_pass_needs_no_macos_probe(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=silent_key(probe=False))
        cell = matrix["cells"][cell_index(matrix, "windows-x64", "manual-overlay")]
        self.assertNotIn("key_probe", cell["checks"]["key"])
        self.assertEqual(um.validate_matrix(matrix), [])

    def test_macos_key_pass_requires_signed_isolated_probes(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, cell_index(matrix, "macos-arm64", "manual-overlay"), key=silent_key(probe=False))
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("ai.alloto.desktop.keychain-test" in error for error in errors), errors)

        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["key_probe"] = key_probe(identifier="ai.alloto.desktop")
        fully_passed_cell(matrix, cell_index(matrix, "macos-arm64", "manual-overlay"), key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("ai.alloto.desktop.keychain-test" in error for error in errors), errors)

        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["key_probe"] = key_probe(signed_new=False)
        fully_passed_cell(matrix, cell_index(matrix, "macos-arm64", "manual-overlay"), key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("signed_new" in error for error in errors), errors)

        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["key_probe"] = key_probe(removal_absent=False)
        fully_passed_cell(matrix, cell_index(matrix, "macos-arm64", "manual-overlay"), key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("removal_absent" in error for error in errors), errors)

    def test_macos_key_reauth_is_a_manual_non_pass(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, cell_index(matrix, "macos-arm64", "manual-overlay"), key=reauth_key())
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("non-pass" in error for error in errors), errors)

    def test_key_pass_rejects_production_inputs(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        key = silent_key()
        key["production_inputs"] = True
        fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=key)
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("production user input" in error for error in errors), errors)

    def test_empty_evidence_ref_is_rejected(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        cell = fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=reauth_key())
        cell["checks"]["settings"]["evidence"] = {}
        errors = um.validate_matrix(matrix)
        self.assertTrue(any("settings.evidence" in error for error in errors), errors)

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
        with mock.patch.object(um, "MODE_GATES", CLOSED_GATE):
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

    def test_macos_signing_pass_requires_explicit_evidence_and_proof(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["signing"]["macos-arm64"]["status"] = "passed"
        errors = um.validate_matrix(broken)
        self.assertTrue(
            any("apple_signed=true and notarized=true" in error for error in errors), errors
        )
        self.assertTrue(any(".gatekeeper must be one of" in error for error in errors), errors)
        self.assertTrue(
            any(".gatekeeper_assessment must be one of" in error for error in errors), errors
        )
        self.assertTrue(any("needs an evidence reference" in error for error in errors), errors)

        broken = copy.deepcopy(self.matrix)
        broken["signing"]["macos-arm64"]["evidence"] = copy.deepcopy(
            broken["signing"]["macos-x64"]["evidence"]
        )
        errors = um.validate_matrix(broken)
        self.assertTrue(
            any("evidence is only valid for a passed signing status" in error for error in errors),
            errors,
        )

    def test_macos_signing_requires_both_arches_with_reasons(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["signing"].pop("macos-x64")
        errors = um.validate_matrix(broken)
        self.assertTrue(any("matrix.signing[macos-x64]" in error for error in errors), errors)

        broken = copy.deepcopy(self.matrix)
        broken["signing"]["macos-arm64"]["reason"] = " "
        errors = um.validate_matrix(broken)
        self.assertTrue(any("needs a reason" in error for error in errors), errors)

    def test_macos_signing_rejects_unknown_targets(self) -> None:
        broken = copy.deepcopy(self.matrix)
        broken["signing"]["linux-x64"] = {"status": "blocked", "reason": "nope"}
        errors = um.validate_matrix(broken)
        self.assertTrue(any("unknown signing target" in error for error in errors), errors)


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
        self.assertEqual(cell["status"], "pending")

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
        self.assertEqual(cell["status"], "pending")
        self.assertEqual(cell["checks"]["settings"]["status"], "passed")

    def test_cli_records_validates_and_renders_same_source_version_pair(self) -> None:
        evidence_arg = ["--evidence", str(self.evidence)]
        record_args = [
            "record", *evidence_arg, "--target", "windows-x64", "--mode", "manual-overlay",
            "--status", "passed", "--run-url", hosted_evidence()["run_url"],
            "--source-ref", OLD_REF, "--source-old-version", "0.1.0", "--source-harness-ref", "c" * 40,
        ]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(um.main([*record_args, "--check", "settings"]), 1)
            self.assertFalse(self.evidence.exists())
            for check in um.CHECK_IDS:
                proof = ["--old-item-present", "--prompt", "none"] if check == "key" else []
                self.assertEqual(um.main([*record_args, "--source-new-version", "0.1.1", "--check", check, *proof]), 0)
            self.assertEqual(um.main(["validate", *evidence_arg]), 0)
        with redirect_stdout(io.StringIO()) as rendered:
            self.assertEqual(um.main(["render", *evidence_arg]), 0)
        cell = um.load_json(self.evidence)["cells"]["windows-x64|manual-overlay"]
        self.assertEqual(cell["status"], "passed")
        self.assertEqual(cell["checks"]["settings"]["evidence"]["source"], stamped_source())
        self.assertIn("@ aaaaaaa (0.1.0→0.1.1)", rendered.getvalue())

    def test_record_bound_hosted_run_requires_known_source_and_harness(self) -> None:
        base_kwargs = dict(
            target="windows-x64",
            mode="manual-overlay",
            check="settings",
            status="passed",
            run_url=HOSTED_51223260749_URL,
            source_ref=HOSTED_51223260749_REF,
            source_old_version="0.1.0",
            source_new_version="0.1.1",
            source_harness_ref=HOSTED_51223260749_HARNESS,
        )
        for label, overrides in (
            ("omitted harness", {"source_harness_ref": None}),
            (
                "harness as source",
                {"source_ref": HOSTED_51223260749_HARNESS, "source_harness_ref": None},
            ),
            ("wrong source", {"source_ref": OLD_REF}),
            ("wrong harness", {"source_harness_ref": "c" * 64}),
        ):
            with self.subTest(label=label):
                evidence = self.base / f"bound-{label.replace(' ', '-')}.json"
                with self.assertRaises(um.HarnessError):
                    um.record(self.matrix, evidence, **dict(base_kwargs, **overrides))
                self.assertFalse(evidence.exists())
        um.record(self.matrix, self.evidence, **base_kwargs)
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])

        cli_evidence = self.base / "bound-cli.json"
        cli_args = [
            "record", "--evidence", str(cli_evidence), "--target", "windows-x64",
            "--mode", "manual-overlay", "--check", "settings", "--status", "passed",
            "--run-url", HOSTED_51223260749_URL,
            "--source-ref", HOSTED_51223260749_HARNESS,
            "--source-old-version", "0.1.0", "--source-new-version", "0.1.1",
        ]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(um.main(cli_args), 1)
        self.assertFalse(cli_evidence.exists())
        self.assertIn("51223260749", stderr.getvalue())

    def test_legacy_windows_overlay_record_validates_and_renders_without_becoming_a_pass(self) -> None:
        legacy_matrix = legacy_windows_manual_matrix(self.matrix)
        self.assertEqual(um.validate_matrix(legacy_matrix), [])
        for target in ("windows-x64", "windows-arm64"):
            um.record(
                legacy_matrix,
                self.evidence,
                target=target,
                mode="manual-overlay",
                check="install-relaunch",
                status="passed",
                reason="legacy 50929679660 Windows overlay install/relaunch",
                run_url=HOSTED_50929679660_URL,
                source_old_ref=HOSTED_50929679660_OLD,
                source_new_ref=HOSTED_50929679660_NEW,
            )
        legacy_record = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(legacy_record, legacy_matrix), [])
        for target in ("windows-x64", "windows-arm64"):
            cell = legacy_record["cells"][f"{target}|manual-overlay"]
            self.assertEqual(cell["status"], "pending")
            self.assertEqual(cell["checks"]["install-relaunch"]["status"], "passed")
            self.assertEqual(
                cell["checks"]["install-relaunch"]["evidence"]["run_url"], HOSTED_50929679660_URL
            )

        # The amended matrix now has 51223260749 passes in the other checks, so
        # the legacy pending status is stale and the merged cell derives blocked
        # from mixed pairs; it must validate and render without becoming a pass
        # or dropping the source-specific 50929679660 install/relaunch pass.
        self.assertEqual(um.validate_evidence(legacy_record, self.matrix), [])
        evidence_arg = ["--evidence", str(self.evidence)]
        with redirect_stdout(io.StringIO()) as validated, redirect_stderr(io.StringIO()) as validate_err:
            self.assertEqual(um.main(["validate", *evidence_arg]), 0, validate_err.getvalue())
        self.assertIn("PASS  evidence", validated.getvalue())
        with redirect_stdout(io.StringIO()) as rendered, redirect_stderr(io.StringIO()) as render_err:
            self.assertEqual(um.main(["render", *evidence_arg]), 0, render_err.getvalue())
        markdown = rendered.getvalue()
        self.assertIn("| **Windows x64** | pending | blocked | pending | pending |", markdown)
        self.assertIn("| **Windows ARM64** | pending | blocked | pending | pending |", markdown)
        self.assertIn(
            "URL https://github.com/alloto-ai/alloto-desktop/actions/runs/50929679660 @ 9beb297→981822a",
            markdown,
        )
        self.assertIn("| **Whole cells** | 0 | 0 | 3 | 13 | 0 |", markdown)
        self.assertEqual(
            legacy_record["cells"]["windows-x64|manual-overlay"]["checks"]["install-relaunch"]["status"],
            "passed",
        )

    def test_stale_evidence_status_only_relaxes_pending_and_blocked(self) -> None:
        def evidence_for(cell_key: str, status: str, checks: dict | None = None) -> dict:
            cell = {"status": status, "checks": checks or {}}
            if status in {"blocked", "pending", "failed"}:
                cell["reason"] = "stale non-pass status"
            return {
                "schema": um.SCHEMA,
                "kind": um.EVIDENCE_KIND,
                "cells": {cell_key: cell},
                "builds": {},
            }

        # Non-pass pending/blocked staleness is accepted in both directions.
        self.assertEqual(
            um.validate_evidence(evidence_for("macos-arm64|post-upgrade-undo", "blocked"), self.matrix),
            [],
        )
        self.assertEqual(
            um.validate_evidence(evidence_for("macos-x64|manual-overlay", "pending"), self.matrix),
            [],
        )

        # A stale non-pass status must not become a pass.
        errors = um.validate_evidence(evidence_for("windows-x64|manual-overlay", "pending"), self.matrix)
        self.assertTrue(any("must be 'passed'" in error for error in errors), errors)
        errors = um.validate_evidence(evidence_for("windows-x64|manual-overlay", "blocked"), self.matrix)
        self.assertTrue(any("must be 'passed'" in error for error in errors), errors)

        # A saved pass claim must not be silently downgraded to blocked when
        # the merged checks pair different sources.
        mixed_key = silent_key(hosted_evidence())
        errors = um.validate_evidence(
            evidence_for(
                "windows-x64|manual-overlay",
                "passed",
                {"key": mixed_key},
            ),
            self.matrix,
        )
        self.assertTrue(any("must be 'blocked'" in error for error in errors), errors)

        # Failed evidence must not pass or be treated as a stale non-pass.
        failed_install = {
            "status": "failed",
            "reason": "replacement failed",
            "evidence": hosted_evidence(),
        }
        errors = um.validate_evidence(
            evidence_for(
                "windows-x64|manual-overlay",
                "pending",
                {"install-relaunch": failed_install},
            ),
            self.matrix,
        )
        self.assertTrue(any("must be 'failed'" in error for error in errors), errors)
        errors = um.validate_evidence(
            evidence_for(
                "windows-x64|manual-overlay",
                "passed",
                {"install-relaunch": failed_install},
            ),
            self.matrix,
        )
        self.assertTrue(any("must be 'failed'" in error for error in errors), errors)

    def test_record_passed_reauth_key_requires_manual_prompt_and_denial_proof(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="windows-x64",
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
            target="windows-x64",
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
        key = recorded["cells"]["windows-x64|manual-overlay"]["checks"]["key"]
        self.assertEqual(key["status"], "passed-reauth")
        self.assertTrue(key["manual_prompt"])
        self.assertFalse(key["silent"])
        self.assertFalse(key["production_inputs"])

    def test_record_refuses_macos_reauth_as_a_non_pass(self) -> None:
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
                denial_preserves_old=True,
                manual_prompt=True,
            )
        self.assertFalse(self.evidence.exists())

    def test_record_macos_key_pass_requires_signed_isolated_probe_flags(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="macos-arm64",
                mode="manual-overlay",
                check="key",
                status="passed",
                run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
                source_old_ref=OLD_REF,
                source_new_ref=NEW_REF,
                prompt="none",
                old_item_present=True,
            )
        self.assertFalse(self.evidence.exists())
        um.record(
            self.matrix,
            self.evidence,
            target="macos-arm64",
            mode="manual-overlay",
            check="key",
            status="passed",
            run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
            source_old_ref=HOSTED_50949185554_OLD,
            source_new_ref=HOSTED_50949185554_NEW,
            prompt="none",
            old_item_present=True,
            key_probe_signed_old=True,
            key_probe_signed_new=True,
            key_probe_same_item=True,
            key_probe_removal_absent=True,
        )
        recorded = um.load_json(self.evidence)
        self.assertEqual(um.validate_evidence(recorded, self.matrix), [])
        cell = recorded["cells"]["macos-arm64|manual-overlay"]
        self.assertEqual(cell["status"], "passed")
        probe = cell["checks"]["key"]["key_probe"]
        self.assertEqual(probe["identifier"], "ai.alloto.desktop.keychain-test")
        self.assertTrue(probe["signed_old"] and probe["signed_new"])
        self.assertTrue(probe["same_synthetic_item"] and probe["removal_absent"])

    def test_record_silent_key_pass_requires_the_old_item(self) -> None:
        with self.assertRaises(um.HarnessError):
            um.record(
                self.matrix,
                self.evidence,
                target="windows-x64",
                mode="manual-overlay",
                check="key",
                status="passed",
                run_url="https://github.com/alloto-ai/alloto-desktop/actions/runs/1",
                source_old_ref=OLD_REF,
                source_new_ref=NEW_REF,
                prompt="none",
            )
        self.assertFalse(self.evidence.exists())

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
        with mock.patch.object(um, "MODE_GATES", CLOSED_GATE), self.assertRaises(um.HarnessError):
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
        self.assertTrue(any("must be 'pending'" in error for error in errors), errors)

    def test_imported_evidence_rejects_undo_check_pass_while_gate_is_closed(self) -> None:
        evidence = {
            "schema": um.SCHEMA,
            "kind": um.EVIDENCE_KIND,
            "cells": {
                "macos-arm64|post-upgrade-undo": {
                    "status": "blocked",
                    "reason": "waiting for the setup write gate",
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
        with mock.patch.object(um, "MODE_GATES", CLOSED_GATE):
            errors = um.validate_evidence(evidence, self.matrix)
        self.assertTrue(any("setup-write-gate is closed" in error for error in errors), errors)

    def test_imported_evidence_rejects_empty_source_refs(self) -> None:
        evidence = {
            "schema": um.SCHEMA,
            "kind": um.EVIDENCE_KIND,
            "cells": {
                "macos-arm64|auto-update-restart": {
                    "status": "pending",
                    "checks": {
                        "settings": {
                            "status": "passed",
                            "evidence": {
                                "kind": "local-path",
                                "path": "artifacts/run1",
                                "source": {"old_ref": "", "new_ref": NEW_REF},
                            },
                        }
                    },
                }
            },
            "builds": {},
        }
        errors = um.validate_evidence(evidence, self.matrix)
        self.assertTrue(any("source.old_ref" in error for error in errors), errors)

    def test_render_shows_distinct_reauth_label_and_check_totals(self) -> None:
        matrix = copy.deepcopy(self.matrix)
        fully_passed_cell(matrix, cell_index(matrix, "windows-x64", "manual-overlay"), key=reauth_key())
        markdown = um.render_markdown(matrix, None)
        self.assertIn("通过（需重新授权）", markdown)
        self.assertIn("| Settings |", markdown)
        self.assertIn("| Key |", markdown)
        self.assertIn("| install/relaunch |", markdown)
        self.assertIn("URL https://github.com/alloto-ai/alloto-desktop/actions/runs/50809380157", markdown)

    def test_render_shows_two_passed_13_pending_and_one_mixed_pair_blocked_cell(self) -> None:
        markdown = um.render_markdown(self.matrix, None)
        self.assertIn("| **Whole cells** | 2 | 0 | 1 | 13 | 0 |", markdown)
        self.assertIn("| Key | 3 | 0 | 13 | 0 | 0 |", markdown)
        self.assertIn("51054669860", markdown)
        self.assertIn("main baseline #97 (`e1c2f25`)", markdown)
        self.assertIn("`SETUP_WRITES_AVAILABLE=true`", markdown)
        self.assertIn("macOS signing / notarization", markdown)
        self.assertIn("macos-signing", markdown)
        self.assertIn("#90", markdown)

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
