"""Inert tests for the honest, independent post-seal status report.

The fixtures are fixed JSON receipts with no real identity, secret, Team ID,
path, or native output. The report must never turn a disabled Gatekeeper or a
missing/partial lane into a pass.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIGNING_DIR = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

REPORT = SIGNING_DIR / "acceptance_report.py"


def load_report():
    spec = importlib.util.spec_from_file_location("alloto_acceptance_report", REPORT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


REPORT_MODULE = load_report()


def verify_result(status: str = "passed", gatekeeper: str = "enabled") -> dict:
    passed = status == "passed"
    return {
        "schema": 1,
        "kind": "alloto-macos-apple-seal-verify",
        "status": status,
        "gatekeeper": {"status": gatekeeper, "detail": "assessments_enabled"},
        "app": {
            "signature": {"status": "passed" if passed else "failed",
                          "detail": "verified" if passed else "signature_rejected"},
            "staple": {"status": "passed" if passed else "failed",
                       "detail": "ticket_valid" if passed else "ticket_missing_or_invalid"},
            "assessment": {"status": "passed" if passed else "failed",
                           "detail": "notarized_developer_id" if passed else "assessment_rejected"},
        },
        "dmg": {
            "signature": {"status": "passed" if passed else "failed",
                          "detail": "verified" if passed else "signature_rejected"},
            "staple": {"status": "passed" if passed else "failed",
                       "detail": "ticket_valid" if passed else "ticket_missing_or_invalid"},
        },
    }


def accept_result(status: str = "passed") -> dict:
    detail = "passed" if status == "passed" else "failed"
    return {
        "schema": 1,
        "kind": "alloto-macos-keychain-probe-accept",
        "status": status,
        "checks": {
            "handoff": {"status": detail, "detail": "manifest_sha256"},
            "append_only": {"status": detail, "detail": "probe_pair"},
            "codesign": {"status": detail, "detail": "developer_id"},
            "keychain": {"status": detail, "detail": "run_owned"},
            "probes": {"status": detail, "detail": "written_then_consumed"},
            "teardown": {"status": detail, "detail": "owned_scratch_removed"},
        },
    }


SEED_SHA = "a" * 64
ARCHIVE_WINDOWS = (
    "success_old_bootstrap",
    "success_new_apply",
    "failure_old_bootstrap",
    "failure_restored_old",
)
OVERLAY_WINDOWS = (
    "manual_overlay_old_bootstrap",
    "manual_overlay_new_apply",
)


def retention_window(*, lifecycle: str, version: str, seed: str = SEED_SHA,
                     file_sha: str = SEED_SHA) -> dict:
    seeded = lifecycle == "seeded"
    return {
        "status": "proven",
        "lifecycle": lifecycle,
        "version": version,
        "seed_sha256": seed,
        "file_sha256": file_sha,
        "file_unchanged": True,
        "retained_for_next_phase": seeded,
        "cleanup_absent": not seeded,
        "ocr": {
            "verdict": "proven",
            "chinese": ["\u8bbe\u7f6e"],
            "english": [],
        },
    }


def retention_aggregate(names=ARCHIVE_WINDOWS, status: str = "proven") -> dict:
    windows = {}
    for name in names:
        lifecycle = "seeded" if "bootstrap" in name else "preserved"
        version = "0.1.0" if lifecycle == "seeded" else "0.1.1"
        if name == "failure_restored_old":
            version = "0.1.0"
        windows[name] = retention_window(lifecycle=lifecycle, version=version)
    return {
        "schema": 1,
        "mode": "seeded-no-click-v1",
        "status": status,
        "seed_sha256": SEED_SHA,
        "seed_equal_across_phases": True,
        "preserved_across_upgrade": True,
        "lanes_independent": True,
        "file_sha_unchanged": True,
        "windows": windows,
    }


def archive_result(status: str = "ready", *, exit_code: int = 23,
                   external: bool = True, intact: bool = True,
                   crash: bool = False, retention: str = "proven") -> dict:
    return {
        "schema": 1,
        "kind": "alloto-macos-hosted-archive-trial",
        "status": status,
        "evidence_mode": "sealed-developer-id-handoff",
        "signed_evidence": False,
        "sealed_artifact_evidence": True,
        "gatekeeper_verified_here": False,
        "notarization_verified_here": False,
        "lanes": {
            "success": {
                "apply": {"status": "ready", "verified_version": "0.1.1"},
            },
            "failure": {
                "fail": {
                    "status": "restored" if status == "ready" else "failed",
                    "verified_version": "0.1.0",
                    "controlled_failure": {
                        "exit_code": exit_code,
                        "external_launcher_fault": external,
                        "signed_artifact_intact": intact,
                        "product_crash": crash,
                        "fault_injection": "external-launcher-exit-23" if external else None,
                    },
                },
            },
            "manual_overlay": {
                "apply": {"status": "ready", "verified_version": "0.1.1"},
                "same_path": True,
            },
        },
        "retention": retention_aggregate(status=retention),
        "manual_overlay_retention": retention_aggregate(
            OVERLAY_WINDOWS, status=retention
        ),
    }


def outcomes(**overrides) -> dict:
    values = {
        "seal": "success",
        "verify_old": "success",
        "verify_new": "success",
        "accept_key": "success",
        "archive": "success",
    }
    values.update(overrides)
    return values


class ReportTests(unittest.TestCase):
    def render(self, **payloads):
        defaults = {
            "verify_old": verify_result(),
            "verify_new": verify_result(),
            "accept_key": accept_result(),
            "archive": archive_result(),
        }
        defaults.update(payloads)
        return REPORT_MODULE.render(defaults, outcomes())

    def test_a_complete_success_is_reported_with_independent_checks(self):
        text = self.render()
        self.assertIn("Overall: passed", text)
        self.assertIn("app signature: passed (verified)", text)
        self.assertIn("app staple: passed (ticket_valid)", text)
        self.assertIn("app assessment: passed (notarized_developer_id)", text)
        self.assertIn("DMG signature: passed (verified)", text)
        self.assertIn("DMG staple: passed (ticket_valid)", text)
        self.assertIn("Gatekeeper: enabled", text)
        self.assertIn("Developer ID Keychain probe acceptance: passed", text)
        self.assertIn("archive success lane: ready", text)
        self.assertIn("archive failure lane: restored", text)
        self.assertIn("manual overlay lane: ready", text)
        self.assertIn("external launcher exit 23: proven", text)
        self.assertIn("signed bundle intact: proven", text)
        self.assertIn("retention: proven", text)
        self.assertIn("manual overlay retention: proven", text)
        self.assertIn("Settings UI=unproven (not exercised)", text)

    def test_an_unproven_top_level_retention_aggregate_is_not_a_pass(self):
        text = self.render(archive=archive_result(retention="unproven"))
        self.assertIn("retention: not proven", text)
        self.assertIn("manual overlay retention: not proven", text)
        self.assertIn("Overall: not proven", text)
        self.assertNotIn("Overall: passed", text)

    def test_retention_rechecks_seeded_chinese_language_and_digests(self):
        mutations = {
            "empty Chinese witness": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ]["ocr"].update(chinese=[]),
            "English contradiction": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ]["ocr"].update(english=["Settings"]),
            "final digest changed": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].update(file_sha256="b" * 64),
            "bootstrap seed changed": lambda doc: doc["retention"]["windows"][
                "success_old_bootstrap"
            ].update(seed_sha256="b" * 64),
            "overlay aggregate unproven": lambda doc: doc[
                "manual_overlay_retention"
            ].update(status="unproven"),
            "overlay digest changed": lambda doc: doc[
                "manual_overlay_retention"
            ]["windows"]["manual_overlay_new_apply"].update(file_sha256="b" * 64),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                document = archive_result()
                mutate(document)
                text = self.render(archive=document)
                self.assertIn("Overall: not proven", text)
                self.assertNotIn("Overall: passed", text)

    def test_the_redacted_verdict_is_exact_and_rejects_an_unproven_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            verdict = Path(tmp) / "verdict.json"
            self.assertTrue(REPORT_MODULE.write_verdict(verdict, True))
            self.assertEqual(
                json.loads(verdict.read_text(encoding="utf-8")),
                {
                    "schema": 1,
                    "kind": REPORT_MODULE.VERDICT_KIND,
                    "status": "passed",
                },
            )
            self.assertTrue(REPORT_MODULE.check_verdict(verdict))
            self.assertEqual(
                REPORT_MODULE.main(["--check-verdict", str(verdict)]), 0
            )
            self.assertFalse(REPORT_MODULE.write_verdict(verdict, False))
            self.assertFalse(REPORT_MODULE.check_verdict(verdict))
            self.assertEqual(
                REPORT_MODULE.main(["--check-verdict", str(verdict)]), 1
            )
            self.assertEqual(
                json.loads(verdict.read_text(encoding="utf-8"))["status"],
                "not_proven",
            )

    def test_disabled_gatekeeper_is_not_reported_as_a_pass(self):
        text = self.render(
            verify_old=verify_result("failed", gatekeeper="disabled"),
            verify_new=verify_result("failed", gatekeeper="disabled"),
        )
        self.assertIn("Gatekeeper: disabled", text)
        self.assertIn("not proven", text)
        self.assertNotIn("Gatekeeper: enabled", text)
        self.assertIn("Overall: not proven", text)

    def test_missing_or_partial_evidence_is_not_reported_as_a_pass(self):
        text = REPORT_MODULE.render(
            {"verify_old": None, "verify_new": verify_result("failed"),
             "accept_key": None,
             "archive": archive_result(retention="unproven")},
            outcomes(accept_key="failure", archive="failure"),
        )
        self.assertIn("Overall: not proven", text)
        self.assertIn("not proven", text)
        self.assertNotIn("Overall: passed", text)

    def test_an_archive_fault_that_does_not_match_exit_23_is_not_a_pass(self):
        text = self.render(
            archive=archive_result(exit_code=1, external=False, intact=False,
                                   crash=True, retention="unproven"),
        )
        self.assertIn("Overall: not proven", text)
        self.assertIn("controlled exit code: not proven", text)
        self.assertIn("external launcher exit 23: not proven", text)

    def test_no_raw_json_paths_or_secret_material_is_printed(self):
        document = verify_result()
        document["gatekeeper"]["detail"] = "assessments_enabled"
        text = self.render(verify_old=document)
        for forbidden in ("/Users/", "TeamIdentifier", "Developer ID Application:",
                          "BEGIN CERTIFICATE"):
            self.assertNotIn(forbidden, text)
        self.assertNotRegex(text, r"\b[0-9a-f]{64}\b")


if __name__ == "__main__":
    unittest.main()