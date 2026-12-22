"""Inert tests for the honest, independent post-seal status report.

The fixtures are fixed JSON receipts with no real identity, secret, Team ID,
path, or native output. The report must never turn a disabled Gatekeeper or a
missing/partial lane into a pass.
"""

from __future__ import annotations

import importlib.util
import sys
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
                "retention": {"status": retention},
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
                "retention": {"status": retention},
            },
            "manual_overlay": {
                "apply": {"status": "ready", "verified_version": "0.1.1"},
                "same_path": True,
                "retention": {"status": retention},
            },
        },
        "retention": {"status": retention},
        "manual_overlay_retention": {"status": retention},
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