"""Inert tests for the honest, independent post-seal status report.

The fixtures are fixed JSON receipts with no real identity, secret, Team ID,
path, or native output. The report must never turn a disabled Gatekeeper or a
missing/partial lane into a pass.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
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
SCREEN_SHA = "c" * 64
ARCHIVE_WINDOWS = {
    "success_old_bootstrap": "old-bootstrap",
    "success_new_apply": "new-apply",
    "failure_old_bootstrap": "old-bootstrap",
    "failure_restored_old": "restored-old",
}
OVERLAY_WINDOWS = {
    "manual_overlay_old_bootstrap": "old-bootstrap",
    "manual_overlay_new_apply": "new-apply",
}


def retention_window(role: str) -> dict:
    # Summary-relevant fields from macos_hosted_archive_trial._require_retention.
    seeded = role == "old-bootstrap"
    return {
        "role": role,
        "status": "proven",
        "lifecycle": "seeded" if seeded else "preserved",
        "version": "0.1.1" if role == "new-apply" else "0.1.0",
        "root_absent_before": seeded,
        "seed_sha256": SEED_SHA,
        "file_sha256": SEED_SHA,
        "file_unchanged": True,
        "retained_for_next_phase": seeded,
        "cleanup_absent": not seeded,
        "pid": 4000 + sum(ord(character) for character in role),
        "screenshot": {
            "file": f"screenshots/{role}.png",
            "sha256": SCREEN_SHA,
            "bytes": 2048,
            "dimensions": "1600x1200",
        },
        "ocr": {
            "verdict": "proven",
            "chinese": ["\u8bbe\u7f6e"],
            "english": [],
        },
    }


def retention_aggregate(roles=ARCHIVE_WINDOWS, status: str = "proven") -> dict:
    return {
        "schema": 1,
        "mode": "seeded-native-preferences-no-click",
        "status": status,
        "seed_sha256": SEED_SHA,
        "seed_equal_across_phases": True,
        "preserved_across_upgrade": True,
        "lanes_independent": True,
        "file_sha_unchanged": True,
        "windows": {name: retention_window(role) for name, role in roles.items()},
    }


def archive_result(status: str = "ready", *, exit_code: int = 23,
                   external: bool = True, intact: bool = True,
                   crash: bool = False, retention: str = "proven",
                   evidence_mode: str = "sealed-developer-id-handoff",
                   sealed: bool = True) -> dict:
    return {
        "schema": 1,
        "kind": "alloto-macos-hosted-archive-trial",
        "status": status,
        "evidence_mode": evidence_mode,
        "signed_evidence": not sealed,
        "sealed_artifact_evidence": sealed,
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
                        "window_after_failure": "absent",
                        "external_launcher_fault": external,
                        "signed_artifact_intact": intact,
                        "product_crash": crash,
                        "fault_injection": "external-launcher-exit-23" if external else None,
                    },
                },
            },
            "manual_overlay": {
                "lane": "manual-overlay",
                "independent": True,
                "archive_staging": False,
                "developer_id": False,
                "signed_evidence": False,
                "apply": {"status": "ready", "verified_version": "0.1.1"},
                "same_path": True,
            },
        },
        "retention": retention_aggregate(status=retention),
        "manual_overlay_retention": retention_aggregate(
            OVERLAY_WINDOWS, status=retention
        ),
    }


def unsigned_archive_result(**kwargs) -> dict:
    """The same real archive-trial result, from the transient unsigned lane."""
    kwargs.setdefault("evidence_mode", "transient-test-signing")
    kwargs.setdefault("sealed", False)
    return archive_result(**kwargs)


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


def complete_payloads() -> dict:
    return {
        "verify_old": verify_result(),
        "verify_new": verify_result(),
        "accept_key": accept_result(),
        "archive": archive_result(),
    }


class ReportTests(unittest.TestCase):
    def render(self, **payloads):
        defaults = complete_payloads()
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

    def test_an_unproven_ocr_aggregate_is_descriptive_not_gating(self):
        cases = {
            "aggregate status unproven": lambda doc: doc["retention"].update(
                status="unproven"),
            "ocr verdict unproven": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].update(
                status="unproven",
                ocr={"verdict": "unproven", "chinese": [], "english": []},
            ),
            "empty Chinese witness": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ]["ocr"].update(chinese=[]),
            "English contradiction": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ]["ocr"].update(english=["Settings"]),
            "contradicted OCR record": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ]["ocr"].update(verdict="contradicted", english=["Settings"]),
            "missing OCR record": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].pop("ocr"),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                document = archive_result()
                mutate(document)
                text = self.render(archive=document)
                self.assertIn("retention: proven (settings digest preserved; "
                              "window opened; ", text)
                self.assertIn("Overall: passed", text)

    def test_retention_requires_the_file_digest_and_an_opened_window(self):
        mutations = {
            "final digest changed": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].update(file_sha256="b" * 64),
            "bootstrap seed changed": lambda doc: doc["retention"]["windows"][
                "success_old_bootstrap"
            ].update(seed_sha256="b" * 64),
            "file no longer unchanged": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].update(file_unchanged=False),
            "missing window screenshot": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].pop("screenshot"),
            "missing PID": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].pop("pid"),
            "non-numeric PID": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ].update(pid="not-a-pid"),
            "missing dimensions": lambda doc: doc["retention"]["windows"][
                "success_new_apply"
            ]["screenshot"].pop("dimensions"),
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

    def test_retention_requires_the_phase_lifecycle_and_final_scoped_cleanup(self):
        for aggregate, roles, label, other_label in (
            ("retention", ARCHIVE_WINDOWS, "retention", "manual overlay retention"),
            ("manual_overlay_retention", OVERLAY_WINDOWS, "manual overlay retention", "retention"),
        ):
            for name, role in roles.items():
                cases = ("preserved bootstrap",) if role == "old-bootstrap" else (
                    "seeded final", "missing final cleanup", "false final cleanup",
                )
                for case in cases:
                    with self.subTest(window=name, case=case):
                        document = archive_result()
                        window = document[aggregate]["windows"][name]
                        if case == "preserved bootstrap":
                            window.update(lifecycle="preserved", retained_for_next_phase=False,
                                          cleanup_absent=True)
                        elif case == "seeded final":
                            window.update(lifecycle="seeded", retained_for_next_phase=True,
                                          cleanup_absent=False)
                        elif case == "missing final cleanup":
                            del window["cleanup_absent"]
                        else:
                            window["cleanup_absent"] = False
                        lines = self.render(archive=document).splitlines()
                        self.assertIn(f"- {label}: not proven", lines)
                        self.assertTrue(any(line.startswith(f"- {other_label}: proven")
                                            for line in lines))
                        self.assertIn("- Overall: not proven", lines)

    def test_summary_and_verdict_require_every_workflow_proof_outcome(self):
        # These are the five outcomes forwarded by the workflow and checked by its final gate.
        proof_rows = {
            "seal": ("sealing job", "completed", "not completed"),
            "verify_old": ("old app/DMG verification overall", "passed", "not proven"),
            "verify_new": ("new app/DMG verification overall", "passed", "not proven"),
            "accept_key": ("Developer ID Keychain probe acceptance", "passed", "not proven"),
            "archive": ("sealed archive/manual/external exit-23 trial", "ready", "not proven"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            verdict = Path(tmp) / "verdict.json"
            args = ["--verdict", str(verdict)]
            for key, payload in complete_payloads().items():
                receipt = Path(tmp) / f"{key}.json"
                receipt.write_text(json.dumps(payload), encoding="utf-8")
                args.extend(["--" + key.replace("_", "-"), str(receipt)])

            def check_report(step_outcomes: dict, bad_step: str | None = None):
                outcome_args = [arg for key, outcome in step_outcomes.items()
                                if outcome is not None
                                for arg in ("--" + key.replace("_", "-") + "-outcome", outcome)]
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(REPORT_MODULE.main(args + outcome_args), 0)
                self.assertEqual(json.loads(verdict.read_text(encoding="utf-8"))["status"],
                                 "not_proven" if bad_step else "passed")
                self.assertEqual(REPORT_MODULE.main(["--check-verdict", str(verdict)]),
                                 1 if bad_step else 0)
                lines = {line.split(" (", 1)[0] for line in output.getvalue().splitlines()}
                self.assertIn("- Overall: not proven" if bad_step else "- Overall: passed", lines)
                for key, (label, passing, not_proven) in proof_rows.items():
                    self.assertIn(f"- {label}: {not_proven if key == bad_step else passing}", lines)
                    if key == bad_step:
                        self.assertNotIn(f"- {label}: {passing}", lines)

            check_report(outcomes())
            for key in proof_rows:
                for outcome in ("failure", "cancelled", "skipped", None, "", "unknown"):
                    with self.subTest(step=key, outcome=outcome):
                        check_report(outcomes(**{key: outcome}), bad_step=key)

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

    def test_the_signed_report_shares_the_failed_window_absence_check(self):
        document = archive_result()
        document["lanes"]["failure"]["fail"]["controlled_failure"][
            "window_after_failure"
        ] = "present"
        text = self.render(archive=document)
        self.assertIn("window after failure: not proven", text)
        self.assertIn("Overall: not proven", text)

    def test_the_signed_report_keeps_every_signed_only_check_conjunctive(self):
        for label, mutate in {
            "not a sealed handoff": lambda doc: doc.update(
                sealed_artifact_evidence=False),
            "no external launcher": lambda doc: doc["lanes"]["failure"]["fail"][
                "controlled_failure"].update(external_launcher_fault=False),
            "bundle changed": lambda doc: doc["lanes"]["failure"]["fail"][
                "controlled_failure"].update(signed_artifact_intact=False),
            "product crashed": lambda doc: doc["lanes"]["failure"]["fail"][
                "controlled_failure"].update(product_crash=True),
        }.items():
            with self.subTest(label=label):
                document = archive_result()
                mutate(document)
                text = self.render(archive=document)
                self.assertIn("Overall: not proven", text)
                self.assertNotIn("Overall: passed", text)

    def test_no_raw_json_paths_or_secret_material_is_printed(self):
        document = verify_result()
        document["gatekeeper"]["detail"] = "assessments_enabled"
        text = self.render(verify_old=document)
        for forbidden in ("/Users/", "TeamIdentifier", "Developer ID Application:",
                          "BEGIN CERTIFICATE"):
            self.assertNotIn(forbidden, text)
        self.assertNotRegex(text, r"\b[0-9a-f]{64}\b")


class ArchiveRetentionVerdictTests(unittest.TestCase):
    def test_a_complete_unsigned_trial_passes_update_and_retention(self):
        text, ok = REPORT_MODULE.archive_retention_verdict(
            unsigned_archive_result())
        self.assertTrue(ok)
        self.assertIn("provenance: transient-test-signing (proven)", text)
        self.assertIn("update/retention verdict: passed", text)
        self.assertIn("retention: proven", text)
        self.assertIn("manual overlay retention: proven", text)
        self.assertIn("controlled exit code: 23 (proven)", text)
        self.assertIn("scope: unsigned build-pair update rehearsal only", text)

    def test_unproven_or_contradicted_ocr_is_recorded_but_does_not_fail(self):
        cases = {
            "unproven": {"verdict": "unproven", "reason": "vision unavailable",
                         "chinese": [], "english": []},
            "contradicted": {"verdict": "contradicted",
                             "reason": "English action text was visible",
                             "chinese": [], "english": ["Settings"]},
        }
        for verdict, ocr in cases.items():
            with self.subTest(verdict=verdict):
                document = unsigned_archive_result()
                document["retention"]["status"] = "unproven"
                window = document["retention"]["windows"]["success_new_apply"]
                window["status"] = "unproven"
                window["ocr"] = ocr
                text, ok = REPORT_MODULE.archive_retention_verdict(document)
                self.assertTrue(ok)
                self.assertIn(f"OCR={verdict}", text)
                self.assertIn("update/retention verdict: passed", text)

    def test_missing_digest_window_or_lane_fails_the_verdict(self):
        mutations = {
            "trial not ready": lambda doc: doc.update(status="failed"),
            "apply not ready": lambda doc: doc["lanes"]["success"]["apply"].update(
                status="rejected"),
            "wrong exit code": lambda doc: doc["lanes"]["failure"]["fail"][
                "controlled_failure"].update(exit_code=1),
            "window left open": lambda doc: doc["lanes"]["failure"]["fail"][
                "controlled_failure"].update(window_after_failure="present"),
            "failure not restored": lambda doc: doc["lanes"]["failure"]["fail"].update(
                status="failed"),
            "overlay not same path": lambda doc: doc["lanes"]["manual_overlay"].update(
                same_path=False),
            "overlay mislabelled": lambda doc: doc["lanes"]["manual_overlay"].update(
                developer_id=True),
            "retention digest changed": lambda doc: doc["retention"]["windows"][
                "success_new_apply"].update(file_sha256="b" * 64),
            "retention window missing": lambda doc: doc["retention"]["windows"][
                "success_new_apply"].pop("screenshot"),
            "retention aggregate missing": lambda doc: doc.pop("retention"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                document = unsigned_archive_result()
                mutate(document)
                text, ok = REPORT_MODULE.archive_retention_verdict(document)
                self.assertFalse(ok)
                self.assertIn("update/retention verdict: not proven", text)

    def test_sealed_or_missing_provenance_is_refused(self):
        sealed = unsigned_archive_result(sealed=True)
        missing_mode = unsigned_archive_result()
        missing_mode.pop("evidence_mode")
        missing_sealed = unsigned_archive_result()
        missing_sealed.pop("sealed_artifact_evidence")
        for label, document in {
            "sealed handoff": archive_result(),
            "sealed flag on transient": sealed,
            "missing evidence mode": missing_mode,
            "missing sealed flag": missing_sealed,
        }.items():
            with self.subTest(label=label):
                text, ok = REPORT_MODULE.archive_retention_verdict(document)
                self.assertFalse(ok)
                self.assertIn("provenance: not proven", text)
                self.assertIn("update/retention verdict: not proven", text)

    def test_a_missing_result_document_is_not_proven(self):
        text, ok = REPORT_MODULE.archive_retention_verdict(None)
        self.assertFalse(ok)
        self.assertIn("not proven", text)

    def test_the_cli_archive_retention_mode_returns_the_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps(unsigned_archive_result()), encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(
                    REPORT_MODULE.main(["--archive-retention", str(path)]), 0)
            self.assertIn("update/retention verdict: passed", output.getvalue())

            bad = unsigned_archive_result()
            bad["lanes"]["failure"]["fail"]["controlled_failure"]["exit_code"] = 1
            path.write_text(json.dumps(bad), encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(
                    REPORT_MODULE.main(["--archive-retention", str(path)]), 1)
            self.assertIn("update/retention verdict: not proven", output.getvalue())


if __name__ == "__main__":
    unittest.main()
