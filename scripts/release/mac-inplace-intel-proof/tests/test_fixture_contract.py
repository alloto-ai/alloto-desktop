#!/usr/bin/env python3
"""Offline contract tests for the macOS Intel in-place proof fixture.

Nothing is built, signed, launched, or observed here. These checks read the
repository source and exercise the pure contract helpers so the fourth
startup-recovery case, the recorded PinnedSwap evidence, and the prior three
real verdicts stay bound together.
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

PROOF_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(PROOF_DIR))

import contract  # noqa: E402
import observe  # noqa: E402
import preflight  # noqa: E402


def sample_token() -> str:
    old_digest = "1" * 64
    new_digest = "2" * 64
    return f"10:11:12:13:14:15:16:17:{old_digest}:18:19:1a:1b:{new_digest}"


class FixtureContractTests(unittest.TestCase):
    def test_recognized_source_contract_includes_recovery_and_fixture_rendezvous(self) -> None:
        self.assertEqual(contract.fixture_source_problems(REPO_ROOT), [])

    def test_fourth_case_is_registered_everywhere_without_dropping_prior_three(self) -> None:
        self.assertEqual(
            contract.CASE_VALUES,
            ("ready", "no-ready", "tampered", "startup-recovery"),
        )
        self.assertEqual(contract.STARTUP_RECOVERY_CASE, "startup-recovery")
        self.assertIn("startup-recovery", preflight.CASE_LITERALS)
        workflow = (
            REPO_ROOT
            / ".github"
            / "workflows"
            / "desktop-mac-inplace-intel-proof.yml"
        ).read_text(encoding="utf-8")
        expected_loop = "for case in ready no-ready tampered startup-recovery; do"
        self.assertGreaterEqual(workflow.count(expected_loop), 2)
        self.assertIn("Prepare all four synthetic baselines", workflow)
        for forbidden in ("disk-full", "power-loss", "power_loss", "ENOSPC", "fill_disk"):
            self.assertNotIn(forbidden, workflow)

    def test_record_schema_binds_pinned_swap_and_architecture_evidence(self) -> None:
        self.assertIn("architecture", contract.TRIAL_RECORD_KEYS)
        self.assertIn("bundle_token", contract.TRIAL_RECORD_KEYS)
        self.assertNotIn(contract.RENDEZVOUS_ENV, contract.CASE_ENV_NAMES)
        inplace = (
            REPO_ROOT
            / "crates"
            / "alloto-desktop"
            / "src"
            / "updater"
            / "inplace.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(f'"{contract.RENDEZVOUS_ENV}"', inplace)
        self.assertIn("fixture_swapped_rendezvous", inplace)
        self.assertIn("swapped", inplace)

    def test_swap_token_round_trip_and_malformed_refusal(self) -> None:
        text = sample_token()
        token = contract.parse_swap_token(text)
        self.assertEqual(token["parent"], {"dev": 0x10, "ino": 0x11})
        self.assertEqual(token["candidate"], {"dev": 0x12, "ino": 0x13})
        self.assertEqual(token["old"]["bundle"], {"dev": 0x14, "ino": 0x15})
        self.assertEqual(token["old"]["executable"], {"dev": 0x16, "ino": 0x17})
        self.assertEqual(token["old"]["digest"], "1" * 64)
        self.assertEqual(token["new"]["bundle"], {"dev": 0x18, "ino": 0x19})
        self.assertEqual(token["new"]["executable"], {"dev": 0x1A, "ino": 0x1B})
        self.assertEqual(token["new"]["digest"], "2" * 64)
        for bad in (
            "",
            "1:2:3",
            text.replace("1" * 64, "1" * 63),
            text.replace("1" * 64, "A" * 64),
            text.replace("10:11", "zz:11"),
            None,
        ):
            with self.assertRaises(ValueError):
                contract.parse_swap_token(bad)

    def test_bundle_state_token_matches_recorded_component(self) -> None:
        state = {
            "app": {"dev": 0x18, "ino": 0x19},
            "executable": {
                "dev": 0x1A,
                "ino": 0x1B,
                "size": 1,
                "mtime_ns": 2,
                "sha256": "2" * 64,
            },
        }
        token = contract.parse_swap_token(sample_token())
        self.assertEqual(contract.bundle_token_from_state(state), token["new"])

    def test_startup_recovery_launch_markers_must_be_empty(self) -> None:
        self.assertTrue(observe.startup_markers_clean(observe.parse_markers([])))
        self.assertFalse(
            observe.startup_markers_clean(
                observe.parse_markers(["ALLOTO_UPDATE_TEST_CHECK available version=0.1.1"])
            )
        )
        self.assertFalse(
            observe.startup_markers_clean(
                observe.parse_markers(["ALLOTO_INPLACE_COMMITTED"])
            )
        )
        self.assertFalse(
            observe.startup_markers_clean(
                observe.parse_markers(["ALLOTO_UPDATE_WINDOW_READY"])
            )
        )

    def test_state_record_validation_requires_exact_pinned_evidence_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            case_root = Path(directory).resolve()
            installed_app = case_root / "Applications" / "Alloto.app"
            txn = "123-456"
            txn_dir = case_root / "updater" / "activation" / txn
            txn_dir.mkdir(parents=True)
            helper_bytes = b"copied helper"
            (txn_dir / contract.HELPER_NAME).write_bytes(helper_bytes)
            state_path = txn_dir / "state.json"
            record = {
                "schema": contract.STATE_SCHEMA,
                "txn": txn,
                "phase": "swapped",
                "version": "0.1.1",
                "architecture": "x86_64",
                "bundle_token": sample_token(),
                "installed_app": str(installed_app),
                "candidate_app": str(installed_app.parent / f".alloto-inplace-{txn}" / "Alloto.app"),
                "payload_sha256": "a" * 64,
                "payload_size": 10,
                "helper_sha256": hashlib.sha256(helper_bytes).hexdigest(),
                "helper_pid": 10,
                "helper_start_sec": 20,
                "helper_start_usec": 30,
                "old_pid": 1,
                "old_start_sec": 2,
                "old_start_usec": 3,
                "child_pid": None,
                "child_start_sec": None,
                "child_start_usec": None,
                "failure": None,
            }
            self.assertEqual(set(record), set(contract.TRIAL_RECORD_KEYS))
            observe.validate_state_record(
                record,
                txn,
                state_path,
                installed_app,
                "0.1.1",
                "a" * 64,
                10,
                (1, 2, 3),
            )
            for missing in ("architecture", "bundle_token"):
                broken = dict(record)
                del broken[missing]
                with self.assertRaises(observe.ObserveError):
                    observe.validate_state_record(
                        broken,
                        txn,
                        state_path,
                        installed_app,
                        "0.1.1",
                        "a" * 64,
                        10,
                        (1, 2, 3),
                    )
            with self.assertRaises(observe.ObserveError):
                observe.validate_state_record(
                    {**record, "bundle_token": "malformed"},
                    txn,
                    state_path,
                    installed_app,
                    "0.1.1",
                    "a" * 64,
                    10,
                    (1, 2, 3),
                )

    def test_record_token_evidence_rejects_wrong_digest_and_architecture(self) -> None:
        record = {
            "architecture": "x86_64",
            "bundle_token": sample_token(),
        }
        observe.validate_record_token_evidence(record, "1" * 64, "2" * 64)
        with self.assertRaises(observe.ObserveError):
            observe.validate_record_token_evidence(record, "3" * 64, "2" * 64)
        with self.assertRaises(observe.ObserveError):
            observe.validate_record_token_evidence(record, "1" * 64, "3" * 64)
        with self.assertRaises(observe.ObserveError):
            observe.validate_record_token_evidence(
                {**record, "architecture": "aarch64"}, "1" * 64, "2" * 64
            )


def baseline_record(txn: str = "123-456") -> dict:
    return {
        "schema": contract.STATE_SCHEMA,
        "txn": txn,
        "phase": "swapped",
        "version": "0.1.1",
        "architecture": "x86_64",
        "bundle_token": sample_token(),
        "installed_app": "/tmp/case/Applications/Alloto.app",
        "candidate_app": f"/tmp/case/Applications/.alloto-inplace-{txn}/Alloto.app",
        "payload_sha256": "a" * 64,
        "payload_size": 10,
        "helper_sha256": "b" * 64,
        "helper_pid": 10,
        "helper_start_sec": 20,
        "helper_start_usec": 30,
        "old_pid": 1,
        "old_start_sec": 2,
        "old_start_usec": 3,
        "child_pid": None,
        "child_start_sec": None,
        "child_start_usec": None,
        "failure": None,
    }


def committed_record(txn: str, identity: tuple[int, int, int]) -> dict:
    record = baseline_record(txn)
    record.update(
        {
            "phase": "committed",
            "failure": None,
            "child_pid": identity[0],
            "child_start_sec": identity[1],
            "child_start_usec": identity[2],
        }
    )
    return record


def startup_marker_lines(txn: str, identity: tuple[int, int, int]) -> tuple[str, str]:
    fields = f"txn={txn} pid={identity[0]} start_sec={identity[1]} start_usec={identity[2]}"
    return (
        f"{contract.MARKER_STARTUP_FRAME} {fields}",
        f"{contract.MARKER_STARTUP_COMMITTED} {fields}",
    )


def valid_reap_evidence(txn: str, helper_key: tuple[int, int, int], parent_key: tuple[int, int, int]) -> dict:
    return {
        "schema": "alloto-fixture-helper-reap/v2",
        "txn": txn,
        "parent_pid": parent_key[0],
        "parent_start_sec": parent_key[1],
        "parent_start_usec": parent_key[2],
        "helper_pid": helper_key[0],
        "helper_start_sec": helper_key[1],
        "helper_start_usec": helper_key[2],
        "reaped": True,
        "exited": False,
        "exit_code": None,
        "signaled": True,
        "termsig": 9,
        "waitpid_error": None,
        "command_published_before_reap": True,
        "command_dev": 55,
        "command_ino": 66,
        "command_sha256": hashlib.sha256(b"SIGKILL\n").hexdigest(),
        "command_to_reap_ms": 25,
        "deadline_ms": 10000,
        "within_deadline": True,
    }


class StartupOrderingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.txn = "123-456"
        self.identity = (9001, 100, 7)
        self.baseline = baseline_record(self.txn)
        self.committed = committed_record(self.txn, self.identity)

    def test_accepts_exact_ordered_second_frame_terminal_receipt_and_window(self) -> None:
        frame, receipt = startup_marker_lines(self.txn, self.identity)
        events = observe.parse_startup_events([frame, receipt], self.txn, self.identity)
        self.assertEqual([event["kind"] for event in events], ["frame", "receipt"])
        trace = [
            {"kind": "frame", "elapsed": 1.0},
            {"kind": "frame-ack", "elapsed": 1.05, "record": self.baseline},
            {"kind": "window", "elapsed": 1.1},
            {"kind": "terminal", "elapsed": 1.2, "record": self.committed},
            {"kind": "receipt", "elapsed": 1.3},
        ]
        summary = observe.validate_startup_trace(
            trace, txn=self.txn, identity=self.identity, baseline=self.baseline
        )
        self.assertTrue(summary["second_frame_before_commit"])
        self.assertTrue(summary["receipt_after_checked_persistence"])

    def test_rejects_visible_unconfirmed_terminal_even_with_window(self) -> None:
        trace = [
            {"kind": "frame", "elapsed": 1.0},
            {"kind": "frame-ack", "elapsed": 1.05, "record": self.baseline},
            {"kind": "window", "elapsed": 1.1},
            {"kind": "terminal", "elapsed": 1.2, "record": self.committed},
        ]
        with self.assertRaises(observe.ObserveError):
            observe.validate_startup_trace(
                trace, txn=self.txn, identity=self.identity, baseline=self.baseline
            )

    def test_rejects_early_commit_even_with_eventual_window_and_late_receipt(self) -> None:
        trace = [
            {"kind": "terminal", "elapsed": 1.0, "record": self.committed},
            {"kind": "frame", "elapsed": 1.2},
            {"kind": "window", "elapsed": 1.3},
            {"kind": "receipt", "elapsed": 1.4},
        ]
        with self.assertRaises(observe.ObserveError):
            observe.validate_startup_trace(
                trace, txn=self.txn, identity=self.identity, baseline=self.baseline
            )

    def test_buffered_frame_does_not_authorize_a_pre_ack_commit(self) -> None:
        trace = [
            {"kind": "frame", "elapsed": 1.0},
            {"kind": "terminal", "elapsed": 1.1, "record": self.committed},
            {"kind": "receipt", "elapsed": 1.2},
            {"kind": "window", "elapsed": 1.3},
        ]
        with self.assertRaisesRegex(observe.ObserveError, "early commit.*frame gate"):
            observe.validate_startup_trace(
                trace, txn=self.txn, identity=self.identity, baseline=self.baseline
            )

        # Even after processing an acknowledgment, the earlier raw sample
        # cannot be timestamped again as a post-gate terminal.
        trace.insert(1, {"kind": "frame-ack", "elapsed": 1.15, "record": self.baseline})
        with self.assertRaisesRegex(observe.ObserveError, "early commit.*frame gate"):
            observe.validate_startup_trace(
                trace, txn=self.txn, identity=self.identity, baseline=self.baseline
            )

    def test_frame_ack_requires_fresh_exact_swapped_state(self) -> None:
        for record in (self.committed, {**self.baseline, "old_pid": 2}, None):
            with self.assertRaisesRegex(observe.ObserveError, "changed swapped record"):
                observe.validate_startup_trace(
                    [{"kind": "frame", "elapsed": 1.0},
                     {"kind": "frame-ack", "elapsed": 1.1, "record": record}],
                    txn=self.txn, identity=self.identity, baseline=self.baseline,
                )

    def test_rejects_receipt_before_checked_persistence_even_with_late_terminal(self) -> None:
        trace = [
            {"kind": "frame", "elapsed": 1.0},
            {"kind": "frame-ack", "elapsed": 1.05, "record": self.baseline},
            {"kind": "receipt", "elapsed": 1.1},
            {"kind": "terminal", "elapsed": 1.2, "record": self.committed},
            {"kind": "window", "elapsed": 1.3},
        ]
        with self.assertRaises(observe.ObserveError):
            observe.validate_startup_trace(
                trace, txn=self.txn, identity=self.identity, baseline=self.baseline
            )

    def test_rejects_duplicate_and_nonmonotonic_events(self) -> None:
        duplicate = [
            {"kind": "frame", "elapsed": 1.0},
            {"kind": "frame", "elapsed": 1.1},
            {"kind": "terminal", "elapsed": 1.2, "record": self.committed},
            {"kind": "receipt", "elapsed": 1.3},
            {"kind": "window", "elapsed": 1.4},
        ]
        with self.assertRaises(observe.ObserveError):
            observe.validate_startup_trace(
                duplicate, txn=self.txn, identity=self.identity, baseline=self.baseline
            )
        nonmonotonic = [
            {"kind": "frame", "elapsed": 2.0},
            {"kind": "frame-ack", "elapsed": 2.1, "record": self.baseline},
            {"kind": "terminal", "elapsed": 1.0, "record": self.committed},
            {"kind": "receipt", "elapsed": 3.0},
            {"kind": "window", "elapsed": 3.1},
        ]
        with self.assertRaises(observe.ObserveError):
            observe.validate_startup_trace(
                nonmonotonic, txn=self.txn, identity=self.identity, baseline=self.baseline
            )

    def test_rejects_wrong_process_txn_and_malformed_startup_markers(self) -> None:
        frame, receipt = startup_marker_lines(self.txn, self.identity)
        for lines in (
            [frame.replace(self.txn, "999-999"), receipt],
            [frame.replace(f"pid={self.identity[0]}", "9002"), receipt],
            [frame, receipt.replace(f"start_usec={self.identity[2]}", "1000000")],
            [f"{frame} extra", receipt],
            [contract.MARKER_STARTUP_FRAME, receipt],
        ):
            with self.assertRaises(observe.ObserveError):
                observe.parse_startup_events(lines, self.txn, self.identity)

    def test_startup_markers_clean_allows_only_bound_startup_events(self) -> None:
        frame, receipt = startup_marker_lines(self.txn, self.identity)
        self.assertTrue(observe.startup_markers_clean(observe.parse_markers([frame, receipt])))
        self.assertTrue(observe.startup_markers_clean(observe.parse_markers([frame])))
        for forbidden in (
            "ALLOTO_INPLACE_COMMITTED",
            "ALLOTO_UPDATE_WINDOW_READY",
            "ALLOTO_UPDATE_TEST_REFUSED stage=check reason=Guard",
            "ALLOTO_INPLACE_RECOVERY_REQUIRED reason=record",
        ):
            self.assertFalse(observe.startup_markers_clean(observe.parse_markers([forbidden])))


class OldExitEvidenceTests(unittest.TestCase):
    def test_swap_rendezvous_requires_exact_old_exit_event_and_reaped_launch(self) -> None:
        txn, old = "123-456", (7001, 100, 5)
        event = "ALLOTO_INPLACE_OLD_EXIT txn=123-456 pid=7001 start_sec=100 start_usec=5"
        self.assertTrue(observe.corroborate_old_exit([event], txn, old, 0, False)["helper_note_exit"])
        for lines, code, alive in (
            ([], 0, False), ([event, event], 0, False), ([event], None, True),
            ([event], 0, True), ([event], -9, False), ([event.replace("usec=5", "usec=6")], 0, False),
        ):
            with self.assertRaisesRegex(observe.ObserveError, "exact old app's successful exit"):
                observe.corroborate_old_exit(lines, txn, old, code, alive)


class HelperReapEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.txn = "123-456"
        self.helper_key = (7002, 200, 6)
        self.parent_key = (7003, 150, 6)
        self.command_identity = {
            "dev": 55,
            "ino": 66,
            "sha256": hashlib.sha256(b"SIGKILL\n").hexdigest(),
        }

    def validate(self, evidence: object) -> dict:
        return observe.validate_helper_reap_evidence(
            evidence,
            txn=self.txn,
            helper_key=self.helper_key,
            parent_key=self.parent_key,
            command_identity=self.command_identity,
        )

    def test_accepts_exact_direct_parent_sigkill_wait_status_within_own_deadline(self) -> None:
        summary = self.validate(valid_reap_evidence(self.txn, self.helper_key, self.parent_key))
        self.assertEqual(summary["termsig"], 9)
        self.assertEqual(summary["command_to_reap_ms"], 25)
        self.assertEqual(summary["deadline_ms"], 10000)

    def test_rejects_disappearance_exit_137_and_non_sigkill_statuses(self) -> None:
        base = valid_reap_evidence(self.txn, self.helper_key, self.parent_key)
        self.validate(base)
        mutations = [
            {"reaped": False, "signaled": False, "termsig": None},
            {"signaled": False, "exited": True, "exit_code": 137, "termsig": None},
            {"exited": True, "exit_code": 137},
            {"signaled": True, "termsig": 15, "exited": False},
            {"termsig": None},
            {"waitpid_error": 10},
            {"exit_code": 0},
        ]
        for mutation in mutations:
            with self.assertRaises(observe.ObserveError):
                self.validate({**base, **mutation})
        missing = dict(base)
        del missing["signaled"]
        with self.assertRaises(observe.ObserveError):
            self.validate(missing)
        with self.assertRaises(observe.ObserveError):
            self.validate({**base, "extra": True})

    def test_rejects_missing_or_overdeadline_command_and_wrong_identities(self) -> None:
        base = valid_reap_evidence(self.txn, self.helper_key, self.parent_key)
        mutations = [
            {"command_published_before_reap": False},
            {"command_dev": 56},
            {"command_ino": 67},
            {"command_sha256": "0" * 64},
            {"deadline_ms": 20000},
            {"command_to_reap_ms": 10001},
            {"command_to_reap_ms": -1},
            {"command_to_reap_ms": 0},
            {"within_deadline": False},
            {"parent_pid": 7001},
            {"parent_start_sec": 101},
            {"helper_pid": 7003},
            {"helper_start_usec": 7},
            {"txn": "999-999"},
            {"schema": "other/v1"},
        ]
        for mutation in mutations:
            with self.assertRaises(observe.ObserveError):
                self.validate({**base, **mutation})
        # A disappearance record (the old non-parent shape) is never accepted.
        with self.assertRaises(observe.ObserveError):
            self.validate({"identity": {"pid": 7002}, "confirmed_elapsed": 1.0})


if __name__ == "__main__":
    unittest.main()
