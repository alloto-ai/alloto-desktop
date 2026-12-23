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


if __name__ == "__main__":
    unittest.main()
