"""Inert tests: no Security framework, Keychain operation, GUI or network."""

from __future__ import annotations

import contextlib
import ctypes as c
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "credentials_native_reauth.py"
OPT_IN = {"ALLOTO_NATIVE_CREDENTIAL_TEST": "1"}


class TrialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.main = runpy.run_path(str(SCRIPT))["main"]
        self.module = self.main.__globals__
        self.argv = mock.patch.object(sys, "argv", [str(SCRIPT)])
        self.argv.start()
        self.addCleanup(self.argv.stop)

    def test_hosted_flags_without_tart_are_refused_before_scratch_creation(self) -> None:
        env = dict(OPT_IN, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                   ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM="1")
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            tempfile, "TemporaryDirectory", side_effect=AssertionError("created scratch")
        ):
            with self.assertRaisesRegex(SystemExit, "per-run Tart guard"):
                self.main()

    def test_virtual_mac_without_mounted_runner_volume_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shared = Path(tmp)
            guard = self.module["verify_disposable_tart_runner"].__globals__
            with mock.patch.dict(os.environ, dict(OPT_IN, TART_CI="1"), clear=True), \
                    mock.patch.object(sys, "platform", "darwin"), \
                    mock.patch.dict(guard, {
                        "platform": mock.Mock(machine=lambda: "arm64"),
                        "sysctl_value": lambda key: {"kern.hv_vmm_present": "1",
                                                     "hw.model": "VirtualMac2,1"}[key],
                        "SANDBOX_EXEC": mock.Mock(is_file=lambda: True),
                        "TART_SHARED": shared,
                    }), mock.patch.object(tempfile, "TemporaryDirectory",
                                          side_effect=AssertionError("created scratch")):
                with self.assertRaisesRegex(SystemExit, "per-run Tart guard"):
                    self.main()

    def test_runner_witness_must_name_this_source_tree(self) -> None:
        guard = mock.Mock(return_value={"source_root": "/unrelated/source"})
        with mock.patch.dict(os.environ, OPT_IN, clear=True), mock.patch.dict(
            self.module, {"verify_disposable_tart_runner": guard}
        ):
            with self.assertRaisesRegex(SystemExit, "source tree"):
                self.main()

    def test_fixture_success_does_not_pass_reauthorization_or_echo_runner_command(self) -> None:
        witness = {"source_root": str(HERE.parent.parent), "job": "20261221T201000-0123abcd",
                   "source_commit": "b" * 40, "task_command": ["do-not-echo"]}
        with mock.patch.dict(
            self.module, {"fixture": lambda _resources: witness}
        ), contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.main()
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["fixture_lifecycle"], "passed")
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["reauthorization"], "blocked")
        self.assertNotIn("do-not-echo", stdout.getvalue())

    def test_private_sandbox_only_adds_runtime_and_security_resource_reads(self) -> None:
        work = Path("/private/tmp/alloto-keychain-fixture-example")
        self.assertEqual(
            self.module["profile"](work, "/Applications/Example.app"),
            '''(version 1)
        (allow default)
        (deny network*)
        (deny file-read-data file-write*)
        (allow file-read-data file-write* (subpath "/private/tmp/alloto-keychain-fixture-example"))
        (allow file-read-data (subpath "/System/Library/Frameworks/Security.framework/Versions/A/Resources"))
        (allow file-read-data (subpath "/Applications/Example.app"))''')
        self.assertNotIn("Example.app", self.module["profile"](work))

    def test_rejects_an_item_belonging_to_a_different_handle(self) -> None:
        def copy_wrong_owner(_item, owner_out):
            c.cast(owner_out, c.POINTER(c.c_void_p))[0] = 123
            return 0

        with self.assertRaisesRegex(self.module["FixtureError"], "not in the pinned"):
            self.module["verify_owner"](copy_wrong_owner, lambda _ref: None,
                                        c.c_void_p(45), c.c_void_p(67))


if __name__ == "__main__":
    unittest.main()
