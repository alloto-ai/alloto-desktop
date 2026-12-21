"""Unit tests for the disposable credentials reauthorization trial helpers.

These tests do not touch a keychain, a GUI, or the network. They cover the pure
selection, guard, keychain-pin, prompt-verdict and pass-gate logic and the
disposable-environment guard.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
MODULE_PATH = HERE / "credentials_native_reauth.py"
WINDOW_MODULE_PATH = HERE / "credentials_ordinary_window_probe.py"


def load_module(path: Path = MODULE_PATH, name: str = "credentials_native_reauth"):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPOSABLE_ENV = {
    "ALLOTO_NATIVE_CREDENTIAL_TEST": "1",
    "ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM": "1",
}


class PromptSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module()

    def test_selects_one_exact_security_agent_window(self) -> None:
        records = [
            {"owner": "Terminal", "name": "admin — zsh", "width": 1080, "height": 700},
            {
                "owner": "SecurityAgent",
                "name": "",
                "width": 434,
                "height": 186,
                "x": 503,
                "y": 182,
                "pid": 768,
                "number": 42,
            },
            {"owner": "Control Center", "name": "Item-0", "width": 100, "height": 100},
        ]
        selected = self.module.select_prompt_window(records)
        self.assertIsNotNone(selected)
        self.assertEqual(selected["owner"], "SecurityAgent")
        self.assertEqual(selected["pid"], 768)

    def test_rejects_lookalike_owner_and_non_lists(self) -> None:
        self.assertIsNone(self.module.select_prompt_window(None))
        self.assertIsNone(self.module.select_prompt_window({"owner": "SecurityAgent"}))
        self.assertIsNone(
            self.module.select_prompt_window(
                [{"owner": "SecurityAgentUI", "name": "wants to use", "number": 1}]
            )
        )
        self.assertIsNone(
            self.module.select_prompt_window([{"owner": "Terminal", "name": "zsh"}])
        )

    def test_rejects_two_security_agent_dialogs(self) -> None:
        records = [
            {"owner": "SecurityAgent", "number": 1, "pid": 10},
            {"owner": "SecurityAgent", "number": 2, "pid": 11},
        ]
        self.assertIsNone(self.module.select_prompt_window(records))


class PromptVerdictTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module()

    def verdict(self, **overrides: object) -> object:
        payload = {
            "status": "ok",
            "bundle": "com.apple.SecurityAgent",
            "item": "ai.alloto.desktop",
            "secure_field": True,
            "allow_button": True,
        }
        payload.update(overrides)
        return payload

    def test_accepts_only_the_verified_trial_dialog(self) -> None:
        self.assertTrue(self.module.prompt_verdict(self.verdict()))
        self.assertFalse(self.module.prompt_verdict(None))
        self.assertFalse(self.module.prompt_verdict(self.verdict(item="ai.alloto.other")))
        self.assertFalse(self.module.prompt_verdict(self.verdict(bundle="com.example.Other")))
        self.assertFalse(self.module.prompt_verdict(self.verdict(secure_field=False)))
        self.assertFalse(self.module.prompt_verdict(self.verdict(allow_button=False)))
        self.assertFalse(self.module.prompt_verdict(self.verdict(status="dialog-not-found")))


class ReauthorizationGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module()

    def passed(self, **overrides: object) -> bool:
        values = {
            "observe_only": False,
            "prompt_verified": True,
            "authorization_performed": True,
            "exit_code": 0,
            "stdout": ["MATCH"],
        }
        values.update(overrides)
        return self.module.reauthorization_passed(**values)

    def test_requires_the_intended_prompt(self) -> None:
        self.assertTrue(self.passed())
        self.assertFalse(self.passed(prompt_verified=False))

    def test_requires_explicit_authorization(self) -> None:
        self.assertFalse(self.passed(authorization_performed=False))

    def test_match_alone_never_passes(self) -> None:
        self.assertFalse(
            self.passed(prompt_verified=False, authorization_performed=False)
        )
        self.assertFalse(self.passed(exit_code=10))
        self.assertFalse(self.passed(stdout=["MATCH", "extra"]))
        self.assertFalse(self.passed(observe_only=True))


class KeychainPinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module()

    def test_accepts_only_the_private_trial_keychain(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            keychain = work / "reauth.keychain-db"
            keychain.write_bytes(b"")
            self.assertTrue(
                self.module.keychain_confirmed(f'"{keychain}"\n', keychain, work)
            )

    def test_rejects_any_other_default(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            keychain = work / "reauth.keychain-db"
            keychain.write_bytes(b"")
            other = work / "other.keychain-db"
            other.write_bytes(b"")
            outside = Path(directory).parent / "login.keychain-db"
            self.assertFalse(self.module.keychain_confirmed('""', keychain, work))
            self.assertFalse(self.module.keychain_confirmed(str(other), keychain, work))
            self.assertFalse(
                self.module.keychain_confirmed(str(outside), keychain, work)
            )

    def test_rejects_a_missing_or_symlinked_keychain(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            missing = work / "reauth.keychain-db"
            self.assertFalse(
                self.module.keychain_confirmed(str(missing), missing, work)
            )
            target = work / "target.keychain-db"
            target.write_bytes(b"")
            link = work / "reauth.keychain-db"
            link.symlink_to(target)
            self.assertFalse(self.module.keychain_confirmed(str(link), link, work))

    def test_rejects_a_keychain_outside_the_trial_work_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / "work"
            work.mkdir()
            keychain = Path(directory) / "reauth.keychain-db"
            keychain.write_bytes(b"")
            self.assertFalse(
                self.module.keychain_confirmed(str(keychain), keychain, work)
            )


class DisposableGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module()

    def test_refuses_without_the_explicit_opt_in(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()

    def test_refuses_on_a_non_disposable_host(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"ALLOTO_NATIVE_CREDENTIAL_TEST": "1"},
            clear=True,
        ), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()

    def test_accepts_positive_virtual_guest_evidence(self) -> None:
        with mock.patch.dict(os.environ, DISPOSABLE_ENV, clear=True), mock.patch.object(
            self.module.sys, "platform", "darwin"
        ), mock.patch.object(
            self.module,
            "sysctl_value",
            side_effect=lambda name: "1" if name == "kern.hv_vmm_present" else "VirtualMac2,1",
        ):
            proof = self.module.opted_in()
        self.assertEqual(proof["hv_vmm_present"], "1")
        self.assertEqual(proof["hw_model"], "VirtualMac2,1")

    def test_environment_variables_alone_do_not_pass_on_a_host_mac(self) -> None:
        with mock.patch.dict(os.environ, DISPOSABLE_ENV, clear=True), mock.patch.object(
            self.module.sys, "platform", "darwin"
        ), mock.patch.object(
            self.module,
            "sysctl_value",
            side_effect=lambda name: "0" if name == "kern.hv_vmm_present" else "MacBookPro18,3",
        ), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()

    def test_refuses_a_non_virtual_hardware_model(self) -> None:
        with mock.patch.dict(os.environ, DISPOSABLE_ENV, clear=True), mock.patch.object(
            self.module.sys, "platform", "darwin"
        ), mock.patch.object(
            self.module,
            "sysctl_value",
            side_effect=lambda name: "1" if name == "kern.hv_vmm_present" else "Mac14,12",
        ), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()


class OrdinaryWindowGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module(WINDOW_MODULE_PATH, "credentials_ordinary_window_probe")

    def test_refuses_without_the_explicit_opt_in(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()

    def test_refuses_on_a_non_disposable_host(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"ALLOTO_NATIVE_CREDENTIAL_TEST": "1"},
            clear=True,
        ), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()

    def test_accepts_positive_virtual_guest_evidence(self) -> None:
        with mock.patch.dict(os.environ, DISPOSABLE_ENV, clear=True), mock.patch.object(
            self.module.sys, "platform", "darwin"
        ), mock.patch.object(
            self.module,
            "sysctl_value",
            side_effect=lambda name: "1" if name == "kern.hv_vmm_present" else "VirtualMac2,1",
        ):
            proof = self.module.opted_in()
        self.assertEqual(proof["hv_vmm_present"], "1")

    def test_environment_variables_alone_do_not_pass_on_a_host_mac(self) -> None:
        with mock.patch.dict(os.environ, DISPOSABLE_ENV, clear=True), mock.patch.object(
            self.module.sys, "platform", "darwin"
        ), mock.patch.object(
            self.module,
            "sysctl_value",
            side_effect=lambda name: "0" if name == "kern.hv_vmm_present" else "MacBookPro18,3",
        ), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.module.opted_in()


if __name__ == "__main__":
    unittest.main()
