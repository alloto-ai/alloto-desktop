"""Unit tests for the disposable credentials reauthorization trial helpers.

These tests do not touch a keychain, a GUI, or the network. They cover the pure
selection and coordinate logic and the disposable-environment guard.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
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


class PromptSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_module()

    def test_selects_security_agent_not_the_terminal(self) -> None:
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
            },
            {"owner": "Control Center", "name": "Item-0", "width": 100, "height": 100},
        ]
        selected = self.module.select_prompt_window(records)
        self.assertIsNotNone(selected)
        self.assertEqual(selected["owner"], "SecurityAgent")
        self.assertEqual(selected["pid"], 768)

    def test_rejects_missing_or_non_list_records(self) -> None:
        self.assertIsNone(self.module.select_prompt_window(None))
        self.assertIsNone(self.module.select_prompt_window({"owner": "SecurityAgent"}))
        self.assertIsNone(
            self.module.select_prompt_window([{"owner": "Terminal", "name": "zsh"}])
        )

    def test_allow_matches_only_the_exact_button(self) -> None:
        entries = [
            {"text": "Always Allow", "x": 106, "y": 147, "width": 82, "height": 16},
            {"text": "Deny", "x": 268, "y": 148, "width": 32, "height": 14},
            {"text": "Allow", "x": 358, "y": 148, "width": 34, "height": 12},
        ]
        allow = self.module.exact_text(entries, "Allow")
        self.assertIsNotNone(allow)
        self.assertEqual(allow["x"], 358)
        self.assertIsNone(self.module.exact_text(entries, "Allow "))

    def test_window_point_maps_to_global_screen_point(self) -> None:
        window = {"x": 503, "y": 182, "width": 434, "height": 186}
        pixels = {"width": 434, "height": 186}
        allow = {"x": 358, "y": 148, "width": 34, "height": 12}
        self.assertEqual(
            self.module.map_prompt_point(allow, window, pixels),
            (878.0, 336.0),
        )

    def test_retina_scale_maps_the_same_point(self) -> None:
        window = {"x": 503, "y": 182, "width": 434, "height": 186}
        pixels = {"width": 868, "height": 372}
        allow = {"x": 716, "y": 296, "width": 68, "height": 24}
        self.assertEqual(
            self.module.map_prompt_point(allow, window, pixels),
            (878.0, 336.0),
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

    def test_accepts_an_explicit_disposable_vm(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "ALLOTO_NATIVE_CREDENTIAL_TEST": "1",
                "ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM": "1",
            },
            clear=True,
        ):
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

    def test_accepts_an_explicit_disposable_vm(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "ALLOTO_NATIVE_CREDENTIAL_TEST": "1",
                "ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM": "1",
            },
            clear=True,
        ):
            self.module.opted_in()


if __name__ == "__main__":
    unittest.main()
