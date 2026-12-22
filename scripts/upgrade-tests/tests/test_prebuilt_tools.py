"""Offline tests for the build-side prebuilt-tool handoff.

Nothing here starts cargo, xcrun, swiftc, or a product artifact. Commands are
constructed only; manifest tests use temporary executable fixtures.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "upgrade-tests" / "macos-overlay"))

import prebuilt_tools  # noqa: E402


def make_directory(case: unittest.TestCase) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="alloto-prebuilt-tools-"))
    case.addCleanup(shutil.rmtree, directory, True)
    return directory


def executable(directory: Path, name: str, payload: bytes = b"#!/bin/sh\nexit 0\n") -> Path:
    path = directory / name
    path.write_bytes(payload)
    os.chmod(path, 0o755)
    return path


class PlanTests(unittest.TestCase):
    def test_the_plan_exposes_the_exact_swiftc_files_and_arguments(self) -> None:
        plan = prebuilt_tools.build_plan("arm64", "bin")
        self.assertEqual(plan["schema"], prebuilt_tools.SCHEMA)
        self.assertEqual(plan["arch"], "arm64")
        self.assertEqual(plan["artifact"], "aarch64")
        commands = {entry["name"]: entry["command"] for entry in plan["swiftc"]}
        self.assertEqual(
            commands["window_id"],
            ["xcrun", "-sdk", "macosx", "swiftc", "-O", "-o", "bin/window-id",
             "scripts/release/macos-window-id.swift"],
        )
        self.assertEqual(
            commands["window_foreground"],
            ["xcrun", "-sdk", "macosx", "swiftc", "-O", "-o",
             "bin/window-foreground",
             "scripts/release/macos-window-foreground.swift"],
        )
        self.assertEqual(
            commands["ocr_helper"],
            ["xcrun", "-sdk", "macosx", "swiftc", "-O", "-o", "bin/ocr-text",
             "scripts/upgrade-tests/macos-overlay/macos-ocr-text.swift"],
        )

    def test_the_plan_names_the_cargo_no_run_and_runtime_cli(self) -> None:
        plan = prebuilt_tools.build_plan("x86_64", "bin")
        self.assertEqual(plan["artifact"], "x64")
        self.assertEqual(
            plan["rust"]["build"],
            ["cargo", "test", "--locked",
             "--manifest-path", "crates/alloto-updater/Cargo.toml",
             "--lib", "--no-run", "--message-format=json"],
        )
        self.assertEqual(
            plan["rust"]["runtime"],
            ["<selected-rust-test>", "--ignored", "--nocapture", "--exact",
             prebuilt_tools.RUST_TEST],
        )
        self.assertIn("--sealed-manifest", plan["runtime_cli"])
        self.assertIn("--prebuilt-tools", plan["runtime_cli"])

    def test_only_arm64_and_x86_64_are_native_choices(self) -> None:
        self.assertEqual(prebuilt_tools.normalize_arch("aarch64"), "arm64")
        for value in ("powerpc", "i386", "universal", ""):
            with self.subTest(value=value):
                with self.assertRaises(prebuilt_tools.ToolError):
                    prebuilt_tools.normalize_arch(value)


class SelectTests(unittest.TestCase):
    def test_exactly_one_lib_test_executable_is_selected(self) -> None:
        root = make_directory(self)
        path = executable(root, "alloto_updater-test")
        payload = "\n".join([
            json.dumps({"reason": "compiler-artifact", "executable": None,
                        "profile": {"test": False},
                        "target": {"kind": ["lib"], "name": "alloto_updater"}}),
            json.dumps({"reason": "compiler-artifact", "executable": str(root / "build-script"),
                        "profile": {"test": False},
                        "target": {"kind": ["custom-build"], "name": "build-script-build"}}),
            json.dumps({"reason": "compiler-artifact", "executable": str(path),
                        "profile": {"test": True},
                        "target": {"kind": ["lib"], "name": "alloto_updater"}}),
        ])
        self.assertEqual(prebuilt_tools.select_rust_test(payload), str(path))

    def test_missing_ambiguous_or_non_json_output_is_refused(self) -> None:
        root = make_directory(self)
        first = executable(root, "one")
        second = executable(root, "two")
        records = [
            json.dumps({"reason": "compiler-artifact", "executable": str(one),
                        "profile": {"test": True},
                        "target": {"kind": ["lib"], "name": "alloto_updater"}})
            for one in (first, second)
        ]
        for payload in ("", "\n".join(records), "not json"):
            with self.subTest(payload=payload):
                with self.assertRaises(prebuilt_tools.ToolError):
                    prebuilt_tools.select_rust_test(payload)


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = make_directory(self)
        self.tools = {
            "rust_test": executable(self.directory, "rust-test", b"rust-test\n"),
            "window_id": executable(self.directory, "window-id", b"window-id\n"),
            "window_foreground": executable(
                self.directory, "window-foreground", b"window-foreground\n"),
            "ocr_helper": executable(self.directory, "ocr-text", b"ocr-text\n"),
        }
        self.output = self.directory / "prebuilt-tools.json"

    def write(self, **overrides) -> dict:
        values = dict(self.tools)
        values.update(overrides)
        return prebuilt_tools.write_manifest(
            arch="arm64",
            rust_test=values["rust_test"],
            window_id=values["window_id"],
            window_foreground=values["window_foreground"],
            ocr_helper=values["ocr_helper"],
            output=self.output,
        )

    def test_the_handoff_records_paths_digests_and_bytes_privately(self) -> None:
        document = self.write()
        self.assertEqual(document["schema"], prebuilt_tools.SCHEMA)
        self.assertEqual(document["arch"], "arm64")
        self.assertEqual(
            set(document),
            {"schema", "kind", "arch", *prebuilt_tools.TOOL_NAMES},
        )
        loaded = prebuilt_tools.load_manifest(self.output)
        self.assertEqual(loaded["manifest_sha256"], prebuilt_tools.hashlib.sha256(
            self.output.read_bytes()).hexdigest())
        for name, record in document.items():
            if name in prebuilt_tools.TOOL_NAMES:
                self.assertEqual(
                    loaded[name],
                    {"path": record["path"], "sha256": record["sha256"],
                     "bytes": record["bytes"]},
                )
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode) & 0o777, 0o600)

    def test_a_missing_non_executable_or_symlinked_tool_is_refused(self) -> None:
        missing = self.directory / "missing"
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write(window_id=missing)
        non_executable = self.directory / "plain"
        non_executable.write_bytes(b"plain")
        os.chmod(non_executable, 0o644)
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write(window_id=non_executable)
        link = self.directory / "link"
        link.symlink_to(self.tools["window_id"])
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write(ocr_helper=link)
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write(ocr_helper=self.tools["window_foreground"])

    def test_an_existing_or_malformed_handoff_is_refused(self) -> None:
        self.write()
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write()
        document = json.loads(self.output.read_text(encoding="utf-8"))
        for mutation in (
            lambda value: value.update(extra=True),
            lambda value: value.update(arch="universal"),
            lambda value: value["window_id"].update(sha256="A" * 64),
            lambda value: value["rust_test"].pop("bytes"),
        ):
            with self.subTest(mutation=mutation):
                changed = json.loads(json.dumps(document))
                mutation(changed)
                self.output.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaises(prebuilt_tools.ToolError):
                    prebuilt_tools.load_manifest(self.output)


if __name__ == "__main__":
    unittest.main()
