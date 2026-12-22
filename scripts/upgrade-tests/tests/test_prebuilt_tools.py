"""Offline tests for the build-side prebuilt-tool handoff.

Nothing here starts cargo, xcrun, swiftc, or a product artifact. Commands are
constructed only; manifest tests use temporary Mach-O layout fixtures.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import struct
import tempfile
import unittest
from pathlib import Path

import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "upgrade-tests" / "macos-overlay"))

import prebuilt_tools  # noqa: E402
from macho_fixture import ENTRY_OFFSET, macho_bytes  # noqa: E402

BUILD_SHA = "2" * 40


def make_directory(case: unittest.TestCase) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="alloto-prebuilt-tools-"))
    case.addCleanup(shutil.rmtree, directory, True)
    return directory


def executable(directory: Path, name: str, payload: bytes | None = None) -> Path:
    path = directory / name
    path.write_bytes(macho_bytes(tag=name.encode()) if payload is None else payload)
    os.chmod(path, 0o755)
    return path


def replaced(payload, offset, fmt, value):
    field = struct.pack(fmt, value)
    return payload[:offset] + field + payload[offset + len(field):]


class NativeExecutableTests(unittest.TestCase):
    def test_swift_arm64_and_rust_intel_linker_layouts_are_accepted(self):
        directory = make_directory(self)
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                path = executable(directory, arch, macho_bytes(arch))
                self.assertEqual(prebuilt_tools.require_native_executable(path, arch, arch), path)

    def test_malformed_load_commands_and_wrong_platform_are_refused(self):
        valid = macho_bytes()
        cases = {
            "header only": replaced(replaced(valid[:32], 16, "<I", 0), 20, "<I", 0),
            "truncated table": valid[:100],
            "ncmds undercounts": replaced(valid, 16, "<I", 7),
            "ncmds overcounts": replaced(valid, 16, "<I", 9),
            "zero cmdsize": replaced(valid, 36, "<I", 0),
            "misaligned cmdsize": replaced(valid, 36, "<I", 71),
            "segment section count": replaced(valid, 104 + 64, "<I", 3),
            "wrong cpu subtype": replaced(valid, 8, "<I", 2),
            "wrong platform": macho_bytes(change=lambda c: c.update(
                platform=replaced(c["platform"], 8, "<I", 2))),
            "bad build tool count": macho_bytes(change=lambda c: c.update(
                platform=replaced(c["platform"], 20, "<I", 2))),
            "bad dylinker path offset": macho_bytes(change=lambda c: c.update(
                dylinker=replaced(c["dylinker"], 8, "<I", 0))),
            "missing dylinker": macho_bytes(change=lambda c: c.pop("dylinker")),
            "truncated linkedit command": macho_bytes(change=lambda c: c.update(
                function_starts=struct.pack("<II", 0x26, 8))),
            "linkedit command points into header": macho_bytes(change=lambda c: c.update(
                function_starts=replaced(c["function_starts"], 8, "<I", 0))),
            "invalid required command": macho_bytes(change=lambda c: c.update(
                extra=struct.pack("<II", 0x8000FFFF, 8))),
        }
        self.assert_refused(cases)

    def test_main_must_be_unique_and_inside_file_backed_instructions(self):
        cases = {
            "no LC_MAIN": macho_bytes(change=lambda c: c.pop("main")),
            "duplicate LC_MAIN": macho_bytes(change=lambda c: c.update(again=c["main"])),
            "short LC_MAIN": macho_bytes(change=lambda c: c.update(
                main=struct.pack("<IIQ", 0x80000028, 16, ENTRY_OFFSET))),
            "header": self.with_entry(8),
            "misaligned arm64 entry": self.with_entry(ENTRY_OFFSET + 1),
            "Swift metadata": self.with_entry(ENTRY_OFFSET + 8),
            "executable segment padding": self.with_entry(0x1000),
            "non-executable LINKEDIT": self.with_entry(0x4000),
            "past EOF": self.with_entry(0x8000),
            "missing execute permission": macho_bytes(change=lambda c: c.update(
                text=replaced(c["text"], 60, "<I", 1))),
            "segment past EOF": macho_bytes(change=lambda c: c.update(
                text=replaced(c["text"], 48, "<Q", 0x8000))),
            "misaligned segment mapping": macho_bytes(change=lambda c: c.update(
                linkedit=replaced(c["linkedit"], 24, "<Q", 0x100004001))),
            "entry in zero-fill tail": macho_bytes(change=lambda c: c.update(
                text=replaced(c["text"], 48, "<Q", ENTRY_OFFSET))),
            "overlapping virtual segments": macho_bytes(change=lambda c: c.update(
                linkedit=replaced(c["linkedit"], 24, "<Q", 0x100000000))),
            "section not at mapped address": macho_bytes(change=lambda c: c.update(
                text=replaced(c["text"], 72 + 32, "<Q", 0x100000000))),
        }
        self.assert_refused(cases)

    @staticmethod
    def with_entry(offset):
        return macho_bytes(change=lambda c: c.update(main=replaced(c["main"], 8, "<Q", offset)))

    def assert_refused(self, cases):
        directory = make_directory(self)
        for label, payload in cases.items():
            with self.subTest(label=label):
                path = executable(directory, "helper", payload)
                with self.assertRaises(prebuilt_tools.ToolError):
                    prebuilt_tools.require_native_executable(path, "arm64", "helper")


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

    def test_the_plan_names_the_cargo_no_run_runtime_cli_and_fixed_names(self) -> None:
        plan = prebuilt_tools.build_plan("x86_64", "bin")
        self.assertEqual(plan["artifact"], "x64")
        self.assertEqual(
            plan["rust"]["build"],
            ["cargo", "test", "--locked",
             "--manifest-path", "crates/alloto-updater/Cargo.toml",
             "--lib", "--no-run", "--message-format=json"],
        )
        self.assertEqual(
            plan["rust"]["stage"],
            ["cp", "<selected-rust-test>", "bin/alloto-updater-lib-tests"],
        )
        self.assertEqual(
            plan["rust"]["runtime"],
            ["bin/alloto-updater-lib-tests", "--ignored", "--nocapture",
             "--exact", prebuilt_tools.RUST_TEST],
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
            name: executable(self.directory, file_name)
            for name, file_name in prebuilt_tools.TOOL_FILE_NAMES.items()
        }
        self.output = self.directory / "prebuilt-tools.json"

    def write(self, *, source_commit: str = BUILD_SHA, **overrides) -> dict:
        values = dict(self.tools)
        values.update(overrides)
        return prebuilt_tools.write_manifest(
            arch="arm64",
            source_commit=source_commit,
            rust_test=values["rust_test"],
            window_id=values["window_id"],
            window_foreground=values["window_foreground"],
            ocr_helper=values["ocr_helper"],
            output=self.output,
        )

    def test_the_handoff_uses_fixed_relative_names_build_sha_and_modes(self) -> None:
        document = self.write()
        self.assertEqual(document["schema"], prebuilt_tools.SCHEMA)
        self.assertEqual(document["arch"], "arm64")
        self.assertEqual(document["source_commit"], BUILD_SHA)
        self.assertEqual(
            set(document),
            {"schema", "kind", "arch", "source_commit", *prebuilt_tools.TOOL_NAMES},
        )
        for name, file_name in prebuilt_tools.TOOL_FILE_NAMES.items():
            record = document[name]
            self.assertEqual(
                set(record), {"file_name", "sha256", "bytes", "mode"}
            )
            self.assertEqual(record["file_name"], file_name)
            self.assertNotIn("/", record["file_name"])
            self.assertEqual(record["mode"], 0o755)
            self.assertEqual(record["bytes"], self.tools[name].stat().st_size)
            self.assertEqual(
                record["sha256"],
                hashlib.sha256(self.tools[name].read_bytes()).hexdigest(),
            )
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode) & 0o777, 0o600)

    def test_the_handoff_loads_after_relocation_from_the_original_bytes(self) -> None:
        self.write()
        relocated = make_directory(self) / "downloaded"
        shutil.copytree(self.directory, relocated)
        manifest = relocated / self.output.name
        loaded = prebuilt_tools.load_manifest(manifest)
        self.assertEqual(
            loaded["manifest_sha256"],
            hashlib.sha256(manifest.read_bytes()).hexdigest(),
        )
        self.assertEqual(loaded["source_commit"], BUILD_SHA)
        for name, file_name in prebuilt_tools.TOOL_FILE_NAMES.items():
            self.assertEqual(loaded[name]["file_name"], file_name)
            self.assertEqual(Path(loaded[name]["path"]).parent,
                             relocated.resolve())
            self.assertEqual(Path(loaded[name]["path"]).name, file_name)

    def test_relocation_keeps_the_recorded_mode_even_without_the_execute_bit(self) -> None:
        self.write()
        relocated = make_directory(self) / "downloaded"
        shutil.copytree(self.directory, relocated)
        for file_name in prebuilt_tools.TOOL_FILE_NAMES.values():
            os.chmod(relocated / file_name, 0o644)
        loaded = prebuilt_tools.load_manifest(relocated / self.output.name)
        for name in prebuilt_tools.TOOL_NAMES:
            self.assertEqual(loaded[name]["mode"], 0o755)
            self.assertEqual(
                stat.S_IMODE((relocated / loaded[name]["file_name"]).stat().st_mode),
                0o644,
            )

    def test_relocation_never_regenerates_trust_from_downloaded_contents(self) -> None:
        self.write()
        relocated = make_directory(self) / "downloaded"
        shutil.copytree(self.directory, relocated)
        manifest = relocated / self.output.name
        original_manifest = manifest.read_bytes()
        target = relocated / prebuilt_tools.TOOL_FILE_NAMES["window_id"]
        replacement = bytearray(target.read_bytes())
        replacement[40] ^= 0xFF
        target.write_bytes(bytes(replacement))
        os.chmod(target, 0o755)
        with self.assertRaises(prebuilt_tools.ToolError):
            prebuilt_tools.load_manifest(manifest)
        self.assertEqual(manifest.read_bytes(), original_manifest)

    def test_manifest_creation_refuses_a_helper_without_an_entry(self):
        self.tools["window_id"].write_bytes(macho_bytes(change=lambda c: c.pop("main")))
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write()
        self.assertFalse(self.output.exists())

    def test_manifest_load_requires_an_entry_even_with_matching_bytes(self):
        document = self.write()
        replacement = macho_bytes(change=lambda c: c.pop("main"))
        self.tools["window_id"].write_bytes(replacement)
        document["window_id"].update(bytes=len(replacement),
                                     sha256=hashlib.sha256(replacement).hexdigest())
        self.output.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(prebuilt_tools.ToolError):
            prebuilt_tools.load_manifest(self.output)

    def test_each_helper_must_be_a_thin_native_macho_executable(self) -> None:
        cases = {
            "script": b"#!/bin/sh\nexit 0\n",
            "fat": macho_bytes(fat=True),
            "wrong-arch": macho_bytes("x86_64"),
            "dylib": macho_bytes(filetype=6),
            "missing": None,
        }
        for label, payload in cases.items():
            with self.subTest(label=label):
                path = self.tools["rust_test"]
                if payload is None:
                    path.unlink()
                else:
                    path.write_bytes(payload)
                    os.chmod(path, 0o755)
                with self.assertRaises(prebuilt_tools.ToolError):
                    self.write()
                if payload is None:
                    self.tools["rust_test"] = executable(
                        self.directory,
                        prebuilt_tools.TOOL_FILE_NAMES["rust_test"],
                    )
                else:
                    self.tools["rust_test"] = executable(
                        self.directory,
                        prebuilt_tools.TOOL_FILE_NAMES["rust_test"],
                    )

    def test_the_build_commit_must_be_full_and_match_the_consumer(self) -> None:
        for value in ("abc", "A" * 40, ""):
            with self.subTest(value=value):
                with self.assertRaises(prebuilt_tools.ToolError):
                    self.write(source_commit=value)
        self.write()
        with self.assertRaises(prebuilt_tools.ToolError):
            prebuilt_tools.load_manifest(self.output, expected_commit="3" * 40)

    def test_tools_must_live_beside_the_manifest(self) -> None:
        elsewhere = make_directory(self)
        other = executable(elsewhere, prebuilt_tools.TOOL_FILE_NAMES["window_id"])
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write(window_id=other)

    def test_a_missing_non_executable_or_symlinked_tool_is_refused(self) -> None:
        missing = self.tools["window_id"]
        missing.unlink()
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write()
        self.tools["window_id"] = executable(
            self.directory, prebuilt_tools.TOOL_FILE_NAMES["window_id"]
        )

        plain = self.tools["window_id"]
        os.chmod(plain, 0o644)
        with self.assertRaises(prebuilt_tools.ToolError):
            self.write()
        os.chmod(plain, 0o755)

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
            lambda value: value.pop("source_commit"),
            lambda value: value["window_id"].update(sha256="A" * 64),
            lambda value: value["rust_test"].pop("bytes"),
            lambda value: value["ocr_helper"].update(file_name="../ocr-text"),
            lambda value: value["window_foreground"].update(mode=0o777),
        ):
            with self.subTest(mutation=mutation):
                changed = json.loads(json.dumps(document))
                mutation(changed)
                self.output.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaises(prebuilt_tools.ToolError):
                    prebuilt_tools.load_manifest(self.output)


if __name__ == "__main__":
    unittest.main()
