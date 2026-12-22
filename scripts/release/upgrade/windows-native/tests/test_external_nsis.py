#!/usr/bin/env python3
"""Offline tests for the trial-only external-NSIS rebuild (fake compiler)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import external_nsis as external  # noqa: E402
import layout_contract as contract  # noqa: E402
from test_layout_contract import PLUGIN_DIGESTS  # noqa: E402

CONFIG = contract.load_config()
NAME = f"alloto-desktop_{CONFIG['version']}_x64-setup.exe"
RENDERED = (
    'Unicode true\r\n'
    '!define PRODUCTNAME "Alloto"\r\n'
    '!define OUTFILE "nsis-output.exe"\r\n'
    '!include "FileAssociation.nsh"\r\n'
    'OutFile "${OUTFILE}"\r\n'
)
CARGO_PACKAGER_BYTES = b"cargo-packager build"
REBUILT_BYTES = b"external makensis build"


def write_rendered(path: Path, text: str = RENDERED) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))


class FakeMakensis:
    """Stand-in for the selected external compiler; no subprocess."""

    def __init__(
        self,
        output: bytes | None = REBUILT_BYTES,
        version: str = "v3.10",
        probe_exit_code: int = 0,
    ) -> None:
        self.output = output
        self.version = version
        self.probe_exit_code = probe_exit_code
        self.calls: list[tuple[Path, str]] = []

    def probe(self) -> dict[str, object]:
        return {
            "path": contract.NSIS_IMAGE_MAKENSIS,
            "version": self.version,
            "probe_exit_code": self.probe_exit_code,
        }

    def compile(self, script: Path, plugin_dir: Path) -> None:
        self.calls.append((script, str(plugin_dir)))
        if self.output is not None:
            (script.parent / "nsis-output.exe").write_bytes(self.output)


class InertBackend:
    """A deterministic WindowsBackend stand-in; never reads env, home or shell folders."""

    def __init__(self, local_app_data: Path) -> None:
        self.local_app_data = local_app_data
        self.lookups: list[str | None] = []

    def resolve_known_folder(self, folder_id: str | None = None) -> str:
        self.lookups.append(folder_id)
        return str(self.local_app_data)


class Fixture:
    def __init__(self, root: Path) -> None:
        self.repo = root / "repo"
        (self.repo / "packaging" / "windows").mkdir(parents=True)
        shutil.copyfile(TESTS_DIR.parents[4] / "Cargo.toml", self.repo / "Cargo.toml")
        shutil.copyfile(
            TESTS_DIR.parents[4] / "packaging" / "windows" / "Packager.toml",
            self.repo / "packaging" / "windows" / "Packager.toml",
        )
        self.attempt = self.repo / "target" / "packager" / "windows-abc"
        (self.attempt / "out").mkdir(parents=True)
        self.installer = self.attempt / "out" / NAME
        self.installer.write_bytes(CARGO_PACKAGER_BYTES)
        (self.attempt / "bin").mkdir()
        (self.attempt / "bin" / "alloto-desktop.exe").write_bytes(b"staged binary")
        intermediates = self.attempt / "out" / ".cargo-packager"
        self.rendered = intermediates / "nsis" / "x64" / "installer.nsi"
        self.evidence = intermediates / contract.EXTERNAL_BUILD_EVIDENCE_NAME
        write_rendered(self.rendered)
        self.local_app_data = root / "Local"
        for relative in PLUGIN_DIGESTS:
            plugin = self.local_app_data / ".cargo-packager" / relative
            plugin.parent.mkdir(parents=True, exist_ok=True)
            plugin.write_bytes(plugin.name.encode())


class RebuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="alloto-external-nsis-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.fixture = Fixture(self.root)
        self.compiler = FakeMakensis()
        self.backend = InertBackend(self.fixture.local_app_data)
        self.enterContext(patch.dict(os.environ, RUNNER_TEMP=str(self.root)))
        # Replace the whole backend; its constructor would derive a real home.
        self.enterContext(
            patch.object(external.trial, "WindowsBackend", return_value=self.backend)
        )
        # The evidence records native Windows paths; these fixtures are POSIX
        # temp directories, so compare path text without the Windows grammar.
        parse = patch.object(
            contract, "parse_windows_path", side_effect=lambda raw, label: Path(raw)
        )
        parse.start()
        self.addCleanup(parse.stop)
        same = patch.object(
            contract,
            "same_path",
            side_effect=lambda left, right: str(left).casefold() == str(right).casefold(),
        )
        same.start()
        self.addCleanup(same.stop)

    def rebuild(self) -> dict:
        return external.rebuild(
            self.fixture.repo,
            "windows-x64",
            self.compiler,
        )

    def run_entry(self, fixture: Fixture, runner_temp: str | None, expected: int) -> None:
        env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
        if runner_temp is not None:
            env["RUNNER_TEMP"] = runner_temp
        backend = InertBackend(fixture.local_app_data)
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(external, "REPO_ROOT", fixture.repo),
            patch.object(external.trial, "is_windows_host", return_value=True),
            patch.object(
                external.trial, "WindowsBackend", return_value=backend
            ) as backend_factory,
            patch.object(external, "Makensis", return_value=self.compiler) as compiler,
        ):
            self.assertEqual(external.main(["--target", "windows-x64"]), expected)
        if expected:
            backend_factory.assert_not_called()
            self.assertEqual(backend.lookups, [])
            compiler.assert_not_called()
            self.assertEqual(self.compiler.calls, [])
        else:
            backend_factory.assert_called_once_with()
            self.assertEqual(backend.lookups, [None])

    def assert_no_rebuild(self, fixture: Fixture) -> None:
        self.assertEqual(fixture.installer.read_bytes(), CARGO_PACKAGER_BYTES)
        self.assertFalse((fixture.rendered.parent / "nsis-output.exe").exists())
        self.assertFalse((fixture.rendered.parent / contract.CARGO_PACKAGER_BUILT_DIR).exists())
        self.assertFalse(os.path.lexists(fixture.evidence))

    def test_entry_refuses_invalid_runner_temp_before_account_lookup_or_rebuild(self) -> None:
        separate = self.root / "separate"
        separate.mkdir()
        for case, runner_temp in (
            ("missing-variable", None),
            ("missing-directory", str(self.root / "absent")),
            ("file", str(self.fixture.installer)),
            ("relative", "."),
            ("outside-scratch", str(separate)),
        ):
            with self.subTest(case=case):
                fixture = Fixture(self.root / case)
                self.run_entry(fixture, runner_temp, expected=1)
                self.assert_no_rebuild(fixture)

    @unittest.skipIf(sys.platform == "win32", "symlink fixtures require Windows privileges")
    def test_entry_refuses_redirected_staging_before_account_lookup_or_rebuild(self) -> None:
        scratch = self.root / "runner"
        for name in ("out", "bin"):
            with self.subTest(name=name):
                fixture = Fixture(scratch / name)
                staged = fixture.attempt / name
                outside = staged.rename(self.root / name)
                staged.symlink_to(outside, target_is_directory=True)
                self.run_entry(fixture, str(scratch), expected=1)
                self.assert_no_rebuild(fixture)

    @unittest.skipIf(sys.platform == "win32", "symlink fixtures require Windows privileges")
    def test_entry_refuses_redirected_evidence_before_account_lookup_or_rebuild(self) -> None:
        destination = self.root / "sentinel.json"
        destination.write_text("keep")
        self.fixture.evidence.symlink_to(destination)
        self.run_entry(self.fixture, str(self.root), expected=1)
        self.assertEqual(self.fixture.installer.read_bytes(), CARGO_PACKAGER_BYTES)
        self.assertEqual(destination.read_text(), "keep")
        self.assertTrue(self.fixture.evidence.is_symlink())

    def test_entry_rebuilds_from_the_trial_checkout_under_runner_temp(self) -> None:
        self.run_entry(self.fixture, str(self.root), expected=0)
        self.assertEqual(self.fixture.installer.read_bytes(), REBUILT_BYTES)
        self.assertEqual(len(self.compiler.calls), 1)

    def test_entry_rebuilds_without_reading_the_real_home_directory(self) -> None:
        # The cleared environment in run_entry models the hosted lane; without
        # USERPROFILE Windows cannot derive a home directory at all.
        with patch.object(
            Path,
            "home",
            side_effect=RuntimeError("Could not determine home directory."),
        ):
            self.run_entry(self.fixture, str(self.root), expected=0)
        self.assertEqual(self.fixture.installer.read_bytes(), REBUILT_BYTES)
        self.assertEqual(len(self.compiler.calls), 1)

    def test_rebuild_records_the_external_compiler_and_quarantines_the_other_build(self) -> None:
        evidence = self.rebuild()
        self.assertEqual(evidence["schema"], contract.NSIS_EXTERNAL_BUILD_SCHEMA)
        self.assertEqual(evidence["mode"], contract.EXTERNAL_NSIS_MODE)
        self.assertEqual(evidence["compiler"]["version"], "v3.10")
        self.assertIs(evidence["compiler"]["fallback_to_cargo_packager_toolchain"], False)
        self.assertEqual(evidence["plugin_search"]["mechanism"], "!addplugindir")
        self.assertEqual(evidence["plugin_search"]["sha256"], PLUGIN_DIGESTS)
        self.assertEqual(
            evidence["rendered_template"]["sha256"],
            hashlib.sha256(self.fixture.rendered.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            self.fixture.installer.read_bytes(),
            REBUILT_BYTES,
        )
        quarantined = (
            self.fixture.rendered.parent / contract.CARGO_PACKAGER_BUILT_DIR / NAME
        )
        self.assertEqual(quarantined.read_bytes(), CARGO_PACKAGER_BYTES)
        self.assertEqual(
            evidence["cargo_packager_built"]["sha256"],
            hashlib.sha256(CARGO_PACKAGER_BYTES).hexdigest(),
        )
        self.assertEqual(
            evidence["cargo_packager_built"]["quarantined_path"], str(quarantined)
        )
        self.assertEqual(
            evidence["rebuilt"]["sha256"], hashlib.sha256(REBUILT_BYTES).hexdigest()
        )
        self.assertEqual(len(self.compiler.calls), 1)
        self.assertEqual(contract.external_build_errors(evidence, NAME), [])
        written = json.loads(self.fixture.evidence.read_text(encoding="utf-8"))
        self.assertEqual(written["rebuilt"]["sha256"], evidence["rebuilt"]["sha256"])

    def test_refuses_an_unknown_compiler_version(self) -> None:
        self.compiler.version = "v4.2"
        with self.assertRaisesRegex(external.BuildRefused, "makensis version"):
            self.rebuild()
        self.assertEqual(self.fixture.installer.read_bytes(), CARGO_PACKAGER_BYTES)

    def test_refuses_when_the_compiler_produced_no_output(self) -> None:
        self.compiler.output = None
        with self.assertRaisesRegex(external.BuildRefused, "no compiler output"):
            self.rebuild()
        self.assertEqual(self.fixture.installer.read_bytes(), CARGO_PACKAGER_BYTES)

    def test_refuses_identical_bytes_from_the_external_compiler(self) -> None:
        self.compiler.output = CARGO_PACKAGER_BYTES
        with self.assertRaisesRegex(external.BuildRefused, "identical"):
            self.rebuild()

    def test_refuses_missing_rendered_template(self) -> None:
        self.fixture.rendered.unlink()
        with self.assertRaisesRegex(external.BuildRefused, "rendered installer.nsi"):
            self.rebuild()

    def test_refuses_a_rendered_template_that_still_has_template_markers(self) -> None:
        write_rendered(self.fixture.rendered, RENDERED + "!define VERSION \"{{version}}\"\r\n")
        with self.assertRaisesRegex(external.BuildRefused, "template markers"):
            self.rebuild()

    def test_refuses_rendered_bytes_that_are_not_utf16_with_bom(self) -> None:
        self.fixture.rendered.write_text(RENDERED, encoding="utf-8")
        with self.assertRaisesRegex(external.BuildRefused, "UTF-16LE"):
            self.rebuild()

    def test_refuses_a_rendered_template_for_another_product(self) -> None:
        write_rendered(
            self.fixture.rendered,
            RENDERED.replace('"Alloto"', '"Other"'),
        )
        with self.assertRaisesRegex(external.BuildRefused, "PRODUCTNAME"):
            self.rebuild()

    def test_refuses_a_missing_plugin(self) -> None:
        (
            self.fixture.local_app_data
            / ".cargo-packager"
            / "NSIS/Plugins/x86-unicode/ApplicationID.dll"
        ).unlink()
        with self.assertRaisesRegex(external.BuildRefused, "plugin"):
            self.rebuild()

    def test_refuses_a_preexisting_compiler_output(self) -> None:
        (self.fixture.rendered.parent / "nsis-output.exe").write_bytes(b"stale")
        with self.assertRaisesRegex(external.BuildRefused, "refusing to overwrite"):
            self.rebuild()

    def test_refuses_an_unknown_attempt_layout(self) -> None:
        shutil.rmtree(self.fixture.attempt)
        with self.assertRaisesRegex(external.BuildRefused, "packaging attempt"):
            self.rebuild()

    def test_rendered_out_file_must_be_a_plain_name(self) -> None:
        for text, needle in (
            ('!define OUTFILE "nsis-output.exe"', "nsis-output.exe"),
            ('!define OUTFILE "../escape.exe"', "plain"),
            ('!define OUTFILE ""', "plain"),
        ):
            with self.subTest(text=text):
                if "plain" in needle:
                    with self.assertRaisesRegex(external.BuildRefused, "plain"):
                        external.rendered_out_file(text)
                else:
                    self.assertEqual(external.rendered_out_file(text), needle)


class CompilerArgumentTests(unittest.TestCase):
    def test_addplugindir_points_at_the_separate_plugin_directory(self) -> None:
        script = Path("C:/repo/out/.cargo-packager/nsis/x64/installer.nsi")
        arguments = external.compiler_arguments(
            script, r"C:\Users\x\AppData\Local\.cargo-packager\NSIS\Plugins\x86-unicode"
        )
        self.assertEqual(
            arguments,
            [
                '/X!addplugindir /x86-unicode '
                r'"C:\Users\x\AppData\Local\.cargo-packager\NSIS\Plugins\x86-unicode"',
                "installer.nsi",
            ],
        )

    def test_compiler_runs_in_the_intermediates_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "installer.nsi"
            script.write_bytes(b"\xff\xfe")
            compiler = external.Makensis(contract.NSIS_IMAGE_MAKENSIS)
            with patch.object(external.subprocess, "run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = "ok"
                run.return_value.stderr = ""
                compiler.compile(script, Path(r"C:\plugins"))
            arguments, keywords = run.call_args
            self.assertEqual(keywords["cwd"], Path(directory))
            self.assertEqual(arguments[0][0], contract.NSIS_IMAGE_MAKENSIS)
            self.assertIn("!addplugindir", arguments[0][1])
            self.assertEqual(arguments[0][2], "installer.nsi")


if __name__ == "__main__":
    unittest.main()
