"""Tests for the desktop install-layout contract checker.

Everything is offline and uses only committed files or temporary fixtures. The
checker itself never installs, launches, or downloads anything.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
CHECKER = REPO_ROOT / "scripts" / "release" / "upgrade" / "check-install-layout.py"
WINDOWS_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"


def load_checker():
    spec = importlib.util.spec_from_file_location("alloto_install_layout", CHECKER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_checker()


def committed_config() -> dict:
    return tomllib.loads(WINDOWS_CONFIG.read_text(encoding="utf-8"))


def upstream_fixture(root: Path, *, version: str = "0.11.8", drop: str | None = None) -> Path:
    (root / "src" / "package" / "nsis").mkdir(parents=True)
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "cargo-packager"\nversion = "{version}"\n', encoding="utf-8"
    )
    lines = [
        value for label, value in MODULE.REQUIRED_TEMPLATE_LINES.items() if label != drop
    ]
    lines.extend(
        [
            "; Delete app data",
            "{{#if appdata_paths}}",
            '      RmDir /r "{{unescape_dollar_sign this}}"',
            "{{/if}}",
        ]
    )
    (root / "src" / "package" / "nsis" / "installer.nsi").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    return root


class CommittedLayoutTests(unittest.TestCase):
    def test_committed_windows_config_keeps_the_documented_scope(self):
        self.assertEqual(MODULE.check_windows_config(committed_config()), [])
        root = MODULE.install_root(committed_config())
        self.assertEqual(str(root), r"%LOCALAPPDATA%\Alloto")

    def test_checker_passes_on_committed_config(self):
        completed = subprocess.run(
            [sys.executable, str(CHECKER)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("PASS  windows install scope: currentUser", completed.stdout)
        self.assertIn(r"%LOCALAPPDATA%\Alloto", completed.stdout)
        self.assertIn("nothing was installed", completed.stdout)

    def test_recommendation_is_outside_the_install_root(self):
        root = MODULE.install_root(committed_config())
        recommended = MODULE.Layout.parse(MODULE.RECOMMENDED_WINDOWS_DATA_ROOT, "recommended")
        self.assertFalse(recommended.is_strictly_inside(root))
        self.assertNotEqual(recommended, root)


class ConfigMutationTests(unittest.TestCase):
    def errors(self, mutate) -> list[str]:
        cfg = committed_config()
        mutate(cfg)
        return MODULE.check_windows_config(cfg)

    def test_per_machine_is_rejected(self):
        errors = self.errors(lambda cfg: cfg["nsis"].__setitem__("installMode", "perMachine"))
        self.assertTrue(any("currentUser" in error for error in errors))

    def test_custom_template_is_rejected(self):
        errors = self.errors(lambda cfg: cfg["nsis"].__setitem__("template", "custom.nsi"))
        self.assertTrue(any("template" in error for error in errors))

    def test_preinstall_section_is_rejected(self):
        errors = self.errors(lambda cfg: cfg["nsis"].__setitem__("preinstallSection", "Section X\nSectionEnd"))
        self.assertTrue(any("preinstallSection" in error for error in errors))

    def test_appdata_paths_are_rejected(self):
        errors = self.errors(
            lambda cfg: cfg["nsis"].__setitem__("appdataPaths", ["$LOCALAPPDATA/$PRODUCTNAME"])
        )
        self.assertTrue(any("appdataPaths" in error for error in errors))

    def test_windows_table_is_rejected(self):
        errors = self.errors(lambda cfg: cfg.__setitem__("windows", {"allowDowngrades": True}))
        self.assertTrue(any("[windows]" in error for error in errors))

    def test_wrong_formats_are_rejected(self):
        errors = self.errors(lambda cfg: cfg.__setitem__("formats", ["nsis", "wix"]))
        self.assertTrue(any("formats" in error for error in errors))

    def test_missing_nsis_table_is_rejected(self):
        errors = self.errors(lambda cfg: cfg.pop("nsis"))
        self.assertTrue(any("[nsis]" in error for error in errors))


class DataRootTests(unittest.TestCase):
    def setUp(self):
        self.root = MODULE.install_root(committed_config())

    def check(self, raw: str) -> list[str]:
        return MODULE.check_data_root(MODULE.Layout.parse(raw, "data"), self.root)

    def test_sibling_under_local_app_data_is_accepted(self):
        self.assertEqual(self.check(r"%LOCALAPPDATA%\AllotoData\desktop"), [])

    def test_roaming_profile_sibling_is_accepted(self):
        self.assertEqual(self.check(r"%APPDATA%\Alloto\desktop"), [])

    def test_install_root_itself_is_rejected(self):
        self.assertTrue(self.check(r"%LOCALAPPDATA%\Alloto"))

    def test_descendant_of_install_root_is_rejected(self):
        errors = self.check(r"%LOCALAPPDATA%\Alloto\desktop")
        self.assertTrue(any("inside the per-user install root" in error for error in errors))

    def test_case_insensitive_comparison(self):
        self.assertTrue(self.check(r"%localappdata%\ALLOTO\desktop"))

    def test_forward_slashes_are_normalized(self):
        self.assertTrue(self.check("%LOCALAPPDATA%/Alloto/desktop"))

    def test_unknown_root_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(r"C:\Alloto\data")

    def test_parent_component_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(r"%LOCALAPPDATA%\Alloto\..\AllotoData")

    def test_empty_component_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(r"%LOCALAPPDATA%\\Alloto")

    def test_cli_fails_on_install_root_overlap(self):
        completed = subprocess.run(
            [
                sys.executable,
                str(CHECKER),
                "--windows-data-root",
                r"%LOCALAPPDATA%\Alloto\desktop",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("inside the per-user install root", completed.stderr)


class UpstreamContractTests(unittest.TestCase):
    def test_required_layout_lines_are_present_in_the_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = upstream_fixture(Path(tmp) / "crate")
            self.assertEqual(MODULE.check_upstream(root, require_digest=False), [])

    def test_wrong_crate_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = upstream_fixture(Path(tmp) / "crate", version="0.11.7")
            errors = MODULE.check_upstream(root, require_digest=False)
            self.assertTrue(any("0.11.7" in error for error in errors))

    def test_missing_install_root_line_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            label = "per-user install root sits under %LOCALAPPDATA%"
            root = upstream_fixture(Path(tmp) / "crate", drop=label)
            errors = MODULE.check_upstream(root, require_digest=False)
            self.assertTrue(any("%LOCALAPPDATA%" in error for error in errors))

    def test_recursive_delete_outside_appdata_block_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = upstream_fixture(Path(tmp) / "crate")
            template = root / "src" / "package" / "nsis" / "installer.nsi"
            template.write_text(
                template.read_text(encoding="utf-8").replace(
                    "{{#if appdata_paths}}", 'RmDir /r "$INSTDIR"\n{{#if appdata_paths}}'
                ),
                encoding="utf-8",
            )
            errors = MODULE.check_upstream(root, require_digest=False)
            self.assertTrue(any("outside the opt-in appdata_paths block" in error for error in errors))

    def test_install_root_recursive_delete_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = upstream_fixture(Path(tmp) / "crate")
            template = root / "src" / "package" / "nsis" / "installer.nsi"
            template.write_text(
                template.read_text(encoding="utf-8").replace(
                    "{{#if appdata_paths}}", 'RMDir /r "$INSTDIR"\n{{#if appdata_paths}}'
                ),
                encoding="utf-8",
            )
            errors = MODULE.check_upstream(root, require_digest=False)
            self.assertTrue(any("recursively deletes" in error for error in errors))

    def test_digest_mismatch_is_rejected_when_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = upstream_fixture(Path(tmp) / "crate")
            errors = MODULE.check_upstream(root, require_digest=True)
            self.assertTrue(any("digest" in error for error in errors))

    def test_missing_template_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = upstream_fixture(Path(tmp) / "crate")
            (root / "src" / "package" / "nsis" / "installer.nsi").unlink()
            errors = MODULE.check_upstream(root, require_digest=False)
            self.assertTrue(any("cannot read" in error for error in errors))


if __name__ == "__main__":
    unittest.main()