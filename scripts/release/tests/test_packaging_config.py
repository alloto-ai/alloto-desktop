"""Static tests for the D3 packaging prototype.

These tests never run cargo, cargo-packager, the app, or any network call. They
exercise the pinned-config contract and inspect the committed scripts/workflow
for the safety properties the slice promises.
"""

from __future__ import annotations

import copy
import importlib.util
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"
MAC_CONFIG = REPO_ROOT / "packaging" / "macos" / "Packager.toml"
WIN_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-packaging-prototype.yml"


def load_checker():
    spec = importlib.util.spec_from_file_location("alloto_packaging_checker", CHECKER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER_MODULE = load_checker()


def load(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def errors_for(module, check, cfg: dict) -> list[str]:
    result = module.Result()
    if check == "common":
        module.check_common("macos", copy.deepcopy(cfg), MAC_CONFIG.parent, "0.1.0", result)
    elif check == "macos":
        module.check_macos(copy.deepcopy(cfg), result)
    else:
        module.check_windows(copy.deepcopy(cfg), result)
    return result.errors


class CommittedConfigTests(unittest.TestCase):
    def test_checker_passes_on_committed_configs(self):
        completed = subprocess.run(
            [sys.executable, str(CHECKER)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("PASS", completed.stdout)

    def test_macos_config_contract(self):
        cfg = load(MAC_CONFIG)
        self.assertEqual(cfg["formats"], ["app", "dmg"])
        self.assertEqual(cfg["macos"]["minimumSystemVersion"], "12.0")
        self.assertEqual(cfg["productName"], "Alloto")
        self.assertEqual(cfg["identifier"], "ai.alloto.desktop")
        self.assertEqual(cfg["name"], "alloto-desktop")

    def test_windows_config_is_per_user_nsis(self):
        cfg = load(WIN_CONFIG)
        self.assertEqual(cfg["formats"], ["nsis"])
        self.assertEqual(cfg["nsis"]["installMode"], "currentUser")
        self.assertEqual(cfg["nsis"]["compression"], "lzma")
        self.assertEqual(cfg["name"], "alloto-desktop")

    def test_raw_configs_have_no_signing_or_hook_material(self):
        for path in (MAC_CONFIG, WIN_CONFIG):
            text = path.read_text(encoding="utf-8").lower()
            # Comments may say "no signing identity"; the parsed contract above
            # already rejects those keys. This only checks for literal key
            # material and secret-looking values.
            for marker in ("-----begin", "private key", "minisign secret"):
                self.assertNotIn(marker, text, f"{path} unexpectedly contains {marker}")


class MutationTests(unittest.TestCase):
    def test_version_must_match_workspace(self):
        cfg = load(MAC_CONFIG)
        cfg["version"] = "9.9.9"
        self.assertTrue(any("workspace.package.version" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_absolute_out_dir_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["outDir"] = "/tmp/anywhere"
        self.assertTrue(any("absolute path" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_out_dir_escaping_target_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["outDir"] = "../../../elsewhere"
        self.assertTrue(any("escapes target" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_out_dir_spelling_is_pinned(self):
        cfg = load(MAC_CONFIG)
        cfg["outDir"] = "../../target/./packager/macos"
        self.assertTrue(any("outDir must be exactly" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_binaries_dir_spelling_is_pinned(self):
        cfg = load(MAC_CONFIG)
        cfg["binariesDir"] = "../../target/./release"
        self.assertTrue(any("binariesDir must be exactly" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_unknown_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["surprise"] = True
        self.assertTrue(any("unknown" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_hook_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["beforePackagingCommand"] = "curl example.invalid"
        self.assertTrue(any("must not set" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_secret_marker_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["description"] = "-----BEGIN PRIVATE KEY-----"
        self.assertTrue(any("secret marker" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_macos_minimum_is_pinned(self):
        cfg = load(MAC_CONFIG)
        cfg["macos"]["minimumSystemVersion"] = "11.0"
        self.assertTrue(any("minimumSystemVersion" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_macos_formats_are_exact(self):
        cfg = load(MAC_CONFIG)
        cfg["formats"] = ["dmg"]
        self.assertTrue(any("formats must be exactly" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_windows_install_mode_is_per_user(self):
        cfg = load(WIN_CONFIG)
        cfg["nsis"]["installMode"] = "perMachine"
        self.assertTrue(any("currentUser" in e for e in errors_for(CHECKER_MODULE, "windows", cfg)))

    def test_name_must_be_explicit(self):
        cfg = load(MAC_CONFIG)
        del cfg["name"]
        self.assertTrue(any("name must be 'alloto-desktop'" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_extra_schema_valid_macos_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["macos"]["frameworks"] = []
        self.assertTrue(any("unexpected key 'frameworks'" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_extra_schema_valid_dmg_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["dmg"]["background"] = "background.png"
        self.assertTrue(any("unexpected key 'background'" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_extra_schema_valid_position_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["dmg"]["windowPosition"] = {"x": 0, "y": 0}
        self.assertTrue(any("unexpected key 'windowPosition'" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_extra_schema_valid_nsis_key_is_rejected(self):
        cfg = load(WIN_CONFIG)
        cfg["nsis"]["template"] = "installer.nsi"
        self.assertTrue(any("unexpected key 'template'" in e for e in errors_for(CHECKER_MODULE, "windows", cfg)))

    def test_target_triple_override_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["targetTriple"] = "x86_64-apple-darwin"
        self.assertTrue(any("must not set" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_extra_binary_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["binaries"][0]["args"] = ["--help"]
        self.assertTrue(any("unexpected key 'args'" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))


class ToolingTextTests(unittest.TestCase):
    def test_macos_script_is_pinned_and_guards_unsigned_outputs(self):
        text = (REPO_ROOT / "scripts" / "release" / "package-macos.sh").read_text(encoding="utf-8")
        self.assertIn("0.11.8", text)
        self.assertIn("cargo build --locked --release", text)
        self.assertIn("Alloto.app.tar.gz", text)
        self.assertIn("tar -czf", text)
        self.assertIn("CARGO_TARGET_DIR=\"$repo_root/target\"", text)
        self.assertIn("CARGO_PACKAGER_SIGN_PRIVATE_KEY", text)
        self.assertIn("CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD", text)
        self.assertIn("CARGO_BUILD_TARGET", text)
        self.assertIn("scripts/check-macos-minimum.sh", text)
        self.assertIn("expected DMG was not produced", text)
        self.assertIn("*.sig", text)
        self.assertIn("rm -rf \"$out_dir\"", text)
        self.assertNotRegex(text, r"(?m)^\s*(gh|aws)\s")
        self.assertNotIn("release create", text)
        self.assertNotIn("--private-key", text)
        self.assertNotIn("signer sign", text)
        self.assertNotRegex(text, r"cargo packager signer")

    def test_windows_script_is_pinned_and_guards_unsigned_outputs(self):
        text = (REPO_ROOT / "scripts" / "release" / "package-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("0.11.8", text)
        self.assertIn("cargo build --locked --release", text)
        self.assertIn("--formats nsis", text)
        self.assertIn("check-packaging-config.py", text)
        self.assertIn("CARGO_TARGET_DIR", text)
        self.assertIn("CARGO_PACKAGER_SIGN_PRIVATE_KEY", text)
        self.assertIn("CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD", text)
        self.assertIn("CARGO_BUILD_TARGET", text)
        self.assertIn("check-windows-manifest.ps1", text)
        self.assertIn("Remove-Item", text)
        self.assertIn("*.sig", text)
        self.assertNotIn("gh release", text)
        self.assertNotIn("Invoke-WebRequest", text)
        self.assertNotIn("signer sign", text)

    def test_no_keygen_or_signing_helper_ships_in_this_slice(self):
        for path in (REPO_ROOT / "scripts" / "release").rglob("*"):
            if not path.is_file() or "tests" in path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            self.assertNotIn("signer sign", text)
            self.assertNotIn("signer generate", text)

    def test_workflow_is_manual_read_only_and_never_publishes(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:")
        self.assertNotRegex(text, r"(?m)^\s{2}pull_request:")
        self.assertNotRegex(text, r"(?m)^\s{2}schedule:")
        self.assertNotRegex(text, r"(?m)^\s{2}push:")
        self.assertNotRegex(text, r"(?m)^\s*secrets:\s*$")
        self.assertNotRegex(text, r"\$\{\{\s*secrets\.")
        self.assertNotRegex(text, r"(?m)^\s*environment:\s*$")
        self.assertNotRegex(text, r"uses:\s*actions/[^\s]*artifact")
        self.assertNotIn("gh release", text)
        self.assertNotIn("aws s3", text)
        self.assertNotIn("r2.cloudflarestorage", text)
        for label in ("macos-15", "macos-15-intel", "windows-2022", "windows-11-arm"):
            self.assertIn(label, text)
        self.assertNotRegex(text, r"(?m)^\s*runs-on:.*xlarge")
        self.assertNotIn("Add-MpPreference", text)
        self.assertNotIn("Windows Defender", text)
        self.assertIn("setup-python@", text)
        self.assertIn("python scripts/release/check-packaging-config.py", text)
        self.assertIn('"cargo packager 0.11.8"', text)


if __name__ == "__main__":
    unittest.main()
