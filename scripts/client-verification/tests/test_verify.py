from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

VERIFY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = VERIFY_DIR.parents[1]
sys.path.insert(0, str(VERIFY_DIR))
import verify  # noqa: E402


def manifest() -> dict:
    return json.loads((VERIFY_DIR / "clients.json").read_text(encoding="utf-8"))


class ManifestTests(unittest.TestCase):
    def test_the_thirteen_names_match_the_code_registry_in_order(self) -> None:
        names = [client["display_name"] for client in manifest()["clients"]]
        self.assertEqual(names, verify.registry_names())
        self.assertEqual(len(names), 13)

    def test_ids_are_unique_and_expected_fields_exist(self) -> None:
        data = manifest()
        ids = [client["id"] for client in data["clients"]]
        self.assertEqual(len(ids), len(set(ids)))
        for client in data["clients"]:
            self.assertIn(client["kind"], {"cli", "desktop", "extension"})
            for platform_key in ("macos", "windows"):
                section = client[platform_key]
                self.assertIsInstance(section["config_candidates"], list)
                for candidate in section["config_candidates"]:
                    self.assertTrue(
                        candidate.startswith(("~/", "%USERPROFILE%", "%APPDATA%", "%LOCALAPPDATA%"))
                        or candidate.startswith("/Applications/"),
                        candidate,
                    )
            self.assertIsInstance(client["interactive_gaps"], list)
            self.assertTrue(client["interactive_gaps"], client["id"])

    def test_slice_one_never_claims_to_read_or_write_config(self) -> None:
        safety = manifest()["safety"]
        self.assertFalse(safety["reads_config_contents"])
        self.assertFalse(safety["writes_client_config"])
        self.assertFalse(safety["launches_desktop_gui"])
        self.assertFalse(safety["uses_login_or_credentials"])
        self.assertFalse(safety["sends_client_api_traffic"])

    def test_forbidden_client_state_is_not_a_candidate(self) -> None:
        for client in manifest()["clients"]:
            for platform_key in ("macos", "windows"):
                for candidate in client[platform_key]["config_candidates"]:
                    lowered = candidate.lower()
                    self.assertNotIn("state_5.sqlite", lowered)
                    self.assertNotIn("state.vscdb", lowered)


class JsoncTests(unittest.TestCase):
    def test_comments_and_trailing_commas_are_accepted(self) -> None:
        parsed = json.loads(
            verify.strip_jsonc(
                '{\n'
                '  // line comment\n'
                '  "model": "sample", /* block comment */\n'
                '  "nested": {"value": 1,},\n'
                '}\n'
            )
        )
        self.assertEqual(parsed["model"], "sample")
        self.assertEqual(parsed["nested"]["value"], 1)

    def test_comment_markers_inside_strings_survive(self) -> None:
        parsed = json.loads(
            verify.strip_jsonc(
                '{"url": "https://api.example.invalid/a//b", '
                '"note": "keep /* this */ and ,} inside",}'
            )
        )
        self.assertEqual(parsed["url"], "https://api.example.invalid/a//b")
        self.assertIn("/* this */", parsed["note"])

    def test_every_synthetic_format_sample_parses_or_is_explicitly_skipped(self) -> None:
        failures = []
        for client in manifest()["clients"]:
            format_config = client.get("format") or {}
            if not format_config.get("parser"):
                continue
            sample = VERIFY_DIR / format_config["sample"]
            result = verify.parse_format_sample(sample, format_config["parser"])
            if result["status"] == "error":
                failures.append((client["id"], result))
            self.assertIn(result["status"], {"ok", "skipped"}, (client["id"], result))
        self.assertEqual(failures, [])


class GuardTests(unittest.TestCase):
    def test_a_local_run_without_fixture_root_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env.pop("GITHUB_ACTIONS", None)
            env.pop("GITHUB_STEP_SUMMARY", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_DIR / "verify.py"),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("refusing to run outside GitHub Actions", completed.stderr)


class FixtureRunTests(unittest.TestCase):
    def _make_fixture(self, root: Path) -> None:
        home = root / "home"
        (home / ".claude").mkdir(parents=True)
        (home / ".claude" / "settings.json").write_text(
            '{"env": {"ANTHROPIC_AUTH_TOKEN": "SENTINEL-MUST-NOT-LEAK"}}\n',
            encoding="utf-8",
        )
        bin_dir = root / "bin"
        bin_dir.mkdir()
        claude = bin_dir / "claude"
        claude.write_text("#!/bin/sh\necho '9.9.9 (synthetic fixture)'\n", encoding="utf-8")
        claude.chmod(0o755)

        extension = (
            home
            / ".vscode"
            / "extensions"
            / "saoudrizwan.claude-dev-1.2.3"
        )
        extension.mkdir(parents=True)
        (extension / "package.json").write_text(
            json.dumps({"name": "claude-dev", "version": "1.2.3"}),
            encoding="utf-8",
        )

        app = root / "Applications" / "Claude.app" / "Contents"
        app.mkdir(parents=True)
        (app / "Info.plist").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
</dict></plist>
""",
            encoding="utf-8",
        )

    def test_fixture_run_reports_observations_without_reading_config_contents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            self._make_fixture(root)
            out = root / "out"
            env = os.environ.copy()
            env.pop("GITHUB_ACTIONS", None)
            env.pop("GITHUB_STEP_SUMMARY", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_DIR / "verify.py"),
                    "--out",
                    str(out),
                    "--fixture-root",
                    str(root),
                    "--allow-local-fixture",
                    "--platform",
                    "macos",
                    "--no-install-cli",
                    "--no-probe-wsl",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = (out / "report.md").read_text(encoding="utf-8")
            observations = (out / "observations.json").read_text(encoding="utf-8")
            doc = json.loads(observations)

            self.assertNotIn("SENTINEL-MUST-NOT-LEAK", report)
            self.assertNotIn("SENTINEL-MUST-NOT-LEAK", observations)
            self.assertEqual(doc["summary"]["install_attempted"], 0)
            self.assertFalse(doc["safety"]["config_contents_read"])

            by_id = {client["id"]: client for client in doc["clients"]}
            claude = by_id["claude-code"]
            self.assertTrue(claude["detected"])
            self.assertEqual(claude["version"]["semver"], "9.9.9")

            settings = [
                candidate
                for candidate in claude["config_candidates"]
                if candidate["declared"] == "~/.claude/settings.json"
            ][0]
            self.assertTrue(settings["exists"])
            self.assertTrue(settings["content_read"] is False)
            self.assertGreater(settings["size_bytes"], 0)

            cline = by_id["cline"]
            self.assertTrue(cline["detected"])
            self.assertEqual(cline["version"]["value"], "1.2.3")

            desktop = by_id["claude-desktop"]
            self.assertTrue(desktop["detected"])
            self.assertEqual(desktop["version"]["value"], "1.2.3")

            self.assertIn("没有读取任何客户端配置文件的内容", report)
            self.assertIn("未核对", report)

    def test_install_is_forced_off_in_fixture_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            (root / "home").mkdir()
            out = root / "out"
            env = os.environ.copy()
            env.pop("GITHUB_ACTIONS", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_DIR / "verify.py"),
                    "--out",
                    str(out),
                    "--fixture-root",
                    str(root),
                    "--allow-local-fixture",
                    "--platform",
                    "macos",
                    "--install-cli",
                    "--no-probe-wsl",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            doc = json.loads((out / "observations.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["summary"]["install_attempted"], 0)
            self.assertEqual(doc["safety"]["install_scope"], "no install requested")


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = REPO_ROOT / ".github" / "workflows" / "client-verification.yml"
        self.text = self.path.read_text(encoding="utf-8")

    def test_workflow_is_dispatch_only(self) -> None:
        self.assertIn("workflow_dispatch:", self.text)
        for forbidden in ("pull_request:", "pull_request_target:", "push:", "schedule:"):
            self.assertNotIn(forbidden, self.text)

    def test_workflow_does_not_touch_the_ci_gate(self) -> None:
        self.assertNotIn("ci-gate", self.text)
        self.assertNotIn("uses: ./.github/workflows/ci.yml", self.text)
        self.assertNotIn("uses: ./.github/workflows/desktop-probe.yml", self.text)

    def test_exact_seven_images_and_no_latest_labels(self) -> None:
        for image in verify.EXACT_IMAGES:
            self.assertIn(f"- {image}", self.text)
        self.assertNotIn("-latest", self.text)

    def test_read_only_permissions_and_no_secrets(self) -> None:
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("contents: write", self.text)
        self.assertIn("runs-on: ${{ inputs.image }}", self.text)

    def test_workflow_never_mentions_gui_clicking_or_config_writes(self) -> None:
        lowered = self.text.lower()
        for forbidden in ("osascript", "vncdotool", "state.vscdb", "state_5.sqlite"):
            self.assertNotIn(forbidden, lowered)


if __name__ == "__main__":
    unittest.main()