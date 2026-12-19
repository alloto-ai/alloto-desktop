from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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

    def test_slice_one_never_claims_execution_install_or_reads(self) -> None:
        safety = manifest()["safety"]
        self.assertFalse(safety["executes_client_binaries"])
        self.assertFalse(safety["installs_packages"])
        self.assertFalse(safety["reads_config_contents"])
        self.assertFalse(safety["writes_client_config"])
        self.assertFalse(safety["launches_desktop_gui"])
        self.assertFalse(safety["uses_login_or_credentials"])
        self.assertFalse(safety["sends_client_api_traffic"])

    def test_version_and_install_are_reference_only(self) -> None:
        for client in manifest()["clients"]:
            self.assertNotIn("version", client)
            self.assertNotIn("install", client)
            self.assertIn("install_reference", client)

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
            if result["status"] == "invalid":
                failures.append((client["id"], result))
            self.assertIn(result["status"], {"ok", "skipped"}, (client["id"], result))
        self.assertEqual(failures, [])

    def test_invalid_fixture_does_not_leak_parser_error_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "bad.json"
            sample.write_text("{not-json", encoding="utf-8")
            result = verify.parse_format_sample(sample, "json")
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["reason"], "parse_error")
        self.assertNotIn("Expecting", json.dumps(result))


class GuardTests(unittest.TestCase):
    def _run(self, env: dict[str, str], out: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VERIFY_DIR / "verify.py"), "--out", str(out)],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_local_run_without_fixture_root_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env.pop("GITHUB_ACTIONS", None)
            env.pop("RUNNER_OS", None)
            env.pop("GITHUB_STEP_SUMMARY", None)
            completed = self._run(env, Path(tmp) / "out")
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("local_run_refused", completed.stderr)

    def test_github_actions_without_runner_os_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["GITHUB_ACTIONS"] = "true"
            env.pop("RUNNER_OS", None)
            env.pop("GITHUB_STEP_SUMMARY", None)
            completed = self._run(env, Path(tmp) / "out")
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("local_run_refused", completed.stderr)


class WslTests(unittest.TestCase):
    def test_non_zero_exit_is_unknown_and_hides_output(self) -> None:
        result = verify.interpret_wsl_result(1, b"Ubuntu\nDebian\n", b"raw error")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["distro_count"], None)
        self.assertEqual(result["provisioned"], "unknown")
        self.assertEqual(result["reason"], "non_zero_exit")
        encoded = json.dumps(result)
        self.assertNotIn("Ubuntu", encoded)
        self.assertNotIn("raw error", encoded)

    def test_success_returns_only_a_count_and_never_claims_wsl2(self) -> None:
        result = verify.interpret_wsl_result(0, b"Ubuntu\nDebian\n", b"")
        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["distro_count"], 2)
        self.assertEqual(result["provisioned"], "unknown")
        encoded = json.dumps(result)
        self.assertNotIn("Ubuntu", encoded)
        self.assertNotIn("Debian", encoded)

    def test_blank_success_is_unknown_without_a_count(self) -> None:
        cases = {
            "empty": b"",
            "whitespace": b" \t\r\n",
            "NULs": b"\x00\x00\x00\x00",
            "mixed": " \x00\t\x00 \r\n".encode("utf-16"),
        }
        for kind, stdout in cases.items():
            with self.subTest(kind=kind):
                result = verify.interpret_wsl_result(0, stdout, b"raw error")
                self.assertEqual(result["status"], "unknown")
                self.assertIsNone(result["distro_count"])
                self.assertEqual(result["provisioned"], "unknown")
                self.assertNotIn("raw error", json.dumps(result))

    def test_utf16_names_are_counted_only(self) -> None:
        raw = "Ubuntu\r\n".encode("utf-16")
        result = verify.interpret_wsl_result(0, raw, b"")
        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["distro_count"], 1)
        self.assertNotIn("Ubuntu", json.dumps(result))

    def test_probe_is_not_applicable_or_requested_without_running_wsl(self) -> None:
        mac = SimpleNamespace(platform="macos", probe_wsl=True)
        self.assertEqual(verify.probe_wsl(mac)["status"], "not_applicable")
        fixture = SimpleNamespace(platform="windows", probe_wsl=True, fixture_mode=True)
        self.assertEqual(verify.probe_wsl(fixture)["status"], "not_requested")
        off = SimpleNamespace(platform="windows", probe_wsl=False)
        self.assertEqual(verify.probe_wsl(off)["status"], "not_requested")

    def test_missing_wsl_is_unknown_not_unavailable_or_provisioned(self) -> None:
        ctx = SimpleNamespace(platform="windows", probe_wsl=True, fixture_mode=False)
        with mock.patch.object(verify.shutil, "which", return_value=None):
            result = verify.probe_wsl(ctx)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "unavailable")
        self.assertEqual(result["provisioned"], "unknown")
        self.assertIsNone(result["distro_count"])


class FixtureRunTests(unittest.TestCase):
    def _make_fixture(self, root: Path) -> Path:
        home = root / "home"
        (home / ".claude").mkdir(parents=True)
        (home / ".claude" / "settings.json").write_text(
            '{"env": {"ANTHROPIC_AUTH_TOKEN": "SENTINEL_CONFIG_CONTENT"}}\n',
            encoding="utf-8",
        )
        bin_dir = root / "bin"
        bin_dir.mkdir()
        sentinel = root / "EXECUTED_SENTINEL"
        claude = bin_dir / "claude"
        claude.write_text(
            "#!/bin/sh\n"
            f"printf executed > '{sentinel}'\n"
            "echo '9.9.9 must never be printed'\n",
            encoding="utf-8",
        )
        claude.chmod(0o755)

        extension = home / ".vscode" / "extensions" / "saoudrizwan.claude-dev-1.2.3"
        extension.mkdir(parents=True)
        (extension / "package.json").write_text(
            json.dumps({"name": "claude-dev", "version": "9.9.9"}),
            encoding="utf-8",
        )

        app = root / "Applications" / "Claude.app" / "Contents"
        app.mkdir(parents=True)
        (app / "Info.plist").write_text("<plist>9.9.9</plist>", encoding="utf-8")
        return sentinel

    def _run_fixture(self, root: Path, out: Path) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("GITHUB_ACTIONS", None)
        env.pop("RUNNER_OS", None)
        env["GITHUB_STEP_SUMMARY"] = str(root / "summary.md")
        return subprocess.run(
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
                "--no-probe-wsl",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )

    def test_client_binary_is_never_executed_and_outputs_are_sanitized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="alice-secret-user-") as tmp_name:
            root = Path(tmp_name)
            sentinel = self._make_fixture(root)
            out = root / "out"
            completed = self._run_fixture(root, out)
            self.assertEqual(completed.returncode, 0, completed.stderr)

            self.assertFalse(sentinel.exists(), "the fake client binary must not run")
            self.assertEqual(
                set(path.name for path in out.iterdir()),
                {"report.md", "observations.json"},
            )
            report = (out / "report.md").read_text(encoding="utf-8")
            observations = (out / "observations.json").read_text(encoding="utf-8")
            summary = (root / "summary.md").read_text(encoding="utf-8")
            combined = report + observations + summary + completed.stdout + completed.stderr

            for forbidden in (
                str(root),
                "alice-secret-user",
                "SENTINEL_CONFIG_CONTENT",
                "9.9.9",
                "EXECUTED_SENTINEL",
                "darwin",
                "MacOS",
            ):
                self.assertNotIn(forbidden, combined)

            doc = json.loads(observations)
            self.assertEqual(doc["mode"], "metadata_fixture_only")
            self.assertFalse(doc["safety"]["client_binaries_executed"])
            self.assertFalse(doc["safety"]["client_versions_read"])
            self.assertEqual(doc["wsl"]["status"], "not_applicable")
            self.assertEqual(doc["wsl"]["provisioned"], "unknown")

            by_id = {client["id"]: client for client in doc["clients"]}
            claude = by_id["claude-code"]
            self.assertEqual(claude["detected"], "present")
            self.assertEqual(claude["install_check"]["status"], "deferred")
            self.assertEqual(claude["version_check"]["status"], "deferred")
            self.assertNotIn("version", claude)
            settings = [
                candidate
                for candidate in claude["config_candidates"]
                if candidate["declared"] == "~/.claude/settings.json"
            ][0]
            self.assertTrue(settings["exists"])
            self.assertNotIn("path", settings)
            self.assertGreater(settings["size_bytes"], 0)

            cline = by_id["cline"]
            self.assertEqual(cline["detected"], "present")
            self.assertEqual(cline["version_check"]["status"], "deferred")

            desktop = by_id["claude-desktop"]
            self.assertEqual(desktop["detected"], "present")
            self.assertEqual(desktop["version_check"]["status"], "deferred")

            self.assertIn("没有执行任何客户端二进制", report)
            self.assertIn("deferred", report)

    def test_static_verifier_has_no_client_execution_helpers(self) -> None:
        source = (VERIFY_DIR / "verify.py").read_text(encoding="utf-8")
        for name in (
            "version_from_command",
            "install_npm_package",
            "app_bundle_version",
            "windows_file_version",
            "extension_version",
        ):
            self.assertFalse(hasattr(verify, name), name)
        self.assertNotIn("plutil", source)
        self.assertNotIn("powershell", source.lower())
        self.assertNotIn("npm install", source.lower())
        self.assertEqual(source.count("subprocess.run("), 1)
        self.assertIn('"--list", "--quiet"', source)


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = REPO_ROOT / ".github" / "workflows" / "client-verification.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines() if not line.lstrip().startswith("#")
        )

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

    def test_no_install_or_client_version_option(self) -> None:
        lowered = self.active.lower()
        for forbidden in ("install_cli", "npm", "--version", "powershell"):
            self.assertNotIn(forbidden, lowered)

    def test_upload_is_explicit_and_not_always(self) -> None:
        self.assertNotIn("if: always()", self.text)
        self.assertIn("if-no-files-found: error", self.text)
        self.assertNotIn("path: client-verification-output/\n", self.text)
        upload = self.text.split("name: Upload the two known report files", 1)[1]
        path_block = upload.split("path: |", 1)[1]
        lines = [line.strip() for line in path_block.splitlines() if line.strip()]
        self.assertEqual(lines[0], "client-verification-output/report.md")
        self.assertEqual(lines[1], "client-verification-output/observations.json")
        self.assertTrue(lines[2].startswith("if-no-files-found:"))

    def test_assert_step_precedes_upload(self) -> None:
        self.assertLess(
            self.text.index("Assert both report files exist (macOS)"),
            self.text.index("Upload the two known report files"),
        )

    def test_workflow_has_no_gui_or_vm_tools(self) -> None:
        lowered = self.active.lower()
        for forbidden in (
            "osascript",
            "vncdotool",
            "tart clone",
            "tart run",
            "state.vscdb",
            "state_5.sqlite",
        ):
            self.assertNotIn(forbidden, lowered)


if __name__ == "__main__":
    unittest.main()