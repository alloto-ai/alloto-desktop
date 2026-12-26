from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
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
    def test_the_twenty_seven_names_match_the_code_registry_in_order(self) -> None:
        names = [client["display_name"] for client in manifest()["clients"]]
        self.assertEqual(names, verify.registry_names())
        self.assertEqual(len(names), 27)

    def test_dsh_declares_managed_files_detection_and_yaml_sample(self) -> None:
        clients = {client["id"]: client for client in manifest()["clients"]}
        dsh = clients["deepseek-harness"]
        self.assertEqual(dsh["display_name"], "DeepSeek Harness")
        self.assertEqual(dsh["kind"], "cli")
        self.assertIn("dsh", dsh["macos"]["commands"])
        self.assertEqual(
            dsh["macos"]["app_bundles"],
            [
                "/Applications/DeepSeek Harness.app",
                "~/Applications/DeepSeek Harness.app",
            ],
        )
        self.assertIn("dsh", dsh["windows"]["commands"])
        self.assertEqual(dsh["windows"]["registry_names"], ["DeepSeek Harness"])
        for expected in (
            "~/.dsh/.credentials.yaml",
            "~/.dsh/profiles/web/cordis.patch.yml",
            "~/.dsh/profiles/desktop/cordis.patch.yml",
        ):
            self.assertIn(expected, dsh["macos"]["config_candidates"])
            self.assertIn(expected, dsh["windows"]["wsl_config_candidates"])
        for expected in (
            "%USERPROFILE%\\.dsh\\.credentials.yaml",
            "%USERPROFILE%\\.dsh\\profiles\\web\\cordis.patch.yml",
            "%USERPROFILE%\\.dsh\\profiles\\desktop\\cordis.patch.yml",
        ):
            self.assertIn(expected, dsh["windows"]["config_candidates"])
        self.assertEqual(dsh["format"]["parser"], "yaml")
        sample = VERIFY_DIR / dsh["format"]["sample"]
        self.assertTrue(sample.is_file())
        text = sample.read_text(encoding="utf-8")
        self.assertIn("id: agent-default-model", text)
        self.assertIn("api: openai-completions", text)
        self.assertIn("api.example.invalid", text)
        self.assertNotIn("api.alloto.ai", text)
        result = verify.parse_format_sample(sample, "yaml")
        self.assertIn(result["status"], {"ok", "skipped"})
        if result["status"] == "ok":
            import yaml

            parsed = yaml.safe_load(text)
            self.assertIsInstance(parsed, list)
            self.assertEqual(
                [entry["id"] for entry in parsed][1:], ["agent-default-model"]
            )
            self.assertEqual(
                set(parsed[0]["config"]["providers"]), {"alloto-sample"}
            )

    def test_pi_declares_models_settings_and_json_sample(self) -> None:
        clients = {client["id"]: client for client in manifest()["clients"]}
        pi = clients["pi"]
        self.assertEqual(pi["display_name"], "pi")
        self.assertEqual(pi["kind"], "cli")
        self.assertIn("pi", pi["macos"]["commands"])
        self.assertIn("pi", pi["windows"]["commands"])
        for expected in ("~/.pi/agent/models.json", "~/.pi/agent/settings.json"):
            self.assertIn(expected, pi["macos"]["config_candidates"])
            self.assertIn(expected, pi["windows"]["wsl_config_candidates"])
        self.assertEqual(pi["format"]["parser"], "json")
        sample = VERIFY_DIR / pi["format"]["sample"]
        self.assertTrue(sample.is_file())
        text = sample.read_text(encoding="utf-8")
        self.assertIn("https://api.example.invalid/v1", text)
        self.assertNotIn("api.alloto.ai", text)
        result = verify.parse_format_sample(sample, "json")
        self.assertEqual(result["status"], "ok")

    def test_batch_two_clients_declare_their_paths_and_samples(self) -> None:
        clients = {client["id"]: client for client in manifest()["clients"]}
        ids = [client["id"] for client in manifest()["clients"]]
        start = ids.index("qwen-code")
        self.assertEqual(
            ids[start : start + 6],
            [
                "qwen-code",
                "copilot-cli",
                "antigravity",
                "zed",
                "kimi-code",
                "grok-build",
            ],
        )
        expected = {
            "qwen-code": ("cli", "json", ["~/.qwen/settings.json"], ["qwen"]),
            "copilot-cli": (
                "cli",
                "json",
                [
                    "~/.copilot/providers.json",
                    "~/.copilot/settings.json",
                ],
                ["copilot"],
            ),
            "antigravity": (
                "desktop",
                "json",
                [
                    "~/.gemini/config/config.json",
                    "~/.antigravity/settings.json",
                ],
                ["agy"],
            ),
            "zed": ("desktop", "jsonc", ["~/.config/zed/settings.json"], ["zed"]),
            "kimi-code": ("cli", "toml", ["~/.kimi-code/config.toml"], ["kimi"]),
            "grok-build": ("cli", "toml", ["~/.grok/config.toml"], ["grok"]),
        }
        for client_id, (kind, parser, candidates, commands) in expected.items():
            with self.subTest(client=client_id):
                client = clients[client_id]
                self.assertEqual(client["kind"], kind)
                self.assertEqual(client["macos"]["commands"], commands)
                self.assertEqual(client["macos"]["config_candidates"], candidates)
                self.assertEqual(client["format"]["parser"], parser)
                sample = VERIFY_DIR / client["format"]["sample"]
                self.assertTrue(sample.is_file())
                text = sample.read_text(encoding="utf-8")
                self.assertIn("api.example.invalid", text)
                self.assertNotIn("api.alloto.ai", text)
                result = verify.parse_format_sample(sample, parser if parser != "jsonc" else "jsonc")
                self.assertEqual(result["status"], "ok", (client_id, result))
                if kind == "cli":
                    self.assertTrue(client["windows"]["wsl_config_candidates"])
                else:
                    self.assertNotIn("wsl_config_candidates", client["windows"])
        # Zed and Antigravity share a desktop row and never claim a Windows template on a WSL path.
        self.assertEqual(
            clients["zed"]["windows"]["config_candidates"],
            ["%APPDATA%\\Zed\\settings.json"],
        )
        self.assertIn(
            "%USERPROFILE%\\.gemini\\config\\config.json",
            clients["antigravity"]["windows"]["config_candidates"],
        )

    def test_batch_three_clients_declare_their_paths_and_samples(self) -> None:
        data = manifest()["clients"]
        clients = {client["id"]: client for client in data}
        ids = [client["id"] for client in data]
        self.assertEqual(
            ids.index("hermes-agent"),
            10,
            "Hermes Agent keeps its relative position after Roo Code is removed",
        )
        omp_index = ids.index("omp")
        self.assertEqual(ids[omp_index : omp_index + 2], ["omp", "goose"])
        self.assertEqual(
            ids[omp_index + 2 :],
            ["openhands", "zoo-code", "qoder", "strix", "zcode"],
        )

        hermes = clients["hermes-agent"]
        self.assertEqual(hermes["display_name"], "Hermes Agent")
        self.assertEqual(hermes["kind"], "cli")
        self.assertEqual(hermes["macos"]["commands"], ["hermes"])
        self.assertEqual(
            hermes["macos"]["config_candidates"],
            ["~/.hermes/config.yaml", "~/.hermes/.env"],
        )
        self.assertEqual(
            hermes["windows"]["wsl_config_candidates"],
            ["~/.hermes/config.yaml", "~/.hermes/.env"],
        )
        for expected in (
            "%LOCALAPPDATA%\\hermes\\config.yaml",
            "%LOCALAPPDATA%\\hermes\\.env",
        ):
            self.assertIn(expected, hermes["windows"]["config_candidates"])
        self.assertEqual(hermes["format"]["parser"], "yaml")

        omp = clients["omp"]
        self.assertEqual(omp["display_name"], "oh-my-pi")
        self.assertEqual(omp["kind"], "cli")
        self.assertEqual(omp["macos"]["commands"], ["omp"])
        self.assertEqual(
            omp["macos"]["config_candidates"],
            [
                "~/.omp/agent/models.yml",
                "~/.omp/agent/models.yaml",
                "~/.omp/agent/config.yml",
            ],
        )
        self.assertEqual(
            omp["windows"]["wsl_config_candidates"],
            omp["macos"]["config_candidates"],
        )
        self.assertEqual(omp["format"]["parser"], "yaml")
        self.assertEqual(
            omp["install_reference"]["package"],
            "@oh-my-pi/pi-coding-agent",
        )

        goose = clients["goose"]
        self.assertEqual(goose["display_name"], "Goose")
        self.assertEqual(goose["kind"], "desktop")
        self.assertEqual(goose["macos"]["commands"], ["goose"])
        self.assertIn("/Applications/Goose.app", goose["macos"]["app_bundles"])
        self.assertEqual(
            goose["macos"]["config_candidates"],
            [
                "~/.config/goose/custom_providers/alloto.json",
                "~/.config/goose/config.yaml",
            ],
        )
        self.assertEqual(goose["windows"]["registry_names"], ["Goose"])
        self.assertIn(
            "%APPDATA%\\Block\\goose\\config\\custom_providers\\alloto.json",
            goose["windows"]["config_candidates"],
        )
        self.assertIn(
            "%APPDATA%\\Block\\goose\\config\\config.yaml",
            goose["windows"]["config_candidates"],
        )
        self.assertNotIn("wsl_config_candidates", goose["windows"])
        self.assertEqual(goose["format"]["parser"], "json")

        for client_id in ("hermes-agent", "omp", "goose"):
            client = clients[client_id]
            sample = VERIFY_DIR / client["format"]["sample"]
            self.assertTrue(sample.is_file(), client_id)
            text = sample.read_text(encoding="utf-8")
            self.assertIn("api.example.invalid", text)
            self.assertNotIn("api.alloto.ai", text)
            result = verify.parse_format_sample(sample, client["format"]["parser"])
            self.assertIn(result["status"], {"ok", "skipped"}, (client_id, result))

        sidecars = {
            "hermes.env": ("ALLOTO_API_KEY=", "SYNTHETIC-NOT-A-KEY"),
            "omp-config.yml": ("modelRoles:", "default: alloto/alloto-sample-model"),
            "goose-config.yaml": ("active_provider: alloto", "GOOSE_MODEL"),
        }
        for name, expected_parts in sidecars.items():
            path = VERIFY_DIR / "fixtures" / "formats" / name
            self.assertTrue(path.is_file(), name)
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("api.alloto.ai", text)
            for part in expected_parts:
                self.assertIn(part, text, name)
        for name in ("omp-config.yml", "goose-config.yaml"):
            result = verify.parse_format_sample(VERIFY_DIR / "fixtures" / "formats" / name, "yaml")
            self.assertIn(result["status"], {"ok", "skipped"}, name)

    def test_batch_four_clients_replace_roo_code_and_declare_paths(self) -> None:
        data = manifest()["clients"]
        clients = {client["id"]: client for client in data}
        ids = [client["id"] for client in data]
        names = [client["display_name"] for client in data]
        self.assertNotIn("roo-code", ids)
        self.assertNotIn("Roo Code", names)
        self.assertEqual(ids[-5:-1], ["openhands", "zoo-code", "qoder", "strix"])
        self.assertEqual(names[-5:-1], ["OpenHands", "Zoo Code", "Qoder", "Strix"])

        openhands = clients["openhands"]
        self.assertEqual(openhands["display_name"], "OpenHands")
        self.assertEqual(openhands["kind"], "desktop")
        self.assertEqual(openhands["macos"]["commands"], ["agent-canvas"])
        self.assertIn(
            "/Applications/OpenHands Agent Canvas.app",
            openhands["macos"]["app_bundles"],
        )
        self.assertEqual(
            openhands["windows"]["registry_names"], ["OpenHands Agent Canvas"]
        )
        self.assertEqual(openhands["macos"]["config_candidates"], [])
        self.assertEqual(openhands["windows"]["config_candidates"], [])
        self.assertIsNone(openhands["format"]["parser"])
        self.assertNotIn("wsl_config_candidates", openhands["windows"])

        zoo = clients["zoo-code"]
        self.assertEqual(zoo["kind"], "extension")
        self.assertEqual(zoo["macos"]["commands"], [])
        self.assertEqual(
            zoo["macos"]["extension_globs"],
            ["~/.vscode/extensions/ZooCodeOrganization.zoo-code-*"],
        )
        self.assertEqual(
            zoo["windows"]["extension_globs"],
            ["%USERPROFILE%\\.vscode\\extensions\\ZooCodeOrganization.zoo-code-*"],
        )
        self.assertIsNone(zoo["format"]["parser"])
        self.assertNotIn("wsl_config_candidates", zoo["windows"])

        qoder = clients["qoder"]
        self.assertEqual(qoder["kind"], "desktop")
        self.assertEqual(qoder["macos"]["commands"], ["qoder", "qoder-cn"])
        self.assertEqual(qoder["windows"]["commands"], ["qoder", "qoder-cn"])
        self.assertEqual(qoder["macos"]["config_candidates"], [])
        self.assertEqual(qoder["windows"]["config_candidates"], [])
        self.assertIsNone(qoder["format"]["parser"])
        self.assertNotIn("wsl_config_candidates", qoder["windows"])

        for client_id in ("openhands", "zoo-code", "qoder"):
            gaps = " ".join(clients[client_id]["interactive_gaps"])
            self.assertIn("not exercised", gaps)
        self.assertIn(
            "removed in Zoo Code v3.104.0",
            " ".join(zoo["interactive_gaps"]),
        )
        self.assertIn(
            "Individual plan",
            " ".join(qoder["interactive_gaps"]),
        )

    def test_strix_declares_its_settings_file_and_sample(self) -> None:
        strix = manifest()["clients"][-2]
        self.assertEqual((strix["id"], strix["kind"]), ("strix", "cli"))
        self.assertEqual(strix["macos"]["commands"], ["strix"])
        self.assertEqual(strix["macos"]["config_candidates"], ["~/.strix/cli-config.json"])
        self.assertEqual(
            strix["windows"]["config_candidates"], ["%USERPROFILE%\\.strix\\cli-config.json"]
        )
        self.assertIn("No scan is started", " ".join(strix["interactive_gaps"]))
        sample = VERIFY_DIR / strix["format"]["sample"]
        text = sample.read_text(encoding="utf-8")
        self.assertIn("api.example.invalid", text)
        self.assertNotIn("api.alloto.ai", text)
        self.assertEqual(verify.parse_format_sample(sample, "json")["status"], "ok")

    def test_zcode_declares_native_evidence_and_a_synthetic_sample(self) -> None:
        data = manifest()["clients"]
        clients = {client["id"]: client for client in data}
        ids = [client["id"] for client in data]
        self.assertEqual(ids[-1], "zcode")
        self.assertEqual(ids[-3:], ["qoder", "strix", "zcode"])
        zcode = clients["zcode"]
        self.assertEqual(zcode["display_name"], "ZCode")
        self.assertEqual(zcode["kind"], "desktop")
        self.assertEqual(zcode["macos"]["commands"], ["zcode"])
        self.assertEqual(
            zcode["macos"]["app_bundles"],
            ["/Applications/ZCode.app", "~/Applications/ZCode.app"],
        )
        self.assertEqual(
            zcode["macos"]["config_candidates"], ["~/.zcode/v2/provider_config.json"]
        )
        self.assertEqual(zcode["windows"]["commands"], ["zcode"])
        self.assertEqual(zcode["windows"]["registry_names"], ["ZCode"])
        self.assertEqual(
            zcode["windows"]["config_candidates"],
            ["%USERPROFILE%\\.zcode\\v2\\provider_config.json"],
        )
        self.assertNotIn("wsl_config_candidates", zcode["windows"])
        self.assertEqual(zcode["format"]["parser"], "json")
        self.assertEqual(
            zcode["format"]["sample"], "fixtures/formats/zcode-provider-config.json"
        )
        sample = VERIFY_DIR / zcode["format"]["sample"]
        self.assertTrue(sample.is_file())
        text = sample.read_text(encoding="utf-8")
        self.assertIn("api.example.invalid", text)
        self.assertNotIn("api.alloto.ai", text)
        self.assertIn("SYNTHETIC-NOT-A-KEY", text)
        doc = json.loads(text)
        self.assertEqual(doc["schemaVersion"], 1)
        self.assertIn("providerModelRules", doc["config"]["modelConfigRules"])
        self.assertIn("manualProviderModelRules", doc["config"]["modelConfigRules"])
        self.assertEqual(
            verify.parse_format_sample(sample, "json")["status"], "ok"
        )
        reload_text = zcode["reload_expectation"]["text"]
        self.assertIn("model picker", reload_text)
        self.assertNotIn("reopen to apply", reload_text.lower())
        gaps = " ".join(zcode["interactive_gaps"])
        self.assertIn("real ZCode v4.0.0 command line", gaps)
        self.assertIn("signed-in ZCode window", gaps)
        self.assertIn("dataBaseDir", gaps)
        self.assertIn(".lock", gaps)
        self.assertIn("not exercised", gaps)
        self.assertEqual(zcode["install_reference"]["manager"], "none")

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

    def test_cli_clients_declare_wsl_scoped_paths(self) -> None:
        for client in manifest()["clients"]:
            candidates = client["windows"].get("wsl_config_candidates")
            if client["kind"] != "cli":
                self.assertIsNone(candidates, client["id"])
                continue
            self.assertTrue(candidates, client["id"])
            for candidate in candidates:
                self.assertTrue(candidate.startswith("~/"), candidate)
                self.assertNotIn("%", candidate)
                self.assertNotIn("\\\\", candidate)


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


class FixtureHarness(unittest.TestCase):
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

    def _run_fixture(
        self,
        root: Path,
        out: Path,
        extra_args: tuple[str, ...] = (),
        platform: str = "macos",
    ) -> subprocess.CompletedProcess[str]:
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
                platform,
                "--no-probe-wsl",
                *extra_args,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )

    def _run_validator(
        self, out: Path, summary: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("GITHUB_STEP_SUMMARY", None)
        if summary is not None:
            env["GITHUB_STEP_SUMMARY"] = str(summary)
        return subprocess.run(
            [sys.executable, str(VERIFY_DIR / "validate_output.py"), "--out", str(out)],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )


class FixtureRunTests(FixtureHarness):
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
            combined = report + observations + completed.stdout + completed.stderr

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

    def test_manual_observation_input_is_optional_and_used_by_both_runs(self) -> None:
        self.assertIn("observations_path:", self.text)
        input_block = self.text.split("observations_path:", 1)[1].split(
            "permissions:", 1
        )[0]
        self.assertIn('default: ""', input_block)
        self.assertIn("required: false", input_block)
        self.assertIn(
            "ALLOTO_VERIFY_OBSERVATIONS: ${{ inputs.observations_path }}", self.text
        )
        self.assertEqual(self.text.count("--observations"), 2)
        self.assertIn("validate_output.py", self.text)

    def test_both_assert_steps_run_the_actual_structure_validator(self) -> None:
        macos_step = self.text.split("Assert both report files exist (macOS)", 1)[1]
        macos_step = macos_step.split("Assert both report files exist (Windows)", 1)[0]
        self.assertIn("validate_output.py", macos_step)
        self.assertIn("--out client-verification-output", macos_step)

        windows_step = self.text.split("Assert both report files exist (Windows)", 1)[1]
        windows_step = windows_step.split(
            "Upload the two known report files", 1
        )[0]
        self.assertIn("validate_output.py", windows_step)
        self.assertIn("--out client-verification-output", windows_step)
        # The matrix lives under clients[*], so no top-level or ad-hoc parse.
        self.assertNotIn("ConvertFrom-Json", self.text)
        self.assertNotIn('doc.get("slice")', self.text)
        self.assertNotIn('"rows" in top', self.text)


C_PHASES = {
    "build": "compile_preflight compile compile_verify".split(),
    "install": (
        "install_preflight npm_view_version npm_view_tarball npm_install "
        "artifact_resolve install_verify"
    ).split(),
    "proof": (
        "proof_preflight reset fixture_ready configure configure_verify client_state "
        "run_version_launch run_version version_verify "
        "run_first_launch run_first first_verify "
        "run_restarted_launch run_restarted restarted_verify"
    ).split(),
    "undo": "undo undo_verify".split(),
}


class OfficialClientAcceptanceLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        workflow = (
            REPO_ROOT / ".github" / "workflows" / "desktop-official-client-acceptance.yml"
        ).read_text(encoding="utf-8")
        summary = workflow.split("name: Report official client outcomes", 1)[1]
        code = summary.split("<<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        self.code = textwrap.dedent(code)

    def _write(self, root: Path, parts: dict[str, list[str]]) -> None:
        for part, phases in parts.items():
            rows = "".join(f"{name}\t0\n" for name in phases)
            (root / f"c-{part}.steps").write_text(rows, encoding="ascii")

    def _run(self, root: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-c", self.code, str(root)],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_partial_proof_ledger_fails_closed(self) -> None:
        # The #108 regression stopped after fixture_ready: configure never ran,
        # the undo ledger was absent, and the old inline checker exited zero.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parts = {name: C_PHASES[name] for name in ("build", "install")}
            proof = C_PHASES["proof"]
            parts["proof"] = proof[: proof.index("configure")]
            self._write(root, parts)
            result = self._run(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("| `configure` | not executed | — | — |", result.stdout)
        self.assertIn("proof: configure was not executed", result.stdout)
        self.assertIn("undo: undo was not executed", result.stdout)

    def test_complete_proof_ledger_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._write(root, C_PHASES)
            result = self._run(root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("| `undo_verify` | pass | 0 | — |", result.stdout)

    def test_run_step_binds_the_exported_client_name(self) -> None:
        workflow = (
            REPO_ROOT / ".github" / "workflows" / "desktop-official-client-acceptance.yml"
        ).read_text(encoding="utf-8")
        block = workflow.split("- name: Run the official client proof", 1)[1]
        block = block.split("- name: Undo and verify the synthetic configuration", 1)[0]
        self.assertIn('client="$CLIENT"', block)
        self.assertIn('configure --client "$client"', block)


def _official_proof_script() -> str:
    workflow = (
        REPO_ROOT / ".github" / "workflows" / "desktop-official-client-acceptance.yml"
    ).read_text(encoding="utf-8")
    block = workflow.split("- name: Run the official client proof", 1)[1]
    block = block.split("- name: Undo and verify the synthetic configuration", 1)[0]
    code = block.split("\"$log\" <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
    return textwrap.dedent(code)


def _parse_claude_argv(argv: list[str]) -> dict:
    """Model a commander-style parser where --mcp-config is a greedy option."""
    single_value = {"--output-format", "--tools", "--permission-mode"}
    flags = {"--strict-mcp-config"}
    parsed: dict = {"prompt": None, "mcp_configs": [], "options": {}}
    positionals: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--mcp-config":
            index += 1
            while index < len(argv) and not argv[index].startswith("-"):
                parsed["mcp_configs"].append(argv[index])
                index += 1
            continue
        if token in ("-p", "--print"):
            index += 1
            if index < len(argv) and not argv[index].startswith("-"):
                parsed["prompt"] = argv[index]
                index += 1
            continue
        if token in single_value:
            parsed["options"][token] = argv[index + 1]
            index += 2
            continue
        if token in flags:
            parsed["options"][token] = True
            index += 1
            continue
        if token.startswith("-"):
            index += 1
            continue
        positionals.append(token)
        index += 1
    if parsed["prompt"] is None and positionals:
        parsed["prompt"] = positionals[0]
    return parsed


class OfficialClientAcceptanceProofTests(unittest.TestCase):
    @staticmethod
    def _helpers(*names: str) -> dict:
        tree = ast.parse(_official_proof_script())
        selected = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in names:
                selected.append(node)
            elif isinstance(node, ast.Assign) and all(
                isinstance(target, ast.Name) and target.id.isupper()
                for target in node.targets
            ):
                selected.append(node)
        namespace: dict = {}
        module = ast.Module(body=selected, type_ignores=[])
        exec(compile(module, "<official-proof>", "exec"), namespace)
        return namespace

    def _run_proof(
        self,
        root: Path,
        kind: str,
        binary: Path,
        *,
        version: str = "2.1.355",
        key: str = "alloto-synthetic-fixture-key-not-a-credential",
        timeout: float | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Path]]:
        script_text = _official_proof_script() + "\n"
        if timeout is not None:
            self.assertIn("timeout=180", script_text)
            script_text = script_text.replace("timeout=180", f"timeout={timeout}")
        state = root / "state"
        for name in ("home", "tmp", "xdg"):
            (state / name).mkdir(parents=True)
        work = root / "work"
        work.mkdir()
        outdir = root / "out"
        outdir.mkdir()
        (outdir / "loopback.json").write_text(
            json.dumps(
                {
                    "api_key": key,
                    "prompts": {
                        "first": "Return the fixed local acknowledgment. first.",
                        "restarted": "Return the fixed local acknowledgment. restarted.",
                    },
                }
            ),
            encoding="utf-8",
        )
        (outdir / "evidence.json").write_text("[]\n", encoding="utf-8")
        empty_mcp = root / "empty-mcp.json"
        empty_mcp.write_text('{"mcpServers":{}}\n', encoding="utf-8")
        log = root / "proof.steps"
        script = root / "proof.py"
        script.write_text(script_text, encoding="utf-8")
        completed = subprocess.run(
            [
                sys.executable,
                str(script),
                kind,
                str(binary),
                str(state),
                str(work),
                str(empty_mcp),
                str(outdir),
                version,
                str(log),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return completed, {
            "work": work,
            "log": log,
            "empty_mcp": empty_mcp,
            "outdir": outdir,
        }

    def test_claude_prompt_follows_print_ahead_of_greedy_mcp_config(self) -> None:
        helpers = self._helpers("client_args")
        prompt = "Return the fixed local acknowledgment. Do not use tools."
        empty_mcp = "/private/synthetic/empty-mcp.json"
        work = "/private/synthetic/work"
        # The greedy model reproduces the old regression: a trailing prompt
        # after --mcp-config was consumed as another config path, leaving no
        # prompt for -p, so the client exited 1 before any authenticated request.
        old = [
            "-p", "--output-format", "text", "--tools", "", "--permission-mode",
            "dontAsk", "--strict-mcp-config", "--mcp-config", empty_mcp, prompt,
        ]
        old_parsed = _parse_claude_argv(old)
        self.assertIsNone(old_parsed["prompt"])
        self.assertEqual(old_parsed["mcp_configs"], [empty_mcp, prompt])
        args = helpers["client_args"]("claude-code", prompt, empty_mcp, work)
        parsed = _parse_claude_argv(args)
        self.assertEqual(args[:2], ["-p", prompt])
        self.assertEqual(parsed["prompt"], prompt)
        self.assertEqual(parsed["mcp_configs"], [empty_mcp])
        self.assertEqual(args.count(prompt), 1)
        self.assertEqual(args[-2:], ["--mcp-config", empty_mcp])
        for token in (
            "--output-format", "text", "--tools", "", "--permission-mode",
            "dontAsk", "--strict-mcp-config",
        ):
            self.assertIn(token, args)

    def test_codex_flags_are_unchanged(self) -> None:
        helpers = self._helpers("client_args")
        prompt = "Return the fixed local acknowledgment. Do not use tools."
        empty_mcp = "/private/synthetic/empty-mcp.json"
        work = "/private/synthetic/work"
        self.assertEqual(
            helpers["client_args"]("codex", prompt, empty_mcp, work),
            [
                "exec", "--json", "--skip-git-repo-check", "--strict-config",
                "--sandbox", "read-only", "-C", work, prompt,
            ],
        )

    def test_failure_diagnostic_is_labelled_bounded_redacted_and_neutralized(self) -> None:
        helpers = self._helpers(
            "emit_failure_diagnostic", "safe_output_lines", "neutralize_command_delimiters"
        )
        key = b"alloto-synthetic-fixture-key-not-a-credential"
        stdout = (
            b"stdout-first\n::error::injected::bad\n::add-mask::injected\n"
            + key + b"\n" + b"A" * 10000 + b"\nSTDOUT_TAIL_MARKER\n"
        )
        stderr = b"stderr-first\n\x1b[31m::warning::colored\x07\x00\n" + key
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            helpers["emit_failure_diagnostic"](
                "claude-code", "first", 1, False, stdout, stderr, key
            )
        text = capture.getvalue()
        self.assertIn(
            "[claude-code first] official client process unsuccessful: timed_out=false exit=1",
            text,
        )
        self.assertIn("[claude-code first] stdout (first 4096 of", text)
        self.assertIn("[claude-code first] stderr (", text)
        self.assertIn("| stdout-first", text)
        self.assertIn("| stderr-first", text)
        self.assertIn("[redacted]", text)
        self.assertNotIn(key.decode(), text)
        self.assertNotIn("STDOUT_TAIL_MARKER", text)
        self.assertNotIn("::", text)
        for control in ("\x1b", "\x07", "\x00"):
            self.assertNotIn(control, text)
        self.assertLess(len(text.encode("utf-8")), 2 * 4096 + 512)

        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            helpers["emit_failure_diagnostic"]("codex", "restarted", -9, True, b"", b"", key)
        timeout_text = capture.getvalue()
        self.assertIn(
            "[codex restarted] official client process unsuccessful: timed_out=true exit=-9",
            timeout_text,
        )
        self.assertIn("[codex restarted] stdout (0 bytes):", timeout_text)
        self.assertIn("[codex restarted] stderr (0 bytes):", timeout_text)

    def test_both_command_syntaxes_are_neutralized_in_middle_and_odd_runs(self) -> None:
        helpers = self._helpers(
            "emit_failure_diagnostic", "safe_output_lines",
            "emit_launch_failure", "neutralize_command_delimiters",
        )
        key = b"alloto-synthetic-fixture-key-not-a-credential"
        # Inert payloads only: the diagnostic helper must print escaped text
        # and never parse or evaluate workflow command syntax.
        stdout = "\n".join(
            (
                "before ::error::modern-after",
                "before ##[error]legacy-after",
                "before ::::odd-modern-after",
                "before ####[warning]odd-legacy-after",
                "middle ##[set-output name=owned;]value and ::set-output::value end",
                "trailing ::::::",
                "trailing #####",
                "path C:\\temp\\file and hash # tag",
            )
        ).encode("utf-8")
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            helpers["emit_failure_diagnostic"](
                "claude-code", "first", 1, False, stdout, b"", key
            )
        text = capture.getvalue()
        payload_lines = [
            line for line in text.splitlines() if line.startswith("| ") and line != "| "
        ]
        self.assertEqual(len(payload_lines), 8)
        for line in payload_lines:
            self.assertNotIn(":", line)
            self.assertNotIn("#", line)
            self.assertNotIn("::", line)
            self.assertNotIn("##[", line)
        self.assertIn("before \\x3a\\x3aerror\\x3a\\x3amodern-after", text)
        self.assertIn("before \\x23\\x23[error]legacy-after", text)
        self.assertIn("before \\x3a\\x3a\\x3a\\x3aodd-modern-after", text)
        self.assertIn("before \\x23\\x23\\x23\\x23[warning]odd-legacy-after", text)
        self.assertIn("trailing \\x3a\\x3a\\x3a\\x3a\\x3a\\x3a", text)
        self.assertIn("trailing \\x23\\x23\\x23\\x23\\x23", text)

        def decode(line: str) -> str:
            body = line[2:]
            out: list[str] = []
            index = 0
            while index < len(body):
                if body.startswith("\\\\", index):
                    out.append("\\")
                    index += 2
                elif body.startswith("\\x3a", index):
                    out.append(":")
                    index += 4
                elif body.startswith("\\x23", index):
                    out.append("#")
                    index += 4
                else:
                    out.append(body[index])
                    index += 1
            return "".join(out)

        self.assertEqual(
            [decode(line) for line in payload_lines],
            stdout.decode("utf-8").splitlines(),
        )

        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            helpers["emit_launch_failure"](
                "claude-code",
                "first",
                OSError("##[error]legacy ::warning::modern :::: ##### tail"),
            )
        launch = capture.getvalue()
        self.assertIn("[claude-code first] launch failed: OSError: ", launch)
        detail = launch.split("OSError: ", 1)[1]
        self.assertNotIn(":", detail)
        self.assertNotIn("#", detail)
        self.assertNotIn("::", detail)
        self.assertNotIn("##[", detail)
        self.assertIn("\\x23\\x23[error]legacy", detail)
        self.assertIn("\\x3a\\x3a\\x3a\\x3a", detail)
        self.assertNotIn("\n", detail.strip())

    def test_key_straddling_the_display_limit_is_redacted(self) -> None:
        helpers = self._helpers(
            "emit_failure_diagnostic", "safe_output_lines", "neutralize_command_delimiters"
        )
        key = b"alloto-synthetic-fixture-key-not-a-credential"
        stdout = b"A" * (4096 - 10) + key + b"B" * 200
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            helpers["emit_failure_diagnostic"](
                "claude-code", "first", 1, False, stdout, b"", key
            )
        text = capture.getvalue()
        self.assertNotIn(key[:10].decode("ascii"), text)
        self.assertNotIn(key[:20].decode("ascii"), text)
        self.assertIn("[redacted]", text)
        self.assertNotIn("::", text)

    def test_failed_client_process_emits_safe_diagnostic_and_positional_argv(self) -> None:
        key = "alloto-synthetic-fixture-key-not-a-credential"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "claude"
            binary.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then\n'
                '  printf "%s\\n" "2.1.355 (Claude Code)"\n'
                "  exit 0\n"
                "fi\n"
                'printf "%s\\n" "$@" > argv.txt\n'
                "printf 'client stdout\\n'\n"
                "printf '::error::client-injected::bad\\n'\n"
                "printf '::add-mask::client-injected\\n'\n"
                "printf '##[error]legacy-client-injected\\n'\n"
                "printf '::::odd-client-injected\\n'\n"
                f"printf 'key={key}\\n'\n"
                "printf '%05000d\\n' 0\n"
                "printf 'STDOUT_TAIL_MARKER\\n'\n"
                "printf 'client stderr\\n' >&2\n"
                "printf '::warning::client-stderr\\n' >&2\n"
                "exit 1\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
            completed, paths = self._run_proof(root, "claude-code", binary, key=key)
            argv = (paths["work"] / "argv.txt").read_text(encoding="utf-8").splitlines()
            log = paths["log"].read_text(encoding="ascii")
        self.assertEqual(completed.returncode, 1)
        self.assertIn("::error::first process failed", completed.stderr)
        stdout = completed.stdout
        self.assertIn(
            "[claude-code first] official client process unsuccessful: timed_out=false exit=1",
            stdout,
        )
        self.assertIn("[claude-code first] stdout (first 4096 of", stdout)
        self.assertIn("[claude-code first] stderr (", stdout)
        self.assertIn("| client stdout", stdout)
        self.assertIn("| client stderr", stdout)
        self.assertIn("[redacted]", stdout)
        self.assertNotIn(key, stdout)
        self.assertNotIn("STDOUT_TAIL_MARKER", stdout)
        self.assertNotIn("::", stdout)
        self.assertNotIn("##[", stdout)
        self.assertNotIn("#", stdout)
        self.assertNotIn("[claude-code version]", stdout)
        self.assertEqual(
            argv,
            [
                "-p", "Return the fixed local acknowledgment. first.",
                "--output-format", "text", "--tools", "", "--permission-mode",
                "dontAsk", "--strict-mcp-config", "--mcp-config", str(paths["empty_mcp"]),
            ],
        )
        self.assertIn("run_version\t0\t", log)
        self.assertIn("run_first\t1\t", log)
        self.assertNotIn("first_verify\t", log)

    def test_timeout_emits_bounded_diagnostic_with_partial_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "claude"
            binary.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then\n'
                '  printf "%s\\n" "2.1.355 (Claude Code)"\n'
                "  exit 0\n"
                "fi\n"
                "printf 'client hanging\\n'\n"
                "while true; do sleep 1; done\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
            completed, paths = self._run_proof(root, "claude-code", binary, timeout=0.2)
            log = paths["log"].read_text(encoding="ascii")
        self.assertEqual(completed.returncode, 1)
        self.assertIn(
            "[claude-code first] official client process unsuccessful: timed_out=true",
            completed.stdout,
        )
        self.assertIn("| client hanging", completed.stdout)
        self.assertIn("[claude-code first] stderr (0 bytes):", completed.stdout)
        self.assertNotIn("::", completed.stdout)
        self.assertIn("run_first_timeout\t124\n", log)

    def test_launch_failure_emits_labelled_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "missing-claude"
            completed, paths = self._run_proof(root, "claude-code", binary)
            log = paths["log"].read_text(encoding="ascii")
        self.assertEqual(completed.returncode, 1)
        self.assertIn(
            "[claude-code version] launch failed: FileNotFoundError:",
            completed.stdout,
        )
        self.assertNotIn("\n", completed.stdout.strip())
        self.assertNotIn("::", completed.stdout)
        self.assertIn("run_version_launch\t1\n", log)
        self.assertNotIn("run_version\t", log)


class ManualMatrixTests(unittest.TestCase):
    def _client(self, client_id: str) -> dict:
        return _clients()[client_id]

    def test_every_client_expands_all_six_items_on_the_native_scope(self) -> None:
        ctx = SimpleNamespace(platform="macos")
        expected = {
            "version": "requires_client_execution",
            "config_path": "requires_real_install",
            "config_read": "requires_config_read",
            "session_visibility_after_switch_back": "requires_login",
            "gateway_request": "requires_paid_request",
        }
        seen_reasons = set()
        for client in manifest()["clients"]:
            with self.subTest(client=client["id"]):
                result = verify.build_manual_verification(ctx, client, None)
                self.assertEqual(len(result["rows"]), 1)
                row = result["rows"][0]
                self.assertEqual(row["scope"], "native")
                self.assertEqual(row["status"], "pending_manual")
                self.assertIsNone(row["assertion"])
                self.assertEqual(set(row["items"]), set(verify.MANUAL_ITEMS))
                for item, entry in row["items"].items():
                    self.assertEqual(entry["status"], "pending_manual")
                    seen_reasons.add(entry["reason"])
                    if item == "restart":
                        expected_reason = (
                            "requires_restart_observation"
                            if client["kind"] == "cli"
                            else "requires_gui_click"
                        )
                    else:
                        expected_reason = expected[item]
                    self.assertEqual(entry["reason"], expected_reason)
                self.assertEqual(result["status"], "pending_manual")
        self.assertLessEqual(seen_reasons, set(verify.PENDING_REASONS))

    def test_windows_cli_clients_get_a_wsl_row_and_desktop_ones_do_not(self) -> None:
        ctx = SimpleNamespace(platform="windows")
        for client in manifest()["clients"]:
            with self.subTest(client=client["id"]):
                result = verify.build_manual_verification(ctx, client, None)
                scopes = [row["scope"] for row in result["rows"]]
                if client["kind"] == "cli":
                    self.assertEqual(scopes, ["native", "wsl"])
                    wsl = result["rows"][1]
                    for entry in wsl["items"].values():
                        self.assertEqual(entry["reason"], "requires_wsl_distribution")
                else:
                    self.assertEqual(scopes, ["native"])

    def test_reported_items_are_marked_as_manual_reports_with_evidence(self) -> None:
        ctx = SimpleNamespace(platform="macos")
        client = self._client("claude-code")
        result = verify.build_manual_verification(
            ctx,
            client,
            {("claude-code", "macos", "native"): _report_entry()},
        )
        row = result["rows"][0]
        for item in ("version", "config_path", "config_read", "restart",
                     "session_visibility_after_switch_back"):
            self.assertEqual(row["items"][item]["status"], "reported")
            self.assertEqual(row["items"][item]["assertion"], "manual_report")
            self.assertEqual(row["items"][item]["reported_by"], "manual")
            self.assertIn(
                row["items"][item]["evidence"], verify.EVIDENCE_BY_ITEM[item]
            )
        self.assertEqual(row["items"]["gateway_request"]["status"], "pending_manual")
        self.assertEqual(
            row["items"]["gateway_request"]["reason"], "requires_paid_request"
        )
        self.assertEqual(row["status"], "partially_reported")
        self.assertEqual(result["status"], "partially_reported")
        self.assertEqual(row["assertion"], "manual_report")
        self.assertEqual(row["checked_by"], "manual")

    def test_a_pack_cannot_mark_a_row_fully_reported(self) -> None:
        ctx = SimpleNamespace(platform="macos")
        for client in manifest()["clients"]:
            candidates = client["macos"]["config_candidates"]
            if not candidates:
                result = verify.build_manual_verification(ctx, client, {})
                self.assertNotEqual(result["status"], "reported", client["id"])
                continue
            observation = _report_entry(
                client_id=client["id"],
                path_declared=candidates[0],
                path_matches_declared=False,
                config_read=False,
                restart_needed=True,
                restart_mode="reopen",
                restart_evidence="restart-prompt",
                session_visible_after_switch_back=False,
            )
            result = verify.build_manual_verification(
                ctx, client, {(client["id"], "macos", "native"): observation}
            )
            with self.subTest(client=client["id"]):
                self.assertNotEqual(result["status"], "reported")


class ObservationValidationTests(unittest.TestCase):
    def _validate(self, entry: dict) -> dict:
        return verify._validate_observation(entry, _clients())

    def _assert_error(self, code: str, entry: dict) -> None:
        with self.assertRaises(verify.VerificationError) as caught:
            self._validate(entry)
        self.assertEqual(str(caught.exception), code)

    def test_a_complete_manual_report_is_accepted(self) -> None:
        entry = _report_entry()
        self.assertEqual(self._validate(entry), entry)

    def test_each_reported_field_requires_its_own_evidence_id(self) -> None:
        pairs = (
            ("version", "version_evidence"),
            ("path_declared", "path_evidence"),
            ("config_read", "read_evidence"),
            ("restart_needed", "restart_evidence"),
            ("session_visible_after_switch_back", "session_evidence"),
        )
        for _, evidence_field in pairs:
            entry = _report_entry()
            del entry[evidence_field]
            with self.subTest(evidence_field=evidence_field):
                self._assert_error("observations_evidence_required", entry)

    def test_evidence_ids_are_fixed_and_check_scoped(self) -> None:
        # An About-dialog id can never back a config-read claim.
        self._assert_error(
            "observations_evidence_invalid",
            _report_entry(read_evidence="about-dialog"),
        )
        self._assert_error(
            "observations_evidence_invalid",
            _report_entry(version_evidence="session-list"),
        )
        self._assert_error(
            "observations_evidence_invalid",
            _report_entry(path_evidence="cli-version"),
        )
        for value in ("evidence.txt", "/Users/someone/evidence.png", 7, None):
            with self.subTest(value=value):
                self._assert_error(
                    "observations_evidence_invalid",
                    _report_entry(read_evidence=value),
                )

    def test_evidence_without_an_assertion_is_refused(self) -> None:
        self._assert_error(
            "observations_evidence_without_assertion",
            _entry(read_evidence="config-effect"),
        )

    def test_redaction_attestation_is_required_for_every_report(self) -> None:
        missing = _report_entry()
        del missing["redaction_attested"]
        self._assert_error("observations_redaction_attestation_required", missing)
        self._assert_error(
            "observations_redaction_attestation_required",
            _report_entry(redaction_attested=False),
        )
        self._assert_error(
            "observations_redaction_attestation_invalid",
            _report_entry(redaction_attested="yes"),
        )
        # A pack with no reported field needs no attestation and reports nothing.
        self.assertEqual(self._validate(_entry()), _entry())

    def test_version_evidence_must_match_its_source(self) -> None:
        self._assert_error(
            "observations_version_evidence_mismatch",
            _report_entry(version_source="about_dialog"),
        )
        accepted = _report_entry(
            version_source="about_dialog", version_evidence="about-dialog"
        )
        self.assertEqual(self._validate(accepted), accepted)

    def test_restart_evidence_must_match_the_outcome(self) -> None:
        self._assert_error(
            "observations_restart_evidence_mismatch",
            _report_entry(
                restart_needed=True,
                restart_mode="reload",
                restart_evidence="no-restart-observed",
            ),
        )
        self._assert_error(
            "observations_restart_evidence_mismatch",
            _report_entry(restart_evidence="restart-prompt"),
        )
        accepted = _report_entry(
            restart_needed=True,
            restart_mode="reload",
            restart_evidence="restart-prompt",
        )
        self.assertEqual(self._validate(accepted), accepted)

    def test_client_id_type_is_checked_before_lookup(self) -> None:
        for value in (["claude-code"], {"id": "claude-code"}, 7, None, True):
            with self.subTest(value=value):
                self._assert_error(
                    "observations_client_id_invalid", _entry(client_id=value)
                )
        self._assert_error(
            "observations_unknown_client", _entry(client_id="not-a-client")
        )

    def test_unknown_platform_scope_and_checker_are_refused(self) -> None:
        self._assert_error("observations_platform_invalid", _entry(platform="linux"))
        self._assert_error("observations_scope_invalid", _entry(scope="container"))
        self._assert_error(
            "observations_checked_by_invalid", _entry(checked_by="automated")
        )

    def test_wsl_scope_is_windows_cli_only(self) -> None:
        self._assert_error("observations_scope_invalid", _entry(scope="wsl"))
        self._assert_error(
            "observations_scope_invalid",
            _entry(client_id="cursor", platform="windows", scope="wsl"),
        )
        accepted = _entry(
            client_id="codex",
            platform="windows",
            scope="wsl",
            redaction_attested=True,
            path_declared="~/.codex/config.toml",
            path_matches_declared=True,
            path_evidence="path-listing",
        )
        self.assertEqual(self._validate(accepted), accepted)

    def test_wsl_paths_use_linux_home_and_never_windows_templates(self) -> None:
        self._assert_error(
            "observations_path_not_wsl_scoped",
            _entry(
                client_id="codex",
                platform="windows",
                scope="wsl",
                redaction_attested=True,
                path_declared="%USERPROFILE%\\.codex\\config.toml",
                path_matches_declared=True,
                path_evidence="path-listing",
            ),
        )
        # A Linux home template is not a native Windows candidate either.
        self._assert_error(
            "observations_path_not_declared",
            _entry(
                client_id="codex",
                platform="windows",
                redaction_attested=True,
                path_declared="~/.codex/config.toml",
                path_matches_declared=True,
                path_evidence="path-listing",
            ),
        )

    def test_unknown_keys_and_bad_enums_are_refused(self) -> None:
        self._assert_error("observations_unknown_field", _entry(guess="value"))
        self._assert_error(
            "observations_version_source_invalid",
            _entry(
                version="1.2.3",
                version_source="guess",
                version_evidence="cli-version",
                redaction_attested=True,
            ),
        )
        self._assert_error(
            "observations_unknown_field", _entry(gateway_request="succeeded")
        )
        self._assert_error(
            "observations_restart_mode_invalid",
            _report_entry(
                restart_needed=True,
                restart_mode="reboot",
                restart_evidence="restart-prompt",
            ),
        )

    def test_version_must_be_a_bounded_numeric_release(self) -> None:
        for version in (
            "",
            "v1.2.3",
            "1.2",
            "01.2.3",
            "1.2.3.4",
            "1.2.3-rc.1",
            "1.2.3-internal-label",
            "1.2.3+private-build-marker",
            "1.2345678.3",
            "1.2.3 relative-or-absolute",
            "1.2.3\n",
            "1.2.3\nrm",
            "1.2" + "3" * 80,
        ):
            with self.subTest(version=version):
                self._assert_error(
                    "observations_version_invalid",
                    _entry(
                        version=version,
                        version_source="cli_output",
                        version_evidence="cli-version",
                        redaction_attested=True,
                    ),
                )
        self._assert_error(
            "observations_version_source_invalid",
            _entry(
                version="1.2.3",
                version_evidence="cli-version",
                redaction_attested=True,
            ),
        )

    def test_path_must_be_a_declared_candidate_and_paired(self) -> None:
        self._assert_error(
            "observations_path_not_declared",
            _entry(
                redaction_attested=True,
                path_declared="~/.claude/not-a-candidate.json",
                path_matches_declared=True,
                path_evidence="path-listing",
            ),
        )
        self._assert_error(
            "observations_path_incomplete",
            _entry(
                redaction_attested=True,
                path_declared="~/.claude/settings.json",
                path_evidence="path-listing",
            ),
        )
        # Evidence with no paired assertion is refused before the path check.
        self._assert_error(
            "observations_evidence_without_assertion",
            _entry(
                redaction_attested=True,
                path_matches_declared=True,
                path_evidence="path-listing",
            ),
        )

    def test_restart_flag_and_mode_must_agree(self) -> None:
        self._assert_error(
            "observations_restart_inconsistent",
            _report_entry(restart_needed=False, restart_mode="reload"),
        )
        self._assert_error(
            "observations_restart_inconsistent",
            _report_entry(restart_needed=True, restart_mode="none"),
        )
        self._assert_error(
            "observations_restart_mode_invalid",
            _report_entry(
                restart_needed=True,
                restart_mode="reboot",
                restart_evidence="restart-prompt",
            ),
        )
        self._assert_error(
            "observations_restart_incomplete",
            _entry(
                restart_needed=True,
                restart_evidence="restart-prompt",
                redaction_attested=True,
            ),
        )

    def test_boolean_fields_reject_strings(self) -> None:
        self._assert_error(
            "observations_read_invalid", _report_entry(config_read="yes")
        )
        self._assert_error(
            "observations_session_invalid",
            _report_entry(session_visible_after_switch_back="visible"),
        )


class ObservationPackTests(unittest.TestCase):
    def _load(self, pack: dict, platform: str = "macos"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pack.json"
            path.write_text(json.dumps(pack), encoding="utf-8")
            return verify.load_observations(path, manifest(), platform)

    def test_duplicate_entries_are_refused(self) -> None:
        pack = _pack([_entry(), _entry()])
        with self.assertRaises(verify.VerificationError) as caught:
            self._load(pack)
        self.assertEqual(str(caught.exception), "observations_duplicate_entry")

    def test_other_platform_entries_are_counted_not_used(self) -> None:
        pack = _pack(
            [
                _entry(
                    version="1.2.3",
                    version_source="cli_output",
                    version_evidence="cli-version",
                    redaction_attested=True,
                ),
                _entry(
                    client_id="codex",
                    platform="windows",
                    version="1.2.4",
                    version_source="cli_output",
                    version_evidence="cli-version",
                    redaction_attested=True,
                ),
            ]
        )
        index, ignored = self._load(pack, "macos")
        self.assertEqual(list(index), [("claude-code", "macos", "native")])
        self.assertEqual(ignored, 1)
        index_windows, ignored_windows = self._load(pack, "windows")
        self.assertEqual(sorted(index_windows), [("codex", "windows", "native")])
        # The claude-code entry above was written for macOS.
        self.assertEqual(ignored_windows, 1)

    def test_pack_shape_and_schema_are_strict(self) -> None:
        for pack in (
            [],
            {"schema_version": 2, "observations": [_entry()]},
            {"schema_version": 1, "observations": []},
            {"schema_version": 1, "observations": [], "extra": True},
            {"observations": [_entry()]},
        ):
            with self.subTest(pack=pack):
                with self.assertRaises(verify.VerificationError):
                    self._load(pack)


class ObservationEndToEndTests(FixtureHarness):
    def test_pack_marks_only_supplied_items_and_outputs_stay_sanitized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bob-secret-user-") as tmp_name:
            root = Path(tmp_name)
            sentinel = self._make_fixture(root)
            pack_path = root / "observations.json"
            pack_path.write_text(json.dumps(_pack([_report_entry()])), encoding="utf-8")
            out = root / "out"
            completed = self._run_fixture(
                root, out, ("--observations", str(pack_path))
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(sentinel.exists())

            doc = json.loads((out / "observations.json").read_text(encoding="utf-8"))
            self.assertTrue(doc["manual_verification"]["pack_provided"])
            self.assertEqual(doc["manual_verification"]["entries_used"], 1)
            self.assertEqual(doc["summary"]["manual_checks_reported"], 5)
            self.assertGreater(doc["summary"]["manual_checks_pending"], 0)
            for flag, value in doc["safety"].items():
                self.assertFalse(value, flag)

            by_id = {client["id"]: client for client in doc["clients"]}
            claude = by_id["claude-code"]["manual_verification"]["rows"][0]
            self.assertEqual(claude["status"], "partially_reported")
            self.assertEqual(claude["assertion"], "manual_report")
            self.assertEqual(claude["items"]["version"]["value"], "1.2.3")
            self.assertEqual(claude["items"]["version"]["evidence"], "cli-version")
            self.assertEqual(claude["items"]["config_read"]["read"], True)
            self.assertEqual(
                claude["items"]["config_read"]["evidence"], "config-effect"
            )
            self.assertEqual(claude["items"]["restart"]["mode"], "none")
            self.assertEqual(
                claude["items"]["restart"]["evidence"], "no-restart-observed"
            )
            self.assertEqual(
                claude["items"]["session_visibility_after_switch_back"][
                    "visible_after_switch_back"
                ],
                True,
            )
            self.assertEqual(
                claude["items"]["config_path"]["declared"], "~/.claude/settings.json"
            )
            self.assertEqual(
                claude["items"]["config_path"]["evidence"], "path-listing"
            )
            codex = by_id["codex"]["manual_verification"]["rows"][0]
            self.assertEqual(codex["status"], "pending_manual")

            report = (out / "report.md").read_text(encoding="utf-8")
            summary_path = root / "summary.md"
            self.assertFalse(summary_path.exists(), "collection must not publish a summary")
            validated = self._run_validator(out, summary_path)
            self.assertEqual(validated.returncode, 0, validated.stderr)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertEqual(summary, report + "\n")
            combined = report + summary + completed.stdout + completed.stderr
            self.assertIn("`1.2.3`（人工报告，证据 `cli-version`）", report)
            self.assertIn("match=true", report)
            self.assertIn("已读取", report)
            self.assertIn("无需重启", report)
            self.assertIn("可见", report)
            self.assertIn("人工报告", report)
            self.assertIn("`cli-version`", report)
            self.assertIn("`no-restart-observed`", report)
            self.assertIn("partially_reported", report)
            # The About-dialog id is not reused for other checks.
            self.assertNotIn("about-dialog", report)
            for forbidden in (str(root), "bob-secret-user", "SENTINEL_CONFIG_CONTENT"):
                self.assertNotIn(forbidden, combined)

    def test_private_version_is_rejected_without_echoing_or_writing_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            pack_path = root / "pack.json"
            pack_path.write_text(
                json.dumps(_pack([_report_entry(version="1.2.3+private-build-marker")])),
                encoding="utf-8",
            )
            out = root / "out"
            completed = self._run_fixture(root, out, ("--observations", str(pack_path)))
            self.assertEqual(completed.returncode, 2)
            self.assertTrue(completed.stderr == "error: observations_version_invalid\n")
            self.assertTrue(not completed.stdout)
            self.assertEqual(list(out.iterdir()), [])
            self.assertFalse((root / "summary.md").exists())

    def test_invalid_pack_fails_before_writing_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            self._make_fixture(root)
            pack_path = root / "observations.json"
            pack_path.write_text(
                json.dumps(
                    _pack(
                        [
                            _report_entry(
                                version_evidence="/absolute/evidence.txt"
                            )
                        ]
                    )
                ),
                encoding="utf-8",
            )
            out = root / "out"
            completed = self._run_fixture(
                root, out, ("--observations", str(pack_path))
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn("observations_evidence_invalid", completed.stderr)
            self.assertFalse((out / "observations.json").exists())

    def test_malformed_pack_types_exit_two(self) -> None:
        cases = (
            ("client-id-list", _pack([_entry(client_id=["claude-code"])]),
             "observations_client_id_invalid"),
            ("entry-not-object", _pack([["claude-code"]]),
             "observations_entry_invalid"),
        )
        for label, pack, code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp_name:
                root = Path(tmp_name)
                self._make_fixture(root)
                pack_path = root / "observations.json"
                pack_path.write_text(json.dumps(pack), encoding="utf-8")
                out = root / "out"
                completed = self._run_fixture(
                    root, out, ("--observations", str(pack_path))
                )
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertIn(code, completed.stderr)
                self.assertFalse((out / "observations.json").exists())

    def test_repo_confinement_applies_outside_fixture_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            pack_path = Path(tmp_name) / "pack.json"
            pack_path.write_text(
                json.dumps(
                    _pack(
                        [
                            _entry(
                                version="1.2.3",
                                version_source="cli_output",
                                version_evidence="cli-version",
                                redaction_attested=True,
                            )
                        ]
                    )
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["GITHUB_ACTIONS"] = "true"
            env["RUNNER_OS"] = "macOS"
            env.pop("GITHUB_STEP_SUMMARY", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_DIR / "verify.py"),
                    "--out",
                    str(Path(tmp_name) / "out"),
                    "--platform",
                    "macos",
                    "--no-probe-wsl",
                    "--observations",
                    str(pack_path),
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("observations_path_outside_repo", completed.stderr)


class EmittedOutputValidationTests(FixtureHarness):
    def _emit(self, root: Path, platform: str) -> Path:
        self._make_fixture(root)
        out = root / "out"
        completed = self._run_fixture(root, out, platform=platform)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return out

    def _tamper(self, out: Path, mutate) -> None:
        path = out / "observations.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        mutate(doc)
        path.write_text(json.dumps(doc), encoding="utf-8")

    def test_validator_accepts_the_real_emitted_macos_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out = self._emit(Path(tmp_name), "macos")
            completed = self._run_validator(out)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("valid: clients=27", completed.stdout)

    def test_validator_accepts_the_real_emitted_windows_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out = self._emit(Path(tmp_name), "windows")
            completed = self._run_validator(out)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("manual_rows=42", completed.stdout)

    def test_validator_rejects_rows_at_the_top_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out = self._emit(Path(tmp_name), "macos")

            def mutate(doc: dict) -> None:
                doc["manual_verification"]["rows"] = doc["clients"][0][
                    "manual_verification"
                ].pop("rows")

            self._tamper(out, mutate)
            completed = self._run_validator(out)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("manual_rows_at_top_level", completed.stderr)

    def test_validator_rejects_a_client_without_a_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out = self._emit(Path(tmp_name), "macos")
            self._tamper(
                out, lambda doc: doc["clients"][0].pop("manual_verification")
            )
            completed = self._run_validator(out)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("manual_matrix_missing", completed.stderr)

    def test_validator_rejects_a_wsl_row_with_a_windows_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out = self._emit(Path(tmp_name), "windows")

            def mutate(doc: dict) -> None:
                for client in doc["clients"]:
                    for row in client["manual_verification"]["rows"]:
                        if row["scope"] == "wsl":
                            item = row["items"]["config_path"]
                            item.update(
                                {
                                    "status": "reported",
                                    "assertion": "manual_report",
                                    "reported_by": "manual",
                                    "declared": "%USERPROFILE%\\.codex\\config.toml",
                                    "matches_declared": True,
                                    "evidence": "path-listing",
                                }
                            )
                            row["status"] = "partially_reported"
                            row["assertion"] = "manual_report"
                            row["checked_by"] = "manual"
                            return
                raise AssertionError("no wsl row emitted")

            self._tamper(out, mutate)
            completed = self._run_validator(out)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("manual_wsl_path_not_scoped", completed.stderr)

    def test_validator_rejects_evidence_from_another_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            self._make_fixture(root)
            pack_path = root / "pack.json"
            pack_path.write_text(
                json.dumps(_pack([_report_entry()])), encoding="utf-8"
            )
            out = root / "out"
            completed = self._run_fixture(
                root, out, ("--observations", str(pack_path))
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self._tamper(
                out,
                lambda doc: doc["clients"][0]["manual_verification"]["rows"][0][
                    "items"
                ]["version"].update({"evidence": "session-list"}),
            )
            completed = self._run_validator(out)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("manual_item_evidence_invalid", completed.stderr)

    def test_validator_rejects_private_version_without_echoing_or_publishing_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            pack_path = root / "pack.json"
            pack_path.write_text(json.dumps(_pack([_report_entry()])), encoding="utf-8")
            out = root / "out"
            collected = self._run_fixture(root, out, ("--observations", str(pack_path)))
            self.assertEqual(collected.returncode, 0, collected.stderr)
            self._tamper(
                out,
                lambda doc: doc["clients"][0]["manual_verification"]["rows"][0][
                    "items"
                ]["version"].update({"value": "1.2.3+private-build-marker"}),
            )
            summary = root / "validator-summary.md"
            completed = self._run_validator(out, summary)
            self.assertEqual(completed.returncode, 2)
            self.assertTrue(completed.stderr == "error: manual_version_invalid\n")
            self.assertTrue(not completed.stdout)
            self.assertFalse(summary.exists())

    def test_validator_does_not_publish_a_report_that_differs_from_validated_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            root = Path(tmp_name)
            out = self._emit(root, "macos")
            with (out / "report.md").open("a", encoding="utf-8") as handle:
                handle.write("1.2.3+private-build-marker\n")
            summary = root / "validator-summary.md"
            completed = self._run_validator(out, summary)
            self.assertEqual(completed.returncode, 2)
            self.assertTrue(completed.stderr == "error: report_document_mismatch\n")
            self.assertTrue(not completed.stdout)
            self.assertFalse(summary.exists())

    def test_validator_rejects_a_summary_mismatch_and_blank_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out = self._emit(Path(tmp_name), "macos")
            self._tamper(
                out,
                lambda doc: doc["summary"].update({"manual_checks_reported": 1}),
            )
            completed = self._run_validator(out)
            self.assertEqual(completed.returncode, 2)
            self.assertIn("manual_summary_mismatch", completed.stderr)

            (out / "observations.json").write_text(
                (out / "observations.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (out / "report.md").write_text("", encoding="utf-8")
            blank = self._run_validator(out)
        self.assertEqual(blank.returncode, 2)
        self.assertIn("report_empty", blank.stderr)


def _clients() -> dict:
    return {client["id"]: client for client in manifest()["clients"]}


def _entry(**overrides) -> dict:
    entry = {
        "client_id": "claude-code",
        "platform": "macos",
        "scope": "native",
        "checked_by": "manual",
    }
    entry.update(overrides)
    return entry


def _report_entry(**overrides) -> dict:
    entry = _entry(
        redaction_attested=True,
        version="1.2.3",
        version_source="cli_output",
        version_evidence="cli-version",
        path_declared="~/.claude/settings.json",
        path_matches_declared=True,
        path_evidence="path-listing",
        config_read=True,
        read_evidence="config-effect",
        restart_needed=False,
        restart_mode="none",
        restart_evidence="no-restart-observed",
        session_visible_after_switch_back=True,
        session_evidence="session-list",
    )
    entry.update(overrides)
    return entry


def _pack(entries: list[dict]) -> dict:
    return {"schema_version": 1, "observations": entries}


if __name__ == "__main__":
    unittest.main()
