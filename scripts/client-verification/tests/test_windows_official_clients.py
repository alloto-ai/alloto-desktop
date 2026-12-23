from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest import mock

VERIFY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(VERIFY_DIR))
import windows_official_clients as windows  # noqa: E402


def _pe_bytes(machine: int, size: int = 1_000_000) -> bytes:
    header = bytearray(size)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    header[0x40:0x44] = b"PE\0\0"
    header[0x44:0x46] = machine.to_bytes(2, "little")
    return bytes(header)


def _package(root: Path, relative: str, name: str, version: str) -> Path:
    directory = root / Path(relative)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "package.json").write_text(
        json.dumps({"name": name, "version": version}),
        encoding="utf-8",
    )
    return directory


def _artifact_tree(root: Path, client: str, version: str, arch: str) -> Path:
    spec = windows.CLIENTS[client]
    module_root = root / "node_modules"
    _package(module_root, spec.npm_package, spec.npm_package, version)
    platform = _package(
        module_root,
        spec.platform_dir.format(arch=arch),
        spec.platform_name.format(arch=arch),
        spec.platform_version.format(version=version, arch=arch),
    )
    binary = platform / spec.binary[arch]
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(_pe_bytes(windows.PE_MACHINES[arch]))
    return binary


class ClientSpecTests(unittest.TestCase):
    def test_expected_model_matches_the_shared_fixture(self) -> None:
        self.assertEqual(windows.EXPECTED_MODEL, windows.loopback.TEST_MODEL)

    def test_both_official_clients_resolve_only_native_windows_exes(self) -> None:
        for client in ("claude-code", "codex"):
            with self.subTest(client=client):
                spec = windows.CLIENTS[client]
                self.assertTrue(spec.npm_package.startswith("@"))
                for arch in ("x64", "arm64"):
                    self.assertTrue(spec.binary[arch].lower().endswith(".exe"))
                    self.assertNotIn(".cmd", spec.binary[arch].lower())
                    self.assertNotIn(".bat", spec.binary[arch].lower())
                    self.assertNotIn(".js", spec.binary[arch].lower())
                    self.assertNotIn("node", spec.binary[arch].lower())
                self.assertEqual(windows.expected_version(client, "1.2.3") in (
                    "1.2.3 (Claude Code)",
                    "codex-cli 1.2.3",
                ), True)

    def test_platform_package_names_and_versions_are_exact(self) -> None:
        claude = windows.CLIENTS["claude-code"]
        self.assertEqual(
            claude.platform_dir.format(arch="x64"),
            "@anthropic-ai/claude-code-win32-x64",
        )
        self.assertEqual(
            claude.platform_version.format(version="2.1.355", arch="x64"),
            "2.1.355",
        )
        codex = windows.CLIENTS["codex"]
        self.assertEqual(codex.platform_dir.format(arch="arm64"), "@openai/codex-win32-arm64")
        self.assertEqual(
            codex.platform_version.format(version="0.179.0", arch="arm64"),
            "0.179.0-win32-arm64",
        )
        self.assertEqual(codex.platform_name.format(arch="arm64"), "@openai/codex")
        self.assertEqual(
            codex.binary["arm64"],
            "vendor/aarch64-pc-windows-msvc/bin/codex.exe",
        )

    def test_claude_prompt_is_immediately_after_print(self) -> None:
        args = windows.client_argv(
            "claude-code", "Return local.", r"C:\root\empty-mcp.json", r"C:\root\work"
        )
        self.assertEqual(args[:2], ["-p", "Return local."])
        self.assertEqual(args.count("Return local."), 1)
        self.assertEqual(args[-2:], ["--mcp-config", r"C:\root\empty-mcp.json"])
        self.assertIn("--strict-mcp-config", args)
        self.assertIn("--tools", args)

    def test_codex_keeps_read_only_no_tools_flags(self) -> None:
        self.assertEqual(
            windows.client_argv(
                "codex", "Return local.", r"C:\root\empty-mcp.json", r"C:\root\work"
            ),
            [
                "exec",
                "--json",
                "--skip-git-repo-check",
                "--strict-config",
                "--sandbox",
                "read-only",
                "-C",
                r"C:\root\work",
                "Return local.",
            ],
        )

    def test_unknown_client_is_refused(self) -> None:
        with self.assertRaises(windows.AcceptanceError):
            windows.client_argv("cursor", "prompt", "mcp", "work")

    def test_product_writes_use_the_cli_with_key_on_stdin_only(self) -> None:
        for client in ("claude-code", "codex"):
            with self.subTest(client=client):
                configure = windows.cli_configure_argv(client)
                self.assertEqual(
                    configure, ["configure", "--client", client, "--key-stdin"]
                )
                self.assertNotIn("--key", configure)
                self.assertFalse(any("sk-" in token for token in configure))
                self.assertEqual(
                    windows.cli_undo_argv(client), ["undo", "--client", client]
                )
        self.assertEqual(windows.cli_undo_all_argv(), ["undo", "--all"])


class HostedRootTests(unittest.TestCase):
    def test_creates_a_private_smoke_child_directly_under_runner_temp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = windows.HostedRoot.create(base)
            self.assertEqual(root.root.parent, base)
            self.assertTrue(root.root.name.startswith(windows.SMOKE_PREFIX))
            self.assertEqual(
                len(root.root.name), len(windows.SMOKE_PREFIX) + windows.SMOKE_SUFFIX_LEN
            )
            self.assertEqual(root.home, root.root / "home")
            self.assertEqual(root.temp, root.root / "tmp")
            self.assertEqual(root.app_data, root.home / "AppData")
            self.assertEqual(root.roaming, root.app_data / "Roaming")
            self.assertEqual(root.local, root.app_data / "Local")
            self.assertEqual(
                root.core_state, root.local / "Alloto" / "desktop"
            )
            self.assertEqual(windows.HostedRoot.verify(base, root.root), root)

    def test_rejects_a_root_outside_the_smoke_template(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            for name in (
                "alloto-installed-smoke-short",
                "alloto-installed-smoke-Ab12c!",
                "other-Ab12cd",
            ):
                (base / name).mkdir()
                with self.subTest(name=name):
                    with self.assertRaises(windows.AcceptanceError):
                        windows.HostedRoot.verify(base, base / name)

    def test_rejects_a_symlinked_home(self) -> None:
        if os.name == "nt":
            self.skipTest("symlink creation needs a Windows privilege")
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = windows.HostedRoot.create(base)
            elsewhere = base / "elsewhere"
            elsewhere.mkdir()
            shutil.rmtree(root.home)
            root.home.symlink_to(elsewhere, target_is_directory=True)
            with self.assertRaises(windows.AcceptanceError):
                windows.HostedRoot.verify(base, root.root)

    def test_environment_keeps_clients_on_the_private_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = windows.HostedRoot.create(base)
            env = root.client_environment(
                arch="X64",
                endpoint_port=43123,
                source={
                    "SystemRoot": r"C:\Windows",
                    "PATH": r"C:\Windows\System32",
                    "GITHUB_ACTIONS": "true",
                    "RUNNER_ENVIRONMENT": "github-hosted",
                    "RUNNER_OS": "Windows",
                    "RUNNER_ARCH": "X64",
                    "RUNNER_TEMP": str(base),
                    "CLAUDE_CONFIG_DIR": r"C:\real\.claude",
                    "CODEX_HOME": r"C:\real\.codex",
                    "ANTHROPIC_API_KEY": "ambient-must-not-forward",
                    "OPENAI_API_KEY": "ambient-must-not-forward",
                },
            )
            self.assertEqual(env["HOME"], str(root.home))
            self.assertEqual(env["USERPROFILE"], str(root.home))
            self.assertEqual(env["APPDATA"], str(root.roaming))
            self.assertEqual(env["LOCALAPPDATA"], str(root.local))
            self.assertEqual(env["TEMP"], str(root.temp))
            self.assertEqual(env["TMP"], str(root.temp))
            self.assertEqual(env["ALLOTO_TEST_ENDPOINT_PORT"], "43123")
            self.assertEqual(env["RUNNER_ARCH"], "X64")
            self.assertNotIn("CLAUDE_CONFIG_DIR", env)
            self.assertNotIn("CODEX_HOME", env)
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertEqual(
                root.client_environment(
                    arch="x64", endpoint_port=43123, source={"RUNNER_ARCH": "X64"}
                )["RUNNER_ARCH"],
                "X64",
            )

    def test_uppercase_native_environment_is_matched_without_widening(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = windows.HostedRoot.create(base)
            source = {
                "SYSTEMROOT": r"C:\Windows",
                "SYSTEMDRIVE": "C:",
                "WINDIR": r"C:\Windows",
                "COMSPEC": r"C:\Windows\System32\cmd.exe",
                "PATHEXT": ".COM;.EXE;.BAT;.CMD",
                "PROCESSOR_ARCHITECTURE": "AMD64",
                "NUMBER_OF_PROCESSORS": "4",
                "OS": "Windows_NT",
                "PATH": r"C:\Windows\System32",
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_OS": "Windows",
                "RUNNER_ARCH": "X64",
                "RUNNER_TEMP": str(base),
                "OPENAI_API_KEY": "ambient-must-not-forward",
                "CLAUDE_CONFIG_DIR": r"C:\real\.claude",
            }
            env = root.client_environment(
                arch="x64", endpoint_port=43123, source=source
            )
            for name in windows.SYSTEM_ENV:
                if name.upper() in source:
                    self.assertEqual(env[name], source[name.upper()])
            self.assertEqual(env["SystemRoot"], r"C:\Windows")
            self.assertEqual(env["SystemDrive"], "C:")
            self.assertEqual(env["RUNNER_ARCH"], "X64")
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("CLAUDE_CONFIG_DIR", env)

    def test_hosted_markers_require_windows_and_a_known_arch(self) -> None:
        valid = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "Windows",
            "RUNNER_ARCH": "ARM64",
            "RUNNER_TEMP": r"C:\hosted",
        }
        self.assertEqual(windows.require_hosted_windows(valid), "arm64")
        for name, value in (
            ("GITHUB_ACTIONS", "false"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("RUNNER_OS", "macOS"),
            ("RUNNER_ARCH", "X86"),
        ):
            broken = dict(valid)
            broken[name] = value
            with self.subTest(name=name):
                with self.assertRaises(windows.AcceptanceError):
                    windows.require_hosted_windows(broken)
        with self.assertRaises(windows.AcceptanceError):
            windows.require_hosted_windows({**valid, "OPENAI_API_KEY": "x"})


class WindowsPrivateDirectoryTests(unittest.TestCase):
    SID = "S-1-5-21-1000-2000-3000-1001"
    PATH = Path(r"C:\runner\alloto-installed-smoke-Ab12cd")

    @staticmethod
    def _windows_os(name: str = "nt") -> SimpleNamespace:
        return SimpleNamespace(
            name=name,
            path=SimpleNamespace(
                join=lambda *parts: "\\".join(parts),
                exists=lambda _path: True,
            ),
            environ={"SystemRoot": r"C:\Windows"},
        )

    def test_binds_exact_owner_and_protected_dacl_with_one_set_acl(self) -> None:
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(
                windows, "_windows_user_sid", return_value=self.SID
            ) as user_sid,
            mock.patch.object(
                windows.subprocess, "run", return_value=mock.Mock(returncode=0)
            ) as run,
        ):
            windows._private_windows_directory(self.PATH)
        user_sid.assert_called_once_with()
        self.assertEqual(run.call_count, 1)
        call = run.call_args
        powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        arguments = call.args[0]
        self.assertEqual(
            arguments[:5],
            [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command"],
        )
        self.assertEqual(len(arguments), 6)
        script = arguments[-1]
        self.assertIn(
            "New-Object System.Security.AccessControl.DirectorySecurity", script
        )
        self.assertIn(
            "$acl.SetSecurityDescriptorSddlForm($env:ALLOTO_ACL_SDDL, $sections)",
            script,
        )
        self.assertIn(
            "Set-Acl -LiteralPath $env:ALLOTO_ACL_TARGET -AclObject $acl", script
        )
        self.assertNotIn("Sacl", script)
        self.assertNotIn("Audit", script)
        self.assertNotIn("Get-Acl", script)
        self.assertNotIn("icacls", script)
        self.assertNotIn(str(self.PATH), script)
        self.assertNotIn(self.SID, script)
        env = call.kwargs["env"]
        self.assertEqual(env["ALLOTO_ACL_TARGET"], str(self.PATH))
        self.assertEqual(
            env["ALLOTO_ACL_SDDL"],
            f"O:{self.SID}D:PAI(A;OICI;FA;;;{self.SID})",
        )
        self.assertEqual(
            env["PSModulePath"],
            r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
        )
        for name in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"):
            self.assertNotIn(name, env)
        self.assertEqual(call.kwargs["stdin"], windows.subprocess.DEVNULL)
        self.assertTrue(call.kwargs["capture_output"])
        self.assertFalse(call.kwargs["check"])

    def test_exact_descriptor_replaces_retained_builtin_admin_ace(self) -> None:
        # The hosted x64 Codex root kept an explicit (A;;FA;;;BA) ACE beside
        # the current-user grant after icacls /inheritance:r /grant:r. The
        # replacement descriptor carries only the token SID's OI/CI FullControl.
        retained = (
            f"O:{self.SID}G:{self.SID}"
            f"D:PAI(A;;FA;;;BA)(A;OICI;FA;;;{self.SID})"
        )
        exact = windows._windows_private_sddl(self.SID)
        self.assertIn("(A;;FA;;;BA)", retained)
        self.assertEqual(exact, f"O:{self.SID}D:PAI(A;OICI;FA;;;{self.SID})")
        self.assertNotIn("BA", exact)
        self.assertNotIn("G:", exact)
        self.assertEqual(exact.count("("), 1)
        self.assertEqual(exact.count("A;OICI;FA;;;" + self.SID), 1)
        self.assertTrue(exact.startswith(f"O:{self.SID}D:PAI("))

    def test_set_acl_failure_aborts(self) -> None:
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(windows, "_windows_user_sid", return_value=self.SID),
            mock.patch.object(
                windows.subprocess, "run", return_value=mock.Mock(returncode=5)
            ) as run,
        ):
            with self.assertRaisesRegex(
                windows.AcceptanceError, "windows_private_acl_failed"
            ):
                windows._private_windows_directory(self.PATH)
        self.assertEqual(run.call_count, 1)

    def test_set_acl_launch_failure_aborts(self) -> None:
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(windows, "_windows_user_sid", return_value=self.SID),
            mock.patch.object(
                windows.subprocess, "run", side_effect=OSError("denied")
            ) as run,
        ):
            with self.assertRaisesRegex(
                windows.AcceptanceError, "windows_private_acl_failed"
            ):
                windows._private_windows_directory(self.PATH)
        self.assertEqual(run.call_count, 1)

    def test_invalid_sid_aborts_before_powershell(self) -> None:
        for bad in (
            f"{self.SID})(A;;FA;;;BA",
            "S-1-5-21\n::error::injected",
            "not-a-sid",
        ):
            with (
                self.subTest(sid=bad),
                mock.patch.object(windows, "os", self._windows_os()),
                mock.patch.object(windows, "_windows_user_sid", return_value=bad),
                mock.patch.object(windows.subprocess, "run") as run,
            ):
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "windows_user_sid_unavailable"
                ):
                    windows._private_windows_directory(self.PATH)
                run.assert_not_called()

    def test_whoami_sid_parsing_rejects_injected_values(self) -> None:
        for stdout in (
            "RUNNER\\runneruser,S-1-5-21-1)(A;;FA;;;BA\r\n",
            "RUNNER\\runneruser,not-a-sid\r\n",
        ):
            completed = mock.Mock(returncode=0, stdout=stdout)
            with (
                self.subTest(stdout=stdout),
                mock.patch.object(windows, "os", self._windows_os()),
                mock.patch.object(windows.subprocess, "run", return_value=completed),
            ):
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "windows_user_sid_unavailable"
                ):
                    windows._windows_user_sid()

    def test_is_a_noop_off_windows(self) -> None:
        with (
            mock.patch.object(windows, "os", SimpleNamespace(name="posix")),
            mock.patch.object(windows, "_windows_user_sid") as user_sid,
            mock.patch.object(windows.subprocess, "run") as run,
        ):
            windows._private_windows_directory(self.PATH)
        user_sid.assert_not_called()
        run.assert_not_called()

    def test_hosted_root_binds_only_its_generated_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            calls: list[Path] = []
            with mock.patch.object(
                windows, "_private_windows_directory", side_effect=calls.append
            ):
                root = windows.HostedRoot.create(base)
            self.assertEqual(
                calls,
                [
                    root.root,
                    root.home,
                    root.temp,
                    root.app_data,
                    root.roaming,
                    root.local,
                ],
            )
            for path in calls:
                self.assertNotEqual(path, base)
                self.assertIn(base, path.parents)
                self.assertTrue(path == root.root or root.root in path.parents)
            self.assertEqual(windows.HostedRoot.verify(base, root.root), root)
            self.assertEqual(root.home, root.root / "home")
            self.assertEqual(root.roaming, root.home / "AppData" / "Roaming")
            self.assertEqual(root.local, root.home / "AppData" / "Local")

    def test_hosted_root_creation_aborts_when_exact_acl_binding_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            failure = windows.AcceptanceError("windows_private_acl_failed")
            with mock.patch.object(
                windows, "_private_windows_directory", side_effect=[None, failure]
            ) as bind:
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "windows_private_acl_failed"
                ):
                    windows.HostedRoot.create(base)
            self.assertEqual(bind.call_count, 2)
            for call in bind.call_args_list:
                self.assertIn(base, call.args[0].parents)


class WindowsAclDiagnosticTests(unittest.TestCase):
    TOKEN_SID = "S-1-5-21-4444444444-5555555555-6666666666-1002"
    OWNER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
    ROOT = PureWindowsPath(r"C:\runner\alloto-installed-smoke-Ab12cd")

    @classmethod
    def _root(cls) -> windows.HostedRoot:
        root = cls.ROOT
        home = root / "home"
        app_data = home / "AppData"
        return windows.HostedRoot(
            root.parent,
            root,
            home,
            root / "tmp",
            app_data,
            app_data / "Roaming",
            app_data / "Local",
        )

    @staticmethod
    def _windows_os() -> SimpleNamespace:
        return SimpleNamespace(
            name="nt",
            path=SimpleNamespace(
                join=lambda *parts: "\\".join(parts),
                exists=lambda _path: True,
            ),
            environ={"SystemRoot": r"C:\Windows"},
        )

    @staticmethod
    def _completed(
        stdout: bytes | str = b"", stderr: bytes | str = b"", returncode: int = 0
    ) -> SimpleNamespace:
        return SimpleNamespace(
            stdout=stdout,
            stderr=stderr,
            returncode=returncode,
        )

    def _whoami(self) -> SimpleNamespace:
        return self._completed(
            stdout=f"RUNNER\\runneruser,{self.TOKEN_SID}\r\n"
        )

    def _acl_payload(self, **overrides: object) -> bytes:
        data: dict[str, object] = {
            "owner_sid": self.OWNER_SID,
            "sddl": (
                f"O:{self.OWNER_SID}G:{self.OWNER_SID}"
                f"D:PAI(A;OICI;FA;;;{self.OWNER_SID})"
            ),
            "protected": True,
            "canonical": True,
            "entries": [
                {
                    "identity": self.OWNER_SID,
                    "rights": "FullControl",
                    "access": "Allow",
                    "inherited": False,
                    "inheritance": "ContainerInherit, ObjectInherit",
                    "propagation": "None",
                }
            ],
        }
        data.update(overrides)
        return json.dumps(data).encode("utf-8")

    def test_targets_are_exact_and_scoped_to_the_generated_root(self) -> None:
        root = self._root()
        settings = root.home / ".claude" / "settings.json"
        config = root.home / ".codex" / "config.toml"
        self.assertEqual(
            windows._windows_acl_targets(root, "claude-code"),
            (
                ("root", root.root),
                ("claude-settings-json", settings),
                ("claude-settings-parent", settings.parent),
            ),
        )
        self.assertEqual(
            windows._windows_acl_targets(root, "codex"),
            (
                ("root", root.root),
                ("codex-config-toml", config),
                ("codex-config-parent", config.parent),
            ),
        )
        for client in ("claude-code", "codex"):
            for _label, path in windows._windows_acl_targets(root, client):
                self.assertTrue(path == root.root or root.root in path.parents)

    def test_is_inert_off_windows_or_outside_hosted_x64(self) -> None:
        root = self._root()
        for os_module, arch in (
            (SimpleNamespace(name="posix"), "x64"),
            (self._windows_os(), "arm64"),
        ):
            with (
                self.subTest(arch=arch),
                mock.patch.object(windows, "os", os_module),
                mock.patch.object(windows.subprocess, "run") as run,
                contextlib.redirect_stdout(io.StringIO()) as capture,
            ):
                windows.emit_windows_fixture_acl_diagnostic(root, "codex", arch)
            run.assert_not_called()
            self.assertEqual(capture.getvalue(), "")

    def test_prints_token_owner_sddl_control_and_entries_for_exact_paths(self) -> None:
        root = self._root()
        acl = self._acl_payload()
        results = [self._whoami(), self._completed(acl), self._completed(acl), self._completed(acl)]
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(windows.subprocess, "run", side_effect=results) as run,
            contextlib.redirect_stdout(io.StringIO()) as capture,
        ):
            windows.emit_windows_fixture_acl_diagnostic(root, "codex", "x64")
        text = capture.getvalue()
        self.assertIn(
            f"[windows-fixture-acl] client=codex arch=x64 token_sid={self.TOKEN_SID}",
            text,
        )
        self.assertEqual(text.count("owner_sid="), 3)
        self.assertEqual(text.count("sddl="), 3)
        self.assertEqual(text.count("entry=0 "), 3)
        self.assertIn("protected=true canonical=true", text)
        self.assertIn("inherited=false", text)
        self.assertIn("inheritance=ContainerInherit, ObjectInherit", text)
        self.assertIn("propagation=None", text)
        for label, path in windows._windows_acl_targets(root, "codex"):
            safe_path = windows._safe_acl_value(path)
            self.assertIn(f"[windows-fixture-acl] target={label} path={safe_path}", text)

        powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        power_calls = run.call_args_list[1:]
        self.assertEqual(len(power_calls), 3)
        self.assertEqual(
            [call.args[0][0] for call in power_calls], [powershell] * 3
        )
        for call, (_label, path) in zip(
            power_calls, windows._windows_acl_targets(root, "codex")
        ):
            arguments = call.args[0]
            self.assertIn("-NoLogo", arguments)
            self.assertIn("-NoProfile", arguments)
            self.assertIn("-NonInteractive", arguments)
            self.assertIn("Get-Acl -LiteralPath $env:ALLOTO_ACL_TARGET", arguments[-1])
            self.assertNotIn("Get-Content", arguments[-1])
            self.assertNotIn("USERPROFILE", arguments[-1])
            self.assertNotIn(str(path), arguments[-1])
            self.assertEqual(call.kwargs["env"]["ALLOTO_ACL_TARGET"], str(path))
            self.assertEqual(
                call.kwargs["env"]["PSModulePath"],
                r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
            )
            for name in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"):
                self.assertNotIn(name, call.kwargs["env"])
            self.assertEqual(call.kwargs["stdin"], windows.subprocess.DEVNULL)
            self.assertTrue(call.kwargs["capture_output"])
            self.assertFalse(call.kwargs["check"])

    def test_output_is_bounded_and_neutralizes_workflow_syntax(self) -> None:
        root = self._root()
        entries = [
            {
                "identity": "I" * 300 + f"::error::injected-{index}",
                "rights": "FullControl",
                "access": "Allow",
                "inherited": False,
                "inheritance": "None",
                "propagation": "None",
            }
            for index in range(20)
        ]
        payload = self._acl_payload(
            owner_sid="S-1-5-21\n::error::owner\r##[warning]legacy\x1b\x00#",
            sddl="D:PAI" + ":" * 5000 + "::add-mask::#",
            entries=entries,
        )
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(
                windows.subprocess,
                "run",
                side_effect=[
                    self._whoami(),
                    self._completed(payload),
                    self._completed(payload),
                    self._completed(payload),
                ],
            ),
            contextlib.redirect_stdout(io.StringIO()) as capture,
        ):
            windows.emit_windows_fixture_acl_diagnostic(root, "claude-code", "x64")
        text = capture.getvalue()
        for forbidden in ("::", "##[", "#", "\x1b", "\x00", "\r"):
            self.assertNotIn(forbidden, text)
        self.assertIn(r"\x3a\x3aerror", text)
        self.assertIn(r"\x23\x23[warning]", text)
        self.assertIn("...", text)
        self.assertIn("truncated=true", text)
        targets = windows._windows_acl_targets(root, "claude-code")
        self.assertEqual(len(targets), 3)
        self.assertLessEqual(
            len(text.encode("utf-8")),
            len(targets) * (windows.DIAGNOSTIC_LIMIT + 256),
        )

    def test_acl_entries_are_capped(self) -> None:
        root = self._root()
        entries = [
            {
                "identity": self.OWNER_SID,
                "rights": "FullControl",
                "access": "Allow",
                "inherited": False,
                "inheritance": "None",
                "propagation": "None",
            }
            for _ in range(20)
        ]
        payload = self._acl_payload(entries=entries)
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(
                windows.subprocess,
                "run",
                side_effect=[
                    self._whoami(),
                    self._completed(payload),
                    self._completed(payload),
                    self._completed(payload),
                ],
            ),
            contextlib.redirect_stdout(io.StringIO()) as capture,
        ):
            windows.emit_windows_fixture_acl_diagnostic(root, "claude-code", "x64")
        text = capture.getvalue()
        self.assertIn("entry=15 ", text)
        self.assertNotIn("entry=16 ", text)
        self.assertIn("entries_truncated=4", text)

    def test_claude_diagnostic_reads_settings_and_parent_targets(self) -> None:
        root = self._root()
        acl = self._acl_payload()
        results = [
            self._whoami(),
            self._completed(acl),
            self._completed(acl),
            self._completed(acl),
        ]
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(windows.subprocess, "run", side_effect=results) as run,
            contextlib.redirect_stdout(io.StringIO()) as capture,
        ):
            windows.emit_windows_fixture_acl_diagnostic(root, "claude-code", "x64")
        text = capture.getvalue()
        self.assertIn("client=claude-code arch=x64", text)
        power_calls = run.call_args_list[1:]
        self.assertEqual(len(power_calls), 3)
        self.assertEqual(
            [call.kwargs["env"]["ALLOTO_ACL_TARGET"] for call in power_calls],
            [
                str(path)
                for _label, path in windows._windows_acl_targets(root, "claude-code")
            ],
        )
        for label, path in windows._windows_acl_targets(root, "claude-code"):
            self.assertIn(
                f"[windows-fixture-acl] target={label} path={windows._safe_acl_value(path)}",
                text,
            )
        for call in power_calls:
            self.assertNotIn("ALLOTO_ACL_SDDL", call.kwargs["env"])

    def test_acl_read_failure_is_safe_and_nonfatal(self) -> None:
        root = self._root()
        failure = self._completed(
            stdout=b"stdout::error::#\x1b",
            stderr=b"denied\n::warning::injected##[\x00",
            returncode=5,
        )
        with (
            mock.patch.object(windows, "os", self._windows_os()),
            mock.patch.object(
                windows.subprocess,
                "run",
                side_effect=[self._whoami(), failure, failure, failure],
            ),
            contextlib.redirect_stdout(io.StringIO()) as capture,
        ):
            windows.emit_windows_fixture_acl_diagnostic(root, "claude-code", "x64")
        text = capture.getvalue()
        self.assertIn("target=root", text)
        self.assertIn("acl_read_failed exit=5", text)
        for forbidden in ("::", "##[", "#", "\x1b", "\x00", "\r"):
            self.assertNotIn(forbidden, text)


class FixtureTests(unittest.TestCase):
    def _root(self, directory: str) -> windows.HostedRoot:
        return windows.HostedRoot.create(Path(directory).resolve())

    def test_claude_fixture_has_only_the_one_settings_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            originals = windows.write_fixtures(root, "claude-code")
            self.assertEqual(set(originals), {root.home / ".claude/settings.json"})
            document = json.loads(originals[next(iter(originals))])
            self.assertEqual(document["env"]["ANTHROPIC_MODEL"], windows.EXPECTED_MODEL)
            self.assertEqual(document["editor"], {"fontSize": 14})

    def test_codex_fixture_preserves_unrelated_toml_and_opaque_auth(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            originals = windows.write_fixtures(root, "codex")
            config = originals[root.home / ".codex/config.toml"]
            auth = originals[root.home / ".codex/auth.json"]
            self.assertEqual(config, b'approval_policy = "never"\n')
            self.assertEqual(auth, b"\x00synthetic-official-auth\xff")

    def test_write_fixtures_leaves_seeded_client_configs_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            with mock.patch.object(windows, "_private_windows_directory") as bind:
                windows.write_fixtures(root, "claude-code")
                windows.write_fixtures(root, "codex")
            bind.assert_not_called()

    def test_claude_configured_values_are_exact_and_keep_the_model(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            windows.write_fixtures(root, "claude-code")
            path = root.home / ".claude/settings.json"
            document = json.loads(path.read_text(encoding="utf-8"))
            document["env"].update(
                {
                    "ANTHROPIC_BASE_URL": "http://127.0.0.1:43123",
                    "ANTHROPIC_AUTH_TOKEN": "synthetic-key",
                    "ALLOTO_MANAGED": "1",
                }
            )
            path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(path, 0o600)
            windows.verify_configured(root, "claude-code", "synthetic-key", 43123)
            document["env"]["ANTHROPIC_BASE_URL"] = "https://api.alloto.ai"
            path.write_text(json.dumps(document), encoding="utf-8")
            if os.name != "nt":
                os.chmod(path, 0o600)
            with self.assertRaises(windows.AcceptanceError):
                windows.verify_configured(root, "claude-code", "synthetic-key", 43123)

    def test_codex_configured_values_are_exact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            windows.write_fixtures(root, "codex")
            config = root.home / ".codex/config.toml"
            config.write_text(
                'approval_policy = "never"\n'
                'openai_base_url = "http://127.0.0.1:43123/v1"\n'
                f'model = "{windows.EXPECTED_MODEL}"\n',
                encoding="utf-8",
            )
            (root.home / ".codex/auth.json").write_text(
                json.dumps({"OPENAI_API_KEY": "synthetic-key"}) + "\n",
                encoding="utf-8",
            )
            for path in (config, root.home / ".codex/auth.json"):
                if os.name != "nt":
                    os.chmod(path, 0o600)
            windows.verify_configured(root, "codex", "synthetic-key", 43123)
            (root.home / ".codex/auth.json").write_text(
                json.dumps({"OPENAI_API_KEY": "other-key"}) + "\n", encoding="utf-8"
            )
            if os.name != "nt":
                os.chmod(root.home / ".codex/auth.json", 0o600)
            with self.assertRaises(windows.AcceptanceError):
                windows.verify_configured(root, "codex", "synthetic-key", 43123)

    def test_restore_requires_exact_original_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            originals = windows.write_fixtures(root, "codex")
            windows.verify_restored(originals)
            config = root.home / ".codex/config.toml"
            config.write_text('model = "changed"\n', encoding="utf-8")
            with self.assertRaises(windows.AcceptanceError):
                windows.verify_restored(originals)
            config.unlink()
            with self.assertRaises(windows.AcceptanceError):
                windows.verify_restored(originals)

    def test_restore_also_rejects_a_key_in_cli_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            originals = windows.write_fixtures(root, "claude-code")
            output = root.root / "configure.err"
            output.write_bytes(b"noise synthetic-key noise")
            with self.assertRaises(windows.AcceptanceError):
                windows.verify_restored(
                    originals, key="synthetic-key", outputs=[output]
                )
            output.write_bytes(b"clean")
            windows.verify_restored(
                originals, key="synthetic-key", outputs=[output]
            )


class LedgerTests(unittest.TestCase):
    def _rows(self) -> list[dict]:
        return [
            {
                "request_id": 1,
                "method": "GET",
                "path": "/v1/models",
                "authenticated": True,
                "model": None,
                "status": 200,
                "rejected": None,
                "phase": None,
            },
            {
                "request_id": 2,
                "method": "POST",
                "path": "/v1/messages",
                "authenticated": True,
                "model": windows.EXPECTED_MODEL,
                "status": 200,
                "rejected": None,
                "phase": "first",
            },
            {
                "request_id": 3,
                "method": "POST",
                "path": "/v1/messages",
                "authenticated": True,
                "model": windows.EXPECTED_MODEL,
                "status": 200,
                "rejected": None,
                "phase": "restarted",
            },
        ]

    def test_exact_requests_are_accepted(self) -> None:
        rows = self._rows()
        windows.validate_ledger(rows)
        windows.assert_no_prompt_requests(rows[:1])
        self.assertEqual(windows.assert_phase_requests(rows[1:2], "claude-code", "first"), [2])
        self.assertEqual(
            windows.assert_phase_requests(rows[2:], "claude-code", "restarted"), [3]
        )

    def test_wrong_key_model_phase_or_path_is_refused(self) -> None:
        for field, value in (
            ("authenticated", False),
            ("model", "other-model"),
            ("phase", "restarted"),
            ("path", "/v1/responses"),
            ("rejected", "bad_key"),
        ):
            rows = self._rows()
            rows[1][field] = value
            with self.subTest(field=field):
                with self.assertRaises(windows.AcceptanceError):
                    windows.assert_phase_requests(rows[1:2], "claude-code", "first")

    def test_rejected_prompt_posts_cannot_hide_behind_a_right_request(self) -> None:
        rows = self._rows()
        rejected = {
            "request_id": 2,
            "method": "POST",
            "path": "/v1/messages",
            "authenticated": False,
            "model": None,
            "status": 401,
            "rejected": "auth",
            "phase": None,
        }
        self.assertEqual(windows.prompt_rows([rejected]), [rejected])
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_no_prompt_requests([rejected])
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_phase_requests([rejected, rows[1]], "claude-code", "first")
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_phase_requests(
                [rows[1]], "claude-code", "first", model="other-model"
            )

    def test_final_ledger_refuses_uncredited_late_or_rejected_posts(self) -> None:
        rows = self._rows()
        verified = {2: "first", 3: "restarted"}
        windows.assert_complete_prompt_ledger(rows, "claude-code", verified)

        late = {
            "request_id": 4,
            "method": "POST",
            "path": "/v1/messages",
            "authenticated": True,
            "model": windows.EXPECTED_MODEL,
            "status": 200,
            "rejected": None,
            "phase": "first",
        }
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_complete_prompt_ledger(
                rows + [late], "claude-code", verified
            )

        rejected = {
            **rows[1],
            "authenticated": False,
            "status": 401,
            "rejected": "auth",
        }
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_complete_prompt_ledger(
                [rows[0], rejected, rows[2]], "claude-code", verified
            )

        with self.assertRaises(windows.AcceptanceError):
            windows.assert_complete_prompt_ledger(rows[:2], "claude-code", verified)

        mismatched = [dict(row) for row in rows]
        mismatched[2]["phase"] = "first"
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_complete_prompt_ledger(
                mismatched, "claude-code", verified
            )

    def test_missing_or_non_sequential_requests_are_refused(self) -> None:
        with self.assertRaises(windows.AcceptanceError):
            windows.validate_ledger(
                [{"request_id": 2, "method": "GET", "path": "/v1/models",
                  "authenticated": True, "rejected": None}]
            )
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_phase_requests(self._rows()[:1], "claude-code", "first")
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_no_prompt_requests(self._rows())

    def test_codex_uses_responses_and_rejects_a_message_request(self) -> None:
        rows = self._rows()
        for row in rows[1:]:
            row["path"] = "/v1/responses"
        windows.assert_phase_requests(rows[1:2], "codex", "first")
        rows[1]["path"] = "/v1/messages"
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_phase_requests(rows[1:2], "codex", "first")


class CodexEventPolicyTests(unittest.TestCase):
    def test_compact_and_spaced_tool_web_and_file_events_are_refused(self) -> None:
        for event in (
            b"command_execution",
            b"mcp_tool_call",
            b"file_change",
            b"web_search",
        ):
            for payload in (
                b'{"type":"' + event + b'"}',
                b'{"type": "' + event + b'"}',
                b'{"item":{"type":"' + event + b'"}}',
                b'{"type":\n"' + event + b'"}',
            ):
                with self.subTest(event=event, payload=payload):
                    with self.assertRaises(windows.AcceptanceError):
                        windows.assert_codex_event_policy(payload)

    def test_ordinary_message_events_still_pass(self) -> None:
        windows.assert_codex_event_policy(
            b'{"type":"item.completed","item":{"type":"message","text":"ok"}}\n'
        )
        windows.assert_codex_event_policy(b'{"type":"turn.completed"}\n')


class WorkflowContractTests(unittest.TestCase):
    @staticmethod
    def _powershell_steps(text: str) -> list[str]:
        steps: list[str] = []
        lines = text.splitlines()
        index = 0
        while index < len(lines):
            line = lines[index]
            stripped = line.lstrip()
            if not stripped.startswith("- "):
                index += 1
                continue
            indent = len(line) - len(stripped)
            end = index + 1
            while end < len(lines):
                candidate = lines[end]
                candidate_stripped = candidate.lstrip()
                if candidate_stripped and len(candidate) - len(candidate_stripped) <= indent:
                    break
                end += 1
            block = "\n".join(lines[index:end])
            if re.search(r"(?im)^\s*shell:\s*(?:pwsh|powershell)\s*$", block):
                steps.append(block)
            index = end
        return steps

    def test_manual_workflow_keeps_the_reviewed_boundary(self) -> None:
        workflow = (
            VERIFY_DIR.parents[1]
            / ".github"
            / "workflows"
            / "desktop-official-windows-client-acceptance.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("name: desktop-official-windows-client-acceptance", workflow)
        self.assertIn("workflow_dispatch:", workflow)
        for forbidden in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
            "secrets.",
            "actions/upload-artifact",
            "api.alloto.ai",
        ):
            self.assertNotIn(forbidden, workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertIn("- windows-2022", workflow)
        self.assertIn("- windows-11-arm", workflow)
        self.assertIn("- claude-code", workflow)
        self.assertIn("- codex", workflow)
        self.assertIn("reviewed_sha:", workflow)
        self.assertIn("desktop-official-windows-client-acceptance.yml@refs/heads/main", workflow)
        self.assertIn("windows_official_clients.py accept", workflow)
        self.assertIn("id: profile-after", workflow)
        self.assertIn(
            "PROFILE_OUTCOME: ${{ steps.profile-after.outcome }}", workflow
        )
        self.assertIn("$env:PROFILE_OUTCOME -eq 'success'", workflow)

    def test_powershell_steps_avoid_readonly_home_and_install_uses_fixture_home(self) -> None:
        workflow_dir = VERIFY_DIR.parents[1] / ".github" / "workflows"
        home_assignment = re.compile(
            r"(?i)\$(?:(?:global|script|local|private):)?(?:home\b|\{home\})\s*"
            r"(?:[+\-*/%]?=)(?!=)"
        )
        checked = 0
        for path in sorted(workflow_dir.glob("*.yml")):
            for step in self._powershell_steps(path.read_text(encoding="utf-8")):
                checked += 1
                self.assertIsNone(
                    home_assignment.search(step),
                    f"{path.name}: PowerShell step assigns read-only $HOME",
                )
        self.assertGreater(checked, 0)

        workflow = (
            workflow_dir / "desktop-official-windows-client-acceptance.yml"
        ).read_text(encoding="utf-8")
        install = next(
            step
            for step in self._powershell_steps(workflow)
            if "- name: Select and install the latest official win32 client" in step
        )
        self.assertIn("$fixtureHome = Join-Path $root 'home'", install)
        self.assertIn("$roaming = Join-Path $fixtureHome 'AppData\\Roaming'", install)
        self.assertIn("$local = Join-Path $fixtureHome 'AppData\\Local'", install)
        self.assertIn("-Path $fixtureHome, $roaming, $local", install)
        self.assertIn("$env:HOME = $fixtureHome", install)
        self.assertIn("$env:USERPROFILE = $fixtureHome", install)
        self.assertNotRegex(install, r"(?i)\$home\b")


class ReportTests(unittest.TestCase):
    def test_configure_and_undo_reports_are_strict(self) -> None:
        configure = {
            "schema_version": 1,
            "command": "configure",
            "results": [
                {"client_id": "codex", "scope": "native", "state": "configured",
                 "can_undo": True, "error": None}
            ],
        }
        windows.assert_cli_report(configure, "configure", "codex")
        undo = {
            "schema_version": 1,
            "command": "undo",
            "results": [
                {"client_id": "codex", "scope": "native", "state": "not_configured",
                 "can_undo": False, "error": None}
            ],
        }
        windows.assert_cli_report(undo, "undo", "codex")
        undo["results"][0]["state"] = "error"
        with self.assertRaises(windows.AcceptanceError):
            windows.assert_cli_report(undo, "undo", "codex")


class DiagnosticTests(unittest.TestCase):
    def test_failure_diagnostic_is_bounded_redacted_and_neutralized(self) -> None:
        key = b"alloto-synthetic-synthetic-clipboard-key-not-a-credential"
        stdout = (
            b"stdout-first\n::error::injected::bad\n::add-mask::injected\n"
            + key
            + b"\n"
            + b"A" * 10000
            + b"\nSTDOUT_TAIL_MARKER\n"
        )
        stderr = b"stderr-first\n\x1b[31m::warning::colored\x07\x00\n" + key
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            windows.emit_failure_diagnostic(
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
        self.assertNotIn("##[", text)
        self.assertNotIn("#", text)
        for control in ("\x1b", "\x07", "\x00"):
            self.assertNotIn(control, text)
        self.assertLess(len(text.encode("utf-8")), 2 * 4096 + 512)

    def test_key_straddling_the_display_limit_is_redacted(self) -> None:
        key = b"alloto-synthetic-synthetic-clipboard-key-not-a-credential"
        stdout = b"A" * (4096 - 10) + key + b"B" * 200
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            windows.emit_failure_diagnostic(
                "claude-code", "first", 1, False, stdout, b"", key
            )
        text = capture.getvalue()
        self.assertNotIn(key[:10].decode("ascii"), text)
        self.assertIn("[redacted]", text)

    def test_launch_failure_neutralizes_both_syntaxes(self) -> None:
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            windows.emit_launch_failure(
                "codex",
                "first",
                OSError("##[error]legacy ::warning::modern :::: ##### tail"),
            )
        detail = capture.getvalue().split("OSError: ", 1)[1]
        self.assertNotIn(":", detail)
        self.assertNotIn("#", detail)
        self.assertIn("\\x23\\x23[error]legacy", detail)
        self.assertIn("\\x3a\\x3a\\x3a\\x3a", detail)


class NativeArtifactTests(unittest.TestCase):
    def test_pe_machine_reads_without_executing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.exe"
            path.write_bytes(_pe_bytes(0x8664))
            self.assertEqual(windows.pe_machine(path), 0x8664)
            path.write_bytes(b"not a pe")
            with self.assertRaises(windows.AcceptanceError):
                windows.pe_machine(path)

    def test_resolves_one_native_binary_for_both_architectures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = _artifact_tree(root, "claude-code", "2.1.355", "x64")
            artifact = windows.resolve_native_binary(
                root, "claude-code", version="2.1.355", arch="x64"
            )
            self.assertEqual(artifact.path, expected.resolve())
            self.assertEqual(artifact.version, "2.1.355")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = _artifact_tree(root, "codex", "0.179.0", "arm64")
            artifact = windows.resolve_native_binary(
                root, "codex", version="0.179.0", arch="arm64"
            )
            self.assertEqual(artifact.path, expected.resolve())

    def test_rejects_a_wrong_machine_version_or_shell_shim(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = _artifact_tree(root, "claude-code", "2.1.355", "x64")
            binary.write_bytes(_pe_bytes(0xAA64))
            with self.assertRaises(windows.AcceptanceError):
                windows.resolve_native_binary(
                    root, "claude-code", version="2.1.355", arch="x64"
                )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _artifact_tree(root, "codex", "0.179.0", "x64")
            with self.assertRaises(windows.AcceptanceError):
                windows.resolve_native_binary(
                    root, "codex", version="0.179.1", arch="x64"
                )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = windows.CLIENTS["claude-code"]
            module_root = root / "node_modules"
            _package(module_root, spec.npm_package, spec.npm_package, "2.1.355")
            platform = _package(
                module_root,
                spec.platform_dir.format(arch="x64"),
                spec.platform_name.format(arch="x64"),
                "2.1.355",
            )
            # A shim in place of the native image is never selected.
            (platform / "claude.cmd").write_text("@echo off\n", encoding="ascii")
            with self.assertRaises(windows.AcceptanceError):
                windows.resolve_native_binary(
                    root, "claude-code", version="2.1.355", arch="x64"
                )

    def test_rejects_a_duplicate_matching_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _artifact_tree(root, "claude-code", "2.1.355", "x64")
            top = root / "node_modules" / "@anthropic-ai" / "claude-code"
            nested = _package(
                top / "node_modules",
                "@anthropic-ai/claude-code-win32-x64",
                "@anthropic-ai/claude-code-win32-x64",
                "2.1.355",
            )
            nested_binary = nested / "claude.exe"
            nested_binary.write_bytes(_pe_bytes(0x8664))
            with self.assertRaises(windows.AcceptanceError):
                windows.resolve_native_binary(
                    root, "claude-code", version="2.1.355", arch="x64"
                )

    def test_registry_metadata_is_exact(self) -> None:
        windows.verify_registry_metadata(
            "claude-code",
            "2.1.355",
            "https://registry.npmjs.org/@anthropic-ai/claude-code/-/claude-code-2.1.355.tgz",
        )
        for tarball in (
            "https://example.invalid/pkg.tgz",
            "https://registry.npmjs.org/pkg.tgz/",
            "",
        ):
            with self.subTest(tarball=tarball):
                with self.assertRaises(windows.AcceptanceError):
                    windows.verify_registry_metadata("claude-code", "2.1.355", tarball)
        with self.assertRaises(windows.AcceptanceError):
            windows.verify_registry_metadata("claude-code", "2.1.355; rm -rf /", "https://registry.npmjs.org/x.tgz")


class ProfileTests(unittest.TestCase):
    def test_snapshot_detects_byte_and_missing_entry_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / ".claude").mkdir()
            (home / ".claude/settings.json").write_text("{}\n", encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".codex/auth.json").write_bytes(b"secret")
            before = windows.profile_snapshot(home)
            self.assertEqual(before, windows.profile_snapshot(home))
            (home / ".claude/settings.json").write_text("{}\n\n", encoding="utf-8")
            self.assertNotEqual(before, windows.profile_snapshot(home))
            (home / ".codex/auth.json").unlink()
            changed = windows.profile_snapshot(home)
            self.assertNotEqual(before, changed)

    def test_snapshot_hashes_a_link_target_without_following_it(self) -> None:
        if os.name == "nt":
            self.skipTest("symlink creation needs a Windows privilege")
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / ".claude").mkdir()
            outside = home / "outside"
            outside.write_text("outside\n", encoding="utf-8")
            (home / ".claude/settings.json").symlink_to(outside)
            digest = windows.profile_snapshot(home)
            outside.write_text("changed\n", encoding="utf-8")
            self.assertEqual(digest, windows.profile_snapshot(home))


_FAKE_CLI = r'''#!/usr/bin/env python3
import json
import os
import pathlib
import shutil
import sys

home = pathlib.Path(os.environ["USERPROFILE"])
command = sys.argv[1]
client = sys.argv[sys.argv.index("--client") + 1]
backup = home / ".fake-backup"


def report(state):
    print(json.dumps({
        "schema_version": 1,
        "command": command,
        "results": [{
            "client_id": client,
            "scope": "native",
            "state": state,
            "can_undo": state == "configured",
            "error": None,
        }],
    }))


if command == "configure":
    key = sys.stdin.read().strip()
    port = os.environ["ALLOTO_TEST_ENDPOINT_PORT"]
    backup.mkdir(exist_ok=True)
    if client == "claude-code":
        path = home / ".claude/settings.json"
        shutil.copy2(path, backup / "settings.json")
        document = json.loads(path.read_text(encoding="utf-8"))
        document["env"].update({
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}",
            "ANTHROPIC_AUTH_TOKEN": key,
            "ALLOTO_MANAGED": "1",
        })
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    else:
        config = home / ".codex/config.toml"
        auth = home / ".codex/auth.json"
        shutil.copy2(config, backup / "config.toml")
        shutil.copy2(auth, backup / "auth.json")
        config.write_text(
            config.read_text(encoding="utf-8")
            + f'openai_base_url = "http://127.0.0.1:{port}/v1"\n'
            + 'model = "alloto-loopback-fixture-model"\n',
            encoding="utf-8",
        )
        auth.write_text(json.dumps({"OPENAI_API_KEY": key}) + "\n", encoding="utf-8")
    report("configured")
elif command == "undo":
    if client == "claude-code":
        shutil.copy2(backup / "settings.json", home / ".claude/settings.json")
    else:
        shutil.copy2(backup / "config.toml", home / ".codex/config.toml")
        shutil.copy2(backup / "auth.json", home / ".codex/auth.json")
    report("not_configured")
else:
    raise SystemExit(2)
'''

_FAKE_CLIENT = r'''#!/usr/bin/env python3
import json
import os
import pathlib
import sys
import tomllib
import urllib.request

home = pathlib.Path(os.environ["USERPROFILE"])
port = os.environ["ALLOTO_TEST_ENDPOINT_PORT"]
claude = (home / ".claude" / "settings.json").is_file()
if "--version" in sys.argv:
    print("2.1.355 (Claude Code)" if claude else "codex-cli 0.179.0")
    raise SystemExit(0)
if claude:
    prompt = sys.argv[sys.argv.index("-p") + 1]
    document = json.loads((home / ".claude/settings.json").read_text(encoding="utf-8"))
    env = document["env"]
    key, model = env["ANTHROPIC_AUTH_TOKEN"], env["ANTHROPIC_MODEL"]
    path = "/v1/messages"
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "stream": True}
else:
    prompt = sys.argv[-1]
    config = tomllib.loads((home / ".codex/config.toml").read_text(encoding="utf-8"))
    key = json.loads((home / ".codex/auth.json").read_text(encoding="utf-8"))["OPENAI_API_KEY"]
    model = config["model"]
    path = "/v1/responses"
    body = {"model": model, "input": [{"role": "user", "content": [{"type": "input_text", "text": prompt}]}], "stream": True}
request = urllib.request.Request(
    f"http://127.0.0.1:{port}{path}",
    data=json.dumps(body).encode("utf-8"),
    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(request, timeout=10) as response:
    response.read()
print("ok" if claude else '{"type":"ok"}')
'''

_FAKE_FAILING_CLIENT = _FAKE_CLIENT.replace(
    'request = urllib.request.Request(',
    'raise SystemExit(1)\nrequest = urllib.request.Request(',
)

_LATE_UNDO = '''elif command == "undo":
    # Inert regression injection: this POST lands after every phase check.
    import urllib.request
    request = urllib.request.Request(
        "http://127.0.0.1:%s/v1/messages" % os.environ["ALLOTO_TEST_ENDPOINT_PORT"],
        data=b'{"model":"uncredited","messages":[]}',
        headers={"Authorization": "Bearer uncredited"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            response.read()
    except Exception:
        pass
'''
_FAKE_LATE_CLI = _FAKE_CLI.replace('elif command == "undo":\n', _LATE_UNDO)


@unittest.skipIf(os.name == "nt", "POSIX fake executables use a shebang")
class AcceptanceOrchestrationTests(unittest.TestCase):
    def _write(self, path: Path, text: str) -> Path:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return path

    def _env(self, root: Path) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "Windows",
            "RUNNER_ARCH": "X64",
            "RUNNER_TEMP": str(root),
            "SystemRoot": os.environ.get("SystemRoot", "/"),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }

    def test_acceptance_refuses_a_shell_shaped_or_mismatched_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
            shell = self._write(root / "client-fake.cmd", "@echo off\n")
            with self.assertRaises(windows.AcceptanceError) as caught:
                windows.accept(
                    client_id="claude-code",
                    runner_temp=root,
                    runner_env=self._env(root),
                    alloto_binary=cli,
                    client_binary=shell,
                    version="2.1.355",
                    arch="x64",
                )
            self.assertIn("client_binary_not_native_exe", str(caught.exception))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
            binary = self._write(root / "client-fake.exe", _FAKE_CLIENT)
            with self.assertRaises(windows.AcceptanceError) as caught:
                windows.accept(
                    client_id="claude-code",
                    runner_temp=root,
                    runner_env=self._env(root),
                    alloto_binary=cli,
                    client_binary=binary,
                    version="2.1.355",
                    arch="arm64",
                )
            self.assertIn("runner_arch_mismatch", str(caught.exception))

    def test_acl_diagnostic_runs_before_configure_without_hiding_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
            binary = self._write(root / "client-fake.exe", _FAKE_CLIENT)
            events: list[tuple[object, ...]] = []
            original_run = windows.run_product_cli

            def diagnostic(hosted_root, client_id, arch):
                events.append(("diagnostic", client_id, arch, hosted_root.root))

            def run_cli(binary, argv, **kwargs):
                events.append(("cli", argv[0]))
                if argv[0] == "configure":
                    return windows.subprocess.CompletedProcess(
                        [str(binary), *argv],
                        1,
                        stdout=b"",
                        stderr=b"configure refused",
                    )
                return original_run(binary, argv, **kwargs)

            with (
                mock.patch.object(
                    windows, "emit_windows_fixture_acl_diagnostic", diagnostic
                ),
                mock.patch.object(windows, "run_product_cli", run_cli),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "configure_failed"
                ):
                    windows.accept(
                        client_id="codex",
                        runner_temp=root,
                        runner_env=self._env(root),
                        alloto_binary=cli,
                        client_binary=binary,
                        version="0.179.0",
                        arch="x64",
                    )
            self.assertEqual(events[0][0], "diagnostic")
            self.assertEqual(events[0][1:3], ("codex", "x64"))
            self.assertEqual(Path(events[0][3]).parent, root)
            self.assertEqual(events[1], ("cli", "configure"))

    def test_configure_two_fresh_processes_and_undo_restore_exact_bytes(self) -> None:
        for client in ("claude-code", "codex"):
            with self.subTest(client=client), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
                binary = self._write(root / "client-fake.exe", _FAKE_CLIENT)
                result = windows.accept(
                    client_id=client,
                    runner_temp=root,
                    runner_env=self._env(root),
                    alloto_binary=cli,
                    client_binary=binary,
                    version="2.1.355" if client == "claude-code" else "0.179.0",
                    arch="x64",
                )
                proof = Path(result["root"]) / "proof"
                self.assertTrue((proof / "summary.md").is_file())
                self.assertTrue((proof / "evidence.json").is_file())
                ledger = (proof / "proof.steps").read_text(encoding="ascii")
                for row in (
                    "configure\t0",
                    "run_version\t0",
                    "run_first\t0",
                    "run_restarted\t0",
                    "undo\t0",
                    "undo_verify\t0",
                ):
                    self.assertIn(row, ledger)
                originals = windows.fixture_files(client)
                for relative, expected in originals.items():
                    live = Path(result["root"]) / "home" / Path(relative)
                    self.assertEqual(live.read_bytes(), expected)

    def test_codex_official_children_bind_only_the_fixture_codex_home(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
            binary = self._write(root / "client-fake.exe", _FAKE_CLIENT)
            runner_env = {
                **self._env(root),
                "CODEX_HOME": r"C:\real\.codex",
                "CLAUDE_CONFIG_DIR": r"C:\real\.claude",
            }
            original_run_client = windows.run_client
            original_run_cli = windows.run_product_cli
            client_envs: dict[str, dict[str, str]] = {}
            cli_envs: dict[str, dict[str, str]] = {}

            def run_client(**kwargs):
                client_envs[kwargs["label"]] = dict(kwargs["env"])
                return original_run_client(**kwargs)

            def run_cli(binary, argv, **kwargs):
                cli_envs[argv[0]] = dict(kwargs["env"])
                return original_run_cli(binary, argv, **kwargs)

            with (
                mock.patch.object(windows, "run_client", run_client),
                mock.patch.object(windows, "run_product_cli", run_cli),
            ):
                result = windows.accept(
                    client_id="codex",
                    runner_temp=root,
                    runner_env=runner_env,
                    alloto_binary=cli,
                    client_binary=binary,
                    version="0.179.0",
                    arch="x64",
                )
            fixture_root = Path(result["root"])
            proof = fixture_root / "proof"
            expected_codex_home = str(proof / "client-home" / ".codex")
            self.assertTrue((Path(expected_codex_home) / "config.toml").is_file())
            self.assertTrue((Path(expected_codex_home) / "auth.json").is_file())
            for label in ("first", "restarted"):
                self.assertEqual(
                    client_envs[label].get("CODEX_HOME"), expected_codex_home
                )
                self.assertNotIn(r"C:\real\.codex", client_envs[label].values())
            for label in ("configure", "undo"):
                self.assertNotIn("CODEX_HOME", cli_envs[label])
                self.assertNotIn("CLAUDE_CONFIG_DIR", cli_envs[label])
            hosted = windows.HostedRoot.verify(root, fixture_root)
            port = int(client_envs["first"]["ALLOTO_TEST_ENDPOINT_PORT"])
            baseline = hosted.client_environment(
                arch="x64",
                endpoint_port=port,
                source=runner_env,
                home=proof / "client-home",
                temp_dir=proof / "client-tmp",
            )
            for label in ("first", "restarted"):
                self.assertEqual(
                    {
                        name: value
                        for name, value in client_envs[label].items()
                        if name != "CODEX_HOME"
                    },
                    baseline,
                )
            client_envs.clear()
            cli_envs.clear()
            with (
                mock.patch.object(windows, "run_client", run_client),
                mock.patch.object(windows, "run_product_cli", run_cli),
            ):
                windows.accept(
                    client_id="claude-code",
                    runner_temp=root,
                    runner_env=runner_env,
                    alloto_binary=cli,
                    client_binary=binary,
                    version="2.1.355",
                    arch="x64",
                )
            for label in ("version", "first", "restarted"):
                self.assertNotIn("CODEX_HOME", client_envs[label])
                self.assertNotIn("CLAUDE_CONFIG_DIR", client_envs[label])
            for label in ("configure", "undo"):
                self.assertNotIn("CODEX_HOME", cli_envs[label])

    def test_acceptance_refuses_an_uncredited_post_after_the_last_check(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cli = self._write(root / "alloto-fake.exe", _FAKE_LATE_CLI)
            binary = self._write(root / "client-fake.exe", _FAKE_CLIENT)
            with self.assertRaises(windows.AcceptanceError) as caught:
                windows.accept(
                    client_id="claude-code",
                    runner_temp=root,
                    runner_env=self._env(root),
                    alloto_binary=cli,
                    client_binary=binary,
                    version="2.1.355",
                    arch="x64",
                )
            self.assertIn("prompt_request_unverified", str(caught.exception))
            smoke = list(root.glob("alloto-installed-smoke-*"))
            self.assertEqual(len(smoke), 1)
            proof = smoke[0] / "proof"
            self.assertFalse((proof / "summary.md").exists())
            steps = (proof / "proof.steps").read_text(encoding="ascii")
            for step in (
                "run_version\t0",
                "run_first\t0",
                "run_restarted\t0",
                "undo\t0",
                "undo_verify\t0",
            ):
                self.assertIn(step, steps)
            rows = json.loads((proof / "evidence.json").read_text(encoding="utf-8"))
            late = [
                row
                for row in rows
                if row["method"] == "POST" and row["phase"] is None
            ]
            self.assertEqual(len(late), 1)
            self.assertIsNotNone(late[0]["rejected"])

    def test_final_verdict_requires_admitted_handlers_to_drain(self) -> None:
        loopback = windows.loopback
        run_cli = windows.run_product_cli
        body_model = loopback._LoopbackHandler._body_model
        server_close = loopback.LoopbackServer.server_close
        late_body = json.dumps({
            "model": loopback.TEST_MODEL,
            "messages": [{"role": "user", "content": "Ordinary synthetic prompt."}],
            "stream": True,
        }).encode("utf-8")

        for stall in (False, True):
            with self.subTest(stall=stall), tempfile.TemporaryDirectory() as directory:
                entered = threading.Event()
                release = threading.Event()
                listener_closed = threading.Event()
                connection = None
                fixture = None

                def delay_response(handler, body):
                    nonlocal fixture
                    if body == late_body:
                        # Hold an ordinary admitted request just before its ledger write.
                        fixture = handler.server
                        entered.set()
                        release.wait(10)
                    return body_model(handler, body)

                def notify_close(server):
                    server_close(server)
                    listener_closed.set()

                def request_during_undo(binary, argv, **kwargs):
                    nonlocal connection
                    result = run_cli(binary, argv, **kwargs)
                    if argv[0] == "undo":
                        port = int(kwargs["env"]["ALLOTO_TEST_ENDPOINT_PORT"])
                        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        connection.request("POST", loopback.MESSAGES_PATH, late_body, {
                            "Authorization": f"Bearer {loopback.TEST_API_KEY}",
                            "Content-Type": "application/json",
                        })
                        self.assertTrue(entered.wait(5))
                    return result

                root = Path(directory).resolve()
                cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
                binary = self._write(root / "client-fake.exe", _FAKE_CLIENT)
                try:
                    with (
                        mock.patch.object(loopback._LoopbackHandler, "_body_model", delay_response),
                        mock.patch.object(loopback.LoopbackServer, "server_close", notify_close),
                        mock.patch.object(windows, "run_product_cli", request_during_undo),
                        mock.patch.object(windows, "read_ledger", wraps=windows.read_ledger) as read_ledger,
                        mock.patch.object(
                            loopback, "HANDLER_DRAIN_TIMEOUT_SECONDS", 0.25 if stall else 5, create=True
                        ),
                        ThreadPoolExecutor(max_workers=1) as worker,
                    ):
                        verdict = worker.submit(
                            windows.accept, client_id="claude-code", runner_temp=root,
                            runner_env=self._env(root), alloto_binary=cli, client_binary=binary,
                            version="2.1.355", arch="x64",
                        )
                        try:
                            self.assertTrue(listener_closed.wait(5))
                            if stall:
                                with self.assertRaisesRegex(windows.AcceptanceError, "fixture_drain_timeout"):
                                    verdict.result(timeout=5)
                                read_ledger.assert_not_called()
                                self.assertEqual(connection.sock.recv(1), b"")
                            else:
                                with self.assertRaises(FutureTimeoutError):
                                    verdict.result(timeout=0.25)
                                release.set()
                                with self.assertRaisesRegex(windows.AcceptanceError, "prompt_request_unverified"):
                                    verdict.result(timeout=5)
                                self.assertEqual(connection.getresponse().status, 200)
                            (proof,) = root.glob("alloto-installed-smoke-*/proof")
                            self.assertFalse((proof / "summary.md").exists())
                            self.assertIn("undo_verify\t0", (proof / "proof.steps").read_text())
                        finally:
                            release.set()
                finally:
                    if fixture is not None:
                        fixture.stop()
                    if connection is not None:
                        connection.close()

    def test_failed_client_still_runs_undo_and_restores_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cli = self._write(root / "alloto-fake.exe", _FAKE_CLI)
            binary = self._write(root / "client-fake.exe", _FAKE_FAILING_CLIENT)
            with self.assertRaises(windows.AcceptanceError) as caught:
                windows.accept(
                    client_id="codex",
                    runner_temp=root,
                    runner_env=self._env(root),
                    alloto_binary=cli,
                    client_binary=binary,
                    version="0.179.0",
                    arch="x64",
                )
            self.assertIn("first_process_failed", str(caught.exception))
            smoke = list(root.glob("alloto-installed-smoke-*"))
            self.assertEqual(len(smoke), 1)
            proof = smoke[0] / "proof"
            ledger = (proof / "proof.steps").read_text(encoding="ascii")
            self.assertIn("configure\t0", ledger)
            self.assertIn("run_first\t1", ledger)
            self.assertIn("undo\t0", ledger)
            self.assertIn("undo_verify\t0", ledger)
            originals = windows.fixture_files("codex")
            for relative, expected in originals.items():
                live = smoke[0] / "home" / Path(relative)
                self.assertEqual(live.read_bytes(), expected)


def _trial_env(root: Path, profile: Path, **overrides: str) -> dict[str, str]:
    env = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Windows",
        "RUNNER_ARCH": "X64",
        "RUNNER_TEMP": str(root),
        "GITHUB_WORKFLOW": windows.TRIAL_WORKFLOW,
        "GITHUB_WORKFLOW_REF": windows.TRIAL_WORKFLOW_REF,
        "GITHUB_REPOSITORY": windows.TRIAL_REPOSITORY,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": windows.TRIAL_BRANCH_REF,
        "GITHUB_SHA": "a" * 64,
        "REVIEWED_SHA": "a" * 64,
        "USERPROFILE": str(profile),
        "SystemRoot": os.environ.get("SystemRoot", "/"),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    env.update(overrides)
    return env


def _png_fixture(width: int = 1080, height: int = 700, *, pixel: bytes = b"\x00\x00\x00") -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")

    header = width.to_bytes(4, "big") + height.to_bytes(4, "big") + b"\x08\x02\x00\x00\x00"
    rows = (b"\x00" + pixel * width) * height
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def _ocr_token(
    line: int,
    text: str,
    x: float,
    y: float,
    width: float = 70.0,
    height: float = 18.0,
) -> dict[str, object]:
    return {
        "line": line,
        "text": text,
        "x": x,
        "y": y,
        "width": width,
        "height": height,
    }


def _driver_line(payload: dict[str, object]) -> bytes:
    encoded = base64.b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return f"{windows._DRIVER_RESULT_PREFIX}{encoded}\n".encode("ascii")


class TrialGuardTests(unittest.TestCase):
    def test_trial_launch_admits_only_exact_hosted_windows_x64_trial_branch_and_sha(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            profile = base / "profile"
            profile.mkdir()
            env = _trial_env(base, profile)
            self.assertEqual(windows.require_trial_launch(env), "x64")
            self.assertEqual(
                windows.require_trial_launch({**env, "REVIEWED_SHA": "b" * 40, "GITHUB_SHA": "b" * 40}),
                "x64",
            )
            for name, value, code in (
                ("GITHUB_WORKFLOW", "other", "trial_workflow"),
                (
                    "GITHUB_WORKFLOW_REF",
                    "alloto-ai/alloto-desktop/.github/workflows/desktop-probe.yml@refs/heads/main",
                    "trial_workflow_ref",
                ),
                ("GITHUB_REPOSITORY", "other/repo", "trial_repository"),
                ("GITHUB_EVENT_NAME", "push", "trial_event"),
                ("GITHUB_REF", "refs/heads/main", "trial_branch"),
                ("GITHUB_REF", windows.TRIAL_BRANCH_REF + " ", "trial_branch"),
                ("REVIEWED_SHA", "A" * 64, "trial_reviewed_sha_invalid"),
                ("REVIEWED_SHA", "a" * 63, "trial_reviewed_sha_invalid"),
                ("REVIEWED_SHA", "a" * 32, "trial_reviewed_sha_invalid"),
                ("REVIEWED_SHA", "b" * 40, "trial_reviewed_sha_mismatch"),
                ("GITHUB_SHA", "b" * 64, "trial_reviewed_sha_mismatch"),
                ("RUNNER_ARCH", "ARM64", "trial_arch_invalid"),
                ("RUNNER_ARCH", "x64", "runner_arch_invalid"),
                ("RUNNER_OS", "Windows ", "not_windows_runner"),
                ("RUNNER_ENVIRONMENT", "self-hosted", "not_hosted_runner"),
                ("GITHUB_ACTIONS", "false", "not_github_actions"),
                ("ANTHROPIC_API_KEY", "not-a-real-key", "ambient_credential_environment"),
            ):
                with self.subTest(name=name, value=value):
                    with self.assertRaises(windows.AcceptanceError) as caught:
                        windows.require_trial_launch({**env, name: value})
                    self.assertIn(code, str(caught.exception))


class TrialFixtureTests(unittest.TestCase):
    def test_inert_discovery_lives_only_in_the_gated_temp_path_and_is_never_executed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            runner_temp = base / "runner"
            runner_temp.mkdir()
            profile = base / "profile"
            profile.mkdir()
            source = _trial_env(runner_temp, profile)
            hosted = windows.HostedRoot.create(runner_temp)
            proof = hosted.root / "proof"
            windows._make_private_dir(proof)
            bin_dir, written = windows.write_inert_discovery(proof)
            self.assertEqual(bin_dir, proof / "discovery-bin")
            self.assertEqual(
                sorted(path.name for path in written),
                sorted(windows.INERT_DISCOVERY_NAMES),
            )
            self.assertEqual(set(written), {bin_dir / "claude.exe", bin_dir / "codex.exe"})
            for path, data in written.items():
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(data, windows.INERT_DISCOVERY_BYTES)
                self.assertFalse(data.startswith(b"MZ"))
            with self.assertRaisesRegex(windows.AcceptanceError, "inert_discovery_exists"):
                windows.write_inert_discovery(proof)
            child = windows.trial_child_environment(
                hosted,
                arch="x64",
                endpoint_port=47831,
                inert_bin=bin_dir,
                source=source,
            )
            entries = child["PATH"].split(os.pathsep)
            self.assertEqual(entries[0], str(bin_dir.resolve()))
            self.assertEqual(entries[1:], source["PATH"].split(os.pathsep))
            self.assertEqual(child["ALLOTO_TEST_ENDPOINT_PORT"], "47831")
            for marker in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH", "RUNNER_TEMP"):
                self.assertEqual(child[marker], source[marker])
            for forbidden in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", *windows.CREDENTIAL_ENV):
                self.assertNotIn(forbidden, child)
            self.assertNotIn(str(bin_dir.resolve()), os.environ.get("PATH", ""))
            with self.assertRaisesRegex(windows.AcceptanceError, "inert_discovery_outside_proof"):
                windows.trial_child_environment(
                    hosted,
                    arch="x64",
                    endpoint_port=47831,
                    inert_bin=hosted.home,
                    source=source,
                )
            ambient = {**source, "PATH": str(bin_dir.resolve()) + os.pathsep + source["PATH"]}
            with self.assertRaisesRegex(windows.AcceptanceError, "inert_discovery_ambient"):
                windows.trial_child_environment(
                    hosted,
                    arch="x64",
                    endpoint_port=47831,
                    inert_bin=bin_dir,
                    source=ambient,
                )
            (bin_dir / "codex.exe").unlink()
            with self.assertRaisesRegex(windows.AcceptanceError, "inert_discovery_invalid"):
                windows.trial_child_environment(
                    hosted,
                    arch="x64",
                    endpoint_port=47831,
                    inert_bin=bin_dir,
                    source=source,
                )


class TrialProfileGuardTests(unittest.TestCase):
    def test_windows_entry_names_are_case_insensitive_without_reading_content(self) -> None:
        for relative in (".CLAUDE", ".CoDeX", "appdata/rOaMiNg/cLaUdE Teams", "AppData/Roaming/claude", "APPDATA/LOCAL/aLlOtO", "AppData/lOcAl/ANTHROPICCLAUDE"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as directory:
                home = Path(directory).resolve()
                entry = home / relative
                entry.parent.mkdir(parents=True, exist_ok=True)
                entry.write_bytes(b"inert fixture")
                with (
                    mock.patch("builtins.open", side_effect=AssertionError("opened content")),
                    mock.patch("io.open", side_effect=AssertionError("opened content")),
                    self.assertRaisesRegex(windows.AcceptanceError, "trial_protected_path_present"),
                ):
                    windows.require_trial_protected_paths_absent(home)

    def test_requires_protected_paths_absent_by_metadata_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "profile"
            home.mkdir()
            with (
                mock.patch("builtins.open", side_effect=AssertionError("opened content")),
                mock.patch.object(windows.hashlib, "sha256", side_effect=AssertionError("hashed")),
            ):
                self.assertEqual(windows.require_trial_protected_paths_absent(home), "absent")
            (home / ".claude").mkdir()
            (home / ".claude" / "settings.json").write_bytes(b"protected")
            with (
                mock.patch("builtins.open", side_effect=AssertionError("opened content")),
                mock.patch.object(windows.hashlib, "sha256", side_effect=AssertionError("hashed")),
            ):
                with self.assertRaisesRegex(windows.AcceptanceError, "trial_protected_path_present"):
                    windows.require_trial_protected_paths_absent(home)
            (home / ".claude" / "settings.json").unlink()
            (home / ".claude").rmdir()
            cases = (
                ("codex-home", home / ".codex", "file", "trial_protected_path_present"),
                (
                    "roaming-claude",
                    home / "AppData" / "Roaming" / "Claude Teams",
                    "dir",
                    "trial_protected_path_present",
                ),
                (
                    "local-anthropic",
                    home / "AppData" / "Local" / "AnthropicClaude",
                    "file",
                    "trial_protected_path_present",
                ),
                (
                    "local-alloto",
                    home / "AppData" / "Local" / "Alloto",
                    "dir",
                    "trial_protected_path_present",
                ),
            )
            for label, path, kind, code in cases:
                with self.subTest(label=label):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if kind == "dir":
                        path.mkdir()
                    else:
                        path.write_bytes(b"x")
                    with mock.patch("builtins.open", side_effect=AssertionError("opened content")):
                        with self.assertRaisesRegex(windows.AcceptanceError, code):
                            windows.require_trial_protected_paths_absent(home)
                    if path.is_dir():
                        path.rmdir()
                    else:
                        path.unlink()
            self.assertEqual(windows.require_trial_protected_paths_absent(home), "absent")
            unrelated = home / "AppData" / "Roaming" / "Other"
            unrelated.mkdir()
            self.assertEqual(windows.require_trial_protected_paths_absent(home), "absent")
            unrelated.rmdir()

    def test_rejects_reparse_entries_and_non_directory_protected_parents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            home = base / "profile"
            home.mkdir()
            (home / "AppData").mkdir()
            (home / "AppData" / "Roaming").write_bytes(b"file")
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_protected_path_unexpected"):
                windows.require_trial_protected_paths_absent(home)
            (home / "AppData" / "Roaming").unlink()
            (home / "AppData" / "Roaming").mkdir()
            (home / "AppData" / "Local").mkdir()
            if os.name != "nt":
                (home / ".claude").symlink_to(base, target_is_directory=True)
                with self.assertRaisesRegex(windows.AcceptanceError, "trial_protected_path_reparse"):
                    windows.require_trial_protected_paths_absent(home)
                (home / ".claude").unlink()
                link_home = base / "link-profile"
                link_home.symlink_to(home, target_is_directory=True)
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "trial_profile_not_real_directory"
                ):
                    windows.require_trial_protected_paths_absent(link_home)
                shutil.rmtree(home / "AppData")
                elsewhere = base / "elsewhere"
                elsewhere.mkdir()
                (home / "AppData").symlink_to(elsewhere, target_is_directory=True)
                with self.assertRaisesRegex(windows.AcceptanceError, "trial_protected_path_reparse"):
                    windows.require_trial_protected_paths_absent(home)
            with self.assertRaisesRegex(windows.AcceptanceError, "profile_missing"):
                windows.require_trial_protected_paths_absent(base / "missing")

    def test_existing_official_profile_snapshot_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "profile"
            home.mkdir()
            (home / ".claude").mkdir()
            (home / ".claude" / "settings.json").write_bytes(b"official-proof")
            first = windows.profile_snapshot(home)
            (home / ".claude" / "settings.json").write_bytes(b"changed")
            second = windows.profile_snapshot(home)
            self.assertRegex(first, r"^[0-9a-f]{64}$")
            self.assertNotEqual(first, second)


class TrialPngTests(unittest.TestCase):
    def test_crop_verification_requires_current_matching_provenance_and_no_extras(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runner_temp = Path(directory).resolve()
            review = windows.prepare_trial_review_dir(runner_temp)
            path = review / "01-start.png"
            data = _png_fixture()
            path.write_bytes(data)
            manifest = json.dumps({path.name: hashlib.sha256(data).hexdigest()})

            def verify(raw: str) -> tuple[int, str]:
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()), mock.patch.dict(os.environ, {"ALLOTO_TRIAL_CROP_MANIFEST": raw}):
                    code = windows.main(["trial-verify-crops", "--runner-temp", directory])
                return code, stdout.getvalue()

            self.assertEqual(verify(manifest), (0, "01-start.png\n"))
            self.assertEqual(verify("{}"), (1, ""))
            self.assertEqual(verify("{"), (1, ""))
            (review / "capture-candidate.png").write_bytes(data)
            self.assertEqual(verify(manifest), (1, ""))
            (review / "capture-candidate.png").unlink()
            path.write_bytes(_png_fixture(pixel=b"\xff\x00\x00"))
            self.assertEqual(verify(manifest), (1, ""))
            path.write_bytes(data[:-12])
            self.assertEqual(verify(json.dumps({path.name: hashlib.sha256(data[:-12]).hexdigest()})), (1, ""))
            path.unlink()
            path.mkdir()
            self.assertEqual(verify(manifest), (1, ""))

    def test_review_dir_accepts_only_complete_allowlisted_pngs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runner_temp = Path(directory).resolve()
            review = windows.prepare_trial_review_dir(runner_temp)
            self.assertEqual(review.parent, runner_temp.resolve())
            self.assertEqual(review.name, windows.TRIAL_REVIEW_DIR)
            first = windows.TRIAL_PNG_ALLOWLIST[0]
            (review / first).write_bytes(_png_fixture())
            self.assertEqual(
                windows.validate_trial_pngs(review, require_all=False), [first]
            )
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_png_missing"):
                windows.validate_trial_pngs(review, require_all=True)
            for name in windows.TRIAL_PNG_ALLOWLIST[1:]:
                (review / name).write_bytes(_png_fixture())
            self.assertEqual(
                windows.validate_trial_pngs(review, require_all=True),
                list(windows.TRIAL_PNG_ALLOWLIST),
            )
            (review / "extra.png").write_bytes(_png_fixture())
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_png_unexpected"):
                windows.validate_trial_pngs(review, require_all=False)
            (review / "extra.png").unlink()
            (review / "notes.txt").write_text("not allowed", encoding="utf-8")
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_png_unexpected"):
                windows.validate_trial_pngs(review, require_all=False)
            (review / "notes.txt").unlink()
            (review / "nested").mkdir()
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_png_unexpected"):
                windows.validate_trial_pngs(review, require_all=False)
            (review / "nested").rmdir()
            (review / first).write_bytes(b"not a png")
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_png_invalid"):
                windows.validate_trial_pngs(review, require_all=False)
            (review / first).write_bytes(_png_fixture())
            (review / "stale").write_text("x", encoding="utf-8")
            recreated = windows.prepare_trial_review_dir(runner_temp)
            self.assertEqual(list(recreated.iterdir()), [])


class TrialOcrTests(unittest.TestCase):
    def test_unique_exact_text_selects_continue_between_two_primary_labels(self) -> None:
        lines = windows.parse_ocr_tokens(
            {
                "tokens": [
                    _ocr_token(0, "Use", 300, 220, 30, 18),
                    _ocr_token(0, "for", 335, 220, 26, 18),
                    _ocr_token(0, "this", 366, 220, 26, 18),
                    _ocr_token(0, "run", 397, 220, 26, 18),
                    _ocr_token(0, "Test", 500, 220, 32, 18),
                    _ocr_token(0, "key", 537, 220, 24, 18),
                    _ocr_token(1, "Continue", 700, 220, 60, 18),
                    _ocr_token(2, "Paste", 420, 360, 38, 18),
                    _ocr_token(2, "Clear", 470, 360, 34, 18),
                ]
            }
        )
        target = windows.locate_unique_control(lines, windows.TRIAL_CONTROL_CONTINUE)
        self.assertEqual(target["left"], 700.0)
        self.assertEqual(target["top"], 220.0)
        self.assertEqual(target["width"], 60.0)
        self.assertEqual(target["height"], 18.0)
        self.assertEqual(target["center_x"], 730.0)
        self.assertEqual(target["center_y"], 229.0)
        paste = windows.locate_unique_control(lines, windows.TRIAL_CONTROL_PASTE)
        self.assertEqual((paste["center_x"], paste["center_y"]), (439.0, 369.0))

    def test_duplicate_punctuated_and_cross_line_labels_are_refused(self) -> None:
        lines = [
            [
                {"text": "Undo", "x": 950.0, "y": 215.0, "width": 40.0, "height": 18.0},
            ],
            [
                {"text": "Undo", "x": 950.0, "y": 287.0, "width": 40.0, "height": 18.0},
            ],
            [
                {"text": "Undo", "x": 400.0, "y": 600.0, "width": 40.0, "height": 18.0},
                {"text": "all", "x": 445.0, "y": 600.0, "width": 18.0, "height": 18.0},
            ],
        ]
        with self.assertRaisesRegex(windows.AcceptanceError, "control_not_unique"):
            windows.locate_unique_control(lines, "Undo")
        undo_all = windows.locate_unique_control(lines, windows.TRIAL_CONTROL_UNDO_ALL)
        self.assertEqual(undo_all["left"], 400.0)
        self.assertEqual(undo_all["right"], 463.0)
        self.assertEqual(undo_all["center_x"], 431.5)
        spaced = [[{"text": "Configure selected", "x": 10.0, "y": 20.0, "width": 100.0, "height": 18.0}]]
        found = windows.locate_unique_control(spaced, windows.TRIAL_CONTROL_CONFIGURE)
        self.assertEqual((found["center_x"], found["center_y"]), (60.0, 29.0))
        punctuated = [[{"text": "Configure", "x": 0.0, "y": 0.0, "width": 50.0, "height": 18.0},
                       {"text": "selected.", "x": 55.0, "y": 0.0, "width": 55.0, "height": 18.0}]]
        with self.assertRaisesRegex(windows.AcceptanceError, "control_not_visible"):
            windows.locate_unique_control(punctuated, windows.TRIAL_CONTROL_CONFIGURE)
        split = [
            [{"text": "Configure", "x": 0.0, "y": 0.0, "width": 50.0, "height": 18.0}],
            [{"text": "selected", "x": 55.0, "y": 0.0, "width": 55.0, "height": 18.0}],
        ]
        with self.assertRaisesRegex(windows.AcceptanceError, "control_not_visible"):
            windows.locate_unique_control(split, windows.TRIAL_CONTROL_CONFIGURE)

    def test_parse_ocr_tokens_handles_single_objects_and_rejects_malformed_values(self) -> None:
        single = windows.parse_ocr_tokens(
            {"tokens": _ocr_token(3, "Codex", 1, 2, 3, 4)}
        )
        self.assertEqual(len(single), 1)
        self.assertEqual(single[0][0]["text"], "Codex")
        self.assertEqual(windows.parse_ocr_tokens({"tokens": None}), [])
        for bad in (
            {"tokens": [{"line": True, "text": "x", "x": 0, "y": 0, "width": 1, "height": 1}]},
            {"tokens": [{"line": 0, "text": 7, "x": 0, "y": 0, "width": 1, "height": 1}]},
            {"tokens": [{"line": 0, "text": "x", "x": "0", "y": 0, "width": 1, "height": 1}]},
            {"tokens": [{"line": 0, "text": "x", "x": float("nan"), "y": 0, "width": 1, "height": 1}]},
            {"tokens": [{"line": 0, "text": "x", "x": 0, "y": 0, "width": -1, "height": 1}]},
            {"tokens": "bad"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(windows.AcceptanceError, "ocr_tokens_invalid"):
                    windows.parse_ocr_tokens(bad)

    def test_models_only_ledger_accepts_only_authenticated_expected_models_gets(self) -> None:
        row = {
            "method": "GET",
            "path": windows.loopback.MODELS_PATH,
            "authenticated": True,
            "model": windows.EXPECTED_MODEL,
            "status": 200,
            "rejected": None,
        }
        self.assertEqual(windows.assert_models_only_ledger([row, dict(row)]), 2)
        for bad in (
            [],
            "not-a-list",
            [{**row, "method": "POST"}],
            [{**row, "authenticated": False}],
            [{**row, "model": "other"}],
            [{**row, "status": 401}],
            [{**row, "rejected": "auth"}],
            [{**row, "path": windows.loopback.MESSAGES_PATH}],
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "ledger_models_missing|ledger_unexpected_request"
                ):
                    windows.assert_models_only_ledger(bad)

    def test_parser_and_matcher_require_normalized_exact_words(self) -> None:
        lines = [[{"text": "Paste", "x": 1.0, "y": 2.0, "width": 30.0, "height": 10.0}]]
        self.assertIsNotNone(windows.match_control(lines, "paste"))
        self.assertEqual(windows.match_control(lines, "Paste"), windows.match_control(lines, "paste"))
        self.assertEqual(len(windows.match_control(lines, "Pas")), 0)


class TrialDriverTests(unittest.TestCase):
    def test_parse_driver_result_accepts_only_one_valid_base64_envelope(self) -> None:
        self.assertEqual(
            windows.parse_driver_result(b"noise\n" + _driver_line({"ok": True, "value": 1})),
            {"ok": True, "value": 1},
        )
        self.assertEqual(
            windows.parse_driver_result(_driver_line({"ok": False, "error": "window_occluded"})),
            {"ok": False, "error": "window_occluded"},
        )
        for raw in (
            None,
            b"",
            b"no result\n",
            _driver_line({"ok": True}) + _driver_line({"ok": True}),
            b"ALLOTO_UI_RESULT=***\n",
            b"ALLOTO_UI_RESULT=" + base64.b64encode(b"[]") + b"\n",
            _driver_line({"ok": "true"}),
            _driver_line({"ok": False}),
            _driver_line({"ok": False, "error": "../escape"}),
            _driver_line({"ok": False, "error": "Upper"}),
        ):
            with self.subTest(raw=raw):
                self.assertIsNone(windows.parse_driver_result(raw))

    def test_driver_adapter_keeps_an_allowlisted_env_and_rejects_bad_fields(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "not-a-real-token",
                "ANTHROPIC_API_KEY": "not-a-real-key",
                "RUNNER_TEMP": r"C:\runner\temp",
            },
            clear=False,
        ):
            env = windows._windows_driver_environment({"PID": "7", "TITLE": "Alloto Desktop"})
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertEqual(env["ALLOTO_UI_PID"], "7")
        self.assertEqual(env["ALLOTO_UI_TITLE"], "Alloto Desktop")
        with mock.patch.object(windows.subprocess, "run") as run:
            run.return_value = mock.Mock(
                returncode=0, stdout=_driver_line({"ok": True, "x": 1}), stderr=b""
            )
            result = windows._run_ui_driver("Write-Output ignored", "observe", {"PID": "7"}, timeout=5)
        self.assertEqual(result, {"ok": True, "x": 1})
        args, kwargs = run.call_args
        argv = args[0]
        self.assertEqual(argv[-2:], ["-Command", windows._WINDOWS_UI_DRIVER_WRAPPER])
        self.assertNotIn("-", argv)
        self.assertNotIn("-File", argv)
        self.assertEqual(kwargs["input"], b"Write-Output ignored")
        self.assertEqual(kwargs["env"]["ALLOTO_UI_COMMAND"], "observe")
        self.assertEqual(kwargs["env"]["ALLOTO_UI_PID"], "7")
        for script, command, fields, code in (
            ("script", "bad command", {}, "driver_command_invalid"),
            ("script", "observe", {"bad": "1"}, "driver_field_invalid"),
            ("script", "observe", {"bad-name": "1"}, "driver_field_invalid"),
            ("script", "observe", {"X": "a\x00b"}, "driver_field_invalid"),
            ("non-ascii \u00e9", "observe", {}, "driver_script_invalid"),
            ("", "observe", {}, "driver_script_invalid"),
        ):
            with self.subTest(script=script, command=command, fields=fields):
                with self.assertRaisesRegex(windows.AcceptanceError, code):
                    windows._run_ui_driver(script, command, fields, timeout=5)
        with mock.patch.object(windows.subprocess, "run") as run:
            with self.assertRaisesRegex(windows.AcceptanceError, "^driver_script_invalid$"):
                windows._run_ui_driver(
                    "A" * (windows.TRIAL_DRIVER_SCRIPT_LIMIT + 1),
                    "observe",
                    {},
                    timeout=5,
                )
            run.assert_not_called()
        with mock.patch.object(windows.subprocess, "run") as run:
            run.return_value = mock.Mock(
                returncode=1,
                stdout=_driver_line({"ok": False, "error": "window_occluded"}),
                stderr=b"",
            )
            with self.assertRaisesRegex(windows.AcceptanceError, "ui_driver_window_occluded"):
                windows._run_ui_driver("script", "observe", {}, timeout=5)
        with mock.patch.object(windows.subprocess, "run") as run:
            secret = "synthetic-clipboard-key"
            run.return_value = mock.Mock(
                returncode=1,
                stdout=("garbage\n" + secret).encode("ascii"),
                stderr=("driver stderr " + secret).encode("ascii"),
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(windows.AcceptanceError, "ui_driver_output_invalid"):
                    windows._run_ui_driver(
                        "script", "clipboard-set", {"CLIPBOARD_TEXT": secret}, timeout=5
                    )
            text = output.getvalue()
            self.assertIn(
                "[windows-ui-driver] command=clipboard-set stage=envelope exit=1 envelope=missing",
                text,
            )
            self.assertNotIn(secret, text)
            self.assertNotIn("driver stderr", text)
            self.assertNotIn("garbage", text)

    def test_ui_driver_wrapper_is_fixed_ascii_stdin_scriptblock_with_cap_and_status(self) -> None:
        wrapper = windows._WINDOWS_UI_DRIVER_WRAPPER
        self.assertTrue(wrapper.isascii())
        self.assertLess(len(wrapper), 1024)
        for needle in (
            "[Console]::In.ReadToEnd()",
            "[ScriptBlock]::Create($source)",
            f"$source.Length -gt {windows.TRIAL_DRIVER_SCRIPT_LIMIT}",
            "[^\\x00-\\x7F]",
            "exit 1",
            "& $block; exit $LASTEXITCODE",
        ):
            self.assertIn(needle, wrapper)
        self.assertNotIn('"', wrapper)
        self.assertNotIn("-File", wrapper)
        for script in (
            windows._TRANSPORT_SUCCESS_SENTINEL,
            windows._TRANSPORT_CATCH_SENTINEL,
        ):
            self.assertTrue(script.isascii())
            self.assertTrue(script.endswith("}"))
            self.assertFalse(script.endswith("\n"))
            self.assertIn("try {", script)
            self.assertIn("} catch {", script)

    def test_driver_failures_classify_without_logging_child_output_or_secret(self) -> None:
        secret = "synthetic-clipboard-key"
        cases = (
            (
                "missing",
                mock.Mock(
                    returncode=1,
                    stdout=b"",
                    stderr=("stderr " + secret).encode("ascii"),
                ),
                "ui_driver_output_invalid",
                "command=observe stage=envelope exit=1 envelope=missing",
            ),
            (
                "multiple",
                mock.Mock(
                    returncode=0,
                    stdout=_driver_line({"ok": True}) + _driver_line({"ok": True}),
                    stderr=b"",
                ),
                "ui_driver_output_invalid",
                "command=observe stage=envelope exit=0 envelope=multiple",
            ),
            (
                "invalid",
                mock.Mock(
                    returncode=0,
                    stdout=b"ALLOTO_UI_RESULT=***\n",
                    stderr=secret.encode("ascii"),
                ),
                "ui_driver_output_invalid",
                "command=observe stage=envelope exit=0 envelope=invalid",
            ),
            (
                "ok-false",
                mock.Mock(
                    returncode=1,
                    stdout=_driver_line({"ok": False, "error": "window_occluded"}),
                    stderr=("stderr " + secret).encode("ascii"),
                ),
                "ui_driver_window_occluded",
                "command=observe stage=status exit=1 envelope=ok_false",
            ),
            (
                "driver-failure",
                mock.Mock(
                    returncode=1,
                    stdout=_driver_line({"ok": False, "error": "driver_failure"}),
                    stderr=("stderr " + secret).encode("ascii"),
                ),
                "ui_driver_driver_failure",
                "command=observe stage=status exit=1 envelope=ok_false",
            ),
            (
                "ok-true-nonzero",
                mock.Mock(
                    returncode=2,
                    stdout=_driver_line({"ok": True, "x": 1}),
                    stderr=("stderr " + secret).encode("ascii"),
                ),
                "ui_driver_failed",
                "command=observe stage=status exit=2 envelope=ok_true",
            ),
            (
                "ok-false-zero",
                mock.Mock(
                    returncode=0,
                    stdout=_driver_line({"ok": False, "error": "window_occluded"}),
                    stderr=b"",
                ),
                "ui_driver_window_occluded",
                "command=observe stage=status exit=0 envelope=ok_false",
            ),
        )
        for label, completed, code, expected in cases:
            with self.subTest(label=label):
                with mock.patch.object(
                    windows.subprocess, "run", return_value=completed
                ) as run:
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        with self.assertRaisesRegex(
                            windows.AcceptanceError, f"^{code}$"
                        ):
                            windows._run_ui_driver("script", "observe", {}, timeout=5)
                text = output.getvalue()
                self.assertIn(f"[windows-ui-driver] {expected}", text)
                self.assertNotIn(secret, text)
                self.assertNotIn("stderr ", text)
                self.assertNotIn("ALLOTO_UI_RESULT=", text)
                run.assert_called_once()
        with mock.patch.object(
            windows.subprocess, "run", side_effect=OSError("launch " + secret)
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "^ui_driver_launch_failed$"
                ):
                    windows._run_ui_driver("script", "observe", {}, timeout=5)
        self.assertIn(
            "[windows-ui-driver] command=observe stage=launch exit=none envelope=unavailable",
            output.getvalue(),
        )
        self.assertNotIn(secret, output.getvalue())
        with mock.patch.object(
            windows.subprocess,
            "run",
            side_effect=windows.subprocess.TimeoutExpired(["secret", secret], 5),
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(
                    windows.AcceptanceError, "^ui_driver_timeout$"
                ):
                    windows._run_ui_driver("script", "observe", {}, timeout=5)
        self.assertIn(
            "[windows-ui-driver] command=observe stage=timeout exit=none envelope=unavailable",
            output.getvalue(),
        )
        self.assertNotIn(secret, output.getvalue())

    def test_transport_preflight_proves_eof_sentinels_exit_zero_one_and_single_envelope(self) -> None:
        success = mock.Mock(
            returncode=0,
            stdout=_driver_line({"ok": True, "sentinel": "success"}),
            stderr=b"",
        )
        catch = mock.Mock(
            returncode=1,
            stdout=_driver_line({"ok": False, "error": "transport_sentinel"}),
            stderr=b"",
        )
        with mock.patch.object(
            windows.subprocess, "run", side_effect=[success, catch]
        ) as run:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                windows._preflight_ui_driver_transport()
        self.assertEqual(run.call_count, 2)
        inputs = []
        for call, command, script in (
            (
                run.call_args_list[0],
                "transport-ok",
                windows._TRANSPORT_SUCCESS_SENTINEL,
            ),
            (
                run.call_args_list[1],
                "transport-catch",
                windows._TRANSPORT_CATCH_SENTINEL,
            ),
        ):
            argv = call.args[0]
            kwargs = call.kwargs
            self.assertEqual(argv[-2:], ["-Command", windows._WINDOWS_UI_DRIVER_WRAPPER])
            self.assertNotIn("-", argv)
            self.assertNotIn("-File", argv)
            self.assertEqual(kwargs["input"], script.encode("ascii"))
            self.assertEqual(kwargs["env"]["ALLOTO_UI_COMMAND"], command)
            self.assertNotIn("ALLOTO_UI_CLIPBOARD_TEXT", kwargs["env"])
            inputs.append(kwargs["input"].decode("ascii"))
        self.assertTrue(inputs[0].endswith("}"))
        self.assertIn("exit 0", inputs[0])
        self.assertTrue(inputs[1].endswith("}"))
        self.assertIn("throw 'transport_sentinel'", inputs[1])
        self.assertIn("exit 1", inputs[1])
        self.assertEqual(
            output.getvalue().strip(),
            "[windows-ui-driver] transport_preflight=passed "
            "success=exit:0,envelope:ok_true catch=exit:1,envelope:ok_false",
        )

    def test_transport_preflight_fails_closed_on_status_or_envelope_mismatch(self) -> None:
        secret = "synthetic-clipboard-key"
        good_success = mock.Mock(
            returncode=0,
            stdout=_driver_line({"ok": True, "sentinel": "success"}),
            stderr=b"",
        )
        cases = (
            (
                "success-exit-one",
                [
                    mock.Mock(
                        returncode=1,
                        stdout=_driver_line({"ok": True, "sentinel": "success"}),
                        stderr=secret.encode("ascii"),
                    )
                ],
                "command=transport-ok stage=preflight exit=1 envelope=ok_true",
            ),
            (
                "success-multiple",
                [
                    mock.Mock(
                        returncode=0,
                        stdout=_driver_line({"ok": True})
                        + _driver_line({"ok": True}),
                        stderr=b"",
                    )
                ],
                "command=transport-ok stage=preflight exit=0 envelope=multiple",
            ),
            (
                "catch-exit-zero",
                [
                    good_success,
                    mock.Mock(
                        returncode=0,
                        stdout=_driver_line(
                            {"ok": False, "error": "transport_sentinel"}
                        ),
                        stderr=b"",
                    ),
                ],
                "command=transport-catch stage=preflight exit=0 envelope=ok_false",
            ),
            (
                "catch-wrong-error",
                [
                    good_success,
                    mock.Mock(
                        returncode=1,
                        stdout=_driver_line({"ok": False, "error": "other_error"}),
                        stderr=b"",
                    ),
                ],
                "command=transport-catch stage=preflight exit=1 envelope=ok_false",
            ),
        )
        for label, results, expected in cases:
            with self.subTest(label=label):
                with mock.patch.object(
                    windows.subprocess, "run", side_effect=results
                ) as run:
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        with self.assertRaisesRegex(
                            windows.AcceptanceError,
                            "^ui_driver_transport_preflight_failed$",
                        ):
                            windows._preflight_ui_driver_transport()
                text = output.getvalue()
                self.assertIn(f"[windows-ui-driver] {expected}", text)
                self.assertNotIn(secret, text)
                self.assertNotIn("ALLOTO_UI_RESULT=", text)
        with mock.patch.object(
            windows.subprocess, "run", side_effect=OSError("launch " + secret)
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(
                    windows.AcceptanceError,
                    "^ui_driver_transport_preflight_failed$",
                ):
                    windows._preflight_ui_driver_transport()
        self.assertIn(
            "[windows-ui-driver] command=transport-ok stage=launch exit=none envelope=unavailable",
            output.getvalue(),
        )
        self.assertNotIn(secret, output.getvalue())

    def test_stdin_driver_script_requires_bounded_bomless_ascii_with_distinct_reasons(self) -> None:
        script = "Write-Output 1\n"
        self.assertEqual(
            windows._read_driver_script(io.BytesIO(script.encode("ascii"))), script
        )
        exact = b"A" * windows.TRIAL_DRIVER_SCRIPT_LIMIT
        self.assertEqual(
            windows._read_driver_script(io.BytesIO(exact)),
            "A" * windows.TRIAL_DRIVER_SCRIPT_LIMIT,
        )
        for raw, reason in (
            (b"", "driver_script_empty"),
            (b"A" * (windows.TRIAL_DRIVER_SCRIPT_LIMIT + 1), "driver_script_oversize"),
            (b"\xef\xbb\xbf" + script.encode("ascii"), "driver_script_bom"),
            (b"\xef\xbb\xbf", "driver_script_bom"),
            ("non-ascii \u00e9".encode("utf-8"), "driver_script_non_ascii"),
            (b"\xff", "driver_script_non_ascii"),
        ):
            with self.subTest(reason=reason, raw=raw[:16]):
                with self.assertRaisesRegex(windows.AcceptanceError, f"^{reason}$"):
                    windows._read_driver_script(io.BytesIO(raw))

    def test_window_trial_cli_disambiguates_driver_script_failures_without_echo(self) -> None:
        def run(argument: str, raw: bytes) -> tuple[int, str]:
            stderr = io.StringIO()
            stdin = SimpleNamespace(buffer=io.BytesIO(raw))
            with (
                mock.patch.object(sys, "stdin", stdin),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(stderr),
            ):
                code = windows.main(
                    [
                        "window-trial",
                        "--runner-temp",
                        "/nonexistent-runner-temp",
                        "--alloto-binary",
                        "/nonexistent/alloto-desktop.exe",
                        "--driver-script",
                        argument,
                    ]
                )
            return code, stderr.getvalue()

        self.assertEqual(
            run("driver.ps1", b"Write-Output 1"),
            (1, "::error::windows acceptance: driver_script_argument_invalid\n"),
        )
        for raw, reason in (
            (b"", "driver_script_empty"),
            (b"A" * (windows.TRIAL_DRIVER_SCRIPT_LIMIT + 1), "driver_script_oversize"),
            (b"\xef\xbb\xbfWrite-Output 1", "driver_script_bom"),
            (b"Write-Output \xc3\xa9", "driver_script_non_ascii"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    run("-", raw),
                    (1, f"::error::windows acceptance: {reason}\n"),
                )


class _TrialScriptedCall:
    def __init__(self, responses: list[dict[str, object]]) -> None:
        self.responses = list(responses)
        self.commands: list[tuple[str, dict[str, str]]] = []

    def __call__(self, command: str, fields: dict[str, object]) -> dict[str, object]:
        self.commands.append((command, dict(fields)))
        return self.responses.pop(0)


class TrialControlTests(unittest.TestCase):
    def _target(self) -> dict[str, object]:
        return {
            "PID": 7,
            "HWND": 4242,
            "TITLE": windows.TRIAL_WINDOW_TITLE,
            "LEFT": 100,
            "TOP": 80,
            "WIDTH": 1080,
            "HEIGHT": 700,
        }

    def _observe(self, tokens: list[dict[str, object]]) -> dict[str, object]:
        return {
            "ok": True,
            "left": 100,
            "top": 80,
            "width": 1080,
            "height": 700,
            "language": "en-US",
            "tokens": tokens,
        }

    def test_controller_refuses_duplicate_controls_and_moved_targets_before_input(self) -> None:
        duplicated = _TrialScriptedCall([self._observe([_ocr_token(0, "Continue", 10, 10, 50, 18), _ocr_token(1, "Continue", 10, 60, 50, 18)])])
        with self.assertRaisesRegex(windows.AcceptanceError, "control_not_unique"):
            windows._click_trial_control(
                duplicated, self._target(), "Continue",
                scratch=Path("scratch.png"), scratch_ocr=Path("scratch-ocr.png"),
                scale=2, tolerance=3.0,
            )
        self.assertEqual([name for name, _ in duplicated.commands], ["observe"])
        moved = _TrialScriptedCall(
            [
                self._observe([_ocr_token(0, "Paste", 100, 100, 40, 18)]),
                self._observe([_ocr_token(0, "Paste", 130, 100, 40, 18)]),
            ]
        )
        with self.assertRaisesRegex(windows.AcceptanceError, "ui_target_moved"):
            windows._click_trial_control(
                moved, self._target(), "Paste",
                scratch=Path("scratch.png"), scratch_ocr=Path("scratch-ocr.png"),
                scale=2, tolerance=3.0,
            )
        self.assertEqual([name for name, _ in moved.commands], ["observe", "observe"])
        unique = _TrialScriptedCall(
            [
                self._observe([_ocr_token(0, "Continue", 700, 300, 60, 20)]),
                self._observe([_ocr_token(0, "Continue", 700, 300, 60, 20)]),
                {"ok": True, "x": 730, "y": 310},
            ]
        )
        clicked = windows._click_trial_control(
            unique, self._target(), "Continue",
            scratch=Path("scratch.png"), scratch_ocr=Path("scratch-ocr.png"),
            scale=2, tolerance=3.0,
        )
        self.assertEqual(clicked, {"label": "Continue", "x": 730, "y": 310})
        self.assertEqual(unique.commands[2][1]["X"], "730")
        self.assertEqual(unique.commands[2][1]["Y"], "310")
        self.assertEqual(unique.commands[2][1]["LEFT"], "100")

    def test_controller_refuses_geometry_changes_and_off_client_targets(self) -> None:
        changed = _TrialScriptedCall([{**self._observe([_ocr_token(0, "Paste", 10, 10, 40, 18)]), "left": 101}])
        with self.assertRaisesRegex(windows.AcceptanceError, "ui_window_geometry_changed"):
            windows._click_trial_control(
                changed, self._target(), "Paste",
                scratch=Path("s.png"), scratch_ocr=Path("o.png"), scale=2, tolerance=3.0,
            )
        outside = _TrialScriptedCall(
            [
                self._observe([_ocr_token(0, "Paste", 1200, 10, 40, 18)]),
                self._observe([_ocr_token(0, "Paste", 1200, 10, 40, 18)]),
            ]
        )
        with self.assertRaisesRegex(windows.AcceptanceError, "ui_target_outside_client"):
            windows._click_trial_control(
                outside, self._target(), "Paste",
                scratch=Path("s.png"), scratch_ocr=Path("o.png"), scale=2, tolerance=3.0,
            )
        self.assertEqual([name for name, _ in outside.commands], ["observe", "observe"])


class _TrialLoopback:
    def __init__(self) -> None:
        self.port = 47831
        self.api_key = windows.loopback.TEST_API_KEY
        self.evidence: list[dict[str, object]] = []
        self.started = False
        self.stopped = False
        self.evidence_path: Path | None = None

    def publish_evidence_to(self, path: Path) -> None:
        self.evidence_path = Path(path)
        self.evidence_path.write_text("[]", encoding="utf-8")

    def start(self) -> "_TrialLoopback":
        self.started = True
        return self

    def fixture_config(self) -> dict[str, object]:
        return {
            "api_key": self.api_key,
            "model": windows.EXPECTED_MODEL,
            "loopback_only": True,
        }

    def stop(self) -> None:
        self.stopped = True

    def record_models_get(self) -> None:
        self.evidence.append(
            {
                "request_id": len(self.evidence) + 1,
                "method": "GET",
                "path": windows.loopback.MODELS_PATH,
                "authenticated": True,
                "model": windows.EXPECTED_MODEL,
                "status": 200,
                "rejected": None,
                "phase": None,
            }
        )
        if self.evidence_path is not None:
            self.evidence_path.write_text(json.dumps(self.evidence), encoding="utf-8")


class _FakeTrialDriver:
    def __init__(
        self,
        runner_temp: Path,
        profile: Path,
        server: _TrialLoopback,
        *,
        visible_labels: tuple[str, ...] | None = None,
    ) -> None:
        self.runner_temp = runner_temp
        self.profile = profile
        self.server = server
        self.visible_labels = visible_labels
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.clicks: list[str] = []
        self.clipboard_text: str | None = None
        self.clipboard_sequence = 0
        self.clipboard_cleared = 0
        self.phase = "key"
        self.pasted = False
        self.selected: set[str] = set()
        self.modify_profile = False

    def _current_tokens(self) -> list[dict[str, object]]:
        token = _ocr_token
        if self.phase == "key":
            return [
                token(0, "Use", 300, 220, 30), token(0, "for", 335, 220, 26),
                token(0, "this", 366, 220, 26), token(0, "run", 397, 220, 26),
                token(0, "Test", 500, 220, 32), token(0, "key", 537, 220, 24),
                token(1, "Continue", 700, 220, 60),
                token(2, "Paste", 420, 360, 38), token(2, "Clear", 470, 360, 34),
            ]
        if self.phase == "clients":
            return [
                token(0, "Clients", 260, 120, 55),
                token(1, "Claude", 400, 220, 55), token(1, "Code", 460, 220, 34),
                token(2, "Codex", 400, 292, 45),
                token(3, "Select", 500, 560, 42), token(3, "all", 546, 560, 18),
                token(3, "Clear", 590, 560, 34),
                token(3, "Configure", 760, 560, 68), token(3, "selected", 832, 560, 56),
            ]
        return [
            token(0, "Claude", 400, 215, 55), token(0, "Code", 460, 215, 34),
            token(0, "Configured", 700, 215, 70), token(0, "Undo", 950, 215, 40),
            token(1, "Codex", 400, 287, 45),
            token(1, "Configured", 700, 287, 70), token(1, "Undo", 950, 287, 40),
            token(2, "Undo", 400, 600, 40), token(2, "all", 445, 600, 18),
            token(2, "Done", 900, 600, 36),
        ]

    def _centers(self) -> dict[tuple[int, int], str]:
        grouped: dict[int, list[dict[str, object]]] = {}
        for token in self._current_tokens():
            grouped.setdefault(int(token["line"]), []).append(token)
        lines = [grouped[index] for index in sorted(grouped)]
        centers: dict[tuple[int, int], str] = {}
        for label in (
            windows.TRIAL_CONTROL_PASTE,
            windows.TRIAL_CONTROL_CONTINUE,
            windows.TRIAL_CONTROL_CLEAR,
            windows.TRIAL_CONTROL_CLAUDE_CODE,
            windows.TRIAL_CONTROL_CODEX,
            windows.TRIAL_CONTROL_CONFIGURE,
            windows.TRIAL_CONTROL_UNDO_ALL,
        ):
            if self.visible_labels is not None and label not in self.visible_labels:
                continue
            found = windows.match_control(lines, label)
            if len(found) == 1:
                point = (
                    int(round(float(found[0]["center_x"]))),
                    int(round(float(found[0]["center_y"]))),
                )
                centers[point] = label
        return centers

    def _smoke_home(self) -> Path:
        roots = [path for path in self.runner_temp.glob("alloto-installed-smoke-*") if path.is_dir()]
        self.assertion = len(roots)
        if len(roots) != 1:
            raise AssertionError(f"expected one smoke root, found {roots}")
        return roots[0] / "home"

    def _configure(self) -> None:
        home = self._smoke_home()
        port = self.server.port
        settings_path = home / ".claude/settings.json"
        document = json.loads(settings_path.read_text(encoding="utf-8"))
        document["env"].update(
            {
                "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}",
                "ANTHROPIC_AUTH_TOKEN": self.server.api_key,
                "ALLOTO_MANAGED": "1",
            }
        )
        settings_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        config_path = home / ".codex/config.toml"
        config_path.write_text(
            config_path.read_text(encoding="utf-8")
            + f'openai_base_url = "http://127.0.0.1:{port}/v1"\n'
            + f'model = "{windows.EXPECTED_MODEL}"\n',
            encoding="utf-8",
        )
        (home / ".codex/auth.json").write_text(
            json.dumps({"OPENAI_API_KEY": self.server.api_key}) + "\n",
            encoding="utf-8",
        )
        if self.modify_profile:
            target = self.profile / ".claude/settings.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("{}\n", encoding="utf-8")

    def _restore(self) -> None:
        home = self._smoke_home()
        for client in ("claude-code", "codex"):
            for relative, data in windows.fixture_files(client).items():
                (home / relative).write_bytes(data)

    def _capture_bytes(self) -> bytes:
        return _png_fixture()

    def __call__(self, command: str, fields: dict[str, object]) -> dict[str, object]:
        self.calls.append((command, dict(fields)))
        if command == "preflight-ocr":
            return {"ok": True, "language": "en-US", "max_image_dimension": 2600}
        if command == "wait-window":
            return {
                "ok": True,
                "hwnd": "4242",
                "left": 100,
                "top": 80,
                "width": 1080,
                "height": 700,
            }
        if command == "clipboard-set":
            self.clipboard_text = str(fields["CLIPBOARD_TEXT"])
            self.clipboard_sequence += 1
            return {"ok": True, "sequence": self.clipboard_sequence}
        if command == "clipboard-clear":
            expected = int(str(fields.get("EXPECTED_SEQUENCE", "0")))
            if expected != self.clipboard_sequence:
                return {"ok": True, "outcome": "changed"}
            self.clipboard_text = None
            self.clipboard_cleared += 1
            return {"ok": True, "outcome": "cleared"}
        if command == "observe":
            return {
                "ok": True,
                "left": 100,
                "top": 80,
                "width": 1080,
                "height": 700,
                "language": "en-US",
                "tokens": [dict(token) for token in self._current_tokens()],
            }
        if command == "capture":
            path = Path(str(fields["PNG"]))
            if fields.get("OVERWRITE") != "0" or path.exists():
                raise AssertionError(f"capture refused: {path}")
            if path.name != windows.TRIAL_CAPTURE_CANDIDATE or path.parent.name != "proof":
                raise AssertionError(f"capture must target the non-upload candidate: {path}")
            path.write_bytes(self._capture_bytes())
            return {"ok": True, "left": 100, "top": 80, "width": 1080, "height": 700}
        if command in ("click", "click-paste"):
            point = (int(str(fields["X"])), int(str(fields["Y"])))
            label = self._centers().get(point)
            if label is None:
                raise AssertionError(f"unexpected click at {point}")
            self.clicks.append(label)
            if label == windows.TRIAL_CONTROL_PASTE:
                if command != "click-paste" or fields.get("EXPECTED_SEQUENCE") != str(self.clipboard_sequence):
                    raise AssertionError("Paste did not receive the installed clipboard sequence")
                if self.clipboard_text != self.server.api_key:
                    raise AssertionError("clipboard does not hold the synthetic fixture key")
                self.pasted = True
            elif label == windows.TRIAL_CONTROL_CONTINUE:
                if not self.pasted:
                    raise AssertionError("Continue clicked before Paste")
                self.server.record_models_get()
                self.phase = "clients"
            elif label == windows.TRIAL_CONTROL_CLEAR:
                self.selected.clear()
            elif label == windows.TRIAL_CONTROL_CLAUDE_CODE:
                self.selected.add("claude-code")
            elif label == windows.TRIAL_CONTROL_CODEX:
                self.selected.add("codex")
            elif label == windows.TRIAL_CONTROL_CONFIGURE:
                if self.selected != {"claude-code", "codex"}:
                    raise AssertionError(f"Configure clicked with selection {self.selected}")
                self._configure()
                self.phase = "results"
            elif label == windows.TRIAL_CONTROL_UNDO_ALL:
                self._restore()
                self.phase = "undone"
            return {"ok": True, "x": point[0], "y": point[1]}
        raise AssertionError(f"unexpected driver command {command}")


@unittest.skipIf(os.name == "nt", "POSIX fake launcher uses a shell shebang")
class WindowTrialOrchestrationTests(unittest.TestCase):
    def _binary(self, base: Path) -> Path:
        binary = base / "alloto-fake.exe"
        binary.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
        binary.chmod(0o755)
        return binary

    def _base(self) -> tuple[Path, Path, Path]:
        base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, base, True)
        runner_temp = base / "runner"
        runner_temp.mkdir()
        profile = base / "profile"
        profile.mkdir()
        return base, runner_temp, profile

    def test_window_trial_drives_exact_controls_captures_pngs_and_restores(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        env = _trial_env(runner_temp, profile)
        server = _TrialLoopback()
        driver = _FakeTrialDriver(runner_temp, profile, server)
        with mock.patch.object(windows.loopback, "LoopbackServer", lambda: server):
            result = windows.window_trial(
                runner_temp=runner_temp,
                alloto_binary=binary,
                driver_script=None,
                runner_env=env,
                driver=driver,
                settle_seconds=0.0,
                wait_seconds=2.0,
                poll_seconds=0.01,
            )
        self.assertEqual(
            driver.clicks,
            [
                windows.TRIAL_CONTROL_PASTE,
                windows.TRIAL_CONTROL_CONTINUE,
                windows.TRIAL_CONTROL_CLEAR,
                windows.TRIAL_CONTROL_CLAUDE_CODE,
                windows.TRIAL_CONTROL_CODEX,
                windows.TRIAL_CONTROL_CONFIGURE,
                windows.TRIAL_CONTROL_UNDO_ALL,
            ],
        )
        self.assertEqual(driver.clipboard_cleared, 1)
        self.assertEqual(result["pngs"], list(windows.TRIAL_PNG_ALLOWLIST))
        review = runner_temp / windows.TRIAL_REVIEW_DIR
        self.assertEqual(
            sorted(path.name for path in review.iterdir()),
            list(windows.TRIAL_PNG_ALLOWLIST),
        )
        for name in windows.TRIAL_PNG_ALLOWLIST:
            self.assertEqual((review / name).read_bytes(), _png_fixture())
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])
        self.assertTrue(server.started and server.stopped)
        self.assertEqual(result["models_requests"], 1)
        self.assertEqual(result["protected_profile_paths"], "absent_before_and_after")
        self.assertNotIn("profile_sha256", result)
        self.assertIn("窗口保存后重开未实测", "\n".join(result["summary"]))
        self.assertNotIn(windows.loopback.TEST_API_KEY, json.dumps(result, ensure_ascii=False))
        self.assertNotIn(
            windows.loopback.TEST_API_KEY,
            json.dumps([fields for _, fields in driver.calls if "CLIPBOARD_TEXT" not in fields]),
        )
        enabled = [
            fields for command, fields in driver.calls if command == "click"
        ]
        self.assertTrue(enabled)
        self.assertTrue(all(fields["PID"] == str(driver.calls[1][1]["PID"]) for fields in enabled))

    def test_real_driver_path_preflights_transport_then_stock_ocr_before_root_or_app(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        env = _trial_env(runner_temp, profile)
        events: list[str] = []

        def transport() -> None:
            events.append("transport")

        def driver(
            script: str,
            command: str,
            fields: dict[str, object],
            *,
            timeout: int = 90,
        ) -> dict[str, object]:
            events.append(command)
            self.assertEqual(script, "script")
            self.assertEqual(fields, {})
            raise windows.AcceptanceError("stop_after_preflight")

        with (
            mock.patch.object(windows, "_preflight_ui_driver_transport", transport),
            mock.patch.object(windows, "_run_ui_driver", driver),
        ):
            with self.assertRaisesRegex(windows.AcceptanceError, "^stop_after_preflight$"):
                windows.window_trial(
                    runner_temp=runner_temp,
                    alloto_binary=binary,
                    driver_script="script",
                    runner_env=env,
                    driver=None,
                )
        self.assertEqual(events, ["transport", "preflight-ocr"])
        self.assertFalse((runner_temp / windows.TRIAL_REVIEW_DIR).exists())
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])

        with (
            mock.patch.object(
                windows,
                "_preflight_ui_driver_transport",
                mock.Mock(
                    side_effect=windows.AcceptanceError(
                        "ui_driver_transport_preflight_failed"
                    )
                ),
            ),
            mock.patch.object(windows, "_run_ui_driver") as run_driver,
        ):
            with self.assertRaisesRegex(
                windows.AcceptanceError, "^ui_driver_transport_preflight_failed$"
            ):
                windows.window_trial(
                    runner_temp=runner_temp,
                    alloto_binary=binary,
                    driver_script="script",
                    runner_env=env,
                    driver=None,
                )
        run_driver.assert_not_called()
        self.assertFalse((runner_temp / windows.TRIAL_REVIEW_DIR).exists())
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])

    def test_missing_paste_fails_closed_with_cleanup_and_only_safe_partial_pngs(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        output = base / "step-output"
        env = _trial_env(runner_temp, profile, GITHUB_OUTPUT=str(output))
        server = _TrialLoopback()

        class _MissingPasteDriver(_FakeTrialDriver):
            def _current_tokens(self) -> list[dict[str, object]]:
                return [
                    token
                    for token in super()._current_tokens()
                    if token["text"] != windows.TRIAL_CONTROL_PASTE
                ]

        driver = _MissingPasteDriver(runner_temp, profile, server)
        with mock.patch.object(windows.loopback, "LoopbackServer", lambda: server):
            with self.assertRaisesRegex(windows.AcceptanceError, "control_not_visible"):
                windows.window_trial(
                    runner_temp=runner_temp,
                    alloto_binary=binary,
                    driver_script=None,
                    runner_env=env,
                    driver=driver,
                    settle_seconds=0.0,
                    wait_seconds=0.5,
                    poll_seconds=0.01,
                )
        self.assertEqual(driver.clicks, [])
        self.assertEqual(driver.clipboard_cleared, 1)
        self.assertTrue(server.started and server.stopped)
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])
        review = runner_temp / windows.TRIAL_REVIEW_DIR
        self.assertEqual(sorted(path.name for path in review.iterdir()), ["01-start.png"])
        name, manifest = output.read_text(encoding="utf-8").strip().split("=", 1)
        self.assertEqual(name, "crop-manifest")
        self.assertEqual(json.loads(manifest), {"01-start.png": hashlib.sha256(_png_fixture()).hexdigest()})

        class _ReplacedCropDriver(_MissingPasteDriver):
            def _current_tokens(self) -> list[dict[str, object]]:
                (review / "01-start.png").write_bytes(_png_fixture(pixel=b"\xff\x00\x00"))
                return super()._current_tokens()

        output.unlink()
        server = _TrialLoopback()
        with mock.patch.object(windows.loopback, "LoopbackServer", lambda: server):
            with self.assertRaisesRegex(windows.AcceptanceError, "control_not_visible"):
                windows.window_trial(
                    runner_temp=runner_temp, alloto_binary=binary, driver_script=None,
                    runner_env=env, driver=_ReplacedCropDriver(runner_temp, profile, server),
                    settle_seconds=0.0, wait_seconds=0.5, poll_seconds=0.01,
                )
        self.assertFalse(output.exists(), "a failed final provenance check must withhold the receipt")

    def test_protected_profile_path_appearance_fails_closed_and_still_cleans_up(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        env = _trial_env(runner_temp, profile)
        server = _TrialLoopback()
        driver = _FakeTrialDriver(runner_temp, profile, server)
        driver.modify_profile = True
        with mock.patch.object(windows.loopback, "LoopbackServer", lambda: server):
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_protected_path_present"):
                windows.window_trial(
                    runner_temp=runner_temp,
                    alloto_binary=binary,
                    driver_script=None,
                    runner_env=env,
                    driver=driver,
                    settle_seconds=0.0,
                    wait_seconds=2.0,
                    poll_seconds=0.01,
                )
        self.assertEqual(driver.clipboard_cleared, 1)
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])
        review = runner_temp / windows.TRIAL_REVIEW_DIR
        self.assertEqual(
            sorted(path.name for path in review.iterdir()),
            list(windows.TRIAL_PNG_ALLOWLIST),
        )

    def test_unvalidated_capture_candidate_never_reaches_the_upload_directory(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        env = _trial_env(runner_temp, profile)
        server = _TrialLoopback()

        class _WrongSizeDriver(_FakeTrialDriver):
            def _capture_bytes(self) -> bytes:
                return _png_fixture(10, 10)

        driver = _WrongSizeDriver(runner_temp, profile, server)
        with mock.patch.object(windows.loopback, "LoopbackServer", lambda: server):
            with self.assertRaisesRegex(windows.AcceptanceError, "trial_png_invalid"):
                windows.window_trial(
                    runner_temp=runner_temp,
                    alloto_binary=binary,
                    driver_script=None,
                    runner_env=env,
                    driver=driver,
                    settle_seconds=0.0,
                    wait_seconds=0.5,
                    poll_seconds=0.01,
                )
        review = runner_temp / windows.TRIAL_REVIEW_DIR
        self.assertEqual(list(review.iterdir()), [])
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])
        self.assertEqual(driver.clipboard_cleared, 1)

    def test_clipboard_sequence_change_rejects_trial_and_never_clears_replacement(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        output = base / "step-output"
        env = _trial_env(runner_temp, profile, GITHUB_OUTPUT=str(output))

        class _ExternalClipboardDriver(_FakeTrialDriver):
            def __call__(self, command: str, fields: dict[str, object]) -> dict[str, object]:
                if command == self.replace_at:
                    self.clipboard_sequence += 1
                if command == "click-paste" and fields.get("EXPECTED_SEQUENCE") != str(self.clipboard_sequence):
                    raise windows.AcceptanceError("clipboard_changed")
                return super().__call__(command, fields)

        for replace_at in ("click-paste", "clipboard-clear"):
            with self.subTest(replace_at=replace_at):
                server = _TrialLoopback()
                driver = _ExternalClipboardDriver(runner_temp, profile, server)
                driver.replace_at = replace_at
                with (
                    mock.patch.object(windows.loopback, "LoopbackServer", lambda: server),
                    self.assertRaisesRegex(windows.AcceptanceError, "clipboard_changed"),
                ):
                    windows.window_trial(
                        runner_temp=runner_temp, alloto_binary=binary, driver_script=None,
                        runner_env=env, driver=driver, settle_seconds=0.0,
                        wait_seconds=2.0, poll_seconds=0.01,
                    )
                self.assertEqual(driver.pasted, replace_at == "clipboard-clear")
                self.assertEqual(driver.clipboard_cleared, 0)
                clear_calls = [fields for command, fields in driver.calls if command == "clipboard-clear"]
                self.assertEqual(clear_calls, [{"EXPECTED_SEQUENCE": "1"}])
                self.assertFalse(output.exists())
                self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])

    def test_prompt_post_in_the_settled_ledger_is_refused(self) -> None:
        base, runner_temp, profile = self._base()
        binary = self._binary(base)
        env = _trial_env(runner_temp, profile)
        server = _TrialLoopback()
        driver = _FakeTrialDriver(runner_temp, profile, server)
        original = driver.__call__

        def call(command: str, fields: dict[str, object]) -> dict[str, object]:
            result = original(command, fields)
            if command == "click" and driver.clicks and driver.clicks[-1] == windows.TRIAL_CONTROL_CONFIGURE:
                server.evidence.append(
                    {"request_id": 2, "method": "POST", "path": "/v1/responses",
                     "authenticated": True, "model": windows.EXPECTED_MODEL,
                     "status": 200, "rejected": None, "phase": "first"}
                )
                assert server.evidence_path is not None
                server.evidence_path.write_text(json.dumps(server.evidence), encoding="utf-8")
            return result

        with mock.patch.object(windows.loopback, "LoopbackServer", lambda: server):
            with self.assertRaisesRegex(windows.AcceptanceError, "ledger_unexpected_request"):
                windows.window_trial(
                    runner_temp=runner_temp,
                    alloto_binary=binary,
                    driver_script=None,
                    runner_env=env,
                    driver=call,
                    settle_seconds=0.0,
                    wait_seconds=2.0,
                    poll_seconds=0.01,
                )
        self.assertEqual(list(runner_temp.glob("alloto-installed-smoke-*")), [])


PROBE_WORKFLOW = (
    Path(__file__).resolve().parents[3] / ".github" / "workflows" / "desktop-probe.yml"
)


def _workflow_job(text: str, name: str) -> str:
    marker = f"\n  {name}:\n"
    start = text.find(marker)
    if start < 0:
        raise AssertionError(f"job {name!r} is missing")
    following = re.search(r"\n  [A-Za-z0-9_-]+:\n", text[start + len(marker) :])
    end = start + len(marker) + following.start() if following else len(text)
    return text[start:end]


def _workflow_step(block: str, name: str) -> str:
    marker = f"      - name: {name}\n"
    start = block.find(marker)
    if start < 0:
        raise AssertionError(f"step {name!r} is missing")
    following = re.search(r"\n      - name: ", block[start + len(marker) :])
    end = start + len(marker) + following.start() if following else len(block)
    return block[start:end]


class WindowsUiTrialWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = PROBE_WORKFLOW.read_text(encoding="utf-8")
        cls.job = _workflow_job(cls.text, "windows-ui-trial")
        cls.probe = _workflow_job(cls.text, "probe")

    def test_trial_job_preserves_original_probe_lanes_and_workflow_call(self) -> None:
        self.assertIn("  workflow_call:\n", self.text)
        self.assertIn("      artifact-url:\n", self.text)
        self.assertIn("      ui-harness:\n", self.text)
        self.assertIn("      hosted-writes:\n", self.text)
        self.assertIn("runs-on: ${{ inputs.os }}", self.probe)
        self.assertIn("if: inputs.macos_suites", self.probe)
        self.assertIn("inputs.screenshot && runner.os == 'macOS'", self.probe)
        self.assertIn("inputs.screenshot && runner.os == 'Windows'", self.probe)
        self.assertNotIn("\n  windows-ui-trial:\n", self.probe)
        self.assertIn(
            "    if: ${{ !(github.event_name == 'workflow_dispatch' && inputs.windows_ui_trial == true) }}\n",
            self.probe,
        )
        self.assertIn("  windows_ui_trial:\n", self.text)
        self.assertIn(
            "      windows_ui_trial:\n"
            "        description: Run the manual Windows ordinary-window UI trial (trial branch and windows-2022 only; separate from every CI caller).\n"
            "        required: false\n"
            "        type: boolean\n"
            "        default: false\n",
            self.text,
        )
        self.assertIn("  reviewed_sha:\n", self.text)

    def test_trial_job_is_manual_own_branch_windows_2022_x64_read_only_no_secrets(self) -> None:
        self.assertIn("workflow_dispatch", self.job)
        for condition in (
            "github.event_name == 'workflow_dispatch'",
            "github.repository == 'alloto-ai/alloto-desktop'",
            "github.ref == 'refs/heads/desktop-round6/windows-ui-trial'",
            "inputs.os == 'windows-2022'",
            "inputs.windows_ui_trial == true",
        ):
            self.assertIn(condition, self.job)
        self.assertNotIn("  workflow_call:\n", self.job)
        self.assertNotIn("pull_request", self.job)
        self.assertIn("runs-on: windows-2022", self.job)
        self.assertIn("timeout-minutes: 90", self.job)
        self.assertIn("    permissions:\n      contents: read\n", self.job)
        self.assertNotIn("secrets.", self.job)
        self.assertNotIn("secrets:", self.job)
        self.assertIn("persist-credentials: false", self.job)
        self.assertRegex(
            self.job,
            r"uses: actions/[^\s]+@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\.0\.1\n"
            r"\s+with:\n\s+ref: \$\{\{ github\.sha \}\}\n\s+persist-credentials: false",
        )
        self.assertNotIn("\n  pull_request_target:\n", self.text)

    def test_trial_guard_and_build_are_exact(self) -> None:
        guard = _workflow_step(self.job, "Guard exact trial branch, manual dispatch, windows-2022 x64, and reviewed SHA")
        for needle in (
            "'desktop-probe'",
            "alloto-ai/alloto-desktop/.github/workflows/desktop-probe.yml@refs/heads/desktop-round6/windows-ui-trial",
            "'alloto-ai/alloto-desktop'",
            "'workflow_dispatch'",
            "'refs/heads/desktop-round6/windows-ui-trial'",
            "$env:GITHUB_ACTIONS -cne 'true'",
            "$env:RUNNER_ENVIRONMENT -cne 'github-hosted'",
            "$env:RUNNER_OS -cne 'Windows'",
            "$env:RUNNER_ARCH -cne 'X64'",
            "$env:EXPECTED_IMAGE -cne 'windows-2022'",
            "^(?:[0-9a-f]{40}|[0-9a-f]{64})$",
            "$env:REVIEWED_SHA -cne $env:GITHUB_SHA",
        ):
            self.assertIn(needle, guard)
        self.assertIn(
            "cargo build --locked -p alloto-desktop --features test-endpoint --bin alloto-desktop",
            self.job,
        )
        self.assertIn("Verify checked-out HEAD is the reviewed commit", self.job)
        self.assertIn("HEAD^{commit}", self.job)
        self.assertIn("test_windows_official_clients.py", self.job)
        self.assertIn("py_compile scripts/client-verification/windows_official_clients.py", self.job)

    def test_trial_ocr_preflight_and_inline_driver_use_only_stock_windows_apis(self) -> None:
        preflight = _workflow_step(
            self.job, "Preflight installed English Windows OCR (stock WinRT; fail closed)"
        )
        for needle in (
            "Windows.Media.Ocr.OcrEngine",
            "AvailableRecognizerLanguages",
            "TryCreateFromLanguage",
            "^en(-|$)",
            "MaxImageDimension",
            "throw",
        ):
            self.assertIn(needle, preflight)
        for forbidden in (
            "TryCreateFromUserProfileLanguages",
            "Install-Module",
            "choco",
            "winget",
            "pip install",
            "dotnet add",
        ):
            self.assertNotIn(forbidden, preflight)
        self.assertIn("$driver = @'", self.job)
        self.assertIn("ALLOTO_UI_RESULT=", self.job)
        for api in (
            "EnumWindows",
            "GetWindowThreadProcessId",
            "GetForegroundWindow",
            "GetTopWindow",
            "GetClientRect",
            "ClientToScreen",
            "CopyFromScreen",
            "SetProcessDPIAware",
            "OpenClipboard(owner)",
            "SetClipboardData",
            "SetCursorPos",
            "GetCursorPos",
            "WindowFromPoint",
            "GetAncestor",
            "PointHitProblem",
            "ClickAtCursor",
            "MoveCursor",
            "CreateWindowEx",
            "DestroyWindow(owner)",
            "GetClipboardSequenceNumber",
            "ClearOwnedClipboard",
            "mouse_event",
            "Windows.Media.Ocr.OcrEngine",
            "AvailableRecognizerLanguages",
            "TryCreateFromLanguage",
        ):
            self.assertIn(api, self.job)
        for forbidden in (
            "SendKeys",
            "UIAutomation",
            "WinAppDriver",
            "pywinauto",
            "Test-Path $env:ALLOTO_UI_DRIVER",
            "OpenClipboard(IntPtr.Zero)",
            "ClearClipboard()",
            "ClickAt(",
            "Thread.Sleep(120)",
            "GetClipboardData",
            "Get-Clipboard",
            "Read-Clipboard",
        ):
            self.assertNotIn(forbidden, self.job)
        start = self.job.index("function Invoke-AllotoClick")
        end = self.job.index("function Invoke-AllotoPreflight", start)
        click_function = self.job[start:end]
        settle = click_function.index("Start-Sleep -Milliseconds 120")
        self.assertLess(click_function.index("MoveCursor"), settle)
        after_settle = click_function[settle:]
        order = [
            after_settle.index("Assert-AllotoTarget $target"),
            after_settle.index("PointHitProblem"),
            after_settle.index("ClickAtCursor"),
        ]
        self.assertEqual(order, sorted(order))
        self.assertNotIn(
            "Start-Sleep",
            click_function[
                click_function.index("PointHitProblem") : click_function.index("ClickAtCursor")
            ],
        )
        self.assertIn(
            "if (GetClipboardSequenceNumber() != expectedSequence) { return \"changed\"; }",
            self.job,
        )
        self.assertIn(
            "window-trial --runner-temp $env:RUNNER_TEMP --alloto-binary $binary --driver-script -",
            self.job,
        )
        self.assertIn("Set-DisplayResolution -Width 1920 -Height 1080 -Force", self.job)

    def test_trial_driver_pipeline_pins_bomless_utf8_and_preflights_stdin(self) -> None:
        step = _workflow_step(
            self.job,
            "Drive the ordinary window through Paste, Continue, Configure selected, and Undo",
        )
        for needle in (
            "$driverEncoding = [System.Text.UTF8Encoding]::new($false, $true)",
            "[Console]::InputEncoding = $driverEncoding",
            "$OutputEncoding = $driverEncoding",
        ):
            self.assertIn(needle, step)
        sentinel = step.index("$probe = 'A' * $driver.Length")
        pipe = step.index(
            "$driver | python -B scripts/client-verification/windows_official_clients.py window-trial"
        )
        self.assertLess(step.index("[Console]::InputEncoding = $driverEncoding"), sentinel)
        self.assertLess(step.index("$OutputEncoding = $driverEncoding"), sentinel)
        self.assertLess(sentinel, pipe)
        probe = step[sentinel:pipe]
        self.assertIn("sys.stdin.buffer.read()", probe)
        self.assertIn("data.startswith(b'A' * n)", probe)
        self.assertIn("driver stdin encoding preflight failed", probe)
        self.assertNotIn("ALLOTO_UI", probe)
        self.assertNotIn("CLIPBOARD", probe)
        self.assertNotIn("Set-Content", probe)

    def test_trial_upload_is_exactly_the_allowlist_and_protected_paths_are_guarded(self) -> None:
        upload = _workflow_step(self.job, "Upload only the exact allowlisted cropped trial PNGs")
        self.assertIn("always() &&", upload)
        self.assertIn("steps.verify-crops.outcome == 'success' &&", upload)
        self.assertIn("steps.verify-crops.outputs.validated-crops == 'true'", upload)
        self.assertIn("if-no-files-found: error", upload)
        self.assertIn("alloto-windows-ui-trial-png-${{ github.run_attempt }}", upload)
        listed = [
            line.strip()
            for line in upload.splitlines()
            if line.strip().endswith(".png")
        ]
        expected = [
            "${{ runner.temp }}/alloto-windows-ui-trial-png/" + name
            for name in windows.TRIAL_PNG_ALLOWLIST
        ]
        self.assertEqual(listed, expected)
        for forbidden in ("*", "alloto-installed-smoke", "proof", "evidence", ".log", "loopback", "ALLOTO_UI"):
            self.assertNotIn(forbidden, upload)
        self.assertNotIn("capture-candidate", upload)
        verify = _workflow_step(self.job, "Verify current trial crops before upload")
        self.assertIn("steps.window-trial.outputs.crop-manifest != ''", verify)
        self.assertIn("steps.profile-after.outcome == 'success'", verify)
        self.assertIn("trial-verify-crops --runner-temp $env:RUNNER_TEMP", verify)
        self.assertLess(verify.index("[System.Drawing.Image]::FromStream"), verify.index("validated-crops=true"))
        before = _workflow_step(
            self.job, "Require protected real client config paths absent before the trial"
        )
        self.assertIn("trial-profile-guard --profile $env:USERPROFILE", before)
        self.assertIn("ALLOTO_TRIAL_PROFILE_ABSENT_BEFORE=absent", before)
        after = _workflow_step(
            self.job, "Require protected real client config paths still absent"
        )
        self.assertIn("if: always()", after)
        self.assertIn("trial-profile-guard --profile $env:USERPROFILE", after)
        self.assertIn("$after -cne 'absent'", after)
        self.assertIn("$before -cne 'absent'", after)
        self.assertNotIn("profile-hash", self.job)
        self.assertNotIn("profile_sha256", self.job)
        self.assertIn("窗口保存后重开未实测", self.job)
        self.assertIn("partial evidence", self.job)
        self.assertNotIn("窗口保存后重开未实测", before)

    def test_native_clipboard_binds_sequence_before_unlock_and_checks_at_input(self) -> None:
        start = self.job.index("public static uint SetClipboardText")
        end = self.job.index("public static string ClearOwnedClipboard", start)
        install = self.job[start:end]
        self.assertRegex(install, r"(?s)OpenClipboard\(owner\).*SetClipboardData\(13, memory\).*GetClipboardSequenceNumber\(\).*CloseClipboard\(\)")
        start = self.job.index('elseif ($command -eq "clipboard-set")')
        end = self.job.index('elseif ($command -eq "clipboard-clear")', start)
        self.assertNotIn("GetClipboardSequenceNumber", self.job[start:end])
        self.assertRegex(self.job, r"(?s)public static string ClickAtCursor\(uint expectedSequence\).*?GetClipboardSequenceNumber\(\) != expectedSequence.*?mouse_event\(0x0002")
        self.assertRegex(self.job, r'(?s)ClickAtCursor\(\$sequence\).*?Start-Sleep -Milliseconds 450.*?GetClipboardSequenceNumber\(\) -ne \$sequence')
        self.assertRegex(self.job, r'(?s)public static string ClearOwnedClipboard.*?OpenClipboard\(owner\).*?GetClipboardSequenceNumber\(\) != expectedSequence.*?EmptyClipboard\(\).*?CloseClipboard\(\)')


if __name__ == "__main__":
    unittest.main()
