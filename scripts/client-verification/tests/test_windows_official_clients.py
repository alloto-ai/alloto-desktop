from __future__ import annotations

import contextlib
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
        key = b"alloto-synthetic-fixture-key-not-a-credential"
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
        key = b"alloto-synthetic-fixture-key-not-a-credential"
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


if __name__ == "__main__":
    unittest.main()
