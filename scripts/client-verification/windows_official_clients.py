#!/usr/bin/env python3
"""Portable contract for the manual Windows official-client acceptance lane.

This module is the Windows counterpart of the macOS proof embedded in
``.github/workflows/desktop-official-client-acceptance.yml``. It deliberately
does **not** execute an official client, install a package, or read a real
profile when imported. It provides the testable pieces the future
``desktop-official-windows-client-acceptance`` workflow will call:

* the synthetic ``RUNNER_TEMP/alloto-installed-smoke-XXXXXX`` layout and the
  client-facing Windows environment (``USERPROFILE``/``HOME``/``APPDATA``/
  ``LOCALAPPDATA``/``TEMP``) that keeps every client on that root;
* the exact npm platform package and native ``.exe`` selection for the
  official win32 x64/arm64 releases, verified against public registry metadata
  and a PE machine check instead of a shell shim;
* the managed-value and auth assertions for ``claude-code`` (settings JSONC
  ``env`` object) and ``codex`` (its own TOML provider; ``auth.json`` untouched);
* the #74 loopback evidence checks for one first and one fresh restarted client
  process, each with the fixed synthetic key and expected model;
* the byte-exact restore assertions used after ``undo`` even when the client
  run failed;
* bounded, redacted failure diagnostics that neutralize both GitHub workflow
  command syntaxes.

The Windows setup executor and the Windows hosted-root guard are not part of
this module. The manual `desktop-official-windows-client-acceptance` workflow
fails closed until the sibling storage/executor lands; it claims no acceptance
when the CLI's Windows route is unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import loopback_server as loopback

SMOKE_PREFIX = "alloto-installed-smoke-"
SMOKE_SUFFIX_LEN = 6
RUNNER_ARCHES = {"X64": "x64", "ARM64": "arm64"}
VENDOR_ARCHES = {"x64": "x86_64", "arm64": "aarch64"}
PE_MACHINES = {"x64": 0x8664, "arm64": 0xAA64}

DIAGNOSTIC_LIMIT = 4096
ACL_DIAGNOSTIC_VALUE_LIMIT = 512
ACL_DIAGNOSTIC_ENTRY_LIMIT = 16
CLIENT_TIMEOUT_SECONDS = 180

# Only names a native Windows client or the test build needs. No ambient
# credential, proxy, or cloud/SDK variable is copied.
SYSTEM_ENV = (
    "SystemRoot",
    "SystemDrive",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "LANG",
    "LC_ALL",
)
CREDENTIAL_ENV = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OPENAI_API_KEY",
        "OPENAI_API_KEY_FILE",
        "ALLOTO_API_KEY",
        "CODEX_API_KEY",
    }
)
CLIENT_OVERRIDES = ("CLAUDE_CONFIG_DIR", "CODEX_HOME")
PRODUCTION_ORIGIN = "api.alloto.ai"
EXPECTED_MODEL = "alloto-loopback-fixture-model"
# Exact Mac official-client event policy: tool/network actions and any file
# change are prohibited, including compact `{"type":"file_change"}` JSON.
CODEX_EVENT_POLICY = re.compile(
    rb'"type":\s*"(?:command_execution|mcp_tool_call|file_change|web_search)"'
)


@dataclass(frozen=True)
class ClientSpec:
    """One official client, its pinned platform package, and its file paths."""

    client_id: str
    npm_package: str
    platform_dir: str
    platform_name: str
    platform_version: str
    binary: Mapping[str, str]
    request_path: str
    version_prefix: str
    version_suffix: str
    config_paths: tuple[str, ...]


CLIENTS: dict[str, ClientSpec] = {
    "claude-code": ClientSpec(
        client_id="claude-code",
        npm_package="@anthropic-ai/claude-code",
        platform_dir="@anthropic-ai/claude-code-win32-{arch}",
        platform_name="@anthropic-ai/claude-code-win32-{arch}",
        platform_version="{version}",
        binary={"x64": "claude.exe", "arm64": "claude.exe"},
        request_path=loopback.MESSAGES_PATH,
        version_prefix="",
        version_suffix=" (Claude Code)",
        config_paths=(".claude/settings.json",),
    ),
    "codex": ClientSpec(
        client_id="codex",
        npm_package="@openai/codex",
        platform_dir="@openai/codex-win32-{arch}",
        platform_name="@openai/codex",
        platform_version="{version}-win32-{arch}",
        binary={
            "x64": "vendor/x86_64-pc-windows-msvc/bin/codex.exe",
            "arm64": "vendor/aarch64-pc-windows-msvc/bin/codex.exe",
        },
        request_path=loopback.RESPONSES_PATH,
        version_prefix="codex-cli ",
        version_suffix="",
        config_paths=(".codex/config.toml", ".codex/auth.json"),
    ),
}


class AcceptanceError(RuntimeError):
    """A fixed acceptance failure; the message never contains client output."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise AcceptanceError(code)


def _absolute_path(value: str | os.PathLike[str], label: str) -> Path:
    path = Path(value)
    _require(path.is_absolute(), f"{label}_not_absolute")
    _require(
        all(part not in (".", "..") for part in path.parts),
        f"{label}_has_traversal",
    )
    return path


def _is_reparse(path: Path) -> bool:
    st = path.lstat()
    if path.is_symlink():
        return True
    attributes = getattr(st, "st_file_attributes", 0)
    return bool(attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT


def _require_private_dir(path: Path, label: str) -> None:
    _require(path.is_dir(), f"{label}_not_directory")
    _require(not _is_reparse(path), f"{label}_is_reparse")
    if os.name != "nt":
        _require(path.stat().st_mode & 0o077 == 0, f"{label}_not_owner_only")


def _require_private_file(path: Path) -> None:
    _require(path.is_file(), "config_not_regular_file")
    _require(not _is_reparse(path), "config_is_reparse")
    if os.name != "nt":
        _require(path.stat().st_mode & 0o077 == 0, "config_not_owner_only")


_WINDOWS_SID = re.compile(r"S-1-\d+(?:-\d+)+")

# One exact descriptor on one fresh DirectorySecurity replaces the owner and
# the whole DACL. Unlike icacls /grant:r, it cannot retain a foreign explicit
# ACE such as the Administrators group entry seen on the hosted runner.
_WINDOWS_PRIVATE_ACL_SCRIPT = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$ErrorActionPreference = 'Stop'; "
    "$sections = [System.Security.AccessControl.AccessControlSections]::Owner "
    "-bor [System.Security.AccessControl.AccessControlSections]::Access; "
    "$acl = New-Object System.Security.AccessControl.DirectorySecurity; "
    "$acl.SetSecurityDescriptorSddlForm($env:ALLOTO_ACL_SDDL, $sections); "
    "Set-Acl -LiteralPath $env:ALLOTO_ACL_TARGET -AclObject $acl"
)


def _windows_user_sid() -> str:
    """Return the current Windows user SID for the fixture DACL."""

    whoami = os.path.join(
        _env_lookup(os.environ, "SystemRoot") or r"C:\Windows",
        "System32",
        "whoami.exe",
    )
    if not os.path.exists(whoami):
        whoami = shutil.which("whoami") or "whoami"
    completed = subprocess.run(
        [whoami, "/user", "/fo", "csv", "/nh"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0:
        for field in completed.stdout.replace("\r", "").split(","):
            value = field.strip().strip('"')
            if _WINDOWS_SID.fullmatch(value):
                return value
    raise AcceptanceError("windows_user_sid_unavailable")


def _windows_private_sddl(sid: str) -> str:
    """Return the exact owner + protected single-ACE DACL for a token SID."""

    _require(
        isinstance(sid, str) and _WINDOWS_SID.fullmatch(sid) is not None,
        "windows_user_sid_unavailable",
    )
    return f"O:{sid}D:PAI(A;OICI;FA;;;{sid})"


def _private_windows_directory(path: Path) -> None:
    """Set the exact owner and protected owner-only DACL for one fixture dir.

    This is fixture setup, not a new isolation layer: it replaces the owner and
    the entire DACL on a freshly generated disposable directory with one exact
    security descriptor (current token user SID as owner, protected DACL with
    only that SID's inheritable FullControl ACE) so the product guard can
    re-prove it. It is a no-op on non-Windows hosts.
    """

    if os.name != "nt":
        return
    sid = _windows_user_sid()
    sddl = _windows_private_sddl(sid)
    try:
        completed = subprocess.run(
            [
                _windows_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _WINDOWS_PRIVATE_ACL_SCRIPT,
            ],
            env=_windows_acl_environment(path, sddl=sddl),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise AcceptanceError("windows_private_acl_failed") from error
    if completed.returncode != 0:
        raise AcceptanceError("windows_private_acl_failed")


def smoke_suffix() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(SMOKE_SUFFIX_LEN))


@dataclass(frozen=True)
class HostedRoot:
    """The exact private Windows launch root and its client-facing paths."""

    runner_temp: Path
    root: Path
    home: Path
    temp: Path
    app_data: Path
    roaming: Path
    local: Path

    @property
    def core_state(self) -> Path:
        return self.local / "Alloto" / "desktop"

    @classmethod
    def create(cls, runner_temp: str | os.PathLike[str]) -> "HostedRoot":
        base = _absolute_path(runner_temp, "runner_temp")
        base = base.resolve(strict=True)
        _require(base.is_dir(), "runner_temp_not_directory")
        for _ in range(32):
            root = base / f"{SMOKE_PREFIX}{smoke_suffix()}"
            try:
                os.mkdir(root)
            except FileExistsError:
                continue
            break
        else:
            raise AcceptanceError("smoke_root_not_created")
        _private_windows_directory(root)
        if os.name != "nt":
            os.chmod(root, 0o700)
        home = root / "home"
        temp = root / "tmp"
        app_data = home / "AppData"
        roaming = app_data / "Roaming"
        local = app_data / "Local"
        for path in (home, temp):
            os.mkdir(path)
            _private_windows_directory(path)
            if os.name != "nt":
                os.chmod(path, 0o700)
        for path in (app_data, roaming, local):
            path.mkdir()
            _private_windows_directory(path)
            if os.name != "nt":
                os.chmod(path, 0o700)
        return cls.verify(base, root)

    @classmethod
    def verify(
        cls,
        runner_temp: str | os.PathLike[str],
        root: str | os.PathLike[str],
    ) -> "HostedRoot":
        base = _absolute_path(runner_temp, "runner_temp").resolve(strict=True)
        raw = _absolute_path(root, "smoke_root")
        try:
            parent = raw.parent.resolve(strict=True)
            root_path = raw.resolve(strict=True)
        except OSError as error:
            raise AcceptanceError("smoke_root_missing") from error
        _require(parent == base, "smoke_root_not_direct_child")
        _require(
            raw.name.startswith(SMOKE_PREFIX)
            and len(raw.name) == len(SMOKE_PREFIX) + SMOKE_SUFFIX_LEN
            and raw.name[len(SMOKE_PREFIX) :].isalnum()
            and raw.name[len(SMOKE_PREFIX) :].isascii(),
            "smoke_root_name_invalid",
        )
        _require(root_path == raw, "smoke_root_not_canonical")
        _require_private_dir(root_path, "smoke_root")
        home = root_path / "home"
        temp = root_path / "tmp"
        app_data = home / "AppData"
        roaming = app_data / "Roaming"
        local = app_data / "Local"
        for path, label in (
            (home, "home"),
            (temp, "temp"),
            (app_data, "app_data"),
            (roaming, "roaming"),
            (local, "local"),
        ):
            _require_private_dir(path, label)
        return cls(base, root_path, home, temp, app_data, roaming, local)

    def client_environment(
        self,
        *,
        arch: str,
        endpoint_port: int,
        source: Mapping[str, str] | None = None,
        home: str | os.PathLike[str] | None = None,
        temp_dir: str | os.PathLike[str] | None = None,
    ) -> dict[str, str]:
        """Build the exact child environment; never forward ambient credentials."""

        _require(
            arch in RUNNER_ARCHES or arch in RUNNER_ARCHES.values(),
            "runner_arch_invalid",
        )
        _require(0 < endpoint_port <= 65535, "endpoint_port_invalid")
        inherited = dict(os.environ if source is None else source)
        folded = _folded_env(inherited)
        home_path = self.home if home is None else Path(home)
        temp_path = self.temp if temp_dir is None else Path(temp_dir)
        roaming = home_path / "AppData" / "Roaming"
        local = home_path / "AppData" / "Local"
        env = {
            name: folded[name.upper()]
            for name in SYSTEM_ENV
            if name.upper() in folded
        }
        env.update(
            {
                "HOME": str(home_path),
                "USERPROFILE": str(home_path),
                "APPDATA": str(roaming),
                "LOCALAPPDATA": str(local),
                "TEMP": str(temp_path),
                "TMP": str(temp_path),
                "TMPDIR": str(temp_path),
                "PATH": folded.get(
                    "PATH",
                    r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem",
                ),
                "NO_COLOR": "1",
                "CI": "1",
                "TERM": "dumb",
                "DISABLE_AUTOUPDATER": "1",
                "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "CLAUDE_CODE_TMPDIR": str(temp_path),
                "CLAUDE_TMPDIR": str(temp_path),
                "ALLOTO_TEST_ENDPOINT_PORT": str(endpoint_port),
            }
        )
        for name in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH", "RUNNER_TEMP"):
            if name in folded:
                env[name] = folded[name]
        _require(
            not (CREDENTIAL_ENV & _folded_env(env).keys()),
            "ambient_credential_environment",
        )
        _require(
            not (set(CLIENT_OVERRIDES) & _folded_env(env).keys()),
            "client_override_present",
        )
        return env


def _env_lookup(source: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive native environment lookup; never widens the allowlist."""

    if name in source:
        return source[name]
    folded = name.upper()
    for key, value in source.items():
        if key.upper() == folded:
            return value
    return None


def _folded_env(source: Mapping[str, str]) -> dict[str, str]:
    return {key.upper(): value for key, value in source.items()}


def require_hosted_windows(source: Mapping[str, str] | None = None) -> str:
    """Return the mapped architecture for an exact hosted Windows job."""

    env = os.environ if source is None else source
    _require(_env_lookup(env, "GITHUB_ACTIONS") == "true", "not_github_actions")
    _require(_env_lookup(env, "RUNNER_ENVIRONMENT") == "github-hosted", "not_hosted_runner")
    _require(_env_lookup(env, "RUNNER_OS") == "Windows", "not_windows_runner")
    arch = _env_lookup(env, "RUNNER_ARCH")
    _require(arch in RUNNER_ARCHES, "runner_arch_invalid")
    _require(bool(_env_lookup(env, "RUNNER_TEMP")), "runner_temp_missing")
    _require(
        not (CREDENTIAL_ENV & _folded_env(env).keys()),
        "ambient_credential_environment",
    )
    return RUNNER_ARCHES[arch]


def expected_version(client_id: str, version: str) -> str:
    spec = CLIENTS[client_id]
    return f"{spec.version_prefix}{version}{spec.version_suffix}"


def client_argv(
    client_id: str, prompt: str, empty_mcp: str, work: str
) -> list[str]:
    """Build the reviewed official-client arguments.

    Claude Code parses ``--mcp-config`` as a greedy multi-value option, so the
    prompt must stay immediately after ``-p`` and ahead of every option that
    can consume trailing values. Codex keeps its ordinary read-only,
    no-network-tool, non-interactive flags.
    """

    if client_id == "claude-code":
        return [
            "-p",
            prompt,
            "--output-format",
            "text",
            "--tools",
            "",
            "--permission-mode",
            "dontAsk",
            "--strict-mcp-config",
            "--mcp-config",
            empty_mcp,
        ]
    if client_id == "codex":
        return [
            "exec",
            "--json",
            "--skip-git-repo-check",
            "--strict-config",
            "--sandbox",
            "read-only",
            "-C",
            work,
            prompt,
        ]
    raise AcceptanceError("unsupported_client")


def client_prompt(phase: str) -> str:
    _require(phase in ("first", "restarted"), "prompt_phase_invalid")
    return (
        "Return the fixed local acknowledgment. Do not use tools. "
        f"Local ID: {phase}-{secrets.token_hex(16)}"
    )


def assert_codex_event_policy(stdout: bytes) -> None:
    """Apply the exact Mac event policy, including compact JSON and file_change."""

    _require(not CODEX_EVENT_POLICY.search(stdout), "codex_tool_or_file_action")


def cli_configure_argv(client_id: str) -> list[str]:
    """The only allowed product write route: key from a non-interactive pipe."""

    _require(client_id in CLIENTS, "unsupported_client")
    return ["configure", "--client", client_id, "--key-stdin"]


def cli_undo_argv(client_id: str) -> list[str]:
    _require(client_id in CLIENTS, "unsupported_client")
    return ["undo", "--client", client_id]


def cli_undo_all_argv() -> list[str]:
    return ["undo", "--all"]


def empty_mcp_bytes() -> bytes:
    return b'{"mcpServers":{}}\n'


def fixture_files(client_id: str) -> dict[str, bytes]:
    """Return the repository-owned fake files for exactly one client."""

    if client_id == "claude-code":
        document = {
            "env": {"ANTHROPIC_MODEL": EXPECTED_MODEL},
            "editor": {"fontSize": 14},
        }
        text = json.dumps(document, indent=2) + "\n"
        return {".claude/settings.json": text.encode("utf-8")}
    if client_id == "codex":
        return {
            ".codex/config.toml": b'approval_policy = "never"\n',
            ".codex/auth.json": b"\x00synthetic-official-auth\xff",
        }
    raise AcceptanceError("unsupported_client")


def write_fixtures(root: HostedRoot, client_id: str) -> dict[Path, bytes]:
    original: dict[Path, bytes] = {}
    for relative, data in fixture_files(client_id).items():
        path = root.home / Path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(path.parent, 0o700)
        path.write_bytes(data)
        if os.name != "nt":
            os.chmod(path, 0o600)
        original[path] = data
    return original


def read_report(path: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise AcceptanceError("cli_report_unreadable") from error
    _require(isinstance(report, dict), "cli_report_invalid")
    return report


def assert_cli_report(report: Mapping[str, Any], command: str, client_id: str) -> None:
    _require(report.get("schema_version") == 1, "cli_report_schema")
    _require(report.get("command") == command, "cli_report_command")
    _require(report.get("error") is None, "cli_report_top_level_error")
    rows = report.get("results")
    _require(isinstance(rows, list) and len(rows) == 1, "cli_report_rows")
    row = rows[0]
    _require(isinstance(row, dict), "cli_report_row_invalid")
    _require(row.get("client_id") == client_id, "cli_report_client")
    _require(row.get("scope") == "native", "cli_report_scope")
    expected = "configured" if command == "configure" else "not_configured"
    _require(row.get("state") == expected, f"cli_report_state_{expected}")
    _require(row.get("error") is None, "cli_report_row_error")


def verify_configured(
    root: HostedRoot,
    client_id: str,
    key: str,
    port: int,
    model: str = EXPECTED_MODEL,
) -> None:
    _require(0 < port <= 65535, "endpoint_port_invalid")
    _require(bool(key), "synthetic_key_missing")
    if client_id == "claude-code":
        path = root.home / ".claude/settings.json"
        _require_private_file(path)
        text = path.read_text(encoding="utf-8")
        document = json.loads(text)
        _require(isinstance(document, dict), "claude_settings_invalid")
        env = document.get("env")
        _require(isinstance(env, dict), "claude_env_invalid")
        _require(
            env.get("ANTHROPIC_BASE_URL") == f"http://127.0.0.1:{port}",
            "claude_base_url",
        )
        _require(env.get("ANTHROPIC_AUTH_TOKEN") == key, "claude_auth_token")
        _require(env.get("ALLOTO_MANAGED") == "1", "claude_managed_marker")
        _require(env.get("ANTHROPIC_MODEL") == model, "claude_model_lost")
        _require(PRODUCTION_ORIGIN not in text, "claude_production_origin")
        return
    if client_id == "codex":
        config_path = root.home / ".codex/config.toml"
        auth_path = root.home / ".codex/auth.json"
        _require_private_file(config_path)
        _require_private_file(auth_path)
        text = config_path.read_text(encoding="utf-8")
        document = tomllib.loads(text)
        _require(
            document.get("model_provider") == "alloto"
            and document.get("model_providers", {}).get("alloto")
            == {
                "name": "Alloto",
                "base_url": f"http://127.0.0.1:{port}/v1",
                "wire_api": "responses",
                "experimental_bearer_token": key,
            },
            "codex_provider",
        )
        _require(document.get("model") == model, "codex_model")
        _require(document.get("approval_policy") == "never", "codex_unrelated_lost")
        _require(PRODUCTION_ORIGIN not in text, "codex_production_origin")
        _require(
            auth_path.read_bytes() == fixture_files("codex")[".codex/auth.json"],
            "codex_sign_in_changed",
        )
        return
    raise AcceptanceError("unsupported_client")


def verify_restored(
    originals: Mapping[Path, bytes],
    *,
    key: str | None = None,
    outputs: Iterable[Path] = (),
) -> None:
    """Prove every original file is byte-identical after Undo."""

    for path, expected in originals.items():
        if path.exists():
            _require_private_file(path)
            _require(path.read_bytes() == expected, f"restore_bytes:{path.name}")
        else:
            _require(False, f"restore_missing:{path.name}")
    if key:
        encoded = key.encode("utf-8")
        for output in outputs:
            if output.exists():
                _require(encoded not in output.read_bytes(), "synthetic_key_in_output")


def validate_ledger(rows: Sequence[Mapping[str, Any]]) -> None:
    _require(isinstance(rows, list), "ledger_invalid")
    for index, row in enumerate(rows, start=1):
        _require(isinstance(row, dict), "ledger_row_invalid")
        _require(row.get("request_id") == index, "ledger_request_id")
        _require(row.get("method") in ("GET", "POST", "unexpected"), "ledger_method")
        _require(isinstance(row.get("path"), str), "ledger_path")
        _require(isinstance(row.get("authenticated"), bool), "ledger_auth")
        _require(row.get("rejected") is None or isinstance(row.get("rejected"), str), "ledger_reject")


def prompt_rows(rows: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return every prompt-route POST, accepted or rejected.

    A rejected wrong-key/wrong-model request is still client traffic and must
    fail the lane; looking only at status 200 would let a wrong request plus a
    right request pass.
    """

    return [row for row in rows if row.get("method") == "POST"]


def assert_no_prompt_requests(rows: Sequence[Mapping[str, Any]]) -> None:
    _require(not prompt_rows(rows), "prompt_before_client")


def read_ledger(path: str | os.PathLike[str]) -> list[Any]:
    """Read the fixture's final, fully published evidence ledger."""

    try:
        rows = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise AcceptanceError("ledger_unreadable") from error
    _require(isinstance(rows, list), "ledger_invalid")
    return rows


def assert_phase_requests(
    rows: Sequence[Mapping[str, Any]],
    client_id: str,
    phase: str,
    *,
    offset: int = 0,
    model: str = EXPECTED_MODEL,
) -> list[int]:
    """Require fresh exact authenticated requests for this client process."""

    _require(client_id in CLIENTS, "unsupported_client")
    _require(phase in ("first", "restarted"), "prompt_phase_invalid")
    _require(0 <= offset <= len(rows), "ledger_offset_invalid")
    fresh = prompt_rows(rows[offset:])
    _require(fresh, f"{phase}_missing_request")
    expected_path = CLIENTS[client_id].request_path
    for row in fresh:
        _require(row.get("status") == 200, "unexpected_request_status")
        _require(row.get("path") == expected_path, "unexpected_request_path")
        _require(row.get("authenticated") is True, "request_not_authenticated")
        _require(row.get("model") == model, "unexpected_request_model")
        _require(row.get("rejected") is None, "request_rejected")
        _require(row.get("phase") == phase, "unexpected_request_phase")
    return [int(row["request_id"]) for row in fresh]


def assert_complete_prompt_ledger(
    rows: Sequence[Mapping[str, Any]],
    client_id: str,
    verified: Mapping[int, str],
    *,
    model: str = EXPECTED_MODEL,
) -> None:
    """Require every prompt POST in the settled ledger to be one we proved.

    The per-phase slices only see rows present when each check runs. A prompt
    POST that lands between those slices, or after the last one, is still
    client traffic; it must fail the lane instead of staying uncredited.
    """

    _require(client_id in CLIENTS, "unsupported_client")
    validate_ledger(rows)
    seen: set[int] = set()
    for row in prompt_rows(rows):
        request_id = row.get("request_id")
        _require(
            isinstance(request_id, int) and request_id in verified,
            "prompt_request_unverified",
        )
        phase = verified[request_id]
        _require(row.get("phase") == phase, "unexpected_request_phase")
        _require(row.get("status") == 200, "unexpected_request_status")
        _require(
            row.get("path") == CLIENTS[client_id].request_path,
            "unexpected_request_path",
        )
        _require(row.get("authenticated") is True, "request_not_authenticated")
        _require(row.get("model") == model, "unexpected_request_model")
        _require(row.get("rejected") is None, "request_rejected")
        seen.add(request_id)
    _require(seen == set(verified), "prompt_phase_uncredited")


DIAGNOSTIC_ESCAPES = {ord("\\"): "\\\\", ord(":"): "\\x3a", ord("#"): "\\x23"}


def neutralize_command_delimiters(text: str) -> str:
    return text.translate(DIAGNOSTIC_ESCAPES)


def safe_output_lines(data: bytes | None, key: bytes | None) -> str:
    raw = data or b""
    if key:
        # Redact across the display boundary before slicing, so a synthetic key
        # straddling the limit cannot leak a prefix.
        window = raw[: DIAGNOSTIC_LIMIT + len(key) - 1].replace(key, b"[redacted]")
        bounded = window[:DIAGNOSTIC_LIMIT]
    else:
        bounded = raw[:DIAGNOSTIC_LIMIT]
    text = bounded.decode("utf-8", "backslashreplace")
    lines = []
    for raw_line in text.splitlines() or [""]:
        cleaned = "".join(
            ch if ch.isprintable() or ch == "\t" else " " for ch in raw_line
        )
        lines.append("| " + neutralize_command_delimiters(cleaned))
    return "\n".join(lines)


def emit_failure_diagnostic(
    client_id: str,
    label: str,
    exit_code: int | None,
    timed_out: bool,
    stdout: bytes | None,
    stderr: bytes | None,
    key: bytes | None,
) -> None:
    status = f"timed_out={str(timed_out).lower()} exit={exit_code}"
    print(f"[{client_id} {label}] official client process unsuccessful: {status}", flush=True)
    for stream, data in (("stdout", stdout), ("stderr", stderr)):
        total = len(data or b"")
        shown = min(total, DIAGNOSTIC_LIMIT)
        suffix = f"first {shown} of {total} bytes" if total > shown else f"{total} bytes"
        print(f"[{client_id} {label}] {stream} ({suffix}):", flush=True)
        print(safe_output_lines(data, key), flush=True)


def emit_launch_failure(client_id: str, label: str, error: BaseException) -> None:
    detail = "".join(
        ch if ch.isprintable() and ch != "\x7f" else " " for ch in str(error)
    )
    detail = neutralize_command_delimiters(detail[:300])
    print(
        f"[{client_id} {label}] launch failed: {error.__class__.__name__}: {detail}",
        flush=True,
    )


_WINDOWS_ACL_SCRIPT = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$ErrorActionPreference = 'Stop'; "
    "$acl = Get-Acl -LiteralPath $env:ALLOTO_ACL_TARGET; "
    "$owner = $null; "
    "try { $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } "
    "catch { $owner = $null }; "
    "$entries = @($acl.Access | ForEach-Object { "
    "[pscustomobject]@{ "
    "'identity' = $_.IdentityReference.Value; "
    "'rights' = $_.FileSystemRights.ToString(); "
    "'access' = $_.AccessControlType.ToString(); "
    "'inherited' = $_.IsInherited; "
    "'inheritance' = $_.InheritanceFlags.ToString(); "
    "'propagation' = $_.PropagationFlags.ToString() "
    "} }); "
    "[pscustomobject]@{ "
    "'owner_sid' = $owner; "
    "'sddl' = $acl.Sddl; "
    "'protected' = $acl.AreAccessRulesProtected; "
    "'canonical' = $acl.AreAccessRulesCanonical; "
    "'entries' = $entries "
    "} | ConvertTo-Json -Compress -Depth 4"
)


def _safe_acl_value(value: Any, limit: int = ACL_DIAGNOSTIC_VALUE_LIMIT) -> str:
    if value is None:
        text = "unavailable"
    elif isinstance(value, bool):
        text = "true" if value else "false"
    else:
        text = str(value) or "unavailable"
    if len(text) > limit:
        text = text[:limit] + "..."
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    return neutralize_command_delimiters(cleaned)


def _windows_acl_targets(
    root: HostedRoot, client_id: str
) -> tuple[tuple[str, Path], ...]:
    targets: list[tuple[str, Path]] = [("root", root.root)]
    if client_id == "claude-code":
        settings = root.home / ".claude" / "settings.json"
        targets.append(("claude-settings-json", settings))
        targets.append(("claude-settings-parent", settings.parent))
    elif client_id == "codex":
        config = root.home / ".codex" / "config.toml"
        targets.append(("codex-config-toml", config))
        targets.append(("codex-config-parent", config.parent))
    return tuple(targets)


def _windows_powershell() -> str:
    system_root = _env_lookup(os.environ, "SystemRoot") or r"C:\Windows"
    powershell = os.path.join(
        system_root,
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    )
    if not os.path.exists(powershell):
        powershell = shutil.which("powershell") or "powershell"
    return powershell


def _windows_acl_environment(
    path: Path, *, sddl: str | None = None
) -> dict[str, str]:
    env: dict[str, str] = {}
    for name in SYSTEM_ENV:
        value = _env_lookup(os.environ, name)
        if value is not None:
            env[name] = value
    system_root = _env_lookup(os.environ, "SystemRoot") or r"C:\Windows"
    env["PSModulePath"] = os.path.join(
        system_root,
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "Modules",
    )
    env["ALLOTO_ACL_TARGET"] = str(path)
    if sddl is not None:
        env["ALLOTO_ACL_SDDL"] = sddl
    return env


def _emit_windows_acl_target(label: str, path: Path) -> None:
    prefix = f"[windows-fixture-acl] target={label}"
    safe_path = _safe_acl_value(path)
    try:
        completed = subprocess.run(
            [
                _windows_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _WINDOWS_ACL_SCRIPT,
            ],
            env=_windows_acl_environment(path),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        print(
            f"{prefix} path={safe_path} acl_read_failed "
            f"error={_safe_acl_value(error.__class__.__name__)}",
            flush=True,
        )
        return
    if completed.returncode != 0:
        print(
            f"{prefix} path={safe_path} acl_read_failed exit={completed.returncode}",
            flush=True,
        )
        for stream, data in (("stderr", completed.stderr), ("stdout", completed.stdout)):
            if data:
                print(f"{prefix} {stream}", flush=True)
                print(safe_output_lines(data, None), flush=True)
        return
    try:
        data = json.loads(completed.stdout.decode("utf-8-sig", "backslashreplace"))
    except (UnicodeError, ValueError):
        print(f"{prefix} path={safe_path} acl_parse_failed", flush=True)
        print(safe_output_lines(completed.stdout, None), flush=True)
        return
    if not isinstance(data, dict):
        print(f"{prefix} path={safe_path} acl_parse_failed", flush=True)
        return
    owner = data.get("owner_sid")
    sddl = data.get("sddl")
    if (not isinstance(owner, str) or not owner) and isinstance(sddl, str):
        match = re.match(r"O:([^G]+)", sddl)
        if match:
            owner = match.group(1)
    entries = data.get("entries")
    if isinstance(entries, dict):
        entries = [entries]
    elif not isinstance(entries, list):
        entries = []
    lines = [
        f"{prefix} path={safe_path}",
        (
            f"{prefix} owner_sid={_safe_acl_value(owner)} "
            f"protected={_safe_acl_value(data.get('protected'))} "
            f"canonical={_safe_acl_value(data.get('canonical'))}"
        ),
        f"{prefix} sddl={_safe_acl_value(sddl)}",
    ]
    for index, entry in enumerate(entries[:ACL_DIAGNOSTIC_ENTRY_LIMIT]):
        if not isinstance(entry, dict):
            continue
        lines.append(
            f"{prefix} entry={index} "
            f"identity={_safe_acl_value(entry.get('identity'))} "
            f"rights={_safe_acl_value(entry.get('rights'))} "
            f"access={_safe_acl_value(entry.get('access'))} "
            f"inherited={_safe_acl_value(entry.get('inherited'))} "
            f"inheritance={_safe_acl_value(entry.get('inheritance'))} "
            f"propagation={_safe_acl_value(entry.get('propagation'))}"
        )
    if len(entries) > ACL_DIAGNOSTIC_ENTRY_LIMIT:
        lines.append(
            f"{prefix} entries_truncated={len(entries) - ACL_DIAGNOSTIC_ENTRY_LIMIT}"
        )
    used = 0
    for line in lines:
        size = len(line.encode("utf-8")) + 1
        if used + size > DIAGNOSTIC_LIMIT:
            print(f"{prefix} truncated=true", flush=True)
            break
        print(line, flush=True)
        used += size


def emit_windows_fixture_acl_diagnostic(
    root: HostedRoot, client_id: str, arch: str
) -> None:
    """Print hosted x64 fixture owner/ACL evidence without changing setup."""

    if os.name != "nt" or arch != "x64":
        return
    try:
        token_sid = _windows_user_sid()
    except Exception as error:
        token_sid = f"unavailable({error.__class__.__name__})"
    print(
        f"[windows-fixture-acl] client={client_id} arch={arch} "
        f"token_sid={_safe_acl_value(token_sid)}",
        flush=True,
    )
    for label, path in _windows_acl_targets(root, client_id):
        try:
            _emit_windows_acl_target(label, path)
        except Exception as error:
            print(
                f"[windows-fixture-acl] target={label} path={_safe_acl_value(path)} "
                f"diagnostic_failed error={_safe_acl_value(error.__class__.__name__)}",
                flush=True,
            )


def _write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    if os.name != "nt":
        os.chmod(path, 0o600)


def _ledger(path: Path, name: str, code: int, pid: int | None = None) -> None:
    with open(path, "a", encoding="ascii") as target:
        target.write(f"{name}\t{code}" + (f"\t{pid}" if pid else "") + "\n")


def _make_private_dir(path: Path) -> None:
    path.mkdir()
    _private_windows_directory(path)
    if os.name != "nt":
        os.chmod(path, 0o700)


def _copy_client_state(root: HostedRoot, client_id: str, client_home: Path) -> None:
    """Copy only the configured client files into a separate client home."""

    if client_id == "claude-code":
        source = root.home / ".claude/settings.json"
        destination = client_home / ".claude/settings.json"
    else:
        # The settings alone must do: Codex runs without any sign-in here.
        source = root.home / ".codex/config.toml"
        destination = client_home / ".codex/config.toml"
    _make_private_dir(destination.parent)
    shutil.copy2(source, destination)
    if os.name != "nt":
        os.chmod(destination, 0o600)


def run_product_cli(
    binary: str | os.PathLike[str],
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str | os.PathLike[str],
    input_bytes: bytes | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[bytes]:
    """Invoke the compiled Alloto CLI directly, never through a shell."""

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": dict(env),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "timeout": timeout,
        "check": False,
    }
    if input_bytes is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = input_bytes
    try:
        return subprocess.run([str(binary), *argv], **kwargs)
    except subprocess.TimeoutExpired as error:
        raise AcceptanceError("product_cli_timeout") from error
    except OSError as error:
        raise AcceptanceError("product_cli_launch_failed") from error


def _cli_failure(
    client_id: str, label: str, completed: subprocess.CompletedProcess[bytes], key: bytes
) -> None:
    if completed.returncode == 0:
        return
    emit_failure_diagnostic(
        client_id,
        label,
        completed.returncode,
        False,
        completed.stdout,
        completed.stderr,
        key,
    )


def accept(
    *,
    client_id: str,
    runner_temp: str | os.PathLike[str],
    runner_env: Mapping[str, str],
    alloto_binary: str | os.PathLike[str],
    client_binary: str | os.PathLike[str],
    version: str,
    arch: str,
    timeout: int = CLIENT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Configure, prove both client processes, and Undo even on failure.

    The compiled test-endpoint CLI is the only product write route. The fake
    fixture files created here are the originals Undo must restore byte for
    byte. This function never uses a shell, a PowerShell write substitute, or
    an ambient credential.
    """

    _require(client_id in CLIENTS, "unsupported_client")
    detected = require_hosted_windows(runner_env)
    normalized = RUNNER_ARCHES.get(arch, arch)
    _require(normalized == detected, "runner_arch_mismatch")
    arch = detected
    alloto_path = Path(alloto_binary)
    client_path = Path(client_binary)
    _require(alloto_path.is_file(), "alloto_binary_missing")
    _require(client_path.is_file(), "client_binary_missing")
    _require(not _is_reparse(alloto_path), "alloto_binary_reparse")
    _require(not _is_reparse(client_path), "client_binary_reparse")
    _require(
        client_path.suffix.lower() == ".exe",
        "client_binary_not_native_exe",
    )
    root = HostedRoot.create(runner_temp)
    proof = root.root / "proof"
    _make_private_dir(proof)
    work = proof / "work"
    _make_private_dir(work)
    client_home = proof / "client-home"
    client_tmp = proof / "client-tmp"
    _make_private_dir(client_home)
    _make_private_dir(client_tmp)
    _make_private_dir(client_home / "AppData")
    _make_private_dir(client_home / "AppData" / "Roaming")
    _make_private_dir(client_home / "AppData" / "Local")
    empty_mcp = proof / "empty-mcp.json"
    _write_private(empty_mcp, empty_mcp_bytes())
    originals = write_fixtures(root, client_id)
    try:
        emit_windows_fixture_acl_diagnostic(root, client_id, arch)
    except Exception as error:
        print(
            f"[windows-fixture-acl] diagnostic_failed error="
            f"{_safe_acl_value(error.__class__.__name__)}",
            flush=True,
        )
    ledger = proof / "proof.steps"
    summary: list[str] = []
    verified: dict[int, str] = {}
    failure: BaseException | None = None
    configured = False
    undo_failure: BaseException | None = None
    key = loopback.TEST_API_KEY

    server = loopback.LoopbackServer()
    server.serves_codex_list = True
    server.publish_evidence_to(proof / "evidence.json")
    server.start()
    try:
        config = server.fixture_config()
        key = str(config["api_key"])
        port = server.port
        prompts = config["prompts"]
        _write_private(proof / "loopback.json", json.dumps(config, sort_keys=True).encode("utf-8"))
        env = root.client_environment(
            arch=arch, endpoint_port=port, source=runner_env
        )

        completed = run_product_cli(
            alloto_binary,
            cli_configure_argv(client_id),
            env=env,
            cwd=root.root,
            input_bytes=key.encode("utf-8"),
        )
        _write_private(proof / "configure.json", completed.stdout or b"")
        _write_private(proof / "configure.err", completed.stderr or b"")
        _ledger(ledger, "configure", completed.returncode)
        _cli_failure(client_id, "configure", completed, key.encode("utf-8"))
        _require(completed.returncode == 0, "configure_failed")
        assert_cli_report(read_report(proof / "configure.json"), "configure", client_id)
        verify_configured(root, client_id, key, port)
        configured = True
        _copy_client_state(root, client_id, client_home)
        client_env = root.client_environment(
            arch=arch,
            endpoint_port=port,
            source=runner_env,
            home=client_home,
            temp_dir=client_tmp,
        )
        if client_id == "codex":
            # Upstream Codex on Windows resolves its home through
            # SHGetKnownFolderPath, not HOME/USERPROFILE, so bind the copied
            # fixture explicitly for the official child.
            client_env["CODEX_HOME"] = str(client_home / ".codex")
        summary.append(
            f"- `configure` accepted the synthetic key and wrote the exact "
            f"managed values for `{client_id}`."
        )

        version_pid, stdout, stderr = run_client(
            client_id=client_id,
            binary=client_binary,
            argv=["--version"],
            cwd=work,
            env=client_env,
            timeout=timeout,
            key=key.encode("utf-8"),
            label="version",
            ledger=ledger,
        )
        expected = expected_version(client_id, version).encode("utf-8")
        _require(stdout.strip() == expected, "installed_version_mismatch")
        _require(key.encode("utf-8") not in stdout + stderr, "key_in_version_output")
        assert_no_prompt_requests(server.evidence)
        summary.append(
            f"- `{client_id} --version` (PID {version_pid}) reported the exact "
            f"installed release `{version}` and sent no prompt request."
        )

        pids = {version_pid}
        for phase in ("first", "restarted"):
            before = len(server.evidence)
            pid, stdout, stderr = run_client(
                client_id=client_id,
                binary=client_binary,
                argv=client_argv(client_id, prompts[phase], str(empty_mcp), str(work)),
                cwd=work,
                env=client_env,
                timeout=timeout,
                key=key.encode("utf-8"),
                label=phase,
                ledger=ledger,
            )
            _require(pid not in pids, "client_pid_reused")
            pids.add(pid)
            _require(key.encode("utf-8") not in stdout + stderr, "key_in_client_output")
            if client_id == "codex":
                assert_codex_event_policy(stdout)
            ids = assert_phase_requests(
                server.evidence[before:], client_id, phase
            )
            for request_id in ids:
                verified[request_id] = phase
            summary.append(
                f"- `{client_id}` {phase} (PID {pid}): authenticated "
                f"`POST {CLIENTS[client_id].request_path}` with model "
                f"`{EXPECTED_MODEL}`; fixture request(s) "
                f"{', '.join(str(value) for value in ids)}."
            )
    except BaseException as error:  # still Undo after a client failure
        failure = error
    finally:
        # Undo is attempted even when the client proof failed, so a partial
        # configure cannot leave the synthetic files changed.
        try:
            completed = run_product_cli(
                alloto_binary,
                cli_undo_argv(client_id),
                env=root.client_environment(
                    arch=arch, endpoint_port=server.port, source=runner_env
                ),
                cwd=root.root,
            )
            _write_private(proof / "undo.json", completed.stdout or b"")
            _write_private(proof / "undo.err", completed.stderr or b"")
            _ledger(ledger, "undo", completed.returncode)
            _cli_failure(client_id, "undo", completed, str(key).encode("utf-8"))
            _require(completed.returncode == 0, "undo_failed")
            assert_cli_report(read_report(proof / "undo.json"), "undo", client_id)
            verify_restored(
                originals,
                key=str(key),
                outputs=(
                    proof / "configure.json",
                    proof / "configure.err",
                    proof / "undo.json",
                    proof / "undo.err",
                ),
            )
            _ledger(ledger, "undo_verify", 0)
            summary.append(
                f"- `undo` restored the exact original settings/TOML/auth bytes "
                f"for `{client_id}`."
            )
        except BaseException as error:
            undo_failure = error
        finally:
            try:
                server.stop()
            except TimeoutError as error:
                if failure is None and undo_failure is None:
                    raise AcceptanceError("fixture_drain_timeout") from error
                print("::error::fixture_drain_timeout", file=sys.stderr)

    if failure is not None:
        if undo_failure is not None:
            print(f"::error::undo also failed: {undo_failure}", file=sys.stderr)
        raise failure
    if undo_failure is not None:
        raise undo_failure
    if not configured:
        raise AcceptanceError("configure_not_attempted")
    # A successful stop closed the listener and drained all admitted handlers,
    # so nothing can publish a POST after this final read.
    final_rows = read_ledger(proof / "evidence.json")
    assert_complete_prompt_ledger(final_rows, client_id, verified)
    _write_private(
        proof / "summary.md",
        ("\n".join(summary) + "\n").encode("utf-8"),
    )
    return {
        "client_id": client_id,
        "port": server.port,
        "root": str(root.root),
        "ledger": str(ledger),
        "summary": summary,
    }


def pe_machine(path: str | os.PathLike[str]) -> int:
    """Read the PE ``Machine`` field without executing the image."""

    with open(path, "rb") as source:
        dos = source.read(0x40)
        _require(len(dos) == 0x40 and dos[:2] == b"MZ", "pe_dos_header_invalid")
        offset = int.from_bytes(dos[0x3C:0x40], "little")
        _require(0x40 <= offset <= 1 << 20, "pe_offset_invalid")
        source.seek(offset)
        nt = source.read(6)
    _require(len(nt) == 6 and nt[:4] == b"PE\0\0", "pe_signature_invalid")
    return int.from_bytes(nt[4:6], "little")


@dataclass(frozen=True)
class NativeArtifact:
    path: Path
    package: str
    version: str


def _package_manifest(path: Path) -> dict[str, Any]:
    try:
        manifest = json.loads((path / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise AcceptanceError("package_manifest_unreadable") from error
    _require(isinstance(manifest, dict), "package_manifest_invalid")
    return manifest


def verify_registry_metadata(
    client_id: str, version: str, tarball: str
) -> None:
    """Verify the public npm metadata before any bytes are installed."""

    _require(client_id in CLIENTS, "unsupported_client")
    _require(bool(version), "registry_version_missing")
    _require(
        all(ch.isalnum() or ch in ".+-" for ch in version),
        "registry_version_unexpected",
    )
    _require(
        tarball.startswith("https://registry.npmjs.org/"),
        "registry_tarball_not_official",
    )
    _require(not tarball.endswith("/"), "registry_tarball_invalid")


def resolve_native_binary(
    clients_root: str | os.PathLike[str],
    client_id: str,
    *,
    version: str,
    arch: str,
) -> NativeArtifact:
    """Resolve exactly one genuine official native ``.exe`` under the root."""

    _require(client_id in CLIENTS, "unsupported_client")
    _require(arch in RUNNER_ARCHES.values(), "runner_arch_invalid")
    spec = CLIENTS[client_id]
    prefix = Path(clients_root)
    _require(prefix.is_dir(), "clients_root_missing")
    modules = [prefix / "node_modules", prefix / "lib" / "node_modules"]
    modules = [path for path in modules if (path / spec.npm_package).is_dir()]
    _require(len(modules) == 1, "package_modules_ambiguous")
    module_root = modules[0]
    top = module_root / spec.npm_package
    installed = _package_manifest(top)
    _require(installed.get("name") == spec.npm_package, "package_name_mismatch")
    _require(installed.get("version") == version, "package_version_mismatch")

    platform_dir = module_root / spec.platform_dir.format(arch=arch)
    platform_name = spec.platform_name.format(arch=arch)
    platform_version = spec.platform_version.format(version=version, arch=arch)
    candidates = [platform_dir, top / "node_modules" / spec.platform_dir.format(arch=arch)]
    matches: list[Path] = []
    for candidate in candidates:
        if not (candidate / "package.json").is_file():
            continue
        manifest = _package_manifest(candidate)
        if (
            manifest.get("name") != platform_name
            or manifest.get("version") != platform_version
        ):
            continue
        binary = candidate / spec.binary[arch]
        if not binary.is_file() or _is_reparse(binary):
            continue
        _require(binary.suffix.lower() == ".exe", "artifact_not_native_exe")
        _require(binary.stat().st_size >= 1_000_000, "artifact_too_small")
        _require(
            pe_machine(binary) == PE_MACHINES[arch],
            "artifact_machine_mismatch",
        )
        real = binary.resolve(strict=True)
        root = prefix.resolve(strict=True)
        try:
            inside = (
                os.path.commonpath([os.path.normcase(root), os.path.normcase(real)])
                == os.path.normcase(root)
            )
        except ValueError:
            inside = False
        _require(inside, "artifact_outside_root")
        if real not in matches:
            matches.append(real)
    _require(len(matches) == 1, "artifact_not_unique")
    return NativeArtifact(matches[0], spec.npm_package, version)


def profile_snapshot(profile: str | os.PathLike[str]) -> str:
    """Hash the real runner profile without following links or writing."""

    home = Path(profile)
    _require(home.is_dir(), "profile_missing")
    digest = hashlib.sha256()

    def record(parent: Path, name: str, relative: str, missing: bool) -> None:
        path = parent / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            _require(missing, f"profile_entry_missing:{relative}")
            digest.update(relative.encode("utf-8") + b"=absent\0")
            return
        if path.is_symlink() or _is_reparse(path):
            try:
                target = os.readlink(path)
            except OSError:
                target = "<reparse>"
            digest.update(
                relative.encode("utf-8")
                + b"=link "
                + target.encode("utf-8")
                + b"\0"
            )
        elif path.is_dir():
            digest.update(relative.encode("utf-8") + b"=dir\0")
            with os.scandir(path) as entries:
                for entry in sorted(entries, key=lambda item: item.name):
                    record(path, entry.name, f"{relative}/{entry.name}", False)
        elif path.is_file():
            hasher = hashlib.sha256()
            with open(path, "rb") as source:
                for chunk in iter(lambda: source.read(65536), b""):
                    hasher.update(chunk)
            digest.update(
                relative.encode("utf-8")
                + b"=file "
                + hasher.hexdigest().encode("ascii")
                + b"\0"
            )
        else:
            digest.update(relative.encode("utf-8") + b"=other\0")

    for name in (".claude", ".codex"):
        record(home, name, name, True)
    support = home / "AppData" / "Roaming"
    if support.is_dir():
        with os.scandir(support) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                if entry.name.startswith("Claude"):
                    record(support, entry.name, f"AppData/Roaming/{entry.name}", False)
    local = home / "AppData" / "Local"
    for name in ("AnthropicClaude", "Alloto"):
        if local.is_dir():
            record(local, name, f"AppData/Local/{name}", True)
    return digest.hexdigest()


def _terminate_tree(process: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(process.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            return
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        process.kill()
    except OSError:
        pass


def run_client(
    *,
    client_id: str,
    binary: str | os.PathLike[str],
    argv: Sequence[str],
    cwd: str | os.PathLike[str],
    env: Mapping[str, str],
    timeout: int = CLIENT_TIMEOUT_SECONDS,
    key: bytes | None = None,
    label: str,
    ledger: str | os.PathLike[str] | None = None,
) -> tuple[int, bytes, bytes]:
    """Run one official client with a bounded, redacted failure diagnostic."""

    def row(name: str, code: int, pid: int | None = None) -> None:
        if ledger is None:
            return
        with open(ledger, "a", encoding="ascii") as target:
            target.write(f"{name}\t{code}" + (f"\t{pid}" if pid else "") + "\n")

    window = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
    try:
        process = subprocess.Popen(
            [str(binary), *argv],
            cwd=str(cwd),
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            creationflags=window,
        )
    except OSError as error:
        row(f"run_{label}_launch", 1)
        emit_launch_failure(client_id, label, error)
        raise AcceptanceError(f"{label}_could_not_launch") from None
    row(f"run_{label}_launch", 0, process.pid)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_tree(process)
        stdout, stderr = process.communicate()
    row(f"run_{label}", int(process.returncode or 0), process.pid)
    if timed_out or process.returncode:
        if timed_out:
            row(f"run_{label}_timeout", 124)
        emit_failure_diagnostic(
            client_id,
            label,
            process.returncode,
            timed_out,
            stdout,
            stderr,
            key,
        )
        raise AcceptanceError(f"{label}_process_failed")
    return process.pid, stdout, stderr


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    profile = sub.add_parser("profile-hash")
    profile.add_argument("--profile", required=True)

    registry = sub.add_parser("registry-check")
    registry.add_argument("--client", required=True, choices=sorted(CLIENTS))
    registry.add_argument("--version", required=True)
    registry.add_argument("--tarball", required=True)

    verify = sub.add_parser("verify-install")
    verify.add_argument("--root", required=True)
    verify.add_argument("--client", required=True, choices=sorted(CLIENTS))
    verify.add_argument("--version", required=True)
    verify.add_argument("--arch", required=True, choices=sorted(RUNNER_ARCHES.values()))

    accept_parser = sub.add_parser("accept")
    accept_parser.add_argument("--client", required=True, choices=sorted(CLIENTS))
    accept_parser.add_argument("--runner-temp", required=True)
    accept_parser.add_argument("--alloto-binary", required=True)
    accept_parser.add_argument("--client-binary", required=True)
    accept_parser.add_argument("--version", required=True)
    accept_parser.add_argument("--arch", choices=sorted(RUNNER_ARCHES.values()))
    accept_parser.add_argument("--timeout", type=int, default=CLIENT_TIMEOUT_SECONDS)

    args = parser.parse_args(argv)
    try:
        if args.command == "profile-hash":
            print(profile_snapshot(args.profile))
            return 0
        if args.command == "registry-check":
            verify_registry_metadata(args.client, args.version, args.tarball)
            print("registry metadata ok")
            return 0
        if args.command == "verify-install":
            artifact = resolve_native_binary(
                args.root,
                args.client,
                version=args.version,
                arch=args.arch,
            )
            print(json.dumps({"path": str(artifact.path), "package": artifact.package, "version": artifact.version}))
            return 0
        if args.command == "accept":
            arch = args.arch or require_hosted_windows()
            result = accept(
                client_id=args.client,
                runner_temp=args.runner_temp,
                runner_env=os.environ,
                alloto_binary=args.alloto_binary,
                client_binary=args.client_binary,
                version=args.version,
                arch=arch,
                timeout=args.timeout,
            )
            print("\n".join(result["summary"]))
            print(json.dumps(result))
            return 0
    except AcceptanceError as error:
        print(f"::error::windows acceptance: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
