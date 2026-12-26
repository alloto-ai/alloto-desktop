#!/usr/bin/env python3
"""Disposable Windows-hosted WSL2 acceptance harness for Alloto setup.

This module is the testable adapter behind
``.github/workflows/wsl2-setup-acceptance.yml``. It exercises the compiled
``alloto-desktop --features test-endpoint`` CLI against one uniquely named
disposable WSL2 distribution created from a pinned official Ubuntu rootfs on an
ordinary GitHub-hosted ``windows-2025`` runner.

What the live lane proves when the product WSL2 executor is present:

* with zero registered WSL distributions, ``alloto-desktop status`` completes
  without starting any ``wsl.exe`` process (Windows process-start trace);
* cold ``alloto-desktop status`` discovers both pinned installed clients in an
  already-running fixture distribution before any explicit configure (no prior
  cache), using the bounded running-list confirmation then shell probe;
* with the fixture already stopped, passive ``alloto-desktop status`` leaves it
  stopped. The rare running-list-to-next-command transition race (a
  distribution that stops just after the running check may be restarted) is
  accepted by the brief and is not a negative test case;
* explicit ``configure --client ID --wsl DISTRO --key-stdin`` (and explicit
  ``undo``) bootstrap a stopped fixture distribution as user actions; Alloto's
  model-list fetch reaches the outside Windows loopback fixture and the pinned
  official Linux Claude Code and Codex binaries send one benign authenticated
  request with the expected model to the inside-distribution loopback fixture;
  ``undo`` restores every original byte, the exact file set and owner-only mode;
* when ``~/.claude`` is a symlink to a Windows-mounted directory (fixture with
  private Windows ACLs), or ``~/.codex`` is a symlink elsewhere inside the
  distribution, Alloto writes the true target through the right path and
  preserves the symlink; undo restores exact bytes.

The module never touches the real client configuration, keychain, login, or
production endpoint. It imports the repository's existing synthetic loopback
fixture and hosted-root helpers without modifying them. Pure functions are
locally testable with mocks; live Windows/WSL functions are only called by the
manual ``accept`` subcommand on a real hosted runner.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

HERE = Path(__file__).resolve().parent
CLIENT_VERIFICATION_DIR = HERE.parent / "client-verification"
for candidate in (HERE, CLIENT_VERIFICATION_DIR):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

import loopback_server as loopback  # noqa: E402
import windows_official_clients as official  # noqa: E402

# ---------------------------------------------------------------------------
# Pinned official artifacts and fixture constants.
# ---------------------------------------------------------------------------

DISTRO_PREFIX = "alloto-wsl2-"
DISTRO_SUFFIX_LEN = 6
FIXTURE_USER = "alloto"
FIXTURE_HOME = "/home/alloto"
NODE_PREFIX = "/opt/alloto-runtime"
CLIENTS_PREFIX = f"{FIXTURE_HOME}/.npm-global"
WORK_DIR = f"{FIXTURE_HOME}/work"
EMPTY_MCP_PATH = f"{WORK_DIR}/empty-mcp.json"

NODE_VERSION = "v24.24.0"
NODE_ARTIFACT = f"node-{NODE_VERSION}-linux-x64.tar.gz"
NODE_URL = f"https://nodejs.org/dist/{NODE_VERSION}/{NODE_ARTIFACT}"
NODE_SHA256 = "dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937"

CLAUDE_CODE_VERSION = "2.1.358"
CODEX_VERSION = "0.180.0"
CLAUDE_PACKAGE = "@anthropic-ai/claude-code"
CODEX_PACKAGE = "@openai/codex"
CLAUDE_PLATFORM_PACKAGE = "@anthropic-ai/claude-code-linux-x64"
CODEX_PLATFORM_PACKAGE = "@openai/codex"
CODEX_PLATFORM_ALIAS = "@openai/codex-linux-x64"
CODEX_PLATFORM_VERSION = f"{CODEX_VERSION}-linux-x64"
GLOBAL_NODE_MODULES = f"{CLIENTS_PREFIX}/lib/node_modules"
CLAUDE_NATIVE_BINARY = f"{GLOBAL_NODE_MODULES}/{CLAUDE_PLATFORM_PACKAGE}/claude"
CODEX_NATIVE_BINARY = (
    f"{GLOBAL_NODE_MODULES}/{CODEX_PLATFORM_ALIAS}"
    "/vendor/x86_64-unknown-linux-musl/bin/codex"
)

UBUNTU_ARTIFACT = "ubuntu-noble-wsl-amd64-24.04lts.rootfs.tar.gz"
UBUNTU_URL = (
    "https://cloud-images.ubuntu.com/wsl/releases/24.04/current/" + UBUNTU_ARTIFACT
)
UBUNTU_SHA256 = "2a790896740b14d637dbdc583cce1ba081ac53b9e9cdb46dc09a2f73abbd9934"

PR_OPT_IN_LABEL = "wsl2-setup-acceptance"
COLD_DISCOVERY_TIMEOUT_SECONDS = 45
COLD_DISCOVERY_POLL_SECONDS = 0.5
COLD_DISCOVERY_MAX_ATTEMPTS = 10
WINDOWS_GATEWAY_MIN_REQUESTS = 2

WSL_LIST_TIMEOUT_SECONDS = 10
WSL_COMMAND_TIMEOUT_SECONDS = 30
WSL_BOOT_TIMEOUT_SECONDS = 180
WSL_PROVISION_TIMEOUT_SECONDS = 900
WSL_NPM_TIMEOUT_SECONDS = 600
CLIENT_TIMEOUT_SECONDS = 180
ALLOTO_TIMEOUT_SECONDS = 180
STATUS_ENDPOINT_PORT = 47654  # Synthetic nonzero value for status's env shape.
PROCESS_TRACE_READY_SECONDS = 20
PROCESS_TRACE_SETTLE_SECONDS = 2
PROCESS_TRACE_STOP_SECONDS = 10

SUPPORTED_MODEL = loopback.TEST_MODEL
PRODUCTION_ORIGIN = "api.alloto.ai"
CLIENT_IDS = ("claude-code", "codex")
CODEX_MENU = "alloto-models.json"
EXPECTED_REQUEST_PATH = {
    "claude-code": loopback.MESSAGES_PATH,
    "codex": loopback.RESPONSES_PATH,
}
CODEX_EVENT_POLICY = official.CODEX_EVENT_POLICY
DISTRO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class WslAcceptanceError(RuntimeError):
    """A fixed, input-free acceptance failure code."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise WslAcceptanceError(code)


# ---------------------------------------------------------------------------
# Pinned native-client package layouts (official npm package metadata).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PinnedClientLayout:
    """Exact top package and optional Linux x64 binary package for one pin."""

    client_id: str
    top_package: str
    top_version: str
    platform_dependency: str
    platform_specifier: str
    platform_manifest_name: str
    platform_manifest_version: str
    binary_relative: str

    def top_manifest_path(
        self, node_modules_root: str = GLOBAL_NODE_MODULES
    ) -> str:
        return f"{node_modules_root}/{self.top_package}/package.json"

    def platform_package_dirs(
        self, node_modules_root: str = GLOBAL_NODE_MODULES
    ) -> tuple[str, str]:
        """The only two npm install locations official launchers accept."""

        top_dir = f"{node_modules_root}/{self.top_package}"
        return (
            f"{node_modules_root}/{self.platform_dependency}",
            f"{top_dir}/node_modules/{self.platform_dependency}",
        )

    def binary_path(self, package_dir: str) -> str:
        return f"{package_dir}/{self.binary_relative}"

    def candidate_binary_paths(
        self, node_modules_root: str = GLOBAL_NODE_MODULES
    ) -> tuple[str, str]:
        hoisted, nested = self.platform_package_dirs(node_modules_root)
        return self.binary_path(hoisted), self.binary_path(nested)


PINNED_CLIENT_LAYOUTS: dict[str, PinnedClientLayout] = {
    "claude-code": PinnedClientLayout(
        client_id="claude-code",
        top_package=CLAUDE_PACKAGE,
        top_version=CLAUDE_CODE_VERSION,
        platform_dependency=CLAUDE_PLATFORM_PACKAGE,
        platform_specifier=CLAUDE_CODE_VERSION,
        platform_manifest_name=CLAUDE_PLATFORM_PACKAGE,
        platform_manifest_version=CLAUDE_CODE_VERSION,
        binary_relative="claude",
    ),
    "codex": PinnedClientLayout(
        client_id="codex",
        top_package=CODEX_PACKAGE,
        top_version=CODEX_VERSION,
        platform_dependency=CODEX_PLATFORM_ALIAS,
        platform_specifier=f"npm:{CODEX_PLATFORM_PACKAGE}@{CODEX_PLATFORM_VERSION}",
        platform_manifest_name=CODEX_PLATFORM_PACKAGE,
        platform_manifest_version=CODEX_PLATFORM_VERSION,
        binary_relative="vendor/x86_64-unknown-linux-musl/bin/codex",
    ),
}


def parse_client_manifest(raw: bytes) -> dict[str, Any]:
    """Parse one installed package.json; invalid or non-object fails closed."""

    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise WslAcceptanceError("pinned_clients_manifest_unreadable") from error
    require(isinstance(value, dict), "pinned_clients_manifest_unreadable")
    return value


def validate_pinned_top_manifest(
    layout: PinnedClientLayout, manifest: Mapping[str, Any]
) -> None:
    """Require the exact pinned top package and its exact platform pin."""

    require(isinstance(manifest, Mapping), "pinned_clients_top_package_mismatch")
    require(manifest.get("name") == layout.top_package, "pinned_clients_top_package_mismatch")
    require(manifest.get("version") == layout.top_version, "pinned_clients_top_package_mismatch")
    optional = manifest.get("optionalDependencies")
    require(isinstance(optional, Mapping), "pinned_clients_top_package_mismatch")
    require(
        optional.get(layout.platform_dependency) == layout.platform_specifier,
        "pinned_clients_top_package_mismatch",
    )


def validate_pinned_platform_manifest(
    layout: PinnedClientLayout, manifest: Mapping[str, Any]
) -> None:
    """Require the exact optional Linux x64 package shipped by those pins."""

    require(isinstance(manifest, Mapping), "pinned_clients_platform_package_mismatch")
    require(
        manifest.get("name") == layout.platform_manifest_name,
        "pinned_clients_platform_package_mismatch",
    )
    require(
        manifest.get("version") == layout.platform_manifest_version,
        "pinned_clients_platform_package_mismatch",
    )
    require(manifest.get("os") == ["linux"], "pinned_clients_platform_package_mismatch")
    require(manifest.get("cpu") == ["x64"], "pinned_clients_platform_package_mismatch")


def resolve_pinned_client_binary(
    layout: PinnedClientLayout,
    read_manifest: Callable[[str], Mapping[str, Any] | None],
    *,
    node_modules_root: str = GLOBAL_NODE_MODULES,
) -> str:
    """Resolve one pinned native binary from the two official npm layouts.

    The top-level package must be exactly the pin. Exactly one optional
    platform package copy may exist either hoisted beside the top package or
    nested in its own ``node_modules``; a wrong-version, mismatched, duplicate,
    or absent copy fails closed with a fixed code.
    """

    top_manifest = read_manifest(layout.top_manifest_path(node_modules_root))
    require(top_manifest is not None, "pinned_clients_top_package_mismatch")
    validate_pinned_top_manifest(layout, top_manifest)
    found: list[str] = []
    for directory in layout.platform_package_dirs(node_modules_root):
        manifest = read_manifest(f"{directory}/package.json")
        if manifest is None:
            continue
        validate_pinned_platform_manifest(layout, manifest)
        found.append(directory)
    require(bool(found), "pinned_clients_native_binary_missing")
    require(len(found) == 1, "pinned_clients_platform_package_ambiguous")
    return layout.binary_path(found[0])


_ELF_HEX_RE = re.compile(r"^[0-9a-f]+$")


def parse_elf_header_hex(text: str) -> bytes:
    cleaned = text.strip().lower()
    require(
        bool(cleaned)
        and len(cleaned) % 2 == 0
        and _ELF_HEX_RE.fullmatch(cleaned) is not None,
        "pinned_clients_native_binary_not_elf_x64",
    )
    return bytes.fromhex(cleaned)


def validate_linux_x64_elf_header(header: bytes) -> None:
    """Require a 64-bit little-endian x86-64 ELF executable/PIE header."""

    code = "pinned_clients_native_binary_not_elf_x64"
    require(isinstance(header, (bytes, bytearray)) and len(header) >= 20, code)
    require(bytes(header[:4]) == b"\x7fELF", code)
    require(header[4] == 2 and header[5] == 1, code)
    e_type = int.from_bytes(header[16:18], "little")
    e_machine = int.from_bytes(header[18:20], "little")
    require(e_type in (2, 3), code)
    require(e_machine == 62, code)


# ---------------------------------------------------------------------------
# Pure helpers (locally testable without Windows or WSL).
# ---------------------------------------------------------------------------


def make_distro_name(suffix: str) -> str:
    require(
        len(suffix) == DISTRO_SUFFIX_LEN and suffix.isascii() and suffix.isalnum(),
        "distro_suffix_invalid",
    )
    name = DISTRO_PREFIX + suffix
    require(DISTRO_NAME_RE.fullmatch(name) is not None, "distro_name_invalid")
    return name


def validate_distro_name(name: str) -> str:
    require(
        isinstance(name, str)
        and DISTRO_NAME_RE.fullmatch(name) is not None
        and name.startswith(DISTRO_PREFIX)
        and len(name) == len(DISTRO_PREFIX) + DISTRO_SUFFIX_LEN
        and name[len(DISTRO_PREFIX) :].isascii()
        and name[len(DISTRO_PREFIX) :].isalnum(),
        "distro_name_not_fixture",
    )
    return name


def to_wsl_path(host_path: str | os.PathLike[str]) -> str:
    """Map a local Windows drive path to its WSL automount spelling.

    RUNNER_TEMP is not guaranteed to live on C:, so every drive letter is
    mapped explicitly to ``/mnt/<lowercase letter>``.
    """

    text = str(host_path).replace("/", "\\")
    match = re.match(r"^([A-Za-z]):\\(.*)$", text)
    require(match is not None, "host_path_not_local_drive")
    drive, rest = match.groups()
    pieces = [piece for piece in rest.split("\\") if piece]
    require(
        all(piece not in (".", "..") for piece in pieces),
        "host_path_has_traversal",
    )
    return "/mnt/" + drive.lower() + ("/" + "/".join(pieces) if pieces else "")


def decode_wsl_output(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:40]:
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_running_distributions(
    registered_names: Iterable[str], stdout: bytes, returncode: int
) -> list[str]:
    """Return registered names reported by ``wsl -l --running -q``.

    Filtering through the registry names keeps a localized no-running message
    out of the running set while still letting the caller notice a real start.
    """

    require(returncode == 0, "wsl_running_list_failed")
    known = {name.lower(): name for name in registered_names}
    running: list[str] = []
    for line in decode_wsl_output(stdout).replace("\r", "\n").splitlines():
        cleaned = line.strip().strip("\ufeff")
        if not cleaned or "windows subsystem for linux" in cleaned.lower():
            continue
        actual = known.get(cleaned.lower())
        if actual is not None and actual not in running:
            running.append(actual)
    return running


def registry_summary(entries: Sequence[Mapping[str, Any]], expected_name: str) -> None:
    require(len(entries) == 1, "unexpected_registered_distributions")
    entry = entries[0]
    require(entry.get("name") == expected_name, "fixture_distro_not_registered")
    require(entry.get("version") == 2, "fixture_distro_not_wsl2")


def assert_no_wsl_process_events(events: Sequence[Mapping[str, Any]]) -> None:
    for event in events:
        process_name = str(event.get("process_name", ""))
        if process_name.lower().startswith("wsl"):
            raise WslAcceptanceError("wsl_invoked_with_zero_registrations")


def parse_process_trace(text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError as error:
            raise WslAcceptanceError("process_trace_unreadable") from error
        if isinstance(value, dict):
            events.append(value)
    return events


def configure_argv(client_id: str, distro: str) -> list[str]:
    require(client_id in CLIENT_IDS, "unsupported_client")
    validate_distro_name(distro)
    return ["configure", "--client", client_id, "--wsl", distro, "--key-stdin"]


def undo_argv(client_id: str, distro: str) -> list[str]:
    require(client_id in CLIENT_IDS, "unsupported_client")
    validate_distro_name(distro)
    return ["undo", "--client", client_id, "--wsl", distro]


def status_argv() -> list[str]:
    return ["status"]


def gateway_argv(
    wsl_executable: str,
    distro: str,
    gateway_script: str | os.PathLike[str],
    gateway_config: str | os.PathLike[str],
) -> list[str]:
    validate_distro_name(distro)
    argv = [
        wsl_executable,
        "-d",
        distro,
        "-u",
        FIXTURE_USER,
        "-e",
        f"{NODE_PREFIX}/bin/node",
        to_wsl_path(gateway_script),
        to_wsl_path(gateway_config),
    ]
    # The synthetic key lives in gateway_config, never in process arguments.
    require(not any(loopback.TEST_API_KEY in item for item in argv), "key_in_argv")
    return argv


def gateway_config(
    port: int,
    key: str,
    state_file: str | os.PathLike[str],
    evidence_file: str | os.PathLike[str],
) -> dict[str, Any]:
    require(isinstance(port, int) and 0 < port <= 65535, "gateway_port_invalid")
    require(isinstance(key, str) and bool(key), "gateway_key_missing")
    return {
        "port": port,
        "apiKey": key,
        "model": SUPPORTED_MODEL,
        "outputText": loopback.TEST_OUTPUT_TEXT,
        "stateFile": to_wsl_path(state_file),
        "evidenceFile": to_wsl_path(evidence_file),
    }


def client_environment_pairs(*, home: str, temp_dir: str) -> list[str]:
    """Minimal synthetic client environment; no ambient credential or override."""

    return [
        f"HOME={home}",
        f"PATH={home}/.npm-global/bin:{NODE_PREFIX}/bin:/usr/local/bin:/usr/bin:/bin",
        f"TMPDIR={temp_dir}",
        f"CLAUDE_CODE_TMPDIR={temp_dir}",
        f"CLAUDE_TMPDIR={temp_dir}",
        "LANG=C.UTF-8",
        "TERM=dumb",
        "NO_COLOR=1",
        "CI=1",
        "DISABLE_AUTOUPDATER=1",
        "DISABLE_TELEMETRY=1",
        "DISABLE_ERROR_REPORTING=1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
    ]


def validate_cli_report(
    report: Mapping[str, Any],
    command: str,
    client_id: str,
    distro: str,
    expected_state: str,
) -> None:
    require(report.get("schema_version") == 1, "cli_report_schema")
    require(report.get("command") == command, "cli_report_command")
    require(report.get("error") is None, "cli_report_top_level_error")
    rows = report.get("results")
    require(isinstance(rows, list) and len(rows) == 1, "cli_report_rows")
    row = rows[0]
    require(isinstance(row, dict), "cli_report_row_invalid")
    require(row.get("client_id") == client_id, "cli_report_client")
    require(row.get("scope") == f"wsl:{distro}", "cli_report_scope")
    require(row.get("state") == expected_state, f"cli_report_state_{expected_state}")
    require(row.get("error") is None, "cli_report_row_error")


def validate_status_report(report: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    require(report.get("schema_version") == 1, "status_schema")
    require(report.get("command") == "status", "status_command")
    require(report.get("error") is None, "status_error")
    rows = report.get("results")
    require(isinstance(rows, list), "status_rows")
    require(all(isinstance(row, dict) for row in rows), "status_row_invalid")
    return rows


def _require_no_wsl_rows(rows: Sequence[Mapping[str, Any]]) -> None:
    for row in rows:
        scope = row.get("scope")
        require(
            not (isinstance(scope, str) and scope.startswith("wsl:")),
            "zero_registry_wsl_row_present",
        )


def verify_cold_discovery_rows(
    report: Mapping[str, Any],
    distro: str,
    expected_clients: Sequence[str] = CLIENT_IDS,
) -> None:
    """Require fresh running-distro client rows for the pinned WSL clients."""

    validate_distro_name(distro)
    rows = validate_status_report(report)
    expected = tuple(expected_clients)
    require(bool(expected), "cold_discovery_no_expected_clients")
    for client_id in expected:
        require(client_id in CLIENT_IDS, "unsupported_client")
    scope = f"wsl:{distro}"
    found: dict[str, bool] = {client_id: False for client_id in expected}
    for row in rows:
        client_id = row.get("client_id")
        if (
            isinstance(client_id, str)
            and client_id in found
            and row.get("scope") == scope
            and row.get("installed") is True
        ):
            found[client_id] = True
    for client_id in expected:
        require(found[client_id], f"cold_discovery_missing_{client_id}")


def assert_no_synthetic_key(
    argv: Sequence[str], env: Mapping[str, str] | None = None, key: str | None = None
) -> None:
    if not key:
        return
    require(not any(key in str(item) for item in argv), "synthetic_key_in_argv")
    if env is not None:
        require(
            not any(key in str(value) for value in env.values()),
            "synthetic_key_in_env",
        )


def verify_claude_config(
    data: bytes, key: str, port: int, model: str = SUPPORTED_MODEL
) -> None:
    text = data.decode("utf-8")
    document = json.loads(text)
    require(isinstance(document, dict), "claude_settings_invalid")
    env = document.get("env")
    require(isinstance(env, dict), "claude_env_invalid")
    require(
        env.get("ANTHROPIC_BASE_URL") == f"http://127.0.0.1:{port}",
        "claude_base_url",
    )
    require(env.get("ANTHROPIC_AUTH_TOKEN") == key, "claude_auth_token")
    require(env.get("ALLOTO_MANAGED") == "1", "claude_managed_marker")
    require(env.get("ANTHROPIC_MODEL") == model, "claude_model")
    require(
        document.get("editor") == {"fontSize": 14}, "claude_unrelated_setting_lost"
    )
    require(PRODUCTION_ORIGIN not in text, "claude_production_origin")


def verify_codex_config(
    config: bytes, key: str, port: int, model: str = SUPPORTED_MODEL
) -> None:
    text = config.decode("utf-8")
    document = tomllib.loads(text)
    require(document.get("model_provider") == "alloto", "codex_provider")
    require(
        document.get("model_providers", {}).get("alloto")
        == {
            "name": "Alloto",
            "base_url": f"http://127.0.0.1:{port}/v1",
            "wire_api": "responses",
            "experimental_bearer_token": key,
        },
        "codex_provider_values",
    )
    require(document.get("model") == model, "codex_model")
    require(document.get("approval_policy") == "never", "codex_unrelated_lost")
    require(PRODUCTION_ORIGIN not in text, "codex_production_origin")


def verify_codex_menu(config: bytes, menu: bytes, path: str) -> None:
    """Codex does not start when the list its settings name is missing or empty."""

    document = tomllib.loads(config.decode("utf-8"))
    require(document.get("model_catalog_json") == path, "codex_menu_path")
    try:
        models = json.loads(menu.decode("utf-8")).get("models")
    except (UnicodeDecodeError, ValueError, AttributeError) as error:
        raise WslAcceptanceError("codex_menu_unreadable") from error
    require(
        isinstance(models, list)
        and [entry.get("slug") for entry in models] == [document.get("model")],
        "codex_menu_models",
    )


def managed_names(client_id: str, originals: Iterable[str]) -> set[str]:
    """What the client's folder holds while Alloto is set up there."""

    return set(originals) | ({CODEX_MENU} if client_id == "codex" else set())


def verify_managed_bytes(
    client_id: str, data: bytes, key: str, port: int, model: str = SUPPORTED_MODEL
) -> None:
    if client_id == "claude-code":
        verify_claude_config(data, key, port, model)
    elif client_id == "codex":
        verify_codex_config(data, key, port, model)
    else:
        raise WslAcceptanceError("unsupported_client")


def expected_fixture_relative(client_id: str) -> dict[str, bytes]:
    return official.fixture_files(client_id)


def fixture_files_in_config_dir(client_id: str) -> dict[str, bytes]:
    """Fixture files keyed relative to the client's config directory."""

    full = expected_fixture_relative(client_id)
    prefix = ".claude/" if client_id == "claude-code" else ".codex/"
    files: dict[str, bytes] = {}
    for relative, data in full.items():
        require(relative.startswith(prefix), "fixture_relative_invalid")
        files[relative[len(prefix) :]] = data
    return files


def verify_byte_equality(
    originals: Mapping[str, bytes], read: Callable[[str], bytes]
) -> None:
    for relative, expected in originals.items():
        actual = read(relative)
        require(actual == expected, f"restore_bytes:{relative}")


def verify_restored_config(
    client_id: str,
    originals: Mapping[str, bytes],
    *,
    read: Callable[[str], bytes],
    listing: Iterable[str],
    mode: Callable[[str], str] | None = None,
) -> None:
    """Require byte-identical restore, no leftover entries, and owner-only files."""

    require(client_id in CLIENT_IDS, "unsupported_client")
    require(bool(originals), "restore_originals_missing")
    verify_byte_equality(originals, read)
    changed = sorted(set(originals) ^ set(listing))
    require(not changed, f"restore_extra_files:{client_id}:{','.join(changed)}")
    if mode is not None:
        for relative in sorted(originals):
            require(mode(relative) == "600", f"restore_mode:{relative}")


def parse_symlink_probe(stdout: bytes) -> tuple[str, str | None]:
    text = stdout.decode("utf-8", errors="replace")
    lines = text.splitlines()
    require(bool(lines), "symlink_probe_empty")
    kind = lines[0].strip()
    target = lines[1].strip() if len(lines) > 1 and lines[1].strip() else None
    return kind, target


def verify_symlink_preserved(
    probe: bytes, expected_target: str, tag: str
) -> None:
    kind, target = parse_symlink_probe(probe)
    require(kind == "link", f"{tag}_not_symlink")
    require(target == expected_target, f"{tag}_target_changed")


def verify_gateway_rows(
    rows: Sequence[Mapping[str, Any]],
    client_id: str,
    model: str = SUPPORTED_MODEL,
) -> list[int]:
    require(client_id in CLIENT_IDS, "unsupported_client")
    require(bool(rows), f"{client_id}_gateway_request_missing")
    expected_path = EXPECTED_REQUEST_PATH[client_id]
    ids: list[int] = []
    prompts = 0
    for row in rows:
        require(row.get("status") == 200, "gateway_request_status")
        # Clients also list the models of the service they were pointed at.
        lists_models = row.get("path") == loopback.MODELS_PATH
        require(
            lists_models or row.get("path") == expected_path,
            f"gateway_request_path:{row.get('path')}",
        )
        require(
            row.get("method") == ("GET" if lists_models else "POST"),
            "gateway_request_method",
        )
        prompts += not lists_models
        require(row.get("authenticated") is True, "gateway_request_auth")
        require(row.get("model") == model, "gateway_request_model")
        require(row.get("rejected") is None, "gateway_request_rejected")
        request_id = row.get("request_id")
        require(isinstance(request_id, int), "gateway_request_id")
        ids.append(request_id)
    require(prompts > 0, f"{client_id}_gateway_prompt_missing")
    return ids


def validate_windows_gateway_rows(
    rows: Sequence[Mapping[str, Any]], minimum: int = 1
) -> None:
    require(len(rows) >= minimum, "windows_gateway_request_missing")
    for row in rows:
        require(row.get("method") == "GET", "windows_gateway_method")
        require(row.get("path") == loopback.MODELS_PATH, "windows_gateway_path")
        require(row.get("authenticated") is True, "windows_gateway_auth")
        require(row.get("model") == SUPPORTED_MODEL, "windows_gateway_model")
        require(row.get("status") == 200, "windows_gateway_status")
        require(row.get("rejected") is None, "windows_gateway_rejected")


def verify_all_wsl_evidence_credited(
    rows: Sequence[Mapping[str, Any]], credited: set[int]
) -> None:
    seen: set[int] = set()
    for row in rows:
        request_id = row.get("request_id")
        require(
            isinstance(request_id, int) and request_id in credited,
            "uncredited_wsl_gateway_request",
        )
        seen.add(request_id)
    require(seen == credited, "wsl_gateway_evidence_missing")


def parse_jsonl(text: str, code: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError as error:
            raise WslAcceptanceError(code) from error
        require(isinstance(value, dict), code)
        rows.append(value)
    return rows


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Windows/WSL live helpers.
# ---------------------------------------------------------------------------

_PINNED_NATIVE_PROBE_SCRIPT = (
    "set -eu\n"
    "check() {\n"
    "  test -f \"$1\" || exit 11\n"
    "  test -x \"$1\" || exit 12\n"
    "  head -c 20 \"$1\" | od -An -tx1 | tr -d ' \\n'\n"
    "  printf '\\n'\n"
    "}\n"
    "check \"$1\"\n"
    "check \"$2\"\n"
    "mkdir -p \"$3\" \"$4\"\n"
    "install -m 0600 /dev/null \"$5\"\n"
)


_PROCESS_TRACE_SCRIPT = r"""
param(
  [Parameter(Mandatory=$true)][string]$EventsPath,
  [Parameter(Mandatory=$true)][string]$ReadyPath,
  [Parameter(Mandatory=$true)][string]$StopPath
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Management
$query = New-Object System.Management.WqlEventQuery "SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName LIKE 'wsl%'"
$watcher = New-Object System.Management.ManagementEventWatcher
$watcher.Query = $query
$watcher.Options.Timeout = [TimeSpan]::FromMilliseconds(200)
$stream = [System.IO.File]::Open($EventsPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
$writer = New-Object System.IO.StreamWriter($stream)
$writer.AutoFlush = $true
try {
  [System.IO.File]::WriteAllText($ReadyPath, 'ready')
  while (-not (Test-Path -LiteralPath $StopPath)) {
    try {
      $evt = $watcher.WaitForNextEvent()
      $row = [pscustomobject]@{
        process_name = [string]$evt.ProcessName
        process_id = [int]$evt.ProcessID
        parent_process_id = [int]$evt.ParentProcessID
      } | ConvertTo-Json -Compress
      $writer.WriteLine($row)
    } catch {
      # WaitForNextEvent timeout (PowerShell may wrap ManagementException in a
      # MethodInvocationException); check the stop file again.
    }
  }
} finally {
  $writer.Dispose()
  $stream.Dispose()
  $watcher.Dispose()
}
""".strip()


_WINDOWS_PRIVATE_FILE_ACL_SCRIPT = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$ErrorActionPreference = 'Stop'; "
    "$sections = [System.Security.AccessControl.AccessControlSections]::Owner "
    "-bor [System.Security.AccessControl.AccessControlSections]::Access; "
    "$acl = New-Object System.Security.AccessControl.FileSecurity; "
    "$acl.SetSecurityDescriptorSddlForm($env:ALLOTO_ACL_SDDL, $sections); "
    "Set-Acl -LiteralPath $env:ALLOTO_ACL_TARGET -AclObject $acl"
)


def secure_windows_directory(path: Path) -> None:
    """Give a fixture directory the protected owner-only Windows DACL."""

    try:
        official._private_windows_directory(path)
    except official.AcceptanceError as error:
        raise WslAcceptanceError("windows_private_directory_acl_failed") from error
    if os.name != "nt":
        os.chmod(path, 0o700)


def secure_windows_file(path: Path) -> None:
    """Give a fixture file the protected owner-only Windows DACL."""

    if os.name != "nt":
        os.chmod(path, 0o600)
        return
    try:
        sid = official._windows_user_sid()
        sddl = official._windows_private_sddl(sid)
    except official.AcceptanceError as error:
        raise WslAcceptanceError("windows_private_file_acl_failed") from error
    try:
        completed = subprocess.run(
            [
                windows_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _WINDOWS_PRIVATE_FILE_ACL_SCRIPT,
            ],
            env=official._windows_acl_environment(path, sddl=sddl),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise WslAcceptanceError("windows_private_file_acl_failed") from error
    require(completed.returncode == 0, "windows_private_file_acl_failed")


def windows_powershell() -> str:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    candidate = os.path.join(
        system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    if os.path.exists(candidate):
        return candidate
    return shutil.which("powershell") or "powershell"


def wsl_executable() -> str:
    found = shutil.which("wsl.exe") or shutil.which("wsl")
    if found:
        return found
    candidate = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wsl.exe")
    require(os.path.exists(candidate), "wsl_executable_missing")
    return candidate


def read_registry_distributions() -> list[dict[str, Any]]:
    """Read HKCU Lxss entries the same registry view the product uses."""

    require(os.name == "nt", "registry_requires_windows")
    import winreg  # type: ignore[import-not-found]

    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Lxss",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        )
    except FileNotFoundError:
        return []
    except OSError as error:
        raise WslAcceptanceError("wsl_registry_unreadable") from error
    entries: list[dict[str, Any]] = []
    try:
        index = 0
        while True:
            try:
                subkey_name = winreg.EnumKey(key, index)
            except OSError:
                break
            index += 1
            entry: dict[str, Any] = {"name": None, "version": None}
            with winreg.OpenKey(key, subkey_name) as subkey:
                try:
                    value, _ = winreg.QueryValueEx(subkey, "DistributionName")
                    entry["name"] = value if isinstance(value, str) else None
                except OSError:
                    entry["name"] = None
                try:
                    value, _ = winreg.QueryValueEx(subkey, "Version")
                    entry["version"] = value if isinstance(value, int) else None
                except OSError:
                    entry["version"] = None
            entries.append(entry)
    finally:
        key.Close()
    return entries


def download_verified(url: str, destination: Path, expected_sha256: str) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    pending = destination.with_name(destination.name + ".pending")
    if pending.exists():
        pending.unlink()
    try:
        with urllib.request.urlopen(url, timeout=120) as response, open(pending, "wb") as target:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                target.write(chunk)
    except (urllib.error.URLError, OSError, TimeoutError) as error:
        with contextlib.suppress(OSError):
            pending.unlink()
        raise WslAcceptanceError("artifact_download_failed") from error
    actual = sha256_file(pending)
    if actual != expected_sha256:
        with contextlib.suppress(OSError):
            pending.unlink()
        raise WslAcceptanceError("artifact_checksum_mismatch")
    pending.replace(destination)
    return destination


def emit_safe_failure(label: str, completed: subprocess.CompletedProcess[bytes], key: str | None = None) -> None:
    status = f"exit={completed.returncode}"
    print(f"[{label}] unsuccessful: {status}", flush=True)
    key_bytes = key.encode("utf-8") if key else None
    for stream, data in (("stdout", completed.stdout), ("stderr", completed.stderr)):
        if not data:
            continue
        print(f"[{label}] {stream} ({len(data)} bytes):", flush=True)
        print(official.safe_output_lines(data, key_bytes), flush=True)


@dataclass
class TraceHandle:
    events_path: Path


@contextlib.contextmanager
def process_start_trace(proof_dir: Path):
    require(os.name == "nt", "process_trace_requires_windows")
    script_path = proof_dir / "process-trace.ps1"
    events_path = proof_dir / "process-trace-events.jsonl"
    ready_path = proof_dir / "process-trace.ready"
    stop_path = proof_dir / "process-trace.stop"
    for path in (events_path, ready_path, stop_path):
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
    script_path.write_text(_PROCESS_TRACE_SCRIPT + "\n", encoding="utf-8")
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    process = subprocess.Popen(
        [
            windows_powershell(),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script_path),
            "-EventsPath",
            str(events_path),
            "-ReadyPath",
            str(ready_path),
            "-StopPath",
            str(stop_path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
    )
    deadline = time.monotonic() + PROCESS_TRACE_READY_SECONDS
    while not ready_path.exists():
        if process.poll() is not None:
            raise WslAcceptanceError("process_trace_unavailable")
        if time.monotonic() >= deadline:
            process.kill()
            raise WslAcceptanceError("process_trace_not_ready")
        time.sleep(0.05)
    try:
        yield TraceHandle(events_path)
    finally:
        time.sleep(PROCESS_TRACE_SETTLE_SECONDS)
        stop_path.write_text("stop\n", encoding="ascii")
        try:
            process.wait(timeout=PROCESS_TRACE_STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


class WslAcceptance:
    """Stateful live acceptance lane for one fresh hosted Windows runner."""

    def __init__(
        self,
        *,
        alloto_binary: str | os.PathLike[str],
        runner_temp: str | os.PathLike[str],
        runner_env: Mapping[str, str] | None = None,
    ) -> None:
        self.runner_env = dict(os.environ if runner_env is None else runner_env)
        self.arch = official.require_hosted_windows(self.runner_env)
        require(self.arch == "x64", "windows_runner_must_be_x64")
        self.alloto_binary = Path(alloto_binary)
        require(self.alloto_binary.is_file(), "alloto_binary_missing")
        self.runner_temp = Path(runner_temp).resolve(strict=True)
        self.root = official.HostedRoot.create(runner_temp)
        self.proof = self.root.root / "proof"
        official._make_private_dir(self.proof)
        self.status_env = self.root.client_environment(
            arch=self.arch,
            endpoint_port=STATUS_ENDPOINT_PORT,
            source=self.runner_env,
        )
        self.distro: str | None = None
        self.workspace: Path | None = None
        self.owned_distro = False
        self.wsl_gateway_proc: subprocess.Popen[bytes] | None = None
        self.wsl_gateway_log: Any = None
        self.server: loopback.LoopbackServer | None = None
        self.port: int | None = None
        self.key: str | None = None
        self.prompts: dict[str, str] = {}
        self.wsl_gateway_config_path: Path | None = None
        self.wsl_gateway_evidence_path: Path | None = None
        self.wsl_gateway_state_path: Path | None = None
        self.windows_gateway_evidence_path: Path | None = None
        self.credited_wsl_requests: set[int] = set()
        self.resolved_client_binaries: dict[str, str] = {}
        self._hosted_env_cache: dict[str, str] | None = None
        self._wsl_env = dict(os.environ)
        self._wsl_env["WSL_UTF8"] = "1"
        self._wsl_env.pop("WSLENV", None)

    # --- subprocess helpers -------------------------------------------------

    def _run(
        self,
        command: Sequence[str],
        *,
        timeout: int,
        env: Mapping[str, str] | None = None,
        input_bytes: bytes | None = None,
        cwd: str | os.PathLike[str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL if input_bytes is None else None,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "timeout": timeout,
            "env": dict(env) if env is not None else None,
            "cwd": str(cwd) if cwd is not None else None,
        }
        if input_bytes is not None:
            kwargs["input"] = input_bytes
        assert_no_synthetic_key(
            command,
            os.environ if env is None else env,
            getattr(self, "key", None),
        )
        try:
            return subprocess.run(list(command), **kwargs)
        except subprocess.TimeoutExpired as error:
            raise WslAcceptanceError("command_timeout") from error
        except OSError as error:
            raise WslAcceptanceError("command_launch_failed") from error

    def _wsl(
        self,
        args: Sequence[str],
        *,
        timeout: int = WSL_COMMAND_TIMEOUT_SECONDS,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        return self._run(
            [wsl_executable(), *args],
            timeout=timeout,
            env=self._wsl_env if env is None else env,
        )

    def _wsl_checked(
        self,
        args: Sequence[str],
        *,
        timeout: int = WSL_COMMAND_TIMEOUT_SECONDS,
        code: str,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        completed = self._wsl(args, timeout=timeout, env=env)
        if completed.returncode != 0:
            with contextlib.suppress(Exception):
                emit_safe_failure(code, completed)
            raise WslAcceptanceError(code)
        return completed

    def _wsl_root_script(
        self, script: str, args: Sequence[str] = (), *, timeout: int = WSL_COMMAND_TIMEOUT_SECONDS, code: str
    ) -> subprocess.CompletedProcess[bytes]:
        return self._wsl_checked(
            [ "-d", self._distro(), "-u", "root", "-e", "/bin/sh", "-c", script, "sh", *args],
            timeout=timeout,
            code=code,
        )

    def _wsl_user_script(
        self, script: str, args: Sequence[str] = (), *, timeout: int = WSL_COMMAND_TIMEOUT_SECONDS, code: str
    ) -> subprocess.CompletedProcess[bytes]:
        return self._wsl_checked(
            [ "-d", self._distro(), "-u", FIXTURE_USER, "-e", "/bin/sh", "-c", script, "sh", *args],
            timeout=timeout,
            code=code,
        )

    def _distro(self) -> str:
        require(self.distro is not None, "distro_not_provisioned")
        return validate_distro_name(self.distro)

    def _hosted_env(self, port: int) -> dict[str, str]:
        cached_port = getattr(self, "_hosted_env_port", None)
        if self._hosted_env_cache is None or cached_port != port:
            self._hosted_env_cache = self.root.client_environment(
                arch=self.arch, endpoint_port=port, source=self.runner_env
            )
            self._hosted_env_port = port
        return self._hosted_env_cache

    # --- registry / WSL state ----------------------------------------------

    def registered(self) -> list[dict[str, Any]]:
        return read_registry_distributions()

    def registered_names(self) -> list[str]:
        names: list[str] = []
        for entry in self.registered():
            name = entry.get("name")
            if isinstance(name, str) and name:
                names.append(name)
        return names

    def running_distributions(self) -> list[str]:
        completed = self._wsl(["-l", "--running", "-q"], timeout=WSL_LIST_TIMEOUT_SECONDS)
        return parse_running_distributions(
            self.registered_names(), completed.stdout, completed.returncode
        )

    def wait_until_not_running(self, name: str, timeout: int = 30) -> None:
        deadline = time.monotonic() + timeout
        while True:
            running = self.running_distributions()
            if name not in running:
                return
            if time.monotonic() >= deadline:
                raise WslAcceptanceError("fixture_distro_still_running")
            time.sleep(0.5)

    def terminate_distro(self) -> None:
        name = self._distro()
        self._wsl_checked(["--terminate", name], timeout=WSL_COMMAND_TIMEOUT_SECONDS, code="wsl_terminate_failed")
        self.wait_until_not_running(name)
        if self.wsl_gateway_proc is not None:
            try:
                self.wsl_gateway_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.wsl_gateway_proc.kill()
                self.wsl_gateway_proc.wait(timeout=5)
            self.wsl_gateway_proc = None
        if self.wsl_gateway_log is not None:
            with contextlib.suppress(OSError):
                self.wsl_gateway_log.close()
            self.wsl_gateway_log = None

    def boot_distro(self, *, user: str, timeout: int = WSL_BOOT_TIMEOUT_SECONDS) -> subprocess.CompletedProcess[bytes]:
        return self._wsl_checked(
            ["-d", self._distro(), "-u", user, "-e", "/bin/sh", "-c", "printf '%s\\n' ok"],
            timeout=timeout,
            code="fixture_distro_boot_failed",
        )

    # --- preflight / zero registration -------------------------------------

    def _virtual_machine_platform_enabled(self) -> bool:
        completed = self._run(
            [
                windows_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform).State",
            ],
            timeout=60,
        )
        return completed.returncode == 0 and completed.stdout.decode("utf-8", "replace").strip() == "Enabled"

    def preflight(self) -> list[str]:
        require(os.name == "nt", "acceptance_requires_windows")
        wsl = wsl_executable()
        require(Path(wsl).is_file(), "wsl_executable_missing")
        require(self._virtual_machine_platform_enabled(), "virtual_machine_platform_not_enabled")
        try:
            version = self._run([wsl, "--version"], timeout=30)
        except WslAcceptanceError as error:
            raise WslAcceptanceError("wsl_version_unavailable") from error
        require(version.returncode == 0, "wsl_version_unavailable")

        entries = self.registered()
        require(entries == [], "pre_existing_wsl_distribution")

        with process_start_trace(self.proof) as trace:
            completed = self._run(
                [str(self.alloto_binary), *status_argv()],
                timeout=ALLOTO_TIMEOUT_SECONDS,
                env=self.status_env,
                cwd=self.root.root,
            )
            official._write_private(self.proof / "status-zero.json", completed.stdout or b"")
            official._write_private(self.proof / "status-zero.err", completed.stderr or b"")
            if completed.returncode != 0:
                emit_safe_failure("status-zero", completed)
                raise WslAcceptanceError("status_zero_registration_failed")
            report = json.loads(completed.stdout.decode("utf-8"))
            rows = validate_status_report(report)
            require(not self.registered(), "registry_changed_during_zero_probe")
            _require_no_wsl_rows(rows)
        events = parse_process_trace(trace.events_path.read_text(encoding="utf-8"))
        assert_no_wsl_process_events(events)
        return [
            "- Zero registered WSL distributions: `alloto-desktop status` completed with no observed "
            "`wsl.exe`/`wslservice.exe` process start and no WSL rows."
        ]

    # --- pinned client native package verification -------------------------

    def _wsl_optional_manifest(self, path: str) -> dict[str, Any] | None:
        completed = self._wsl(
            [
                "-d",
                self._distro(),
                "-u",
                FIXTURE_USER,
                "-e",
                "/bin/sh",
                "-c",
                'if [ -e "$1" ] || [ -L "$1" ]; then\n'
                '  if [ ! -f "$1" ]; then exit 45; fi\n'
                '  exec /bin/cat "$1"\n'
                "fi\n"
                "exit 44\n",
                "sh",
                path,
            ],
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
        )
        if completed.returncode == 44:
            return None
        if completed.returncode != 0:
            with contextlib.suppress(Exception):
                emit_safe_failure("pinned_clients_manifest_unreadable", completed)
            raise WslAcceptanceError("pinned_clients_manifest_unreadable")
        return parse_client_manifest(completed.stdout)

    def resolve_pinned_clients(self) -> dict[str, str]:
        return {
            client_id: resolve_pinned_client_binary(
                layout, self._wsl_optional_manifest
            )
            for client_id, layout in PINNED_CLIENT_LAYOUTS.items()
        }

    def verify_pinned_native_binaries(self, resolved: Mapping[str, str]) -> None:
        binaries: list[str] = []
        for client_id in CLIENT_IDS:
            layout = PINNED_CLIENT_LAYOUTS[client_id]
            binary = resolved.get(client_id)
            require(
                isinstance(binary, str)
                and binary in layout.candidate_binary_paths(),
                "pinned_clients_native_binary_unresolved",
            )
            binaries.append(binary)
        completed = self._wsl_user_script(
            _PINNED_NATIVE_PROBE_SCRIPT,
            args=(
                binaries[0],
                binaries[1],
                WORK_DIR,
                f"{FIXTURE_HOME}/.local/bin",
                EMPTY_MCP_PATH,
            ),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="pinned_clients_native_binary_missing",
        )
        lines = completed.stdout.decode("ascii", "replace").splitlines()
        require(len(lines) == len(CLIENT_IDS), "pinned_clients_native_binary_missing")
        for line in lines:
            validate_linux_x64_elf_header(parse_elf_header_hex(line))

    def _native_binary(self, client_id: str) -> str:
        layout = PINNED_CLIENT_LAYOUTS.get(client_id)
        require(layout is not None, "unsupported_client")
        resolved = getattr(self, "resolved_client_binaries", None)
        binary = resolved.get(client_id) if isinstance(resolved, dict) else None
        require(
            isinstance(binary, str) and binary in layout.candidate_binary_paths(),
            "pinned_clients_native_binary_unresolved",
        )
        return binary

    # --- provisioning -------------------------------------------------------

    def provision(self) -> list[str]:
        require(self.registered() == [], "pre_existing_wsl_distribution")
        suffix = official.smoke_suffix()
        name = make_distro_name(suffix)
        require(name not in self.registered_names(), "fixture_name_collision")
        self.distro = name
        self.owned_distro = True
        self.workspace = self.runner_temp / f"alloto-wsl2-work-{suffix}"
        official._make_private_dir(self.workspace)
        assets = self.workspace / "assets"
        official._make_private_dir(assets)
        distro_dir = self.workspace / "distro"
        distro_dir.mkdir()

        ubuntu = download_verified(UBUNTU_URL, assets / UBUNTU_ARTIFACT, UBUNTU_SHA256)
        node = download_verified(NODE_URL, assets / NODE_ARTIFACT, NODE_SHA256)

        imported = self._wsl(
            ["--import", name, str(distro_dir), str(ubuntu), "--version", "2"],
            timeout=WSL_PROVISION_TIMEOUT_SECONDS,
        )
        if imported.returncode != 0:
            with contextlib.suppress(Exception):
                emit_safe_failure("wsl-import", imported)
            raise WslAcceptanceError("fixture_distro_import_failed")

        entries = self.registered()
        registry_summary(entries, name)

        self._wsl_root_script(
            "set -eu\n"
            "if ! id -u " + FIXTURE_USER + " >/dev/null 2>&1; then\n"
            "  if command -v useradd >/dev/null 2>&1; then\n"
            "    useradd --create-home --shell /bin/bash " + FIXTURE_USER + "\n"
            "  else\n"
            "    adduser --disabled-password --gecos '' " + FIXTURE_USER + "\n"
            "  fi\n"
            "fi\n"
            "printf '[user]\\ndefault=" + FIXTURE_USER + "\\n' > /etc/wsl.conf\n"
            "chmod 0644 /etc/wsl.conf\n",
            timeout=120,
            code="fixture_user_setup_failed",
        )
        self.terminate_distro()
        default_check = self._wsl_checked(
            ["-d", name, "-e", "/bin/sh", "-c", "printf '%s\\n' \"$HOME\"; id -u"],
            timeout=WSL_BOOT_TIMEOUT_SECONDS,
            code="fixture_default_user_boot_failed",
        )
        lines = default_check.stdout.decode("utf-8", "replace").splitlines()
        require(len(lines) >= 2, "fixture_default_user_output_invalid")
        require(lines[0].strip() == FIXTURE_HOME, "fixture_default_home_mismatch")
        require(lines[1].strip() not in ("", "0"), "fixture_default_user_is_root")

        node_wsl = to_wsl_path(node)
        self._wsl_root_script(
            "set -eu\n"
            "rm -rf /opt/alloto-runtime\n"
            "mkdir -p /opt/alloto-runtime\n"
            "tar -xzf \"$1\" -C /opt/alloto-runtime --strip-components=1\n"
            "chmod -R a+rX /opt/alloto-runtime\n",
            args=(node_wsl,),
            timeout=WSL_BOOT_TIMEOUT_SECONDS,
            code="node_runtime_install_failed",
        )
        self._wsl_checked(
            [
                "-d",
                name,
                "-u",
                FIXTURE_USER,
                "-e",
                "/usr/bin/env",
                "-i",
                f"HOME={FIXTURE_HOME}",
                f"PATH={NODE_PREFIX}/bin:/usr/local/bin:/usr/bin:/bin",
                f"USER={FIXTURE_USER}",
                f"LOGNAME={FIXTURE_USER}",
                "LANG=C.UTF-8",
                f"npm_config_cache={FIXTURE_HOME}/.npm-cache",
                "npm_config_update_notifier=false",
                f"{NODE_PREFIX}/bin/npm",
                "install",
                "--global",
                "--prefix",
                CLIENTS_PREFIX,
                "--include=optional",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--loglevel=error",
                f"{CLAUDE_PACKAGE}@{CLAUDE_CODE_VERSION}",
                f"{CODEX_PACKAGE}@{CODEX_VERSION}",
            ],
            timeout=WSL_NPM_TIMEOUT_SECONDS,
            code="pinned_clients_install_failed",
        )
        self.resolved_client_binaries = self.resolve_pinned_clients()
        self.verify_pinned_native_binaries(self.resolved_client_binaries)
        return [
            f"- Provisioned one unique disposable WSL2 distribution (`{name}`) from the pinned official "
            f"Ubuntu 24.04 rootfs (sha256 `{UBUNTU_SHA256[:12]}…`), asserted registry version 2 and boot, "
            f"created fixture user `{FIXTURE_USER}` (home `{FIXTURE_HOME}`), installed pinned official Node "
            f"`{NODE_VERSION}`, `{CLAUDE_PACKAGE}@{CLAUDE_CODE_VERSION}` and "
            f"`{CODEX_PACKAGE}@{CODEX_VERSION}` from the public npm registry with scripts ignored, verified "
            "both top-level package versions and exactly one matching hoisted or nested Linux x64 optional "
            "platform package each, and verified both resolved native executables are x86-64 ELF binaries."
        ]

    # --- gateway ------------------------------------------------------------

    def start_windows_gateway(self) -> None:
        self.windows_gateway_evidence_path = self.proof / "windows-gateway-evidence.json"
        self.server = loopback.LoopbackServer()
        self.server.serves_codex_list = True
        self.server.publish_evidence_to(self.windows_gateway_evidence_path)
        self.server.start()
        config = self.server.fixture_config()
        self.key = str(config["api_key"])
        self.port = self.server.port
        self.prompts = dict(config["prompts"])
        official._write_private(
            self.proof / "loopback.json",
            json.dumps(config, sort_keys=True).encode("utf-8"),
        )
        self.wsl_gateway_state_path = self.proof / "wsl-gateway-state.json"
        self.wsl_gateway_evidence_path = self.proof / "wsl-gateway-evidence.jsonl"
        self.wsl_gateway_config_path = self.proof / "wsl-gateway.json"
        for path in (self.wsl_gateway_state_path, self.wsl_gateway_evidence_path):
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
        self.wsl_gateway_evidence_path.write_bytes(b"")
        gateway = gateway_config(
            self.port, self.key, self.wsl_gateway_state_path, self.wsl_gateway_evidence_path
        )
        self.wsl_gateway_config_path.write_text(
            json.dumps(gateway, sort_keys=True), encoding="utf-8"
        )

    def start_wsl_gateway(self) -> None:
        require(self.key is not None and self.port is not None, "gateway_not_started")
        name = self._distro()
        if self.wsl_gateway_proc is not None and self.wsl_gateway_proc.poll() is None:
            return
        require(self.wsl_gateway_config_path is not None, "gateway_not_started")
        require(
            name in self.running_distributions(),
            "wsl_gateway_requires_running_distro",
        )
        script = HERE / "wsl_gateway.mjs"
        require(script.is_file(), "wsl_gateway_script_missing")
        with contextlib.suppress(FileNotFoundError):
            self.wsl_gateway_state_path.unlink()
        argv = gateway_argv(wsl_executable(), name, script, self.wsl_gateway_config_path)
        assert_no_synthetic_key(argv, self._wsl_env, self.key)
        log_path = self.proof / "wsl-gateway.err"
        self.wsl_gateway_log = open(log_path, "ab")
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.wsl_gateway_proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=self.wsl_gateway_log,
            env=self._wsl_env,
            creationflags=creation_flags,
        )
        deadline = time.monotonic() + 45
        while True:
            if self.wsl_gateway_state_path.exists():
                try:
                    state = json.loads(self.wsl_gateway_state_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    state = {}
                if state.get("ready") is True:
                    require(state.get("port") == self.port, "wsl_gateway_port_mismatch")
                    return
                if state.get("ready") is False:
                    raise WslAcceptanceError("wsl_gateway_listen_failed")
            if self.wsl_gateway_proc.poll() is not None:
                raise WslAcceptanceError("wsl_gateway_exited")
            if time.monotonic() >= deadline:
                raise WslAcceptanceError("wsl_gateway_not_ready")
            time.sleep(0.1)

    # --- product CLI --------------------------------------------------------

    def _run_alloto(
        self,
        argv: Sequence[str],
        *,
        label: str,
        input_bytes: bytes | None = None,
        key: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[bytes], dict[str, Any]]:
        require(self.port is not None, "gateway_not_started")
        env = self._hosted_env(self.port)
        try:
            completed = official.run_product_cli(
                self.alloto_binary,
                argv,
                env=env,
                cwd=self.root.root,
                input_bytes=input_bytes,
                timeout=ALLOTO_TIMEOUT_SECONDS,
            )
        except official.AcceptanceError as error:
            raise WslAcceptanceError(f"{label}_{error}") from error
        official._write_private(self.proof / f"{label}.json", completed.stdout or b"")
        official._write_private(self.proof / f"{label}.err", completed.stderr or b"")
        if completed.returncode != 0:
            emit_safe_failure(label, completed, key)
            raise WslAcceptanceError(f"{label}_failed")
        if key:
            encoded = key.encode("utf-8")
            require(encoded not in (completed.stdout or b""), "synthetic_key_in_cli_output")
            require(encoded not in (completed.stderr or b""), "synthetic_key_in_cli_output")
        try:
            report = json.loads((completed.stdout or b"").decode("utf-8"))
        except ValueError as error:
            raise WslAcceptanceError(f"{label}_report_unreadable") from error
        require(isinstance(report, dict), f"{label}_report_invalid")
        return completed, report

    def configure(self, client_id: str, distro: str) -> None:
        require(self.key is not None, "gateway_not_started")
        _, report = self._run_alloto(
            configure_argv(client_id, distro),
            label=f"configure-{client_id}",
            input_bytes=self.key.encode("utf-8"),
            key=self.key,
        )
        validate_cli_report(report, "configure", client_id, distro, "configured")

    def undo(self, client_id: str, distro: str) -> None:
        _, report = self._run_alloto(
            undo_argv(client_id, distro),
            label=f"undo-{client_id}",
            key=self.key,
        )
        validate_cli_report(report, "undo", client_id, distro, "not_configured")

    def run_status_raw(self, label: str) -> subprocess.CompletedProcess[bytes]:
        env = self._hosted_env(self.port or STATUS_ENDPOINT_PORT)
        completed = self._run(
            [str(self.alloto_binary), *status_argv()],
            timeout=ALLOTO_TIMEOUT_SECONDS,
            env=env,
            cwd=self.root.root,
        )
        official._write_private(self.proof / f"{label}.json", completed.stdout or b"")
        official._write_private(self.proof / f"{label}.err", completed.stderr or b"")
        return completed

    def read_status_report(self, label: str) -> Mapping[str, Any]:
        completed = self.run_status_raw(label)
        if completed.returncode != 0:
            emit_safe_failure(label, completed)
            raise WslAcceptanceError(f"{label}_failed")
        try:
            report = json.loads((completed.stdout or b"").decode("utf-8"))
        except ValueError as error:
            raise WslAcceptanceError(f"{label}_report_unreadable") from error
        require(isinstance(report, dict), f"{label}_report_invalid")
        return report

    # --- WSL file/fixture helpers ------------------------------------------

    def wsl_read(self, path: str) -> bytes:
        completed = self._wsl_checked(
            ["-d", self._distro(), "-u", "root", "-e", "/bin/cat", path],
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="wsl_file_read_failed",
        )
        return completed.stdout

    def wsl_mode(self, path: str) -> str:
        completed = self._wsl_root_script(
            "stat -c %a \"$1\"",
            args=(path,),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="wsl_mode_read_failed",
        )
        return completed.stdout.decode("utf-8", "replace").strip()

    def wsl_probe_symlink(self, path: str) -> bytes:
        completed = self._wsl_root_script(
            "if [ -L \"$1\" ]; then printf 'link\\n'; readlink \"$1\"; "
            "elif [ -e \"$1\" ]; then printf 'other\\n'; else printf 'missing\\n'; fi",
            args=(path,),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="wsl_symlink_probe_failed",
        )
        return completed.stdout

    def wsl_list_dir(self, path: str) -> set[str]:
        completed = self._wsl_root_script(
            "ls -A \"$1\"",
            args=(path,),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="wsl_list_dir_failed",
        )
        return {
            line.strip()
            for line in completed.stdout.decode("utf-8", "replace").splitlines()
            if line.strip()
        }

    def _write_originals(self, client_id: str) -> dict[str, bytes]:
        originals = fixture_files_in_config_dir(client_id)
        base = self.proof / "originals" / client_id
        for relative, data in originals.items():
            destination = base / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        return originals

    def _reset_home(self) -> None:
        self._wsl_root_script(
            "set -eu\n"
            f"rm -rf {FIXTURE_HOME}/.claude {FIXTURE_HOME}/.codex {FIXTURE_HOME}/elsewhere {FIXTURE_HOME}/work\n"
            f"install -d -m 0755 -o {FIXTURE_USER} -g {FIXTURE_USER} {WORK_DIR}\n",
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="fixture_home_reset_failed",
        )

    def _place_wsl_fixture(
        self, client_id: str, destination_root: str, files: Mapping[str, bytes]
    ) -> None:
        source_base = self.proof / "originals" / client_id
        self._wsl_root_script(
            "set -eu\n"
            "dest=\"$1\"\n"
            "rm -rf \"$dest\"\n"
            "install -d -m 0700 -o " + FIXTURE_USER + " -g " + FIXTURE_USER + " \"$dest\"\n",
            args=(destination_root,),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="fixture_dir_create_failed",
        )
        for relative in files:
            source = f"{to_wsl_path(source_base)}/{relative}"
            target = f"{destination_root}/{relative}"
            self._wsl_root_script(
                "install -m 0600 -o " + FIXTURE_USER + " -g " + FIXTURE_USER + " \"$1\" \"$2\"",
                args=(source, target),
                timeout=WSL_COMMAND_TIMEOUT_SECONDS,
                code="fixture_file_install_failed",
            )

    def place_normal_fixture(self, client_id: str) -> tuple[dict[str, bytes], str]:
        originals = self._write_originals(client_id)
        if client_id == "claude-code":
            root = f"{FIXTURE_HOME}/.claude"
        elif client_id == "codex":
            root = f"{FIXTURE_HOME}/.codex"
        else:
            raise WslAcceptanceError("unsupported_client")
        self._place_wsl_fixture(client_id, root, originals)
        empty_source = self.proof / "empty-mcp.json"
        empty_source.write_bytes(official.empty_mcp_bytes())
        self._wsl_root_script(
            "install -m 0600 -o " + FIXTURE_USER + " -g " + FIXTURE_USER + " \"$1\" \"$2\"",
            args=(to_wsl_path(empty_source), EMPTY_MCP_PATH),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="fixture_file_install_failed",
        )
        return originals, root

    # --- verification -------------------------------------------------------

    def verify_managed(
        self,
        client_id: str,
        *,
        read: Callable[[str], bytes],
        mode: Callable[[str], str] | None = None,
    ) -> None:
        require(self.key is not None and self.port is not None, "gateway_not_started")
        originals = fixture_files_in_config_dir(client_id)
        if client_id == "claude-code":
            verify_managed_bytes(client_id, read("settings.json"), self.key, self.port)
            if mode is not None:
                require(mode("settings.json") == "600", "managed_file_mode")
        elif client_id == "codex":
            verify_managed_bytes(
                client_id, read("config.toml"), self.key, self.port
            )
            verify_codex_menu(
                read("config.toml"), read(CODEX_MENU), f"{FIXTURE_HOME}/.codex/{CODEX_MENU}"
            )
            require(
                read("auth.json") == originals["auth.json"],
                "codex_sign_in_changed",
            )
            if mode is not None:
                require(mode("config.toml") == "600", "managed_file_mode")
        else:
            raise WslAcceptanceError("unsupported_client")

    # --- client request proof ----------------------------------------------

    def _wsl_gateway_rows(self) -> list[dict[str, Any]]:
        require(self.wsl_gateway_evidence_path is not None, "gateway_not_started")
        text = self.wsl_gateway_evidence_path.read_text(encoding="utf-8")
        return parse_jsonl(text, "wsl_gateway_evidence_unreadable")

    def run_client(self, client_id: str) -> str:
        require(self.key is not None, "gateway_not_started")
        name = self._distro()
        prompt = self.prompts.get("first")
        require(isinstance(prompt, str) and bool(prompt), "fixture_prompt_missing")
        binary = self._native_binary(client_id)
        args = official.client_argv(
            client_id, prompt, EMPTY_MCP_PATH, WORK_DIR
        )
        env_pairs = client_environment_pairs(home=FIXTURE_HOME, temp_dir="/tmp")
        command = [
            wsl_executable(),
            "--cd",
            WORK_DIR,
            "-d",
            name,
            "-u",
            FIXTURE_USER,
            "-e",
            "/usr/bin/env",
            "-i",
            *env_pairs,
            binary,
            *args,
        ]
        key_bytes = self.key.encode("utf-8")
        assert_no_synthetic_key(
            command,
            dict(pair.split("=", 1) for pair in env_pairs),
            self.key,
        )
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=CLIENT_TIMEOUT_SECONDS + 30,
                env=self._wsl_env,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise WslAcceptanceError(f"{client_id}_client_timeout") from error
        except OSError as error:
            raise WslAcceptanceError(f"{client_id}_client_launch_failed") from error
        if completed.returncode != 0:
            emit_safe_failure(f"client-{client_id}", completed, self.key)
            raise WslAcceptanceError(f"{client_id}_client_request_failed")
        require(key_bytes not in (completed.stdout or b""), "synthetic_key_in_client_output")
        require(key_bytes not in (completed.stderr or b""), "synthetic_key_in_client_output")
        if client_id == "codex":
            official.assert_codex_event_policy(completed.stdout or b"")
        return completed.stdout.decode("utf-8", errors="replace")

    def assert_client_gateway_evidence(
        self, client_id: str, offset: int
    ) -> list[int]:
        deadline = time.monotonic() + 5
        while True:
            rows = self._wsl_gateway_rows()
            require(offset <= len(rows), "wsl_gateway_offset_invalid")
            if len(rows) > offset or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        fresh = rows[offset:]
        ids = verify_gateway_rows(fresh, client_id)
        self.credited_wsl_requests.update(ids)
        return ids

    # --- cases --------------------------------------------------------------

    def cold_discovery_case(self) -> list[str]:
        """Running fixture with no cache: status must discover both clients."""

        name = self._distro()
        if name not in self.running_distributions():
            self.boot_distro(user="root")
        require(
            name in self.running_distributions(),
            "fixture_not_running_before_cold_discovery",
        )
        deadline = time.monotonic() + COLD_DISCOVERY_TIMEOUT_SECONDS
        last_error: WslAcceptanceError | None = None
        for attempt in range(1, COLD_DISCOVERY_MAX_ATTEMPTS + 1):
            report = self.read_status_report(f"status-cold-{attempt}")
            try:
                verify_cold_discovery_rows(report, name)
            except WslAcceptanceError as error:
                last_error = error
                if (
                    attempt >= COLD_DISCOVERY_MAX_ATTEMPTS
                    or time.monotonic() >= deadline
                ):
                    break
                time.sleep(COLD_DISCOVERY_POLL_SECONDS)
                continue
            require(
                name in self.running_distributions(),
                "fixture_not_running_after_cold_discovery",
            )
            return [
                f"- Cold discovery: with `{name}` already running and no prior cache, passive "
                f"`alloto-desktop status` discovered both pinned clients (`{CLIENT_IDS[0]}`, "
                f"`{CLIENT_IDS[1]}`) under scope `wsl:{name}` before any explicit configure."
            ]
        raise last_error or WslAcceptanceError("cold_discovery_missing_rows")

    def stopped_status_no_start_case(self) -> list[str]:
        name = self._distro()
        self.terminate_distro()
        require(
            name not in self.running_distributions(),
            "fixture_not_stopped_before_passive_status",
        )
        report = self.read_status_report("status-stopped")
        validate_status_report(report)
        require(
            name not in self.running_distributions(),
            "stopped_fixture_started_by_passive_status",
        )
        time.sleep(2)
        require(
            name not in self.running_distributions(),
            "stopped_fixture_started_by_passive_status",
        )
        entries = self.registered()
        registry_summary(entries, name)
        return [
            "- Stopped no-start: with the fixture already stopped, passive "
            "`alloto-desktop status` left it stopped immediately and after a short settle. "
            "The rare stop-after-running-list transition race is accepted and is not a "
            "negative test case."
        ]

    def main_client_case(
        self,
        client_id: str,
        *,
        bootstrap_configure: bool,
        bootstrap_undo: bool,
    ) -> list[str]:
        name = self._distro()
        originals, root = self.place_normal_fixture(client_id)
        # What the client itself creates while it runs is not Alloto's to undo.
        client_files: set[str] = set()
        failure: BaseException | None = None
        undo_failure: BaseException | None = None
        summary: list[str] = []
        try:
            if bootstrap_configure:
                self.terminate_distro()
                require(
                    name not in self.running_distributions(),
                    "fixture_not_stopped_before_configure",
                )
            self.configure(client_id, name)
            if bootstrap_configure:
                require(
                    name in self.running_distributions(),
                    "explicit_configure_did_not_start_distro",
                )
            self.start_wsl_gateway()
            reader = lambda relative: self.wsl_read(f"{root}/{relative}")
            moder = lambda relative: self.wsl_mode(f"{root}/{relative}")
            self.verify_managed(client_id, read=reader, mode=moder)
            managed = self.wsl_list_dir(root)
            changed = sorted(managed ^ managed_names(client_id, originals))
            require(not changed, f"managed_extra_files:{client_id}:{','.join(changed)}")
            offset = len(self._wsl_gateway_rows())
            try:
                self.run_client(client_id)
            finally:
                client_files = self.wsl_list_dir(root) - managed
            ids = self.assert_client_gateway_evidence(client_id, offset)
            summary.append(
                f"- `{client_id}`: `configure --client {client_id} --wsl {name} --key-stdin`"
                + (
                    " from a stopped distribution bootstrapped it as an explicit user action,"
                    if bootstrap_configure
                    else ""
                )
                + f" wrote the loopback test-endpoint configuration with private mode; the real pinned "
                f"Linux binary sent authenticated `POST {EXPECTED_REQUEST_PATH[client_id]}` with model "
                f"`{SUPPORTED_MODEL}` to the loopback fake gateway (request(s) "
                f"{', '.join(str(value) for value in ids)}); "
                + (
                    "after the fixture was stopped again, explicit `undo` bootstrapped it and "
                    if bootstrap_undo
                    else "`undo` "
                )
                + "restored the exact original bytes, exact file set, and owner-only mode."
            )
        except BaseException as error:
            failure = error
        finally:
            try:
                if bootstrap_undo:
                    self.terminate_distro()
                    require(
                        name not in self.running_distributions(),
                        "fixture_not_stopped_before_undo",
                    )
                self.undo(client_id, name)
                if bootstrap_undo:
                    require(
                        name in self.running_distributions(),
                        "explicit_undo_did_not_start_distro",
                    )
                verify_restored_config(
                    client_id,
                    originals,
                    read=lambda relative: self.wsl_read(f"{root}/{relative}"),
                    listing=self.wsl_list_dir(root) - client_files,
                    mode=lambda relative: self.wsl_mode(f"{root}/{relative}"),
                )
            except BaseException as error:
                undo_failure = error
        if failure is not None:
            if undo_failure is not None:
                print(f"::error::undo also failed for {client_id}: {undo_failure}", file=sys.stderr)
            raise failure
        if undo_failure is not None:
            raise undo_failure
        return summary

    def symlink_windows_case(self) -> list[str]:
        name = self._distro()
        client_id = "claude-code"
        originals = self._write_originals(client_id)
        require(self.workspace is not None, "workspace_missing")
        target_parent = self.workspace / "symlink-windows"
        target_host = target_parent / "claude-real"
        if target_parent.exists():
            shutil.rmtree(target_parent)
        target_parent.mkdir(parents=True)
        secure_windows_directory(target_parent)
        target_host.mkdir()
        secure_windows_directory(target_host)
        target_settings = target_host / "settings.json"
        target_settings.write_bytes(originals["settings.json"])
        secure_windows_file(target_settings)
        target_wsl = to_wsl_path(target_host)
        link = f"{FIXTURE_HOME}/.claude"
        self._wsl_root_script(
            "set -eu\n"
            "ln -s \"$1\" \"$2\"\n"
            "chown -h " + FIXTURE_USER + ":" + FIXTURE_USER + " \"$2\"\n",
            args=(target_wsl, link),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="symlink_windows_fixture_failed",
        )
        probe_before = self.wsl_probe_symlink(link)
        verify_symlink_preserved(probe_before, target_wsl, "windows_link_before")
        failure: BaseException | None = None
        undo_failure: BaseException | None = None
        try:
            self.configure(client_id, name)
            verify_symlink_preserved(self.wsl_probe_symlink(link), target_wsl, "windows_link_after")
            self.verify_managed(
                client_id,
                read=lambda relative_path: (target_host / relative_path).read_bytes(),
            )
            require(
                {entry.name for entry in target_host.iterdir()} == {"settings.json"},
                "windows_target_extra_files",
            )
        except BaseException as error:
            failure = error
        finally:
            try:
                self.undo(client_id, name)
                verify_symlink_preserved(self.wsl_probe_symlink(link), target_wsl, "windows_link_undo")
                verify_restored_config(
                    client_id,
                    originals,
                    read=lambda relative_path: (target_host / relative_path).read_bytes(),
                    listing=[entry.name for entry in target_host.iterdir()],
                )
            except BaseException as error:
                undo_failure = error
        if failure is not None:
            if undo_failure is not None:
                print("::error::undo also failed for windows-mount symlink case", file=sys.stderr)
            raise failure
        if undo_failure is not None:
            raise undo_failure
        return [
            "- Symlink target on the Windows mount (`~/.claude` -> `/mnt/<drive>/...`, fixture target "
            "with private Windows owner-only ACLs): configure wrote the true Windows-mount target "
            "through its resolved Windows path, the symlink and its target were preserved, and undo "
            "restored the exact original bytes and file set."
        ]

    def symlink_distro_case(self) -> list[str]:
        name = self._distro()
        client_id = "codex"
        originals = self._write_originals(client_id)
        target_wsl = f"{FIXTURE_HOME}/elsewhere/codex-real"
        self._place_wsl_fixture(client_id, target_wsl, originals)
        link = f"{FIXTURE_HOME}/.codex"
        self._wsl_root_script(
            "set -eu\n"
            "rm -rf \"$2\"\n"
            "ln -s \"$1\" \"$2\"\n"
            "chown -h " + FIXTURE_USER + ":" + FIXTURE_USER + " \"$2\"\n",
            args=(target_wsl, link),
            timeout=WSL_COMMAND_TIMEOUT_SECONDS,
            code="symlink_distro_fixture_failed",
        )
        verify_symlink_preserved(self.wsl_probe_symlink(link), target_wsl, "distro_link_before")
        failure: BaseException | None = None
        undo_failure: BaseException | None = None
        try:
            self.configure(client_id, name)
            verify_symlink_preserved(self.wsl_probe_symlink(link), target_wsl, "distro_link_after")
            self.verify_managed(
                client_id,
                read=lambda relative_path: self.wsl_read(f"{target_wsl}/{relative_path}"),
                mode=lambda relative_path: self.wsl_mode(f"{target_wsl}/{relative_path}"),
            )
            require(
                self.wsl_list_dir(target_wsl) == managed_names(client_id, originals),
                "distro_target_extra_files",
            )
        except BaseException as error:
            failure = error
        finally:
            try:
                self.undo(client_id, name)
                verify_symlink_preserved(self.wsl_probe_symlink(link), target_wsl, "distro_link_undo")
                verify_restored_config(
                    client_id,
                    originals,
                    read=lambda relative_path: self.wsl_read(f"{target_wsl}/{relative_path}"),
                    listing=self.wsl_list_dir(target_wsl),
                    mode=lambda relative_path: self.wsl_mode(f"{target_wsl}/{relative_path}"),
                )
            except BaseException as error:
                undo_failure = error
        if failure is not None:
            if undo_failure is not None:
                print("::error::undo also failed for in-distro symlink case", file=sys.stderr)
            raise failure
        if undo_failure is not None:
            raise undo_failure
        return [
            "- Symlink target elsewhere inside the distribution (`~/.codex` -> `/home/...`): configure "
            "wrote the true target through the distribution share, kept mode 0600 and the symlink, and "
            "undo restored the exact original bytes."
        ]

    # --- orchestration / cleanup -------------------------------------------

    def accept(self) -> list[str]:
        summary: list[str] = []
        failure: BaseException | None = None
        try:
            summary.extend(self.preflight())
            summary.extend(self.provision())
            summary.extend(self.cold_discovery_case())
            summary.extend(self.stopped_status_no_start_case())
            self.start_windows_gateway()
            # Each case places its own fixture, so one failure does not hide the
            # result of the others.
            case_failures: list[BaseException] = []

            def run_case(case: Callable[[], list[str]]) -> None:
                try:
                    summary.extend(case())
                except Exception as error:
                    print(f"::error::wsl2 acceptance case: {error}", file=sys.stderr)
                    case_failures.append(error)

            run_case(
                lambda: self.main_client_case(
                    "claude-code", bootstrap_configure=True, bootstrap_undo=True
                )
            )
            run_case(
                lambda: self.main_client_case(
                    "codex", bootstrap_configure=True, bootstrap_undo=False
                )
            )
            self.boot_distro(user="root")
            self._reset_home()
            run_case(self.symlink_windows_case)
            run_case(self.symlink_distro_case)
            if case_failures:
                raise case_failures[0]
            final_wsl_rows = self._wsl_gateway_rows()
            verify_all_wsl_evidence_credited(final_wsl_rows, self.credited_wsl_requests)
            if self.windows_gateway_evidence_path is not None:
                windows_rows = json.loads(
                    self.windows_gateway_evidence_path.read_text(encoding="utf-8")
                )
                validate_windows_gateway_rows(
                    windows_rows, minimum=WINDOWS_GATEWAY_MIN_REQUESTS
                )
            summary.append(
                "- All WSL setup cases completed without touching the runner's real client profile."
            )
        except BaseException as error:
            failure = error
        cleanup_failure: BaseException | None = None
        try:
            self.cleanup()
        except BaseException as error:
            cleanup_failure = error
        if failure is not None:
            if cleanup_failure is not None:
                print(f"::error::wsl2 cleanup also failed: {cleanup_failure}", file=sys.stderr)
            raise failure
        if cleanup_failure is not None:
            raise cleanup_failure
        official._write_private(
            self.proof / "summary.md",
            ("\n".join(summary) + "\n").encode("utf-8"),
        )
        return summary

    def cleanup(self) -> None:
        if self.wsl_gateway_proc is not None:
            with contextlib.suppress(Exception):
                if self.wsl_gateway_proc.poll() is None:
                    self.wsl_gateway_proc.kill()
                    self.wsl_gateway_proc.wait(timeout=5)
            self.wsl_gateway_proc = None
        if self.wsl_gateway_log is not None:
            with contextlib.suppress(OSError):
                self.wsl_gateway_log.close()
            self.wsl_gateway_log = None
        server = self.server
        self.server = None
        if server is not None:
            try:
                server.stop()
            except TimeoutError:
                print("::error::loopback fixture drain timeout during cleanup", file=sys.stderr)
        if self.distro is not None and self.owned_distro:
            name = validate_distro_name(self.distro)
            try:
                self._wsl(["--terminate", name], timeout=WSL_COMMAND_TIMEOUT_SECONDS)
            except Exception:
                pass
            try:
                entries = self.registered()
                if any(entry.get("name") == name and entry.get("version") == 2 for entry in entries):
                    completed = self._wsl(
                        ["--unregister", name], timeout=WSL_COMMAND_TIMEOUT_SECONDS
                    )
                    if completed.returncode != 0:
                        raise WslAcceptanceError("fixture_distro_unregister_failed")
            except WslAcceptanceError:
                raise
            except Exception as error:
                raise WslAcceptanceError("fixture_distro_unregister_failed") from error
            self.owned_distro = False
        if self.workspace is not None and self.workspace.exists():
            shutil.rmtree(self.workspace, ignore_errors=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    accept_parser = sub.add_parser("accept")
    accept_parser.add_argument("--alloto-binary", required=True)
    accept_parser.add_argument("--runner-temp", required=True)

    profile = sub.add_parser("profile-hash")
    profile.add_argument("--profile", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "profile-hash":
            print(official.profile_snapshot(args.profile))
            return 0
        if args.command == "accept":
            lane = WslAcceptance(
                alloto_binary=args.alloto_binary,
                runner_temp=args.runner_temp,
                runner_env=os.environ,
            )
            summary = lane.accept()
            print("### WSL2 setup acceptance (windows-2025)")
            for line in summary:
                print(line)
            return 0
    except WslAcceptanceError as error:
        print(f"::error::wsl2 acceptance: {error}", file=sys.stderr)
        return 1
    except Exception as error:  # never print raw output, paths, or synthetic key
        print(f"::error::wsl2 acceptance: unexpected_{error.__class__.__name__}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
