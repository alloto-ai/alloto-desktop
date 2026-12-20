#!/usr/bin/env python3
"""Metadata-first observation for the Alloto desktop clients (slice 2).

The collection stays inert:

* it never executes a client binary, never runs ``--version``, never installs a
  package, and never reads a real config/auth file;
* it reports only PATH command presence, fixed canonical app/extension names,
  Windows uninstall-registry presence (counts and scopes only), and ``lstat``
  metadata for canonical config candidates;
* it parses repository-owned synthetic format samples, not client files;
* on Windows it may run exactly one fixed OS command, ``wsl.exe --list
  --quiet``, and reports a count only if it finds usable list entries.
  Provisioning is always unknown. It does not verify WSL2 and never creates,
  imports, starts, or writes a distribution;
* it expands a per-client/per-system/per-scope manual checklist. Version, real
  path match, config read, restart, session visibility, and gateway request stay
  ``pending_manual`` with a fixed reason until a human supplies a validated
  observation pack (``--observations``). The pack itself is data; this script
  still runs no client.

The script refuses to run outside GitHub Actions unless it is pointed at a
synthetic fixture root with ``--allow-local-fixture``. That guard keeps an
accidental local invocation away from a developer's real home directory.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_MANIFEST = SCRIPT_DIR / "clients.json"
CLIENT_NAME_RE = re.compile(r'display_name:\s*"([^"]+)"')

EXACT_IMAGES = (
    "macos-15",
    "macos-15-intel",
    "windows-2022",
    "xcode-27",
    "macos-26-intel",
    "windows-2025",
    "windows-11-arm",
)

DETECTION_STATUSES = ("present", "absent", "unknown")
WSL_STATUSES = ("not_applicable", "not_requested", "listed", "unknown")

# Slice 2 manual matrix. Every item below needs a real install, a real config
# read, GUI interaction, a login, or a paid/keyed request. None of them can be
# established by this metadata-only harness, so they stay ``pending_manual``
# with a fixed reason until a human supplies a manual report in an observation
# pack. A ``reported`` value is a human assertion, never a machine observation.
MANUAL_ITEMS = (
    "version",
    "config_path",
    "config_read",
    "restart",
    "session_visibility_after_switch_back",
    "gateway_request",
)

ITEM_STATUSES = ("reported", "pending_manual")
ROW_STATUSES = ("pending_manual", "partially_reported", "reported")

PENDING_REASONS = (
    "requires_client_execution",
    "requires_real_install",
    "requires_config_read",
    "requires_gui_click",
    "requires_restart_observation",
    "requires_login",
    "requires_paid_request",
    "requires_wsl_distribution",
)

# Evidence is a fixed, check-scoped identifier. A pack carries no file name, no
# path, and no attachment; the verifier never opens one. ``EVIDENCE_BY_ITEM`` is
# the full vocabulary: an About-dialog id can never back a config-read claim.
EVIDENCE_BY_ITEM = {
    "version": ("about-dialog", "cli-version", "package-metadata"),
    "config_path": ("path-listing",),
    "config_read": ("config-effect", "config-log"),
    "restart": ("restart-prompt", "no-restart-observed"),
    "session_visibility_after_switch_back": ("session-list",),
}
OBSERVATION_SOURCES = ("about_dialog", "cli_output", "package_manager")
VERSION_SOURCE_EVIDENCE = {
    "about_dialog": "about-dialog",
    "cli_output": "cli-version",
    "package_manager": "package-metadata",
}
EVIDENCE_FIELDS = {
    "version": "version_evidence",
    "config_path": "path_evidence",
    "config_read": "read_evidence",
    "restart": "restart_evidence",
    "session_visibility_after_switch_back": "session_evidence",
}
RESTART_MODES = ("none", "reload", "quit_reopen", "reopen")
VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
OBSERVATION_ENTRY_KEYS = frozenset(
    {
        "client_id",
        "platform",
        "scope",
        "checked_by",
        "redaction_attested",
        "version",
        "version_source",
        "version_evidence",
        "path_declared",
        "path_matches_declared",
        "path_evidence",
        "config_read",
        "read_evidence",
        "restart_needed",
        "restart_mode",
        "restart_evidence",
        "session_visible_after_switch_back",
        "session_evidence",
    }
)
OBSERVED_FIELDS = (
    "version",
    "path_declared",
    "config_read",
    "restart_needed",
    "session_visible_after_switch_back",
)


class VerificationError(RuntimeError):
    """A verifier bug or safety violation, not a client observation."""


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise VerificationError("manifest_read_failed") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerificationError("manifest_invalid_json") from exc

    clients = data.get("clients")
    if not isinstance(clients, list) or not clients:
        raise VerificationError("manifest_clients_missing")
    expected_names = registry_names()
    actual_names = [client.get("display_name") for client in clients]
    if actual_names != expected_names:
        raise VerificationError("manifest_names_mismatch")
    ids = [client.get("id") for client in clients]
    if len(set(ids)) != len(ids):
        raise VerificationError("manifest_ids_not_unique")
    for client in clients:
        for key in ("id", "display_name", "kind", "macos", "windows"):
            if key not in client:
                raise VerificationError("manifest_missing_fields")
        wsl_candidates = client["windows"].get("wsl_config_candidates")
        if wsl_candidates is not None:
            if not isinstance(wsl_candidates, list) or not all(
                isinstance(item, str) and item.startswith("~/")
                for item in wsl_candidates
            ):
                raise VerificationError("manifest_wsl_candidates_invalid")
        if client["kind"] == "cli" and not wsl_candidates:
            raise VerificationError("manifest_wsl_candidates_missing")
        format_config = client.get("format")
        if format_config is not None:
            if not isinstance(format_config, dict):
                raise VerificationError("manifest_format_invalid")
            parser = format_config.get("parser")
            sample = format_config.get("sample")
            if parser not in (None, "json", "jsonc", "toml", "yaml"):
                raise VerificationError("manifest_format_invalid")
            if bool(parser) != bool(sample):
                raise VerificationError("manifest_format_invalid")
    data["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    return data


def registry_names() -> list[str]:
    registry = REPO_ROOT / "crates" / "alloto-core" / "src" / "clients.rs"
    try:
        text = registry.read_text(encoding="utf-8")
    except OSError as exc:
        raise VerificationError("registry_read_failed") from exc
    return CLIENT_NAME_RE.findall(text)


def normalize_platform(requested: str) -> str:
    if requested in ("macos", "windows"):
        return requested
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("win"):
        return "windows"
    raise VerificationError("unsupported_platform")


class RunContext:
    def __init__(self, args: argparse.Namespace) -> None:
        runner_os = os.environ.get("RUNNER_OS", "")
        self.in_ci = (
            os.environ.get("GITHUB_ACTIONS") == "true"
            and runner_os in ("macOS", "Windows")
        )
        self.fixture_root = Path(args.fixture_root).resolve() if args.fixture_root else None
        self.fixture_mode = self.fixture_root is not None
        if not self.in_ci and not (self.fixture_mode and args.allow_local_fixture):
            raise VerificationError("local_run_refused")
        self.platform = normalize_platform(args.platform)
        self.probe_wsl = bool(args.probe_wsl) and self.platform == "windows"
        self.out_dir = Path(args.out).resolve()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        requested_image = os.environ.get("ALLOTO_VERIFY_IMAGE", "")
        self.image = requested_image if requested_image in EXACT_IMAGES else "unknown"
        self.home = Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or "~").expanduser()
        if self.fixture_mode:
            assert self.fixture_root is not None
            self.home = self.fixture_root / "home"
            self.home.mkdir(parents=True, exist_ok=True)
            bin_dir = self.fixture_root / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            # Keep the synthetic run away from a developer's real Homebrew or
            # npm-global tools. Only the fixture bin and base OS paths are
            # visible; no client binary is executed regardless.
            os.environ["PATH"] = str(bin_dir) + os.pathsep + os.defpath
            os.environ["HOME"] = str(self.home)
            os.environ["USERPROFILE"] = str(self.home)

    def expand_for_lstat(self, raw: str) -> Path:
        value = raw
        replacements = {
            "%USERPROFILE%": str(self.home),
            "%APPDATA%": str(self.fixture_root / "AppData" / "Roaming")
            if self.fixture_mode
            else os.environ.get("APPDATA", ""),
            "%LOCALAPPDATA%": str(self.fixture_root / "AppData" / "Local")
            if self.fixture_mode
            else os.environ.get("LOCALAPPDATA", ""),
        }
        for needle, replacement in replacements.items():
            value = value.replace(needle, replacement)
        if value.startswith("~/"):
            value = str(self.home / value[2:])
        if self.fixture_mode and value.startswith("/Applications/"):
            value = str(self.fixture_root / value.lstrip("/"))
        return Path(value)

    def timeout(self, seconds: float) -> float:
        return max(1.0, float(seconds))


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def stat_metadata(ctx: RunContext, declared: str) -> dict[str, Any]:
    """Return lstat-only metadata for a canonical declared path.

    The expanded path is never returned or logged. ``declared`` is the fixed
    manifest template (for example ``~/.codex/config.toml``).
    """

    result: dict[str, Any] = {
        "declared": declared,
        "exists": False,
        "kind": "absent",
    }
    try:
        st = ctx.expand_for_lstat(declared).lstat()
    except OSError:
        return result
    result["exists"] = True
    if stat.S_ISDIR(st.st_mode):
        result["kind"] = "directory"
    elif stat.S_ISREG(st.st_mode):
        result["kind"] = "file"
        result["size_bytes"] = st.st_size
    else:
        result["kind"] = "other"
    return result


def command_checks(ctx: RunContext, names: Iterable[str]) -> list[dict[str, Any]]:
    results = []
    for name in names:
        results.append(
            {
                "command": str(name),
                "present": shutil.which(str(name)) is not None,
                "checked": True,
            }
        )
    return results


def app_checks(ctx: RunContext, client: dict[str, Any]) -> list[dict[str, Any]]:
    platform_section = client[ctx.platform]
    results: list[dict[str, Any]] = []
    if ctx.platform == "macos":
        for declared in platform_section.get("app_bundles", []):
            path = ctx.expand_for_lstat(declared)
            results.append(
                {
                    "declared": declared,
                    "present": path.is_dir(),
                    "checked": True,
                }
            )
    else:
        for declared in platform_section.get("app_globs", []):
            matches = glob.glob(str(ctx.expand_for_lstat(declared)))
            results.append(
                {
                    "declared": declared,
                    "present": any(Path(match).is_file() for match in matches),
                    "checked": True,
                }
            )
    return results


def extension_checks(ctx: RunContext, client: dict[str, Any]) -> list[dict[str, Any]]:
    results = []
    for declared in client[ctx.platform].get("extension_globs", []):
        matches = glob.glob(str(ctx.expand_for_lstat(declared)))
        results.append(
            {
                "declared": declared,
                "present": any(Path(match).is_dir() for match in matches),
                "checked": True,
            }
        )
    return results


def windows_registry_presence(
    ctx: RunContext, names: Iterable[str]
) -> dict[str, Any]:
    wanted = [str(name).lower() for name in names if name]
    result: dict[str, Any] = {
        "applicable": ctx.platform == "windows",
        "checked": False,
        "match": False,
        "match_count": 0,
        "scopes": [],
    }
    if ctx.platform != "windows":
        result["checked"] = True
        return result
    if ctx.fixture_mode or not wanted:
        return result
    try:
        import winreg  # type: ignore[attr-defined]
    except ImportError:
        return result

    roots = (
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (
            "HKLM_WOW6432",
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    for scope, root, key_path in roots:
        try:
            with winreg.OpenKey(root, key_path) as key:
                result["scopes"].append(scope)
                index = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(key, subkey_name) as subkey:
                            display_name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                    except OSError:
                        continue
                    if not isinstance(display_name, str):
                        continue
                    lowered = display_name.lower()
                    if any(name in lowered for name in wanted):
                        result["match"] = True
                        result["match_count"] += 1
        except OSError:
            continue
    result["checked"] = bool(result["scopes"])
    return result


def _decode_wsl_output(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:40]:
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def interpret_wsl_result(returncode: int, stdout: bytes, stderr: bytes) -> dict[str, Any]:
    """Convert a fixed ``wsl --list --quiet`` result into safe metadata.

    No distribution name, raw output, or error text is returned. A failed or
    inconclusive command (including blank stdout on success) is ``unknown``.
    Usable list entries yield only a count, never a WSL2 claim.
    """

    del stderr  # never surface raw OS error text
    base: dict[str, Any] = {
        "status": "unknown",
        "distro_count": None,
        "provisioned": "unknown",
    }
    if returncode != 0:
        base["reason"] = "non_zero_exit"
        return base
    try:
        text = _decode_wsl_output(stdout)
    except Exception:
        base["reason"] = "decode_error"
        return base
    lines = []
    for line in text.replace("\r", "\n").splitlines():
        line = line.strip().strip("\ufeff")
        if not line.replace("\x00", "").strip():
            continue
        if line.lower().startswith("windows subsystem for linux"):
            continue
        lines.append(line)
    if not lines:
        # A successful exit without list entries does not establish absence.
        base["reason"] = "no_usable_output"
        return base
    return {
        "status": "listed",
        "distro_count": len(lines),
        "provisioned": "unknown",
    }


def probe_wsl(ctx: RunContext) -> dict[str, Any]:
    if ctx.platform != "windows":
        return {
            "status": "not_applicable",
            "distro_count": None,
            "provisioned": "unknown",
        }
    if not ctx.probe_wsl:
        return {
            "status": "not_requested",
            "distro_count": None,
            "provisioned": "unknown",
        }
    if ctx.fixture_mode:
        return {
            "status": "not_requested",
            "distro_count": None,
            "provisioned": "unknown",
            "reason": "fixture_mode",
        }
    wsl = shutil.which("wsl.exe")
    if wsl is None:
        return {
            "status": "unknown",
            "distro_count": None,
            "provisioned": "unknown",
            "reason": "unavailable",
        }
    try:
        completed = subprocess.run(
            [wsl, "--list", "--quiet"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=ctx.timeout(20),
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "unknown",
            "distro_count": None,
            "provisioned": "unknown",
            "reason": "timeout",
        }
    except OSError:
        return {
            "status": "unknown",
            "distro_count": None,
            "provisioned": "unknown",
            "reason": "spawn_error",
        }
    return interpret_wsl_result(completed.returncode, completed.stdout, completed.stderr)


OBSERVED_KEY_BY_ITEM = {
    "version": "version",
    "config_path": "path_declared",
    "config_read": "config_read",
    "restart": "restart_needed",
    "session_visibility_after_switch_back": "session_visible_after_switch_back",
}


def _has_observed_fields(entry: dict[str, Any]) -> bool:
    return any(field in entry for field in OBSERVED_FIELDS)


def _validate_observation(
    entry: Any, clients: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Validate one human-supplied manual report before it can be emitted.

    A pack is the only way a slice-2 item becomes ``reported``. Evidence is a
    fixed, check-scoped identifier, not a file name: the verifier never opens an
    attachment. ``redaction_attested`` is a human claim that screenshots or logs
    were redacted before the pack was committed; schema checks cannot guarantee
    that, so the README says so explicitly.
    """

    if not isinstance(entry, dict):
        raise VerificationError("observations_entry_invalid")
    if set(entry) - OBSERVATION_ENTRY_KEYS:
        raise VerificationError("observations_unknown_field")

    client_id = entry.get("client_id")
    if not isinstance(client_id, str):
        raise VerificationError("observations_client_id_invalid")
    if client_id not in clients:
        raise VerificationError("observations_unknown_client")
    platform = entry.get("platform")
    if platform not in ("macos", "windows"):
        raise VerificationError("observations_platform_invalid")
    scope = entry.get("scope", "native")
    if scope not in ("native", "wsl"):
        raise VerificationError("observations_scope_invalid")
    client = clients[client_id]
    if scope == "wsl" and not (platform == "windows" and client["kind"] == "cli"):
        raise VerificationError("observations_scope_invalid")
    if entry.get("checked_by", "manual") != "manual":
        raise VerificationError("observations_checked_by_invalid")

    if "redaction_attested" in entry and not isinstance(
        entry["redaction_attested"], bool
    ):
        raise VerificationError("observations_redaction_attestation_invalid")
    reported_items = _has_observed_fields(entry)
    if reported_items:
        if "redaction_attested" not in entry:
            raise VerificationError("observations_redaction_attestation_required")
        if entry["redaction_attested"] is not True:
            raise VerificationError("observations_redaction_attestation_required")

    for item, evidence_field in EVIDENCE_FIELDS.items():
        reported = OBSERVED_KEY_BY_ITEM[item] in entry
        if reported and evidence_field not in entry:
            raise VerificationError("observations_evidence_required")
        if not reported and evidence_field in entry:
            raise VerificationError("observations_evidence_without_assertion")
        if evidence_field in entry:
            value = entry[evidence_field]
            if (
                not isinstance(value, str)
                or value not in EVIDENCE_BY_ITEM[item]
            ):
                raise VerificationError("observations_evidence_invalid")

    if ("version" in entry) != ("version_source" in entry):
        raise VerificationError("observations_version_source_invalid")
    if "version" in entry:
        if not isinstance(entry["version"], str) or not VERSION_RE.match(entry["version"]):
            raise VerificationError("observations_version_invalid")
        if entry["version_source"] not in OBSERVATION_SOURCES:
            raise VerificationError("observations_version_source_invalid")
        if entry["version_evidence"] != VERSION_SOURCE_EVIDENCE[entry["version_source"]]:
            raise VerificationError("observations_version_evidence_mismatch")

    if ("path_declared" in entry) != ("path_matches_declared" in entry):
        raise VerificationError("observations_path_incomplete")
    if "path_declared" in entry:
        declared = entry["path_declared"]
        if not isinstance(declared, str):
            raise VerificationError("observations_path_incomplete")
        if scope == "wsl":
            # A WSL observation uses the Linux home template, never a native
            # Windows %VARIABLE% template. WSL candidates are declared in the
            # manifest's windows.wsl_config_candidates.
            if declared not in client["windows"].get("wsl_config_candidates", []):
                raise VerificationError("observations_path_not_wsl_scoped")
        elif declared not in client[platform]["config_candidates"]:
            raise VerificationError("observations_path_not_declared")
        if not isinstance(entry["path_matches_declared"], bool):
            raise VerificationError("observations_path_incomplete")

    if "config_read" in entry and not isinstance(entry["config_read"], bool):
        raise VerificationError("observations_read_invalid")

    if ("restart_needed" in entry) != ("restart_mode" in entry):
        raise VerificationError("observations_restart_incomplete")
    if "restart_needed" in entry:
        if not isinstance(entry["restart_needed"], bool):
            raise VerificationError("observations_restart_incomplete")
        if entry["restart_mode"] not in RESTART_MODES:
            raise VerificationError("observations_restart_mode_invalid")
        if entry["restart_needed"] != (entry["restart_mode"] != "none"):
            raise VerificationError("observations_restart_inconsistent")
        expected_evidence = (
            "restart-prompt" if entry["restart_needed"] else "no-restart-observed"
        )
        if entry["restart_evidence"] != expected_evidence:
            raise VerificationError("observations_restart_evidence_mismatch")

    if "session_visible_after_switch_back" in entry and not isinstance(
        entry["session_visible_after_switch_back"], bool
    ):
        raise VerificationError("observations_session_invalid")

    return dict(entry)


def load_observations(
    path: Path, manifest: dict[str, Any], platform: str
) -> tuple[dict[tuple[str, str, str], dict[str, Any]], int]:
    """Load and validate a manual observation pack.

    Returns an index keyed by ``(client_id, platform, scope)`` plus the count of
    entries for the other platform. Entries for the other platform are ignored,
    not failed: one pack can be reused on a macOS and a Windows dispatch, and the
    ignored count is reported so silence never implies coverage.
    """

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise VerificationError("observations_read_failed") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerificationError("observations_invalid_json") from exc
    if not isinstance(data, dict) or set(data) - {"schema_version", "observations"}:
        raise VerificationError("observations_invalid_shape")
    if data.get("schema_version") != 1:
        raise VerificationError("observations_schema_version_unsupported")
    entries = data.get("observations")
    if not isinstance(entries, list) or not entries:
        raise VerificationError("observations_entries_missing")

    clients = {client["id"]: client for client in manifest["clients"]}
    index: dict[tuple[str, str, str], dict[str, Any]] = {}
    ignored = 0
    for entry in entries:
        validated = _validate_observation(entry, clients)
        if validated["platform"] != platform:
            ignored += 1
            continue
        key = (validated["client_id"], validated["platform"], validated.get("scope", "native"))
        if key in index:
            raise VerificationError("observations_duplicate_entry")
        index[key] = validated
    return index, ignored


def manual_default_reason(client: dict[str, Any], item: str, scope: str) -> str:
    if scope == "wsl":
        return "requires_wsl_distribution"
    if item == "version":
        return "requires_client_execution"
    if item == "config_path":
        return "requires_real_install"
    if item == "config_read":
        return "requires_config_read"
    if item == "restart":
        if client["kind"] == "cli":
            return "requires_restart_observation"
        return "requires_gui_click"
    if item == "session_visibility_after_switch_back":
        return "requires_login"
    if item == "gateway_request":
        return "requires_paid_request"
    raise VerificationError("manual_item_unknown")


def _row_status(items: dict[str, Any]) -> str:
    statuses = [item["status"] for item in items.values()]
    if all(status == "reported" for status in statuses):
        return "reported"
    if any(status == "reported" for status in statuses):
        return "partially_reported"
    return "pending_manual"


def build_manual_row(
    ctx: RunContext,
    client: dict[str, Any],
    scope: str,
    observation: dict[str, Any] | None,
) -> dict[str, Any]:
    items = {
        name: {
            "status": "pending_manual",
            "reason": manual_default_reason(client, name, scope),
        }
        for name in MANUAL_ITEMS
    }
    if observation:
        if "version" in observation:
            items["version"] = {
                "status": "reported",
                "value": observation["version"],
                "source": observation["version_source"],
                "evidence": observation["version_evidence"],
                "assertion": "manual_report",
                "reported_by": "manual",
            }
        if "path_declared" in observation:
            items["config_path"] = {
                "status": "reported",
                "declared": observation["path_declared"],
                "matches_declared": bool(observation["path_matches_declared"]),
                "evidence": observation["path_evidence"],
                "assertion": "manual_report",
                "reported_by": "manual",
            }
        if "config_read" in observation:
            items["config_read"] = {
                "status": "reported",
                "read": bool(observation["config_read"]),
                "evidence": observation["read_evidence"],
                "assertion": "manual_report",
                "reported_by": "manual",
            }
        if "restart_needed" in observation:
            items["restart"] = {
                "status": "reported",
                "needed": bool(observation["restart_needed"]),
                "mode": observation["restart_mode"],
                "evidence": observation["restart_evidence"],
                "assertion": "manual_report",
                "reported_by": "manual",
            }
        if "session_visible_after_switch_back" in observation:
            items["session_visibility_after_switch_back"] = {
                "status": "reported",
                "visible_after_switch_back": bool(
                    observation["session_visible_after_switch_back"]
                ),
                "evidence": observation["session_evidence"],
                "assertion": "manual_report",
                "reported_by": "manual",
            }

    status = _row_status(items)
    return {
        "platform": ctx.platform,
        "scope": scope,
        "status": status,
        "assertion": "manual_report" if status != "pending_manual" else None,
        "checked_by": "manual" if status != "pending_manual" else None,
        "items": items,
    }


def build_manual_verification(
    ctx: RunContext,
    client: dict[str, Any],
    observations: dict[tuple[str, str, str], dict[str, Any]] | None,
) -> dict[str, Any]:
    scopes = ["native"]
    if ctx.platform == "windows" and client["kind"] == "cli":
        scopes.append("wsl")
    rows = []
    for scope in scopes:
        observation = None
        if observations:
            observation = observations.get((client["id"], ctx.platform, scope))
        rows.append(build_manual_row(ctx, client, scope, observation))

    reasons = sorted(
        {
            item["reason"]
            for row in rows
            for item in row["items"].values()
            if item["status"] == "pending_manual"
        }
    )
    statuses = {row["status"] for row in rows}
    if statuses == {"reported"}:
        status = "reported"
    elif statuses & {"reported", "partially_reported"}:
        status = "partially_reported"
    else:
        status = "pending_manual"
    return {"status": status, "pending_reasons": reasons, "rows": rows}


def strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas so json.loads can parse a JSONC sample."""

    out: list[str] = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < len(text) and text[index + 1] == "/":
            while index < len(text) and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < len(text) and text[index + 1] == "*":
            index += 2
            while index + 1 < len(text) and not (
                text[index] == "*" and text[index + 1] == "/"
            ):
                index += 1
            index += 2
            continue
        out.append(char)
        index += 1

    stripped = "".join(out)
    result: list[str] = []
    in_string = False
    escaped = False
    index = 0
    while index < len(stripped):
        char = stripped[index]
        if in_string:
            result.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            result.append(char)
            index += 1
            continue
        if char == ",":
            lookahead = index + 1
            while lookahead < len(stripped) and stripped[lookahead] in " \t\r\n":
                lookahead += 1
            if lookahead < len(stripped) and stripped[lookahead] in "]}":
                index += 1
                continue
        result.append(char)
        index += 1
    return "".join(result)


def parse_format_sample(sample: Path, parser: str) -> dict[str, Any]:
    try:
        text = sample.read_text(encoding="utf-8")
    except OSError:
        return {"status": "invalid", "reason": "unreadable_fixture"}
    try:
        if parser == "json":
            json.loads(text)
        elif parser == "jsonc":
            json.loads(strip_jsonc(text))
        elif parser == "toml":
            try:
                import tomllib
            except ImportError:
                return {"status": "skipped", "reason": "tomllib_unavailable"}
            tomllib.loads(text)
        elif parser == "yaml":
            try:
                import yaml  # type: ignore[import-not-found]
            except ImportError:
                return {"status": "skipped", "reason": "pyyaml_unavailable"}
            yaml.safe_load(text)
        else:
            return {"status": "skipped", "reason": "unsupported_parser"}
    except Exception:
        return {"status": "invalid", "reason": "parse_error"}
    return {"status": "ok"}


def observe_client(
    ctx: RunContext,
    client: dict[str, Any],
    format_result: dict[str, Any] | None,
    observations: dict[tuple[str, str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    platform_section = client[ctx.platform]
    commands = command_checks(ctx, platform_section.get("commands", []))
    apps = app_checks(ctx, client)
    extensions = extension_checks(ctx, client)
    registry = windows_registry_presence(ctx, platform_section.get("registry_names", []))

    evidence_flags = [
        bool(item["present"]) for item in commands + apps + extensions
    ]
    if registry["applicable"]:
        evidence_flags.append(bool(registry["match"]))

    checks = [bool(item["checked"]) for item in commands + apps + extensions]
    if registry["applicable"]:
        checks.append(bool(registry["checked"]))
    if any(evidence_flags):
        detected = "present"
    elif all(checks):
        detected = "absent"
    else:
        detected = "unknown"

    configs = [
        stat_metadata(ctx, declared)
        for declared in platform_section.get("config_candidates", [])
    ]

    return {
        "id": client["id"],
        "display_name": client["display_name"],
        "kind": client["kind"],
        "detected": detected,
        "detection": {
            "commands": commands,
            "apps": apps,
            "extensions": extensions,
            "registry": registry,
        },
        "config_candidates": configs,
        "format_sample_check": format_result,
        "install_check": {
            "status": "deferred",
            "reason": "no_install_in_metadata_slice",
        },
        "version_check": {
            "status": "deferred",
            "reason": "no_client_execution_in_metadata_slice",
        },
        "reload_expectation": {
            "status": "not_verified",
            "text": (client.get("reload_expectation") or {}).get("text", ""),
            "source": (client.get("reload_expectation") or {}).get("source", ""),
        },
        "manual_verification": build_manual_verification(ctx, client, observations),
        "interactive_gaps": client.get("interactive_gaps", []),
    }


def collect(
    ctx: RunContext,
    manifest: dict[str, Any],
    manifest_label: str,
    manual_observations: dict[tuple[str, str, str], dict[str, Any]] | None = None,
    ignored_observation_entries: int = 0,
) -> dict[str, Any]:
    clients = manifest["clients"]
    observations = []
    for client in clients:
        format_config = client.get("format") or {}
        parser = format_config.get("parser")
        sample = format_config.get("sample")
        format_result = None
        if parser and sample:
            format_result = parse_format_sample(SCRIPT_DIR / sample, parser)
            format_result["parser"] = parser
            format_result["sample"] = sample
            format_result["synthetic"] = True
            format_result["note"] = format_config.get("note", "")
        observations.append(
            observe_client(ctx, client, format_result, manual_observations)
        )

    present = [item for item in observations if item["detected"] == "present"]
    absent = [item for item in observations if item["detected"] == "absent"]
    unknown = [item for item in observations if item["detected"] == "unknown"]
    configs_existing = [
        config
        for item in observations
        for config in item["config_candidates"]
        if config["exists"]
    ]
    format_ok = [
        item
        for item in observations
        if item.get("format_sample_check")
        and item["format_sample_check"]["status"] == "ok"
    ]
    format_skipped = [
        item
        for item in observations
        if item.get("format_sample_check")
        and item["format_sample_check"]["status"] == "skipped"
    ]
    format_invalid = [
        item
        for item in observations
        if item.get("format_sample_check")
        and item["format_sample_check"]["status"] == "invalid"
    ]

    manual_rows = [
        row for item in observations for row in item["manual_verification"]["rows"]
    ]
    manual_total = sum(len(row["items"]) for row in manual_rows)
    manual_reported = sum(
        1
        for row in manual_rows
        for entry in row["items"].values()
        if entry["status"] == "reported"
    )
    pending_by_reason: dict[str, int] = {}
    for row in manual_rows:
        for entry in row["items"].values():
            if entry["status"] != "pending_manual":
                continue
            reason = entry["reason"]
            pending_by_reason[reason] = pending_by_reason.get(reason, 0) + 1

    return {
        "schema_version": 2,
        "slice": 2,
        "mode": "metadata_fixture_only",
        "generated_at_utc": utc_now(),
        "runner": {
            "image": ctx.image,
            "platform": ctx.platform,
            "fixture_mode": ctx.fixture_mode,
            "in_github_actions": ctx.in_ci,
        },
        "safety": {
            "client_binaries_executed": False,
            "client_versions_read": False,
            "client_config_contents_read": False,
            "client_config_written": False,
            "desktop_gui_launched": False,
            "login_or_credentials_used": False,
            "client_api_traffic_sent": False,
            "package_installed": False,
            "wsl_distribution_touched": False,
            "wsl2_verified": False,
        },
        "summary": {
            "clients_total": len(observations),
            "clients_present": len(present),
            "clients_absent": len(absent),
            "clients_unknown": len(unknown),
            "config_candidates_existing": len(configs_existing),
            "format_samples_ok": len(format_ok),
            "format_samples_skipped": len(format_skipped),
            "format_samples_invalid": len(format_invalid),
            "install_checks_deferred": len(observations),
            "version_checks_deferred": len(observations),
            "manual_checks_total": manual_total,
            "manual_checks_reported": manual_reported,
            "manual_checks_pending": manual_total - manual_reported,
            "manual_clients_pending": sum(
                1
                for item in observations
                if item["manual_verification"]["status"] != "reported"
            ),
        },
        "manual_verification": {
            "pack_provided": manual_observations is not None,
            "entries_used": len(manual_observations or {}),
            "entries_ignored_other_platform": ignored_observation_entries,
            "checks_total": manual_total,
            "checks_reported": manual_reported,
            "checks_pending": manual_total - manual_reported,
            "pending_by_reason": dict(sorted(pending_by_reason.items())),
        },
        "manifest": {
            "path": manifest_label,
            "sha256": manifest.get("manifest_sha256", ""),
        },
        "clients": observations,
        "wsl": probe_wsl(ctx) if ctx.probe_wsl or ctx.platform != "windows" else {
            "status": "not_requested",
            "distro_count": None,
            "provisioned": "unknown",
        },
        "not_proven": [
            "That a PATH command, app, extension, or registry entry belongs to a usable client; presence is not a runtime check.",
            "That a client is installed, was installed, or supports the official install path; installs are deferred.",
            "That a client runs, reports a version, or accepts the Alloto gateway; execution is deferred.",
            "That a configuration candidate is the path a real client uses; only lstat metadata exists.",
            "That any real client config has the synthetic format shown here.",
            "That switching accounts preserves sessions, that signed thinking is accepted, or that keychain access is non-interactive.",
            "That WSL2 is present or usable; WSL is a failed-safe list/count only and is never started.",
            "That an item in the manual matrix is a machine observation; a reported value is a human manual report tied to a fixed evidence id, not something this workflow verified.",
            "That the evidence ids correspond to redacted artifacts; no attachment is read or uploaded, and redaction is only a human attestation, not something the schema can guarantee.",
            "That a real absolute client path, version, or session result is contained in this artifact; the matrix records declared templates and match booleans. Raw paths and any redacted artifacts belong to the outer report, outside this workflow.",
        ],
    }


def _config_cell(configs: list[dict[str, Any]]) -> str:
    present = [config for config in configs if config["exists"]]
    if not present:
        return f"none of {len(configs)} canonical candidates exists (lstat only)"
    cells = []
    for config in present:
        size = f", {config.get('size_bytes', 0)} B" if config["kind"] == "file" else ""
        cells.append(f"`{config['declared']}` ({config['kind']}{size})")
    return "<br>".join(cells)


def _detection_details(client: dict[str, Any]) -> list[str]:
    fields = client["detection"]
    details: list[str] = []
    for item in fields["commands"]:
        details.append(f"PATH `{item['command']}`: {'present' if item['present'] else 'absent'}")
    for key in ("apps", "extensions"):
        for item in fields[key]:
            details.append(
                f"`{item['declared']}`: {'present' if item['present'] else 'absent'}"
            )
    registry = fields["registry"]
    if registry["applicable"]:
        scopes = ",".join(registry["scopes"]) or "none"
        details.append(
            f"registry: checked={str(registry['checked']).lower()}, "
            f"match={str(registry['match']).lower()}, "
            f"match_count={registry['match_count']}, scopes={scopes}"
        )
    return details


def _manual_item_cell(item: dict[str, Any]) -> str:
    if item["status"] != "reported":
        return f"待核对 (`{item['reason']}`)"
    if "value" in item:
        value = f"`{item['value']}`"
    elif "declared" in item:
        value = (
            f"`{item['declared']}` match={str(item['matches_declared']).lower()}"
        )
    elif "read" in item:
        value = "已读取" if item["read"] else "未读取"
    elif "needed" in item:
        value = f"需要重启（`{item['mode']}`）" if item["needed"] else "无需重启"
    elif "visible_after_switch_back" in item:
        value = "可见" if item["visible_after_switch_back"] else "不可见"
    else:
        return "人工报告（无字段）"
    evidence = item.get("evidence")
    if evidence:
        return f"{value}（人工报告，证据 `{evidence}`）"
    return f"{value}（人工报告）"


def _manual_row_reasons(row: dict[str, Any]) -> str:
    reasons = sorted(
        {
            item["reason"]
            for item in row["items"].values()
            if item["status"] == "pending_manual"
        }
    )
    return ", ".join(f"`{reason}`" for reason in reasons) or "—"


def render_markdown(doc: dict[str, Any]) -> str:
    runner = doc["runner"]
    summary = doc["summary"]
    lines: list[str] = []
    lines.append("# Alloto 客户端逐家核对：元数据/夹具 + 人工核对矩阵（第 2 段）")
    lines.append("")
    lines.append(
        "本报告由 `scripts/client-verification/verify.py` 生成，只记录本次的"
        "安装痕迹元数据、配置候选的 `lstat` 元数据、仓库内合成格式样本，以及"
        "按客户端/系统/作用域展开的人工核对清单。"
        "它不执行客户端、不读客户端配置内容、不安装、不登录、不发客户端 API 流量。"
    )
    lines.append("")
    lines.append(f"- 生成时间（UTC）：`{doc['generated_at_utc']}`")
    lines.append(f"- 托管镜像：`{runner['image']}`")
    lines.append(
        f"- 平台：`{runner['platform']}`；fixture 模式：`{str(runner['fixture_mode']).lower()}`；"
        f"GitHub Actions：`{str(runner['in_github_actions']).lower()}`"
    )
    lines.append(f"- 模式：`{doc['mode']}`")
    lines.append("")
    lines.append("## 安全边界（本次实际执行）")
    lines.append("")
    lines.append("- 没有执行任何客户端二进制，也没有执行 `--version`。")
    lines.append("- 没有安装任何包，没有访问 npm 或其他安装源。")
    lines.append("- 没有打开或读取任何客户端配置、`auth.json`、钥匙串或凭据。")
    lines.append("- 没有写客户端配置，没有启动桌面 GUI，没有点击，没有登录。")
    lines.append("- 没有向 Alloto、Anthropic、OpenAI 或任何客户端后端发送请求。")
    lines.append("- 没有创建、导入、启动或写入 WSL 发行版；WSL 只做一次固定参数的 `--list --quiet` 计数。")
    lines.append("- 输出只使用固定状态和脱敏的规范路径模板，不包含原始用户目录、主机、环境变量或 OS 错误文本。")
    lines.append("")
    lines.append("## 汇总")
    lines.append("")
    lines.append(f"- 名单：{summary['clients_total']} 家")
    lines.append(f"- 检测为 present：{summary['clients_present']} 家")
    lines.append(f"- 检测为 absent：{summary['clients_absent']} 家")
    lines.append(f"- 检测为 unknown：{summary['clients_unknown']} 家")
    lines.append(f"- 已存在的配置候选：{summary['config_candidates_existing']} 个")
    lines.append(
        f"- 合成格式样本：ok {summary['format_samples_ok']}，"
        f"skipped {summary['format_samples_skipped']}，"
        f"invalid {summary['format_samples_invalid']}"
    )
    lines.append(
        f"- 安装检查：deferred（{summary['install_checks_deferred']} 家）；"
        f"版本检查：deferred（{summary['version_checks_deferred']} 家）"
    )
    lines.append(
        f"- 人工核对项：共 {summary['manual_checks_total']} 项，"
        f"已有人工报告 {summary['manual_checks_reported']} 项，"
        f"待人工 {summary['manual_checks_pending']} 项；"
        f"待人工客户端 {summary['manual_clients_pending']} 家"
    )
    lines.append("")
    lines.append("## 逐家元数据")
    lines.append("")
    lines.append(
        "| 客户端 | 检测 | 安装检查 | 版本检查 | 配置候选（仅 lstat） | 合成格式 | 重启/重载说明（未核对） |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for client in doc["clients"]:
        format_check = client.get("format_sample_check")
        if format_check:
            format_text = format_check["status"]
            if format_check.get("reason"):
                format_text += f" ({format_check['reason']})"
        else:
            format_text = "not defined"
        lines.append(
            "| {name} | {detected} | {install} | {version} | {configs} | {format} | {reload} |".format(
                name=_md_cell(client["display_name"]),
                detected=client["detected"],
                install=client["install_check"]["status"],
                version=client["version_check"]["status"],
                configs=_config_cell(client["config_candidates"]),
                format=_md_cell(format_text),
                reload=_md_cell(client["reload_expectation"]["text"]),
            )
        )
    lines.append("")
    lines.append("### 检测元数据（不含原始路径）")
    lines.append("")
    any_details = False
    for client in doc["clients"]:
        details = _detection_details(client)
        if not details:
            continue
        any_details = True
        lines.append(f"- {client['display_name']}：")
        for detail in details:
            lines.append(f"  - {detail}")
    if not any_details:
        lines.append("- 没有检测项。")
    lines.append("")
    lines.append("### 合成格式样本")
    lines.append("")
    lines.append("这些样本在仓库里，是本任务自己写的，不是任何客户端的真实配置；只证明脚本能解析对应语法。")
    lines.append("")
    count = 0
    for client in doc["clients"]:
        check = client.get("format_sample_check")
        if not check:
            continue
        count += 1
        lines.append(
            f"- {client['display_name']}：`{check['status']}` "
            f"（{check['parser']}，`{check['sample']}`）"
        )
        if check.get("reason"):
            lines.append(f"  - 固定原因：`{check['reason']}`")
    if count == 0:
        lines.append("- 没有登记格式样本。")
    lines.append("")
    lines.append("## 人工核对矩阵（本次平台）")
    lines.append("")
    lines.append(
        "每个“客户端 × 系统 × 作用域”一行。`pending` 是待办清单，不是实测；"
        "只有人工 observation pack 才能把某项变成 `reported`。"
        "`reported` 是人工填写的报告，不是本工作流实测；括号里是固定的证据编号，"
        "附件本身不读取、不上传。WSL 作用域只接受 Linux 家目录模板（例如 "
        "`~/.codex/config.toml`），不接受原生 Windows `%VAR%` 模板。"
        "版本、真实路径匹配、是否读取、是否重启、切回后会话可见这五项都需要"
        "真实安装、客户端交互、登录或带 Key 的请求，本工作流不执行这些动作。"
    )
    lines.append("")
    lines.append(
        "| 客户端 | 版本 | 系统 | 作用域 | 真实路径（声明模板） | 读取配置 | 重启 | 切回后会话可见 | 状态/待办原因 |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for client in doc["clients"]:
        for row in client["manual_verification"]["rows"]:
            items = row["items"]
            lines.append(
                "| {name} | {version} | {platform} | {scope} | {path} | {read} | {restart} | {session} | {status} |".format(
                    name=_md_cell(client["display_name"]),
                    version=_md_cell(_manual_item_cell(items["version"])),
                    platform=row["platform"],
                    scope=row["scope"],
                    path=_md_cell(_manual_item_cell(items["config_path"])),
                    read=_md_cell(_manual_item_cell(items["config_read"])),
                    restart=_md_cell(_manual_item_cell(items["restart"])),
                    session=_md_cell(
                        _manual_item_cell(items["session_visibility_after_switch_back"])
                    ),
                    status=_md_cell(
                        row["status"]
                        + (
                            "；" + _manual_row_reasons(row)
                            if row["status"] != "reported"
                            else "；人工报告"
                        )
                    ),
                )
            )
    lines.append("")
    lines.append(
        "`gateway_request` 固定为待人工（`requires_paid_request`）：真实 `/v1/models` "
        "或提问需要有效 Key，可能产生用量；按计划由 D4/D7b 在模拟网关和私有测试中处理，"
        "本矩阵不代填结果。"
    )
    lines.append("")
    lines.append("### 待人工核对原因")
    lines.append("")
    grouped: dict[str, list[str]] = {}
    for client in doc["clients"]:
        for row in client["manual_verification"]["rows"]:
            for reason in sorted(
                {
                    item["reason"]
                    for item in row["items"].values()
                    if item["status"] == "pending_manual"
                }
            ):
                grouped.setdefault(reason, []).append(
                    f"{client['display_name']}（{row['scope']}）"
                )
    if grouped:
        for reason in sorted(grouped):
            names = "、".join(dict.fromkeys(grouped[reason]))
            lines.append(f"- `{reason}`：{names}")
    else:
        lines.append("- 没有待人工项。")
    lines.append("")
    lines.append("## WSL")
    lines.append("")
    wsl = doc["wsl"]
    lines.append(f"- 状态：`{wsl['status']}`")
    lines.append(f"- 发行版计数：`{wsl['distro_count']}`")
    lines.append(f"- provisioned：`{wsl['provisioned']}`（本段不验证 WSL2）")
    if wsl.get("reason"):
        lines.append(f"- 固定原因：`{wsl['reason']}`")
    lines.append("- 不输出发行版名称；失败或输出为空时状态为 unknown，不报告计数，也不声称已配置。")
    lines.append("")
    lines.append("## 需要登录、GUI 或人工点击的缺口")
    lines.append("")
    for client in doc["clients"]:
        gaps = client.get("interactive_gaps") or []
        if not gaps:
            continue
        lines.append(f"### {client['display_name']}")
        for gap in gaps:
            lines.append(f"- {gap}")
        lines.append("")
    lines.append("## 本次没有证明的事")
    lines.append("")
    for item in doc.get("not_proven", []):
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## 如何复现")
    lines.append("")
    lines.append("```sh")
    lines.append(
        "python3 scripts/client-verification/verify.py "
        "--out client-verification-output"
    )
    lines.append("```")
    lines.append("")
    lines.append(
        "人工核对包（可选）由人工填写后提交到仓库，再在 dispatch 时给出路径："
    )
    lines.append("")
    lines.append("```sh")
    lines.append(
        "python3 scripts/client-verification/verify.py \\\n"
        "  --out client-verification-output \\\n"
        "  --observations scripts/client-verification/observations/<pack>.json"
    )
    lines.append("```")
    lines.append("")
    lines.append(
        "该命令只能在 GitHub Actions 里直接运行；本地只能用 `--fixture-root` 和 "
        "`--allow-local-fixture` 跑合成目录。工作流是 `workflow_dispatch` 手动触发，"
        "不会在 PR、push 或 schedule 上自动运行。"
    )
    lines.append("")
    return "\n".join(lines)


def write_outputs(ctx: RunContext, doc: dict[str, Any]) -> tuple[Path, Path]:
    report = render_markdown(doc)
    markdown_path = ctx.out_dir / "report.md"
    json_path = ctx.out_dir / "observations.json"
    markdown_path.write_text(report, encoding="utf-8")
    json_path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    for path in (markdown_path, json_path):
        try:
            if not path.is_file() or path.stat().st_size <= 0:
                raise VerificationError("output_missing")
        except OSError as exc:
            raise VerificationError("output_missing") from exc
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(report)
                handle.write("\n")
        except OSError as exc:
            raise VerificationError("summary_write_failed") from exc
    return markdown_path, json_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="directory for report.md and observations.json")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument(
        "--probe-wsl",
        dest="probe_wsl",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="on Windows, run one fixed `wsl.exe --list --quiet` and count distributions",
    )
    parser.add_argument(
        "--platform",
        choices=("auto", "macos", "windows"),
        default="auto",
    )
    parser.add_argument(
        "--fixture-root",
        default=None,
        help="synthetic root for local tests; requires --allow-local-fixture when not in Actions",
    )
    parser.add_argument(
        "--allow-local-fixture",
        action="store_true",
        help="allow the local fixture-only path outside GitHub Actions",
    )
    parser.add_argument(
        "--observations",
        default=None,
        help="optional repo-relative JSON pack of human observations; validated before use",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        ctx = RunContext(args)
        manifest_path = Path(args.manifest).resolve()
        manifest = load_manifest(manifest_path)
        try:
            label = str(manifest_path.relative_to(REPO_ROOT))
        except ValueError:
            label = "custom_manifest"
        manual_observations = None
        ignored_entries = 0
        if args.observations:
            observations_path = Path(args.observations)
            if not observations_path.is_absolute():
                observations_path = REPO_ROOT / observations_path
            observations_path = observations_path.resolve()
            if not ctx.fixture_mode:
                try:
                    observations_path.relative_to(REPO_ROOT)
                except ValueError as exc:
                    raise VerificationError("observations_path_outside_repo") from exc
            if observations_path.suffix != ".json":
                raise VerificationError("observations_path_not_json")
            manual_observations, ignored_entries = load_observations(
                observations_path, manifest, ctx.platform
            )
        doc = collect(
            ctx, manifest, label, manual_observations, ignored_entries
        )
        write_outputs(ctx, doc)
    except VerificationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("error: verifier_failed", file=sys.stderr)
        return 1

    summary = doc["summary"]
    print(
        "wrote report.md and observations.json; "
        f"present {summary['clients_present']}/{summary['clients_total']}, "
        f"absent {summary['clients_absent']}, unknown {summary['clients_unknown']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())