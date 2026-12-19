#!/usr/bin/env python3
"""Read-only, hosted-runner observation for the Alloto desktop clients.

Slice 1 deliberately stops at observation:

* it may install official CLI packages into a disposable GitHub-hosted runner
  (only when ``--install-cli`` is passed by the manual workflow);
* it never logs in, sends client API traffic, opens a desktop GUI, clicks, or
  writes client configuration;
* it checks config candidates with ``lstat`` only and never opens them;
* it parses synthetic, repository-owned format samples to prove the verifier
  understands the expected file syntax.

The script refuses to run outside GitHub Actions unless it is pointed at a
synthetic fixture root with ``--allow-local-fixture``. That guard is what keeps
an accidental local invocation away from a developer's real home directory.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_MANIFEST = SCRIPT_DIR / "clients.json"
CLIENT_NAME_RE = re.compile(r'display_name:\s*"([^"]+)"')
SEMVER_RE = re.compile(r"\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?")

EXACT_IMAGES = (
    "macos-15",
    "macos-15-intel",
    "windows-2022",
    "xcode-27",
    "macos-26-intel",
    "windows-2025",
    "windows-11-arm",
)


class VerificationError(RuntimeError):
    """A verifier bug or safety violation, not a client observation."""


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def _first_line(text: str, limit: int = 300) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def _tail(text: str, limit: int = 800) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return "..." + text[-limit:]


def _safe_text(value: str | None, limit: int = 800) -> str:
    if not value:
        return ""
    return value.replace("\x00", "")[:limit]


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise VerificationError(f"cannot read manifest {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise VerificationError(f"manifest {path} is not valid JSON: {exc}") from exc

    clients = data.get("clients")
    if not isinstance(clients, list) or not clients:
        raise VerificationError("manifest has no clients array")
    expected_names = registry_names()
    actual_names = [client.get("display_name") for client in clients]
    if actual_names != expected_names:
        raise VerificationError(
            "manifest client names/order do not match crates/alloto-core/src/clients.rs: "
            f"{actual_names!r} != {expected_names!r}"
        )
    ids = [client.get("id") for client in clients]
    if len(set(ids)) != len(ids):
        raise VerificationError(f"manifest client ids are not unique: {ids!r}")
    for client in clients:
        for key in ("id", "display_name", "kind", "macos", "windows", "version"):
            if key not in client:
                raise VerificationError(f"client {client.get('id')!r} is missing {key!r}")
    data["manifest_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return data


def registry_names() -> list[str]:
    registry = REPO_ROOT / "crates" / "alloto-core" / "src" / "clients.rs"
    try:
        text = registry.read_text(encoding="utf-8")
    except OSError as exc:
        raise VerificationError(f"cannot read client registry {registry}: {exc}") from exc
    return CLIENT_NAME_RE.findall(text)


def normalize_platform(requested: str) -> str:
    if requested in ("macos", "windows"):
        return requested
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("win"):
        return "windows"
    raise VerificationError(
        "cannot infer a supported runner platform; pass --platform macos|windows "
        "(the real workflow only runs on GitHub's macOS and Windows images)"
    )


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
            raise VerificationError(
                "refusing to run outside GitHub Actions (GITHUB_ACTIONS=true and a "
                "macOS/Windows RUNNER_OS are required): this verifier may inspect "
                "client paths. Use --fixture-root <synth-dir> --allow-local-fixture "
                "for synthetic tests."
            )
        self.platform = normalize_platform(args.platform)
        self.install_cli = bool(args.install_cli) and self.in_ci and not self.fixture_mode
        self.probe_wsl = bool(args.probe_wsl) and self.platform == "windows"
        self.timeout_multiplier = max(0.1, float(args.timeout_multiplier))
        self.install_timeout = max(30, int(args.install_timeout))
        self.out_dir = Path(args.out).resolve()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        # Keep npm's prefix and cache outside the uploaded output directory.
        self.temp_dir = Path(tempfile.mkdtemp(prefix="alloto-client-verify-"))
        os.environ.setdefault("npm_config_cache", str(self.temp_dir / "npm-cache"))
        os.environ.setdefault("npm_config_update_notifier", "false")
        self.image = os.environ.get("ALLOTO_VERIFY_IMAGE") or os.environ.get("RUNNER_IMAGE") or ""
        self.home = Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or "~").expanduser()
        if self.fixture_mode:
            assert self.fixture_root is not None
            self.home = self.fixture_root / "home"
            self.home.mkdir(parents=True, exist_ok=True)
            bin_dir = self.fixture_root / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            # Keep the synthetic run away from a developer's real Homebrew or
            # npm-global tools. Only the fixture bin and the base OS paths are
            # visible; /usr/bin still supplies plutil for app-version reads.
            os.environ["PATH"] = str(bin_dir) + os.pathsep + os.defpath
            os.environ["HOME"] = str(self.home)
            os.environ["USERPROFILE"] = str(self.home)

    def expand(self, raw: str) -> Path:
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
        return max(1.0, float(seconds) * self.timeout_multiplier)

    def command_path(self, name: str) -> str | None:
        return shutil.which(name)


def _execute(
    argv: list[str], timeout: float, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "CI": "true",
            "NO_COLOR": "1",
            "TERM": "dumb",
            "DISABLE_TELEMETRY": "1",
            "DO_NOT_TRACK": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        }
    )
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def command_sandbox_env(ctx: "RunContext") -> dict[str, str]:
    """Give version probes a throwaway HOME so they cannot touch real config."""

    root = ctx.temp_dir / "command-home"
    paths = {
        "HOME": root,
        "USERPROFILE": root,
        "APPDATA": root / "AppData" / "Roaming",
        "LOCALAPPDATA": root / "AppData" / "Local",
        "XDG_CONFIG_HOME": root / ".config",
        "XDG_CACHE_HOME": root / ".cache",
        "XDG_DATA_HOME": root / ".local" / "share",
        "XDG_STATE_HOME": root / ".local" / "state",
        "CODEX_HOME": root / ".codex",
        "CLAUDE_CONFIG_DIR": root / ".claude",
        "KILO_CONFIG_DIR": root / ".config" / "kilo",
        "CODEBUDDY_CONFIG_DIR": root / ".codebuddy",
        "WORKBUDDY_CONFIG_DIR": root / ".workbuddy",
    }
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    return {key: str(value) for key, value in paths.items()}


def _command_argv(path: str, argv: Iterable[str]) -> list[str]:
    # Python can start .cmd shims on Windows, but being explicit keeps the
    # invocation predictable across hosted images, including paths with spaces.
    if os.name == "nt" and path.lower().endswith((".cmd", ".bat")):
        line = subprocess.list2cmdline([path, *[str(part) for part in argv]])
        return ["cmd.exe", "/d", "/s", "/c", line]
    return [path, *[str(part) for part in argv]]


def npm_path() -> str | None:
    return shutil.which("npm") or shutil.which("npm.cmd")


def install_npm_package(ctx: RunContext, client_id: str, package: str) -> dict[str, Any]:
    npm = npm_path()
    if npm is None:
        return {
            "status": "unavailable",
            "package": package,
            "reason": "npm was not found on PATH",
        }
    prefix = ctx.temp_dir / "npm-prefix" / client_id
    prefix.mkdir(parents=True, exist_ok=True)
    cmd = _command_argv(
        npm,
        [
            "install",
            "--global",
            "--prefix",
            str(prefix),
            "--no-fund",
            "--no-audit",
            "--loglevel=error",
            package,
        ],
    )
    try:
        completed = _execute(cmd, timeout=ctx.timeout(ctx.install_timeout))
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "package": package,
            "timeout_seconds": ctx.install_timeout,
        }
    except OSError as exc:
        return {"status": "error", "package": package, "reason": str(exc)}
    if completed.returncode == 0:
        # An isolated prefix never touches the runner's system-wide npm tree.
        # Put it first so the version probe observes the package we installed.
        prefix_bins = [prefix / "bin", prefix]
        os.environ["PATH"] = os.pathsep.join(str(path) for path in prefix_bins) + os.pathsep + os.environ.get("PATH", "")
    return {
        "status": "ok" if completed.returncode == 0 else "failed",
        "package": package,
        "isolated_prefix": str(prefix),
        "exit_code": completed.returncode,
        "detail": _tail(_safe_text(completed.stderr or completed.stdout), 800),
    }


def version_from_command(ctx: RunContext, path: str, config: dict[str, Any]) -> dict[str, Any]:
    argv = [str(part) for part in config.get("argv", ["--version"])]
    timeout = ctx.timeout(config.get("timeout_seconds", 30))
    try:
        completed = _execute(
            _command_argv(path, argv),
            timeout=timeout,
            extra_env=command_sandbox_env(ctx),
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "timeout_seconds": timeout}
    except OSError as exc:
        return {"status": "error", "reason": str(exc)}
    output = completed.stdout if completed.stdout.strip() else completed.stderr
    first_line = _first_line(output)
    return {
        "status": "ok" if completed.returncode == 0 else "nonzero",
        "exit_code": completed.returncode,
        "first_line": first_line,
        "semver": _extract_semver(first_line),
    }


def _extract_semver(text: str) -> str | None:
    match = SEMVER_RE.search(text or "")
    return match.group(0) if match else None


def app_bundle_version(ctx: RunContext, bundle: Path) -> dict[str, Any]:
    info = bundle / "Contents" / "Info.plist"
    if not info.is_file():
        return {"status": "unavailable", "reason": "Contents/Info.plist not found"}
    plutil = shutil.which("plutil")
    if plutil is None:
        return {"status": "unavailable", "reason": "plutil not found"}
    try:
        completed = _execute(
            [
                plutil,
                "-extract",
                "CFBundleShortVersionString",
                "raw",
                "-o",
                "-",
                str(info),
            ],
            timeout=ctx.timeout(20),
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"status": "error", "reason": str(exc)}
    text = (completed.stdout or "").strip()
    if completed.returncode != 0 or not text:
        return {
            "status": "unavailable",
            "reason": _first_line(completed.stderr) or "CFBundleShortVersionString missing",
        }
    return {"status": "ok", "value": text, "semver": _extract_semver(text)}


def windows_file_version(ctx: RunContext, executable: Path) -> dict[str, Any]:
    shell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or shutil.which("pwsh")
    if shell is None:
        return {"status": "unavailable", "reason": "PowerShell not found"}
    escaped = str(executable).replace("'", "''")
    script = (
        f"$v = (Get-Item -LiteralPath '{escaped}').VersionInfo; "
        "if ($v.ProductVersion) { $v.ProductVersion } else { $v.FileVersion }"
    )
    try:
        completed = _execute(
            [shell, "-NoProfile", "-NonInteractive", "-Command", script],
            timeout=ctx.timeout(20),
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"status": "error", "reason": str(exc)}
    value = (completed.stdout or "").strip()
    if completed.returncode != 0 or not value:
        return {
            "status": "unavailable",
            "reason": _first_line(completed.stderr) or "file version missing",
        }
    return {"status": "ok", "value": value, "semver": _extract_semver(value)}


def extension_version(ctx: RunContext, extension_dir: Path) -> dict[str, Any]:
    package_json = extension_dir / "package.json"
    if not package_json.is_file():
        return {"status": "unavailable", "reason": "package.json not found"}
    try:
        data = json.loads(package_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "error", "reason": str(exc)}
    value = data.get("version")
    if not isinstance(value, str) or not value:
        return {"status": "unavailable", "reason": "package.json has no version"}
    return {"status": "ok", "value": value, "semver": _extract_semver(value)}


def stat_candidate(ctx: RunContext, raw: str) -> dict[str, Any]:
    path = ctx.expand(raw)
    result: dict[str, Any] = {
        "declared": raw,
        "path": str(path),
        "exists": False,
        "content_read": False,
    }
    try:
        st = path.lstat()
    except OSError as exc:
        result["error"] = str(exc)
        return result
    result["exists"] = True
    result["kind"] = "directory" if stat.S_ISDIR(st.st_mode) else "file"
    result["size_bytes"] = st.st_size
    result["mtime_utc"] = _dt.datetime.fromtimestamp(
        st.st_mtime, tz=_dt.timezone.utc
    ).replace(microsecond=0).isoformat()
    return result


def find_extension_dirs(ctx: RunContext, patterns: Iterable[str]) -> list[Path]:
    found: list[Path] = []
    for pattern in patterns:
        expanded = str(ctx.expand(pattern))
        for match in sorted(glob.glob(expanded), reverse=True):
            candidate = Path(match)
            if candidate.is_dir():
                found.append(candidate)
    # Keep deterministic order and drop duplicates.
    unique: list[Path] = []
    seen: set[str] = set()
    for path in found:
        key = str(path)
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _expand_glob(ctx: RunContext, pattern: str) -> list[Path]:
    expanded = str(ctx.expand(pattern))
    return [Path(match) for match in sorted(glob.glob(expanded), reverse=True)]


def windows_registry_matches(ctx: RunContext, names: Iterable[str]) -> list[dict[str, str]]:
    if ctx.platform != "windows" or ctx.fixture_mode:
        return []
    wanted = [name.lower() for name in names if name]
    if not wanted:
        return []
    try:
        import winreg  # type: ignore[attr-defined]
    except ImportError:
        return []
    roots = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    matches: list[dict[str, str]] = []
    for root, key_path in roots:
        try:
            with winreg.OpenKey(root, key_path) as key:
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
                        matches.append(
                            {
                                "display_name": display_name,
                                "key": f"{key_path}\\{subkey_name}",
                            }
                        )
        except OSError:
            continue
    return matches


def _decode_wsl_output(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:40]:
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def probe_wsl(ctx: RunContext) -> dict[str, Any]:
    if ctx.platform != "windows":
        return {"status": "not_applicable", "reason": "not a Windows runner"}
    if ctx.fixture_mode:
        return {"status": "skipped", "reason": "fixture mode does not touch WSL"}
    wsl = shutil.which("wsl.exe")
    if wsl is None:
        return {"status": "unavailable", "reason": "wsl.exe not found"}
    result: dict[str, Any] = {
        "status": "ok",
        "distros": [],
        "provisioned": False,
        "created_or_started": False,
        "note": (
            "List only. This slice never creates, imports, starts, or writes "
            "inside a WSL distribution."
        ),
    }
    try:
        completed = subprocess.run(
            [wsl, "--list", "--quiet"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=ctx.timeout(20),
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        result["status"] = "error"
        result["reason"] = str(exc)
        return result
    text = _decode_wsl_output(completed.stdout)
    distros = []
    for line in text.replace("\r", "\n").splitlines():
        line = line.strip().strip("\ufeff")
        if line and line.lower() not in {"windows subsystem for linux distributions:", ""}:
            distros.append(line)
    result["distros"] = distros
    result["provisioned"] = bool(distros)
    if completed.returncode != 0:
        result["status"] = "error"
        result["exit_code"] = completed.returncode
        result["reason"] = _first_line(_decode_wsl_output(completed.stderr))
    return result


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
    # Remove trailing commas outside strings.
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
    except OSError as exc:
        return {"status": "error", "reason": str(exc)}
    try:
        if parser == "json":
            json.loads(text)
        elif parser == "jsonc":
            json.loads(strip_jsonc(text))
        elif parser == "toml":
            try:
                import tomllib
            except ImportError:
                return {"status": "skipped", "reason": "tomllib is unavailable"}
            tomllib.loads(text)
        elif parser == "yaml":
            try:
                import yaml  # type: ignore[import-not-found]
            except ImportError:
                return {"status": "skipped", "reason": "PyYAML is unavailable"}
            yaml.safe_load(text)
        else:
            return {"status": "skipped", "reason": f"unsupported parser {parser!r}"}
    except Exception as exc:  # noqa: BLE001 - format failures are observations
        return {"status": "error", "reason": f"{type(exc).__name__}: {exc}"}
    return {"status": "ok"}


def observe_client(
    ctx: RunContext,
    client: dict[str, Any],
    install_result: dict[str, Any] | None,
    format_result: dict[str, Any] | None,
) -> dict[str, Any]:
    platform_section = client[ctx.platform]
    evidence: list[str] = []
    commands: list[dict[str, Any]] = []
    apps: list[dict[str, Any]] = []
    extension_paths: list[Path] = []

    for name in platform_section.get("commands", []):
        found = ctx.command_path(name)
        if found:
            evidence.append(f"command:{found}")
            commands.append({"name": name, "path": found})

    for raw in platform_section.get("app_bundles", []) if ctx.platform == "macos" else []:
        path = ctx.expand(raw)
        if path.exists():
            evidence.append(f"app:{path}")
            apps.append({"path": str(path)})
    for raw in platform_section.get("app_globs", []) if ctx.platform == "windows" else []:
        for path in _expand_glob(ctx, raw):
            if path.is_file():
                evidence.append(f"app:{path}")
                apps.append({"path": str(path)})
                break

    extension_paths = find_extension_dirs(ctx, platform_section.get("extension_globs", []))
    for path in extension_paths:
        evidence.append(f"extension:{path}")

    registry_matches = windows_registry_matches(
        ctx, platform_section.get("registry_names", [])
    )
    for match in registry_matches:
        evidence.append(f"registry:{match['display_name']}")

    version: dict[str, Any]
    version_config = client.get("version", {})
    version_from = version_config.get("from", "command")
    if version_from == "command" and commands:
        version = version_from_command(ctx, commands[0]["path"], version_config)
        version["source"] = "command"
        version["command"] = commands[0]["path"]
    elif version_from == "app_bundle" and apps:
        if ctx.platform == "macos":
            version = app_bundle_version(ctx, Path(apps[0]["path"]))
        else:
            version = windows_file_version(ctx, Path(apps[0]["path"]))
        version["source"] = "app_bundle"
        version["path"] = apps[0]["path"]
    elif version_from == "extension_package_json" and extension_paths:
        version = extension_version(ctx, extension_paths[0])
        version["source"] = "extension_package_json"
        version["path"] = str(extension_paths[0])
    else:
        version = {
            "status": "not_read",
            "reason": "client was not detected; no version command could run",
        }

    configs = [stat_candidate(ctx, raw) for raw in platform_section.get("config_candidates", [])]
    detected = bool(evidence)
    return {
        "id": client["id"],
        "display_name": client["display_name"],
        "kind": client["kind"],
        "detected": detected,
        "evidence": evidence,
        "version": version,
        "config_candidates": configs,
        "format_sample_check": format_result,
        "reload_expectation": client.get("reload_expectation", {}),
        "interactive_gaps": client.get("interactive_gaps", []),
        "install": install_result
        or {
            "status": "not_attempted"
            if client.get("install", {}).get("manager") != "npm"
            else "skipped",
            "reason": client.get("install", {}).get("reason", "install was not requested"),
        },
    }


def collect(ctx: RunContext, manifest: dict[str, Any]) -> dict[str, Any]:
    clients = manifest["clients"]
    install_results: dict[str, dict[str, Any]] = {}
    if ctx.install_cli:
        for client in clients:
            install = client.get("install", {})
            if install.get("manager") != "npm":
                continue
            install_results[client["id"]] = install_npm_package(
                ctx, client["id"], install["package"]
            )

    observations = []
    for client in clients:
        format_sample = client.get("format") or {}
        parser = format_sample.get("parser")
        sample_path = None
        format_result: dict[str, Any] | None = None
        if parser and format_sample.get("sample"):
            sample_path = SCRIPT_DIR / format_sample["sample"]
            format_result = parse_format_sample(sample_path, parser)
            format_result["parser"] = parser
            format_result["sample"] = format_sample["sample"]
            format_result["synthetic"] = True
            format_result["note"] = format_sample.get("note", "")
        observations.append(
            observe_client(ctx, client, install_results.get(client["id"]), format_result)
        )

    detected = [item for item in observations if item["detected"]]
    existing_configs = [
        config
        for item in observations
        for config in item["config_candidates"]
        if config.get("exists")
    ]
    format_ok = [
        item
        for item in observations
        if item.get("format_sample_check")
        and item["format_sample_check"].get("status") == "ok"
    ]
    format_skipped = [
        item
        for item in observations
        if item.get("format_sample_check")
        and item["format_sample_check"].get("status") == "skipped"
    ]

    return {
        "schema_version": 1,
        "slice": 1,
        "generated_at_utc": utc_now(),
        "runner": {
            "image": ctx.image,
            "os": platform.platform(),
            "machine": platform.machine(),
            "runner_arch": os.environ.get("RUNNER_ARCH", ""),
            "python": platform.python_version(),
            "in_github_actions": ctx.in_ci,
            "fixture_mode": ctx.fixture_mode,
            "platform_key": ctx.platform,
            "github_run_id": os.environ.get("GITHUB_RUN_ID", ""),
            "github_sha": os.environ.get("GITHUB_SHA", ""),
            "github_ref": os.environ.get("GITHUB_REF", ""),
            "event_name": os.environ.get("GITHUB_EVENT_NAME", ""),
        },
        "safety": {
            "config_contents_read": False,
            "client_config_written": False,
            "desktop_gui_launched": False,
            "login_or_credentials_used": False,
            "client_api_traffic_sent": False,
            "install_scope": "disposable hosted runner only"
            if ctx.install_cli
            else "no install requested",
            "wsl_touched": False,
        },
        "summary": {
            "clients_total": len(observations),
            "clients_detected": len(detected),
            "config_candidates_existing": len(existing_configs),
            "format_samples_ok": len(format_ok),
            "format_samples_skipped": len(format_skipped),
            "install_attempted": len(install_results),
            "install_failed": sum(
                1
                for result in install_results.values()
                if result.get("status") not in {"ok"}
            ),
        },
        "manifest": {
            "path": manifest.get("_source_path", ""),
            "sha256": manifest.get("manifest_sha256", ""),
            "purpose": manifest.get("purpose", ""),
        },
        "clients": observations,
        "wsl": probe_wsl(ctx) if ctx.probe_wsl else {"status": "not_requested"},
        "not_proven": [
            "That a config candidate is the path a real client actually uses; existence is not usage.",
            "That any client accepts the Alloto gateway, model list, API key, or request shape.",
            "That switching accounts preserves old conversations or that signed thinking is accepted.",
            "That a desktop app reloads, restarts, or requests /v1/models as expected.",
            "That WSL2 contains any distribution or client; this slice only lists distributions.",
        ],
    }


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _config_cell(configs: list[dict[str, Any]]) -> str:
    present = [config for config in configs if config.get("exists")]
    if not present:
        return f"none of {len(configs)} candidates exists (stat only)"
    cells = []
    for config in present:
        cells.append(
            f"`{config['path']}` ({config.get('kind', 'present')}, "
            f"{config.get('size_bytes', 0)} B, content not read)"
        )
    return "<br>".join(cells)


def _version_cell(version: dict[str, Any]) -> str:
    if version.get("status") == "ok":
        value = version.get("value") or version.get("first_line") or ""
        semver = version.get("semver")
        if semver and semver not in value:
            value = f"{value} (semver {semver})"
        return f"`{_md_cell(value)}`"
    status = version.get("status", "unknown")
    reason = version.get("reason") or version.get("first_line") or ""
    return f"{status}" + (f": {_md_cell(reason)}" if reason else "")


def _format_cell(format_check: dict[str, Any] | None) -> str:
    if not format_check:
        return "not defined (no plain-file contract asserted)"
    status = format_check.get("status", "unknown")
    parser = format_check.get("parser", "")
    if status == "ok":
        return f"`ok` synthetic {parser} sample"
    reason = format_check.get("reason", "")
    return f"`{status}` ({parser})" + (f": {_md_cell(reason)}" if reason else "")


def render_markdown(doc: dict[str, Any]) -> str:
    runner = doc["runner"]
    summary = doc["summary"]
    lines: list[str] = []
    lines.append("# Alloto 客户端逐家核对：托管 runner 只读观察")
    lines.append("")
    lines.append(
        "本报告由 `scripts/client-verification/verify.py` 生成。"
        "它只记录本次实际观察到的内容；清单里的路径和“重启/重新加载”说明是起点，不是核对结论。"
    )
    lines.append("")
    lines.append(f"- 生成时间（UTC）：`{doc['generated_at_utc']}`")
    lines.append(
        f"- Runner：`{runner.get('os', '')}` / `{runner.get('runner_arch') or runner.get('machine', '')}` / "
        f"Python `{runner.get('python', '')}`"
    )
    lines.append(f"- 镜像：`{runner.get('image') or '<not set>'}`")
    lines.append(
        f"- GitHub Actions：`{runner.get('in_github_actions')}`；"
        f"fixture 模式：`{runner.get('fixture_mode')}`；"
        f"事件：`{runner.get('event_name') or '<not set>'}`"
    )
    lines.append(f"- 工作流 SHA：`{runner.get('github_sha') or '<not set>'}`")
    lines.append("")
    lines.append("## 安全边界（本次实际执行）")
    lines.append("")
    lines.append("- 没有读取任何客户端配置文件的内容；只做存在性和 `stat` 检查。")
    lines.append("- 没有写入客户端配置，没有启动桌面 GUI，没有点击，没有登录。")
    lines.append("- 版本探测使用临时 HOME/XDG/CODEX_HOME 等沙箱，不会写真实配置目录。")
    lines.append("- 没有向 Alloto、Anthropic、OpenAI 或任何客户端后端发送客户端 API 请求。")
    if doc["safety"]["install_scope"].startswith("disposable"):
        lines.append("- 启用安装时会访问 npm registry 下载官方 CLI 包；这不是客户端 API 流量。")
    lines.append("- 没有进入或修改 WSL 发行版。")
    if doc["safety"]["install_scope"].startswith("disposable"):
        lines.append("- 只在一次性托管 runner 内用 npm 安装官方 CLI 包；安装结果见下表。")
    else:
        lines.append("- 本次没有安装任何客户端。")
    lines.append("")
    lines.append("## 汇总")
    lines.append("")
    lines.append(f"- 名单：{summary['clients_total']} 家")
    lines.append(f"- 已检测到：{summary['clients_detected']} 家")
    lines.append(f"- 已存在的配置候选：{summary['config_candidates_existing']} 个")
    lines.append(
        f"- 合成格式样本通过：{summary['format_samples_ok']} 个；"
        f"跳过：{summary['format_samples_skipped']} 个"
    )
    lines.append(
        f"- 安装尝试：{summary['install_attempted']} 个；"
        f"非成功：{summary['install_failed']} 个"
    )
    lines.append("")
    lines.append("## 逐家观察")
    lines.append("")
    lines.append(
        "| 客户端 | 检测到 | 版本 | 配置候选（仅 stat） | 合成格式样本 | 重启/重载说明（未核对） |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for client in doc["clients"]:
        install = client.get("install", {})
        install_text = ""
        if install.get("status") == "ok":
            install_text = "installed via npm; "
        elif install.get("status") in {"failed", "timeout", "error", "unavailable"}:
            install_text = f"install {install.get('status')}; "
        detected = "yes" if client["detected"] else "no"
        reload_text = client.get("reload_expectation", {}).get("text", "")
        lines.append(
            "| {name} | {detected} {install} | {version} | {configs} | {format} | {reload} |".format(
                name=_md_cell(client["display_name"]),
                detected=detected,
                install=_md_cell(install_text),
                version=_version_cell(client.get("version", {})),
                configs=_config_cell(client.get("config_candidates", [])),
                format=_format_cell(client.get("format_sample_check")),
                reload=_md_cell(reload_text),
            )
        )
    lines.append("")
    lines.append("### 检测证据")
    lines.append("")
    any_evidence = False
    for client in doc["clients"]:
        if client["evidence"]:
            any_evidence = True
            lines.append(f"- {client['display_name']}：")
            for item in client["evidence"]:
                lines.append(f"  - `{item}`")
    if not any_evidence:
        lines.append("- 十三家都没有检测到安装痕迹；这是干净 runner 的预期结果，不代表真机上没有安装。")
    lines.append("")
    lines.append("### 安装结果")
    lines.append("")
    install_lines = 0
    for client in doc["clients"]:
        install = client.get("install", {})
        if install.get("status") in {"not_attempted", "skipped"}:
            continue
        install_lines += 1
        lines.append(
            f"- {client['display_name']}：`{install.get('status')}` "
            f"package=`{install.get('package', '')}`"
            + (f" exit={install.get('exit_code')}" if "exit_code" in install else "")
        )
        if install.get("detail"):
            lines.append(f"  - 输出尾部：`{_md_cell(install['detail'])}`")
    if install_lines == 0:
        lines.append("- 本次没有安装动作。")
    lines.append("")
    lines.append("### 合成格式样本")
    lines.append("")
    lines.append("这些样本在仓库里，是本任务自己写的，不是任何客户端的真实配置；只证明脚本能解析对应语法。")
    lines.append("")
    format_count = 0
    for client in doc["clients"]:
        check = client.get("format_sample_check")
        if not check:
            continue
        format_count += 1
        lines.append(
            f"- {client['display_name']}：`{check.get('status')}` "
            f"（{check.get('parser')}，`{check.get('sample')}`）"
        )
        if check.get("reason"):
            lines.append(f"  - 原因：`{_md_cell(check['reason'])}`")
    if format_count == 0:
        lines.append("- 没有登记格式样本。")
    lines.append("")
    lines.append("## WSL2")
    lines.append("")
    wsl = doc.get("wsl", {})
    lines.append(f"- 状态：`{wsl.get('status')}`")
    if "distros" in wsl:
        lines.append(f"- 发行版：`{wsl.get('distros')}`")
        lines.append(f"- 已配置发行版：`{wsl.get('provisioned')}`")
    if wsl.get("reason"):
        lines.append(f"- 原因/说明：{_md_cell(wsl['reason'])}")
    if wsl.get("note"):
        lines.append(f"- 边界：{_md_cell(wsl['note'])}")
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
    lines.append("python3 scripts/client-verification/verify.py --out client-verification-output")
    lines.append("```")
    lines.append("")
    lines.append(
        "该命令只能在 GitHub Actions 里直接运行；本地只能用 `--fixture-root` 和 "
        "`--allow-local-fixture` 跑合成目录。工作流是 `workflow_dispatch` 手动触发，"
        "不会在 PR 或 push 上自动运行。"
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
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(report)
            handle.write("\n")
    return markdown_path, json_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="directory for report.md and observations.json")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument(
        "--install-cli",
        dest="install_cli",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="install official npm CLI packages into the disposable runner",
    )
    parser.add_argument(
        "--probe-wsl",
        dest="probe_wsl",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="on Windows, list WSL distributions (never creates or starts one)",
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
        "--timeout-multiplier",
        type=float,
        default=1.0,
        help="multiply command timeouts (for slow local fixtures only)",
    )
    parser.add_argument(
        "--install-timeout",
        type=int,
        default=420,
        help="per-package npm install timeout in seconds",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        ctx = RunContext(args)
        manifest_path = Path(args.manifest).resolve()
        manifest = load_manifest(manifest_path)
        manifest["_source_path"] = str(manifest_path)
        doc = collect(ctx, manifest)
        markdown_path, json_path = write_outputs(ctx, doc)
    except VerificationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - fail clearly, never silently
        print(f"error: verifier failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    summary = doc["summary"]
    print(f"wrote {markdown_path}")
    print(f"wrote {json_path}")
    print(
        f"detected {summary['clients_detected']}/{summary['clients_total']} clients; "
        f"existing config candidates {summary['config_candidates_existing']}; "
        f"format samples ok {summary['format_samples_ok']}; "
        f"install failures {summary['install_failed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())