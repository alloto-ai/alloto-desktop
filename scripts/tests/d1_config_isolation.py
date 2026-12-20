#!/usr/bin/env python3
"""Run config-writing tests behind a fail-closed OS isolation proof.

Client setup tests (D1) write configuration files. On a developer machine those
paths belong to the real user, so redirecting HOME-like environment variables is
not enough: a client can read another variable, use an absolute path, or ignore
the environment entirely.

This wrapper therefore:

1. derives the real config roots from the *original* environment (HOME,
   USERPROFILE, APPDATA, LOCALAPPDATA, PROGRAMDATA, OneDrive, the XDG set and,
   on Windows, the shell Known Folders),
2. starts an OS sandbox that denies writes under every one of those roots,
3. proves the denial with exclusive sentinel writes (and proves a control write
   inside the disposable sandbox does succeed),
4. runs the requested command with every home/config variable redirected into
   that disposable sandbox, and
5. snapshots metadata of the real roots before and after and fails if anything
   changed, even when the command failed.

macOS seatbelt is the proven backend. Linux and Windows have no proven backend
here, so they refuse to run a command (exit 2) instead of silently pretending
that environment variables are isolation. No test is ever run against a real
user config path by this suite; the tests use fake home trees.

Usage:

    python3 scripts/tests/d1_config_isolation.py -- <command> [args...]
    python3 scripts/tests/d1_config_isolation.py --check-only
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

EXIT_ISOLATION_UNAVAILABLE = 2
EXIT_GUARD_FAILED = 3

ISOLATED_KEYS = (
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "HERMES_HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
)

SANDBOX_SUBDIRS = {
    "HOME": "home",
    "USERPROFILE": "home",
    "APPDATA": "appdata",
    "LOCALAPPDATA": "localappdata",
    "XDG_CONFIG_HOME": "xdg/config",
    "XDG_DATA_HOME": "xdg/data",
    "XDG_STATE_HOME": "xdg/state",
    "XDG_CACHE_HOME": "xdg/cache",
    "CODEX_HOME": "home/.codex",
    "CLAUDE_CONFIG_DIR": "home/.claude",
    "HERMES_HOME": "home/.hermes",
    "TMPDIR": "tmp",
    "TEMP": "tmp",
    "TMP": "tmp",
}

# Read-only uses only: these resolve the real shell Known Folders on Windows.
WINDOWS_KNOWN_FOLDERS = {
    "Profile": "5E6C858F-0E22-4760-9AFE-EA3317B67173",
    "RoamingAppData": "3EB685DB-65F9-4CF6-A03A-E3EF65729F3D",
    "LocalAppData": "F1B32785-6FBA-4FCF-9D55-7B8E7F157091",
    "ProgramData": "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97",
    "OneDrive": "A52BBA46-E9E1-435F-B3D9-28DAA648C0F6",
}

POSIX_DOT_DIRS = (
    ".claude",
    ".claude.json",
    ".codex",
    ".openclaw",
    ".hermes",
    ".codebuddy",
    ".workbuddy",
    ".workbuddy-ai",
    ".cursor",
    ".vscode",
    ".kilo",
)

POSIX_APP_SUPPORT_DIRS = (
    "Claude",
    "Claude-3p",
    "Code",
    "Cursor",
    "Cherry Studio",
    "opencode",
    "Kilo Code",
)

WINDOWS_CLIENT_DIRS = (
    "Claude",
    "Claude-3p",
    "Code",
    "Cursor",
    "CherryStudio",
    "Cherry Studio",
    "opencode",
    "kilo",
    "Kilo Code",
    "Roo Code",
    "CodeBuddy",
    "WorkBuddy",
    "WorkBuddy-AI",
    "hermes",
)


class IsolationUnavailable(RuntimeError):
    """No OS-enforced backend is available on this platform."""


def _resolved(path: str | Path) -> Path:
    return Path(os.path.realpath(os.path.abspath(str(path))))


def _dedupe(paths: list[Path]) -> list[Path]:
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in paths:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def _is_windows(platform: str) -> bool:
    return platform in ("nt", "win32")


def _windows_known_folders() -> list[Path]:
    """Return real shell Known Folders. Only callable on Windows."""
    if os.name != "nt":  # pragma: no cover - exercised on Windows CI only
        return []
    folders: list[Path] = []
    for guid in WINDOWS_KNOWN_FOLDERS.values():
        try:  # pragma: no cover - requires Windows
            raw = uuid.UUID(guid).bytes_le
            guid_ref = ctypes.create_string_buffer(raw, len(raw))
            buffer = ctypes.c_wchar_p()
            result = ctypes.windll.shell32.SHGetKnownFolderPath(
                ctypes.byref(guid_ref), 0, None, ctypes.byref(buffer)
            )
            if result == 0 and buffer.value:
                folders.append(_resolved(buffer.value))
            ctypes.windll.ole32.CoTaskMemFree(ctypes.cast(buffer, ctypes.c_void_p))
        except (OSError, ValueError):  # pragma: no cover - requires Windows
            continue
    return folders


def real_roots(env: dict[str, str], platform: str) -> list[Path]:
    """The real, pre-isolation config roots. Metadata only, never contents."""
    if _is_windows(platform):
        keys = (
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "OneDrive",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        )
    else:
        keys = (
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
        )
    roots = [_resolved(env[key]) for key in keys if env.get(key)]
    if _is_windows(platform):
        roots.extend(_windows_known_folders())
    return _dedupe(roots)


def config_candidates(roots: list[Path], env: dict[str, str], platform: str) -> list[Path]:
    """Every client config path the guard protects, whether or not it exists."""
    if not roots:
        return []
    home = roots[0]
    candidates: list[Path] = [home / name for name in POSIX_DOT_DIRS]
    if _is_windows(platform):
        appdata = _resolved(env["APPDATA"]) if env.get("APPDATA") else home / "AppData" / "Roaming"
        local = (
            _resolved(env["LOCALAPPDATA"])
            if env.get("LOCALAPPDATA")
            else home / "AppData" / "Local"
        )
        for name in WINDOWS_CLIENT_DIRS:
            candidates.append(appdata / name)
            candidates.append(local / name)
        for name in (".config", "AppData/Roaming", "AppData/Local"):
            candidates.append(home / name)
    else:
        support = home / "Library" / "Application Support"
        candidates.extend(support / name for name in POSIX_APP_SUPPORT_DIRS)
        candidates.extend(
            [
                home / ".config" / "opencode",
                home / ".config" / "kilo",
                home / ".config" / "roo",
                home / "AppData" / "Local" / "Claude",
                home / "AppData" / "Local" / "Claude-3p",
                home / "AppData" / "Local" / "hermes",
            ]
        )
    for root in roots[1:]:
        candidates.extend(root / name for name in ("opencode", "Code", "Claude"))
        candidates.extend(root / name for name in POSIX_DOT_DIRS)
        candidates.extend(root / name for name in WINDOWS_CLIENT_DIRS)
    return _dedupe([path for path in candidates])


def nearest_existing(path: Path) -> Path | None:
    """Nearest existing parent (or the path itself) for a possibly absent file."""
    current = Path(os.path.abspath(str(path)))
    while True:
        if current.exists() or current.is_symlink():
            return current
        parent = current.parent
        if parent == current:
            return None
        current = parent


def proof_targets(candidates: list[Path], roots: list[Path] | None = None) -> list[Path]:
    """Existing ancestors that the sandbox must deny. Absent roots have nothing to protect."""
    targets: list[Path] = []
    for candidate in candidates:
        target = nearest_existing(candidate)
        if target is None:
            continue
        if not target.is_dir():
            target = target.parent
        if roots is not None and not any(
            target == root or root in target.parents for root in roots
        ):
            continue
        if target not in targets:
            targets.append(target)
    return targets


def prepare_sandbox(sandbox: Path) -> None:
    for relative in set(SANDBOX_SUBDIRS.values()):
        (sandbox / relative).mkdir(parents=True, exist_ok=True)


def isolate_env(env: dict[str, str], sandbox: Path, platform: str) -> dict[str, str]:
    """Copy env and redirect every known home/config variable into sandbox."""
    del platform  # both platforms set all keys; Windows-only readers ignore XDG
    isolated = dict(env)
    for key in ISOLATED_KEYS:
        isolated[key] = str(sandbox / SANDBOX_SUBDIRS[key])
    isolated["PYTHONDONTWRITEBYTECODE"] = "1"
    return isolated


def allow_roots(sandbox: Path, env: dict[str, str], platform: str) -> list[Path]:
    """Writable roots: the sandbox and the toolchain. Never the real home."""
    del platform
    roots = [sandbox, Path(__file__).resolve().parents[2]]
    for key in ("CARGO_HOME", "RUSTUP_HOME"):
        if env.get(key):
            roots.append(_resolved(env[key]))
    return _dedupe(roots)


def _seatbelt_quote(path: str | Path) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


def seatbelt_profile(deny_roots: list[Path], allow_roots_: list[Path]) -> str:
    lines = ["(version 1)", "(allow default)", "(deny file-write*"]
    lines.extend(f'  (subpath "{_seatbelt_quote(path)}")' for path in deny_roots)
    lines.append(")")
    lines.append("(allow file-write*")
    lines.extend(f'  (subpath "{_seatbelt_quote(path)}")' for path in allow_roots_)
    lines.append(")")
    return "\n".join(lines) + "\n"


def require_backend(platform: str, which=shutil.which) -> str:
    if platform == "darwin":
        if which("sandbox-exec"):
            return "macos-seatbelt"
        raise IsolationUnavailable(
            "macOS: sandbox-exec is missing; no OS-enforced config isolation."
        )
    if _is_windows(platform):
        raise IsolationUnavailable(
            "Windows: no proven OS-enforced backend for real profile Known Folders. "
            "Run config-writing tests only in a disposable guest; environment "
            "variables alone are not isolation."
        )
    raise IsolationUnavailable(
        f"{platform}: no proven OS-enforced backend. Run config-writing tests only "
        "in a disposable guest; environment variables alone are not isolation."
    )


def snapshot(paths: list[Path]) -> list[tuple]:
    """Metadata-only snapshot; no file contents are read."""
    entries: list[tuple] = []
    for path in paths:
        if not path.exists() and not path.is_symlink():
            entries.append((str(path), "absent"))
            continue
        for current, dirs, files in os.walk(path, followlinks=False):
            current_path = Path(current)
            try:
                stat = current_path.lstat()
                entries.append(
                    (str(current_path), "dir", stat.st_size, stat.st_mtime_ns, stat.st_mode)
                )
            except OSError:
                entries.append((str(current_path), "unreadable-dir"))
            for name in files:
                item = current_path / name
                try:
                    stat = item.lstat()
                except OSError:
                    entries.append((str(item), "unreadable"))
                    continue
                entries.append(
                    (str(item), stat.st_size, stat.st_mtime_ns, stat.st_mode, item.is_symlink())
                )
            for name in dirs:
                item = current_path / name
                try:
                    stat = item.lstat()
                except OSError:
                    entries.append((str(item), "unreadable-dir"))
                    continue
                entries.append(
                    (str(item), "dir-entry", stat.st_size, stat.st_mtime_ns, stat.st_mode)
                )
        if path.is_file() or (path.is_symlink() and not path.is_dir()):
            try:
                stat = path.lstat()
                entries.append(
                    (str(path), "file", stat.st_size, stat.st_mtime_ns, stat.st_mode)
                )
            except OSError:
                entries.append((str(path), "unreadable-file"))
    return sorted(entries, key=repr)


def verify_unchanged(before: list[tuple], after: list[tuple]) -> list[str]:
    if before == after:
        return []
    changed = sorted(
        set(repr(entry) for entry in before) ^ set(repr(entry) for entry in after)
    )
    return changed[:10]


def probe_main(spec: list[str]) -> int:
    """Sentinel oracle. Runs inside the sandbox, never writes file contents."""
    results = []
    ok = True
    for item in spec:
        expectation, _, raw_path = item.partition("=")
        path = Path(raw_path)
        sentinel = path / f".alloto-isolation-probe-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        wrote = False
        error = ""
        denied = False
        try:
            fd = os.open(sentinel, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            wrote = True
        except OSError as exc:
            error = exc.strerror or type(exc).__name__
            denied = exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS)
        finally:
            if wrote:
                try:
                    sentinel.unlink()
                except OSError as exc:  # pragma: no cover - defensive
                    error = f"sentinel was written but not removed: {exc}"
                    ok = False
        expected = expectation == "allow"
        if wrote != expected:
            ok = False
        if expectation == "deny" and not denied:
            ok = False
        results.append(
            {
                "path": str(path),
                "expected": expectation,
                "wrote": wrote,
                "error": error,
            }
        )
    print(json.dumps(results))
    return 0 if ok else 1


def run_in_sandbox(
    command: list[str],
    profile: Path,
    env: dict[str, str],
    cwd: str,
    *,
    capture_output: bool = False,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sandbox-exec", "-f", str(profile), *command],
        env=env,
        cwd=cwd,
        capture_output=capture_output,
        text=capture_output,
    )


def _cleanup(sandbox: Path, keep: bool) -> None:
    if not keep:
        shutil.rmtree(sandbox, ignore_errors=True)


def main(
    argv: list[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    command_runner=None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Run config-writing tests behind a fail-closed real-path isolation proof."
    )
    parser.add_argument(
        "--sandbox", type=Path, help="use this disposable sandbox instead of a temp dir"
    )
    parser.add_argument("--keep-sandbox", action="store_true", help="keep the sandbox")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="prove isolation and postcheck without running a command",
    )
    parser.add_argument("--_probe", nargs="*", help=argparse.SUPPRESS)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="command after --")
    args = parser.parse_args(argv)

    if args._probe is not None:
        return probe_main(args._probe)

    platform = platform or sys.platform
    env = dict(os.environ if environ is None else environ)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not args.check_only and not command:
        parser.error("provide a command after -- or use --check-only")

    try:
        require_backend(platform)
    except IsolationUnavailable as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        print("BLOCKED: no command ran and no config file was touched.", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE

    roots = real_roots(env, platform)
    candidates = config_candidates(roots, env, platform)
    if not roots:
        print("BLOCKED: no real home/config roots could be derived.", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE

    sandbox = (
        args.sandbox.resolve()
        if args.sandbox
        else Path(tempfile.mkdtemp(prefix="alloto-d1-isolation-"))
    )
    if any(sandbox == root or root in sandbox.parents for root in roots):
        print(
            "FAILED: --sandbox is inside a real config root; refusing to weaken the proof.",
            file=sys.stderr,
        )
        return EXIT_GUARD_FAILED
    prepare_sandbox(sandbox)
    keep = args.keep_sandbox or args.sandbox is not None
    isolated = isolate_env(env, sandbox, platform)
    profile = sandbox / "seatbelt.sb"
    profile.write_text(
        seatbelt_profile(roots, allow_roots(sandbox, env, platform)), encoding="utf-8"
    )

    targets = proof_targets(candidates, roots)
    if not targets:
        print(
            "FAILED: no real config target could be located, so denial is unproven.",
            file=sys.stderr,
        )
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED

    before = snapshot(candidates)
    probe_spec = [f"allow={sandbox}"]
    probe_spec.extend(f"deny={target}" for target in targets)
    try:
        probe = run_in_sandbox(
            [sys.executable, str(Path(__file__).resolve()), "--_probe", *probe_spec],
            profile,
            isolated,
            str(sandbox),
            capture_output=True,
        )
    except OSError as exc:
        print(f"FAILED: could not start the OS sandbox: {exc}", file=sys.stderr)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED
    if probe.returncode != 0:
        print(
            "FAILED: OS sandbox proof failed; real config writes are not denied.",
            file=sys.stderr,
        )
        if probe.stdout:
            print(probe.stdout.rstrip(), file=sys.stderr)
        if probe.stderr:
            print(probe.stderr.rstrip(), file=sys.stderr)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED
    print(
        f"proof: {len(targets)} real config target(s) denied by {platform} sandbox; "
        "control write allowed"
    )

    try:
        if args.check_only:
            command_rc = 0
        elif command_runner is None:
            command_rc = run_in_sandbox(
                command, profile, isolated, os.getcwd()
            ).returncode
        else:
            result = command_runner(command, env=isolated, cwd=os.getcwd())
            command_rc = result if isinstance(result, int) else result.returncode
    except OSError as exc:
        print(f"FAILED: could not start the command: {exc}", file=sys.stderr)
        command_rc = 127
    finally:
        after = snapshot(candidates)
        changed = verify_unchanged(before, after)

    if changed:
        print(
            "FAILED: postcheck found real client config metadata changed.",
            file=sys.stderr,
        )
        for entry in changed:
            print(f"  {entry}", file=sys.stderr)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED
    print("postcheck: real client config metadata unchanged")

    _cleanup(sandbox, keep)
    if command_rc != 0:
        print(f"command exited with status {command_rc}", file=sys.stderr)
    return command_rc


if __name__ == "__main__":
    raise SystemExit(main())