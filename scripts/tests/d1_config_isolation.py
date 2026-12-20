#!/usr/bin/env python3
"""Run config-writing tests behind a fail-closed OS isolation proof.

Client setup tests (D1) write configuration files. Redirecting HOME-like
environment variables is not isolation: a client can read another variable, use
an absolute path, or ignore the environment entirely.

This wrapper:

1. canonicalises the real account home and every configured config root
   (CODEX_HOME, CLAUDE_CONFIG_DIR, HERMES_HOME, Claude Desktop, XDG, and the
   Windows shell Known Folders when applicable), refusing missing, relative,
   broken-symlink or ambiguous roots;
2. allocates a fresh private sandbox only after proving its canonical parent is
   outside every protected root;
3. starts a write-and-read sandbox around the disposable sandbox and makes the
   real client config candidates unreadable;
4. verifies every expected denial with non-mutating syscalls under that sandbox:
   stat/open without reading data, open for write without writing, and same-file
   link to test create policy. It never creates, removes or writes anything in a
   prospective protected tree, even if the policy is misconfigured;
5. runs the command with every home/config variable redirected into the sandbox;
6. fails closed on traversal errors and re-snapshots the exact same protected
   candidates before and after, including when the proof or the command failed.

macOS is the only proven backend. Linux and Windows refuse to run (exit 2).
No egress isolation is claimed here.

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
import stat
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

EXIT_ISOLATION_UNAVAILABLE = 2
EXIT_GUARD_FAILED = 3

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")

DENIED_ERRNOS = {errno.EACCES, errno.EPERM, errno.EROFS}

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
    "CLAUDE_DESKTOP_CONFIG_DIR",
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
    "CLAUDE_DESKTOP_CONFIG_DIR": "home/.claude-desktop",
    "TMPDIR": "tmp",
    "TEMP": "tmp",
    "TMP": "tmp",
}

CONFIG_ROOT_KEYS = (
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "HERMES_HOME",
    "CLAUDE_DESKTOP_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
)

DIRECT_CONFIG_ROOT_KEYS = {
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "HERMES_HOME",
    "CLAUDE_DESKTOP_CONFIG_DIR",
}

WINDOWS_ROOT_KEYS = ("APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "OneDrive")
WINDOWS_DIRECT_ROOT_KEYS = set(WINDOWS_ROOT_KEYS)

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
    """No proven OS-enforced backend or no unambiguous protected tree."""


class SnapshotError(RuntimeError):
    """The protected tree could not be traversed, so the postcheck is unproven."""


@dataclass(frozen=True)
class Protected:
    roots: tuple[Path, ...]
    candidates: tuple[Path, ...]


def _is_windows(platform: str) -> bool:
    return platform in ("nt", "win32")


def _canonical(path: str | Path) -> Path:
    return Path(os.path.realpath(os.path.abspath(str(path))))


def _dedupe(paths: list[Path]) -> list[Path]:
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in paths:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def _windows_known_folders() -> list[Path]:
    """Return real shell Known Folders. Only callable on Windows."""
    if os.name != "nt":  # pragma: no cover - exercised on Windows CI only
        return []
    folders: list[Path] = []
    for guid in WINDOWS_KNOWN_FOLDERS.values():
        try:  # pragma: no cover - requires Windows
            raw = uuid.UUID(guid).bytes_le
            guid_ref = ctypes.create_string_buffer(raw)
            buffer = ctypes.c_wchar_p()
            result = ctypes.windll.shell32.SHGetKnownFolderPath(
                ctypes.byref(guid_ref), 0, None, ctypes.byref(buffer)
            )
            if result == 0 and buffer.value:
                folders.append(_canonical(buffer.value))
            ctypes.windll.ole32.CoTaskMemFree(ctypes.cast(buffer, ctypes.c_void_p))
        except (OSError, ValueError):  # pragma: no cover - requires Windows
            continue
    return folders


def _account_home(env: dict[str, str], platform: str) -> Path:
    key = "USERPROFILE" if _is_windows(platform) else "HOME"
    raw = env.get(key)
    if not raw:
        raise IsolationUnavailable(
            f"{key} is missing; the account home is absent or ambiguous."
        )
    path = Path(raw)
    if not path.is_absolute():
        raise IsolationUnavailable(f"{key} is not absolute; refusing an unknown root.")
    home = _canonical(path)
    if home == Path(home.anchor):
        raise IsolationUnavailable(f"{key} resolves to the filesystem root.")
    if not home.is_dir():
        raise IsolationUnavailable(f"{key} does not resolve to an existing directory.")
    return home


def _configured_root(raw: str, key: str) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        raise IsolationUnavailable(f"{key} is not absolute; refusing an unknown root.")
    root = _canonical(path)
    if root == Path(root.anchor):
        raise IsolationUnavailable(f"{key} resolves to the filesystem root.")
    if not root.exists():
        raise IsolationUnavailable(f"{key} is set but does not exist.")
    if not root.is_dir():
        raise IsolationUnavailable(f"{key} is not a directory.")
    return root


def build_protected(env: dict[str, str], platform: str) -> Protected:
    """Canonical roots and exact credential-bearing candidates, computed once."""
    home = _account_home(env, platform)
    roots: list[Path] = [home]
    direct_roots: set[Path] = set()

    keys = list(CONFIG_ROOT_KEYS)
    if _is_windows(platform):
        keys.extend(WINDOWS_ROOT_KEYS)
        for folder in _windows_known_folders():
            if folder != home:
                roots.append(folder)
                direct_roots.add(folder)
    if _is_windows(platform):
        direct_root_keys = DIRECT_CONFIG_ROOT_KEYS | WINDOWS_DIRECT_ROOT_KEYS
    else:
        direct_root_keys = DIRECT_CONFIG_ROOT_KEYS

    for key in keys:
        raw = env.get(key)
        if not raw:
            continue
        root = _configured_root(raw, key)
        if root == home:
            continue
        roots.append(root)
        if key in direct_root_keys:
            direct_roots.add(root)

    roots = _dedupe(roots)
    candidates: list[Path] = []

    def add_candidate(raw: Path) -> None:
        if raw.is_symlink() and not raw.exists():
            raise IsolationUnavailable(f"broken symlink in protected tree: {raw}")
        candidates.append(_canonical(raw))

    for name in POSIX_DOT_DIRS:
        add_candidate(home / name)
    if _is_windows(platform):
        appdata = _canonical(env["APPDATA"]) if env.get("APPDATA") else home / "AppData" / "Roaming"
        local = (
            _canonical(env["LOCALAPPDATA"])
            if env.get("LOCALAPPDATA")
            else home / "AppData" / "Local"
        )
        for name in WINDOWS_CLIENT_DIRS:
            add_candidate(appdata / name)
            add_candidate(local / name)
        add_candidate(home / ".config")
    else:
        support = home / "Library" / "Application Support"
        for name in POSIX_APP_SUPPORT_DIRS:
            add_candidate(support / name)
        for name in ("opencode", "kilo", "roo"):
            add_candidate(home / ".config" / name)
        add_candidate(home / "AppData" / "Local" / "Claude")
        add_candidate(home / "AppData" / "Local" / "Claude-3p")
        add_candidate(home / "AppData" / "Local" / "hermes")

    for root in roots[1:]:
        if root in direct_roots:
            add_candidate(root)
        else:
            for name in POSIX_DOT_DIRS:
                add_candidate(root / name)
            for name in WINDOWS_CLIENT_DIRS:
                add_candidate(root / name)

    candidates = _dedupe(candidates)

    # A valid symlink can point outside the account home. Protect its canonical
    # target as well, or refuse it when the target is not a stable directory.
    outside = [path for path in candidates if not any(path == root or root in path.parents for root in roots)]
    for path in outside:
        if path.exists() and path.is_dir():
            roots.append(path)
    roots = _dedupe(roots)
    return Protected(tuple(roots), tuple(candidates))


CREDENTIAL_NAME_HINTS = (
    ".claude",
    ".codex",
    ".openclaw",
    ".hermes",
    ".codebuddy",
    ".workbuddy",
    ".cursor",
    ".vscode",
    ".kilo",
    "auth",
    "credential",
    "token",
    "secret",
    "keychain",
    ".env",
)


def _safe_sample(item: Path, root: Path) -> bool:
    try:
        relative = str(item.relative_to(root)).lower()
    except ValueError:
        relative = item.name.lower()
    return not any(hint in relative for hint in CREDENTIAL_NAME_HINTS)


def _sample_supports_probes(item: Path) -> bool:
    """The sample must be writable and support same-file link before we rely on EPERM."""
    try:
        fd = os.open(item, os.O_WRONLY)
    except OSError:
        return False
    os.close(fd)
    try:
        os.link(item, item)
    except OSError as exc:
        return exc.errno == errno.EEXIST
    return False


def _read_supports_probe(path: Path) -> bool:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return False
    os.close(fd)
    return True


def select_sample(root: Path, max_entries: int = 5000) -> Path:
    """Find a harmless regular file without reading contents, for non-mutating checks."""
    seen = 0
    for current, dirs, files in os.walk(root, followlinks=False, onerror=_snapshot_walk_error):
        seen += len(dirs) + len(files)
        if seen > max_entries:
            break
        for name in files:
            item = Path(current) / name
            if not _safe_sample(item, root):
                continue
            try:
                info = item.lstat()
            except OSError as exc:
                raise SnapshotError(f"cannot inspect {item}: {exc}") from exc
            if stat.S_ISREG(info.st_mode) and not item.is_symlink() and _sample_supports_probes(item):
                return item
    raise IsolationUnavailable(f"no non-credential regular file under {root} for a write proof.")


def write_proofs(protected: Protected) -> list[tuple[Path, Path]]:
    proofs: list[tuple[Path, Path]] = []
    for root in protected.roots:
        if not root.exists():
            raise IsolationUnavailable(f"protected root disappeared: {root}")
        proofs.append((root, select_sample(root)))
    for candidate in protected.candidates:
        if any(candidate == root or root in candidate.parents for root in protected.roots):
            continue
        if not candidate.exists():
            continue
        source = candidate if candidate.is_file() else select_sample(candidate)
        proofs.append((candidate, source))
    return proofs


def _seatbelt_quote(path: str | Path) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


def seatbelt_profile(
    write_deny: list[Path], read_deny: list[Path], allow: list[Path]
) -> str:
    lines = ["(version 1)", "(allow default)", "(deny file-write*"]
    lines.extend(f'  (subpath "{_seatbelt_quote(path)}")' for path in write_deny)
    lines.append(")")
    lines.append("(deny file-read*")
    lines.extend(f'  (subpath "{_seatbelt_quote(path)}")' for path in read_deny)
    lines.append(")")
    lines.append("(allow file-write*")
    lines.extend(f'  (subpath "{_seatbelt_quote(path)}")' for path in allow)
    lines.append(")")
    return "\n".join(lines) + "\n"


def require_backend(platform: str) -> str:
    if platform != "darwin":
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
    try:
        info = SANDBOX_EXEC.stat()
    except OSError as exc:
        raise IsolationUnavailable(f"trusted launcher is missing: {exc}") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise IsolationUnavailable(
            "trusted launcher is not a root-owned, non-writable regular file."
        )
    return "macos-seatbelt"


def validate_allocation_parent(parent: Path, roots: tuple[Path, ...]) -> Path:
    canonical = _canonical(parent)
    if not canonical.is_dir():
        raise IsolationUnavailable("sandbox allocation parent is not a directory.")
    for root in roots:
        if canonical == root or root in canonical.parents:
            raise IsolationUnavailable(
                "sandbox allocation parent is inside a protected root; refusing to allocate."
            )
    return canonical


def allocate_sandbox(requested: Path | None, roots: tuple[Path, ...]) -> Path:
    if requested is None:
        parent = validate_allocation_parent(Path(tempfile.gettempdir()), roots)
        sandbox = Path(tempfile.mkdtemp(prefix="alloto-d1-isolation-", dir=parent))
    else:
        if requested.exists() or requested.is_symlink():
            raise IsolationUnavailable(
                "--sandbox must be a fresh path; refusing an existing directory."
            )
        if not requested.is_absolute():
            raise IsolationUnavailable("--sandbox must be absolute.")
        parent = validate_allocation_parent(requested.parent, roots)
        sandbox = parent / requested.name
        if sandbox.exists() or sandbox.is_symlink():
            raise IsolationUnavailable("--sandbox resolves to an existing path.")
        os.mkdir(sandbox, 0o700)
    os.chmod(sandbox, 0o700)
    if stat.S_IMODE(sandbox.stat().st_mode) & 0o077:
        raise IsolationUnavailable("sandbox directory is not private.")
    return sandbox


def prepare_sandbox(sandbox: Path) -> None:
    for relative in set(SANDBOX_SUBDIRS.values()):
        (sandbox / relative).mkdir(parents=True, exist_ok=True)


def isolate_env(env: dict[str, str], sandbox: Path, platform: str) -> dict[str, str]:
    del platform
    isolated = dict(env)
    for key in ISOLATED_KEYS:
        isolated[key] = str(sandbox / SANDBOX_SUBDIRS[key])
    isolated["PYTHONDONTWRITEBYTECODE"] = "1"
    return isolated


def allow_roots(sandbox: Path, env: dict[str, str], protected: Protected) -> list[Path]:
    roots = [sandbox, Path(__file__).resolve().parents[2]]
    for key in ("CARGO_HOME", "RUSTUP_HOME"):
        if env.get(key):
            roots.append(_canonical(env[key]))
    for allow in roots:
        for candidate in protected.candidates:
            if (
                candidate == allow
                or allow in candidate.parents
                or candidate in allow.parents
            ):
                raise IsolationUnavailable(
                    f"writable toolchain root overlaps protected config: {allow}"
                )
    return _dedupe(roots)


def _snapshot_walk_error(error: OSError) -> None:
    raise SnapshotError(f"cannot traverse protected tree: {error}")


def snapshot(paths: tuple[Path, ...], walk=os.walk) -> list[tuple]:
    """Metadata-only snapshot; any traversal error aborts the guard."""
    entries: list[tuple] = []
    for path in paths:
        try:
            path_info = path.lstat()
        except FileNotFoundError:
            entries.append((str(path), "absent"))
            continue
        except OSError as exc:
            raise SnapshotError(f"cannot stat protected path {path}: {exc}") from exc
        if stat.S_ISLNK(path_info.st_mode):
            if not path.exists():
                raise SnapshotError(f"broken symlink in protected tree: {path}")
            raise SnapshotError(f"symlink in protected tree: {path}")
        if not stat.S_ISDIR(path_info.st_mode):
            entries.append(
                (str(path), "file", path_info.st_size, path_info.st_mtime_ns, path_info.st_mode)
            )
            continue
        for current, dirs, files in walk(path, followlinks=False, onerror=_snapshot_walk_error):
            current_path = Path(current)
            try:
                info = current_path.lstat()
            except OSError as exc:
                raise SnapshotError(f"cannot stat {current_path}: {exc}") from exc
            entries.append(
                (str(current_path), "dir", info.st_size, info.st_mtime_ns, info.st_mode)
            )
            for name in files:
                item = current_path / name
                try:
                    info = item.lstat()
                except OSError as exc:
                    raise SnapshotError(f"cannot stat {item}: {exc}") from exc
                entries.append(
                    (str(item), info.st_size, info.st_mtime_ns, info.st_mode, item.is_symlink())
                )
            for name in dirs:
                item = current_path / name
                try:
                    info = item.lstat()
                except OSError as exc:
                    raise SnapshotError(f"cannot stat {item}: {exc}") from exc
                entries.append(
                    (str(item), "dir-entry", info.st_size, info.st_mtime_ns, info.st_mode)
                )
    return sorted(entries, key=repr)


def verify_unchanged(before: list[tuple], after: list[tuple]) -> list[str]:
    if before == after:
        return []
    changed = sorted(
        set(repr(entry) for entry in before) ^ set(repr(entry) for entry in after)
    )
    return changed[:10]


def _probe_result(path: Path, operation: str, expected: str, outcome: str, detail: str) -> dict:
    return {
        "path": str(path),
        "operation": operation,
        "expected": expected,
        "outcome": outcome,
        "detail": detail,
    }


def _open_write_allowed(path: Path) -> tuple[str, str]:
    try:
        fd = os.open(path, os.O_WRONLY)
    except OSError as exc:
        outcome = "denied" if exc.errno in DENIED_ERRNOS else "unproven"
        return outcome, f"{exc.errno}: {exc.strerror}"
    os.close(fd)
    return "allowed", "open O_WRONLY without writing"


def _link_create_allowed(path: Path) -> tuple[str, str]:
    try:
        os.link(path, path)
    except OSError as exc:
        if exc.errno == errno.EEXIST:
            return "allowed", "same-file link returned EEXIST"
        if exc.errno in DENIED_ERRNOS:
            return "denied", f"{exc.errno}: {exc.strerror}"
        return "unproven", f"{exc.errno}: {exc.strerror}"
    return "unproven", "same-file link unexpectedly succeeded"


def _open_read_allowed(path: Path) -> tuple[str, str]:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        outcome = "denied" if exc.errno in DENIED_ERRNOS else "unproven"
        return outcome, f"{exc.errno}: {exc.strerror}"
    os.close(fd)
    return "allowed", "open O_RDONLY without reading data"


def probe_main(spec_json: str) -> int:
    """Non-mutating policy oracle. Runs inside the sandbox."""
    spec = json.loads(spec_json)
    sandbox = Path(spec["sandbox"])
    results: list[dict] = []

    for root, sample in spec["write"]:
        root_path = Path(root)
        sample_path = Path(sample)
        outcome, detail = _open_write_allowed(sample_path)
        results.append(_probe_result(root_path, "write-data", "denied", outcome, detail))
        outcome, detail = _link_create_allowed(sample_path)
        results.append(_probe_result(root_path, "write-create", "denied", outcome, detail))

    for path in spec["read"]:
        path_obj = Path(path)
        outcome, detail = _open_read_allowed(path_obj)
        results.append(_probe_result(path_obj, "read", "denied", outcome, detail))

    control_dir = sandbox / "control"
    control_file = control_dir / "control-probe"
    try:
        control_dir.mkdir(mode=0o700)
        with open(control_file, "xb") as handle:
            handle.write(b"control")
            handle.flush()
            os.fsync(handle.fileno())
        with open(control_file, "rb") as handle:
            if handle.read() != b"control":
                raise OSError("control readback mismatch")
        link_outcome, link_detail = _link_create_allowed(control_file)
        results.append(
            _probe_result(
                control_file,
                "control-link",
                "allowed",
                link_outcome,
                link_detail,
            )
        )
        control_file.unlink()
        control_ok = not any(control_dir.iterdir())
    except OSError as exc:
        control_ok = False
        control_detail = str(exc)
    else:
        control_detail = "create/write/read/remove in disposable sandbox"
    results.append(
        _probe_result(
            control_dir,
            "control",
            "allowed",
            "allowed" if control_ok else "unproven",
            control_detail,
        )
    )

    print(json.dumps(results, sort_keys=True))
    return 0 if all(item["outcome"] == item["expected"] for item in results) else 1


def run_in_sandbox(
    command: list[str],
    profile: Path,
    env: dict[str, str],
    cwd: str,
    *,
    capture_output: bool = False,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(SANDBOX_EXEC), "-f", str(profile), *command],
        env=env,
        cwd=cwd,
        capture_output=capture_output,
        text=capture_output,
    )


def _cleanup(sandbox: Path, keep: bool) -> None:
    if not keep:
        shutil.rmtree(sandbox, ignore_errors=True)


def _postcheck(
    before: list[tuple], candidates: tuple[Path, ...]
) -> list[str] | None:
    try:
        after = snapshot(candidates)
    except SnapshotError as exc:
        print(f"FAILED: postcheck could not traverse the protected tree: {exc}", file=sys.stderr)
        return None
    changed = verify_unchanged(before, after)
    if changed:
        print(
            "FAILED: postcheck found real client config metadata changed.",
            file=sys.stderr,
        )
        for entry in changed:
            print(f"  {entry}", file=sys.stderr)
    else:
        print("postcheck: real client config metadata unchanged")
    return changed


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
        "--sandbox", type=Path, help="fresh path for the disposable sandbox"
    )
    parser.add_argument("--keep-sandbox", action="store_true", help="keep the sandbox")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="prove isolation and postcheck without running a command",
    )
    parser.add_argument("--_probe", help=argparse.SUPPRESS)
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
        protected = build_protected(env, platform)
    except IsolationUnavailable as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        print("BLOCKED: no command ran and no config file was touched.", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE

    try:
        sandbox = allocate_sandbox(args.sandbox, protected.roots)
        prepare_sandbox(sandbox)
    except (IsolationUnavailable, OSError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        print("BLOCKED: no command ran.", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE

    keep = args.keep_sandbox or args.sandbox is not None
    isolated = isolate_env(env, sandbox, platform)
    profile = sandbox / "seatbelt.sb"
    try:
        profile.write_text(
            seatbelt_profile(
                list(protected.roots) + list(protected.candidates),
                list(protected.candidates),
                allow_roots(sandbox, env, protected),
            ),
            encoding="utf-8",
        )
    except (IsolationUnavailable, OSError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        _cleanup(sandbox, keep)
        return EXIT_ISOLATION_UNAVAILABLE

    try:
        before = snapshot(protected.candidates)
    except SnapshotError as exc:
        print(f"FAILED: cannot snapshot protected tree before the proof: {exc}", file=sys.stderr)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED

    try:
        proofs = write_proofs(protected)
    except (IsolationUnavailable, SnapshotError) as exc:
        print(f"FAILED: cannot build a non-mutating proof: {exc}", file=sys.stderr)
        _postcheck(before, protected.candidates)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED

    existing_reads = [
        path
        for path in protected.candidates
        if path.exists() and _read_supports_probe(path)
    ]
    if not proofs:
        print("FAILED: no protected root could be proven.", file=sys.stderr)
        _postcheck(before, protected.candidates)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED

    spec = json.dumps(
        {
            "sandbox": str(sandbox),
            "write": [[str(root), str(sample)] for root, sample in proofs],
            "read": [str(path) for path in existing_reads],
        }
    )
    try:
        probe = run_in_sandbox(
            [sys.executable, str(Path(__file__).resolve()), "--_probe", spec],
            profile,
            isolated,
            str(sandbox),
            capture_output=True,
        )
    except OSError as exc:
        print(f"FAILED: could not start the OS sandbox: {exc}", file=sys.stderr)
        _postcheck(before, protected.candidates)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED

    violations = []
    results = []
    if probe.stdout:
        try:
            parsed = json.loads(probe.stdout)
        except json.JSONDecodeError:
            parsed = []
        if isinstance(parsed, list):
            results = [item for item in parsed if isinstance(item, dict)]
    expected = []
    for root, _sample in proofs:
        expected.append((str(root), "write-data"))
        expected.append((str(root), "write-create"))
    expected.extend((str(path), "read") for path in existing_reads)
    expected.append((str(sandbox / "control"), "control"))
    expected.append((str(sandbox / "control" / "control-probe"), "control-link"))
    observed = [(item.get("path"), item.get("operation")) for item in results]
    if len(results) != len(expected) or set(observed) != set(expected):
        violations.append({"operation": "coverage", "expected": expected, "observed": observed})
    violations.extend(
        item for item in results if item.get("outcome") != item.get("expected")
    )
    if probe.returncode != 0 or violations or not probe.stdout:
        print(
            "FAILED: OS sandbox proof failed; every expected denial was not verified.",
            file=sys.stderr,
        )
        if probe.stdout:
            print(probe.stdout.rstrip(), file=sys.stderr)
        for item in violations:
            print(f"  unverified: {item}", file=sys.stderr)
        if probe.stderr:
            print(probe.stderr.rstrip(), file=sys.stderr)
        _postcheck(before, protected.candidates)
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED
    print(
        f"proof: {len(proofs)} protected root(s) write-denied; "
        f"{len(existing_reads)} config candidate(s) read-denied; control write allowed"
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
    except Exception as exc:  # pragma: no cover - defensive
        print(f"FAILED: command wrapper aborted: {exc}", file=sys.stderr)
        command_rc = 127
    finally:
        changed = _postcheck(before, protected.candidates)

    if changed is None:
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED
    if changed:
        _cleanup(sandbox, keep)
        return EXIT_GUARD_FAILED
    _cleanup(sandbox, keep)
    if command_rc != 0:
        print(f"command exited with status {command_rc}", file=sys.stderr)
    return command_rc


if __name__ == "__main__":
    raise SystemExit(main())