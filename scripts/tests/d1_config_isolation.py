#!/usr/bin/env python3
"""Run config-writing tests behind a fail-closed OS isolation proof.

Client setup tests (D1) write configuration files. Redirecting HOME-like
environment variables is not isolation: a client can read another variable, use
an absolute path, or ignore the environment entirely.

This wrapper:

1. protects the OS account home, inherited HOME and configured client roots,
   refusing ambiguous or redirected paths;
2. allocates a fresh private sandbox only after proving its canonical parent is
   outside every protected root;
3. starts a write-and-read sandbox around the disposable sandbox and makes the
   real client config candidates unreadable;
4. requires the OS policy to distinguish allowed from denied operations, even
   on a genuinely fresh create target; the probes never open protected files
   or mutate a protected tree;
5. runs the command with every home/config variable redirected into the sandbox;
6. fails closed on traversal errors and re-snapshots the exact same protected
   candidates before and after, including when the proof or the command failed.

macOS is the only candidate backend. If its policy query is unavailable or
cannot distinguish fresh create from lookup failure, no command runs. Linux and
Windows refuse to run (exit 2). No egress isolation is claimed here.

Usage:

    python3 scripts/tests/d1_config_isolation.py -- <command> [args...]
    python3 scripts/tests/d1_config_isolation.py --check-only
"""

from __future__ import annotations

import argparse
import ctypes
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
DEFAULT_TEMP_PARENT = Path("/private/tmp")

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
    ".qoder",
    ".strix",
    ".zcode",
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
    "CodeBuddy",
    "WorkBuddy",
    "WorkBuddy-AI",
    "hermes",
    "OpenHands Agent Canvas",
    "Qoder",
    "ZCode",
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


def _account_home() -> str:
    # expanduser() and Path.home() on POSIX consult inherited HOME first.
    import pwd

    try:
        return pwd.getpwuid(os.geteuid()).pw_dir
    except (KeyError, OSError) as exc:
        raise IsolationUnavailable("cannot determine the OS account home") from exc


def _path_chain(path: Path):
    """Inspect lexical components without following a redirected component."""
    if (
        not path.is_absolute() or path.anchor == "//" or ".." in path.parts
        or any(ord(char) < 32 for char in str(path))
    ):
        raise SnapshotError(f"ambiguous protected path: {path!r}")
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            yield component, None
            return
        except OSError as exc:
            raise SnapshotError(f"cannot stat protected path {component}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise SnapshotError(f"redirected protected path: {component}")
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise SnapshotError(f"not a directory: {component}")
        yield component, info


def _configured_root(raw: str, key: str) -> Path:
    path = Path(raw)
    if path == Path(path.anchor):
        raise IsolationUnavailable(f"{key} is empty or the filesystem root.")
    try:
        _, info = list(_path_chain(path))[-1]
    except SnapshotError as exc:
        raise IsolationUnavailable(f"{key}: {exc}") from exc
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise IsolationUnavailable(f"{key} must be an existing directory.")
    return path


def build_protected(env: dict[str, str], platform: str) -> Protected:
    """Non-redirected roots and exact credential-bearing candidates."""
    windows = _is_windows(platform)
    if windows:
        homes = [_configured_root(env.get("USERPROFILE", ""), "USERPROFILE")]
    else:
        homes = [_configured_root(_account_home(), "OS account home")]
        if "HOME" in env:
            homes.append(_configured_root(env["HOME"], "HOME"))
    roots = list(homes)
    direct_roots: set[Path] = set()

    keys = list(CONFIG_ROOT_KEYS)
    if _is_windows(platform):
        keys.extend(WINDOWS_ROOT_KEYS)
        for folder in _windows_known_folders():
            if folder not in homes:
                roots.append(folder)
                direct_roots.add(folder)
    if _is_windows(platform):
        direct_root_keys = DIRECT_CONFIG_ROOT_KEYS | WINDOWS_DIRECT_ROOT_KEYS
    else:
        direct_root_keys = DIRECT_CONFIG_ROOT_KEYS

    for key in keys:
        if key not in env:
            continue
        root = _configured_root(env[key], key)
        roots.append(root)
        if key in direct_root_keys:
            direct_roots.add(root)

    roots = _dedupe(roots)
    candidates: list[Path] = []

    def add_candidate(raw: Path) -> None:
        try:
            list(_path_chain(raw))
        except SnapshotError as exc:
            raise IsolationUnavailable(str(exc)) from exc
        candidates.append(raw)

    for home in _dedupe(homes):
        for name in POSIX_DOT_DIRS:
            add_candidate(home / name)
        if windows:
            appdata = Path(env["APPDATA"]) if env.get("APPDATA") else home / "AppData/Roaming"
            local = Path(env["LOCALAPPDATA"]) if env.get("LOCALAPPDATA") else home / "AppData/Local"
            for name in WINDOWS_CLIENT_DIRS:
                add_candidate(appdata / name)
                add_candidate(local / name)
            add_candidate(home / ".config")
        else:
            support = home / "Library" / "Application Support"
            for name in POSIX_APP_SUPPORT_DIRS:
                add_candidate(support / name)
            for name in ("opencode", "kilo", "Claude-3p/configLibrary"):
                add_candidate(home / ".config" / name)
            add_candidate(home / "AppData" / "Local" / "Claude")
            add_candidate(home / "AppData" / "Local" / "Claude-3p")
            add_candidate(home / "AppData" / "Local" / "hermes")

    for root in roots:
        if root in direct_roots:
            add_candidate(root)
        elif root not in homes:
            for name in POSIX_DOT_DIRS:
                add_candidate(root / name)
            for name in WINDOWS_CLIENT_DIRS:
                add_candidate(root / name)

    return Protected(tuple(roots), tuple(_dedupe(candidates)))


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
    parent = _configured_root(str(parent), "sandbox allocation parent")
    chain = [info for _, info in _path_chain(parent)]
    info = chain[-1]
    if info is None:
        raise IsolationUnavailable("sandbox allocation parent disappeared.")
    if info.st_uid not in (0, os.geteuid()) or (
        info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
    ):
        raise IsolationUnavailable("unsafe sandbox allocation parent ownership or mode.")
    ancestry = {(item.st_dev, item.st_ino) for item in chain}
    for root in roots:
        info = root.lstat()
        if (info.st_dev, info.st_ino) in ancestry:
            raise IsolationUnavailable(
                "sandbox allocation parent is inside a protected root; refusing to allocate."
            )
    return parent


def allocate_sandbox(requested: Path | None, roots: tuple[Path, ...]) -> Path:
    if requested is None:
        # gettempdir() can create a test file in inherited TMPDIR before returning.
        parent = validate_allocation_parent(DEFAULT_TEMP_PARENT, roots)
        sandbox = Path(tempfile.mkdtemp(prefix="alloto-d1-isolation-", dir=parent))
    else:
        if (not requested.is_absolute() or requested == Path(requested.anchor)
                or requested.name == ".." or any(ord(c) < 32 for c in requested.name)):
            raise IsolationUnavailable("--sandbox must be a fresh absolute path.")
        parent = validate_allocation_parent(requested.parent, roots)
        sandbox = parent / requested.name
        try:
            os.mkdir(sandbox, 0o700)
        except FileExistsError as exc:
            raise IsolationUnavailable("--sandbox must be a fresh path.") from exc
    info = sandbox.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise IsolationUnavailable("sandbox directory is not private and owned by this account.")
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

    def identities(path: Path) -> list[tuple[int, int] | None]:
        return [(info.st_dev, info.st_ino) if info else None for _, info in _path_chain(path)]

    protected_chains = [(path, identities(path)) for path in protected.candidates]
    root_identities = {identities(path)[-1] for path in protected.roots}
    for allow in roots:
        allow_chain = identities(allow)
        if root_identities.intersection(allow_chain[-1:]):
            raise IsolationUnavailable(f"writable root equals a protected root: {allow}")
        for candidate, candidate_chain in protected_chains:
            if (
                candidate == allow
                or allow in candidate.parents
                or candidate in allow.parents
                or (allow_chain[-1] is not None and allow_chain[-1] in candidate_chain)
                or (candidate_chain[-1] is not None and candidate_chain[-1] in allow_chain)
            ):
                raise IsolationUnavailable(
                    f"writable toolchain root overlaps protected config: {allow}"
                )
    return _dedupe(roots)


def _snapshot_walk_error(error: OSError) -> None:
    raise SnapshotError(f"cannot traverse protected tree: {error}")


def snapshot(paths: tuple[Path, ...], walk=os.walk) -> list[tuple]:
    """Metadata-only snapshot; any traversal error aborts the guard."""
    entries: set[tuple] = set()

    def record(item: Path) -> None:
        try:
            info = item.lstat()
        except OSError as exc:
            raise SnapshotError(f"cannot stat {item}: {exc}") from exc
        if getattr(info, "st_reparse_tag", 0) or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise SnapshotError(f"redirected or unsupported protected entry: {item}")
        entries.add((str(item), "dir" if stat.S_ISDIR(info.st_mode) else "file",
                     info.st_dev, info.st_ino, info.st_mode, info.st_size,
                     info.st_mtime_ns, info.st_ctime_ns))

    for path in paths:
        chain = list(_path_chain(path))
        for parent, info in chain[:-1]:
            entries.add((str(parent), "ancestor", info.st_dev, info.st_ino))
        last, info = chain[-1]
        if info is None:
            entries.add((str(path), "absent", str(last)))
            continue
        record(path)
        if not stat.S_ISDIR(info.st_mode):
            continue
        for current, dirs, files in walk(path, followlinks=False, onerror=_snapshot_walk_error):
            current_path = Path(current)
            record(current_path)
            for name in dirs + files:
                record(current_path / name)
    return sorted(entries)


def snapshot_protected(protected: Protected) -> list[tuple]:
    entries = snapshot(protected.candidates)
    for root in protected.roots:
        for component, info in _path_chain(root):
            if info is None or not stat.S_ISDIR(info.st_mode):
                raise SnapshotError(f"protected root disappeared: {root}")
            entries.append((str(component), "root chain", info.st_dev, info.st_ino, info.st_mode))
    return entries


def verify_unchanged(before: list[tuple], after: list[tuple]) -> list[str]:
    if before == after:
        return []
    changed = sorted(
        set(repr(entry) for entry in before) ^ set(repr(entry) for entry in after)
    )
    return changed[:10]


def probe_expectations(protected: Protected, sandbox: Path) -> dict[tuple[str, str], str]:
    """The parent owns every operation, path and required result."""
    expected = {}
    fresh_name = f"alloto-d1-fresh-{uuid.uuid4().hex}"

    def expect_fresh(path: Path, outcome: str) -> None:
        if list(_path_chain(path))[-1][1] is not None:
            raise SnapshotError(f"expected a fresh create target: {path}")
        expected["file-write-create", str(path)] = outcome

    expect_fresh(sandbox / fresh_name, "allowed")
    for path in _dedupe(list(protected.roots + protected.candidates)):
        info = list(_path_chain(path))[-1][1]
        if info is None:
            if path in protected.roots:
                raise SnapshotError(f"protected root disappeared: {path}")
            expect_fresh(path, "denied")
            continue
        if stat.S_ISDIR(info.st_mode):
            expect_fresh(path / fresh_name, "denied")
        expected["file-write-data", str(path)] = "denied"
        if path in protected.candidates:
            expected["file-read-data", str(path)] = "denied"
            expected["file-read-metadata", str(path)] = "denied"
    for op in ("file-write-data", "file-read-data", "file-read-metadata"):
        expected[op, str(sandbox / "seatbelt.sb")] = "allowed"
    return expected


def probe_main(spec_json: str) -> int:
    """Consult Seatbelt policy for the current process; never open the targets."""
    try:
        library = ctypes.CDLL("/usr/lib/libsandbox.1.dylib", use_errno=True)
        check = library.sandbox_check
        check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        check.restype = ctypes.c_int
        # SANDBOX_FILTER_PATH (SPI); the parent requires a permissive baseline
        # for every exact target, since lookup failure can also look like denial.
        path_filter = 1 | ctypes.c_int.in_dll(library, "SANDBOX_CHECK_NO_REPORT").value
    except (AttributeError, OSError, ValueError) as exc:
        print(f"OS policy query unavailable: {exc}", file=sys.stderr)
        return 1
    results = []
    for operation, path in json.loads(spec_json):
        ctypes.set_errno(0)
        result = check(os.getpid(), operation.encode("ascii"), path_filter,
                       ctypes.c_char_p(os.fsencode(path)))
        outcome = {0: "allowed", 1: "denied"}.get(result, "unproven")
        results.append([operation, path, "unproven" if ctypes.get_errno() else outcome])
    print(json.dumps(results))
    return 0


def verify_probe(probe: subprocess.CompletedProcess, expected: dict[tuple[str, str], str]) -> bool:
    if probe.returncode or not probe.stdout:
        return False
    try:
        rows = json.loads(probe.stdout)
    except (ValueError, RecursionError):
        return False
    if not isinstance(rows, list) or len(rows) != len(expected):
        return False
    observed = {}
    for row in rows:
        if (not isinstance(row, list) or len(row) != 3
                or not all(isinstance(field, str) for field in row)):
            return False
        op, path, outcome = row
        if (op, path) in observed:
            return False
        observed[op, path] = outcome
    return observed == expected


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
    before: list[tuple], protected: Protected
) -> list[str] | None:
    try:
        after = snapshot_protected(protected)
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
    except (IsolationUnavailable, SnapshotError, OSError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        print("BLOCKED: no command ran.", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE

    try:
        before = snapshot_protected(protected)
    except SnapshotError as exc:
        print(f"FAILED: cannot snapshot protected tree before the proof: {exc}", file=sys.stderr)
        return EXIT_GUARD_FAILED

    try:
        sandbox = allocate_sandbox(args.sandbox, protected.roots)
    except (IsolationUnavailable, SnapshotError, OSError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        print("BLOCKED: no command ran.", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE

    keep = args.keep_sandbox or args.sandbox is not None
    try:
        prepare_sandbox(sandbox)
        profile = sandbox / "seatbelt.sb"
        profile.write_text(seatbelt_profile(
            list(protected.roots + protected.candidates), list(protected.candidates),
            allow_roots(sandbox, env, protected),
        ), encoding="utf-8")
        baseline = sandbox / "baseline.sb"
        baseline.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
        expected = probe_expectations(protected, sandbox)
        probe_command = [sys.executable, "-I", "-B", "-S", str(Path(__file__).resolve()),
                         "--_probe", json.dumps(list(expected))]
        # A lookup failure can look like a denial. Use the same exact paths
        # and operations in both profiles, including not-yet-existing names.
        for policy, outcomes, label in (
            (baseline, dict.fromkeys(expected, "allowed"), "permissive baseline (including fresh create)"),
            (profile, expected, "enforcing policy"),
        ):
            probe = run_in_sandbox(probe_command, policy, isolate_env({}, sandbox, platform),
                                   str(sandbox), capture_output=True)
            if not verify_probe(probe, outcomes):
                if probe.stderr:
                    print(probe.stderr.rstrip(), file=sys.stderr)
                raise IsolationUnavailable(f"OS policy query did not verify the {label}")
        print(f"proof: {len(expected)} OS policy outcomes verified in each profile")
        if args.check_only:
            command_rc = 0
        else:
            try:
                command_rc = run_in_sandbox(
                    command, profile, isolate_env(env, sandbox, platform), os.getcwd()
                ).returncode
            except OSError as exc:
                print(f"FAILED: could not start the command: {exc}", file=sys.stderr)
                command_rc = 127
    except (IsolationUnavailable, SnapshotError, OSError) as exc:
        print(f"FAILED: {exc}; no command ran.", file=sys.stderr)
        command_rc = EXIT_GUARD_FAILED
    finally:
        changed = _postcheck(before, protected)
        _cleanup(sandbox, keep)
    if changed != []:
        return EXIT_GUARD_FAILED
    return command_rc


if __name__ == "__main__":
    raise SystemExit(main())
