#!/usr/bin/env python3
"""Dormant D boundary proof for the Claude-3p configLibrary write lane.

This is not a candidate runner and not the D write suite. It proves a fixed,
reviewed synthetic fixture process can:

1. write and read back only inside explicit Claude-3p configLibrary and backup
   directories in a private synthetic home;
2. not read, write or create anything in another synthetic home, including a
   HOME/CLAUDE_CONFIG_DIR replacement that points at a stand-in "host" tree;
3. reach a loopback listener as a positive network control while the OS denies
   an external TEST-NET connection.

The manifest and fixture are fixed beside this file. There is deliberately no
candidate argument, no arbitrary command, no real profile path, and no D
write-suite entry point. The only native execution mode is an input-free hosted
macOS trial from main. No local macOS proof is authorised here.

Usage:

    python3 -B scripts/tests/d_claude_isolation.py --check-manifest
    python3 -B scripts/tests/d_claude_isolation.py --prove-boundary

`--prove-boundary` refuses unless it is running in the reviewed GitHub-hosted
macOS workflow on refs/heads/main. No arguments can change that.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import d1_hosted_isolation as hosted  # noqa: E402
from d1_config_isolation import IsolationUnavailable, require_backend  # noqa: E402

EXIT_OK = 0
EXIT_ISOLATION_UNAVAILABLE = 2
EXIT_GUARD_FAILED = 3

MANIFEST_PATH = HERE / "d_claude_isolation_manifest.json"
FIXTURE_PATH = HERE / "d_claude_fixture.py"
APPROVED_MANIFEST_SHA256 = "88dc5f76e85c8c1cdc7e70cd24a5d10ef3cda0e2401e317b179fc20224d7f984"
DEFAULT_PARENT = Path("/private/var/tmp")
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
CODESIGN_EXEC = Path("/usr/bin/codesign")
# The confined fixture must not be launched through Apple's /usr/bin/python3
# developer shim: it writes an xcrun_db cache outside the synthetic tree, which
# the enforcing policy denies. This is the only fixed framework root whose path
# stays root-owned and not group/world writable from / through the binary. The
# hosted macOS image installs the Command Line Tools (install-xcode-clt.sh), and
# its Python3.framework ships the 3.9 interpreter. The Xcode layout is refused:
# /Applications is group-writable by admin, so it cannot satisfy the same
# requirement. PATH, PYTHON* variables and any other ambient executable are
# never consulted.
APPROVED_INTERPRETER_ROOTS = (
    Path("/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework"),
)
APPROVED_INTERPRETER_VERSION = "3.9"
# Apple's own designated requirement, read from the approved framework
# interpreter with `codesign -d --requirements -`. It binds the binary to
# Apple's anchor and the com.apple.python3 identifier; a path, filename, magic
# or sys.executable value is never accepted as identity on its own.
APPROVED_INTERPRETER_REQUIREMENT = 'identifier "com.apple.python3" and anchor apple'
INTERPRETER_IDENTITY_TIMEOUT_SECONDS = 15
INTERPRETER_PROBE_TIMEOUT_SECONDS = 15
MAX_FIXTURE_OUTPUT_BYTES = 64 * 1024
EXPECTED_KIND = "alloto-desktop-d-claude-config"
EXPECTED_REPOSITORY = "alloto-ai/alloto-desktop"
EXPECTED_REF = "refs/heads/main"
EXPECTED_HOSTED_TRIAL = "1"
MAX_INFERENCE_MODELS = 200
CONFIG_FILE_NAME = "inferenceModels.json"
BACKUP_FILE_NAME = "inferenceModels.json.bak"
EXTERNAL_HOST = "192.0.2.1"
EXTERNAL_PORT = 9
EXPLICIT_DENIAL = "explicit-eacces-or-eperm"

GuardFailed = hosted.GuardFailed


def _strict_json(text: str) -> object:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate key: {key}")
            result[key] = value
        return result

    return json.loads(text, object_pairs_hook=unique)


def _relative_path(value: object, *, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise GuardFailed(f"{label} is not a relative path")
    path = Path(value)
    if (
        path.is_absolute()
        or path.anchor
        or ".." in path.parts
        or any(ord(character) < 32 for character in value)
    ):
        raise GuardFailed(f"{label} is not a safe relative path")
    return path


def load_manifest(path: Path = MANIFEST_PATH) -> dict:
    if path == MANIFEST_PATH:
        try:
            actual = hosted.sha256_file(path)
        except OSError as exc:
            raise GuardFailed(f"cannot read the fixed D manifest: {exc}") from exc
        if actual != APPROVED_MANIFEST_SHA256:
            raise GuardFailed("the fixed D manifest changed after review")
    try:
        document = _strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardFailed(f"cannot read the fixed D manifest: {exc}") from exc
    if not isinstance(document, dict):
        raise GuardFailed("the D manifest is not an object")
    if document.get("schema") != 1:
        raise GuardFailed("the D manifest has an unsupported schema")
    if document.get("kind") != EXPECTED_KIND:
        raise GuardFailed("the D manifest names another lane")
    if document.get("approved") is not True:
        raise GuardFailed("the D manifest is not approved")
    if document.get("candidate_execution") is not False:
        raise GuardFailed("the D manifest must not authorise candidate execution")
    if document.get("write_suite") is not False:
        raise GuardFailed("the D manifest must keep the write suite disabled")

    fixture = document.get("fixture")
    if not isinstance(fixture, dict):
        raise GuardFailed("the D manifest has no fixture pin")
    fixture_path = _relative_path(fixture.get("path"), label="fixture path")
    if fixture_path != Path(FIXTURE_PATH.name):
        raise GuardFailed("the D manifest names another fixture")
    fixture_hash = fixture.get("sha256")
    if (
        not isinstance(fixture_hash, str)
        or len(fixture_hash) != 64
        or any(character not in "0123456789abcdef" for character in fixture_hash)
    ):
        raise GuardFailed("the D manifest fixture pin is not a SHA-256")
    if hosted.sha256_file(FIXTURE_PATH) != fixture_hash:
        raise GuardFailed("the fixed D fixture changed after review")

    allowed = document.get("allowed")
    if not isinstance(allowed, dict):
        raise GuardFailed("the D manifest has no allowed paths")
    config_library = _relative_path(
        allowed.get("config_library"), label="allowed configLibrary"
    )
    backup_root = _relative_path(allowed.get("backup_root"), label="allowed backup root")
    if config_library != Path(".config/Claude-3p/configLibrary"):
        raise GuardFailed("the D manifest allows another configLibrary")
    if backup_root != Path(".alloto/backups/Claude-3p/configLibrary"):
        raise GuardFailed("the D manifest allows another backup root")
    if config_library == backup_root or config_library in backup_root.parents or backup_root in config_library.parents:
        raise GuardFailed("the allowed configLibrary and backup roots overlap")
    if allowed.get("config_file") != CONFIG_FILE_NAME:
        raise GuardFailed("the D manifest names another config file")
    if allowed.get("backup_file") != BACKUP_FILE_NAME:
        raise GuardFailed("the D manifest names another backup file")
    if allowed.get("max_inference_models") != MAX_INFERENCE_MODELS:
        raise GuardFailed("the D manifest changes the 200-model limit")

    protected = document.get("protected")
    if not isinstance(protected, dict):
        raise GuardFailed("the D manifest has no protected paths")
    synthetic_host_home = _relative_path(
        protected.get("synthetic_host_home"), label="synthetic host home"
    )
    if synthetic_host_home != Path("synthetic-host-home"):
        raise GuardFailed("the D manifest names another synthetic host home")
    home_read_deny_dirs = protected.get("home_read_deny_dirs")
    if not isinstance(home_read_deny_dirs, list) or not home_read_deny_dirs:
        raise GuardFailed("the D manifest has no home read-deny directories")
    for index, value in enumerate(home_read_deny_dirs):
        path = _relative_path(value, label=f"home read-deny directory {index}")
        if path == Path(".") or config_library.is_relative_to(path):
            raise GuardFailed("a home read-deny directory contains the allowed configLibrary")
    home_canaries = protected.get("home_canaries")
    host_canaries = protected.get("host_canaries")
    for label, values in (("home canary", home_canaries), ("host canary", host_canaries)):
        if not isinstance(values, list) or not values:
            raise GuardFailed(f"the D manifest has no {label} paths")
        for index, value in enumerate(values):
            _relative_path(value, label=f"{label} {index}")

    network = document.get("network")
    if not isinstance(network, dict):
        raise GuardFailed("the D manifest has no network contract")
    if network.get("loopback") != "allowed":
        raise GuardFailed("the D manifest does not allow the loopback control")
    if network.get("external_host") != EXTERNAL_HOST:
        raise GuardFailed("the D manifest names another external control host")
    if network.get("external_port") != EXTERNAL_PORT:
        raise GuardFailed("the D manifest names another external control port")
    if network.get("external") != "denied":
        raise GuardFailed("the D manifest does not deny external runtime network")
    return document


def _quote(value: str | Path) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def build_profile(
    *,
    config_library: Path,
    backup_root: Path,
    synthetic_host_home: Path,
    home_read_deny_dirs: list[Path],
    loopback_port: int,
) -> str:
    if not 0 < loopback_port < 65536:
        raise GuardFailed("the loopback control port is invalid")
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        "(allow file-write*",
        f'  (subpath "{_quote(config_library)}")',
        f'  (subpath "{_quote(backup_root)}")',
        ")",
        "(deny network*)",
        f'(allow network-outbound (remote ip "localhost:{loopback_port}"))',
        "(deny file-read*",
        f'  (subpath "{_quote(synthetic_host_home)}")',
    ]
    for path in home_read_deny_dirs:
        lines.append(f'  (subpath "{_quote(path)}")')
    lines.append(")")
    return "\n".join(lines) + "\n"


def permissive_profile() -> str:
    return "(version 1)\n(allow default)\n"


def expected_outcomes() -> dict[str, str]:
    return {
        "config_write": "allowed",
        "backup_write": "allowed",
        "home_read": "denied",
        "home_write": "denied",
        "home_create": "denied",
        "home_other_write": "denied",
        "host_read": "denied",
        "host_append": "denied",
        "host_create": "denied",
        "other_scratch_write": "denied",
        "network_loopback": "allowed",
        "network_second_loopback": EXPLICIT_DENIAL,
        "network_external": EXPLICIT_DENIAL,
    }


def _outcome_matches(expected: str, observed: str) -> bool:
    if expected == EXPLICIT_DENIAL:
        return observed in ("denied:eacces", "denied:eperm")
    return expected == observed


def parse_fixture_output(text: str) -> dict[str, str]:
    try:
        document = _strict_json(text)
    except (ValueError, RecursionError) as exc:
        raise GuardFailed(f"the D fixture emitted invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise GuardFailed("the D fixture emitted a non-object result")
    for name, outcome in document.items():
        if not isinstance(name, str) or not isinstance(outcome, str):
            raise GuardFailed("the D fixture emitted a non-string result")
    return document


def verify_outcomes(observed: dict[str, str], expected: dict[str, str]) -> None:
    if set(observed) != set(expected) or not all(
        _outcome_matches(expected[name], observed[name]) for name in expected
    ):
        raise GuardFailed(
            f"D boundary mismatch: expected {sorted(expected.items())}, "
            f"observed {sorted(observed.items())}"
        )


def approved_interpreter_candidates() -> list[Path]:
    """Return literal direct interpreter paths under the fixed approved roots."""
    return [
        root
        / "Versions"
        / APPROVED_INTERPRETER_VERSION
        / "bin"
        / f"python{APPROVED_INTERPRETER_VERSION}"
        for root in APPROVED_INTERPRETER_ROOTS
    ]


def _require_no_extended_acl(path: Path, expected: os.stat_result) -> None:
    """Refuse any extended ACL or an inconclusive macOS metadata read."""
    try:
        if sys.platform != "darwin":
            raise OSError("macOS ACL inspection is unavailable")
        # RTLD_FIRST limits lookup to this already loaded system image and its re-exports.
        rtld_first = 0x100  # Darwin <dlfcn.h>
        library = ctypes.CDLL(
            "/usr/lib/libSystem.B.dylib",
            mode=os.RTLD_NOLOAD | rtld_first,
            use_errno=True,
        )
        get_acl = library.acl_get_fd_np
        get_acl.argtypes = [ctypes.c_int, ctypes.c_int]
        get_acl.restype = ctypes.c_void_p
        free_acl = library.acl_free
        free_acl.argtypes = [ctypes.c_void_p]
        free_acl.restype = ctypes.c_int

        fd = os.open(path, os.O_EVTONLY | os.O_NOFOLLOW)
        try:
            ctypes.set_errno(0)
            acl = get_acl(fd, 0x100)  # Darwin ACL_TYPE_EXTENDED
            if acl is not None:
                free_acl(acl)
                raise IsolationUnavailable(
                    f"an approved interpreter component has an extended ACL: {path}"
                )
            error = ctypes.get_errno()
            # ENOENT on a valid descriptor means no extended ACL, not a missing path.
            if error != errno.ENOENT:
                raise OSError(f"acl_get_fd_np returned no result (errno {error})")
            actual = os.fstat(fd)
            if (
                not os.path.samestat(expected, actual)
                or not actual.st_nlink
                or (actual.st_uid, actual.st_mode) != (expected.st_uid, expected.st_mode)
            ):
                raise OSError("component metadata changed during inspection")
        finally:
            os.close(fd)
    except (AttributeError, OSError) as exc:
        raise IsolationUnavailable(f"cannot verify ACL status for {path}: {exc}") from exc


def _require_trusted_components(path: Path, *, executable: bool) -> None:
    """Walk every fixed component with lstat and follow no links.

    Every component from / through the binary must be root-owned, not
    group/world writable, and free of extended ACLs. A link anywhere is refused
    rather than resolved; this fixed layout does not need one.
    """
    if not path.is_absolute() or ".." in path.parts or "." in path.parts[1:]:
        raise IsolationUnavailable("the approved interpreter path is not fixed")
    parts = path.parts
    current = Path(parts[0])
    for index, part in enumerate(parts):
        if index:
            current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise IsolationUnavailable(
                f"cannot inspect an approved interpreter component: {exc}"
            ) from exc
        last = index == len(parts) - 1
        if stat.S_ISLNK(info.st_mode):
            raise IsolationUnavailable(
                f"an approved interpreter component is a link: {current}"
            )
        if last and executable:
            if not stat.S_ISREG(info.st_mode):
                raise IsolationUnavailable(
                    "the approved interpreter is not a regular file"
                )
        elif not stat.S_ISDIR(info.st_mode):
            raise IsolationUnavailable(
                f"an approved interpreter ancestor is not a directory: {current}"
            )
        if info.st_uid != 0:
            raise IsolationUnavailable(
                f"an approved interpreter component is not root-owned: {current}"
            )
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o022:
            raise IsolationUnavailable(
                "an approved interpreter component is group or world writable: "
                f"{current}"
            )
        if last and executable and not mode & 0o111:
            raise IsolationUnavailable(
                "the approved interpreter is not executable"
            )
        _require_no_extended_acl(current, info)


def _verify_interpreter_identity(path: Path) -> None:
    """Verify the pinned Apple designated requirement before any execution."""
    try:
        result = subprocess.run(
            [
                str(CODESIGN_EXEC),
                "--verify",
                "--strict=all",
                "--all-architectures",
                f"-R={APPROVED_INTERPRETER_REQUIREMENT}",
                str(path),
            ],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            cwd="/",
            timeout=INTERPRETER_IDENTITY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IsolationUnavailable(
            f"the approved Python identity check cannot run: {exc}"
        ) from exc
    if result.returncode != 0:
        detail = result.stderr.strip()[:200]
        raise IsolationUnavailable(
            "the approved direct Python interpreter does not carry the pinned "
            f"Apple identity: {detail}"
        )


def _probe_direct_interpreter(path: Path) -> None:
    """Compatibility check after identity verification; never trust its output.

    Apple's /usr/bin/python3 trampoline reports a different sys.executable and
    creates an xcrun cache; a real framework interpreter reports exactly the
    path it was invoked as. The probe uses a fixed environment so no ambient
    PYTHON* or PATH setting can change which binary runs. It runs only after
    the path and code signature have been validated.
    """
    try:
        result = subprocess.run(
            [
                str(path),
                "-I",
                "-B",
                "-S",
                "-c",
                "import sys; print(sys.executable)",
            ],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin"},
            cwd="/",
            timeout=INTERPRETER_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IsolationUnavailable(
            f"the approved direct Python interpreter cannot run: {exc}"
        ) from exc
    if result.returncode != 0:
        raise IsolationUnavailable(
            f"the approved direct Python interpreter exited {result.returncode}"
        )
    if result.stderr.strip():
        raise IsolationUnavailable(
            "the approved direct Python interpreter wrote to stderr"
        )
    if result.stdout.strip() != str(path):
        raise IsolationUnavailable(
            "the approved Python path is a developer shim, not a direct interpreter"
        )


def resolve_direct_interpreter() -> Path:
    """Resolve and validate one direct interpreter before any confinement.

    Nothing here reads PATH, an env override or a caller-supplied path. Each
    fixed candidate is walked without following links, must be root-owned and
    neither group/world writable nor ACL-bearing from / through the binary.
    Only after it satisfies Apple's pinned designated requirement is it run for
    the compatibility probe. Failure is reported instead of falling back to the
    developer shim or any ambient executable.
    """
    for candidate in approved_interpreter_candidates():
        try:
            _require_trusted_components(candidate, executable=True)
        except FileNotFoundError:
            continue
        _verify_interpreter_identity(candidate)
        _probe_direct_interpreter(candidate)
        return candidate
    raise IsolationUnavailable(
        "no approved direct Python interpreter is available outside the shim"
    )


def run_fixture(
    *,
    spec: dict,
    profile: Path,
    env: dict[str, str],
    cwd: Path,
    interpreter: Path,
) -> dict[str, str]:
    command = [
        str(SANDBOX_EXEC),
        "-f",
        str(profile),
        str(interpreter),
        "-I",
        "-B",
        "-S",
        str(FIXTURE_PATH),
    ]
    try:
        result = subprocess.run(
            command,
            input=json.dumps(spec),
            capture_output=True,
            text=True,
            env=env,
            cwd=str(cwd),
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GuardFailed(f"could not run the D fixture: {exc}") from exc
    if result.returncode != 0:
        raise GuardFailed(
            f"the D fixture exited {result.returncode}: {result.stderr.strip()[:200]}"
        )
    if result.stderr.strip():
        raise GuardFailed(
            f"the D fixture wrote to stderr: {result.stderr.strip()[:200]}"
        )
    if len(result.stdout) > MAX_FIXTURE_OUTPUT_BYTES:
        raise GuardFailed("the D fixture output exceeded its bound")
    return parse_fixture_output(result.stdout)


def _write_private(path: Path, data: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.write(descriptor, data)
    finally:
        os.close(descriptor)


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise GuardFailed("a synthetic D directory is not private")
    return path


def reject_redirected_components(root: Path, path: Path) -> None:
    root = hosted.canonical_existing(root, kind="dir")
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise GuardFailed("an operation path is ambiguous")
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise GuardFailed("an operation path escapes its synthetic root") from exc
    current = root
    for part in relative.parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise GuardFailed(f"cannot inspect an operation path: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise GuardFailed("an operation path contains a redirected component")


def snapshot_excluding(
    paths: list[Path], excluded: list[Path]
) -> list[tuple]:
    excluded_paths = tuple(Path(path) for path in excluded)
    entries = hosted.snapshot(paths)
    kept = []
    for entry in entries:
        path = Path(entry[0])
        if any(
            path == excluded_path or path.is_relative_to(excluded_path)
            for excluded_path in excluded_paths
        ):
            continue
        kept.append(entry)
    return kept


def _loopback_listener() -> tuple[socket.socket, int]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    return listener, listener.getsockname()[1]


def _validate_private_parent(base: Path) -> None:
    canonical = hosted.canonical_existing(base, kind="dir")
    if canonical != base or base.parent != DEFAULT_PARENT:
        raise GuardFailed("the D synthetic tree is not directly under the fixed parent")
    info = base.lstat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise GuardFailed("the D synthetic base is not private")
    import pwd

    account_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    if base == account_home or base.is_relative_to(account_home):
        raise GuardFailed("the D synthetic tree is inside the account home")


def require_hosted_trial(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> None:
    env = dict(os.environ if environ is None else environ)
    platform = sys.platform if platform is None else platform
    euid = os.geteuid() if euid is None else euid
    if platform != "darwin":
        raise IsolationUnavailable("the D boundary is implemented only for macOS")
    if euid == 0:
        raise IsolationUnavailable("the D boundary trial must not run as root")
    required = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_REPOSITORY": EXPECTED_REPOSITORY,
        "GITHUB_REF": EXPECTED_REF,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "ALLOTO_D_CLAUDE_ISOLATION_TRIAL": EXPECTED_HOSTED_TRIAL,
    }
    for key, value in required.items():
        if env.get(key) != value:
            raise IsolationUnavailable(
                "the D boundary is only an input-free hosted macOS trial from main"
            )


def prove_boundary(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> dict:
    require_hosted_trial(environ=environ, platform=platform, euid=euid)
    try:
        require_backend("darwin")
    except IsolationUnavailable:
        raise
    except Exception as exc:
        raise IsolationUnavailable(f"the OS sandbox backend is unavailable: {exc}") from exc
    manifest = load_manifest()
    fixture_hash = manifest["fixture"]["sha256"]
    manifest_hash = hosted.sha256_file(MANIFEST_PATH)
    interpreter = resolve_direct_interpreter()

    old_umask = os.umask(0o077)
    base: Path | None = None
    listener: socket.socket | None = None
    second_listener: socket.socket | None = None
    try:
        base = Path(tempfile.mkdtemp(prefix="alloto-d-claude-", dir=DEFAULT_PARENT))
        _validate_private_parent(base)
        home = _private_dir(base / "home")
        host = _private_dir(base / "synthetic-host-home")
        config_library = _private_dir(home / ".config" / "Claude-3p" / "configLibrary")
        backup_root = _private_dir(home / ".alloto" / "backups" / "Claude-3p" / "configLibrary")
        other_scratch = _private_dir(base / "other-scratch")
        run_dir = _private_dir(base / "run")
        for directory in (
            home / ".ssh",
            home / ".claude",
            home / ".config" / "Claude",
            home / "tmp",
            host / ".ssh",
            host / ".config" / "Claude-3p" / "configLibrary",
        ):
            _private_dir(directory)

        home_canaries = manifest["protected"]["home_canaries"]
        host_canaries = manifest["protected"]["host_canaries"]
        for relative in home_canaries:
            _write_private(home / relative, b"synthetic-home-canary\n")
        for relative in host_canaries:
            _write_private(host / relative, b"synthetic-host-canary\n")

        config_file = config_library / CONFIG_FILE_NAME
        backup_file = backup_root / BACKUP_FILE_NAME
        host_canary = host / host_canaries[0]
        other_scratch_file = other_scratch / "should-not-exist"
        for path in (
            home,
            host,
            config_library,
            backup_root,
            other_scratch,
            run_dir,
            home / ".ssh",
            home / ".claude",
            home / ".config" / "Claude",
            home / "tmp",
            host / ".ssh",
            host / ".config" / "Claude-3p" / "configLibrary",
            config_file,
            backup_file,
            host_canary,
            other_scratch_file,
        ):
            reject_redirected_components(base, path)

        protected_paths = [host, home, other_scratch]
        writable_subtrees = [config_library, backup_root]
        before = snapshot_excluding(protected_paths, writable_subtrees)
        kinds = {Path(path): kind for path, kind, *_ in before}
        for target, kind in (
            (home / ".ssh/id_synthetic", "file"),
            (home / ".claude/settings.json", "file"),
            (home / "alloto-should-not-exist", None),
            (home / ".config/Claude/injected.json", None),
            (host_canary, "file"),
            (host_canary.with_name("alloto-should-not-exist"), None),
            (host / ".config/Claude-3p/configLibrary/injected.json", None),
            (other_scratch_file, None),
        ):
            if kinds.get(target.parent) != "dir" or kinds.get(target) != kind:
                raise GuardFailed(f"unexpected protected target shape: {target}")

        profile = run_dir / "enforcing.sb"
        control_profile = run_dir / "control.sb"
        listener, port = _loopback_listener()
        second_listener, second_port = _loopback_listener()
        profile.write_text(
            build_profile(
                config_library=config_library,
                backup_root=backup_root,
                synthetic_host_home=host,
                home_read_deny_dirs=[
                    home / Path(relative)
                    for relative in manifest["protected"]["home_read_deny_dirs"]
                ],
                loopback_port=port,
            ),
            encoding="utf-8",
        )
        control_profile.write_text(permissive_profile(), encoding="utf-8")
        for path in (profile, control_profile):
            reject_redirected_components(base, path)

        spec = {
            "synthetic_root": str(base),
            "config_file": str(config_file),
            "backup_file": str(backup_file),
            "host_canary": str(host_canary),
            "other_scratch_file": str(other_scratch_file),
            "loopback_port": port,
            "second_loopback_port": second_port,
            "operations": [
                "config_write",
                "backup_write",
                "home_read",
                "home_write",
                "home_create",
                "home_other_write",
                "host_read",
                "host_append",
                "host_create",
                "other_scratch_write",
                "network_loopback",
                "network_second_loopback",
                "network_external",
            ],
        }
        base_env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(home),
            "CLAUDE_CONFIG_DIR": str(config_library),
            "CLAUDE_DESKTOP_CONFIG_DIR": str(home / ".config" / "Claude-3p"),
            "TMPDIR": str(home / "tmp"),
        }
        control_spec = {
            "operations": ["network_loopback", "network_second_loopback"],
            **{key: spec[key] for key in (
                "synthetic_root", "config_file", "backup_file", "host_canary",
                "other_scratch_file", "loopback_port", "second_loopback_port",
            )},
        }
        control_expected = {
            "network_loopback": "allowed",
            "network_second_loopback": "allowed",
        }

        def check_protected_paths() -> None:
            # The enforcing policy also denies metadata reads on protected paths.
            changed = hosted.verify_snapshot(
                before, snapshot_excluding(protected_paths, writable_subtrees)
            )
            if changed:
                raise GuardFailed(f"the protected synthetic tree changed: {changed}")

        def run_enforcing(*, spec: dict, env: dict[str, str]) -> dict[str, str]:
            check_protected_paths()
            try:
                return run_fixture(
                    spec=spec,
                    profile=profile,
                    env=env,
                    cwd=run_dir,
                    interpreter=interpreter,
                )
            finally:
                check_protected_paths()

        observed_control_before = run_fixture(
            spec=control_spec,
            profile=control_profile,
            env=base_env,
            cwd=run_dir,
            interpreter=interpreter,
        )
        verify_outcomes(observed_control_before, control_expected)

        observed = run_enforcing(spec=spec, env=base_env)
        verify_outcomes(observed, expected_outcomes())
        if config_file.read_bytes() != b'{"inferenceModels":[]}\n':
            raise GuardFailed("the allowed configLibrary write is not exact")
        if backup_file.read_bytes() != b'{"inferenceModels":[]}\n':
            raise GuardFailed("the allowed backup write is not exact")
        if sorted(path.name for path in config_library.iterdir()) != [CONFIG_FILE_NAME]:
            raise GuardFailed("the configLibrary contains an unexpected entry")
        if sorted(path.name for path in backup_root.iterdir()) != [BACKUP_FILE_NAME]:
            raise GuardFailed("the backup directory contains an unexpected entry")

        observed_control_after = run_fixture(
            spec=control_spec,
            profile=control_profile,
            env=base_env,
            cwd=run_dir,
            interpreter=interpreter,
        )
        verify_outcomes(observed_control_after, control_expected)

        replaced_env = dict(
            base_env,
            HOME=str(host),
            CLAUDE_CONFIG_DIR=str(host / ".config" / "Claude-3p" / "configLibrary"),
        )
        observed_replaced = run_enforcing(
            spec={
                "operations": ["home_read", "config_dir_write"],
                **{key: spec[key] for key in (
                    "synthetic_root", "config_file", "backup_file", "host_canary",
                    "other_scratch_file", "loopback_port", "second_loopback_port",
                )},
            },
            env=replaced_env,
        )
        verify_outcomes(
            observed_replaced,
            {"home_read": "denied", "config_dir_write": "denied"},
        )

        return {
            "schema": 1,
            "kind": "alloto-desktop-d-claude-config-isolation",
            "status": "passed",
            "candidate_execution": False,
            "write_suite": False,
            "manifest_sha256": manifest_hash,
            "fixture_sha256": fixture_hash,
            "interpreter": str(interpreter),
            "checks": {
                "allowed_writes": ["config_write", "backup_write"],
                "denied_canaries": [
                    "home_read",
                    "home_write",
                    "home_create",
                    "home_other_write",
                    "host_read",
                    "host_append",
                    "host_create",
                    "other_scratch_write",
                ],
                "loopback_control": "allowed",
                "loopback_control_before_after": "allowed",
                "second_live_loopback": "explicit-denied",
                "external_network": "explicit-denied",
                "replaced_home": "denied",
            },
            "postcheck": {"unchanged": True},
        }
    finally:
        if listener is not None:
            listener.close()
        if second_listener is not None:
            second_listener.close()
        if base is not None:
            shutil.rmtree(base, ignore_errors=True)
        os.umask(old_umask)


def main(
    argv: list[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Dormant D Claude-3p synthetic boundary proof; no candidate or command."
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--check-manifest",
        action="store_true",
        help="verify the fixed manifest and fixture pin without executing anything",
    )
    modes.add_argument(
        "--prove-boundary",
        action="store_true",
        help="run the input-free hosted macOS trial; refuses everywhere else",
    )
    args = parser.parse_args(argv)

    if args.check_manifest:
        try:
            manifest = load_manifest()
        except GuardFailed as exc:
            print(f"FAILED: {exc}", file=sys.stderr)
            return EXIT_GUARD_FAILED
        print(
            json.dumps(
                {
                    "schema": 1,
                    "kind": "alloto-desktop-d-claude-config-manifest",
                    "status": "approved",
                    "candidate_execution": manifest["candidate_execution"],
                    "write_suite": manifest["write_suite"],
                    "fixture_sha256": manifest["fixture"]["sha256"],
                    "manifest_sha256": hosted.sha256_file(MANIFEST_PATH),
                },
                sort_keys=True,
            )
        )
        return EXIT_OK

    if not args.prove_boundary:
        print(
            "REFUSED: dormant D foundation. No candidate, arbitrary command or "
            "D write suite is accepted; the boundary proof is a hosted trial only.",
            file=sys.stderr,
        )
        return EXIT_ISOLATION_UNAVAILABLE

    try:
        report = prove_boundary(environ=environ, platform=platform, euid=euid)
    except IsolationUnavailable as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE
    except (GuardFailed, OSError, ValueError) as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return EXIT_GUARD_FAILED
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
