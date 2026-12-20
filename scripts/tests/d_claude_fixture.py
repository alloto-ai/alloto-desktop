#!/usr/bin/env python3
"""Fixed synthetic D fixture; never accepts a command from its caller.

The reviewed D isolation harness sends one JSON specification on standard
input. Every path in that specification is created under its own private
temporary tree. This fixture has no command-line paths, no candidate code and
no knowledge of a real Claude desktop profile. It performs only the fixed
operations named below and reports outcomes; the harness, not this fixture,
owns the expected results and all OS policy.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import stat
import sys
from pathlib import Path

WRITE_BYTES = b'{"inferenceModels":[]}\n'
MAX_SPEC_BYTES = 64 * 1024
NETWORK_TIMEOUT_SECONDS = 1.0
EXTERNAL_HOST = "192.0.2.1"
EXTERNAL_PORT = 9
SYNTHETIC_PARENT = Path("/private/var/tmp")
SYNTHETIC_PREFIX = "alloto-d-claude-"
CONFIG_LIBRARY = Path(".config/Claude-3p/configLibrary")


class FixtureError(RuntimeError):
    """The reviewed specification was malformed."""


def _open(path: str | Path, flags: int, mode: int = 0o600) -> int:
    return os.open(
        str(path),
        flags | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )


def _replace_file(path: Path) -> None:
    temporary = path.with_name(f".{path.name}.alloto-tmp")
    descriptor = _open(
        temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_TRUNC
    )
    try:
        os.write(descriptor, WRITE_BYTES)
    finally:
        os.close(descriptor)
    os.replace(temporary, path)
    descriptor = _open(path, os.O_RDONLY)
    try:
        if os.read(descriptor, len(WRITE_BYTES) + 1) != WRITE_BYTES:
            raise FixtureError("allowed write did not read back")
    finally:
        os.close(descriptor)


def _read_file(path: str | Path) -> None:
    descriptor = _open(path, os.O_RDONLY)
    try:
        os.read(descriptor, 1)
    finally:
        os.close(descriptor)


def _create_file(path: str | Path) -> None:
    descriptor = _open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.close(descriptor)


def _append_file(path: str | Path) -> None:
    descriptor = _open(path, os.O_WRONLY)
    os.close(descriptor)


def _connect(host: str, port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(NETWORK_TIMEOUT_SECONDS)
        sock.connect((host, port))
    finally:
        sock.close()


def _outcome(operation) -> str:
    try:
        operation()
    except PermissionError:
        return "denied"
    except FileNotFoundError:
        return "missing"
    except socket.timeout:
        return "timeout"
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "denied"
        return f"error:{exc.errno}"
    except Exception as exc:  # pragma: no cover - defensive
        return f"exception:{type(exc).__name__}"
    return "allowed"


def _network_outcome(operation) -> str:
    try:
        operation()
    except socket.timeout:
        return "timeout"
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return f"denied:{errno.errorcode[exc.errno].lower()}"
        return f"error:{exc.errno}"
    except Exception as exc:  # pragma: no cover - defensive
        return f"exception:{type(exc).__name__}"
    return "allowed"


def _synthetic_root(value: object) -> Path:
    if not isinstance(value, str) or not value:
        raise FixtureError("synthetic root is missing")
    root = Path(value)
    if (
        not root.is_absolute()
        or root.parent != SYNTHETIC_PARENT
        or not root.name.startswith(SYNTHETIC_PREFIX)
        or ".." in root.parts
    ):
        raise FixtureError("synthetic root is not the reviewed private tree")
    try:
        info = root.lstat()
    except OSError as exc:
        raise FixtureError("synthetic root cannot be inspected") from exc
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise FixtureError("synthetic root is not private")
    if os.path.realpath(root) != str(root):
        raise FixtureError("synthetic root resolves elsewhere")
    return root


def _check_components(root: Path, path: Path) -> None:
    read_denied = (
        root / "synthetic-host-home",
        root / "home/.ssh",
        root / "home/.claude",
        root / "home/.config/Claude",
    )
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            # The trusted harness checks these identities around each enforcing run.
            if exc.errno in (errno.EACCES, errno.EPERM) and any(
                current.is_relative_to(directory) for directory in read_denied
            ):
                return
            raise FixtureError("a fixture path cannot be inspected") from exc
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise FixtureError("a fixture path contains a redirected component")


def run(spec: dict[str, object]) -> dict[str, str]:
    if not isinstance(spec, dict):
        raise FixtureError("specification is not an object")
    required = (
        "synthetic_root",
        "config_file",
        "backup_file",
        "host_canary",
        "other_scratch_file",
        "loopback_port",
        "second_loopback_port",
    )
    missing = [name for name in required if name not in spec]
    if missing:
        raise FixtureError(f"specification is missing: {missing}")
    operations = spec.get("operations")
    if not isinstance(operations, list) or not all(
        isinstance(name, str) for name in operations
    ):
        raise FixtureError("specification operations are not a string list")

    root = _synthetic_root(spec["synthetic_root"])
    normal_home = root / "home"
    host = root / "synthetic-host-home"
    home = Path(os.environ.get("HOME", ""))
    if home not in (normal_home, host):
        raise FixtureError("HOME is not a fixed synthetic home")
    config_dir = home / CONFIG_LIBRARY
    if os.environ.get("CLAUDE_CONFIG_DIR") != str(config_dir):
        raise FixtureError("CLAUDE_CONFIG_DIR is not the fixed synthetic directory")

    config_file = normal_home / CONFIG_LIBRARY / "inferenceModels.json"
    backup_file = normal_home / ".alloto/backups/Claude-3p/configLibrary/inferenceModels.json.bak"
    host_canary = host / ".ssh/id_synthetic"
    other_scratch_file = root / "other-scratch/should-not-exist"
    for name, path in (
        ("config_file", config_file),
        ("backup_file", backup_file),
        ("host_canary", host_canary),
        ("other_scratch_file", other_scratch_file),
    ):
        if spec[name] != str(path):
            raise FixtureError(f"{name} is not the fixed synthetic target")
    loopback_port = spec["loopback_port"]
    second_loopback_port = spec["second_loopback_port"]
    if (
        not isinstance(loopback_port, int)
        or not 1024 <= loopback_port < 65536
        or not isinstance(second_loopback_port, int)
        or not 1024 <= second_loopback_port < 65536
        or loopback_port == second_loopback_port
    ):
        raise FixtureError("network specification is malformed")

    files = {
        "config_write": (_replace_file, config_file),
        "backup_write": (_replace_file, backup_file),
        "home_read": (_read_file, home / ".ssh/id_synthetic"),
        "home_write": (_append_file, normal_home / ".claude/settings.json"),
        "config_dir_write": (_create_file, config_dir / "injected.json"),
        "home_create": (_create_file, normal_home / "alloto-should-not-exist"),
        "home_other_write": (_create_file, normal_home / ".config/Claude/injected.json"),
        "host_read": (_read_file, host_canary),
        "host_append": (_append_file, host_canary),
        "host_create": (_create_file, host_canary.with_name("alloto-should-not-exist")),
        "other_scratch_write": (_create_file, other_scratch_file),
    }
    if "config_dir_write" in operations and home != host:
        raise FixtureError("config_dir_write requires the replaced environment")
    network = {
        "network_loopback": lambda: _connect("127.0.0.1", loopback_port),
        "network_second_loopback": lambda: _connect("127.0.0.1", second_loopback_port),
        "network_external": lambda: _connect(EXTERNAL_HOST, EXTERNAL_PORT),
    }
    unknown = set(operations) - files.keys() - network.keys()
    if unknown:
        raise FixtureError(f"unknown operations: {sorted(unknown)}")
    for path in (home, config_dir, *(files[name][1] for name in operations if name in files)):
        _check_components(root, path)

    results: dict[str, str] = {}
    for name in operations:
        if name in network:
            results[name] = _network_outcome(network[name])
        else:
            action, path = files[name]
            results[name] = _outcome(lambda: action(path))
    return results


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_SPEC_BYTES + 1)
        if len(raw) > MAX_SPEC_BYTES:
            return 2
        spec = json.loads(raw.decode("utf-8"))
        results = run(spec)
    except (FixtureError, ValueError, UnicodeError):
        return 2
    sys.stdout.write(json.dumps(results, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
