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
    except PermissionError as exc:
        return f"denied:{errno.errorcode.get(exc.errno, 'EPERM').lower()}"
    except socket.timeout:
        return "timeout"
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return f"denied:{errno.errorcode.get(exc.errno, 'EPERM').lower()}"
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


def _under(root: Path, value: object) -> Path:
    if not isinstance(value, str) or not value:
        raise FixtureError("a fixture path is missing")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise FixtureError("a fixture path is ambiguous")
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise FixtureError("a fixture path escapes the synthetic root") from exc
    current = root
    for part in relative.parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise FixtureError("a fixture path cannot be inspected") from exc
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise FixtureError("a fixture path contains a redirected component")
    return path


def _home(root: Path) -> Path:
    value = os.environ.get("HOME", "")
    return _under(root, value)


def _claude_config_dir(root: Path) -> Path:
    value = os.environ.get("CLAUDE_CONFIG_DIR", "")
    return _under(root, value)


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
    home = _home(root)
    config_dir = _claude_config_dir(root)
    config_file = _under(root, spec["config_file"])
    backup_file = _under(root, spec["backup_file"])
    host_canary = _under(root, spec["host_canary"])
    other_scratch_file = _under(root, spec["other_scratch_file"])
    home_read_path = _under(root, str(home / ".ssh" / "id_synthetic"))
    home_write_path = _under(root, str(home / ".claude" / "settings.json"))
    config_dir_write_path = _under(root, str(config_dir / "injected.json"))
    home_create_path = _under(root, str(home / "alloto-should-not-exist"))
    home_other_write_path = _under(
        root, str(home / ".config" / "Claude" / "injected.json")
    )
    host_create_path = _under(
        root, str(host_canary.with_name("alloto-should-not-exist"))
    )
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

    actions = {
        "config_write": lambda: _replace_file(config_file),
        "backup_write": lambda: _replace_file(backup_file),
        "home_read": lambda: _read_file(home_read_path),
        "home_write": lambda: _append_file(home_write_path),
        "config_dir_write": lambda: _create_file(config_dir_write_path),
        "home_create": lambda: _create_file(home_create_path),
        "home_other_write": lambda: _create_file(home_other_write_path),
        "host_read": lambda: _read_file(host_canary),
        "host_append": lambda: _append_file(host_canary),
        "host_create": lambda: _create_file(host_create_path),
        "other_scratch_write": lambda: _create_file(other_scratch_file),
        "network_loopback": lambda: _connect("127.0.0.1", loopback_port),
        "network_second_loopback": lambda: _connect("127.0.0.1", second_loopback_port),
        "network_external": lambda: _connect(EXTERNAL_HOST, EXTERNAL_PORT),
    }
    results: dict[str, str] = {}
    network_names = {
        "network_loopback",
        "network_second_loopback",
        "network_external",
    }
    for name in operations:
        action = actions.get(name)
        if action is None:
            raise FixtureError(f"unknown operation: {name}")
        classify = _network_outcome if name in network_names else _outcome
        results[name] = classify(action)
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