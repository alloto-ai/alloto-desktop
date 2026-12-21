#!/usr/bin/env python3
"""Read-only local trial pinning the three workspace build inputs.

This is the small fourth-round A slice: it verifies the exact bytes of the
root ``Cargo.toml``, the reviewed ``Cargo.lock`` (the same #42 lock pin used by
``d1_dependency_inputs.py``) and the fixed ``Cargo.toml`` under
``crates/alloto-core``, ``crates/alloto-credentials`` and
``crates/alloto-desktop`` -- the three workspace package identifiers the
reviewed ledger records as version ``0.1.0``.  Exact manifest pins make a TOML
parser unnecessary: any different byte fails closed.

The checker only lists the fixed path directories, then opens each ordinary
non-symlink manifest with ``O_NOFOLLOW``, checks the opened descriptor is the
same size-bounded regular file, and hashes the bounded bytes read from it.  It
does not prove the rest of the source tree, dependency resolution, a cold
offline build, or safety against a concurrent writer (TOCTOU); nothing is
fetched, built, executed or retained, and the report contains fixed relative
identifiers only.  The CLI accepts no arguments.

"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_FAILED = 1

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

MAX_BYTES = 1_048_576
READ_CHUNK = 65_536

# The reviewed #42 lock pin, reused unchanged; a new lock needs a separately
# reviewed exact-SHA ledger.  The root and package manifests are pinned at the
# merged trusted base.  Paths are fixed relative identifiers, in report order.
REVIEWED_LOCK_SHA256 = (
    "4773def655a0a67b3dd2ef7e14b1f54540ea3d027ea43f1492ee4e4859f3574f"
)
WORKSPACE_INPUTS = (
    ("Cargo.toml", "a94a2810abaa6768b684cd43977a3635b7b896325afda1e6b6608dfac006295d"),
    ("Cargo.lock", REVIEWED_LOCK_SHA256),
    (
        "crates/alloto-core/Cargo.toml",
        "e016139774132394f3ba7c440d1171a204e1966dcd891ed26fa5e4ce142aa8e6",
    ),
    (
        "crates/alloto-credentials/Cargo.toml",
        "3ee8f16d4dd2994575545b073ed28e148d822a308b618b9f3bd002b1e63fb1e5",
    ),
    (
        "crates/alloto-desktop/Cargo.toml",
        "a6a0167b97830f25232e54e059429c330aad6c8b9f2cc85b92621a3417707604",
    ),
)
WORKSPACE_PACKAGES = (
    ("alloto-core", "0.1.0", "crates/alloto-core/Cargo.toml"),
    ("alloto-credentials", "0.1.0", "crates/alloto-credentials/Cargo.toml"),
    ("alloto-desktop", "0.1.0", "crates/alloto-desktop/Cargo.toml"),
)

PROVED = (
    "exact bytes of the fixed root Cargo.toml, Cargo.lock and three workspace "
    "package manifests only"
)
UNPROVED = (
    "rest of the source tree; dependency resolution; cold offline build; "
    "concurrent-writer (TOCTOU) safety"
)


class WorkspaceInputRejected(RuntimeError):
    """A fixed workspace build input is missing, changed or not ordinary."""


def _relative_parts(relative: str) -> list[str]:
    parts = relative.split("/")
    if relative.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise WorkspaceInputRejected("workspace input identifier is not fixed-relative")
    return parts


def _require_root(root: Path) -> None:
    try:
        info = os.lstat(root)
    except OSError:
        raise WorkspaceInputRejected("repository root is missing") from None
    if not stat.S_ISDIR(info.st_mode):
        raise WorkspaceInputRejected("repository root is not an ordinary directory")


def _require_directories(root: Path) -> None:
    parents = sorted(
        parent
        for relative, _ in WORKSPACE_INPUTS
        if (parent := "/".join(_relative_parts(relative)[:-1]))
    )
    for relative in parents:
        path = root
        parts = _relative_parts(relative)
        for index, part in enumerate(parts, 1):
            path = path / part
            try:
                info = os.lstat(path)
            except OSError:
                raise WorkspaceInputRejected(
                    f"missing directory: {'/'.join(parts[:index])}"
                ) from None
            if not stat.S_ISDIR(info.st_mode):
                raise WorkspaceInputRejected(
                    f"not an ordinary directory: {'/'.join(parts[:index])}"
                )


def _read_pinned(root: Path, relative: str, expected_sha256: str) -> dict:
    path = root / relative
    try:
        before = os.lstat(path)
    except OSError:
        raise WorkspaceInputRejected(f"missing workspace input: {relative}") from None
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise WorkspaceInputRejected(f"not an ordinary file: {relative}")
    if before.st_size > MAX_BYTES:
        raise WorkspaceInputRejected(f"workspace input is too large: {relative}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise WorkspaceInputRejected(
            f"unreadable workspace input: {relative}"
        ) from None
    try:
        blocks: list[bytes] = []
        total = 0
        while total <= MAX_BYTES:
            block = os.read(fd, min(READ_CHUNK, MAX_BYTES + 1 - total))
            if not block:
                break
            blocks.append(block)
            total += len(block)
        opened = os.fstat(fd)
    finally:
        os.close(fd)

    if not stat.S_ISREG(opened.st_mode):
        raise WorkspaceInputRejected(f"not an ordinary file: {relative}")
    if total > MAX_BYTES or opened.st_size > MAX_BYTES:
        raise WorkspaceInputRejected(f"workspace input is too large: {relative}")
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
        raise WorkspaceInputRejected(
            f"workspace input changed while opening: {relative}"
        )

    digest = hashlib.sha256(b"".join(blocks)).hexdigest()
    if digest != expected_sha256:
        raise WorkspaceInputRejected(f"workspace input bytes changed: {relative}")
    return {"id": relative, "sha256": digest, "bytes": total}


def verify_workspace_inputs(root: Path = REPO_ROOT) -> dict:
    """Verify only the fixed workspace build inputs under ``root``."""
    _require_root(root)
    _require_directories(root)
    inputs = [
        _read_pinned(root, relative, expected)
        for relative, expected in WORKSPACE_INPUTS
    ]
    return {
        "schema": 1,
        "check": "d1-workspace-source-intake",
        "status": "ok",
        "inputs": inputs,
        "workspace_packages": [
            {"name": name, "version": version, "manifest": manifest}
            for name, version, manifest in WORKSPACE_PACKAGES
        ],
        "proved": PROVED,
        "unproved": UNPROVED,
    }


def main(argv: list[str] | None = None) -> int:
    """Verify the fixed real tree and print a bounded fixed-identifier report."""
    if argv:
        print(
            json.dumps(
                {
                    "schema": 1,
                    "check": "d1-workspace-source-intake",
                    "status": "failed",
                    "reason": "unexpected arguments",
                },
                sort_keys=True,
            )
        )
        return EXIT_FAILED
    try:
        report = verify_workspace_inputs(REPO_ROOT)
    except WorkspaceInputRejected as exc:
        print(
            json.dumps(
                {
                    "schema": 1,
                    "check": "d1-workspace-source-intake",
                    "status": "failed",
                    "reason": str(exc),
                },
                sort_keys=True,
            )
        )
        return EXIT_FAILED
    print(json.dumps(report, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))