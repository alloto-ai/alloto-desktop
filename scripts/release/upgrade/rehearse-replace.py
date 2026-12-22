#!/usr/bin/env python3
"""Bounded, synthetic binary-replacement and rollback rehearsal (I slice, first cut).

This does NOT install the application, replace a real binary, launch a process,
read the user profile, or touch the network. It exercises the file-level part of
the first-upgrade contract inside a fresh, private directory created under the
system temporary directory, using generated payloads only:

1. "install" synthetic version v1 plus private data files with explicit 0600
   modes, and record their digests;
2. replace the install unit with version v2 using a same-directory stage, rename
   to a backup, rename the new unit into place, and fsync the parent;
3. optionally inject one interruption (`before-swap`, `mid-swap`, `after-swap`,
   `after-verify`). The rehearsal records the observed unit/backup/pending state
   at that checkpoint, then either cleans up the staged pending unit or restores
   the backup, and proves the v1 bytes and private data are back exactly;
4. on success, prove v2 is active, the backup is gone, and the data is still
   byte-identical.

Both platform shapes are covered:

* `windows-exe`: `install/Alloto/alloto-desktop.exe` is replaced as a file;
* `macos-app`: `install/Alloto.app` is replaced as a bundle directory.

Every path this tool writes, renames, or deletes must resolve inside the private
stage root; the root itself is always a fresh `mkdtemp` directory, owned by the
current user, mode 0700, and inside a trusted system temporary directory. There
is no option to point the rehearsal at an arbitrary output or staging path. The
rehearsal is bounded: a fixed step list, no retries, no sleeps, no subprocesses,
no downloads. Stdout contains only the evidence JSON; human status goes to stderr.

This is a POSIX synthetic fixture: Windows-shaped names are simulated on a POSIX
filesystem, and "0600/0700" are POSIX permission bits. It says nothing about
NTFS ACLs, Windows file semantics, or native installers. The JSON evidence is a
rehearsal result, not a statement that any real package was installed, started,
or rolled back. Real Windows/macOS upgrade acceptance still needs a hosted or VM
run of the actual installers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

LAYOUTS = ("windows-exe", "macos-app")
FAIL_POINTS = ("none", "before-swap", "mid-swap", "after-swap", "after-verify")
PREFIX = "alloto-replace-rehearsal-"
BACKUP_SUFFIX = ".alloto-old"
NEW_SUFFIX = ".alloto-new"

# What the filesystem must look like at each injected interruption, before any
# rollback work runs. "v1"/"v2" mean the digest matches that synthetic payload.
EXPECTED_INTERRUPTION_STATE = {
    "before-swap": {"unit": "v1", "backup": "absent", "pending": "present"},
    "mid-swap": {"unit": "absent", "backup": "v1", "pending": "present"},
    "after-swap": {"unit": "v2", "backup": "v1", "pending": "absent"},
    "after-verify": {"unit": "v2", "backup": "v1", "pending": "absent"},
}

V1_BYTES = b"alloto synthetic payload version=v1\n" + bytes(range(256)) * 64
V2_BYTES = b"alloto synthetic payload version=v2\n" + bytes(range(255, -1, -1)) * 64
DATA_FILES = {
    "preferences.json": b'{"format":"rehearsal","saved":true}\n',
    "backups/index.json": b'{"entries":["rehearsal-v1"]}\n',
}


class RehearsalError(Exception):
    """The rehearsal refused to run or an invariant failed."""


class InjectedFailure(Exception):
    """The requested synthetic interruption happened."""


def sha256_file(path: Path) -> str:
    """Stream the exact SHA-256 with only the standard 3.9 hashlib API."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def unit_digest(path: Path) -> str:
    """Digest a file, or a directory tree keyed by relative path."""
    if path.is_file():
        return sha256_file(path)
    if not path.is_dir():
        raise RehearsalError(f"install unit is missing: {path}")
    digest = hashlib.sha256()
    for entry in sorted(item for item in path.rglob("*") if item.is_file()):
        relative = entry.relative_to(path).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(bytes.fromhex(sha256_file(entry)))
    return digest.hexdigest()


def contained(stage: Path, path: Path) -> Path:
    """Refuse any path that is not inside the private stage root."""
    resolved = path.resolve(strict=False)
    if resolved != stage and stage not in resolved.parents:
        raise RehearsalError(f"path escapes the rehearsal stage: {path}")
    return path


def fsync_dir(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def write_file(stage: Path, path: Path, data: bytes, mode: int) -> None:
    contained(stage, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, mode)
    actual = stat.S_IMODE(path.stat().st_mode)
    if actual != mode:
        raise RehearsalError(f"permissions for {path} are {actual:o}, expected {mode:o}")
    fsync_dir(path.parent)


def remove_path(stage: Path, path: Path) -> None:
    contained(stage, path)
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def trusted_temp_root() -> Path:
    """Resolve the system temp directory and require a trusted ancestry.

    A world-writable directory is acceptable only when it has the sticky bit,
    as `/tmp` normally does. This keeps a fresh 0700 stage root from being
    created in a directory another user can replace.
    """
    if os.name != "posix":
        raise RehearsalError("the synthetic rehearsal requires a POSIX host")
    try:
        # gettempdir() writes a probe to an environment-selected directory.
        root = Path("/tmp").resolve(strict=True)
    except OSError as exc:
        raise RehearsalError(f"cannot resolve the system temporary directory: {exc}") from exc
    if not root.is_dir():
        raise RehearsalError(f"system temporary directory is not a directory: {root}")
    for directory in (root, *root.parents):
        info = directory.stat()
        if info.st_uid not in (0, os.geteuid()) or (
            stat.S_IMODE(info.st_mode) & 0o022 and not info.st_mode & stat.S_ISVTX
        ):
            raise RehearsalError(
                f"temporary directory ancestor is not trusted "
                f"(must not allow replacement by other users): {directory}"
            )
    return root


def validate_stage(stage: Path, temp_root: Path | None = None) -> Path:
    """Require a private, empty directory under the trusted temp root."""
    if stage.is_symlink():
        raise RehearsalError(f"stage root must not be a symlink: {stage}")
    if not stage.exists():
        raise RehearsalError(f"stage root does not exist: {stage}")
    if not stage.is_dir():
        raise RehearsalError(f"stage root must be a directory: {stage}")
    try:
        occupied = any(stage.iterdir())
    except OSError as exc:
        raise RehearsalError(f"cannot inspect the stage root {stage}: {exc}") from exc
    if occupied:
        raise RehearsalError(f"stage root must be empty: {stage}")
    mode = stat.S_IMODE(stage.stat().st_mode)
    if mode & 0o077:
        raise RehearsalError(f"stage root must be private (0700), found {mode:o}: {stage}")
    if mode & 0o700 != 0o700:
        raise RehearsalError(f"stage root must be usable by its owner, found {mode:o}: {stage}")
    root = stage.resolve(strict=True)
    temporary = trusted_temp_root() if temp_root is None else temp_root
    if root == temporary or temporary not in root.parents:
        raise RehearsalError(
            f"stage root must live inside the system temporary directory ({temporary}): {stage}"
        )
    if root == Path.home().resolve(strict=False):
        raise RehearsalError("stage root must not be the real user home directory")
    return root


def prepare_stage() -> Path:
    """Create one fresh private stage under the trusted temp root."""
    temp_root = trusted_temp_root()
    stage = Path(tempfile.mkdtemp(prefix=PREFIX, dir=temp_root))
    try:
        return validate_stage(stage, temp_root)
    except RehearsalError:
        shutil.rmtree(stage, ignore_errors=True)
        raise


class Layout:
    def __init__(self, name: str, stage: Path) -> None:
        self.name = name
        self.stage = stage
        self.data_root = stage / "data"
        if name == "windows-exe":
            self.install_root = stage / "install" / "Alloto"
            self.unit = self.install_root / "alloto-desktop.exe"
            self.payload_root = stage / "payload" / "windows-exe"
            self.uninstaller = self.install_root / "uninstall.exe"
        elif name == "macos-app":
            self.install_root = stage / "install"
            self.unit = self.install_root / "Alloto.app"
            self.payload_root = stage / "payload" / "macos-app"
            self.uninstaller = None
        else:  # pragma: no cover - argparse restricts the value
            raise RehearsalError(f"unknown layout: {name}")

    def build_payload(self, destination: Path, version: str, payload: bytes) -> None:
        if self.name == "windows-exe":
            write_file(self.stage, destination, payload, 0o755)
            return
        executable = destination / "Contents" / "MacOS" / "alloto-desktop"
        write_file(self.stage, executable, payload, 0o755)
        write_file(
            self.stage,
            destination / "Contents" / "Info.plist",
            f"<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>\n".encode(),
            0o644,
        )
        write_file(
            self.stage,
            destination / "Contents" / "Resources" / "probe.txt",
            f"synthetic probe {version}\n".encode(),
            0o644,
        )

    def install(self) -> None:
        self.data_root.mkdir(parents=True)
        os.chmod(self.data_root, 0o700)
        for relative, data in DATA_FILES.items():
            write_file(self.stage, self.data_root / relative, data, 0o600)
        self.install_root.mkdir(parents=True)
        if self.name == "windows-exe":
            write_file(self.stage, self.unit, V1_BYTES, 0o755)
            write_file(self.stage, self.uninstaller, b"uninstaller v1 marker\n", 0o755)
        else:
            self.build_payload(self.unit, "1", V1_BYTES)

    def stage_payload(self, payload: bytes) -> Path:
        if self.payload_root.exists():
            remove_path(self.stage, self.payload_root)
        self.payload_root.mkdir(parents=True)
        if self.name == "windows-exe":
            staged = self.payload_root / "alloto-desktop.exe"
            self.build_payload(staged, "2", payload)
        else:
            staged = self.payload_root / "Alloto.app"
            self.build_payload(staged, "2", payload)
        return staged


def data_snapshot(layout: Layout) -> list[dict[str, str]]:
    snapshot = []
    for relative in sorted(DATA_FILES):
        path = layout.data_root / relative
        snapshot.append(
            {
                "path": relative,
                "mode": f"{stat.S_IMODE(path.stat().st_mode):04o}",
                "sha256": sha256_file(path),
            }
        )
    return snapshot


def unit_state(layout: Layout, staged: Path, v1_digest: str, v2_digest: str) -> dict[str, str]:
    """Describe the unit, backup, and pending paths without trusting a flag."""
    parent = layout.unit.parent
    backup = parent / f"{layout.unit.name}{BACKUP_SUFFIX}"
    pending = parent / f"{staged.name}{NEW_SUFFIX}"

    def kind(path: Path) -> str:
        if not path.exists() and not path.is_symlink():
            return "absent"
        digest = unit_digest(path)
        if digest == v1_digest:
            return "v1"
        if digest == v2_digest:
            return "v2"
        return "other"

    return {
        "unit": kind(layout.unit),
        "backup": kind(backup),
        "pending": "present" if pending.exists() or pending.is_symlink() else "absent",
    }


def swap_unit(layout: Layout, staged: Path, fail_at: str) -> Path:
    parent = layout.unit.parent
    backup = parent / f"{layout.unit.name}{BACKUP_SUFFIX}"
    pending = parent / f"{staged.name}{NEW_SUFFIX}"
    if backup.exists() or pending.exists():
        raise RehearsalError(f"stale rehearsal artifacts beside {layout.unit}")
    # Stage the new unit inside the install root's parent (same volume) so both
    # renames are local and can be undone without copying.
    if staged.is_dir():
        shutil.copytree(staged, pending)
    else:
        shutil.copyfile(staged, pending)
    os.chmod(pending, 0o755)
    fsync_dir(parent)
    if fail_at == "before-swap":
        raise InjectedFailure(fail_at)
    os.rename(layout.unit, backup)
    fsync_dir(parent)
    if fail_at == "mid-swap":
        raise InjectedFailure(fail_at)
    os.rename(pending, layout.unit)
    fsync_dir(parent)
    if fail_at == "after-swap":
        raise InjectedFailure(fail_at)
    return backup


def rollback(layout: Layout, staged: Path) -> str:
    """Undo whatever step was interrupted and report what was actually done."""
    parent = layout.unit.parent
    backup = parent / f"{layout.unit.name}{BACKUP_SUFFIX}"
    pending = parent / f"{staged.name}{NEW_SUFFIX}"
    action = "cleanup-pending"
    if backup.exists() or backup.is_symlink():
        if layout.unit.exists() or layout.unit.is_symlink():
            remove_path(layout.stage, layout.unit)
        os.rename(backup, layout.unit)
        fsync_dir(parent)
        action = "restored-backup"
    if pending.exists() or pending.is_symlink():
        remove_path(layout.stage, pending)
    return action


def rehearse(layout_name: str, fail_at: str) -> tuple[dict[str, Any], Path]:
    """Run one bounded rehearsal in a fresh private stage; the caller cleans it up."""
    if layout_name not in LAYOUTS:
        raise RehearsalError(f"unknown layout {layout_name!r}; choose from {LAYOUTS}")
    if fail_at not in FAIL_POINTS:
        raise RehearsalError(f"unknown failure point {fail_at!r}; choose from {FAIL_POINTS}")
    stage_root = prepare_stage()
    layout = Layout(layout_name, stage_root)
    layout.install()
    data_before = data_snapshot(layout)
    v1_digest = unit_digest(layout.unit)
    checks: list[str] = []
    injected = fail_at != "none"
    rolled_back = False
    rollback_action = "none"
    witness: dict[str, Any] | None = None
    try:
        staged = layout.stage_payload(V2_BYTES)
        staged_digest = unit_digest(staged)
        if staged_digest == v1_digest:
            raise RehearsalError("synthetic v2 payload must differ from v1")
        verified_digest = None
        try:
            backup = swap_unit(layout, staged, fail_at)
            active = unit_digest(layout.unit)
            if active != staged_digest:
                raise RehearsalError("replaced unit does not match the staged payload digest")
            verified_digest = active
            if fail_at == "after-verify":
                raise InjectedFailure(fail_at)
        except InjectedFailure as exc:
            checkpoint = str(exc)
            if checkpoint != fail_at:
                raise RehearsalError(
                    f"replacement reported checkpoint {checkpoint!r}, expected {fail_at!r}"
                )
            expected_digest = staged_digest if fail_at == "after-verify" else None
            if verified_digest != expected_digest:
                raise RehearsalError(f"interruption {fail_at} did not match verification state")
            observed = unit_state(layout, staged, v1_digest, staged_digest)
            expected = EXPECTED_INTERRUPTION_STATE[fail_at]
            if observed != expected:
                raise RehearsalError(f"interruption {fail_at} left {observed}, expected {expected}")
            rollback_action = rollback(layout, staged)
            after = unit_state(layout, staged, v1_digest, staged_digest)
            expected_after = {"unit": "v1", "backup": "absent", "pending": "absent"}
            if after != expected_after:
                raise RehearsalError(f"rollback left {after}, expected {expected_after}")
            witness = {
                "checkpoint": checkpoint,
                "verified_unit_sha256": verified_digest,
                "observed_before_rollback": observed,
                "rollback_action": rollback_action,
                "observed_after_rollback": after,
            }
            rolled_back = True
            if unit_digest(layout.unit) != v1_digest:
                raise RehearsalError("rollback did not restore the exact v1 bytes")
        else:
            if fail_at != "none":
                raise RehearsalError(
                    f"replacement did not reach the requested interruption {fail_at}"
                )
            remove_path(layout.stage, backup)
            fsync_dir(backup.parent)
            if unit_digest(layout.unit) != staged_digest:
                raise RehearsalError("upgrade did not activate the staged payload")
            if backup.exists():
                raise RehearsalError("upgrade left the backup behind after success")
        checks.append("install unit state matches the expected outcome")
        if data_snapshot(layout) != data_before:
            raise RehearsalError("private data changed during replacement or rollback")
        checks.append("private data bytes and 0600 modes are unchanged")
        if layout.name == "windows-exe":
            marker = layout.uninstaller.read_bytes()
            if marker != b"uninstaller v1 marker\n":
                raise RehearsalError("the uninstaller marker was modified by the rehearsal")
            checks.append("uninstaller marker is untouched")
        for entry in stage_root.rglob("*"):
            if entry.is_symlink():
                raise RehearsalError(f"rehearsal left a symlink in the stage: {entry}")
        checks.append("no symlinks or escaped paths were created")
        final = "v2" if fail_at == "none" else "v1"
        expected = "v2" if fail_at == "none" else "v1"
        if final != expected:  # pragma: no cover - defensive
            raise RehearsalError("unexpected final installed version")
    except (OSError, shutil.Error) as exc:
        raise RehearsalError(f"filesystem rehearsal failed: {exc}") from exc
    evidence = {
        "kind": "synthetic-replacement-rehearsal",
        "synthetic": True,
        "host_semantics": "posix-synthetic",
        "layout": layout_name,
        "stage_root": str(stage_root),
        "install_root": layout.install_root.relative_to(stage_root).as_posix(),
        "data_root": layout.data_root.relative_to(stage_root).as_posix(),
        "injected_failure": fail_at,
        "interrupted": injected,
        "rollback_performed": rolled_back,
        "rollback_action": rollback_action,
        "failure_witness": witness,
        "final_installed": "v2" if fail_at == "none" else "v1",
        "data_unchanged": True,
        "data_files": data_before,
        "checks": checks,
        "result": "pass",
        "note": "No real application, installer, credential, or user data was used.",
    }
    return evidence, stage_root


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--layout", choices=LAYOUTS, default="windows-exe")
    parser.add_argument("--fail-at", choices=FAIL_POINTS, default="none")
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep the fresh private stage root instead of removing it after success",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        evidence, stage_root = rehearse(args.layout, args.fail_at)
    except RehearsalError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, indent=2, sort_keys=True))
    if not args.keep:
        try:
            remove_path(trusted_temp_root(), stage_root)
            print(f"note  removed the synthetic stage root {stage_root}", file=sys.stderr)
        except OSError as exc:
            print(
                f"note  kept the synthetic stage root {stage_root} (cleanup failed: {exc})",
                file=sys.stderr,
            )
    else:
        print(f"note  kept the synthetic stage root {stage_root}", file=sys.stderr)
    print(
        "ok    synthetic replacement rehearsal only; nothing was installed, launched, "
        "signed, or downloaded",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
