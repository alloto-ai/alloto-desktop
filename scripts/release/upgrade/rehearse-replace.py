#!/usr/bin/env python3
"""Bounded, synthetic binary-replacement and rollback rehearsal (I slice, first cut).

This does NOT install the application, replace a real binary, launch a process,
read the user profile, or touch the network. It exercises the file-level part of
the first-upgrade contract inside a fresh, private directory under the system
temporary directory, using generated payloads only:

1. "install" synthetic version v1 plus private data files with explicit 0600
   modes, and record their digests;
2. replace the install unit with version v2 using a same-directory stage, rename
   to a backup, rename the new unit into place, and fsync the parent;
3. optionally inject one interruption (`before-swap`, `mid-swap`, `after-swap`,
   `after-verify`) and prove rollback restores the v1 bytes exactly while the
   data files keep their bytes and modes;
4. on success, prove v2 is active, the backup is gone, and the data is still
   byte-identical.

Both platform shapes are covered:

* `windows-exe`: `install/Alloto/alloto-desktop.exe` is replaced as a file;
* `macos-app`: `install/Alloto.app` is replaced as a bundle directory.

Every path this tool writes, renames, or deletes must resolve inside the private
stage root; the root itself must be empty (or absent), owned by the current user,
and inside the system temporary directory. The rehearsal is bounded: a fixed
step list, no retries, no sleeps, no subprocesses, no downloads.

The JSON evidence is a rehearsal result, not a statement that any real package
was installed, started, or rolled back. Real Windows/macOS upgrade acceptance
still needs a hosted or VM run of the actual installers.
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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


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


def prepare_stage(stage: Path | None) -> tuple[Path, bool]:
    """Return (stage_root, created_here). Require a private, empty, temp stage."""
    created = stage is None
    if stage is None:
        stage = Path(tempfile.mkdtemp(prefix=PREFIX))
    if stage.is_symlink():
        raise RehearsalError(f"stage root must not be a symlink: {stage}")
    if stage.exists():
        if not stage.is_dir():
            raise RehearsalError(f"stage root must be a directory: {stage}")
        if any(stage.iterdir()):
            raise RehearsalError(f"stage root must be empty: {stage}")
    else:
        stage.mkdir(parents=True, mode=0o700)
        os.chmod(stage, 0o700)
    mode = stat.S_IMODE(stage.stat().st_mode)
    if mode & 0o077:
        raise RehearsalError(f"stage root must be private (0700), found {mode:o}: {stage}")
    root = stage.resolve(strict=True)
    temporary = Path(tempfile.gettempdir()).resolve(strict=True)
    if root == temporary or temporary not in root.parents:
        raise RehearsalError(
            f"stage root must live inside the system temporary directory ({temporary}): {stage}"
        )
    if root == Path.home().resolve(strict=False):
        raise RehearsalError("stage root must not be the real user home directory")
    return root, created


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


def replace_unit(layout: Layout, staged: Path, fail_at: str) -> None:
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
        raise InjectedFailure("before-swap")
    os.rename(layout.unit, backup)
    fsync_dir(parent)
    if fail_at == "mid-swap":
        raise InjectedFailure("mid-swap")
    os.rename(pending, layout.unit)
    fsync_dir(parent)
    if fail_at == "after-swap":
        raise InjectedFailure("after-swap")
    observed = unit_digest(layout.unit)
    expected = unit_digest(staged)
    if observed != expected:
        raise RehearsalError("replaced unit does not match the staged payload digest")
    if fail_at == "after-verify":
        raise InjectedFailure("after-verify")
    remove_path(layout.stage, backup)
    fsync_dir(parent)


def rollback(layout: Layout, staged: Path) -> None:
    """Restore the v1 unit from the backup, whatever step was interrupted."""
    parent = layout.unit.parent
    backup = parent / f"{layout.unit.name}{BACKUP_SUFFIX}"
    pending = parent / f"{staged.name}{NEW_SUFFIX}"
    if backup.exists() or backup.is_symlink():
        if layout.unit.exists() or layout.unit.is_symlink():
            remove_path(layout.stage, layout.unit)
        os.rename(backup, layout.unit)
        fsync_dir(parent)
    for leftover in (pending,):
        if leftover.exists() or leftover.is_symlink():
            remove_path(layout.stage, leftover)


def rehearse(layout_name: str, stage: Path | None, fail_at: str) -> tuple[dict[str, Any], Path, bool]:
    """Run one bounded rehearsal; the caller decides whether to keep the stage."""
    if layout_name not in LAYOUTS:
        raise RehearsalError(f"unknown layout {layout_name!r}; choose from {LAYOUTS}")
    if fail_at not in FAIL_POINTS:
        raise RehearsalError(f"unknown failure point {fail_at!r}; choose from {FAIL_POINTS}")
    stage_root, created = prepare_stage(stage)
    layout = Layout(layout_name, stage_root)
    layout.install()
    data_before = data_snapshot(layout)
    v1_digest = unit_digest(layout.unit)
    checks: list[str] = []
    injected = fail_at != "none"
    rolled_back = False
    try:
        staged = layout.stage_payload(V2_BYTES)
        if unit_digest(staged) == v1_digest:
            raise RehearsalError("synthetic v2 payload must differ from v1")
        if fail_at == "none":
            replace_unit(layout, staged, "none")
            active = unit_digest(layout.unit)
            if active != unit_digest(staged):
                raise RehearsalError("upgrade did not activate the staged payload")
            backup = layout.unit.parent / f"{layout.unit.name}{BACKUP_SUFFIX}"
            if backup.exists():
                raise RehearsalError("upgrade left the backup behind after success")
        else:
            try:
                replace_unit(layout, staged, fail_at)
            except InjectedFailure:
                rolled_back = True
            rollback(layout, staged)
            if unit_digest(layout.unit) != v1_digest:
                raise RehearsalError("rollback did not restore the exact v1 bytes")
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
        "layout": layout_name,
        "stage_root": str(stage_root),
        "install_root": layout.install_root.relative_to(stage_root).as_posix(),
        "data_root": layout.data_root.relative_to(stage_root).as_posix(),
        "injected_failure": fail_at,
        "interrupted": injected,
        "rollback_performed": rolled_back,
        "final_installed": "v2" if fail_at == "none" else "v1",
        "data_unchanged": True,
        "data_files": data_before,
        "checks": checks,
        "result": "pass",
        "note": "No real application, installer, credential, or user data was used.",
    }
    return evidence, stage_root, created


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--layout", choices=LAYOUTS, default="windows-exe")
    parser.add_argument("--fail-at", choices=FAIL_POINTS, default="none")
    parser.add_argument(
        "--stage-root",
        type=Path,
        help="existing empty private directory inside the system temp dir (default: fresh mkdtemp)",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep a stage root that this run created (a caller-provided root is never removed)",
    )
    parser.add_argument("--json-out", type=Path, help="also write the evidence JSON to this path")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    stage: Path | None = args.stage_root
    try:
        evidence, stage_root, created = rehearse(args.layout, stage, args.fail_at)
    except RehearsalError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    payload = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        try:
            args.json_out.write_text(payload, encoding="utf-8")
        except OSError as exc:
            print(f"FAIL  cannot write --json-out {args.json_out}: {exc}", file=sys.stderr)
            return 1
    print(json.dumps(evidence, indent=2, sort_keys=True))
    if created and not args.keep:
        try:
            remove_path(Path(tempfile.gettempdir()).resolve(strict=True), stage_root)
            print(f"note  removed the synthetic stage root {stage_root}")
        except OSError as exc:
            print(f"note  kept the synthetic stage root {stage_root} (cleanup failed: {exc})")
    else:
        print(f"note  kept the synthetic stage root {stage_root}")
    print(
        "ok    synthetic replacement rehearsal only; nothing was installed, launched, "
        "signed, or downloaded"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))