#!/usr/bin/env python3
"""Trial-only staging validation for the supported macOS ``.app.tar.gz`` payload.

The supported archive shape is the one the trusted packaging script creates:

    /usr/bin/tar -czf - Alloto.app

run from the fresh cargo-packager output directory
(``scripts/release/check-packaging-config.py``). That produces exactly one
top-level ``Alloto.app/`` tree and no other top-level entry. The current real
package contains only ``Alloto.app/``, ``Alloto.app/Contents/``,
``Alloto.app/Contents/MacOS/``, ``Alloto.app/Contents/Info.plist``, and
``Alloto.app/Contents/MacOS/alloto-desktop``. This validator accepts additional
regular files and directories inside ``Alloto.app`` so future resources do not
require a shape rewrite, but it accepts nothing that leaves the bundle or that a
self-contained app bundle cannot contain.

The tool is deliberately narrow and inactive:

* the original absolute input path is opened component by component without
  following symlinks; the archive is opened once without blocking on a FIFO,
  and must prove to be a regular file after that open. Size and SHA-256 are
  proven on the bounded copy into a fresh private scratch directory;
* the whole decompressed stream, including tar headers, terminator, and
  permitted zero padding, is bounded before any tar parsing; only one gzip
  member with no optional header fields is accepted, with verified CRC,
  length, end-of-stream marker, and optional BSD tar record padding;
* the tar stream must have contiguous headers and a canonical terminator of at
  least two zero blocks followed only by bounded zero padding; pax and GNU
  extended metadata are rejected so a valid member prefix cannot hide or skip
  data;
* extraction is bounded by archive size, decompressed-stream size, member count,
  per-file size, total file size, path length, and path depth;
* only directories and regular files are accepted. Symlinks, hard links,
  devices, FIFOs, sparse members, absolute paths, ``..`` components, duplicate
  names, and extra top-level entries are rejected;
* the extracted tree is checked for a regular ``Contents/Info.plist`` and
  ``Contents/MacOS/alloto-desktop``, the expected bundle identifier, executable
  name, bundle version, minimum macOS version, and an owner-executable bit;
* the whole scratch directory is removed before a successful result is printed.

It does NOT install, mount, launch, replace, or activate the app. It does not
write ``/Applications``, a real install path, a real user config, a credential,
or a keychain item. It does not use the network, run a subprocess, verify an
Ed25519 artifact signature, or change trust or updater policy. Stdout is one
machine JSON document; human status and tracebacks go to stderr. Exit status is
non-zero when the archive is not the supported, self-contained shape.

``extract_archive_to_candidate`` reuses the same snapshot, gzip/tar checks, and
bundle verification for the #68 apply driver: it extracts into a fresh 0700
directory on the workspace's own volume and renames only the verified
``Alloto.app`` tree to the caller's absent candidate path. It still does not
swap, retain, launch, or activate anything.

Usage:

    python3 scripts/release/upgrade/macos_archive_stage.py \
      --archive /absolute/Alloto_0.1.0_aarch64.app.tar.gz \
      --archive-sha256 <64 lowercase hex> \
      --archive-size <bytes> \
      --expected-version 0.1.0 \
      --expected-executable-sha256 <64 lowercase hex>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import traceback
import types
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
REHEARSAL_PATH = REPO_ROOT / "scripts" / "release" / "upgrade" / "rehearse-replace.py"

SCHEMA = 1
KIND = "alloto-macos-archive-stage"
APP_NAME = "Alloto.app"
INFO_PLIST = "Contents/Info.plist"
EXECUTABLE = "Contents/MacOS/alloto-desktop"
BUNDLE_IDENTIFIER = "ai.alloto.desktop"
EXECUTABLE_NAME = "alloto-desktop"
MINIMUM_SYSTEM_VERSION = "12.0"
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
PREFIX = "alloto-archive-stage-"
CANDIDATE_PREFIX = "alloto-archive-candidate-"
COPY_CHUNK = 1024 * 1024
GZIP_RECORD_BYTES = 10240  # BSD tar's compressed output blocking factor.

# The updater trial transport's configured in-memory ceiling, mirrored here for
# the same reason the packaging checker keeps its own copy: observed bytes are
# compared with the contract without sharing a live module with the updater.
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
# Hard bounds for the disposable extraction. The current trusted package has a
# 16,879,269-byte uncompressed payload in five members; these leave ordinary
# headroom without permitting a decompression or metadata bomb.
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 128
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_PATH_BYTES = 1024
MAX_DEPTH = 8
MAX_PLIST_BYTES = 1024 * 1024

# Tar structural bounds. BSD tar and Python's tarfile both end the member list
# with two 512-byte zero blocks and may then pad the uncompressed stream to a
# 20-block record, so only that much zero padding is accepted.
TAR_BLOCK_BYTES = 512
TAR_TYPE_OFFSET = 156
TAR_TERMINATOR_BYTES = 2 * TAR_BLOCK_BYTES
MAX_TAR_PADDING_BYTES = TAR_TERMINATOR_BYTES + 20 * TAR_BLOCK_BYTES
TAR_ZERO_BLOCK = bytes(TAR_BLOCK_BYTES)
# The trusted packaging script emits USTAR headers for this short bundle path.
# pax/GNU extended metadata would hide variable-length blocks between members.
TAR_METADATA_TYPES = (
    tarfile.XHDTYPE,
    tarfile.XGLTYPE,
    tarfile.GNUTYPE_LONGNAME,
    tarfile.GNUTYPE_LONGLINK,
    getattr(tarfile, "SOLARIS_XHDTYPE", b"X"),
)


class ArchiveStageError(Exception):
    """The validator refused to run or an invariant failed."""


def fail(message: str) -> None:
    raise ArchiveStageError(message)


def load_rehearsal(path: Path = REHEARSAL_PATH):
    """Load the existing replacement rehearsal's scratch helpers read-only.

    The trusted temporary root, private-stage validation, containment, digest,
    and removal helpers are reused unchanged. The source is executed by path
    without importing so no ``__pycache__`` entry is written.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"the replacement rehearsal helpers are missing or a symlink: {path}")
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        fail(f"could not read the replacement rehearsal helpers {path}: {exc}")
    module = types.ModuleType("alloto_archive_stage_rehearsal")
    module.__file__ = str(path)
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as exc:
        fail(f"could not load the replacement rehearsal helpers {path}: {exc}")
    return module


REHEARSAL = load_rehearsal()


def _rehearsal_error(exc: Exception) -> None:
    fail(str(exc))


def _trusted_temp_root() -> Path:
    try:
        return REHEARSAL.trusted_temp_root()
    except REHEARSAL.RehearsalError as exc:
        _rehearsal_error(exc)

def _contained(root: Path, path: Path, label: str) -> Path:
    try:
        return REHEARSAL.contained(root, path)
    except REHEARSAL.RehearsalError as exc:
        fail(f"{label} escapes the disposable scratch: {exc}")


def _sha256_file(path: Path) -> str:
    try:
        return REHEARSAL.sha256_file(path)
    except (OSError, REHEARSAL.RehearsalError) as exc:
        fail(f"could not hash {path}: {exc}")


def _prepare_scratch() -> Path:
    root = _trusted_temp_root()
    try:
        scratch = Path(tempfile.mkdtemp(prefix=PREFIX, dir=root))
    except OSError as exc:
        fail(f"could not create the private scratch directory: {exc}")
    try:
        return REHEARSAL.validate_stage(scratch, root)
    except REHEARSAL.RehearsalError as exc:
        shutil.rmtree(scratch, ignore_errors=True)
        _rehearsal_error(exc)


def _remove_scratch(scratch: Path) -> None:
    root = _trusted_temp_root()
    scratch = Path(scratch)
    if scratch.is_symlink() or scratch.parent != root or not scratch.name.startswith(PREFIX):
        fail(f"refusing to remove an unrecognized scratch directory: {scratch}")
    try:
        REHEARSAL.remove_path(scratch, scratch)
    except (OSError, REHEARSAL.RehearsalError) as exc:
        fail(f"could not remove the private scratch directory {scratch}: {exc}")


def _remove_scratch_quietly(scratch: Path) -> None:
    try:
        _remove_scratch(scratch)
    except Exception:
        pass


def validate_archive(value: str) -> Path:
    """Check path syntax without looking up or rewriting the source."""
    raw = Path(value)
    if not raw.is_absolute():
        fail(f"--archive must be absolute: {value!r}")
    if raw.anchor != "/" or not raw.name or value != str(raw) or ".." in raw.parts:
        fail(f"--archive must be a normalized absolute file path: {value!r}")
    return raw


def _open_regular(source: Path) -> tuple[int, os.stat_result]:
    """Open the original source relative to non-following directory descriptors."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        parent_fd = os.open(source.anchor, flags | os.O_DIRECTORY)
        try:
            for part in source.parts[1:-1]:
                child_fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent_fd)
                os.close(parent_fd)
                parent_fd = child_fd
            descriptor = os.open(source.name, flags, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
    except OSError as exc:
        fail(f"could not open the archive without following symlinks: {exc}")
    try:
        info = os.fstat(descriptor)
    except OSError as exc:
        os.close(descriptor)
        fail(f"could not inspect the opened archive: {exc}")
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        fail(f"--archive is not a regular file: {source}")
    return descriptor, info


def _copy_verified(source: Path, destination: Path, expected_size: int,
                   expected_sha256: str) -> dict:
    """Copy the archive into scratch and prove the copied bytes exactly.

    The source file is opened once with ``O_NOFOLLOW|O_NONBLOCK``.
    The regular-file check, the size, and the SHA-256 are proven on that
    descriptor and on the bounded copy; there is no earlier whole-file hash.
    """
    _contained(destination.parent, destination, "verified archive snapshot")
    source_fd, info = _open_regular(source)
    target_fd = -1
    created = False
    try:
        if info.st_size != expected_size:
            fail(f"--archive size {info.st_size} != --archive-size {expected_size}")
        if info.st_size <= 0 or info.st_size > MAX_ARCHIVE_BYTES:
            fail(f"--archive size is out of bounds: {info.st_size}")
        try:
            target_fd = os.open(
                destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
        except OSError as exc:
            fail(f"could not create the private archive snapshot: {exc}")
        created = True
        digest = hashlib.sha256()
        copied = 0
        with os.fdopen(source_fd, "rb", closefd=False) as source_stream, \
                os.fdopen(target_fd, "wb") as target_stream:
            target_fd = -1
            while chunk := source_stream.read(COPY_CHUNK):
                copied += len(chunk)
                if copied > MAX_ARCHIVE_BYTES:
                    fail("the archive exceeded the byte bound while copying")
                if copied > expected_size:
                    fail("the archive grew beyond --archive-size while copying")
                digest.update(chunk)
                target_stream.write(chunk)
            target_stream.flush()
            os.fsync(target_stream.fileno())
    except BaseException:
        if target_fd >= 0:
            os.close(target_fd)
        if created:
            destination.unlink(missing_ok=True)
        raise
    finally:
        os.close(source_fd)
    if copied != expected_size:
        destination.unlink(missing_ok=True)
        fail(f"the private archive snapshot has {copied} bytes, expected "
             f"{expected_size}")
    value = digest.hexdigest()
    if value != expected_sha256:
        destination.unlink(missing_ok=True)
        fail("the private archive snapshot does not match --archive-sha256")
    os.chmod(destination, 0o600)
    return {"path": str(destination), "sha256": value, "size": copied}


def _member_parts(member: tarfile.TarInfo) -> tuple[str, ...]:
    name = member.name
    if not isinstance(name, str) or not name:
        fail("the archive contains an unnamed member")
    try:
        encoded_name = name.encode("utf-8")
    except UnicodeError as exc:
        fail(f"archive member path is not valid UTF-8: {name!r}: {exc}")
    if len(encoded_name) > MAX_PATH_BYTES:
        fail(f"archive member path is too long: {name!r}")
    if "\\" in name or "\x00" in name:
        fail(f"archive member path contains an unsupported character: {name!r}")
    if name.startswith("/"):
        fail(f"archive member path is absolute: {name!r}")
    parts = tuple(name.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        fail(f"archive member path is not a normalized relative path: {name!r}")
    if len(parts) > MAX_DEPTH:
        fail(f"archive member path is too deep: {name!r}")
    if parts[0] != APP_NAME:
        fail(f"archive has an unsupported top-level entry: {name!r}")
    return parts


def _ensure_parents(extracted: Path, target: Path) -> None:
    relative = target.parent.relative_to(extracted)
    current = extracted
    for part in relative.parts:
        current = current / part
        _contained(extracted, current, f"archive directory {current.name}")
        if current.is_symlink():
            fail(f"archive directory is a symlink: {current}")
        if current.exists():
            if not current.is_dir():
                fail(f"archive path is not a directory: {current}")
            continue
        try:
            current.mkdir(mode=0o700)
        except OSError as exc:
            fail(f"could not create archive directory {current}: {exc}")


def _write_member(target: Path, source, expected: int) -> int:
    _contained(target.parent, target, f"archive file {target.name}")
    try:
        descriptor = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
    except OSError as exc:
        fail(f"could not create archive file {target}: {exc}")
    written = 0
    try:
        with os.fdopen(descriptor, "wb") as stream:
            while chunk := source.read(COPY_CHUNK):
                written += len(chunk)
                if written > expected or written > MAX_FILE_BYTES:
                    fail(f"archive file exceeds its declared size: {target}")
                stream.write(chunk)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    if written != expected:
        target.unlink(missing_ok=True)
        fail(f"archive file has {written} bytes, expected {expected}: {target}")
    return written


def _decompress(snapshot: Path, expanded: Path) -> int:
    """Decompress the verified snapshot into scratch, bounded end to end.

    The bound counts every decompressed byte, so tar headers, terminator, and
    padding cannot buy extra room. Verify one flagless gzip member through its
    checksum and length trailer, followed only by optional BSD tar padding.
    """
    _contained(expanded.parent, expanded, "expanded archive")
    try:
        source_fd = os.open(snapshot, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        fail(f"could not open the verified archive snapshot: {exc}")
    target_fd = -1
    try:
        info = os.fstat(source_fd)
        if not stat.S_ISREG(info.st_mode):
            fail("the verified archive snapshot is not a regular file")
        try:
            target_fd = os.open(
                expanded, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
        except OSError as exc:
            fail(f"could not create the expanded archive: {exc}")
        total = 0
        with os.fdopen(source_fd, "rb", closefd=False) as source, \
                os.fdopen(target_fd, "wb") as target:
            target_fd = -1
            pending = source.read(10)
            if len(pending) != 10 or pending[:4] != b"\x1f\x8b\x08\x00":
                fail("the archive is not a supported gzip header: expected no optional fields")
            gzip_stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
            while not gzip_stream.eof:
                pending = pending or source.read(COPY_CHUNK)
                if not pending:
                    fail("the archive is not a supported gzip stream: truncated member")
                chunk = gzip_stream.decompress(
                    pending, min(COPY_CHUNK, MAX_EXPANDED_BYTES - total + 1)
                )
                total += len(chunk)
                if total > MAX_EXPANDED_BYTES:
                    fail(f"the archive expands beyond the {MAX_EXPANDED_BYTES}-byte bound")
                target.write(chunk)
                pending = gzip_stream.unconsumed_tail
            padding = gzip_stream.unused_data + source.read(GZIP_RECORD_BYTES)
            if padding and (len(padding) >= GZIP_RECORD_BYTES
                            or info.st_size % GZIP_RECORD_BYTES
                            or padding.strip(b"\0")):
                fail("the archive is not a supported gzip stream: invalid record padding")
            target.flush()
            os.fsync(target.fileno())
    finally:
        if target_fd >= 0:
            os.close(target_fd)
        os.close(source_fd)
    if total < TAR_TERMINATOR_BYTES:
        fail("the archive has no tar terminator")
    return total


def _scan_tar_blocks(expanded: Path, size: int) -> int:
    """Prove the canonical USTAR block layout before any tar parsing.

    Every header must start exactly where the previous member's data ends, so
    no hidden metadata block can sit between members. Reject pax/GNU extended
    and sparse headers before giving a block to tarfile. The member list must
    end with at least two zero blocks followed only by bounded zero padding.
    """
    _contained(expanded.parent, expanded, "expanded archive")
    try:
        descriptor = os.open(expanded, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        fail(f"could not open the expanded archive: {exc}")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            fail("the expanded archive is not a regular file")
        offset = 0
        members = 0
        while True:
            if offset + TAR_BLOCK_BYTES > size:
                fail("the archive is truncated before the tar terminator")
            block = os.pread(descriptor, TAR_BLOCK_BYTES, offset)
            if len(block) != TAR_BLOCK_BYTES:
                fail("the archive is truncated before the tar terminator")
            if block == TAR_ZERO_BLOCK:
                break
            kind = block[TAR_TYPE_OFFSET:TAR_TYPE_OFFSET + 1]
            if kind == tarfile.GNUTYPE_SPARSE:
                fail("the archive contains a sparse member")
            if kind in TAR_METADATA_TYPES:
                fail(f"the archive contains unsupported extended metadata: {kind!r}")
            if kind not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                fail(f"the archive has an unsupported member type: {kind!r}")
            try:
                header = tarfile.TarInfo.frombuf(
                    block, "utf-8", "surrogateescape"
                )
            except (tarfile.HeaderError, ValueError) as exc:
                fail(f"the archive has an invalid tar header: {exc}")
            members += 1
            if members > MAX_MEMBERS:
                fail(f"the archive has more than {MAX_MEMBERS} members")
            if header.size < 0:
                fail(f"the archive member has a negative size: {header.name!r}")
            # tarfile ignores a directory's size when moving to the next header.
            if header.isdir() and header.size != 0:
                fail(f"the archive directory must have zero size: {header.name!r}")
            if header.isfile() and header.size > MAX_FILE_BYTES:
                fail(f"archive file size is out of bounds: {header.name!r}")
            offset += TAR_BLOCK_BYTES + (
                (header.size + TAR_BLOCK_BYTES - 1) // TAR_BLOCK_BYTES
            ) * TAR_BLOCK_BYTES
        padding = size - offset
        if padding < TAR_TERMINATOR_BYTES:
            fail("the archive tar terminator is truncated")
        if padding > MAX_TAR_PADDING_BYTES:
            fail("the archive has oversized zero padding after the tar terminator")
        position = offset
        while position < size:
            chunk = os.pread(descriptor, min(COPY_CHUNK, size - position), position)
            if not chunk:
                fail("the archive ended while checking the tar terminator")
            if chunk.strip(b"\0"):
                fail("the archive has nonzero bytes after the tar terminator")
            position += len(chunk)
        return offset
    finally:
        os.close(descriptor)


def _extract(snapshot: Path, extracted: Path) -> dict:
    """Extract the supported shape into an empty private directory, bounded."""
    _contained(extracted.parent, extracted, "extraction root")
    if extracted.is_symlink() or not extracted.is_dir():
        fail(f"extraction root is missing or a symlink: {extracted}")
    if any(extracted.iterdir()):
        fail(f"extraction root is not empty: {extracted}")

    expanded = extracted.parent / "payload.tar"
    members: list[dict] = []
    seen: set[str] = set()
    files = 0
    directories = 0
    total_bytes = 0
    try:
        expanded_size = _decompress(snapshot, expanded)
        terminator_offset = _scan_tar_blocks(expanded, expanded_size)
        expected_offset = 0
        with tarfile.open(expanded, mode="r:") as archive:
            for member in archive:
                if len(members) >= MAX_MEMBERS:
                    fail(f"the archive has more than {MAX_MEMBERS} members")
                if member.offset != expected_offset:
                    fail(f"the archive has unrecognized blocks before "
                         f"{member.name!r}")
                if member.pax_headers:
                    fail(f"the archive contains unsupported extended metadata: "
                         f"{member.name!r}")
                parts = _member_parts(member)
                if member.name in seen:
                    fail(f"the archive repeats a member: {member.name!r}")
                seen.add(member.name)
                if member.issparse():
                    fail(f"the archive contains a sparse member: {member.name!r}")
                target = extracted.joinpath(*parts)
                _contained(extracted, target, f"archive member {member.name!r}")

                if member.isdir():
                    _ensure_parents(extracted, target)
                    if target.is_symlink() or target.exists():
                        fail(f"archive directory is repeated or redirected: {target}")
                    try:
                        target.mkdir(mode=0o700)
                    except OSError as exc:
                        fail(f"could not create archive directory {target}: {exc}")
                    directories += 1
                    kind = "directory"
                elif member.isfile():
                    if member.size < 0 or member.size > MAX_FILE_BYTES:
                        fail(f"archive file size is out of bounds: {member.name!r}")
                    total_bytes += member.size
                    if total_bytes > MAX_EXPANDED_BYTES:
                        fail("the archive files exceed the extracted byte bound")
                    _ensure_parents(extracted, target)
                    if target.is_symlink() or target.exists():
                        fail(f"archive file is repeated or redirected: {target}")
                    source = archive.extractfile(member)
                    if source is None:
                        fail(f"archive file has no readable body: {member.name!r}")
                    try:
                        written = _write_member(target, source, member.size)
                    finally:
                        source.close()
                    os.chmod(target, 0o700 if member.mode & 0o100 else 0o600)
                    files += 1
                    kind = "file"
                else:
                    fail(f"archive has an unsupported member type: {member.name!r}")

                expected_offset = member.offset_data + (
                    (member.size + TAR_BLOCK_BYTES - 1) // TAR_BLOCK_BYTES
                ) * TAR_BLOCK_BYTES
                members.append({
                    "path": member.name,
                    "kind": kind,
                    "mode": f"{member.mode & 0o777:o}",
                    "size": member.size,
                })
        if expected_offset != terminator_offset:
            fail("the archive member layout does not match its tar terminator")
    except (ArchiveStageError,):
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error) as exc:
        fail(f"the archive is not a supported .app.tar.gz stream: {exc}")

    if files == 0:
        fail("the archive contains no regular files")
    return {
        "top_level": APP_NAME,
        "members": members,
        "file_count": files,
        "directory_count": directories,
        "uncompressed_file_bytes": total_bytes,
        "uncompressed_stream_bytes": expanded_size,
    }


def _read_bounded(path: Path, limit: int) -> bytes:
    _contained(path.parent, path, f"bounded file {path.name}")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        fail(f"could not open {path} without following symlinks: {exc}")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            fail(f"{path} is not a regular file")
        if info.st_size > limit:
            fail(f"{path} is larger than the {limit}-byte bound")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(COPY_CHUNK, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > limit:
            fail(f"{path} is larger than the {limit}-byte bound")
        return data
    finally:
        os.close(descriptor)


def _walk_self_contained(extracted: Path, app: Path) -> list[dict]:
    entries: list[dict] = []
    for current, dirs, files in os.walk(app, followlinks=False):
        current_path = Path(current)
        _contained(extracted, current_path, f"extracted directory {current_path.name}")
        dirs.sort()
        files.sort()
        for name in [*dirs, *files]:
            path = current_path / name
            _contained(extracted, path, f"extracted entry {name}")
            if path.is_symlink():
                fail(f"the extracted app contains a symlink: {path}")
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                kind = "directory"
            elif stat.S_ISREG(info.st_mode):
                kind = "file"
            else:
                fail(f"the extracted app contains an unsupported entry: {path}")
            entries.append({
                "path": path.relative_to(app).as_posix(),
                "kind": kind,
                "mode": f"{stat.S_IMODE(info.st_mode):o}",
                "size": info.st_size,
            })
    return entries


def _verify_expected_app(extracted: Path, expected_version: str,
                         expected_executable_sha256: str | None) -> dict:
    app = extracted / APP_NAME
    _contained(extracted, app, "extracted app bundle")
    if app.is_symlink() or not app.is_dir():
        fail(f"the extracted app bundle is missing or a symlink: {app}")
    entries = _walk_self_contained(extracted, app)

    info_path = app / INFO_PLIST
    executable_path = app / EXECUTABLE
    for path, label in ((info_path, "Info.plist"), (executable_path, "executable")):
        _contained(extracted, path, f"extracted {label}")
        if path.is_symlink() or not path.is_file():
            fail(f"the expected app {label} is missing or not a regular file: {path}")

    try:
        values = plistlib.loads(_read_bounded(info_path, MAX_PLIST_BYTES))
    except Exception as exc:
        fail(f"the extracted Info.plist is unreadable: {exc}")
    if not isinstance(values, dict):
        fail("the extracted Info.plist is not an object")
    expected_values = {
        "CFBundleIdentifier": BUNDLE_IDENTIFIER,
        "CFBundleExecutable": EXECUTABLE_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": expected_version,
        "LSMinimumSystemVersion": MINIMUM_SYSTEM_VERSION,
    }
    for key, expected in expected_values.items():
        actual = values.get(key)
        if actual != expected:
            fail(f"the extracted Info.plist {key} is {actual!r}, expected {expected!r}")

    executable_info = executable_path.lstat()
    if not stat.S_ISREG(executable_info.st_mode):
        fail("the expected app executable is not a regular file")
    if executable_info.st_size == 0:
        fail("the expected app executable is empty")
    if not executable_info.st_mode & 0o100:
        fail("the expected app executable is not owner-executable")
    digest = _sha256_file(executable_path)
    if expected_executable_sha256 is not None and digest != expected_executable_sha256:
        fail(f"the extracted executable sha256 {digest} != "
             f"--expected-executable-sha256 {expected_executable_sha256}")
    return {
        "relative_path": APP_NAME,
        "bundle_identifier": values["CFBundleIdentifier"],
        "bundle_short_version": values["CFBundleShortVersionString"],
        "minimum_system_version": values["LSMinimumSystemVersion"],
        "executable": {
            "relative_path": EXECUTABLE,
            "sha256": digest,
            "size": executable_info.st_size,
            "owner_executable": True,
        },
        "entries": entries,
    }


def _normalized_absolute(value: str, label: str) -> Path:
    raw = Path(value)
    if not raw.is_absolute():
        fail(f"{label} must be absolute: {value!r}")
    if raw.anchor != "/" or not raw.name or value != str(raw) or ".." in raw.parts:
        fail(f"{label} must be a normalized absolute path: {value!r}")
    return raw


def _validate_workspace(value: str) -> Path:
    """Accept only the driver's existing, user-owned, non-writable workspace."""
    raw = _normalized_absolute(value, "--workspace")
    if raw.is_symlink() or not raw.is_dir():
        fail(f"--workspace must be an existing plain directory: {raw}")
    workspace = raw.resolve(strict=True)
    info = workspace.stat()
    if info.st_uid != os.getuid():
        fail(f"--workspace is not owned by the current user: {workspace}")
    if stat.S_IMODE(info.st_mode) & 0o022:
        fail(f"--workspace is group/world writable: {workspace}")
    if workspace == Path("/") or len(workspace.parts) < 3:
        fail(f"--workspace is too broad: {workspace}")
    return workspace


def _validate_candidate(value: str, workspace: Path) -> Path:
    """Require an absent bundle destination on the workspace's own volume."""
    raw = _normalized_absolute(value, "--extract-to")
    _contained(workspace, raw, "candidate bundle")
    if raw.is_symlink() or raw.exists():
        fail(f"the candidate bundle path must not exist: {raw}")
    parent = raw.parent
    if parent.is_symlink() or not parent.is_dir():
        fail(f"the candidate bundle parent must be an existing plain directory: {parent}")
    resolved_parent = parent.resolve(strict=True)
    if resolved_parent != workspace and workspace not in resolved_parent.parents:
        fail(f"the candidate bundle parent escapes --workspace: {resolved_parent}")
    info = resolved_parent.stat()
    if info.st_uid != os.getuid():
        fail(f"the candidate bundle parent is not owned by the current user: {resolved_parent}")
    if stat.S_IMODE(info.st_mode) & 0o022:
        fail(f"the candidate bundle parent is group/world writable: {resolved_parent}")
    if not _same_volume(workspace, resolved_parent):
        fail(
            "the candidate bundle must be on the same volume as --workspace: "
            f"{resolved_parent}"
        )
    return resolved_parent / raw.name


def _same_volume(workspace: Path, candidate_parent: Path) -> bool:
    return os.stat(workspace).st_dev == os.stat(candidate_parent).st_dev


def _prepare_workspace_scratch(workspace: Path) -> Path:
    """Create an empty 0700 extraction directory on the workspace volume."""
    try:
        scratch = Path(tempfile.mkdtemp(prefix=CANDIDATE_PREFIX, dir=workspace))
    except OSError as exc:
        fail(f"could not create the private workspace scratch directory: {exc}")
    try:
        if scratch.is_symlink() or not scratch.is_dir():
            fail(f"the private workspace scratch is not a plain directory: {scratch}")
        info = scratch.stat()
        if info.st_uid != os.getuid():
            fail(f"the private workspace scratch is not owned by the current user: {scratch}")
        if stat.S_IMODE(info.st_mode) != 0o700:
            fail(f"the private workspace scratch is not owner-only: {scratch}")
        _contained(workspace, scratch, "private workspace scratch")
        return scratch
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise


def _remove_workspace_scratch(scratch: Path, workspace: Path) -> None:
    scratch = Path(scratch)
    if (scratch.is_symlink() or scratch.parent != workspace
            or not scratch.name.startswith(CANDIDATE_PREFIX)):
        fail(f"refusing to remove an unrecognized workspace scratch: {scratch}")
    try:
        REHEARSAL.remove_path(workspace, scratch)
    except (OSError, REHEARSAL.RehearsalError) as exc:
        fail(f"could not remove the workspace scratch {scratch}: {exc}")


def _remove_workspace_scratch_quietly(scratch: Path, workspace: Path) -> None:
    try:
        _remove_workspace_scratch(scratch, workspace)
    except Exception:
        pass


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def extract_archive_to_candidate(
    archive_value: str,
    expected_sha256: str,
    expected_size: int,
    expected_version: str,
    candidate_value: str,
    workspace_value: str,
    expected_executable_sha256: str | None = None,
) -> dict:
    """Validate one archive and extract its verified bundle to an apply candidate.

    The archive digest and size are proven again on a bounded ``O_NOFOLLOW``
    snapshot. Extraction happens in a fresh 0700 directory on the workspace's
    own volume, and only the verified ``Alloto.app`` tree is renamed to the
    candidate path. The caller owns the candidate after success; on any failure
    the candidate and extraction scratch are removed and the workspace is left
    as it was.
    """
    if SHA256.fullmatch(expected_sha256) is None:
        fail("--archive-sha256 must be 64 lowercase hexadecimal characters")
    if expected_executable_sha256 is not None and (
        SHA256.fullmatch(expected_executable_sha256) is None
    ):
        fail("--expected-executable-sha256 must be 64 lowercase hexadecimal characters")
    if VERSION.fullmatch(expected_version) is None:
        fail("--expected-version must be a stable X.Y.Z version")

    source = validate_archive(archive_value)
    workspace = _validate_workspace(workspace_value)
    candidate = _validate_candidate(candidate_value, workspace)
    scratch = _prepare_workspace_scratch(workspace)
    published = False
    try:
        snapshot = scratch / "payload.app.tar.gz"
        snapshot_record = _copy_verified(
            source, snapshot, expected_size, expected_sha256
        )
        extracted = scratch / "extracted"
        extracted.mkdir(mode=0o700)
        shape = _extract(snapshot, extracted)
        app = _verify_expected_app(
            extracted, expected_version, expected_executable_sha256
        )
        app_path = extracted / APP_NAME
        _contained(extracted, app_path, "verified app bundle")
        if candidate.exists() or candidate.is_symlink():
            fail(f"the candidate bundle path appeared before publication: {candidate}")
        try:
            os.rename(app_path, candidate)
        except OSError as exc:
            fail(f"could not publish the verified app bundle at {candidate}: {exc}")
        published = True
        _fsync_directory(candidate.parent)
        info = candidate.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            fail(f"the published candidate bundle is not an owned directory: {candidate}")
        evidence = {
            "schema": SCHEMA,
            "kind": KIND,
            "status": "extracted",
            "source": {
                "path": str(source),
                "sha256": expected_sha256,
                "size": expected_size,
            },
            "verified_snapshot": snapshot_record,
            "supported_shape": shape,
            "app": app,
            "candidate": {
                "path": str(candidate),
                "relative_path": APP_NAME,
                "workspace": str(workspace),
                "same_volume": True,
                "published_by_rename": True,
            },
            "limits": {
                "archive_bytes": MAX_ARCHIVE_BYTES,
                "expanded_bytes": MAX_EXPANDED_BYTES,
                "members": MAX_MEMBERS,
                "file_bytes": MAX_FILE_BYTES,
                "path_bytes": MAX_PATH_BYTES,
                "depth": MAX_DEPTH,
                "tar_padding_bytes": MAX_TAR_PADDING_BYTES,
            },
            "scratch": {"path": str(scratch), "removed": False},
            "writes": {
                "confined_to_workspace": True,
                "real_install_path": False,
                "real_user_data": False,
            },
            "network": {"used": False},
            "trust": {"changed": False},
            "non_claims": [
                "not installed, mounted, launched, replaced, or activated",
                "not an Ed25519 artifact signature or updater transport check",
                "not macOS code signing, notarization, Gatekeeper, or startup evidence",
                "not a claim about a real /Applications installation or user data",
            ],
        }
    except BaseException:
        if published:
            shutil.rmtree(candidate, ignore_errors=True)
        _remove_workspace_scratch_quietly(scratch, workspace)
        raise
    _remove_workspace_scratch(scratch, workspace)
    evidence["scratch"]["removed"] = True
    return evidence


def stage_archive(archive_value: str, expected_sha256: str, expected_size: int,
                  expected_version: str,
                  expected_executable_sha256: str | None = None) -> dict:
    """Validate, snapshot, extract, and prove one supported archive."""
    if SHA256.fullmatch(expected_sha256) is None:
        fail("--archive-sha256 must be 64 lowercase hexadecimal characters")
    if expected_executable_sha256 is not None and (
        SHA256.fullmatch(expected_executable_sha256) is None
    ):
        fail("--expected-executable-sha256 must be 64 lowercase hexadecimal characters")
    if VERSION.fullmatch(expected_version) is None:
        fail("--expected-version must be a stable X.Y.Z version")
    source = validate_archive(archive_value)
    scratch = _prepare_scratch()
    try:
        snapshot = scratch / "payload.app.tar.gz"
        snapshot_record = _copy_verified(
            source, snapshot, expected_size, expected_sha256
        )
        extracted = scratch / "extracted"
        extracted.mkdir(mode=0o700)
        shape = _extract(snapshot, extracted)
        app = _verify_expected_app(
            extracted, expected_version, expected_executable_sha256
        )
        evidence = {
            "schema": SCHEMA,
            "kind": KIND,
            "status": "ready",
            "source": {
                "path": str(source),
                "sha256": expected_sha256,
                "size": expected_size,
            },
            "verified_snapshot": snapshot_record,
            "supported_shape": shape,
            "app": app,
            "limits": {
                "archive_bytes": MAX_ARCHIVE_BYTES,
                "expanded_bytes": MAX_EXPANDED_BYTES,
                "members": MAX_MEMBERS,
                "file_bytes": MAX_FILE_BYTES,
                "path_bytes": MAX_PATH_BYTES,
                "depth": MAX_DEPTH,
                "tar_padding_bytes": MAX_TAR_PADDING_BYTES,
            },
            "scratch": {"path": str(scratch), "removed": False},
            "writes": {
                "confined_to_scratch": True,
                "real_install_path": False,
                "real_user_data": False,
            },
            "network": {"used": False},
            "trust": {"changed": False},
            "non_claims": [
                "not installed, mounted, launched, replaced, or activated",
                "not an Ed25519 artifact signature or updater transport check",
                "not macOS code signing, notarization, Gatekeeper, or startup evidence",
                "not a claim about a real /Applications installation or user data",
            ],
        }
    except BaseException:
        _remove_scratch_quietly(scratch)
        raise
    _remove_scratch(scratch)
    evidence["scratch"]["removed"] = True
    return evidence


def _sha256_argument(value: str) -> str:
    if SHA256.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("must be 64 lowercase hexadecimal characters")
    return value


def _version_argument(value: str) -> str:
    if VERSION.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("must be a stable X.Y.Z version")
    return value


def _size_argument(value: str) -> int:
    try:
        size = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a decimal byte count") from exc
    if size <= 0 or size > MAX_ARCHIVE_BYTES:
        raise argparse.ArgumentTypeError(
            f"must be between 1 and {MAX_ARCHIVE_BYTES} bytes"
        )
    return size


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", required=True,
                        help="verified .app.tar.gz outside the disposable scratch")
    parser.add_argument("--archive-sha256", required=True, type=_sha256_argument)
    parser.add_argument("--archive-size", required=True, type=_size_argument)
    parser.add_argument("--expected-version", required=True, type=_version_argument)
    parser.add_argument("--expected-executable-sha256", type=_sha256_argument)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        evidence = stage_archive(
            args.archive,
            args.archive_sha256,
            args.archive_size,
            args.expected_version,
            args.expected_executable_sha256,
        )
    except Exception as exc:
        result = {
            "schema": SCHEMA,
            "kind": KIND,
            "status": "failed",
            "started_at": started,
            "error": str(exc),
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        traceback.print_exc(file=sys.stderr)
        return 1
    evidence["started_at"] = started
    print(json.dumps(evidence, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
