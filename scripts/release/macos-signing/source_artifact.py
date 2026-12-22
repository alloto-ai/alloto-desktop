#!/usr/bin/env python3
"""Mode-preserving transfer and same-run binding for the unsigned source artifact.

This is the only path that moves the build job's unsigned source tree to the
protected sign job. It never signs, mounts, installs, launches, uploads, or
publishes anything, and it never reads a secret.

Subcommands::

    source_artifact.py pack --root <source> --archive <new.tar>
    source_artifact.py extract --archive <new.tar> --destination <new-dir>
    source_artifact.py verify --source <dir> --run-id <id> --run-attempt <n> \
        --new-commit <reviewed-sha> --arch <arm64|x86_64>

``pack`` validates the source contract and the carried original prebuilt-tools
manifest before writing one deterministic tar (regular files and directories
only, no links, permissions preserved). It also accepts the opt-in
single-version root (``arm64/`` and ``x86_64/``, each an ``Alloto.app`` beside
its ``source-manifest.json``) and validates both target records first.
``extract`` refuses traversal, absolute names, links, devices,
setuid/setgid/sticky modes, duplicate names, and an existing destination,
accepts empty regular app-bundle resources while keeping the manifest, helpers,
and main executable nonempty, then restores the recorded modes. ``verify``
re-binds the relocated pair tree to this exact run/attempt/reviewed
SHA/architecture and checks the carried original ``bin/prebuilt-tools.json`` v2
manifest's fixed file names, digests, sizes, modes, source commit, and
architecture; a single-version tree is bound by ``seal.py --single-version``
itself before any secret is read. Trust is never regenerated from the
downloaded bytes.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import signing_contract as contract  # noqa: E402

EXPECTED_TOP_LEVEL = {"bin", "manifest.json", "new", "old"}
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
SCHEMA = 1
KIND = "alloto-macos-signing-handoff-verify"
def fail(message: str) -> None:
    raise contract.GuardError(message)


def _top_level(root: Path) -> set[str]:
    try:
        return {entry.name for entry in os.scandir(root)}
    except OSError as exc:
        fail(f"could not list {root}: {exc}")


def _validate_source(root: Path) -> dict:
    root = contract.require_directory(Path(root), "source root")
    observed = _top_level(root)
    if observed == set(contract.SINGLE_TARGETS):
        # Opt-in single-version handoff: both target records are validated.
        return contract.load_single_version(root)
    if observed != EXPECTED_TOP_LEVEL:
        fail(f"the source root must contain exactly {sorted(EXPECTED_TOP_LEVEL)!r}, "
             f"got {sorted(observed)!r}")
    contract.require_regular_file(root / "manifest.json", "manifest.json")
    for name in ("old", "new", "bin"):
        contract.require_directory(root / name, name)
    manifest = contract.load_source(root)
    contract.load_prebuilt_tools(
        root / "bin",
        source_commit=manifest["new"]["commit"],
        arch=manifest["run"]["arch"],
        bins=manifest["bins"],
    )
    return manifest


def _member_info(root: Path, path: Path) -> tarfile.TarInfo:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        fail(f"the source tree contains a symlink, which this transfer refuses: {path}")
    if stat.S_ISDIR(info.st_mode):
        kind = tarfile.DIRTYPE
    elif stat.S_ISREG(info.st_mode):
        kind = tarfile.REGTYPE
    else:
        fail(f"the source tree contains a non-regular entry: {path}")
    member = tarfile.TarInfo(path.relative_to(root).as_posix())
    member.type = kind
    member.mode = stat.S_IMODE(info.st_mode) & 0o777
    member.size = info.st_size if kind == tarfile.REGTYPE else 0
    member.mtime = 0
    member.uid = 0
    member.gid = 0
    member.uname = ""
    member.gname = ""
    return member


def pack(root: Path, archive: Path) -> None:
    root = Path(root)
    archive = Path(archive)
    _validate_source(root)
    if archive.exists() or archive.is_symlink():
        fail(f"the archive must be new: {archive}")
    try:
        with tarfile.open(archive, "w") as tar:
            for path in sorted(root.rglob("*")):
                member = _member_info(root, path)
                if member.isreg():
                    with path.open("rb") as stream:
                        tar.addfile(member, stream)
                else:
                    tar.addfile(member)
        os.chmod(archive, 0o600)
    except BaseException:
        if archive.exists() and not archive.is_symlink():
            archive.unlink()
        raise


def _member_parts(member: tarfile.TarInfo) -> tuple[str, ...]:
    name = member.name
    if not name or "\x00" in name:
        fail("the archive contains an empty or malformed member name")
    pure = PurePosixPath(name)
    if pure.is_absolute():
        fail(f"the archive contains an absolute member name: {name!r}")
    parts = tuple(part for part in pure.parts if part != ".")
    if not parts or any(part in ("", "..") for part in parts):
        fail(f"the archive member escapes the destination: {name!r}")
    return parts


def extract(archive: Path, destination: Path) -> None:
    archive = contract.require_regular_file(Path(archive), "source archive")
    if archive.stat().st_size <= 0 or archive.stat().st_size > MAX_ARCHIVE_BYTES:
        fail(f"the source archive size is out of bounds: {archive.stat().st_size}")
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        fail(f"the extraction destination must be new: {destination}")
    members: list[tuple[tuple[str, ...], tarfile.TarInfo]] = []
    seen: set[tuple[str, ...]] = set()
    total = 0
    try:
        with tarfile.open(archive, "r:*") as tar:
            for member in tar:
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    fail(f"the archive contains a link or special member: {member.name!r}")
                if not (member.isdir() or member.isreg()):
                    fail(f"the archive contains an unsupported member: {member.name!r}")
                if member.mode & 0o7000:
                    fail(f"the archive member has setuid/setgid/sticky mode: {member.name!r}")
                parts = _member_parts(member)
                if parts in seen:
                    fail(f"the archive contains a duplicate member: {member.name!r}")
                seen.add(parts)
                regular = member.isreg()
                if member.size < 0 or (regular and member.size > MAX_TOTAL_BYTES):
                    fail(f"the archive member size is out of bounds: {member.name!r}")
                if regular:
                    if member.size == 0:
                        # The packer may write empty bundle resources; keep the
                        # manifest, helpers, and main executable nonempty.
                        empty_bundle_file = (
                            len(parts) >= 3
                            and parts[0] in ("old", "new", *contract.SINGLE_TARGETS)
                            and parts[1] == "Alloto.app"
                            and parts[-3:] != ("Contents", "MacOS",
                                               contract.EXECUTABLE_NAME)
                        )
                        if not empty_bundle_file:
                            fail(f"the archive member must not be empty: {member.name!r}")
                    total += member.size
                    if total > MAX_TOTAL_BYTES:
                        fail("the archive expands beyond the extraction bound")
                members.append((parts, member))
        if not members:
            fail("the source archive is empty")
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
        for parts, member in sorted(members, key=lambda item: (len(item[0]), item[0])):
            target = destination.joinpath(*parts)
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.chmod(member.mode)
        with tarfile.open(archive, "r:*") as tar:
            for parts, member in members:
                if not member.isreg():
                    continue
                target = destination.joinpath(*parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    fail(f"the archive member has no data: {member.name!r}")
                descriptor = os.open(
                    target,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    member.mode,
                )
                with os.fdopen(descriptor, "wb") as stream:
                    shutil.copyfileobj(source, stream)
                    written = stream.tell()
                if written != member.size:
                    fail(f"the archive member was truncated: {member.name!r}")
                target.chmod(member.mode)
    except BaseException:
        if destination.exists() and not destination.is_symlink():
            shutil.rmtree(destination, ignore_errors=True)
        raise


def verify(source: Path, run_id: str, run_attempt: str, new_commit: str,
           arch: str) -> dict:
    source = Path(source)
    if not source.is_absolute():
        fail("--source must be absolute")
    source = contract.require_directory(source, "source root")
    if arch not in contract.ARCHES:
        fail(f"--arch must be one of {sorted(contract.ARCHES)!r}")
    if contract.COMMIT_RE.fullmatch(new_commit or "") is None:
        fail("--new-commit must be a full lowercase commit SHA")
    if contract.RUN_MARKER_RE.fullmatch(run_id or "") is None:
        fail("--run-id must be an exact numeric run identifier")
    if contract.RUN_MARKER_RE.fullmatch(run_attempt or "") is None:
        fail("--run-attempt must be an exact numeric run identifier")

    manifest, source_digest = contract.load_source_with_digest(source)
    run = manifest["run"]
    if run.get("repository") != contract.REPOSITORY:
        fail("the source manifest is not from the reviewed repository")
    if run.get("id") != run_id or run.get("attempt") != run_attempt:
        fail("the source manifest does not match this exact run/attempt")
    if run.get("arch") != arch:
        fail("the source manifest architecture does not match this runner")
    if manifest["new"].get("commit") != new_commit:
        fail("the source manifest new commit does not match the reviewed dispatch SHA")
    prebuilt = contract.load_prebuilt_tools(
        source / "bin",
        source_commit=new_commit,
        arch=arch,
        bins=manifest["bins"],
    )

    return {
        "schema": SCHEMA,
        "kind": KIND,
        "status": "passed",
        "arch": arch,
        "source_manifest_sha256": source_digest,
        "run": {"repository": run["repository"], "id": run["id"],
                "attempt": run["attempt"], "arch": run["arch"]},
        "old": {"version": manifest["old"]["version"],
                "commit": manifest["old"]["commit"]},
        "new": {"version": manifest["new"]["version"],
                "commit": manifest["new"]["commit"]},
        "prebuilt_tools": {
            name: {
                "file_name": prebuilt[name]["file_name"],
                "bytes": prebuilt[name]["bytes"],
                "mode": prebuilt[name]["mode"],
            }
            for name, _ in contract.PREBUILT_TOOLS
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)
    pack_parser = subparsers.add_parser(
        "pack", help="write one mode-preserving tar of a validated source tree")
    pack_parser.add_argument("--root", type=Path, required=True)
    pack_parser.add_argument("--archive", type=Path, required=True)
    extract_parser = subparsers.add_parser(
        "extract", help="safely extract a tar into a new private destination")
    extract_parser.add_argument("--archive", type=Path, required=True)
    extract_parser.add_argument("--destination", type=Path, required=True)
    verify_parser = subparsers.add_parser(
        "verify", help="bind a relocated tree to the same run and original manifest")
    verify_parser.add_argument("--source", type=Path, required=True)
    verify_parser.add_argument("--run-id", required=True)
    verify_parser.add_argument("--run-attempt", required=True)
    verify_parser.add_argument("--new-commit", required=True)
    verify_parser.add_argument("--arch", required=True, choices=contract.ARCHES)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "pack":
            pack(args.root, args.archive)
            print(f"packed {args.archive}")
        elif args.command == "extract":
            extract(args.archive, args.destination)
            print(f"extracted {args.destination}")
        else:
            print(json.dumps(verify(args.source, args.run_id, args.run_attempt,
                                    args.new_commit, args.arch),
                             indent=2, sort_keys=True))
        return 0
    except contract.GuardError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("FAIL: the source-artifact operation did not complete", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
