#!/usr/bin/env python3
"""Build-side plan for the opt-in prebuilt macOS acceptance tools.

The Developer ID sign job must not compile Swift or start ``cargo test``. This
module only exposes the exact build-side recipes and records the reviewed,
already-built helper files as one caller handoff document. It never installs,
signs, mounts, launches, or runs a product artifact.

Build side (native macOS, from the reviewed source commit)::

    cargo test --locked --manifest-path crates/alloto-updater/Cargo.toml \\
        --lib --no-run --message-format=json | \\
      python3 -B scripts/upgrade-tests/macos-overlay/prebuilt_tools.py \\
        select-rust-test

    cp "$RUST_TEST" "$TOOLS/alloto-updater-lib-tests"
    xcrun --sdk macosx swiftc -O -o "$TOOLS/window-id" \\
      scripts/release/macos-window-id.swift
    xcrun --sdk macosx swiftc -O -o "$TOOLS/window-foreground" \\
      scripts/release/macos-window-foreground.swift
    xcrun --sdk macosx swiftc -O -o "$TOOLS/ocr-text" \\
      scripts/upgrade-tests/macos-overlay/macos-ocr-text.swift

    python3 -B scripts/upgrade-tests/macos-overlay/prebuilt_tools.py manifest \\
      --arch x86_64 \\
      --source-commit "$GITHUB_SHA" \\
      --rust-test "$TOOLS/alloto-updater-lib-tests" \\
      --window-id "$TOOLS/window-id" \\
      --window-foreground "$TOOLS/window-foreground" \\
      --ocr-helper "$TOOLS/ocr-text" \\
      --output "$TOOLS/prebuilt-tools.json"

The manifest holds only fixed relative file names, the original build commit,
each helper's reviewed SHA-256/byte count/mode, and the architecture. The sign
job must download the whole tools directory and pass the manifest beside it; a
missing file, a non-native thin Mach-O executable, a script, a fat binary, a
wrong architecture, an extra/missing key, or a digest mismatch is a hard
refusal. Relocation never regenerates trust from the downloaded contents.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA = "alloto-macos-prebuilt-tools/v2"
KIND = "alloto-macos-prebuilt-tools"
ARCHES = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64"}
ARTIFACT_TAG = {"arm64": "aarch64", "x86_64": "x64"}
TOOL_NAMES = ("rust_test", "window_id", "window_foreground", "ocr_helper")
TOOL_FILE_NAMES = {
    "rust_test": "alloto-updater-lib-tests",
    "window_id": "window-id",
    "window_foreground": "window-foreground",
    "ocr_helper": "ocr-text",
}
RECORD_KEYS = {"file_name", "sha256", "bytes", "mode"}
TOP_KEYS = {"schema", "kind", "arch", "source_commit", *TOOL_NAMES}
RUST_MANIFEST = "crates/alloto-updater/Cargo.toml"
RUST_TEST = (
    "proxy_tests::signing_trial::"
    "signed_archive_facts_trial_stages_the_workflow_facts_for_the_installer"
)
SWIFT_SOURCES = {
    "window_id": "scripts/release/macos-window-id.swift",
    "window_foreground": "scripts/release/macos-window-foreground.swift",
    "ocr_helper": "scripts/upgrade-tests/macos-overlay/macos-ocr-text.swift",
}
SWIFT_OUTPUTS = {name: TOOL_FILE_NAMES[name] for name in SWIFT_SOURCES}
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
MAX_TOOL_BYTES = 256 * 1024 * 1024
MAX_MANIFEST_BYTES = 1 << 20
MACHO_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
FAT_MAGICS = {0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA}
CPU_TYPES = {"arm64": 0x0100000C, "x86_64": 0x01000007}
CPU_SUBTYPES = {"arm64": 0, "x86_64": 3}  # generic, not arm64e or x86_64h
MACH_HEADER = struct.Struct("<8I")
SEGMENT_64 = struct.Struct("<II16s4Q4I")
SECTION_64 = struct.Struct("<16s16sQQ8I")
MAX_LOAD_COMMAND_BYTES = 1 << 20

# <mach-o/loader.h>: the command forms emitted for the Swift and Rust helpers.
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_LOAD_DYLINKER = 0xE
LC_RPATH = 0x8000001C
DYLIB_COMMANDS = {0xC, 0x80000018, 0x8000001F, 0x80000023}  # load/weak/reexport/upward
FIXED_COMMAND_SIZES = {LC_VERSION_MIN_MACOSX: 16, 0x1B: 24, 0x2A: 16}  # min OS, UUID, source version
# Each linkedit range is (offset, count), with the following element widths.
LINKEDIT_LAYOUTS = {
    **{cmd: (1,) for cmd in (0x1D, 0x26, 0x29, 0x2B, 0x80000033, 0x80000034)},  # linkedit_data_command
    0x2: (16, 1),  # LC_SYMTAB: nlist_64 and string bytes
    0x22: (1,) * 5, 0x80000022: (1,) * 5,  # LC_DYLD_INFO[_ONLY]
    0xB: (8, 56, 4, 4, 8, 8),  # LC_DYSYMTAB offsets after its six symbol indices/counts
}


class ToolError(Exception):
    """A broken, missing, or untrusted prebuilt-tool handoff."""


def fail(message: str) -> None:
    raise ToolError(message)


def normalize_arch(value: str) -> str:
    arch = ARCHES.get(value)
    if arch is None:
        fail(f"unsupported native architecture {value!r}; expected arm64 or x86_64")
    return arch


def _tool_env() -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def rust_build_command() -> list[str]:
    """The exact cargo invocation that produces the lib test executable."""
    return [
        "cargo", "test", "--locked",
        "--manifest-path", RUST_MANIFEST,
        "--lib", "--no-run", "--message-format=json",
    ]


def swiftc_commands(tools_dir: str) -> list[dict]:
    """The exact `swiftc` file names and arguments the build side records."""
    commands = []
    for name in ("window_id", "window_foreground", "ocr_helper"):
        output = str(Path(tools_dir) / SWIFT_OUTPUTS[name])
        command = [
            "xcrun", "-sdk", "macosx", "swiftc", "-O",
            "-o", output, SWIFT_SOURCES[name],
        ]
        commands.append({
            "name": name,
            "file_name": SWIFT_OUTPUTS[name],
            "source": SWIFT_SOURCES[name],
            "command": command,
        })
    return commands


def rust_runtime_command(executable: str) -> list[str]:
    """The exact environment-free CLI a selected test executable accepts."""
    return [executable, "--ignored", "--nocapture", "--exact", RUST_TEST]


def build_plan(arch: str | None = None, tools_dir: str = "prebuilt-tools") -> dict:
    arch = normalize_arch(arch or platform.machine())
    tools = Path(tools_dir)
    rust_executable = str(tools / TOOL_FILE_NAMES["rust_test"])
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "arch": arch,
        "artifact": ARTIFACT_TAG[arch],
        "swiftc": swiftc_commands(tools_dir),
        "rust": {
            "build": rust_build_command(),
            "select": (
                "python3 -B scripts/upgrade-tests/macos-overlay/prebuilt_tools.py "
                "select-rust-test"
            ),
            "stage": ["cp", "<selected-rust-test>", rust_executable],
            "runtime": rust_runtime_command(rust_executable),
        },
        "environment": _tool_env(),
        "runtime_cli": (
            "python3 -B scripts/release/upgrade/macos_hosted_archive_trial.py "
            "--sealed-manifest <sealed>/sealed-manifest.json "
            "--sealed-sha256 <64-lowercase-hex> --sealed-root <sealed> "
            "--prebuilt-tools <tools>/prebuilt-tools.json"
        ),
    }


def _selected_cargo_artifacts(payload: str) -> list[str]:
    selected: list[str] = []
    for line in payload.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            fail(f"cargo --message-format=json emitted a non-JSON line: {exc}")
        if not isinstance(message, dict):
            continue
        if message.get("reason") != "compiler-artifact":
            continue
        executable = message.get("executable")
        profile = message.get("profile")
        target = message.get("target")
        if not isinstance(executable, str) or not executable:
            continue
        if not isinstance(profile, dict) or profile.get("test") is not True:
            continue
        if not isinstance(target, dict):
            continue
        kinds = target.get("kind")
        if not isinstance(kinds, list) or "lib" not in kinds:
            continue
        if target.get("name") != "alloto_updater":
            continue
        selected.append(executable)
    return selected


def select_rust_test(payload: str) -> str:
    """Select exactly one lib-test executable from cargo JSON output."""
    selected = _selected_cargo_artifacts(payload)
    if len(selected) != 1:
        fail(
            "cargo --no-run did not produce exactly one alloto_updater lib test "
            f"executable (found {selected!r})"
        )
    path = Path(selected[0])
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        fail(f"the selected Rust test executable is not an absolute regular file: {path}")
    if not os.access(path, os.X_OK) or path.stat().st_size <= 0:
        fail(f"the selected Rust test executable is not executable: {path}")
    return str(path)


def _native_header(header: bytes, arch: str, label: str) -> tuple[int, int]:
    if len(header) != MACH_HEADER.size:
        fail(f"{label} is not a thin native MH_EXECUTE Mach-O file")
    magic, cpu, subtype, filetype, ncmds, sizeofcmds, flags, reserved = MACH_HEADER.unpack(header)
    if magic in FAT_MAGICS:
        fail(f"{label} is a fat/universal binary; only a thin native helper is accepted")
    if magic != MACHO_MAGIC_64:
        fail(f"{label} is not a thin 64-bit native MH_EXECUTE Mach-O file")
    if filetype != MH_EXECUTE:
        fail(f"{label} Mach-O file type {filetype} is not MH_EXECUTE")
    if (cpu, subtype) != (CPU_TYPES[arch], CPU_SUBTYPES[arch]):
        fail(f"{label} Mach-O CPU type/subtype does not match the recorded {arch!r} architecture")
    if reserved or not flags & 0x4:  # MH_DYLDLINK
        fail(f"{label} is not a dynamically linked Mach-O helper")
    if not 0 < ncmds * 8 <= sizeofcmds <= MAX_LOAD_COMMAND_BYTES or sizeofcmds % 8:
        fail(f"{label} has an invalid Mach-O load command table size")
    return ncmds, sizeofcmds


def _check_native_commands(table: bytes, ncmds: int, file_size: int, arch: str, label: str) -> None:
    def invalid(reason: str) -> None:
        fail(f"{label} has invalid Mach-O load commands: {reason}")

    cursor = 0
    header_end = MACH_HEADER.size + len(table)
    page = 0x4000 if arch == "arm64" else 0x1000  # native linker segment alignment
    seen = set()
    segments = set()
    file_ranges = []
    vm_ranges = []
    linkedit_ranges = []
    linkedit = None
    text_code = None
    entry = None
    for _ in range(ncmds):
        if cursor + 8 > len(table):
            invalid("truncated command header")
        cmd, size = struct.unpack_from("<II", table, cursor)
        if size < 8 or size % 8 or cursor + size > len(table):
            invalid(f"invalid command size for 0x{cmd:x}")
        data = table[cursor:cursor + size]
        cursor += size
        if cmd in seen and cmd not in (DYLIB_COMMANDS | {LC_SEGMENT_64, LC_RPATH}):
            invalid(f"duplicate command 0x{cmd:x}")
        seen.add(cmd)

        if cmd == LC_SEGMENT_64:
            if size < SEGMENT_64.size:
                invalid("truncated segment")
            (_, _, raw_name, vm, vmsize, offset, filesize, maxprot, prot,
             nsects, flags) = SEGMENT_64.unpack_from(data)
            name = raw_name.split(b"\0", 1)[0]
            if (size != SEGMENT_64.size + nsects * SECTION_64.size or name in segments
                    or filesize > vmsize or offset + filesize > file_size
                    or vm % page or offset % page
                    or vm + vmsize >= 1 << 64 or maxprot & ~7 or prot & ~maxprot
                    or flags & 1):  # SG_HIGHVM is not used by these executables
                invalid("malformed segment mapping")
            segments.add(name)
            if filesize:
                file_ranges.append((offset, offset + filesize))
            if vmsize:
                vm_ranges.append((vm, vm + vmsize))
            if name == b"__LINKEDIT" and filesize:
                linkedit = (offset, offset + filesize)
            if name == b"__TEXT" and (offset != 0 or filesize < header_end or prot & 5 != 5):
                invalid("__TEXT does not map the header with read/execute permissions")
            for pos in range(SEGMENT_64.size, size, SECTION_64.size):
                (section, parent, addr, length, start, _align, _reloff, _nreloc,
                 attrs, *_) = SECTION_64.unpack_from(data, pos)
                if parent.split(b"\0", 1)[0] != name or not vm <= addr <= addr + length <= vm + vmsize:
                    invalid("section is outside its segment's virtual mapping")
                if not length or attrs & 0xFF in (1, 0xC, 0x12):  # zero-fill types
                    continue
                if (start < max(offset, header_end) or addr - vm != start - offset
                        or start + length > offset + filesize):
                    invalid("section is outside its segment's file mapping")
                if name == b"__TEXT" and section == b"__text".ljust(16, b"\0"):
                    if text_code is not None or not attrs & 0x80000400 or attrs & 0xFF:
                        invalid("expected one regular instruction section __TEXT,__text")
                    text_code = (start, start + length)
        elif cmd == LC_MAIN:
            if size != 24:
                invalid("wrong size for LC_MAIN")
            entry = struct.unpack_from("<Q", data, 8)[0]
        elif cmd == LC_BUILD_VERSION:
            if size < 24:
                invalid("truncated LC_BUILD_VERSION")
            target, _, _, tools = struct.unpack_from("<4I", data, 8)
            if target != 1 or size != 24 + 8 * tools:  # PLATFORM_MACOS
                invalid("expected a macOS LC_BUILD_VERSION")
        elif cmd in (DYLIB_COMMANDS | {LC_LOAD_DYLINKER, LC_RPATH}):
            fixed_size = 24 if cmd in DYLIB_COMMANDS else 12
            if size <= fixed_size:
                invalid("truncated dylib, dylinker, or rpath command")
            start = struct.unpack_from("<I", data, 8)[0]
            end = data.find(b"\0", start)
            if start < fixed_size or end <= start:
                invalid("invalid dylib, dylinker, or rpath name")
            if cmd == LC_LOAD_DYLINKER and data[start:end] != b"/usr/lib/dyld":
                invalid("expected the macOS dynamic linker")
        elif cmd in LINKEDIT_LAYOUTS:
            widths = LINKEDIT_LAYOUTS[cmd]
            start = 32 if cmd == 0xB else 8  # LC_DYSYMTAB starts with six symbol fields
            if size != start + 8 * len(widths):
                invalid(f"wrong size for linkedit command 0x{cmd:x}")
            for pos, width in enumerate(widths):
                offset, count = struct.unpack_from("<II", data, start + 8 * pos)
                if count:
                    linkedit_ranges.append((offset, offset + count * width))
        elif size != FIXED_COMMAND_SIZES.get(cmd):
            invalid(f"unsupported or malformed command 0x{cmd:x}")

    if cursor != len(table):
        invalid("command count does not cover the table")
    platform_commands = seen & {LC_BUILD_VERSION, LC_VERSION_MIN_MACOSX}
    if len(platform_commands) != 1 or LC_LOAD_DYLINKER not in seen or not seen & DYLIB_COMMANDS:
        invalid("missing or conflicting macOS platform or dynamic linking commands")
    for ranges in (sorted(file_ranges), sorted(vm_ranges)):
        if any(end > start for (_, end), (start, _) in zip(ranges, ranges[1:])):
            invalid("overlapping segment mappings")
    if linkedit is None or any(not linkedit[0] <= start < end <= linkedit[1]
                               for start, end in linkedit_ranges):
        invalid("missing or out-of-bounds __LINKEDIT data")
    # LC_MAIN is a __TEXT-relative file offset. Require actual instruction space,
    # not the mapped header, Swift metadata, padding, or a zero-fill tail.
    instruction = 4 if arch == "arm64" else 1
    if (entry is None or text_code is None or entry % instruction
            or not text_code[0] <= entry <= text_code[1] - instruction):
        invalid("LC_MAIN does not point to file-backed executable __TEXT,__text")


def require_native_executable(path: Path, arch: str, label: str) -> Path:
    """Check the helpers' Mach-O linker layout, not launchability or code behavior."""
    path = Path(path)
    try:
        with path.open("rb") as stream:
            ncmds, sizeofcmds = _native_header(stream.read(MACH_HEADER.size), arch, label)
            file_size = os.fstat(stream.fileno()).st_size
            table = stream.read(sizeofcmds)
    except OSError as exc:
        fail(f"{label} could not be read as a native executable: {exc}")
    if len(table) != sizeofcmds:
        fail(f"{label} has a truncated Mach-O load command table")
    _check_native_commands(table, ncmds, file_size, arch, label)
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _tool_record(path: Path, label: str, arch: str) -> dict:
    raw = Path(path)
    file_name = TOOL_FILE_NAMES[label]
    if not raw.is_absolute():
        fail(f"{label} must be an absolute path: {raw}")
    if raw.is_symlink() or not raw.is_file():
        fail(f"{label} must be a regular file, not a symlink: {raw}")
    if raw.name != file_name:
        fail(f"{label} must be staged as the fixed file name {file_name!r}: {raw.name!r}")
    info = raw.stat()
    if info.st_size <= 0 or info.st_size > MAX_TOOL_BYTES:
        fail(f"{label} size is out of bounds: {info.st_size}")
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISREG(info.st_mode) or mode & 0o500 != 0o500:
        fail(f"{label} must be an owner-executable regular file: {raw}")
    if mode & 0o022:
        fail(f"{label} must not be group- or world-writable: {mode:o}")
    require_native_executable(raw, arch, label)
    return {"file_name": file_name, "sha256": _sha256(raw),
            "bytes": info.st_size, "mode": mode}


def _require_distinct(records: dict[str, dict]) -> None:
    digests = [record["sha256"] for record in records.values()]
    if len(set(digests)) != len(digests):
        fail("the four prebuilt tools must have distinct digests")


def _verify_record(record: dict, label: str, root: Path, arch: str) -> None:
    path = root / record["file_name"]
    if path.is_symlink() or not path.is_file():
        fail(f"{label} must be a regular file, not a symlink: {path}")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != record["bytes"]:
        fail(f"{label}.bytes does not match the actual file: {path}")
    if _sha256(path) != record["sha256"]:
        fail(f"{label}.sha256 does not match the actual file: {path}")
    require_native_executable(path, arch, label)


def write_manifest(*, arch: str, source_commit: str, rust_test: Path,
                   window_id: Path, window_foreground: Path, ocr_helper: Path,
                   output: Path) -> dict:
    """Validate four built tools and write one private, relocatable handoff."""
    arch = normalize_arch(arch)
    if not isinstance(source_commit, str) or COMMIT.fullmatch(source_commit) is None:
        fail("--source-commit must be a full lowercase 40 or 64 character commit SHA")
    output = Path(output)
    if not output.is_absolute():
        fail(f"--output must be absolute: {output}")
    if output.exists() or output.is_symlink():
        fail(f"--output must be a new file: {output}")
    tools = {
        "rust_test": rust_test,
        "window_id": window_id,
        "window_foreground": window_foreground,
        "ocr_helper": ocr_helper,
    }
    records = {}
    for name, path in tools.items():
        raw = Path(path)
        if not raw.is_absolute() or raw.parent.resolve() != output.parent.resolve():
            fail(
                f"{name} must be staged in the manifest's own directory "
                f"({output.parent}): {raw}"
            )
        records[name] = _tool_record(raw, name, arch)
    _require_distinct(records)
    document = {
        "schema": SCHEMA, "kind": KIND, "arch": arch,
        "source_commit": source_commit, **records,
    }
    payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        fail(f"could not create {output}: {exc}")
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
    return document


def _read_mapping(value, label: str) -> dict:
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value


def _record_from(value, label: str) -> dict:
    record = _read_mapping(value, label)
    if set(record) != RECORD_KEYS:
        fail(f"{label} must name exactly {sorted(RECORD_KEYS)}")
    file_name = record.get("file_name")
    if file_name != TOOL_FILE_NAMES[label]:
        fail(f"{label}.file_name must be the fixed name {TOOL_FILE_NAMES[label]!r}")
    digest = record.get("sha256")
    if not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
        fail(f"{label}.sha256 must be 64 lowercase hexadecimal characters")
    size = record.get("bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        fail(f"{label}.bytes must be a positive decimal byte count")
    mode = record.get("mode")
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777:
        fail(f"{label}.mode must be an octal mode integer")
    if mode & 0o500 != 0o500 or mode & 0o022:
        fail(f"{label}.mode must be owner r-x and not group/world writable")
    return {"file_name": file_name, "sha256": digest, "bytes": size, "mode": mode}


def load_manifest(path: Path, expected_commit: str | None = None) -> dict:
    """Read one explicit handoff and verify its files beside the manifest.

    Only the recorded build-side names, digests, sizes and modes are trusted.
    Moving the manifest and its directory never re-derives trust from the
    downloaded bytes.
    """
    raw = Path(path)
    if not raw.is_absolute():
        fail(f"--prebuilt-tools must be absolute: {raw}")
    if raw.is_symlink() or not raw.is_file():
        fail(f"--prebuilt-tools is missing or a symlink: {raw}")
    info = raw.stat()
    if info.st_size <= 0 or info.st_size > MAX_MANIFEST_BYTES:
        fail(f"--prebuilt-tools size is out of bounds: {info.st_size}")
    payload = raw.read_bytes()
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        fail(f"--prebuilt-tools is not readable JSON: {exc}")
    document = _read_mapping(document, "prebuilt tools")
    if set(document) != TOP_KEYS:
        fail(f"prebuilt tools must name exactly {sorted(TOP_KEYS)}")
    if document.get("schema") != SCHEMA:
        fail(f"prebuilt tools schema must be {SCHEMA!r}")
    if document.get("kind") != KIND:
        fail(f"prebuilt tools kind must be {KIND!r}")
    arch = normalize_arch(str(document.get("arch", "")))
    source_commit = document.get("source_commit")
    if not isinstance(source_commit, str) or COMMIT.fullmatch(source_commit) is None:
        fail("prebuilt tools source_commit must be a full lowercase commit SHA")
    if expected_commit is not None and source_commit != expected_commit:
        fail("the prebuilt tools were not built from this dispatched commit")
    root = raw.parent.resolve()
    records = {
        name: _record_from(document.get(name), name) for name in TOOL_NAMES
    }
    _require_distinct(records)
    for name, record in records.items():
        _verify_record(record, name, root, arch)
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "arch": arch,
        "source_commit": source_commit,
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        **{
            name: {**record, "path": str(root / record["file_name"])}
            for name, record in records.items()
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan = subparsers.add_parser("plan", help="print the exact build-side commands")
    plan.add_argument("--arch", default=None,
                      help="native build architecture (default: this host)")
    plan.add_argument("--tools-dir", default="prebuilt-tools",
                      help="directory the build side will write the helpers into")

    select = subparsers.add_parser(
        "select-rust-test",
        help="read cargo --no-run --message-format=json and print the selected path",
    )
    select.add_argument("--input", default="-",
                        help="cargo JSON output file, or - for stdin")

    manifest = subparsers.add_parser(
        "manifest", help="validate the four built tools and write the handoff")
    manifest.add_argument("--arch", required=True)
    manifest.add_argument("--source-commit", required=True)
    manifest.add_argument("--rust-test", required=True, type=Path)
    manifest.add_argument("--window-id", required=True, type=Path)
    manifest.add_argument("--window-foreground", required=True, type=Path)
    manifest.add_argument("--ocr-helper", required=True, type=Path)
    manifest.add_argument("--output", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "plan":
            document = build_plan(args.arch, args.tools_dir)
        elif args.command == "select-rust-test":
            if args.input == "-":
                payload = sys.stdin.read()
            else:
                payload = Path(args.input).read_text(encoding="utf-8")
            print(select_rust_test(payload))
            return 0
        else:
            document = write_manifest(
                arch=args.arch,
                source_commit=args.source_commit,
                rust_test=args.rust_test,
                window_id=args.window_id,
                window_foreground=args.window_foreground,
                ocr_helper=args.ocr_helper,
                output=args.output,
            )
    except (ToolError, OSError, UnicodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
