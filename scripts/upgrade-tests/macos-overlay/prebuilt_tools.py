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

    xcrun --sdk macosx swiftc -O -o "$TOOLS/window-id" \\
      scripts/release/macos-window-id.swift
    xcrun --sdk macosx swiftc -O -o "$TOOLS/window-foreground" \\
      scripts/release/macos-window-foreground.swift
    xcrun --sdk macosx swiftc -O -o "$TOOLS/ocr-text" \\
      scripts/upgrade-tests/macos-overlay/macos-ocr-text.swift

    python3 -B scripts/upgrade-tests/macos-overlay/prebuilt_tools.py manifest \\
      --arch arm64 \\
      --rust-test "$RUST_TEST" \\
      --window-id "$TOOLS/window-id" \\
      --window-foreground "$TOOLS/window-foreground" \\
      --ocr-helper "$TOOLS/ocr-text" \\
      --output "$TOOLS/prebuilt-tools.json"

The sign job then runs the acceptance CLI with only those reviewed executable
files and their recorded SHA-256/byte facts. A missing file, a non-executable
file, an extra/missing key, or a digest mismatch is a hard refusal.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA = "alloto-macos-prebuilt-tools/v1"
KIND = "alloto-macos-prebuilt-tools"
ARCHES = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64"}
ARTIFACT_TAG = {"arm64": "aarch64", "x86_64": "x64"}
TOOL_NAMES = ("rust_test", "window_id", "window_foreground", "ocr_helper")
RECORD_KEYS = {"path", "sha256", "bytes"}
TOP_KEYS = {"schema", "kind", "arch", *TOOL_NAMES}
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
SWIFT_OUTPUTS = {
    "window_id": "window-id",
    "window_foreground": "window-foreground",
    "ocr_helper": "ocr-text",
}
SHA256 = re.compile(r"[0-9a-f]{64}")
RUN_MARKER = re.compile(r"[1-9]\d{0,19}")
MAX_TOOL_BYTES = 256 * 1024 * 1024
MAX_MANIFEST_BYTES = 1 << 20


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
            "runtime": rust_runtime_command("<selected-rust-test>"),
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


def _tool_record(path: Path, label: str) -> dict:
    raw = Path(path)
    if not raw.is_absolute():
        fail(f"{label} must be an absolute path: {raw}")
    if raw.is_symlink() or not raw.is_file():
        fail(f"{label} must be a regular file, not a symlink: {raw}")
    info = raw.stat()
    if info.st_size <= 0 or info.st_size > MAX_TOOL_BYTES:
        fail(f"{label} size is out of bounds: {info.st_size}")
    if not stat.S_ISREG(info.st_mode) or not os.access(raw, os.X_OK):
        fail(f"{label} must be an owner-executable regular file: {raw}")
    digest = hashlib.sha256()
    with raw.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return {"path": str(raw), "sha256": digest.hexdigest(), "bytes": info.st_size}


def _require_distinct(records: dict[str, dict]) -> None:
    paths = [record["path"] for record in records.values()]
    digests = [record["sha256"] for record in records.values()]
    if len(set(paths)) != len(paths) or len(set(digests)) != len(digests):
        fail("the four prebuilt tools must be distinct files with distinct digests")


def _verify_record(record: dict, label: str) -> None:
    raw = Path(record["path"])
    if not raw.is_absolute():
        fail(f"{label}.path must be absolute: {raw}")
    if raw.is_symlink() or not raw.is_file():
        fail(f"{label}.path must be a regular file, not a symlink: {raw}")
    info = raw.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != record["bytes"]:
        fail(f"{label}.bytes does not match the actual file: {raw}")
    if not os.access(raw, os.X_OK):
        fail(f"{label}.path must be owner-executable: {raw}")
    digest = hashlib.sha256()
    with raw.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != record["sha256"]:
        fail(f"{label}.sha256 does not match the actual file: {raw}")


def write_manifest(*, arch: str, rust_test: Path, window_id: Path,
                   window_foreground: Path, ocr_helper: Path, output: Path) -> dict:
    """Validate four built tools and write one private handoff document."""
    arch = normalize_arch(arch)
    records = {
        "rust_test": _tool_record(rust_test, "rust_test"),
        "window_id": _tool_record(window_id, "window_id"),
        "window_foreground": _tool_record(window_foreground, "window_foreground"),
        "ocr_helper": _tool_record(ocr_helper, "ocr_helper"),
    }
    _require_distinct(records)
    document = {"schema": SCHEMA, "kind": KIND, "arch": arch, **records}
    output = Path(output)
    if output.exists() or output.is_symlink():
        fail(f"--output must be a new file: {output}")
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
    path = record.get("path")
    if not isinstance(path, str) or not path:
        fail(f"{label}.path must be a non-empty string")
    digest = record.get("sha256")
    if not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
        fail(f"{label}.sha256 must be 64 lowercase hexadecimal characters")
    size = record.get("bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        fail(f"{label}.bytes must be a positive decimal byte count")
    return {"path": path, "sha256": digest, "bytes": size}


def load_manifest(path: Path) -> dict:
    """Read and validate one explicit prebuilt-tool handoff without running it."""
    raw = Path(path)
    if not raw.is_absolute():
        fail(f"--prebuilt-tools must be absolute: {raw}")
    if raw.is_symlink() or not raw.is_file():
        fail(f"--prebuilt-tools is missing or a symlink: {raw}")
    info = raw.stat()
    if info.st_size <= 0 or info.st_size > MAX_MANIFEST_BYTES:
        fail(f"--prebuilt-tools size is out of bounds: {info.st_size}")
    try:
        document = json.loads(raw.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"--prebuilt-tools is not readable JSON: {exc}")
    document = _read_mapping(document, "prebuilt tools")
    if set(document) != TOP_KEYS:
        fail(f"prebuilt tools must name exactly {sorted(TOP_KEYS)}")
    if document.get("schema") != SCHEMA:
        fail(f"prebuilt tools schema must be {SCHEMA!r}")
    if document.get("kind") != KIND:
        fail(f"prebuilt tools kind must be {KIND!r}")
    arch = normalize_arch(str(document.get("arch", "")))
    records = {
        name: _record_from(document.get(name), name) for name in TOOL_NAMES
    }
    _require_distinct(records)
    for name, record in records.items():
        _verify_record(record, name)
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "arch": arch,
        "manifest_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
        **records,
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
