#!/usr/bin/env python3
"""Shared contract for the dormant macOS Developer ID signing slice.

This module is intentionally inert: it only reads files and computes digests.
It never calls ``codesign``, ``security``, ``notarytool``, a compiler, or any
network. Both the build-side ``prepare-source.py`` and the seal-side ``seal.py``
import it so the source-artifact contract cannot drift between the two.

Contract (``schema`` ``alloto-macos-signing-source/v1``)::

    <source>/
      manifest.json
      old/Alloto.app/
      new/Alloto.app/
      bin/probe-old
      bin/probe-new
      bin/window-id
      bin/window-foreground
      bin/ocr-text
      bin/alloto-updater-lib-tests
      bin/prebuilt-tools.json

Every app must be a regular (non test-endpoint) ``ai.alloto.desktop`` bundle
whose executable is native for the recorded architecture. Every ``bin`` entry
is a regular executable. The manifest records the exact hosted run
id/attempt/arch, each side's commit and version, and the SHA-256 and byte size
of every artifact. ``bin/prebuilt-tools.json`` is the sibling v2 portable
handoff: fixed file names beside the manifest, plus each tool's build-time
digest, byte count, mode, and source commit. A sign job carries that same
directory and never trusts a build-VM absolute path or regenerates trust from
its downloaded bytes.

The opt-in single-version contract (``schema``
``alloto-macos-signing-source-single/v1``) is one directory per target::

    <source>/
      arm64/Alloto.app/...
      arm64/source-manifest.json
      x86_64/Alloto.app/...
      x86_64/source-manifest.json

Each ``<arch>/source-manifest.json`` records ``repository``, a tag-or-main
``ref`` (``refs/heads/main`` or ``refs/tags/...``), the dispatched ``sha``,
the reviewed ``version``, the target ``arch``, the producer ``run``
(``id``/``attempt``/``arch``), the producer's own hosted facts
(``hosted``/``native``/``arch``), the secret-free ``build`` provenance
(``origin_main``/``secret_free``), and the ``app`` executable/tree digests.
``native`` is true only when the target equals the host architecture. The one
permitted non-native producer is the regular ``arm64`` target cross-built on the
true Intel ``x86_64`` host: it records ``native: false`` and ``arch: x86_64``,
and no other cross direction is accepted.
There is no pair digest on this contract: a first release has no old version.
Both target records must agree on repository, ref, SHA, origin main and
version; each app executable is a thin Mach-O for its own target and its
digest, size and tree are re-checked here. Whether the producer job and its
uploaded artifact actually succeeded is not self-asserted here; the workflow
proves that downstream through its job/artifact API.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import stat
from pathlib import Path

SCHEMA = "alloto-macos-signing-source/v1"
KIND = "alloto-macos-signing-source"
SEALED_SCHEMA = "alloto-macos-signing-sealed/v1"
SEALED_KIND = "alloto-macos-signing-sealed"
SINGLE_SCHEMA = "alloto-macos-signing-source-single/v1"
SINGLE_KIND = "alloto-macos-signing-source-single"
SINGLE_SEALED_SCHEMA = "alloto-macos-signing-sealed-single/v1"
SINGLE_SEALED_KIND = "alloto-macos-signing-sealed-single"
PREBUILT_SCHEMA = "alloto-macos-prebuilt-tools/v2"
PREBUILT_KIND = "alloto-macos-prebuilt-tools"

REPOSITORY = "alloto-ai/alloto-desktop"
APP_IDENTIFIER = "ai.alloto.desktop"
# Standalone probes are signed only under this identifier, never the app's.
PROBE_IDENTIFIER = "ai.alloto.desktop.keychain-test"
# The build side currently produces arm64; the seal side accepts either hosted
# macOS architecture as long as the manifest, the runner and the Mach-O agree.
ARCH = "arm64"
ARCHES = ("arm64", "x86_64")
ARCH_TAG = {"arm64": "aarch64", "x86_64": "x64"}
# A regular release executable must not contain the opt-in test-endpoint seam.
TEST_ENDPOINT_MARKER = b"ALLOTO_TEST_ENDPOINT_PORT"
EXECUTABLE_NAME = "alloto-desktop"
EXECUTABLE_REL = "Contents/MacOS/alloto-desktop"
INFO_PLIST_REL = "Contents/Info.plist"
APP_REL = "{side}/Alloto.app"
# The opt-in single-version handoff carries one directory per target arch, each
# holding exactly the unsigned ``Alloto.app`` and its ``source-manifest.json``.
SINGLE_TARGETS = ("arm64", "x86_64")
SINGLE_MANIFEST_NAME = "source-manifest.json"
SINGLE_APP_NAME = "Alloto.app"
SINGLE_REF_MAIN = "refs/heads/main"
SINGLE_REF_TAG = re.compile(r"refs/tags/[A-Za-z0-9_][A-Za-z0-9._/+-]{0,127}")
SINGLE_PRODUCER_KEYS = frozenset({"hosted", "native", "arch"})
# The only accepted non-native producer: the regular arm64 target on an Intel
# hosted x86_64 runner. No arm64-to-x86_64 or other cross direction is allowed.
SINGLE_CROSS_HOST = {"arm64": "x86_64"}
SINGLE_BUILD_KEYS = frozenset({"origin_main", "secret_free"})
SINGLE_APP_KEYS = frozenset({
    "bundle_identifier",
    "executable",
    "architectures",
    "executable_sha256",
    "executable_bytes",
    "tree_sha256",
    "tree_bytes",
})
BIN_NAMES = (
    "probe-old",
    "probe-new",
    "window-id",
    "window-foreground",
    "ocr-text",
    "alloto-updater-lib-tests",
)
PROBE_NAMES = ("probe-old", "probe-new")
# The portable prebuilt-tools handoff consumed by the signed archive trial.
# It is the sibling prebuilt_tools.py v2 document: fixed file names, relative
# to its own directory, with the original build commit and each helper's
# build-time digest, size, and executable mode. The sign job carries the same
# directory and never regenerates trust from the downloaded bytes.
PREBUILT_TOOLS = (
    ("rust_test", "alloto-updater-lib-tests"),
    ("window_id", "window-id"),
    ("window_foreground", "window-foreground"),
    ("ocr_helper", "ocr-text"),
)
PREBUILT_NAMES = tuple(name for name, _ in PREBUILT_TOOLS)
PREBUILT_RECORD_KEYS = ("file_name", "sha256", "bytes", "mode")

# The only secrets this slice consumes. Anything else is out of scope.
SECRET_ENV = (
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_API_KEY_P8",
    "APPLE_API_KEY_ID",
    "APPLE_API_ISSUER",
)
# Build preparation must be secret-free and may not inherit the cargo signer or
# a cross-compilation target. Seal must never compile, so it refuses these too.
FORBIDDEN_BUILD_ENV = (
    "CARGO_PACKAGER_SIGN_PRIVATE_KEY",
    "CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD",
    "CARGO_BUILD_TARGET",
)

CHUNK = 1024 * 1024
SHA256_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
RUN_MARKER_RE = re.compile(r"[1-9]\d{0,19}")


class GuardError(Exception):
    """A bounded, user-facing refusal. Never carries a secret or raw tool spew."""


class PendingHandoff(GuardError):
    """A required input owned by another worker or an earlier slice is absent."""


def fail(message: str) -> None:
    raise GuardError(message)


def pending(message: str) -> None:
    raise PendingHandoff(message)


def digest_file(path: Path) -> str:
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(CHUNK):
            value.update(chunk)
    return value.hexdigest()


def digest_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def stream_contains(path: Path, needle: bytes) -> bool:
    """Return whether the regular file at ``path`` contains ``needle``."""
    if not needle:
        return False
    overlap = len(needle) - 1
    tail = b""
    with Path(path).open("rb") as stream:
        while chunk := stream.read(CHUNK):
            window = tail + chunk
            if needle in window:
                return True
            tail = window[-overlap:] if overlap else b""
    return False


def semver_key(value: str) -> tuple[int, int, int]:
    match = SEMVER_RE.fullmatch(value or "")
    if match is None:
        fail(f"version is not a stable X.Y.Z value: {value!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_regular_file(path: Path) -> bool:
    path = Path(path)
    return not path.is_symlink() and path.is_file()


def require_regular_file(path: Path, label: str) -> Path:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"{label} must be a regular file: {path}")
    return path


def require_directory(path: Path, label: str) -> Path:
    path = Path(path)
    if path.is_symlink() or not path.is_dir():
        fail(f"{label} must be a real directory: {path}")
    return path


def iter_tree_files(root: Path) -> list[Path]:
    """Return every regular file under ``root``, refusing links and specials."""
    root = Path(root)
    require_directory(root, "tree root")
    files: list[Path] = []
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            fail(f"could not read {current}: {exc}")
        for entry in entries:
            path = Path(entry.path)
            if entry.is_symlink():
                fail(f"the tree contains a symlink, which this slice refuses: {path}")
            if entry.is_dir(follow_symlinks=False):
                stack.append(path)
            elif entry.is_file(follow_symlinks=False):
                files.append(path)
            else:
                fail(f"the tree contains a non-regular entry: {path}")
    return files


def tree_digest(root: Path) -> dict[str, object]:
    """Deterministic SHA-256 over sorted relative paths and file digests."""
    root = Path(root)
    entries: list[tuple[str, Path]] = []
    for path in iter_tree_files(root):
        entries.append((path.relative_to(root).as_posix(), path))
    entries.sort(key=lambda item: item[0])
    value = hashlib.sha256()
    total = 0
    for relative, path in entries:
        size = path.stat().st_size
        total += size
        value.update(relative.encode("utf-8"))
        value.update(b"\0")
        value.update(digest_file(path).encode("ascii"))
        value.update(b"\n")
    return {"sha256": value.hexdigest(), "bytes": total, "files": len(entries)}


def _read_json(path: Path, label: str) -> tuple[dict, bytes]:
    path = require_regular_file(path, label)
    try:
        payload = path.read_bytes()
        value = json.loads(payload.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"{label} is not readable JSON: {exc}")
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value, payload


def load_json(path: Path, label: str) -> dict:
    return _read_json(path, label)[0]


def mapping(value, label: str) -> dict:
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value


def text_value(container: dict, key: str, label: str) -> str:
    value = container.get(key)
    if not isinstance(value, str) or not value:
        fail(f"{label}.{key} must be a non-empty string")
    return value


def digest_value(container: dict, key: str, label: str) -> str:
    value = text_value(container, key, label)
    if SHA256_RE.fullmatch(value) is None:
        fail(f"{label}.{key} must be 64 lowercase hexadecimal characters")
    return value


def size_value(container: dict, key: str, label: str) -> int:
    value = container.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        fail(f"{label}.{key} must be a positive decimal byte count")
    return value


def commit_value(container: dict, key: str, label: str) -> str:
    value = text_value(container, key, label)
    if COMMIT_RE.fullmatch(value) is None:
        fail(f"{label}.{key} must be a 40- or 64-character lowercase commit SHA")
    return value


def version_value(container: dict, key: str, label: str) -> str:
    value = text_value(container, key, label)
    semver_key(value)
    return value


def run_marker(container: dict, key: str, label: str) -> str:
    value = text_value(container, key, label)
    if RUN_MARKER_RE.fullmatch(value) is None:
        fail(f"{label}.{key} must be a numeric run identifier: {value!r}")
    return value


def _verify_app(root: Path, side: str, record: dict, version: str) -> None:
    app = require_directory(root / side / "Alloto.app", f"{side} app bundle")
    contents = require_directory(app / "Contents", f"{side} app Contents")
    macos = require_directory(contents / "MacOS", f"{side} app MacOS")
    executable = require_regular_file(macos / EXECUTABLE_NAME, f"{side} app executable")
    if not os.access(executable, os.X_OK) or executable.stat().st_size == 0:
        fail(f"{side} app executable is empty or not owner-executable")
    if digest_file(executable) != digest_value(record, "app_executable_sha256", side):
        fail(f"{side} app executable digest does not match the manifest")
    if executable.stat().st_size != size_value(record, "app_executable_bytes", side):
        fail(f"{side} app executable size does not match the manifest")
    tree = tree_digest(app)
    if tree["sha256"] != digest_value(record, "app_tree_sha256", side):
        fail(f"{side} app tree digest does not match the manifest")
    if tree["bytes"] != size_value(record, "app_tree_bytes", side):
        fail(f"{side} app tree size does not match the manifest")

    info_path = require_regular_file(app / "Contents" / "Info.plist",
                                     f"{side} Info.plist")
    try:
        with info_path.open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException) as exc:
        fail(f"{side} Info.plist is unreadable: {exc}")
    if info.get("CFBundleIdentifier") != APP_IDENTIFIER:
        fail(f"{side} CFBundleIdentifier is not {APP_IDENTIFIER!r}")
    if info.get("CFBundleExecutable") != EXECUTABLE_NAME:
        fail(f"{side} CFBundleExecutable is not {EXECUTABLE_NAME!r}")
    if info.get("CFBundleShortVersionString") != version:
        fail(f"{side} CFBundleShortVersionString is not {version!r}")


def _verify_bin(root: Path, name: str, record: dict) -> None:
    path = require_regular_file(root / "bin" / name, f"bin/{name}")
    if not os.access(path, os.X_OK) or path.stat().st_size == 0:
        fail(f"bin/{name} is empty or not owner-executable")
    if digest_file(path) != digest_value(record, "sha256", f"bins.{name}"):
        fail(f"bin/{name} digest does not match the manifest")
    if path.stat().st_size != size_value(record, "bytes", f"bins.{name}"):
        fail(f"bin/{name} size does not match the manifest")


def validate_source_manifest(data: dict, root: Path, *, verify_files: bool = True) -> dict:
    """Validate a source manifest and (optionally) the files it names."""
    data = mapping(data, "source manifest")
    if data.get("schema") != SCHEMA:
        fail(f"source manifest schema must be {SCHEMA!r}")
    if data.get("kind") != KIND:
        fail(f"source manifest kind must be {KIND!r}")
    if data.get("regular") is not True:
        fail("the source artifact is not a regular build; refusing")
    if data.get("test_endpoint") is not False:
        fail("the source artifact is a test-endpoint build; refusing")

    build = mapping(data.get("build"), "build")
    if build.get("secret_free") is not True:
        fail("the source manifest does not prove a secret-free build")
    digest_value(build, "source_pair_manifest_sha256", "build")
    commit_value(build, "origin_main", "build")

    run = mapping(data.get("run"), "run")
    if text_value(run, "repository", "run") != REPOSITORY:
        fail(f"run.repository must be {REPOSITORY!r}")
    run_arch = text_value(run, "arch", "run")
    if run_arch not in ARCHES:
        fail(f"run.arch must be one of {sorted(ARCHES)!r}, got {run_arch!r}")
    run_marker(run, "id", "run")
    run_marker(run, "attempt", "run")

    old = mapping(data.get("old"), "old")
    new = mapping(data.get("new"), "new")
    old_version = version_value(old, "version", "old")
    new_version = version_value(new, "version", "new")
    if semver_key(old_version) >= semver_key(new_version):
        fail(f"old version {old_version} must be older than {new_version}")
    if commit_value(old, "commit", "old") == commit_value(new, "commit", "new"):
        fail("the old and new commits must be distinct")

    for side, record, version in (("old", old, old_version), ("new", new, new_version)):
        if text_value(record, "app", side) != f"{side}/Alloto.app":
            fail(f"{side}.app must be {side}/Alloto.app")
        if text_value(record, "executable", side) != f"{side}/{EXECUTABLE_REL}":
            fail(f"{side}.executable must be {side}/{EXECUTABLE_REL}")
        if text_value(record, "app_bundle_identifier", side) != APP_IDENTIFIER:
            fail(f"{side} bundle identifier must be {APP_IDENTIFIER!r}")
        if text_value(record, "app_executable_architectures", side) != run_arch:
            fail(f"{side} executable architectures must match run.arch {run_arch!r}")
        digest_value(record, "app_executable_sha256", side)
        size_value(record, "app_executable_bytes", side)
        digest_value(record, "app_tree_sha256", side)
        size_value(record, "app_tree_bytes", side)
        if verify_files:
            _verify_app(Path(root), side, record, version)

    bins = mapping(data.get("bins"), "bins")
    if set(bins) != set(BIN_NAMES):
        fail(f"bins must name exactly {sorted(BIN_NAMES)!r}")
    for name in BIN_NAMES:
        record = mapping(bins[name], f"bins.{name}")
        if text_value(record, "file_name", f"bins.{name}") != f"bin/{name}":
            fail(f"bins.{name}.file_name must be bin/{name}")
        digest_value(record, "sha256", f"bins.{name}")
        size_value(record, "bytes", f"bins.{name}")
        if verify_files:
            _verify_bin(Path(root), name, record)
    return data


def load_source(root: Path) -> dict:
    return load_source_with_digest(root)[0]


def load_source_with_digest(root: Path) -> tuple[dict, str]:
    root = require_directory(Path(root), "source root")
    for name in ("old", "new", "bin"):
        require_directory(root / name, f"source {name} directory")
    manifest, payload = _read_json(root / "manifest.json", "source manifest")
    return validate_source_manifest(manifest, root), digest_bytes(payload)


# --------------------------------------------------------------------------- #
# Single-version, two-target source handoff
# --------------------------------------------------------------------------- #
def _verify_single_app(root: Path, record: dict, version: str) -> None:
    app = require_directory(root / SINGLE_APP_NAME, "single app bundle")
    contents = require_directory(app / "Contents", "single app Contents")
    macos = require_directory(contents / "MacOS", "single app MacOS")
    executable = require_regular_file(macos / EXECUTABLE_NAME, "single app executable")
    if not os.access(executable, os.X_OK) or executable.stat().st_size == 0:
        fail("single app executable is empty or not owner-executable")
    if digest_file(executable) != digest_value(record, "executable_sha256", "single app"):
        fail("single app executable digest does not match the manifest")
    if executable.stat().st_size != size_value(record, "executable_bytes", "single app"):
        fail("single app executable size does not match the manifest")
    tree = tree_digest(app)
    if tree["sha256"] != digest_value(record, "tree_sha256", "single app"):
        fail("single app tree digest does not match the manifest")
    if tree["bytes"] != size_value(record, "tree_bytes", "single app"):
        fail("single app tree size does not match the manifest")
    info_path = require_regular_file(contents / "Info.plist", "single app Info.plist")
    try:
        with info_path.open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException) as exc:
        fail(f"single app Info.plist is unreadable: {exc}")
    if info.get("CFBundleIdentifier") != APP_IDENTIFIER:
        fail(f"single app CFBundleIdentifier is not {APP_IDENTIFIER!r}")
    if info.get("CFBundleExecutable") != EXECUTABLE_NAME:
        fail(f"single app CFBundleExecutable is not {EXECUTABLE_NAME!r}")
    if info.get("CFBundleShortVersionString") != version:
        fail(f"single app CFBundleShortVersionString is not {version!r}")


def validate_single_producer(producer: dict, arch: str) -> dict:
    """Accept a native producer or only the exact Intel-to-ARM cross producer."""
    producer = mapping(producer, "single source producer")
    if set(producer) != SINGLE_PRODUCER_KEYS:
        fail(f"single source producer must name exactly {sorted(SINGLE_PRODUCER_KEYS)!r}")
    if producer.get("hosted") is not True:
        fail("the single source producer is not a hosted producer")
    producer_arch = text_value(producer, "arch", "single source producer")
    if producer_arch not in ARCHES:
        fail(f"single source producer.arch must be one of {sorted(ARCHES)!r}")
    native = producer.get("native")
    if native is True:
        if producer_arch != arch:
            fail("the native producer architecture does not match the target arch")
    elif native is False:
        if SINGLE_CROSS_HOST.get(arch) != producer_arch:
            fail("the only permitted non-native producer is the regular "
                 "Intel-to-ARM (x86_64 to arm64) cross build")
    else:
        fail("the single source producer must record native true or false")
    return producer


def validate_single_source_manifest(data: dict, app_root: Path, *,
                                    verify_files: bool = True) -> dict:
    """Validate one ``<arch>/source-manifest.json`` and optionally its app."""
    data = mapping(data, "single source manifest")
    if data.get("schema") != SINGLE_SCHEMA:
        fail(f"single source schema must be {SINGLE_SCHEMA!r}")
    if data.get("kind") != SINGLE_KIND:
        fail(f"single source kind must be {SINGLE_KIND!r}")
    if data.get("regular") is not True:
        fail("the single source artifact is not a regular build; refusing")
    if data.get("test_endpoint") is not False:
        fail("the single source artifact is a test-endpoint build; refusing")
    if text_value(data, "repository", "single source") != REPOSITORY:
        fail(f"single source repository must be {REPOSITORY!r}")
    ref = text_value(data, "ref", "single source")
    if ref != SINGLE_REF_MAIN and SINGLE_REF_TAG.fullmatch(ref) is None:
        fail("single source ref must be refs/heads/main or a refs/tags/ tag ref")
    commit_value(data, "sha", "single source")
    version = version_value(data, "version", "single source")
    arch = text_value(data, "arch", "single source")
    if arch not in SINGLE_TARGETS:
        fail(f"single source arch must be one of {sorted(SINGLE_TARGETS)!r}, got {arch!r}")

    run = mapping(data.get("run"), "single source run")
    if text_value(run, "arch", "single source run") != arch:
        fail("single source run.arch must match the target arch")
    run_marker(run, "id", "single source run")
    run_marker(run, "attempt", "single source run")

    producer = validate_single_producer(data.get("producer"), arch)

    build = mapping(data.get("build"), "single source build")
    if set(build) != SINGLE_BUILD_KEYS:
        fail(f"single source build must name exactly {sorted(SINGLE_BUILD_KEYS)!r}")
    if build.get("secret_free") is not True:
        fail("the single source build is not proven secret-free")
    commit_value(build, "origin_main", "single source build")

    app = mapping(data.get("app"), "single source app")
    if set(app) != SINGLE_APP_KEYS:
        fail(f"single source app must name exactly {sorted(SINGLE_APP_KEYS)!r}")
    if text_value(app, "bundle_identifier", "single source app") != APP_IDENTIFIER:
        fail(f"single source app bundle identifier must be {APP_IDENTIFIER!r}")
    if text_value(app, "executable", "single source app") != f"{SINGLE_APP_NAME}/{EXECUTABLE_REL}":
        fail(f"single source app executable must be {SINGLE_APP_NAME}/{EXECUTABLE_REL}")
    if text_value(app, "architectures", "single source app") != arch:
        fail("single source app architectures must match the target arch")
    digest_value(app, "executable_sha256", "single source app")
    size_value(app, "executable_bytes", "single source app")
    digest_value(app, "tree_sha256", "single source app")
    size_value(app, "tree_bytes", "single source app")
    if verify_files:
        _verify_single_app(Path(app_root), app, version)
    return data


def load_single_version(root: Path, version: str | None = None) -> dict:
    """Load and cross-check ``DIR/{arm64,x86_64}/source-manifest.json``.

    Both target records are verified (including both app trees and the
    executable digests) before any caller reads a secret. The records must
    agree on repository, tag-or-main ref, dispatched SHA, origin main and
    version; ``version`` pins the reviewed release when supplied.
    """
    root = require_directory(Path(root), "single-version source root")
    observed = {entry.name for entry in os.scandir(root)}
    if observed != set(SINGLE_TARGETS):
        fail(f"the single-version source root must contain exactly "
             f"{sorted(SINGLE_TARGETS)!r}, got {sorted(observed)!r}")
    if version is not None:
        semver_key(version)
    targets: dict[str, dict] = {}
    for arch in SINGLE_TARGETS:
        target = require_directory(root / arch, f"{arch} source directory")
        entries = {entry.name for entry in os.scandir(target)}
        expected = {SINGLE_APP_NAME, SINGLE_MANIFEST_NAME}
        if entries != expected:
            fail(f"the {arch} source directory must contain exactly "
                 f"{sorted(expected)!r}, got {sorted(entries)!r}")
        manifest, payload = _read_json(target / SINGLE_MANIFEST_NAME,
                                       f"{arch} source manifest")
        validate_single_source_manifest(manifest, target)
        if manifest["arch"] != arch:
            fail(f"the {arch} source manifest records arch {manifest['arch']!r}")
        targets[arch] = {"manifest": manifest, "sha256": digest_bytes(payload)}

    for key in ("version", "repository", "ref", "sha"):
        values = {record["manifest"][key] for record in targets.values()}
        if len(values) != 1:
            fail(f"the two target manifests must agree on {key}")
    origin_mains = {record["manifest"]["build"]["origin_main"]
                    for record in targets.values()}
    if len(origin_mains) != 1:
        fail("the two target manifests must agree on build.origin_main")
    recorded_version = next(iter(targets.values()))["manifest"]["version"]
    if version is not None and version != recorded_version:
        fail(f"the requested version {version!r} does not match the source "
             f"manifest version {recorded_version!r}")
    manifest = next(iter(targets.values()))["manifest"]
    return {
        "version": recorded_version,
        "repository": manifest["repository"],
        "ref": manifest["ref"],
        "sha": manifest["sha"],
        "targets": targets,
    }


# --------------------------------------------------------------------------- #
# Portable prebuilt-tools handoff
# --------------------------------------------------------------------------- #
def _prebuilt_mode(record: dict, label: str) -> int:
    mode = record.get("mode")
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777:
        fail(f"{label}.mode must be an octal mode integer")
    if mode & 0o500 != 0o500 or mode & 0o022:
        fail(f"{label}.mode must be owner r-x and not group/world writable")
    return mode


def load_prebuilt_tools(tools_dir: Path, *, source_commit: str | None = None,
                        arch: str | None = None, bins: dict | None = None) -> dict:
    """Validate the carried sibling prebuilt-tools v2 handoff.

    ``tools_dir`` is the original build-side directory (``<source>/bin``) that
    contains the fixed-name helpers and ``prebuilt-tools.json``. Only the
    manifest's recorded build facts are trusted; the downloaded bytes are
    checked against them and never become a new source of trust. The paths are
    fixed base names beside the manifest, so relocating the directory cannot
    reuse a build-VM absolute path.
    """
    tools_dir = require_directory(Path(tools_dir), "prebuilt tools directory")
    path = require_regular_file(tools_dir / "prebuilt-tools.json",
                                "prebuilt-tools.json")
    if path.stat().st_size > (1 << 20):
        fail("prebuilt-tools.json is too large")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"prebuilt-tools.json is not readable JSON: {exc}")
    document = mapping(document, "prebuilt tools")
    expected_keys = {"schema", "kind", "arch", "source_commit", *PREBUILT_NAMES}
    if set(document) != expected_keys:
        fail(f"prebuilt tools must name exactly {sorted(expected_keys)!r}")
    if document.get("schema") != PREBUILT_SCHEMA:
        fail(f"prebuilt tools schema must be {PREBUILT_SCHEMA!r}")
    if document.get("kind") != PREBUILT_KIND:
        fail(f"prebuilt tools kind must be {PREBUILT_KIND!r}")
    recorded_arch = text_value(document, "arch", "prebuilt tools")
    if recorded_arch not in ARCHES:
        fail(f"prebuilt tools arch must be one of {sorted(ARCHES)!r}")
    if arch is not None and recorded_arch != arch:
        fail(f"prebuilt tools arch {recorded_arch!r} does not match {arch!r}")
    recorded_commit = commit_value(document, "source_commit", "prebuilt tools")
    if source_commit is not None and recorded_commit != source_commit:
        fail("the prebuilt tools were not built from this dispatched commit")
    seen: set[str] = set()
    for name, file_name in PREBUILT_TOOLS:
        record = mapping(document[name], name)
        if set(record) != set(PREBUILT_RECORD_KEYS):
            fail(f"{name} must name exactly {sorted(PREBUILT_RECORD_KEYS)!r}")
        if text_value(record, "file_name", name) != file_name:
            fail(f"{name}.file_name must be the fixed name {file_name!r}")
        digest = digest_value(record, "sha256", name)
        size = size_value(record, "bytes", name)
        mode = _prebuilt_mode(record, name)
        tool = require_regular_file(tools_dir / file_name, name)
        info = tool.stat()
        if info.st_size <= 0 or not os.access(tool, os.X_OK):
            fail(f"{file_name} is empty or not owner-executable")
        if digest_file(tool) != digest:
            fail(f"{file_name} digest does not match the original manifest")
        if info.st_size != size:
            fail(f"{file_name} size does not match the original manifest")
        if stat.S_IMODE(info.st_mode) != mode:
            fail(f"{file_name} mode does not match the original manifest")
        if bins is not None:
            source_record = mapping(bins.get(file_name), f"bins.{file_name}")
            if digest_value(source_record, "sha256", f"bins.{file_name}") != digest:
                fail(f"{file_name} digest disagrees with the source manifest")
            if size_value(source_record, "bytes", f"bins.{file_name}") != size:
                fail(f"{file_name} size disagrees with the source manifest")
        if digest in seen:
            fail("the prebuilt tools must have distinct digests")
        seen.add(digest)
    return document
