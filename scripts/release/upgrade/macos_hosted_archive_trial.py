#!/usr/bin/env python3
"""Trial-only CLI for the hosted archive-only acceptance run.

This is the single public acceptance entry point. It consumes the archive-only
input facts the trusted GitHub-hosted workflow computes from its reviewed,
regular (no test-endpoint) older/newer build pair, then for each independent
lane:

1. copies the verified old DMG and new ``.app.tar.gz`` into a fresh lane
   workspace;
2. runs the zero-exit Rust staging trial, which exercises the existing signed
   loopback path with transient test signing only, and requires exactly one
   fresh matching staged receipt (path, size, SHA-256, version) in that lane's
   own staging parent;
3. calls the existing GitHub-hosted native driver with that receipt for the
   actual install and, in the second lane, the exact exit-23 fault and old
   bundle recovery.

It also runs one independent manual-overlay lane: the reviewed new DMG is
copied and re-verified, then installed over the bootstrap's old bundle at the
same path. That lane is labelled ``manual-overlay``/``independent`` with
``archive_staging: false`` and ``developer_id: false``; it consumes no Rust
staging receipt and is never counted as signed-archive or Developer ID evidence.

The optional ``--window-evidence-dir`` exports only the native driver's existing,
PID-bound old/new/restore window PNGs from the two archive lanes and the
independent manual-overlay lane plus a sanitized
arch/mode/role/phase/version/pid/commit/digest manifest. It copies no package,
config, log, credential, OCR output, or desktop screenshot; a missing capture is
recorded as missing. The PNGs are for human visual inspection and are not a
language pass.

Nothing here adds signing trust, provenance, or a production key. A raw
``--staged-archive`` invocation of the native driver is host evidence only; it
is never counted as signed evidence by this CLI. The Rust synthetic catalog
rollback is reported separately from the native install/recovery evidence.

Stdout is one machine JSON document; human status and tracebacks go to stderr.
Exit status is non-zero whenever any input, receipt, or native proof is missing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import traceback
import types
from pathlib import Path

SCHEMA = 1
KIND = "alloto-macos-hosted-archive-trial"
INPUT_SCHEMA = "alloto-hosted-macos-archive-input/v1"
INPUT_SOURCE = "reviewed-regular-build-pair"
RECEIPT_KIND = "alloto-macos-signed-archive-staging/v1"
RECEIPT_SOURCE = "signed-loopback-archive-facts"
RECEIPT_SCHEMA = "alloto-macos-signed-trial/v1"
RECEIPT_FILE = "signed-archive-facts-trial.json"
LANES = (("success", "apply"), ("failure", "fail"))
OCR_VERDICTS = ("proven", "unproven")
CARGO_TEST = (
    "proxy_tests::signing_trial::"
    "signed_archive_facts_trial_stages_the_workflow_facts_for_the_installer"
)
CARGO_MANIFEST = "crates/alloto-updater/Cargo.toml"
HOSTED_PATH = Path(__file__).resolve().with_name("macos_hosted_signed_trial.py")
REPO_ROOT = Path(__file__).resolve().parents[3]
COPY_CHUNK = 1024 * 1024
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
RUN_ID = re.compile(r"[1-9]\d{0,19}")
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
WINDOW_EVIDENCE_SCHEMA = "alloto-macos-window-evidence/v1"
WINDOW_EVIDENCE_KIND = "alloto-hosted-macos-window-evidence"
WINDOW_EVIDENCE_MANIFEST = "manifest.json"
WINDOW_EVIDENCE_SHOTS = "screenshots"
WINDOW_EVIDENCE_LANES = {
    "success_old_bootstrap": "success",
    "success_new_apply": "success",
    "failure_old_bootstrap": "failure",
    "failure_restored_old": "failure",
    "manual_overlay_old_bootstrap": "manual_overlay",
    "manual_overlay_new_apply": "manual_overlay",
}
MAX_WINDOW_PNG_BYTES = 64 * 1024 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def load_hosted(path: Path = HOSTED_PATH):
    """Load the hosted native driver read-only, without writing bytecode."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"the hosted driver is missing or a symlink: {path}")
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(f"could not read the hosted driver {path}: {exc}") from exc
    module = types.ModuleType("alloto_macos_hosted_signed_trial_cli")
    module.__file__ = str(path)
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as exc:
        raise RuntimeError(f"could not load the hosted driver {path}: {exc}") from exc
    return module


HOSTED = load_hosted()
DriverError = HOSTED.DriverError
fail = HOSTED.fail
RETENTION_MODE = HOSTED.RETENTION_MODE
RETENTION_ROLES = dict(HOSTED.ROLES)
RETENTION_VALUES = HOSTED.RETENTION_VALUES
PREFERENCES_SUFFIX = HOSTED.PREFERENCES_COMPONENTS


def _mapping(value, label: str) -> dict:
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value


def _text(mapping: dict, key: str, label: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        fail(f"{label}.{key} must be a non-empty string")
    return value


def _digest(mapping: dict, key: str, label: str) -> str:
    value = _text(mapping, key, label)
    if SHA256.fullmatch(value) is None:
        fail(f"{label}.{key} must be 64 lowercase hexadecimal characters")
    return value


def _commit(mapping: dict, key: str, label: str) -> str:
    value = _text(mapping, key, label)
    if COMMIT.fullmatch(value) is None:
        fail(f"{label}.{key} must be a 40- or 64-character lowercase commit SHA")
    return value


def _version(mapping: dict, key: str, label: str) -> str:
    value = _text(mapping, key, label)
    if VERSION.fullmatch(value) is None:
        fail(f"{label}.{key} must be a stable X.Y.Z version")
    return value


def _size(mapping: dict, key: str, label: str, maximum: int) -> int:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        fail(f"{label}.{key} must be a decimal byte count")
    if value <= 0 or value > maximum:
        fail(f"{label}.{key} must be between 1 and {maximum} bytes")
    return value


def _safe_name(value: str, suffix: str, label: str) -> str:
    if (
        not value
        or len(value) > 128
        or value in {".", ".."}
        or value.startswith(".")
        or not value.endswith(suffix)
        or any(
            character not in "abcdefghijklmnopqrstuvwxyz"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
            for character in value
        )
    ):
        fail(f"{label} must be a safe {suffix} file name: {value!r}")
    return value


def _version_key(value: str) -> tuple[int, int, int]:
    return tuple(int(part) for part in value.split("."))  # type: ignore[return-value]


def load_input(path, environ) -> dict:
    """Load and validate the trusted workflow's archive-only input facts."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"the hosted archive input is missing or a symlink: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"the hosted archive input is unreadable: {exc}")
    raw = _mapping(raw, "the hosted archive input")
    if raw.get("schema") != INPUT_SCHEMA:
        fail(f"the hosted archive input schema must be {INPUT_SCHEMA!r}")
    if raw.get("source") != INPUT_SOURCE:
        fail(
            "the hosted archive input must come from the reviewed regular build "
            f"pair, not {raw.get('source')!r}"
        )

    run = _mapping(raw.get("run"), "run")
    repository = _text(run, "repository", "run")
    if repository != HOSTED.REPOSITORY:
        fail(f"run.repository must be {HOSTED.REPOSITORY!r}")
    run_id = _text(run, "id", "run")
    if RUN_ID.fullmatch(run_id) is None:
        fail(f"run.id is not a numeric run identifier: {run_id!r}")
    attempt = _text(run, "attempt", "run")
    if RUN_ID.fullmatch(attempt) is None:
        fail(f"run.attempt is not a numeric attempt count: {attempt!r}")
    markers = HOSTED.hosted_marker_proof(environ)
    if (run_id, attempt) != (markers["run_id"], markers["run_attempt"]):
        fail(
            "the hosted archive input belongs to run "
            f"{run_id}/{attempt}, not {markers['run_id']}/{markers['run_attempt']}"
        )

    old = _mapping(raw.get("old"), "old")
    new = _mapping(raw.get("new"), "new")
    old_version = _version(old, "version", "old")
    new_version = _version(new, "version", "new")
    if old_version == new_version:
        fail("the old and new versions must be distinct")
    if _version_key(old_version) >= _version_key(new_version):
        fail(f"the old version {old_version} must be older than {new_version}")
    old_commit = _commit(old, "commit", "old")
    new_commit = _commit(new, "commit", "new")
    if old_commit == new_commit:
        fail("the old and new commit SHAs must be distinct")

    dmg = _mapping(old.get("dmg"), "old.dmg")
    old_name = _safe_name(_text(dmg, "file_name", "old.dmg"), ".dmg", "old.dmg.file_name")
    old_sha = _digest(dmg, "sha256", "old.dmg")
    old_size = _size(dmg, "size", "old.dmg", HOSTED.SIGNED.MAX_STAGED_BYTES)

    archive = _mapping(new.get("archive"), "new.archive")
    new_name = _safe_name(
        _text(archive, "file_name", "new.archive"),
        ".app.tar.gz",
        "new.archive.file_name",
    )
    new_sha = _digest(archive, "sha256", "new.archive")
    new_size = _size(
        archive, "size", "new.archive", HOSTED.SIGNED.ARCHIVE.MAX_ARCHIVE_BYTES
    )
    executable = _digest(archive, "executable_sha256", "new.archive")

    new_dmg = _mapping(new.get("dmg"), "new.dmg")
    new_dmg_name = _safe_name(
        _text(new_dmg, "file_name", "new.dmg"), ".dmg", "new.dmg.file_name"
    )
    new_dmg_sha = _digest(new_dmg, "sha256", "new.dmg")
    new_dmg_size = _size(
        new_dmg, "size", "new.dmg", HOSTED.SIGNED.MAX_STAGED_BYTES
    )
    new_dmg_executable = _digest(new_dmg, "executable_sha256", "new.dmg")
    if new_dmg_executable != executable:
        fail("new.dmg.executable_sha256 must be the reviewed new app executable digest")
    artifact_arch = _text(new_dmg, "artifact_arch", "new.dmg")
    if artifact_arch not in ("aarch64", "x64"):
        fail(f"new.dmg.artifact_arch must be aarch64 or x64, got {artifact_arch!r}")
    if not new_dmg_name.endswith(f"-{artifact_arch}.dmg"):
        fail(
            f"new.dmg.file_name must carry its {artifact_arch!r} architecture: "
            f"{new_dmg_name!r}"
        )
    if new_commit[:12] not in new_dmg_name:
        fail(
            f"new.dmg.file_name must carry the reviewed commit {new_commit[:12]!r}: "
            f"{new_dmg_name!r}"
        )

    return {
        "schema": INPUT_SCHEMA,
        "source": INPUT_SOURCE,
        "run": {
            "repository": repository,
            "workflow": run.get("workflow") or None,
            "id": run_id,
            "attempt": attempt,
        },
        "old": {
            "version": old_version,
            "commit": old_commit,
            "dmg": {"file_name": old_name, "sha256": old_sha, "size": old_size},
        },
        "new": {
            "version": new_version,
            "commit": new_commit,
            "dmg": {
                "file_name": new_dmg_name,
                "sha256": new_dmg_sha,
                "size": new_dmg_size,
                "executable_sha256": new_dmg_executable,
                "artifact_arch": artifact_arch,
            },
            "archive": {
                "file_name": new_name,
                "sha256": new_sha,
                "size": new_size,
                "executable_sha256": executable,
            },
        },
    }


def require_source_file(path, expected_name: str, maximum: int, label: str) -> Path:
    raw = Path(path)
    if not raw.is_absolute():
        fail(f"{label} must be absolute: {path!r}")
    if raw.is_symlink():
        fail(f"{label} must not be a symlink: {raw}")
    source = raw.resolve()
    if not source.is_file():
        fail(f"{label} is missing or not a regular file: {source}")
    if source.name != expected_name:
        fail(f"{label} must be named {expected_name!r}, not {source.name!r}")
    if not 0 < source.stat().st_size <= maximum:
        fail(f"{label} size is out of bounds: {source.stat().st_size}")
    return source


def _private_dir(path: Path, label: str) -> Path:
    path = Path(path)
    if path.exists() or path.is_symlink():
        fail(f"{label} must be fresh: {path}")
    path.mkdir(mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        fail(f"{label} is not a directory: {path}")
    if info.st_uid != os.getuid():
        fail(f"{label} is not owned by the current user: {path}")
    os.chmod(path, 0o700)
    return path


def prepare_run(scratch_parent, environ) -> Path:
    """Prove the run root is disposable runner scratch and create it."""
    parent = Path(scratch_parent)
    if not parent.is_absolute():
        fail(f"--scratch-parent must be absolute: {scratch_parent!r}")
    if parent.is_symlink() or not parent.is_dir():
        fail(f"--scratch-parent is missing or a symlink: {parent}")
    parent = parent.resolve()
    if parent.stat().st_uid != os.getuid():
        fail(f"--scratch-parent is not owned by the current user: {parent}")
    run_root = parent / f"alloto-hosted-archive-{os.getpid()}-{time.time_ns()}"
    HOSTED.hosted_scratch_proof(run_root, environ)
    HOSTED.SIGNED.prove_local_apfs_volume(parent)
    return _private_dir(run_root, "run root")


def copy_verified(source: Path, destination: Path, *, sha256: str, size: int,
                  maximum: int, label: str) -> Path:
    """Copy one input with a streaming digest and reject any mismatch."""
    if not 0 < size <= maximum:
        fail(f"{label} size is out of bounds: {size}")
    try:
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        fail(f"{label} could not be opened without following symlinks: {exc}")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            fail(f"{label} is not a regular file: {source}")
        if info.st_size != size:
            fail(f"{label} size {info.st_size} != trusted size {size}")
        target = os.open(
            destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        digest = hashlib.sha256()
        try:
            with os.fdopen(descriptor, "rb", closefd=False) as reader, \
                    os.fdopen(target, "wb") as writer:
                target = -1
                while chunk := reader.read(COPY_CHUNK):
                    digest.update(chunk)
                    writer.write(chunk)
                writer.flush()
                os.fsync(writer.fileno())
        finally:
            if target >= 0:
                os.close(target)
    finally:
        os.close(descriptor)
    if digest.hexdigest() != sha256:
        destination.unlink(missing_ok=True)
        fail(f"{label} sha256 does not match the trusted input facts")
    os.chmod(destination, 0o600)
    return destination


def _window_png_relative(value) -> str:
    """Return one fixed ``screenshots/<safe>.png`` relative path or fail."""
    if not isinstance(value, str):
        fail("the retention screenshot file must be a relative PNG path")
    prefix = f"{WINDOW_EVIDENCE_SHOTS}/"
    if not value.startswith(prefix):
        fail(f"the retention screenshot file must start with {prefix!r}: {value!r}")
    _safe_name(value[len(prefix):], ".png", "retention screenshot file name")
    return value


def _copy_window_png(source: Path, destination: Path, *, sha256: str,
                     size: int, label: str) -> Path:
    """Copy one already PID-bound window PNG without following symlinks."""
    try:
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        fail(f"{label} could not be opened without following symlinks: {exc}")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            fail(f"{label} is not a regular file: {source}")
        if info.st_size != size:
            fail(f"{label} size {info.st_size} != the recorded size {size}")
        header = os.read(descriptor, len(PNG_SIGNATURE))
        if header != PNG_SIGNATURE:
            fail(f"{label} is not a PNG image: {source}")
        os.lseek(descriptor, 0, os.SEEK_SET)
        target = os.open(
            destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        digest = hashlib.sha256()
        try:
            with os.fdopen(descriptor, "rb", closefd=False) as reader, \
                    os.fdopen(target, "wb") as writer:
                target = -1
                while chunk := reader.read(COPY_CHUNK):
                    digest.update(chunk)
                    writer.write(chunk)
                writer.flush()
                os.fsync(writer.fileno())
        finally:
            if target >= 0:
                os.close(target)
    finally:
        os.close(descriptor)
    if digest.hexdigest() != sha256:
        destination.unlink(missing_ok=True)
        fail(f"{label} sha256 does not match the retention witness")
    os.chmod(destination, 0o600)
    return destination


def _write_json_exclusive(path: Path, document: dict) -> None:
    payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    os.chmod(path, 0o600)


def export_window_evidence(destination, *, run_root, lanes: dict, windows: dict,
                           facts: dict, host: dict, evidence_mode: str,
                           environ) -> dict:
    """Export only the six existing lane window PNGs plus a manifest.

    The PNGs are the native driver's own PID-bound ``screencapture`` output from
    the seeded old/new/restore phases of the two archive lanes and the
    independent manual-overlay lane. Nothing else from the lane (packages,
    logs, configs, credentials, or desktop captures) is copied. A missing
    capture is recorded as missing, never invented, and the manifest explicitly
    keeps language verification a human judgement.
    """
    destination = Path(destination)
    if not destination.is_absolute():
        fail(f"--window-evidence-dir must be absolute: {destination}")
    HOSTED.hosted_scratch_proof(destination, environ)
    output = _private_dir(destination, "window evidence directory")
    shots = _private_dir(output / WINDOW_EVIDENCE_SHOTS, "window evidence screenshots")

    windows = _mapping(windows, "the aggregate retention windows")
    if set(windows) != set(WINDOW_EVIDENCE_LANES):
        fail(
            "the window evidence needs exactly the six archive/manual-overlay "
            f"retention windows, got {sorted(windows)}"
        )
    run_root_resolved = Path(run_root).resolve()
    exported = {}
    for key, lane_name in WINDOW_EVIDENCE_LANES.items():
        window = _mapping(windows[key], f"the {key} retention window")
        if window.get("mode") != RETENTION_MODE:
            fail(
                f"the {key} retention window mode must be {RETENTION_MODE!r}, "
                f"got {window.get('mode')!r}"
            )
        screenshot = _mapping(
            window.get("screenshot"), f"the {key} retention screenshot"
        )
        record = {
            "lane": lane_name,
            "mode": window["mode"],
            "phase": window.get("phase"),
            "role": window.get("role"),
            "version": window.get("version"),
            "pid": window.get("pid"),
            "pid_bound": True,
        }
        if screenshot.get("sha256") is None:
            record.update(
                status="missing",
                reason="the native driver captured no PID-bound window screenshot",
            )
            exported[key] = record
            continue
        expected = _digest(screenshot, "sha256", f"the {key} screenshot")
        relative = _window_png_relative(screenshot.get("file"))
        size = screenshot.get("bytes")
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or not 0 < size <= MAX_WINDOW_PNG_BYTES
        ):
            fail(f"the {key} screenshot has no usable byte count")
        lane = _mapping(lanes.get(lane_name), f"the {lane_name} lane")
        lane_workspace = Path(_text(lane, "workspace", f"the {lane_name} lane"))
        if lane_workspace.is_symlink() or not lane_workspace.is_dir():
            fail(f"the {lane_name} lane workspace is missing: {lane_workspace}")
        lane_workspace = lane_workspace.resolve()
        if run_root_resolved not in lane_workspace.parents:
            fail(f"the {lane_name} lane workspace escapes this run root")
        source = lane_workspace / "scratch" / relative
        if source.is_symlink() or not source.is_file():
            fail(f"the {key} PID-bound window screenshot is missing: {source}")
        source = source.resolve()
        if lane_workspace not in source.parents:
            fail(f"the {key} window screenshot escapes its lane workspace")
        if source.stat().st_size != size:
            fail(f"the {key} window screenshot size differs from its witness")
        name = f"{key}.png"
        _copy_window_png(source, shots / name, sha256=expected, size=size,
                         label=f"the {key} window screenshot")
        record.update(
            status="exported",
            file=f"{WINDOW_EVIDENCE_SHOTS}/{name}",
            sha256=expected,
            bytes=size,
            dimensions=screenshot.get("dimensions"),
        )
        exported[key] = record

    manifest = {
        "schema": WINDOW_EVIDENCE_SCHEMA,
        "kind": WINDOW_EVIDENCE_KIND,
        "source": "existing-pid-bound-window-capture",
        "arch": host["native_arch"],
        "runner_arch": host["runner_arch"],
        "mode": evidence_mode,
        "retention_mode": RETENTION_MODE,
        "commit": facts["new"]["commit"],
        "digest_algorithm": "sha256",
        "run": {
            "repository": host["repository"],
            "workflow": host.get("workflow"),
            "id": host["run_id"],
            "attempt": host["run_attempt"],
            "job": host["job"],
        },
        "windows": exported,
        "language_verified": False,
        "human_visual_review_required": True,
        "note": (
            "These are the existing PID-bound synthetic Alloto window captures "
            "for the Intel old/new/restore phases, including the independent "
            "manual-overlay old/new pair. Their presence is not a language pass; "
            "a human must inspect the windows."
        ),
    }
    _write_json_exclusive(output / WINDOW_EVIDENCE_MANIFEST, manifest)
    return manifest


def rust_staging_command(archive: Path, facts: dict, staging_parent: Path,
                         environ) -> tuple[list[str], dict]:
    """Return the exact zero-exit Rust staging invocation and environment."""
    command = [
        "cargo", "test", "--locked",
        "--manifest-path", str(REPO_ROOT / CARGO_MANIFEST),
        "--lib", "--", "--ignored", "--nocapture", "--exact", CARGO_TEST,
    ]
    environment = dict(environ)
    environment.update({
        "ALLOTO_MACOS_SIGNED_ARCHIVE_FACTS_TRIAL": "1",
        "ALLOTO_SIGNED_ARCHIVE_FACTS_PATH": str(archive),
        "ALLOTO_SIGNED_ARCHIVE_FACTS_SHA256": facts["new"]["archive"]["sha256"],
        "ALLOTO_SIGNED_ARCHIVE_FACTS_SIZE": str(facts["new"]["archive"]["size"]),
        "ALLOTO_SIGNED_ARCHIVE_FACTS_WORKSPACE": str(staging_parent),
        "ALLOTO_SIGNED_ARCHIVE_FACTS_VERSION": facts["new"]["version"],
        "ALLOTO_SIGNED_ARCHIVE_FACTS_INSTALLED_VERSION": facts["old"]["version"],
    })
    return command, environment


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(COPY_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def read_staged_receipt(staging_parent: Path, facts: dict) -> dict:
    """Require exactly one fresh matching staged receipt in this lane."""
    staging_parent = Path(staging_parent).resolve()
    entries = sorted(staging_parent.iterdir())
    if len(entries) != 1:
        fail(
            f"the Rust staging must leave exactly one fresh workspace, "
            f"found {len(entries)} in {staging_parent}"
        )
    child = entries[0]
    if child.is_symlink() or not child.is_dir():
        fail(f"the staged receipt workspace is not a plain directory: {child}")
    child = child.resolve()
    if child.parent != staging_parent:
        fail(f"the staged receipt workspace escapes {staging_parent}: {child}")
    receipt_path = child / RECEIPT_FILE
    if receipt_path.is_symlink() or not receipt_path.is_file():
        fail(f"the staged receipt is missing or a symlink: {receipt_path}")
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"the staged receipt is unreadable: {exc}")
    receipt = _mapping(receipt, "staged receipt")

    expected = facts["new"]["archive"]
    checks = {
        "schema": RECEIPT_SCHEMA,
        "kind": RECEIPT_KIND,
        "status": "ready",
        "source": RECEIPT_SOURCE,
        "artifact_kind": "app.tar.gz",
        "archive": expected["file_name"],
        "file_name": expected["file_name"],
        "version": facts["new"]["version"],
        "expected_version": facts["new"]["version"],
        "installed_version": facts["old"]["version"],
        "staged_sha256": expected["sha256"],
        "staged_size": expected["size"],
        "source_sha256": expected["sha256"],
        "source_size": expected["size"],
        "workspace": str(child),
        "workspace_parent": str(staging_parent),
        "trial_exit_required": 0,
        "payload_reverified": True,
        "production_key_absent": True,
        "user_data_written": False,
        "catalog_pending_rollback_is_synthetic": True,
    }
    for key, value in checks.items():
        if receipt.get(key) != value:
            fail(
                f"the staged receipt {key} must be {value!r}, "
                f"got {receipt.get(key)!r}"
            )
    staged = Path(str(receipt.get("staged_archive", "")))
    if not staged.is_absolute() or staged.is_symlink():
        fail(f"the staged archive must be an absolute non-symlink path: {staged}")
    staged = staged.resolve()
    if child not in staged.parents:
        fail(f"the staged archive escapes its fresh workspace: {staged}")
    if not staged.is_file():
        fail(f"the staged archive is missing: {staged}")
    if staged.stat().st_size != expected["size"]:
        fail(f"the staged archive size differs from the receipt: {staged}")
    if _sha256_file(staged) != expected["sha256"]:
        fail(f"the staged archive sha256 differs from the receipt: {staged}")
    trial_root = Path(str(receipt.get("trial_root", ""))).resolve()
    if trial_root != child and child not in trial_root.parents:
        fail(f"the receipt trial root escapes its fresh workspace: {trial_root}")
    return {
        "workspace": str(child),
        "receipt": str(receipt_path),
        "archive": str(staged),
        "sha256": expected["sha256"],
        "size": expected["size"],
        "version": facts["new"]["version"],
        "synthetic_catalog_rollback": True,
    }


def _forward(text: str) -> None:
    if text:
        sys.stderr.write(text if text.endswith("\n") else text + "\n")
        sys.stderr.flush()


def stage_with_rust(lane: Path, facts: dict, staging_parent: Path, environ) -> dict:
    """Run the zero-exit Rust staging trial, then require its fresh receipt."""
    staging_parent = Path(staging_parent)
    if list(staging_parent.iterdir()):
        fail(f"the lane staging parent must start empty: {staging_parent}")
    archive = lane / facts["new"]["archive"]["file_name"]
    command, environment = rust_staging_command(
        archive, facts, staging_parent, environ
    )
    try:
        completed = subprocess.run(
            command, cwd=str(REPO_ROOT), env=environment,
            capture_output=True, text=True, timeout=1800, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"the Rust staging could not complete: {exc}")
    if completed.stderr:
        _forward(completed.stderr)
    if completed.returncode != 0:
        fail(
            "the Rust staging must exit zero, got "
            f"{completed.returncode}: {completed.stdout[-1000:]}"
        )
    return read_staged_receipt(staging_parent, facts)


def run_native_phase(*, phase: str, workspace: Path, artifact_kind: str,
                     path: Path, sha256: str, size: int, version: str,
                     executable_sha256: str | None = None) -> dict:
    """Run one existing hosted native-driver phase and parse its JSON."""
    flag = "--staged-dmg" if artifact_kind == "dmg" else "--staged-archive"
    command = [
        sys.executable, "-B", str(HOSTED_PATH),
        "--phase", phase,
        flag, str(path),
        "--staged-sha256", sha256,
        "--staged-size", str(size),
        "--workspace", str(workspace),
        "--expected-version", version,
        "--retention-seed",
    ]
    if executable_sha256 is not None:
        command.extend(["--expected-executable-sha256", executable_sha256])
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=1800, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"the native {phase} phase could not complete: {exc}")
    if completed.stderr:
        _forward(completed.stderr)
    if completed.returncode != 0:
        fail(
            f"the native {phase} phase failed with exit "
            f"{completed.returncode}: {completed.stdout[-1000:]}"
        )
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        fail(f"the native {phase} phase did not print one JSON document: {exc}")
    return _mapping(result, f"the native {phase} result")


def _require_native(result: dict, *, phase: str, workspace: Path, kind: str,
                    path: Path, sha256: str, size: int, version: str,
                    executable: str | None, facts: dict,
                    artifact_arch: str | None = None) -> dict:
    expected_status = "restored" if phase == "fail" else "ready"
    checks = {
        "schema": HOSTED.SIGNED.SCHEMA,
        "kind": HOSTED.KIND,
        "phase": phase,
        "status": expected_status,
        "artifact_kind": kind,
        "verified_version": facts["old"]["version"] if phase == "fail" else version,
        "staged": {
            "kind": kind, "path": str(path), "sha256": sha256, "size": size,
        },
    }
    for key, value in checks.items():
        if result.get(key) != value:
            fail(
                f"the native {phase} {key} must be {value!r}, "
                f"got {result.get(key)!r}"
            )
    host = _mapping(result.get("host"), f"the native {phase} host")
    if (
        host.get("kind") != "github-hosted"
        or host.get("run_id") != facts["run"]["id"]
        or host.get("run_attempt") != facts["run"]["attempt"]
    ):
        fail(f"the native {phase} did not run on this hosted attempt")
    if artifact_arch is not None and host.get("artifact_arch") != artifact_arch:
        fail(
            f"the native {phase} artifact architecture is "
            f"{host.get('artifact_arch')!r}, expected {artifact_arch!r}"
        )
    if phase == "apply":
        if result.get("executable_sha256") != executable:
            fail("the installed executable digest differs from the input facts")
    elif phase == "fail":
        if result.get("attempted_version") != version:
            fail("the failed new version differs from the input facts")
        failure = _mapping(
            result.get("controlled_failure"), "the native fail controlled failure"
        )
        if (
            failure.get("exit_code") != 23
            or failure.get("window_after_failure") != "absent"
        ):
            fail("the native fail lane did not prove the exact exit-23 fault")
        installation = _mapping(
            result.get("installation"), "the native fail installation"
        )
        installed = _mapping(
            installation.get("installed_app"), "the native fail installed app"
        )
        if installed.get("executable_sha256") != executable:
            fail("the failed new executable digest differs from the input facts")
        restore = _mapping(result.get("restore"), "the native fail restore")
        restored = _mapping(restore.get("restored"), "the native fail restored app")
        if restored.get("version") != facts["old"]["version"]:
            fail("the restored old version differs from the input facts")
    return result


def _require_retention(result: dict, *, phase: str, facts: dict,
                       workspace: Path | None = None) -> dict:
    """Require the no-click seeded-preferences witness for this native phase."""
    retention = _mapping(result.get("retention"), f"the native {phase} retention")
    role = RETENTION_ROLES[phase]
    expected_version = facts["old"]["version"] if phase in ("bootstrap", "fail") \
        else facts["new"]["version"]
    seeded_here = phase == "bootstrap"
    checks = {
        "schema": 1,
        "mode": RETENTION_MODE,
        "enabled": True,
        "phase": phase,
        "role": role,
        "lifecycle": "seeded" if seeded_here else "preserved",
        "root_absent_before": seeded_here,
    }
    for key, value in checks.items():
        if retention.get(key) != value:
            fail(
                f"the native {phase} retention {key} must be {value!r}, "
                f"got {retention.get(key)!r}"
            )
    if retention.get("status") not in OCR_VERDICTS:
        fail(
            f"the native {phase} retention status must be one of {OCR_VERDICTS}, "
            f"got {retention.get('status')!r}"
        )
    home = _text(retention, "account_home", f"the native {phase} retention")
    if not Path(home).is_absolute():
        fail(f"the native {phase} retention account home is not absolute: {home!r}")
    volume = _mapping(retention.get("volume"), f"the native {phase} retention volume")
    if volume.get("filesystem") != "apfs" or not isinstance(
        volume.get("apfs_container"), str
    ):
        fail(f"the native {phase} retention did not prove the account APFS volume")

    ownership = _mapping(
        retention.get("ownership"), f"the native {phase} retention ownership"
    )
    account = _mapping(ownership.get("account"), f"the native {phase} retention account")
    if Path(str(account.get("home", ""))).resolve() != Path(home).resolve():
        fail(f"the native {phase} retention ownership binds a different account home")
    if (
        isinstance(account.get("uid"), bool)
        or not isinstance(account.get("uid"), int)
    ):
        fail(f"the native {phase} retention ownership has no numeric account uid")
    for key in ("root", "desktop", "file_identity"):
        identity = _mapping(
            ownership.get(key), f"the native {phase} retention {key} identity"
        )
        for field in ("device", "inode"):
            value = identity.get(field)
            if isinstance(value, bool) or not isinstance(value, int):
                fail(
                    f"the native {phase} retention {key}.{field} must be an integer"
                )
    lane_workspace = _text(
        ownership, "workspace", f"the native {phase} retention ownership"
    )
    checkpoint = _text(
        ownership, "checkpoint", f"the native {phase} retention ownership"
    )
    if workspace is not None and lane_workspace != str(workspace):
        fail(f"the native {phase} retention checkpoint belongs to another lane")
    if not Path(lane_workspace).is_absolute() or checkpoint != str(
        HOSTED.retention_checkpoint_path(lane_workspace)
    ):
        fail(f"the native {phase} retention checkpoint is not at its known lane path")
    if retention.get("checkpoint") != checkpoint:
        fail(f"the native {phase} retention checkpoint witness disagrees")

    seed = _mapping(retention.get("seed"), f"the native {phase} retention seed")
    path = _text(seed, "path", f"the native {phase} retention seed")
    if Path(path) != Path(home).joinpath(*PREFERENCES_SUFFIX):
        fail(f"the native {phase} retention seed is not the approved account path: {path!r}")
    _digest(seed, "sha256", f"the native {phase} retention seed")
    if seed.get("file_mode") != "0600":
        fail(f"the native {phase} retention seed mode is not 0600")
    if isinstance(seed.get("uid"), bool) or not isinstance(seed.get("uid"), int):
        fail(f"the native {phase} retention seed has no numeric owner")
    if seed.get("values") != RETENTION_VALUES:
        fail(f"the native {phase} retention seed values are not the pinned v1 record")
    if not isinstance(seed.get("bytes"), int) or seed["bytes"] <= 0:
        fail(f"the native {phase} retention seed has no byte count")

    locale = _mapping(retention.get("locale"), f"the native {phase} retention locale")
    if (
        locale.get("LANG") != "en_US.UTF-8"
        or locale.get("LC_ALL") != "en_US.UTF-8"
        or locale.get("LC_MESSAGES") is not None
        or locale.get("system_language") != "english"
        or locale.get("selected_language") != "chinese"
    ):
        fail(f"the native {phase} retention locale is not English with a Chinese selection")

    window = _mapping(retention.get("window"), f"the native {phase} retention window")
    if (
        window.get("role") != role
        or window.get("phase") != phase
        or window.get("version") != expected_version
    ):
        fail(f"the native {phase} retention window does not match this phase")
    pid_proof = _mapping(result.get("pid_proof"), f"the native {phase} pid proof")
    if window.get("pid") != pid_proof.get("pid"):
        fail(f"the native {phase} retention window is not the proven PID")
    if window.get("environment_mode") != "native":
        fail(f"the native {phase} retention launch is not the native-account mode")
    environment = _mapping(
        window.get("environment_witness"),
        f"the native {phase} retention environment witness",
    )
    if environment.get("HOME") not in (None, home):
        fail(f"the native {phase} retention HOME is not the account home: "
             f"{environment.get('HOME')!r}")
    if environment.get("CFFIXED_USER_HOME") not in (None, home):
        fail(f"the native {phase} retention redirected CFFIXED_USER_HOME: "
             f"{environment.get('CFFIXED_USER_HOME')!r}")
    ocr = _mapping(window.get("ocr"), f"the native {phase} retention OCR")
    verdict = ocr.get("verdict")
    if verdict not in OCR_VERDICTS:
        fail(f"the native {phase} retention OCR verdict is {verdict!r}")
    if verdict == "proven":
        if not ocr.get("chinese") or ocr.get("english"):
            fail(f"the native {phase} retention OCR is not a pure Chinese witness")
    screenshot = _mapping(window.get("screenshot"), f"the native {phase} retention screenshot")
    if verdict == "proven":
        if screenshot.get("ok") is not True:
            fail(f"the native {phase} retention claims OCR without a screenshot")
        _digest(screenshot, "sha256", f"the native {phase} retention screenshot")
        if not isinstance(screenshot.get("dimensions"), str):
            fail(f"the native {phase} retention screenshot has no dimensions")
    if screenshot.get("ok") is True:
        _window_png_relative(screenshot.get("file"))
        size = screenshot.get("bytes")
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or not 0 < size <= MAX_WINDOW_PNG_BYTES
        ):
            fail(f"the native {phase} retention screenshot has no usable byte count")

    file_record = _mapping(retention.get("file"), f"the native {phase} retention file")
    digest = _digest(file_record, "sha256", f"the native {phase} retention file")
    if (
        file_record.get("unchanged") is not True
        or digest != seed["sha256"]
        or file_record.get("mode") != "0600"
    ):
        fail(f"the native {phase} retention file is not byte-identical to the seed")
    cleanup = _mapping(retention.get("cleanup"), f"the native {phase} retention cleanup")
    if seeded_here:
        if (
            cleanup.get("performed") is not False
            or cleanup.get("retained_for_next_phase") is not True
            or cleanup.get("paths_absent_after") is not False
        ):
            fail(f"the native {phase} retention seed was not retained for the next phase")
    else:
        if (
            cleanup.get("performed") is not True
            or cleanup.get("paths_absent_after") is not True
        ):
            fail(f"the native {phase} retention seed was not removed from the account home")

    return {
        "mode": retention["mode"],
        "phase": retention["phase"],
        "role": role,
        "status": retention["status"],
        "version": window["version"],
        "pid": window["pid"],
        "state": "seeded-chinese-v1",
        "lifecycle": retention["lifecycle"],
        "root_absent_before": seeded_here,
        "seed_sha256": seed["sha256"],
        "seed_bytes": seed["bytes"],
        "seed_path": path,
        "account_home": home,
        "checkpoint": checkpoint,
        "ownership": {
            "account": account,
            "root": ownership["root"],
            "desktop": ownership["desktop"],
            "file_identity": ownership["file_identity"],
            "created": ownership.get("created") or [],
            "workspace": lane_workspace,
            "checkpoint": checkpoint,
        },
        "environment_mode": window["environment_mode"],
        "home_env": environment.get("HOME"),
        "file_sha256": digest,
        "file_unchanged": True,
        "screenshot": {
            "file": screenshot.get("file") if screenshot.get("ok") is True else None,
            "sha256": screenshot.get("sha256") if screenshot.get("ok") is True else None,
            "bytes": screenshot.get("bytes") if screenshot.get("ok") is True else None,
            "dimensions": screenshot.get("dimensions") if screenshot.get("ok") is True else None,
        },
        "ocr": {
            "verdict": verdict,
            "reason": ocr.get("reason"),
            "chinese": ocr.get("chinese") or [],
            "english": ocr.get("english") or [],
            "observed": len(ocr.get("observed") or []),
        },
        "retained_for_next_phase": seeded_here,
        "cleanup_absent": (not seeded_here) and cleanup["paths_absent_after"] is True,
    }


def _compact_native(result: dict, phase: str) -> dict:
    record = {
        "phase": result["phase"],
        "status": result["status"],
        "artifact_kind": result["artifact_kind"],
        "verified_version": result["verified_version"],
        "executable_sha256": result["executable_sha256"],
        "installed_path": result["installed_path"],
        "staged": result["staged"],
        "host": {
            "run_id": result["host"]["run_id"],
            "run_attempt": result["host"]["run_attempt"],
            "job": result["host"].get("job"),
        },
    }
    if phase == "fail":
        record["attempted_version"] = result["attempted_version"]
        record["controlled_failure"] = {
            "exit_code": result["controlled_failure"]["exit_code"],
            "window_after_failure": result["controlled_failure"]["window_after_failure"],
        }
        record["restored"] = result["restore"]["restored"]
    return record


def _recover_bootstrap_seed(lane: Path, home: Path) -> None:
    """Recover from the pre-launch checkpoint, never from subprocess stdout."""
    try:
        seed = HOSTED.load_native_preferences(home, lane)
        record = HOSTED.cleanup_native_preferences(
            home, seed["sha256"], ownership=seed,
        )
    except Exception as exc:
        print(
            f"hosted archive trial: refused to recover the bootstrap seed: {exc}",
            file=sys.stderr,
        )
        return
    print(
        "hosted archive trial: recovered the bootstrap seed "
        f"(absent_after={record.get('paths_absent_after')})",
        file=sys.stderr,
    )


def run_lane(name: str, phase: str, run_root: Path, facts: dict,
             old_source: Path, archive_source: Path, environ) -> dict:
    """Stage, then install or fault/restore, in one fresh independent workspace."""
    lane = run_root / f"lane-{name}"
    HOSTED.hosted_scratch_proof(lane, environ)
    lane = _private_dir(lane, f"{name} lane workspace")
    print(f"hosted archive trial: {name} lane {lane}", file=sys.stderr, flush=True)

    old = facts["old"]
    new = facts["new"]
    old_copy = copy_verified(
        old_source, lane / old["dmg"]["file_name"],
        sha256=old["dmg"]["sha256"], size=old["dmg"]["size"],
        maximum=HOSTED.SIGNED.MAX_STAGED_BYTES, label="old DMG",
    )
    copy_verified(
        archive_source, lane / new["archive"]["file_name"],
        sha256=new["archive"]["sha256"], size=new["archive"]["size"],
        maximum=HOSTED.SIGNED.ARCHIVE.MAX_ARCHIVE_BYTES, label="new archive",
    )
    staging_parent = _private_dir(lane / "staging", f"{name} staging parent")
    receipt = stage_with_rust(lane, facts, staging_parent, environ)
    print(
        f"hosted archive trial: {name} staged receipt {receipt['receipt']}",
        file=sys.stderr, flush=True,
    )

    home = HOSTED.resolve_account_home()
    try:
        bootstrap = run_native_phase(
            phase="bootstrap", workspace=lane, artifact_kind="dmg",
            path=old_copy, sha256=old["dmg"]["sha256"], size=old["dmg"]["size"],
            version=old["version"],
        )
        _require_native(
            bootstrap, phase="bootstrap", workspace=lane, kind="dmg",
            path=old_copy, sha256=old["dmg"]["sha256"], size=old["dmg"]["size"],
            version=old["version"], executable=None, facts=facts,
        )
        bootstrap_retention = _require_retention(
            bootstrap, phase="bootstrap", facts=facts, workspace=lane
        )
        staged = run_native_phase(
            phase=phase, workspace=lane, artifact_kind="archive",
            path=Path(receipt["archive"]), sha256=receipt["sha256"],
            size=receipt["size"], version=new["version"],
            executable_sha256=new["archive"]["executable_sha256"],
        )
        _require_native(
            staged, phase=phase, workspace=lane, kind="archive",
            path=Path(receipt["archive"]), sha256=receipt["sha256"],
            size=receipt["size"], version=new["version"],
            executable=new["archive"]["executable_sha256"], facts=facts,
        )
        staged_retention = _require_retention(
            staged, phase=phase, facts=facts, workspace=lane
        )
        bootstrap_record = _compact_native(bootstrap, "bootstrap")
        staged_record = _compact_native(staged, phase)
    except Exception:
        _recover_bootstrap_seed(lane, home)
        raise
    bootstrap_record["retention"] = bootstrap_retention
    staged_record["retention"] = staged_retention
    return {
        "workspace": str(lane),
        "staging": receipt,
        "bootstrap": bootstrap_record,
        phase: staged_record,
        "retention": {
            bootstrap_retention["role"]: bootstrap_retention,
            staged_retention["role"]: staged_retention,
        },
    }


def run_overlay_lane(run_root: Path, facts: dict, old_source: Path,
                     new_dmg_source: Path, environ) -> dict:
    """Install the reviewed new DMG over the old bundle at the same path.

    This is its own independent lane. It never uses the Rust archive staging
    receipt, and it is not a Developer ID or signed-archive claim: the reviewed
    new DMG bytes are copied and re-verified, installed by the ordinary native
    driver, and witnessed by the same seeded-language/read-back record.
    """
    lane = run_root / "lane-manual-overlay"
    HOSTED.hosted_scratch_proof(lane, environ)
    lane = _private_dir(lane, "manual overlay lane workspace")
    print(f"hosted archive trial: manual overlay lane {lane}",
          file=sys.stderr, flush=True)

    old = facts["old"]
    new = facts["new"]
    old_copy = copy_verified(
        old_source, lane / old["dmg"]["file_name"],
        sha256=old["dmg"]["sha256"], size=old["dmg"]["size"],
        maximum=HOSTED.SIGNED.MAX_STAGED_BYTES, label="old DMG",
    )
    new_copy = copy_verified(
        new_dmg_source, lane / new["dmg"]["file_name"],
        sha256=new["dmg"]["sha256"], size=new["dmg"]["size"],
        maximum=HOSTED.SIGNED.MAX_STAGED_BYTES, label="reviewed new DMG",
    )

    home = HOSTED.resolve_account_home()
    try:
        bootstrap = run_native_phase(
            phase="bootstrap", workspace=lane, artifact_kind="dmg",
            path=old_copy, sha256=old["dmg"]["sha256"], size=old["dmg"]["size"],
            version=old["version"],
        )
        _require_native(
            bootstrap, phase="bootstrap", workspace=lane, kind="dmg",
            path=old_copy, sha256=old["dmg"]["sha256"], size=old["dmg"]["size"],
            version=old["version"], executable=None, facts=facts,
        )
        bootstrap_retention = _require_retention(
            bootstrap, phase="bootstrap", facts=facts, workspace=lane
        )
        overlay = run_native_phase(
            phase="apply", workspace=lane, artifact_kind="dmg",
            path=new_copy, sha256=new["dmg"]["sha256"], size=new["dmg"]["size"],
            version=new["version"],
            executable_sha256=new["dmg"]["executable_sha256"],
        )
        _require_native(
            overlay, phase="apply", workspace=lane, kind="dmg",
            path=new_copy, sha256=new["dmg"]["sha256"], size=new["dmg"]["size"],
            version=new["version"], executable=new["dmg"]["executable_sha256"],
            facts=facts, artifact_arch=new["dmg"]["artifact_arch"],
        )
        overlay_retention = _require_retention(
            overlay, phase="apply", facts=facts, workspace=lane
        )
        same_path = Path(bootstrap["installed_path"]) == Path(overlay["installed_path"])
        if not same_path:
            fail("the reviewed new DMG did not install at the bootstrap's install path")
        if overlay["artifact_kind"] != "dmg":
            fail("the manual overlay lane did not install a DMG artifact")
        bootstrap_record = _compact_native(bootstrap, "bootstrap")
        overlay_record = _compact_native(overlay, "apply")
    except Exception:
        _recover_bootstrap_seed(lane, home)
        raise
    bootstrap_record["retention"] = bootstrap_retention
    overlay_record["retention"] = overlay_retention
    return {
        "workspace": str(lane),
        "lane": "manual-overlay",
        "independent": True,
        "archive_staging": False,
        "developer_id": False,
        "signed_evidence": False,
        "same_path": same_path,
        "bootstrap": bootstrap_record,
        "apply": overlay_record,
        "retention": {
            bootstrap_retention["role"]: bootstrap_retention,
            overlay_retention["role"]: overlay_retention,
        },
    }


def _aggregate_windows(lanes: dict, lane_names, pairs) -> dict:
    windows: dict[str, dict] = {}
    for lane_name in lane_names:
        records = _mapping(lanes[lane_name].get("retention"),
                           f"the {lane_name} lane retention")
        for record in records.values():
            key = f"{lane_name}_{record['role'].replace('-', '_')}"
            if key in windows:
                fail(f"the {lane_name} lane duplicated the retention role {key}")
            windows[key] = record
    expected = {key for pair in pairs for key in pair}
    if set(windows) != expected:
        fail(f"the retention witnesses are incomplete: {sorted(windows)}")
    seeds = {record["seed_sha256"] for record in windows.values()}
    files = {record["file_sha256"] for record in windows.values()}
    if len(seeds) != 1:
        fail("the independently seeded lanes did not use the same v1 record")
    if len(files) != 1 or files != seeds:
        fail("a seeded preferences file was not byte-identical across the phases")
    for bootstrap_key, final_key in pairs:
        bootstrap = windows[bootstrap_key]
        final = windows[final_key]
        if (
            bootstrap["lifecycle"] != "seeded"
            or bootstrap["retained_for_next_phase"] is not True
            or final["lifecycle"] != "preserved"
            or final["cleanup_absent"] is not True
        ):
            fail(
                f"the {bootstrap_key} seed was not preserved into the "
                f"{final_key} phase and cleaned only at the end"
            )
        if (
            bootstrap["seed_sha256"] != final["seed_sha256"]
            or bootstrap["file_sha256"] != final["file_sha256"]
        ):
            fail(f"the {bootstrap_key} record changed in the {final_key} phase")
    proven = all(record["ocr"]["verdict"] == "proven" for record in windows.values())
    return {
        "schema": 1,
        "mode": RETENTION_MODE,
        "status": "proven" if proven else "unproven",
        "seed_sha256": next(iter(seeds)),
        "seed_equal_across_phases": True,
        "preserved_across_upgrade": True,
        "lanes_independent": True,
        "file_sha_unchanged": True,
        "windows": windows,
    }


def aggregate_retention(lanes: dict) -> dict:
    """Combine the four independent archive-lane retention witnesses."""
    return _aggregate_windows(
        lanes,
        ("success", "failure"),
        (
            ("success_old_bootstrap", "success_new_apply"),
            ("failure_old_bootstrap", "failure_restored_old"),
        ),
    )


def aggregate_overlay_retention(lanes: dict) -> dict:
    """Combine the manual-overlay lane's own old/new retention witnesses."""
    return _aggregate_windows(
        lanes,
        ("manual_overlay",),
        (("manual_overlay_old_bootstrap", "manual_overlay_new_apply"),),
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True,
                        help="archive-only facts from the trusted workflow")
    parser.add_argument("--old-dmg", required=True,
                        help="reviewed old DMG for the bootstrap lane")
    parser.add_argument("--archive", required=True,
                        help="reviewed new .app.tar.gz update archive")
    parser.add_argument("--new-dmg", required=True,
                        help="reviewed new DMG for the independent manual overlay lane")
    parser.add_argument("--scratch-parent", default=None,
                        help="RUNNER_TEMP descendant that holds fresh lanes")
    parser.add_argument(
        "--window-evidence-dir", default=None,
        help=(
            "fresh RUNNER_TEMP descendant for exactly the six PID-bound "
            "old/new/restore window PNGs (archive plus manual overlay) and their "
            "sanitized manifest"
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    environ = os.environ
    try:
        facts = load_input(args.input, environ)
        host = HOSTED.hosted_marker_proof(environ)
        old = facts["old"]["dmg"]
        new = facts["new"]["archive"]
        new_dmg = facts["new"]["dmg"]
        old_source = require_source_file(
            args.old_dmg, old["file_name"],
            HOSTED.SIGNED.MAX_STAGED_BYTES, "the old DMG",
        )
        archive_source = require_source_file(
            args.archive, new["file_name"],
            HOSTED.SIGNED.ARCHIVE.MAX_ARCHIVE_BYTES, "the new archive",
        )
        new_dmg_source = require_source_file(
            args.new_dmg, new_dmg["file_name"],
            HOSTED.SIGNED.MAX_STAGED_BYTES, "the reviewed new DMG",
        )
        scratch_parent = args.scratch_parent
        if scratch_parent is None:
            scratch_parent = environ.get("RUNNER_TEMP")
            if not scratch_parent:
                fail("--scratch-parent is required when RUNNER_TEMP is unset")
        run_root = prepare_run(scratch_parent, environ)
        lanes = {}
        for name, phase in LANES:
            lanes[name] = run_lane(
                name, phase, run_root, facts, old_source, archive_source, environ
            )
        retention = aggregate_retention(lanes)
        lanes["manual_overlay"] = run_overlay_lane(
            run_root, facts, old_source, new_dmg_source, environ
        )
        overlay_retention = aggregate_overlay_retention(lanes)
        result = {
            "schema": SCHEMA,
            "kind": KIND,
            "status": "ready",
            "signed_evidence": True,
            "raw_archive_phases_counted_as_signed": False,
            "manual_overlay_evidence": {
                "lane": "manual-overlay",
                "independent": True,
                "archive_staging": False,
                "developer_id": False,
                "signed_evidence": False,
            },
            "host": {
                "run_id": host["run_id"],
                "run_attempt": host["run_attempt"],
                "job": host["job"],
                "runner_environment": host["runner_environment"],
                "runner_os": host["runner_os"],
                "runner_arch": host["runner_arch"],
                "proof": host["proof"],
            },
            "input": facts,
            "run_root": str(run_root),
            "lanes": lanes,
            "retention": retention,
            "manual_overlay_retention": overlay_retention,
            "native_evidence": {
                "success": {
                    "installed_version": lanes["success"]["apply"]["verified_version"],
                    "executable_sha256": lanes["success"]["apply"]["executable_sha256"],
                },
                "failure": {
                    "restored_version": lanes["failure"]["fail"]["verified_version"],
                    "controlled_exit_code": lanes["failure"]["fail"]
                    ["controlled_failure"]["exit_code"],
                    "window_after_failure": lanes["failure"]["fail"]
                    ["controlled_failure"]["window_after_failure"],
                },
                "manual_overlay": {
                    "installed_version": lanes["manual_overlay"]["apply"]["verified_version"],
                    "executable_sha256": lanes["manual_overlay"]["apply"]["executable_sha256"],
                    "same_path": lanes["manual_overlay"]["same_path"],
                },
            },
            "rust_synthetic_catalog_rollback": {
                "verified_by": "rust staging receipt",
                "is_native_evidence": False,
            },
        }
        if args.window_evidence_dir is not None:
            result["window_evidence"] = export_window_evidence(
                args.window_evidence_dir,
                run_root=run_root,
                lanes=lanes,
                windows={
                    **retention["windows"],
                    **overlay_retention["windows"],
                },
                facts=facts,
                host=host,
                evidence_mode="transient-test-signing",
                environ=environ,
            )
    except Exception as exc:
        result = {
            "schema": SCHEMA,
            "kind": KIND,
            "status": "failed",
            "error": str(exc),
            "signed_evidence": False,
            "raw_archive_phases_counted_as_signed": False,
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        traceback.print_exc(file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
