#!/usr/bin/env python3
"""Derive the hosted signed-archive trial's input facts from a build_pair manifest.

The trusted workflow builds the old DMG, the new side's actual ``.app.tar.gz``
with ``build_pair.py --retain-archive``, and the reviewed new DMG, then hands the
exact run identity and package facts to ``macos_hosted_archive_trial.py``. This
script only reads that manifest and writes the archive-only input document it
consumes. It never builds, installs, mounts, launches, signs, uploads, or
publishes anything, and it refuses a manifest that lacks the retained archive or
the reviewed new DMG, or that disagrees with itself.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

SCHEMA = "alloto-hosted-macos-archive-input/v1"
SOURCE = "reviewed-regular-build-pair"
KIND = "alloto-macos-overlay-inputs"
MANIFEST_SCHEMA = 1
REPOSITORY = "alloto-ai/alloto-desktop"
WORKFLOW = "desktop-hosted-arm64-acceptance"
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
RUN_ID = re.compile(r"[1-9]\d{0,19}")
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+")


def fail(message: str) -> None:
    raise SystemExit(f"FAIL: {message}")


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


def _size(mapping: dict, key: str, label: str) -> int:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        fail(f"{label}.{key} must be a positive decimal byte count")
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


def _run_marker(value: str, label: str) -> str:
    if RUN_ID.fullmatch(value) is None:
        fail(f"{label} is not a numeric run identifier: {value!r}")
    return value


def archive_input_facts(manifest: dict, *, run_id: str, run_attempt: str,
                        workflow: str = WORKFLOW) -> dict:
    """Return the archive-only facts for exactly this hosted run and attempt."""
    manifest = _mapping(manifest, "the build pair manifest")
    if manifest.get("kind") != KIND:
        fail(f"unexpected build pair manifest kind: {manifest.get('kind')!r}")
    if manifest.get("schema") != MANIFEST_SCHEMA:
        fail("the build pair manifest schema must be 1")
    _run_marker(run_id, "the run id")
    _run_marker(run_attempt, "the run attempt")

    old = _mapping(manifest.get("old"), "old")
    new = _mapping(manifest.get("new"), "new")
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

    old_name = _safe_name(_text(old, "dmg", "old"), ".dmg", "old.dmg")
    old_sha = _digest(old, "dmg_sha256", "old")
    old_size = _size(old, "dmg_bytes", "old")
    old_executable = _digest(old, "app_executable_sha256", "old")

    new_dmg = _safe_name(_text(new, "dmg", "new"), ".dmg", "new.dmg")
    new_dmg_sha = _digest(new, "dmg_sha256", "new")
    new_dmg_size = _size(new, "dmg_bytes", "new")
    executable = _digest(new, "app_executable_sha256", "new")
    new_arch = _text(new, "artifact_arch", "new")
    if new_arch not in ("aarch64", "x64"):
        fail(f"new.artifact_arch must be aarch64 or x64, got {new_arch!r}")
    if not new_dmg.endswith(f"-{new_arch}.dmg"):
        fail(
            f"new.dmg must carry its {new_arch!r} architecture: {new_dmg!r}"
        )
    if new_commit[:12] not in new_dmg:
        fail(
            "new.dmg must carry the reviewed new commit prefix "
            f"{new_commit[:12]}: {new_dmg!r}"
        )
    if new_dmg == old_name or new_dmg_sha == old_sha:
        fail("the old and new DMGs must be distinct")
    if executable == old_executable:
        fail("the old and new app executable digests must be distinct")

    new_name = _safe_name(
        _text(new, "archive", "new"), ".app.tar.gz", "new.archive"
    )
    new_sha = _digest(new, "archive_sha256", "new")
    new_size = _size(new, "archive_bytes", "new")
    retained_executable = _digest(new, "archive_executable_sha256", "new")
    if retained_executable != executable:
        fail(
            "new.archive_executable_sha256 must be the reviewed normal "
            f"executable digest {executable!r}, got {retained_executable!r}"
        )

    return {
        "schema": SCHEMA,
        "source": SOURCE,
        "run": {
            "repository": REPOSITORY,
            "workflow": workflow,
            "id": run_id,
            "attempt": run_attempt,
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
                "file_name": new_dmg,
                "sha256": new_dmg_sha,
                "size": new_dmg_size,
                "executable_sha256": executable,
                "artifact_arch": new_arch,
            },
            "archive": {
                "file_name": new_name,
                "sha256": new_sha,
                "size": new_size,
                "executable_sha256": executable,
            },
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", required=True,
                        help="build_pair manifest that retained the new archive")
    parser.add_argument("--run-id", required=True,
                        help="this hosted run's numeric GITHUB_RUN_ID")
    parser.add_argument("--run-attempt", required=True,
                        help="this hosted run's numeric GITHUB_RUN_ATTEMPT")
    parser.add_argument("--workflow", default=WORKFLOW,
                        help="workflow name recorded in the facts")
    parser.add_argument("--output", required=True,
                        help="new archive-only input document to write")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest_path = Path(args.manifest)
    if manifest_path.is_symlink() or not manifest_path.is_file():
        fail(f"the build pair manifest is missing or a symlink: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"the build pair manifest is unreadable: {exc}")
    facts = archive_input_facts(
        manifest,
        run_id=args.run_id,
        run_attempt=args.run_attempt,
        workflow=args.workflow,
    )
    output = Path(args.output)
    if output.exists() or output.is_symlink():
        fail(f"--output must be a new file: {output}")
    try:
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        fail(f"could not create {output}: {exc}")
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(facts, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"archive input {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
