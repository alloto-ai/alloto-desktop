#!/usr/bin/env python3
"""Offline rehearsal of the tag-only desktop release order.

This is a simulator, not the live release workflow. It reads a declarative plan
of release events and checks the order the first D3 release process must follow:

* a tag-only run whose tag and release version agree;
* approval in the release environment before any upload;
* one release at a time (serialized, never cancelled); a tag that arrives while a
  run is active waits in the queue and starts only after the active run finishes;
* one distinct versioned upload path per artifact target, repeated exactly by
  ``latest.json``;
* the four platform artifacts uploaded before ``latest.json``;
* a final ``latest.json`` that lists the same four artifacts;
* a deterministic ``downloads.json`` sample built from the exact four staged
  installer files when the plan declares a ``downloads`` section.

It tags nothing, creates no release, activates no workflow, opens no network
connection, reads no secret, and writes no file unless an explicit
``--downloads-out`` names one. Every value in a plan is standard test data or an
operator-written dry-run plan, and the staged bytes used for the sample are
ordinary fixture files.

Usage:
    python3 scripts/release/rehearse-release.py --plan plan.json
    python3 scripts/release/rehearse-release.py --plan plan.json \
        --downloads-check downloads.json
    python3 scripts/release/rehearse-release.py --plan plan.json \
        --downloads-out downloads.json

Exit code 0 means the rehearsal plan is consistent; 1 prints the refused stage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

TARGETS = ("macos-aarch64", "macos-x86_64", "windows-x86_64", "windows-aarch64")
TARGET_PARTS = tuple(tuple(target.split("-", 1)) for target in TARGETS)
STABLE_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
TAG_VERSION = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
DOWNLOADS_SCHEMA = "alloto-desktop-downloads/v1"
DOWNLOADS_ORIGIN = "https://dl.alloto.ai"
NOTES_TAG_PREFIX = "https://github.com/alloto-ai/alloto-desktop/releases/tag"
PUBLISHED_AT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
EVENT_KINDS = (
    "run-start",
    "tag-arrival",
    "tag-yank",
    "approval",
    "artifact-upload",
    "publish-latest",
    "run-complete",
)


class RehearsalError(ValueError):
    """A refused rehearsal stage, identified by a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def refuse(code: str, message: str) -> None:
    raise RehearsalError(code, message)


def version_parts(value: Any, code: str, label: str) -> tuple[int, int, int]:
    if not isinstance(value, str):
        refuse(code, f"{label} must be a stable semantic version string")
    match = STABLE_VERSION.fullmatch(value)
    if not match:
        refuse(code, f"{label} must be a stable semantic version, got {value!r}")
    return tuple(int(part) for part in match.groups())


def relative_artifact_path(value: Any, version: str, code: str = "artifact_path") -> str:
    if not isinstance(value, str) or not value:
        refuse(code, "artifact path must be a non-empty string")
    prefix = f"v{version}/"
    components = value.split("/")
    if value.startswith("/") or ".." in components or "" in components or not value.startswith(prefix):
        refuse(code, f"artifact path must be one non-empty versioned path under {prefix}")
    return value


def stable_published_at(value: Any) -> str:
    if not isinstance(value, str) or not PUBLISHED_AT.fullmatch(value):
        refuse("downloads_published_at", f"published_at must be a UTC second ending in Z, got {value!r}")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        refuse("downloads_published_at", f"published_at is not a real UTC timestamp, got {value!r}")
    return value


def file_size_and_sha256(target: str, source: Any) -> tuple[int, str]:
    try:
        path = Path(source)
    except TypeError:
        refuse("downloads_file", f"{target} installer must be a filesystem path")
    try:
        with path.open("rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                refuse("downloads_file", f"{target} installer is not a regular file: {path}")
            hasher = hashlib.sha256()
            total = 0
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
                total += len(chunk)
            if total != info.st_size:
                refuse("downloads_file", f"{target} installer changed while it was read: {path}")
            return info.st_size, hasher.hexdigest()
    except OSError as error:
        refuse("downloads_file", f"{target} installer is missing or unreadable: {path}: {error}")
    raise AssertionError("unreachable")


def downloads_manifest(version: Any, published_at: Any, files: Any) -> dict[str, Any]:
    version_parts(version, "downloads_version", "downloads version")
    published_at = stable_published_at(published_at)
    if not isinstance(files, Mapping):
        refuse("downloads_targets", "downloads needs one installer file per target")
    if any(not isinstance(key, str) for key in files) or set(files) != set(TARGETS):
        refuse("downloads_targets", f"downloads must cover exactly {TARGETS}")

    rows: list[dict[str, Any]] = []
    for os_name, arch in TARGET_PARTS:
        target = f"{os_name}-{arch}"
        entry = files[target]
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            refuse("downloads_artifact", f"{target} must map to an upload path and a staged file")
        relative, source = entry
        path = relative_artifact_path(relative, version, "downloads_path")
        size, digest = file_size_and_sha256(target, source)
        rows.append(
            {
                "os": os_name,
                "arch": arch,
                "url": f"{DOWNLOADS_ORIGIN}/desktop/{path}",
                "size": size,
                "sha256": digest,
            }
        )
    return {
        "schema": DOWNLOADS_SCHEMA,
        "version": version,
        "published_at": published_at,
        "notes_url": f"{NOTES_TAG_PREFIX}/v{version}",
        "downloads": rows,
    }


def downloads_bytes(manifest: Mapping[str, Any]) -> bytes:
    return (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def read_downloads_config(plan: Mapping[str, Any], root: Path) -> tuple[str, Path] | None:
    raw = plan.get("downloads")
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        refuse("downloads_config", "the plan downloads section must be an object")
    published_at = stable_published_at(raw.get("published_at"))
    artifact_dir = raw.get("artifact_dir")
    if not isinstance(artifact_dir, str) or not artifact_dir.strip():
        refuse("downloads_config", "the plan downloads section needs a non-empty artifact_dir")
    directory = Path(artifact_dir)
    if not directory.is_absolute():
        directory = root / directory
    if not directory.is_dir():
        refuse("downloads_config", f"downloads artifact_dir is not a directory: {directory}")
    return published_at, directory


def artifact_key(item: Any) -> str:
    if not isinstance(item, Mapping):
        refuse("manifest_incomplete", "each manifest artifact must be an object")
    os_name = item.get("os")
    arch = item.get("arch")
    if (os_name, arch) not in TARGET_PARTS:
        refuse("manifest_incomplete", f"manifest artifact target is not one of {TARGETS}")
    return f"{os_name}-{arch}"


def read_concurrency(plan: Mapping[str, Any]) -> None:
    concurrency = plan.get("concurrency")
    if not isinstance(concurrency, Mapping):
        refuse("concurrency_invalid", "the plan must declare a release concurrency group")
    group = concurrency.get("group")
    if not isinstance(group, str) or not group.strip():
        refuse("concurrency_invalid", "the release concurrency group must be a non-empty string")
    if concurrency.get("cancel_in_progress") is not False:
        refuse("concurrency_invalid", "release runs must queue; cancel-in-progress must be false")


def validate_tag_run(event: Mapping[str, Any], published: tuple[int, int, int] | None) -> dict[str, Any]:
    if event.get("trigger") != "tag":
        refuse("trigger_not_tag", "the rehearsal only accepts a tag-triggered release run")
    tag = event.get("tag")
    if not isinstance(tag, str):
        refuse("tag_invalid", "the release run must carry a tag")
    tag_match = TAG_VERSION.fullmatch(tag)
    if not tag_match:
        refuse("tag_invalid", f"the release tag must be v<stable-semver>, got {tag!r}")
    version = event.get("version")
    if not isinstance(version, str) or tag[1:] != version:
        refuse("version_mismatch", f"tag {tag!r} must be exactly v + the run version")
    parts = version_parts(version, "version_mismatch", "run version")
    if published is not None and parts <= published:
        refuse("obsolete_release", f"release {version!r} is not newer than the last published version")
    run_id = event.get("run")
    if not isinstance(run_id, str) or not run_id:
        refuse("run_invalid", "each release run needs a non-empty id")
    return {
        "id": run_id,
        "tag": tag,
        "version": version,
        "parts": parts,
        "approved": False,
        "latest": False,
        "artifacts": {},
    }


def start_run(
    event: Mapping[str, Any],
    active: dict[str, Any] | None,
    published: tuple[int, int, int] | None,
    queue: list[dict[str, Any]],
    started_ids: set[str],
    queued_ids: set[str],
    yanked_ids: set[str],
) -> dict[str, Any]:
    if active is not None:
        refuse("release_overlap", "a release run started before the previous run completed")
    started = validate_tag_run(event, published)
    if started["id"] in yanked_ids:
        refuse("run_yanked", "a yanked queued tag cannot start")
    if started["id"] in started_ids:
        refuse("run_invalid", f"release run id {started['id']!r} is reused")
    if queue:
        head = queue[0]
        if started["id"] != head["id"] or started["version"] != head["version"]:
            refuse("queue_order", "the queued tag must start before any other tag")
        queue.pop(0)
        queued_ids.discard(started["id"])
    started_ids.add(started["id"])
    return started


def queue_tag(
    event: Mapping[str, Any],
    active: dict[str, Any] | None,
    published: tuple[int, int, int] | None,
    queue: list[dict[str, Any]],
    started_ids: set[str],
    queued_ids: set[str],
    yanked_ids: set[str],
) -> None:
    if active is None:
        refuse("queue_inactive", "a tag can queue only while another release run is active")
    queued = validate_tag_run(event, published)
    if queued["parts"] <= active["parts"]:
        refuse("obsolete_release", "queued tag is not newer than the active release")
    if queued["id"] in yanked_ids:
        refuse("run_yanked", "a yanked queued tag cannot queue again")
    if queued["id"] in started_ids or queued["id"] in queued_ids:
        refuse("run_invalid", f"release run id {queued['id']!r} is reused")
    if queue and queued["parts"] <= queue[-1]["parts"]:
        refuse("queue_order", "queued tags must be in ascending version order")
    queue.append(queued)
    queued_ids.add(queued["id"])


def yank_tag(
    event: Mapping[str, Any],
    active: dict[str, Any] | None,
    queue: list[dict[str, Any]],
    queued_ids: set[str],
    yanked_ids: set[str],
) -> None:
    run_id = event.get("run")
    if not isinstance(run_id, str) or not run_id:
        refuse("run_invalid", "each yanked tag needs a non-empty run id")
    if active is not None and run_id == active["id"]:
        refuse("yank_active", "the active release run cannot be yanked without cancellation")
    for index, queued in enumerate(queue):
        if queued["id"] == run_id:
            queue.pop(index)
            queued_ids.discard(run_id)
            yanked_ids.add(run_id)
            return
    refuse("yank_unknown", f"queued tag {run_id!r} was not found")


def check_upload(event: Mapping[str, Any], active: Mapping[str, Any]) -> None:
    if not active["approved"]:
        refuse("approval_missing", "the release environment must approve before artifact upload")
    if active["latest"]:
        refuse("stage_after_latest", "no artifact may be uploaded after latest.json")
    target = event.get("target")
    if target not in TARGETS:
        refuse("artifact_target", f"artifact target must be one of {TARGETS}, got {target!r}")
    if event.get("version") != active["version"]:
        refuse("artifact_version_mismatch", "artifact version must equal the release tag version")
    if target in active["artifacts"]:
        refuse("artifact_duplicate", f"artifact target {target!r} was uploaded twice")
    path = relative_artifact_path(event.get("path"), active["version"])
    if path in active["artifacts"].values():
        refuse("artifact_path_duplicate", f"artifact path {path!r} was recorded for another target")
    active["artifacts"][target] = path


def check_manifest(event: Mapping[str, Any], active: Mapping[str, Any]) -> None:
    if not active["approved"]:
        refuse("approval_missing", "the release environment must approve before latest.json")
    if active["latest"]:
        refuse("latest_duplicate", "latest.json may be published only once per release run")
    if event.get("version") != active["version"]:
        refuse("manifest_version_mismatch", "latest.json version must equal the release tag version")
    manifest = event.get("manifest")
    if not isinstance(manifest, Mapping):
        refuse("manifest_incomplete", "latest.json needs an artifact manifest object")
    if manifest.get("version") != active["version"]:
        refuse("manifest_version_mismatch", "manifest version must equal the release tag version")
    items = manifest.get("artifacts")
    if not isinstance(items, list) or len(items) != len(TARGETS):
        refuse("manifest_incomplete", f"latest.json must list exactly {len(TARGETS)} artifacts")
    seen: set[str] = set()
    manifest_paths: dict[str, str] = {}
    for item in items:
        key = artifact_key(item)
        if key in seen:
            refuse("manifest_incomplete", f"latest.json lists {key!r} twice")
        seen.add(key)
        if item.get("version") != active["version"]:
            refuse("manifest_incomplete", "every manifest artifact version must equal the tag version")
        path = item.get("path")
        if not isinstance(path, str) or not path:
            refuse("manifest_path_mismatch", f"manifest artifact {key} is missing its recorded path")
        relative_artifact_path(path, active["version"], "manifest_path_mismatch")
        manifest_paths[key] = path
    if seen != set(TARGETS):
        refuse("manifest_incomplete", f"latest.json must list exactly {TARGETS}")
    if set(active["artifacts"]) != set(TARGETS):
        missing = sorted(set(TARGETS) - set(active["artifacts"]))
        refuse("latest_before_artifacts", f"latest.json cannot publish before these artifacts: {missing}")
    for key, path in manifest_paths.items():
        if path != active["artifacts"][key]:
            refuse("manifest_path_mismatch", f"manifest artifact {key} path does not match the uploaded path")
    active["latest"] = True


def rehearse(plan: Any, *, downloads_root: Path | None = None) -> dict[str, Any]:
    if not isinstance(plan, Mapping) or plan.get("mode") != "rehearsal":
        refuse("mode_not_rehearsal", "this tool only rehearses plans with mode='rehearsal'")
    read_concurrency(plan)
    downloads_config = read_downloads_config(plan, Path.cwd() if downloads_root is None else downloads_root)
    events = plan.get("events")
    if not isinstance(events, list) or not events:
        refuse("events_empty", "the rehearsal needs at least one release event")

    active: dict[str, Any] | None = None
    published: tuple[int, int, int] | None = None
    runs: list[dict[str, Any]] = []
    published_versions: list[str] = []
    queue: list[dict[str, Any]] = []
    started_ids: set[str] = set()
    queued_ids: set[str] = set()
    yanked_ids: set[str] = set()
    generated_downloads: dict[str, Any] | None = None

    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            refuse("event_invalid", f"event {index} must be an object")
        kind = event.get("kind")
        if kind not in EVENT_KINDS:
            refuse("event_unknown", f"event {index} has an unknown kind: {kind!r}")

        if kind == "run-start":
            active = start_run(event, active, published, queue, started_ids, queued_ids, yanked_ids)
            continue
        if kind == "tag-arrival":
            queue_tag(event, active, published, queue, started_ids, queued_ids, yanked_ids)
            continue
        if kind == "tag-yank":
            yank_tag(event, active, queue, queued_ids, yanked_ids)
            continue

        if active is None:
            refuse("unknown_run", f"event {index} ({kind}) is not inside an active release run")
        if event.get("run") != active["id"]:
            refuse("unknown_run", f"event {index} ({kind}) belongs to a different release run")

        if kind == "approval":
            if active["approved"]:
                refuse("approval_duplicate", "the release environment was approved twice")
            if event.get("environment") != "release":
                refuse("approval_environment", "approval must come from the release environment")
            if event.get("approved") is not True:
                refuse("approval_denied", "the release environment did not approve the run")
            active["approved"] = True
        elif kind == "artifact-upload":
            check_upload(event, active)
        elif kind == "publish-latest":
            check_manifest(event, active)
            if downloads_config is not None:
                if generated_downloads is not None:
                    refuse(
                        "downloads_multiple_releases",
                        "the downloads sample must describe exactly one stable release",
                    )
                published_at, artifact_dir = downloads_config
                generated_downloads = downloads_manifest(
                    active["version"],
                    published_at,
                    {
                        target: (path, artifact_dir / path)
                        for target, path in active["artifacts"].items()
                    },
                )
            if published is not None and active["parts"] <= published:
                refuse("obsolete_release", "latest.json is older than the last published version")
            published = active["parts"]
            published_versions.append(active["version"])
        elif kind == "run-complete":
            if not active["latest"]:
                refuse("run_incomplete", "the run completed before publishing latest.json")
            if set(active["artifacts"]) != set(TARGETS):
                refuse("run_incomplete", "the run completed before all four artifacts were uploaded")
            runs.append(
                {
                    "id": active["id"],
                    "tag": active["tag"],
                    "version": active["version"],
                    "artifacts": sorted(active["artifacts"]),
                    "paths": {target: active["artifacts"][target] for target in sorted(active["artifacts"])},
                }
            )
            active = None

    if active is not None:
        refuse("run_incomplete", "the rehearsal ended before the release run completed")
    if queue:
        refuse("queue_pending", "a queued tag never started")
    if not runs:
        refuse("events_empty", "the rehearsal produced no completed release run")
    return {
        "mode": "rehearsal",
        "runs": runs,
        "published": published_versions,
        "artifact_order": "four-artifacts-before-latest",
        "downloads": generated_downloads,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--plan", required=True, help="read-only rehearsal plan in JSON")
    downloads = parser.add_mutually_exclusive_group()
    downloads.add_argument(
        "--downloads-check",
        metavar="PATH",
        help="compare the generated downloads.json byte-for-byte with this fixture",
    )
    downloads.add_argument(
        "--downloads-out",
        metavar="PATH",
        help="explicitly write the generated downloads.json sample to this path",
    )
    args = parser.parse_args()
    path = Path(args.plan)
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
        summary = rehearse(plan, downloads_root=path.resolve().parent)
    except (OSError, json.JSONDecodeError, UnicodeError) as error:
        print(f"FAIL  plan_invalid: {error}")
        print("REHEARSAL (offline simulation) refused the plan; nothing was tagged, released, published, or downloaded")
        return 1
    except RehearsalError as error:
        print(f"FAIL  {error}")
        print("REHEARSAL (offline simulation) refused the plan; nothing was tagged, released, published, or downloaded")
        return 1

    print("REHEARSAL (offline simulation; this is not the live release workflow)")
    for run in summary["runs"]:
        print(f"PASS  {run['version']}: 4 artifacts uploaded before latest.json")
    print(f"ok    {len(summary['runs'])} release run(s) rehearsed in tag order: {', '.join(summary['published'])}")
    print("ok    nothing was tagged, released, published, or downloaded")

    if args.downloads_check is None and args.downloads_out is None:
        return 0
    sample = summary["downloads"]
    if sample is None:
        print("FAIL  downloads_config: the plan has no downloads section")
        return 1
    payload = downloads_bytes(sample)
    if args.downloads_check is not None:
        fixture = Path(args.downloads_check)
        try:
            expected = fixture.read_bytes()
        except OSError as error:
            print(f"FAIL  downloads_check: {fixture}: {error}")
            return 1
        if expected != payload:
            print(f"FAIL  downloads_mismatch: generated bytes differ from {fixture}")
            return 1
        print(
            f"ok    downloads.json matches {fixture} "
            f"({DOWNLOADS_SCHEMA}, {sample['version']}, {len(sample['downloads'])} downloads)"
        )
    else:
        output = Path(args.downloads_out)
        try:
            output.write_bytes(payload)
        except OSError as error:
            print(f"FAIL  downloads_out: {output}: {error}")
            return 1
        print(
            f"ok    wrote downloads.json {output} "
            f"({DOWNLOADS_SCHEMA}, {sample['version']}, {len(sample['downloads'])} downloads)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())