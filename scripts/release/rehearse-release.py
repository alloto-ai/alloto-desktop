#!/usr/bin/env python3
"""Offline rehearsal of the tag-only desktop release order.

This is a simulator, not the live release workflow. It reads a declarative plan
of release events and checks the order the first D3 release process must follow:

* a tag-only run whose tag and release version agree;
* approval in the release environment before any upload;
* one release at a time (serialized, never cancelled);
* the four platform artifacts uploaded before ``latest.json``;
* a final ``latest.json`` that lists the same four artifacts.

It tags nothing, creates no release, activates no workflow, opens no network
connection, reads no secret, and writes no file. Every value in a plan is standard test
data or an operator-written dry-run plan.

Usage:
    python3 scripts/release/rehearse-release.py --plan plan.json

Exit code 0 means the rehearsal plan is consistent; 1 prints the refused stage.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

TARGETS = ("macos-aarch64", "macos-x86_64", "windows-x86_64", "windows-aarch64")
TARGET_PARTS = tuple(tuple(target.split("-", 1)) for target in TARGETS)
STABLE_VERSION = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
TAG_VERSION = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
EVENT_KINDS = ("run-start", "approval", "artifact-upload", "publish-latest", "run-complete")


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


def relative_artifact_path(value: Any, version: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not value:
        refuse("artifact_path", "artifact path must be a non-empty string when present")
    prefix = f"v{version}/"
    if value.startswith("/") or ".." in value.split("/") or not value.startswith(prefix):
        refuse("artifact_path", f"artifact path must stay under {prefix}")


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


def start_run(event: Mapping[str, Any], active: Any, published: tuple[int, int, int] | None) -> dict[str, Any]:
    if active is not None:
        refuse("release_overlap", "a release run started before the previous run completed")
    if event.get("trigger") != "tag":
        refuse("trigger_not_tag", "the rehearsal only accepts a tag-triggered release run")
    tag = event.get("tag")
    if not isinstance(tag, str):
        refuse("tag_invalid", "the release run must carry a tag")
    tag_match = TAG_VERSION.fullmatch(tag)
    if not tag_match:
        refuse("tag_invalid", f"the release tag must be v<stable-semver>, got {tag!r}")
    version = event.get("version")
    parts = version_parts(version, "version_mismatch", "run version")
    if tuple(int(part) for part in tag_match.groups()) != parts:
        refuse("version_mismatch", f"tag {tag!r} does not match run version {version!r}")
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
    relative_artifact_path(event.get("path"), active["version"])
    if target in active["artifacts"]:
        refuse("artifact_duplicate", f"artifact target {target!r} was uploaded twice")
    active["artifacts"][target] = event.get("path")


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
    for item in items:
        key = artifact_key(item)
        if key in seen:
            refuse("manifest_incomplete", f"latest.json lists {key!r} twice")
        seen.add(key)
        if item.get("version") != active["version"]:
            refuse("manifest_incomplete", "every manifest artifact version must equal the tag version")
        relative_artifact_path(item.get("path"), active["version"])
    if seen != set(TARGETS):
        refuse("manifest_incomplete", f"latest.json must list exactly {TARGETS}")
    if set(active["artifacts"]) != set(TARGETS):
        missing = sorted(set(TARGETS) - set(active["artifacts"]))
        refuse("latest_before_artifacts", f"latest.json cannot publish before these artifacts: {missing}")
    active["latest"] = True


def rehearse(plan: Any) -> dict[str, Any]:
    if not isinstance(plan, Mapping) or plan.get("mode") != "rehearsal":
        refuse("mode_not_rehearsal", "this tool only rehearses plans with mode='rehearsal'")
    read_concurrency(plan)
    events = plan.get("events")
    if not isinstance(events, list) or not events:
        refuse("events_empty", "the rehearsal needs at least one release event")

    active: dict[str, Any] | None = None
    published: tuple[int, int, int] | None = None
    runs: list[dict[str, Any]] = []
    published_versions: list[str] = []
    run_ids: set[str] = set()

    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            refuse("event_invalid", f"event {index} must be an object")
        kind = event.get("kind")
        if kind not in EVENT_KINDS:
            refuse("event_unknown", f"event {index} has an unknown kind: {kind!r}")

        if kind == "run-start":
            started = start_run(event, active, published)
            if started["id"] in run_ids:
                refuse("run_invalid", f"release run id {started['id']!r} is reused")
            run_ids.add(started["id"])
            active = started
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
                }
            )
            active = None

    if active is not None:
        refuse("run_incomplete", "the rehearsal ended before the release run completed")
    if not runs:
        refuse("events_empty", "the rehearsal produced no completed release run")
    return {
        "mode": "rehearsal",
        "runs": runs,
        "published": published_versions,
        "artifact_order": "four-artifacts-before-latest",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--plan", required=True, help="read-only rehearsal plan in JSON")
    args = parser.parse_args()
    path = Path(args.plan)
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
        summary = rehearse(plan)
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
    return 0


if __name__ == "__main__":
    sys.exit(main())