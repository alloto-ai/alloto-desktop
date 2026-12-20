#!/usr/bin/env python3
"""V first-slice cross-version harness: matrix, baseline, witnesses, evidence.

This tool never installs, launches, or upgrades a product package. It has four
jobs:

* validate the committed run matrix (four hosted targets x four upgrade modes),
* render the matrix and any recorded evidence into a job summary,
* prepare synthesized blank/existing baselines plus a local test manifest and
  test signature under an explicit disposable root, and
* record a later cell result without editing the committed matrix.

The only writes are below the explicit --root. The tool refuses a root outside
RUNNER_TEMP on a GitHub-hosted runner (or outside the system temp directory in
local, explicitly non-evidence mode), refuses symlinks, and never writes client
config, credentials, or a real user path.

Installed upgrade cells stay `blocked` until U/I/J (and #17 for undo) land.
A build or a synthetic fixture is never rendered as a product pass. Because no
run in this slice can observe a real installed upgrade, a `passed` result is
refused everywhere (schema, recorder, and render): an arbitrary GitHub URL or a
matching semver is not acceptance evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_MATRIX = HERE / "matrix.json"
SCHEMA = 1
MATRIX_KIND = "alloto-desktop-upgrade-matrix"
EVIDENCE_KIND = "alloto-upgrade-evidence"
BUILD_EVIDENCE_KIND = "alloto-upgrade-build-evidence"
BUILD_SIDE_EVIDENCE_KIND = "alloto-upgrade-build-side-evidence"
PLAN_KIND = "alloto-upgrade-build-plan"

# This slice can build payloads and prepare synthesized fixtures, but it cannot
# install, launch, or upgrade a package, so it cannot observe a real installed
# upgrade. Until U/I/J (#17 for undo) land, a `passed` result is always a
# placeholder and is refused by the schema, the recorder, and the renderer.
INSTALLED_UPGRADE_VERIFIABLE = False

VALID_STATUSES = {"blocked", "pending", "failed", "passed"}
VALID_BUILD_STATUSES = {"pending", "blocked", "failed", "planned-not-built", "built-not-installed"}
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
FULL_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
CELL_KEY = re.compile(r"^[a-z0-9-]+\|[a-z0-9-]+$")

EXPECTED_TARGETS = {
    "macos-arm64": {
        "label": "macOS ARM64",
        "runner": "macos-15",
        "os": "macOS",
        "arch": "arm64",
        "packaging": "macos",
        "payload_arch": "aarch64",
    },
    "macos-x64": {
        "label": "macOS x64",
        "runner": "macos-15-intel",
        "os": "macOS",
        "arch": "x64",
        "packaging": "macos",
        "payload_arch": "x64",
    },
    "windows-x64": {
        "label": "Windows x64",
        "runner": "windows-2022",
        "os": "Windows",
        "arch": "x64",
        "packaging": "windows",
        "payload_arch": "x64",
    },
    "windows-arm64": {
        "label": "Windows ARM64",
        "runner": "windows-11-arm",
        "os": "Windows",
        "arch": "arm64",
        "packaging": "windows",
        "payload_arch": "arm64",
    },
}

EXPECTED_MODES = {
    "auto-update-restart": {
        "label": "自动下载并重启 (auto-download+restart)",
        "requires": ["U", "I", "J"],
    },
    "manual-overlay": {
        "label": "手动覆盖 (manual overlay)",
        "requires": ["I", "J"],
    },
    "interrupted-recovery": {
        "label": "中断或失败恢复 (interrupted/failed recovery)",
        "requires": ["U", "I"],
    },
    "post-upgrade-undo": {
        "label": "升级后撤销旧配置 (post-upgrade undo)",
        "requires": ["#17", "J"],
    },
}

EXPECTED_FAILURE_MODES = {
    "offline": "断网 (offline)",
    "http-404": "HTTP 404 / missing artifact",
    "bad-signature": "signature or manifest rejected",
    "corrupt-package": "corrupt package bytes",
    "incompatible-system": "incompatible OS or architecture",
    "process-in-use": "old process holds the install path",
    "first-launch-failure": "new version fails its first launch",
}

SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "BEGIN OPENSSH",
    "MINISIGN SECRET KEY",
    "sk-ant-",
    "sk-proj-",
    "gh" + "p_",
    "github" + "_pat_",
)


class HarnessError(RuntimeError):
    """A safety or contract violation; never a product test result."""


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except FileNotFoundError as exc:
        raise HarnessError(f"missing JSON file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise HarnessError(f"invalid JSON in {path}: {exc}") from exc


def _write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    with temporary.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(text)
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    os.chmod(path, mode)


def write_json(path: Path, value: Any, *, mode: int = 0o600) -> None:
    _write_text(path, json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", mode=mode)


def find_secret_markers(value: Any, where: str = "value") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            found.extend(find_secret_markers(child, f"{where}.{key}"))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(find_secret_markers(child, f"{where}[{index}]"))
    elif isinstance(value, str):
        for marker in SECRET_MARKERS:
            if marker in value:
                found.append(f"{where} contains secret-like marker {marker!r}")
    return found


def payload_name(target_id: str, version: str) -> str:
    target = EXPECTED_TARGETS.get(target_id)
    if target is None:
        raise HarnessError(f"unknown target: {target_id!r}")
    if not SEMVER.fullmatch(version):
        raise HarnessError(f"invalid version: {version!r}")
    arch = target["payload_arch"]
    if target["packaging"] == "macos":
        return f"Alloto_{version}_{arch}.app.tar.gz"
    return f"alloto-desktop_{version}_{arch}-setup.exe"


def _require_mapping(value: Any, where: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(f"{where} must be an object")
        return {}
    return value


def _require_string(value: Any, where: str, errors: list[str]) -> str:
    if not isinstance(value, str) or not value:
        errors.append(f"{where} must be a non-empty string")
        return ""
    return value


def _passed_refusal(where: str) -> list[str]:
    """A `passed` cell is never acceptance evidence in this slice."""
    if INSTALLED_UPGRADE_VERIFIABLE:
        return []
    return [
        f"{where} cannot be 'passed': installed upgrade is not verifiable in this slice, so even a "
        "GitHub run URL and a matching semver are not acceptance evidence; keep it blocked"
    ]


def _validate_failure_modes(root: dict[str, Any], errors: list[str]) -> None:
    modes = root.get("failure_modes")
    if not isinstance(modes, list) or len(modes) != len(EXPECTED_FAILURE_MODES):
        errors.append(f"matrix.failure_modes must list exactly {len(EXPECTED_FAILURE_MODES)} modes")
        modes = modes if isinstance(modes, list) else []
    seen: set[str] = set()
    for index, raw in enumerate(modes):
        mode = _require_mapping(raw, f"matrix.failure_modes[{index}]", errors)
        mode_id = _require_string(mode.get("id"), f"matrix.failure_modes[{index}].id", errors)
        if not mode_id:
            continue
        if mode_id in seen:
            errors.append(f"duplicate failure mode: {mode_id}")
        seen.add(mode_id)
        expected_label = EXPECTED_FAILURE_MODES.get(mode_id)
        if expected_label is None:
            errors.append(f"unknown failure mode: {mode_id}")
            continue
        if mode.get("label") != expected_label:
            errors.append(f"failure mode {mode_id} label must be {expected_label!r}")
        status = _require_string(mode.get("status"), f"matrix.failure_modes[{mode_id}].status", errors)
        if status and status not in VALID_STATUSES:
            errors.append(f"matrix.failure_modes[{mode_id}].status is invalid: {status!r}")
        if status in {"blocked", "pending", "failed"}:
            if not isinstance(mode.get("reason"), str) or not mode["reason"].strip():
                errors.append(f"matrix.failure_modes[{mode_id}] needs a reason for status {status!r}")
        if status == "failed":
            if not isinstance(mode.get("run_url"), str) or not mode["run_url"].startswith("https://github.com/"):
                errors.append(f"matrix.failure_modes[{mode_id}] failed without a GitHub run_url")
        if status == "passed":
            errors.extend(_passed_refusal(f"matrix.failure_modes[{mode_id}]"))
            if INSTALLED_UPGRADE_VERIFIABLE:
                if not isinstance(mode.get("run_url"), str) or not mode["run_url"].startswith("https://github.com/"):
                    errors.append(f"matrix.failure_modes[{mode_id}] passed without a GitHub run_url")
                if not isinstance(mode.get("startup_version"), str) or not SEMVER.fullmatch(mode["startup_version"]):
                    errors.append(f"matrix.failure_modes[{mode_id}] passed without a startup_version")
    missing = sorted(set(EXPECTED_FAILURE_MODES) - seen)
    if missing:
        errors.append(f"missing failure modes: {missing}")


def validate_matrix(matrix: Any) -> list[str]:
    errors: list[str] = []
    root = _require_mapping(matrix, "matrix", errors)
    if not root:
        return errors
    if root.get("schema") != SCHEMA:
        errors.append(f"matrix.schema must be {SCHEMA}")
    if root.get("kind") != MATRIX_KIND:
        errors.append(f"matrix.kind must be {MATRIX_KIND!r}")
    for key in ("old", "new"):
        entry = _require_mapping(root.get(key), f"matrix.{key}", errors)
        ref = _require_string(entry.get("ref"), f"matrix.{key}.ref", errors)
        version = _require_string(entry.get("version"), f"matrix.{key}.version", errors)
        if version and not SEMVER.fullmatch(version):
            errors.append(f"matrix.{key}.version must be semver: {version!r}")
        if key == "old":
            if ref and not FULL_SHA.fullmatch(ref):
                errors.append("matrix.old.ref must be a pinned 40- or 64-hex commit")
        else:
            if ref not in ("HEAD",) and not FULL_SHA.fullmatch(ref or ""):
                errors.append("matrix.new.ref must be HEAD or a pinned 40- or 64-hex commit")
    old = root.get("old") if isinstance(root.get("old"), dict) else {}
    new = root.get("new") if isinstance(root.get("new"), dict) else {}
    if old.get("version") and new.get("version") and old.get("version") == new.get("version"):
        errors.append("matrix.old.version and matrix.new.version must differ")
    if old.get("ref") and new.get("ref") and old.get("ref") == new.get("ref"):
        errors.append("matrix.old.ref and matrix.new.ref must differ")

    targets = root.get("targets")
    if not isinstance(targets, list) or len(targets) != len(EXPECTED_TARGETS):
        errors.append(f"matrix.targets must list exactly {len(EXPECTED_TARGETS)} targets")
        targets = targets if isinstance(targets, list) else []
    seen_targets: set[str] = set()
    for index, raw in enumerate(targets):
        target = _require_mapping(raw, f"matrix.targets[{index}]", errors)
        target_id = _require_string(target.get("id"), f"matrix.targets[{index}].id", errors)
        if not target_id:
            continue
        if target_id in seen_targets:
            errors.append(f"duplicate target: {target_id}")
        seen_targets.add(target_id)
        expected = EXPECTED_TARGETS.get(target_id)
        if expected is None:
            errors.append(f"unknown target id: {target_id}")
            continue
        for field, expected_value in expected.items():
            if target.get(field) != expected_value:
                errors.append(
                    f"matrix.targets[{target_id}].{field} must be {expected_value!r}, got {target.get(field)!r}"
                )
    missing_targets = sorted(set(EXPECTED_TARGETS) - seen_targets)
    if missing_targets:
        errors.append(f"missing targets: {missing_targets}")

    modes = root.get("modes")
    if not isinstance(modes, list) or len(modes) != len(EXPECTED_MODES):
        errors.append(f"matrix.modes must list exactly {len(EXPECTED_MODES)} modes")
        modes = modes if isinstance(modes, list) else []
    seen_modes: set[str] = set()
    for index, raw in enumerate(modes):
        mode = _require_mapping(raw, f"matrix.modes[{index}]", errors)
        mode_id = _require_string(mode.get("id"), f"matrix.modes[{index}].id", errors)
        if not mode_id:
            continue
        if mode_id in seen_modes:
            errors.append(f"duplicate mode: {mode_id}")
        seen_modes.add(mode_id)
        expected = EXPECTED_MODES.get(mode_id)
        if expected is None:
            errors.append(f"unknown mode id: {mode_id}")
            continue
        if mode.get("label") != expected["label"]:
            errors.append(f"mode {mode_id} label must be {expected['label']!r}")
        if mode.get("requires") != expected["requires"]:
            errors.append(f"mode {mode_id} requires must be {expected['requires']!r}")
    missing_modes = sorted(set(EXPECTED_MODES) - seen_modes)
    if missing_modes:
        errors.append(f"missing modes: {missing_modes}")

    cells = root.get("cells")
    if not isinstance(cells, list) or len(cells) != len(EXPECTED_TARGETS) * len(EXPECTED_MODES):
        errors.append(
            f"matrix.cells must list exactly {len(EXPECTED_TARGETS) * len(EXPECTED_MODES)} cells"
        )
        cells = cells if isinstance(cells, list) else []
    seen_cells: set[tuple[str, str]] = set()
    for index, raw in enumerate(cells):
        cell = _require_mapping(raw, f"matrix.cells[{index}]", errors)
        target_id = _require_string(cell.get("target"), f"matrix.cells[{index}].target", errors)
        mode_id = _require_string(cell.get("mode"), f"matrix.cells[{index}].mode", errors)
        if not target_id or not mode_id:
            continue
        if target_id not in EXPECTED_TARGETS:
            errors.append(f"matrix.cells[{index}] has unknown target {target_id!r}")
        if mode_id not in EXPECTED_MODES:
            errors.append(f"matrix.cells[{index}] has unknown mode {mode_id!r}")
        key = (target_id, mode_id)
        if key in seen_cells:
            errors.append(f"duplicate cell: {target_id}|{mode_id}")
        seen_cells.add(key)
        status = _require_string(cell.get("status"), f"matrix.cells[{target_id}|{mode_id}].status", errors)
        if status and status not in VALID_STATUSES:
            errors.append(f"matrix.cells[{target_id}|{mode_id}].status is invalid: {status!r}")
        reason = cell.get("reason")
        if status in {"blocked", "pending", "failed"}:
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"matrix.cells[{target_id}|{mode_id}] needs a reason for status {status!r}")
        if status == "failed":
            if not isinstance(cell.get("run_url"), str) or not cell["run_url"].startswith("https://github.com/"):
                errors.append(f"matrix.cells[{target_id}|{mode_id}] failed without a GitHub run_url")
        if status == "passed":
            errors.extend(_passed_refusal(f"matrix.cells[{target_id}|{mode_id}]"))
            if INSTALLED_UPGRADE_VERIFIABLE:
                if not isinstance(cell.get("run_url"), str) or not cell["run_url"].startswith("https://github.com/"):
                    errors.append(f"matrix.cells[{target_id}|{mode_id}] passed without a GitHub run_url")
                if not isinstance(cell.get("startup_version"), str) or not SEMVER.fullmatch(cell["startup_version"]):
                    errors.append(f"matrix.cells[{target_id}|{mode_id}] passed without a startup_version")
    expected_cells = {(target, mode) for target in EXPECTED_TARGETS for mode in EXPECTED_MODES}
    for target, mode in sorted(expected_cells - seen_cells):
        errors.append(f"missing cell: {target}|{mode}")

    builds = _require_mapping(root.get("builds"), "matrix.builds", errors)
    if builds:
        status = _require_string(builds.get("status"), "matrix.builds.status", errors)
        if status and status not in VALID_BUILD_STATUSES:
            errors.append(f"matrix.builds.status is invalid: {status!r}")
        if status in {"pending", "blocked", "failed"} and not builds.get("reason"):
            errors.append(f"matrix.builds needs a reason for status {status!r}")

    _validate_failure_modes(root, errors)
    errors.extend(find_secret_markers(root, "matrix"))
    return errors


def cell_key(target: str, mode: str) -> str:
    key = f"{target}|{mode}"
    if not CELL_KEY.fullmatch(key):
        raise HarnessError(f"invalid cell key: {key!r}")
    return key


def validate_evidence(evidence: Any, matrix: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    root = _require_mapping(evidence, "evidence", errors)
    if not root:
        return errors
    if root.get("schema") != SCHEMA:
        errors.append(f"evidence.schema must be {SCHEMA}")
    if root.get("kind") != EVIDENCE_KIND:
        errors.append(f"evidence.kind must be {EVIDENCE_KIND!r}")
    matrix_cells = {
        cell_key(cell["target"], cell["mode"])
        for cell in matrix.get("cells", [])
        if isinstance(cell, dict) and "target" in cell and "mode" in cell
    }
    cells = _require_mapping(root.get("cells", {}), "evidence.cells", errors)
    for key, raw in cells.items():
        if key not in matrix_cells:
            errors.append(f"evidence has unknown cell {key!r}")
            continue
        cell = _require_mapping(raw, f"evidence.cells[{key}]", errors)
        status = _require_string(cell.get("status"), f"evidence.cells[{key}].status", errors)
        if status and status not in VALID_STATUSES:
            errors.append(f"evidence.cells[{key}].status is invalid: {status!r}")
        if status in {"blocked", "pending", "failed"}:
            if not isinstance(cell.get("reason"), str) or not cell["reason"].strip():
                errors.append(f"evidence.cells[{key}] needs a reason for status {status!r}")
        if status == "failed":
            if not isinstance(cell.get("run_url"), str) or not cell["run_url"].startswith("https://github.com/"):
                errors.append(f"evidence.cells[{key}] failed without a GitHub run_url")
        if status == "passed":
            errors.extend(_passed_refusal(f"evidence.cells[{key}]"))
            if INSTALLED_UPGRADE_VERIFIABLE:
                if not isinstance(cell.get("run_url"), str) or not cell["run_url"].startswith("https://github.com/"):
                    errors.append(f"evidence.cells[{key}] passed without a GitHub run_url")
                if not isinstance(cell.get("startup_version"), str) or not SEMVER.fullmatch(cell["startup_version"]):
                    errors.append(f"evidence.cells[{key}] passed without a startup_version")
    builds = _require_mapping(root.get("builds", {}), "evidence.builds", errors)
    for target, raw in builds.items():
        if target not in EXPECTED_TARGETS:
            errors.append(f"evidence.builds has unknown target {target!r}")
            continue
        result = _require_mapping(raw, f"evidence.builds[{target}]", errors)
        status = _require_string(result.get("status"), f"evidence.builds[{target}].status", errors)
        if status and status not in VALID_BUILD_STATUSES:
            errors.append(f"evidence.builds[{target}].status is invalid: {status!r}")
        if status in {"pending", "blocked", "failed"} and not result.get("reason"):
            errors.append(f"evidence.builds[{target}] needs a reason for status {status!r}")
        if status == "built-not-installed":
            for side in ("old", "new"):
                entry = _require_mapping(result.get(side), f"evidence.builds[{target}].{side}", errors)
                for field in ("ref", "version", "payload", "sha256"):
                    _require_string(entry.get(field), f"evidence.builds[{target}].{side}.{field}", errors)
                version = entry.get("version")
                if isinstance(version, str) and not SEMVER.fullmatch(version):
                    errors.append(f"evidence.builds[{target}].{side}.version must be semver")
            if result.get("old", {}).get("version") == result.get("new", {}).get("version"):
                errors.append(f"evidence.builds[{target}] old/new versions must differ")
    errors.extend(find_secret_markers(root, "evidence"))
    return errors


def validate_build_evidence(evidence: Any, matrix: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    root = _require_mapping(evidence, "build_evidence", errors)
    if not root:
        return errors
    if root.get("schema") != SCHEMA:
        errors.append(f"build_evidence.schema must be {SCHEMA}")
    if root.get("kind") != BUILD_EVIDENCE_KIND:
        errors.append(f"build_evidence.kind must be {BUILD_EVIDENCE_KIND!r}")
    target = _require_string(root.get("target"), "build_evidence.target", errors)
    if target and target not in EXPECTED_TARGETS:
        errors.append(f"build_evidence.target is unknown: {target!r}")
    if root.get("status") != "built-not-installed":
        errors.append("build_evidence.status must be 'built-not-installed'")
    for field in ("installed", "launched", "upgraded"):
        if root.get(field) is not False:
            errors.append(f"build_evidence.{field} must be false")
    for side in ("old", "new"):
        entry = _require_mapping(root.get(side), f"build_evidence.{side}", errors)
        for field in ("requested_ref", "version", "payload", "payload_sha256"):
            _require_string(entry.get(field), f"build_evidence.{side}.{field}", errors)
        version = entry.get("version")
        if isinstance(version, str) and not SEMVER.fullmatch(version):
            errors.append(f"build_evidence.{side}.version must be semver")
        digest = entry.get("payload_sha256")
        if isinstance(digest, str) and not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"build_evidence.{side}.payload_sha256 must be 64 lowercase hex")
        if not isinstance(entry.get("payload_bytes"), int) or entry.get("payload_bytes", 0) <= 0:
            errors.append(f"build_evidence.{side}.payload_bytes must be positive")
        if target:
            expected = payload_name(target, entry.get("version", "")) if isinstance(entry.get("version"), str) else ""
            if expected and entry.get("payload") != expected:
                errors.append(f"build_evidence.{side}.payload must be {expected!r}")
    old = root.get("old") if isinstance(root.get("old"), dict) else {}
    new = root.get("new") if isinstance(root.get("new"), dict) else {}
    if old.get("version") == new.get("version"):
        errors.append("build_evidence old/new versions must differ")
    if old.get("payload") == new.get("payload"):
        errors.append("build_evidence old/new payload names must differ")
    if old.get("payload_sha256") == new.get("payload_sha256"):
        errors.append("build_evidence old/new payload digests must differ")
    if old.get("requested_ref") == new.get("requested_ref"):
        errors.append("build_evidence old/new commits must differ")
    if not isinstance(root.get("non_claims"), list) or not root["non_claims"]:
        errors.append("build_evidence.non_claims must be a non-empty list")
    errors.extend(find_secret_markers(root, "build_evidence"))
    return errors


def validate_build_side_evidence(evidence: Any, matrix: dict[str, Any]) -> list[str]:
    """Validate one side (old or new) of a two-version build.

    Old and new are built on separate fresh hosted runners, so each job can only
    prove its own side. Pairing is by the target + side labels.
    """
    errors: list[str] = []
    root = _require_mapping(evidence, "build_side_evidence", errors)
    if not root:
        return errors
    if root.get("schema") != SCHEMA:
        errors.append(f"build_side_evidence.schema must be {SCHEMA}")
    if root.get("kind") != BUILD_SIDE_EVIDENCE_KIND:
        errors.append(f"build_side_evidence.kind must be {BUILD_SIDE_EVIDENCE_KIND!r}")
    target = _require_string(root.get("target"), "build_side_evidence.target", errors)
    if target and target not in EXPECTED_TARGETS:
        errors.append(f"build_side_evidence.target is unknown: {target!r}")
    side = _require_string(root.get("side"), "build_side_evidence.side", errors)
    if side and side not in ("old", "new"):
        errors.append(f"build_side_evidence.side must be 'old' or 'new', got {side!r}")
    if root.get("status") != "built-not-installed":
        errors.append("build_side_evidence.status must be 'built-not-installed'")
    for field in ("installed", "launched", "upgraded"):
        if root.get(field) is not False:
            errors.append(f"build_side_evidence.{field} must be false")
    requested_ref = _require_string(root.get("requested_ref"), "build_side_evidence.requested_ref", errors)
    if requested_ref and not FULL_SHA.fullmatch(requested_ref):
        errors.append("build_side_evidence.requested_ref must be a 40- or 64-hex commit")
    version = _require_string(root.get("version"), "build_side_evidence.version", errors)
    if version and not SEMVER.fullmatch(version):
        errors.append("build_side_evidence.version must be semver")
    if side in ("old", "new") and version:
        expected_version = matrix[side]["version"]
        if version != expected_version:
            errors.append(
                f"build_side_evidence.version is {version!r}, expected matrix.{side}.version {expected_version!r}"
            )
    if side == "old" and requested_ref and requested_ref != matrix["old"]["ref"]:
        errors.append("build_side_evidence.requested_ref must match the pinned matrix.old.ref")
    digest = root.get("payload_sha256")
    if isinstance(digest, str) and not re.fullmatch(r"[0-9a-f]{64}", digest):
        errors.append("build_side_evidence.payload_sha256 must be 64 lowercase hex")
    if not isinstance(root.get("payload_bytes"), int) or root.get("payload_bytes", 0) <= 0:
        errors.append("build_side_evidence.payload_bytes must be positive")
    payload = _require_string(root.get("payload"), "build_side_evidence.payload", errors)
    if target and version and payload:
        expected_payload = payload_name(target, version)
        if payload != expected_payload:
            errors.append(f"build_side_evidence.payload must be {expected_payload!r}")
    if not isinstance(root.get("non_claims"), list) or not root["non_claims"]:
        errors.append("build_side_evidence.non_claims must be a non-empty list")
    errors.extend(find_secret_markers(root, "build_side_evidence"))
    return errors


def summary_of(errors: list[str]) -> str:
    return "\n".join(f"FAIL  {error}" for error in errors)


def run_url_from_env(env: dict[str, str] | None = None) -> str | None:
    env = os.environ if env is None else env
    server = env.get("GITHUB_SERVER_URL")
    repository = env.get("GITHUB_REPOSITORY")
    run_id = env.get("GITHUB_RUN_ID")
    attempt = env.get("GITHUB_RUN_ATTEMPT")
    if not server or not repository or not run_id:
        return None
    suffix = f"/attempts/{attempt}" if attempt and attempt != "1" else ""
    return f"{server}/{repository}/actions/runs/{run_id}{suffix}"


def md_escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def _display_status(status: str) -> str:
    """Never render a placeholder `passed` result as a pass in this slice."""
    if status == "passed" and not INSTALLED_UPGRADE_VERIFIABLE:
        return "blocked (not verifiable)"
    return status


def render_markdown(
    matrix: dict[str, Any],
    evidence: dict[str, Any] | None = None,
    *,
    run_url: str | None = None,
    local: bool = False,
) -> str:
    old = matrix["old"]
    new = matrix["new"]
    targets = matrix["targets"]
    modes = matrix["modes"]
    evidence_cells = (evidence or {}).get("cells", {})
    evidence_builds = (evidence or {}).get("builds", {})
    lines: list[str] = []
    if local:
        lines.extend(
            [
                "> **LOCAL HARNESS RUN — NOT ACCEPTANCE EVIDENCE.** This output was produced outside GitHub-hosted runners.",
                "",
            ]
        )
    lines.extend(
        [
            "### Cross-version run matrix (V)",
            "",
            f"- old build: `{old['version']}` at `{old['ref']}`",
            f"- new build: `{new['version']}` at `{new['ref']}`",
            "- installed upgrade is **not claimed** by this harness; a synthesized baseline or a package build is not a pass.",
        ]
    )
    if run_url:
        lines.append(f"- run: {run_url}")
    lines.extend(["", "| Target | " + " | ".join(md_escape(mode["label"]) for mode in modes) + " |"])
    lines.append("| --- | " + " | ".join("---" for _ in modes) + " |")
    for target in targets:
        row = [f"**{md_escape(target['label'])}**"]
        for mode in modes:
            key = cell_key(target["id"], mode["id"])
            result = evidence_cells.get(key, {})
            status = result.get("status") or next(
                cell["status"]
                for cell in matrix["cells"]
                if cell["target"] == target["id"] and cell["mode"] == mode["id"]
            )
            row.append(_display_status(status))
        lines.append("| " + " | ".join(row) + " |")
    lines.extend(["", "#### Build evidence", ""])
    if evidence_builds:
        lines.extend(
            [
                "| Target | old payload | new payload | distinct versions | status |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for target in targets:
            result = evidence_builds.get(target["id"])
            if not result:
                lines.append(f"| {md_escape(target['label'])} | — | — | — | pending |")
                continue
            old_payload = result.get("old", {}).get("payload", "—")
            new_payload = result.get("new", {}).get("payload", "—")
            lines.append(
                f"| {md_escape(target['label'])} | `{md_escape(old_payload)}` | `{md_escape(new_payload)}` | "
                f"{'yes' if result.get('old', {}).get('version') != result.get('new', {}).get('version') else 'no'} | "
                f"{md_escape(result.get('status', 'pending'))} |"
            )
    else:
        builds = matrix.get("builds", {})
        lines.append(f"- status: **{builds.get('status', 'pending')}**")
        if builds.get("reason"):
            lines.append(f"- reason: {builds['reason']}")
        for non_claim in builds.get("non_claims", []):
            lines.append(f"- not claimed: {non_claim}")

    failure_modes = matrix.get("failure_modes", [])
    if failure_modes:
        lines.extend(
            [
                "",
                "#### Planned failure injection (no result claimed)",
                "",
                "| Scenario | Status | Reason |",
                "| --- | --- | --- |",
            ]
        )
        for mode in failure_modes:
            lines.append(
                f"| {md_escape(mode.get('label', mode.get('id', '?')))} | "
                f"{md_escape(mode.get('status', 'pending'))} | {md_escape(mode.get('reason', ''))} |"
            )

    lines.extend(["", "<details><summary>Cell status and unverified reasons</summary>", ""])
    for target in targets:
        for mode in modes:
            key = cell_key(target["id"], mode["id"])
            result = evidence_cells.get(key, {})
            status = result.get("status") or next(
                cell["status"]
                for cell in matrix["cells"]
                if cell["target"] == target["id"] and cell["mode"] == mode["id"]
            )
            reason = result.get("reason") or next(
                cell.get("reason", "")
                for cell in matrix["cells"]
                if cell["target"] == target["id"] and cell["mode"] == mode["id"]
            )
            extra = ""
            if result.get("run_url"):
                extra += f" run: {result['run_url']}"
            if result.get("startup_version"):
                extra += f" startup_version: {result['startup_version']}"
            lines.append(f"- `{target['id']}|{mode['id']}`: **{_display_status(status)}** — {reason}{extra}")
    lines.extend(["", "</details>", ""])
    lines.extend(
        [
            "#### Explicit non-claims",
            "",
            "- No installed package was launched, upgraded, or rolled back by this harness.",
            "- No real client config, credential, keychain item, or production update source is read or written.",
            "- Windows NSIS execution is not attempted because it writes outside the isolated roots.",
            "- Installed upgrade cells remain blocked until U/I/J (and #17 for undo) land.",
            "",
        ]
    )
    return "\n".join(lines)


def append_summary(path: Path | None, markdown: str) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(markdown)
        if not markdown.endswith("\n"):
            stream.write("\n")


def ensure_hosted(env: dict[str, str] | None = None) -> None:
    env = os.environ if env is None else env
    if env.get("GITHUB_ACTIONS") != "true":
        raise HarnessError("refusing hosted work outside GitHub Actions")
    if env.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise HarnessError("refusing to run on a non GitHub-hosted runner")
    if env.get("GITHUB_HEAD_REF"):
        raise HarnessError("refusing to run from a pull-request head ref")
    if str(env.get("GITHUB_EVENT_NAME", "")).startswith("pull_request"):
        raise HarnessError("refusing to run for a pull_request event")


def _machine_matches(target: dict[str, Any], system: str, machine: str) -> bool:
    expected_system = "Darwin" if target["os"] == "macOS" else "Windows"
    if system != expected_system:
        return False
    machine = machine.lower()
    if target["os"] == "macOS":
        return machine == ("arm64" if target["arch"] == "arm64" else "x86_64")
    return machine in ({"arm64", "aarch64"} if target["arch"] == "arm64" else {"amd64", "x86_64"})


def check_runner_target(target_id: str, system: str | None = None, machine: str | None = None) -> None:
    target = EXPECTED_TARGETS.get(target_id)
    if target is None:
        raise HarnessError(f"unknown target: {target_id!r}")
    system = platform.system() if system is None else system
    machine = platform.machine() if machine is None else machine
    if not _machine_matches(target, system, machine):
        raise HarnessError(
            f"target {target_id} requires {target['os']} {target['arch']}, got {system} {machine}"
        )


def check_root(raw: str | os.PathLike[str], *, local: bool, create: bool) -> Path:
    root = Path(raw)
    if not root.is_absolute():
        raise HarnessError(f"--root must be absolute: {root}")
    if root == Path(root.anchor):
        raise HarnessError("--root must not be a filesystem root")
    if not root.name.startswith("alloto-upgrade-v-"):
        raise HarnessError("--root basename must start with 'alloto-upgrade-v-'")
    if local:
        allowed = Path(tempfile.gettempdir()).resolve()
    else:
        runner_temp = os.environ.get("RUNNER_TEMP")
        if not runner_temp:
            raise HarnessError("RUNNER_TEMP is required on a hosted runner")
        allowed = Path(runner_temp).resolve()
    absolute = Path(os.path.abspath(root))
    if absolute.exists() or absolute.is_symlink():
        if absolute.is_symlink():
            raise HarnessError(f"refusing symlinked --root: {absolute}")
        resolved = absolute.resolve(strict=True)
    else:
        parent = absolute.parent
        if parent.is_symlink():
            raise HarnessError(f"refusing symlinked --root parent: {parent}")
        if not parent.is_dir():
            raise HarnessError(f"--root parent is not a directory: {parent}")
        resolved = parent.resolve(strict=True) / absolute.name
    try:
        resolved.relative_to(allowed)
    except ValueError as exc:
        raise HarnessError(f"--root must stay under {allowed}: {resolved}") from exc
    if resolved.exists():
        if not resolved.is_dir():
            raise HarnessError(f"--root is not a directory: {resolved}")
        if any(resolved.iterdir()):
            raise HarnessError(f"--root must be empty: {resolved}")
    if create and not resolved.exists():
        resolved.mkdir(mode=0o700)
    if resolved.exists():
        os.chmod(resolved, 0o700)
    return resolved


def build_plan(matrix: dict[str, Any], target_id: str | None = None) -> dict[str, Any]:
    if target_id is not None and target_id not in EXPECTED_TARGETS:
        raise HarnessError(f"unknown target: {target_id!r}")
    target_ids = [target_id] if target_id else list(EXPECTED_TARGETS)
    payloads = []
    for current in target_ids:
        payloads.append(
            {
                "target": current,
                "runner": EXPECTED_TARGETS[current]["runner"],
                "old": payload_name(current, matrix["old"]["version"]),
                "new": payload_name(current, matrix["new"]["version"]),
            }
        )
    return {
        "schema": SCHEMA,
        "kind": PLAN_KIND,
        "status": "planned-not-built",
        "old": {"ref": matrix["old"]["ref"], "version": matrix["old"]["version"]},
        "new": {"ref": matrix["new"]["ref"], "version": matrix["new"]["version"]},
        "distinct_versions": matrix["old"]["version"] != matrix["new"]["version"],
        "payloads": payloads,
        "non_claims": [
            "No build was executed by this plan.",
            "No package is installed, launched, or upgraded.",
            "The two versions differ by injected packaging version only; product behavior is not claimed.",
        ],
    }


def _baseline_profiles(synthetic_key: str) -> dict[str, Any]:
    return {
        "empty": {
            "schema": SCHEMA,
            "kind": "alloto-upgrade-synthetic-baseline",
            "profile": "empty",
            "note": "Synthetic V fixture only; not the product preference format and never written to a real client path.",
            "language": None,
            "model": None,
            "auto_sync_models": False,
            "auto_update": False,
            "remember_api_key": False,
            "saved_key": False,
            "target_scope": None,
        },
        "existing": {
            "schema": SCHEMA,
            "kind": "alloto-upgrade-synthetic-baseline",
            "profile": "existing",
            "note": "Synthetic V fixture only; not the product preference format and never written to a real client path.",
            "language": "zh-Hans",
            "model": "claude-sonnet-4-5",
            "auto_sync_models": True,
            "auto_update": True,
            "remember_api_key": True,
            "saved_key": True,
            "target_scope": "user",
            "synthetic_api_key_sha256": sha256_bytes(synthetic_key.encode("utf-8")),
            "client_config": "not synthesized; real client config and undo await #17 and J",
        },
    }


def prepare(
    matrix: dict[str, Any],
    root: Path,
    *,
    local: bool,
    target_id: str | None = None,
    summary: Path | None = None,
) -> dict[str, Any]:
    if target_id is not None:
        check_runner_target(target_id)
    synthetic_key = "alloto-synthetic-not-a-key-" + secrets.token_urlsafe(32)
    baselines = _baseline_profiles(synthetic_key)
    baseline_dir = root / "baseline"
    witness_dir = root / "witness"
    logs_dir = root / "logs"
    for directory in (baseline_dir, witness_dir, logs_dir):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
    synthetic_key_path = baseline_dir / "synthetic-api-key.txt"
    _write_text(synthetic_key_path, synthetic_key + "\n", mode=0o600)
    for name, profile in baselines.items():
        write_json(baseline_dir / f"{name}.json", profile, mode=0o600)

    run_context = {
        "schema": SCHEMA,
        "kind": "alloto-upgrade-harness-run",
        "local_only": local,
        "target": target_id,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "github": {
            "run_url": run_url_from_env(),
            "sha": os.environ.get("GITHUB_SHA"),
            "runner_os": os.environ.get("RUNNER_OS"),
            "runner_arch": os.environ.get("RUNNER_ARCH"),
        },
    }
    write_json(root / "marker.json", run_context, mode=0o600)

    manifest = {
        "schema": SCHEMA,
        "kind": "alloto-upgrade-local-manifest-test-only",
        "production": False,
        "old": {
            "ref": matrix["old"]["ref"],
            "version": matrix["old"]["version"],
            "payloads": {
                target: payload_name(target, matrix["old"]["version"])
                for target in EXPECTED_TARGETS
            },
        },
        "new": {
            "ref": matrix["new"]["ref"],
            "version": matrix["new"]["version"],
            "payloads": {
                target: payload_name(target, matrix["new"]["version"])
                for target in EXPECTED_TARGETS
            },
        },
    }
    signature_key = secrets.token_bytes(32)
    signature_key_path = witness_dir / "test-signature.key"
    _write_text(signature_key_path, signature_key.hex() + "\n", mode=0o600)
    signature = hmac.new(signature_key, canonical_json_bytes(manifest), hashlib.sha256).hexdigest()
    manifest["test_signature"] = {
        "kind": "hmac-sha256-test-witness-not-updater-ed25519",
        "value": signature,
        "production": False,
        "verified": False,
    }
    # Recompute from the signed bytes, exactly as a later check would.
    signed_payload = dict(manifest)
    signed_payload.pop("test_signature")
    recomputed = hmac.new(signature_key, canonical_json_bytes(signed_payload), hashlib.sha256).hexdigest()
    manifest["test_signature"]["verified"] = hmac.compare_digest(recomputed, signature)
    manifest_path = witness_dir / "local-manifest.json"
    write_json(manifest_path, manifest, mode=0o600)
    if not manifest["test_signature"]["verified"]:
        raise HarnessError("local test signature did not verify")

    plan = build_plan(matrix, target_id)
    write_json(witness_dir / "build-plan.json", plan, mode=0o600)
    witness = {
        "schema": SCHEMA,
        "kind": "alloto-upgrade-witness",
        "local_only": local,
        "baseline_empty_sha256": sha256_file(baseline_dir / "empty.json"),
        "baseline_existing_sha256": sha256_file(baseline_dir / "existing.json"),
        "synthetic_api_key_sha256": baselines["existing"]["synthetic_api_key_sha256"],
        "local_manifest_sha256": sha256_file(manifest_path),
        "test_signature_kind": manifest["test_signature"]["kind"],
        "test_signature_verified": manifest["test_signature"]["verified"],
        "real_client_config_written": False,
        "installed_upgrade_attempted": False,
    }
    write_json(witness_dir / "witness.json", witness, mode=0o600)

    run = {
        "kind": "prepare",
        "target": target_id or "all",
        "local": local,
        "root": str(root),
        "old": f"{matrix['old']['version']}@{matrix['old']['ref']}",
        "new": f"{matrix['new']['version']}@{matrix['new']['ref']}",
        "baseline_empty_sha256": witness["baseline_empty_sha256"],
        "baseline_existing_sha256": witness["baseline_existing_sha256"],
        "synthetic_api_key_sha256": witness["synthetic_api_key_sha256"],
        "local_manifest_sha256": witness["local_manifest_sha256"],
        "test_signature_verified": witness["test_signature_verified"],
        "build_plan_status": plan["status"],
        "run_url": run_context["github"]["run_url"],
        "local_only": local,
    }
    markdown = [
        f"### Upgrade harness baseline prepared: {run['target']}",
        "",
        f"- old/new: `{run['old']}` -> `{run['new']}` (distinct versions)",
        f"- baseline `empty` sha256: `{run['baseline_empty_sha256']}`",
        f"- baseline `existing` sha256: `{run['baseline_existing_sha256']}`",
        f"- synthetic key witness sha256: `{run['synthetic_api_key_sha256']}` (key material stays in a 0600 temp file; never used)",
        f"- local manifest sha256: `{run['local_manifest_sha256']}`",
        f"- test signature: `hmac-sha256-test-witness-not-updater-ed25519`, verified={run['test_signature_verified']}",
        f"- build plan: {run['build_plan_status']}",
        "- isolation: writes stayed under the explicit disposable root; no real client config or credential was touched",
        "- installed upgrade: **blocked** (not attempted, not passed; see matrix)",
    ]
    if local:
        markdown.insert(1, "> **LOCAL ONLY — NOT ACCEPTANCE EVIDENCE.**")
    if run["run_url"]:
        markdown.insert(2, f"> Run: {run['run_url']}")
    append_summary(summary, "\n".join(markdown) + "\n\n")
    return run


def record(
    matrix: dict[str, Any],
    evidence_path: Path,
    *,
    target: str,
    mode: str,
    status: str,
    reason: str | None,
    run_url: str | None,
    startup_version: str | None,
    artifact_url: str | None,
) -> dict[str, Any]:
    if status not in VALID_STATUSES:
        raise HarnessError(f"invalid status: {status!r}")
    if status == "passed" and not INSTALLED_UPGRADE_VERIFIABLE:
        raise HarnessError(
            "status 'passed' is refused: installed upgrade cannot be verified in this slice, so even a "
            "GitHub --run-url and a matching semver are not acceptance evidence. Record 'blocked' with a reason."
        )
    key = cell_key(target, mode)
    valid_keys = {
        cell_key(cell["target"], cell["mode"])
        for cell in matrix.get("cells", [])
        if isinstance(cell, dict)
    }
    if key not in valid_keys:
        raise HarnessError(f"unknown matrix cell: {key}")
    if status in {"blocked", "pending", "failed"} and not (reason and reason.strip()):
        raise HarnessError(f"status {status!r} requires --reason")
    if status == "failed" and not (run_url and run_url.startswith("https://github.com/")):
        raise HarnessError("status 'failed' requires a GitHub --run-url")
    if status == "passed":
        if not (run_url and run_url.startswith("https://github.com/")):
            raise HarnessError("status 'passed' requires a GitHub --run-url")
        if not (startup_version and SEMVER.fullmatch(startup_version)):
            raise HarnessError("status 'passed' requires --startup-version")
    evidence: dict[str, Any] = {"schema": SCHEMA, "kind": EVIDENCE_KIND, "cells": {}, "builds": {}}
    if evidence_path.exists():
        evidence = load_json(evidence_path)
        if not isinstance(evidence, dict):
            raise HarnessError("existing evidence is not an object")
        evidence.setdefault("cells", {})
        evidence.setdefault("builds", {})
    evidence["cells"][key] = {
        "status": status,
        "reason": reason or "",
        "run_url": run_url or "",
        "startup_version": startup_version or "",
        "artifact_url": artifact_url or "",
        "old_ref": matrix["old"]["ref"],
        "new_ref": matrix["new"]["ref"],
    }
    errors = validate_evidence(evidence, matrix)
    if errors:
        raise HarnessError(summary_of(errors))
    write_json(evidence_path, evidence, mode=0o600)
    return evidence


def _load_valid_matrix(path: Path) -> dict[str, Any]:
    matrix = load_json(path)
    errors = validate_matrix(matrix)
    if errors:
        raise HarnessError(summary_of(errors))
    return matrix


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate", help="validate the committed run matrix")
    validate_parser.add_argument("--evidence", type=Path, help="also validate a recorded evidence file")

    render_parser = subparsers.add_parser("render", help="render the matrix as Markdown")
    render_parser.add_argument("--evidence", type=Path)
    render_parser.add_argument("--github-summary", type=Path)
    render_parser.add_argument("--local", action="store_true")

    prepare_parser = subparsers.add_parser("prepare", help="write synthesized baselines and a build plan")
    prepare_parser.add_argument("--root", required=True)
    prepare_parser.add_argument("--target")
    prepare_parser.add_argument("--github-summary", type=Path)
    prepare_parser.add_argument("--local", action="store_true")

    plan_parser = subparsers.add_parser("plan", help="write only the two-version build plan")
    plan_parser.add_argument("--root", required=True)
    plan_parser.add_argument("--target")
    plan_parser.add_argument("--github-summary", type=Path)
    plan_parser.add_argument("--local", action="store_true")

    record_parser = subparsers.add_parser("record", help="record one cell result outside the committed matrix")
    record_parser.add_argument("--evidence", type=Path, required=True)
    record_parser.add_argument("--target", required=True)
    record_parser.add_argument("--mode", required=True)
    record_parser.add_argument("--status", required=True)
    record_parser.add_argument("--reason")
    record_parser.add_argument("--run-url")
    record_parser.add_argument("--startup-version")
    record_parser.add_argument("--artifact-url")

    args = parser.parse_args(argv)
    try:
        matrix = _load_valid_matrix(args.matrix)
        if args.command == "validate":
            print(
                f"PASS  upgrade matrix: {len(matrix['targets'])} targets x {len(matrix['modes'])} modes, "
                f"old {matrix['old']['version']} / new {matrix['new']['version']}"
            )
            if args.evidence:
                evidence = load_json(args.evidence)
                errors = validate_evidence(evidence, matrix)
                if errors:
                    print(summary_of(errors), file=sys.stderr)
                    return 1
                print(f"PASS  evidence: {args.evidence}")
            return 0
        if args.command == "render":
            evidence = None
            if args.evidence:
                evidence = load_json(args.evidence)
                errors = validate_evidence(evidence, matrix)
                if errors:
                    print(summary_of(errors), file=sys.stderr)
                    return 1
            markdown = render_markdown(matrix, evidence, run_url=run_url_from_env(), local=args.local)
            print(markdown)
            append_summary(args.github_summary, markdown + "\n")
            return 0
        if args.command == "prepare":
            local = args.local
            if local:
                pass
            else:
                ensure_hosted()
            root = check_root(args.root, local=local, create=True)
            prepare(matrix, root, local=local, target_id=args.target, summary=args.github_summary)
            return 0
        if args.command == "plan":
            local = args.local or os.environ.get("GITHUB_ACTIONS") != "true"
            root = check_root(args.root, local=local, create=True)
            plan = build_plan(matrix, args.target)
            write_json(root / "build-plan.json", plan, mode=0o600)
            if args.github_summary:
                append_summary(
                    args.github_summary,
                    f"### Two-version build plan: {args.target or 'all'}\n\n"
                    f"- status: **{plan['status']}**\n"
                    f"- old: `{plan['old']['version']}` at `{plan['old']['ref']}`\n"
                    f"- new: `{plan['new']['version']}` at `{plan['new']['ref']}`\n"
                    "- nothing was built, installed, or launched by this plan\n\n",
                )
            return 0
        if args.command == "record":
            record(
                matrix,
                args.evidence,
                target=args.target,
                mode=args.mode,
                status=args.status,
                reason=args.reason,
                run_url=args.run_url,
                startup_version=args.startup_version,
                artifact_url=args.artifact_url,
            )
            print(f"recorded {args.target}|{args.mode} -> {args.status} in {args.evidence}")
            return 0
    except HarnessError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
