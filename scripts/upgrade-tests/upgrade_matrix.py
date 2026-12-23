#!/usr/bin/env python3
"""V cross-version harness: matrix, baseline, witnesses, evidence.

This tool never installs, launches, or upgrades a product package. It has four
jobs:

* validate the committed run matrix (four hosted targets x four upgrade modes),
* render the matrix and any recorded evidence into a job summary,
* prepare synthesized blank/existing baselines plus a local test manifest and
  test signature under an explicit disposable root, and
* record a later check result without editing the committed matrix.

prepare/plan writes stay below the explicit --root; record writes only the
explicit evidence file. The tool refuses a root outside RUNNER_TEMP on a
GitHub-hosted runner (or outside the system temp directory in local, explicitly
non-evidence mode), refuses symlinks, and never writes client config,
credentials, or a real user path.

Each of the 16 installed-upgrade cells records three independent checks:
Settings, Key, and install/relaunch. A whole cell is `passed` only when every
applicable check has sufficient evidence *and* all three checks cite one common
exact old/new source pair (two distinct commits, or one commit with two
explicit version stamps). Local and hosted checks may coexist in a cell, but
differing pairs never make a whole pass. Until then a cell derives `pending`;
the four post-upgrade-undo cells derive `blocked` only while a setup write gate
is closed. The committed matrix records that gate open on main baseline #97, so
those four cells are `pending` for their own evidence and #17, not gate-blocked.
The only macOS Key pass is the independent hosted signed old/new isolated probe
pair from run 51054669860 (old 0a8c74b -> new 7c39d64); no historical probe,
#87 fixture, or #91 smoke is a Key pass.

On macOS, a Key check passes only on signed old/new isolated probes that use
the synthetic identifier `ai.alloto.desktop.keychain-test`, read the same
synthetic item silently across both signed versions, and prove removal plus
absence. Re-authorization, re-entry, and refusal are a manual fallback and stay
a non-pass (`blocked`/`pending` with a reason) on macOS. The old
`passed-reauth` classification remains for non-macOS Key checks only. The OS
authorization prompt is manual, and no production credential or real user data
may be used. Evidence is either an exact GitHub-hosted Actions run URL or a
local evidence path, always paired with exact source provenance; an empty
evidence reference is rejected. A build, a synthetic fixture (#87), or a hosted
smoke (#91) is not ordinary cross-version Key proof. The four
post-upgrade-undo cells stay `pending` until #17 and their own evidence land;
the setup write gate itself is verified open at main baseline #97
(e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0), where both
core and desktop CLI `SETUP_WRITES_AVAILABLE` are true. Imported evidence still
may not invent a passing check without that evidence. The
per-macOS-architecture signing and notarization status is recorded outside the
16 cells. macOS x64 has one independent hosted Developer ID signature,
notarization/staple, and Gatekeeper assessment pass from run 51054669860 at old
0a8c74b -> new 7c39d64; macOS ARM64 stays blocked because no ARM64 signing
result exists. A transient #90 run is not Apple signing or notarization.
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

# Installed upgrade results are now verifiable, but only through the explicit
# per-check evidence below. A run URL or matching semver by itself is still not
# acceptance evidence.
INSTALLED_UPGRADE_VERIFIABLE = True

VALID_STATUSES = {"blocked", "pending", "failed", "passed", "passed-reauth"}
VALID_CHECK_STATUSES = {"blocked", "pending", "failed", "passed", "passed-reauth"}
VALID_BUILD_STATUSES = {"pending", "blocked", "failed", "planned-not-built", "built-not-installed"}
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
FULL_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
CELL_KEY = re.compile(r"^[a-z0-9-]+\|[a-z0-9-]+$")
HOSTED_RUN_URL = re.compile(
    r"^https://github\.com/[^/\s]+/[^/\s]+/actions/runs/[1-9]\d*(?:/attempts/[1-9]\d*)?$"
)
RELATIVE_PATH = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")

CHECK_IDS = ("settings", "key", "install-relaunch")
CHECK_LABELS = {
    "settings": "Settings",
    "key": "Key",
    "install-relaunch": "install/relaunch",
}
EVIDENCE_KINDS = ("hosted-actions", "local-path")
KEY_PROMPT_VALUES = ("none", "authorization", "re-enter")

# macOS Key passes are only accepted from signed isolated probes that share one
# synthetic keychain item across the old and new signed builds, then prove the
# item is gone. Re-authorization/re-entry/refusal stay a manual non-pass there.
KEYCHAIN_TEST_IDENTIFIER = "ai.alloto.desktop.keychain-test"
KEY_PROBE_KIND = "signed-isolated-probes"
KEY_PROBE_FIELDS = ("signed_old", "signed_new", "same_synthetic_item", "removal_absent")

# Admitted hosted runs whose same-source evidence uses one installer commit plus
# a separate harness commit. The run URL alone is not provenance: each bound run
# must cite these exact fields, so omitting harness_ref or substituting the
# harness commit for the installer source cannot pass.
HOSTED_RUN_SOURCE_BINDINGS = {
    "https://github.com/alloto-ai/alloto-desktop/actions/runs/51223260749": {
        "run_id": "51223260749",
        "ref": "5a3f4639fd841da91439c7899a88cc916418309f7dd3333cc04b96881436b408",
        "old_version": "0.1.0",
        "new_version": "0.1.1",
        "harness_ref": "bf521dfd1e530234437d714a2bae1ee59e3a49f8baf51c5f9366c823f74de010",
    },
}

# Signing/notarization is tracked outside the 16 cells. macOS x64 carries one
# independent hosted Developer ID/notarization/Gatekeeper pass from run
# 51054669860 at old 0a8c74b -> new 7c39d64; macOS ARM64 remains blocked because
# no ARM64 signing result exists.
SIGNING_TARGETS = ("macos-arm64", "macos-x64")
VALID_SIGNING_STATUSES = {"blocked", "pending", "failed", "passed"}
SIGNING_GATEKEEPER_VALUES = {"assessments_enabled"}
SIGNING_GATEKEEPER_ASSESSMENT_VALUES = {"notarized_developer_id"}

# The setup write gate is a product flag, not matrix evidence. It is verified
# open at main baseline #97, where both core and desktop CLI
# SETUP_WRITES_AVAILABLE are true. This branch records that baseline without
# changing product code. The four reversal cells are therefore pending for #17
# and their own evidence, not gate-blocked; tests retain the closed-gate branch
# with synthetic fixtures.
SETUP_WRITE_GATE_BASELINE = {
    "pr": 97,
    "ref": "e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0",
    "core_setup_writes_available": True,
    "desktop_cli_setup_writes_available": True,
}
MODE_GATES = {
    "post-upgrade-undo": {"gate": "setup-write-gate", "open": True},
}

MATRIX_CONSTRAINTS = {
    "production_user_data": False,
    "manual_authorization_separate": True,
    "system_prompt": "manual",
}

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
    """Reject `passed` only when installed upgrades are not verifiable."""
    if INSTALLED_UPGRADE_VERIFIABLE:
        return []
    return [
        f"{where} cannot be 'passed': installed upgrade is not verifiable in this slice, so even a "
        "GitHub run URL and a matching semver are not acceptance evidence; keep it blocked"
    ]


def _is_relative_path(value: str) -> bool:
    return bool(value) and bool(RELATIVE_PATH.fullmatch(value))


def _hosted_run_source_binding(run_url: str | None) -> dict[str, str] | None:
    if not isinstance(run_url, str) or not HOSTED_RUN_URL.fullmatch(run_url):
        return None
    owner, repo, _, _, run_id = run_url.split("/")[3:8]
    base = f"https://github.com/{owner.lower()}/{repo.lower()}/actions/runs/{run_id}"
    return HOSTED_RUN_SOURCE_BINDINGS.get(base)


def _validate_source_refs(
    raw: Any,
    where: str,
    errors: list[str],
    versions: tuple[str, str] | None,
    *,
    run_url: str | None = None,
) -> None:
    source = _require_mapping(raw, f"{where}.source", errors)
    stamped = any(field in source for field in ("ref", "old_version", "new_version"))
    ref_fields = ("ref",) if stamped else ("old_ref", "new_ref")
    refs = []
    for label in ref_fields:
        ref = _require_string(source.get(label), f"{where}.source.{label}", errors)
        if ref and not FULL_SHA.fullmatch(ref):
            errors.append(f"{where}.source.{label} must be a 40- or 64-hex commit")
        refs.append(ref)
    if stamped:
        if "old_ref" in source or "new_ref" in source:
            errors.append(f"{where}.source must not mix stamped and distinct-commit pairing")
        old_version = _require_string(source.get("old_version"), f"{where}.source.old_version", errors)
        new_version = _require_string(source.get("new_version"), f"{where}.source.new_version", errors)
        if versions is None:
            errors.append(f"{where}.source version stamps are only supported for matrix cell checks")
        elif old_version == new_version or (old_version, new_version) != versions:
            errors.append(f"{where}.source needs distinct old_version and new_version matching the matrix pair")
    elif refs[0] and refs[0] == refs[1]:
        errors.append(f"{where}.source.old_ref and new_ref must differ")
    harness_ref = source.get("harness_ref")
    if harness_ref is not None:
        if not isinstance(harness_ref, str) or not FULL_SHA.fullmatch(harness_ref):
            errors.append(f"{where}.source.harness_ref must be a 40- or 64-hex commit")
        elif harness_ref in refs:
            errors.append(f"{where}.source.harness_ref must not be used as an installer source commit")
    binding = _hosted_run_source_binding(run_url)
    if binding is not None:
        for field in ("ref", "old_version", "new_version", "harness_ref"):
            expected = binding[field]
            if source.get(field) != expected:
                errors.append(
                    f"{where}.source.{field} must be {expected!r} for bound hosted run {binding['run_id']}"
                )


def _validate_evidence_ref(
    raw: Any, where: str, errors: list[str], *, versions: tuple[str, str] | None = None
) -> None:
    """Accept exactly one of an HTTPS hosted Actions run or a local evidence path.

    An empty reference is not evidence: the kind, the one accepted location, and
    an exact source pair are always required.
    """
    ref = _require_mapping(raw, where, errors)
    kind = _require_string(ref.get("kind"), f"{where}.kind", errors)
    if kind and kind not in EVIDENCE_KINDS:
        errors.append(f"{where}.kind must be one of {EVIDENCE_KINDS}")
    hosted_run_url: str | None = None
    if kind == "hosted-actions":
        run_url = _require_string(ref.get("run_url"), f"{where}.run_url", errors)
        hosted_run_url = run_url
        if run_url and not HOSTED_RUN_URL.fullmatch(run_url):
            errors.append(f"{where}.run_url must be an exact HTTPS GitHub Actions run URL")
        if "path" in ref:
            errors.append(f"{where} must not carry both a hosted run URL and a local path")
    elif kind == "local-path":
        path = _require_string(ref.get("path"), f"{where}.path", errors)
        if path and not _is_relative_path(path):
            errors.append(f"{where}.path must be a relative evidence path without '..'")
        artifact = ref.get("artifact")
        if artifact is not None:
            if not isinstance(artifact, str) or not _is_relative_path(artifact):
                errors.append(f"{where}.artifact must be a relative path without '..'")
        if "run_url" in ref:
            errors.append(f"{where} must not carry both a hosted run URL and a local path")
    _validate_source_refs(ref.get("source"), where, errors, versions, run_url=hosted_run_url)


def _key_is_macos(target_id: str | None) -> bool:
    target = EXPECTED_TARGETS.get(target_id or "")
    return bool(target and target["os"] == "macOS")


def _validate_key_probe(check: dict[str, Any], where: str, errors: list[str]) -> None:
    """A macOS Key pass needs signed old/new isolated probes on one item."""
    probe = check.get("key_probe")
    if not isinstance(probe, dict):
        errors.append(
            f"{where} macOS Key pass requires key_probe signed isolated probes on "
            f"{KEYCHAIN_TEST_IDENTIFIER}"
        )
        return
    if probe.get("kind") != KEY_PROBE_KIND:
        errors.append(f"{where}.key_probe.kind must be {KEY_PROBE_KIND!r}")
    if probe.get("identifier") != KEYCHAIN_TEST_IDENTIFIER:
        errors.append(f"{where}.key_probe.identifier must be {KEYCHAIN_TEST_IDENTIFIER!r}")
    for field in KEY_PROBE_FIELDS:
        if probe.get(field) is not True:
            errors.append(
                f"{where}.key_probe.{field} must be true: macOS Key passes require signed old and new "
                "probes, the same synthetic item read silently across both, and removal plus absence proof"
            )


def _validate_key_proof(
    check: dict[str, Any], where: str, errors: list[str], target_id: str | None
) -> None:
    status = check.get("status")
    if status not in {"passed", "passed-reauth"}:
        return
    for field in ("old_item_present", "denial_preserves_old", "silent", "manual_prompt"):
        if not isinstance(check.get(field), bool):
            errors.append(f"{where}.{field} must be an explicit boolean for a Key pass")
    if check.get("production_inputs") is not False:
        errors.append(f"{where}.production_inputs must be false: no production user input is allowed")
    if check.get("old_item_present") is not True:
        errors.append(f"{where} Key pass requires proof the old Key item is still present")
    prompt = check.get("prompt")
    if prompt not in KEY_PROMPT_VALUES:
        errors.append(f"{where}.prompt must be one of {KEY_PROMPT_VALUES} for a Key pass")
    if status == "passed-reauth":
        if _key_is_macos(target_id):
            errors.append(
                f"{where} passed-reauth is a manual non-pass on macOS: re-authorization, re-entry, or "
                "refusal must be recorded as blocked/pending with a reason; only signed isolated probes on "
                f"{KEYCHAIN_TEST_IDENTIFIER} can pass"
            )
            return
        if prompt not in {"authorization", "re-enter"}:
            errors.append(f"{where} passed-reauth requires a system authorization or re-entry prompt")
        if check.get("denial_preserves_old") is not True:
            errors.append(f"{where} passed-reauth requires proof that denial preserves the old Key")
        if check.get("silent") is not False:
            errors.append(f"{where} passed-reauth must not be recorded as a silent acceptance")
        if check.get("manual_prompt") is not True:
            errors.append(f"{where} passed-reauth requires manual_prompt=true for the OS prompt")
        return
    if prompt != "none":
        errors.append(f"{where} with a user prompt must be 'passed-reauth', not 'passed'")
    if check.get("silent") is not True:
        errors.append(f"{where} silent Key pass must prove silent=true")
    if check.get("manual_prompt") is not False:
        errors.append(f"{where} silent Key pass must set manual_prompt=false")
    if _key_is_macos(target_id):
        _validate_key_probe(check, where, errors)


def _validate_check(
    raw: Any, where: str, *, check_id: str, target_id: str, versions: tuple[str, str]
) -> list[str]:
    errors: list[str] = []
    check = _require_mapping(raw, where, errors)
    if not check:
        return errors
    status = _require_string(check.get("status"), f"{where}.status", errors)
    if status and status not in VALID_CHECK_STATUSES:
        errors.append(f"{where}.status is invalid: {status!r}")
    if check_id != "key" and status == "passed-reauth":
        errors.append(
            f"{where} cannot use 'passed-reauth': that classification belongs only to the Key check"
        )
    if status in {"blocked", "pending", "failed"}:
        if not isinstance(check.get("reason"), str) or not check["reason"].strip():
            errors.append(f"{where} needs a reason for status {status!r}")
    if status in {"passed", "passed-reauth", "failed"}:
        if not isinstance(check.get("evidence"), dict):
            errors.append(f"{where} needs an evidence reference for status {status!r}")
        else:
            _validate_evidence_ref(check["evidence"], f"{where}.evidence", errors, versions=versions)
    if check_id == "key":
        _validate_key_proof(check, where, errors, target_id)
    return errors


def _evidence_source_pair(check: dict[str, Any]) -> tuple[str, ...] | None:
    evidence = check.get("evidence") if isinstance(check, dict) else None
    source = evidence.get("source") if isinstance(evidence, dict) else None
    if not isinstance(source, dict):
        return None
    fields = ("ref", "old_version", "new_version") if "ref" in source else ("old_ref", "new_ref")
    pair = tuple(source.get(field) for field in fields)
    if all(isinstance(value, str) and value for value in pair):
        return pair
    return None


def common_source_pair(checks: dict[str, Any]) -> tuple[str, ...] | None:
    """Return the one exact old/new pair shared by every applicable check."""
    pairs = {_evidence_source_pair(checks.get(check_id, {})) for check_id in CHECK_IDS}
    if None in pairs or len(pairs) != 1:
        return None
    return pairs.pop()


def derive_cell_status(checks: dict[str, Any], mode: str) -> str:
    """Derive a whole cell: failed, gate-blocked, pending, blocked, or a pass."""
    statuses = [checks[check_id].get("status") for check_id in CHECK_IDS]
    if "failed" in statuses:
        return "failed"
    gate = MODE_GATES.get(mode)
    if gate and not gate["open"]:
        return "blocked"
    if any(status not in {"passed", "passed-reauth"} for status in statuses):
        return "pending"
    if common_source_pair(checks) is None:
        # Different local/hosted checks may coexist, but a whole pass needs one
        # common exact old/new pair across all three checks.
        return "blocked"
    if checks["key"].get("status") == "passed-reauth":
        return "passed-reauth"
    return "passed"


def _validate_checks(
    raw: Any,
    where: str,
    mode: str,
    cell_status: str | None,
    target_id: str,
    versions: tuple[str, str],
) -> list[str]:
    errors: list[str] = []
    checks = _require_mapping(raw, where, errors)
    if not checks:
        return errors
    for check_id in CHECK_IDS:
        if check_id not in checks:
            errors.append(f"{where} is missing the {check_id} check")
            continue
        errors.extend(
            _validate_check(
                checks[check_id], f"{where}.{check_id}", check_id=check_id, target_id=target_id,
                versions=versions,
            )
        )
    for extra in sorted(set(checks) - set(CHECK_IDS)):
        errors.append(f"{where} has unknown check {extra!r}")
    if not errors and cell_status in VALID_STATUSES:
        derived = derive_cell_status(checks, mode)
        if cell_status != derived:
            message = f"{where} status must be {derived!r} when all checks are considered, got {cell_status!r}"
            if derived == "blocked" and not (MODE_GATES.get(mode) and not MODE_GATES[mode]["open"]):
                message += (
                    f"; a whole pass needs one exact old/new pair across all of {', '.join(CHECK_IDS)}"
                )
            errors.append(message)
    gate = MODE_GATES.get(mode)
    if gate and not gate["open"]:
        for check_id in CHECK_IDS:
            check = checks.get(check_id)
            if isinstance(check, dict) and check.get("status") in {"passed", "passed-reauth"}:
                errors.append(
                    f"{where}.{check_id} cannot pass while the {gate['gate']} is closed; "
                    "keep it blocked"
                )
    return errors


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
        if status == "passed-reauth":
            errors.append(f"matrix.failure_modes[{mode_id}] cannot use the Key-only passed-reauth status")
        if status == "passed":
            errors.extend(_passed_refusal(f"matrix.failure_modes[{mode_id}]"))
            if INSTALLED_UPGRADE_VERIFIABLE:
                run_url = mode.get("run_url")
                if not isinstance(run_url, str) or not HOSTED_RUN_URL.fullmatch(run_url):
                    errors.append(f"matrix.failure_modes[{mode_id}] passed without an exact GitHub Actions run_url")
                if not isinstance(mode.get("startup_version"), str) or not SEMVER.fullmatch(mode["startup_version"]):
                    errors.append(f"matrix.failure_modes[{mode_id}] passed without a startup_version")
    missing = sorted(set(EXPECTED_FAILURE_MODES) - seen)
    if missing:
        errors.append(f"missing failure modes: {missing}")


def _validate_signing(root: dict[str, Any], errors: list[str]) -> None:
    """Per-macOS-architecture signing/notarization status, not extra matrix cells."""
    signing = _require_mapping(root.get("signing"), "matrix.signing", errors)
    if not signing:
        return
    for target_id in sorted(set(signing) - set(SIGNING_TARGETS)):
        errors.append(f"matrix.signing has unknown signing target {target_id!r}")
    for target_id in SIGNING_TARGETS:
        where = f"matrix.signing[{target_id}]"
        entry = _require_mapping(signing.get(target_id), where, errors)
        if not entry:
            continue
        status = _require_string(entry.get("status"), f"{where}.status", errors)
        if status and status not in VALID_SIGNING_STATUSES:
            errors.append(
                f"{where}.status must be one of {sorted(VALID_SIGNING_STATUSES)}; "
                "a passed signing status requires exact evidence, apple_signed=true, "
                "notarized=true, Gatekeeper enabled, and a notarized assessment"
            )
        if status in {"blocked", "pending", "failed"}:
            if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
                errors.append(f"{where} needs a reason for status {status!r}")
            if entry.get("apple_signed") is not False or entry.get("notarized") is not False:
                errors.append(
                    f"{where} must not claim Apple signing or notarization without a passed status"
                )
            if "gatekeeper" in entry or "gatekeeper_assessment" in entry:
                errors.append(
                    f"{where}.gatekeeper fields are only valid for a passed signing status"
                )
            if "evidence" in entry:
                errors.append(f"{where}.evidence is only valid for a passed signing status")
        elif status == "passed":
            if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
                errors.append(f"{where} needs a reason for status 'passed'")
            if entry.get("apple_signed") is not True or entry.get("notarized") is not True:
                errors.append(
                    f"{where} passed requires apple_signed=true and notarized=true"
                )
            if entry.get("gatekeeper") not in SIGNING_GATEKEEPER_VALUES:
                errors.append(
                    f"{where}.gatekeeper must be one of {sorted(SIGNING_GATEKEEPER_VALUES)} "
                    "for a passed signing status"
                )
            if entry.get("gatekeeper_assessment") not in SIGNING_GATEKEEPER_ASSESSMENT_VALUES:
                errors.append(
                    f"{where}.gatekeeper_assessment must be one of "
                    f"{sorted(SIGNING_GATEKEEPER_ASSESSMENT_VALUES)} for a passed signing status"
                )
            evidence = entry.get("evidence")
            if not isinstance(evidence, dict):
                errors.append(f"{where} passed needs an evidence reference")
            else:
                _validate_evidence_ref(evidence, f"{where}.evidence", errors)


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
    versions = (old.get("version", ""), new.get("version", ""))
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
        where = f"matrix.cells[{target_id}|{mode_id}]"
        status = _require_string(cell.get("status"), f"{where}.status", errors)
        if status and status not in VALID_STATUSES:
            errors.append(f"{where}.status is invalid: {status!r}")
        reason = cell.get("reason")
        if status in {"blocked", "pending", "failed"}:
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"{where} needs a reason for status {status!r}")
        if status in {"passed", "passed-reauth"}:
            errors.extend(_passed_refusal(where))
        if mode_id in EXPECTED_MODES:
            errors.extend(
                _validate_checks(
                    cell.get("checks"), f"{where}.checks", mode_id, status, target_id, versions
                )
            )
    expected_cells = {(target, mode) for target in EXPECTED_TARGETS for mode in EXPECTED_MODES}
    for target, mode in sorted(expected_cells - seen_cells):
        errors.append(f"missing cell: {target}|{mode}")

    constraints = _require_mapping(root.get("constraints"), "matrix.constraints", errors)
    for field, expected in MATRIX_CONSTRAINTS.items():
        if constraints.get(field) != expected:
            errors.append(f"matrix.constraints.{field} must be {expected!r}")

    builds = _require_mapping(root.get("builds"), "matrix.builds", errors)
    if builds:
        status = _require_string(builds.get("status"), "matrix.builds.status", errors)
        if status and status not in VALID_BUILD_STATUSES:
            errors.append(f"matrix.builds.status is invalid: {status!r}")
        if status in {"pending", "blocked", "failed"} and not builds.get("reason"):
            errors.append(f"matrix.builds needs a reason for status {status!r}")

    _validate_failure_modes(root, errors)
    _validate_signing(root, errors)
    errors.extend(find_secret_markers(root, "matrix"))
    return errors


def cell_key(target: str, mode: str) -> str:
    key = f"{target}|{mode}"
    if not CELL_KEY.fullmatch(key):
        raise HarnessError(f"invalid cell key: {key!r}")
    return key


def matrix_cells_by_key(matrix: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        cell_key(cell["target"], cell["mode"]): cell
        for cell in matrix.get("cells", [])
        if isinstance(cell, dict) and "target" in cell and "mode" in cell
    }


def merge_cell_checks(matrix_cell: dict[str, Any], evidence_cell: dict[str, Any] | None) -> dict[str, Any]:
    """Committed checks plus any recorded check overrides, keyed by check id."""
    checks = {
        check_id: dict(matrix_cell.get("checks", {}).get(check_id, {}))
        for check_id in CHECK_IDS
    }
    recorded = (evidence_cell or {}).get("checks", {})
    if isinstance(recorded, dict):
        for check_id, check in recorded.items():
            if check_id in CHECK_IDS and isinstance(check, dict):
                checks[check_id] = dict(check)
    return checks


def validate_evidence(evidence: Any, matrix: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    root = _require_mapping(evidence, "evidence", errors)
    if not root:
        return errors
    if root.get("schema") != SCHEMA:
        errors.append(f"evidence.schema must be {SCHEMA}")
    if root.get("kind") != EVIDENCE_KIND:
        errors.append(f"evidence.kind must be {EVIDENCE_KIND!r}")
    known_cells = matrix_cells_by_key(matrix)
    versions = (matrix["old"]["version"], matrix["new"]["version"])
    cells = _require_mapping(root.get("cells", {}), "evidence.cells", errors)
    for key, raw in cells.items():
        if key not in known_cells:
            errors.append(f"evidence has unknown cell {key!r}")
            continue
        cell = _require_mapping(raw, f"evidence.cells[{key}]", errors)
        matrix_cell = known_cells[key]
        mode_id = matrix_cell["mode"]
        target_id = matrix_cell["target"]
        status = _require_string(cell.get("status"), f"evidence.cells[{key}].status", errors)
        if status and status not in VALID_STATUSES:
            errors.append(f"evidence.cells[{key}].status is invalid: {status!r}")
        checks = _require_mapping(cell.get("checks"), f"evidence.cells[{key}].checks", errors)
        for check_id, check in checks.items():
            if check_id not in CHECK_IDS:
                errors.append(f"evidence.cells[{key}] has unknown check {check_id!r}")
                continue
            errors.extend(
                _validate_check(
                    check,
                    f"evidence.cells[{key}].checks.{check_id}",
                    check_id=check_id,
                    target_id=target_id,
                    versions=versions,
                )
            )
        merged = merge_cell_checks(matrix_cell, cell)
        missing = [check_id for check_id in CHECK_IDS if not merged[check_id]]
        if missing:
            errors.append(f"evidence.cells[{key}] cannot be completed; missing committed checks {missing}")
        else:
            derived = derive_cell_status(merged, mode_id)
            if status and status != derived:
                # Evidence recorded against an earlier matrix revision may carry
                # a stale non-pass status when committed checks move between
                # pending and blocked. Never relax a pass claim or let a stale
                # non-pass status match passed/failed evidence.
                stale_non_pass = status in {"pending", "blocked"} and derived in {"pending", "blocked"}
                if not stale_non_pass:
                    errors.append(
                        f"evidence.cells[{key}].status must be {derived!r} from Settings/Key/install-relaunch, got {status!r}"
                    )
        if status in {"blocked", "pending", "failed"}:
            if not isinstance(cell.get("reason"), str) or not cell["reason"].strip():
                errors.append(f"evidence.cells[{key}] needs a reason for status {status!r}")
        if status in {"passed", "passed-reauth"}:
            errors.extend(_passed_refusal(f"evidence.cells[{key}]"))
        # Imported evidence must not smuggle a passing check past a closed gate.
        gate = MODE_GATES.get(mode_id)
        if gate and not gate["open"]:
            for check_id in CHECK_IDS:
                check = merged.get(check_id)
                if isinstance(check, dict) and check.get("status") in {"passed", "passed-reauth"}:
                    errors.append(
                        f"evidence.cells[{key}].{check_id} cannot pass while the {gate['gate']} is closed; "
                        "keep it blocked"
                    )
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
    """Render the distinct Key re-authorization classification and fail closed."""
    if status == "passed-reauth":
        return "通过（需重新授权）"
    if status == "passed" and not INSTALLED_UPGRADE_VERIFIABLE:
        return "blocked (not verifiable)"
    return status


def _evidence_label(check: dict[str, Any]) -> str:
    evidence = check.get("evidence") if isinstance(check, dict) else None
    if not isinstance(evidence, dict):
        return ""
    pair = _evidence_source_pair(check)
    suffix = ""
    if pair and len(pair) == 3:
        ref, old_version, new_version = pair
        suffix = f" @ {ref[:7]} ({old_version}→{new_version})"
    elif pair:
        old_ref, new_ref = pair
        suffix = f" @ {old_ref[:7]}→{new_ref[:7]}"
    if evidence.get("kind") == "hosted-actions" and evidence.get("run_url"):
        return f"URL {evidence['run_url']}{suffix}"
    if evidence.get("kind") == "local-path" and evidence.get("path"):
        path = evidence["path"]
        if evidence.get("artifact"):
            path = f"{path}/{evidence['artifact']}"
        return f"local {path}{suffix}"
    return ""


def _check_counts(cells: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    counts = {check_id: {status: 0 for status in sorted(VALID_CHECK_STATUSES)} for check_id in CHECK_IDS}
    for cell in cells:
        for check_id in CHECK_IDS:
            check = cell["checks"].get(check_id, {})
            status = check.get("status")
            if status in counts[check_id]:
                counts[check_id][status] += 1
    return counts


def _cell_details(
    matrix: dict[str, Any],
    evidence_cells: dict[str, Any],
    target_id: str,
    mode_id: str,
) -> tuple[str, dict[str, Any], str]:
    key = cell_key(target_id, mode_id)
    matrix_cell = next(
        cell for cell in matrix["cells"] if cell["target"] == target_id and cell["mode"] == mode_id
    )
    evidence_cell = evidence_cells.get(key)
    checks = merge_cell_checks(matrix_cell, evidence_cell)
    if all(checks.get(check_id) for check_id in CHECK_IDS):
        status = derive_cell_status(checks, mode_id)
    else:
        status = (evidence_cell or {}).get("status") or matrix_cell["status"]
    reason = (evidence_cell or {}).get("reason") or matrix_cell.get("reason", "")
    return status, checks, reason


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
    gate_baseline = SETUP_WRITE_GATE_BASELINE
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
            "- each cell records Settings, Key, and install/relaunch separately; a whole cell passes only when every applicable check has sufficient evidence and all three cite one common exact old/new source pair.",
            "- Key passes on macOS only from signed old/new isolated probes on `ai.alloto.desktop.keychain-test` that silently read the same synthetic item and prove removal plus absence; re-authorization, re-entry, or refusal is a manual non-pass. `通过（需重新授权）` remains a distinct non-macOS Key classification, and denial must preserve the old Key.",
        ]
    )
    if run_url:
        lines.append(f"- run: {run_url}")
    lines.extend(["", "| Target | " + " | ".join(md_escape(mode["label"]) for mode in modes) + " |"])
    lines.append("| --- | " + " | ".join("---" for _ in modes) + " |")
    all_cells: list[dict[str, Any]] = []
    for target in targets:
        row = [f"**{md_escape(target['label'])}**"]
        for mode in modes:
            status, checks, _reason = _cell_details(matrix, evidence_cells, target["id"], mode["id"])
            all_cells.append({"status": status, "checks": checks})
            row.append(_display_status(status))
        lines.append("| " + " | ".join(row) + " |")

    counts = _check_counts(all_cells)
    lines.extend(
        [
            "",
            "#### Check totals",
            "",
            "| Check | passed | 通过（需重新授权） | blocked | pending | failed |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for check_id in CHECK_IDS:
        row = counts[check_id]
        lines.append(
            f"| {CHECK_LABELS[check_id]} | {row['passed']} | {row['passed-reauth']} | "
            f"{row['blocked']} | {row['pending']} | {row['failed']} |"
        )
    whole = {status: sum(1 for cell in all_cells if cell["status"] == status) for status in VALID_STATUSES}
    lines.append(
        f"| **Whole cells** | {whole['passed']} | {whole['passed-reauth']} | "
        f"{whole['blocked']} | {whole['pending']} | {whole['failed']} |"
    )
    lines.extend(
        [
            "",
            f"- setup write gate: **open** at main baseline #{gate_baseline['pr']} "
            f"(`{gate_baseline['ref'][:7]}`); core and desktop CLI "
            "`SETUP_WRITES_AVAILABLE=true`, and this matrix does not change product code.",
            "- a cell stays `pending` until every check passes; if all three pass with different old/new pairs it derives `blocked`, never a whole pass (synthetic closed-gate fixtures still exercise the gate-blocked branch).",
            "",
            "Evidence forms: `URL <https://github.com/.../actions/runs/<id>> @ <old>→<new>` or "
            "`local <relative path> @ <old>→<new>`; both carry exact source commits. "
            "Same-source builds show `@ <source> (<old version>→<new version>)` instead.",
        ]
    )

    signing = matrix.get("signing") if isinstance(matrix.get("signing"), dict) else {}
    if signing:
        lines.extend(
            [
                "",
                "#### macOS signing / notarization (not an extra matrix cell)",
                "",
                "| Target | Status | Reason |",
                "| --- | --- | --- |",
            ]
        )
        for target in targets:
            entry = signing.get(target["id"])
            if not isinstance(entry, dict):
                continue
            reason = str(entry.get("reason", ""))
            evidence = _evidence_label(entry)
            if evidence:
                reason = f"{reason} ({evidence})"
            lines.append(
                f"| {md_escape(target['label'])} | {md_escape(str(entry.get('status', 'pending')))} | "
                f"{md_escape(reason)} |"
            )
        lines.extend(
            [
                "",
                "- macOS x64 Developer ID signature, notarization/staple, and Gatekeeper `notarized_developer_id` assessment are claimed only from hosted 51054669860 (old `0a8c74b` → new `7c39d64`) as independent signing steps; macOS ARM64 remains blocked, a transient #90 run is not Apple signing or notarization, and no whole run, product, auto-update, recovery, or release is claimed.",
            ]
        )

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

    lines.extend(
        [
            "",
            "<details><summary>Per-cell Settings / Key / install-relaunch evidence</summary>",
            "",
            "| Cell | Settings | Key | install/relaunch |",
            "| --- | --- | --- | --- |",
        ]
    )
    for target in targets:
        for mode in modes:
            _status, checks, _reason = _cell_details(matrix, evidence_cells, target["id"], mode["id"])
            row = [f"`{target['id']}|{mode['id']}`"]
            for check_id in CHECK_IDS:
                check = checks.get(check_id, {})
                label = _display_status(str(check.get("status", "pending")))
                evidence_label = _evidence_label(check)
                row.append(f"{label}{('<br>' + evidence_label) if evidence_label else ''}")
            lines.append("| " + " | ".join(row) + " |")
    lines.extend(["", "</details>", ""])

    lines.extend(["", "<details><summary>Cell reasons</summary>", ""])
    for target in targets:
        for mode in modes:
            status, _checks, reason = _cell_details(matrix, evidence_cells, target["id"], mode["id"])
            lines.append(f"- `{target['id']}|{mode['id']}`: **{_display_status(status)}** — {reason}")
    lines.extend(["", "</details>", ""])
    lines.extend(
        [
            "#### Explicit non-claims",
            "",
            "- No installed package was launched, upgraded, or rolled back by this harness.",
            "- No real client config, credential, keychain item, or production update source is read or written.",
            "- Windows NSIS execution is not attempted because it writes outside the isolated roots.",
            "- The four post-upgrade-undo cells remain `pending` (not passed): the setup write gate is verified open at main baseline #97, but #17 and per-check evidence are still outstanding.",
            "- A build, synthetic fixture (#87), or hosted smoke (#91) is not ordinary cross-version Key proof.",
            "- The only macOS Key pass is the hosted signed old/new isolated probe pair from 51054669860 (old `0a8c74b` → new `7c39d64`); no historical probe, #87 fixture, or #91 smoke is a Key pass, and macOS re-authorization, re-entry, or refusal stays a manual non-pass.",
            "- macOS signing/notarization is tracked outside the 16 cells; macOS x64 has an independent passed signing/notarization/Gatekeeper result from 51054669860, macOS ARM64 has none, and no whole run or product is claimed.",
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


def _derived_reason(checks: dict[str, Any]) -> str:
    parts: list[str] = []
    for check_id in CHECK_IDS:
        check = checks.get(check_id, {})
        status = check.get("status")
        if status in {"blocked", "pending", "failed"} and check.get("reason"):
            parts.append(f"{CHECK_LABELS[check_id]}: {check['reason']}")
    return " ".join(parts)


def record(
    matrix: dict[str, Any],
    evidence_path: Path,
    *,
    target: str,
    mode: str,
    check: str,
    status: str,
    reason: str | None = None,
    run_url: str | None = None,
    local_path: str | None = None,
    artifact: str | None = None,
    source_old_ref: str | None = None,
    source_new_ref: str | None = None,
    source_harness_ref: str | None = None,
    source_ref: str | None = None,
    source_old_version: str | None = None,
    source_new_version: str | None = None,
    old_item_present: bool = False,
    prompt: str | None = None,
    denial_preserves_old: bool = False,
    manual_prompt: bool = False,
    key_probe_signed_old: bool = False,
    key_probe_signed_new: bool = False,
    key_probe_same_item: bool = False,
    key_probe_removal_absent: bool = False,
    startup_version: str | None = None,
    artifact_url: str | None = None,
) -> dict[str, Any]:
    if check not in CHECK_IDS:
        raise HarnessError(f"invalid check: {check!r}; choose one of {CHECK_IDS}")
    if status not in VALID_CHECK_STATUSES:
        raise HarnessError(f"invalid status: {status!r}")
    if status in {"passed", "passed-reauth"} and not INSTALLED_UPGRADE_VERIFIABLE:
        raise HarnessError(
            "status 'passed' is refused: installed upgrade cannot be verified in this slice, so even a "
            "GitHub --run-url and a matching semver are not acceptance evidence. Record 'blocked' with a reason."
        )
    key = cell_key(target, mode)
    cells = matrix_cells_by_key(matrix)
    if key not in cells:
        raise HarnessError(f"unknown matrix cell: {key}")
    matrix_cell = cells[key]
    if status in {"blocked", "pending", "failed"} and not (reason and reason.strip()):
        raise HarnessError(f"status {status!r} requires --reason")
    if status in {"passed", "passed-reauth", "failed"}:
        if not (run_url or local_path):
            raise HarnessError(f"status {status!r} requires --run-url or --evidence-path")
        if run_url and local_path:
            raise HarnessError("use exactly one of --run-url and --evidence-path")
        if run_url and not HOSTED_RUN_URL.fullmatch(run_url):
            raise HarnessError("--run-url must be an exact HTTPS GitHub Actions run URL")
        if local_path and not _is_relative_path(local_path):
            raise HarnessError("--evidence-path must be a relative path without '..'")
        if artifact is not None and not _is_relative_path(artifact):
            raise HarnessError("--artifact must be a relative path without '..'")
        gate = MODE_GATES.get(mode)
        if gate and not gate["open"]:
            raise HarnessError(
                f"cell {key} cannot record a passing check while the {gate['gate']} is closed"
            )
    if check == "key" and status in {"passed", "passed-reauth"}:
        if prompt not in KEY_PROMPT_VALUES:
            raise HarnessError("a Key pass requires --prompt none|authorization|re-enter")
        if not old_item_present:
            raise HarnessError("a Key pass requires --old-item-present proof for the old Key item")
        if status == "passed-reauth":
            if _key_is_macos(target):
                raise HarnessError(
                    "macOS Key re-authorization, re-entry, or refusal is a manual non-pass: record it as "
                    "blocked/pending with a reason; only signed old/new isolated probes on "
                    f"{KEYCHAIN_TEST_IDENTIFIER} can pass"
                )
            if prompt == "none":
                raise HarnessError("passed-reauth requires an authorization or re-entry prompt")
            if not denial_preserves_old:
                raise HarnessError("passed-reauth requires --denial-preserves-old")
            if not manual_prompt:
                raise HarnessError("passed-reauth requires --manual-prompt: the OS prompt is manual")
        else:
            if prompt != "none":
                raise HarnessError("a Key pass with a prompt must use status passed-reauth")
            if manual_prompt:
                raise HarnessError("a silent Key pass must not set --manual-prompt")
            if _key_is_macos(target) and not all(
                (
                    key_probe_signed_old,
                    key_probe_signed_new,
                    key_probe_same_item,
                    key_probe_removal_absent,
                )
            ):
                raise HarnessError(
                    "a macOS Key pass requires --key-probe-signed-old --key-probe-signed-new "
                    "--key-probe-same-item --key-probe-removal-absent for the isolated probes on "
                    f"{KEYCHAIN_TEST_IDENTIFIER}"
                )

    check_record: dict[str, Any] = {"status": status}
    if reason:
        check_record["reason"] = reason
    if startup_version:
        if not SEMVER.fullmatch(startup_version):
            raise HarnessError("--startup-version must be semver")
        check_record["startup_version"] = startup_version
    if artifact_url:
        check_record["artifact_url"] = artifact_url
    if check == "key" and status in {"passed", "passed-reauth"}:
        check_record.update(
            {
                "old_item_present": old_item_present,
                "prompt": prompt,
                "denial_preserves_old": denial_preserves_old,
                "silent": prompt == "none",
                "manual_prompt": manual_prompt,
                "production_inputs": False,
            }
        )
        if _key_is_macos(target):
            check_record["key_probe"] = {
                "kind": KEY_PROBE_KIND,
                "identifier": KEYCHAIN_TEST_IDENTIFIER,
                "signed_old": key_probe_signed_old,
                "signed_new": key_probe_signed_new,
                "same_synthetic_item": key_probe_same_item,
                "removal_absent": key_probe_removal_absent,
            }
    if status in {"passed", "passed-reauth", "failed"}:
        evidence_ref: dict[str, Any] = {"kind": "hosted-actions" if run_url else "local-path"}
        if run_url:
            evidence_ref["run_url"] = run_url
        else:
            evidence_ref["path"] = local_path
            if artifact:
                evidence_ref["artifact"] = artifact
        evidence_ref["source"] = {
            field: value for field, value in (
                ("old_ref", source_old_ref), ("new_ref", source_new_ref), ("harness_ref", source_harness_ref),
                ("ref", source_ref), ("old_version", source_old_version), ("new_version", source_new_version),
            ) if value is not None
        }
        check_record["evidence"] = evidence_ref

    evidence: dict[str, Any] = {"schema": SCHEMA, "kind": EVIDENCE_KIND, "cells": {}, "builds": {}}
    if evidence_path.exists():
        evidence = load_json(evidence_path)
        if not isinstance(evidence, dict):
            raise HarnessError("existing evidence is not an object")
        evidence.setdefault("cells", {})
        evidence.setdefault("builds", {})
    cell_record = evidence["cells"].setdefault(key, {"checks": {}})
    if not isinstance(cell_record, dict):
        raise HarnessError(f"existing evidence for {key} is not an object")
    cell_record.setdefault("checks", {})
    cell_record["checks"][check] = check_record
    merged = merge_cell_checks(matrix_cell, cell_record)
    derived = derive_cell_status(merged, mode)
    cell_record["status"] = derived
    cell_record["reason"] = reason or _derived_reason(merged)
    if not cell_record["reason"] and derived == "blocked":
        cell_record["reason"] = (
            "checks do not share one exact old/new source pair, so no whole-cell pass is claimed"
        )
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

    record_parser = subparsers.add_parser(
        "record", help="record one Settings/Key/install-relaunch check outside the committed matrix"
    )
    record_parser.add_argument("--evidence", type=Path, required=True)
    record_parser.add_argument("--target", required=True)
    record_parser.add_argument("--mode", required=True)
    record_parser.add_argument("--check", required=True, choices=CHECK_IDS)
    record_parser.add_argument("--status", required=True)
    record_parser.add_argument("--reason")
    record_parser.add_argument("--run-url")
    record_parser.add_argument("--evidence-path")
    record_parser.add_argument("--artifact")
    record_parser.add_argument("--source-old-ref")
    record_parser.add_argument("--source-new-ref")
    record_parser.add_argument("--source-harness-ref")
    record_parser.add_argument("--source-ref", help="one exact source commit instead of --source-old-ref/--source-new-ref")
    record_parser.add_argument("--source-old-version", help="required with --source-ref; must match matrix.old.version")
    record_parser.add_argument("--source-new-version", help="required with --source-ref; must match matrix.new.version")
    record_parser.add_argument("--old-item-present", action="store_true")
    record_parser.add_argument("--prompt", choices=KEY_PROMPT_VALUES)
    record_parser.add_argument("--denial-preserves-old", action="store_true")
    record_parser.add_argument("--manual-prompt", action="store_true")
    record_parser.add_argument("--key-probe-signed-old", action="store_true")
    record_parser.add_argument("--key-probe-signed-new", action="store_true")
    record_parser.add_argument("--key-probe-same-item", action="store_true")
    record_parser.add_argument("--key-probe-removal-absent", action="store_true")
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
                check=args.check,
                status=args.status,
                reason=args.reason,
                run_url=args.run_url,
                local_path=args.evidence_path,
                artifact=args.artifact,
                source_old_ref=args.source_old_ref,
                source_new_ref=args.source_new_ref,
                source_harness_ref=args.source_harness_ref,
                source_ref=args.source_ref,
                source_old_version=args.source_old_version,
                source_new_version=args.source_new_version,
                old_item_present=args.old_item_present,
                prompt=args.prompt,
                denial_preserves_old=args.denial_preserves_old,
                manual_prompt=args.manual_prompt,
                key_probe_signed_old=args.key_probe_signed_old,
                key_probe_signed_new=args.key_probe_signed_new,
                key_probe_same_item=args.key_probe_same_item,
                key_probe_removal_absent=args.key_probe_removal_absent,
                startup_version=args.startup_version,
                artifact_url=args.artifact_url,
            )
            print(f"recorded {args.target}|{args.mode}|{args.check} -> {args.status} in {args.evidence}")
            return 0
    except HarnessError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
