#!/usr/bin/env python3
"""Pure Windows two-version overlay contract and verdict (Windows item 6).

This module holds no Windows-only imports. It is the host-agnostic half of a
disposable, hosted-only trial that answers one question for one target:

    After a real old NSIS install is launched as the ordinary visible window,
    does a same-path new NSIS overlay keep a clearly synthetic settings file at
    the planned native data layout, register the new version and path, install
    the new executable digest, and show the new ordinary visible window?

Every expectation is re-derived from the observation plus the committed
packaging config. The observation is produced by ``run_overlay_trial.py`` on a
fresh hosted Windows runner; this module only decides PASS/FAIL.

The trial deliberately does not claim app-level Windows settings retention:
neither version has an ordinary Windows preferences provider. A synthetic file
at ``<FOLDERID_LocalAppData>\\AllotoData\\desktop\\preferences`` is the survivor
witness, and its survival is reported as file survival only. There is no auto
update, signing, upload, release, or production request here.

Usage:
    python3 scripts/release/upgrade/windows-native/overlay_contract.py \
        --observation observation.json \
        --github-summary "$GITHUB_STEP_SUMMARY"
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as base  # noqa: E402  (sibling module)

REPO_ROOT = Path(__file__).absolute().parents[4]
WINDOWS_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"
WORKSPACE_MANIFEST = REPO_ROOT / "Cargo.toml"

SCHEMA = "alloto.windows-native-overlay.observation.v1"
BUILD_SCHEMA = "alloto.windows-native-overlay-build.v1"

# The two reviewed sides are the V-matrix pair: the pinned old commit is already
# 0.1.0; the checked-out new commit is injected with 0.1.1 inside its disposable
# snapshot only.
OLD_REF = "9beb297645ec7c97485bffe08283dfecc159bec6cf58e1a4010a649f36ebaeb3"
OLD_VERSION = "0.1.0"
NEW_VERSION = "0.1.1"

# The planned Windows native data layout, mirroring the macOS
# ``.../Alloto/desktop/preferences`` record. Different root, same shape.
DATA_ROOT_PARTS = ("AllotoData", "desktop")
SETTINGS_FILE_NAME = "preferences"
SETTINGS_SCHEMA_LINES = (
    "version = 1",
    "language = system",
    "sync_new_models = false",
    "auto_update = false",
    "remember_key = false",
    "selected_model = synthetic-not-a-real-model",
    "target_scope = native",
    "synthetic_trial = true",
)

# The ordinary zero-argument window title in crates/alloto-desktop/src/main.rs.
ORDINARY_WINDOW_TITLE = "Alloto Desktop"
PROBE_WINDOW_TITLE = "Alloto Desktop — D0 probe"

STEP_ORDER = ("old_install", "old_launch", "new_overlay", "new_launch")
REQUIRED_PRECONDITIONS = (
    "data_parent_absent",
    "default_install_root_absent",
    "alloto_location_key_absent",
    "alloto_uninstall_key_absent",
    "start_menu_destinations_absent",
    "install_paths_not_redirected",
)

# PE machine values for the installed executable. The NSIS stub itself is a
# 32-bit installer on every target; the payload architecture is what must match.
PE_MACHINE_ARCH = {0x8664: "x64", 0xAA64: "arm64"}
PE_SIGNATURE = b"PE\0\0"
INSTALLER_TIMEOUT_SECONDS = 900
LAUNCH_TIMEOUT_SECONDS = 120

PENDING = (
    "Neither build has an ordinary Windows preferences provider. The synthetic "
    "settings file is checked for byte/digest survival only; the app is not proven "
    "to read or write Windows settings.",
    "The trial is a manual same-path NSIS overlay on one disposable hosted runner "
    "per target. Automatic update, updater handoff, rollback, interrupted recovery, "
    "and uninstaller cleanup are not exercised.",
    "Only same-architecture overlays are checked: windows-2022 x64 and "
    "windows-11-arm ARM64 are selected independently. A cross-architecture or "
    "OS-minimum upgrade is not exercised.",
    "No signing, notarization, upload, release, deployment, or production endpoint "
    "is used. The packages are unsigned and unpublished.",
    "The app is launched with zero arguments for the ordinary visible window and "
    "then terminated by exact PID; no Settings interaction, OCR, accessibility, or "
    "credential/provider behavior is claimed.",
)


class OverlayContractError(ValueError):
    """A build manifest or observation violates the overlay contract."""


def arch_for_target(target: Any) -> str | None:
    return {"windows-x64": "x64", "windows-arm64": "arm64"}.get(target)


def expected_installer_name(version: str, arch: str) -> str:
    return f"alloto-desktop_{version}_{arch}-setup.exe"


def pe_machine_from_bytes(data: bytes) -> int | None:
    """Return the PE COFF Machine field, or None for a non-PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset <= 0 or offset + 6 > len(data):
        return None
    if data[offset : offset + 4] != PE_SIGNATURE:
        return None
    return struct.unpack_from("<H", data, offset + 4)[0]


def pe_arch_from_bytes(data: bytes) -> str | None:
    machine = pe_machine_from_bytes(data)
    return PE_MACHINE_ARCH.get(machine) if machine is not None else None


def pe_arch(path: Path) -> str | None:
    """Read only the PE header of a regular file; never load or execute it."""
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_file():
        return None
    try:
        with candidate.open("rb") as stream:
            header = stream.read(0x40)
            if len(header) < 0x40:
                return None
            offset = struct.unpack_from("<I", header, 0x3C)[0]
            if offset <= 0:
                return None
            stream.seek(offset)
            signature = stream.read(6)
    except OSError:
        return None
    if len(signature) < 6 or signature[:4] != PE_SIGNATURE:
        return None
    machine = struct.unpack_from("<H", signature, 4)[0]
    return PE_MACHINE_ARCH.get(machine)


def settings_payload(nonce: str) -> bytes:
    """A clearly synthetic record in the planned native preferences format.

    ``synthetic_trial`` is an allowed same-version boolean extension in the
    durable store grammar, so the record stays parseable while being obviously
    test data. The run nonce is recorded in the observation, not the file.
    """
    return ("\n".join(SETTINGS_SCHEMA_LINES) + "\n").encode("utf-8")


def _mapping(value: Any, label: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(f"{label}: expected an object")
        return {}
    return value


def _side_errors(
    side: Any, label: str, arch: str | None, versions: dict[str, str]
) -> list[str]:
    errors: list[str] = []
    entry = _mapping(side, label, errors)
    if entry.get("version") != versions[label]:
        errors.append(
            f"{label}.version {entry.get('version')!r} is not the reviewed "
            f"{versions[label]!r}"
        )
    ref = entry.get("ref")
    if not isinstance(ref, str) or not ref:
        errors.append(f"{label}.ref must be a non-empty commit identifier")
    if arch is not None:
        expected = expected_installer_name(versions[label], arch)
        installer = _mapping(entry.get("installer"), f"{label}.installer", errors)
        if installer.get("name") != expected:
            errors.append(
                f"{label}.installer.name {installer.get('name')!r} is not the packaged "
                f"{expected!r}"
            )
        if not base.is_sha256(installer.get("sha256")):
            errors.append(f"{label}.installer.sha256 is not a lowercase 64-hex digest")
        if not isinstance(installer.get("bytes"), int) or installer.get("bytes", 0) <= 0:
            errors.append(f"{label}.installer.bytes must be a positive integer")
        staged = _mapping(entry.get("staged_binary"), f"{label}.staged_binary", errors)
        if not base.is_sha256(staged.get("sha256")):
            errors.append(f"{label}.staged_binary.sha256 is not a lowercase 64-hex digest")
        if staged.get("pe_machine") != arch:
            errors.append(
                f"{label}.staged_binary.pe_machine {staged.get('pe_machine')!r} does not "
                f"match target architecture {arch!r}"
            )
    if entry.get("crate_archive_sha256") != base.PINNED_CRATE_SHA256:
        errors.append(
            f"{label} cargo-packager crate archive digest does not match the pinned "
            f"{base.PINNED_CRATE_SHA256}"
        )
    if entry.get("template_sha256") != base.PINNED_NSIS_TEMPLATE_SHA256:
        errors.append(
            f"{label} NSIS installer template digest does not match the pinned "
            f"{base.PINNED_NSIS_TEMPLATE_SHA256}"
        )
    installer = entry.get("installer") if isinstance(entry.get("installer"), dict) else {}
    evidence = entry.get("external_build")
    build_errors = base.external_build_errors(evidence, installer.get("name"))
    errors.extend(f"{label}: {error}" for error in build_errors)
    if isinstance(evidence, dict):
        rebuilt = evidence.get("rebuilt") if isinstance(evidence.get("rebuilt"), dict) else {}
        built = (
            evidence.get("cargo_packager_built")
            if isinstance(evidence.get("cargo_packager_built"), dict)
            else {}
        )
        if rebuilt.get("sha256") != installer.get("sha256"):
            errors.append(
                f"{label}: the installer is not the external-compiler rebuild recorded "
                "by external_nsis.py"
            )
        if built.get("sha256") == installer.get("sha256"):
            errors.append(
                f"{label}: the installer is cargo-packager's own build, which is "
                "quarantined and must never be installed"
            )
    return errors


def build_errors(
    manifest: Any, target: Any, old_version: str = OLD_VERSION, new_version: str = NEW_VERSION
) -> list[str]:
    """Validate the two-version build manifest before any install runs."""
    errors: list[str] = []
    entry = _mapping(manifest, "build", errors)
    if entry.get("schema") != BUILD_SCHEMA:
        errors.append(
            f"build.schema must be {BUILD_SCHEMA!r}, got {entry.get('schema')!r}"
        )
    arch = arch_for_target(target)
    if arch is None:
        return [*errors, f"target {target!r} is not windows-x64 or windows-arm64"]
    if entry.get("target") != target:
        errors.append(f"build.target {entry.get('target')!r} is not the requested {target!r}")
    if entry.get("arch") != arch:
        errors.append(f"build.arch {entry.get('arch')!r} is not {arch!r}")
    versions = {"old": old_version, "new": new_version}
    if old_version == new_version:
        errors.append("the two reviewed versions must differ")
    errors.extend(_side_errors(entry.get("old"), "old", arch, versions))
    errors.extend(_side_errors(entry.get("new"), "new", arch, versions))
    old = entry.get("old") if isinstance(entry.get("old"), dict) else {}
    new = entry.get("new") if isinstance(entry.get("new"), dict) else {}
    if isinstance(old, dict) and isinstance(new, dict):
        if old.get("ref") == new.get("ref"):
            errors.append("old and new must be distinct reviewed commits")
        if old.get("installer", {}).get("sha256") == new.get("installer", {}).get("sha256"):
            errors.append("old and new installer digests are identical")
        if (
            old.get("staged_binary", {}).get("sha256")
            == new.get("staged_binary", {}).get("sha256")
        ):
            errors.append("old and new staged executable digests are identical")
    tool = _mapping(entry.get("tool"), "build.tool", errors)
    if tool.get("version") != base.PINNED_TOOL_VERSION:
        errors.append(
            f"build.tool.version {tool.get('version')!r} is not {base.PINNED_TOOL_VERSION!r}"
        )
    return errors


def _launch_errors(
    launch: Any, label: str, side: dict[str, Any], arch: str | None, root: base.WinPath | None, errors: list[str]
) -> None:
    record = _mapping(launch, f"{label}.launch", errors)
    if record.get("ordinary") is not True:
        errors.append(f"{label}: the app must be launched as the ordinary process")
    if record.get("probe") is not False:
        errors.append(f"{label}: the probe build/arguments must not be used")
    pid = record.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        errors.append(f"{label}: launched pid must be a positive integer")
    staged = side.get("staged_binary") if isinstance(side.get("staged_binary"), dict) else {}
    if record.get("exe_sha256") != staged.get("sha256"):
        errors.append(
            f"{label}: launched executable digest {record.get('exe_sha256')!r} is not the "
            f"packaged staged digest {staged.get('sha256')!r}"
        )
    if arch is not None and record.get("exe_pe_machine") != arch:
        errors.append(
            f"{label}: launched executable PE architecture {record.get('exe_pe_machine')!r} "
            f"does not match {arch!r}"
        )
    if root is not None:
        try:
            exe = base.parse_windows_path(record.get("exe_path"), f"{label}.launch.exe_path")
        except base.ContractError as exc:
            errors.append(str(exc))
        else:
            expected = base.join_windows(root, "alloto-desktop.exe")
            if not base.same_path(exe, expected):
                errors.append(
                    f"{label}: launched executable {exe} is not the installed {expected}"
                )
    window = _mapping(record.get("visible_window"), f"{label}.launch.visible_window", errors)
    if window.get("found") is not True:
        errors.append(f"{label}: no ordinary visible window was observed")
    if window.get("pid") != pid:
        errors.append(f"{label}: the visible window pid does not match the launched pid")
    if window.get("title") != ORDINARY_WINDOW_TITLE:
        errors.append(
            f"{label}: visible window title {window.get('title')!r} is not the ordinary "
            f"{ORDINARY_WINDOW_TITLE!r}"
        )
    if window.get("visible") is not True:
        errors.append(f"{label}: the ordinary window was not visible")
    stop = _mapping(record.get("stop"), f"{label}.launch.stop", errors)
    if stop.get("terminated") is not True:
        errors.append(f"{label}: the exact launched pid was not terminated")


def evaluate(
    observation: Any,
    config: dict[str, Any],
    old_version: str = OLD_VERSION,
    new_version: str = NEW_VERSION,
) -> tuple[list[str], list[str], list[str]]:
    """Return (errors, facts, notes) for one overlay observation."""
    errors: list[str] = []
    facts: list[str] = []
    notes: list[str] = []
    obs = _mapping(observation, "observation", errors)
    product_name = config.get("productName")

    aborted = obs.get("aborted")
    if isinstance(aborted, str) and aborted:
        errors.append(f"trial aborted before a complete observation: {aborted}")
        return errors, facts, notes

    if obs.get("schema") != SCHEMA:
        errors.append(f"observation.schema must be {SCHEMA!r}, got {obs.get('schema')!r}")
    if obs.get("synthetic") is not True:
        errors.append("observation must be marked as a synthetic witness")
    if obs.get("runtime_app_launched") is not True:
        errors.append("this overlay trial must launch the installed ordinary window")

    target = obs.get("target")
    arch = arch_for_target(target)
    if arch is None:
        errors.append(f"observation.target {target!r} is not windows-x64 or windows-arm64")
    operating_system = _mapping(obs.get("os"), "observation.os", errors)
    machine = operating_system.get("machine")
    if arch is not None:
        allowed = {"x64": {"AMD64", "x86_64"}, "arm64": {"ARM64", "arm64"}}[arch]
        if machine not in allowed:
            errors.append(
                f"observation.os.machine {machine!r} does not match target {target!r} "
                f"(expected one of {sorted(allowed)})"
            )

    build = obs.get("build")
    build_errors_list = build_errors(build, target, old_version, new_version)
    errors.extend(build_errors_list)
    build_entry = build if isinstance(build, dict) else {}
    old_side = build_entry.get("old") if isinstance(build_entry.get("old"), dict) else {}
    new_side = build_entry.get("new") if isinstance(build_entry.get("new"), dict) else {}

    known_folder = _mapping(obs.get("known_folder"), "observation.known_folder", errors)
    if str(known_folder.get("folder_id", "")).upper() != base.FOLDERID_LOCAL_APPDATA:
        errors.append(
            f"known_folder.folder_id {known_folder.get('folder_id')!r} is not "
            f"FOLDERID_LocalAppData {base.FOLDERID_LOCAL_APPDATA}"
        )
    try:
        known = base.parse_windows_path(known_folder.get("path"), "known_folder.path")
    except base.ContractError as exc:
        errors.append(str(exc))
        known = None

    env_raw = obs.get("env_local_appdata")
    if isinstance(env_raw, str) and env_raw:
        try:
            env_path = base.parse_windows_path(env_raw, "env_local_appdata")
        except base.ContractError as exc:
            notes.append(f"observed LOCALAPPDATA was ignored and not used: {exc}")
        else:
            if known is not None and base.same_path(env_path, known):
                facts.append(f"environment LOCALAPPDATA matched the native known folder: {known}")
            else:
                notes.append(
                    "observed environment LOCALAPPDATA differs from the native "
                    "FOLDERID_LocalAppData; every expectation uses the native path"
                )
    else:
        notes.append("observed LOCALAPPDATA was absent or empty and was not used")

    default_root: base.WinPath | None = None
    data_root_expected: base.WinPath | None = None
    if known is not None and isinstance(product_name, str) and product_name:
        default_root, data_root_expected = base.derive_roots(known, product_name)
        if base.paths_overlap(default_root, data_root_expected):
            errors.append(
                f"the derived default install root {default_root} overlaps the derived "
                f"data root {data_root_expected}"
            )

    data_root = _mapping(obs.get("data_root"), "observation.data_root", errors)
    try:
        observed_data_root = base.parse_windows_path(data_root.get("path"), "data_root.path")
    except base.ContractError as exc:
        errors.append(str(exc))
        observed_data_root = None
    else:
        if data_root_expected is not None and not base.same_path(
            observed_data_root, data_root_expected
        ):
            errors.append(
                f"data root {observed_data_root} is not the native known-folder path "
                f"{data_root_expected}"
            )
        if data_root.get("existed_before") is not False:
            errors.append("data_root.existed_before must be false before the trial creates it")

    preconditions = _mapping(obs.get("preconditions"), "observation.preconditions", errors)
    for name in REQUIRED_PRECONDITIONS:
        if preconditions.get(name) is not True:
            errors.append(f"precondition {name!r} was not true; the trial touched unproven state")

    settings = _mapping(obs.get("settings"), "observation.settings", errors)
    try:
        settings_path = base.parse_windows_path(settings.get("path"), "settings.path")
    except base.ContractError as exc:
        errors.append(str(exc))
        settings_path = None
    else:
        if settings_path.name.casefold() != SETTINGS_FILE_NAME.casefold():
            errors.append(f"settings.path must end with {SETTINGS_FILE_NAME!r}")
        if observed_data_root is not None and not base.strictly_inside(
            settings_path, observed_data_root
        ):
            errors.append(
                f"settings {settings_path} must be strictly inside the data root "
                f"{observed_data_root}"
            )
    if settings.get("synthetic") is not True:
        errors.append("settings.synthetic must be true; the file is not real user data")
    nonce = settings.get("nonce")
    if not isinstance(nonce, str) or len(nonce) < 16:
        errors.append("settings.nonce must be a synthetic nonce of at least 16 characters")
    initial_sha256 = settings.get("initial_sha256")
    initial_bytes = settings.get("initial_bytes")
    if not base.is_sha256(initial_sha256):
        errors.append("settings.initial_sha256 is not a lowercase 64-hex digest")
    if not isinstance(initial_bytes, int) or initial_bytes <= 0:
        errors.append("settings.initial_bytes must be a positive integer")
    if settings_path is not None:
        facts.append(f"synthetic settings path: {settings_path}")
    if base.is_sha256(initial_sha256):
        facts.append(f"synthetic settings initial sha256: {initial_sha256}")

    steps = obs.get("steps")
    if not isinstance(steps, list):
        errors.append("observation.steps must be a list")
        steps = []
    observed_order = [step.get("name") for step in steps if isinstance(step, dict)]
    if observed_order != list(STEP_ORDER):
        errors.append(f"steps must be exactly {list(STEP_ORDER)} in order, got {observed_order!r}")
    by_name: dict[str, dict[str, Any]] = {}
    for step in steps:
        if isinstance(step, dict) and isinstance(step.get("name"), str):
            by_name[step["name"]] = step

    def check_settings(label: str, step: dict[str, Any]) -> None:
        snapshot = _mapping(step.get("settings"), f"{label}.settings", errors)
        if snapshot.get("exists") is not True:
            errors.append(f"{label}: the synthetic settings file is missing")
            return
        if snapshot.get("sha256") != initial_sha256:
            errors.append(
                f"{label}: synthetic settings digest changed "
                f"({snapshot.get('sha256')!r} != {initial_sha256!r})"
            )
        if snapshot.get("bytes") != initial_bytes:
            errors.append(
                f"{label}: synthetic settings byte count changed "
                f"({snapshot.get('bytes')!r} != {initial_bytes!r})"
            )

    install_expectations = {
        "old_install": ("old", old_version),
        "new_overlay": ("new", new_version),
    }
    previous_root: base.WinPath | None = None
    old_root: base.WinPath | None = None
    for name in STEP_ORDER:
        step = by_name.get(name)
        if step is None:
            errors.append(f"missing step {name!r}")
            continue
        if name in install_expectations:
            side_key, version = install_expectations[name]
            side = old_side if side_key == "old" else new_side
            expected_args = ["/S", "/NS"]
            if step.get("args") != expected_args:
                errors.append(
                    f"{name}: expected silent install arguments {expected_args!r}, got "
                    f"{step.get('args')!r} (/R, /D=, and a running app are never allowed)"
                )
            if step.get("exit_code") != 0:
                errors.append(f"{name}: installer exit code is {step.get('exit_code')!r}, expected 0")
            if step.get("error"):
                errors.append(f"{name}: installer error: {step.get('error')!r}")
            registry = step.get("registry")
            root, view = base._registry_root(name, registry, version, errors)
            observed_raw = step.get("observed_install_root")
            observed_root: base.WinPath | None = None
            if observed_raw is not None:
                try:
                    observed_root = base.parse_windows_path(
                        observed_raw, f"{name}.observed_install_root"
                    )
                except base.ContractError as exc:
                    errors.append(str(exc))
            actual = observed_root or root
            if actual is None:
                errors.append(f"{name}: no actual install root was observed")
            else:
                if default_root is not None and not base.same_path(actual, default_root):
                    errors.append(
                        f"{name}: install root {actual} is not the native default "
                        f"{default_root}"
                    )
                if data_root_expected is not None and base.paths_overlap(
                    actual, data_root_expected
                ):
                    errors.append(
                        f"{name}: install root {actual} overlaps the data root "
                        f"{data_root_expected}"
                    )
                if name == "old_install":
                    old_root = actual
                elif old_root is not None and not base.same_path(actual, old_root):
                    errors.append(
                        f"{name}: the same-path overlay landed at {actual}, not the old "
                        f"install root {old_root}"
                    )
                previous_root = actual
            if view is not None and step.get("observed_registry_view") not in (None, view):
                errors.append(
                    f"{name}: recorded registry view {step.get('observed_registry_view')!r} "
                    f"is not the view that held InstallLocation {view!r}"
                )
            files = _mapping(step.get("install_files"), f"{name}.install_files", errors)
            staged = side.get("staged_binary") if isinstance(side.get("staged_binary"), dict) else {}
            if files.get("root_exists") is not True:
                errors.append(f"{name}: the selected install root does not exist")
            if files.get("app_exe_exists") is not True:
                errors.append(f"{name}: alloto-desktop.exe is missing from the install root")
            if files.get("app_exe_sha256") != staged.get("sha256"):
                errors.append(
                    f"{name}: installed alloto-desktop.exe digest "
                    f"{files.get('app_exe_sha256')!r} is not the {side_key} staged digest "
                    f"{staged.get('sha256')!r}"
                )
            if files.get("app_exe_pe_machine") != arch:
                errors.append(
                    f"{name}: installed alloto-desktop.exe PE architecture "
                    f"{files.get('app_exe_pe_machine')!r} does not match {arch!r}"
                )
            check_settings(name, step)
            facts.append(
                f"{name}: installer exit {step.get('exit_code')}; version {version}; "
                f"install root {actual}; settings "
                f"{'unchanged' if (step.get('settings') or {}).get('sha256') == initial_sha256 else 'changed'}"
            )
        else:  # old_launch / new_launch
            side = old_side if name == "old_launch" else new_side
            root = old_root if name == "old_launch" else previous_root
            _launch_errors(step.get("launch"), name, side, arch, root, errors)
            check_settings(name, step)
            launch = step.get("launch") if isinstance(step.get("launch"), dict) else {}
            window = launch.get("visible_window") if isinstance(launch.get("visible_window"), dict) else {}
            facts.append(
                f"{name}: ordinary pid {launch.get('pid')}; visible window "
                f"{window.get('title')!r} hwnd {window.get('hwnd')}; executable "
                f"{launch.get('exe_sha256')}; settings "
                f"{'unchanged' if (step.get('settings') or {}).get('sha256') == initial_sha256 else 'changed'}"
            )

    if default_root is not None and data_root_expected is not None:
        facts.insert(0, f"native expected default install root: {default_root}")
        facts.insert(1, f"native expected private data root: {data_root_expected}")
    if known is not None:
        facts.insert(0, f"native FOLDERID_LocalAppData: {known}")
    if not build_errors_list:
        facts.append(
            f"two reviewed builds: old {old_version} @ {old_side.get('ref')} and new "
            f"{new_version} @ {new_side.get('ref')}"
        )
        facts.append(
            "old installer sha256 "
            f"{old_side.get('installer', {}).get('sha256')}; new installer sha256 "
            f"{new_side.get('installer', {}).get('sha256')}"
        )
        facts.append(
            f"both staged executables matched target architecture {arch} and the "
            "witnessed external-compiler rebuild"
        )
    notes.append(
        "The synthetic settings file is the planned native Windows data-layout file, "
        "not app-level settings. Neither build has an ordinary Windows preferences "
        "provider, so only byte/digest survival is reported."
    )
    return errors, facts, notes


def render_summary(
    target: Any, facts: list[str], notes: list[str], errors: list[str]
) -> str:
    lines = [
        f"### Windows native two-version overlay trial: {target}",
        "",
        "#### Observed facts (this hosted run only)",
        "",
    ]
    lines += [f"- {fact}" for fact in facts] or ["- No fact was recorded."]
    if notes:
        lines += ["", "#### Notes", ""]
        lines += [f"- {note}" for note in notes]
    lines += ["", f"#### Verdict: {'PASS' if not errors else 'FAIL'}", ""]
    if errors:
        lines += [f"- FAIL: {error}" for error in errors]
    else:
        lines += [
            "- A real old install, its ordinary visible window, a same-path new NSIS "
            "overlay, the new registered version/path and executable digest, the new "
            "ordinary visible window, and the synthetic file survival all matched the "
            "contract."
        ]
    lines += ["", "#### Not claimed / pending", ""]
    lines += [f"- {item}" for item in PENDING]
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate a Windows two-version overlay observation. Pure and offline; "
            "it never installs, launches, downloads, signs, uploads, or publishes."
        )
    )
    parser.add_argument("--observation", required=True, type=Path)
    parser.add_argument("--github-summary", type=Path)
    parser.add_argument("--old-version", default=OLD_VERSION)
    parser.add_argument("--new-version", default=NEW_VERSION)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        observation = json.loads(args.observation.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL  cannot read the observation {args.observation}: {exc}", file=sys.stderr)
        return 1
    config = base.load_config(WINDOWS_CONFIG, WORKSPACE_MANIFEST)
    errors, facts, notes = evaluate(
        observation, config, args.old_version, args.new_version
    )
    summary = render_summary(observation.get("target"), facts, notes, errors)
    print(summary)
    if args.github_summary is not None:
        with args.github_summary.open("a", encoding="utf-8") as stream:
            stream.write(summary + "\n")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
