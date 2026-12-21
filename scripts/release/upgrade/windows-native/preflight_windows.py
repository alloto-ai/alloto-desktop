#!/usr/bin/env python3
r"""Read-only native Windows host preflight witness for the I-slice trial.

The full install-layout trial now follows the superseded hosted-acceptance
policy: it prefers the image or pinned Chocolatey NSIS and uses
cargo-packager's own toolchain as the supported minimal way. This companion lane
is intentionally narrower and independent of that packaging path: it reads the
native ``SHGetKnownFolderPath(FOLDERID_LocalAppData)`` path, derives the expected
default install root and private data root, and records whether a disposable
host is still clean for the default and custom locations.

It never reads package bytes, probes or installs a packager, runs an installer,
launches the app, creates an install/data directory, or touches a credential.
The only write is one synthetic observation below a fresh, exclusively created
directory in the runner temp root. A clean result is a host-preflight witness,
not install-layout or runtime evidence.

Usage (manual hosted Windows lane only):
    python -B scripts/release/upgrade/windows-native/preflight_windows.py \
        --observation "$env:RUNNER_TEMP\alloto-windows-native-preflight\observation.json"

The report is printed to stdout for the workflow to append to the step summary;
this helper never accepts or writes a caller-supplied summary path.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as contract  # noqa: E402
import run_native_trial as trial  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
SCHEMA = "alloto.windows-native-preflight.observation.v1"
PREFLIGHT_CHECKS = contract.REQUIRED_PRECONDITIONS
PENDING = (
    "This is not install-layout evidence: no package byte was read and no installer was run, "
    "so the real NSIS default/custom roots are not observed.",
    "The synthetic witness file and AllotoData/desktop directory were not created; the trial's "
    "write/overwrite invariants remain unexercised.",
    "No app was launched, no runtime data root was adopted, and no credential, uninstaller, "
    "upgrade, updater handoff, or rollback behavior was exercised.",
    "The host-clean checks describe only this run on a fresh disposable hosted runner; they do "
    "not prove another host is clean or that a local developer machine is safe to use.",
)


class PreflightRefused(RuntimeError):
    """A precondition or host check failed; no package or install action is allowed."""


def is_windows_host() -> bool:
    """The native known-folder lane is only valid on a Windows host."""
    return os.name == "nt" and sys.platform == "win32"


def hosted_runner_errors() -> list[str]:
    """Return why this process is not the approved hosted lane, if anything."""
    errors = []
    if os.environ.get("GITHUB_ACTIONS") != "true":
        errors.append(
            "this read-only lane must run on a disposable GitHub Actions runner; "
            "set GITHUB_ACTIONS=true only on that runner"
        )
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        errors.append(
            "this read-only lane requires RUNNER_ENVIRONMENT=github-hosted; "
            "self-hosted runners are not the approved disposable lane"
        )
    if not os.environ.get("RUNNER_TEMP"):
        errors.append("RUNNER_TEMP is required for the observation output")
    return errors


def _path_record(backend: Any, path: str) -> dict[str, Any]:
    try:
        exists = bool(backend.path_lexists(path))
    except OSError as exc:
        raise PreflightRefused(f"cannot inspect path {path}: {exc}") from exc
    return {"path": path, "exists": exists}


def collect_preflight(repo_root: Path, backend: Any) -> dict[str, Any]:
    """Read only the native host facts needed before the install trial.

    The expected default/data paths come from the native known folder and the
    committed product name. The ``LOCALAPPDATA`` environment value is recorded
    only for comparison and never used to derive an expectation.
    """
    try:
        config = trial.read_config(repo_root)
        known_raw = backend.resolve_known_folder()
        known = contract.parse_windows_path(known_raw, "native FOLDERID_LocalAppData")
        env_raw = backend.env_local_appdata()
        custom_raw = backend.custom_target()
        custom = contract.parse_windows_path(custom_raw, "custom target")
    except (contract.ContractError, OSError, trial.TrialRefused) as exc:
        raise PreflightRefused(str(exc)) from exc

    product_name = config["productName"]
    default_root, data_root = contract.derive_roots(known, product_name)
    data_parent = data_root.parent
    witness = contract.join_windows(data_root, contract.WITNESS_FILENAME)
    if contract.paths_overlap(default_root, data_root):
        raise PreflightRefused(
            f"derived default install root {default_root} overlaps data root {data_root}"
        )
    if contract.paths_overlap(custom, data_root):
        raise PreflightRefused(f"custom target {custom} overlaps data root {data_root}")
    if contract.paths_overlap(custom, default_root):
        raise PreflightRefused(
            f"custom target {custom} overlaps default install root {default_root}"
        )

    path_names = {
        "data_parent": str(data_parent),
        "default_install_root": str(default_root),
        "custom_target_parent": str(custom.parent),
        "custom_target": str(custom),
    }
    paths = {name: _path_record(backend, path) for name, path in path_names.items()}
    try:
        keys = backend.registry_keys()
        start_menu = backend.start_menu_destinations(product_name)
        redirected = backend.redirected_install_paths(list(path_names.values()))
    except (OSError, trial.TrialRefused) as exc:
        raise PreflightRefused(str(exc)) from exc

    preconditions = {
        "data_parent_absent": not paths["data_parent"]["exists"],
        "default_install_root_absent": not paths["default_install_root"]["exists"],
        "custom_target_parent_absent": not paths["custom_target_parent"]["exists"],
        "custom_target_absent": not paths["custom_target"]["exists"],
        "alloto_location_key_absent": not keys.get("saved_location_key_exists", True),
        "alloto_uninstall_key_absent": not keys.get("uninstall_key_exists", True),
        "start_menu_destinations_absent": not start_menu,
        "install_paths_not_redirected": not redirected,
    }

    env_path = None
    env_note = None
    if isinstance(env_raw, str) and env_raw:
        try:
            env_path = contract.parse_windows_path(env_raw, "env_local_appdata")
        except contract.ContractError as exc:
            env_note = f"observed LOCALAPPDATA was ignored and not used: {exc}"
    else:
        env_note = "observed LOCALAPPDATA was absent or empty and was not used"
    if env_path is not None:
        if contract.same_path(env_path, known):
            env_note = f"environment LOCALAPPDATA matched the native known folder: {known}"
        else:
            env_note = (
                f"environment LOCALAPPDATA differs from native FOLDERID_LocalAppData "
                f"({env_path} vs {known}); no expectation uses the environment value"
            )

    clean = all(preconditions.values())
    return {
        "schema": SCHEMA,
        "synthetic": True,
        "read_only_preflight": True,
        "package_bytes_read": False,
        "installer_executed": False,
        "runtime_app_launched": False,
        "install_or_data_created": False,
        "host": backend.os_info(),
        "runner": {
            "github_actions": os.environ.get("GITHUB_ACTIONS") == "true",
            "runner_environment": os.environ.get("RUNNER_ENVIRONMENT"),
            "runner_temp_present": bool(os.environ.get("RUNNER_TEMP")),
        },
        "product_name": product_name,
        "known_folder": {
            "folder_id": contract.FOLDERID_LOCAL_APPDATA,
            "path": known_raw,
        },
        "env_local_appdata": env_raw,
        "env_note": env_note,
        "derived": {
            "default_install_root": str(default_root),
            "data_parent": str(data_parent),
            "data_root": str(data_root),
            "witness_path": str(witness),
        },
        "custom_target": custom_raw,
        "paths": paths,
        "start_menu": {"existing": start_menu},
        "registry": keys,
        "redirected_paths": redirected,
        "preconditions": preconditions,
        "clean": clean,
        "checked_unix": backend.now(),
    }


def evaluate_preflight(observation: Any) -> list[str]:
    """Validate the witness shape and every clean-host precondition."""
    if not isinstance(observation, dict):
        return ["preflight observation must be an object"]
    errors: list[str] = []
    if observation.get("schema") != SCHEMA:
        errors.append(f"observation.schema must be {SCHEMA!r}")
    if observation.get("synthetic") is not True:
        errors.append("observation must be marked as a synthetic witness")
    if observation.get("read_only_preflight") is not True:
        errors.append("observation must be marked read-only")
    for field in (
        "package_bytes_read",
        "installer_executed",
        "runtime_app_launched",
        "install_or_data_created",
    ):
        if observation.get(field) is not False:
            errors.append(f"observation.{field} must be false")

    known = observation.get("known_folder")
    if not isinstance(known, dict):
        errors.append("observation.known_folder must be an object")
    else:
        if str(known.get("folder_id", "")).upper() != contract.FOLDERID_LOCAL_APPDATA:
            errors.append(
                f"known_folder.folder_id {known.get('folder_id')!r} is not "
                f"FOLDERID_LocalAppData {contract.FOLDERID_LOCAL_APPDATA}"
            )
        try:
            contract.parse_windows_path(known.get("path"), "known_folder.path")
        except contract.ContractError as exc:
            errors.append(str(exc))

    paths = observation.get("paths")
    if not isinstance(paths, dict):
        errors.append("observation.paths must be an object")
    else:
        for name in (
            "data_parent",
            "default_install_root",
            "custom_target_parent",
            "custom_target",
        ):
            record = paths.get(name)
            if not isinstance(record, dict):
                errors.append(f"observation.paths.{name} must be an object")
                continue
            try:
                contract.parse_windows_path(record.get("path"), f"paths.{name}.path")
            except contract.ContractError as exc:
                errors.append(str(exc))
            if not isinstance(record.get("exists"), bool):
                errors.append(f"observation.paths.{name}.exists must be a boolean")

    preconditions = observation.get("preconditions")
    if not isinstance(preconditions, dict):
        errors.append("observation.preconditions must be an object")
        preconditions = {}
    for name in PREFLIGHT_CHECKS:
        if preconditions.get(name) is not True:
            errors.append(f"precondition {name!r} was not true on this host")
    redirected = observation.get("redirected_paths")
    if not isinstance(redirected, list):
        errors.append("observation.redirected_paths must be a list")
    elif redirected:
        errors.append(f"install/data paths are redirected: {redirected!r}")
    if observation.get("clean") is not all(
        preconditions.get(name) is True for name in PREFLIGHT_CHECKS
    ):
        errors.append("observation.clean must equal the conjunction of the preconditions")
    return errors


def render_summary(observation: Any, errors: list[str]) -> str:
    lines = ["### Windows native host preflight (read-only witness)", ""]
    if isinstance(observation, dict):
        known = observation.get("known_folder")
        derived = observation.get("derived")
        if isinstance(known, dict):
            lines.append(f"- native FOLDERID_LocalAppData: {known.get('path')}")
        if isinstance(derived, dict):
            lines.append(f"- expected default install root: {derived.get('default_install_root')}")
            lines.append(f"- expected data root: {derived.get('data_root')}")
            lines.append(f"- synthetic witness would be: {derived.get('witness_path')}")
        lines.append(f"- custom target checked: {observation.get('custom_target')}")
        lines.append(f"- environment LOCALAPPDATA note: {observation.get('env_note')}")
        preconditions = observation.get("preconditions")
        if isinstance(preconditions, dict):
            for name in PREFLIGHT_CHECKS:
                state = "true" if preconditions.get(name) is True else "FALSE"
                lines.append(f"- {name}: {state}")
    lines += ["", f"#### Verdict: {'CLEAN' if not errors else 'NOT CLEAN'}", ""]
    lines += [f"- FAIL: {error}" for error in errors]
    lines += ["", "#### Not claimed / pending", ""]
    lines += [f"- {item}" for item in PENDING]
    lines.append("")
    return "\n".join(lines)


def run_preflight(
    repo_root: Path,
    observation_path: Path,
    backend: Any,
    *,
    require_hosted_runner: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Collect the read-only witness and write it to the confined output path."""
    if require_hosted_runner:
        runner_errors = hosted_runner_errors()
        if runner_errors:
            raise PreflightRefused("; ".join(runner_errors))
    observation = collect_preflight(repo_root, backend)
    destination = trial.prepare_observation_path(Path(observation_path))
    trial._write_observation(destination, observation)
    return observation, evaluate_preflight(observation)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Record a read-only native Windows FOLDERID_LocalAppData and clean-host "
            "preflight witness. Never reads package bytes or runs an installer."
        )
    )
    parser.add_argument("--observation", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if not is_windows_host():
        print(
            "FAIL  this preflight reads native Windows Known Folders and must run on a "
            "fresh disposable Windows host; refusing on this platform",
            file=sys.stderr,
        )
        return 1
    try:
        observation, errors = run_preflight(REPO_ROOT, args.observation, trial.WindowsBackend())
    except (PreflightRefused, trial.TrialRefused) as exc:
        print(f"REFUSED  {exc}", file=sys.stderr)
        return 1
    print(render_summary(observation, errors))
    print(f"observation written: {args.observation}")
    if errors:
        for error in errors:
            print(f"FAIL  {error}", file=sys.stderr)
        print(f"FAIL  {len(errors)} host preflight failure(s)", file=sys.stderr)
        return 1
    print(
        "ok    native known folder and clean-host preflight recorded; this is not "
        "install-layout or runtime evidence"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))