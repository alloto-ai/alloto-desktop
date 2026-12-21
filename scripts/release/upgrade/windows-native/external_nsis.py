#!/usr/bin/env python3
r"""Trial-only external-NSIS rebuild for the hosted Windows install-layout lane.

cargo-packager 0.11.8 has no supported input for an external NSIS, but it leaves
the script it rendered from the pinned template at
``<out>/.cargo-packager/nsis/<arch>/installer.nsi``. This helper re-invokes the
image or pinned Chocolatey ``makensis`` on exactly that rendered script, with
``!addplugindir`` pointing at the plugin bytes cargo-packager downloaded into its
reserved cache. The trial therefore installs an installer compiled by the
witnessed external compiler, not cargo-packager's own private download.

It refuses on any unknown layout, product or compiler version, quarantines
cargo-packager's own build instead of installing it, and never falls back to that
build. The guarded ``scripts/release/package-windows.ps1`` path, production
packaging, and the trusted pins are unchanged.

Usage (hosted trial only):
    python -B scripts/release/upgrade/windows-native/external_nsis.py --target windows-x64
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as contract  # noqa: E402
import run_native_trial as trial  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
SCHEMA = contract.NSIS_EXTERNAL_BUILD_SCHEMA
OUT_FILE_RE = re.compile(r'(?m)^!define OUTFILE "([^"\\/:*?<>|]+)"\r?$')
COMPILER_TIMEOUT_SECONDS = 1800


class BuildRefused(RuntimeError):
    """The trial-only rebuild cannot be proven safe on this host; nothing installed."""


def expected_installer_name(repo_root: Path, target: str) -> tuple[str, str]:
    if target not in trial.TARGETS:
        raise BuildRefused(f"target must be one of {trial.TARGETS}, got {target!r}")
    arch = trial.ARCH_SUFFIX[target]
    config = trial.read_config(repo_root)
    return f"alloto-desktop_{config['version']}_{arch}-setup.exe", arch


def locate_attempt(repo_root: Path, target: str, temp_root: Path) -> tuple[Path, Path, str, str]:
    """Return (attempt, installer, installer name, arch) for exactly one attempt."""
    _, packaging_root = trial.confined_scratch_path(repo_root / "target" / "packager", temp_root)
    name, arch = expected_installer_name(repo_root, target)
    matches = sorted(packaging_root.glob(f"windows-*/out/{name}"))
    if len(matches) != 1:
        raise BuildRefused(
            f"expected exactly one fresh packaging attempt with {name} under "
            f"{packaging_root}, found {len(matches)}; run the guarded "
            "package-windows.ps1 once on this runner"
        )
    installer = matches[0]
    trial.confined_scratch_path(installer, temp_root)
    if installer.is_symlink() or not installer.is_file():
        raise BuildRefused(f"packaged installer is not a regular file: {installer}")
    return installer.parents[1], installer, name, arch


def read_rendered_template(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise BuildRefused(f"rendered installer.nsi is not a regular file: {path}")
    raw = path.read_bytes()
    if not raw.startswith(b"\xff\xfe"):
        raise BuildRefused(
            f"rendered installer.nsi is not UTF-16LE with BOM; refusing unknown layout: {path}"
        )
    try:
        text = raw[2:].decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise BuildRefused(f"rendered installer.nsi is not valid UTF-16LE: {exc}") from exc
    leftovers = [marker for marker in ("{{", "}}", "{%") if marker in text]
    if leftovers:
        raise BuildRefused(
            f"rendered installer.nsi still has template markers {leftovers}; it was not "
            "rendered by the pinned cargo-packager"
        )
    return text


def locate_rendered_template(
    attempt: Path, arch: str, product_name: str, temp_root: Path
) -> tuple[Path, str]:
    intermediates = attempt.joinpath(*contract.PACKAGER_INTERMEDIATES_PARTS, "nsis", arch)
    matches = sorted(intermediates.glob(contract.RENDERED_TEMPLATE_NAME))
    if len(matches) != 1:
        raise BuildRefused(
            f"expected exactly one rendered installer.nsi under {intermediates}, "
            f"found {len(matches)}"
        )
    path = matches[0]
    trial.confined_scratch_path(path, temp_root)
    text = read_rendered_template(path)
    expected = f'!define PRODUCTNAME "{product_name}"'
    if expected not in text or "Unicode true" not in text:
        raise BuildRefused(
            f"rendered installer.nsi has no {expected} / Unicode marker; refusing unknown layout"
        )
    return path, text


def rendered_out_file(text: str) -> str:
    match = OUT_FILE_RE.search(text)
    if match is None:
        raise BuildRefused(
            "rendered installer.nsi has no plain OutFile name; refusing unknown layout"
        )
    return match.group(1)


def locate_plugins(local_app_data: str) -> tuple[Path, dict[str, str]]:
    cache = Path(local_app_data) / ".cargo-packager"
    directory = cache / contract.NSIS_PLUGIN_RELATIVE_DIR
    digests: dict[str, str] = {}
    for relative in contract.NSIS_PLUGIN_PINS:
        plugin = cache / relative
        if plugin.is_symlink() or not plugin.is_file():
            raise BuildRefused(f"NSIS plugin must be a regular file: {plugin}")
        digests[relative] = trial.sha256_file(plugin)
    return directory, digests


def compiler_arguments(script: Path, plugin_dir: Path | str) -> list[str]:
    """makensis does not accept plugins from outside its own tree without this."""
    return [
        f'/X!addplugindir /x86-unicode "{plugin_dir}"',
        script.name,
    ]


class Makensis:
    """The selected image or pinned Chocolatey compiler, witnessed by /VERSION."""

    def __init__(self, executable: str | Path) -> None:
        self.executable = Path(executable)

    def probe(self) -> dict[str, Any]:
        if self.executable.is_symlink() or not self.executable.is_file():
            raise BuildRefused(
                f"makensis is missing at {self.executable}; provision the image or pinned "
                "Chocolatey nsis before packaging"
            )
        try:
            result = subprocess.run(
                [str(self.executable), "/VERSION"],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BuildRefused(f"cannot probe makensis {self.executable}: {exc}") from exc
        if result.returncode != 0:
            raise BuildRefused(
                f"makensis /VERSION exited {result.returncode}: {result.stderr.strip()}"
            )
        version = contract.parse_makensis_version(
            result.stdout + result.stderr
        )
        return {
            "path": str(self.executable),
            "version": version,
            "probe_exit_code": result.returncode,
        }

    def compile(self, script: Path, plugin_dir: Path) -> None:
        try:
            result = subprocess.run(
                [str(self.executable), *compiler_arguments(script, plugin_dir)],
                cwd=script.parent,
                capture_output=True,
                text=True,
                check=False,
                timeout=COMPILER_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BuildRefused(f"cannot run makensis: {exc}") from exc
        if result.returncode != 0:
            tail = (result.stderr or result.stdout).strip().splitlines()[-5:]
            raise BuildRefused(
                f"makensis failed ({result.returncode}): {' | '.join(tail)}"
            )


def _write_evidence(path: Path, evidence: dict[str, Any]) -> None:
    payload = (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise BuildRefused(f"rebuild evidence already exists: {path}") from exc
    except OSError as exc:
        raise BuildRefused(f"cannot create rebuild evidence {path}: {exc}") from exc
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)


def rebuild(
    repo_root: Path,
    target: str,
    compiler: Any = None,
) -> dict[str, Any]:
    """Compile the pinned rendered script with the selected compiler, then swap it in."""
    temp_root = Path(os.environ.get("RUNNER_TEMP", ""))
    attempt, installer, name, arch = locate_attempt(repo_root, target, temp_root)
    trial.confined_scratch_path(attempt / "bin" / "alloto-desktop.exe", temp_root)
    config = trial.read_config(repo_root)
    script, text = locate_rendered_template(attempt, arch, config["productName"], temp_root)
    produced = script.parent / rendered_out_file(text)
    quarantined = script.parent / contract.CARGO_PACKAGER_BUILT_DIR / name
    evidence_path = attempt.joinpath(
        *contract.PACKAGER_INTERMEDIATES_PARTS, contract.EXTERNAL_BUILD_EVIDENCE_NAME
    )
    for path in (produced, quarantined, evidence_path):
        trial.confined_scratch_path(path, temp_root)
        if os.path.lexists(path):
            raise BuildRefused(f"refusing to overwrite existing rebuild path: {path}")
    if os.path.lexists(quarantined.parent):
        raise BuildRefused(f"quarantine directory already exists: {quarantined.parent}")

    local_app_data = trial.WindowsBackend().resolve_known_folder()
    plugin_dir, plugin_digests = locate_plugins(local_app_data)
    makensis = compiler or Makensis(contract.NSIS_IMAGE_MAKENSIS)
    probe = makensis.probe()
    if probe.get("probe_exit_code") != 0:
        raise BuildRefused("the makensis version probe did not exit 0")
    try:
        contract.parse_makensis_version(probe.get("version"))
    except contract.ContractError as exc:
        raise BuildRefused(f"makensis version is not the witnessed v3 form: {exc}") from exc
    try:
        probed_path = contract.parse_windows_path(probe.get("path"), "compiler.path")
        pinned_path = contract.parse_windows_path(
            contract.NSIS_IMAGE_MAKENSIS, "pinned makensis"
        )
    except contract.ContractError as exc:
        raise BuildRefused(str(exc)) from exc
    if not contract.same_path(probed_path, pinned_path):
        raise BuildRefused(
            f"compiler.path {probed_path} must be the image or pinned Chocolatey "
            f"makensis {pinned_path}"
        )

    rendered_sha256 = trial.sha256_file(script)
    makensis.compile(script, plugin_dir)
    if produced.is_symlink() or not produced.is_file() or produced.stat().st_size == 0:
        raise BuildRefused(f"makensis produced no compiler output at {produced}")

    original_sha256 = trial.sha256_file(installer)
    original_bytes = installer.stat().st_size
    quarantined.parent.mkdir(mode=0o700)
    os.replace(installer, quarantined)
    os.replace(produced, installer)
    rebuilt_sha256 = trial.sha256_file(installer)
    if rebuilt_sha256 == original_sha256:
        raise BuildRefused(
            "the external compiler produced bytes identical to cargo-packager's own build; "
            "the rebuild cannot be proven"
        )

    evidence: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": contract.EXTERNAL_NSIS_MODE,
        "installer_name": name,
        "compiler": {**probe, "fallback_to_cargo_packager_toolchain": False},
        "plugin_search": {
            "mechanism": "!addplugindir",
            "directory": str(plugin_dir),
            "sha256": plugin_digests,
        },
        "rendered_template": {"path": str(script), "sha256": rendered_sha256},
        "cargo_packager_built": {
            "name": name,
            "sha256": original_sha256,
            "bytes": original_bytes,
            "quarantined_path": str(quarantined),
        },
        "rebuilt": {
            "name": name,
            "sha256": rebuilt_sha256,
            "bytes": installer.stat().st_size,
        },
    }
    errors = contract.external_build_errors(evidence, name)
    if errors:
        raise BuildRefused("; ".join(errors))
    _write_evidence(evidence_path, evidence)
    return evidence


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Rebuild the pinned cargo-packager-rendered installer with the image or "
            "pinned Chocolatey makensis (hosted trial only)."
        )
    )
    parser.add_argument("--target", required=True, choices=trial.TARGETS)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if not trial.is_windows_host():
        print(
            "BLOCKED  the external-NSIS rebuild needs the selected native Windows "
            "makensis; refusing on this platform",
            file=sys.stderr,
        )
        return 1
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        print(f"BLOCKED  {'; '.join(runner_errors)}", file=sys.stderr)
        return 1
    try:
        evidence = rebuild(REPO_ROOT, args.target)
    except (BuildRefused, trial.TrialRefused, contract.ContractError, OSError) as exc:
        print(f"BLOCKED  {exc}", file=sys.stderr)
        return 1
    compiler = evidence["compiler"]
    print(f"ok    rebuilt {evidence['installer_name']} with {compiler['version']} at {compiler['path']}")
    print(f"      rendered template sha256: {evidence['rendered_template']['sha256']}")
    print(f"      plugin search: !addplugindir {evidence['plugin_search']['directory']}")
    print(f"      rebuilt installer sha256: {evidence['rebuilt']['sha256']}")
    print(
        "      cargo-packager's own build "
        f"{evidence['cargo_packager_built']['sha256']} is quarantined and not installed"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
