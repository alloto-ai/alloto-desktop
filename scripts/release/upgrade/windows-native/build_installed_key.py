#!/usr/bin/env python3
"""Build the exact product archive package and the fixture-only helper.

Windows and the approved disposable hosted lane only. This step never installs
or launches anything.

* The product package is built from ``git archive`` of the pinned exact product
  archive commit, which is intentionally separate from the reviewed harness
  commit. The archived snapshot is not edited: its own guarded
  ``scripts/release/package-windows.ps1`` and its own trial-only
  ``external_nsis.py`` build the installer.
* The fixture-only ``windows_installed_key_fixture`` example is built from the
  reviewed harness checkout (nondefault feature) and bound to the checked-out
  HEAD. It is a helper only; it is not part of the product package.

Usage (hosted Windows only):
    python -B scripts/release/upgrade/windows-native/build_installed_key.py \
      --reviewed-sha "$GITHUB_SHA" \
      --work "$RUNNER_TEMP/alloto-installed-key-build" \
      --output "$RUNNER_TEMP/alloto-installed-key/build/manifest.json" \
      --github-summary "$GITHUB_STEP_SUMMARY"
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import build_overlay_pair as overlay_build  # noqa: E402
import installed_key_contract as contract  # noqa: E402
import layout_contract as base  # noqa: E402
import overlay_contract as overlay  # noqa: E402
import run_native_trial as trial  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
PACKAGE_TIMEOUT_SECONDS = 3600
REBUILD_TIMEOUT_SECONDS = 1800
HELPER_BUILD_TIMEOUT_SECONDS = 1200


class BuildRefused(RuntimeError):
    """The exact-archive build cannot be proven safe; nothing was installed."""


def _run(
    command: list[str],
    *,
    cwd: Path,
    log: Path,
    env: dict[str, str] | None = None,
    timeout: int,
) -> None:
    log.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with log.open("xb") as stream:
        try:
            result = subprocess.run(
                command,
                cwd=cwd,
                env=env,
                stdout=stream,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BuildRefused(f"command could not run ({type(exc).__name__}): {command[0]}") from exc
    if result.returncode != 0:
        tail = log.read_text(encoding="utf-8", errors="replace")[-3000:]
        raise BuildRefused(
            f"command failed ({result.returncode}): {' '.join(command)}\n{tail}"
        )


def fixture_crate_name(repo_root: Path) -> str:
    """Resolve the one workspace crate that owns the fixture example."""
    manifest_path = repo_root / "Cargo.toml"
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        members = manifest["workspace"]["members"]
    except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise BuildRefused(f"cannot read workspace members from {manifest_path}: {exc}") from exc
    matches: list[str] = []
    for member in members:
        if not isinstance(member, str):
            continue
        example = repo_root / member / "examples" / f"{contract.FIXTURE_EXAMPLE}.rs"
        if example.is_file():
            matches.append(member)
    if len(matches) != 1:
        raise BuildRefused(
            f"expected exactly one workspace crate with examples/{contract.FIXTURE_EXAMPLE}.rs, "
            f"found {len(matches)}"
        )
    crate_manifest = repo_root / matches[0] / "Cargo.toml"
    try:
        name = tomllib.loads(crate_manifest.read_text(encoding="utf-8"))["package"]["name"]
    except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise BuildRefused(f"cannot read package name from {crate_manifest}: {exc}") from exc
    if not isinstance(name, str) or not name:
        raise BuildRefused(f"fixture crate package name is invalid: {name!r}")
    return name


def _prepare_work_root(work: Path, output: Path) -> tuple[Path, Path]:
    temp_root = trial._observation_temp_root()
    try:
        trial.confined_scratch_path(work, temp_root)
        trial.confined_scratch_path(output, temp_root)
    except trial.TrialRefused as exc:
        raise BuildRefused(str(exc)) from exc
    root = Path(os.path.realpath(work))
    if root.exists() and any(root.iterdir()):
        raise BuildRefused(f"build work root must be new or empty: {root}")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if output.exists() or output.is_symlink():
        raise BuildRefused(f"build manifest output must not exist yet: {output}")
    return root, output


def _build_helper(repo_root: Path, reviewed_sha: str, logs: Path) -> dict[str, Any]:
    crate_name = fixture_crate_name(repo_root)
    target_dir = repo_root / "target"
    expected = (
        target_dir
        / contract.RUST_TARGET
        / "debug"
        / "examples"
        / contract.FIXTURE_EXE_NAME
    )
    env = overlay_build.packaging_env()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    _run(
        [
            "cargo",
            "build",
            "--locked",
            "-p",
            crate_name,
            "--example",
            contract.FIXTURE_EXAMPLE,
            "--features",
            contract.FIXTURE_FEATURE,
            "--target",
            contract.RUST_TARGET,
        ],
        cwd=repo_root,
        log=logs / "fixture-helper-build.log",
        env=env,
        timeout=HELPER_BUILD_TIMEOUT_SECONDS,
    )
    if expected.is_symlink() or not expected.is_file():
        raise BuildRefused(f"fixture helper was not built at the exact expected path: {expected}")
    if os.path.normcase(os.path.realpath(expected)) != os.path.normcase(
        os.path.abspath(expected)
    ):
        raise BuildRefused(f"fixture helper path is redirected: {expected}")
    pe = overlay.pe_arch(expected)
    if pe != contract.ARCH:
        raise BuildRefused(
            f"fixture helper PE architecture {pe!r} is not the native {contract.ARCH!r}"
        )
    head = contract.git_head(repo_root)
    if head != reviewed_sha:
        raise BuildRefused(
            f"checked-out harness HEAD {head!r} is not the reviewed SHA {reviewed_sha!r}"
        )
    return {
        "crate_name": crate_name,
        "example": contract.FIXTURE_EXAMPLE,
        "feature": contract.FIXTURE_FEATURE,
        "path": str(expected),
        "sha256": trial.sha256_file(expected),
        "pe_machine": pe,
        "source_sha": head,
    }


def build(
    repo_root: Path,
    reviewed_sha: str,
    work: Path,
    output: Path,
    github_summary: Path | None,
) -> dict[str, Any]:
    if not trial.is_windows_host():
        raise BuildRefused("the exact-archive build requires native Windows tooling")
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        raise BuildRefused("; ".join(runner_errors))
    head = contract.git_head(repo_root)
    clean = contract.git_status_clean(repo_root)
    binding = contract.dispatch_binding_errors(
        reviewed_sha, dict(os.environ), head, clean_tree=clean
    )
    binding.extend(contract.product_archive_binding_errors(repo_root, reviewed_sha))
    if binding:
        raise BuildRefused("; ".join(binding))

    root, output = _prepare_work_root(work, output)
    logs = root / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    source = root / "product-src"
    resolved, subject = overlay_build.snapshot_source(
        repo_root, contract.PRODUCT_ARCHIVE_SHA, source
    )
    if resolved != contract.PRODUCT_ARCHIVE_SHA:
        raise BuildRefused(
            f"resolved product archive commit {resolved!r} is not the exact pinned "
            f"{contract.PRODUCT_ARCHIVE_SHA!r}"
        )

    env = overlay_build.packaging_env()
    package_log = logs / "package.log"
    rebuild_log = logs / "rebuild.log"
    _run(
        [
            "pwsh",
            "-NoProfile",
            "-File",
            str(source / "scripts" / "release" / "package-windows.ps1"),
        ],
        cwd=source,
        log=package_log,
        env=env,
        timeout=PACKAGE_TIMEOUT_SECONDS,
    )
    _run(
        [
            sys.executable,
            "-B",
            str(
                source
                / "scripts"
                / "release"
                / "upgrade"
                / "windows-native"
                / "external_nsis.py"
            ),
            "--target",
            contract.TARGET,
        ],
        cwd=source,
        log=rebuild_log,
        env=env,
        timeout=REBUILD_TIMEOUT_SECONDS,
    )

    backend = trial.WindowsBackend()
    try:
        inputs = backend.packaging_inputs(source, contract.TARGET)
        probe = backend.packager_probe()
    except trial.TrialRefused as exc:
        raise BuildRefused(str(exc)) from exc
    probe_errors = base.packager_probe_errors(probe)
    if probe_errors:
        raise BuildRefused("; ".join(probe_errors))
    digest_errors = base.packager_digest_errors(
        {**inputs, "nsis_plugin_sha256": {}}
    )
    if digest_errors:
        raise BuildRefused("; ".join(digest_errors))
    arch = overlay.arch_for_target(contract.TARGET)
    installer = inputs["installer"]
    staged_pe = overlay.pe_arch(Path(installer["staged_binary_path"]))
    if arch != contract.ARCH or staged_pe != contract.ARCH:
        raise BuildRefused(
            f"staged product executable PE architecture {staged_pe!r} is not {contract.ARCH!r}"
        )
    product_config = trial.read_config(source)
    helper = _build_helper(repo_root, reviewed_sha, logs)

    manifest: dict[str, Any] = {
        "schema": contract.BUILD_SCHEMA,
        "synthetic": True,
        "installed": False,
        "launched": False,
        "reviewed_sha": reviewed_sha,
        "product": {
            "archive_sha": contract.PRODUCT_ARCHIVE_SHA,
            "resolved_commit": resolved,
            "commit_subject": subject,
            "is_ancestor_of_harness": contract.git_is_ancestor(
                repo_root, contract.PRODUCT_ARCHIVE_SHA, reviewed_sha
            ),
            "separate_from_harness": reviewed_sha != contract.PRODUCT_ARCHIVE_SHA,
            "snapshot_path": str(source),
            "package_script": "scripts/release/package-windows.ps1",
            "package_exit_code": 0,
            "package_log": str(package_log),
            "rebuild_script": "scripts/release/upgrade/windows-native/external_nsis.py",
            "rebuild_exit_code": 0,
            "rebuild_log": str(rebuild_log),
            "version": product_config["version"],
            "installer": {
                "path": installer["path"],
                "name": installer["name"],
                "bytes": installer["bytes"],
                "sha256": installer["sha256"],
            },
            "installer_sha256": installer["sha256"],
            "staged_binary": {
                "path": installer["staged_binary_path"],
                "sha256": installer["staged_binary_sha256"],
                "pe_machine": staged_pe,
            },
            "crate_archive_sha256": inputs["crate_archive_sha256"],
            "template_sha256": inputs["template_sha256"],
            "external_build": inputs["external_build"],
        },
        "helper": helper,
        "tool": {
            "path": probe.get("tool_path"),
            "version": probe.get("tool_version"),
        },
        "non_claims": [
            "This manifest records a build only; nothing was installed or launched.",
            "The product package was built from the exact pinned archive commit, separate "
            "from the reviewed harness commit that built the fixture-only helper.",
        ],
    }
    errors = contract.build_errors(manifest, reviewed_sha=reviewed_sha, config=base.load_config())
    if errors:
        raise BuildRefused("; ".join(errors))
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        descriptor = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise BuildRefused(f"build manifest output already exists: {output}") from exc
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)

    plugin_lines = overlay.plugin_digest_lines("product", manifest["product"])
    if github_summary is not None:
        lines = [
            "",
            "### Windows installed-key startup build",
            "",
            f"- harness reviewed SHA: `{reviewed_sha}`",
            f"- exact product archive SHA: `{contract.PRODUCT_ARCHIVE_SHA}` ({subject})",
            f"- installer: `{installer['name']}` sha256 `{installer['sha256']}`",
            f"- staged product executable sha256 `{installer['staged_binary_sha256']}` ({staged_pe})",
            f"- fixture-only helper: `{helper['crate_name']}` example `{contract.FIXTURE_EXAMPLE}` "
            f"sha256 `{helper['sha256']}` ({helper['pe_machine']})",
            f"- cargo-packager: {probe.get('tool_version')}",
            "- nothing was installed or launched by this step",
            *[f"- {line}" for line in plugin_lines],
            "",
        ]
        with github_summary.open("a", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
    return manifest


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reviewed-sha", required=True)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--github-summary", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        manifest = build(
            REPO_ROOT,
            args.reviewed_sha,
            args.work,
            args.output,
            args.github_summary,
        )
    except (
        BuildRefused,
        trial.TrialRefused,
        base.ContractError,
        overlay_build.BuildRefused,
        OSError,
    ) as exc:
        print(f"BLOCKED  {exc}", file=sys.stderr)
        return 1
    product = manifest["product"]
    helper = manifest["helper"]
    print(
        f"ok    product archive {product['archive_sha']} installer sha256 "
        f"{product['installer']['sha256']} staged {product['staged_binary']['sha256']}"
    )
    print(
        f"ok    fixture helper {helper['crate_name']} example {helper['example']} "
        f"sha256 {helper['sha256']} source {helper['source_sha']}"
    )
    print(f"manifest {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
