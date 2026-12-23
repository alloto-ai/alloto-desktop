#!/usr/bin/env python3
"""Build the Windows two-version overlay pair in separate scratch (item 6).

Historical mode snapshots the pinned old commit and the checked-out new commit
into two separate directories below the runner temp root. Branch experiment
mode (``--mode preferences-key-overlay``) snapshots the same pinned reviewed
main source commit twice instead. Version strings are injected only into the
disposable snapshot copies (old 0.1.0, new 0.1.1) in the workspace manifest,
workspace-inherited lock entries/dependency refs and both ``Packager.toml``
files; the independent excluded ``alloto-updater`` workspace is never stamped.
Each side is then packaged with the unchanged guarded
``scripts/release/package-windows.ps1`` and rebuilt with the selected image or
pinned Chocolatey ``makensis`` through ``external_nsis.py``.

This script only builds. It never installs, launches, upgrades, signs, uploads,
or publishes. It never reads a real client config or credential. Windows and the
approved disposable hosted lane only: ``GITHUB_ACTIONS=true``,
``RUNNER_ENVIRONMENT=github-hosted`` and ``RUNNER_TEMP`` are required before any
packaging runs.

The explicit ``--reviewed-sha`` must equal the runner ``GITHUB_SHA``, the
repository ``alloto-ai/alloto-desktop``, trusted main or the approved parallel
branch, and the checked-out HEAD. The pinned old ref is never overridable.

Separate scratch is required because the packaging validator reserves
``%LOCALAPPDATA%\\.cargo-packager`` and refuses a second native run in the same
account. After the old side has been rebuilt and its evidence recorded, the
cache is moved aside, so the new side packages with a fresh cache.

Usage (hosted Windows only):
    python -B scripts/release/upgrade/windows-native/build_overlay_pair.py \
      --target windows-x64 --work "$RUNNER_TEMP/alloto-overlay" \
      --output "$RUNNER_TEMP/alloto-overlay/manifest.json" \
      --reviewed-sha "$GITHUB_SHA"
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as contract  # noqa: E402
import overlay_contract as overlay  # noqa: E402
import run_native_trial as trial  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
TARGETS = trial.TARGETS


class BuildRefused(RuntimeError):
    """The two-version build cannot be proven safe on this host; nothing installed."""


def sha256_file(path: Path) -> str:
    return trial.sha256_file(Path(path))


def _run(command: list[str], *, cwd: Path, log: Path, env: dict[str, str] | None = None) -> None:
    log.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with log.open("xb") as stream:
        result = subprocess.run(
            command, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT, check=False
        )
    if result.returncode != 0:
        tail = log.read_text(encoding="utf-8", errors="replace")[-4000:]
        raise BuildRefused(f"command failed ({result.returncode}): {' '.join(command)}\n{tail}")


def snapshot_source(repo: Path, commit: str, destination: Path) -> tuple[str, str]:
    """Return (resolved commit, subject) after a safe git archive extraction."""
    if destination.exists():
        raise BuildRefused(f"snapshot destination already exists: {destination}")
    resolved = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if resolved.returncode != 0:
        raise BuildRefused(f"cannot resolve build ref {commit!r}: {resolved.stderr.strip()}")
    full = resolved.stdout.strip()
    if len(full) not in (40, 64) or any(c not in "0123456789abcdef" for c in full):
        raise BuildRefused(f"git did not resolve {commit!r} to a full commit: {full!r}")
    subject = subprocess.run(
        ["git", "-C", str(repo), "show", "-s", "--format=%s", full],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    archive = destination.with_suffix(".tar")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with archive.open("xb") as stream:
        result = subprocess.run(
            ["git", "-C", str(repo), "archive", "--format=tar", full],
            stdout=stream,
            stderr=subprocess.PIPE,
            check=False,
        )
    if result.returncode != 0:
        raise BuildRefused(
            f"git archive failed for {full}: {result.stderr.decode('utf-8', 'replace')[-2000:]}"
        )
    extract_tar(archive, destination)
    archive.unlink()
    return full, subject


def extract_tar(archive: Path, destination: Path) -> None:
    root = destination.resolve()
    with tarfile.open(archive, "r:") as tar:
        for member in tar.getmembers():
            relative = Path(member.name)
            if relative.is_absolute() or ".." in relative.parts:
                raise BuildRefused(f"archive member escapes the snapshot: {member.name!r}")
            target = (root / relative).resolve(strict=False)
            try:
                target.relative_to(root)
            except ValueError as exc:
                raise BuildRefused(
                    f"archive member escapes the snapshot: {member.name!r}"
                ) from exc
            if member.issym() or member.islnk():
                raise BuildRefused(
                    f"archive member is a link, which this harness refuses: {member.name!r}"
                )
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    raise BuildRefused(f"archive member has no data: {member.name!r}")
                with source, target.open("xb") as stream:
                    shutil.copyfileobj(source, stream)
            else:
                raise BuildRefused(
                    f"archive member is not a regular file or directory: {member.name!r}"
                )


def _replace_section_version(text: str, section: str, version: str) -> tuple[str, bool]:
    import re

    lines = text.splitlines(keepends=True)
    in_section = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if re.fullmatch(rf"\[\s*{re.escape(section)}\s*\]", stripped):
            in_section = True
            continue
        if in_section and stripped.startswith("["):
            break
        if in_section and re.match(r"^version\s*=", stripped):
            lines[index] = re.sub(
                r'^(\s*version\s*=\s*)"[^"]*"', rf'\g<1>"{version}"', line, count=1
            )
            return "".join(lines), True
    return text, False


def _replace_top_level_version(text: str, version: str) -> tuple[str, bool]:
    import re

    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if re.match(r"^version\s*=", line):
            lines[index] = re.sub(
                r'^(\s*version\s*=\s*)"[^"]*"', rf'\g<1>"{version}"', line, count=1
            )
            return "".join(lines), True
    return text, False


def workspace_inherited_packages(source: Path) -> list[str]:
    """Return workspace members that inherit ``version.workspace = true``.

    ``alloto-updater`` is deliberately an independent workspace (root
    ``exclude``) with its own explicit version and lockfile; it must never be
    stamped with the desktop workspace's version. Reading the member manifests
    makes that distinction structural instead of guessing by name or version.
    """
    cargo_toml = source / "Cargo.toml"
    manifest = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    workspace = manifest.get("workspace")
    if not isinstance(workspace, dict):
        raise BuildRefused(f"Cargo.toml has no [workspace] table: {cargo_toml}")
    members = workspace.get("members")
    excluded = workspace.get("exclude", [])
    if not isinstance(members, list) or not isinstance(excluded, list):
        raise BuildRefused(f"Cargo.toml workspace members/exclude are not lists: {cargo_toml}")
    excluded_set = {str(item).replace("\\", "/").rstrip("/") for item in excluded}
    names: list[str] = []
    for raw_member in members:
        if not isinstance(raw_member, str) or not raw_member:
            raise BuildRefused(f"Cargo.toml has an invalid workspace member: {raw_member!r}")
        member = raw_member.replace("\\", "/").rstrip("/")
        if any(token in member for token in "*?["):
            raise BuildRefused(
                f"workspace member glob {member!r} is not supported by the trial stamping helper"
            )
        if member in excluded_set:
            continue
        member_manifest_path = source / member / "Cargo.toml"
        try:
            member_manifest = tomllib.loads(member_manifest_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise BuildRefused(f"cannot read workspace member manifest {member_manifest_path}: {exc}") from exc
        package = member_manifest.get("package")
        if not isinstance(package, dict):
            continue
        version = package.get("version")
        if not (isinstance(version, dict) and version.get("workspace") is True):
            continue
        name = package.get("name")
        if not isinstance(name, str) or not name:
            raise BuildRefused(f"workspace member {member} has no package name")
        if name in names:
            raise BuildRefused(f"duplicate workspace-inherited package name {name!r}")
        names.append(name)
    if not names:
        raise BuildRefused(f"Cargo.toml has no workspace-inherited member packages: {cargo_toml}")
    return names


def _patch_lock_packages(
    text: str,
    old_version: str,
    new_version: str,
    inherited_names: set[str],
) -> tuple[str, int, int, list[dict[str, str]]]:
    """Stamp only workspace-inherited lock entries and their dependency refs.

    Returns (patched text, package version lines changed, dependency refs
    changed, untouched independent local packages). Source-backed packages and
    excluded/independent local packages (notably ``alloto-updater``) are never
    rewritten, including references to them.
    """
    blocks = re.split(r"(?m)(?=^\[\[package\]\]\s*$)", text)
    changed_packages = 0
    changed_refs = 0
    independent: list[dict[str, str]] = []
    result: list[str] = []
    for block in blocks:
        if not block.startswith("[[package]]"):
            result.append(block)
            continue
        name_match = re.search(r'(?m)^name\s*=\s*"([^"]+)"\s*$', block)
        version_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', block)
        name = name_match.group(1) if name_match else None
        version = version_match.group(1) if version_match else None
        sourced = re.search(r"(?m)^source\s*=", block) is not None
        if name and version and not sourced and name not in inherited_names:
            independent.append({"name": name, "version": version})
        if not sourced and name in inherited_names and version == old_version:
            block, count = re.subn(
                r'(?m)^(version[ \t]*=[ \t]*)"[^"]+"[ \t]*$',
                rf'\g<1>"{new_version}"',
                block,
                count=1,
            )
            changed_packages += count
        # Dependency references are qualified only when more than one version
        # exists, but patch them in every package block so a reference to an
        # inherited workspace package always follows the stamped version. A
        # reference to the independent alloto-updater is never in this set.
        for dep_name in sorted(inherited_names):
            pattern = (
                rf'(?m)^([ \t]*)"{re.escape(dep_name)} {re.escape(old_version)}"'
                rf'(,?[ \t]*)$'
            )
            block, refs = re.subn(pattern, rf'\g<1>"{dep_name} {new_version}"\g<2>', block)
            changed_refs += refs
        result.append(block)
    return "".join(result), changed_packages, changed_refs, sorted(independent, key=lambda item: item["name"])


def inject_version(source: Path, version: str) -> dict[str, Any]:
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version):
        raise BuildRefused(f"injected version is not semver: {version!r}")
    cargo_toml = source / "Cargo.toml"
    original = cargo_toml.read_text(encoding="utf-8")
    old_version = tomllib.loads(original)["workspace"]["package"]["version"]
    inherited_names = workspace_inherited_packages(source)
    patched, replaced = _replace_section_version(original, "workspace.package", version)
    if not replaced:
        raise BuildRefused(f"Cargo.toml has no [workspace.package] version: {cargo_toml}")
    cargo_toml.write_text(patched, encoding="utf-8")

    lock_path = source / "Cargo.lock"
    lock_before = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    local_before = {
        package["name"]: package["version"]
        for package in lock_before.get("package", [])
        if "source" not in package and package.get("name") not in inherited_names
    }
    lock, count, refs, independent = _patch_lock_packages(
        lock_path.read_text(encoding="utf-8"), old_version, version, set(inherited_names)
    )
    if count == 0:
        raise BuildRefused(
            f"Cargo.lock has no workspace-inherited package at the tracked workspace "
            f"version {old_version}"
        )
    if count != len(inherited_names):
        raise BuildRefused(
            f"Cargo.lock matched {count} workspace-inherited package entries, expected "
            f"{len(inherited_names)} for {sorted(inherited_names)} at {old_version}"
        )
    lock_after = tomllib.loads(lock)
    after_by_name = {
        package["name"]: package
        for package in lock_after.get("package", [])
        if "source" not in package
    }
    for name in inherited_names:
        entry = after_by_name.get(name)
        if entry is None or entry.get("version") != version:
            raise BuildRefused(
                f"Cargo.lock workspace-inherited package {name!r} is not stamped {version!r}"
            )
    for name, expected in local_before.items():
        entry = after_by_name.get(name)
        if entry is None or entry.get("version") != expected:
            raise BuildRefused(
                f"Cargo.lock independent local package {name!r} changed from {expected!r}; "
                "excluded workspaces such as alloto-updater must keep their own version"
            )
    lock_path.write_text(lock, encoding="utf-8")

    for relative in ("packaging/windows/Packager.toml", "packaging/macos/Packager.toml"):
        path = source / relative
        text, changed = _replace_top_level_version(path.read_text(encoding="utf-8"), version)
        if not changed:
            raise BuildRefused(f"{relative} has no top-level version")
        path.write_text(text, encoding="utf-8")

    actual = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if actual != version:
        raise BuildRefused(f"Cargo.toml injected version is {actual!r}, not {version!r}")
    return {
        "tracked_base_version": old_version,
        "injected_version": version,
        "lock_packages_patched": count,
        "lock_dependency_refs_patched": refs,
        "workspace_inherited_packages": sorted(inherited_names),
        "independent_lock_packages": independent,
        "patched": [
            "Cargo.toml",
            "Cargo.lock",
            "packaging/windows/Packager.toml",
            "packaging/macos/Packager.toml",
        ],
    }


def install_current_helpers(source: Path) -> None:
    """Use this repository's current native helpers inside each snapshot."""
    destination = source / "scripts" / "release" / "upgrade" / "windows-native"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        HELPER_DIR,
        destination,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", "tests"),
    )


def packaging_env() -> dict[str, str]:
    env = os.environ.copy()
    for name in (
        "CARGO_PACKAGER_SIGN_PRIVATE_KEY",
        "CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD",
        "CARGO_BUILD_TARGET",
    ):
        env.pop(name, None)
    return env


def build_side(
    repo: Path,
    ref: str,
    version: str,
    target: str,
    work: Path,
    logs: Path,
    side: str,
) -> dict[str, Any]:
    source = work / f"{side}-src"
    resolved, subject = snapshot_source(repo, ref, source)
    injection = inject_version(source, version)
    install_current_helpers(source)
    env = packaging_env()
    _run(
        ["pwsh", "-NoProfile", "-File", str(source / "scripts" / "release" / "package-windows.ps1")],
        cwd=source,
        log=logs / f"package-{version}.log",
        env=env,
    )
    _run(
        [
            sys.executable,
            "-B",
            str(source / "scripts" / "release" / "upgrade" / "windows-native" / "external_nsis.py"),
            "--target",
            target,
        ],
        cwd=source,
        log=logs / f"rebuild-{version}.log",
        env=env,
    )
    inputs = trial.WindowsBackend().packaging_inputs(source, target)
    arch = overlay.arch_for_target(target)
    installer = inputs["installer"]
    staged_sha256 = installer["staged_binary_sha256"]
    staged_pe = overlay.pe_arch(Path(installer["staged_binary_path"]))
    if arch is None or staged_pe != arch:
        raise BuildRefused(
            f"{version}: staged executable PE architecture {staged_pe!r} is not {arch!r}"
        )
    side = {
        "ref": resolved,
        "commit_subject": subject,
        "version": version,
        **injection,
        "installer": {
            "path": installer["path"],
            "name": installer["name"],
            "bytes": installer["bytes"],
            "sha256": installer["sha256"],
        },
        "staged_binary": {
            "path": installer["staged_binary_path"],
            "sha256": staged_sha256,
            "pe_machine": staged_pe,
        },
        "crate_archive_sha256": inputs["crate_archive_sha256"],
        "template_sha256": inputs["template_sha256"],
        "external_build": inputs["external_build"],
    }
    verify_side_paths(side)
    return side


def verify_side_paths(side: dict[str, Any]) -> None:
    installer = Path(side["installer"]["path"])
    staged = Path(side["staged_binary"]["path"])
    if installer.is_symlink() or not installer.is_file():
        raise BuildRefused(f"installer is not a regular file: {installer}")
    if sha256_file(installer) != side["installer"]["sha256"]:
        raise BuildRefused(f"installer digest changed after validation: {installer}")
    if staged.is_symlink() or not staged.is_file():
        raise BuildRefused(f"staged executable is not a regular file: {staged}")
    if sha256_file(staged) != side["staged_binary"]["sha256"]:
        raise BuildRefused(f"staged executable digest changed after validation: {staged}")


def move_packager_cache_aside(work: Path, label: str) -> Path | None:
    cache = Path(trial.WindowsBackend().resolve_known_folder()) / ".cargo-packager"
    if not cache.exists():
        return None
    destination = work / f"cargo-packager-cache-{label}"
    if destination.exists():
        raise BuildRefused(f"cache destination already exists: {destination}")
    shutil.move(str(cache), str(destination))
    return destination


def source_refs_for_mode(mode: str, reviewed_sha: str) -> tuple[str, str]:
    """Return (old_source_ref, new_source_ref) for the selected overlay mode."""
    if mode == overlay.MODE_PREFERENCES_KEY:
        return overlay.PREFERENCES_KEY_SOURCE_REF, overlay.PREFERENCES_KEY_SOURCE_REF
    if mode == overlay.MODE_HISTORICAL:
        return overlay.OLD_REF, reviewed_sha
    raise BuildRefused(f"overlay mode must be one of {overlay.MODES}, got {mode!r}")


def build_pair(
    repo: Path,
    target: str,
    work: Path,
    output: Path,
    *,
    reviewed_sha: str,
    old_version: str = overlay.OLD_VERSION,
    new_version: str = overlay.NEW_VERSION,
    mode: str = overlay.MODE_HISTORICAL,
) -> dict[str, Any]:
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        raise BuildRefused("; ".join(runner_errors))
    binding = overlay.dispatch_binding_errors(
        reviewed_sha, os.environ, head=overlay.git_head(repo), mode=mode
    )
    if binding:
        raise BuildRefused("; ".join(binding))
    if target not in TARGETS:
        raise BuildRefused(f"target must be one of {TARGETS}, got {target!r}")
    if old_version == new_version:
        raise BuildRefused("the two versions must differ")
    if mode == overlay.MODE_PREFERENCES_KEY and (
        old_version != overlay.OLD_VERSION or new_version != overlay.NEW_VERSION
    ):
        raise BuildRefused(
            f"the branch experiment versions are fixed at {overlay.OLD_VERSION} and "
            f"{overlay.NEW_VERSION}"
        )
    old_ref, new_ref = source_refs_for_mode(mode, reviewed_sha)
    root = Path(os.path.realpath(work))
    if root.exists() and any(root.iterdir()):
        raise BuildRefused(f"work root must be new or empty: {root}")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if output.exists() or output.is_symlink():
        raise BuildRefused(f"manifest output must not exist yet: {output}")
    logs = root / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)

    old = build_side(repo, old_ref, old_version, target, root, logs, "old")
    moved = move_packager_cache_aside(root, "old")
    new = build_side(repo, new_ref, new_version, target, root, logs, "new")

    probe = trial.WindowsBackend().packager_probe()
    probe_errors = contract.packager_probe_errors(probe)
    if probe_errors:
        raise BuildRefused("; ".join(probe_errors))
    manifest: dict[str, Any] = {
        "schema": overlay.BUILD_SCHEMA,
        "target": target,
        "arch": overlay.arch_for_target(target),
        "reviewed_sha": reviewed_sha,
        "tool": {
            "path": probe.get("tool_path"),
            "version": probe.get("tool_version"),
        },
        "old": old,
        "new": new,
        "old_cache_moved_to": str(moved) if moved is not None else None,
        "non_claims": [
            "This manifest is two built packages only; nothing was installed or launched.",
            "No real client/user config, credential, or production endpoint was read.",
        ],
    }
    if mode == overlay.MODE_PREFERENCES_KEY:
        manifest["mode"] = overlay.MODE_PREFERENCES_KEY
        manifest["source_ref"] = overlay.PREFERENCES_KEY_SOURCE_REF
    errors = overlay.build_errors(
        manifest,
        target,
        old_version,
        new_version,
        reviewed_sha=reviewed_sha,
        mode=mode,
    )
    if errors:
        raise BuildRefused("; ".join(errors))
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        descriptor = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise BuildRefused(f"manifest output already exists: {output}") from exc
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
    return manifest


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--reviewed-sha", required=True)
    parser.add_argument(
        "--mode",
        choices=overlay.MODES,
        default=overlay.MODE_HISTORICAL,
    )
    parser.add_argument("--github-summary", type=Path)
    parser.add_argument("--old-version", default=overlay.OLD_VERSION)
    parser.add_argument("--new-version", default=overlay.NEW_VERSION)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if not trial.is_windows_host():
        print(
            "BLOCKED  the two-version packaging path needs native Windows tooling; "
            "refusing on this platform",
            file=sys.stderr,
        )
        return 1
    try:
        manifest = build_pair(
            REPO_ROOT,
            args.target,
            args.work,
            args.output,
            reviewed_sha=args.reviewed_sha,
            old_version=args.old_version,
            new_version=args.new_version,
            mode=args.mode,
        )
    except (BuildRefused, trial.TrialRefused, contract.ContractError, OSError) as exc:
        print(f"BLOCKED  {exc}", file=sys.stderr)
        return 1
    old = manifest["old"]
    new = manifest["new"]
    print(
        f"ok    mode {manifest.get('mode', overlay.MODE_HISTORICAL)}; old {old['version']} @ "
        f"{old['ref']} installer sha256 {old['installer']['sha256']} "
        f"({old['staged_binary']['pe_machine']})"
    )
    print(
        f"ok    new {new['version']} @ {new['ref']} installer sha256 "
        f"{new['installer']['sha256']} ({new['staged_binary']['pe_machine']})"
    )
    print(f"manifest {args.output}")
    plugin_lines = [
        line
        for label in ("old", "new")
        for line in overlay.plugin_digest_lines(label, manifest[label])
    ]
    for line in plugin_lines:
        print(f"plugin {line}")
    if args.github_summary is not None:
        lines = [
            "",
            f"### Observed NSIS plugin digests: {manifest['target']}",
            "",
            "- these are observed bytes for this hosted run only; they are not a reviewed pin or a pass gate",
            *[f"- {line}" for line in plugin_lines],
            "",
        ]
        with args.github_summary.open("a", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
