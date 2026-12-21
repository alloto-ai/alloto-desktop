#!/usr/bin/env python3
"""Build the Windows two-version overlay pair in separate scratch (item 6).

The pinned old commit and the checked-out new commit are snapshotted into two
separate directories below the runner temp root. Version strings are injected
only into the disposable snapshot copies (old 0.1.0, new 0.1.1, matching the V
matrix pair) in the workspace manifest/lock and both ``Packager.toml`` files,
because the unchanged guarded Windows packager validates both configs against
the workspace version. Each side is then packaged with the unchanged guarded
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


def _patch_lock_packages(text: str, old_version: str, new_version: str) -> tuple[str, int]:
    import re

    blocks = re.split(r"(?m)(?=^\[\[package\]\]\s*$)", text)
    changed = 0
    result: list[str] = []
    for block in blocks:
        if not block.startswith("[[package]]") or re.search(r"(?m)^source\s*=", block):
            result.append(block)
            continue
        version_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', block)
        if version_match is None or version_match.group(1) != old_version:
            result.append(block)
            continue
        block, count = re.subn(
            r'(?m)^(version\s*=\s*)"[^"]+"\s*$', rf'\g<1>"{new_version}"', block, count=1
        )
        changed += count
        result.append(block)
    return "".join(result), changed


def inject_version(source: Path, version: str) -> dict[str, Any]:
    import re

    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version):
        raise BuildRefused(f"injected version is not semver: {version!r}")
    cargo_toml = source / "Cargo.toml"
    original = cargo_toml.read_text(encoding="utf-8")
    old_version = tomllib.loads(original)["workspace"]["package"]["version"]
    patched, replaced = _replace_section_version(original, "workspace.package", version)
    if not replaced:
        raise BuildRefused(f"Cargo.toml has no [workspace.package] version: {cargo_toml}")
    cargo_toml.write_text(patched, encoding="utf-8")

    lock_path = source / "Cargo.lock"
    lock, count = _patch_lock_packages(
        lock_path.read_text(encoding="utf-8"), old_version, version
    )
    if count == 0:
        raise BuildRefused(
            f"Cargo.lock has no local package at the tracked workspace version {old_version}"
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


def build_pair(
    repo: Path,
    target: str,
    work: Path,
    output: Path,
    *,
    reviewed_sha: str,
    old_version: str = overlay.OLD_VERSION,
    new_version: str = overlay.NEW_VERSION,
) -> dict[str, Any]:
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        raise BuildRefused("; ".join(runner_errors))
    binding = overlay.dispatch_binding_errors(
        reviewed_sha, os.environ, head=overlay.git_head(repo)
    )
    if binding:
        raise BuildRefused("; ".join(binding))
    if target not in TARGETS:
        raise BuildRefused(f"target must be one of {TARGETS}, got {target!r}")
    if old_version == new_version:
        raise BuildRefused("the two versions must differ")
    root = Path(os.path.realpath(work))
    if root.exists() and any(root.iterdir()):
        raise BuildRefused(f"work root must be new or empty: {root}")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if output.exists() or output.is_symlink():
        raise BuildRefused(f"manifest output must not exist yet: {output}")
    logs = root / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)

    old = build_side(repo, overlay.OLD_REF, old_version, target, root, logs, "old")
    moved = move_packager_cache_aside(root, "old")
    new = build_side(repo, reviewed_sha, new_version, target, root, logs, "new")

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
    errors = overlay.build_errors(
        manifest, target, old_version, new_version, reviewed_sha=reviewed_sha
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
        )
    except (BuildRefused, trial.TrialRefused, contract.ContractError, OSError) as exc:
        print(f"BLOCKED  {exc}", file=sys.stderr)
        return 1
    old = manifest["old"]
    new = manifest["new"]
    print(
        f"ok    old {old['version']} @ {old['ref']} installer sha256 "
        f"{old['installer']['sha256']} ({old['staged_binary']['pe_machine']})"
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
