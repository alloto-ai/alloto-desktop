#!/usr/bin/env python3
"""Build the two isolated macOS Intel app sides for the in-place update proof.

The old side and the new side are separate ``git archive`` snapshots of the
same reviewed commit under one owned 0700 root below ``RUNNER_TEMP``. Only the
disposable snapshot copies receive the distinct version strings (Cargo.toml,
Cargo.lock local packages, and both packaging Packager.toml top-level versions,
because the existing packager validates the macOS and Windows configs together);
the checked-out tree, Cargo manifests, packaging scripts, and product source are
never edited.

Each side is built by the repository's existing guarded package entry point with
the product-owned, nondefault coverage fixture enabled. The real
``cargo-packager 0.11.8`` run must still emit the ordinary
``Alloto_<version>_x64.app.tar.gz`` update payload. The disposable fixture
helper and app are then ad-hoc signed and the archive is rebuilt with the
named-output tar recipe used for sealed packages. The script verifies the
single native x86_64 Mach-O slice, the bundle version/identifier/minimum,
the embedded macOS 12.0 build command, and that the archive contains exactly
that app bundle with the same executable and helper digests.

It never installs, mounts, launches, upgrades, rolls back, uploads, or
publishes a package, and it never reads a real client config, credential,
keychain item, or update source.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
from pathlib import Path

PACKAGER_VERSION = "cargo-packager 0.11.8"
UPDATER_PAYLOAD_CEILING = 128 * 1024 * 1024
ARCH_SUFFIX = "x64"
MACHO_ARCH = "x86_64"
BUNDLE_IDENTIFIER = "ai.alloto.desktop"
MINIMUM_SYSTEM = "12.0"
FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
SEMVER = re.compile(r"\d+\.\d+\.\d+")


class BuildError(Exception):
    """The two-sided build cannot be trusted."""


def fail(message: str) -> None:
    raise BuildError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if completed.returncode != 0:
        fail(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout tail:\n{completed.stdout[-3000:]}\n"
            f"stderr tail:\n{completed.stderr[-3000:]}"
        )
    return completed


def private_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        fail(f"expected a real directory: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode != 0o700:
        fail(f"expected mode 0700, got {mode:03o}: {path}")
    if path.stat().st_uid != os.geteuid():
        fail(f"expected the current user to own: {path}")


def make_private_directory(path: Path, *, parents: bool = False) -> None:
    path.mkdir(mode=0o700, parents=parents)
    os.chmod(path, 0o700)
    private_directory(path)


def require_case_root(root: Path) -> Path:
    runner_temp_value = os.environ.get("RUNNER_TEMP")
    if not runner_temp_value:
        fail("RUNNER_TEMP is not set")
    runner_temp = Path(runner_temp_value).resolve(strict=True)
    if not root.is_absolute():
        fail("--root must be absolute")
    if root.exists() or root.is_symlink():
        if root.is_symlink() or not root.is_dir():
            fail(f"--root must be a real directory: {root}")
        private_directory(root)
        if any(root.iterdir()):
            fail(f"--root must be empty before a build: {root}")
    else:
        make_private_directory(root)
    root = root.resolve(strict=True)
    if root == runner_temp or runner_temp not in root.parents:
        fail(f"--root must be a strict descendant of RUNNER_TEMP: {root}")
    private_directory(root)
    return root


def verify_source(repo: Path, commit: str) -> None:
    if not FULL_SHA.fullmatch(commit):
        fail(f"--commit must be a full lowercase 40- or 64-hex SHA: {commit!r}")
    head = run(["git", "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"]).stdout.strip()
    if head != commit:
        fail(f"checked-out HEAD {head} is not the requested commit {commit}")
    dirty = run(["git", "-C", str(repo), "status", "--porcelain"]).stdout
    if dirty:
        fail("the checked-out tree is dirty; refusing to snapshot uncommitted content")


def safe_extract(archive_path: Path, destination: Path, mode: str) -> None:
    destination = destination.resolve(strict=True)
    with tarfile.open(archive_path, mode) as archive:
        for member in archive.getmembers():
            relative = Path(member.name)
            if relative.is_absolute() or ".." in relative.parts:
                fail(f"archive member escapes the destination: {member.name!r}")
            target = (destination / relative).resolve(strict=False)
            try:
                target.relative_to(destination)
            except ValueError as error:
                raise BuildError(
                    f"archive member escapes the destination: {member.name!r}"
                ) from error
            if member.issym() or member.islnk():
                fail(f"archive member is a link, which this harness refuses: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, member.mode & 0o777)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    fail(f"archive member has no data: {member.name!r}")
                with source, target.open("xb") as stream:
                    shutil.copyfileobj(source, stream)
                os.chmod(target, member.mode & 0o777)
            else:
                fail(f"archive member is not a regular file or directory: {member.name!r}")


def snapshot(repo: Path, commit: str, side: str, root: Path) -> Path:
    destination = root / side
    if destination.exists() or destination.is_symlink():
        fail(f"snapshot destination already exists: {destination}")
    make_private_directory(destination)
    tar_path = root / f"{side}.tar"
    with tar_path.open("xb") as stream:
        completed = subprocess.run(
            ["git", "-C", str(repo), "archive", "--format=tar", commit],
            stdout=stream,
            stderr=subprocess.PIPE,
            check=False,
        )
    if completed.returncode != 0:
        fail(f"git archive failed for {commit}: {completed.stderr.decode('utf-8', 'replace')[-3000:]}")
    try:
        safe_extract(tar_path, destination, "r:")
    finally:
        tar_path.unlink(missing_ok=True)
    return destination


def replace_section_version(text: str, section: str, version: str) -> tuple[str, bool]:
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
                r'^(\s*version\s*=\s*)"[^"]*"',
                rf'\g<1>"{version}"',
                line,
                count=1,
            )
            return "".join(lines), True
    return text, False


def replace_top_level_version(text: str, version: str) -> tuple[str, bool]:
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if re.match(r"^version\s*=", line):
            lines[index] = re.sub(
                r'^(\s*version\s*=\s*)"[^"]*"',
                rf'\g<1>"{version}"',
                line,
                count=1,
            )
            return "".join(lines), True
    return text, False


def workspace_inherited_packages(snapshot_root: Path) -> set[str]:
    """Members whose package version inherits [workspace.package].version.

    A path dependency in its own workspace (alloto-updater) also has a local
    root lock entry but keeps an independent version, so it must not be
    stamped.
    """
    manifest = tomllib.loads((snapshot_root / "Cargo.toml").read_text(encoding="utf-8"))
    names: set[str] = set()
    for member in manifest.get("workspace", {}).get("members", []):
        member_manifest = snapshot_root / str(member) / "Cargo.toml"
        if not member_manifest.is_file():
            continue
        package = tomllib.loads(member_manifest.read_text(encoding="utf-8")).get("package", {})
        package_version = package.get("version")
        name = package.get("name")
        if isinstance(package_version, dict) and package_version.get("workspace") is True and isinstance(name, str):
            names.add(name)
    return names


def patch_lockfile(
    text: str, old_version: str, new_version: str, inherited_names: set[str]
) -> tuple[str, int]:
    blocks = re.split(r"(?m)(?=^\[\[package\]\]\s*$)", text)
    changed = 0
    patched: list[str] = []
    for block in blocks:
        if not block.startswith("[[package]]"):
            patched.append(block)
            continue
        has_source = re.search(r"(?m)^source\s*=", block) is not None
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"\s*$', block)
        old = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', block)
        inherited = name is not None and name.group(1) in inherited_names
        if not has_source and inherited and old and old.group(1) == old_version:
            block, count = re.subn(
                r'(?m)^(version\s*=\s*)"[^"]+"\s*$',
                rf'\g<1>"{new_version}"',
                block,
                count=1,
            )
            changed += count
        patched.append(block)
    return "".join(patched), changed


def inject_version(snapshot_root: Path, version: str) -> None:
    if not SEMVER.fullmatch(version):
        fail(f"invalid injected version: {version!r}")
    cargo_toml = snapshot_root / "Cargo.toml"
    original = cargo_toml.read_text(encoding="utf-8")
    old_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', original)
    old_version = old_match.group(1) if old_match else None
    patched, replaced = replace_section_version(original, "workspace.package", version)
    if not replaced:
        fail(f"Cargo.toml has no [workspace.package] version: {cargo_toml}")
    cargo_toml.write_text(patched, encoding="utf-8")

    lockfile = snapshot_root / "Cargo.lock"
    lock_text = lockfile.read_text(encoding="utf-8")
    if not old_version:
        fail("Cargo.toml has no top-level/workspace version to replace")
    patched_lock, count = patch_lockfile(
        lock_text, old_version, version, workspace_inherited_packages(snapshot_root)
    )
    if count == 0:
        fail(f"Cargo.lock has no local package at the workspace version {old_version}")
    lockfile.write_text(patched_lock, encoding="utf-8")

    packagers = (
        snapshot_root / "packaging" / "macos" / "Packager.toml",
        snapshot_root / "packaging" / "windows" / "Packager.toml",
    )
    for packager in packagers:
        packager_text = packager.read_text(encoding="utf-8")
        patched_packager, replaced = replace_top_level_version(packager_text, version)
        if not replaced:
            fail(f"Packager.toml has no top-level version: {packager}")
        packager.write_text(patched_packager, encoding="utf-8")

    workspace = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    if workspace.get("workspace", {}).get("package", {}).get("version") != version:
        fail("injected workspace version did not persist")
    for packager in packagers:
        config = tomllib.loads(packager.read_text(encoding="utf-8"))
        if config.get("version") != version:
            fail(f"injected packager version did not persist: {packager}")
    # The local-package rewrite count above is the lockfile invariant. A broad
    # "no line equals the old version" search would incorrectly reject an
    # unrelated third-party crate that happens to use the same version.


def inspect_bundle(app: Path, expected_version: str) -> dict:
    if app.is_symlink() or not app.is_dir():
        fail(f"app bundle is missing or a symlink: {app}")
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    helper = app / "Contents" / "MacOS" / "alloto-update-helper"
    if executable.is_symlink() or not executable.is_file():
        fail(f"app executable is missing or not a regular file: {executable}")
    if helper.is_symlink() or not helper.is_file():
        fail(f"app update helper is missing or not a regular file: {helper}")
    info_path = app / "Contents" / "Info.plist"
    if info_path.is_symlink() or not info_path.is_file():
        fail(f"Info.plist is missing or not a regular file: {info_path}")
    with info_path.open("rb") as stream:
        info = plistlib.load(stream)
    if info.get("CFBundleShortVersionString") != expected_version:
        fail(
            f"bundle version {info.get('CFBundleShortVersionString')!r} "
            f"!= expected {expected_version!r}: {app}"
        )
    if info.get("CFBundleIdentifier") != BUNDLE_IDENTIFIER:
        fail(f"unexpected CFBundleIdentifier {info.get('CFBundleIdentifier')!r}: {app}")
    if info.get("LSMinimumSystemVersion") != MINIMUM_SYSTEM:
        fail(f"LSMinimumSystemVersion is {info.get('LSMinimumSystemVersion')!r}: {app}")
    architectures = run(["/usr/bin/xcrun", "lipo", "-archs", str(executable)]).stdout.split()
    if architectures != [MACHO_ARCH]:
        fail(f"expected only the native {MACHO_ARCH} Mach-O slice, got {architectures!r}: {app}")
    helper_architectures = run(["/usr/bin/xcrun", "lipo", "-archs", str(helper)]).stdout.split()
    if helper_architectures != [MACHO_ARCH]:
        fail(f"expected only the native {MACHO_ARCH} helper Mach-O slice, got {helper_architectures!r}: {app}")
    minimum = run(["/bin/bash", str(Path(__file__).resolve().parents[3] / "scripts" / "check-macos-minimum.sh"), str(executable)])
    return {
        "app": str(app),
        "executable": str(executable),
        "helper": str(helper),
        "executable_sha256": sha256_file(executable),
        "helper_sha256": sha256_file(helper),
        "bundle_short_version": info.get("CFBundleShortVersionString"),
        "bundle_identifier": info.get("CFBundleIdentifier"),
        "minimum_system_version": info.get("LSMinimumSystemVersion"),
        "architectures": architectures,
        "helper_architectures": helper_architectures,
        "minimum_check": minimum.stdout.strip().splitlines()[-1] if minimum.stdout.strip() else "",
    }


def verify_archive(
    archive: Path,
    version: str,
    expected_executable_sha: str,
    expected_helper_sha: str,
    root: Path,
) -> dict:
    if archive.is_symlink() or not archive.is_file():
        fail(f"update archive is missing or not a regular file: {archive}")
    size = archive.stat().st_size
    if size <= 0 or size > UPDATER_PAYLOAD_CEILING:
        fail(f"update archive size {size} is outside the configured ceiling")
    verification = root / "archive-verify"
    if verification.exists() or verification.is_symlink():
        fail(f"archive verification directory already exists: {verification}")
    make_private_directory(verification)
    try:
        with tarfile.open(archive, "r:gz") as stream:
            names = stream.getnames()
        if not names:
            fail(f"update archive is empty: {archive}")
        for name in names:
            relative = Path(name)
            if relative.is_absolute() or ".." in relative.parts:
                fail(f"update archive member escapes the app bundle: {name!r}")
            if relative.parts[0] != "Alloto.app":
                fail(f"update archive contains a non-bundle member: {name!r}")
        safe_extract(archive, verification, "r:gz")
        inspected = inspect_bundle(verification / "Alloto.app", version)
        if inspected["executable_sha256"] != expected_executable_sha:
            fail("the update archive's executable digest differs from the packaged app")
        if inspected["helper_sha256"] != expected_helper_sha:
            fail("the update archive's update helper digest differs from the packaged app")
    finally:
        shutil.rmtree(verification, ignore_errors=True)
    return {
        "path": str(archive),
        "file_name": archive.name,
        "size": size,
        "sha256": sha256_file(archive),
        "executable_sha256": expected_executable_sha,
        "helper_sha256": expected_helper_sha,
    }


def seal_fixture_payload(app: Path, archive: Path) -> None:
    if archive.is_symlink() or not archive.is_file():
        fail(f"update archive is missing or not a regular file: {archive}")
    # Intel does not get linker ad-hoc signatures; the updater requires sealed code.
    helper = app / "Contents" / "MacOS" / "alloto-update-helper"
    for path, identifier in ((helper, f"{BUNDLE_IDENTIFIER}.update-helper"), (app, BUNDLE_IDENTIFIER)):
        run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
             "--identifier", identifier, str(path)], env={})
    # A '-' output adds zero padding after the gzip member, rejected by the updater.
    run(["/usr/bin/tar", "-czf", str(archive), app.name], cwd=app.parent,
        env={"COPYFILE_DISABLE": "1"})


def build_side(
    repo: Path,
    commit: str,
    side: str,
    version: str,
    root: Path,
    packager_bin: Path,
    packager_flag: str,
) -> dict:
    snapshot_root = snapshot(repo, commit, side, root)
    inject_version(snapshot_root, version)

    help_probe = run(["/bin/bash", str(snapshot_root / "scripts" / "release" / "package-macos.sh"), "--help"], cwd=snapshot_root)
    if packager_flag not in (help_probe.stdout + help_probe.stderr):
        fail(f"the packager entry point does not accept {packager_flag!r}")

    scratch = snapshot_root / ".proof-tmp"
    make_private_directory(scratch)
    env = os.environ.copy()
    env.pop("CARGO_TARGET_DIR", None)
    env.pop("CARGO_BUILD_BUILD_DIR", None)
    env["MACOSX_DEPLOYMENT_TARGET"] = MINIMUM_SYSTEM
    env["CARGO_TERM_COLOR"] = "always"
    env["TMPDIR"] = str(scratch)
    env["TMP"] = str(scratch)
    env["TEMP"] = str(scratch)
    env["PATH"] = str(packager_bin.parent) + os.pathsep + env.get("PATH", "")
    env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))

    probe = run([str(packager_bin), "--version"], env=env)
    if probe.stdout.splitlines() != [PACKAGER_VERSION]:
        fail(f"unexpected cargo-packager version: {probe.stdout.splitlines()!r}")

    log_path = snapshot_root / "packager.log"
    started = time.time()
    completed = subprocess.run(
        ["/bin/bash", str(snapshot_root / "scripts" / "release" / "package-macos.sh"), packager_flag],
        cwd=snapshot_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=5400,
    )
    log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        fail(
            f"{side}: packaged build failed ({completed.returncode}); see {log_path}\n"
            f"stdout tail:\n{completed.stdout[-3000:]}\n"
            f"stderr tail:\n{completed.stderr[-3000:]}"
        )

    attempts = sorted((snapshot_root / "target" / "packager").glob("macos-*"))
    if len(attempts) != 1:
        fail(f"{side}: expected exactly one fresh packager attempt, found {len(attempts)}")
    out = attempts[0] / "out"
    app = out / "Alloto.app"
    archive = out / f"Alloto_{version}_{ARCH_SUFFIX}.app.tar.gz"
    seal_fixture_payload(app, archive)
    inspected = inspect_bundle(app, version)
    payload = verify_archive(
        archive, version, inspected["executable_sha256"], inspected["helper_sha256"], snapshot_root
    )

    record = {
        "side": side,
        "commit": commit,
        "version": version,
        "app": str(app),
        "bundle": inspected,
        "archive": payload,
        "packager": {
            "version": PACKAGER_VERSION,
            "fixture_flag": packager_flag,
            "log": str(log_path),
            "attempt": str(attempts[0]),
            "seconds": round(time.time() - started, 1),
        },
    }
    print(
        f"ok    built {side} {version} x86_64 app_sha256={inspected['executable_sha256']} "
        f"archive_sha256={payload['sha256']} archive_bytes={payload['size']}",
        flush=True,
    )
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--old-version", default="0.1.0")
    parser.add_argument("--new-version", default="0.1.1")
    parser.add_argument("--cargo-packager-bin", type=Path, required=True)
    parser.add_argument("--packager-flag", default="--inplace-test")
    arguments = parser.parse_args()

    repo = arguments.repo.resolve(strict=True)
    root = require_case_root(arguments.root)
    verify_source(repo, arguments.commit)
    if SEMVER.fullmatch(arguments.old_version) is None or SEMVER.fullmatch(arguments.new_version) is None:
        fail("both injected versions must be stable semver")
    old_key = tuple(int(part) for part in arguments.old_version.split("."))
    new_key = tuple(int(part) for part in arguments.new_version.split("."))
    if new_key <= old_key:
        fail(f"new version {arguments.new_version} must be strictly newer than {arguments.old_version}")
    packager_bin = arguments.cargo_packager_bin.resolve(strict=True)
    if not packager_bin.is_file():
        fail(f"--cargo-packager-bin is not a regular file: {packager_bin}")

    old = build_side(
        repo, arguments.commit, "old", arguments.old_version, root, packager_bin, arguments.packager_flag
    )
    new = build_side(
        repo, arguments.commit, "new", arguments.new_version, root, packager_bin, arguments.packager_flag
    )
    manifest = {
        "schema": "alloto-mac-inplace-intel-proof-build/v1",
        "commit": arguments.commit,
        "architecture": MACHO_ARCH,
        "artifact_suffix": ARCH_SUFFIX,
        "packager_flag": arguments.packager_flag,
        "old": old,
        "new": new,
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    print(f"manifest {manifest_path}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (BuildError, OSError, subprocess.SubprocessError, tarfile.TarError, tomllib.TOMLDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
