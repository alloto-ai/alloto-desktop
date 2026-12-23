#!/usr/bin/env python3
"""Build the trusted two-version macOS DMG pair for the overlay trial.

Both sides are snapshots of tracked commits that are ancestors of
``origin/main``. Version strings are injected only into the disposable snapshot
copy, using the pair already recorded by the V matrix (old 0.1.0, new 0.1.1).
The repository's existing guarded ``scripts/release/package-macos.sh`` is called
read-only; the committed packaging scripts and matrix are not edited.

The build is native to its host: ``arm64`` on apple-silicon runners and
``x86_64`` on Intel runners. The runner name, the Mach-O slice name and the
artifact suffix are normalized together (``arm64``/``aarch64`` and
``x86_64``/``x64``); the packaged executable must contain exactly the one
native slice, and the artifacts must carry that suffix.

When both snapshots support the ordinary preference provider, pass
``--preferences-plan`` with the approved file/UI plan. The plan is copied into
``manifest.json`` (and its digest recorded) so the guest trial can prove the
native path and drive the real Settings controls; it is not evidence by itself.

This script only builds. It never installs, mounts, launches, upgrades,
rolls back, signs, uploads, or publishes a package, and it never reads a real
client config, credential, or keychain item. Output is one DMG per side, a
manifest with checksums/version witnesses, and the packaging logs. With
``--retain-archive`` it additionally copies the new side's actual
``.app.tar.gz`` next to the manifest and records its name, size, and SHA-256;
without the flag the output and manifest are unchanged.

Usage:
    python3 scripts/upgrade-tests/macos-overlay/build_pair.py \
      --output /path/to/empty/output \
      --cargo-packager-bin /path/to/bin \
      [--old-commit 9beb297...] [--old-version 0.1.0] \
      [--new-commit 4bf2daa...] [--new-version 0.1.1] \
      [--preferences-plan scripts/upgrade-tests/macos-overlay/preferences-plan.json] \
      [--retain-archive] \
      [--work /path/to/disposable/work]

If the guest image has no Rust toolchain and no package-registry network (as
observed in the disposable Tart guest), build on the host in an isolated work
directory and hand only the DMGs to the guest trial.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGER_VERSION = "0.11.8"
# The create-dmg asset pinned by cargo-packager 0.11.8 (upstream commit
# 28867ba3563ddef62f55dcf130677103b4296c42). raw.githubusercontent.com may be
# unreachable even when GitHub is; --create-dmg pre-stages this exact asset.
CREATE_DMG_SHA256 = "d4be62531a0d4d4524d34fe0599b4ebdddd6f664931b4e0832536d1f0fd92b26"
CREATE_DMG_COMMIT = "28867ba3563ddef62f55dcf130677103b4296c42"
SEMVER = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# The trusted main ref is always the exact remote-tracking ref. A short
# "origin/main" is ambiguous: git prefers refs/tags/origin/main over it.
MAIN_REFNAME = "refs/remotes/origin/main"
CHUNK = 1024 * 1024
# The build host's native architecture, the Mach-O slice name `lipo` prints,
# and the artifact suffix cargo-packager writes. Only a single native slice is
# accepted, so a runner cannot silently package a bundle for another machine.
HOST_ARCHITECTURES = {
    "arm64": {"macho": "arm64", "artifact": "aarch64"},
    "x86_64": {"macho": "x86_64", "artifact": "x64"},
}


def fail(message: str) -> None:
    raise SystemExit(f"FAIL: {message}")


def run(command: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        stdout=None, stderr=None) -> str:
    result = subprocess.run(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                            check=False, text=stdout is subprocess.PIPE)
    if result.returncode != 0:
        fail(f"command failed ({result.returncode}): {' '.join(command)}")
    return result.stdout if stdout is subprocess.PIPE else ""


def digest_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            value.update(chunk)
    return value.hexdigest()


def digest_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def hosted_architecture(machine: str | None = None) -> dict[str, str]:
    """Normalize the runner, Mach-O, and artifact names for one native slice.

    ``macos-15`` reports ``arm64`` and packages ``aarch64`` artifacts;
    ``macos-15-intel`` reports ``x86_64`` and packages ``x64`` artifacts. Both
    names are only aliases of one native slice, so a cross-built or universal
    bundle is refused instead of being labelled with a different name.
    """
    raw = platform.machine() if machine is None else machine
    normalized = raw.strip()
    aliases = {"aarch64": "arm64", "AMD64": "x86_64", "amd64": "x86_64"}
    normalized = aliases.get(normalized, normalized)
    entry = HOST_ARCHITECTURES.get(normalized)
    if entry is None:
        fail(f"unsupported native macOS architecture {raw!r}; "
             f"expected one of {sorted(HOST_ARCHITECTURES)}")
    return {"native": normalized, "macho": entry["macho"],
            "artifact": entry["artifact"]}


def single_artifact(candidates: list[Path], label: str) -> Path:
    files = [path for path in candidates if path.is_file() and not path.is_symlink()]
    if len(files) != 1:
        fail(f"expected exactly one {label}, found {len(files)}: "
             f"{[path.name for path in files]}")
    return files[0]


def artifact_suffix(name: str, version: str, ending: str) -> str:
    prefix = f"Alloto_{version}_"
    if not name.startswith(prefix) or not name.endswith(ending):
        fail(f"unexpected artifact name: {name!r}")
    suffix = name[len(prefix):-len(ending)]
    if suffix not in {entry["artifact"] for entry in HOST_ARCHITECTURES.values()}:
        fail(f"unknown artifact architecture suffix in {name!r}")
    return suffix


def retain_updater_archive(out: Path, version: str, output: Path,
                           executable_sha256: str,
                           artifact_arch: str | None = None) -> dict[str, object]:
    """Copy the new side's actual ``.app.tar.gz`` next to the manifest."""
    archive = single_artifact(
        list(out.glob(f"Alloto_{version}_*.app.tar.gz")),
        f"new updater archive for {version} in {out}",
    )
    suffix = artifact_suffix(archive.name, version, ".app.tar.gz")
    if artifact_arch is not None:
        if suffix != artifact_arch:
            fail(f"the new updater archive is {suffix!r}, expected {artifact_arch!r}: "
                 f"{archive.name}")
    destination = output / archive.name
    if destination.exists() or destination.is_symlink():
        fail(f"the retained updater archive must be new: {destination}")
    shutil.copyfile(archive, destination)
    os.chmod(destination, 0o600)
    size = destination.stat().st_size
    if size <= 0:
        fail(f"the retained updater archive is empty: {destination}")
    return {
        "archive": destination.name,
        "archive_bytes": size,
        "archive_sha256": digest_file(destination),
        "archive_executable_sha256": executable_sha256,
        "archive_arch": suffix,
    }


def git(repo: Path, *args: str) -> str:
    return run(["git", "-C", str(repo), *args], stdout=subprocess.PIPE).strip()


def main_commit(repo: Path) -> str:
    """Resolve the exact remote-tracking main ref, never a tag or short name."""
    result = subprocess.run(
        ["git", "-C", str(repo), "show-ref", "--verify", "--hash", MAIN_REFNAME],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        fail(f"could not resolve the exact {MAIN_REFNAME} ref: "
             + (detail[-1] if detail else f"git exit {result.returncode}"))
    value = result.stdout.strip()
    if not FULL_SHA.fullmatch(value):
        fail(f"{MAIN_REFNAME} did not resolve to a full commit: {value!r}")
    peeled = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{value}^{{commit}}"],
        capture_output=True, text=True, check=False,
    )
    if peeled.returncode != 0:
        fail(f"{MAIN_REFNAME} does not point at a commit")
    if peeled.stdout.strip() != value:
        fail(f"{MAIN_REFNAME} does not point directly at a commit")
    return value


def resolve_main_commit(repo: Path, ref: str) -> tuple[str, str]:
    commit = git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}")
    if not FULL_SHA.fullmatch(commit):
        fail(f"git did not resolve {ref!r} to a full commit: {commit!r}")
    main = main_commit(repo)
    if subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, main],
                      check=False).returncode != 0:
        fail(f"{commit} is not an ancestor of {MAIN_REFNAME} ({main}); "
             "refusing an untrusted build source")
    subject = git(repo, "show", "-s", "--format=%s", commit)
    return commit, subject


def snapshot_source(repo: Path, commit: str, destination: Path) -> Path:
    archive = destination.with_suffix(".tar")
    with archive.open("xb") as stream:
        run(["git", "-C", str(repo), "archive", "--format=tar", commit], stdout=stream)
    with tarfile.open(archive, "r:") as tar:
        root = destination.resolve()
        for member in tar.getmembers():
            relative = Path(member.name)
            if relative.is_absolute() or ".." in relative.parts:
                fail(f"archive member escapes the snapshot: {member.name!r}")
            target = (root / relative).resolve(strict=False)
            try:
                target.relative_to(root)
            except ValueError:
                fail(f"archive member escapes the snapshot: {member.name!r}")
            if member.issym() or member.islnk():
                fail(f"archive member is a link, which this harness refuses: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, member.mode & 0o777)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    fail(f"archive member has no data: {member.name!r}")
                with source, target.open("xb") as stream:
                    shutil.copyfileobj(source, stream)
                os.chmod(target, member.mode & 0o777)
            else:
                fail(f"archive member is not a regular file or directory: {member.name!r}")
    archive.unlink()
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
            lines[index] = re.sub(r'^(\s*version\s*=\s*)"[^"]*"', rf'\g<1>"{version}"', line, count=1)
            return "".join(lines), True
    return text, False


def replace_top_level_version(text: str, version: str) -> tuple[str, bool]:
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if re.match(r"^version\s*=", line):
            lines[index] = re.sub(r'^(\s*version\s*=\s*)"[^"]*"', rf'\g<1>"{version}"', line, count=1)
            return "".join(lines), True
    return text, False


def patch_local_lock_packages(
    text: str,
    old_version: str,
    new_version: str,
    versioned_names: set[str] | None = None,
) -> tuple[str, int]:
    blocks = re.split(r"(?m)(?=^\[\[package\]\]\s*$)", text)
    changed = 0
    result: list[str] = []
    for block in blocks:
        if not block.startswith("[[package]]"):
            result.append(block)
            continue
        has_source = re.search(r"(?m)^source\s*=", block) is not None
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"\s*$', block)
        version = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', block)
        follows_version = versioned_names is None or (
            name is not None and name.group(1) in versioned_names
        )
        if not has_source and follows_version and version and version.group(1) == old_version:
            block, count = re.subn(r'(?m)^(version\s*=\s*)"[^"]+"\s*$',
                                   rf'\g<1>"{new_version}"', block, count=1)
            changed += count
        result.append(block)
    return "".join(result), changed


def workspace_versioned_packages(source: Path) -> set[str] | None:
    """Members whose package version inherits `[workspace.package].version`.

    A path dependency in its own workspace (alloto-updater) adds a local root
    lock entry but keeps an independent version, so it must not be stamped.
    `None` keeps the historical lock-version match for older fixtures without a
    usable member list.
    """
    manifest = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf-8"))
    members = manifest.get("workspace", {}).get("members", [])
    if not isinstance(members, list) or not members:
        return None
    names: set[str] = set()
    for member in members:
        member_manifest = source / str(member) / "Cargo.toml"
        if not member_manifest.is_file():
            continue
        package = tomllib.loads(member_manifest.read_text(encoding="utf-8")).get("package", {})
        version = package.get("version")
        if isinstance(version, dict) and version.get("workspace") is True and isinstance(package.get("name"), str):
            names.add(package["name"])
    return names


def inject_version(source: Path, version: str) -> dict[str, object]:
    if not SEMVER.fullmatch(version):
        fail(f"injected version is not semver: {version!r}")
    cargo_toml = source / "Cargo.toml"
    original = cargo_toml.read_text(encoding="utf-8")
    old_version = tomllib.loads(original)["workspace"]["package"]["version"]
    patched, replaced = replace_section_version(original, "workspace.package", version)
    if not replaced:
        fail(f"Cargo.toml has no [workspace.package] version: {cargo_toml}")
    cargo_toml.write_text(patched, encoding="utf-8")

    lock_path = source / "Cargo.lock"
    lock, count = patch_local_lock_packages(
        lock_path.read_text(encoding="utf-8"),
        old_version,
        version,
        workspace_versioned_packages(source),
    )
    if count == 0:
        fail(f"Cargo.lock has no local package at the tracked workspace version {old_version}")
    lock_path.write_text(lock, encoding="utf-8")

    patched_configs = []
    for relative in ("packaging/macos/Packager.toml", "packaging/windows/Packager.toml"):
        path = source / relative
        text, changed = replace_top_level_version(path.read_text(encoding="utf-8"), version)
        if not changed:
            fail(f"{relative} has no top-level version")
        path.write_text(text, encoding="utf-8")
        patched_configs.append(relative)

    actual = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if actual != version:
        fail(f"Cargo.toml version is {actual!r}, expected {version!r}")
    for relative in patched_configs:
        configured = tomllib.loads((source / relative).read_text(encoding="utf-8"))["version"]
        if configured != version:
            fail(f"{relative} version is {configured!r}, expected {version!r}")
    return {"tracked_base_version": old_version, "injected_version": version,
            "patched": ["Cargo.toml", "Cargo.lock", *patched_configs],
            "lock_packages_patched": count}


def pre_stage_create_dmg(work: Path, real_packager: Path, asset: Path) -> tuple[Path, dict]:
    if asset.is_symlink() or not asset.is_file():
        fail(f"--create-dmg must be a regular file: {asset}")
    digest = digest_file(asset)
    if digest != CREATE_DMG_SHA256:
        fail(f"--create-dmg sha256 {digest} does not match cargo-packager {PACKAGER_VERSION}'s "
             f"pinned asset {CREATE_DMG_SHA256}")
    wrapper_dir = work / "cargo-packager-wrapper" / "bin"
    wrapper_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    wrapper = wrapper_dir / "cargo-packager"
    wrapper.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        f"asset={json.dumps(str(asset))}\n"
        'cache="${HOME:-}/Library/Caches/.cargo-packager/DMG/script"\n'
        'if [ -n "${HOME:-}" ] && [ ! -f "$cache/create-dmg" ]; then\n'
        '  mkdir -p "$cache"\n'
        '  cp "$asset" "$cache/create-dmg"\n'
        '  chmod 764 "$cache/create-dmg"\n'
        "fi\n"
        f"exec {json.dumps(str(real_packager))} \"$@\"\n",
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)
    return wrapper, {
        "path": str(asset),
        "sha256": digest,
        "expected_sha256": CREATE_DMG_SHA256,
        "cargo_packager_upstream_commit": CREATE_DMG_COMMIT,
        "reason": "raw.githubusercontent.com was unreachable; the exact pinned asset was pre-staged",
    }


def build_env(work: Path, cargo_packager_bin: Path) -> dict[str, str]:
    env = os.environ.copy()
    for name in ("CARGO_PACKAGER_SIGN_PRIVATE_KEY", "CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD",
                 "CARGO_BUILD_TARGET"):
        env.pop(name, None)
    env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
    home = work / "home"
    temporary = work / "tmp"
    for directory in (home, temporary):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    env.update({
        "PATH": f"{cargo_packager_bin.parent}:{env.get('PATH', '')}",
        "HOME": str(home),
        "CFFIXED_USER_HOME": str(home),
        "TMPDIR": str(temporary),
        "TMP": str(temporary),
        "TEMP": str(temporary),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
    })
    return env


def package_side(repo: Path, commit: str, commit_subject: str, version: str, side: str,
                 output: Path, work: Path, env: dict[str, str],
                 architecture: dict[str, str],
                 retain_archive: bool = False) -> dict[str, object]:
    source = snapshot_source(repo, commit, work / f"{side}-src")
    injection = inject_version(source, version)
    stage = source / "target" / "packager"
    log_path = output / "logs" / f"{side}-packaging.log"
    log_path.parent.mkdir(mode=0o700, exist_ok=True)
    with log_path.open("xb") as log:
        result = subprocess.run(["bash", str(source / "scripts/release/package-macos.sh")],
                                cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT,
                                check=False)
    if result.returncode != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        fail(f"packaging failed for {side} (exit {result.returncode}); see {log_path}\n{tail}")

    attempts = [path for path in stage.glob("macos-*") if path.is_dir() and not path.is_symlink()]
    if len(attempts) != 1:
        fail(f"expected exactly one macOS packaging attempt for {side}, found {len(attempts)}")
    out = attempts[0] / "out"
    dmg = single_artifact(
        list(out.glob(f"Alloto_{version}_*.dmg")),
        f"{side} DMG for {version} in {out}",
    )
    suffix = artifact_suffix(dmg.name, version, ".dmg")
    if suffix != architecture["artifact"]:
        fail(f"{side} packaged a {suffix!r} DMG, expected {architecture['artifact']!r} "
             f"for native {architecture['native']}: {dmg.name}")
    app = out / "Alloto.app"
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    info_plist = app / "Contents" / "Info.plist"
    for path, label in ((app, "app bundle"), (executable, "app executable"),
                        (info_plist, "Info.plist")):
        if path.is_symlink() or not path.exists():
            fail(f"{label} missing or symlinked for {side}: {path}")
    if executable.stat().st_size == 0 or dmg.stat().st_size == 0:
        fail(f"empty packaged artifact for {side}")

    with info_plist.open("rb") as stream:
        info = plistlib.load(stream)
    short_version = info.get("CFBundleShortVersionString")
    bundle_version = info.get("CFBundleVersion")
    identifier = info.get("CFBundleIdentifier")
    if short_version != version:
        fail(f"{side} CFBundleShortVersionString={short_version!r}, expected {version!r}")
    if not isinstance(bundle_version, str) or not bundle_version:
        fail(f"{side} CFBundleVersion is missing")
    if identifier != "ai.alloto.desktop":
        fail(f"{side} unexpected CFBundleIdentifier: {identifier!r}")

    destination = output / (
        f"Alloto-{side}-{version}-{commit[:12]}-{architecture['artifact']}.dmg"
    )
    shutil.copyfile(dmg, destination)
    os.chmod(destination, 0o600)
    architectures = run(["xcrun", "lipo", "-archs", str(executable)], stdout=subprocess.PIPE).strip()
    if architectures.split() != [architecture["macho"]]:
        fail(f"{side} executable is not native {architecture['macho']} only: "
             f"{architectures!r}")
    minimum = info.get("LSMinimumSystemVersion")
    if minimum != "12.0":
        fail(f"{side} LSMinimumSystemVersion={minimum!r}, expected 12.0")
    executable_sha256 = digest_file(executable)

    record: dict[str, object] = {
        "side": side,
        "commit": commit,
        "commit_subject": commit_subject,
        "version": version,
        **injection,
        "dmg": destination.name,
        "dmg_bytes": destination.stat().st_size,
        "dmg_sha256": digest_file(destination),
        "app_executable_sha256": executable_sha256,
        "app_bundle_identifier": identifier,
        "app_bundle_short_version": short_version,
        "app_bundle_version": bundle_version,
        "app_bundle_minimum_system_version": minimum,
        "app_executable_architectures": architectures,
        "native_arch": architecture["native"],
        "macho_arch": architecture["macho"],
        "artifact_arch": architecture["artifact"],
        "packaged_attempt": str(attempts[0]),
        "packaging_log": str(log_path),
    }
    if retain_archive:
        record.update(retain_updater_archive(
            out, version, output, executable_sha256,
            artifact_arch=architecture["artifact"],
        ))
    return record


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--work", type=Path,
                        help="disposable build work root (default: new directory in the system temp root)")
    parser.add_argument("--cargo-packager-bin", type=Path,
                        help="cargo-packager %s executable to put first on PATH" % PACKAGER_VERSION)
    parser.add_argument("--create-dmg", type=Path,
                        help="the exact create-dmg asset pinned by cargo-packager %s "
                             "(supply only when raw.githubusercontent.com is unreachable)" % PACKAGER_VERSION)
    parser.add_argument("--old-commit", default="9beb297")
    parser.add_argument("--old-version", default="0.1.0")
    parser.add_argument("--new-commit", default="4bf2daa")
    parser.add_argument("--new-version", default="0.1.1")
    parser.add_argument("--preferences-plan", type=Path,
                        help="approved native-preferences UI/file plan for packages that both "
                             "persist ordinary settings; copied into the manifest")
    parser.add_argument("--retain-archive", action="store_true",
                        help="also copy the new side's actual .app.tar.gz next to the "
                             "manifest and record its size and SHA-256")
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args()

    if args.old_version == args.new_version:
        fail("the two versions must differ")
    if not SEMVER.fullmatch(args.old_version) or not SEMVER.fullmatch(args.new_version):
        fail("both versions must be semver")

    preferences_plan = None
    preferences_support = None
    preferences_plan_sha256 = None
    if args.preferences_plan is not None:
        plan_path = args.preferences_plan.resolve()
        if plan_path.is_symlink() or not plan_path.is_file():
            fail(f"--preferences-plan must be a regular file: {plan_path}")
        plan_bytes = plan_path.read_bytes()
        preferences_plan = json.loads(plan_bytes)
        if not isinstance(preferences_plan, dict):
            fail("--preferences-plan must contain a JSON object")
        if preferences_plan.get("kind") != "alloto-macos-overlay-preferences-plan":
            fail(f"unexpected preferences plan kind: {preferences_plan.get('kind')!r}")
        if preferences_plan.get("schema") != 1:
            fail("the preferences plan schema must be 1")
        preferences_support = preferences_plan.get("support")
        if not isinstance(preferences_support, str) or not preferences_support:
            fail("the preferences plan has no support identifier")
        preferences_plan_sha256 = digest_bytes(plan_bytes)

    output = args.output.resolve()
    if output.exists() or output.is_symlink():
        fail(f"output must not exist yet: {output}")
    output.mkdir(mode=0o700, parents=True)

    work = (args.work or Path(tempfile.mkdtemp(prefix="alloto-overlay-build-"))).resolve()
    if work.exists() and any(work.iterdir()):
        fail(f"work root must be new or empty: {work}")
    work.mkdir(mode=0o700, parents=True)

    cargo_packager_bin = args.cargo_packager_bin
    if cargo_packager_bin is None:
        found = shutil.which("cargo-packager")
        if not found:
            fail("cargo-packager is not on PATH; pass --cargo-packager-bin")
        cargo_packager_bin = Path(found)
    cargo_packager_bin = cargo_packager_bin.resolve()
    # Probe under the same isolated HOME/TMPDIR as the build. Invoking the
    # create-dmg wrapper populates $HOME/Library/Caches/.cargo-packager, and
    # the preflight must never write that cache into the real user home.
    env = build_env(work, cargo_packager_bin)
    probe = subprocess.run([str(cargo_packager_bin), "--version"], env=env,
                           capture_output=True, text=True, check=False)
    if probe.returncode or probe.stdout.strip() != f"cargo-packager {PACKAGER_VERSION}":
        fail(f"expected cargo-packager {PACKAGER_VERSION}, got "
             f"{(probe.stdout + probe.stderr).strip()!r}")
    create_dmg = None
    if args.create_dmg is not None:
        wrapper, create_dmg = pre_stage_create_dmg(work, cargo_packager_bin, args.create_dmg.resolve())
        cargo_packager_bin = wrapper
        env = build_env(work, cargo_packager_bin)
        probe = subprocess.run([str(cargo_packager_bin), "--version"], env=env,
                               capture_output=True, text=True, check=False)
        if probe.returncode or probe.stdout.strip() != f"cargo-packager {PACKAGER_VERSION}":
            fail("the pre-staged create-dmg wrapper does not report the expected cargo-packager version")

    old_commit, old_subject = resolve_main_commit(REPO_ROOT, args.old_commit)
    new_commit, new_subject = resolve_main_commit(REPO_ROOT, args.new_commit)
    if old_commit == new_commit:
        fail("the two commits must differ")
    architecture = hosted_architecture()
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    old = package_side(REPO_ROOT, old_commit, old_subject, args.old_version, "old", output, work, env,
                       architecture)
    new = package_side(REPO_ROOT, new_commit, new_subject, args.new_version, "new", output, work, env,
                       architecture, retain_archive=args.retain_archive)
    if old["dmg_sha256"] == new["dmg_sha256"]:
        fail("old and new DMG digests are identical")
    if old["app_executable_sha256"] == new["app_executable_sha256"]:
        fail("old and new app executable digests are identical")
    if preferences_plan is not None:
        old["preferences_support"] = preferences_support
        new["preferences_support"] = preferences_support

    manifest = {
        "schema": 1,
        "kind": "alloto-macos-overlay-inputs",
        "created_at": started,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "origin_main": main_commit(REPO_ROOT),
        "build_pair_sha256": digest_file(Path(__file__).resolve()),
        "preferences": preferences_plan,
        "preferences_plan_sha256": preferences_plan_sha256,
        "architecture": architecture,
        "host": {
            "os": f"{platform.system()} {platform.release()}",
            "macos": run(["sw_vers", "-productVersion"], stdout=subprocess.PIPE).strip(),
            "arch": platform.machine(),
            "normalized_arch": architecture,
            "rustc": run(["rustc", "--version"], stdout=subprocess.PIPE).strip(),
            "cargo": run(["cargo", "--version"], stdout=subprocess.PIPE).strip(),
            "cargo_packager": f"cargo-packager {PACKAGER_VERSION}",
            "cargo_packager_path": str(cargo_packager_bin),
            "create_dmg_asset": create_dmg,
            "xcode": run(["xcodebuild", "-version"], stdout=subprocess.PIPE).strip(),
        },
        "pair": {
            "old": {"commit": old_commit, "version": args.old_version,
                    "tracked_base_version": old["tracked_base_version"]},
            "new": {"commit": new_commit, "version": args.new_version,
                    "tracked_base_version": new["tracked_base_version"]},
        },
        "old": old,
        "new": new,
        "non_claims": [
            "Packages are unsigned, local, and unpublished.",
            "No package was installed, mounted, launched, or upgraded by this build.",
            "The installed-upgrade matrix cells remain unpassed until the guest trial succeeds; "
            "persisted settings and Key retention remain unproven until P/K/J land.",
            "A preferences plan describes the intended UI and file witness; it is not evidence "
            "that the guest trial passed.",
        ],
    }
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    print(f"old  {old['version']} @ {old_commit}  {old['dmg']}  sha256 {old['dmg_sha256']}")
    print(f"new  {new['version']} @ {new_commit}  {new['dmg']}  sha256 {new['dmg_sha256']}")
    print(f"manifest {manifest_path}")
    print(f"work root retained for inspection: {work}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
