#!/usr/bin/env python3
"""Build two reviewed ARM64 app bundles for the hosted acceptance row.

This is the hosted-runner companion to ``build_pair.py``. It snapshots two
tracked commits that are ancestors of ``origin/main``, injects only the two
distinct versions into the disposable snapshot copies, and compiles the
ordinary ``alloto-desktop`` binary for native arm64. The output is two .app
bundles plus a manifest with commit, version, executable-digest, architecture,
minimum-OS, and feature witnesses.

It deliberately does not create a DMG, mount, install, launch, sign, upload, or
publish anything. The disposable GitHub-hosted macos-15 runner is the isolation
boundary; the installer/acceptance driver is a separate script.

The pair is built with the explicit ``test-endpoint`` feature so a future
loopback test worker can supply the ordinary Test request. The feature only
exposes the literal 127.0.0.1 constructor; production builds keep the fixed
HTTPS endpoint. If the snapshot does not accept the feature, the build fails
instead of silently producing a production-only pair.

Usage:
    python3 scripts/upgrade-tests/macos-overlay/hosted_pair.py \
      --output "$RUNNER_TEMP/alloto-hosted-pair" \
      [--old-commit 0a8c74b] [--new-commit HEAD] \
      [--features alloto-desktop/test-endpoint]

The output directory must be new. Nothing is written outside it and the
disposable build work root below the system temp directory.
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
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_pair as base  # noqa: E402

REPO_ROOT = base.REPO_ROOT
TARGET = "aarch64-apple-darwin"
BUNDLE_IDENTIFIER = "ai.alloto.desktop"
MINIMUM_SYSTEM_VERSION = "12.0"
SEMVER = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
CHUNK = 1024 * 1024


def fail(message: str) -> None:
    raise SystemExit(f"FAIL: {message}")


def digest_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            value.update(chunk)
    return value.hexdigest()


def run(command: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                          text=True, check=False)


def parse_features(value: str) -> list[str]:
    features = [item for item in re.split(r"[,\s]+", value.strip()) if item]
    if len(set(features)) != len(features):
        fail(f"--features contains a duplicate: {value!r}")
    for feature in features:
        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)?", feature):
            fail(f"invalid Cargo feature name: {feature!r}")
    return features


def build_env(work: Path) -> dict[str, str]:
    env = os.environ.copy()
    for name in ("CARGO_BUILD_TARGET", "CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR",
                 "CARGO_PACKAGER_SIGN_PRIVATE_KEY", "CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD"):
        env.pop(name, None)
    env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
    home = work / "home"
    temporary = work / "tmp"
    for directory in (home, temporary):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    env.update({
        "HOME": str(home),
        "CFFIXED_USER_HOME": str(home),
        "TMPDIR": str(temporary) + "/",
        "TMP": str(temporary),
        "TEMP": str(temporary),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "MACOSX_DEPLOYMENT_TARGET": MINIMUM_SYSTEM_VERSION,
        "CARGO_TERM_COLOR": "never",
    })
    return env


def info_plist(version: str) -> dict:
    return {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "Alloto",
        "CFBundleExecutable": "alloto-desktop",
        "CFBundleIdentifier": BUNDLE_IDENTIFIER,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "Alloto",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleSignature": "????",
        "CFBundleSupportedPlatforms": ["MacOSX"],
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": MINIMUM_SYSTEM_VERSION,
        "NSHighResolutionCapable": True,
        "NSPrincipalClass": "NSApplication",
    }


def assemble_bundle(built: Path, destination: Path, version: str) -> dict:
    if built.is_symlink() or not built.is_file() or built.stat().st_size == 0:
        fail(f"cargo did not produce a non-empty executable: {built}")
    if destination.exists() or destination.is_symlink():
        fail(f"bundle destination already exists: {destination}")
    macos = destination / "Contents" / "MacOS"
    macos.mkdir(mode=0o700, parents=True)
    executable = macos / "alloto-desktop"
    shutil.copyfile(built, executable)
    executable.chmod(0o755)
    with (destination / "Contents" / "Info.plist").open("xb") as stream:
        plistlib.dump(info_plist(version), stream, fmt=plistlib.FMT_XML)
    (destination / "Contents" / "PkgInfo").write_text("APPL????", encoding="ascii")
    return {
        "app": destination.name,
        "executable": f"{destination.name}/Contents/MacOS/alloto-desktop",
        "info_plist": f"{destination.name}/Contents/Info.plist",
        "app_executable_sha256": digest_file(executable),
        "app_executable_bytes": executable.stat().st_size,
        "info_plist_sha256": digest_file(destination / "Contents" / "Info.plist"),
    }


def build_side(repo: Path, commit: str, subject: str, version: str, side: str,
               output: Path, work: Path, features: list[str]) -> dict:
    source = base.snapshot_source(repo, commit, work / f"{side}-src")
    injection = base.inject_version(source, version)
    target_dir = work / "target"
    log_path = output / "logs" / f"{side}-build.log"
    log_path.parent.mkdir(mode=0o700, exist_ok=True)
    env = build_env(work)
    command = [
        "cargo", "build", "--locked", "--release",
        "-p", "alloto-desktop", "--bin", "alloto-desktop",
        "--target", TARGET, "--target-dir", str(target_dir),
    ]
    if features:
        command += ["--features", ",".join(features)]
    with log_path.open("xb") as log:
        completed = subprocess.run(command, cwd=source, env=env, stdout=log,
                                   stderr=subprocess.STDOUT, check=False)
    if completed.returncode != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        fail(f"cargo build failed for {side} (exit {completed.returncode}); "
             f"see {log_path.name}\n{tail}")
    built = target_dir / TARGET / "release" / "alloto-desktop"
    app = output / f"Alloto-{side}.app"
    bundle = assemble_bundle(built, app, version)
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    info = plistlib.load((app / "Contents" / "Info.plist").open("rb"))
    if info.get("CFBundleIdentifier") != BUNDLE_IDENTIFIER:
        fail(f"{side}: unexpected CFBundleIdentifier {info.get('CFBundleIdentifier')!r}")
    if info.get("CFBundleShortVersionString") != version:
        fail(f"{side}: CFBundleShortVersionString {info.get('CFBundleShortVersionString')!r} "
             f"!= {version!r}")
    if info.get("LSMinimumSystemVersion") != MINIMUM_SYSTEM_VERSION:
        fail(f"{side}: LSMinimumSystemVersion is "
             f"{info.get('LSMinimumSystemVersion')!r}")
    architectures = run(["xcrun", "lipo", "-archs", str(executable)], env=env)
    if architectures.returncode != 0 or architectures.stdout.split() != ["arm64"]:
        fail(f"{side}: executable is not native arm64 only: "
             f"{(architectures.stdout + architectures.stderr).strip()!r}")
    minimum = run(["/bin/bash", str(REPO_ROOT / "scripts" / "check-macos-minimum.sh"),
                   str(executable)], env=env)
    if minimum.returncode != 0:
        fail(f"{side}: minimum-OS check failed: "
             f"{(minimum.stdout + minimum.stderr).strip()[-1500:]}")
    return {
        "side": side,
        "commit": commit,
        "commit_subject": subject,
        "version": version,
        **injection,
        "features": features,
        "target": TARGET,
        **bundle,
        "architectures": ["arm64"],
        "minimum_system_version": MINIMUM_SYSTEM_VERSION,
        "build_log": str(log_path.relative_to(output)),
        "minimum_check": minimum.stdout.strip().splitlines()[-1],
    }


def validate_distinct(old: dict, new: dict) -> None:
    if old["commit"] == new["commit"]:
        fail("the two commits must differ")
    if old["version"] == new["version"]:
        fail("the two versions must differ")
    if old["app_executable_sha256"] == new["app_executable_sha256"]:
        fail("old and new app executable digests are identical")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", required=True, type=Path,
                        help="new output directory for the two app bundles and manifest")
    parser.add_argument("--work", type=Path,
                        help="disposable build root (default: new directory below the temp root)")
    parser.add_argument("--old-commit", default="0a8c74b",
                        help="tracked merged commit for the old side (default: #72)")
    parser.add_argument("--old-version", default="0.1.0")
    parser.add_argument("--new-commit", default="HEAD",
                        help="tracked merged commit for the new side (default: HEAD)")
    parser.add_argument("--new-version", default="0.1.1")
    parser.add_argument("--features", default="alloto-desktop/test-endpoint",
                        help="comma/space-separated Cargo features (default: "
                             "alloto-desktop/test-endpoint; pass an empty string for none)")
    args = parser.parse_args()

    if sys.platform != "darwin" or platform.machine() != "arm64":
        fail("this builder requires native macOS arm64")
    if not SEMVER.fullmatch(args.old_version) or not SEMVER.fullmatch(args.new_version):
        fail("both versions must be semver")
    features = parse_features(args.features)

    output = args.output.resolve()
    if output.exists() or output.is_symlink():
        fail(f"output must not exist yet: {output}")
    output.mkdir(mode=0o700, parents=True)

    work = (args.work or Path(tempfile.mkdtemp(prefix="alloto-hosted-pair-"))).resolve()
    if work.exists() and any(work.iterdir()):
        fail(f"work root must be new or empty: {work}")
    work.mkdir(mode=0o700, parents=True)

    old_commit, old_subject = base.resolve_main_commit(REPO_ROOT, args.old_commit)
    new_commit, new_subject = base.resolve_main_commit(REPO_ROOT, args.new_commit)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    old = build_side(REPO_ROOT, old_commit, old_subject, args.old_version, "old",
                     output, work, features)
    new = build_side(REPO_ROOT, new_commit, new_subject, args.new_version, "new",
                     output, work, features)
    validate_distinct(old, new)

    manifest = {
        "schema": 1,
        "kind": "alloto-macos-hosted-pair-inputs",
        "created_at": started,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "origin_main": base.git(REPO_ROOT, "rev-parse", "origin/main"),
        "hosted_pair_sha256": digest_file(Path(__file__).resolve()),
        "features": features,
        "host": {
            "os": f"{platform.system()} {platform.release()}",
            "macos": run(["sw_vers", "-productVersion"]).stdout.strip(),
            "arch": platform.machine(),
            "rustc": run(["rustc", "--version"]).stdout.strip(),
            "cargo": run(["cargo", "--version"]).stdout.strip(),
            "xcode": run(["xcodebuild", "-version"]).stdout.strip(),
        },
        "pair": {
            "old": {"commit": old_commit, "version": args.old_version},
            "new": {"commit": new_commit, "version": args.new_version},
        },
        "old": old,
        "new": new,
        "non_claims": [
            "Both app bundles are unsigned, local, and unpublished.",
            "No bundle was installed, launched, or upgraded by this builder.",
            "The test-endpoint feature exposes only the literal loopback constructor; "
            "the production path keeps the fixed HTTPS endpoint.",
            "A pair digest is build evidence, not installed or retention evidence.",
        ],
    }
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    print(f"old  {old['version']} @ {old_commit}  {old['app']}  "
          f"sha256 {old['app_executable_sha256']}")
    print(f"new  {new['version']} @ {new_commit}  {new['app']}  "
          f"sha256 {new['app_executable_sha256']}")
    print(f"manifest {manifest_path}")
    print(f"work root retained for inspection: {work}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
