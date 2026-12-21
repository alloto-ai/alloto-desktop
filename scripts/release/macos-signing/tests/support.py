"""Inert fixtures for the dormant signing-slice tests.

Nothing here signs, notarizes, calls Keychain, compiles, or touches a real user
directory. The "apps" and "binaries" are ordinary files with the right layout
and digests, so the pure manifest/contract logic can be exercised offline.
"""

from __future__ import annotations

import json
import os
import plistlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIGNING_DIR = HERE.parent
if str(SIGNING_DIR) not in sys.path:
    sys.path.insert(0, str(SIGNING_DIR))

import signing_contract as contract  # noqa: E402

EXECUTABLE_BYTES = b"#!/bin/sh\n# inert fixture executable\n"
OLD_COMMIT = "1" * 40
NEW_COMMIT = "2" * 40
ORIGIN_MAIN = "3" * 40


def write_app(app: Path, version: str, *, bundle_id: str = contract.APP_IDENTIFIER,
              minimum: str = "12.0") -> Path:
    executable = app / "Contents" / "MacOS" / contract.EXECUTABLE_NAME
    executable.parent.mkdir(parents=True, exist_ok=True)
    executable.write_bytes(EXECUTABLE_BYTES)
    os.chmod(executable, 0o755)
    info = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleExecutable": contract.EXECUTABLE_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": minimum,
    }
    with (app / "Contents" / "Info.plist").open("wb") as stream:
        plistlib.dump(info, stream)
    return executable


def make_bins(bin_dir: Path) -> dict[str, Path]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for index, name in enumerate(contract.BIN_NAMES):
        path = bin_dir / name
        path.write_bytes(f"#!/bin/sh\n# inert {name} {index}\n".encode())
        os.chmod(path, 0o755)
        paths[name] = path
    return paths


def _side_record(side: str, app: Path, version: str, commit: str) -> dict:
    executable = app / "Contents" / "MacOS" / contract.EXECUTABLE_NAME
    tree = contract.tree_digest(app)
    return {
        "commit": commit,
        "version": version,
        "app": f"{side}/Alloto.app",
        "executable": f"{side}/{contract.EXECUTABLE_REL}",
        "app_bundle_identifier": contract.APP_IDENTIFIER,
        "app_executable_architectures": contract.ARCH,
        "app_executable_sha256": contract.digest_file(executable),
        "app_executable_bytes": executable.stat().st_size,
        "app_tree_sha256": tree["sha256"],
        "app_tree_bytes": tree["bytes"],
    }


def make_source(root: Path, *, regular: bool = True, test_endpoint: bool = False,
                old_version: str = "0.1.0", new_version: str = "0.1.1",
                old_commit: str = OLD_COMMIT, new_commit: str = NEW_COMMIT,
                write_manifest: bool = True) -> dict:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    old_app = root / "old" / "Alloto.app"
    new_app = root / "new" / "Alloto.app"
    write_app(old_app, old_version)
    write_app(new_app, new_version)
    paths = make_bins(root / "bin")
    manifest = {
        "schema": contract.SCHEMA,
        "kind": contract.KIND,
        "regular": regular,
        "test_endpoint": test_endpoint,
        "run": {"repository": contract.REPOSITORY, "id": "1234567890",
                "attempt": "1", "arch": contract.ARCH},
        "old": _side_record("old", old_app, old_version, old_commit),
        "new": _side_record("new", new_app, new_version, new_commit),
        "bins": {name: {"file_name": f"bin/{name}",
                         "sha256": contract.digest_file(path),
                         "bytes": path.stat().st_size}
                  for name, path in paths.items()},
        "build": {"source_pair_manifest_sha256": "0" * 64, "origin_main": ORIGIN_MAIN,
                  "cargo_packager": "cargo-packager 0.11.8", "secret_free": True},
        "non_claims": ["inert fixture"],
    }
    if write_manifest:
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
    return manifest


def make_pair(root: Path, *, old_version: str = "0.1.0", new_version: str = "0.1.1",
              old_commit: str = OLD_COMMIT, new_commit: str = NEW_COMMIT,
              old_attempt_suffix: str = "attempt-old") -> dict:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    sides = {}
    for side, version, commit in (("old", old_version, old_commit),
                                  ("new", new_version, new_commit)):
        attempt = root / (old_attempt_suffix if side == "old" else "attempt-new")
        app = attempt / "out" / "Alloto.app"
        executable = write_app(app, version)
        dmg = attempt / "out" / f"Alloto_{version}_aarch64.dmg"
        dmg.write_bytes(b"inert dmg")
        sides[side] = {
            "side": side,
            "commit": commit,
            "version": version,
            "dmg": dmg.name,
            "dmg_bytes": dmg.stat().st_size,
            "dmg_sha256": contract.digest_file(dmg),
            "app_executable_sha256": contract.digest_file(executable),
            "app_bundle_identifier": contract.APP_IDENTIFIER,
            "app_bundle_short_version": version,
            "app_executable_architectures": contract.ARCH,
            "packaged_attempt": str(attempt),
        }
    manifest = {
        "schema": 1,
        "kind": "alloto-macos-overlay-inputs",
        "origin_main": ORIGIN_MAIN,
        "host": {"cargo_packager": "cargo-packager 0.11.8"},
        "pair": {"old": {"commit": old_commit, "version": old_version},
                 "new": {"commit": new_commit, "version": new_version}},
        "old": sides["old"],
        "new": sides["new"],
        "non_claims": ["inert fixture"],
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    return manifest


def clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for name in contract.SECRET_ENV + contract.FORBIDDEN_BUILD_ENV:
        env.pop(name, None)
    env.pop("ALLOTO_TEST_ENDPOINT", None)
    env.pop("GITHUB_ACTIONS", None)
    env.pop("RUNNER_TEMP", None)
    env.pop("GITHUB_WORKSPACE", None)
    return env
