#!/usr/bin/env python3
"""Build-side preparation for the dormant macOS Developer ID signing slice.

This is the *build* half of the slice. It never signs, notarizes, staples,
mounts, installs, launches, uploads, or publishes anything. It consumes the
already-trusted, secret-free packaging path and writes the source-artifact
contract that ``seal.py`` later consumes::

    <output>/manifest.json
    <output>/old/Alloto.app
    <output>/new/Alloto.app
    <output>/bin/{probe-old,probe-new,window-id,window-foreground,ocr-text,alloto-updater-lib-tests}

The build workflow then runs the sibling ``prebuilt_tools.py manifest`` on the
``bin`` directory, adding the portable v2 ``prebuilt-tools.json`` beside those
fixed names. A sign job carries that whole directory and passes the original
manifest; it never regenerates trust from the downloaded bytes.

The opt-in single-version mode stages a first formal release, which has no old
version and therefore no pair:

    prepare-source.py --single-version VERSION --app APP \
        --arch {arm64|x86_64} --out DIR

It requires a positive GitHub-hosted macOS runner whose ``RUNNER_ARCH`` and
native machine both equal ``--arch``. The one exception is the regular thin
``arm64`` target cross-built on the true Intel (``x86_64``) hosted runner: that
producer records ``native: false`` with its real ``x86_64`` host architecture
instead of claiming a native ARM run. The event tag-or-main ``GITHUB_REF`` and
full ``GITHUB_SHA``, and the event numeric run id/attempt (no overrides) are also
required. ``APP`` must be that hosted run's existing unpacked, unsigned (or
linker-ad-hoc) thin ``APP`` Mach-O bundle at ``VERSION``; the producer
re-verifies it with the same shipped-tool checks the sealer applies. It then
stages exactly ``DIR/Alloto.app`` and ``DIR/source-manifest.json`` under the
``alloto-macos-signing-source-single/v1`` contract, with genuine executable and
tree digests and ``build.origin_main`` set to the dispatched origin-main release
commit. There is no pair digest and no self-claimed job/artifact success: the
workflow proves job and upload success downstream through its job/artifact API.

Two distinct regular trusted sources are built by the tracked
``scripts/upgrade-tests/macos-overlay/build_pair.py`` in an isolated,
secret-free context (its own ``HOME``/``TMPDIR``, no cargo signer, no
cross-compile target). Pass ``--pair`` to assemble from an already-produced
trusted pair instead of rebuilding.

The two dedicated keychain probe binaries come from a separate worker's pending
``keychain-probe.swift``; ``alloto-updater-lib-tests`` comes from the #90
prebuilt acceptance interface that follows separately. Until those inputs exist
this tool refuses with a guarded pending-error (exit 3) rather than fabricating
success. ``--bins-dir`` accepts all six already-built helpers for tests and
for a caller that stages them explicitly.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
BUILD_PAIR = REPO_ROOT / "scripts" / "upgrade-tests" / "macos-overlay" / "build_pair.py"
WINDOW_ID_SOURCE = REPO_ROOT / "scripts" / "release" / "macos-window-id.swift"
WINDOW_FOREGROUND_SOURCE = REPO_ROOT / "scripts" / "release" / "macos-window-foreground.swift"
OCR_SOURCE = (REPO_ROOT / "scripts" / "upgrade-tests" / "macos-overlay"
              / "macos-ocr-text.swift")

sys.path.insert(0, str(HERE))
import signing_contract as contract  # noqa: E402
import seal as sealer  # noqa: E402

PAIR_KIND = "alloto-macos-overlay-inputs"
PAIR_SCHEMA = 1
# The probe source is owned by a sibling commit; point at it read-only, never
# copy or edit it. It is absent until the commits are combined after review.
DEFAULT_PROBE_SOURCE = HERE / "keychain-probe.swift"


def fail(message: str) -> None:
    raise contract.GuardError(message)


def pending(message: str) -> None:
    raise contract.PendingHandoff(message)


# --------------------------------------------------------------------------- #
# Secret-free guard
# --------------------------------------------------------------------------- #
def assert_secret_free(environ: dict) -> None:
    for name in contract.SECRET_ENV + contract.FORBIDDEN_BUILD_ENV:
        if environ.get(name):
            fail(f"{name} is set; build preparation must run in a secret-free context")
    if environ.get("ALLOTO_TEST_ENDPOINT"):
        fail("ALLOTO_TEST_ENDPOINT is set; this slice builds regular apps only")


# --------------------------------------------------------------------------- #
# The trusted build_pair manifest
# --------------------------------------------------------------------------- #
def load_pair(pair_dir: Path) -> dict:
    pair_dir = contract.require_directory(pair_dir, "build pair directory")
    manifest = contract.load_json(pair_dir / "manifest.json", "build pair manifest")
    if manifest.get("kind") != PAIR_KIND or manifest.get("schema") != PAIR_SCHEMA:
        fail("the build pair manifest is not a trusted alloto-macos-overlay-inputs document")
    origin_main = contract.commit_value(manifest, "origin_main", "build pair")

    sides = {}
    pair_arch: str | None = None
    for side in ("old", "new"):
        record = contract.mapping(manifest.get(side), side)
        version = contract.version_value(record, "version", side)
        commit = contract.commit_value(record, "commit", side)
        executable_sha = contract.digest_value(record, "app_executable_sha256", side)
        archs = contract.text_value(record, "app_executable_architectures", side)
        if archs not in contract.ARCHES:
            fail(f"{side} app executable architectures must be one of "
                 f"{sorted(contract.ARCHES)!r}, got {archs!r}")
        if pair_arch is None:
            pair_arch = archs
        elif archs != pair_arch:
            fail(f"the old and new app architectures disagree: {pair_arch!r} and {archs!r}")
        if contract.text_value(record, "app_bundle_identifier", side) != contract.APP_IDENTIFIER:
            fail(f"{side} bundle identifier must be {contract.APP_IDENTIFIER!r}")
        attempt = contract.text_value(record, "packaged_attempt", side)
        if "test-endpoint" in attempt or "test-endpoint" in version:
            fail(f"{side} looks like a test-endpoint build; regular apps only")
        app = Path(attempt) / "out" / "Alloto.app"
        contract.require_directory(app, f"{side} packaged app")
        sides[side] = {
            "version": version,
            "commit": commit,
            "app": app,
            "executable_sha256": executable_sha,
        }

    if contract.semver_key(sides["old"]["version"]) >= contract.semver_key(sides["new"]["version"]):
        fail("the old and new versions must be distinct and increasing")
    if sides["old"]["commit"] == sides["new"]["commit"]:
        fail("the old and new commits must be distinct")
    if pair_arch is None:
        fail("the build pair does not name an application architecture")
    return {"origin_main": origin_main, "arch": pair_arch,
            "old": sides["old"], "new": sides["new"],
            "host": manifest.get("host"), "path": pair_dir / "manifest.json"}


def match_requested(pair: dict, args: argparse.Namespace) -> None:
    if getattr(args, "arch", None) is not None and pair["arch"] != args.arch:
        fail(f"--arch {args.arch!r} does not match the pair's architecture "
             f"{pair['arch']!r}")
    for side, commit_arg, version_arg in (
        ("old", args.old_commit, args.old_version),
        ("new", args.new_commit, args.new_version),
    ):
        if commit_arg is not None:
            supplied = commit_arg.strip()
            if not contract.COMMIT_RE.fullmatch(supplied):
                fail(f"--{side}-commit must be a full commit SHA")
            if not pair[side]["commit"].startswith(supplied) and supplied != pair[side]["commit"]:
                fail(f"--{side}-commit {supplied!r} does not match the pair's {pair[side]['commit']}")
        if version_arg is not None and version_arg.strip() != pair[side]["version"]:
            fail(f"--{side}-version {version_arg!r} does not match the pair's {pair[side]['version']}")


# --------------------------------------------------------------------------- #
# Bin inputs: provided, compiled, or pending
# --------------------------------------------------------------------------- #
def _executable(path: Path, label: str) -> Path:
    path = contract.require_regular_file(path, label)
    if not os.access(path, os.X_OK) or path.stat().st_size == 0:
        fail(f"{label} must be an owner-executable non-empty file: {path}")
    return path


def resolve_bin_inputs(args: argparse.Namespace) -> dict:
    """Decide how each of the six ``bin`` helpers is obtained.

    Raises ``PendingHandoff`` before any build when a probe or #90 input is
    still owned by another worker. Never fabricates a helper.
    """
    if args.bins_dir is not None:
        directory = contract.require_directory(Path(args.bins_dir), "--bins-dir")
        observed = {entry.name for entry in directory.iterdir()}
        if observed != set(contract.BIN_NAMES):
            fail(f"--bins-dir must contain exactly {sorted(contract.BIN_NAMES)!r}, "
                 f"got {sorted(observed)!r}")
        return {
            "mode": "prebuilt",
            "paths": {name: _executable(directory / name, f"bins-dir/{name}")
                      for name in contract.BIN_NAMES},
        }

    missing: list[str] = []
    probe_source: Path | None = None
    if args.probe_old or args.probe_new:
        if not (args.probe_old and args.probe_new):
            fail("--probe-old and --probe-new must be supplied together")
        probes = {
            "probe-old": _executable(Path(args.probe_old), "--probe-old"),
            "probe-new": _executable(Path(args.probe_new), "--probe-new"),
        }
    else:
        # The sibling probe source is read-only here; never copied or edited.
        if args.keychain_probe_source is not None:
            probe_source = contract.require_regular_file(
                Path(args.keychain_probe_source), "--keychain-probe-source")
            probes = "compile"
        elif DEFAULT_PROBE_SOURCE.is_file() and not DEFAULT_PROBE_SOURCE.is_symlink():
            probe_source = contract.require_regular_file(DEFAULT_PROBE_SOURCE,
                                                         "keychain-probe.swift")
            probes = "compile"
        else:
            probes = None
            missing.append("probe-old/probe-new (pending keychain-probe.swift handoff)")

    rust_test_arg = getattr(args, "rust_test", None)
    legacy_arg = getattr(args, "archive_facts_test", None)
    if rust_test_arg is not None and legacy_arg is not None:
        fail("--rust-test and the legacy --archive-facts-test are mutually exclusive")
    selected_rust_test = rust_test_arg if rust_test_arg is not None else legacy_arg
    if selected_rust_test is not None:
        rust_test = _executable(Path(selected_rust_test), "--rust-test")
    else:
        rust_test = None
        missing.append(
            "alloto-updater-lib-tests (pending #90 prebuilt acceptance interface)")

    if args.window_id or args.window_foreground:
        if not (args.window_id and args.window_foreground):
            fail("--window-id and --window-foreground must be supplied together")
        windows = {
            "window-id": _executable(Path(args.window_id), "--window-id"),
            "window-foreground": _executable(Path(args.window_foreground),
                                             "--window-foreground"),
        }
    else:
        windows = "compile"

    if missing:
        pending("required signing inputs are not available yet: " + "; ".join(missing))

    return {"mode": "build", "probes": probes, "probe_source": probe_source,
            "rust_test": rust_test, "windows": windows}


def probe_compile_command(source: Path, destination: Path, side: str,
                          arch: str = contract.ARCH) -> list[str]:
    """Exact recipe the sibling probe README requires: macOS 12 + role/arch."""
    role = {"old": "PROBE_OLD", "new": "PROBE_NEW"}.get(side)
    if role is None:
        fail(f"unknown probe side: {side!r}")
    if arch not in contract.ARCHES:
        fail(f"unknown probe architecture: {arch!r}")
    return [
        "xcrun", "-sdk", "macosx", "swiftc", "-O", "-suppress-warnings",
        "-target", f"{arch}-apple-macos12.0", "-D", role,
        str(source), "-o", str(destination),
    ]


def _run_swift(command: list[str], destination: Path, label: str) -> None:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0 or not destination.is_file():
        tail = (result.stdout + result.stderr)[-800:].strip()
        fail(f"could not compile {label}: {tail}")
    os.chmod(destination, 0o755)


def _compile_swift(source: Path, destination: Path, label: str) -> None:
    source = contract.require_regular_file(source, label)
    _run_swift(["xcrun", "-sdk", "macosx", "swiftc", "-O", "-o", str(destination),
                str(source)], destination, label)


def materialize_bins(inputs: dict, bin_dir: Path,
                     arch: str = contract.ARCH) -> dict[str, dict]:
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    records: dict[str, dict] = {}

    if inputs["mode"] == "prebuilt":
        for name, source in inputs["paths"].items():
            destination = bin_dir / name
            shutil.copyfile(source, destination)
            os.chmod(destination, 0o755)
    else:
        probes = inputs["probes"]
        if probes == "compile":
            probe_source = contract.require_regular_file(inputs["probe_source"],
                                                        "--keychain-probe-source")
            for name, side in (("probe-old", "old"), ("probe-new", "new")):
                destination = bin_dir / name
                _run_swift(probe_compile_command(probe_source, destination, side,
                                                 arch),
                           destination, f"probe {side}")
        else:
            for name, source in probes.items():
                shutil.copyfile(source, bin_dir / name)
                os.chmod(bin_dir / name, 0o755)

        windows = inputs["windows"]
        if windows == "compile":
            _compile_swift(WINDOW_ID_SOURCE, bin_dir / "window-id", "window-id")
            _compile_swift(WINDOW_FOREGROUND_SOURCE, bin_dir / "window-foreground",
                           "window-foreground")
        else:
            for name, source in windows.items():
                shutil.copyfile(source, bin_dir / name)
                os.chmod(bin_dir / name, 0o755)

        _compile_swift(OCR_SOURCE, bin_dir / "ocr-text", "ocr-text")
        shutil.copyfile(inputs["rust_test"], bin_dir / "alloto-updater-lib-tests")
        os.chmod(bin_dir / "alloto-updater-lib-tests", 0o755)

    for name in contract.BIN_NAMES:
        path = _executable(bin_dir / name, f"bin/{name}")
        records[name] = {
            "file_name": f"bin/{name}",
            "sha256": contract.digest_file(path),
            "bytes": path.stat().st_size,
        }
    return records


# --------------------------------------------------------------------------- #
# Assembly
# --------------------------------------------------------------------------- #
def _copy_app(source: Path, destination: Path) -> None:
    contract.iter_tree_files(source)  # rejects symlinks/specials before copying
    shutil.copytree(source, destination, symlinks=False)


def _app_record(side: str, app: Path, version: str, commit: str,
                arch: str = contract.ARCH) -> dict:
    executable = app / "Contents" / "MacOS" / contract.EXECUTABLE_NAME
    contract.require_regular_file(executable, f"{side} app executable")
    try:
        with (app / "Contents" / "Info.plist").open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException) as exc:
        fail(f"{side} Info.plist is unreadable: {exc}")
    if info.get("CFBundleIdentifier") != contract.APP_IDENTIFIER:
        fail(f"{side} CFBundleIdentifier is not {contract.APP_IDENTIFIER!r}")
    if info.get("CFBundleExecutable") != contract.EXECUTABLE_NAME:
        fail(f"{side} CFBundleExecutable is not {contract.EXECUTABLE_NAME!r}")
    if info.get("CFBundleShortVersionString") != version:
        fail(f"{side} CFBundleShortVersionString is not {version!r}")
    if info.get("LSMinimumSystemVersion") != "12.0":
        fail(f"{side} LSMinimumSystemVersion is not '12.0'")
    tree = contract.tree_digest(app)
    return {
        "commit": commit,
        "version": version,
        "app": f"{side}/Alloto.app",
        "executable": f"{side}/{contract.EXECUTABLE_REL}",
        "app_bundle_identifier": contract.APP_IDENTIFIER,
        "app_executable_architectures": arch,
        "app_executable_sha256": contract.digest_file(executable),
        "app_executable_bytes": executable.stat().st_size,
        "app_tree_sha256": tree["sha256"],
        "app_tree_bytes": tree["bytes"],
    }


def assemble(pair: dict, inputs: dict, output: Path, run_id: str,
             run_attempt: str, arch: str | None = None) -> dict:
    arch = arch or pair["arch"]
    if arch != pair["arch"]:
        fail(f"the requested architecture {arch!r} does not match the pair "
             f"{pair['arch']!r}")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    old_app = output / "old" / "Alloto.app"
    new_app = output / "new" / "Alloto.app"
    (output / "old").mkdir(mode=0o700)
    (output / "new").mkdir(mode=0o700)
    _copy_app(pair["old"]["app"], old_app)
    _copy_app(pair["new"]["app"], new_app)

    old = _app_record("old", old_app, pair["old"]["version"], pair["old"]["commit"],
                      arch)
    new = _app_record("new", new_app, pair["new"]["version"], pair["new"]["commit"],
                      arch)
    if old["app_executable_sha256"] != pair["old"]["executable_sha256"]:
        fail("the copied old app executable digest changed during assembly")
    if new["app_executable_sha256"] != pair["new"]["executable_sha256"]:
        fail("the copied new app executable digest changed during assembly")

    bins = materialize_bins(inputs, output / "bin", arch)
    manifest = {
        "schema": contract.SCHEMA,
        "kind": contract.KIND,
        "regular": True,
        "test_endpoint": False,
        "run": {
            "repository": contract.REPOSITORY,
            "id": run_id,
            "attempt": run_attempt,
            "arch": arch,
        },
        "old": old,
        "new": new,
        "bins": bins,
        "build": {
            "source_pair_manifest_sha256": contract.digest_file(pair["path"]),
            "origin_main": pair["origin_main"],
            "cargo_packager": (pair.get("host") or {}).get("cargo_packager"),
            "secret_free": True,
            "window_helpers": "provided" if inputs["mode"] == "prebuilt"
                              or inputs["windows"] != "compile" else "compiled-with-xcrun-swiftc",
            "probe_helpers": "provided" if inputs["mode"] == "prebuilt"
                             or inputs["probes"] != "compile" else "compiled-with-xcrun-swiftc",
        },
        "non_claims": [
            "Unsigned build output only; no package was signed, notarized, or stapled.",
            "No package was installed, mounted, launched, upgraded, or published.",
            "Probe helpers are built from a separately owned pending source; this "
            "manifest never claims a probe result.",
            "Trust in the two sources was established by the tracked build_pair.py "
            "ancestry check at build time; --pair input is accepted as trusted.",
        ],
    }
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    return manifest


# --------------------------------------------------------------------------- #
# Opt-in single-version producer (first formal release, no pair)
# --------------------------------------------------------------------------- #
def require_hosted_target(environ: dict, arch: str) -> dict[str, object]:
    """Prove the hosted runner and whether the target is native.

    The only accepted non-native pairing is the regular Intel-to-ARM cross
    build. The producer records the real host architecture and ``native: false``
    for that pair; it never claims the ARM consumer's own architecture.
    """
    if arch not in contract.ARCHES:
        fail(f"--arch must be one of {sorted(contract.ARCHES)!r}")
    hosted = sealer.hosted_platform(environ)
    host_arch = hosted["arch"]
    native = host_arch == arch
    if not native and not (host_arch == "x86_64" and arch == "arm64"):
        fail("the requested --arch is neither the native hosted architecture "
             f"{host_arch!r} nor the supported Intel-to-ARM cross build")
    return {"host_arch": host_arch, "native": native}


def single_event(environ: dict) -> dict[str, str]:
    """Bind the producer identity to the event's tag-or-main ref and SHA."""
    ref = environ.get("GITHUB_REF") or ""
    if ref != contract.SINGLE_REF_MAIN and contract.SINGLE_REF_TAG.fullmatch(ref) is None:
        fail("GITHUB_REF must be refs/heads/main or a refs/tags/ tag ref")
    sha = environ.get("GITHUB_SHA") or ""
    if contract.COMMIT_RE.fullmatch(sha) is None:
        fail("GITHUB_SHA must be a full commit SHA")
    return {"ref": ref, "sha": sha}


def verify_single_app(app: Path, version: str, arch: str, environ: dict) -> Path:
    """Verify the existing unpacked unsigned thin app before staging anything."""
    app = contract.require_directory(Path(app), "--app")
    contents = contract.require_directory(app / "Contents", "app Contents")
    macos = contract.require_directory(contents / "MacOS", "app MacOS")
    executable = contract.require_regular_file(macos / contract.EXECUTABLE_NAME,
                                               "app executable")
    if not os.access(executable, os.X_OK) or executable.stat().st_size == 0:
        fail("the app executable is empty or not owner-executable")
    try:
        with (contents / "Info.plist").open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException) as exc:
        fail(f"the app Info.plist is unreadable: {exc}")
    if info.get("CFBundleIdentifier") != contract.APP_IDENTIFIER:
        fail(f"CFBundleIdentifier is not {contract.APP_IDENTIFIER!r}")
    if info.get("CFBundleExecutable") != contract.EXECUTABLE_NAME:
        fail(f"CFBundleExecutable is not {contract.EXECUTABLE_NAME!r}")
    if info.get("CFBundleShortVersionString") != version:
        fail(f"CFBundleShortVersionString is not {version!r}")
    if info.get("LSMinimumSystemVersion") != "12.0":
        fail("LSMinimumSystemVersion is not '12.0'")
    # Same shipped-tool input checks the sealer applies before reading a secret.
    runner = sealer.Runner(sealer.Logger(stream=io.StringIO()),
                           sealer.build_child_env(environ))
    sealer.verify_regular_executable(runner, executable, arch, "single app executable")
    sealer.check_signature_status(runner, app, "single app bundle")
    return executable


def single_app_record(app: Path, arch: str) -> dict:
    """Genuine executable and tree digests of the staged thin app."""
    executable = contract.require_regular_file(
        app / "Contents" / "MacOS" / contract.EXECUTABLE_NAME, "staged app executable")
    tree = contract.tree_digest(app)
    return {
        "bundle_identifier": contract.APP_IDENTIFIER,
        "executable": f"{contract.SINGLE_APP_NAME}/{contract.EXECUTABLE_REL}",
        "architectures": arch,
        "executable_sha256": contract.digest_file(executable),
        "executable_bytes": executable.stat().st_size,
        "tree_sha256": tree["sha256"],
        "tree_bytes": tree["bytes"],
    }


def stage_single(version: str, app: Path, arch: str, out: Path, environ: dict,
                 run_id: str, run_attempt: str) -> dict:
    """Stage exactly ``DIR/{Alloto.app,source-manifest.json}`` for one target."""
    contract.semver_key(version)
    producer = require_hosted_target(environ, arch)
    event = single_event(environ)
    if contract.RUN_MARKER_RE.fullmatch(run_id or "") is None:
        fail("the event run id must be an exact numeric identifier")
    if contract.RUN_MARKER_RE.fullmatch(run_attempt or "") is None:
        fail("the event run attempt must be an exact numeric identifier")

    out = Path(out)
    if out.exists() or out.is_symlink():
        fail(f"--out must not exist yet: {out}")

    app = contract.require_directory(Path(app), "--app")
    # resolve() can keep case aliases; compare the existing ancestors by identity.
    app_stat = app.stat()
    out_resolved = out.resolve()
    for ancestor in (out_resolved, *out_resolved.parents):
        try:
            ancestor_stat = ancestor.stat()
        except FileNotFoundError:
            continue
        if os.path.samestat(app_stat, ancestor_stat):
            fail("--out must not be at or inside --app")
    contract.iter_tree_files(app)  # rejects symlinks/specials before copying
    input_executable = verify_single_app(app, version, arch, environ)
    input_digest = contract.digest_file(input_executable)
    input_tree = contract.tree_digest(app)

    try:
        out.mkdir(mode=0o700, parents=True, exist_ok=False)
        staged = out / contract.SINGLE_APP_NAME
        shutil.copytree(app, staged, symlinks=False)
        staged_executable = staged / "Contents" / "MacOS" / contract.EXECUTABLE_NAME
        if contract.digest_file(staged_executable) != input_digest:
            fail("the staged app executable digest changed during the copy")
        staged_tree = contract.tree_digest(staged)
        if (staged_tree["sha256"], staged_tree["bytes"]) != (
                input_tree["sha256"], input_tree["bytes"]):
            fail("the staged app tree digest changed during the copy")
        manifest = {
            "schema": contract.SINGLE_SCHEMA,
            "kind": contract.SINGLE_KIND,
            "regular": True,
            "test_endpoint": False,
            "repository": contract.REPOSITORY,
            "ref": event["ref"],
            "sha": event["sha"],
            "version": version,
            "arch": arch,
            "run": {"id": run_id, "attempt": run_attempt, "arch": arch},
            "producer": {"hosted": True, "native": producer["native"],
                         "arch": producer["host_arch"]},
            # The dispatched origin-main release commit; never a pair digest.
            "build": {"origin_main": event["sha"], "secret_free": True},
            "app": single_app_record(staged, arch),
            "non_claims": [
                "Unsigned single-version output only; no package was signed, "
                "notarized, or stapled.",
                "No package was installed, mounted, or launched; nothing is uploaded here.",
                "Job and artifact success is proven downstream by the workflow's "
                "job/artifact API, not by this manifest.",
            ],
        }
        contract.validate_single_source_manifest(manifest, out)
        manifest_path = out / contract.SINGLE_MANIFEST_NAME
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                 encoding="utf-8")
        os.chmod(manifest_path, 0o600)
        observed = {entry.name for entry in os.scandir(out)}
        expected = {contract.SINGLE_APP_NAME, contract.SINGLE_MANIFEST_NAME}
        if observed != expected:
            fail(f"the staged directory must contain exactly {sorted(expected)!r}")
    except BaseException:
        if out.exists() and not out.is_symlink():
            shutil.rmtree(out, ignore_errors=True)
        raise
    return manifest


# --------------------------------------------------------------------------- #
# Build via the tracked pair builder
# --------------------------------------------------------------------------- #
def run_build_pair(args: argparse.Namespace, work: Path) -> Path:
    pair_dir = work / "pair"
    command = [sys.executable, "-B", str(BUILD_PAIR), "--output", str(pair_dir),
               "--work", str(work / "build")]
    if args.cargo_packager_bin is not None:
        command += ["--cargo-packager-bin", str(Path(args.cargo_packager_bin))]
    if args.old_commit is not None:
        command += ["--old-commit", args.old_commit]
    if args.old_version is not None:
        command += ["--old-version", args.old_version]
    if args.new_commit is not None:
        command += ["--new-commit", args.new_commit]
    if args.new_version is not None:
        command += ["--new-version", args.new_version]
    env = dict(os.environ)
    for name in contract.SECRET_ENV + contract.FORBIDDEN_BUILD_ENV:
        env.pop(name, None)
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        tail = (result.stdout + result.stderr)[-2000:].strip()
        fail(f"the trusted build_pair.py failed (exit {result.returncode}): {tail}")
    return pair_dir


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def print_plan(args: argparse.Namespace) -> None:
    print("PLAN prepare-source (dormant; builds only, never signs)")
    print("context: secret-free; refuses APPLE_* signing secrets and cargo signer env")
    print(f"pair: {'reuse ' + str(args.pair) if args.pair else 'build via ' + str(BUILD_PAIR)}")
    print(f"output: {args.output or '<out>'}")
    print("probes: auto-detected keychain-probe.swift, or --keychain-probe-source/"
          "--probe-old/--probe-new/--bins-dir; otherwise pending")
    print("alloto-updater-lib-tests: pending #90 prebuilt acceptance interface "
          "unless --rust-test is supplied")
    print("window helpers: prebuilt if provided, else compiled with xcrun swiftc")
    print("ocr-text: compiled with xcrun swiftc (or supplied through --bins-dir)")
    print("writes: manifest.json, old/Alloto.app, new/Alloto.app, bin/{"
          + ",".join(contract.BIN_NAMES) + "}")


def print_verify(data: dict) -> None:
    print(json.dumps({
        "schema": data["schema"],
        "kind": data["kind"],
        "regular": data["regular"],
        "test_endpoint": data["test_endpoint"],
        "run": data["run"],
        "old": {"version": data["old"]["version"], "commit": data["old"]["commit"]},
        "new": {"version": data["new"]["version"], "commit": data["new"]["commit"]},
        "bins": sorted(data["bins"]),
    }, indent=2, sort_keys=True))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="new source-artifact directory")
    parser.add_argument("--pair", type=Path,
                        help="reuse an already-built trusted build_pair directory")
    parser.add_argument("--work", type=Path,
                        help="disposable build work root (default: a new system temp dir)")
    parser.add_argument("--cargo-packager-bin", type=Path,
                        help="cargo-packager 0.11.8 executable for build_pair.py")
    parser.add_argument("--old-commit")
    parser.add_argument("--old-version")
    parser.add_argument("--new-commit")
    parser.add_argument("--new-version")
    parser.add_argument("--arch", choices=contract.ARCHES,
                        help="native pair architecture (default: the pair's own)")
    parser.add_argument("--run-id", help="exact GITHUB_RUN_ID (defaults to the environment)")
    parser.add_argument("--run-attempt",
                        help="exact GITHUB_RUN_ATTEMPT (defaults to the environment)")
    parser.add_argument("--bins-dir", type=Path,
                        help="all six prebuilt bin helpers (tests / explicit staging)")
    parser.add_argument("--probe-old", type=Path)
    parser.add_argument("--probe-new", type=Path)
    parser.add_argument("--keychain-probe-source", type=Path,
                        help="pending keychain-probe.swift source to compile twice")
    parser.add_argument("--rust-test", type=Path,
                        help="selected alloto-updater lib test executable")
    parser.add_argument("--archive-facts-test", type=Path,
                        help="legacy alias for --rust-test")
    parser.add_argument("--window-id", type=Path)
    parser.add_argument("--window-foreground", type=Path)
    parser.add_argument("--single-version", metavar="VERSION",
                        help="opt-in single-version mode: stage DIR/{Alloto.app,"
                             "source-manifest.json} for a first formal release")
    parser.add_argument("--app", type=Path,
                        help="existing unpacked unsigned thin Alloto.app "
                             "(single-version only)")
    parser.add_argument("--out", type=Path,
                        help="new DIR for the single-version app and manifest")
    parser.add_argument("--plan", action="store_true", help="print the plan and write nothing")
    parser.add_argument("--verify-source", type=Path,
                        help="validate an existing source artifact and exit")
    return parser.parse_args(argv)


def _run_marker(value: str | None, environ_name: str, flag: str) -> str:
    resolved = value if value is not None else os.environ.get(environ_name)
    if not resolved or not contract.RUN_MARKER_RE.fullmatch(resolved):
        fail(f"an exact numeric run marker is required ({flag} or {environ_name})")
    return resolved


PAIR_ONLY_OPTIONS = (
    "output", "pair", "work", "cargo_packager_bin", "old_commit", "old_version",
    "new_commit", "new_version", "bins_dir", "probe_old", "probe_new",
    "keychain_probe_source", "rust_test", "archive_facts_test", "window_id",
    "window_foreground",
)


def _event_marker(environ: dict, name: str) -> str:
    value = environ.get(name) or ""
    if contract.RUN_MARKER_RE.fullmatch(value) is None:
        fail(f"the event environment must carry an exact numeric {name}")
    return value


def run_single(args: argparse.Namespace) -> int:
    pairs = [flag for flag in PAIR_ONLY_OPTIONS if getattr(args, flag) is not None]
    if pairs:
        fail("--single-version does not accept "
             + ", ".join(f"--{flag.replace('_', '-')}" for flag in pairs))
    if args.plan or args.verify_source is not None:
        fail("--plan and --verify-source apply to the paired mode only")
    if args.run_id is not None or args.run_attempt is not None:
        fail("--run-id/--run-attempt are pair-mode overrides; the single-version "
             "identity comes from the event environment")
    if args.app is None or args.arch is None or args.out is None:
        fail("--single-version requires --app, --arch, and --out")
    environ = dict(os.environ)
    assert_secret_free(environ)
    manifest = stage_single(
        args.single_version, args.app, args.arch, args.out, environ,
        _event_marker(environ, "GITHUB_RUN_ID"),
        _event_marker(environ, "GITHUB_RUN_ATTEMPT"),
    )
    print(f"source manifest {args.out / contract.SINGLE_MANIFEST_NAME}")
    print(f"{manifest['arch']} {manifest['version']} @ {manifest['sha']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.single_version is not None:
            return run_single(args)
        if args.out is not None or args.app is not None:
            fail("--out and --app are only valid with --single-version")
        if args.verify_source is not None:
            data = contract.load_source(args.verify_source)
            print_verify(data)
            return 0
        if args.plan:
            print_plan(args)
            return 0

        if args.output is None:
            fail("--output is required unless --plan/--verify-source is used")
        if args.output.exists() or args.output.is_symlink():
            fail(f"--output must not exist yet: {args.output}")

        assert_secret_free(dict(os.environ))
        inputs = resolve_bin_inputs(args)
        run_id = _run_marker(args.run_id, "GITHUB_RUN_ID", "--run-id")
        run_attempt = _run_marker(args.run_attempt, "GITHUB_RUN_ATTEMPT", "--run-attempt")

        work: Path | None = None
        cleanup_work = False
        try:
            if args.pair is not None:
                pair = load_pair(Path(args.pair).resolve())
            else:
                work = Path(args.work).resolve() if args.work else Path(
                    tempfile.mkdtemp(prefix="alloto-signing-build-"))
                cleanup_work = args.work is None
                pair = load_pair(run_build_pair(args, work))
            match_requested(pair, args)
            manifest = assemble(pair, inputs, args.output, run_id, run_attempt,
                                args.arch)
        except BaseException:
            if args.output.exists() and not args.output.is_symlink():
                shutil.rmtree(args.output, ignore_errors=True)
            raise
        finally:
            if cleanup_work and work is not None:
                shutil.rmtree(work, ignore_errors=True)

        print(f"source manifest {args.output / 'manifest.json'}")
        print(f"old {manifest['old']['version']} @ {manifest['old']['commit']}")
        print(f"new {manifest['new']['version']} @ {manifest['new']['commit']}")
        return 0
    except contract.PendingHandoff as exc:
        print(f"PENDING: {exc}", file=sys.stderr)
        return 3
    except contract.GuardError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
