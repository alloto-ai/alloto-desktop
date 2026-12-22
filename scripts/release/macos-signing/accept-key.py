#!/usr/bin/env python3
"""Bounded post-seal acceptance for the signed macOS Keychain probe pair.

This is the acceptance half of the dormant Developer ID Keychain fixture. It
consumes only the ``sealed-manifest.json`` and the signing scratch path handed
off by the same successful ``seal.py --execute`` in this job, then, on a
positive GitHub-hosted macOS runner bound to the same
repository/ref/run/attempt/architecture:

1. proves the handoff: the manifest bytes match the caller-supplied SHA-256
   captured after seal exited, the caller-supplied signing scratch is the seal
   ``--scratch`` path (canonical, strictly inside the standard hosted
   ``RUNNER_TEMP``, outside the workspace) and has stayed absent, and none of
   the five ``APPLE_*`` signing secrets is present;
2. re-hashes the two distinct sealed probes and both mandatory
   ``ai.alloto.desktop`` ``Alloto.app`` bundles from this sealed pair, matching
   every executable against the sealed manifest digest and requiring each
   bundle to declare the hashed executable as its main executable;
3. verifies every probe and app with native ``codesign --verify --strict
   -R='<requirement>'`` using the Apple anchor, the two Developer ID
   certificate fields and the leaf OU team, and requires the exact
   ``ai.alloto.desktop.keychain-test``/``ai.alloto.desktop`` identifiers plus
   one non-empty team shared by all four. For each bundle, codesign must also
   report the exact main executable path that was hashed;
4. creates exactly one run-owned ``alloto-keychain-probe-<id>-<attempt>``
   directory under ``umask 077`` with an exclusive ``0700`` mkdir, makes its
   keychain only with ``security create-keychain``/``unlock-keychain``, and
   never changes the default keychain or the search list;
5. runs the old probe, then the new probe, with the same synthetic random bytes
   on standard input, and requires exactly ``written`` then ``consumed`` with
   identical directory/file identity;
6. removes only that verified owned directory (no keychain-delete recipe),
   re-checks that the signing scratch stayed absent and that the default/search
   list still equals the baseline, and reports success only afterward. Any
   final preferences drift is a teardown failure, even if setup already saw it.

Trusted same-job workflow handoff (the exact required arguments)::

    SEALED="$RUNNER_TEMP/alloto-sealed"
    SEAL_SCRATCH="$RUNNER_TEMP/alloto-signing-secrets"
    python3 -B scripts/release/macos-signing/seal.py --execute \\
        --source "$SOURCE" --out "$SEALED" --scratch "$SEAL_SCRATCH"
    SEALED_SHA256="$(shasum -a 256 "$SEALED/sealed-manifest.json" | awk '{print $1}')"
    python3 -B scripts/release/macos-signing/accept-key.py \\
        --sealed "$SEALED/sealed-manifest.json" \\
        --sealed-sha256 "$SEALED_SHA256" \\
        --signing-scratch "$SEAL_SCRATCH"

``--sealed-sha256`` must be computed from the manifest file only after seal
exited 0, and ``--signing-scratch`` must be the identical ``--scratch`` argument
given to seal in this job. Never derive either from the manifest body, never
accept an arbitrary absent path as proof of cleanup, and never trust a manifest
that merely parses.

Stdout is one fixed JSON receipt. Raw identity/tool output never reaches it.
Exit status: 0 passed, 1 failed, 2 refused/invalid invocation, 3 pending (the
hosted runner or a native/signed proof needed for acceptance is unavailable).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import plistlib
import pwd
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path

SCHEMA = 1
KIND = "alloto-macos-keychain-key-accept"

# Pinned to the published ``signing_contract.py`` and sealed-manifest schema
# emitted by seal.py; kept local because this slice neither imports nor
# modifies the separate build/seal and probe slices.
SECURITY = "/usr/bin/security"
CODESIGN = "/usr/bin/codesign"
REPOSITORY = "alloto-ai/alloto-desktop"
PROBE_IDENTIFIER = "ai.alloto.desktop.keychain-test"
APP_IDENTIFIER = "ai.alloto.desktop"
SEALED_SCHEMA = "alloto-macos-signing-sealed/v1"
SEALED_KIND = "alloto-macos-signing-sealed"
PROBE_NAMES = ("probe-old", "probe-new")
SECRET_ENV = (
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_API_KEY_P8",
    "APPLE_API_KEY_ID",
    "APPLE_API_ISSUER",
)
HOSTED_ENVIRONMENT = "github-hosted"
HOSTED_OS = "macOS"
HOSTED_REF = "refs/heads/main"
HOSTED_RUNNER_HOME = Path("/Users/runner")
HOSTED_RUNNER_TEMP = HOSTED_RUNNER_HOME / "work" / "_temp"
RUNNER_ARCHES = {"ARM64": "arm64", "X64": "x86_64"}
TART_MARKER = "TART_CI"
APP_EXECUTABLE_REL = Path("Contents") / "MacOS" / "alloto-desktop"
# The canonical Developer ID Application requirement: Apple's system anchor,
# the Developer ID intermediate marker on certificate 1, the Developer ID leaf
# marker, and the leaf organizational unit (the Team ID).
DEVELOPER_ID_REQUIREMENT = (
    "anchor apple generic and "
    "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
    "certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
)
TEAM_RE = re.compile(r"[A-Z0-9]{10}")

PROBE_DIRECTORY_PREFIX = "alloto-keychain-probe-"
PROBE_FILE_NAME = "probe.keychain-db"
# Disposable, documented password for a throwaway test-only keychain file.
PROBE_PASSWORD = "alloto-probe-test-only-keychain"
PROBE_BYTES = 32
PROBE_RESULTS = {
    "written",
    "consumed",
    "refused",
    "invalid",
    "failed",
    "denied",
    "missing",
    "mismatch",
    "cleanup",
    "inconclusive",
}
PROBE_MAX_STDOUT = 1024
MAX_MANIFEST_BYTES = 1 << 20
MAX_PLIST_BYTES = 1 << 20
MAX_PROBE_BYTES = 64 << 20
MAX_APP_EXECUTABLE_BYTES = 256 << 20
TIMEOUT_SECONDS = 180

RUN_MARKER_RE = re.compile(r"[1-9]\d{0,19}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
IDENTIFIER_LINE = re.compile(r"^Identifier=(?P<value>.+)$", re.MULTILINE)
TEAM_LINE = re.compile(r"^TeamIdentifier=(?P<value>.+)$", re.MULTILINE)
EXECUTABLE_LINE = re.compile(r"^Executable=(.*)$", re.MULTILINE)

USAGE = (
    "usage: accept-key.py --sealed /absolute/sealed-manifest.json "
    "--sealed-sha256 <64 lowercase hex> --signing-scratch /absolute/seal-scratch"
)


class Refused(Exception):
    """The invocation or the hosted-run proof is not acceptable."""

    def __init__(self, category: str):
        super().__init__(category)
        self.category = category


class AcceptanceError(Exception):
    """A check failed, or a required native/signed proof is unavailable."""

    def __init__(self, status: str, category: str):
        super().__init__(category)
        self.status = status
        self.category = category


def _fail(category: str) -> None:
    raise AcceptanceError("failed", category)


def _pending(category: str) -> None:
    raise AcceptanceError("pending", category)


def _passed(detail: str) -> dict:
    return {"status": "passed", "detail": detail}


def _failed_entry(exc: AcceptanceError) -> dict:
    return {"status": exc.status, "detail": exc.category}


def _tool_env(environ: dict) -> dict:
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
    for name in ("HOME", "USER", "LOGNAME", "TMPDIR"):
        value = environ.get(name)
        if value:
            env[name] = value
    return env


def _probe_env(environ: dict) -> dict:
    """The hosted markers the probe re-checks, and nothing else."""
    keys = (
        "GITHUB_ACTIONS",
        "RUNNER_ENVIRONMENT",
        "RUNNER_OS",
        "RUNNER_ARCH",
        "GITHUB_REPOSITORY",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_SHA",
        "GITHUB_REF",
        "RUNNER_TEMP",
        "GITHUB_WORKSPACE",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "SHELL",
    )
    env = {name: environ[name] for name in keys if environ.get(name)}
    env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    return env


def _native(argv: list, *, input_bytes: bytes | None = None, env: dict | None = None):
    """Run one fixed tool with captured output; never let it reach stdout."""
    try:
        completed = subprocess.run(
            argv,
            input=input_bytes,
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            env=env,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "timed_out"
    except (OSError, subprocess.SubprocessError):
        return None, "command_error"
    return completed, None


# --------------------------------------------------------------------------- #
# Private scratch creation
# --------------------------------------------------------------------------- #
@contextlib.contextmanager
def _private_umask():
    """Create every Apple scratch object under the seal's private umask."""
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


# --------------------------------------------------------------------------- #
# Positive hosted-run binding (mirrors seal's canonical runner contract)
# --------------------------------------------------------------------------- #
def require_canonical(path: Path, category: str) -> Path:
    try:
        if path.is_absolute() and path.resolve() == path:
            return path
    except (OSError, RuntimeError, ValueError):
        pass
    raise Refused(category)


def directory_within(directory: Path, root: Path) -> bool:
    # Path.resolve() does not normalize spelling on a case-insensitive volume.
    try:
        return any(root.samefile(parent) for parent in (directory, *directory.parents))
    except OSError:
        return False


def runner_temp_root(environ: dict) -> Path:
    if environ.get("RUNNER_TEMP") != str(HOSTED_RUNNER_TEMP):
        raise Refused("not_hosted")
    root = require_canonical(HOSTED_RUNNER_TEMP, "not_hosted")
    try:
        if not root.is_dir() or root.stat().st_uid != os.getuid():
            raise Refused("not_hosted")
    except OSError:
        raise Refused("not_hosted")
    return root


def workspace_root(environ: dict, temp: Path) -> Path:
    raw = environ.get("GITHUB_WORKSPACE") or ""
    if not raw:
        raise Refused("not_hosted")
    workspace = require_canonical(Path(raw), "not_hosted")
    try:
        if (raw != str(workspace) or not workspace.is_dir()
                or directory_within(workspace, temp)
                or directory_within(temp, workspace)):
            raise Refused("not_hosted")
    except OSError:
        raise Refused("not_hosted")
    return workspace


def require_runner_account() -> None:
    """Require seal's exact GitHub-hosted macOS runner account and home."""
    uid = os.getuid()
    try:
        account = pwd.getpwuid(uid)
    except KeyError:
        raise Refused("not_hosted")
    home = require_canonical(HOSTED_RUNNER_HOME, "not_hosted")
    try:
        allowed = (
            uid != 0
            and uid == os.geteuid()
            and account.pw_name == "runner"
            and account.pw_dir == str(home)
            and home.is_dir()
            and home.stat().st_uid == uid
        )
    except OSError:
        allowed = False
    if not allowed:
        raise Refused("not_hosted")


def hosted_platform(environ: dict) -> dict:
    """Prove a positive GitHub-hosted macOS runner bound to the exact run."""
    if TART_MARKER in environ:
        raise Refused("not_hosted")
    required = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": HOSTED_ENVIRONMENT,
        "RUNNER_OS": HOSTED_OS,
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": HOSTED_REF,
    }
    for name, expected in required.items():
        if environ.get(name) != expected:
            raise Refused("not_hosted")
    runner_arch = environ.get("RUNNER_ARCH")
    if runner_arch not in RUNNER_ARCHES:
        raise Refused("not_hosted")
    arch = RUNNER_ARCHES[runner_arch]
    if platform.system() != "Darwin" or platform.machine() != arch:
        raise Refused("not_hosted")
    run_id = (environ.get("GITHUB_RUN_ID") or "").strip()
    attempt = (environ.get("GITHUB_RUN_ATTEMPT") or "").strip()
    if RUN_MARKER_RE.fullmatch(run_id) is None:
        raise Refused("not_hosted")
    if RUN_MARKER_RE.fullmatch(attempt) is None:
        raise Refused("not_hosted")
    sha = (environ.get("GITHUB_SHA") or "").strip().lower()
    if COMMIT_RE.fullmatch(sha) is None:
        raise Refused("not_hosted")
    temp = runner_temp_root(environ)
    workspace = workspace_root(environ, temp)
    require_runner_account()
    return {
        "temp": temp,
        "workspace": workspace,
        "run_id": run_id,
        "attempt": attempt,
        "arch": arch,
        "runner_arch": runner_arch,
        "sha": sha,
    }


def guarded_path(raw, hosted: dict, category: str) -> Path:
    """Resolve one input strictly below RUNNER_TEMP and outside the workspace."""
    path = require_canonical(Path(raw), category)
    temp = hosted["temp"]
    try:
        if temp not in path.parents:
            raise Refused(category)
        if not path.parent.is_dir() or path.parent.stat().st_uid != os.getuid():
            raise Refused(category)
    except OSError:
        raise Refused(category)
    workspace = hosted["workspace"]
    if directory_within(path, workspace) or directory_within(workspace, path):
        raise Refused(category)
    return path


# --------------------------------------------------------------------------- #
# Sealed manifest and probe files
# --------------------------------------------------------------------------- #
def _read_regular(path: Path, category: str, *, max_bytes: int, single_link: bool,
                  executable: bool) -> tuple[bytes, os.stat_result]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        _fail(category)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            _fail(category)
        if single_link and info.st_nlink != 1:
            _fail(category)
        if executable and not (info.st_mode & 0o111):
            _fail(category)
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                _fail(category)
            chunks.append(chunk)
        return b"".join(chunks), info
    finally:
        os.close(descriptor)


def _regular_info(path: Path, category: str, *, single_link: bool) -> os.stat_result:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        _fail(category)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            _fail(category)
        if single_link and info.st_nlink != 1:
            _fail(category)
        return info
    finally:
        os.close(descriptor)


def load_manifest(path: Path, hosted: dict, expected_digest: str) -> dict:
    raw, _ = _read_regular(
        path, "sealed_manifest_invalid", max_bytes=MAX_MANIFEST_BYTES,
        single_link=False, executable=False,
    )
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        _fail("sealed_manifest_digest_mismatch")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        _fail("sealed_manifest_invalid")
    if not isinstance(data, dict):
        _fail("sealed_manifest_invalid")
    if data.get("schema") != SEALED_SCHEMA or data.get("kind") != SEALED_KIND:
        _fail("sealed_manifest_invalid")
    if data.get("identity_masked") is not True:
        _fail("sealed_manifest_invalid")
    if data.get("apps_notarized_and_stapled") is not True:
        _fail("sealed_manifest_invalid")
    run = data.get("run")
    if not isinstance(run, dict):
        _fail("sealed_manifest_invalid")
    repository = run.get("repository")
    run_id = run.get("id")
    attempt = run.get("attempt")
    arch = run.get("arch")
    if (
        repository != REPOSITORY
        or not isinstance(run_id, str)
        or RUN_MARKER_RE.fullmatch(run_id) is None
        or not isinstance(attempt, str)
        or RUN_MARKER_RE.fullmatch(attempt) is None
        or arch not in RUNNER_ARCHES.values()
    ):
        _fail("sealed_manifest_invalid")
    provenance = data.get("provenance")
    if not isinstance(provenance, dict):
        _fail("sealed_manifest_invalid")
    if (
        run_id != hosted["run_id"]
        or attempt != hosted["attempt"]
        or arch != hosted["arch"]
        or provenance.get("runner_environment") != HOSTED_ENVIRONMENT
        or provenance.get("runner_arch") != hosted["runner_arch"]
        or provenance.get("native_arch") != hosted["arch"]
        or provenance.get("github_ref") != HOSTED_REF
        or provenance.get("github_sha") != hosted["sha"]
    ):
        _fail("run_mismatch")
    probes = data.get("probes")
    if not isinstance(probes, dict) or set(probes) != set(PROBE_NAMES):
        _fail("sealed_manifest_invalid")
    for name in PROBE_NAMES:
        record = probes.get(name)
        if not isinstance(record, dict):
            _fail("sealed_manifest_invalid")
        if record.get("identifier") != PROBE_IDENTIFIER:
            _fail("sealed_manifest_invalid")
        digest = record.get("sha256")
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            _fail("sealed_manifest_invalid")
        size = record.get("bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            _fail("sealed_manifest_invalid")
    if probes["probe-old"]["sha256"] == probes["probe-new"]["sha256"]:
        _fail("sealed_probes_not_distinct")
    for side in ("old", "new"):
        record = data.get(side)
        if not isinstance(record, dict):
            _fail("sealed_manifest_invalid")
        commit = record.get("commit")
        version = record.get("version")
        if not isinstance(commit, str) or COMMIT_RE.fullmatch(commit) is None:
            _fail("sealed_manifest_invalid")
        if not isinstance(version, str) or VERSION_RE.fullmatch(version) is None:
            _fail("sealed_manifest_invalid")
        app_digest = record.get("app_executable_sha256")
        if not isinstance(app_digest, str) or SHA256_RE.fullmatch(app_digest) is None:
            _fail("sealed_manifest_invalid")
    if data["old"]["commit"] == data["new"]["commit"]:
        _fail("sealed_manifest_invalid")
    if data["new"]["commit"] != hosted["sha"]:
        _fail("run_mismatch")
    return data


def verify_probe_files(out: Path, probes: dict) -> dict:
    """Re-hash the two distinct sealed probes and return their real paths."""
    paths = {}
    digests = {}
    for name in PROBE_NAMES:
        path = out / "bin" / name
        payload, info = _read_regular(
            path, "sealed_probe_unavailable", max_bytes=MAX_PROBE_BYTES,
            single_link=True, executable=True,
        )
        if info.st_mode & 0o022:
            _fail("sealed_probe_unavailable")
        record = probes[name]
        if len(payload) != record["bytes"]:
            _fail("sealed_probe_hash_mismatch")
        digest = hashlib.sha256(payload).hexdigest()
        if digest != record["sha256"]:
            _fail("sealed_probe_hash_mismatch")
        paths[name] = path
        digests[name] = digest
    if len(set(digests.values())) != len(PROBE_NAMES):
        _fail("sealed_probes_not_distinct")
    return paths


# --------------------------------------------------------------------------- #
# Signature and identity
# --------------------------------------------------------------------------- #
def developer_id_requirement(team: str) -> str:
    """The exact Developer ID Application requirement with this leaf OU."""
    return f'{DEVELOPER_ID_REQUIREMENT} and certificate leaf[subject.OU] = "{team}"'


def verify_signature(path: Path, team: str, env: dict) -> None:
    """Verify Apple's anchor, Developer ID class and the shared team natively."""
    completed, error = _native(
        [
            CODESIGN,
            "--verify",
            "--strict",
            f"-R={developer_id_requirement(team)}",
            str(path),
        ],
        env=env,
    )
    if error is not None:
        _pending("native_proof_unavailable")
    if completed.returncode != 0:
        _fail("signature_rejected")


def read_identity(
    path: Path, env: dict, *, expected_executable: Path | None = None,
) -> tuple[str, str]:
    """Read the identity and, for a bundle, bind codesign to the hashed path."""
    completed, error = _native(
        [CODESIGN, "-d", "--verbose=4", str(path)], env=env
    )
    if error is not None:
        _pending("native_proof_unavailable")
    if completed.returncode != 0:
        _fail("identity_unreadable")
    text = ((completed.stdout or b"") + (completed.stderr or b"")).decode(
        "utf-8", "replace"
    )
    if (expected_executable is not None
            and EXECUTABLE_LINE.findall(text) != [str(expected_executable)]):
        _fail("sealed_app_executable_mismatch")
    identifier = IDENTIFIER_LINE.search(text)
    team = TEAM_LINE.search(text)
    if identifier is None or team is None:
        _fail("identity_unreadable")
    team_value = team.group("value").strip()
    if not team_value or team_value == "not set":
        _fail("team_missing")
    if TEAM_RE.fullmatch(team_value) is None:
        _fail("identity_unreadable")
    return identifier.group("value").strip(), team_value


def verify_sealed_apps(out: Path, manifest: dict) -> dict:
    """Require both official sealed apps and match each executable digest."""
    apps = {}
    for side in ("old", "new"):
        record = manifest[side]
        app = out / side / "Alloto.app"
        executable = app / APP_EXECUTABLE_REL
        plist = app / "Contents" / "Info.plist"
        try:
            if (not app.is_dir() or plist.resolve(strict=True) != plist
                    or executable.resolve(strict=True) != executable
                    or not plist.is_file() or not executable.is_file()):
                _fail("sealed_app_unavailable")
        except (OSError, RuntimeError):
            _fail("sealed_app_unavailable")
        raw, _ = _read_regular(
            plist, "sealed_app_metadata_invalid", max_bytes=MAX_PLIST_BYTES,
            single_link=False, executable=False,
        )
        try:
            metadata = plistlib.loads(raw)
        except Exception:
            _fail("sealed_app_metadata_invalid")
        if (not isinstance(metadata, dict)
                or metadata.get("CFBundleExecutable") != executable.name
                or metadata.get("CFBundleIdentifier") != APP_IDENTIFIER
                or metadata.get("CFBundlePackageType") != "APPL"):
            _fail("sealed_app_metadata_invalid")
        payload, info = _read_regular(
            executable, "sealed_app_unavailable",
            max_bytes=MAX_APP_EXECUTABLE_BYTES, single_link=False, executable=True,
        )
        if info.st_mode & 0o022:
            _fail("sealed_app_unavailable")
        if hashlib.sha256(payload).hexdigest() != record["app_executable_sha256"]:
            _fail("sealed_app_hash_mismatch")
        apps[side] = (app, executable)
    return apps


# --------------------------------------------------------------------------- #
# Explicit scratch keychain lifecycle
# --------------------------------------------------------------------------- #
class OwnedScratch:
    """A directory this process exclusively created and identity-verified."""

    def __init__(self, path: Path, descriptor: int, info: os.stat_result):
        self.path = path
        self.descriptor = descriptor
        self.dev = info.st_dev
        self.ino = info.st_ino

    def _matches(self, info: os.stat_result) -> bool:
        return (
            stat.S_ISDIR(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.geteuid()
            and (info.st_dev, info.st_ino) == (self.dev, self.ino)
        )

    @classmethod
    def create(cls, path: Path) -> "OwnedScratch":
        try:
            path.mkdir(mode=0o700, exist_ok=False)
        except FileExistsError:
            _fail("keychain_scratch_exists")
        except OSError:
            _pending("keychain_scratch_unavailable")
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            _pending("keychain_scratch_unavailable")
        try:
            info = os.fstat(descriptor)
            scratch = cls(path, descriptor, info)
            if scratch._matches(info) and scratch._matches(os.lstat(path)):
                return scratch
        except OSError:
            pass
        os.close(descriptor)
        _pending("keychain_scratch_unavailable")

    def _require_owned(self) -> None:
        if not self._matches(os.lstat(self.path)):
            _fail("scratch_replaced")

    def remove(self) -> None:
        try:
            self._require_owned()
            # Never traverse a replacement by name or recurse into a subdirectory.
            for name in os.listdir(self.descriptor):
                self._require_owned()
                os.unlink(name, dir_fd=self.descriptor)
            # rmdir is path-based; the hosted runner must control the namespace.
            self._require_owned()
            os.rmdir(self.path)
        except OSError:
            _fail("scratch_cleanup_failed")
        finally:
            os.close(self.descriptor)
        if os.path.lexists(self.path):
            _fail("scratch_cleanup_failed")


def keychain_state(env: dict) -> dict:
    completed, error = _native([SECURITY, "default-keychain"], env=env)
    if error is not None or completed.returncode != 0:
        _pending("keychain_state_unavailable")
    default = (completed.stdout or b"").decode("utf-8", "replace").strip()
    completed, error = _native(
        [SECURITY, "list-keychains", "-d", "user"], env=env
    )
    if error is not None or completed.returncode != 0:
        _pending("keychain_state_unavailable")
    search = [
        line.strip()
        for line in (completed.stdout or b"").decode("utf-8", "replace").splitlines()
        if line.strip()
    ]
    if not default or not search:
        _pending("keychain_state_unavailable")
    return {"default": default, "search": search}


def create_scratch_keychain(path: Path, env: dict) -> None:
    for argv in (
        [SECURITY, "create-keychain", "-p", PROBE_PASSWORD, str(path)],
        [SECURITY, "unlock-keychain", "-p", PROBE_PASSWORD, str(path)],
    ):
        completed, error = _native(argv, env=env)
        if error is not None or completed.returncode != 0:
            _pending("keychain_scratch_unavailable")
    try:
        info = _regular_info(
            path, "keychain_scratch_unavailable", single_link=True
        )
    except AcceptanceError:
        _pending("keychain_scratch_unavailable")
    if info.st_mode & 0o077:
        _pending("keychain_scratch_unavailable")


# --------------------------------------------------------------------------- #
# Probe execution
# --------------------------------------------------------------------------- #
def _parse_probe(name: str, stdout: bytes) -> dict:
    payload = stdout or b""
    if len(payload) > PROBE_MAX_STDOUT:
        _fail("probe_output_invalid")
    try:
        text = payload.decode("utf-8")
    except UnicodeError:
        _fail("probe_output_invalid")
    lines = text.splitlines()
    if len(lines) != 1:
        _fail("probe_output_invalid")
    try:
        document = json.loads(lines[0])
    except json.JSONDecodeError:
        _fail("probe_output_invalid")
    if not isinstance(document, dict) or document.get("probe") != name:
        _fail("probe_output_invalid")
    result = document.get("result")
    if not isinstance(result, str) or result not in PROBE_RESULTS:
        _fail("probe_output_invalid")
    return document


def _identity(document: dict) -> tuple:
    values = []
    for key in ("dir_dev", "dir_ino", "file_dev", "file_ino"):
        value = document.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            _fail("probe_output_invalid")
        values.append(value)
    return tuple(values)


def run_probe(checks: dict, key: str, executable: Path, keychain: Path,
              env: dict, payload: bytes, expected: str) -> dict:
    completed, error = _native(
        [str(executable), "--scratch-keychain", str(keychain)],
        input_bytes=payload,
        env=env,
    )
    if error is not None:
        checks[key] = {"status": "pending", "detail": "probe_unavailable"}
        raise AcceptanceError("pending", "probe_unavailable")
    try:
        document = _parse_probe(key, completed.stdout)
    except AcceptanceError as exc:
        checks[key] = _failed_entry(exc)
        raise
    result = document["result"]
    success = completed.returncode == 0 and result == expected
    checks[key] = {
        "status": "passed" if success else "failed",
        "result": result,
    }
    if not success:
        raise AcceptanceError("failed", "probe_result")
    return document


# --------------------------------------------------------------------------- #
# Acceptance
# --------------------------------------------------------------------------- #
def accept(sealed: Path, sealed_sha256: str, signing_scratch: Path,
           environ: dict) -> dict:
    hosted = hosted_platform(environ)
    if any(name in environ for name in SECRET_ENV):
        raise Refused("signing_secrets_present")
    sealed = guarded_path(sealed, hosted, "invalid_sealed_path")
    signing_scratch = guarded_path(
        signing_scratch, hosted, "invalid_scratch_path"
    )
    if sealed.name != "sealed-manifest.json":
        raise Refused("invalid_sealed_path")

    checks: dict = {}
    status, error = "passed", None
    run = None
    scratch = None
    baseline = None
    tool_env = _tool_env(environ)
    try:
        try:
            manifest = load_manifest(sealed, hosted, sealed_sha256)
        except AcceptanceError as exc:
            checks["manifest"] = _failed_entry(exc)
            raise
        run = {
            "id": manifest["run"]["id"],
            "attempt": manifest["run"]["attempt"],
            "arch": manifest["run"]["arch"],
        }
        checks["manifest"] = _passed("sealed_manifest_valid")

        if os.path.lexists(signing_scratch):
            exc = AcceptanceError("failed", "signing_scratch_survives")
            checks["signing_scratch"] = _failed_entry(exc)
            raise exc
        checks["signing_scratch"] = _passed("signing_scratch_absent")

        out = sealed.parent
        try:
            probes = verify_probe_files(out, manifest["probes"])
        except AcceptanceError as exc:
            checks["probes"] = _failed_entry(exc)
            raise
        checks["probes"] = _passed("sealed_probe_hashes_match")

        try:
            apps = verify_sealed_apps(out, manifest)
        except AcceptanceError as exc:
            checks["apps"] = _failed_entry(exc)
            raise
        checks["apps"] = _passed("sealed_apps_match")

        try:
            teams = []
            for name in PROBE_NAMES:
                identifier, team = read_identity(probes[name], tool_env)
                if identifier != PROBE_IDENTIFIER:
                    _fail("identifier_mismatch")
                teams.append(team)
            for app, executable in apps.values():
                identifier, team = read_identity(
                    app, tool_env, expected_executable=executable,
                )
                if identifier != APP_IDENTIFIER:
                    _fail("identifier_mismatch")
                teams.append(team)
            if len(set(teams)) != 1:
                _fail("team_mismatch")
            team = teams[0]
        except AcceptanceError as exc:
            checks["identity"] = _failed_entry(exc)
            raise
        checks["identity"] = _passed("developer_id_team_matches")

        try:
            for path in [*probes.values(), *(app for app, _ in apps.values())]:
                verify_signature(path, team, tool_env)
        except AcceptanceError as exc:
            checks["signatures"] = _failed_entry(exc)
            raise
        checks["signatures"] = _passed("developer_id_requirement_verified")

        work = hosted["temp"] / (
            f"{PROBE_DIRECTORY_PREFIX}{hosted['run_id']}-{hosted['attempt']}"
        )
        try:
            if os.path.lexists(work):
                _fail("keychain_scratch_exists")
            baseline = keychain_state(tool_env)
            with _private_umask():
                scratch = OwnedScratch.create(work)
                keychain = work / PROBE_FILE_NAME
                create_scratch_keychain(keychain, tool_env)
            if keychain_state(tool_env) != baseline:
                _pending("keychain_state_changed")
        except AcceptanceError as exc:
            checks["keychain_scratch"] = _failed_entry(exc)
            raise

        synthetic = secrets.token_bytes(PROBE_BYTES)
        probe_env = _probe_env(environ)
        old = run_probe(
            checks, "old", probes["probe-old"], keychain, probe_env, synthetic,
            "written",
        )
        new = run_probe(
            checks, "new", probes["probe-new"], keychain, probe_env, synthetic,
            "consumed",
        )
        try:
            old_identity = _identity(old)
            new_identity = _identity(new)
            if old_identity[:2] != (scratch.dev, scratch.ino):
                _fail("installed_identity_mismatch")
            if old_identity != new_identity:
                _fail("installed_identity_mismatch")
        except AcceptanceError as exc:
            checks["installed_identity"] = _failed_entry(exc)
            raise
        checks["installed_identity"] = _passed("installed_identity_matches")
    except AcceptanceError as exc:
        status, error = exc.status, exc.category
    finally:
        if scratch is not None:
            try:
                scratch.remove()
            except AcceptanceError as exc:
                checks["teardown"] = _failed_entry(exc)
                if status != "failed":
                    status, error = exc.status, exc.category
            else:
                if os.path.lexists(signing_scratch):
                    checks["teardown"] = {
                        "status": "failed",
                        "detail": "signing_scratch_survives",
                    }
                    if status != "failed":
                        status, error = "failed", "signing_scratch_survives"
                elif baseline is None:
                    checks["teardown"] = _passed("owned_scratch_removed")
                else:
                    try:
                        current = keychain_state(_tool_env(environ))
                    except AcceptanceError as exc:
                        checks["teardown"] = _failed_entry(exc)
                        if status != "failed":
                            status, error = exc.status, exc.category
                    else:
                        if current != baseline:
                            checks["teardown"] = {
                                "status": "failed",
                                "detail": "keychain_state_changed",
                            }
                            if status != "failed":
                                status, error = "failed", "keychain_state_changed"
                        else:
                            checks["teardown"] = _passed(
                                "owned_scratch_removed"
                            )

    receipt = {
        "schema": SCHEMA,
        "kind": KIND,
        "status": status,
        "checks": checks,
    }
    if run is not None:
        receipt["run"] = run
    if error is not None:
        receipt["error"] = error
    return receipt


def _error(category: str) -> dict:
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "status": "failed",
        "error": category,
    }


def _parse(argv: list):
    if argv in (["-h"], ["--help"]):
        return None
    flags = ("--sealed", "--sealed-sha256", "--signing-scratch")
    values = {}
    index = 0
    while index < len(argv):
        flag = argv[index]
        if flag not in flags or flag in values:
            return "invalid_arguments"
        if index + 1 >= len(argv):
            return "invalid_arguments"
        value = argv[index + 1]
        if not value or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            return "invalid_arguments"
        values[flag] = value
        index += 2
    if set(values) != set(flags):
        return "invalid_arguments"
    if SHA256_RE.fullmatch(values["--sealed-sha256"]) is None:
        return "invalid_arguments"
    return (
        values["--sealed"],
        values["--sealed-sha256"],
        values["--signing-scratch"],
    )


def _emit(payload: dict) -> None:
    print(json.dumps(payload, sort_keys=True))


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    parsed = _parse(args)
    if parsed is None:
        print(USAGE)
        return 0
    if isinstance(parsed, str):
        _emit(_error(parsed))
        return 2
    sealed, sealed_sha256, signing_scratch = parsed
    try:
        receipt = accept(
            Path(sealed), sealed_sha256, Path(signing_scratch), dict(os.environ)
        )
    except Refused as exc:
        _emit(_error(exc.category))
        return 2
    except AcceptanceError as exc:
        _emit(_error(exc.category))
        return 1 if exc.status == "failed" else 3
    except Exception:
        _emit(_error("internal_error"))
        return 1
    _emit(receipt)
    return {"passed": 0, "failed": 1, "pending": 3}[receipt["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
