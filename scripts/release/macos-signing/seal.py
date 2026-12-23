#!/usr/bin/env python3
"""Seal half of the dormant macOS Developer ID signing slice.

Consumes the source-artifact contract written by ``prepare-source.py`` and, in
``--execute`` mode only, uses shipped Apple tools to:

0. prove a positive GitHub-hosted macOS ARM64/X64 runner bound to the exact
   repository/ref/run/attempt/SHA, confine source/out/scratch under the standard
   hosted ``RUNNER_TEMP``, and require regular, native, unsigned or linker-ad-hoc
   Mach-O inputs *before* reading any secret;
1. create a private, explicit signing keychain in hosted scratch (never the
   default keychain and never the login/search list permanently), keep it visible
   for codesign, and grant only the standard ``apple-tool:,apple:,codesign:``
   partition list;
2. resolve exactly one valid ``Developer ID Application`` identity from the
   temporary keychain and GitHub-mask the raw subject/subject parts/name/full
   identity/Team ID *before* anything sensitive is emitted;
3. sign both regular ``Alloto.app`` versions with hardened runtime + timestamp,
   notarize and staple them;
4. repack the actual signed apps into DMGs and ``.app.tar.gz`` payloads, then
   sign, notarize, and staple both DMGs;
5. sign the two dedicated probe binaries only under
   ``ai.alloto.desktop.keychain-test`` (never ``ai.alloto.desktop``);
6. delete the keychain and secret files on success *or* failure, verifying the
   prior default/search list is untouched, before any built binary could run.

The tool never compiles, installs dependencies, mounts, installs, launches,
uploads, releases, or publishes, and never changes Gatekeeper (``spctl``) or
TCC. It writes only into a new ``--out`` and a new private ``--scratch``.

Inputs are exactly ``APPLE_CERTIFICATE`` (base64 p12), ``APPLE_CERTIFICATE_PASSWORD``,
``APPLE_API_KEY_P8``, ``APPLE_API_KEY_ID``, ``APPLE_API_ISSUER``. All tool
output is captured and sanitized; raw tool spew and secrets never reach public
logs. ``--plan`` and ``--verify-source`` are inert and touch no secret, keychain,
or Apple tool.

Opt-in single-version mode (tag or main rehearsal)::

    seal.py --single-version VERSION --source DIR --out OUT --scratch TMP --execute

``DIR`` holds exactly ``arm64/`` and ``x86_64/``, each with an unsigned
``Alloto.app`` and its ``source-manifest.json`` (the
``alloto-macos-signing-source-single/v1`` contract). Before any secret is read,
the sealer verifies both records, the repository, the tag-or-main ref/SHA, both
producer runs against this exact ``GITHUB_RUN_ID`` (an earlier attempt of this
run is allowed, a cross-run input is refused), the reviewed version/target,
every digest, and both thin Mach-O executables against their own recorded arch.
One positive hosted native sealer proves its own arch; it never executes a
built product and never assumes the runner's arch for the foreign target.
Identity, subject, name and Team ID are redacted purely in memory with the
existing scrubber; single-version mode emits no raw ``::add-mask::`` line and
prints no certificate value, and summaries and failure messages are scrubbed
too. It signs, notarizes, staples and verifies each target app and DMG into an
owned private sibling staging root, confirms cleanup, writes both
``sealed-manifest.json`` documents there, and only then publishes both targets
as one atomic rename to the previously absent ``--out``. The paired mode above
is unchanged.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import signing_contract as contract  # noqa: E402

SECURITY = "/usr/bin/security"
CODESIGN = "/usr/bin/codesign"
XCRUN = "/usr/bin/xcrun"
DITTO = "/usr/bin/ditto"
HDIUTIL = "/usr/bin/hdiutil"
TAR = "/usr/bin/tar"
OPENSSL = "/usr/bin/openssl"
ALLOWED_TOOLS = frozenset({SECURITY, CODESIGN, XCRUN, DITTO, HDIUTIL, TAR, OPENSSL})

DEVELOPER_ID_PREFIX = "Developer ID Application: "
IDENTITY_LINE = re.compile(r"Developer ID Application: (?P<name>.+?) \((?P<team>[A-Z0-9]{10})\)")
IDENTIFIER_LINE = re.compile(r"^Identifier=(?P<identifier>.+)$", re.MULTILINE)

# Positive hosted-runner markers. A local shell cannot opt in by setting one
# variable: all of these, the native machine, and the source run must agree.
HOSTED_ENVIRONMENT = "github-hosted"
HOSTED_OS = "macOS"
RUNNER_ARCHES = {"ARM64": "arm64", "X64": "x86_64"}
# A local Tart guest reuses the same CLI and must never be mistaken for a
# GitHub-hosted run, even if its environment mimics the hosted markers.
TART_MARKER = "TART_CI"
HOSTED_RUNNER_HOME = Path("/Users/runner")
HOSTED_RUNNER_TEMP = HOSTED_RUNNER_HOME / "work" / "_temp"
HOSTED_REF = "refs/heads/main"

# Minimal child environment. Nothing from APPLE_*, CARGO_*, GITHUB_* or the
# parent CI token set is inherited by a shipped Apple tool.
CHILD_ENV_KEYS = ("HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL",
                  "LC_CTYPE", "TZ", "SHELL")
CHILD_ENV_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

# The temporary keychain must be visible while signing, and its private keys
# must authorize codesign non-interactively. Never grant ``all`` or ``-A``.
PARTITION_LIST = "apple-tool:,apple:,codesign:"
LINKER_FLAGS = re.compile(r"^CodeDirectory .* flags=0x20002\(adhoc,linker-signed\)(?: |$)",
                          re.MULTILINE)
MACH_HEADER = struct.Struct("<8I")
MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
MACH_CPU_TYPES = {"arm64": 0x0100000C, "x86_64": 0x01000007}
SUBJECT_ESCAPE = r'\\([ ,+="<>#;\\])'
SUBJECT_FIELD = re.compile(rf"([A-Za-z0-9.]+)=((?:{SUBJECT_ESCAPE}|[^\\,+\x00-\x1f\x7f])+)([,+]|$)")


# --------------------------------------------------------------------------- #
# Sanitized logging and mask-first identity handling
# --------------------------------------------------------------------------- #
class Logger:
    """Redacts every registered secret/identity token before printing."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self._sensitive: list[str] = []

    def register(self, value: str | None) -> None:
        if not isinstance(value, str):
            return
        value = value.strip()
        if value and value not in self._sensitive:
            self._sensitive.append(value)

    def sanitize(self, text: str) -> str:
        for token in sorted(self._sensitive, key=len, reverse=True):
            text = text.replace(token, "<redacted>")
        return text

    def add_mask(self, value: str) -> None:
        """Emit a GitHub add-mask before the value can appear in any log."""
        self.register(value)
        escaped = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        self.stream.write(f"::add-mask::{escaped}\n")
        self.stream.flush()

    def info(self, message: str) -> None:
        self.stream.write(self.sanitize(message) + "\n")
        self.stream.flush()


@dataclass(frozen=True)
class DeveloperIdentity:
    full: str
    name: str
    team: str


def parse_identities(text: str) -> list[DeveloperIdentity]:
    found: dict[str, DeveloperIdentity] = {}
    for line in text.splitlines():
        match = IDENTITY_LINE.search(line)
        if match is None:
            continue
        full = f"{DEVELOPER_ID_PREFIX}{match.group('name')} ({match.group('team')})"
        found.setdefault(full, DeveloperIdentity(full=full, name=match.group("name"),
                                                 team=match.group("team")))
    return list(found.values())


def subject_components(subject: str) -> list[tuple[str, str, str]]:
    """Parse OpenSSL's requested RFC2253 format without splitting escaped names."""
    prefix = "subject="
    text = subject[len(prefix):].lstrip(" ") if subject.startswith(prefix) else ""
    fields = []
    offset = 0
    while match := SUBJECT_FIELD.match(text, offset):
        key, raw, _, separator = match.groups()
        fields.append((key, raw, re.sub(SUBJECT_ESCAPE, r"\1", raw)))
        offset = match.end()
        if offset == len(text) and not separator:
            return fields
    raise contract.GuardError("could not parse the Developer ID certificate subject")


def sensitive_tokens(identity: DeveloperIdentity, subject: str) -> list[str]:
    fields = subject_components(subject)
    return list(dict.fromkeys((subject, *(token for key, raw, value in fields
                                        for token in (f"{key}={raw}", raw, f"{key}={value}", value)),
                               identity.name, identity.full, identity.team)))


# --------------------------------------------------------------------------- #
# Command runner: shipped Apple tools only, explicit minimal environment
# --------------------------------------------------------------------------- #
def build_child_env(environ: dict) -> dict[str, str]:
    """Return the only environment a shipped Apple tool may see.

    Secrets (``APPLE_*``), cargo signing keys, GitHub tokens, and every other
    parent variable are intentionally absent. The path is fixed so an unexpected
    binary earlier on the caller's ``PATH`` cannot be selected.
    """
    child = {name: environ[name] for name in CHILD_ENV_KEYS if environ.get(name)}
    child["PATH"] = CHILD_ENV_PATH
    return child


class Runner:
    def __init__(self, logger: Logger, base_env: dict[str, str] | None = None):
        self.logger = logger
        self.base_env = dict(base_env or {})
        self.calls: list[list[str]] = []

    @staticmethod
    def _assert_allowed(argv: list[str]) -> None:
        if not argv or argv[0] not in ALLOWED_TOOLS:
            raise contract.GuardError(
                "refusing to invoke a tool outside the shipped Apple allowlist: "
                f"{argv[0] if argv else '<empty>'}"
            )

    def run(self, argv: list[str], *, input_bytes: bytes | None = None,
            env: dict[str, str] | None = None, check: bool = True,
            label: str | None = None) -> subprocess.CompletedProcess:
        argv = [str(item) for item in argv]
        self._assert_allowed(argv)
        self.calls.append(argv)
        child_env = dict(self.base_env)
        if env:
            child_env.update(env)
        result = subprocess.run(argv, input=input_bytes, env=child_env,
                                capture_output=True, check=False)
        if check and result.returncode != 0:
            # Never emit raw Apple output, even masked: it can name the
            # certificate, Team ID, or keychain. The label and exit code only.
            name = label or Path(argv[0]).name
            raise contract.GuardError(f"{name} failed (exit {result.returncode})")
        return result

    def capture_stdout(self, argv: list[str], **kwargs) -> str:
        return (self.run(argv, **kwargs).stdout or b"").decode("utf-8", "replace")


# --------------------------------------------------------------------------- #
# Positive hosted provenance and disposable scratch
# --------------------------------------------------------------------------- #
def require_canonical(path: Path, label: str) -> Path:
    try:
        if path.is_absolute() and path.resolve() == path:
            return path
    except (OSError, RuntimeError, ValueError):
        pass
    raise contract.GuardError(f"{label} must be an absolute canonical path with no symlinks")


def directory_within(directory: Path, root: Path) -> bool:
    # Path.resolve() does not normalize spelling on a case-insensitive volume.
    return any(root.samefile(parent) for parent in (directory, *directory.parents))


def runner_temp_root(environ: dict) -> Path:
    if environ.get("RUNNER_TEMP") != str(HOSTED_RUNNER_TEMP):
        raise contract.GuardError("RUNNER_TEMP must be the standard GitHub-hosted macOS temp directory")
    root = require_canonical(HOSTED_RUNNER_TEMP, "RUNNER_TEMP")
    if not root.is_dir() or root.stat().st_uid != os.getuid():
        raise contract.GuardError("RUNNER_TEMP must be a real directory owned by the runner")
    return root


def require_runner_account() -> None:
    import pwd

    uid = os.getuid()
    try:
        account = pwd.getpwuid(uid)
    except KeyError:
        raise contract.GuardError("could not establish the GitHub-hosted macOS runner account") from None
    home = require_canonical(HOSTED_RUNNER_HOME, "runner home")
    if (uid == 0 or uid != os.geteuid() or account.pw_name != "runner"
            or account.pw_dir != str(home) or not home.is_dir() or home.stat().st_uid != uid):
        raise contract.GuardError("this slice requires the GitHub-hosted macOS runner account")


def hosted_platform(environ: dict) -> dict[str, str]:
    """Prove a positive GitHub-hosted macOS runner and its native architecture."""
    if environ.get(TART_MARKER) == "1":
        raise contract.GuardError(
            f"refusing the Tart guest marker {TART_MARKER}=1; "
            "this slice runs only on a GitHub-hosted runner")
    required = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": HOSTED_ENVIRONMENT,
        "RUNNER_OS": HOSTED_OS,
        "GITHUB_REPOSITORY": contract.REPOSITORY,
    }
    for name, expected in required.items():
        if environ.get(name) != expected:
            raise contract.GuardError(
                f"trusted hosted marker {name} must be {expected!r}")
    runner_arch = environ.get("RUNNER_ARCH")
    if runner_arch not in RUNNER_ARCHES:
        raise contract.GuardError(
            f"RUNNER_ARCH must be one of {sorted(RUNNER_ARCHES)!r}")
    if platform.system() != "Darwin":
        raise contract.GuardError("this slice runs only on macOS")
    native = platform.machine()
    expected_arch = RUNNER_ARCHES[runner_arch]
    if native != expected_arch:
        raise contract.GuardError(
            f"the native machine {native!r} does not match RUNNER_ARCH {runner_arch!r}")
    return {"runner_arch": runner_arch, "arch": expected_arch}


def bind_source_run(environ: dict, source: dict, expected_arch: str) -> dict[str, str]:
    """Bind v1 source inputs to the trusted ref and this repository/run/attempt/SHA."""
    run = source["run"]
    if run["arch"] != expected_arch:
        raise contract.GuardError(
            "the source manifest architecture does not match the native runner")
    pairs = (("id", "GITHUB_RUN_ID"), ("attempt", "GITHUB_RUN_ATTEMPT"))
    for key, marker in pairs:
        value = environ.get(marker)
        if not value or value != run[key]:
            raise contract.GuardError(
                f"the source manifest is not from this exact run ({marker} mismatch)")
    if environ.get("GITHUB_REF") != HOSTED_REF:
        raise contract.GuardError(f"GITHUB_REF must be {HOSTED_REF!r}")
    sha = environ.get("GITHUB_SHA") or ""
    if contract.COMMIT_RE.fullmatch(sha) is None:
        raise contract.GuardError("GITHUB_SHA must be a full commit SHA")
    if source["new"]["commit"] != sha:
        raise contract.GuardError(
            "the new source commit is not the dispatched GITHUB_SHA")
    return {"github_sha": sha, "github_ref": HOSTED_REF}


def bind_single_version(environ: dict, source: dict, version: str) -> dict[str, str]:
    """Bind both single-version records to this dispatch, run, ref and SHA.

    The producer runs are earlier and independent: each record carries its own
    hosted native producer identity, validated by the contract. The sealer still
    binds the tag-or-main ref and SHA to this exact dispatch so a main rehearsal
    and a tag release can never be confused. Both producer runs must be from this
    exact ``GITHUB_RUN_ID``; an earlier attempt of the same run is allowed
    (the workflow proves that attempt succeeded through its job/artifact API),
    and a different run is rejected even when the ref and SHA match.
    """
    if source["version"] != version:
        raise contract.GuardError(
            "the requested --single-version does not match the source manifest")
    ref = environ.get("GITHUB_REF") or ""
    if ref != source["ref"]:
        raise contract.GuardError(
            "the source manifest ref is not this exact dispatch ref")
    sha = environ.get("GITHUB_SHA") or ""
    if contract.COMMIT_RE.fullmatch(sha) is None:
        raise contract.GuardError("GITHUB_SHA must be a full commit SHA")
    if source["sha"] != sha:
        raise contract.GuardError(
            "the source manifest commit is not the dispatched GITHUB_SHA")
    run_id = environ.get("GITHUB_RUN_ID") or ""
    run_attempt = environ.get("GITHUB_RUN_ATTEMPT") or ""
    if contract.RUN_MARKER_RE.fullmatch(run_id) is None:
        raise contract.GuardError("GITHUB_RUN_ID must be an exact numeric run identifier")
    if contract.RUN_MARKER_RE.fullmatch(run_attempt) is None:
        raise contract.GuardError(
            "GITHUB_RUN_ATTEMPT must be an exact numeric run attempt")
    for arch in contract.SINGLE_TARGETS:
        run = source["targets"][arch]["manifest"]["run"]
        if run["id"] != run_id:
            raise contract.GuardError(
                "a source manifest is not from this exact run; cross-run inputs are refused")
        if int(run["attempt"]) > int(run_attempt):
            raise contract.GuardError(
                "a source manifest attempt is newer than this run attempt")
    return {"github_sha": sha, "github_ref": ref,
            "github_run_id": run_id, "github_run_attempt": run_attempt}


def guard_hosted_path(path: Path, environ: dict, label: str, *,
                      must_exist: bool, must_not_exist: bool) -> Path:
    """Require one unlinked path strictly inside the disposable temp topology."""
    root = runner_temp_root(environ)
    raw_workspace = environ.get("GITHUB_WORKSPACE") or ""
    workspace = require_canonical(Path(raw_workspace), "GITHUB_WORKSPACE")
    if (raw_workspace != str(workspace) or not workspace.is_dir()
            or directory_within(workspace, root) or directory_within(root, workspace)):
        raise contract.GuardError("GITHUB_WORKSPACE must be a canonical directory disjoint from RUNNER_TEMP")
    path = require_canonical(path, label)
    if root not in path.parents:
        raise contract.GuardError(f"{label} must be a strict descendant of RUNNER_TEMP")
    if must_exist and not path.is_dir():
        raise contract.GuardError(f"{label} must be an existing real directory")
    if must_not_exist and path.exists():
        raise contract.GuardError(f"{label} must not exist yet")
    if not path.parent.is_dir() or path.parent.stat().st_uid != os.getuid():
        raise contract.GuardError(f"{label} parent must be a real directory owned by the runner")
    return path


# --------------------------------------------------------------------------- #
# Pre-secret executable checks: regular marker, native Mach-O, no Developer ID
# --------------------------------------------------------------------------- #
def parse_lipo_archs(text: str) -> list[str]:
    return [item for item in text.replace("\n", " ").split() if item]


def check_signature_status(runner: Runner, path: Path, label: str) -> None:
    """Accept only the native unsigned diagnostic or a successful linker display."""
    result = runner.run([CODESIGN, "-d", "--verbose=4", str(path)], check=False,
                        label=f"{label} signature")
    status = (result.stderr or b"").decode("utf-8", "replace")
    if (result.returncode == 1 and not result.stdout
            and status.rstrip("\n") == f"{path}: code object is not signed at all"):
        return
    if result.returncode == 0 and not result.stdout and LINKER_FLAGS.search(status):
        lines = status.splitlines()
        if ([line for line in lines if line.startswith("Signature=")] == ["Signature=adhoc"]
                and [line for line in lines if line.startswith("TeamIdentifier=")] == ["TeamIdentifier=not set"]
                and not any(line.startswith("Authority=") for line in lines)):
            return
    raise contract.GuardError(
        f"{label} signature state is unexpected; refusing non-ad-hoc or non-linker inputs")


def verify_regular_executable(runner: Runner, path: Path, expected_arch: str,
                              label: str) -> None:
    """Refuse a test-endpoint, non-native, or already Developer ID signed input."""
    path = contract.require_regular_file(path, label)
    if contract.stream_contains(path, contract.TEST_ENDPOINT_MARKER):
        raise contract.GuardError(
            f"{label} contains {contract.TEST_ENDPOINT_MARKER.decode()}; "
            "test-endpoint inputs are refused")
    error = f"{label} is not a native thin {expected_arch} Mach-O MH_EXECUTE"
    with path.open("rb") as stream:
        header = stream.read(MACH_HEADER.size)
    if len(header) != MACH_HEADER.size:
        raise contract.GuardError(error)
    magic, cpu, _, filetype, command_count, command_bytes, _, _ = MACH_HEADER.unpack(header)
    if ((magic, cpu, filetype) != (MH_MAGIC_64, MACH_CPU_TYPES[expected_arch], MH_EXECUTE)
            or not command_count or command_bytes % 8
            or not 8 * command_count <= command_bytes <= path.stat().st_size - MACH_HEADER.size):
        raise contract.GuardError(error)
    text = runner.capture_stdout([XCRUN, "lipo", "-archs", str(path)],
                                 label=f"{label} architecture")
    archs = parse_lipo_archs(text)
    if archs != [expected_arch]:
        raise contract.GuardError(error)
    check_signature_status(runner, path, label)


def verify_source_executables(runner: Runner, root: Path, expected_arch: str) -> None:
    """Check the regular app bundles/executables and the two inputs we will sign."""
    for side in ("old", "new"):
        bundle = contract.require_directory(root / side / "Alloto.app", f"{side} app bundle")
        verify_regular_executable(
            runner, bundle / "Contents" / "MacOS" / contract.EXECUTABLE_NAME,
            expected_arch, f"{side} app executable")
        check_signature_status(runner, bundle, f"{side} app bundle")
    for name in contract.PROBE_NAMES:
        verify_regular_executable(runner, root / "bin" / name, expected_arch,
                                  f"bin/{name}")


def verify_single_source_executables(runner: Runner, root: Path) -> None:
    """Prove each target's thin Mach-O matches its own record, never the runner's."""
    for arch in contract.SINGLE_TARGETS:
        bundle = contract.require_directory(root / arch / contract.SINGLE_APP_NAME,
                                            f"{arch} app bundle")
        verify_regular_executable(
            runner, bundle / "Contents" / "MacOS" / contract.EXECUTABLE_NAME,
            arch, f"{arch} app executable")
        check_signature_status(runner, bundle, f"{arch} app bundle")


# --------------------------------------------------------------------------- #
# Secret env (read only after provenance and executable checks pass)
# --------------------------------------------------------------------------- #
def validate_env(environ: dict) -> dict[str, str]:
    forbidden = [name for name in contract.FORBIDDEN_BUILD_ENV if environ.get(name)]
    if forbidden:
        raise contract.GuardError(
            "the signing phase must not carry build/signing env: " + ", ".join(forbidden)
        )
    values: dict[str, str] = {}
    missing: list[str] = []
    for name in contract.SECRET_ENV:
        value = environ.get(name)
        if not value:
            missing.append(name)
        else:
            values[name] = value
    if missing:
        raise contract.GuardError("missing required signing secrets: " + ", ".join(missing))
    return values


def decode_certificate(value: str) -> bytes:
    try:
        data = base64.b64decode(value.strip(), validate=True)
    except (ValueError, TypeError):
        raise contract.GuardError("APPLE_CERTIFICATE is not valid base64")
    if not data:
        raise contract.GuardError("APPLE_CERTIFICATE decoded to an empty payload")
    return data


def decode_private_key(value: str) -> bytes:
    raw = value.strip().encode("utf-8")
    if b"-----BEGIN" in raw:
        return raw
    try:
        data = base64.b64decode(raw, validate=True)
    except (ValueError, TypeError):
        raise contract.GuardError("APPLE_API_KEY_P8 is neither a PEM key nor valid base64")
    if not data:
        raise contract.GuardError("APPLE_API_KEY_P8 decoded to an empty payload")
    return data


# --------------------------------------------------------------------------- #
# Keychain lifecycle: explicit only, never the default/search list permanently
# --------------------------------------------------------------------------- #
def parse_search_list(text: str) -> list[str]:
    return [line.strip().strip('"') for line in text.splitlines() if line.strip()]


def read_user_search_list(runner: Runner) -> list[str]:
    return parse_search_list(runner.capture_stdout(
        [SECURITY, "list-keychains", "-d", "user"], label="list-keychains"))


def write_user_search_list(runner: Runner, entries: list[str]) -> None:
    runner.run([SECURITY, "list-keychains", "-d", "user", "-s", *entries],
               label="restore search list")


def read_default_keychain(runner: Runner) -> str:
    return runner.capture_stdout([SECURITY, "default-keychain"],
                                 label="default-keychain").strip().strip('"')


@dataclass
class SigningKeychain:
    directory: Path
    path: Path
    password: str
    prior_search: list[str] | None = None
    created: bool = False

    def desired_search_list(self) -> list[str]:
        """Temp keychain first, then every prior entry exactly once."""
        entries = [str(self.path)]
        for entry in self.prior_search or []:
            if entry != str(self.path) and entry not in entries:
                entries.append(entry)
        return entries

    def create(self, runner: Runner, certificate: Path, certificate_password: str) -> None:
        self.directory.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.prior_search = read_user_search_list(runner)
        runner.run([SECURITY, "create-keychain", "-p", self.password, str(self.path)],
                   label="create-keychain")
        self.created = True
        runner.run([SECURITY, "set-keychain-settings", "-lut", "3600", str(self.path)],
                   label="set-keychain-settings")
        runner.run([SECURITY, "unlock-keychain", "-p", self.password, str(self.path)],
                   label="unlock-keychain")
        # Keep the temporary chain visible for codesign until cleanup restores
        # the exact prior list. This never makes it the default keychain.
        desired = self.desired_search_list()
        if read_user_search_list(runner) != desired:
            write_user_search_list(runner, desired)
            if read_user_search_list(runner) != desired:
                raise contract.GuardError(
                    "could not make the temporary signing keychain visible")
        # Import output can name the certificate; the identity is not masked yet,
        # so a failure here reports a generic message rather than a raw tail.
        imported = runner.run([SECURITY, "import", str(certificate), "-k", str(self.path),
                               "-P", certificate_password, "-T", CODESIGN, "-T", SECURITY],
                              check=False, label="security import")
        if imported.returncode != 0:
            raise contract.GuardError(
                "could not import the Developer ID certificate into the temporary keychain")
        # Standard headless authorization: only codesign/apple tools may use the
        # imported signing key. No ``-A`` or ``all`` partition is ever granted.
        partition = runner.run(
            [SECURITY, "set-key-partition-list", "-S", PARTITION_LIST, "-s",
             "-k", self.password, str(self.path)],
            check=False, label="set-key-partition-list")
        if partition.returncode != 0:
            raise contract.GuardError(
                "could not authorize codesign on the temporary signing keychain")

    @staticmethod
    def _attempt(problems: list[str], label: str, action) -> None:
        try:
            action()
        except Exception:
            # Never surface raw tool output; the label is the whole detail.
            problems.append(label)

    def cleanup(self, runner: Runner) -> list[str]:
        """Best-effort independent cleanup; every step runs even if one fails."""
        problems: list[str] = []
        if self.created:
            self._attempt(
                problems, "could not delete the temporary signing keychain",
                lambda: runner.run([SECURITY, "delete-keychain", str(self.path)],
                                   label="delete-keychain"))
        self._attempt(
            problems, "could not remove the temporary keychain file",
            lambda: self.path.unlink() if self.path.exists() else None)
        if self.prior_search is not None:
            def restore() -> None:
                if read_user_search_list(runner) != self.prior_search:
                    write_user_search_list(runner, self.prior_search)
                    if read_user_search_list(runner) != self.prior_search:
                        problems.append("could not restore the prior keychain search list")
            self._attempt(problems, "could not verify the prior keychain search list",
                          restore)
        self._attempt(
            problems, "could not remove the temporary keychain directory",
            lambda: shutil.rmtree(self.directory, ignore_errors=True))
        if self.directory.exists():
            problems.append("the temporary keychain directory still exists")
        try:
            sidecars = list(self.directory.glob("signing.keychain*"))
        except OSError:
            sidecars = []
        if sidecars:
            problems.append("temporary keychain sidecars still exist")
        if self.path.exists():
            problems.append("the temporary signing keychain still exists")
        return problems


# --------------------------------------------------------------------------- #
# Identity discovery (captured, never echoed before masking)
# --------------------------------------------------------------------------- #
def discover_identity(runner: Runner, keychain: Path) -> DeveloperIdentity:
    result = runner.run([SECURITY, "find-identity", "-v", "-p", "codesigning",
                         str(keychain)], check=False, label="find-identity")
    if result.returncode != 0:
        raise contract.GuardError("could not query the temporary keychain for an identity")
    identities = parse_identities((result.stdout or b"").decode("utf-8", "replace"))
    if not identities:
        raise contract.GuardError("no valid Developer ID Application identity is present")
    if len(identities) > 1:
        raise contract.GuardError("more than one Developer ID Application identity is present; "
                                  "refusing to guess")
    return identities[0]


def discover_subject(runner: Runner, keychain: Path, identity: DeveloperIdentity) -> str:
    pem = runner.run([SECURITY, "find-certificate", "-a", "-c", identity.full, "-p",
                      str(keychain)], check=False, label="find-certificate")
    if pem.returncode != 0 or not re.fullmatch(
            rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----",
            (pem.stdout or b"").strip()):
        raise contract.GuardError("could not obtain exactly one Developer ID certificate for its subject")
    subject = runner.run([OPENSSL, "x509", "-noout", "-subject", "-nameopt", "RFC2253,-esc_msb"],
                         input_bytes=pem.stdout, check=False, label="openssl-subject")
    if subject.returncode != 0:
        raise contract.GuardError("could not extract the Developer ID certificate subject")
    try:
        text = (subject.stdout or b"").decode("utf-8").rstrip("\r\n")
    except UnicodeError:
        raise contract.GuardError("could not decode the Developer ID certificate subject") from None
    fields = subject_components(text)
    if ([value for key, _, value in fields if key == "CN"] != [identity.full]
            or [value for key, _, value in fields if key == "OU"] != [identity.team]):
        raise contract.GuardError("the certificate subject does not match the Developer ID identity")
    return text


# --------------------------------------------------------------------------- #
# Sign / notarize / staple / repack
# --------------------------------------------------------------------------- #
def codesign_identifier(runner: Runner, path: Path) -> str | None:
    result = runner.run([CODESIGN, "-d", "--verbose=4", str(path)], check=False,
                        label="codesign display")
    text = ((result.stdout or b"") + (result.stderr or b"")).decode("utf-8", "replace")
    match = IDENTIFIER_LINE.search(text)
    return match.group("identifier").strip() if match else None


def sign_app(runner: Runner, identity: DeveloperIdentity, keychain: Path, app: Path) -> None:
    # Nested code is signed inside-out: the in-place update helper first, then
    # the app bundle that seals it. The helper has its own stable identifier so
    # the product can re-verify it after copying it to a private transaction
    # root; it uses the same verified Developer ID Team as the app.
    helper = app / "Contents" / "MacOS" / "alloto-update-helper"
    if helper.exists():
        if helper.is_symlink() or not helper.is_file():
            raise contract.GuardError("the in-place update helper is not a regular file")
        runner.run([CODESIGN, "--force", "--sign", identity.full,
                    "--identifier", "ai.alloto.desktop.update-helper",
                    "--options", "runtime", "--timestamp", "--keychain", str(keychain),
                    str(helper)], label="codesign update helper")
        runner.run([CODESIGN, "--verify", "--strict", "--verbose=2", str(helper)],
                   label="codesign verify update helper")
        helper_identifier = codesign_identifier(runner, helper)
        if helper_identifier != "ai.alloto.desktop.update-helper":
            raise contract.GuardError(
                "the signed update helper does not have identifier "
                "'ai.alloto.desktop.update-helper'")
    # codesign is verb-noun: --sign must precede --options or --options is ignored.
    runner.run([CODESIGN, "--force", "--sign", identity.full, "--options", "runtime",
                "--timestamp", "--keychain", str(keychain), str(app)],
               label="codesign app")
    runner.run([CODESIGN, "--verify", "--strict", "--verbose=2", str(app)],
               label="codesign verify app")
    identifier = codesign_identifier(runner, app)
    if identifier != contract.APP_IDENTIFIER:
        raise contract.GuardError(
            f"the signed app does not have identifier {contract.APP_IDENTIFIER!r}")


def notarize(runner: Runner, artifact: Path, key: Path, key_id: str, issuer: str) -> None:
    result = runner.run([XCRUN, "notarytool", "submit", str(artifact),
                         "--key", str(key), "--key-id", key_id, "--issuer", issuer,
                         "--wait", "--output-format", "json"],
                        label="notarytool submit")
    text = (result.stdout or b"").decode("utf-8", "replace")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        raise contract.GuardError("notarytool did not return a JSON status document")
    status = document.get("status")
    if status != "Accepted":
        raise contract.GuardError("notarization was not accepted")


def staple(runner: Runner, artifact: Path) -> None:
    runner.run([XCRUN, "stapler", "staple", str(artifact)], label="stapler staple")
    runner.run([XCRUN, "stapler", "validate", str(artifact)], label="stapler validate")


def repack_dmg(runner: Runner, signed_app: Path, stage_root: Path, dmg: Path) -> None:
    stage = stage_root / "Alloto.app"
    if stage.exists():
        shutil.rmtree(stage)
    runner.run([DITTO, str(signed_app), str(stage)], label="ditto app to dmg stage")
    runner.run([HDIUTIL, "create", "-volname", "Alloto", "-srcfolder", str(stage_root),
                "-ov", "-format", "UDZO", str(dmg)], label="hdiutil create")


def repack_tarball(runner: Runner, signed_app: Path, tarball: Path) -> None:
    runner.run([TAR, "-czf", str(tarball), "-C", str(signed_app.parent), "Alloto.app"],
               env={"COPYFILE_DISABLE": "1"}, label="tar app.tar.gz")


def sign_dmg(runner: Runner, identity: DeveloperIdentity, keychain: Path, dmg: Path) -> None:
    runner.run([CODESIGN, "--force", "--timestamp", "--keychain", str(keychain),
                "--sign", identity.full, str(dmg)], label="codesign dmg")
    runner.run([CODESIGN, "--verify", "--strict", str(dmg)], label="codesign verify dmg")


def sign_probe(runner: Runner, identity: DeveloperIdentity, keychain: Path, probe: Path) -> None:
    # Match the probe owner's documented recipe: force + sign + test identifier
    # only. No hardened-runtime flag, timestamp, entitlement, --deep, or ACL.
    runner.run([CODESIGN, "--force", "--sign", identity.full,
                "--identifier", contract.PROBE_IDENTIFIER, "--keychain", str(keychain),
                str(probe)], label="codesign probe")
    runner.run([CODESIGN, "--verify", "--strict", str(probe)], label="codesign verify probe")
    identifier = codesign_identifier(runner, probe)
    if identifier != contract.PROBE_IDENTIFIER:
        raise contract.GuardError(
            f"the signed probe does not have identifier {contract.PROBE_IDENTIFIER!r}")


# --------------------------------------------------------------------------- #
# Plan (inert)
# --------------------------------------------------------------------------- #
def plan_lines(source: dict, out: Path, scratch: Path) -> list[str]:
    arch = source["run"]["arch"]
    tag = contract.ARCH_TAG[arch]
    lines = [
        "PLAN seal (dormant; --execute requires shipped Apple tools + secrets)",
        f"source {source['old']['version']} -> {source['new']['version']} ({arch})",
        "::add-mask::<developer-id-subject>",
        "::add-mask::<developer-id-name>",
        "::add-mask::<developer-id-full-identity>",
        "::add-mask::<developer-id-team-id>",
        "execute only: positive GitHub-hosted macOS ARM64/X64, bound to the exact "
        f"repository/{HOSTED_REF}/run/attempt/SHA",
        f"execute only: canonical source/out/scratch under {HOSTED_RUNNER_TEMP}, "
        "disjoint from GITHUB_WORKSPACE; source parents unlinked and out/scratch fresh",
        "execute only: native thin Mach-O MH_EXECUTE, unsigned or linker-ad-hoc, "
        "with no test-endpoint marker",
        f"RUN {SECURITY} list-keychains -d user  (capture prior search list)",
        f"RUN {SECURITY} create-keychain -p <redacted> {scratch}/keychain/signing.keychain-db",
        f"RUN {SECURITY} list-keychains -d user -s {scratch}/keychain/signing.keychain-db "
        f"<prior entries>  (temp chain visible for signing)",
        f"RUN {SECURITY} import {scratch}/certificate.p12 -k <keychain> -P <redacted> -T {CODESIGN} -T {SECURITY}",
        f"RUN {SECURITY} set-key-partition-list -S {PARTITION_LIST} -s -k <redacted> <keychain>",
        f"RUN {SECURITY} find-identity -v -p codesigning <keychain>  (resolve exactly one Developer ID)",
        f"RUN {OPENSSL} x509 -noout -subject -nameopt RFC2253,-esc_msb  "
        "(require the matching subject and mask it before signing)",
    ]
    for side in ("old", "new"):
        lines += [
            f"RUN {DITTO} {source[side]['app']} {out}/{side}/Alloto.app",
            f"RUN {CODESIGN} --force --sign <developer-id-identity> --options runtime "
            f"--timestamp --keychain <keychain> {out}/{side}/Alloto.app",
            f"RUN {CODESIGN} --verify --strict {out}/{side}/Alloto.app",
            f"RUN {XCRUN} notarytool submit <app.zip> --key <p8> --key-id <key-id> "
            f"--issuer <issuer> --wait --output-format json",
            f"RUN {XCRUN} stapler staple {out}/{side}/Alloto.app",
        ]
    for side in ("old", "new"):
        version = source[side]["version"]
        dmg = f"{out}/Alloto_{version}_{tag}.dmg"
        tarball = f"{out}/Alloto_{version}_{tag}.app.tar.gz"
        lines += [
            f"RUN {HDIUTIL} create -volname Alloto -srcfolder <stage> -ov -format UDZO {dmg}",
            f"RUN {CODESIGN} --force --sign <identity> --timestamp --keychain <keychain> {dmg}",
            f"RUN {XCRUN} notarytool submit {dmg} --key <p8> --key-id <key-id> "
            f"--issuer <issuer> --wait --output-format json",
            f"RUN {XCRUN} stapler staple {dmg}",
            f"RUN {TAR} -czf {tarball} -C {out}/{side} Alloto.app  (COPYFILE_DISABLE=1)",
        ]
    for name in contract.PROBE_NAMES:
        lines += [
            f"RUN {CODESIGN} --force --sign <identity> --identifier "
            f"{contract.PROBE_IDENTIFIER} --keychain <keychain> {out}/bin/{name}",
            f"RUN {CODESIGN} --verify --strict {out}/bin/{name}",
        ]
    lines += [
        "cleanup on success/failure: security delete-keychain; restore exact search list; "
        "verify default keychain unchanged; remove secret files",
        "never: spctl/TCC/Gatekeeper, install, mount, launch, compile, upload, release",
    ]
    return lines


# --------------------------------------------------------------------------- #
# Execute
# --------------------------------------------------------------------------- #
def _write_secret(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)


def _discard_sealed_manifest(out: Path) -> None:
    for name in ("sealed-manifest.json", "sealed-manifest.json.tmp"):
        try:
            (out / name).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _write_sealed_manifest(out: Path, document: dict) -> None:
    sealed = out / "sealed-manifest.json"
    temporary = out / "sealed-manifest.json.tmp"
    try:
        temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                              encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, sealed)
    except BaseException:
        _discard_sealed_manifest(out)
        raise


def _path_identity(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _cleanup_sealing(runner: Runner, keychain: SigningKeychain | None,
                     prior_default: str | None, scratch: Path, *,
                     strict_scratch: bool = False) -> list[str]:
    """Independent cleanup attempts; every step runs even if another fails."""
    problems: list[str] = []
    if keychain is not None:
        try:
            problems.extend(keychain.cleanup(runner))
        except Exception:
            problems.append("could not clean the temporary signing keychain")
    if prior_default is not None:
        try:
            if read_default_keychain(runner) != prior_default:
                problems.append("the default keychain changed during sealing")
        except Exception:
            problems.append("could not verify the default keychain")
    # Secret files are removed last, after the keychain no longer needs them.
    for name in ("certificate.p12", "notary-key.p8"):
        try:
            (scratch / name).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            problems.append(f"could not remove {name}")
    try:
        shutil.rmtree(scratch, ignore_errors=not strict_scratch)
        if strict_scratch and _path_identity(scratch) is not None:
            problems.append("the private scratch tree still exists")
    except Exception:
        problems.append("could not remove the private scratch tree")
    if not strict_scratch and scratch.exists():
        problems.append("the private scratch tree still exists")
    return problems


def execute(source_root: Path, out: Path, scratch: Path) -> dict:
    environ = os.environ
    # Provenance and input hygiene are proven *before* any secret is read.
    hosted = hosted_platform(environ)
    require_runner_account()
    source_root = guard_hosted_path(source_root, environ, "--source",
                                    must_exist=True, must_not_exist=False)
    out = guard_hosted_path(out, environ, "--out",
                            must_exist=False, must_not_exist=True)
    scratch = guard_hosted_path(scratch, environ, "--scratch",
                                must_exist=False, must_not_exist=True)
    if scratch == out or scratch in out.parents or out in scratch.parents:
        raise contract.GuardError("--out and --scratch must be distinct fresh directories")
    if directory_within(out.parent, source_root) or directory_within(scratch.parent, source_root):
        raise contract.GuardError("--out and --scratch must not be inside --source")
    source, source_digest = contract.load_source_with_digest(source_root)
    binding = bind_source_run(environ, source, hosted["arch"])

    logger = Logger()
    child_env = build_child_env(environ)
    child_env.update(HOME=str(HOSTED_RUNNER_HOME), TMPDIR=str(HOSTED_RUNNER_TEMP), LC_ALL="C")
    runner = Runner(logger, child_env)
    verify_source_executables(runner, source_root, hosted["arch"])

    secrets_env = validate_env(environ)
    for name in contract.SECRET_ENV:
        logger.register(secrets_env[name])

    arch_tag = contract.ARCH_TAG[hosted["arch"]]
    prior_default: str | None = None
    keychain: SigningKeychain | None = None
    document: dict | None = None
    problems: list[str] = []
    scratch.mkdir(mode=0o700, parents=False)

    try:
        runner.base_env["TMPDIR"] = str(scratch)
        certificate = scratch / "certificate.p12"
        private_key = scratch / "notary-key.p8"
        _write_secret(certificate, decode_certificate(secrets_env["APPLE_CERTIFICATE"]))
        _write_secret(private_key, decode_private_key(secrets_env["APPLE_API_KEY_P8"]))

        prior_default = read_default_keychain(runner)
        keychain = SigningKeychain(
            directory=scratch / "keychain",
            path=scratch / "keychain" / "signing.keychain-db",
            password=secrets.token_urlsafe(32),
        )
        logger.register(keychain.password)
        keychain.create(runner, certificate, secrets_env["APPLE_CERTIFICATE_PASSWORD"])

        identity = discover_identity(runner, keychain.path)
        subject = discover_subject(runner, keychain.path, identity)
        # Masks first: register every sensitive identity token before any log line.
        for token in sensitive_tokens(identity, subject):
            logger.add_mask(token)
        logger.info("resolved exactly one Developer ID Application identity (masked)")

        key_id = secrets_env["APPLE_API_KEY_ID"]
        issuer = secrets_env["APPLE_API_ISSUER"]
        notarize_zip_root = scratch / "notarize"
        notarize_zip_root.mkdir(mode=0o700)
        dmg_stage_root = scratch / "dmg"
        dmg_stage_root.mkdir(mode=0o700)
        out.mkdir(mode=0o700, parents=False)

        signed_apps: dict[str, Path] = {}
        for side in ("old", "new"):
            signed_app = out / side / "Alloto.app"
            signed_app.parent.mkdir(mode=0o700)
            runner.run([DITTO, str(source_root / side / "Alloto.app"), str(signed_app)],
                       label=f"ditto {side} app")
            sign_app(runner, identity, keychain.path, signed_app)
            app_zip = notarize_zip_root / f"{side}.zip"
            runner.run([DITTO, "-c", "-k", "--keepParent", str(signed_app), str(app_zip)],
                       label=f"ditto {side} app zip")
            notarize(runner, app_zip, private_key, key_id, issuer)
            staple(runner, signed_app)
            signed_apps[side] = signed_app

        sealed: dict[str, dict] = {}
        for side in ("old", "new"):
            version = source[side]["version"]
            signed_app = signed_apps[side]
            stage_root = dmg_stage_root / side
            stage_root.mkdir(mode=0o700)
            dmg = out / f"Alloto_{version}_{arch_tag}.dmg"
            repack_dmg(runner, signed_app, stage_root, dmg)
            sign_dmg(runner, identity, keychain.path, dmg)
            notarize(runner, dmg, private_key, key_id, issuer)
            staple(runner, dmg)

            tarball = out / f"Alloto_{version}_{arch_tag}.app.tar.gz"
            repack_tarball(runner, signed_app, tarball)
            sealed[side] = {
                "version": version,
                "commit": source[side]["commit"],
                "dmg": dmg.name,
                "dmg_bytes": dmg.stat().st_size,
                "dmg_sha256": contract.digest_file(dmg),
                "archive": tarball.name,
                "archive_bytes": tarball.stat().st_size,
                "archive_sha256": contract.digest_file(tarball),
                "app_executable_sha256": contract.digest_file(
                    signed_app / "Contents" / "MacOS" / contract.EXECUTABLE_NAME),
            }

        probes: dict[str, dict] = {}
        bin_dir = out / "bin"
        bin_dir.mkdir(mode=0o700)
        for name in contract.PROBE_NAMES:
            probe = bin_dir / name
            shutil.copyfile(source_root / "bin" / name, probe)
            os.chmod(probe, 0o755)
            sign_probe(runner, identity, keychain.path, probe)
            probes[name] = {
                "identifier": contract.PROBE_IDENTIFIER,
                "sha256": contract.digest_file(probe),
                "bytes": probe.stat().st_size,
            }

        document = {
            "schema": contract.SEALED_SCHEMA,
            "kind": contract.SEALED_KIND,
            "source_manifest_sha256": source_digest,
            "run": source["run"],
            "provenance": {
                "runner_environment": HOSTED_ENVIRONMENT,
                "runner_arch": hosted["runner_arch"],
                "native_arch": hosted["arch"],
                **binding,
            },
            "identity_masked": True,
            "apps_notarized_and_stapled": True,
            "old": sealed["old"],
            "new": sealed["new"],
            "probes": probes,
            "non_claims": [
                "The signed artifacts and this manifest are local scratch only; "
                "nothing was uploaded or released.",
                "No built binary was installed, launched, mounted, or executed.",
                "Gatekeeper/TCC were not modified; code/data separation is unchanged.",
            ],
        }
    finally:
        problems = _cleanup_sealing(runner, keychain, prior_default, scratch)
        for problem in problems:
            logger.info(f"cleanup: {problem}")

    # The success manifest is emitted only after cleanup is confirmed.
    if problems:
        _discard_sealed_manifest(out)
        raise contract.GuardError(
            "sealing cleanup was not verified: " + "; ".join(problems))
    if document is None:
        raise contract.GuardError("sealing produced no document")
    _write_sealed_manifest(out, document)
    return document


def _discard_single_staging(staging: Path, owned: os.stat_result | None) -> None:
    message = "could not verify cleanup of the private sealing staging tree"
    try:
        current = _path_identity(staging)
        if current is None:
            return
        if owned is not None and os.path.samestat(owned, current):
            shutil.rmtree(staging)
            if _path_identity(staging) is None:
                return
    except OSError:
        raise contract.GuardError(message) from None
    raise contract.GuardError(message)


def _publish_single(staging: Path, owned: os.stat_result, out: Path) -> None:
    """Publish both staged targets as one atomic directory rename."""
    current = _path_identity(staging)
    if current is None or not os.path.samestat(owned, current):
        raise contract.GuardError("could not verify ownership of the private sealing staging tree")
    with os.scandir(staging) as entries:
        if {entry.name for entry in entries} != set(contract.SINGLE_TARGETS):
            raise contract.GuardError("the staged sealed tree is incomplete")
    if _path_identity(out) is not None:
        raise contract.GuardError(
            "--out appeared before the sealed artifacts could be published")
    try:
        os.replace(staging, out)
    except OSError:
        raise contract.GuardError(
            "could not atomically publish the sealed artifacts") from None


def execute_single(version: str, source_root: Path, out: Path, scratch: Path,
                   logger: Logger | None = None) -> dict:
    """Seal one reviewed version for both targets; separate per-arch provenance.

    Nothing is written into ``--out`` while signing: both targets are signed,
    verified, notarized and stapled into an owned private sibling staging root,
    cleanup is confirmed, both manifests are written there, and only then is the
    whole root published as one atomic rename to the previously absent ``--out``.
    """
    contract.semver_key(version)
    logger = logger or Logger()
    environ = os.environ
    # Provenance and input hygiene are proven *before* any secret is read.
    hosted = hosted_platform(environ)
    require_runner_account()
    source_root = guard_hosted_path(source_root, environ, "--source",
                                    must_exist=True, must_not_exist=False)
    out = guard_hosted_path(out, environ, "--out",
                            must_exist=False, must_not_exist=True)
    scratch = guard_hosted_path(scratch, environ, "--scratch",
                                must_exist=False, must_not_exist=True)
    if scratch == out or scratch in out.parents or out in scratch.parents:
        raise contract.GuardError("--out and --scratch must be distinct fresh directories")
    if directory_within(out.parent, source_root) or directory_within(scratch.parent, source_root):
        raise contract.GuardError("--out and --scratch must not be inside --source")
    # Both records, both app trees, both digests, the tag-or-main ref/SHA, the
    # producer run id/attempt and the recorded hosted native identity are all
    # checked before any secret read.
    source = contract.load_single_version(source_root, version)
    binding = bind_single_version(environ, source, version)

    child_env = build_child_env(environ)
    child_env.update(HOME=str(HOSTED_RUNNER_HOME), TMPDIR=str(HOSTED_RUNNER_TEMP), LC_ALL="C")
    runner = Runner(logger, child_env)
    verify_single_source_executables(runner, source_root)

    secrets_env = validate_env(environ)
    for name in contract.SECRET_ENV:
        logger.register(secrets_env[name])

    prior_default: str | None = None
    keychain: SigningKeychain | None = None
    documents: dict[str, dict] = {}
    staging: Path | None = None
    staging_stat: os.stat_result | None = None
    scratch.mkdir(mode=0o700, parents=False)

    try:
        try:
            staging = Path(tempfile.mkdtemp(prefix=".alloto-seal-", dir=out.parent))
            staging_stat = staging.lstat()
            runner.base_env["TMPDIR"] = str(scratch)
            certificate = scratch / "certificate.p12"
            private_key = scratch / "notary-key.p8"
            _write_secret(certificate, decode_certificate(secrets_env["APPLE_CERTIFICATE"]))
            _write_secret(private_key, decode_private_key(secrets_env["APPLE_API_KEY_P8"]))

            prior_default = read_default_keychain(runner)
            keychain = SigningKeychain(
                directory=scratch / "keychain",
                path=scratch / "keychain" / "signing.keychain-db",
                password=secrets.token_urlsafe(32),
            )
            logger.register(keychain.password)
            keychain.create(runner, certificate, secrets_env["APPLE_CERTIFICATE_PASSWORD"])

            identity = discover_identity(runner, keychain.path)
            subject = discover_subject(runner, keychain.path, identity)
            # Register every sensitive identity token with the in-memory scrubber
            # first. Single-version mode emits no raw add-mask/certificate values.
            for token in sensitive_tokens(identity, subject):
                logger.register(token)
            logger.info("resolved exactly one Developer ID Application identity "
                        "(redacted in memory)")

            key_id = secrets_env["APPLE_API_KEY_ID"]
            issuer = secrets_env["APPLE_API_ISSUER"]
            notarize_zip_root = scratch / "notarize"
            notarize_zip_root.mkdir(mode=0o700)
            dmg_stage_root = scratch / "dmg"
            dmg_stage_root.mkdir(mode=0o700)

            signed_apps: dict[str, Path] = {}
            for arch in contract.SINGLE_TARGETS:
                arch_out = staging / arch
                arch_out.mkdir(mode=0o700)
                signed_app = arch_out / contract.SINGLE_APP_NAME
                runner.run([DITTO, str(source_root / arch / contract.SINGLE_APP_NAME),
                            str(signed_app)], label=f"ditto {arch} app")
                sign_app(runner, identity, keychain.path, signed_app)
                app_zip = notarize_zip_root / f"{arch}.zip"
                runner.run([DITTO, "-c", "-k", "--keepParent", str(signed_app), str(app_zip)],
                           label=f"ditto {arch} app zip")
                notarize(runner, app_zip, private_key, key_id, issuer)
                staple(runner, signed_app)
                signed_apps[arch] = signed_app

            for arch in contract.SINGLE_TARGETS:
                arch_tag = contract.ARCH_TAG[arch]
                arch_out = staging / arch
                signed_app = signed_apps[arch]
                stage_root = dmg_stage_root / arch
                stage_root.mkdir(mode=0o700)
                dmg = arch_out / f"Alloto_{version}_{arch_tag}.dmg"
                repack_dmg(runner, signed_app, stage_root, dmg)
                sign_dmg(runner, identity, keychain.path, dmg)
                notarize(runner, dmg, private_key, key_id, issuer)
                staple(runner, dmg)

                tarball = arch_out / f"Alloto_{version}_{arch_tag}.app.tar.gz"
                repack_tarball(runner, signed_app, tarball)
                record = source["targets"][arch]["manifest"]
                documents[arch] = {
                    "schema": contract.SINGLE_SEALED_SCHEMA,
                    "kind": contract.SINGLE_SEALED_KIND,
                    "version": version,
                    "arch": arch,
                    "source_manifest_sha256": source["targets"][arch]["sha256"],
                    "source": {
                        "repository": source["repository"],
                        "ref": source["ref"],
                        "sha": source["sha"],
                        "run": {
                            "id": record["run"]["id"],
                            "attempt": record["run"]["attempt"],
                            "arch": record["run"]["arch"],
                        },
                        "producer": {
                            "hosted": record["producer"]["hosted"],
                            "native": record["producer"]["native"],
                            "arch": record["producer"]["arch"],
                        },
                    },
                    "provenance": {
                        "runner_environment": HOSTED_ENVIRONMENT,
                        "runner_arch": hosted["runner_arch"],
                        "native_arch": hosted["arch"],
                        **binding,
                    },
                    "identity_masked": True,
                    "app_notarized_and_stapled": True,
                    "app_executable_sha256": contract.digest_file(
                        signed_app / "Contents" / "MacOS" / contract.EXECUTABLE_NAME),
                    "dmg": dmg.name,
                    "dmg_bytes": dmg.stat().st_size,
                    "dmg_sha256": contract.digest_file(dmg),
                    "archive": tarball.name,
                    "archive_bytes": tarball.stat().st_size,
                    "archive_sha256": contract.digest_file(tarball),
                    "non_claims": [
                        "The signed artifacts and this manifest are local scratch only; "
                        "nothing was uploaded or released.",
                        "No built binary was installed, launched, mounted, or executed.",
                        "Gatekeeper/TCC were not modified; code/data separation is unchanged.",
                        "This sealer proves its own hosted runner architecture; each "
                        "target rests on its own recorded hosted producer attempt.",
                        "Probes are not part of the single-version handoff.",
                    ],
                }
        finally:
            problems = _cleanup_sealing(runner, keychain, prior_default, scratch,
                                        strict_scratch=True)
            for problem in problems:
                logger.info(f"cleanup: {problem}")

        # Cleanup is confirmed before either manifest or the final path exists.
        if problems:
            raise contract.GuardError(
                "sealing cleanup was not verified: " + "; ".join(problems))
        if set(documents) != set(contract.SINGLE_TARGETS):
            raise contract.GuardError("sealing did not produce both target documents")
        for arch in contract.SINGLE_TARGETS:
            _write_sealed_manifest(staging / arch, documents[arch])
        # One rename publishes both targets; --out never existed before this.
        _publish_single(staging, staging_stat, out)
    except BaseException:
        if staging is not None:
            _discard_single_staging(staging, staging_stat)
        raise
    return documents


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def print_source_summary(data: dict) -> None:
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
    parser.add_argument("--source", type=Path, required=True,
                        help="source-artifact directory written by prepare-source.py")
    parser.add_argument("--out", type=Path, help="new directory for signed artifacts")
    parser.add_argument("--scratch", type=Path,
                        help="new private scratch directory (strict RUNNER_TEMP descendant on GitHub)")
    parser.add_argument("--single-version", metavar="VERSION",
                        help="opt-in single-version mode: seal DIR/{arm64,x86_64} "
                             "for one reviewed VERSION (requires --execute)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true",
                      help="print the masked plan and touch nothing")
    mode.add_argument("--verify-source", action="store_true",
                      help="validate the source manifest/digests and exit")
    mode.add_argument("--execute", action="store_true",
                      help="perform signing/notarization (requires Apple tools + secrets)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    single_logger: Logger | None = None
    try:
        if args.single_version is not None:
            if not args.execute:
                raise contract.GuardError(
                    "--single-version is an --execute-only mode")
            if args.out is None or args.scratch is None:
                raise contract.GuardError("--single-version --execute requires --out and --scratch")
            single_logger = Logger()
            documents = execute_single(args.single_version, args.source, args.out,
                                       args.scratch, single_logger)
            summary = json.dumps({
                "version": args.single_version,
                "targets": sorted(documents),
                "sealed_manifests": [
                    str(args.out / arch / "sealed-manifest.json") for arch in documents
                ],
            }, indent=2, sort_keys=True)
            # The in-memory scrubber also covers the summary, never a raw value.
            print(single_logger.sanitize(summary))
            return 0
        if args.verify_source:
            print_source_summary(contract.load_source(args.source))
            return 0
        if args.plan:
            data = contract.load_source(args.source)
            out = args.out or Path("<out>")
            scratch = args.scratch or Path("<scratch>")
            for line in plan_lines(data, out, scratch):
                print(line)
            return 0
        if args.out is None or args.scratch is None:
            raise contract.GuardError("--execute requires --out and --scratch")
        document = execute(args.source, args.out, args.scratch)
        print(json.dumps({
            "sealed_manifest": str(args.out / "sealed-manifest.json"),
            "old": document["old"]["version"],
            "new": document["new"]["version"],
            "probes": sorted(document["probes"]),
        }, indent=2, sort_keys=True))
        return 0
    except contract.PendingHandoff as exc:
        message = single_logger.sanitize(str(exc)) if single_logger else str(exc)
        print(f"PENDING: {message}", file=sys.stderr)
        return 3
    except contract.GuardError as exc:
        message = single_logger.sanitize(str(exc)) if single_logger else str(exc)
        print(f"FAIL: {message}", file=sys.stderr)
        return 2
    except Exception as exc:
        if single_logger is None:
            raise
        # Raw exception text can contain unregistered path components or tool data.
        reason = "a filesystem or OS error" if isinstance(exc, OSError) else "an unexpected error"
        print(single_logger.sanitize(f"FAIL: single-version sealing encountered {reason}"),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
