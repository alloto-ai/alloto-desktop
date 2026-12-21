#!/usr/bin/env python3
"""Seal half of the dormant macOS Developer ID signing slice.

Consumes the source-artifact contract written by ``prepare-source.py`` and, in
``--execute`` mode only, uses shipped Apple tools to:

1. create a private, explicit signing keychain in hosted scratch (never the
   default keychain and never the login/search list permanently);
2. resolve exactly one valid ``Developer ID Application`` identity from the
   temporary keychain and GitHub-mask the raw subject/name/full identity/Team ID
   *before* anything sensitive is emitted;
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
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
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


def sensitive_tokens(identity: DeveloperIdentity, subject: str) -> list[str]:
    tokens: list[str] = []
    for value in (subject, identity.name, identity.full, identity.team):
        if value and value not in tokens:
            tokens.append(value)
    return tokens


# --------------------------------------------------------------------------- #
# Command runner: shipped Apple tools only, captured and sanitized output
# --------------------------------------------------------------------------- #
class Runner:
    def __init__(self, logger: Logger):
        self.logger = logger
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
        result = subprocess.run(argv, input=input_bytes, env=env,
                                capture_output=True, check=False)
        if check and result.returncode != 0:
            raw = (result.stdout or b"") + (result.stderr or b"")
            tail = self.logger.sanitize(raw.decode("utf-8", "replace"))[-1500:].strip()
            name = label or Path(argv[0]).name
            raise contract.GuardError(f"{name} failed (exit {result.returncode}): {tail}")
        return result

    def capture_stdout(self, argv: list[str], **kwargs) -> str:
        return (self.run(argv, **kwargs).stdout or b"").decode("utf-8", "replace")


# --------------------------------------------------------------------------- #
# Secret env and hosted scratch
# --------------------------------------------------------------------------- #
def validate_env(environ: dict) -> dict[str, str]:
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
    forbidden = [name for name in contract.FORBIDDEN_BUILD_ENV if environ.get(name)]
    if forbidden:
        raise contract.GuardError(
            "the signing phase must not carry build/signing env: " + ", ".join(forbidden)
        )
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


def guard_scratch(scratch: Path, environ: dict) -> Path:
    scratch = Path(scratch).resolve()
    if scratch.exists() or scratch.is_symlink():
        raise contract.GuardError(f"--scratch must not exist yet: {scratch}")
    parent = scratch.parent
    if parent.is_symlink() or not parent.is_dir():
        raise contract.GuardError(f"--scratch parent must be a real directory: {parent}")
    if environ.get("GITHUB_ACTIONS") == "true":
        runner_temp = environ.get("RUNNER_TEMP")
        if not runner_temp:
            raise contract.GuardError("RUNNER_TEMP is required under GitHub Actions")
        root = Path(runner_temp).resolve()
        if scratch == root or root not in scratch.parents:
            raise contract.GuardError("--scratch must be a strict descendant of RUNNER_TEMP")
        workspace = environ.get("GITHUB_WORKSPACE")
        if workspace:
            checked_out = Path(workspace).resolve()
            if scratch == checked_out or checked_out in scratch.parents:
                raise contract.GuardError("--scratch must be outside GITHUB_WORKSPACE")
    return scratch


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

    def create(self, runner: Runner, certificate: Path, certificate_password: str) -> None:
        self.directory.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.prior_search = read_user_search_list(runner)
        runner.run([SECURITY, "create-keychain", "-p", self.password, str(self.path)],
                   label="create-keychain")
        self.created = True
        # create-keychain may add itself to the user search list; restore exactly.
        if read_user_search_list(runner) != self.prior_search:
            write_user_search_list(runner, self.prior_search)
        runner.run([SECURITY, "set-keychain-settings", "-lut", "3600", str(self.path)],
                   label="set-keychain-settings")
        runner.run([SECURITY, "unlock-keychain", "-p", self.password, str(self.path)],
                   label="unlock-keychain")
        # Import output can name the certificate; the identity is not masked yet,
        # so a failure here reports a generic message rather than a raw tail.
        imported = runner.run([SECURITY, "import", str(certificate), "-k", str(self.path),
                               "-P", certificate_password, "-T", CODESIGN, "-T", SECURITY],
                              check=False, label="security import")
        if imported.returncode != 0:
            raise contract.GuardError(
                "could not import the Developer ID certificate into the temporary keychain")

    def cleanup(self, runner: Runner) -> list[str]:
        problems: list[str] = []
        if self.created:
            # Best-effort deletion; the file/containment checks below are authoritative.
            try:
                runner.run([SECURITY, "delete-keychain", str(self.path)],
                           check=False, label="delete-keychain")
            except contract.GuardError as exc:
                problems.append(str(exc))
        try:
            if self.path.exists():
                self.path.unlink()
        except OSError as exc:
            problems.append(f"could not remove the keychain file: {exc}")
        if self.prior_search is not None:
            try:
                if read_user_search_list(runner) != self.prior_search:
                    write_user_search_list(runner, self.prior_search)
                    if read_user_search_list(runner) != self.prior_search:
                        problems.append("could not restore the prior keychain search list")
            except contract.GuardError as exc:
                problems.append(str(exc))
        shutil.rmtree(self.directory, ignore_errors=True)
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
    pem = runner.run([SECURITY, "find-certificate", "-c", identity.full, "-p",
                      str(keychain)], check=False, label="find-certificate")
    if pem.returncode != 0 or not (pem.stdout or b"").strip():
        return identity.full
    subject = runner.run([OPENSSL, "x509", "-noout", "-subject"], input_bytes=pem.stdout,
                         check=False, label="openssl-subject")
    text = (subject.stdout or b"").decode("utf-8", "replace").strip()
    return text or identity.full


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
    # codesign is verb-noun: --sign must precede --options or --options is ignored.
    runner.run([CODESIGN, "--force", "--sign", identity.full, "--options", "runtime",
                "--timestamp", "--keychain", str(keychain), str(app)],
               label="codesign app")
    runner.run([CODESIGN, "--verify", "--strict", "--verbose=2", str(app)],
               label="codesign verify app")
    identifier = codesign_identifier(runner, app)
    if identifier != contract.APP_IDENTIFIER:
        raise contract.GuardError(
            f"the signed app identifier is {identifier!r}, expected {contract.APP_IDENTIFIER!r}")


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
        raise contract.GuardError(f"notarization was not accepted (status={status!r})")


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
    env = dict(os.environ)
    env["COPYFILE_DISABLE"] = "1"
    runner.run([TAR, "-czf", str(tarball), "-C", str(signed_app.parent), "Alloto.app"],
               env=env, label="tar app.tar.gz")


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
    if identifier == contract.APP_IDENTIFIER or identifier != contract.PROBE_IDENTIFIER:
        raise contract.GuardError(
            f"the probe identifier is {identifier!r}; it must be "
            f"{contract.PROBE_IDENTIFIER!r} and never {contract.APP_IDENTIFIER!r}")


# --------------------------------------------------------------------------- #
# Plan (inert)
# --------------------------------------------------------------------------- #
def plan_lines(source: dict, out: Path, scratch: Path) -> list[str]:
    lines = [
        "PLAN seal (dormant; --execute requires shipped Apple tools + secrets)",
        f"source {source['old']['version']} -> {source['new']['version']} ({contract.ARCH})",
        "::add-mask::<developer-id-subject>",
        "::add-mask::<developer-id-name>",
        "::add-mask::<developer-id-full-identity>",
        "::add-mask::<developer-id-team-id>",
        f"RUN {SECURITY} list-keychains -d user  (capture prior search list)",
        f"RUN {SECURITY} create-keychain -p <redacted> {scratch}/keychain/signing.keychain-db",
        f"RUN {SECURITY} list-keychains -d user -s <prior entries>  (restore exact prior list)",
        f"RUN {SECURITY} import {scratch}/certificate.p12 -k <keychain> -P <redacted> -T {CODESIGN} -T {SECURITY}",
        f"RUN {SECURITY} find-identity -v -p codesigning <keychain>  (resolve exactly one Developer ID)",
        f"RUN {OPENSSL} x509 -noout -subject  (mask subject before any emission)",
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
        dmg = f"{out}/Alloto_{version}_aarch64.dmg"
        tarball = f"{out}/Alloto_{version}_aarch64.app.tar.gz"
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


def execute(source_root: Path, out: Path, scratch: Path) -> dict:
    source = contract.load_source(source_root)
    environ = dict(os.environ)
    secrets_env = validate_env(environ)
    scratch = guard_scratch(scratch, environ)
    if out.exists() or out.is_symlink():
        raise contract.GuardError(f"--out must not exist yet: {out}")
    if scratch == out or scratch in out.parents or out in scratch.parents:
        # Out and scratch must both be fresh; do not nest one in the other.
        raise contract.GuardError("--out and --scratch must be distinct fresh directories")

    logger = Logger()
    for name in contract.SECRET_ENV:
        logger.register(secrets_env[name])
    runner = Runner(logger)
    prior_default: str | None = None
    keychain: SigningKeychain | None = None
    scratch.mkdir(mode=0o700, parents=False)
    sealed: dict[str, dict] = {}

    try:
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
        out.mkdir(mode=0o700, parents=True)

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

        for side in ("old", "new"):
            version = source[side]["version"]
            signed_app = signed_apps[side]
            stage_root = dmg_stage_root / side
            stage_root.mkdir(mode=0o700)
            dmg = out / f"Alloto_{version}_aarch64.dmg"
            repack_dmg(runner, signed_app, stage_root, dmg)
            sign_dmg(runner, identity, keychain.path, dmg)
            notarize(runner, dmg, private_key, key_id, issuer)
            staple(runner, dmg)

            tarball = out / f"Alloto_{version}_aarch64.app.tar.gz"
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
            "source_manifest_sha256": contract.digest_file(source_root / "manifest.json"),
            "run": source["run"],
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
        sealed_path = out / "sealed-manifest.json"
        sealed_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        os.chmod(sealed_path, 0o600)
        return document
    finally:
        problems: list[str] = []
        if keychain is not None:
            try:
                problems.extend(keychain.cleanup(runner))
            except contract.GuardError as exc:
                problems.append(str(exc))
        if prior_default is not None:
            try:
                if read_default_keychain(runner) != prior_default:
                    problems.append("the default keychain changed during sealing")
            except contract.GuardError as exc:
                problems.append(str(exc))
        # Secret files are removed last, after the keychain no longer needs them.
        for name in ("certificate.p12", "notary-key.p8"):
            try:
                (scratch / name).unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                problems.append(f"could not remove {name}: {exc}")
        if scratch.exists():
            shutil.rmtree(scratch, ignore_errors=True)
        if problems:
            for problem in problems:
                logger.info(f"cleanup: {problem}")
            if sys.exc_info()[0] is None:
                raise contract.GuardError("sealing cleanup was not verified: " + "; ".join(problems))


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
    try:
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
        print(f"PENDING: {exc}", file=sys.stderr)
        return 3
    except contract.GuardError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
