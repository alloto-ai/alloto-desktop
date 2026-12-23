#!/usr/bin/env python3
"""Sign and serve the exact loopback app-archive fixture for the Intel proof.

Signing uses the repository's existing ``alloto-update-sign`` test-signing
helper with the published inert ``[0x5a; 32]`` seed from the updater's test
support. The helper writes a 64-byte raw Ed25519 artifact signature and the
signed catalog envelope; this script then independently verifies both
signatures with Apple CryptoKit and the repository's published inert public key
before the proof starts. No production key, keychain item, or user data is
read, created, or used.

Serving is one literal ``127.0.0.1`` HTTP server inside the proof process. It
answers only ``/desktop/latest.json`` and the exact app-archive path named by
the signed catalog. The harness never follows a redirect, never proxies, and
records only method, path, and time. For the ``tampered`` case it flips exactly
one byte of the served archive so the product must refuse the body before any
install or handoff. The ``startup-recovery`` case serves the exact untampered
catalog and archive, like ``ready`` and ``no-ready``.

A request or a HEAD is never counted as delivered. Only a GET whose complete
response body was written and flushed without a client disconnect is recorded
as a complete GET; the observer requires those complete GETs for the catalog
and the exact (tampered or untampered) artifact body.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from contract import CASE_VALUES  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
PUBLISHED_TEST_PUBLIC_KEY_SHA256_B64 = "BcpNuPqXR1M0EqTR1QbB7Fw7oH6U1BA/0Pmn3jCP5BM="
CATALOG_SCHEMA = "alloto-desktop-update-catalog/v1"
ENVELOPE_SCHEMA = "alloto-desktop-update-envelope/v1"
CATALOG_SIGNING_CONTEXT = b"alloto-desktop-update-catalog/v1\0"
CATALOG_PATH = "/desktop/latest.json"
MACHO_ARCH = "x86_64"
ARCH_WIRE = "x86_64"
TEST_SIGNING_SEED = bytes([0x5A]) * 32


class FixtureError(Exception):
    """The fixture cannot be signed or served safely."""


def fail(message: str) -> None:
    raise FixtureError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def private_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        fail(f"expected a real directory: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode != 0o700:
        fail(f"expected mode 0700, got {mode:03o}: {path}")
    if path.stat().st_uid != os.geteuid():
        fail(f"expected the current user to own: {path}")


def write_private_file(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, 0o600)


def run_tool(command: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        env=dict(os.environ, LC_ALL="C"),
    )
    if completed.returncode != 0:
        fail(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout tail:\n{completed.stdout[-2000:]}\n"
            f"stderr tail:\n{completed.stderr[-2000:]}"
        )
    return completed


def verify_signature(verifier: Path, public_key: str, message: Path, signature: str) -> None:
    completed = run_tool(
        ["/usr/bin/xcrun", "swift", str(verifier), public_key, str(message), signature]
    )
    if completed.stdout.strip() != "valid":
        fail(f"independent Ed25519 verification did not report valid: {completed.stdout!r}")


def sign_fixture(args: argparse.Namespace) -> int:
    fixture_dir = args.fixture_dir
    private_directory(fixture_dir)
    if any(fixture_dir.iterdir()):
        fail(f"fixture directory must be empty before signing: {fixture_dir}")

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    new = manifest.get("new", {})
    version = new.get("version")
    archive_record = new.get("archive", {})
    archive_source = Path(archive_record.get("path", ""))
    expected_sha = archive_record.get("sha256")
    expected_size = archive_record.get("size")
    if not isinstance(version, str) or not version:
        fail("manifest.new.version is missing")
    if not archive_source.is_file() or archive_source.is_symlink():
        fail(f"manifest.new.archive is not a regular file: {archive_source}")
    if not isinstance(expected_sha, str) or not isinstance(expected_size, int):
        fail("manifest.new.archive digest or size is missing")

    archive = fixture_dir / f"Alloto_{version}_{MACHO_ARCH}.app.tar.gz"
    shutil.copyfile(archive_source, archive)
    os.chmod(archive, 0o600)
    if sha256_file(archive) != expected_sha or archive.stat().st_size != expected_size:
        fail("the copied archive does not match the verified build manifest")

    public_key_path = args.repo / "crates" / "alloto-updater" / "fixtures" / "test-public-key.txt"
    if public_key_path.is_symlink() or not public_key_path.is_file():
        fail(f"published inert fixture key is missing: {public_key_path}")
    key_digest = base64.b64encode(hashlib.sha256(public_key_path.read_bytes()).digest()).decode()
    if key_digest != PUBLISHED_TEST_PUBLIC_KEY_SHA256_B64:
        fail("the published inert fixture key does not match this harness's pinned trust anchor")
    public_key = public_key_path.read_text(encoding="ascii").strip()
    try:
        if len(base64.b64decode(public_key, validate=True)) != 32:
            fail("the published inert fixture key is not a 32-byte Ed25519 key")
    except ValueError as error:
        fail(f"the published inert fixture key is not standard base64: {error}")

    key_path = fixture_dir / "test-signing.seed"
    write_private_file(key_path, base64.b64encode(TEST_SIGNING_SEED) + b"\n")

    signer = args.signer.resolve(strict=True)
    if not signer.is_file() or signer.is_symlink():
        fail(f"--signer is not a regular file: {signer}")
    artifact_signature_path = fixture_dir / "artifact.sig.txt"
    run_tool(
        [
            str(signer),
            "sign-artifact",
            "--key",
            str(key_path),
            "--artifact",
            str(archive),
            "--out",
            str(artifact_signature_path),
        ]
    )
    artifact_signature = artifact_signature_path.read_text(encoding="ascii").strip()
    try:
        if len(base64.b64decode(artifact_signature, validate=True)) != 64:
            fail("the test signer did not produce a 64-byte Ed25519 signature")
    except ValueError as error:
        fail(f"the test signer output is not standard base64: {error}")

    payload = {
        "schema": CATALOG_SCHEMA,
        "generation": 1,
        "releases": [
            {
                "version": version,
                "artifacts": [
                    {
                        "os": "macos",
                        "arch": ARCH_WIRE,
                        "minimum_os": {"major": 12, "minor": 0, "patch": 0, "build": 0},
                        "path": f"v{version}/macos/{MACHO_ARCH}/{archive.name}",
                        "size": expected_size,
                        "sha256": expected_sha,
                        "signature": artifact_signature,
                    }
                ],
            }
        ],
    }
    payload_path = fixture_dir / "catalog-payload.json"
    payload_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    write_private_file(payload_path, payload_bytes)

    envelope_path = fixture_dir / "catalog-envelope.json"
    run_tool(
        [
            str(signer),
            "sign-catalog",
            "--key",
            str(key_path),
            "--payload",
            str(payload_path),
            "--out",
            str(envelope_path),
        ]
    )

    envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
    if envelope.get("schema") != ENVELOPE_SCHEMA:
        fail("the signed catalog envelope schema is not the v1 envelope schema")
    try:
        signed_payload = base64.b64decode(envelope["payload"], validate=True)
        catalog_signature = base64.b64decode(envelope["signature"], validate=True)
    except (KeyError, ValueError) as error:
        fail(f"the signed catalog envelope is not standard base64 JSON: {error}")
    if signed_payload != payload_bytes:
        fail("the signed envelope payload is not the exact catalog payload bytes")
    if len(catalog_signature) != 64:
        fail("the signed catalog envelope does not carry a 64-byte signature")

    message = fixture_dir / "catalog-message.bin"
    write_private_file(message, CATALOG_SIGNING_CONTEXT + payload_bytes)
    verify_signature(args.verifier, public_key, message, envelope["signature"])
    verify_signature(args.verifier, public_key, archive, artifact_signature)

    record = {
        "schema": "alloto-mac-inplace-intel-proof-fixture/v1",
        "version": version,
        "artifact_path": "/" + payload["releases"][0]["artifacts"][0]["path"],
        "archive": {
            "path": str(archive),
            "file_name": archive.name,
            "size": expected_size,
            "sha256": expected_sha,
        },
        "catalog": {
            "envelope_path": str(envelope_path),
            "payload_path": str(payload_path),
            "message_path": str(message),
            "envelope_sha256": sha256_file(envelope_path),
            "payload_sha256": sha256_file(payload_path),
        },
        "artifact_signature": artifact_signature,
        "public_key": {
            "path": str(public_key_path),
            "sha256_b64": key_digest,
        },
        "signer": str(signer),
        "verifier": str(args.verifier),
        "verified": {"catalog": True, "artifact": True},
    }
    fixture_path = fixture_dir / "fixture.json"
    fixture_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.chmod(fixture_path, 0o600)
    print(
        f"fixture=verified version={version} archive_sha256={expected_sha} "
        f"envelope_sha256={record['catalog']['envelope_sha256']}",
        flush=True,
    )
    return 0


class FixtureServer:
    """One literal loopback HTTP fixture with exact request/delivery records.

    ``snapshot()`` distinguishes received requests from complete GET bodies.
    A response counts as a complete GET only for method ``GET`` when the full
    body for the catalog or the exact archive path was written and flushed
    without a client disconnect. HEAD, disconnected bodies, and 404 responses
    never count.
    """

    def __init__(
        self,
        *,
        catalog_envelope: bytes,
        artifact: bytes,
        artifact_path: str,
        case: str,
        request_log: Path,
    ) -> None:
        if case not in CASE_VALUES:
            fail(f"unknown case: {case!r}")
        self.case = case
        self.artifact_path = artifact_path
        self.catalog_envelope = catalog_envelope
        if case == "tampered":
            altered = bytearray(artifact)
            if not altered:
                fail("cannot tamper an empty artifact")
            altered[len(altered) // 2] ^= 0xFF
            if bytes(altered) == artifact:
                fail("tampering did not change the artifact body")
            self.artifact = bytes(altered)
        else:
            self.artifact = artifact
        self.request_log_path = request_log
        self.request_log = request_log.open("ab", buffering=0)
        self.lock = threading.Lock()
        self.request_counts = {"catalog": 0, "artifact": 0, "other": 0}
        self.complete_get_counts = {"catalog": 0, "artifact": 0, "other": 0}
        self.first_complete_monotonic: dict[str, float] = {}
        self._handlers: set[threading.Thread] = set()
        self._closed = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *arguments: object) -> None:  # noqa: A003
                return

            def do_GET(self) -> None:  # noqa: N802
                outer._serve(self, head=False)

            def do_HEAD(self) -> None:  # noqa: N802
                outer._serve(self, head=True)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.port = self.httpd.server_address[1]
        self.started = False

    def _record(self, entry: dict) -> None:
        record = {
            "wall": round(time.time(), 6),
            "monotonic": round(time.monotonic(), 6),
            **entry,
        }
        line = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        with self.lock:
            if not self._closed:
                self.request_log.write(line)

    def _serve(self, handler: BaseHTTPRequestHandler, *, head: bool) -> None:
        current = threading.current_thread()
        with self.lock:
            self._handlers.add(current)
        try:
            path = urlsplit(handler.path).path
            if path == CATALOG_PATH:
                body = self.catalog_envelope
                content_type = "application/json"
                kind = "catalog"
                status = 200
            elif path == self.artifact_path:
                body = self.artifact
                content_type = "application/octet-stream"
                kind = "artifact"
                status = 200
            else:
                body = b""
                content_type = "text/plain"
                kind = "other"
                status = 404

            with self.lock:
                self.request_counts[kind] += 1
            self._record(
                {
                    "event": "request",
                    "method": handler.command,
                    "path": path,
                    "kind": kind,
                }
            )

            if status == 200:
                handler.send_response(200)
                handler.send_header("Content-Type", content_type)
                handler.send_header("Content-Length", str(len(body)))
                handler.send_header("Cache-Control", "no-store")
                handler.send_header("Connection", "close")
                handler.end_headers()
                complete_get = False
                if not head and body:
                    try:
                        handler.wfile.write(body)
                        handler.wfile.flush()
                        complete_get = True
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        complete_get = False
                handler.close_connection = True
                if complete_get:
                    completed_at = time.monotonic()
                    with self.lock:
                        self.complete_get_counts[kind] += 1
                        self.first_complete_monotonic.setdefault(kind, completed_at)
                    self._record(
                        {
                            "event": "complete-get",
                            "method": handler.command,
                            "path": path,
                            "kind": kind,
                            "bytes": len(body),
                        }
                    )
                else:
                    self._record(
                        {
                            "event": "incomplete-response",
                            "method": handler.command,
                            "path": path,
                            "kind": kind,
                        }
                    )
            else:
                handler.send_response(status)
                handler.send_header("Content-Type", content_type)
                handler.send_header("Content-Length", "0")
                handler.send_header("Cache-Control", "no-store")
                handler.send_header("Connection", "close")
                handler.end_headers()
                handler.close_connection = True
                self._record(
                    {
                        "event": "response",
                        "method": handler.command,
                        "path": path,
                        "kind": kind,
                        "status": status,
                    }
                )
        except (BrokenPipeError, ConnectionResetError, OSError):
            self._record(
                {
                    "event": "handler-error",
                    "method": getattr(handler, "command", "?"),
                    "path": getattr(handler, "path", "?"),
                }
            )
        finally:
            with self.lock:
                self._handlers.discard(current)

    def start(self) -> int:
        self.thread.start()
        self.started = True
        return self.port

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "requests": dict(self.request_counts),
                "complete_get": dict(self.complete_get_counts),
                "first_complete_monotonic": dict(self.first_complete_monotonic),
            }

    def stop(self) -> None:
        if self.started:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.thread.join(timeout=10)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with self.lock:
                active = list(self._handlers)
            if not active:
                break
            for handler_thread in active:
                handler_thread.join(timeout=0.2)
        with self.lock:
            self._closed = True
            self.request_log.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--verifier", type=Path)
    arguments = parser.parse_args()
    arguments.repo = arguments.repo.resolve(strict=True)
    arguments.manifest = arguments.manifest.resolve(strict=True)
    arguments.fixture_dir = arguments.fixture_dir.resolve(strict=False)
    if arguments.verifier is None:
        arguments.verifier = (
            arguments.repo / "scripts" / "release" / "mac-inplace-intel-proof" / "ed25519_verify.swift"
        )
    arguments.verifier = arguments.verifier.resolve(strict=True)
    try:
        return sign_fixture(arguments)
    except (FixtureError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
