#!/usr/bin/env python3
"""Deterministic loopback model fixture used only by offline tests.

The hosted test-only interaction trial is disabled because macOS sandbox-exec
cannot express an exact IPv4-only loopback allowance. This fixture remains a
tested building block for a future platform that can prove that boundary.

It is *not* a general mock gateway. It binds only the caller's explicit
127.0.0.1 port, serves one fixed two-model JSON document, and records only an
allowlisted set of booleans and counts. It never logs a credential, an
Authorization value, a raw header block, a host, a path, or response bytes.

The synthetic Key below is the same non-secret literal compiled into the
test-only `installed-smoke` build. It is not a credential and must never be
used against a real service.

Log format (rewritten atomically after every parse attempt and request):

    listening=true
    attempts=1
    requests=1
    malformed=false
    method_get=true
    path_models=true
    host_matches=true
    authorization_matches=true

`attempts` counts every request line presented to `parse_request`, including
malformed lines. `requests` counts only well-formed requests of any method.
`malformed` is true if any attempt failed parsing. The four request-shape
booleans describe the first well-formed request only, so a later request can
never replace the evidence that the first one was correct.
"""

from __future__ import annotations

import argparse
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

EXPECTED_KEY = "alloto-installed-smoke-synthetic-key"
MODELS = (
    b'{"data":['
    b'{"id":"fixture-alpha","name":"Fixture Alpha"},'
    b'{"id":"fixture-beta","name":"Fixture Beta"}'
    b"]}"
)

_listening = False
_attempts = 0
_requests = 0
_malformed = False
_first_request_recorded = False
_method_get = False
_path_models = False
_host_matches = False
_authorization_matches = False
_log_path: Path | None = None
_bound_port = 0


def _write_log() -> None:
    assert _log_path is not None
    lines = [
        f"listening={'true' if _listening else 'false'}",
        f"attempts={_attempts}",
        f"requests={_requests}",
        f"malformed={'true' if _malformed else 'false'}",
        f"method_get={'true' if _method_get else 'false'}",
        f"path_models={'true' if _path_models else 'false'}",
        f"host_matches={'true' if _host_matches else 'false'}",
        f"authorization_matches={'true' if _authorization_matches else 'false'}",
    ]
    tmp = _log_path.with_suffix(_log_path.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, _log_path)


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "AllotoInstalledSmokeFixture/1"
    sys_version = ""

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        # Deliberately no per-request logging: the log file is the only output
        # and it carries allowlisted booleans and counts only.
        return

    def parse_request(self) -> bool:
        global _attempts, _malformed
        _attempts += 1
        ok = super().parse_request()
        if not ok:
            _malformed = True
        _write_log()
        return ok

    def _record(self) -> None:
        global _requests, _first_request_recorded
        global _method_get, _path_models, _host_matches, _authorization_matches
        _requests += 1
        if not _first_request_recorded:
            _first_request_recorded = True
            expected_host = f"127.0.0.1:{_bound_port}"
            _method_get = self.command == "GET"
            _path_models = self.path == "/v1/models"
            _host_matches = self.headers.get("Host", "") == expected_host
            _authorization_matches = (
                self.headers.get("Authorization", "") == f"Bearer {EXPECTED_KEY}"
            )
        _write_log()

    def do_GET(self) -> None:  # noqa: N802 - stdlib hook
        self._record()
        if self.path != "/v1/models":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(MODELS)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(MODELS)

    def _reject_method(self) -> None:
        self._record()
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_POST = _reject_method
    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_HEAD = _reject_method


class FixtureServer(HTTPServer):
    # A fixed port must fail closed if something else already owns it.
    allow_reuse_address = False
    daemon_threads = True


def main() -> int:
    global _log_path, _listening, _bound_port
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be 0..65535")
    if args.port == 0:
        parser.error("the installed smoke requires a fixed nonzero loopback port")
    _log_path = args.log.absolute()
    server = FixtureServer(("127.0.0.1", args.port), FixtureHandler)
    _bound_port = server.server_address[1]
    _listening = True
    _write_log()
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        _listening = False
        _write_log()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())