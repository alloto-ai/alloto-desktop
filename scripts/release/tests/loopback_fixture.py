#!/usr/bin/env python3
"""Deterministic loopback model fixture for the installed interaction smoke.

This server is *not* a general mock gateway. It binds only the caller's
explicit 127.0.0.1 port, serves one fixed two-model JSON document, and records
only booleans and the request line fields below. It never logs a credential, an
Authorization value, a raw header block, or response bytes.

The synthetic Key below is the same non-secret literal compiled into the
test-only `installed-smoke` build. It is not a credential and must never be
used against a real service.

Log format (rewritten atomically after each request):

    listening=true
    port=47831
    requests=1
    method=GET
    path=/v1/models
    host=127.0.0.1:47831
    host_matches=true
    authorization_matches=true

`requests` counts every connection that reached the handler. The `method`,
`path`, `host`, `host_matches`, and `authorization_matches` fields describe the
first request only, so a second request can never replace the evidence that the
first one was correct.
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

_lock_fields = {
    "method": None,
    "path": None,
    "host": None,
    "host_matches": None,
    "authorization_matches": None,
}
_request_count = 0
_log_path: Path | None = None


def _write_log(port: int, listening: bool) -> None:
    assert _log_path is not None
    lines = [
        f"listening={'true' if listening else 'false'}",
        f"port={port}",
        f"requests={_request_count}",
    ]
    for name, value in _lock_fields.items():
        if value is None:
            lines.append(f"{name}=")
        elif isinstance(value, bool):
            lines.append(f"{name}={'true' if value else 'false'}")
        else:
            lines.append(f"{name}={value}")
    tmp = _log_path.with_suffix(_log_path.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, _log_path)


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "AllotoInstalledSmokeFixture/1"
    sys_version = ""

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        # Deliberately no per-request logging: the log file is the only output
        # and it carries booleans, never headers or bodies.
        return

    def _record(self) -> None:
        global _request_count
        _request_count += 1
        if _lock_fields["method"] is None:
            host = self.headers.get("Host", "")
            authorization = self.headers.get("Authorization", "")
            expected_host = f"127.0.0.1:{self.server.server_address[1]}"
            _lock_fields["method"] = self.command
            _lock_fields["path"] = self.path
            _lock_fields["host"] = host
            _lock_fields["host_matches"] = host == expected_host
            _lock_fields["authorization_matches"] = authorization == f"Bearer {EXPECTED_KEY}"
        # Always rewrite: `requests` must expose a duplicate, while the
        # first-request fields above stay frozen.
        _write_log(self.server.server_address[1], listening=True)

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
    global _log_path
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
    _write_log(server.server_address[1], listening=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
