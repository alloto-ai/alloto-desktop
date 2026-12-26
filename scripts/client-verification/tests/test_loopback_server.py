from __future__ import annotations

import contextlib
import http.client
import inspect
import io
import json
import os
import socket
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

VERIFY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(VERIFY_DIR))
import loopback_server as loopback  # noqa: E402

_NO_BODY = object()


def start_server(test: unittest.TestCase) -> loopback.LoopbackServer:
    server = loopback.LoopbackServer()
    server.start()
    test.addCleanup(server.stop)
    return server


def request(
    server: loopback.LoopbackServer,
    method: str,
    path: str,
    *,
    key: str | None = loopback.TEST_API_KEY,
    body: object = _NO_BODY,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
    request_headers = dict(headers or {})
    if key is not None:
        request_headers["Authorization"] = f"Bearer {key}"
    raw_body: bytes | None = None
    if body is not _NO_BODY:
        raw_body = json.dumps(body).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    try:
        connection.request(method, path, body=raw_body, headers=request_headers)
        response = connection.getresponse()
        payload = response.read()
        return (
            response.status,
            {name.lower(): value for name, value in response.getheaders()},
            payload,
        )
    finally:
        connection.close()


def parse_sse(payload: bytes) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    for block in payload.decode("utf-8").split("\n\n"):
        if not block.strip():
            continue
        event_name = ""
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                event_name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].strip())
        events.append((event_name, json.loads("\n".join(data_lines))))
    return events


def parse_data_sse(payload: bytes) -> list[dict]:
    chunks: list[dict] = []
    for block in payload.decode("utf-8").split("\n\n"):
        if not block.strip():
            continue
        if not block.startswith("data: "):
            raise AssertionError(f"unexpected SSE block: {block!r}")
        data = block[len("data: ") :]
        if data == "[DONE]":
            continue
        chunks.append(json.loads(data))
    return chunks


def raw_exchange(server: loopback.LoopbackServer, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def status_line(payload: bytes) -> bytes:
    return payload.split(b"\r\n", 1)[0]


class LoopbackBindingTests(unittest.TestCase):
    def test_binds_only_an_ephemeral_loopback_port(self) -> None:
        self.assertEqual(loopback.HOST, "127.0.0.1")
        server = start_server(self)
        host, port = server.server_address
        self.assertEqual(host, "127.0.0.1")
        self.assertGreater(port, 0)
        self.assertEqual(server.origin, f"http://127.0.0.1:{port}")

    def test_binding_never_resolves_the_loopback_host(self) -> None:
        # `http.server.HTTPServer.server_bind` resolves the bound address with
        # `socket.getfqdn`. On a hosted macOS runner that reverse lookup blocked
        # for tens of seconds, longer than the caller's readiness budget, so the
        # fixture stayed silent and the caller timed out. It binds the literal
        # loopback address, so binding must not wait on the resolver at all.
        with mock.patch("socket.getfqdn", side_effect=AssertionError("resolver")):
            server = start_server(self)
        host, _ = server.server_address
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(server.server_name, "127.0.0.1")

    def test_a_caller_may_pin_one_nonzero_literal_loopback_port(self) -> None:
        # The manual window lane needs the app's fixed endpoint to match. The
        # host is still the literal loopback address and the command line still
        # exposes no port override.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
            holder.bind(("127.0.0.1", 0))
            pinned = holder.getsockname()[1]
        server = loopback.LoopbackServer(pinned)
        server.start()
        self.addCleanup(server.stop)
        self.assertEqual(server.server_address, ("127.0.0.1", pinned))
        self.assertEqual(server.origin, f"http://127.0.0.1:{pinned}")

    def test_refuses_unusable_port_values(self) -> None:
        for value in (-1, 65536, "47654", True):
            with self.assertRaises(ValueError):
                loopback.LoopbackServer(value)

    def test_fixture_config_matches_the_fixed_local_values_and_adapter_bases(
        self,
    ) -> None:
        server = start_server(self)
        config = server.fixture_config()
        self.assertEqual(config["url"], server.origin)
        # Reviewed adapter settings: Claude Code uses the origin, Codex adds /v1.
        self.assertEqual(config["anthropic_base_url"], server.origin)
        self.assertEqual(config["openai_base_url"], server.origin + "/v1")
        self.assertEqual(config["api_key"], loopback.TEST_API_KEY)
        self.assertEqual(config["model"], loopback.TEST_MODEL)
        self.assertEqual(config["output"], loopback.TEST_OUTPUT_TEXT)
        self.assertIs(config["loopback_only"], True)


class RouteTests(unittest.TestCase):
    def test_models_route_serves_the_fixed_catalog_and_records_evidence(self) -> None:
        server = start_server(self)
        status, headers, payload = request(server, "GET", "/v1/models")

        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("application/json"))
        catalog = json.loads(payload)
        self.assertEqual(
            [model["id"] for model in catalog["data"]], [loopback.TEST_MODEL]
        )
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(
            server.evidence[-1],
            {
                "method": "GET",
                "path": "/v1/models",
                "authenticated": True,
                "model": loopback.TEST_MODEL,
                "status": 200,
                "rejected": None,
            },
        )

    def test_the_codex_list_is_served_only_when_a_lane_asks_for_it(self) -> None:
        server = start_server(self)
        path = "/v1/models?client_version=999.0.0"
        self.assertIn("data", json.loads(request(server, "GET", path)[2]))
        server.serves_codex_list = True
        self.assertEqual(json.loads(request(server, "GET", path)[2]), {"models": []})
        self.assertIn("data", json.loads(request(server, "GET", "/v1/models")[2]))

    def test_messages_route_streams_a_minimal_anthropic_shape(self) -> None:
        server = start_server(self)
        status, headers, payload = request(
            server,
            "POST",
            "/v1/messages",
            body={
                "model": loopback.TEST_MODEL,
                "max_tokens": 16,
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )

        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/event-stream"))
        events = parse_sse(payload)
        self.assertEqual(
            [name for name, _ in events],
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ],
        )
        by_name = dict(events)
        self.assertEqual(by_name["message_start"]["type"], "message_start")
        self.assertEqual(by_name["message_start"]["message"]["role"], "assistant")
        self.assertEqual(
            by_name["message_start"]["message"]["model"], loopback.TEST_MODEL
        )
        self.assertEqual(
            by_name["content_block_delta"]["delta"],
            {"type": "text_delta", "text": loopback.TEST_OUTPUT_TEXT},
        )
        self.assertEqual(by_name["message_delta"]["delta"]["stop_reason"], "end_turn")
        self.assertEqual(by_name["message_stop"]["type"], "message_stop")
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(
            server.evidence[-1],
            {
                "method": "POST",
                "path": "/v1/messages",
                "authenticated": True,
                "model": loopback.TEST_MODEL,
                "status": 200,
                "rejected": None,
            },
        )

    def test_responses_route_streams_a_minimal_responses_shape(self) -> None:
        server = start_server(self)
        status, headers, payload = request(
            server,
            "POST",
            "/v1/responses",
            body={
                "model": loopback.TEST_MODEL,
                "input": "hello",
                "stream": True,
            },
        )

        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/event-stream"))
        events = parse_sse(payload)
        names = [name for name, _ in events]
        self.assertIn("response.created", names)
        self.assertIn("response.output_text.delta", names)
        self.assertIn("response.output_item.done", names)
        self.assertIn("response.completed", names)
        by_name = dict(events)
        self.assertEqual(
            by_name["response.created"]["response"]["model"], loopback.TEST_MODEL
        )
        self.assertEqual(
            by_name["response.output_text.delta"]["delta"],
            loopback.TEST_OUTPUT_TEXT,
        )
        self.assertEqual(
            by_name["response.completed"]["response"]["status"], "completed"
        )
        self.assertEqual(
            by_name["response.completed"]["response"]["output"][0]["content"][0][
                "text"
            ],
            loopback.TEST_OUTPUT_TEXT,
        )
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(
            server.evidence[-1],
            {
                "method": "POST",
                "path": "/v1/responses",
                "authenticated": True,
                "model": loopback.TEST_MODEL,
                "status": 200,
                "rejected": None,
            },
        )

    def test_chat_completions_route_streams_a_minimal_openai_shape(self) -> None:
        server = start_server(self)
        status, headers, payload = request(
            server,
            "POST",
            "/v1/chat/completions",
            body={
                "model": loopback.TEST_MODEL,
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )

        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/event-stream"))
        self.assertTrue(payload.endswith(b"data: [DONE]\n\n"))
        for block in payload.decode("utf-8").split("\n\n"):
            if block.strip():
                self.assertTrue(block.startswith("data: "))
                self.assertNotIn("event:", block)
        chunks = parse_data_sse(payload)
        self.assertEqual(
            [chunk["object"] for chunk in chunks],
            ["chat.completion.chunk"] * 3,
        )
        self.assertTrue(
            all(chunk["model"] == loopback.TEST_MODEL for chunk in chunks)
        )
        self.assertEqual(
            chunks[0]["choices"][0]["delta"],
            {"role": "assistant", "content": ""},
        )
        self.assertEqual(
            chunks[1]["choices"][0]["delta"],
            {"content": loopback.TEST_OUTPUT_TEXT},
        )
        self.assertEqual(chunks[2]["choices"][0]["finish_reason"], "stop")
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(
            server.evidence[-1],
            {
                "method": "POST",
                "path": "/v1/chat/completions",
                "authenticated": True,
                "model": loopback.TEST_MODEL,
                "status": 200,
                "rejected": None,
            },
        )


class RejectionTests(unittest.TestCase):
    def test_rejects_a_wrong_or_missing_key_without_echoing_it(self) -> None:
        server = start_server(self)
        wrong_key = "not-the-fixture-api-key"

        status, _, payload = request(
            server, "GET", "/v1/models", key=wrong_key
        )
        self.assertEqual(status, 401)
        self.assertNotIn(wrong_key.encode(), payload)
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(server.evidence[-1]["authenticated"], False)
        self.assertEqual(server.evidence[-1]["model"], None)
        self.assertEqual(server.evidence[-1]["rejected"], "auth")

        status, _, payload = request(server, "GET", "/v1/models", key=None)
        self.assertEqual(status, 401)
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)

        self.assertEqual(request(server, "GET", "/v1/models")[0], 200)

    def test_rejects_a_wrong_model_without_echoing_it(self) -> None:
        server = start_server(self)
        wrong_model = "not-the-fixture-model"

        status, _, payload = request(
            server,
            "POST",
            "/v1/messages",
            body={
                "model": wrong_model,
                "max_tokens": 1,
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        self.assertEqual(status, 400)
        self.assertNotIn(wrong_model.encode(), payload)
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(server.evidence[-1]["authenticated"], True)
        self.assertEqual(server.evidence[-1]["model"], None)
        self.assertEqual(server.evidence[-1]["rejected"], "model")

        status, _, payload = request(
            server,
            "POST",
            "/v1/responses",
            body={"model": wrong_model, "input": "hello"},
        )
        self.assertEqual(status, 400)
        self.assertNotIn(wrong_model.encode(), payload)

        status, _, payload = request(
            server,
            "POST",
            "/v1/chat/completions",
            body={
                "model": wrong_model,
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        self.assertEqual(status, 400)
        self.assertNotIn(wrong_model.encode(), payload)
        self.assertEqual(server.evidence[-1]["rejected"], "model")

        status, _, payload = request(
            server,
            "POST",
            "/v1/chat/completions",
            body={
                "model": loopback.TEST_MODEL,
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        self.assertEqual(status, 200)

        status, _, payload = request(
            server,
            "POST",
            "/v1/messages",
            body={
                "model": loopback.TEST_MODEL,
                "max_tokens": 1,
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        self.assertEqual(status, 200)

    def test_rejects_wrong_method_and_unexpected_path(self) -> None:
        server = start_server(self)

        status, _, payload = request(server, "GET", "/v1/messages")
        self.assertEqual(status, 405)
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(
            server.evidence[-1],
            {
                "method": "GET",
                "path": "/v1/messages",
                "authenticated": True,
                "model": None,
                "status": 405,
                "rejected": "method",
            },
        )

        status, _, payload = request(
            server,
            "POST",
            "/v1/unknown",
            body={"model": loopback.TEST_MODEL, "input": "hello"},
        )
        self.assertEqual(status, 404)
        self.assertNotIn(loopback.TEST_API_KEY.encode(), payload)
        self.assertEqual(server.evidence[-1]["path"], "unexpected")
        self.assertEqual(server.evidence[-1]["rejected"], "path")

        status, _, payload = request(server, "PUT", "/v1/models")
        self.assertEqual(status, 405)
        self.assertEqual(server.evidence[-1]["method"], "unexpected")
        self.assertEqual(server.evidence[-1]["path"], "/v1/models")
        self.assertEqual(server.evidence[-1]["rejected"], "method")

        self.assertEqual(request(server, "GET", "/v1/models")[0], 200)

    def test_rejects_oversized_headers(self) -> None:
        server = start_server(self)
        payload = (
            "GET /v1/models HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {loopback.TEST_API_KEY}\r\n"
            f"X-Pad: {'a' * (loopback.MAX_HEADER_BYTES + 16)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")

        response = raw_exchange(server, payload)
        self.assertIn(b" 431 ", status_line(response))
        self.assertNotIn(loopback.TEST_API_KEY.encode(), response)
        self.assertEqual(server.evidence[-1]["rejected"], "headers")

    def test_rejects_oversized_or_unbounded_bodies(self) -> None:
        server = start_server(self)

        oversized = (
            "POST /v1/messages HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {loopback.TEST_API_KEY}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {loopback.MAX_BODY_BYTES + 1}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        response = raw_exchange(server, oversized)
        self.assertIn(b" 413 ", status_line(response))
        self.assertEqual(server.evidence[-1]["rejected"], "body")

        missing_length = (
            "POST /v1/messages HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {loopback.TEST_API_KEY}\r\n"
            "Content-Type: application/json\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        response = raw_exchange(server, missing_length)
        self.assertIn(b" 411 ", status_line(response))
        self.assertEqual(server.evidence[-1]["rejected"], "body")

        chunked = (
            "POST /v1/messages HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {loopback.TEST_API_KEY}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        response = raw_exchange(server, chunked)
        self.assertIn(b" 411 ", status_line(response))
        self.assertEqual(server.evidence[-1]["rejected"], "body")

        self.assertEqual(request(server, "GET", "/v1/models")[0], 200)


class SafetyTests(unittest.TestCase):
    def test_a_partial_request_is_closed_after_the_fixed_timeout(self) -> None:
        server = start_server(self)
        started = time.monotonic()
        with socket.create_connection(
            ("127.0.0.1", server.port), timeout=loopback.REQUEST_TIMEOUT_SECONDS + 5
        ) as sock:
            sock.sendall(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            payload = sock.recv(1024)
        elapsed = time.monotonic() - started

        self.assertEqual(payload, b"")
        self.assertGreaterEqual(elapsed, loopback.REQUEST_TIMEOUT_SECONDS * 0.5)
        self.assertLess(elapsed, loopback.REQUEST_TIMEOUT_SECONDS + 5)
        self.assertEqual(request(server, "GET", "/v1/models")[0], 200)

    def test_never_logs_or_records_the_raw_key_or_body(self) -> None:
        server = start_server(self)
        body_sentinel = "RAW-BODY-SENTINEL"
        key_sentinel = "sk-RAW-KEY-SENTINEL"
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            wrong_key_status, _, wrong_key_payload = request(
                server,
                "POST",
                "/v1/messages",
                key=key_sentinel,
                body={"model": body_sentinel, "input": body_sentinel},
            )
            wrong_model_status, _, wrong_model_payload = request(
                server,
                "POST",
                "/v1/messages",
                body={"model": body_sentinel, "input": body_sentinel},
            )

        self.assertEqual(wrong_key_status, 401)
        self.assertEqual(wrong_model_status, 400)
        for stream in (stdout.getvalue(), stderr.getvalue()):
            self.assertNotIn(body_sentinel, stream)
            self.assertNotIn(key_sentinel, stream)
        evidence = json.dumps(server.evidence, sort_keys=True)
        self.assertNotIn(body_sentinel, evidence)
        self.assertNotIn(key_sentinel, evidence)
        self.assertNotIn(loopback.TEST_API_KEY, evidence)
        for payload in (wrong_key_payload, wrong_model_payload):
            self.assertNotIn(body_sentinel.encode(), payload)
            self.assertNotIn(key_sentinel.encode(), payload)

    def test_binding_and_limits_are_fixed_constants(self) -> None:
        # The fixture address, key, model, output, limits, and timeout are
        # constants. The constructor accepts only an optional literal loopback
        # port (default ephemeral); no host is configurable.
        self.assertEqual(loopback.HOST, "127.0.0.1")
        self.assertEqual(
            list(inspect.signature(loopback.LoopbackServer).parameters), ["port"]
        )
        self.assertGreater(loopback.MAX_HEADER_BYTES, 0)
        self.assertGreater(loopback.MAX_BODY_BYTES, 0)
        self.assertGreater(loopback.REQUEST_TIMEOUT_SECONDS, 0)
        self.assertLessEqual(loopback.REQUEST_TIMEOUT_SECONDS, 10)
        server = start_server(self)
        self.assertEqual(server.server_address[0], "127.0.0.1")

    def test_module_is_server_only(self) -> None:
        source = (VERIFY_DIR / "loopback_server.py").read_text(encoding="utf-8")
        for forbidden in (
            "import subprocess",
            "from subprocess",
            "import http.client",
            "from http.client",
            "import urllib.request",
            "from urllib.request",
            "import requests",
            "from requests",
            "create_connection(",
        ):
            self.assertNotIn(forbidden, source, forbidden)


class EvidencePublishingTests(unittest.TestCase):
    def _server(self, path: Path) -> loopback.LoopbackServer:
        server = loopback.LoopbackServer()
        self.addCleanup(server.server_close)
        server.publish_evidence_to(path)
        return server

    def _row(self) -> dict:
        return {
            "method": "GET",
            "path": "/v1/models",
            "authenticated": True,
            "model": None,
            "status": 200,
            "rejected": None,
        }

    def test_publishes_private_evidence_and_keeps_the_replaced_name_regular(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            server = self._server(path)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), [])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            server.record(self._row())
            rows = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["request_id"], 1)
            self.assertFalse(path.is_symlink())

    def test_windows_fallback_uses_a_unique_exclusive_pending_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            fixed_pending = path.with_suffix(".pending")
            fixed_pending.write_text("pre-existing sentinel", encoding="utf-8")
            with mock.patch.object(loopback, "HAS_O_NOFOLLOW", False):
                server = self._server(path)
                server.record(self._row())
            self.assertEqual(
                fixed_pending.read_text(encoding="utf-8"), "pre-existing sentinel"
            )
            rows = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["request_id"], 1)
            self.assertEqual(
                [item.name for item in Path(directory).iterdir() if ".pending." in item.name],
                [],
            )

    @unittest.skipIf(os.name == "nt", "symlink creation needs a Windows privilege")
    def test_windows_fallback_does_not_follow_a_final_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("target sentinel", encoding="utf-8")
            path = Path(directory) / "evidence.json"
            path.symlink_to(target)
            with mock.patch.object(loopback, "HAS_O_NOFOLLOW", False):
                server = self._server(path)
                server.record(self._row())
            self.assertEqual(target.read_text(encoding="utf-8"), "target sentinel")
            self.assertFalse(path.is_symlink())
            self.assertEqual(len(json.loads(path.read_text(encoding="utf-8"))), 1)

    @unittest.skipUnless(loopback.HAS_O_NOFOLLOW, "POSIX O_NOFOLLOW path only")
    def test_posix_keeps_no_follow_for_the_fixed_pending_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("target sentinel", encoding="utf-8")
            path = Path(directory) / "evidence.json"
            path.with_suffix(".pending").symlink_to(target)
            with self.assertRaises(OSError):
                self._server(path)
            self.assertEqual(target.read_text(encoding="utf-8"), "target sentinel")
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
