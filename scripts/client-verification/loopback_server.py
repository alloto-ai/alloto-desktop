#!/usr/bin/env python3
"""Synthetic loopback HTTP fixture for disposable client-verification runs.

This is a synthetic transport fixture, not a client, a gateway, or an
acceptance claim. It lets a future disposable guest point a real Claude Code or
Codex install at a known local endpoint without touching a real service.

Boundaries:

* it binds only the literal ``127.0.0.1``; the command line has no host or port
  override and defaults to an ephemeral port (``:0``). A caller that constructs
  the server in-process may pin one nonzero literal loopback port (the manual
  window lane does this so the app's fixed endpoint matches);
* it serves exactly ``GET /v1/models``, ``POST /v1/messages``,
  ``POST /v1/responses``, and ``POST /v1/chat/completions``; every other
  request is rejected;
* every request needs the fixed local bearer key and, for the POST routes,
  the fixed local model; a wrong key, a wrong model, or an unexpected request
  is rejected before any response shape is produced;
* request headers are capped at 8 KiB, bodies at 2 MiB, and each socket
  operation times out after 2 seconds;
* all three POST routes always return SSE; the fixture assumes the guest asks
  for a stream and does not implement a non-streaming body;
* it never opens an outbound connection, uses a proxy, sends telemetry, or
  starts a client/CLI subprocess;
* evidence records only the exact method/path (or ``unexpected``), whether the
  key matched, the fixed model when it matched, the status, and the rejection
  reason. It never records or logs the Authorization value, the raw body, or
  other request input.

What this proves is only that a client can speak the documented HTTP shape to
a loopback endpoint. It does not prove an official Claude Code or Codex binary
works, and it does not replace the real acceptance checks. The base URLs follow
the reviewed adapter settings: Claude Code's ``ANTHROPIC_BASE_URL`` is the
origin (``http://127.0.0.1:<port>``) and Codex's ``openai_base_url`` adds
``/v1``.

Run ``python3 scripts/client-verification/loopback_server.py`` to print one
JSON line with the loopback URL, adapter base URLs, fixed key/model/output,
and then serve until interrupted. ``--evidence-file`` also publishes a private
redacted ledger and adds two fresh synthetic prompts to the startup line.
"""

from __future__ import annotations

import argparse
import hmac
import http.server
import json
import os
import secrets
import socket
import socketserver
import threading
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

HOST = "127.0.0.1"
TEST_API_KEY = "fixture-bearer-token-not-a-credential"
TEST_MODEL = "alloto-loopback-fixture-model"
TEST_OUTPUT_TEXT = "Alloto loopback fixture response."

MAX_HEADER_BYTES = 8192
MAX_BODY_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT_SECONDS = 2.0
HANDLER_DRAIN_TIMEOUT_SECONDS = 5.0
HAS_O_NOFOLLOW = os.name != "nt" and hasattr(os, "O_NOFOLLOW")

MODELS_PATH = "/v1/models"
MESSAGES_PATH = "/v1/messages"
RESPONSES_PATH = "/v1/responses"
CHAT_COMPLETIONS_PATH = "/v1/chat/completions"
PATH_METHODS = {
    MODELS_PATH: "GET",
    MESSAGES_PATH: "POST",
    RESPONSES_PATH: "POST",
    CHAT_COMPLETIONS_PATH: "POST",
}

MESSAGE_ID = "msg_alloto_loopback"
RESPONSE_ID = "resp_alloto_loopback"
OUTPUT_ITEM_ID = "msg_alloto_loopback_output"
CHAT_COMPLETION_ID = "chatcmpl_alloto_loopback"


def models_payload() -> dict[str, Any]:
    return {
        "object": "list",
        "data": [
            {
                "id": TEST_MODEL,
                "object": "model",
                "created": 0,
                "owned_by": "alloto-loopback",
            }
        ],
    }


def messages_events() -> list[tuple[str, dict[str, Any]]]:
    """Minimal Anthropic Messages streaming event sequence."""

    return [
        (
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": MESSAGE_ID,
                    "type": "message",
                    "role": "assistant",
                    "model": TEST_MODEL,
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 1, "output_tokens": 0},
                },
            },
        ),
        (
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        ),
        (
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": TEST_OUTPUT_TEXT},
            },
        ),
        (
            "content_block_stop",
            {"type": "content_block_stop", "index": 0},
        ),
        (
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                "usage": {"output_tokens": 1},
            },
        ),
        ("message_stop", {"type": "message_stop"}),
    ]


def responses_events() -> list[tuple[str, dict[str, Any]]]:
    """Minimal OpenAI Responses streaming event sequence."""

    item = {
        "id": OUTPUT_ITEM_ID,
        "type": "message",
        "status": "in_progress",
        "role": "assistant",
        "content": [],
    }
    content_part = {"type": "output_text", "text": "", "annotations": []}
    done_part = {
        "type": "output_text",
        "text": TEST_OUTPUT_TEXT,
        "annotations": [],
    }
    done_item = {
        "id": OUTPUT_ITEM_ID,
        "type": "message",
        "status": "completed",
        "role": "assistant",
        "content": [done_part],
    }
    response_base = {
        "id": RESPONSE_ID,
        "object": "response",
        "created_at": 0,
        "status": "in_progress",
        "model": TEST_MODEL,
        "output": [],
        "error": None,
        "incomplete_details": None,
        "instructions": None,
        "max_output_tokens": None,
        "parallel_tool_calls": True,
        "previous_response_id": None,
        "reasoning": {"effort": None, "summary": None},
        "store": False,
        "temperature": 1,
        "text": {"format": {"type": "text"}},
        "tool_choice": "auto",
        "tools": [],
        "top_p": 1,
        "truncation": "disabled",
        "usage": None,
        "user": None,
        "metadata": {},
    }
    completed_response = dict(response_base)
    completed_response.update(
        {
            "status": "completed",
            "output": [done_item],
            "usage": {
                "input_tokens": 1,
                "input_tokens_details": {"cached_tokens": 0},
                "output_tokens": 1,
                "output_tokens_details": {"reasoning_tokens": 0},
                "total_tokens": 2,
            },
        }
    )

    return [
        (
            "response.created",
            {
                "type": "response.created",
                "sequence_number": 0,
                "response": response_base,
            },
        ),
        (
            "response.output_item.added",
            {
                "type": "response.output_item.added",
                "sequence_number": 1,
                "output_index": 0,
                "item": item,
            },
        ),
        (
            "response.content_part.added",
            {
                "type": "response.content_part.added",
                "sequence_number": 2,
                "item_id": OUTPUT_ITEM_ID,
                "output_index": 0,
                "content_index": 0,
                "part": content_part,
            },
        ),
        (
            "response.output_text.delta",
            {
                "type": "response.output_text.delta",
                "sequence_number": 3,
                "item_id": OUTPUT_ITEM_ID,
                "output_index": 0,
                "content_index": 0,
                "delta": TEST_OUTPUT_TEXT,
            },
        ),
        (
            "response.output_text.done",
            {
                "type": "response.output_text.done",
                "sequence_number": 4,
                "item_id": OUTPUT_ITEM_ID,
                "output_index": 0,
                "content_index": 0,
                "text": TEST_OUTPUT_TEXT,
            },
        ),
        (
            "response.content_part.done",
            {
                "type": "response.content_part.done",
                "sequence_number": 5,
                "item_id": OUTPUT_ITEM_ID,
                "output_index": 0,
                "content_index": 0,
                "part": done_part,
            },
        ),
        (
            "response.output_item.done",
            {
                "type": "response.output_item.done",
                "sequence_number": 6,
                "output_index": 0,
                "item": done_item,
            },
        ),
        (
            "response.completed",
            {
                "type": "response.completed",
                "sequence_number": 7,
                "response": completed_response,
            },
        ),
    ]


def chat_completions_events() -> list[dict[str, Any]]:
    """Minimal OpenAI Chat Completions streaming chunk sequence."""

    base = {
        "id": CHAT_COMPLETION_ID,
        "object": "chat.completion.chunk",
        "created": 0,
        "model": TEST_MODEL,
    }
    return [
        {
            **base,
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": ""},
                    "finish_reason": None,
                }
            ],
        },
        {
            **base,
            "choices": [
                {
                    "index": 0,
                    "delta": {"content": TEST_OUTPUT_TEXT},
                    "finish_reason": None,
                }
            ],
        },
        {
            **base,
            "choices": [
                {"index": 0, "delta": {}, "finish_reason": "stop"}
            ],
        },
    ]


class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AllotoLoopback/1"
    sys_version = ""
    timeout = REQUEST_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Never log the request line, headers, or body."""

    def log_error(self, format: str, *args: object) -> None:  # noqa: A002
        """The socket timeout path is expected; keep it quiet as well."""

    def __getattr__(self, name: str) -> Any:
        # Reject every method we did not explicitly implement instead of
        # letting BaseHTTPRequestHandler answer with an unrecorded 501.
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def _handle(self) -> None:
        try:
            self._serve()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except TimeoutError:
            self.close_connection = True
        except Exception:
            # A fixed, input-free fallback. Exception text may contain request
            # data, so it is never rendered or logged.
            self._record(
                method="unexpected",
                path="unexpected",
                authenticated=False,
                model=None,
                status=500,
                rejected="internal",
            )
            self._send_error(
                500,
                "internal_error",
                "The loopback fixture could not handle the request.",
            )

    def _serve(self) -> None:
        method, path = self._method_and_path()

        if self._header_bytes() > MAX_HEADER_BYTES:
            self._record(
                method=method,
                path=path,
                authenticated=False,
                model=None,
                status=431,
                rejected="headers",
            )
            self._send_error(
                431,
                "request_header_fields_too_large",
                "The loopback fixture rejected oversized request headers.",
            )
            return

        expected_method = PATH_METHODS.get(path)
        if expected_method is None:
            self._record(
                method=method,
                path=path,
                authenticated=False,
                model=None,
                status=404,
                rejected="path",
            )
            self._send_error(
                404,
                "not_found",
                "The loopback fixture serves only /v1/models, /v1/messages, /v1/responses, and /v1/chat/completions.",
            )
            return

        authenticated = self._authenticated()
        if method == "unexpected" or method != expected_method:
            self._record(
                method=method,
                path=path,
                authenticated=authenticated,
                model=None,
                status=405,
                rejected="method",
            )
            self._send_error(
                405,
                "method_not_allowed",
                "The loopback fixture rejected this method for the route.",
            )
            return

        if not authenticated:
            self._record(
                method=method,
                path=path,
                authenticated=False,
                model=None,
                status=401,
                rejected="auth",
            )
            self._send_error(
                401,
                "authentication_error",
                "The loopback fixture rejected this API key.",
            )
            return

        if method == "GET":
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=TEST_MODEL,
                status=200,
                rejected=None,
            )
            asks_for_codex = "client_version=" in urlsplit(self.path).query
            self._send_json(
                200,
                {"models": []}
                if asks_for_codex and self.server.serves_codex_list
                else models_payload(),
            )
            return

        body = self._read_body(method, path)
        if body is None:
            return

        model = self._body_model(body)
        if model is None:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=400,
                rejected="body",
            )
            self._send_error(
                400,
                "invalid_request_error",
                "The loopback fixture rejected this request body.",
            )
            return
        if model != TEST_MODEL:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=400,
                rejected="model",
            )
            self._send_error(
                400,
                "invalid_request_error",
                "The loopback fixture rejected this model.",
            )
            return

        self._record(
            method=method,
            path=path,
            authenticated=True,
            model=TEST_MODEL,
            status=200,
            rejected=None,
            phase=self.server.prompt_phase(path, body),
        )
        if path == MESSAGES_PATH:
            self._send_sse(messages_events())
        elif path == RESPONSES_PATH:
            self._send_sse(responses_events())
        else:
            self._send_chat_completions_sse()

    def _method_and_path(self) -> tuple[str, str]:
        method = self.command if self.command in ("GET", "POST") else "unexpected"
        parts = urlsplit(self.path)
        if parts.scheme or parts.netloc or parts.fragment:
            return method, "unexpected"
        if parts.path in PATH_METHODS:
            return method, parts.path
        return method, "unexpected"

    def _header_bytes(self) -> int:
        total = len(self.requestline) + 2
        for name, value in self.headers.items():
            total += len(name) + len(value) + 4
        return total

    def _authenticated(self) -> bool:
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1:
            return False
        scheme, separator, token = values[0].partition(" ")
        return (
            separator == " "
            and scheme.lower() == "bearer"
            and hmac.compare_digest(token, self.server.api_key)
        )

    def _read_body(self, method: str, path: str) -> bytes | None:
        transfer_encoding = self.headers.get("Transfer-Encoding")
        lengths = self.headers.get_all("Content-Length") or []
        if transfer_encoding is not None or len(lengths) != 1:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=411,
                rejected="body",
            )
            self._send_error(
                411,
                "length_required",
                "The loopback fixture requires one bounded Content-Length body.",
            )
            return None
        try:
            length_text = lengths[0]
            if not (length_text.isascii() and length_text.isdigit()):
                raise ValueError
            length = int(length_text)
        except ValueError:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=400,
                rejected="body",
            )
            self._send_error(
                400,
                "invalid_request_error",
                "The loopback fixture rejected this request body.",
            )
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=413,
                rejected="body",
            )
            self._send_error(
                413,
                "request_too_large",
                "The loopback fixture rejected this request body.",
            )
            return None
        try:
            body = self.rfile.read(length)
        except TimeoutError:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=408,
                rejected="timeout",
            )
            self.close_connection = True
            return None
        if len(body) != length:
            self._record(
                method=method,
                path=path,
                authenticated=True,
                model=None,
                status=400,
                rejected="body",
            )
            self._send_error(
                400,
                "invalid_request_error",
                "The loopback fixture rejected this request body.",
            )
            return None
        return body

    def _body_model(self, body: bytes) -> str | None:
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(document, dict):
            return None
        model = document.get("model")
        return model if isinstance(model, str) else None

    def _record(
        self,
        *,
        method: str,
        path: str,
        authenticated: bool,
        model: str | None,
        status: int,
        rejected: str | None,
        phase: str | None = None,
    ) -> None:
        self.server.record(
            {
                "method": method,
                "path": path,
                "authenticated": authenticated,
                "model": model,
                "status": status,
                "rejected": rejected,
            },
            phase,
        )

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
        self._start_response(status, "application/json", len(body))
        self._write(body)

    def _send_error(self, status: int, error_type: str, message: str) -> None:
        body = json.dumps(
            {"type": "error", "error": {"type": error_type, "message": message}},
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        self._start_response(status, "application/json", len(body))
        self._write(body)

    def _send_sse(self, events: list[tuple[str, dict[str, Any]]]) -> None:
        self._start_response(200, "text/event-stream", None)
        for name, data in events:
            frame = (
                f"event: {name}\n"
                f"data: {json.dumps(data, separators=(',', ':'), ensure_ascii=True)}\n\n"
            ).encode("utf-8")
            if not self._write(frame):
                break

    def _send_chat_completions_sse(self) -> None:
        self._start_response(200, "text/event-stream", None)
        for chunk in chat_completions_events():
            frame = (
                f"data: {json.dumps(chunk, separators=(',', ':'), ensure_ascii=True)}\n\n"
            ).encode("utf-8")
            if not self._write(frame):
                return
        self._write(b"data: [DONE]\n\n")

    def _start_response(
        self, status: int, content_type: str, content_length: int | None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if content_length is not None:
            self.send_header("Content-Length", str(content_length))
        else:
            self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True

    def _write(self, data: bytes) -> bool:
        try:
            self.wfile.write(data)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
            return False


class LoopbackServer(http.server.ThreadingHTTPServer):
    """A loopback-only fixture server with in-memory, input-free evidence."""

    daemon_threads = True
    block_on_close = False  # stop() drains admitted requests with a deadline.
    api_key = TEST_API_KEY
    # Answer Codex's own model list the way the service does for a key without
    # GPT models. Setup then writes the list Codex reads, next to its settings.
    serves_codex_list = False

    def server_bind(self) -> None:
        # `http.server.HTTPServer.server_bind` resolves the bound address with
        # `socket.getfqdn`. That reverse lookup blocked for tens of seconds on a
        # hosted macOS runner, longer than the caller's readiness budget, so the
        # fixture stayed silent and the caller timed out. The fixture binds the
        # literal loopback address, and the server name is diagnostic only, so
        # take it from the bound address instead of waiting on the resolver.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def __init__(self, port: int = 0) -> None:
        self.evidence: list[dict[str, Any]] = []
        self._evidence_lock = threading.Lock()
        self._request_condition = threading.Condition()
        self._active_requests: set[socket.socket] = set()
        self._thread: threading.Thread | None = None
        self._evidence_file: Path | None = None
        self._prompts: dict[str, str] = {}
        # The host is always the literal loopback address. Only an in-process
        # caller may pin the port; the CLI never exposes one and the default is
        # still an ephemeral port.
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ValueError("the fixture port must be an integer from 0 to 65535")
        super().__init__((HOST, port), _LoopbackHandler)

    def publish_evidence_to(self, path: Path) -> None:
        self._evidence_file = path
        self._prompts = {
            phase: f"Return the fixed local acknowledgment. Do not use tools. Local ID: {secrets.token_hex(16)}"
            for phase in ("first", "restarted")
        }
        self._publish([])

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def origin(self) -> str:
        return f"http://{HOST}:{self.port}"

    def fixture_config(self) -> dict[str, Any]:
        return {
            "url": self.origin,
            "anthropic_base_url": self.origin,
            "openai_base_url": self.origin + "/v1",
            "api_key": self.api_key,
            "model": TEST_MODEL,
            "output": TEST_OUTPUT_TEXT,
            "loopback_only": True,
            **({"prompts": self._prompts} if self._prompts else {}),
        }

    def prompt_phase(self, path: str, body: bytes) -> str | None:
        if not self._prompts:
            return None
        turns = json.loads(body).get(
            "messages" if path in (MESSAGES_PATH, CHAT_COMPLETIONS_PATH) else "input"
        )
        if path == RESPONSES_PATH and isinstance(turns, str):
            texts = [turns]
        elif isinstance(turns, list):
            texts = []
            for turn in turns:
                if not isinstance(turn, dict) or turn.get("role") != "user":
                    continue
                content = turn.get("content")
                if isinstance(content, str):
                    texts.append(content)
                elif isinstance(content, list):
                    block_type = "text" if path == MESSAGES_PATH else "input_text"
                    texts.extend(block.get("text") for block in content
                                 if isinstance(block, dict) and block.get("type") == block_type)
        else:
            return None
        matches = [phase for phase, prompt in self._prompts.items() if prompt in texts]
        return matches[0] if len(matches) == 1 else None

    def _publish(self, rows: list[dict[str, Any]]) -> None:
        if self._evidence_file is not None:
            if HAS_O_NOFOLLOW:
                pending = self._evidence_file.with_suffix(".pending")
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
            else:
                # Windows has no O_NOFOLLOW. A unique O_EXCL pending file in
                # the same protected fixture directory never opens an existing
                # file or link, so the final replace cannot clobber a followed
                # target. POSIX keeps its reviewed O_NOFOLLOW path unchanged.
                pending = self._evidence_file.with_name(
                    self._evidence_file.name + ".pending." + secrets.token_hex(8)
                )
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
            fd = os.open(pending, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                json.dump(rows, target, separators=(",", ":"))
                target.flush()
                os.fsync(target.fileno())
            pending.replace(self._evidence_file)

    def record(self, evidence: dict[str, Any], phase: str | None = None) -> None:
        with self._evidence_lock:
            if self._evidence_file is not None:
                evidence = dict(evidence, request_id=len(self.evidence) + 1, phase=phase)
                self._publish([*self.evidence, evidence])
            self.evidence.append(evidence)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        # Register before dispatch: the worker may not run until after shutdown.
        with self._request_condition:
            self._active_requests.add(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_finished(request)
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_finished(request)

    def _request_finished(self, request: socket.socket) -> None:
        with self._request_condition:
            self._active_requests.remove(request)
            self._request_condition.notify_all()

    def start(self) -> "LoopbackServer":
        self._thread = threading.Thread(
            target=self.serve_forever,
            kwargs={"poll_interval": 0.01},
            name="alloto-loopback",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        """Close the listener and drain handlers, or raise without a settled ledger."""
        if self._thread is not None:
            self.shutdown()
            self._thread.join(timeout=5)
            self.server_close()
            self._thread = None
        with self._request_condition:
            if self._request_condition.wait_for(
                lambda: not self._active_requests, timeout=HANDLER_DRAIN_TIMEOUT_SECONDS
            ):
                return
            pending = tuple(self._active_requests)
        for request in pending:
            with suppress(OSError):
                request.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                self.close_request(request)
        raise TimeoutError("loopback fixture handlers did not drain")


class ManualWindowServer(LoopbackServer):
    """The manual window fixture only; this public input is not a credential."""

    api_key = "alloto-public-manual-window-fixture-not-a-credential"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-file", type=Path)
    args = parser.parse_args()
    server = LoopbackServer()
    if args.evidence_file is not None:
        server.publish_evidence_to(args.evidence_file)
    print(json.dumps(server.fixture_config(), sort_keys=True), flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
