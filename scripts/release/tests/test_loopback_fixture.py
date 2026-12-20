#!/usr/bin/env python3
"""Offline tests for the installed interaction loopback fixture.

Nothing here launches the app, mounts a DMG, opens a window, or touches a real
credential. The fixture binds 127.0.0.1 on an ephemeral test-chosen port, and
the checks prove it records allowlisted booleans/counts only, counts malformed
and non-GET attempts, and never echoes the synthetic key or raw headers.
"""

from __future__ import annotations

import http.client
import importlib.util
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "loopback_fixture.py"


def load_fixture():
    spec = importlib.util.spec_from_file_location("alloto_loopback_fixture", FIXTURE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIXTURE_MODULE = load_fixture()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_log(path: Path) -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in path.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )


def wait_for_log(path: Path, **expected: str) -> dict[str, str]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists():
            record = read_log(path)
            if all(record.get(key) == value for key, value in expected.items()):
                return record
        time.sleep(0.02)
    raise AssertionError(f"log did not reach {expected}: {read_log(path) if path.exists() else None}")


class LoopbackFixtureTests(unittest.TestCase):
    def start(self, port: int, log: Path) -> subprocess.Popen[bytes]:
        process = subprocess.Popen(
            [sys.executable, "-B", str(FIXTURE), "--port", str(port), "--log", str(log)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self.stop, process)
        wait_for_log(log, listening="true", attempts="0", requests="0")
        return process

    @staticmethod
    def stop(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()

    def request(
        self,
        port: int,
        path: str = "/v1/models",
        authorization: str | None = None,
        method: str = "GET",
    ) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            headers = {"Connection": "close"}
            if authorization is not None:
                headers["Authorization"] = authorization
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_one_matching_get_is_recorded_with_booleans_and_counts_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            status, body = self.request(port, authorization=expected)
            self.assertEqual(status, 200)
            self.assertEqual(body, FIXTURE_MODULE.MODELS)
            record = wait_for_log(log, attempts="1", requests="1")
            self.assertEqual(record["malformed"], "false")
            self.assertEqual(record["method_get"], "true")
            self.assertEqual(record["path_models"], "true")
            self.assertEqual(record["host_matches"], "true")
            self.assertEqual(record["authorization_matches"], "true")
            text = log.read_text(encoding="utf-8")
            self.assertNotIn(FIXTURE_MODULE.EXPECTED_KEY, text)
            self.assertNotIn("Bearer ", text)
            self.assertNotIn("127.0.0.1", text)
            self.assertNotIn("/v1/models", text)

    def test_a_second_request_is_counted_but_never_rewrites_the_first_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            self.assertEqual(self.request(port, authorization=expected)[0], 200)
            self.assertEqual(self.request(port, authorization=expected)[0], 200)
            record = wait_for_log(log, attempts="2", requests="2")
            self.assertEqual(record["path_models"], "true")
            self.assertEqual(record["authorization_matches"], "true")

    def test_final_counts_remain_after_the_fixture_stops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            process = self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            self.assertEqual(self.request(port, authorization=expected)[0], 200)
            wait_for_log(log, attempts="1", requests="1")
            self.stop(process)
            record = read_log(log)
            self.assertEqual(record["attempts"], "1")
            self.assertEqual(record["requests"], "1")
            self.assertEqual(record["malformed"], "false")
            self.assertEqual(record["authorization_matches"], "true")

    def test_a_wrong_bearer_fails_the_boolean_without_recording_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            status, _ = self.request(port, authorization="Bearer not-the-fixture-key")
            self.assertEqual(status, 200, "the fixture proves the mismatch, it does not gate the app")
            record = wait_for_log(log, attempts="1", requests="1")
            self.assertEqual(record["authorization_matches"], "false")
            text = log.read_text(encoding="utf-8")
            self.assertNotIn("not-the-fixture-key", text)

    def test_a_wrong_path_is_404_and_records_a_false_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            status, body = self.request(port, path="/v1/other", authorization=expected)
            self.assertEqual(status, 404)
            self.assertEqual(body, b"")
            record = wait_for_log(log, attempts="1", requests="1")
            self.assertEqual(record["path_models"], "false")
            self.assertNotIn("/v1/other", log.read_text(encoding="utf-8"))

    def test_a_non_get_is_counted_and_fails_the_method_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            status, _ = self.request(port, authorization=expected, method="POST")
            self.assertEqual(status, 405)
            record = wait_for_log(log, attempts="1", requests="1")
            self.assertEqual(record["method_get"], "false")

    def test_a_malformed_request_is_counted_as_an_attempt_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"THIS IS NOT A VALID REQUEST\r\n\r\n")
                try:
                    sock.recv(1024)
                except OSError:
                    pass
            record = wait_for_log(log, attempts="1")
            self.assertEqual(record["requests"], "0")
            self.assertEqual(record["malformed"], "true")
            self.assertEqual(record["method_get"], "false")
            self.assertEqual(record["path_models"], "false")
            self.assertEqual(record["authorization_matches"], "false")


if __name__ == "__main__":
    unittest.main(verbosity=2)