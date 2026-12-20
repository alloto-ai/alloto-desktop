#!/usr/bin/env python3
"""Offline tests for the installed interaction loopback fixture.

Nothing here launches the app, mounts a DMG, opens a window, or touches a real
credential. The fixture binds 127.0.0.1 on an ephemeral test-chosen port, and
the checks prove it records booleans only and never echoes the synthetic key.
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


class LoopbackFixtureTests(unittest.TestCase):
    def start(self, port: int, log: Path) -> subprocess.Popen[bytes]:
        process = subprocess.Popen(
            [sys.executable, "-B", str(FIXTURE), "--port", str(port), "--log", str(log)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self.stop, process)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if log.exists() and read_log(log).get("listening") == "true":
                return process
            if process.poll() is not None:
                raise AssertionError(
                    f"fixture exited early: {process.stderr.read().decode(errors='replace')}"
                )
            time.sleep(0.05)
        raise AssertionError("fixture did not record listening=true")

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
    ) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            headers = {"Connection": "close"}
            if authorization is not None:
                headers["Authorization"] = authorization
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_one_matching_get_is_recorded_with_booleans_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            status, body = self.request(port, authorization=expected)
            self.assertEqual(status, 200)
            self.assertEqual(body, FIXTURE_MODULE.MODELS)
            record = read_log(log)
            self.assertEqual(record["requests"], "1")
            self.assertEqual(record["method"], "GET")
            self.assertEqual(record["path"], "/v1/models")
            self.assertEqual(record["host"], f"127.0.0.1:{port}")
            self.assertEqual(record["host_matches"], "true")
            self.assertEqual(record["authorization_matches"], "true")
            self.assertNotIn(FIXTURE_MODULE.EXPECTED_KEY, log.read_text(encoding="utf-8"))
            self.assertNotIn("Bearer ", log.read_text(encoding="utf-8"))

    def test_a_second_request_is_counted_but_never_rewrites_the_first_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            self.assertEqual(self.request(port, authorization=expected)[0], 200)
            self.assertEqual(self.request(port, authorization=expected)[0], 200)
            record = read_log(log)
            self.assertEqual(record["requests"], "2")
            self.assertEqual(record["path"], "/v1/models")
            self.assertEqual(record["authorization_matches"], "true")

    def test_a_wrong_bearer_fails_the_boolean_without_recording_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            status, _ = self.request(port, authorization="Bearer not-the-fixture-key")
            self.assertEqual(status, 200, "the fixture proves the mismatch, it does not gate the app")
            record = read_log(log)
            self.assertEqual(record["requests"], "1")
            self.assertEqual(record["authorization_matches"], "false")
            self.assertNotIn("not-the-fixture-key", log.read_text(encoding="utf-8"))

    def test_a_wrong_path_is_404_and_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "fixture.log"
            port = free_port()
            self.start(port, log)
            expected = f"Bearer {FIXTURE_MODULE.EXPECTED_KEY}"
            status, body = self.request(port, path="/v1/other", authorization=expected)
            self.assertEqual(status, 404)
            self.assertEqual(body, b"")
            record = read_log(log)
            self.assertEqual(record["path"], "/v1/other")
            self.assertEqual(record["requests"], "1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
