"""Synthetic tests for the Round 4 A2 immutable registry intake.

These tests never fetch, download a real archive, build, run Cargo/Git, use
sandbox-exec, create accounts, or execute candidate code.  They check the
reviewed #42 pin, URL derivation, origin and redirect policy, proxy/auth/cookie
absence, byte/hash bounds, launch refusal, report limits and the workflow
contract with temporary synthetic paths only.
"""

from __future__ import annotations

import copy
import hashlib
import http.client
import io
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.request
from email.message import Message
from pathlib import Path
from urllib.response import addinfourl
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

INVENTORY_MODULE_SHA256 = (
    "99989af0d35ad862986a2c65dfa66308ea9258125f599c18cde5ec25bfc6dc7f"
)
HISTORICAL_REGISTRY_SET_SHA256 = (
    "eb7114039ce94ee2b2dedaa633ff3f978fa82c33406b48e6d32cc632f5288b7d"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_pinned_file(path: Path, expected_sha256: str) -> bytes:
    data = path.read_bytes()
    actual = sha256_bytes(data)
    assert actual == expected_sha256, f"pinned bytes changed: {path.name}"
    return data


def load_module(name: str, path: Path):
    data = path.read_bytes()
    code = compile(data, str(path), "exec")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    exec(code, module.__dict__)
    return module


# The ordinary tests must not import or execute #42 until its exact pinned
# bytes have been checked.  The intake module repeats the same check before
# loading it from those bytes.
verify_pinned_file(HERE / "d1_dependency_inputs.py", INVENTORY_MODULE_SHA256)
intake = load_module("d1_registry_intake", HERE / "d1_registry_intake.py")


def synthetic_entry(index: int = 0) -> dict:
    return {
        "name": f"crate-{index:03d}",
        "version": "1.0.0",
        "kind": "registry",
        "source": intake.inventory.REGISTRY_ORIGIN,
        "checksum": f"{index:064x}",
        "commit": None,
        "dependencies": [],
    }


def synthetic_ledger(count: int = 638) -> dict:
    return {
        "schema": 1,
        "lock_sha256": intake.REVIEWED_LOCK_SHA256,
        "ledger_sha256": intake.REVIEWED_LEDGER_SHA256,
        "origins": {
            "registry": [intake.inventory.REGISTRY_ORIGIN],
            "git": [
                {
                    "url": intake.inventory.GIT_ORIGIN_URL,
                    "rev": intake.inventory.GIT_ORIGIN_REV,
                }
            ],
            "workspace": [
                {"name": name, "version": version}
                for name, version in sorted(intake.inventory.WORKSPACE_PACKAGES)
            ],
        },
        "counts": {"packages": 659, "registry": 638, "git": 18, "workspace": 3},
        "packages": [synthetic_entry(index) for index in range(count)],
    }


def private_sink_root(raw: str, name: str = "sink") -> Path:
    root = Path(raw) / name
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    return root


def retention_artifact(index: int, payload: bytes) -> tuple[dict, bytes]:
    entry = synthetic_entry(index)
    entry["checksum"] = sha256_bytes(payload)
    artifact = {
        "name": entry["name"],
        "version": entry["version"],
        "checksum": entry["checksum"],
        "url": intake.artifact_url(entry),
    }
    return artifact, payload


GUARD_ENVIRON = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW_REF": (
        "alloto-ai/alloto-desktop/.github/workflows/"
        "d1-registry-intake.yml@refs/heads/main"
    ),
    "GITHUB_WORKFLOW": "d1-registry-intake",
    "GITHUB_SHA": "a" * 64,
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "macOS",
    "RUNNER_ARCH": "ARM64",
}


class ReusePinTests(unittest.TestCase):
    def test_reviewed_42_module_pin_matches(self):
        verify_pinned_file(
            HERE / "d1_dependency_inputs.py", intake.INVENTORY_MODULE_SHA256
        )
        self.assertEqual(intake.INVENTORY_MODULE_SHA256, INVENTORY_MODULE_SHA256)
        self.assertEqual(
            intake.inventory.REVIEWED_LOCK_SHA256, intake.REVIEWED_LOCK_SHA256
        )
        self.assertEqual(
            intake.inventory.REVIEWED_LEDGER_SHA256, intake.REVIEWED_LEDGER_SHA256
        )
        self.assertEqual(
            intake.inventory.REVIEWED_COUNTS, intake.REVIEWED_COUNTS
        )

    def test_baseline_is_the_pinned_ledger(self):
        ledger = intake.verify_reviewed_baseline()
        self.assertEqual(ledger["lock_sha256"], intake.REVIEWED_LOCK_SHA256)
        self.assertEqual(ledger["ledger_sha256"], intake.REVIEWED_LEDGER_SHA256)
        self.assertEqual(
            ledger["counts"],
            {"packages": 659, "registry": 638, "git": 18, "workspace": 3},
        )
        registry = [
            entry for entry in ledger["packages"] if entry["kind"] == "registry"
        ]
        self.assertEqual(len(registry), 638)
        self.assertTrue(
            all(
                entry["source"] == intake.inventory.REGISTRY_ORIGIN
                and re.fullmatch(r"[0-9a-f]{64}", entry["checksum"])
                for entry in registry
            )
        )

    def test_ordinary_tests_verify_42_bytes_before_exec(self):
        text = (HERE / "test_d1_registry_intake.py").read_text(encoding="utf-8")
        self.assertLess(
            text.index("verify_pinned_file(HERE / \"d1_dependency_inputs.py\""),
            text.index('intake = load_module("d1_registry_intake"'),
        )
        script = (HERE / "d1_registry_intake.py").read_text(encoding="utf-8")
        self.assertLess(
            script.index("def load_verified_module("),
            script.index("inventory = load_verified_module("),
        )
        self.assertLess(
            script.index("inventory = load_verified_module("),
            script.index("def verify_baseline_pins("),
        )


class UrlTests(unittest.TestCase):
    def test_registry_urls_are_exact_lower_case_fixed_origin(self):
        artifacts = intake.plan_registry_artifacts(intake.verify_reviewed_baseline())
        self.assertEqual(len(artifacts), 638)
        self.assertEqual(
            artifacts,
            sorted(artifacts, key=lambda artifact: (artifact["name"], artifact["version"])),
        )
        self.assertEqual(len({(a["name"], a["version"]) for a in artifacts}), 638)
        self.assertEqual(len({a["checksum"] for a in artifacts}), 638)
        pattern = re.compile(
            r"^https://static\.crates\.io/crates/"
            r"[a-z0-9_-]+/[a-z0-9_-]+-[0-9a-z.+-]+\.crate$"
        )
        for artifact in artifacts:
            self.assertRegex(artifact["url"], pattern)
            self.assertEqual(artifact["url"], artifact["url"].lower())
            self.assertEqual(
                intake.require_approved_artifact_url(artifact["url"]),
                artifact["url"],
            )

    def test_url_derivation_rejects_unscoped_or_unsafe_identities(self):
        good = synthetic_entry()
        for name in (
            "Cfg-if",
            "-cfg",
            "cfg/if",
            "cfg%2fif",
            "cfg if",
            ".",
            "a" * 65,
            "",
        ):
            with self.subTest(name=name):
                entry = dict(good)
                entry["name"] = name
                with self.assertRaises(intake.PreflightError):
                    intake.artifact_url(entry)
        for version in (
            "1.0",
            "1.0.0/",
            "1.0.0?x",
            "1.0.0#x",
            "1.0.0%2e",
            "1.0.0..",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-RC1",
            "1.0.0-alpha..1",
            "",
        ):
            with self.subTest(version=version):
                entry = dict(good)
                entry["version"] = version
                with self.assertRaises(intake.PreflightError):
                    intake.artifact_url(entry)
        for field, value in (
            ("kind", "git"),
            ("source", "registry+https://example.invalid/index"),
        ):
            with self.subTest(field=field):
                entry = dict(good)
                entry[field] = value
                with self.assertRaises(intake.PreflightError):
                    intake.artifact_url(entry)

    def test_approved_url_rejects_non_https_origin_userinfo_port_query_fragment(self):
        good = intake.artifact_url(synthetic_entry())
        for url in (
            good.replace("https://", "http://", 1),
            good.replace("static.crates.io", "static.crates.io.evil", 1),
            good.replace("static.crates.io", "static.crates.io:443", 1),
            good.replace("static.crates.io", "user@static.crates.io", 1),
            good + "?download=1",
            good + "#fragment",
            good.replace("crate-000", "Crate-000", 1),
            good.replace(".crate", "%2ecrate", 1),
            good.replace("/crates/", "/crates/../", 1),
            good.replace("/", "\\", 1),
        ):
            with self.subTest(url=url):
                with self.assertRaises(intake.PreflightError):
                    intake.require_approved_artifact_url(url)

    def test_planned_artifact_rejects_wrong_url_and_checksum(self):
        artifact = intake.plan_registry_artifacts(
            intake.verify_reviewed_baseline()
        )[0]
        mutated = dict(artifact)
        mutated["url"] = "https://static.crates.io/crates/other/other-1.0.0.crate"
        with self.assertRaises(intake.PreflightError):
            intake.validate_artifact(mutated)
        for checksum in ("A" * 64, "a" * 63, "", None):
            with self.subTest(checksum=checksum):
                mutated = dict(artifact)
                mutated["checksum"] = checksum
                with self.assertRaises(intake.PreflightError):
                    intake.validate_artifact(mutated)

    def test_plan_is_order_independent_and_rejects_duplicates_or_count(self):
        ledger = synthetic_ledger()
        artifacts = intake.plan_registry_artifacts(ledger)
        digest = intake.artifacts_digest(artifacts)
        reversed_ledger = dict(ledger)
        reversed_ledger["packages"] = list(reversed(ledger["packages"]))
        self.assertEqual(intake.plan_registry_artifacts(reversed_ledger), artifacts)
        self.assertEqual(intake.artifacts_digest(artifacts), digest)

        duplicate = synthetic_ledger()
        duplicate["packages"] = [synthetic_entry(0)] * 638
        with self.assertRaises(intake.PreflightError):
            intake.plan_registry_artifacts(duplicate)
        short = synthetic_ledger(637)
        with self.assertRaises(intake.PreflightError):
            intake.plan_registry_artifacts(short)


class BaselineTests(unittest.TestCase):
    def test_baseline_rejects_changed_lock_ledger_count_origin_or_class(self):
        ledger = intake.verify_reviewed_baseline()
        mutations = []
        changed = copy.deepcopy(ledger)
        changed["lock_sha256"] = "0" * 64
        mutations.append(("lock", changed))
        changed = copy.deepcopy(ledger)
        changed["ledger_sha256"] = "0" * 64
        mutations.append(("ledger", changed))
        changed = copy.deepcopy(ledger)
        changed["counts"]["registry"] = 637
        mutations.append(("counts", changed))
        changed = copy.deepcopy(ledger)
        changed["origins"]["registry"] = ["registry+https://example.invalid/index"]
        mutations.append(("origin", changed))
        changed = copy.deepcopy(ledger)
        changed["packages"][0]["kind"] = "candidate"
        mutations.append(("class", changed))
        changed = copy.deepcopy(ledger)
        changed["packages"].pop()
        mutations.append(("length", changed))
        changed = copy.deepcopy(ledger)
        changed["packages"][0]["checksum"] = "0" * 64
        mutations.append(("body", changed))
        for label, document in mutations:
            with self.subTest(label=label):
                with self.assertRaises(intake.PreflightError):
                    intake.validate_baseline_ledger(document)

    def test_baseline_pins_are_exact(self):
        pins = intake.verify_baseline_pins()
        self.assertEqual(pins["inventory_module_sha256"], INVENTORY_MODULE_SHA256)
        self.assertEqual(pins["lock_sha256"], intake.REVIEWED_LOCK_SHA256)
        self.assertEqual(pins["ledger_sha256"], intake.REVIEWED_LEDGER_SHA256)
        self.assertEqual(pins["counts"], intake.REVIEWED_COUNTS)

    def test_successor_baseline_reuses_83_ledger_and_full_plan(self):
        ledger = intake.verify_reviewed_baseline()
        self.assertEqual(ledger["lock_sha256"], intake.REVIEWED_LOCK_SHA256)
        self.assertEqual(ledger["ledger_sha256"], intake.REVIEWED_LEDGER_SHA256)
        artifacts = intake.plan_registry_artifacts_from_historical_ledger(ledger)
        self.assertEqual(len(artifacts), 638)
        self.assertEqual(
            intake.artifacts_digest(artifacts), HISTORICAL_REGISTRY_SET_SHA256
        )
        changed = copy.deepcopy(ledger)
        changed["lock_sha256"] = "0" * 64
        with self.assertRaises(intake.PreflightError):
            intake.plan_registry_artifacts_from_historical_ledger(changed)

    def test_baseline_refuses_when_the_83_successor_proof_refuses(self):
        with (
            mock.patch.object(
                intake.inventory,
                "derive_reviewed_ledger",
                side_effect=intake.inventory.LedgerRejected("historical refused"),
            ),
            mock.patch.object(intake, "load_successor_module") as successor,
        ):
            successor.return_value.verified_historical_ledger.side_effect = (
                intake.PreflightError("successor proof refused")
            )
            with self.assertRaises(intake.PreflightError):
                intake.verify_reviewed_baseline()


class LaunchTests(unittest.TestCase):
    def validate(self, **overrides):
        environ = dict(GUARD_ENVIRON)
        environ.update(overrides.pop("environ", {}))
        return intake.validate_launch(
            environ,
            system=overrides.pop("system", "Darwin"),
            machine=overrides.pop("machine", "arm64"),
            euid=overrides.pop("euid", 501),
        )

    def test_exact_official_main_only_hosted_launch_is_accepted(self):
        provenance = self.validate()
        self.assertEqual(provenance["github_sha"], "a" * 64)
        self.assertEqual(provenance["workflow_ref"], intake.WORKFLOW_REF)
        self.assertEqual(provenance["workflow"], "d1-registry-intake")
        self.assertIsNone(provenance["candidate_sha"])
        self.assertFalse(provenance["candidate_code_executed"])

    def test_wrong_platform_arch_user_ref_repo_event_workflow_or_sha_is_refused(self):
        for overrides in (
            {"system": "Linux"},
            {"machine": "x86_64"},
            {"euid": 0},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(intake.PreflightError):
                    self.validate(**overrides)
        for key, value in (
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_REF", "refs/heads/feature"),
            ("GITHUB_REPOSITORY", "other/repo"),
            ("GITHUB_ACTIONS", "false"),
            ("GITHUB_WORKFLOW_REF", "other/repo/workflow.yml@refs/heads/main"),
            ("GITHUB_WORKFLOW", "other-workflow"),
            ("GITHUB_SHA", "a" * 40),
            ("GITHUB_SHA", "short"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("RUNNER_OS", "Linux"),
            ("RUNNER_ARCH", "X64"),
        ):
            with self.subTest(key=key):
                with self.assertRaises(intake.PreflightError):
                    self.validate(environ={key: value})


class TlsTests(unittest.TestCase):
    overrides = {
        "SSL_CERT_FILE": "/nonexistent/ca.pem",
        "SSL_CERT_DIR": "/nonexistent/certs",
        "SSLKEYLOGFILE": "/nonexistent/keylog.txt",
    }

    def test_fixed_tls_context_ignores_override_env_before_creation(self):
        seen: dict[str, str | None] = {}
        real_create = ssl.create_default_context

        def create(*args, **kwargs):
            seen.update(
                {
                    name: os.environ.get(name)
                    for name in intake.TLS_ENVIRONMENT_OVERRIDES
                }
            )
            return real_create(*args, **kwargs)

        with mock.patch.dict(os.environ, self.overrides, clear=False):
            with mock.patch.object(
                intake.ssl, "create_default_context", side_effect=create
            ):
                context = intake.fixed_tls_context()
            self.assertEqual(
                {name: os.environ.get(name) for name in self.overrides},
                self.overrides,
            )
        self.assertEqual(
            seen,
            {name: None for name in intake.TLS_ENVIRONMENT_OVERRIDES},
        )
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertIsNone(getattr(context, "keylog_filename", None))

    def test_fixed_tls_context_fails_closed_without_weakening(self):
        for error in (ssl.SSLError("boom"), OSError("boom"), ValueError("boom")):
            with (
                self.subTest(error=type(error).__name__),
                mock.patch.object(
                    intake.ssl, "create_default_context", side_effect=error
                ),
                self.assertRaisesRegex(intake.PreflightError, "refusing"),
            ):
                intake.fixed_tls_context()

        real_create = ssl.create_default_context

        def no_verify():
            context = real_create()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context

        with (
            mock.patch.object(
                intake.ssl, "create_default_context", side_effect=no_verify
            ),
            self.assertRaisesRegex(intake.PreflightError, "certificate verification"),
        ):
            intake.fixed_tls_context()

        def no_hostname():
            context = real_create()
            context.check_hostname = False
            return context

        with (
            mock.patch.object(
                intake.ssl, "create_default_context", side_effect=no_hostname
            ),
            self.assertRaisesRegex(intake.PreflightError, "hostname verification"),
        ):
            intake.fixed_tls_context()

    def test_downloader_uses_the_fixed_https_handler(self):
        with mock.patch.dict(os.environ, self.overrides, clear=False):
            opener = intake.build_downloader()
        fixed = [
            handler
            for handler in opener.handlers
            if isinstance(handler, intake.FixedHTTPSHandler)
        ]
        self.assertEqual(len(fixed), 1)
        self.assertIsInstance(fixed[0], urllib.request.HTTPSHandler)
        self.assertFalse(
            any(
                type(handler) is urllib.request.HTTPSHandler
                for handler in opener.handlers
            )
        )
        context = fixed[0]._context
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertIsNone(getattr(context, "keylog_filename", None))


class DownloadTests(unittest.TestCase):
    payload = b"synthetic registry archive\n"

    def response(
        self,
        url: str,
        *,
        location: str | None = None,
        status: int = 200,
        content_length=None,
        payload: bytes | None = None,
    ):
        headers = Message()
        if location is not None:
            headers["Location"] = location
        if content_length is not None:
            if isinstance(content_length, (list, tuple)):
                for value in content_length:
                    headers.add_header("Content-Length", str(value))
            else:
                headers["Content-Length"] = str(content_length)
        result = addinfourl(
            io.BytesIO(self.payload if payload is None else payload),
            headers,
            url,
            status if location is None else 302,
        )
        result.msg = "Found" if location is not None else "OK"
        return result

    def broken_response(self, url: str, error: Exception):
        class BrokenFile:
            def __init__(self):
                self.closed = False

            def read(self, *args):
                raise error

            def close(self):
                self.closed = True

        result = addinfourl(BrokenFile(), Message(), url, 200)
        result.msg = "OK"
        return result

    def artifact(self, *, checksum: str | None = None):
        entry = synthetic_entry(0)
        return {
            "name": entry["name"],
            "version": entry["version"],
            "checksum": sha256_bytes(self.payload) if checksum is None else checksum,
            "url": intake.artifact_url(entry),
        }

    def test_unapproved_origin_is_rejected_before_transport(self):
        artifact = self.artifact()
        for url in (
            "http://static.crates.io/crates/crate-000/crate-000-1.0.0.crate",
            "https://unapproved.invalid/crates/crate-000/crate-000-1.0.0.crate",
            artifact["url"].replace("crate-000", "Crate-000", 1),
        ):
            with (
                self.subTest(url=url),
                mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    side_effect=AssertionError("unapproved request"),
                ),
                self.assertRaises(intake.PreflightError),
            ):
                mutated = dict(artifact)
                mutated["url"] = url
                intake.download_registry_artifact(
                    artifact=mutated,
                    opener=intake.build_downloader(),
                    max_bytes=1024,
                )

    def test_redirect_is_not_followed(self):
        artifact = self.artifact()
        opened: list[str] = []

        def transport(_, request, **kwargs):
            opened.append(request.full_url)
            return self.response(
                request.full_url, location="https://unapproved.invalid/archive"
            )

        with (
            mock.patch.object(
                urllib.request.AbstractHTTPHandler, "do_open", side_effect=transport
            ),
            self.assertRaisesRegex(intake.PreflightError, "download"),
        ):
            intake.download_registry_artifact(
                artifact=artifact,
                opener=intake.build_downloader(),
                max_bytes=1024,
            )
        self.assertEqual(opened, [artifact["url"]])

    def test_checksum_bytes_empty_status_and_response_url_bounds(self):
        for checksum, limit, error in (
            (sha256_bytes(self.payload), len(self.payload), None),
            ("0" * 64, len(self.payload), "checksum"),
            (sha256_bytes(self.payload), len(self.payload) - 1, "exceeded"),
        ):
            with self.subTest(error=error):
                artifact = self.artifact(checksum=checksum)
                with mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    side_effect=lambda _, request, **kwargs: self.response(
                        request.full_url
                    ),
                ):
                    if error:
                        with self.assertRaisesRegex(intake.PreflightError, error):
                            intake.download_registry_artifact(
                                artifact=artifact,
                                opener=intake.build_downloader(),
                                max_bytes=limit,
                            )
                    else:
                        info = intake.download_registry_artifact(
                            artifact=artifact,
                            opener=intake.build_downloader(),
                            max_bytes=limit,
                        )
                        self.assertEqual(info["sha256"], checksum)
                        self.assertEqual(info["bytes"], len(self.payload))
                        self.assertEqual(info["url"], artifact["url"])
        artifact = self.artifact()
        empty = dict(artifact)
        empty["checksum"] = sha256_bytes(b"")
        with (
            mock.patch.object(
                urllib.request.AbstractHTTPHandler,
                "do_open",
                side_effect=lambda _, request, **kwargs: self.response(
                    request.full_url, payload=b""
                ),
            ),
            self.assertRaisesRegex(intake.PreflightError, "empty"),
        ):
            intake.download_registry_artifact(
                artifact=empty, opener=intake.build_downloader(), max_bytes=1024
            )
        with (
            mock.patch.object(
                urllib.request.AbstractHTTPHandler,
                "do_open",
                side_effect=lambda _, request, **kwargs: self.response(
                    "https://static.crates.io/crates/other/other-1.0.0.crate"
                ),
            ),
            self.assertRaisesRegex(intake.PreflightError, "response URL"),
        ):
            intake.download_registry_artifact(
                artifact=artifact, opener=intake.build_downloader(), max_bytes=1024
            )
        with (
            mock.patch.object(
                urllib.request.AbstractHTTPHandler,
                "do_open",
                side_effect=lambda _, request, **kwargs: self.response(
                    request.full_url, status=206
                ),
            ),
            self.assertRaisesRegex(intake.PreflightError, "status"),
        ):
            intake.download_registry_artifact(
                artifact=artifact, opener=intake.build_downloader(), max_bytes=1024
            )

    def test_content_length_shortfall_and_framing_errors_fail_bounded(self):
        artifact = self.artifact()
        matching = len(self.payload)
        for content_length, error in (
            (matching, None),
            (matching + 5, "truncated"),
            ("not-a-number", "invalid Content-Length"),
            ([str(matching), str(matching)], "multiple Content-Length"),
        ):
            with self.subTest(content_length=content_length):
                with mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    side_effect=lambda _, request, **kwargs: self.response(
                        request.full_url, content_length=content_length
                    ),
                ):
                    if error:
                        with self.assertRaisesRegex(
                            intake.PreflightError,
                            f"{error}.*crate-000 1\\.0\\.0",
                        ):
                            intake.download_registry_artifact(
                                artifact=artifact,
                                opener=intake.build_downloader(),
                                max_bytes=1024,
                            )
                    else:
                        info = intake.download_registry_artifact(
                            artifact=artifact,
                            opener=intake.build_downloader(),
                            max_bytes=1024,
                        )
                        self.assertEqual(info["bytes"], matching)
        with (
            mock.patch.object(
                urllib.request.AbstractHTTPHandler,
                "do_open",
                side_effect=lambda _, request, **kwargs: self.response(
                    request.full_url, content_length=2048
                ),
            ),
            self.assertRaisesRegex(
                intake.PreflightError,
                "exceeded its byte bound.*crate-000 1\\.0\\.0",
            ),
        ):
            intake.download_registry_artifact(
                artifact=artifact,
                opener=intake.build_downloader(),
                max_bytes=1024,
            )
        for error, expected in (
            (
                http.client.IncompleteRead(b"partial", matching),
                "HTTP framing error.*crate-000 1\\.0\\.0.*IncompleteRead",
            ),
            (
                http.client.BadStatusLine("bad"),
                "HTTP framing error.*crate-000 1\\.0\\.0.*BadStatusLine",
            ),
            (
                ConnectionResetError(54, "reset"),
                "could not download registry archive.*crate-000 1\\.0\\.0.*ConnectionResetError",
            ),
        ):
            with (
                self.subTest(error=type(error).__name__),
                mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    side_effect=lambda _, request, error=error, **kwargs: self.broken_response(
                        request.full_url, error
                    ),
                ),
                self.assertRaisesRegex(intake.PreflightError, expected),
            ):
                intake.download_registry_artifact(
                    artifact=artifact,
                    opener=intake.build_downloader(),
                    max_bytes=1024,
                )

    def test_opener_has_no_ambient_proxy_or_credential_handler(self):
        with mock.patch.dict(
            os.environ,
            {
                "HTTP_PROXY": "http://proxy.invalid:8080",
                "HTTPS_PROXY": "http://proxy.invalid:8080",
                "ALL_PROXY": "http://proxy.invalid:8080",
                "SSL_CERT_FILE": "/nonexistent/ca.pem",
                "SSL_CERT_DIR": "/nonexistent/certs",
                "SSLKEYLOGFILE": "/nonexistent/keylog.txt",
            },
        ):
            opener = intake.build_downloader()
        proxies = [
            handler
            for handler in opener.handlers
            if isinstance(handler, urllib.request.ProxyHandler)
        ]
        self.assertTrue(all(handler.proxies == {} for handler in proxies))
        for handler_type in (
            urllib.request.HTTPBasicAuthHandler,
            urllib.request.HTTPDigestAuthHandler,
            urllib.request.ProxyBasicAuthHandler,
            urllib.request.ProxyDigestAuthHandler,
            urllib.request.HTTPCookieProcessor,
        ):
            self.assertFalse(
                any(isinstance(handler, handler_type) for handler in opener.handlers)
            )

    def test_request_carries_only_the_fixed_user_agent(self):
        artifact = self.artifact()
        seen: dict[str, str] = {}
        seen_urls: list[str] = []

        def transport(_, request, **kwargs):
            seen_urls.append(request.full_url)
            seen.update(
                {key.lower(): value for key, value in request.header_items()}
            )
            return self.response(request.full_url)

        with (
            mock.patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://proxy.invalid:8080",
                    "HTTPS_PROXY": "http://proxy.invalid:8080",
                    "ALL_PROXY": "http://proxy.invalid:8080",
                    "SSL_CERT_FILE": "/nonexistent/ca.pem",
                    "SSL_CERT_DIR": "/nonexistent/certs",
                    "SSLKEYLOGFILE": "/nonexistent/keylog.txt",
                },
            ),
            mock.patch.object(
                urllib.request.AbstractHTTPHandler, "do_open", side_effect=transport
            ),
        ):
            intake.download_registry_artifact(
                artifact=artifact,
                opener=intake.build_downloader(),
                max_bytes=1024,
            )
        # urllib adds the mandatory Host header; no credential, cookie, proxy
        # or content header is present, and the request never uses the env proxy.
        self.assertEqual(seen_urls, [artifact["url"]])
        self.assertEqual(
            seen,
            {"host": "static.crates.io", "user-agent": intake.USER_AGENT},
        )

    def test_verified_bytes_are_handed_to_a_private_sink(self):
        artifact = self.artifact()
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = intake.VerifiedArtifactSink(root)
            self.addCleanup(sink.close)
            sink.bind([artifact])
            with mock.patch.object(
                urllib.request.AbstractHTTPHandler,
                "do_open",
                side_effect=lambda _, request, **kwargs: self.response(
                    request.full_url
                ),
            ):
                info = intake.download_registry_artifact(
                    artifact=artifact,
                    opener=intake.build_downloader(),
                    max_bytes=1024,
                    sink=sink,
                )
            self.assertEqual(
                info,
                {
                    "name": artifact["name"],
                    "version": artifact["version"],
                    "url": artifact["url"],
                    "sha256": artifact["checksum"],
                    "bytes": len(self.payload),
                },
            )
            record = root / f"{artifact['name']}-{artifact['version']}.crate"
            self.assertEqual(record.read_bytes(), self.payload)
            self.assertEqual(sink.count, 1)
            self.assertEqual(sink.bytes, len(self.payload))
            self.assertEqual(
                sink.records,
                (
                    {
                        "name": artifact["name"],
                        "version": artifact["version"],
                        "sha256": artifact["checksum"],
                        "bytes": len(self.payload),
                    },
                ),
            )

    def test_mismatch_or_short_read_never_commits_a_sink_record(self):
        for mutation in ("checksum", "truncated"):
            with self.subTest(mutation=mutation):
                artifact = self.artifact(
                    checksum="0" * 64 if mutation == "checksum" else None
                )
                with tempfile.TemporaryDirectory() as raw:
                    root = private_sink_root(raw)
                    sink = intake.VerifiedArtifactSink(root)
                    self.addCleanup(sink.close)
                    sink.bind([artifact])
                    with (
                        mock.patch.object(
                            urllib.request.AbstractHTTPHandler,
                            "do_open",
                            side_effect=lambda _, request, **kwargs: self.response(
                                request.full_url,
                                content_length=(
                                    len(self.payload) + 5
                                    if mutation == "truncated"
                                    else None
                                ),
                            ),
                        ),
                        self.assertRaises(intake.PreflightError),
                    ):
                        intake.download_registry_artifact(
                            artifact=artifact,
                            opener=intake.build_downloader(),
                            max_bytes=1024,
                            sink=sink,
                        )
                    self.assertEqual(os.listdir(root), [])
                    self.assertEqual(sink.count, 0)
                    self.assertEqual(sink.bytes, 0)


    def test_sink_rejects_oversized_retention_bounds_before_transport(self):
        artifact = self.artifact()
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = intake.VerifiedArtifactSink(root)
            self.addCleanup(sink.close)
            sink.bind([artifact])
            opened = []

            def transport(_, request, **kwargs):
                opened.append(request.full_url)
                return self.response(request.full_url)

            with mock.patch.object(
                urllib.request.AbstractHTTPHandler, "do_open", side_effect=transport
            ):
                with self.assertRaisesRegex(
                    intake.PreflightError, "per-file cap"
                ):
                    intake.download_registry_artifact(
                        artifact=artifact,
                        opener=intake.build_downloader(),
                        max_bytes=intake.MAX_ARCHIVE_BYTES + 1,
                        sink=sink,
                    )
            self.assertEqual(opened, [])
            self.assertEqual(os.listdir(root), [])
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = intake.VerifiedArtifactSink(root, max_total_bytes=1)
            self.addCleanup(sink.close)
            sink.bind([artifact])
            opened = []

            def transport(_, request, **kwargs):
                opened.append(request.full_url)
                return self.response(request.full_url)

            with mock.patch.object(
                urllib.request.AbstractHTTPHandler, "do_open", side_effect=transport
            ):
                with self.assertRaisesRegex(
                    intake.PreflightError, "sink budget"
                ):
                    intake.download_registry_artifact(
                        artifact=artifact,
                        opener=intake.build_downloader(),
                        max_bytes=1024,
                        sink=sink,
                    )
            self.assertEqual(opened, [])
            self.assertEqual(os.listdir(root), [])

    def test_undeclared_retention_reads_at_most_budget_plus_one_probe(self):
        artifact = self.artifact()
        reads = []

        class RecordingBody(io.BytesIO):
            def read(self, size):
                chunk = super().read(size)
                reads.append(len(chunk))
                return chunk

        body = RecordingBody(self.payload)
        response = addinfourl(body, Message(), artifact["url"], 200)
        response.msg = "OK"
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = intake.VerifiedArtifactSink(root, max_total_bytes=3)
            self.addCleanup(sink.close)
            sink.bind([artifact])
            with (
                mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    return_value=response,
                ),
                self.assertRaisesRegex(
                    intake.PreflightError, "exceeded its byte bound"
                ),
            ):
                intake.download_registry_artifact(
                    artifact=artifact,
                    opener=intake.build_downloader(),
                    max_bytes=3,
                    sink=sink,
                )
            self.assertEqual(sum(reads), 4)
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(sink.count, 0)


class VerifiedArtifactSinkTests(unittest.TestCase):
    def sink(self, root, **kwargs):
        sink = intake.VerifiedArtifactSink(root, **kwargs)
        self.addCleanup(sink.close)
        return sink

    def test_sink_requires_an_empty_private_owned_directory(self):
        artifact, _ = retention_artifact(0, b"crate bytes\n")
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            os.chmod(root, 0o755)
            sink = self.sink(root)
            with self.assertRaisesRegex(intake.PreflightError, "not private"):
                sink.bind([artifact])
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            (root / "stale").write_bytes(b"stale")
            sink = self.sink(root)
            with self.assertRaisesRegex(intake.PreflightError, "not empty"):
                sink.bind([artifact])
        with tempfile.TemporaryDirectory() as raw:
            target = private_sink_root(raw, "target")
            link = Path(raw) / "link"
            link.symlink_to(target, target_is_directory=True)
            sink = self.sink(link)
            with self.assertRaises(intake.PreflightError):
                sink.bind([artifact])
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            with mock.patch.object(
                intake.os, "geteuid", return_value=os.geteuid() + 1
            ):
                with self.assertRaisesRegex(
                    intake.PreflightError, "unexpected owner"
                ):
                    sink.bind([artifact])

    def test_sink_writes_only_exact_verified_crate_records(self):
        payloads = [b"first archive\n", b"second archive with more bytes\n"]
        pairs = [
            retention_artifact(index, payload)
            for index, payload in enumerate(payloads)
        ]
        artifacts = [artifact for artifact, _ in pairs]
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind(artifacts)
            binding = sink.binding
            self.assertEqual(binding["uid"], os.geteuid())
            self.assertEqual(binding["ino"], os.lstat(root).st_ino)
            records = [
                sink.store(artifact, payload)
                for artifact, payload in pairs
            ]
            expected = []
            for artifact, payload in pairs:
                path = root / f"{artifact['name']}-{artifact['version']}.crate"
                self.assertEqual(path.read_bytes(), payload)
                info = os.lstat(path)
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                self.assertEqual(info.st_uid, os.geteuid())
                self.assertEqual(info.st_size, len(payload))
                expected.append(
                    {
                        "name": artifact["name"],
                        "version": artifact["version"],
                        "sha256": artifact["checksum"],
                        "bytes": len(payload),
                    }
                )
            self.assertEqual(records, expected)
            self.assertEqual(sink.records, tuple(expected))
            self.assertEqual(sink.count, 2)
            self.assertEqual(
                sink.bytes, sum(len(payload) for payload in payloads)
            )
            self.assertEqual(
                sorted(path.name for path in root.iterdir()),
                sorted(
                    f"{artifact['name']}-{artifact['version']}.crate"
                    for artifact, _ in pairs
                ),
            )

    def test_sink_refuses_unbound_or_closed_store(self):
        payload = b"reviewed archive\n"
        artifact, _ = retention_artifact(0, payload)
        with tempfile.TemporaryDirectory() as raw:
            sink = self.sink(private_sink_root(raw))
            with self.assertRaisesRegex(intake.PreflightError, "not bound"):
                sink.store(artifact, payload)
        with tempfile.TemporaryDirectory() as raw:
            sink = self.sink(private_sink_root(raw))
            sink.bind([artifact])
            sink.close()
            with self.assertRaisesRegex(
                intake.PreflightError, "closed or failed"
            ):
                sink.store(artifact, payload)

    def test_sink_refuses_unplanned_mismatched_repeated_and_nonbytes(self):
        payload = b"reviewed archive\n"
        artifact, _ = retention_artifact(0, payload)
        other, other_payload = retention_artifact(1, b"other archive\n")
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            with self.assertRaisesRegex(
                intake.PreflightError, "not a byte string"
            ):
                sink.store(artifact, "text")
            self.assertEqual(os.listdir(root), [])
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            with self.assertRaisesRegex(intake.PreflightError, "do not match"):
                sink.store(artifact, b"wrong bytes\n")
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(sink.count, 0)
            with self.assertRaisesRegex(
                intake.PreflightError, "closed or failed"
            ):
                sink.store(artifact, payload)
            self.assertEqual(os.listdir(root), [])
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            with self.assertRaisesRegex(
                intake.PreflightError, "not in the reviewed"
            ):
                sink.store(other, other_payload)
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(sink.count, 0)
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            sink.store(artifact, payload)
            with self.assertRaisesRegex(intake.PreflightError, "already stored"):
                sink.store(artifact, payload)
            self.assertEqual(sink.count, 1)
            self.assertEqual(sink.bytes, len(payload))
            self.assertEqual(len(os.listdir(root)), 1)

    def test_sink_bounds_files_and_total_bytes(self):
        payloads = [b"one\n", b"two\n"]
        pairs = [
            retention_artifact(index, payload)
            for index, payload in enumerate(payloads)
        ]
        artifacts = [artifact for artifact, _ in pairs]
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root, max_files=1)
            with self.assertRaisesRegex(intake.PreflightError, "file bound"):
                sink.bind(artifacts)
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            with self.assertRaisesRegex(
                intake.PreflightError, "bound more than once"
            ):
                sink.bind([artifacts[0]])
                sink.bind([artifacts[0]])
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root, max_total_bytes=len(payloads[0]))
            sink.bind(artifacts)
            sink.store(*pairs[0])
            with self.assertRaisesRegex(
                intake.PreflightError, "total byte bound"
            ):
                sink.store(*pairs[1])
            self.assertEqual(sink.count, 1)
            self.assertEqual(sink.bytes, len(payloads[0]))
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifacts[0]])
            with mock.patch.object(
                intake, "MAX_ARCHIVE_BYTES", len(payloads[0]) - 1
            ):
                with self.assertRaisesRegex(intake.PreflightError, "byte bound"):
                    sink.store(*pairs[0])
            self.assertEqual(os.listdir(root), [])

    def test_sink_holds_directory_binding_across_root_replacement(self):
        payload = b"stable archive\n"
        artifact, _ = retention_artifact(0, payload)
        final = f"{artifact['name']}-{artifact['version']}.crate"
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            binding = sink.binding
            moved = Path(raw) / "moved"
            root.rename(moved)
            replacement = private_sink_root(raw)
            self.assertEqual(binding["ino"], os.lstat(moved).st_ino)
            sink.store(artifact, payload)
            self.assertEqual((moved / final).read_bytes(), payload)
            self.assertEqual(os.listdir(replacement), [])
            self.assertEqual(sink.count, 1)

    def test_sink_close_or_failure_makes_store_unpublishable(self):
        payload = b"no republish\n"
        artifact, _ = retention_artifact(0, payload)
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            sink.close()
            with self.assertRaisesRegex(
                intake.PreflightError, "closed or failed"
            ):
                sink.store(artifact, payload)
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(sink.count, 0)

    def test_sink_removes_a_partial_record_when_a_write_fails(self):
        payload = b"partial archive\n"
        artifact, _ = retention_artifact(0, payload)
        cases = (
            (
                "write error",
                lambda: mock.patch.object(
                    intake.os, "write", side_effect=OSError(28, "no space")
                ),
                "stage or publish",
            ),
            (
                "zero write",
                lambda: mock.patch.object(intake.os, "write", return_value=0),
                "no progress",
            ),
            (
                "fsync error",
                lambda: mock.patch.object(
                    intake.os, "fsync", side_effect=OSError(5, "io")
                ),
                "stage or publish",
            ),
            (
                "stat error",
                lambda: mock.patch.object(
                    intake.os, "stat", side_effect=OSError(5, "io")
                ),
                "stage or publish",
            ),
        )
        for label, patcher, message in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as raw:
                    root = private_sink_root(raw)
                    sink = self.sink(root)
                    sink.bind([artifact])
                    with patcher():
                        with self.assertRaisesRegex(
                            intake.PreflightError, message
                        ):
                            sink.store(artifact, payload)
                    self.assertEqual(os.listdir(root), [])
                    self.assertEqual(sink.count, 0)
                    self.assertEqual(sink.bytes, 0)
                    with self.assertRaisesRegex(
                        intake.PreflightError, "closed or failed"
                    ):
                        sink.store(artifact, payload)

    def test_sink_never_exposes_the_final_name_before_publish(self):
        payload = b"staged archive\n"
        artifact, _ = retention_artifact(0, payload)
        final = f"{artifact['name']}-{artifact['version']}.crate"
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            real_write = os.write
            seen = []

            def observing_write(descriptor, data):
                seen.extend(
                    item for item in os.listdir(root) if item.endswith(".crate")
                )
                return real_write(descriptor, data)

            with mock.patch.object(
                intake.os, "write", side_effect=observing_write
            ):
                sink.store(artifact, payload)
            self.assertEqual(seen, [])
            self.assertEqual(os.listdir(root), [final])

    def test_sink_link_failure_leaves_no_final_name_or_record(self):
        payload = b"no publish\n"
        artifact, _ = retention_artifact(0, payload)
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            with mock.patch.object(
                intake.os, "link", side_effect=OSError(18, "cross-device")
            ):
                with self.assertRaisesRegex(
                    intake.PreflightError, "stage or publish"
                ):
                    sink.store(artifact, payload)
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(sink.count, 0)
            self.assertEqual(sink.bytes, 0)

    def test_sink_does_not_require_final_path_validation_after_publication(self):
        payload = b"committed archive\n"
        artifact, _ = retention_artifact(0, payload)
        final = "crate-000-1.0.0.crate"
        real_stat = os.stat

        def fail_final_stat(path, *args, **kwargs):
            if path == final and kwargs.get("dir_fd") is not None:
                raise OSError(5, "cannot stat final name")
            return real_stat(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            with mock.patch.object(intake.os, "stat", side_effect=fail_final_stat):
                record = sink.store(artifact, payload)
            self.assertEqual(os.listdir(root), [final])
            self.assertEqual((root / final).read_bytes(), payload)
            self.assertEqual(sink.records, (record,))
            self.assertEqual(sink.count, 1)
            self.assertEqual(sink.bytes, len(payload))

    def test_sink_refuses_collision_without_overwriting_or_leaking_stage(self):
        payload = b"no overwrite\n"
        artifact, _ = retention_artifact(0, payload)
        final = f"{artifact['name']}-{artifact['version']}.crate"
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            target = root / final
            target.write_bytes(b"other")
            os.chmod(target, 0o600)
            with self.assertRaisesRegex(
                intake.PreflightError, "already exists"
            ):
                sink.store(artifact, payload)
            self.assertEqual(target.read_bytes(), b"other")
            self.assertEqual(os.listdir(root), [final])
            self.assertEqual(sink.count, 0)

    def test_sink_rejects_oversized_direct_input_before_staging(self):
        payload = b"12345"
        artifact, _ = retention_artifact(0, payload)
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = self.sink(root)
            sink.bind([artifact])
            with mock.patch.object(
                intake, "MAX_ARCHIVE_BYTES", len(payload) - 1
            ):
                with self.assertRaisesRegex(intake.PreflightError, "byte bound"):
                    sink.store(artifact, bytearray(payload))
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(sink.count, 0)
            self.assertEqual(sink.bytes, 0)


class RunIntakeTests(unittest.TestCase):
    def test_run_intake_hashes_in_memory_without_network_or_cleanup(self):
        downloaded: list[str] = []

        def fake_download(*, artifact, opener, max_bytes):
            downloaded.append(artifact["name"])
            return {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
                "sha256": artifact["checksum"],
                "bytes": 10,
            }

        report = intake.new_report()
        with (
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
            mock.patch.object(urllib.request, "build_opener") as opener,
            mock.patch("tempfile.mkdtemp") as mkdtemp,
            mock.patch("shutil.rmtree") as rmtree,
        ):
            intake.run_intake(report)
        opener.assert_not_called()
        mkdtemp.assert_not_called()
        rmtree.assert_not_called()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["stage"], "complete")
        self.assertEqual(report["failure"], {})
        self.assertEqual(report["registry"]["count"], 638)
        self.assertEqual(report["registry"]["bytes"], 6380)
        self.assertFalse(report["registry"]["retained"])
        self.assertEqual(len(downloaded), 638)
        self.assertTrue(report["checks"]["checksums_verified"])
        self.assertTrue(report["checks"]["archives_hashed_in_memory"])
        self.assertFalse(report["checks"].get("archives_discarded", False))

    def test_default_run_intake_keeps_the_discard_contract_and_report_shape(self):
        captured: list[dict] = []

        def fake_download(*, artifact, opener, max_bytes, **kwargs):
            captured.append(kwargs)
            return {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
                "sha256": artifact["checksum"],
                "bytes": 10,
            }

        report = intake.new_report()
        with (
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
        ):
            intake.run_intake(report)
        self.assertEqual(captured, [{}] * 638)
        self.assertEqual(
            set(report["registry"]),
            {"origin", "count", "bytes", "set_sha256", "retained"},
        )
        self.assertFalse(report["registry"]["retained"])
        self.assertNotIn("verified_bytes_retained_privately", report["checks"])
        self.assertIn("without persisting any archive", report["reason"])

    def test_run_intake_binds_an_injected_private_sink_and_accounts_for_it(self):
        class FakeSink:
            def __init__(self):
                self.bound = None
                self.stored = []
                self.closed = False
                self.cleanup_pending = False

            def bind(self, artifacts):
                self.bound = list(artifacts)

            def store(self, artifact, data):
                self.stored.append((artifact["name"], len(data)))

            def close(self):
                self.closed = True

            @property
            def remaining_bytes(self):
                return 6382 - self.bytes

            @property
            def count(self):
                return len(self.stored)

            @property
            def bytes(self):
                return sum(length for _, length in self.stored)

        sink = FakeSink()
        limits = []

        def fake_download(*, artifact, opener, max_bytes, sink):
            limits.append(max_bytes)
            sink.store(artifact, b"0123456789")
            return {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
                "sha256": artifact["checksum"],
                "bytes": 10,
            }

        report = intake.new_report()
        with (
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
            mock.patch.object(intake, "MAX_ARCHIVE_BYTES", 21),
            mock.patch.object(intake, "MAX_TOTAL_BYTES", 6384),
        ):
            intake.run_intake(report, sink=sink)
        self.assertEqual(limits[-1], 12)
        self.assertEqual(limits[:-1], [21] * 637)
        self.assertEqual(len(sink.bound), 638)
        self.assertEqual(sink.count, 638)
        self.assertEqual(sink.bytes, 6380)
        self.assertTrue(sink.closed)
        self.assertTrue(report["registry"]["retained"])
        self.assertEqual(report["registry"]["retained_count"], 638)
        self.assertEqual(report["registry"]["retained_bytes"], 6380)
        self.assertTrue(report["checks"]["verified_bytes_retained_privately"])
        self.assertFalse(
            any("no archive is persisted" in item for item in report["limits"])
        )
        self.assertIn("private same-job artifact sink", report["reason"])

    def test_run_intake_counts_committed_archive_but_blocks_handoff_on_cleanup_error(self):
        payload = b"committed archive\n"
        artifact, _ = retention_artifact(0, payload)
        report = intake.new_report()
        opener = mock.Mock()
        opener.open.return_value = addinfourl(
            io.BytesIO(payload), Message(), artifact["url"], 200
        )
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = intake.VerifiedArtifactSink(root)
            self.addCleanup(sink.close)
            with (
                mock.patch.object(
                    intake, "plan_registry_artifacts", return_value=[artifact]
                ),
                mock.patch.object(intake, "build_downloader", return_value=opener),
                mock.patch.object(
                    intake.os, "remove", side_effect=PermissionError("cleanup")
                ),
            ):
                with self.assertRaises(intake.PreflightError) as failure:
                    intake.run_intake(report, sink=sink)
            final = root / "crate-000-1.0.0.crate"
            self.assertEqual(final.read_bytes(), payload)
            stages = list(root.glob(".retain-*.tmp"))
            self.assertEqual(len(stages), 1)
            self.assertTrue(final.samefile(stages[0]))
            self.assertEqual(stat.S_IMODE(final.stat().st_mode), 0o600)
            self.assertEqual(sink.count, 1)
            self.assertEqual(sink.bytes, len(payload))
            self.assertEqual(sink.records[0]["sha256"], artifact["checksum"])
            self.assertRegex(str(failure.exception), "staging cleanup")
            self.assertFalse(sink.is_open)
            self.assertEqual(report["registry"]["verified"], 1)
            self.assertEqual(report["registry"]["bytes"], len(payload))
            self.assertTrue(report["registry"]["cleanup_pending"])
            self.assertNotEqual(report["status"], "passed")
            self.assertNotIn("verified_bytes_retained_privately", report["checks"])

    def test_run_intake_stops_before_transport_when_sink_budget_is_exhausted(self):
        artifact, payload = retention_artifact(0, b"one")
        next_artifact, _ = retention_artifact(1, b"two")
        report = intake.new_report()
        opener = mock.Mock()
        opener.open.side_effect = [
            addinfourl(io.BytesIO(payload), Message(), artifact["url"], 200),
            AssertionError("transport opened after sink budget was exhausted"),
        ]
        with tempfile.TemporaryDirectory() as raw:
            root = private_sink_root(raw)
            sink = intake.VerifiedArtifactSink(root, max_total_bytes=3)
            self.addCleanup(sink.close)
            with (
                mock.patch.object(
                    intake, "plan_registry_artifacts",
                    return_value=[artifact, next_artifact],
                ),
                mock.patch.object(intake, "build_downloader", return_value=opener),
                self.assertRaisesRegex(
                    intake.PreflightError, "sink byte budget exhausted"
                ),
            ):
                intake.run_intake(report, sink=sink)
            self.assertEqual(os.listdir(root), ["crate-000-1.0.0.crate"])
            self.assertEqual(sink.count, 1)
            self.assertEqual(sink.remaining_bytes, 0)
            self.assertFalse(sink.is_open)
            self.assertEqual(report["registry"]["verified"], 1)
            self.assertEqual(report["registry"]["current"]["name"], "crate-001")

    def test_run_intake_fails_closed_on_total_bound_with_current_identity(self):
        planned = intake.plan_registry_artifacts(intake.verify_reviewed_baseline())

        def fake_download(*, artifact, opener, max_bytes):
            return {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
                "sha256": artifact["checksum"],
                "bytes": 11,
            }

        report = intake.new_report()
        with (
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
            mock.patch.object(intake, "MAX_TOTAL_BYTES", 10),
            mock.patch("tempfile.mkdtemp") as mkdtemp,
            mock.patch("shutil.rmtree") as rmtree,
        ):
            with self.assertRaisesRegex(intake.PreflightError, "total byte bound"):
                intake.run_intake(report)
        mkdtemp.assert_not_called()
        rmtree.assert_not_called()
        self.assertEqual(report["registry"]["verified"], 1)
        self.assertEqual(
            report["registry"]["current"]["name"], planned[1]["name"]
        )
        self.assertEqual(
            report["registry"]["current"]["version"], planned[1]["version"]
        )

    def test_main_reports_framing_failure_with_identity_and_verified_count(self):
        planned = intake.plan_registry_artifacts(intake.verify_reviewed_baseline())
        calls = {"count": 0}

        def fake_download(*, artifact, opener, max_bytes):
            calls["count"] += 1
            if calls["count"] == 1:
                return {
                    "name": artifact["name"],
                    "version": artifact["version"],
                    "url": artifact["url"],
                    "sha256": artifact["checksum"],
                    "bytes": 10,
                }
            raise http.client.IncompleteRead(b"partial", 100)

        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
            mock.patch.object(urllib.request, "build_opener") as opener,
        ):
            code = intake.main(
                [],
                system="Darwin",
                machine="arm64",
                euid=501,
                environ=dict(GUARD_ENVIRON),
            )
        opener.assert_not_called()
        self.assertEqual(code, intake.EXIT_FAILED)
        text = out.getvalue()
        self.assertNotIn("Traceback", text)
        document = json.loads(text)
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "download")
        self.assertIsNotNone(document["finished_at"])
        self.assertEqual(document["failure"]["error"], "IncompleteRead")
        self.assertEqual(
            document["failure"]["artifact"],
            {"name": planned[1]["name"], "version": planned[1]["version"]},
        )
        self.assertEqual(document["failure"]["verified"], 1)
        self.assertEqual(document["failure"]["count"], 638)
        self.assertIn(planned[1]["name"], document["reason"])
        self.assertIn(planned[1]["version"], document["reason"])
        self.assertIn("verified 1 of 638", document["reason"])


class RefusalTests(unittest.TestCase):
    def test_closed_launch_refuses_without_file_or_network_work(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch("tempfile.mkdtemp") as mkdtemp,
            mock.patch.object(urllib.request, "build_opener") as download,
            mock.patch.object(
                intake.inventory, "derive_reviewed_ledger"
            ) as derive,
        ):
            code = intake.main(
                [], system="Linux", machine="x86_64", euid=0, environ={}
            )
        self.assertEqual(code, intake.EXIT_FAILED)
        mkdtemp.assert_not_called()
        download.assert_not_called()
        derive.assert_not_called()
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "launch")
        self.assertIn("macOS-only", document["reason"])

    def test_arguments_are_refused_without_file_or_network_work(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch("tempfile.mkdtemp") as mkdtemp,
            mock.patch.object(urllib.request, "build_opener") as download,
            mock.patch.object(
                intake.inventory, "derive_reviewed_ledger"
            ) as derive,
        ):
            code = intake.main(
                ["--url", "https://static.crates.io/x"],
                system="Darwin",
                machine="arm64",
                euid=501,
                environ=dict(GUARD_ENVIRON),
            )
        self.assertEqual(code, intake.EXIT_FAILED)
        mkdtemp.assert_not_called()
        download.assert_not_called()
        derive.assert_not_called()
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertIn("takes no arguments", document["reason"])

    def test_report_has_reviewed_limits_and_bounded_output(self):
        report = intake.new_report()
        self.assertEqual(report["workflow"], "d1-registry-intake.yml")
        self.assertEqual(report["check"], "registry-intake")
        self.assertEqual(report["status"], "running")
        self.assertEqual(report["failure"], {})
        for fragment in (
            "638",
            "18 Git",
            "3 workspace",
            "cold offline",
            "lifecycle",
            "cancellation",
            "no candidate",
            "redirects",
            "proxy",
            "SHA-256",
            "hashed in memory",
            "no cleanup step",
            "Content-Length",
            "socket-operation timeout",
            "45-minute",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "SSLKEYLOGFILE",
            "no weaker fallback",
        ):
            self.assertTrue(
                any(fragment in item for item in report["limits"]), fragment
            )
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            intake.finish(report)
        document = json.loads(out.getvalue())
        self.assertEqual(document["check"], "registry-intake")
        self.assertNotIn("Path", out.getvalue())
        self.assertLessEqual(
            len(out.getvalue().encode("utf-8")), intake.MAX_REPORT_BYTES
        )

    def test_report_overflow_falls_back_to_a_bounded_failure(self):
        report = intake.new_report()
        report["baseline"] = {"padding": "x" * 1024}
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(intake, "MAX_REPORT_BYTES", 256),
        ):
            intake.finish(report)
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertIn("report exceeded", document["reason"])
        self.assertLessEqual(
            len(out.getvalue().encode("utf-8")), intake.MAX_REPORT_BYTES
        )


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-registry-intake.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line
            for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_input_free_manual_main_only(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertNotIn("inputs:", self.active)
        for forbidden in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("github.repository == 'alloto-ai/alloto-desktop'", self.active)
        self.assertIn("github.ref == 'refs/heads/main'", self.active)
        self.assertIn("github.event_name == 'workflow_dispatch'", self.active)

    def test_exact_shell_guard_precedes_pinned_action(self):
        guard = self.active.index("name: Validate exact dispatch")
        action = self.active.index("uses: actions/")
        self.assertLess(guard, action)
        run_start = self.active.index("run: |", guard)
        run_end = self.active.index("\n      - name:", run_start)
        run_block = self.active[run_start:run_end]
        self.assertNotIn("${{", run_block)
        self.assertIn('[[ "$EVENT_NAME" == "workflow_dispatch" ]]', run_block)
        self.assertIn('[[ "$REPOSITORY" == "alloto-ai/alloto-desktop" ]]', run_block)
        self.assertIn('[[ "$REF" == "refs/heads/main" ]]', run_block)
        self.assertIn('[[ "$WORKFLOW_NAME" == "d1-registry-intake" ]]', run_block)
        self.assertIn(
            '[[ "$WORKFLOW_REF" == "alloto-ai/alloto-desktop/.github/workflows/'
            'd1-registry-intake.yml@refs/heads/main" ]]',
            run_block,
        )
        self.assertIn('[[ "$SHA" =~ ^[0-9a-f]{64}$ ]]', run_block)
        self.assertIn("WORKFLOW_REF: ${{ github.workflow_ref }}", self.active)
        self.assertIn("RUNNER_ENVIRONMENT: ${{ runner.environment }}", self.active)
        self.assertIn("RUNNER_OS: ${{ runner.os }}", self.active)
        self.assertIn("RUNNER_ARCH: ${{ runner.arch }}", self.active)
        self.assertIn('[[ "$RUNNER_ENVIRONMENT" == "github-hosted" ]]', run_block)
        self.assertIn('[[ "$RUNNER_OS" == "macOS" ]]', run_block)
        self.assertIn('[[ "$RUNNER_ARCH" == "ARM64" ]]', run_block)
        self.assertIn("ref: ${{ github.sha }}", self.active)
        self.assertIn("name: Bind ", self.active)
        self.assertIn('[[ "$(git rev-parse HEAD)" == "$SHA" ]]', self.active)

    def test_workflow_uses_pinned_read_only_runner_without_privilege(self):
        self.assertIn("runs-on: macos-15", self.active)
        self.assertNotIn("-latest", self.active)
        self.assertIn(
            "actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1",
            self.active,
        )
        self.assertIn("permissions:", self.active)
        self.assertIn("contents: read", self.active)
        self.assertIn("timeout-minutes: 45", self.active)
        for forbidden in (
            "contents: write",
            "secrets.",
            "sudo",
            "sysadminctl",
            "actions/cache",
            "if: always()",
            "continue-on-error",
            "candidate",
            "refs/pull/",
            "publish",
            "deploy",
            "git push",
            "gh release",
            "inputs:",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_uses_isolated_python_for_tests_and_intake(self):
        self.assertEqual(
            self.active.count("/usr/bin/python3 -I -B -S"), 3
        )
        self.assertNotIn("python3 -B ", self.active)
        self.assertNotIn("python3 -B -m", self.active)
        self.assertNotIn("python3 -B scripts", self.active)

    def test_workflow_runs_synthetic_tests_and_intake_with_stdout_unchanged(self):
        tests_step = self.active.split(
            "name: Verify reviewed pins and synthetic tests", 1
        )[1]
        tests_commands = tests_step.split("run: |", 1)[1].split(
            "\n      - name:", 1
        )[0]
        self.assertIn(
            "/usr/bin/python3 -I -B -S -m unittest discover -s scripts/tests",
            tests_commands,
        )
        self.assertIn("test_d1_registry_intake.py", tests_commands)
        self.assertIn("test_d1_dependency_inputs.py", tests_commands)
        step = self.active.split(
            "name: Verify the 638 immutable registry archives", 1
        )[1]
        commands = step.split("run: |", 1)[1]
        self.assertIn(
            "exec /usr/bin/python3 -I -B -S scripts/tests/d1_registry_intake.py",
            commands,
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            stub = root / "scripts/tests/d1_registry_intake.py"
            stub.parent.mkdir(parents=True)
            stub.write_text('print("synthetic report")\nraise SystemExit(19)\n')
            result = subprocess.run(
                ["/bin/bash", "-c", commands],
                cwd=root,
                env={},
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 19, result.stderr)
            self.assertEqual(result.stdout, "synthetic report\n")


class ScriptBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.text = (HERE / "d1_registry_intake.py").read_text(encoding="utf-8")

    def test_script_has_no_shell_candidate_or_url_input(self):
        for forbidden in (
            "subprocess",
            "os.system",
            "Popen",
            "shell=True",
            "add_argument",
            "eval(",
            "input(",
            "Cargo.toml",
            "--candidate",
            "--report",
            "--url",
            "ThreadPool",
            "actions/cache",
            "tempfile",
            "shutil",
            "rmtree",
            "mkdtemp",
            "destination",
            "unlink",
            "os.chmod(",
            "TEMP_PARENT",
            "open(\"xb\"",
            "archives_discarded",
            "--retain",
            "upload-artifact",
            "GITHUB_OUTPUT",
        ):
            self.assertNotIn(forbidden, self.text)
        for required in (
            "derive_reviewed_ledger",
            "artifact_url",
            "require_approved_artifact_url",
            "class VerifiedArtifactSink",
            "def bind(",
            "def store(",
            "O_DIRECTORY",
            "O_EXCL",
            "O_NOFOLLOW",
            "0o600",
            "MAX_RETAINED_FILES",
            "os.link",
            "os.urandom",
            "os.fchmod",
            "st_dev",
            "st_ino",
            "remaining_bytes",
            "binding",
            "same-job artifact sink",
            "ProxyHandler({})",
            "NoRedirect",
            "FixedHTTPSHandler",
            "fixed_tls_context",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "SSLKEYLOGFILE",
            "TLSv1_2",
            "CERT_REQUIRED",
            "keylog_filename",
            "MAX_ARCHIVE_BYTES",
            "MAX_TOTAL_BYTES",
            "REQUEST_TIMEOUT",
            "Content-Length",
            "length mismatch",
            "HTTP framing error",
            "in memory",
            "socket-operation timeout",
            "checksum mismatch",
            "REVIEWED_COUNTS",
            "INVENTORY_MODULE_SHA256",
            "require(not argv",
            "report[\"failure\"]",
        ):
            self.assertIn(required, self.text)

    def test_script_has_no_public_retention_request(self):
        for forbidden in (
            "--retain",
            "upload-artifact",
            "GITHUB_OUTPUT",
            "RETAIN_DIR",
            "RETENTION_DIR",
        ):
            self.assertNotIn(forbidden, self.text)
        self.assertIn("sink: VerifiedArtifactSink | None = None", self.text)
        self.assertIn('download_arguments["sink"] = sink', self.text)

    def test_script_loads_42_only_after_pin_check(self):
        self.assertNotIn("import d1_dependency_inputs", self.text)
        self.assertIn("def load_verified_module(", self.text)
        self.assertIn("INVENTORY_MODULE_SHA256", self.text)
        self.assertLess(
            self.text.index("def load_verified_module("),
            self.text.index("inventory = load_verified_module("),
        )
        self.assertLess(
            self.text.index("actual = sha256_bytes(data)"),
            self.text.index("exec(code, module.__dict__)"),
        )
        self.assertNotIn("spec_from_file_location", self.text)

    def test_script_has_no_candidate_or_closure_overclaim(self):
        for forbidden in (
            "implements the full closure",
            "full closure is proved",
            "cold offline build is proved",
            "candidate_code_executed\": True",
        ):
            self.assertNotIn(forbidden, self.text)
        for required in (
            "18 Git",
            "three workspace",
            "cold offline build",
            "lifecycle",
            "cancellation",
            "candidate_code_executed\": False",
        ):
            self.assertIn(required, self.text)


if __name__ == "__main__":
    unittest.main()
