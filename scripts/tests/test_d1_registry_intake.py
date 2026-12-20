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
import io
import json
import os
import re
import shutil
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


class DownloadTests(unittest.TestCase):
    payload = b"synthetic registry archive\n"

    def response(self, url: str, *, location: str | None = None, status: int = 200):
        headers = Message()
        if location is not None:
            headers["Location"] = location
        result = addinfourl(
            io.BytesIO(self.payload),
            headers,
            url,
            status if location is None else 302,
        )
        result.msg = "Found" if location is not None else "OK"
        return result

    def empty_response(self, url: str):
        result = addinfourl(io.BytesIO(b""), Message(), url, 200)
        result.msg = "OK"
        return result

    def artifact(self, *, checksum: str | None = None, max_bytes: int | None = None):
        entry = synthetic_entry(0)
        return (
            {
                "name": entry["name"],
                "version": entry["version"],
                "checksum": sha256_bytes(self.payload) if checksum is None else checksum,
                "url": intake.artifact_url(entry),
            },
            max_bytes,
        )

    def test_unapproved_origin_is_rejected_before_transport(self):
        artifact, _ = self.artifact()
        for url in (
            "http://static.crates.io/crates/crate-000/crate-000-1.0.0.crate",
            "https://unapproved.invalid/crates/crate-000/crate-000-1.0.0.crate",
            artifact["url"].replace("crate-000", "Crate-000", 1),
        ):
            with (
                self.subTest(url=url),
                tempfile.TemporaryDirectory() as raw,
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
                    destination=Path(raw) / "crate.crate",
                    opener=intake.build_downloader(),
                    max_bytes=1024,
                )

    def test_redirect_is_not_followed(self):
        artifact, _ = self.artifact()
        opened: list[str] = []

        def transport(_, request, **kwargs):
            opened.append(request.full_url)
            return self.response(
                request.full_url, location="https://unapproved.invalid/archive"
            )

        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "crate.crate"
            with (
                mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    side_effect=transport,
                ),
                self.assertRaisesRegex(intake.PreflightError, "download"),
            ):
                intake.download_registry_artifact(
                    artifact=artifact,
                    destination=destination,
                    opener=intake.build_downloader(),
                    max_bytes=1024,
                )
            self.assertEqual(opened, [artifact["url"]])
            self.assertFalse(destination.exists())

    def test_checksum_bytes_empty_and_status_bounds(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for checksum, limit, error in (
                (sha256_bytes(self.payload), len(self.payload), None),
                ("0" * 64, len(self.payload), "checksum"),
                (sha256_bytes(self.payload), len(self.payload) - 1, "exceeded"),
            ):
                with self.subTest(error=error):
                    artifact, _ = self.artifact(checksum=checksum)
                    destination = root / f"{error or 'ok'}.crate"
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
                                    destination=destination,
                                    opener=intake.build_downloader(),
                                    max_bytes=limit,
                                )
                        else:
                            info = intake.download_registry_artifact(
                                artifact=artifact,
                                destination=destination,
                                opener=intake.build_downloader(),
                                max_bytes=limit,
                            )
                            self.assertEqual(destination.read_bytes(), self.payload)
                            self.assertEqual(info["sha256"], checksum)
                            self.assertEqual(
                                stat.S_IMODE(destination.stat().st_mode), 0o400
                            )
                            destination.unlink()

    def test_empty_payload_and_wrong_response_url_are_rejected(self):
        artifact, _ = self.artifact()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            empty = dict(artifact)
            empty["checksum"] = sha256_bytes(b"")
            with (
                mock.patch.object(
                    urllib.request.AbstractHTTPHandler,
                    "do_open",
                    side_effect=lambda _, request, **kwargs: self.empty_response(
                        request.full_url
                    ),
                ),
                self.assertRaisesRegex(intake.PreflightError, "empty"),
            ):
                intake.download_registry_artifact(
                    artifact=empty,
                    destination=root / "empty.crate",
                    opener=intake.build_downloader(),
                    max_bytes=1024,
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
                    artifact=artifact,
                    destination=root / "wrong-url.crate",
                    opener=intake.build_downloader(),
                    max_bytes=1024,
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
                    artifact=artifact,
                    destination=root / "status.crate",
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
        artifact, _ = self.artifact()
        seen: dict[str, str] = {}
        seen_urls: list[str] = []

        def transport(_, request, **kwargs):
            seen_urls.append(request.full_url)
            seen.update(
                {key.lower(): value for key, value in request.header_items()}
            )
            return self.response(request.full_url)

        with (
            tempfile.TemporaryDirectory() as raw,
            mock.patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://proxy.invalid:8080",
                    "HTTPS_PROXY": "http://proxy.invalid:8080",
                    "ALL_PROXY": "http://proxy.invalid:8080",
                },
            ),
            mock.patch.object(
                urllib.request.AbstractHTTPHandler, "do_open", side_effect=transport
            ),
        ):
            intake.download_registry_artifact(
                artifact=artifact,
                destination=Path(raw) / "crate.crate",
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


class ScratchTests(unittest.TestCase):
    def test_private_directory_check_rejects_modes_and_links(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "scratch"
            root.mkdir(mode=0o700)
            os.chmod(root, 0o700)
            self.assertEqual(intake.verify_private_dir(root)["mode"], 0o700)
            os.chmod(root, 0o755)
            with self.assertRaises(intake.PreflightError):
                intake.verify_private_dir(root)
            os.chmod(root, 0o700)
            link = Path(raw) / "link"
            link.symlink_to(root)
            with self.assertRaises(intake.PreflightError):
                intake.verify_private_dir(link)


class RunIntakeTests(unittest.TestCase):
    def test_run_intake_verifies_discards_and_cleans_without_network(self):
        created: list[Path] = []
        downloaded: list[str] = []

        def scratch():
            path = Path(tempfile.mkdtemp())
            created.append(path)
            os.chmod(path, 0o700)
            return path

        def fake_download(*, artifact, destination, opener, max_bytes):
            downloaded.append(artifact["name"])
            destination.write_bytes(b"x")
            return {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
                "sha256": artifact["checksum"],
                "bytes": 10,
            }

        report = intake.new_report()
        with (
            mock.patch.object(intake, "make_scratch", side_effect=scratch),
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
            mock.patch.object(urllib.request, "build_opener") as opener,
        ):
            intake.run_intake(report)
        opener.assert_not_called()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["stage"], "complete")
        self.assertEqual(report["registry"]["count"], 638)
        self.assertEqual(report["registry"]["bytes"], 6380)
        self.assertFalse(report["registry"]["retained"])
        self.assertEqual(len(downloaded), 638)
        self.assertTrue(report["checks"]["checksums_verified"])
        self.assertTrue(report["checks"]["archives_discarded"])
        self.assertEqual(len(created), 1)
        self.assertFalse(created[0].exists())

    def test_run_intake_fails_closed_on_total_bound_and_cleans_scratch(self):
        created: list[Path] = []

        def scratch():
            path = Path(tempfile.mkdtemp())
            created.append(path)
            os.chmod(path, 0o700)
            return path

        def fake_download(*, artifact, destination, opener, max_bytes):
            destination.write_bytes(b"x")
            return {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
                "sha256": artifact["checksum"],
                "bytes": 11,
            }

        report = intake.new_report()
        with (
            mock.patch.object(intake, "make_scratch", side_effect=scratch),
            mock.patch.object(intake, "build_downloader", return_value=object()),
            mock.patch.object(
                intake, "download_registry_artifact", side_effect=fake_download
            ),
            mock.patch.object(intake, "MAX_TOTAL_BYTES", 10),
        ):
            with self.assertRaisesRegex(intake.PreflightError, "total byte bound"):
                intake.run_intake(report)
        self.assertEqual(report["registry"]["verified"], 1)
        self.assertEqual(len(created), 1)
        self.assertFalse(created[0].exists())


class RefusalTests(unittest.TestCase):
    def test_closed_launch_refuses_without_file_or_network_work(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(intake.tempfile, "mkdtemp") as mkdtemp,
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
            mock.patch.object(intake.tempfile, "mkdtemp") as mkdtemp,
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

    def test_workflow_runs_synthetic_tests_and_intake_with_stdout_unchanged(self):
        tests_step = self.active.split(
            "name: Verify reviewed pins and synthetic tests", 1
        )[1]
        tests_commands = tests_step.split("run: |", 1)[1].split(
            "\n      - name:", 1
        )[0]
        self.assertIn(
            "python3 -B -m unittest discover -s scripts/tests", tests_commands
        )
        self.assertIn("test_d1_registry_intake.py", tests_commands)
        self.assertIn("test_d1_dependency_inputs.py", tests_commands)
        step = self.active.split(
            "name: Verify the 638 immutable registry archives", 1
        )[1]
        commands = step.split("run: |", 1)[1]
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
        ):
            self.assertNotIn(forbidden, self.text)
        for required in (
            "derive_reviewed_ledger",
            "artifact_url",
            "require_approved_artifact_url",
            "ProxyHandler({})",
            "NoRedirect",
            "MAX_ARCHIVE_BYTES",
            "MAX_TOTAL_BYTES",
            "checksum mismatch",
            "REVIEWED_COUNTS",
            "INVENTORY_MODULE_SHA256",
            "require(not argv",
        ):
            self.assertIn(required, self.text)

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
