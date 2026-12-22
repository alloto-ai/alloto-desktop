"""Offline tests for the desktop publication helper.

Every test injects fake R2/GitHub/public clients and a deterministic fake
signer. Nothing here opens a socket, reads a real key, signs with a real
secret, uploads anything, creates a tag/release, or dispatches a workflow.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PUBLISH = REPO_ROOT / "scripts" / "release" / "publish-desktop.py"
COMMIT = "a" * 40
NAMES = {
    "macos-aarch64": "Alloto-{version}-aarch64.dmg",
    "macos-x86_64": "Alloto-{version}-x86_64.dmg",
    "windows-x86_64": "Alloto-{version}-x86_64-setup.exe",
    "windows-aarch64": "Alloto-{version}-aarch64-setup.exe",
}


def load_publish():
    spec = importlib.util.spec_from_file_location("alloto_publish_desktop", PUBLISH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MODULE = load_publish()


def artifact_paths(version: str) -> dict[str, str]:
    paths = {}
    for target, pattern in NAMES.items():
        os_name, arch = target.split("-", 1)
        paths[target] = f"v{version}/{os_name}/{arch}/{pattern.format(version=version)}"
    return paths


def make_stage(root: Path, version: str, contents: dict[str, bytes] | None = None) -> Path:
    contents = contents or {
        target: f"staged-{target}-{version}".encode("utf-8") for target in NAMES
    }
    for target, path in artifact_paths(version).items():
        destination = root / "desktop" / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(contents[target])
    return root


def config(root: Path, version: str, commit: str = COMMIT):
    return MODULE.Config(stage=root, tag=f"v{version}", commit=commit)


class FakeSigner:
    """Deterministic stand-in for alloto-update-sign; never touches a real key."""

    def __init__(self) -> None:
        self.artifact_calls = 0
        self.catalog_calls = 0

    def sign_artifact(self, source: Path) -> str:
        self.artifact_calls += 1
        digest = hashlib.sha512(source.read_bytes()).digest()
        return base64.b64encode(digest).decode("ascii")

    def sign_catalog(self, payload: bytes) -> bytes:
        self.catalog_calls += 1
        envelope = {
            "schema": MODULE.ENVELOPE_SCHEMA,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signature": base64.b64encode(hashlib.sha512(payload).digest()).decode("ascii"),
        }
        return (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")

    def verify_envelope(self, envelope: bytes) -> bytes:
        payload, signature, _ = MODULE.parse_envelope(envelope)
        rebuilt_payload, rebuilt_signature, _ = MODULE.parse_envelope(self.sign_catalog(payload))
        if rebuilt_payload != payload or rebuilt_signature != signature:
            raise MODULE.PublishError("catalog_untrusted", "fake signer verification failed")
        return payload


class FakeR2:
    def __init__(self, events: list | None = None) -> None:
        self.objects: dict[str, dict] = {}
        self.writes: list[str] = []
        self.events = events if events is not None else []
        self.fail_conditional: set[str] = set()

    def head(self, key: str):
        stored = self.objects.get(key)
        if stored is None:
            return None
        return MODULE.StoredObject(
            body=None,
            etag=stored["etag"],
            size=len(stored["body"]),
            sha256_meta=stored["sha256_meta"],
            content_type=stored["content_type"],
            cache_control=stored["cache_control"],
        )

    def get_bytes(self, key: str, limit: int):
        stored = self.objects.get(key)
        if stored is None:
            return None
        if len(stored["body"]) > limit:
            raise MODULE.PublishError("r2_object_too_large", "fake read limit")
        return MODULE.StoredObject(
            body=stored["body"],
            etag=stored["etag"],
            size=len(stored["body"]),
            sha256_meta=stored["sha256_meta"],
            content_type=stored["content_type"],
            cache_control=stored["cache_control"],
        )

    def hash_object(self, key: str, expected_size: int) -> tuple[int, str]:
        stored = self.objects.get(key)
        if stored is None:
            raise MODULE.PublishError("r2_missing", "fake object missing")
        if len(stored["body"]) > expected_size:
            raise MODULE.PublishError("r2_object_too_large", "fake object too large")
        return len(stored["body"]), hashlib.sha256(stored["body"]).hexdigest()

    def _put(
        self,
        key: str,
        body: bytes,
        *,
        content_type: str,
        cache_control: str,
        sha256_meta: str,
        if_match: str | None,
        if_none_match: bool,
    ) -> None:
        if (if_match is not None or if_none_match) and key in self.fail_conditional:
            raise MODULE.R2Conflict()
        existing = self.objects.get(key)
        if if_none_match and existing is not None:
            raise MODULE.R2Conflict()
        if if_match is not None and (existing is None or existing["etag"] != if_match):
            raise MODULE.R2Conflict()
        etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        self.objects[key] = {
            "body": body,
            "etag": etag,
            "content_type": content_type,
            "cache_control": cache_control,
            "sha256_meta": sha256_meta,
        }
        self.writes.append(key)
        self.events.append(("r2_put", key))

    def put_file(
        self,
        key: str,
        source: Path,
        size: int,
        sha256: str,
        *,
        content_type: str,
        cache_control: str,
        if_match: str | None = None,
        if_none_match: bool = False,
    ) -> None:
        body = source.read_bytes()
        self._put(
            key,
            body,
            content_type=content_type,
            cache_control=cache_control,
            sha256_meta=sha256,
            if_match=if_match,
            if_none_match=if_none_match,
        )

    def put_bytes(
        self,
        key: str,
        body: bytes,
        *,
        content_type: str,
        cache_control: str,
        if_match: str | None = None,
        if_none_match: bool = False,
    ) -> None:
        self._put(
            key,
            body,
            content_type=content_type,
            cache_control=cache_control,
            sha256_meta=hashlib.sha256(body).hexdigest(),
            if_match=if_match,
            if_none_match=if_none_match,
        )


class FakeGitHub:
    def __init__(self, events: list | None = None, published_at: str = "2026-12-28T03:00:00Z") -> None:
        self.releases: dict[str, dict] = {}
        self.tag_commits: dict[str, str] = {}
        self.events = events if events is not None else []
        self.published_at = published_at
        self.next_id = 1
        self.publish_calls = 0
        self.upload_calls: list[str] = []

    def _asset(self, name: str, body: bytes) -> dict:
        asset = {
            "id": self.next_id,
            "name": name,
            "size": len(body),
            "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
            "state": "uploaded",
            "browser_download_url": f"https://github.com/alloto-ai/alloto-desktop/releases/download/x/{name}",
            "_body": body,
        }
        self.next_id += 1
        return asset

    def add_published_release(self, tag: str, commit: str = COMMIT, bodies: dict[str, bytes] | None = None) -> dict:
        release = {
            "id": self.next_id,
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "target_commitish": commit,
            "published_at": self.published_at,
            "html_url": MODULE.notes_url(tag),
            "assets": [],
        }
        self.next_id += 1
        for name, body in (bodies or {}).items():
            release["assets"].append(self._asset(name, body))
        self.releases[tag] = release
        self.tag_commits[tag] = commit
        return release

    def get_tag_commit(self, tag: str):
        return self.tag_commits.get(tag)

    def list_stable_releases(self) -> list[dict]:
        return [
            release
            for release in self.releases.values()
            if not release["draft"] and not release["prerelease"]
        ]

    def get_release(self, tag: str):
        return self.releases.get(tag)

    def create_draft_release(self, tag: str, commit: str) -> dict:
        release = {
            "id": self.next_id,
            "tag_name": tag,
            "draft": True,
            "prerelease": False,
            "target_commitish": commit,
            "published_at": None,
            "html_url": MODULE.notes_url(tag),
            "assets": [],
        }
        self.next_id += 1
        self.releases[tag] = release
        self.events.append(("gh_create", tag))
        return release

    def upload_asset(self, release_id: int, name: str, source: Path) -> dict:
        release = next(item for item in self.releases.values() if item["id"] == release_id)
        if any(asset["name"] == name for asset in release["assets"]):
            raise MODULE.GitHubError(422)
        asset = self._asset(name, source.read_bytes())
        release["assets"].append(asset)
        self.upload_calls.append(name)
        self.events.append(("gh_upload", name))
        return asset

    def publish_release(self, release_id: int) -> dict:
        release = next(item for item in self.releases.values() if item["id"] == release_id)
        self.publish_calls += 1
        release["draft"] = False
        release["published_at"] = self.published_at
        self.tag_commits.setdefault(release["tag_name"], release["target_commitish"])
        self.events.append(("gh_publish", release["tag_name"]))
        return release

    def hash_asset(self, asset: dict) -> tuple[int, str]:
        body = asset["_body"]
        return len(body), hashlib.sha256(body).hexdigest()


class FakePublic:
    def __init__(self, r2: FakeR2, events: list | None = None) -> None:
        self.r2 = r2
        self.events = events if events is not None else []
        self.corrupt: set[str] = set()
        self.missing: set[str] = set()

    def get(self, url: str, expected_size: int) -> tuple[int, str]:
        prefix = f"{MODULE.PUBLIC_ORIGIN}/desktop/"
        key = "desktop/" + url[len(prefix) :]
        self.events.append(("public_get", key))
        if key in self.missing or key not in self.r2.objects:
            raise MODULE.PublishError("public_verify_failed", "fake public 404")
        body = self.r2.objects[key]["body"]
        if key in self.corrupt:
            body = body + b"tampered"
        return len(body), hashlib.sha256(body).hexdigest()


class Harness:
    def __init__(self, root: Path, version: str, *, key: bool = True, env: dict | None = None):
        self.events: list = []
        self.root = root
        self.version = version
        self.r2 = FakeR2(self.events)
        self.github = FakeGitHub(self.events)
        self.public = FakePublic(self.r2, self.events)
        self.signer = FakeSigner() if key else None
        self.env = env if env is not None else {}

    def run(self):
        return MODULE.publish(
            config(self.root, self.version),
            self.github,
            self.r2,
            self.public,
            self.signer,
            self.env,
        )

    def run_with(self, *, version: str | None = None, root: Path | None = None, commit: str = COMMIT):
        return MODULE.publish(
            config(root or self.root, version or self.version, commit),
            self.github,
            self.r2,
            self.public,
            self.signer,
            self.env,
        )


def latest_payload(r2: FakeR2) -> dict:
    stored = r2.objects[MODULE.LATEST_KEY]
    payload, _, _ = MODULE.parse_envelope(stored["body"])
    document = json.loads(payload)
    MODULE.validate_payload(document)
    return document


class AbsentKeyTests(unittest.TestCase):
    def test_absent_key_publishes_downloads_and_leaves_latest_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            harness.github.published_at = "2026-12-28T13:00:00+10:00"
            summary = harness.run()

            self.assertEqual(summary["latest"], "untouched")
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)
            self.assertIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            downloads = harness.r2.objects[MODULE.DOWNLOADS_KEY]
            self.assertEqual(downloads["cache_control"], "public, max-age=300")
            document = json.loads(downloads["body"])
            self.assertEqual(document["schema"], MODULE.DOWNLOADS_SCHEMA)
            self.assertEqual(document["version"], "0.3.0")
            self.assertEqual(document["published_at"], "2026-12-28T03:00:00Z")
            self.assertEqual(document["notes_url"], MODULE.notes_url("v0.3.0"))
            self.assertEqual(len(document["downloads"]), 4)
            for target in MODULE.TARGETS:
                key = "desktop/" + artifact_paths("0.3.0")[target]
                self.assertEqual(harness.r2.objects[key]["cache_control"], MODULE.CACHE_IMMUTABLE)
                self.assertEqual(
                    harness.r2.objects[key]["sha256_meta"],
                    hashlib.sha256(harness.r2.objects[key]["body"]).hexdigest(),
                )

            release = harness.github.get_release("v0.3.0")
            self.assertFalse(release["draft"])
            self.assertEqual(harness.github.publish_calls, 1)
            expected_names = sorted(pattern.format(version="0.3.0") for pattern in NAMES.values())
            self.assertEqual(sorted(harness.github.upload_calls), expected_names)
            self.assertEqual(len(release["assets"]), 4)

            order = [item for item in harness.events if item[0] in ("public_get", "r2_put", "gh_publish")]
            downloads_at = order.index(("r2_put", MODULE.DOWNLOADS_KEY))
            public_positions = [index for index, item in enumerate(order) if item[0] == "public_get"]
            self.assertEqual(len(public_positions), 4)
            self.assertLess(max(public_positions), downloads_at)
            self.assertLess(order.index(("gh_publish", "v0.3.0")), downloads_at)


class SignedTests(unittest.TestCase):
    def test_signing_key_writes_generation_one_and_latest_last(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            summary = harness.run()

            self.assertEqual(summary["latest"], "written")
            payload = latest_payload(harness.r2)
            self.assertEqual(payload["generation"], 1)
            self.assertEqual([release["version"] for release in payload["releases"]], ["0.3.0"])
            artifacts = payload["releases"][0]["artifacts"]
            self.assertEqual(len(artifacts), 4)
            for artifact in artifacts:
                self.assertIn(artifact["os"], ("macos", "windows"))
                self.assertIn(artifact["arch"], ("aarch64", "x86_64"))
                self.assertEqual(artifact["minimum_os"], MODULE.MINIMUM_OS[artifact["os"]])
                self.assertEqual(len(base64.b64decode(artifact["signature"])), 64)
            latest = harness.r2.objects[MODULE.LATEST_KEY]
            self.assertEqual(latest["cache_control"], "public, max-age=300")

            puts = [item[1] for item in harness.events if item[0] == "r2_put"]
            self.assertEqual(puts[-1], MODULE.LATEST_KEY)
            self.assertEqual(puts[-2], MODULE.DOWNLOADS_KEY)

    def test_second_release_appends_generation_two_and_carries_previous(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = make_stage(Path(tmp) / "one", "0.3.0")
            harness = Harness(first, "0.3.0", key=True)
            harness.run()
            first_payload = latest_payload(harness.r2)
            first_release = first_payload["releases"][0]

            second = make_stage(Path(tmp) / "two", "0.4.0")
            harness.run_with(version="0.4.0", root=second)
            payload = latest_payload(harness.r2)

            self.assertEqual(payload["generation"], 2)
            self.assertEqual([release["version"] for release in payload["releases"]], ["0.3.0", "0.4.0"])
            self.assertEqual(payload["releases"][0], first_release)
            self.assertEqual(json.loads(harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"])["version"], "0.4.0")

    def test_same_content_retry_reuses_the_exact_envelope_and_skips_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.run()
            latest_before = harness.r2.objects[MODULE.LATEST_KEY]["body"]
            downloads_before = harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"]
            writes_before = list(harness.r2.writes)
            publishes_before = harness.github.publish_calls
            uploads_before = list(harness.github.upload_calls)
            artifact_signs_before = harness.signer.artifact_calls

            summary = harness.run()

            self.assertEqual(summary["latest"], "unchanged")
            self.assertEqual(summary["downloads"], "unchanged")
            self.assertEqual(harness.r2.objects[MODULE.LATEST_KEY]["body"], latest_before)
            self.assertEqual(harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"], downloads_before)
            self.assertEqual(harness.r2.writes, writes_before)
            self.assertEqual(harness.github.publish_calls, publishes_before)
            self.assertEqual(harness.github.upload_calls, uploads_before)
            self.assertEqual(harness.signer.artifact_calls, artifact_signs_before)

    def test_absent_key_leaves_an_existing_signed_latest_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = make_stage(Path(tmp) / "one", "0.3.0")
            harness = Harness(first, "0.3.0", key=True)
            harness.run()
            latest_before = harness.r2.objects[MODULE.LATEST_KEY]["body"]

            second = make_stage(Path(tmp) / "two", "0.4.0")
            harness.signer = None
            summary = harness.run_with(version="0.4.0", root=second)

            self.assertEqual(summary["latest"], "untouched")
            self.assertEqual(harness.r2.objects[MODULE.LATEST_KEY]["body"], latest_before)
            self.assertEqual(json.loads(harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"])["version"], "0.4.0")


class ConflictTests(unittest.TestCase):
    def test_modified_stage_conflicts_with_a_published_github_asset_before_r2_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.run()
            writes_before = list(harness.r2.writes)
            publishes_before = harness.github.publish_calls
            uploads_before = list(harness.github.upload_calls)

            target_path = root / "desktop" / artifact_paths("0.3.0")["macos-aarch64"]
            target_path.write_bytes(b"different bytes")

            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_asset_conflict")
            self.assertEqual(harness.r2.writes, writes_before)
            self.assertEqual(harness.github.publish_calls, publishes_before)
            self.assertEqual(harness.github.upload_calls, uploads_before)
            self.assertNotEqual(
                harness.r2.objects["desktop/" + artifact_paths("0.3.0")["macos-aarch64"]]["body"],
                b"different bytes",
            )

    def test_modified_stage_with_a_missing_github_asset_conflicts_with_r2(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            harness.run()
            path = artifact_paths("0.3.0")["macos-aarch64"]
            release = harness.github.get_release("v0.3.0")
            release["assets"] = [asset for asset in release["assets"] if asset["name"] != NAMES["macos-aarch64"].format(version="0.3.0")]
            del harness.r2.objects[MODULE.DOWNLOADS_KEY]
            original = harness.r2.objects["desktop/" + path]["body"]
            (root / "desktop" / path).write_bytes(b"x" * len(original))

            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "artifact_conflict")
            self.assertEqual(harness.r2.objects["desktop/" + path]["body"], original)

    def test_obsolete_release_is_refused_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.github.add_published_release("v0.4.0")
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "obsolete_release")
            self.assertEqual(harness.r2.writes, [])
            self.assertEqual(harness.github.publish_calls, 0)
            self.assertEqual(harness.github.upload_calls, [])

    def test_public_verification_mismatch_blocks_manifests_and_github(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.public.corrupt.add("desktop/" + artifact_paths("0.3.0")["windows-x86_64"])
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "public_verify_failed")
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)
            self.assertIsNone(harness.github.get_release("v0.3.0"))

            harness.public.corrupt.clear()
            summary = harness.run()
            self.assertEqual(summary["latest"], "written")

    def test_stale_downloads_writer_fails_closed_then_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.r2.fail_conditional.add(MODULE.DOWNLOADS_KEY)
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "downloads_conflict")
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

            harness.r2.fail_conditional.clear()
            summary = harness.run()
            self.assertEqual(summary["downloads"], "written")
            self.assertEqual(summary["latest"], "written")

    def test_stale_latest_writer_fails_closed_with_downloads_already_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.r2.fail_conditional.add(MODULE.LATEST_KEY)
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "latest_conflict")
            self.assertIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

            harness.r2.fail_conditional.clear()
            summary = harness.run()
            self.assertEqual(summary["latest"], "written")

    def test_downloads_for_same_version_must_be_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            harness.run()
            stored = harness.r2.objects[MODULE.DOWNLOADS_KEY]
            document = json.loads(stored["body"])
            document["published_at"] = "2026-12-29T03:00:00Z"
            stored["body"] = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "downloads_conflict")

    def test_tampered_latest_fails_catalog_trust_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.run()
            writes_before = list(harness.r2.writes)
            stored = harness.r2.objects[MODULE.LATEST_KEY]
            envelope = json.loads(stored["body"])
            raw = bytearray(base64.b64decode(envelope["signature"]))
            raw[0] ^= 0x01
            envelope["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
            stored["body"] = (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")

            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "catalog_untrusted")
            self.assertEqual(harness.r2.writes, writes_before)


class ResumeTests(unittest.TestCase):
    def test_partial_draft_release_resumes_missing_assets_and_publishes_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            existing = ("macos-aarch64", "windows-x86_64")
            bodies = {
                NAMES[target].format(version="0.3.0"): f"staged-{target}-0.3.0".encode("utf-8")
                for target in existing
            }
            release = harness.github.add_published_release("v0.3.0", COMMIT, bodies)
            release["draft"] = True
            release["published_at"] = None
            del harness.github.tag_commits["v0.3.0"]

            summary = harness.run()

            self.assertEqual(harness.github.publish_calls, 1)
            self.assertFalse(harness.github.get_release("v0.3.0")["draft"])
            expected_missing = sorted(
                NAMES[target].format(version="0.3.0")
                for target in MODULE.TARGETS
                if target not in existing
            )
            self.assertEqual(sorted(harness.github.upload_calls), expected_missing)
            self.assertIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertEqual(summary["latest"], "untouched")

    def test_missing_r2_object_is_recovered_from_verified_stage_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            harness.run()
            path = artifact_paths("0.3.0")["windows-aarch64"]
            key = "desktop/" + path
            original = harness.r2.objects[key]["body"]
            del harness.r2.objects[key]
            downloads_before = harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"]
            publishes_before = harness.github.publish_calls

            summary = harness.run()

            self.assertEqual(summary["immutable"]["windows-aarch64"], "written")
            self.assertEqual(harness.r2.objects[key]["body"], original)
            self.assertEqual(harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"], downloads_before)
            self.assertEqual(harness.github.publish_calls, publishes_before)


class EnvironmentTests(unittest.TestCase):
    def test_r2_client_requires_the_exact_environment_names_without_logging_values(self):
        access = "test-r2-access-key"
        secret = "test-r2-secret-key"
        account = "testaccount123"
        bucket = "alloto-desktop"
        env = {
            "R2_ACCESS_KEY_ID": access,
            "R2_SECRET_ACCESS_KEY": secret,
            "R2_ACCOUNT_ID": account,
            "R2_BUCKET": bucket,
        }
        client = MODULE.R2Client.from_env(env)
        rendered = repr(client)
        for value in (access, secret, account, bucket):
            self.assertNotIn(value, rendered)

        with self.assertRaises(MODULE.PublishError) as caught:
            MODULE.R2Client.from_env({})
        self.assertEqual(caught.exception.code, "r2_config")
        message = str(caught.exception)
        for name in env:
            self.assertIn(name, message)
        for value in (access, secret, account, bucket):
            self.assertNotIn(value, message)

    def test_github_client_requires_a_token_without_logging_it(self):
        token = "test-github-token"
        client = MODULE.GitHubClient.from_env({"GITHUB_TOKEN": token})
        self.assertNotIn(token, repr(client))
        with self.assertRaises(MODULE.PublishError) as caught:
            MODULE.GitHubClient.from_env({})
        self.assertEqual(caught.exception.code, "gh_token_missing")
        self.assertNotIn(token, str(caught.exception))


class PreflightTests(unittest.TestCase):
    def test_event_ref_and_sha_mismatches_are_refused_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            for env, code in (
                ({"GITHUB_REF": "refs/heads/main"}, "event_ref_mismatch"),
                ({"GITHUB_REF_NAME": "v0.4.0"}, "event_ref_name_mismatch"),
                ({"GITHUB_SHA": "b" * 40}, "event_sha_mismatch"),
                ({"GITHUB_REPOSITORY": "someone/else"}, "repository_mismatch"),
                ({"GITHUB_EVENT_NAME": "workflow_dispatch"}, "event_name_mismatch"),
            ):
                with self.subTest(code=code):
                    harness = Harness(root, "0.3.0", key=True, env=env)
                    with self.assertRaises(MODULE.PublishError) as caught:
                        harness.run()
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(harness.r2.writes, [])
                    self.assertEqual(harness.github.publish_calls, 0)

    def test_stage_layout_requires_exactly_four_safe_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            extra = root / "desktop" / "v0.3.0" / "extra.txt"
            extra.write_text("nope", encoding="utf-8")
            with self.assertRaises(MODULE.PublishError) as caught:
                MODULE.load_stage(root, "0.3.0")
            self.assertEqual(caught.exception.code, "stage_layout")

        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            (root / "desktop" / artifact_paths("0.3.0")["macos-x86_64"]).unlink()
            with self.assertRaises(MODULE.PublishError) as caught:
                MODULE.load_stage(root, "0.3.0")
            self.assertEqual(caught.exception.code, "stage_layout")

        with tempfile.TemporaryDirectory() as tmp:
            make_stage(Path(tmp), "0.4.0")
            with self.assertRaises(MODULE.PublishError) as caught:
                MODULE.load_stage(Path(tmp), "0.3.0")
            self.assertEqual(caught.exception.code, "stage_layout")

    def test_a_draft_release_for_another_commit_is_refused_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.github.releases["v0.3.0"] = {
                "id": 99,
                "tag_name": "v0.3.0",
                "draft": True,
                "prerelease": False,
                "target_commitish": "b" * 40,
                "published_at": None,
                "html_url": MODULE.notes_url("v0.3.0"),
                "assets": [],
            }
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_tag_conflict")
            self.assertEqual(harness.r2.writes, [])
            self.assertEqual(harness.github.publish_calls, 0)

    def test_notes_url_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            harness.github.published_at = "2026-12-28T03:00:00Z"
            original = harness.github.create_draft_release

            def broken_create(tag: str, commit: str):
                release = original(tag, commit)
                release["html_url"] = "https://example.invalid/notes"
                return release

            harness.github.create_draft_release = broken_create
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_asset_conflict")
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)


if __name__ == "__main__":
    unittest.main()
