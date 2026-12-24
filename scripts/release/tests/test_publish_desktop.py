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


def release_env(version: str, commit: str = COMMIT) -> dict:
    tag = f"v{version}"
    return {
        "GITHUB_REPOSITORY": MODULE.REPOSITORY,
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": f"refs/tags/{tag}",
        "GITHUB_REF_NAME": tag,
        "GITHUB_SHA": commit,
    }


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
        self.reads: list[str] = []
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
        self.reads.append(key)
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
    """Fake whose by-tag endpoint 404s drafts; listing + by-id are authoritative."""

    def __init__(self, events: list | None = None, published_at: str = "2026-12-28T03:00:00Z") -> None:
        self.releases: dict[str, dict] = {}
        self.tag_commits: dict[str, str] = {}
        self.events = events if events is not None else []
        self.published_at = published_at
        self.next_id = 1
        self.publish_calls = 0
        self.create_calls = 0
        self.upload_calls: list[str] = []
        self.by_tag_calls = 0
        self.list_calls = 0
        self.on_list_stable = None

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

    def add_draft_release(self, tag: str, commit: str = COMMIT, bodies: dict[str, bytes] | None = None) -> dict:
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
        for name, body in (bodies or {}).items():
            release["assets"].append(self._asset(name, body))
        self.releases[tag] = release
        return release

    def get_tag_commit(self, tag: str):
        return self.tag_commits.get(tag)

    def list_releases(self) -> list[dict]:
        return list(self.releases.values())

    def list_stable_releases(self) -> list[dict]:
        self.list_calls += 1
        if self.on_list_stable is not None:
            self.on_list_stable(self, self.list_calls)
        return [
            release
            for release in self.releases.values()
            if not release["draft"] and not release["prerelease"]
        ]

    def get_release_by_id(self, release_id: int):
        for release in self.releases.values():
            if release["id"] == release_id:
                return release
        return None

    def find_release_by_tag(self, tag: str):
        candidates = [release for release in self.list_releases() if release.get("tag_name") == tag]
        if not candidates:
            return None
        if len(candidates) != 1:
            raise MODULE.PublishError("gh_release_ambiguous", "fake ambiguous release")
        release_id = candidates[0].get("id")
        document = self.get_release_by_id(release_id)
        if document is None:
            raise MODULE.PublishError("gh_release_missing", "fake listed release disappeared")
        if document.get("id") != release_id or document.get("tag_name") != tag:
            raise MODULE.PublishError("gh_release_mismatch", "fake corroboration mismatch")
        return document

    def get_release(self, tag: str):
        # The real GET /releases/tags/{tag} endpoint is published-only.
        self.by_tag_calls += 1
        release = self.releases.get(tag)
        if release is None or release["draft"]:
            return None
        return release

    def create_draft_release(self, tag: str, commit: str) -> dict:
        self.create_calls += 1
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
        if release["tag_name"] not in self.tag_commits:
            raise MODULE.GitHubError(422)
        self.publish_calls += 1
        release["draft"] = False
        release["published_at"] = self.published_at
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
        self.github.tag_commits[f"v{version}"] = COMMIT
        self.public = FakePublic(self.r2, self.events)
        self.signer = FakeSigner() if key else None
        self.custom_env = env
        self.env = env if env is not None else release_env(version)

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
        selected = version or self.version
        env = self.custom_env if self.custom_env is not None else release_env(selected, commit)
        return MODULE.publish(
            config(root or self.root, selected, commit),
            self.github,
            self.r2,
            self.public,
            self.signer,
            env,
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

            release = harness.github.releases["v0.3.0"]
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


    def test_unsigned_path_never_reads_or_writes_latest_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            hostile = b'{"hostile": "not an update envelope"'
            harness.r2.objects[MODULE.LATEST_KEY] = {
                "body": hostile,
                "etag": '"latest-left-alone"',
                "content_type": "application/json",
                "cache_control": MODULE.CACHE_ROOT,
                "sha256_meta": hashlib.sha256(hostile).hexdigest(),
            }
            summary = harness.run()

            self.assertEqual(summary["latest"], "untouched")
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.reads)
            self.assertEqual(harness.r2.objects[MODULE.LATEST_KEY]["body"], hostile)
            self.assertIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)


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
            harness.github.tag_commits["v0.4.0"] = COMMIT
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
            harness.github.tag_commits["v0.4.0"] = COMMIT
            harness.signer = None
            summary = harness.run_with(version="0.4.0", root=second)

            self.assertEqual(summary["latest"], "untouched")
            self.assertEqual(harness.r2.objects[MODULE.LATEST_KEY]["body"], latest_before)
            self.assertEqual(json.loads(harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"])["version"], "0.4.0")


@unittest.skipUnless(sys.platform == "darwin", "update signing runs on macOS")
class SignerKeyTests(unittest.TestCase):
    def test_a_key_the_app_does_not_trust_is_refused_before_anything_is_signed(self):
        with tempfile.TemporaryDirectory() as tmp:
            helper, calls = Path(tmp) / "helper", Path(tmp) / "calls"
            for status in (0, 1):
                helper.write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\nexit {status}\n')
                helper.chmod(0o755)
                calls.unlink(missing_ok=True)
                if status == 0:
                    MODULE.Signer(str(helper), "/key")
                else:
                    with self.assertRaises(MODULE.PublishError) as caught:
                        MODULE.Signer(str(helper), "/key")
                    self.assertEqual(caught.exception.code, "sign_failed")
                self.assertEqual(calls.read_text(), "check-key --key /key\n")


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
            release = harness.github.releases["v0.3.0"]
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
            self.assertNotIn("v0.3.0", harness.github.releases)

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


class FreshnessTests(unittest.TestCase):
    def _add_newer_on_call(self, harness, call_number: int):
        def hook(github, call):
            if call == call_number and "v0.4.0" not in github.releases:
                github.add_published_release("v0.4.0")

        harness.github.on_list_stable = hook

    def test_newer_stable_before_promotion_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)
            self._add_newer_on_call(harness, 4)
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "release_superseded")
            self.assertEqual(harness.github.publish_calls, 0)
            self.assertTrue(harness.github.releases["v0.3.0"]["draft"])
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

    def test_newer_stable_before_downloads_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            self._add_newer_on_call(harness, 5)
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "release_superseded")
            self.assertEqual(harness.github.publish_calls, 1)
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

    def test_newer_stable_before_latest_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            self._add_newer_on_call(harness, 6)
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "release_superseded")
            self.assertIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

    def test_unpublished_release_before_downloads_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)

            def hook(github, call):
                if call == 5:
                    github.releases["v0.3.0"]["draft"] = True

            harness.github.on_list_stable = hook
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_release_mismatch")
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

    def test_tag_deleted_before_promotion_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)

            def hook(github, call):
                if call == 4 and "v0.3.0" in github.tag_commits:
                    del github.tag_commits["v0.3.0"]

            harness.github.on_list_stable = hook
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_tag_missing")
            self.assertEqual(harness.github.publish_calls, 0)
            self.assertTrue(harness.github.releases["v0.3.0"]["draft"])
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

    def test_tag_deleted_before_draft_creation_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)

            def hook(github, call):
                if call == 3 and "v0.3.0" in github.tag_commits:
                    del github.tag_commits["v0.3.0"]

            harness.github.on_list_stable = hook
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_tag_missing")
            self.assertEqual(harness.github.create_calls, 0)
            self.assertEqual(harness.github.publish_calls, 0)
            self.assertNotIn("v0.3.0", harness.github.releases)
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)

    def test_tag_changed_before_downloads_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=False)

            def hook(github, call):
                if call == 5:
                    github.tag_commits["v0.3.0"] = "b" * 40

            harness.github.on_list_stable = hook
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_tag_conflict")
            self.assertEqual(harness.github.publish_calls, 1)
            self.assertNotIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertNotIn(MODULE.LATEST_KEY, harness.r2.objects)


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
            harness.github.add_draft_release("v0.3.0", COMMIT, bodies)

            summary = harness.run()

            self.assertEqual(harness.github.by_tag_calls, 0)
            self.assertEqual(harness.github.publish_calls, 1)
            self.assertFalse(harness.github.releases["v0.3.0"]["draft"])
            expected_missing = sorted(
                NAMES[target].format(version="0.3.0")
                for target in MODULE.TARGETS
                if target not in existing
            )
            self.assertEqual(sorted(harness.github.upload_calls), expected_missing)
            self.assertIn(MODULE.DOWNLOADS_KEY, harness.r2.objects)
            self.assertEqual(summary["latest"], "untouched")

    def test_exact_resume_uses_listing_and_a_fresh_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = make_stage(Path(tmp) / "one", "0.3.0")
            harness = Harness(first, "0.3.0", key=True)
            harness.run()
            latest_before = harness.r2.objects[MODULE.LATEST_KEY]["body"]
            downloads_before = harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"]
            writes_before = list(harness.r2.writes)
            publishes_before = harness.github.publish_calls
            uploads_before = list(harness.github.upload_calls)

            fresh = make_stage(Path(tmp) / "two", "0.3.0")
            summary = harness.run_with(root=fresh)

            self.assertEqual(harness.github.by_tag_calls, 0)
            self.assertEqual(summary["latest"], "unchanged")
            self.assertEqual(summary["downloads"], "unchanged")
            self.assertEqual(harness.r2.objects[MODULE.LATEST_KEY]["body"], latest_before)
            self.assertEqual(harness.r2.objects[MODULE.DOWNLOADS_KEY]["body"], downloads_before)
            self.assertEqual(harness.r2.writes, writes_before)
            self.assertEqual(harness.github.publish_calls, publishes_before)
            self.assertEqual(harness.github.upload_calls, uploads_before)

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


class GitHubApiTests(unittest.TestCase):
    def test_draft_is_discovered_from_listing_and_corroborated_by_id(self):
        client = MODULE.GitHubClient(token="safe-token")
        calls = []

        def fake_request(method, url, **kwargs):
            calls.append(url)
            if "/releases?per_page=" in url:
                return {}, json.dumps([{"id": 7, "tag_name": "v0.3.0", "draft": True}]).encode()
            if url.endswith("/releases/7"):
                return {}, json.dumps({"id": 7, "tag_name": "v0.3.0", "draft": True, "assets": []}).encode()
            raise AssertionError(f"unexpected GitHub URL: {url}")

        client._request = fake_request
        release = client.find_release_by_tag("v0.3.0")
        self.assertEqual(release["id"], 7)
        self.assertTrue(release["draft"])
        self.assertFalse(any("/releases/tags/" in url for url in calls))

    def test_corroboration_rejects_a_listing_that_disagrees_with_the_release_id(self):
        client = MODULE.GitHubClient(token="safe-token")

        def fake_request(method, url, **kwargs):
            if "/releases?per_page=" in url:
                return {}, json.dumps([{"id": 7, "tag_name": "v0.3.0", "draft": True}]).encode()
            if url.endswith("/releases/7"):
                return {}, json.dumps({"id": 8, "tag_name": "v0.3.0", "draft": True}).encode()
            raise AssertionError(f"unexpected GitHub URL: {url}")

        client._request = fake_request
        with self.assertRaises(MODULE.PublishError) as caught:
            client.find_release_by_tag("v0.3.0")
        self.assertEqual(caught.exception.code, "gh_release_mismatch")

    def test_annotated_tag_is_peeled_to_the_commit(self):
        client = MODULE.GitHubClient(token="safe-token")
        tag_object = "c" * 40

        def fake_request(method, url, **kwargs):
            if url.endswith("/git/ref/tags/v0.3.0"):
                return {}, json.dumps({"object": {"type": "tag", "sha": tag_object}}).encode()
            if url.endswith(f"/git/tags/{tag_object}"):
                return {}, json.dumps({"object": {"type": "commit", "sha": COMMIT}}).encode()
            raise AssertionError(f"unexpected GitHub URL: {url}")

        client._request = fake_request
        self.assertEqual(client.get_tag_commit("v0.3.0"), COMMIT)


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


    def test_hostile_newline_credentials_are_refused_without_leaking_markers(self):
        marker = "DO-NOT-LEAK-THIS-MARKER"
        token = marker + "\nX-Injected: yes"
        with self.assertRaises(MODULE.PublishError) as caught:
            MODULE.GitHubClient.from_env({"GITHUB_TOKEN": token})
        self.assertEqual(caught.exception.code, "gh_token_invalid")
        self.assertNotIn(marker, str(caught.exception))
        with self.assertRaises(MODULE.PublishError) as caught:
            MODULE.GitHubClient(token=token)
        self.assertEqual(caught.exception.code, "gh_token_invalid")
        self.assertNotIn(marker, str(caught.exception))

        base = {
            "R2_ACCESS_KEY_ID": "safeaccess",
            "R2_SECRET_ACCESS_KEY": "safesecret",
            "R2_ACCOUNT_ID": "testaccount123",
            "R2_BUCKET": "alloto-desktop",
        }
        for name in ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"):
            hostile = dict(base)
            hostile[name] = marker + "\r\nX-Injected: yes"
            with self.subTest(name=name):
                with self.assertRaises(MODULE.PublishError) as caught:
                    MODULE.R2Client.from_env(hostile)
                self.assertEqual(caught.exception.code, "r2_config")
                self.assertNotIn(marker, str(caught.exception))


    def test_transport_value_errors_are_redacted(self):
        marker = "DO-NOT-LEAK-TRANSPORT-MARKER"
        original = MODULE.http.client.HTTPSConnection

        class Hostile:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args, **kwargs):
                raise ValueError(f"invalid header {marker}")

            def close(self):
                pass

        MODULE.http.client.HTTPSConnection = Hostile
        try:
            github = MODULE.GitHubClient(token="safe-token")
            with self.assertRaises(MODULE.PublishError) as caught:
                github._request("GET", f"https://api.github.com/repos/{MODULE.REPOSITORY}/releases")
            self.assertEqual(caught.exception.code, "github_error")
            self.assertNotIn(marker, str(caught.exception))

            r2 = MODULE.R2Client("testaccount123", "alloto-desktop", "safeaccess", "safesecret")
            with self.assertRaises(MODULE.PublishError) as caught:
                r2.get_bytes("desktop/latest.json", 1024)
            self.assertEqual(caught.exception.code, "r2_error")
            self.assertNotIn(marker, str(caught.exception))
        finally:
            MODULE.http.client.HTTPSConnection = original


class PreflightTests(unittest.TestCase):
    def test_event_ref_and_sha_mismatches_are_refused_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            valid = release_env("0.3.0")
            for override, code in (
                ({"GITHUB_REF": "refs/heads/main"}, "event_ref_mismatch"),
                ({"GITHUB_REF_NAME": "v0.4.0"}, "event_ref_name_mismatch"),
                ({"GITHUB_SHA": "b" * 40}, "event_sha_mismatch"),
                ({"GITHUB_REPOSITORY": "someone/else"}, "repository_mismatch"),
                ({"GITHUB_EVENT_NAME": "workflow_dispatch"}, "event_name_mismatch"),
            ):
                with self.subTest(code=code):
                    env = {**valid, **override}
                    harness = Harness(root, "0.3.0", key=True, env=env)
                    with self.assertRaises(MODULE.PublishError) as caught:
                        harness.run()
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(harness.r2.writes, [])
                    self.assertEqual(harness.github.publish_calls, 0)

    def test_missing_tag_push_context_is_refused_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            for name, code in (
                ("GITHUB_REPOSITORY", "repository_missing"),
                ("GITHUB_EVENT_NAME", "event_name_missing"),
                ("GITHUB_REF", "event_ref_missing"),
                ("GITHUB_REF_NAME", "event_ref_name_missing"),
                ("GITHUB_SHA", "event_sha_missing"),
            ):
                with self.subTest(name=name):
                    env = release_env("0.3.0")
                    del env[name]
                    harness = Harness(root, "0.3.0", key=True, env=env)
                    with self.assertRaises(MODULE.PublishError) as caught:
                        harness.run()
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(harness.r2.writes, [])
                    self.assertEqual(harness.github.create_calls, 0)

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

    def test_missing_remote_tag_is_refused_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            del harness.github.tag_commits["v0.3.0"]
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_tag_missing")
            self.assertEqual(harness.r2.writes, [])
            self.assertEqual(harness.github.create_calls, 0)
            self.assertEqual(harness.github.publish_calls, 0)

    def test_wrong_remote_tag_is_refused_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_stage(Path(tmp), "0.3.0")
            harness = Harness(root, "0.3.0", key=True)
            harness.github.tag_commits["v0.3.0"] = "b" * 40
            harness.github.add_draft_release("v0.3.0", "b" * 40, {})
            with self.assertRaises(MODULE.PublishError) as caught:
                harness.run()
            self.assertEqual(caught.exception.code, "gh_tag_conflict")
            self.assertEqual(harness.r2.writes, [])
            self.assertEqual(harness.github.create_calls, 0)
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
