"""Synthetic tests for the Round 4 A2 trusted dependency trial.

These tests never fetch, install, build, use a network, run `sandbox-exec`,
create accounts, or execute candidate code.  They check the reviewed fixture
pins, the deterministic local Git fixture, manifest/lock verification, the
source snapshot/freeze helpers, the launch refusal, profile rules, and the
workflow contract with temporary synthetic paths only.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
import urllib.request
from contextlib import nullcontext
from email.message import Message
from pathlib import Path
from urllib.response import addinfourl
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

TOOLCHAIN_MODULE_SHA256 = (
    "adc9806c765f292115b0210803e303c148378954e2be6a0fefbb37b24651f990"
)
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


# The ordinary tests must not import or execute #40/#42 until their exact
# pinned bytes have been checked.  The trial module repeats the same check
# before loading them from those bytes.
_toolchain_matches = sorted(HERE.glob("d1_toolchain_*.py"))
assert len(_toolchain_matches) == 1, "expected one #40 toolchain module"
verify_pinned_file(_toolchain_matches[0], TOOLCHAIN_MODULE_SHA256)
verify_pinned_file(HERE / "d1_dependency_inputs.py", INVENTORY_MODULE_SHA256)

trial = load_module("d1_dependency_trial", HERE / "d1_dependency_trial.py")


def private_base() -> tempfile.TemporaryDirectory:
    base = tempfile.TemporaryDirectory()
    root = Path(base.name)
    (root / "home").mkdir()
    (root / "tmp").mkdir()
    return base


class ReusePinTests(unittest.TestCase):
    def test_reviewed_40_and_42_module_pins_match(self):
        pins = trial.verify_module_pins()
        self.assertEqual(pins["rust_version"], "1.100.1")
        self.assertEqual(pins["host"], trial.TOOLCHAIN_HOST_TRIPLE)
        self.assertEqual(pins["rustc_commit"], trial.TOOLCHAIN_RUSTC_COMMIT)
        self.assertEqual(pins["cargo_commit"], trial.TOOLCHAIN_CARGO_COMMIT)
        self.assertEqual(pins["channel_sha256"], trial.TOOLCHAIN_CHANNEL_SHA256)
        self.assertEqual(pins["archive_sha256"], trial.TOOLCHAIN_ARCHIVE_SHA256)
        self.assertEqual(
            pins["components"],
            ["rustc", f"rust-std-{trial.TOOLCHAIN_HOST_TRIPLE}", "cargo"],
        )
        self.assertEqual(
            pins["toolchain_module_sha256"], trial.TOOLCHAIN_MODULE_SHA256
        )
        self.assertEqual(
            pins["inventory_module_sha256"], trial.INVENTORY_MODULE_SHA256
        )

    def test_reviewed_fixture_sources_match_their_hashes(self):
        hashes = trial.verify_fixture_sources(trial.FIXTURE_DIR)
        self.assertEqual(hashes, trial.FIXTURE_FILES)
        self.assertEqual(hashes["git-dep/Cargo.toml"], trial.FIXTURE_FILES["git-dep/Cargo.toml"])
        self.assertEqual(len(trial.REGISTRY_CHECKSUM), 64)
        self.assertEqual(len(trial.REGISTRY_SOURCE_SHA256), 64)

    def test_baseline_42_ledger_is_the_pinned_inventory(self):
        ledger = trial.inventory.derive_reviewed_ledger()
        self.assertEqual(ledger["lock_sha256"], trial.REVIEWED_LOCK_SHA256)
        self.assertEqual(ledger["ledger_sha256"], trial.REVIEWED_LEDGER_SHA256)
        self.assertEqual(
            ledger["counts"],
            {"packages": 659, "registry": 638, "git": 18, "workspace": 3},
        )

    def test_ordinary_tests_verify_pinned_bytes_before_exec(self):
        trial_test = (HERE / "test_d1_dependency_trial.py").read_text(
            encoding="utf-8"
        )
        self.assertLess(
            trial_test.index("verify_pinned_file(_toolchain_matches[0]"),
            trial_test.index('trial = load_module("d1_dependency_trial"'),
        )
        self.assertLess(
            trial_test.index('verify_pinned_file(HERE / "d1_dependency_inputs.py"'),
            trial_test.index('trial = load_module("d1_dependency_trial"'),
        )
        inputs_test = (HERE / "test_d1_dependency_inputs.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("REVIEWED_MODULE_SHA256", inputs_test)
        self.assertLess(
            inputs_test.index("actual = hashlib.sha256(data).hexdigest()"),
            inputs_test.index('dep = load_module("d1_dependency_inputs"'),
        )


class FixtureTests(unittest.TestCase):
    def test_deterministic_git_fixture_matches_pinned_commit_and_tree(self):
        with private_base() as raw:
            base = Path(raw)
            info = trial.initialize_git_fixture(
                source=trial.FIXTURE_DIR / "git-dep",
                destination=base / "git-dep",
                base=base,
            )
            self.assertEqual(info["commit"], trial.GIT_FIXTURE_COMMIT)
            self.assertEqual(info["tree"], trial.GIT_FIXTURE_TREE)
            self.assertTrue(info["clean"])
            self.assertEqual(info["url_scheme"], "file")
            self.assertEqual(
                info["source_sha256"],
                {
                    "Cargo.toml": trial.FIXTURE_FILES["git-dep/Cargo.toml"],
                    "src/lib.rs": trial.FIXTURE_FILES["git-dep/src/lib.rs"],
                },
            )

    def test_materialized_fixture_verifies_and_freezes(self):
        with private_base() as raw:
            base = Path(raw)
            try:
                info = trial.materialize_fixture(base)
                fixture = info["path"]
                self.assertEqual(info["git"]["commit"], trial.GIT_FIXTURE_COMMIT)
                self.assertEqual(info["git"]["tree"], trial.GIT_FIXTURE_TREE)
                self.assertEqual(info["lock"]["git_commit"], trial.GIT_FIXTURE_COMMIT)
                self.assertEqual(info["lock"]["registry_checksum"], trial.REGISTRY_CHECKSUM)
                self.assertEqual(
                    info["lock"]["packages"],
                    sorted(
                        [
                            info["manifest"]["root_name"],
                            info["manifest"]["git_name"],
                            trial.REGISTRY_NAME,
                        ]
                    ),
                )
                trial.freeze_tree(fixture)
                frozen = trial.snapshot_tree(fixture)
                self.assertEqual(
                    frozen["files"]["Cargo.toml"]["mode"],
                    0o444,
                )
                self.assertEqual(
                    frozen["files"]["Cargo.lock"]["mode"],
                    0o444,
                )
                self.assertEqual(frozen["files"]["src/main.rs"]["mode"], 0o444)
                self.assertEqual(
                    frozen["files"][".cargo/config.toml"]["mode"], 0o444
                )
                self.assertEqual(frozen["dirs"]["git-dep"]["mode"], 0o555)
                trial.require_snapshot_equal(
                    frozen, trial.snapshot_tree(fixture), "stable"
                )
            finally:
                trial.force_rmtree(base)

    def test_render_and_lock_verifier_reject_changed_inputs(self):
        with private_base() as raw:
            base = Path(raw)
            try:
                info = trial.materialize_fixture(base)
                fixture = info["path"]
                manifest = info["manifest"]
                lock_text = (fixture / "Cargo.lock").read_text(encoding="utf-8")
                url = manifest["git_url"]
                root = manifest["root_name"]
                git = manifest["git_name"]
                verified = trial.verify_lock_document(
                    lock_text, git_url=url, root_name=root, git_name=git
                )
                self.assertEqual(verified["format"], 4)
                mutations = (
                    (
                        lock_text.replace(
                            trial.REGISTRY_CHECKSUM, "0" * 64, 1
                        ),
                        "registry checksum",
                    ),
                    (
                        lock_text.replace(
                            trial.GIT_FIXTURE_COMMIT, "0" * 40
                        ),
                        "Git revision",
                    ),
                    (
                        lock_text.replace(
                            f'name = "{trial.REGISTRY_NAME}"',
                            'name = "cfg-if-other"',
                            1,
                        ),
                        "package set",
                    ),
                    (
                        lock_text.replace(' "cfg-if",\n', "", 1),
                        "dependency set",
                    ),
                    (
                        lock_text.replace("version = 4", "version = 3", 1),
                        "format",
                    ),
                    (
                        lock_text.replace(
                            trial.inventory.REGISTRY_ORIGIN,
                            "registry+https://example.invalid/index",
                            1,
                        ),
                        "registry source",
                    ),
                )
                for text, label in mutations:
                    with self.subTest(label=label):
                        with self.assertRaises(trial.PreflightError):
                            trial.verify_lock_document(
                                text, git_url=url, root_name=root, git_name=git
                            )
            finally:
                trial.force_rmtree(base)

    def test_snapshot_detects_content_mode_extra_file_link_and_hardlink(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "fixture"
            (root / "src").mkdir(parents=True)
            (root / "Cargo.toml").write_text("a\n", encoding="utf-8")
            (root / "src" / "main.rs").write_text("b\n", encoding="utf-8")
            before = trial.snapshot_tree(root)

            (root / "Cargo.toml").write_text("changed\n", encoding="utf-8")
            with self.assertRaises(trial.PreflightError):
                trial.require_snapshot_equal(
                    before, trial.snapshot_tree(root), "content"
                )
            (root / "Cargo.toml").write_text("a\n", encoding="utf-8")
            trial.require_snapshot_equal(before, trial.snapshot_tree(root), "restored")

            os.chmod(root / "Cargo.toml", 0o600)
            with self.assertRaises(trial.PreflightError):
                trial.require_snapshot_equal(
                    before, trial.snapshot_tree(root), "mode"
                )
            os.chmod(root / "Cargo.toml", 0o644)

            (root / "extra").write_text("x", encoding="utf-8")
            with self.assertRaises(trial.PreflightError):
                trial.require_snapshot_equal(
                    before, trial.snapshot_tree(root), "extra"
                )
            (root / "extra").unlink()

            moved = root / "src" / "main.rs"
            original = root / "moved"
            moved.rename(original)
            moved.symlink_to(original)
            with self.assertRaises(trial.PreflightError):
                trial.snapshot_tree(root)
            moved.unlink()
            original.rename(moved)

            os.link(root / "Cargo.toml", root / "hardlink")
            with self.assertRaises(trial.PreflightError):
                trial.snapshot_tree(root)

    def test_frozen_tree_blocks_accidental_writes_and_thaws(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "fixture"
            (root / "src").mkdir(parents=True)
            (root / "src" / "main.rs").write_text("b\n", encoding="utf-8")
            trial.freeze_tree(root)
            with self.assertRaises(PermissionError):
                (root / "src" / "main.rs").write_text("x\n", encoding="utf-8")
            trial.thaw_tree(root)
            (root / "src" / "main.rs").write_text("x\n", encoding="utf-8")


class DownloadTests(unittest.TestCase):
    payload = b"synthetic pinned download\n"

    def response(self, url, *, location=None):
        headers = Message()
        if location is not None:
            headers["Location"] = location
        result = addinfourl(
            io.BytesIO(self.payload), headers, url, 302 if location else 200
        )
        result.msg = "Found" if location else "OK"
        return result

    def test_all_preparation_downloads_stop_before_following_redirects(self):
        channel = trial.toolchain.RUST_CHANNEL_URL
        archive = trial.toolchain.RUST_ARCHIVE_URL
        crate = trial.CRATE_URL
        for redirect_at, prepare, expected_requests in (
            (channel, trial.install_toolchain, [channel]),
            (archive, trial.install_toolchain, [channel, archive]),
            (crate, trial.download_pinned_crate, [crate]),
        ):
            for location in ("https://unapproved.invalid/artifact", "/other"):
                with self.subTest(download=redirect_at, location=location):
                    opened = []

                    def transport(_, request, **kwargs):
                        url = request.full_url
                        opened.append(url)
                        return self.response(
                            url, location=location if url == redirect_at else None
                        )

                    with (
                        private_base() as raw,
                        mock.patch.object(urllib.request.AbstractHTTPHandler,
                                          "do_open", side_effect=transport),
                        mock.patch.object(trial.toolchain, "RUST_CHANNEL_SHA256",
                                          sha256_bytes(self.payload)),
                        mock.patch.object(trial.toolchain, "verify_channel_metadata",
                                          return_value={}),
                        self.assertRaisesRegex(trial.PreflightError, "download"),
                    ):
                        prepare(Path(raw))
                    self.assertEqual(opened, expected_requests)

    def test_unapproved_initial_toolchain_url_is_rejected_before_transport(self):
        for url in ("https://unapproved.invalid/artifact",
                    "http://static.rust-lang.org/dist/channel-rust-1.100.1.toml"):
            with (
                self.subTest(url=url),
                private_base() as raw,
                mock.patch.object(trial.toolchain, "RUST_CHANNEL_URL", url),
                mock.patch.object(urllib.request.AbstractHTTPHandler, "do_open",
                                  side_effect=AssertionError("unapproved request")),
                self.assertRaisesRegex(trial.PreflightError, "approved"),
            ):
                trial.install_toolchain(Path(raw))

    def test_direct_crate_download_checks_hash_and_byte_bound(self):
        for expected, limit, error in (
            (sha256_bytes(self.payload), len(self.payload), None),
            ("0" * 64, len(self.payload), "reviewed hash"),
            (sha256_bytes(self.payload), len(self.payload) - 1, "exceeded"),
        ):
            with (
                self.subTest(error=error),
                private_base() as raw,
                mock.patch.object(urllib.request.AbstractHTTPHandler, "do_open",
                                  return_value=self.response(trial.CRATE_URL)),
                mock.patch.object(trial, "REGISTRY_CHECKSUM", expected),
                mock.patch.object(trial, "MAX_CRATE_BYTES", limit),
            ):
                if error:
                    with self.assertRaisesRegex(trial.PreflightError, error):
                        trial.download_pinned_crate(Path(raw))
                else:
                    info = trial.download_pinned_crate(Path(raw))
                    self.assertEqual(info["path"].read_bytes(), self.payload)
                    self.assertEqual(info["sha256"], expected)


class VendorTests(unittest.TestCase):
    top = "cfg-if-1.0.0"
    source = b"pub const SYNTHETIC: u8 = 1;\n"

    def synthetic_crate(self, path: Path, *, source: bytes | None = None) -> str:
        payload = self.source if source is None else source
        with tarfile.open(path, mode="w:gz") as bundle:
            def add_dir(name: str) -> None:
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                bundle.addfile(info)

            def add_file(name: str, data: bytes) -> None:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o644
                bundle.addfile(info, io.BytesIO(data))

            add_dir(self.top)
            add_dir(f"{self.top}/src")
            add_file(
                f"{self.top}/Cargo.toml",
                b'[package]\nname = "cfg-if"\nversion = "1.0.0"\n',
            )
            add_file(f"{self.top}/src/lib.rs", payload)
        return hashlib.sha256(payload).hexdigest()

    def raw_member(
        self,
        name: str,
        data: bytes = b"",
        *,
        size: int | None = None,
        directory: bool = False,
        pad: bool = True,
        kind: bytes = tarfile.REGTYPE,
    ) -> bytes:
        info = tarfile.TarInfo(name)
        info.size = len(data) if size is None else size
        info.mode = 0o755 if directory else 0o644
        info.type = tarfile.DIRTYPE if directory else kind
        payload = b"" if directory else data
        header = info.tobuf(format=tarfile.USTAR_FORMAT)
        padding = b"\0" * ((-len(payload)) % 512) if pad else b""
        return header + payload + padding

    def gzip_archive(self, *members: bytes, end: bool = True) -> bytes:
        tail = b"\0" * 1024 if end else b""
        return gzip.compress(b"".join(members) + tail)

    def test_crate_url_is_the_fixed_reviewed_origin(self):
        self.assertEqual(
            trial.CRATE_URL,
            "https://static.crates.io/crates/cfg-if/cfg-if-1.0.0.crate",
        )
        self.assertEqual(len(trial.REGISTRY_CHECKSUM), 64)

    def test_crate_vendor_reconstruction_authenticates_files(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            crate = root / "cfg-if-1.0.0.crate"
            source_hash = self.synthetic_crate(crate)
            package = "a" * 64
            destination = root / "vendor" / "cfg-if"
            destination.parent.mkdir(mode=0o700)
            info = trial.extract_crate_vendor(
                crate,
                destination,
                expected_source_sha256=source_hash,
                expected_package_checksum=package,
            )
            self.assertEqual(info["file_count"], 2)
            self.assertEqual(info["package"], package)
            checksum = trial.read_vendor_checksum(destination)
            self.assertEqual(checksum["package"], package)
            self.assertEqual(checksum["files"]["src/lib.rs"], source_hash)
            self.assertEqual(
                checksum["files"]["Cargo.toml"],
                trial.sha256_file(destination / "Cargo.toml"),
            )
            self.assertEqual(
                trial.sha256_file(destination / "src" / "lib.rs"), source_hash
            )

    def test_crate_vendor_rejects_links_absolute_paths_and_wrong_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for member_kind in ("link", "absolute", "escape"):
                crate = root / f"{member_kind}.crate"
                with tarfile.open(crate, mode="w:gz") as bundle:
                    info = tarfile.TarInfo(f"{self.top}/Cargo.toml")
                    info.size = 2
                    bundle.addfile(info, io.BytesIO(b"x\n"))
                    if member_kind == "link":
                        link = tarfile.TarInfo(f"{self.top}/src/lib.rs")
                        link.type = tarfile.SYMTYPE
                        link.linkname = "/etc/passwd"
                        bundle.addfile(link)
                    elif member_kind == "absolute":
                        absolute = tarfile.TarInfo("/absolute")
                        absolute.size = 1
                        bundle.addfile(absolute, io.BytesIO(b"x"))
                    else:
                        escape = tarfile.TarInfo(f"{self.top}/../escape")
                        escape.size = 1
                        bundle.addfile(escape, io.BytesIO(b"x"))
                with self.subTest(kind=member_kind):
                    destination = root / f"vendor-{member_kind}" / "cfg-if"
                    destination.parent.mkdir(mode=0o700)
                    with self.assertRaises(trial.PreflightError):
                        trial.extract_crate_vendor(
                            crate,
                            destination,
                            expected_source_sha256="a" * 64,
                            expected_package_checksum="b" * 64,
                        )
            crate = root / "wrong-source.crate"
            self.synthetic_crate(crate, source=b"different\n")
            destination = root / "vendor-wrong" / "cfg-if"
            destination.parent.mkdir(mode=0o700)
            with self.assertRaises(trial.PreflightError):
                trial.extract_crate_vendor(
                    crate,
                    destination,
                    expected_source_sha256=self.synthetic_crate(
                        root / "expected.crate"
                    ),
                    expected_package_checksum="b" * 64,
                )

    def test_vendor_and_build_config_are_authenticated(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            vendor = root / "vendor"
            vendor.mkdir(mode=0o700)
            crate = root / "cfg-if-1.0.0.crate"
            source_hash = self.synthetic_crate(crate)
            package = "a" * 64
            trial.extract_crate_vendor(
                crate,
                vendor / "cfg-if",
                expected_source_sha256=source_hash,
                expected_package_checksum=package,
            )
            git_name = "alloto-test-git"
            trial.vendor_git_package(trial.FIXTURE_DIR / "git-dep", vendor / git_name)
            trial.freeze_tree(vendor)
            with (
                mock.patch.object(trial, "REGISTRY_CHECKSUM", package),
                mock.patch.object(trial, "REGISTRY_SOURCE_SHA256", source_hash),
            ):
                info = trial.verify_vendor(vendor, git_name=git_name)
            self.assertEqual(info["packages"], sorted(["cfg-if", git_name]))
            self.assertEqual(info["cfg_if_package_sha256"], package)
            self.assertEqual(info["git_package_sha256"], None)
            self.assertEqual(
                info["git_files"],
                {
                    "Cargo.toml": trial.FIXTURE_FILES["git-dep/Cargo.toml"],
                    "src/lib.rs": trial.FIXTURE_FILES["git-dep/src/lib.rs"],
                },
            )
            config = trial.build_config_text(
                vendor=vendor,
                git_url="file:///tmp/git-dep",
                git_commit="a" * 40,
            )
            self.assertIn("[source.crates-io]", config)
            self.assertIn(
                '[source."git+file:///tmp/git-dep?rev=' + "a" * 40 + '"]',
                config,
            )
            self.assertIn(f'directory = "{vendor}"', config)

    def test_ancestor_and_home_cargo_config_are_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            fixture = root / "fixture"
            (fixture / ".cargo").mkdir(parents=True)
            shutil.copyfile(
                trial.FIXTURE_DIR / "cargo-config.toml",
                fixture / ".cargo" / "config.toml",
            )
            home = root / "home"
            (home / ".cargo").mkdir(parents=True)
            build_home = root / "build-home"
            build_home.mkdir()
            (build_home / "config.toml").write_text("x", encoding="utf-8")
            vendor = root / "vendor"
            (vendor / "cfg-if").mkdir(parents=True)
            (vendor / "git").mkdir()
            audit = trial.assert_no_ancestor_cargo_config(
                fixture=fixture,
                home=home,
                build_home=build_home,
                vendor=vendor,
            )
            self.assertTrue(audit["build_config_only"])
            (root / ".cargo").mkdir()
            (root / ".cargo" / "config.toml").write_text("x", encoding="utf-8")
            with self.assertRaises(trial.PreflightError):
                trial.assert_no_ancestor_cargo_config(
                    fixture=fixture,
                    home=home,
                    build_home=build_home,
                    vendor=vendor,
                )
            (root / ".cargo" / "config.toml").unlink()
            (home / ".cargo" / "config").symlink_to(root / "nonexistent")
            with self.assertRaisesRegex(trial.PreflightError, "home Cargo config"):
                trial.assert_no_ancestor_cargo_config(
                    fixture=fixture, home=home, build_home=build_home, vendor=vendor,
                )

    def test_crate_vendor_bounds_archive_snapshot_before_decoding(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            parent = root / "vendor"
            parent.mkdir(mode=0o700)
            destination = parent / "cfg-if"
            archive = root / "oversized.crate"
            archive.write_bytes(b"x" * 32)
            os.chmod(archive, 0o600)
            for source in (archive, b"x" * 32):
                with (
                    self.subTest(source=type(source).__name__),
                    mock.patch.object(
                        trial, "MAX_RETAINED_ARCHIVE_BYTES", 16
                    ),
                    self.assertRaisesRegex(trial.PreflightError, "byte bound"),
                ):
                    trial.extract_crate_vendor(
                        source,
                        destination,
                        expected_source_sha256=None,
                        expected_package_checksum="a" * 64,
                    )
                self.assertEqual(list(parent.iterdir()), [])

    def test_crate_vendor_bounds_decoded_stream_including_metadata(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            parent = root / "vendor"
            parent.mkdir(mode=0o700)
            crate = self.gzip_archive(
                self.raw_member(self.top, directory=True),
                self.raw_member(f"{self.top}/src", directory=True),
                self.raw_member(f"{self.top}/src/lib.rs", self.source),
            )
            with (
                mock.patch.object(trial, "MAX_CRATE_DECODED_BYTES", 256),
                self.assertRaisesRegex(trial.PreflightError, "decoded"),
            ):
                trial.extract_crate_vendor(
                    crate,
                    parent / "cfg-if",
                    expected_source_sha256=None,
                    expected_package_checksum="a" * 64,
                )
            self.assertEqual(list(parent.iterdir()), [])

    def test_crate_vendor_bounds_members_total_bytes_and_member_count(self):
        crate = self.gzip_archive(
            self.raw_member(self.top, directory=True),
            self.raw_member(f"{self.top}/src", directory=True),
            self.raw_member(f"{self.top}/Cargo.toml", b"c" * 12),
            self.raw_member(f"{self.top}/src/lib.rs", self.source),
        )
        cases = (
            ("member", {"MAX_CRATE_MEMBER_BYTES": 16}, "member exceeds"),
            ("cumulative", {"MAX_CRATE_EXTRACTED_BYTES": 30}, "cumulative"),
            ("members", {"MAX_CRATE_MEMBERS": 2}, "member count"),
        )
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw) / "vendor"
            parent.mkdir(mode=0o700)
            for label, overrides, error in cases:
                with (
                    self.subTest(case=label),
                    mock.patch.multiple(trial, **overrides),
                    self.assertRaisesRegex(trial.PreflightError, error),
                ):
                    trial.extract_crate_vendor(
                        crate,
                        parent / "cfg-if",
                        expected_source_sha256=None,
                        expected_package_checksum="a" * 64,
                    )
                self.assertEqual(list(parent.iterdir()), [])

    def test_crate_vendor_rejects_oversized_member_before_reading_it(self):
        crate = self.gzip_archive(
            self.raw_member(self.top, directory=True),
            self.raw_member(f"{self.top}/src/lib.rs", size=1024),
        )
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw) / "vendor"
            parent.mkdir(mode=0o700)
            read = gzip.GzipFile.read
            reads = []

            def record_read(stream, size):
                reads.append(size)
                return read(stream, size)

            with (
                mock.patch.object(trial, "MAX_CRATE_MEMBER_BYTES", 16),
                mock.patch.object(gzip.GzipFile, "read", record_read),
                self.assertRaisesRegex(trial.PreflightError, "member exceeds"),
            ):
                trial.extract_crate_vendor(
                    crate,
                    parent / "cfg-if",
                    expected_source_sha256=None,
                    expected_package_checksum="a" * 64,
                )
            self.assertEqual(reads, [512, 512])
            self.assertEqual(list(parent.iterdir()), [])

    def test_crate_vendor_accepts_a_bounded_gnu_long_name(self):
        name = f"{self.top}/" + "a" * 110
        crate = self.gzip_archive(
            self.raw_member("long-name", name.encode() + b"\0",
                            kind=tarfile.GNUTYPE_LONGNAME),
            self.raw_member(f"{self.top}/placeholder", b"content"),
        )
        with tempfile.TemporaryDirectory() as raw:
            destination = Path(raw) / "cfg-if"
            trial.extract_crate_vendor(crate, destination, expected_source_sha256=None)
            self.assertEqual((destination / ("a" * 110)).read_bytes(), b"content")

    def test_crate_vendor_bounds_or_refuses_extensions_before_reading_payloads(self):
        long_name = self.raw_member(
            "long-name", f"{self.top}/name\0".encode(), kind=tarfile.GNUTYPE_LONGNAME
        )
        cases = (
            (self.raw_member("long-name", size=4097, kind=tarfile.GNUTYPE_LONGNAME),
             {}, "metadata exceeds"),
            (long_name + self.raw_member("long-name", size=1, kind=tarfile.GNUTYPE_LONGNAME),
             {}, "metadata count"),
            (long_name + self.raw_member(f"{self.top}/file"),
             {"MAX_CRATE_MEMBERS": 1}, "member count"),
            (self.raw_member("pax", size=1, kind=tarfile.XHDTYPE), {}, "PAX metadata"),
            (self.raw_member("pax", size=1, kind=tarfile.XGLTYPE), {}, "PAX metadata"),
            (self.raw_member("sparse", kind=tarfile.GNUTYPE_SPARSE), {}, "sparse"),
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for header, limits, error in cases:
                with (
                    self.subTest(error=error),
                    mock.patch.multiple(trial, **limits) if limits else nullcontext(),
                    self.assertRaisesRegex(trial.PreflightError, error),
                ):
                    trial.extract_crate_vendor(
                        self.gzip_archive(header, end=False), root / "cfg-if",
                        expected_source_sha256=None,
                    )
                self.assertEqual(list(root.iterdir()), [])

    def test_crate_vendor_does_not_accept_short_padding_or_incomplete_end(self):
        cases = (
            self.gzip_archive(
                self.raw_member("long-name", b"name\0", pad=False, kind=tarfile.GNUTYPE_LONGNAME),
                end=False,
            ),
            self.gzip_archive(self.raw_member(f"{self.top}/regular", b"data", pad=False), end=False),
            self.gzip_archive(self.raw_member(f"{self.top}/regular", b"data"), b"\0" * 512, end=False),
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            read = gzip.GzipFile.read

            def stop_at_eof(stream, size):
                self.assertFalse(exhausted)
                chunk = read(stream, size)
                if len(chunk) < size:
                    exhausted.append(True)
                return chunk

            for crate in cases:
                exhausted = []
                with (
                    self.subTest(crate=crate),
                    mock.patch.object(gzip.GzipFile, "read", stop_at_eof),
                    mock.patch.object(gzip.GzipFile, "seek", side_effect=AssertionError("seek")),
                    self.assertRaisesRegex(trial.PreflightError, "truncated"),
                ):
                    trial.extract_crate_vendor(crate, root / "cfg-if", expected_source_sha256=None)
                self.assertEqual(list(root.iterdir()), [])
                self.assertTrue(exhausted)

    def test_crate_vendor_rejects_truncated_streams_without_published_state(self):
        valid = self.gzip_archive(
            self.raw_member(self.top, directory=True),
            self.raw_member(f"{self.top}/src/lib.rs", self.source),
        )
        short_member = self.gzip_archive(
            self.raw_member(self.top, directory=True),
            self.raw_member(
                f"{self.top}/src/lib.rs", b"short", size=20, pad=False
            ),
            end=False,
        )
        cases = (
            ("gzip", valid[: len(valid) // 2]),
            ("gzip trailer", valid[:-1]),
            ("member", short_member),
        )
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw) / "vendor"
            parent.mkdir(mode=0o700)
            for label, data in cases:
                with (
                    self.subTest(case=label),
                    self.assertRaisesRegex(
                        trial.PreflightError, "could not extract"
                    ),
                ):
                    trial.extract_crate_vendor(
                        data,
                        parent / "cfg-if",
                        expected_source_sha256=None,
                        expected_package_checksum="a" * 64,
                    )
                self.assertEqual(list(parent.iterdir()), [])

    def test_crate_vendor_never_replaces_existing_or_leaves_partial_trees(self):
        valid = self.gzip_archive(
            self.raw_member(self.top, directory=True),
            self.raw_member(f"{self.top}/src", directory=True),
            self.raw_member(f"{self.top}/src/lib.rs", self.source),
        )
        partial = self.gzip_archive(
            self.raw_member(self.top, directory=True),
            self.raw_member(f"{self.top}/Cargo.toml", b"c" * 12),
            self.raw_member(f"{self.top}/src/lib.rs", b"x" * 32),
        )
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw) / "vendor"
            parent.mkdir(mode=0o700)
            destination = parent / "cfg-if"
            for existing in ("dir", "file"):
                if existing == "dir":
                    destination.mkdir(mode=0o700)
                else:
                    destination.write_bytes(b"keep")
                before = os.lstat(destination)
                with self.assertRaisesRegex(
                    trial.PreflightError, "already exists"
                ):
                    trial.extract_crate_vendor(
                        valid,
                        destination,
                        expected_source_sha256=None,
                        expected_package_checksum="a" * 64,
                    )
                after = os.lstat(destination)
                self.assertEqual(
                    (before.st_dev, before.st_ino, before.st_mode),
                    (after.st_dev, after.st_ino, after.st_mode),
                )
                if existing == "dir":
                    self.assertEqual(list(destination.iterdir()), [])
                    destination.rmdir()
                else:
                    self.assertEqual(destination.read_bytes(), b"keep")
                    destination.unlink()
            with (
                mock.patch.object(trial, "MAX_CRATE_MEMBER_BYTES", 16),
                self.assertRaisesRegex(
                    trial.PreflightError, "member exceeds"
                ),
            ):
                trial.extract_crate_vendor(
                    partial,
                    destination,
                    expected_source_sha256=None,
                    expected_package_checksum="a" * 64,
                )
            self.assertEqual(list(parent.iterdir()), [])
            os.chmod(parent, 0o755)
            with self.assertRaisesRegex(trial.PreflightError, "not private"):
                trial.extract_crate_vendor(
                    valid,
                    destination,
                    expected_source_sha256=None,
                    expected_package_checksum="a" * 64,
                )

    def test_vendor_checksum_creation_is_exclusive_and_case_insensitive(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            directory = root / "pkg"
            directory.mkdir(mode=0o700)
            variant = directory / ".Cargo-Checksum.json"
            variant.write_bytes(b"keep")
            with self.assertRaisesRegex(
                trial.PreflightError, "already exists"
            ):
                trial.write_vendor_checksum(directory, package=None)
            self.assertEqual(variant.read_bytes(), b"keep")
            self.assertEqual(os.listdir(directory), [".Cargo-Checksum.json"])
            variant.unlink()
            target = root / "target"
            target.write_bytes(b"keep")
            (directory / ".cargo-checksum.json").symlink_to(target)
            with self.assertRaisesRegex(
                trial.PreflightError, "already exists"
            ):
                trial.write_vendor_checksum(directory, package=None)
            self.assertEqual(target.read_bytes(), b"keep")
            (directory / ".cargo-checksum.json").unlink()
            crate = self.gzip_archive(
                self.raw_member(self.top, directory=True),
                self.raw_member(
                    f"{self.top}/.Cargo-Checksum.json", b"{}"
                ),
                self.raw_member(f"{self.top}/src/lib.rs", self.source),
            )
            parent = root / "vendor"
            parent.mkdir(mode=0o700)
            with self.assertRaisesRegex(trial.PreflightError, "checksum"):
                trial.extract_crate_vendor(
                    crate,
                    parent / "cfg-if",
                    expected_source_sha256=None,
                    expected_package_checksum="a" * 64,
                )
            self.assertEqual(list(parent.iterdir()), [])

    def test_negative_failure_matches_cargo_1_100_1_offline_diagnostic(self):
        # Cargo's resolver reports the package name, not its version. The
        # fixture's frozen manifest and lock bind cfg-if to exactly 1.0.0.
        diagnostic = (
            "error: no matching package named `cfg-if` found\n"
            "location searched: directory source `/synthetic/negative-vendor` "
            "(which is replacing registry `crates-io`)\n"
            "required by package `alloto-preflight-fixture v0.1.0 "
            "(/synthetic/negative-fixture)`\n"
            "note: offline mode (via `--offline`) can sometimes cause surprising "
            "resolution failures\n"
            "help: if this error is too confusing you may wish to retry without `--offline`\n"
        )
        cases = (
            (101, diagnostic, True),
            (0, diagnostic, False),
            (1, diagnostic, False),
            (101, diagnostic.splitlines()[0] + "\n", False),
            (101, diagnostic.replace("`cfg-if`", "`cfg-if-other`"), False),
            (101, diagnostic.replace("negative-vendor", "ordinary-vendor"), False),
            (101, diagnostic.replace("crates-io", "another-registry"), False),
            (101, diagnostic.replace("negative-fixture", "other-fixture"), False),
            (101, "\n".join(diagnostic.splitlines()[:3]) + "\n", False),
            (101, "error: failed to find directory; cfg-if is in Cargo.lock\n", False),
            (101, "error: unrelated lockfile failure\n" + diagnostic, False),
            (101, diagnostic + "error: unrelated compiler failure\n", False),
        )
        for code, stderr, accepted in cases:
            with self.subTest(code=code, stderr=stderr):
                self.assertEqual(
                    trial.negative_failure_identifies_cfg_if(
                        code, stderr,
                        fixture=Path("/synthetic/negative-fixture"),
                        vendor=Path("/synthetic/negative-vendor"),
                    ),
                    accepted,
                )


class RetainedRegistryVendorTests(unittest.TestCase):
    name = "alloto-retained"
    version = "1.2.3"
    source = b"pub fn retained() -> u8 { 1 }\n"

    def private_root(self, raw: str) -> Path:
        root = Path(raw)
        os.chmod(root, 0o700)
        return root

    def retained_root(self, base: Path) -> Path:
        root = base / "retained"
        root.mkdir(mode=0o700)
        os.chmod(root, 0o700)
        return root

    def vendor_root(self, base: Path) -> Path:
        return base / "vendor"

    def binding(self, root: Path) -> dict:
        info = os.lstat(root)
        return {
            "dev": info.st_dev,
            "ino": info.st_ino,
            "uid": info.st_uid,
            "mode": stat.S_IMODE(info.st_mode),
        }

    def pins(self, *records: dict) -> dict:
        return {
            (record["name"], record["version"]): {
                "name": record["name"],
                "version": record["version"],
                "checksum": record["sha256"],
            }
            for record in records
        }

    def write_crate(
        self,
        root: Path,
        *,
        name: str | None = None,
        version: str | None = None,
        source: bytes | None = None,
    ) -> dict:
        name = self.name if name is None else name
        version = self.version if version is None else version
        source = self.source if source is None else source
        top = f"{name}-{version}"
        path = root / f"{top}.crate"
        with tarfile.open(path, mode="w:gz") as bundle:
            def add_dir(member: str) -> None:
                info = tarfile.TarInfo(member)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                bundle.addfile(info)

            def add_file(member: str, data: bytes) -> None:
                info = tarfile.TarInfo(member)
                info.size = len(data)
                info.mode = 0o644
                bundle.addfile(info, io.BytesIO(data))

            add_dir(top)
            add_dir(f"{top}/src")
            add_file(
                f"{top}/Cargo.toml",
                f'[package]\nname = "{name}"\nversion = "{version}"\n'.encode(),
            )
            add_file(f"{top}/src/lib.rs", source)
        os.chmod(path, 0o600)
        data = path.read_bytes()
        return {
            "name": name,
            "version": version,
            "sha256": sha256_bytes(data),
            "bytes": len(data),
        }

    def test_reviewed_registry_pins_are_the_exact_42_records(self):
        pins = trial.reviewed_registry_pins()
        self.assertEqual(len(pins), 638)
        self.assertEqual(
            pins[("cfg-if", "1.0.5")]["checksum"],
            "4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600",
        )
        # The #57 fixture's cfg-if 1.0.0 is deliberately not a #42 pin.
        self.assertNotIn(("cfg-if", "1.0.0"), pins)

    def test_retained_archives_are_rehashed_and_extracted_once(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            record = self.write_crate(retained)
            with (
                mock.patch.object(
                    trial, "reviewed_registry_pins", return_value=self.pins(record)
                ),
                mock.patch.object(
                    trial, "_stage_crate_tree", wraps=trial._stage_crate_tree
                ) as extract,
            ):
                info = trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[record],
                    destination=vendor,
                )
            destination = vendor / self.name
            extract.assert_called_once()
            self.assertEqual(info["packages"], 1)
            self.assertEqual(info["files"], 2)
            self.assertEqual(info["bytes"], record["bytes"])
            self.assertEqual(
                info["entries"],
                {
                    self.name: {
                        "name": self.name,
                        "version": self.version,
                        "package": record["sha256"],
                        "file_count": 2,
                    }
                },
            )
            checksum = trial.read_vendor_checksum(destination)
            self.assertEqual(checksum["package"], record["sha256"])
            self.assertEqual(
                checksum["files"]["src/lib.rs"], sha256_bytes(self.source)
            )
            self.assertEqual(stat.S_IMODE(os.lstat(destination).st_mode), 0o755)
            self.assertEqual(
                stat.S_IMODE(os.lstat(vendor).st_mode) & 0o077, 0
            )

    def test_duplicate_names_get_unique_directory_entries(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            first = self.write_crate(retained, version="1.0.0")
            second = self.write_crate(retained, version="2.0.0")
            pins = self.pins(first, second)
            original = trial.rename_exclusive
            published = []

            def publish(source_fd, source_name, destination_fd, name, **kwargs):
                self.assertFalse(os.path.lexists(vendor))
                self.assertEqual(name, vendor.name)
                original(source_fd, source_name, destination_fd, name, **kwargs)
                published.append(sorted(os.listdir(vendor)))

            with (
                mock.patch.object(trial, "reviewed_registry_pins", return_value=pins),
                mock.patch.object(trial, "rename_exclusive", side_effect=publish),
            ):
                info = trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[first, second],
                    destination=vendor,
                )
            self.assertEqual(
                sorted(info["entries"]), [f"{self.name}-1.0.0", f"{self.name}-2.0.0"]
            )
            self.assertFalse((vendor / self.name).exists())
            self.assertTrue((vendor / f"{self.name}-1.0.0").is_dir())
            self.assertTrue((vendor / f"{self.name}-2.0.0").is_dir())
            self.assertEqual(published, [[f"{self.name}-1.0.0", f"{self.name}-2.0.0"]])

    def test_binding_changes_are_refused_before_any_extraction(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            record = self.write_crate(retained)
            pins = self.pins(record)
            binding = self.binding(retained)
            for key, value in (
                ("dev", binding["dev"] + 1),
                ("ino", binding["ino"] + 1),
                ("uid", os.geteuid() + 1),
                ("mode", 0o755),
            ):
                with self.subTest(field=key):
                    changed = dict(binding)
                    changed[key] = value
                    with (
                        mock.patch.object(
                            trial, "reviewed_registry_pins", return_value=pins
                        ),
                        self.assertRaisesRegex(trial.PreflightError, "binding"),
                    ):
                        trial.vendor_retained_registry_archives(
                            retained,
                            binding=changed,
                            records=[record],
                            destination=vendor,
                        )
                    self.assertFalse((vendor / self.name).exists())
            os.chmod(retained, 0o755)
            with self.assertRaisesRegex(trial.PreflightError, "not private"):
                trial.vendor_retained_registry_archives(
                    retained,
                    binding=binding,
                    records=[record],
                    destination=vendor,
                )

    def test_records_must_cover_the_complete_verified_plan(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            record = self.write_crate(retained)
            pins = self.pins(record)
            other_pin = {
                "name": "alloto-other",
                "version": "9.9.9",
                "checksum": "a" * 64,
            }
            partial = {**pins, ("alloto-other", "9.9.9"): other_pin}
            cases = (
                ("none", [], pins, "empty"),
                ("partial", [record], partial, "partial"),
                ("extra", [{**record, "name": "alloto-extra"}], pins, "reviewed #42"),
                (
                    "checksum",
                    [{**record, "sha256": "0" * 64}],
                    pins,
                    "checksum changed",
                ),
                (
                    "fields",
                    [{**record, "extra": 1}],
                    pins,
                    "fields changed",
                ),
                (
                    "oversized",
                    [{**record, "bytes": trial.MAX_RETAINED_ARCHIVE_BYTES + 1}],
                    pins,
                    "byte bound",
                ),
            )
            for label, records, plan, error in cases:
                with self.subTest(case=label):
                    with (
                        mock.patch.object(
                            trial, "reviewed_registry_pins", return_value=plan
                        ),
                        self.assertRaisesRegex(trial.PreflightError, error),
                    ):
                        trial.vendor_retained_registry_archives(
                            retained,
                            binding=self.binding(retained),
                            records=records,
                            destination=vendor,
                        )
                    self.assertFalse((vendor / self.name).exists())
            with (
                mock.patch.object(trial, "reviewed_registry_pins", return_value=pins),
                mock.patch.object(
                    trial, "MAX_RETAINED_TOTAL_BYTES", record["bytes"] - 1
                ),
                self.assertRaisesRegex(trial.PreflightError, "total byte bound"),
            ):
                trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[record],
                    destination=vendor,
                )

    def test_directory_archive_and_destination_changes_fail_closed(self):
        def run(retained: Path, vendor: Path, record: dict, pins: dict):
            with mock.patch.object(
                trial, "reviewed_registry_pins", return_value=pins
            ):
                return trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[record],
                    destination=vendor,
                )

        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            record = self.write_crate(retained)
            pins = self.pins(record)
            archive = retained / f"{self.name}-{self.version}.crate"
            original = archive.read_bytes()
            archive.write_bytes(b"x" * len(original))
            with self.assertRaisesRegex(trial.PreflightError, "checksum changed"):
                run(retained, vendor, record, pins)
            self.assertFalse((vendor / self.name).exists())
            archive.write_bytes(original)
            archive.unlink()
            with self.assertRaisesRegex(trial.PreflightError, "partial"):
                run(retained, vendor, record, pins)
            archive.symlink_to(retained / "elsewhere")
            with self.assertRaisesRegex(trial.PreflightError, "missing or unsafe"):
                run(retained, vendor, record, pins)
            archive.unlink()
            archive.write_bytes(original)
            os.chmod(archive, 0o600)
            (retained / "unexpected.crate").write_bytes(b"x")
            with self.assertRaisesRegex(trial.PreflightError, "unexpected entries"):
                run(retained, vendor, record, pins)
            (retained / "unexpected.crate").unlink()
            parent = base / "public"
            parent.mkdir(mode=0o755)
            os.chmod(parent, 0o755)
            with self.assertRaisesRegex(trial.PreflightError, "not private"):
                run(retained, parent / vendor.name, record, pins)

    def test_retained_archive_is_extracted_from_the_verified_snapshot(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            record = self.write_crate(retained)
            archive = retained / f"{self.name}-{self.version}.crate"
            original = archive.read_bytes()
            original_extract = trial._stage_crate_tree

            def replace_archive_then_extract(crate, destination, **kwargs):
                archive.unlink()
                archive.write_bytes(b"replacement that must not be read")
                return original_extract(crate, destination, **kwargs)

            with (
                mock.patch.object(
                    trial, "reviewed_registry_pins", return_value=self.pins(record)
                ),
                mock.patch.object(
                    trial,
                    "_stage_crate_tree",
                    side_effect=replace_archive_then_extract,
                ) as extract,
            ):
                info = trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[record],
                    destination=vendor,
                )
            extract.assert_called_once()
            self.assertIsInstance(extract.call_args.args[0], bytes)
            self.assertEqual(extract.call_args.args[0], original)
            self.assertEqual(info["packages"], 1)
            checksum = trial.read_vendor_checksum(vendor / self.name)
            self.assertEqual(
                checksum["files"]["src/lib.rs"], sha256_bytes(self.source)
            )

    def test_retained_vendor_failure_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            first = self.write_crate(retained, version="1.0.0")
            second = self.write_crate(
                retained, version="2.0.0", source=b"y" * 200
            )
            pins = self.pins(first, second)
            with (
                mock.patch.object(
                    trial, "reviewed_registry_pins", return_value=pins
                ),
                mock.patch.object(trial, "MAX_CRATE_MEMBER_BYTES", 100),
                self.assertRaisesRegex(
                    trial.PreflightError, "member exceeds"
                ),
            ):
                trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[first, second],
                    destination=vendor,
                )
            self.assertEqual(os.listdir(base), [retained.name])

    def test_retained_vendor_refuses_an_existing_destination(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            first = self.write_crate(retained, version="1.0.0")
            second = self.write_crate(retained, version="2.0.0")
            pins = self.pins(first, second)
            for kind in ("directory", "file", "dangling link"):
                with self.subTest(kind=kind):
                    if kind == "directory":
                        vendor.mkdir(mode=0o700)
                    elif kind == "file":
                        vendor.write_bytes(b"keep")
                    else:
                        vendor.symlink_to(base / "absent")
                    before = vendor.lstat()
                    with (
                        mock.patch.object(trial, "reviewed_registry_pins", return_value=pins),
                        self.assertRaisesRegex(trial.PreflightError, "already exists"),
                    ):
                        trial.vendor_retained_registry_archives(
                            retained, binding=self.binding(retained), records=[first, second],
                            destination=vendor,
                        )
                    self.assertEqual(vendor.lstat(), before)
                    if kind == "directory":
                        vendor.rmdir()
                    else:
                        vendor.unlink()

    def test_retained_vendor_leaves_a_destination_created_at_publish_time(self):
        with tempfile.TemporaryDirectory() as raw:
            base = self.private_root(raw)
            retained = self.retained_root(base)
            vendor = self.vendor_root(base)
            first = self.write_crate(retained, version="1.0.0")
            second = self.write_crate(retained, version="2.0.0")
            pins = self.pins(first, second)
            original = trial.rename_exclusive
            created = []

            def publish(source_fd, source_name, destination_fd, name, **kwargs):
                self.assertEqual(name, vendor.name)
                vendor.mkdir(mode=0o700)
                created.append(vendor.stat().st_ino)
                return original(
                    source_fd, source_name, destination_fd, name, **kwargs
                )

            with (
                mock.patch.object(
                    trial, "reviewed_registry_pins", return_value=pins
                ),
                mock.patch.object(
                    trial, "rename_exclusive", side_effect=publish
                ),
                self.assertRaisesRegex(
                    trial.PreflightError, "already exists"
                ),
            ):
                trial.vendor_retained_registry_archives(
                    retained,
                    binding=self.binding(retained),
                    records=[first, second],
                    destination=vendor,
                )
            self.assertEqual([vendor.stat().st_ino], created)
            self.assertEqual(os.listdir(vendor), [])
            self.assertEqual(sorted(os.listdir(base)), [retained.name, vendor.name])


class LaunchTests(unittest.TestCase):
    def environ(self, **overrides) -> dict[str, str]:
        document = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": (
                "alloto-ai/alloto-desktop/.github/workflows/"
                "d1-dependency-trial.yml@refs/heads/main"
            ),
            "GITHUB_WORKFLOW": "d1-dependency-trial",
            "GITHUB_SHA": "a" * 64,
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "macOS",
            "RUNNER_ARCH": "ARM64",
        }
        document.update(overrides)
        return document

    def validate(self, **overrides):
        return trial.validate_launch(
            self.environ(**overrides),
            system="Darwin",
            machine="arm64",
            euid=501,
        )

    def test_exact_official_main_only_hosted_launch_is_accepted(self):
        provenance = self.validate()
        self.assertEqual(provenance["github_sha"], "a" * 64)
        self.assertEqual(provenance["workflow_ref"], trial.WORKFLOW_REF)
        self.assertEqual(provenance["workflow"], "d1-dependency-trial")
        self.assertIsNone(provenance["candidate_sha"])
        self.assertFalse(provenance["candidate_code_executed"])

    def test_wrong_platform_arch_user_ref_repo_event_workflow_or_sha_is_refused(self):
        for overrides in (
            {"system": "Linux"},
            {"machine": "x86_64"},
            {"euid": 0},
        ):
            kwargs = {"system": "Darwin", "machine": "arm64", "euid": 501}
            kwargs.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(trial.PreflightError):
                    trial.validate_launch(self.environ(), **kwargs)
        for overrides in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_REF": "refs/heads/feature"},
            {"GITHUB_REPOSITORY": "other/repo"},
            {"GITHUB_ACTIONS": "false"},
            {"GITHUB_WORKFLOW_REF": "other/repo/workflow.yml@refs/heads/main"},
            {"GITHUB_WORKFLOW": "other-workflow"},
            {"GITHUB_SHA": "a" * 40},
            {"GITHUB_SHA": "short"},
            {"RUNNER_ENVIRONMENT": "self-hosted"},
            {"RUNNER_OS": "Linux"},
            {"RUNNER_ARCH": "X64"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(trial.PreflightError):
                    self.validate(**overrides)


class ProfileTests(unittest.TestCase):
    def profile(self) -> tuple[str, Path, Path, Path, Path]:
        raw = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, raw, True)
        scratch = Path(raw)
        source = scratch / "fixture"
        source.mkdir()
        vendor = scratch / "vendor"
        vendor.mkdir()
        build_home = scratch / "build-home"
        build_home.mkdir()
        target = scratch / "target"
        target.mkdir()
        text = trial.sandbox_profile(
            scratch=scratch,
            fixture=source,
            protected=(source, vendor, build_home),
            writable=(target,),
        )
        return text, scratch, source, vendor, build_home

    def test_profile_always_denies_network_and_protected_writes(self):
        text, scratch, source, vendor, build_home = self.profile()
        self.assertIn("(allow default)", text)
        self.assertIn("(deny network*)", text)
        self.assertIn("(deny file-write*)", text)
        for protected in (source, vendor, build_home):
            self.assertIn(
                f'(deny file-write* (subpath "{protected}"))', text
            )
            self.assertNotIn(
                f'(allow file-write* (subpath "{protected}"))', text
            )
        self.assertIn(f'(allow file-read* (subpath "{scratch}"))', text)
        self.assertIn('(deny file-read* (subpath "/Users"))', text)
        self.assertLess(
            text.index("(allow default)"), text.index("(deny network*)")
        )
        self.assertLess(
            text.index("(deny network*)"), text.index("(allow file-write* (subpath ")
        )
        self.assertNotIn("(deny network*)", text.replace("(deny network*)", "", 1))

    def test_harness_is_standalone_and_matches_network_control_contract(self):
        source = trial.HARNESS_SOURCE
        self.assertIn("socket.socket", source)
        self.assertIn('print(f"denied:{exc.errno}")', source)
        self.assertIn('print(f"error:{exc.errno}")', source)
        self.assertIn('print("connected")', source)
        self.assertNotIn("d1_", source)
        self.assertNotIn("/Users", source)

    def test_both_profiles_deny_ambient_cargo_config_data_reads(self):
        scratch = Path("/synthetic/trial")
        for prefix in ("", "negative-"):
            with self.subTest(profile=prefix or "ordinary"):
                fixture = scratch / f"{prefix}fixture"
                build_home = scratch / f"{prefix}build-home"
                text = trial.sandbox_profile(
                    scratch=scratch,
                    fixture=fixture,
                    protected=(fixture, scratch / f"{prefix}vendor", build_home),
                    writable=(scratch / "home", scratch / f"{prefix}target"),
                )
                rules = re.findall(r'^\(deny file-read-data \(regex #"([^"]+)"\)\)$',
                                   text, re.MULTILINE)
                self.assertEqual(len(rules), 1)
                for path in ("/synthetic/.cargo/config", "/.cargo/config.toml",
                             f"{scratch}/home/.cargo/config.toml",
                             f"{fixture}/.cargo/config",
                             "/synthetic/.Cargo/Config.TOML"):
                    self.assertRegex(path, rules[0])
                self.assertNotRegex(str(build_home / "config.toml"), rules[0])
                self.assertEqual(
                    text.splitlines()[-2:],
                    [f'(deny file-read-data (regex #"{rules[0]}"))',
                     f'(allow file-read-data (literal "{fixture}/.cargo/config.toml"))'],
                )


class RefusalTests(unittest.TestCase):
    def test_closed_launch_refuses_without_file_work_or_network(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(trial.tempfile, "mkdtemp") as mkdtemp,
            mock.patch.object(
                urllib.request, "build_opener"
            ) as download,
        ):
            code = trial.main(
                [], system="Linux", machine="x86_64", euid=0, environ={}
            )
        self.assertEqual(code, trial.EXIT_FAILED)
        mkdtemp.assert_not_called()
        download.assert_not_called()
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "launch")
        self.assertIn("macOS-only", document["reason"])

    def test_report_has_reviewed_limits_and_bounded_output(self):
        report = trial.new_report()
        self.assertEqual(report["workflow"], "d1-dependency-trial.yml")
        self.assertEqual(report["check"], "dependency-trial")
        self.assertEqual(report["status"], "running")
        self.assertTrue(any("659-package" in item for item in report["limits"]))
        self.assertTrue(any("process-tree" in item for item in report["limits"]))
        self.assertTrue(any("#31" in item for item in report["limits"]))
        self.assertTrue(any("per-host egress" in item for item in report["limits"]))
        self.assertTrue(any("dependency-resolving Cargo" in item for item in report["limits"]))
        self.assertTrue(any("cargo -V" in item and "unsandboxed" in item
                            for item in report["limits"]))
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            trial.finish(report)
        document = json.loads(out.getvalue())
        self.assertEqual(document["check"], "dependency-trial")
        self.assertNotIn("Path", document)

    def test_closed_port_is_an_error_not_a_permission_denial(self):
        out = io.StringIO()
        with mock.patch.object(socket, "socket") as sock, mock.patch("sys.stdout", out):
            sock.return_value.connect.side_effect = ConnectionRefusedError(61, "refused")
            code = trial.connect_main(12345)
        self.assertEqual(code, 4)
        self.assertTrue(out.getvalue().strip().startswith("error:"))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-dependency-trial.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_input_free_manual_main_only(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertNotIn("inputs:", self.active)
        for forbidden in (
            "pull_request:", "pull_request_target:", "push:", "schedule:"
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("github.repository == 'alloto-ai/alloto-desktop'", self.active)
        self.assertIn("github.ref == 'refs/heads/main'", self.active)
        self.assertIn("github.event_name == 'workflow_dispatch'", self.active)

    def test_exact_shell_guard_precedes_pinned_checkout(self):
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
        self.assertIn('[[ "$WORKFLOW_NAME" == "d1-dependency-trial" ]]', run_block)
        self.assertIn(
            '[[ "$WORKFLOW_REF" == "alloto-ai/alloto-desktop/.github/workflows/'
            'd1-dependency-trial.yml@refs/heads/main" ]]',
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
        for forbidden in (
            "contents: write", "secrets.", "sudo", "sysadminctl",
            "actions/cache", "if: always()", "continue-on-error",
            "candidate", "refs/pull/", "publish", "deploy", "git push",
            "gh release", "inputs:",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_runs_synthetic_tests_and_trial_with_stdout_unchanged(self):
        tests_step = self.active.split(
            "name: Verify reviewed fixture bytes and synthetic tests", 1
        )[1]
        tests_commands = tests_step.split("run: |", 1)[1].split("\n      - name:", 1)[0]
        self.assertIn(
            "python3 -B -m unittest discover -s scripts/tests", tests_commands
        )
        self.assertIn("test_d1_dependency_trial.py", tests_commands)
        self.assertIn("test_d1_dependency_inputs.py", tests_commands)
        step = self.active.split(
            "name: Prove the trusted download, vendor, and offline boundary", 1
        )[1]
        commands = step.split("run: |", 1)[1]
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            stub = root / "scripts/tests/d1_dependency_trial.py"
            stub.parent.mkdir(parents=True)
            stub.write_text('print("synthetic report")\nraise SystemExit(19)\n')
            result = subprocess.run(
                ["/bin/bash", "-c", commands], cwd=root,
                env={}, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 19, result.stderr)
            self.assertEqual(result.stdout, "synthetic report\n")


class ScriptBoundaryTests(unittest.TestCase):
    def test_script_has_no_privilege_account_or_candidate_path(self):
        text = (HERE / "d1_dependency_trial.py").read_text(encoding="utf-8")
        for forbidden in (
            "sysadminctl", "refs/pull/", "rustup-init", "RUSTUP_HOME",
            "--generate-lockfile", "git push", "gh release", "--report",
            "--_result", "Path(result)",
        ):
            self.assertNotIn(forbidden, text)
        for required in (
            "(deny network*)", "(deny file-write*)", "--offline", "--locked",
            "RUST_ARCHIVE_SHA256", "RUST_CHANNEL_SHA256", "sandbox-exec",
            "verify_installed_tree", "freeze_tree", "snapshot_tree",
            "derive_reviewed_ledger", "GIT_FIXTURE_COMMIT", "GIT_FIXTURE_TREE",
            "download_pinned_crate", "extract_crate_vendor",
            "vendor_git_package", "verify_vendor", "CRATE_URL",
            "build_config_text", "assert_no_ancestor_cargo_config",
            "assert_no_ambient_cargo_config",
            "negative_failure_identifies_cfg_if", "dependency_resolving_cargo_offline",
            "vendor_unchanged_after_build",
            "build_config_unchanged_after_build",
        ):
            self.assertIn(required, text)
        # No Cargo fetch/network path remains.
        self.assertNotIn('"fetch", "--locked"', text)
        self.assertNotIn('"CARGO_NET_OFFLINE": "false"', text)
        self.assertNotIn("every Cargo invocation", text)
        self.assertNotIn("Cargo never uses network", text)
        body = text.split("def run_trial", 1)[1]
        for first, second in (
            ('freeze_tree(fixture)', 'report["stage"] = "download"'),
            ('report["stage"] = "download"', 'report["stage"] = "vendor"'),
            ('report["stage"] = "vendor"', 'report["stage"] = "prebuild"'),
            ('report["stage"] = "prebuild"', 'report["stage"] = "build"'),
            ('report["stage"] = "build"', 'report["stage"] = "negative"'),
            ('report["negative_control"] = negative_control(',
             'report["checks"]["dependency_resolving_cargo_offline"] = True'),
        ):
            self.assertLess(body.index(first), body.index(second))
        self.assertLess(
            body.index("verify_toolchain_tree(metadata, toolchain_path)"),
            body.index('report["stage"] = "download"'),
        )
        self.assertLess(
            body.index("verify_vendor(vendor, git_name=git_name)"),
            body.index('report["stage"] = "prebuild"'),
        )
        self.assertLess(
            body.index("assert_no_ancestor_cargo_config("),
            body.index('report["stage"] = "prebuild"'),
        )
        self.assertLess(
            body.index("assert_no_ambient_cargo_config("),
            body.index('report["stage"] = "toolchain"'),
        )

    def test_script_loads_40_and_42_only_after_byte_pin_checks(self):
        text = (HERE / "d1_dependency_trial.py").read_text(encoding="utf-8")
        self.assertNotIn("import d1_toolchain_", text)
        self.assertNotIn("import d1_dependency_inputs", text)
        self.assertIn("def load_verified_module(", text)
        self.assertIn("TOOLCHAIN_MODULE_SHA256", text)
        self.assertIn("INVENTORY_MODULE_SHA256", text)
        self.assertLess(
            text.index("def load_verified_module("),
            text.index("toolchain = load_verified_module("),
        )
        self.assertLess(
            text.index("toolchain = load_verified_module("),
            text.index("def verify_module_pins("),
        )
        self.assertNotIn("spec_from_file_location", text)

    def test_script_refuses_arguments_and_has_only_hidden_probe_mode(self):
        text = (HERE / "d1_dependency_trial.py").read_text(encoding="utf-8")
        self.assertIn('parser.add_argument("--_connect"', text)
        self.assertNotIn("add_argument(\"--report\"", text)
        self.assertNotIn("add_argument(\"--candidate\"", text)
        self.assertNotIn("add_argument(\"--workflow\"", text)


if __name__ == "__main__":
    unittest.main()
