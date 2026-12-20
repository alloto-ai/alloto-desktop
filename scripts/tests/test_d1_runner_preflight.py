"""Synthetic tests for the trusted hosted runner preflight.

These tests create no OS accounts, run no sudo, use no real HOME or candidate
code, and dispatch no workflow.  They exercise the reviewed pins, sandbox
profile, lock verification, launch refusal and process-observer parsing with
temporary synthetic paths only.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import tarfile
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


preflight = load_module("d1_runner_preflight", HERE / "d1_runner_preflight.py")


class PinTests(unittest.TestCase):
    def test_toolchain_and_dependency_pins_are_exact(self):
        self.assertEqual(preflight.RUST_TOOLCHAIN, "1.100.1")
        self.assertRegex(preflight.RUSTC_COMMIT, r"^[0-9a-f]{40}$")
        self.assertRegex(preflight.CARGO_COMMIT, r"^[0-9a-f]{40}$")
        self.assertEqual(preflight.HOST_TRIPLE, "aarch64-apple-darwin")
        self.assertIn("/archive/1.29.3/aarch64-apple-darwin/rustup-init", preflight.RUSTUP_INIT_URL)
        self.assertEqual(len(preflight.RUSTUP_INIT_SHA256), 64)
        self.assertEqual(len(preflight.RUST_CHANNEL_SHA256), 64)
        self.assertEqual(len(preflight.RUST_ARCHIVE_SHA256), 64)
        self.assertIn("/dist/2026-11-27/rust-1.100.1-", preflight.RUST_ARCHIVE_URL)
        self.assertEqual(preflight.REGISTRY_NAME, "cfg-if")
        self.assertEqual(preflight.REGISTRY_VERSION, "1.0.0")
        self.assertEqual(len(preflight.REGISTRY_CHECKSUM), 64)
        self.assertRegex(preflight.GIT_FIXTURE_COMMIT, r"^[0-9a-f]{40}$")
        self.assertRegex(preflight.GIT_FIXTURE_TREE, r"^[0-9a-f]{40}$")

    def test_reviewed_fixture_sources_match_their_hashes(self):
        hashes = preflight.verify_fixture_sources(
            HERE / "fixtures" / "preflight"
        )
        self.assertEqual(hashes, preflight.FIXTURE_FILES)

    def test_verified_archive_binary_hash_reader_accepts_exact_members(self):
        with tempfile.TemporaryDirectory() as raw:
            archive = Path(raw) / "synthetic.tar.xz"
            rustc_bytes = b"synthetic-rustc"
            cargo_bytes = b"synthetic-cargo"

            def add(bundle, name: str, payload: bytes) -> None:
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                bundle.addfile(info, io.BytesIO(payload))

            with tarfile.open(archive, "w:xz") as bundle:
                add(bundle, "rust-x/rustc/bin/rustc", rustc_bytes)
                add(bundle, "rust-x/cargo/bin/cargo", cargo_bytes)
            hashes = preflight.archive_binary_hashes(archive)
            self.assertEqual(
                hashes,
                {
                    "rustc": hashlib.sha256(rustc_bytes).hexdigest(),
                    "cargo": hashlib.sha256(cargo_bytes).hexdigest(),
                },
            )

    def test_fixture_hash_detects_changed_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            shutil.copytree(HERE / "fixtures" / "preflight", root / "fixtures")
            target = root / "fixtures" / "src" / "main.rs"
            target.write_text("changed\n", encoding="utf-8")
            with self.assertRaises(preflight.legacy.GuardFailed):
                preflight.verify_fixture_sources(root / "fixtures")


class GitPinTests(unittest.TestCase):
    def test_deterministic_git_fixture_matches_reviewed_commit_and_tree(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("git is not available")
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "source"
            shutil.copytree(HERE / "fixtures" / "preflight" / "git-dep", source)
            for path in (source / "Cargo.toml", source / "src" / "lib.rs"):
                path.chmod(0o644)
            env = {
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME": str(root),
                "LANG": "C",
                "LC_ALL": "C",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_SYSTEM": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_DEFAULT_HASH": "sha1",
                "GIT_AUTHOR_NAME": "Alloto Preflight",
                "GIT_AUTHOR_EMAIL": "preflight@example.invalid",
                "GIT_COMMITTER_NAME": "Alloto Preflight",
                "GIT_COMMITTER_EMAIL": "preflight@example.invalid",
                "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
                "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
            }

            def run(*args: str) -> str:
                result = subprocess.run(
                    [git, *args],
                    cwd=source,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            run("init", "-q", "-b", "main", "--object-format=sha1")
            run("add", "Cargo.toml", "src/lib.rs")
            run("commit", "-q", "-m", "fixture v1")
            self.assertEqual(run("rev-parse", "HEAD"), preflight.GIT_FIXTURE_COMMIT)
            self.assertEqual(
                run("rev-parse", "HEAD^{tree}"), preflight.GIT_FIXTURE_TREE
            )
            self.assertEqual(run("status", "--porcelain"), "")


class LaunchAndReportTests(unittest.TestCase):
    def environ(self, **overrides) -> dict[str, str]:
        document = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": (
                "alloto-ai/alloto-desktop/.github/workflows/"
                "d1-runner-preflight.yml@refs/heads/main"
            ),
            "GITHUB_SHA": "a" * 64,
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "macOS",
            "RUNNER_ARCH": "ARM64",
        }
        document.update(overrides)
        return document

    def test_exact_main_only_hosted_launch_is_accepted(self):
        provenance = preflight.validate_trusted_launch(
            self.environ(), platform="darwin", euid=0
        )
        self.assertEqual(provenance["ref"], "refs/heads/main")
        self.assertEqual(provenance["repository"], "alloto-ai/alloto-desktop")
        self.assertEqual(provenance["github_sha"], "a" * 64)
        self.assertIsNone(provenance["candidate_sha"])
        self.assertFalse(provenance["candidate_code_executed"])

    def test_other_platforms_refs_events_repositories_and_users_are_refused(self):
        for kwargs in (
            {"platform": "linux", "euid": 0},
            {"platform": "win32", "euid": 0},
            {"platform": "darwin", "euid": 501},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(preflight.legacy.IsolationUnavailable):
                    preflight.validate_trusted_launch(
                        self.environ(), **kwargs
                    )
        for overrides in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_REF": "refs/heads/feature"},
            {"GITHUB_WORKFLOW_REF": "other/repo/.github/workflows/x.yml@refs/heads/main"},
            {"GITHUB_SHA": "a" * 40},
            {"GITHUB_SHA": "short"},
            {"GITHUB_REPOSITORY": "other/repo"},
            {"GITHUB_ACTIONS": "false"},
            {"RUNNER_ENVIRONMENT": "self-hosted"},
            {"RUNNER_OS": "Linux"},
            {"RUNNER_ARCH": "X64"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(preflight.legacy.IsolationUnavailable):
                    preflight.validate_trusted_launch(
                        self.environ(**overrides), platform="darwin", euid=0
                    )

    def test_closed_launch_precedes_filesystem_work_and_prints_a_report(self):
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            mock.patch.object(preflight, "tempfile") as temporary,
            mock.patch.object(preflight, "prepare_protected") as protected,
        ):
            code = preflight._draft_main(
                [], platform="linux", euid=0, environ={}
            )
        self.assertEqual(code, preflight.EXIT_ISOLATION_UNAVAILABLE)
        temporary.mkdtemp.assert_not_called()
        protected.assert_not_called()
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "refused")
        self.assertEqual(report["stage"], "launch")
        self.assertEqual(report["cancellation"]["status"], "unproved")
        self.assertEqual(
            report["alloto_dependency_closure"]["status"], "unproved"
        )
        self.assertFalse(report["provenance"]["candidate_code_executed"])

    def test_draft_cli_refuses_hosted_launch_and_internal_modes_before_side_effects(self):
        with tempfile.TemporaryDirectory() as raw:
            report_path = Path(raw) / "report.json"
            for args in (
                [],
                ["--report", str(report_path)],
                ["--_outside", str(Path(raw) / "outside")],
                ["--_connect", "1"],
                ["--_probe", "{}"],
                ["--help"],
            ):
                with (
                    self.subTest(args=args),
                    contextlib.redirect_stdout(io.StringIO()) as out,
                    mock.patch.object(sys, "argv", ["d1_runner_preflight.py", *args]),
                    mock.patch.dict(os.environ, self.environ(), clear=True),
                    mock.patch.object(preflight, "validate_trusted_launch",
                                      side_effect=preflight.legacy.IsolationUnavailable(
                                          "test stub: don't enter hosted launch")) as launch,
                    mock.patch.object(preflight, "outside_main", return_value=91) as outside,
                    mock.patch.object(preflight, "connect_main", return_value=91) as connect,
                    mock.patch.object(preflight, "probe_main", return_value=91) as probe,
                ):
                    self.assertEqual(preflight.main(), 2)
                    self.assertFalse(report_path.exists())
                    for action in (launch, outside, connect, probe):
                        action.assert_not_called()
                    report = json.loads(out.getvalue())
                    self.assertEqual(report["status"], "refused")
                    self.assertEqual(report["stage"], "hosted-readiness")
                    for proof in ("cancellation", "alloto_dependency_closure"):
                        self.assertEqual(report[proof]["status"], "unproved")
                    self.assertFalse(report["provenance"]["candidate_code_executed"])


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-preflight-profile-")).resolve()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.base = self.tmp / "base"
        self.base.mkdir()
        self.protected = self.base / "protected"
        self.protected.mkdir()

    def test_profile_denies_network_and_every_write_outside_the_tree(self):
        profile = preflight.sandbox_profile(
            writable_root=self.base, protected_root=self.protected
        )
        self.assertIn("(deny network*)", profile)
        self.assertIn("(deny file-write*)", profile)
        self.assertIn(
            f'(allow file-write* (subpath "{self.base}"))', profile
        )
        self.assertIn(
            f'(deny file-read* (subpath "{self.protected}"))', profile
        )
        self.assertIn(
            f'(deny file-write* (subpath "{self.protected}"))', profile
        )
        self.assertIn('(deny file-read* (subpath "/Users"))', profile)
        self.assertNotIn('(allow file-write* (subpath "/"))', profile)
        self.assertLess(
            profile.index("(allow default)"), profile.index("(deny file-write*)")
        )
        self.assertLess(
            profile.index("(deny file-write*)"),
            profile.index(f'(allow file-write* (subpath "{self.base}"))'),
        )


class LockTests(unittest.TestCase):
    def lock(self, *, checksum: str | None = None, source: str | None = None,
             extra: bool = False) -> str:
        checksum = checksum or preflight.REGISTRY_CHECKSUM
        source = source or (
            f"git+file:///tmp/git?rev={preflight.GIT_FIXTURE_COMMIT}"
            f"#{preflight.GIT_FIXTURE_COMMIT}"
        )
        extra_block = (
            '\n[[package]]\nname = "extra"\nversion = "0.1.0"\n'
            if extra else ""
        )
        return f"""version = 4

[[package]]
name = "alloto-preflight-fixture"
version = "0.1.0"
dependencies = [
 "alloto-preflight-git",
 "cfg-if",
]

[[package]]
name = "alloto-preflight-git"
version = "0.1.0"
source = "{source}"

[[package]]
name = "cfg-if"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{checksum}"
{extra_block}"""

    def test_exact_registry_checksum_and_git_revision_are_accepted(self):
        document = preflight.verify_lock_document(
            self.lock(), git_url="file:///tmp/git"
        )
        self.assertEqual(document["registry_checksum"], preflight.REGISTRY_CHECKSUM)
        self.assertEqual(document["git_commit"], preflight.GIT_FIXTURE_COMMIT)

    def test_wrong_checksum_git_revision_or_extra_package_is_refused(self):
        cases = (
            self.lock(checksum="0" * 64),
            self.lock(source=f"git+file:///tmp/git?rev={'0' * 40}#{'0' * 40}"),
            self.lock(extra=True),
        )
        for text in cases:
            with self.subTest(text=text[-80:]):
                with self.assertRaises(preflight.legacy.GuardFailed):
                    preflight.verify_lock_document(text, git_url="file:///tmp/git")


class RenderTests(unittest.TestCase):
    def test_template_placeholders_are_replaced_exactly_once(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            template = root / "Cargo.toml.in"
            template.write_text(
                'git = "@GIT_URL@", rev = "@GIT_REV@"\n', encoding="utf-8"
            )
            destination = root / "Cargo.toml"
            digest = preflight.render_fixture(
                template=template, git_url="file:///synthetic", destination=destination
            )
            text = destination.read_text(encoding="utf-8")
            self.assertEqual(
                text, f'git = "file:///synthetic", rev = "{preflight.GIT_FIXTURE_COMMIT}"\n'
            )
            self.assertEqual(len(digest), 64)
            template.write_text("no placeholder\n", encoding="utf-8")
            with self.assertRaises(preflight.legacy.GuardFailed):
                preflight.render_fixture(
                    template=template,
                    git_url="file:///synthetic",
                    destination=destination,
                )


class InstallToolchainOrchestrationTests(unittest.TestCase):
    def test_install_verifies_distribution_and_installed_bytes_before_probes(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw).resolve()
            cargo_home = base / "cargo"
            rustup_home = base / "rustup-home"
            launcher_root = base / "launcher"
            for path in (cargo_home, rustup_home, launcher_root, base / "prep"):
                path.mkdir()
            identity = preflight.legacy.Identity(
                "install_build", 46004, 20, base / "account",
                base / "work", base / "work" / "tmp", cargo_home,
            )
            toolchain_bin = (
                rustup_home / "toolchains"
                / f"{preflight.RUST_TOOLCHAIN}-{preflight.HOST_TRIPLE}" / "bin"
            )
            cargo = toolchain_bin / "cargo"
            rustc = toolchain_bin / "rustc"
            expected_hashes = {
                "cargo": hashlib.sha256(b"installed-cargo").hexdigest(),
                "rustc": hashlib.sha256(b"installed-rustc").hexdigest(),
            }
            report: dict = {}

            def fake_download(destination):
                destination = Path(destination)
                destination.write_bytes(b"rustup-installer")
                destination.chmod(0o555)
                return {
                    "label": "rustup installer",
                    "url": preflight.RUSTUP_INIT_URL,
                    "sha256": preflight.sha256_file(destination),
                    "bytes": destination.stat().st_size,
                }

            def fake_probe(**kwargs):
                if kwargs["label"] == "rustup-launcher-version":
                    return "rustup 1.29.3\n", {"label": kwargs["label"]}
                if kwargs["label"] == "rustc-version":
                    return (
                        f"release: {preflight.RUST_TOOLCHAIN}\n"
                        f"commit-hash: {preflight.RUSTC_COMMIT}\n"
                        f"host: {preflight.HOST_TRIPLE}\n",
                        {"label": kwargs["label"]},
                    )
                return (
                    f"release: {preflight.RUST_TOOLCHAIN}\n"
                    f"commit-hash: {preflight.CARGO_COMMIT}\n",
                    {"label": kwargs["label"]},
                )

            def fake_install(**kwargs):
                toolchain_bin.mkdir(parents=True, exist_ok=True)
                cargo.write_bytes(b"installed-cargo")
                rustc.write_bytes(b"installed-rustc")
                return preflight.RunResult(
                    label=kwargs["label"],
                    exit_code=0,
                    output_bytes=0,
                    output_sha256="0" * 64,
                    group_cleared=True,
                    uids_idle=True,
                    teardown={"label": kwargs["label"]},
                )

            with (
                mock.patch.object(preflight, "download_pinned_rustup",
                                  side_effect=fake_download),
                mock.patch.object(preflight, "verify_channel_and_distribution",
                                  return_value={"test": "mocked"}),
                mock.patch.object(preflight, "archive_binary_hashes",
                                  return_value=expected_hashes),
                mock.patch.object(preflight, "run_tool_probe",
                                  side_effect=fake_probe),
                mock.patch.object(preflight, "run_process_group",
                                  side_effect=fake_install),
                mock.patch.object(preflight.legacy, "make_readable_tree"),
                mock.patch.object(preflight.os, "chown"),
            ):
                result = preflight.install_toolchain(
                    build=identity,
                    base=base,
                    rustup_home=rustup_home,
                    launcher_root=launcher_root,
                    cargo_home=cargo_home,
                    report=report,
                )
            self.assertEqual(result["cargo"], cargo)
            self.assertEqual(result["rustc"], rustc)
            self.assertEqual(report["toolchain"]["binary_sha256"], expected_hashes)
            self.assertEqual(report["toolchain"]["identity_uid"], identity.uid)
            self.assertEqual(
                report["toolchain"]["distribution"], {"test": "mocked"}
            )
            self.assertEqual(
                [item["label"] for item in report["toolchain"]["teardowns"]],
                ["rustup-launcher-version", "toolchain-install",
                 "rustc-version", "cargo-version"],
            )


class ToolchainProbeTests(unittest.TestCase):

    def test_version_probes_run_as_the_build_identity_in_build_cwd(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw).resolve()
            identity = preflight.legacy.Identity(
                "probe_build", 46003, 20, base / "account", base / "work",
                base / "work" / "tmp", base / "cargo",
            )
            calls = []

            def fake_probe(**kwargs):
                calls.append(kwargs)
                if kwargs["label"] == "rustc-version":
                    return (
                        "rustc 1.100.1\n"
                        "release: 1.100.1\n"
                        f"commit-hash: {preflight.RUSTC_COMMIT}\n"
                        f"host: {preflight.HOST_TRIPLE}\n",
                        {"identity_uid": kwargs["identity"].uid},
                    )
                return (
                    "cargo 1.100.1\n"
                    "release: 1.100.1\n"
                    f"commit-hash: {preflight.CARGO_COMMIT}\n",
                    {"identity_uid": kwargs["identity"].uid},
                )

            with mock.patch.object(preflight, "run_tool_probe", side_effect=fake_probe):
                info = preflight.verify_toolchain_versions(
                    build=identity,
                    base=base,
                    toolchain_bin=base / "bin",
                    rustup_home=base / "rustup",
                    cargo_home=base / "cargo",
                )
            self.assertEqual(info["identity_uid"], identity.uid)
            self.assertEqual(info["cwd"], "synthetic build prep directory")
            self.assertEqual(
                [call["label"] for call in calls],
                ["rustc-version", "cargo-version"],
            )
            for call in calls:
                self.assertIs(call["identity"], identity)
                self.assertEqual(call["cwd"], base / "prep")
            self.assertEqual(info["rustc"]["commit"], preflight.RUSTC_COMMIT)
            self.assertEqual(info["cargo"]["commit"], preflight.CARGO_COMMIT)


class ChannelManifestTests(unittest.TestCase):

    def test_channel_manifest_must_bind_the_reviewed_archive(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            real_archive_sha = preflight.RUST_ARCHIVE_SHA256

            def fake_download(*, url, expected_sha256, destination, max_bytes,
                              mode, label):
                destination = Path(destination)
                destination.parent.mkdir(parents=True, exist_ok=True)
                if label == "Rust channel manifest":
                    destination.write_text(
                        "manifest-version = \"2\"\n"
                        "[pkg.rust]\n"
                        'version = "1.100.1 (20ddd0171 2026-11-25)"\n'
                        f'git_commit_hash = "{preflight.RUSTC_COMMIT}"\n'
                        f"[pkg.rust.target.{preflight.HOST_TRIPLE}]\n"
                        "available = true\n"
                        f'xz_url = "{preflight.RUST_ARCHIVE_URL}"\n'
                        f'xz_hash = "{real_archive_sha}"\n'
                        "\n[other]\n",
                        encoding="utf-8",
                    )
                else:
                    destination.write_bytes(b"synthetic archive")
                return {"label": label, "url": url, "sha256": expected_sha256,
                        "bytes": destination.stat().st_size}

            with mock.patch.object(
                preflight, "download_pinned_file", side_effect=fake_download
            ):
                info = preflight.verify_channel_and_distribution(
                    launcher_root=root
                )
            self.assertEqual(info["host"], preflight.HOST_TRIPLE)
            self.assertEqual(
                info["archive"]["sha256"], preflight.RUST_ARCHIVE_SHA256
            )
            with mock.patch.object(
                preflight, "download_pinned_file", side_effect=fake_download
            ):
                (root / "channel-rust-1.100.1.toml").unlink()
                original = preflight.RUST_ARCHIVE_SHA256
                with mock.patch.object(preflight, "RUST_ARCHIVE_SHA256", "0" * 64):
                    with self.assertRaises(preflight.legacy.IsolationUnavailable):
                        preflight.verify_channel_and_distribution(
                            launcher_root=root
                        )
                self.assertEqual(preflight.RUST_ARCHIVE_SHA256, original)


class LockRenderTests(unittest.TestCase):

    def test_reviewed_lock_template_renders_with_only_the_git_url(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            destination = root / "Cargo.lock"
            digest = preflight.render_lock(
                template=HERE / "fixtures" / "preflight" / "Cargo.lock.in",
                git_url="file:///synthetic/git",
                destination=destination,
            )
            text = destination.read_text(encoding="utf-8")
            self.assertEqual(text.count("@GIT_URL@"), 0)
            self.assertIn("file:///synthetic/git?rev=", text)
            self.assertEqual(len(digest), 64)
            info = preflight.verify_lock_document(
                text, git_url="file:///synthetic/git"
            )
            self.assertEqual(info["git_commit"], preflight.GIT_FIXTURE_COMMIT)


class ProcessObserverTests(unittest.TestCase):
    def test_ps_rows_are_parsed_and_filtered_by_uid(self):
        text = (
            "  10     1   501 10 S\n"
            "  11    10   502 10 R\n"
            "not a row\n"
        )
        rows = preflight.parse_ps_rows(text)
        self.assertEqual(rows, [
            {"pid": 10, "ppid": 1, "uid": 501, "pgid": 10, "stat": "S"},
            {"pid": 11, "ppid": 10, "uid": 502, "pgid": 10, "stat": "R"},
        ])
        self.assertEqual(preflight.summarize_processes(rows), [
            {"pid": 10, "ppid": 1, "uid": 501, "pgid": 10},
            {"pid": 11, "ppid": 10, "uid": 502, "pgid": 10},
        ])

    @unittest.skipIf(os.name == "nt", "POSIX process groups are required")
    def test_trusted_parent_terminates_a_spawned_session(self):
        child = subprocess.Popen(
            ["/bin/sleep", "30"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            cleared = preflight.terminate_process_group(
                child.pid, {os.getuid()}
            )
            self.assertTrue(cleared)
            child.wait(timeout=5)
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    def test_process_exists_uses_the_trusted_observer(self):
        self.assertTrue(preflight.process_exists(os.getpid()))
        self.assertFalse(preflight.process_exists(2**31 - 1))


@unittest.skipUnless(
    sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(),
    "the orchestration entry point requires the macOS sandbox launcher",
)
class EarlySetupCleanupTests(unittest.TestCase):
    def test_base_and_outside_are_removed_when_account_setup_fails(self):
        parent = Path(
            tempfile.mkdtemp(prefix="alloto-preflight-early-cleanup-")
        ).resolve()
        self.addCleanup(lambda: shutil.rmtree(parent, ignore_errors=True))
        parent.chmod(0o700)
        created: list[Path] = []

        class FakeTemp:
            @staticmethod
            def mkdtemp(*, prefix: str, dir: Path) -> str:
                path = Path(tempfile.mkdtemp(prefix=prefix, dir=dir))
                created.append(path)
                return str(path)

        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            mock.patch.object(preflight, "BASE_PARENT", parent),
            mock.patch.object(preflight, "tempfile", FakeTemp()),
            mock.patch.object(preflight, "validate_trusted_launch",
                              return_value={"test": "mocked"}),
            mock.patch.object(preflight.legacy, "prepare_identities",
                              side_effect=preflight.legacy.IsolationUnavailable(
                                  "synthetic account setup failed")),
            mock.patch.object(preflight, "observed_processes", return_value=[]),
            mock.patch.object(preflight.os, "chown"),
        ):
            code = preflight._draft_main(
                [], platform="darwin", euid=os.geteuid(), environ={}
            )
        report = json.loads(out.getvalue())
        self.assertEqual(code, preflight.EXIT_GUARD_FAILED)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(len(created), 2)
        self.assertTrue(report["cleanup"]["base_removed"])
        self.assertTrue(report["cleanup"]["outside_removed"])
        self.assertTrue(report["cleanup"]["absent_by_name_and_uid"])
        self.assertEqual(report["cleanup"]["users"], [])
        self.assertFalse(created[0].exists())
        self.assertFalse(created[1].exists())


@unittest.skipUnless(
    sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(),
    "the orchestration entry point requires the macOS sandbox launcher",
)
class DraftOrchestrationTests(unittest.TestCase):
    """Exercise dormant wiring with mocks, not hosted isolation evidence."""

    def test_mocked_path_reaches_passed_and_cleans_synthetic_directories(self):
        parent = Path(
            tempfile.mkdtemp(prefix="alloto-preflight-orchestration-")
        ).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(parent, ignore_errors=True))
        parent.chmod(0o700)
        created_bases: list[Path] = []
        valid_environ = {"GITHUB_ACTIONS": "true"}

        class FakeTemp:
            @staticmethod
            def mkdtemp(*, prefix: str, dir: Path) -> str:
                path = Path(tempfile.mkdtemp(prefix=prefix, dir=dir))
                created_bases.append(path)
                return str(path)

        build = preflight.legacy.Identity(
            "preflight_fake_build",
            46001,
            20,
            parent / "fake-accounts" / "build-home",
            parent / "fake-build" / "home",
            parent / "fake-build" / "home" / "tmp",
            parent / "fake-build" / "cargo",
        )
        test = preflight.legacy.Identity(
            "preflight_fake_test",
            46002,
            20,
            parent / "fake-accounts" / "test-home",
            parent / "fake-test" / "home",
            parent / "fake-test" / "home" / "tmp",
            None,
        )

        def fake_prepare_identities(base: Path, journal):
            (base / "accounts").mkdir(mode=0o711, exist_ok=True)
            for path in (
                parent / "fake-accounts" / "build-home",
                parent / "fake-accounts" / "test-home",
                build.work_home,
                build.work_home / "tmp",
                test.work_home,
                test.work_home / "tmp",
                build.cargo_home,
            ):
                path.mkdir(parents=True, exist_ok=True)
            journal.add_user(build.name, build.uid)
            journal.add_user(test.name, test.uid)
            return build, test

        def fake_install_toolchain(*, build, base, rustup_home, launcher_root,
                                    cargo_home, report):
            bin_dir = base / "fake-toolchain" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            cargo = bin_dir / "cargo"
            rustc = bin_dir / "rustc"
            cargo.write_bytes(b"synthetic cargo")
            rustc.write_bytes(b"synthetic rustc")
            cargo.chmod(0o555)
            rustc.chmod(0o555)
            report["toolchain"] = {"test": "mocked"}
            return {
                "rustup": bin_dir / "rustup",
                "toolchain_bin": bin_dir,
                "cargo": cargo,
                "rustc": rustc,
            }

        def fake_git_fixture(**kwargs):
            destination = kwargs["destination"]
            (destination / "src").mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                HERE / "fixtures" / "preflight" / "git-dep" / "Cargo.toml",
                destination / "Cargo.toml",
            )
            shutil.copy2(
                HERE / "fixtures" / "preflight" / "git-dep" / "src" / "lib.rs",
                destination / "src" / "lib.rs",
            )
            return {
                "commit": preflight.GIT_FIXTURE_COMMIT,
                "tree": preflight.GIT_FIXTURE_TREE,
                "clean": True,
                "teardowns": [],
            }

        def fake_run_process_group(**kwargs):
            label = kwargs["label"]
            identity = kwargs["identity"]
            destination = Path(kwargs["destination"])
            destination.parent.mkdir(parents=True, exist_ok=True)
            argv = [str(argument) for argument in kwargs["argv"]]
            exit_code = 0
            timed_out = False
            overflowed = False
            text = ""
            if label in {"normal", "nonzero", "timeout", "overflow"}:
                fragments = {
                    "normal": "fixture-ok alloto-preflight-git-v1\n",
                    "nonzero": "fixture-deliberate-failure\n",
                    "timeout": "fixture-hang\n",
                    "overflow": "x" * 128,
                }
                text = fragments[label]
                if label == "nonzero":
                    exit_code = 7
                if label in {"timeout", "overflow"}:
                    exit_code = None
                timed_out = label == "timeout"
                overflowed = label == "overflow"
                if label != "normal":
                    Path(argv[-1]).write_text("2147483647\n", encoding="utf-8")
            elif label == "cargo-fetch":
                text = ""
            elif label == "cargo-build-offline":
                target = Path(kwargs["env"]["CARGO_TARGET_DIR"]) / "debug"
                target.mkdir(parents=True, exist_ok=True)
                (target / "alloto-preflight-fixture").write_bytes(b"fixture-binary")
            elif label == "cargo-test-offline":
                text = "running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            elif label in {"outside-existing-positive", "outside-fresh-positive"}:
                target = Path(argv[argv.index("--_outside") + 1])
                target.write_bytes(b"alloto-outside-positive\n")
                text = "written\n"
            elif label == "network-positive-control":
                result_path = Path(argv[argv.index("--_result") + 1])
                result_path.write_text("connected\n", encoding="utf-8")
                text = "connected\n"
            elif label == "network-denied-probe":
                result_path = Path(argv[argv.index("--_result") + 1])
                result_path.write_text("denied:1\n", encoding="utf-8")
                text = "denied:1\n"
                exit_code = 3
            elif label == "sandbox-probe":
                spec = json.loads(argv[argv.index("--_probe") + 1])
                result_path = Path(spec["result"])
                result_path.write_text(json.dumps({
                    "scratch_write": "allowed",
                    "protected_read": "denied",
                    "protected_write": "denied",
                    "protected_fresh": "denied",
                    "outside_write": "denied",
                    "outside_fresh": "denied",
                    "network_connect": "denied",
                }) + "\n", encoding="utf-8")
                text = "probe-ok\n"
            else:
                raise AssertionError(f"unexpected mocked command: {label}")
            destination.write_text(text, encoding="utf-8")
            teardown = {
                "identity_uid": identity.uid,
                "parent_pid": 1000,
                "pgid": 1000,
                "alive_before_teardown": [{
                    "pid": 1001,
                    "ppid": 1000,
                    "uid": identity.uid,
                    "pgid": 1000,
                    "stat": "S",
                }],
                "uid_processes_before_teardown": [{
                    "pid": 1001,
                    "ppid": 1000,
                    "uid": identity.uid,
                    "pgid": 1000,
                    "stat": "S",
                }],
                "observer_error": "",
                "group_cleared": True,
                "uid_fallback_used": False,
                "uids_idle": True,
            }
            return preflight.RunResult(
                label=label,
                exit_code=exit_code,
                output_bytes=destination.stat().st_size,
                output_sha256=preflight.sha256_file(destination),
                timed_out=timed_out,
                overflowed=overflowed,
                group_cleared=True,
                uid_fallback_used=False,
                uids_idle=True,
                teardown=teardown,
            )

        def fake_pwd(name: str):
            if name == build.name:
                return types.SimpleNamespace(pw_uid=build.uid)
            if name == test.name:
                return types.SimpleNamespace(pw_uid=test.uid)
            raise KeyError(name)

        class FakeListener:
            def close(self):
                pass

        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            mock.patch.object(preflight, "BASE_PARENT", parent),
            mock.patch.object(preflight, "tempfile", FakeTemp()),
            mock.patch.object(preflight, "validate_trusted_launch",
                              return_value={"test": "mocked"}),
            mock.patch.object(preflight, "install_toolchain", side_effect=fake_install_toolchain),
            mock.patch.object(preflight, "initialize_git_fixture", side_effect=fake_git_fixture),
            mock.patch.object(preflight, "verify_fetched_registry", return_value={}),
            mock.patch.object(preflight, "run_process_group", side_effect=fake_run_process_group),
            mock.patch.object(preflight, "observed_processes", return_value=[]),
            mock.patch.object(preflight, "start_loopback_control",
                              return_value=(FakeListener(), None,
                                            {"port": 9, "state": {"accepted": 1},
                                             "connections": []})),
            mock.patch.object(preflight, "stop_loopback_control"),
            mock.patch.object(preflight.legacy, "prepare_identities",
                              side_effect=fake_prepare_identities),
            mock.patch.object(preflight.legacy, "make_owned_tree"),
            mock.patch.object(preflight.legacy, "make_readable_tree"),
            mock.patch.object(preflight.legacy, "cleanup_identity_name"),
            mock.patch.object(preflight.legacy, "verify_identity_absent"),
            mock.patch.object(preflight.os, "chown"),
            mock.patch("pwd.getpwnam", side_effect=fake_pwd),
        ):
            code = preflight._draft_main(
                [],
                platform="darwin",
                euid=os.geteuid(),
                environ=valid_environ,
            )
        self.assertEqual(code, preflight.EXIT_OK, out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["fixture"]["lock_frozen_before_fetch"])
        self.assertTrue(report["fixture"]["lock_reverified_before_compile"])
        self.assertEqual(
            report["fixture"]["lock_sha256_before_fetch"],
            report["fixture"]["lock_sha256_before_compile"],
        )
        self.assertEqual(report["outside"]["sandboxed_write"], "denied")
        self.assertEqual(report["outside"]["shared_unchanged"], True)
        self.assertTrue(report["cleanup"]["base_removed"])
        self.assertTrue(report["cleanup"]["outside_removed"])
        self.assertEqual(report["cancellation"]["status"], "unproved")
        self.assertEqual(report["alloto_dependency_closure"]["status"], "unproved")
        for case in report["cases"]:
            self.assertIn("alive_before_teardown", case["teardown"])
        self.assertEqual(len(created_bases), 2)
        self.assertFalse(created_bases[0].exists())
        self.assertFalse(created_bases[1].exists())


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-runner-preflight.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_input_free_manual_main_only(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertIn("github.ref == 'refs/heads/main'", self.active)
        self.assertIn("github.repository == 'alloto-ai/alloto-desktop'", self.active)
        self.assertNotIn("inputs:", self.active)
        for forbidden in ("pull_request:", "pull_request_target:", "push:", "schedule:"):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_refuses_without_checkout_or_provisioning(self):
        self.assertIn("permissions: {}", self.active)
        self.assertEqual(sum(line.startswith("      - ") for line in self.active.splitlines()), 1)
        self.assertIn("status: refused", self.active)
        self.assertIn("exit 2", self.active)
        for forbidden in ("uses:", "sudo", "python3", "scripts/tests/"):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_keeps_the_pinned_runner_and_does_not_cache(self):
        self.assertIn("runs-on: macos-15", self.active)
        self.assertNotIn("-latest", self.active)
        for forbidden in (
            "actions/cache",
            "Swatinem/rust-cache",
            "cache:",
            "if: always()",
            "continue-on-error",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_does_not_enable_the_candidate_gate_or_accept_candidate(self):
        for forbidden in (
            "d1-isolation",
            "d1_hosted_isolation.py",
            "d1_trusted_pins.json",
            "candidate_sha",
            "candidate-archive",
            "refs/pull/",
            "crates/alloto",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_uses_no_secrets_external_service_or_deploy(self):
        for forbidden in (
            "secrets.",
            "contents: write",
            "curl ",
            "wget ",
            "git push",
            "gh pr",
            "api.alloto.ai",
        ):
            self.assertNotIn(forbidden, self.active)


class ScriptBoundaryTests(unittest.TestCase):
    def test_script_has_no_candidate_gate_or_permissive_write_profile(self):
        text = (HERE / "d1_runner_preflight.py").read_text(encoding="utf-8")
        for forbidden in (
            "d1_trusted_pins",
            "HOSTED_EXECUTION_PROVED",
            "candidate_archive",
            "refs/pull/",
            "allow file-write* (subpath \"/\")",
        ):
            self.assertNotIn(forbidden, text)
        self.assertIn('(deny file-write*)', text)
        self.assertIn('(deny network*)', text)
        self.assertIn("start_new_session=True", text)


if __name__ == "__main__":
    unittest.main()
