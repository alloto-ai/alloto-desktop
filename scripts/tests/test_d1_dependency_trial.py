"""Synthetic tests for the Round 4 A2 trusted dependency trial.

These tests never fetch, install, build, use a network, run `sandbox-exec`,
create accounts, or execute candidate code.  They check the reviewed fixture
pins, the deterministic local Git fixture, manifest/lock verification, the
source snapshot/freeze helpers, the launch refusal, profile rules, and the
workflow contract with temporary synthetic paths only.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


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
    def profile(self, *, network: bool) -> tuple[str, Path, Path]:
        raw = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, raw, True)
        scratch = Path(raw)
        source = scratch / "fixture"
        source.mkdir()
        cache = scratch / "cache"
        cache.mkdir()
        target = scratch / "target"
        target.mkdir()
        text = trial.sandbox_profile(
            scratch=scratch,
            source=source,
            writable=(cache, target) if network else (target,),
            network=network,
        )
        return text, scratch, source

    def test_fetch_profile_allows_network_and_denies_source_writes(self):
        text, scratch, source = self.profile(network=True)
        self.assertIn("(allow default)", text)
        self.assertNotIn("(deny network*)", text)
        self.assertIn("(deny file-write*)", text)
        self.assertIn(f'(deny file-write* (subpath "{source}"))', text)
        self.assertNotIn(f'(allow file-write* (subpath "{source}"))', text)
        self.assertIn(f'(allow file-read* (subpath "{scratch}"))', text)
        self.assertIn('(deny file-read* (subpath "/Users"))', text)

    def test_build_profile_denies_network_after_permissive_default(self):
        text, scratch, source = self.profile(network=False)
        self.assertIn("(allow default)", text)
        self.assertIn("(deny network*)", text)
        self.assertIn("(deny file-write*)", text)
        self.assertIn(f'(deny file-write* (subpath "{source}"))', text)
        self.assertNotIn(f'(allow file-write* (subpath "{source}"))', text)
        self.assertLess(
            text.index("(allow default)"), text.index("(deny network*)")
        )
        self.assertLess(
            text.index("(deny network*)"), text.index("(allow file-write* (subpath ")
        )

    def test_harness_is_standalone_and_matches_network_control_contract(self):
        source = trial.HARNESS_SOURCE
        self.assertIn("socket.socket", source)
        self.assertIn('print(f"denied:{exc.errno}")', source)
        self.assertIn('print(f"error:{exc.errno}")', source)
        self.assertIn('print("connected")', source)
        self.assertNotIn("d1_", source)
        self.assertNotIn("/Users", source)


class RefusalTests(unittest.TestCase):
    def test_closed_launch_refuses_without_file_work_or_network(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(trial.tempfile, "mkdtemp") as mkdtemp,
            mock.patch.object(
                trial.toolchain, "download_pinned_file"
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
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            trial.finish(report)
        document = json.loads(out.getvalue())
        self.assertEqual(document["check"], "dependency-trial")
        self.assertNotIn("Path", document)

    def test_closed_port_is_an_error_not_a_permission_denial(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                code = trial.connect_main(port)
        finally:
            probe.close()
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
            "name: Prove the trusted fetch, freeze, and offline boundary", 1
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
            "negative_control", "derive_reviewed_ledger",
            "GIT_FIXTURE_COMMIT", "GIT_FIXTURE_TREE",
            "cache_verified_before_build", "source_unchanged_after_fetch",
        ):
            self.assertIn(required, text)
        body = text.split("def run_trial", 1)[1]
        for first, second in (
            ('freeze_tree(fixture)', 'report["stage"] = "fetch"'),
            ('report["stage"] = "fetch"', 'report["stage"] = "prebuild"'),
            ('report["stage"] = "prebuild"', 'report["stage"] = "build"'),
            ('report["stage"] = "build"', 'report["stage"] = "negative"'),
        ):
            self.assertLess(body.index(first), body.index(second))
        self.assertLess(
            body.index("verify_toolchain_tree(metadata, toolchain_path)"),
            body.index('report["stage"] = "fetch"'),
        )
        self.assertLess(
            body.index("cache_before_build = verify_cache(cache, base=temp)"),
            body.index('report["stage"] = "build"'),
        )

    def test_script_refuses_arguments_and_has_only_hidden_probe_mode(self):
        text = (HERE / "d1_dependency_trial.py").read_text(encoding="utf-8")
        self.assertIn('parser.add_argument("--_connect"', text)
        self.assertNotIn("add_argument(\"--report\"", text)
        self.assertNotIn("add_argument(\"--candidate\"", text)
        self.assertNotIn("add_argument(\"--workflow\"", text)


if __name__ == "__main__":
    unittest.main()
