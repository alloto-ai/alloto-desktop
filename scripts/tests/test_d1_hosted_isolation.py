"""Synthetic tests for the hosted D1 isolation boundary.

These tests never create OS accounts, run sudo, touch a real HOME, or execute
candidate code. They exercise the reviewed parsing, environment, snapshot and
workflow contracts with temporary synthetic paths only.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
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


hosted = load_module("d1_hosted_isolation", HERE / "d1_hosted_isolation.py")
wrapper = load_module("d1_config_isolation_contract", HERE / "d1_config_isolation.py")


def expected_list_lines() -> str:
    return "\n".join(f"{name}: test" for name in hosted.EXPECTED_TESTS) + "\n"


def result_text(results: dict[str, str], *, filtered: int = 99) -> str:
    passed = sum(value == "ok" for value in results.values())
    failed = sum(value == "FAILED" for value in results.values())
    ignored = sum(value == "ignored" for value in results.values())
    rows = [f"test {name} ... {value}" for name, value in results.items()]
    status = "ok" if failed == 0 else "FAILED"
    rows.append(
        f"test result: {status}. {passed} passed; {failed} failed; "
        f"{ignored} ignored; 0 measured; {filtered} filtered out; finished in 0.01s"
    )
    return "\n".join(rows) + "\n"


class BaselineTests(unittest.TestCase):
    def test_unique_macos_baseline_is_21_with_16_3_2(self):
        self.assertEqual(len(hosted.EXPECTED_TESTS), 21)
        self.assertEqual(len(set(hosted.EXPECTED_TESTS)), 21)
        self.assertEqual(hosted.verify_test_manifest(list(hosted.EXPECTED_TESTS)),
                         {"execute": 16, "fsops": 3, "store": 2})

    def test_manifest_rejects_missing_extra_duplicate_and_wrong_counts(self):
        names = list(hosted.EXPECTED_TESTS)
        for changed in (
            names[:-1],
            names + ["setup::store::tests::extra"],
            names[:-1] + [names[0]],
            names[:-1] + ["setup::execute::tests::extra"],
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(hosted.GuardFailed):
                    hosted.verify_test_manifest(changed)

    def test_pinned_shas_are_full_reviewed_commits(self):
        self.assertRegex(hosted.REVIEWED_BASE_SHA, r"^[0-9a-f]{64}$")
        self.assertRegex(hosted.CURRENT_APPROVED_SHA, r"^[0-9a-f]{64}$")
        self.assertEqual(hosted.CANDIDATE_REF, "refs/pull/17/head")
        self.assertEqual(hosted.CANDIDATE_REPOSITORY, "alloto-ai/alloto-desktop")
        pins = hosted.load_trusted_pins(HERE / "d1_trusted_pins.json")
        self.assertEqual(
            pins["pins"][hosted.CURRENT_APPROVED_SHA]["preserves"],
            hosted.REVIEWED_BASE_SHA,
        )
        self.assertEqual(
            set(pins["pins"]),
            {hosted.REVIEWED_BASE_SHA, hosted.CURRENT_APPROVED_SHA},
        )

    def test_wrapper_failure_semantics_are_preserved(self):
        self.assertEqual(wrapper.EXIT_ISOLATION_UNAVAILABLE, 2)
        self.assertEqual(wrapper.EXIT_GUARD_FAILED, 3)
        self.assertEqual(hosted.EXIT_ISOLATION_UNAVAILABLE, 2)
        self.assertEqual(hosted.EXIT_GUARD_FAILED, 3)


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name).resolve()
        self.source = self.tmp / "source"
        self.target = self.tmp / "target"
        self.manifest = self.source / "crates" / "alloto-core" / "Cargo.toml"
        self.lib = self.source / "crates" / "alloto-core" / "src" / "lib.rs"
        self.lib.parent.mkdir(parents=True)
        self.manifest.write_text("[package]\nname = \"alloto-core\"\n", encoding="utf-8")
        self.lib.write_text("// synthetic\n", encoding="utf-8")
        self.executable = self.target / "debug" / "deps" / "alloto_core-abc"
        self.executable.parent.mkdir(parents=True)
        self.executable.write_bytes(b"#!/bin/sh\n")
        self.executable.chmod(0o755)

    def artifact(self, **overrides) -> str:
        row = {
            "reason": "compiler-artifact",
            "package_id": f"path+file://{self.source}/crates/alloto-core#0.1.0",
            "target": {
                "name": "alloto-core",
                "kind": ["lib"],
                "src_path": str(self.lib),
            },
            "profile": {"test": True},
            "executable": str(self.executable),
            "manifest_path": str(self.manifest),
        }
        row.update(overrides)
        return json.dumps(row)

    def select(self, stdout: str) -> hosted.TestArtifact:
        return hosted.select_test_artifact(
            stdout,
            source_dir=self.source,
            target_dir=self.target,
        )

    def test_exactly_one_profile_test_lib_artifact_is_selected(self):
        self.assertEqual(self.select(self.artifact() + "\n").executable, self.executable)
        self.assertEqual(
            self.select(
                self.artifact(
                    target={
                        "name": "alloto_core",
                        "kind": ["lib"],
                        "src_path": str(self.lib),
                    }
                ) + "\n"
            ).executable,
            self.executable,
        )

    def test_zero_multiple_wrong_profile_and_wrong_name_are_refused(self):
        rows = [
            "",
            self.artifact() + "\n" + self.artifact(),
            self.artifact(profile={"test": False}),
            self.artifact(target={"name": "other", "kind": ["lib"],
                                  "src_path": str(self.lib)}),
            self.artifact(target={"name": "alloto-core", "kind": ["bin"],
                                  "src_path": str(self.lib)}),
        ]
        for stdout in rows:
            with self.subTest(stdout=stdout):
                with self.assertRaises(hosted.GuardFailed):
                    self.select(stdout)

    def test_package_manifest_and_source_identity_are_bound(self):
        for overrides in (
            {"package_id": "path+file:///other#0.1.0"},
            {"manifest_path": str(self.tmp / "foreign.toml")},
            {"target": {"name": "alloto-core", "kind": ["lib"],
                        "src_path": str(self.tmp / "foreign.rs")}},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(hosted.GuardFailed):
                    self.select(self.artifact(**overrides))

    def test_executable_outside_owned_target_is_refused_without_reading_it(self):
        outside = self.tmp / "outside"
        outside.write_bytes(b"#!/bin/sh\n")
        with self.assertRaises(hosted.GuardFailed):
            self.select(self.artifact(executable=str(outside)))

    def test_path_escape_is_refused(self):
        with self.assertRaises(hosted.GuardFailed):
            hosted.lexical_under(str(self.target / ".." / "escape"), self.target)

    def test_malformed_cargo_json_and_non_json_progress_are_handled(self):
        with self.assertRaises(hosted.GuardFailed):
            hosted.parse_compiler_artifacts('{"reason": "compiler-artifact"')
        self.assertEqual(
            hosted.parse_compiler_artifacts("Compiling x\nnot json\n"),
            [],
        )


class BoundedOutputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-bounded-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def test_fresh_root_owned_destination_is_exclusive_and_bounded(self):
        destination = self.tmp / "nested" / "output"
        descriptor = hosted.open_fresh_root(destination)
        try:
            hosted.write_all(descriptor, b"synthetic")
        finally:
            os.close(descriptor)
        self.assertEqual(destination.read_bytes(), b"synthetic")
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            hosted.open_fresh_root(destination)
        self.assertEqual(
            hosted.read_bounded_text(destination, max_bytes=64), "synthetic"
        )
        with self.assertRaises(hosted.GuardFailed):
            hosted.read_bounded_text(destination, max_bytes=2)


class ArtifactStreamTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-stream-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.target = self.tmp / "target"
        self.target.mkdir()
        self.artifact = self.target / "alloto_core-abc"
        self.artifact.write_bytes(b"synthetic-artifact-bytes")
        self.script = HERE / "d1_hosted_isolation.py"

    def invoke(self, spec: dict):
        return subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-S",
                str(self.script),
                "--_stream-artifact",
                json.dumps(spec),
            ],
            capture_output=True,
            check=False,
        )

    def test_confined_stream_emits_exact_owned_bytes(self):
        result = self.invoke(
            {
                "path": str(self.artifact),
                "target_dir": str(self.target),
                "max_bytes": 1024,
            }
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"synthetic-artifact-bytes")

    def test_confined_stream_refuses_escape_symlink_and_oversize(self):
        outside = self.tmp / "outside"
        outside.write_bytes(b"outside")
        for spec in (
            {"path": str(outside), "target_dir": str(self.target), "max_bytes": 1024},
            {"path": str(self.artifact), "target_dir": str(self.target), "max_bytes": 1},
        ):
            with self.subTest(spec=spec):
                result = self.invoke(spec)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
        link = self.target / "link"
        try:
            os.symlink(self.artifact, link)
        except (OSError, NotImplementedError):
            self.skipTest("this platform cannot create symlinks")
        result = self.invoke(
            {"path": str(link), "target_dir": str(self.target), "max_bytes": 1024}
        )
        self.assertEqual(result.returncode, 2)


class ManifestAndResultTests(unittest.TestCase):
    def test_list_accepts_the_exact_baseline_only(self):
        self.assertEqual(hosted.parse_test_list(expected_list_lines()),
                         list(hosted.EXPECTED_TESTS))
        self.assertEqual(hosted.parse_test_list(""), [])
        with self.assertRaises(hosted.GuardFailed):
            hosted.verify_test_manifest([])

        for stdout in (
            expected_list_lines().replace(": test", ": wrong", 1),
            expected_list_lines() + "setup::execute::tests::dup: test\n"
            "setup::execute::tests::dup: test\n",
        ):
            with self.subTest(stdout=stdout):
                with self.assertRaises(hosted.GuardFailed):
                    hosted.parse_test_list(stdout)
        extra = hosted.parse_test_list(
            expected_list_lines() + "setup::store::tests::extra: test\n"
        )
        with self.assertRaises(hosted.GuardFailed):
            hosted.verify_test_manifest(extra)

    def test_passing_results_report_exact_counts_and_ignore_filtered(self):
        results = {name: "ok" for name in hosted.EXPECTED_TESTS}
        summary = hosted.parse_libtest_results(result_text(results, filtered=77))
        self.assertEqual(
            (summary["passed"], summary["failed"], summary["ignored"], summary["filtered"]),
            (21, 0, 0, 77),
        )
        self.assertEqual(summary["failures"], [])

    def test_failure_and_ignored_rows_are_reported(self):
        results = {name: "ok" for name in hosted.EXPECTED_TESTS}
        results[hosted.EXPECTED_TESTS[0]] = "FAILED"
        results[hosted.EXPECTED_TESTS[1]] = "ignored"
        summary = hosted.parse_libtest_results(result_text(results))
        self.assertEqual((summary["passed"], summary["failed"], summary["ignored"]),
                         (19, 1, 1))
        self.assertEqual(set(summary["failures"]),
                         {hosted.EXPECTED_TESTS[0], hosted.EXPECTED_TESTS[1]})

    def test_missing_duplicate_or_non_baseline_result_rows_are_refused(self):
        results = {name: "ok" for name in hosted.EXPECTED_TESTS}
        text = result_text(results).replace(f"test {hosted.EXPECTED_TESTS[0]} ... ok\n", "")
        with self.assertRaises(hosted.GuardFailed):
            hosted.parse_libtest_results(text)
        text = result_text(results).replace(
            f"test {hosted.EXPECTED_TESTS[0]} ... ok\n",
            f"test {hosted.EXPECTED_TESTS[0]} ... ok\n"
            f"test setup::store::tests::foreign ... ok\n",
        )
        with self.assertRaises(hosted.GuardFailed):
            hosted.parse_libtest_results(text)

    def test_actual_pretty_footer_fixture_is_accepted(self):
        footer = (HERE / "fixtures" / "libtest" / "footer.txt").read_text(
            encoding="utf-8"
        )
        results = {name: "ok" for name in hosted.EXPECTED_TESTS}
        rows = "\n".join(f"test {name} ... ok" for name in hosted.EXPECTED_TESTS)
        summary = hosted.parse_libtest_results(
            rows + "\n" + footer, listed_names=list(hosted.EXPECTED_TESTS)
        )
        self.assertEqual(summary["passed"], 21)
        self.assertEqual(summary["failed"], 0)

    def test_actual_terse_fixture_is_explicitly_handled(self):
        terse = (HERE / "fixtures" / "libtest" / "terse.txt").read_text(
            encoding="utf-8"
        )
        summary = hosted.parse_libtest_results(
            terse,
            allow_terse=True,
            listed_names=list(hosted.EXPECTED_TESTS),
        )
        self.assertEqual(
            (summary["passed"], summary["failed"], summary["ignored"]),
            (21, 0, 0),
        )
        with self.assertRaises(hosted.GuardFailed):
            hosted.parse_libtest_results(terse)
        with self.assertRaises(hosted.GuardFailed):
            hosted.parse_libtest_results(
                terse,
                allow_terse=True,
                listed_names=list(hosted.EXPECTED_TESTS[:-1]),
            )


class EnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-env-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def test_hosted_environment_covers_every_wrapper_key(self):
        self.assertEqual(set(hosted.ISOLATED_KEYS), set(wrapper.ISOLATED_KEYS))
        self.assertEqual(hosted.SANDBOX_SUBDIRS, wrapper.SANDBOX_SUBDIRS)

    def test_every_redirected_path_is_under_the_distinct_scratch(self):
        env = hosted.isolated_environment(self.tmp)
        for key in hosted.ISOLATED_KEYS:
            self.assertTrue(Path(env[key]).is_relative_to(self.tmp), key)
        self.assertNotIn("ALLOTO_ISOLATED_MUTATION_TESTS", env)
        self.assertEqual(
            hosted.isolated_environment(self.tmp, opt_in=True)[
                "ALLOTO_ISOLATED_MUTATION_TESTS"
            ],
            "1",
        )

    def test_clean_environment_rejects_tokens_agents_proxies_and_runner_home(self):
        hosted.assert_clean_environment(hosted.isolated_environment(self.tmp))
        for key in (
            "GITHUB_TOKEN",
            "SUDO_UID",
            "SSH_AUTH_SOCK",
            "HTTPS_PROXY",
            "GH_TOKEN",
            "CARGO_REGISTRIES_CRATES_IO_TOKEN",
        ):
            with self.subTest(key=key):
                with self.assertRaises(hosted.GuardFailed):
                    hosted.assert_clean_environment({key: "synthetic"})


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-profile-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        (self.tmp / "one").mkdir()
        (self.tmp / "two").mkdir()

    def test_file_only_suite_profile_denies_all_network_and_runner_roots(self):
        profile = hosted.sandbox_profile(
            deny_network=True,
            denied_roots=[self.tmp / "one", self.tmp / "two"],
        )
        self.assertIn("(deny network*)", profile)
        self.assertIn(str(self.tmp / "one"), profile)
        self.assertIn(str(self.tmp / "two"), profile)
        self.assertIn("(deny file-read* file-write*", profile)

    def test_build_profile_keeps_network_but_still_denies_runner_roots(self):
        profile = hosted.sandbox_profile(
            deny_network=False,
            denied_roots=[self.tmp / "one"],
        )
        self.assertNotIn("(deny network*)", profile)
        self.assertIn(str(self.tmp / "one"), profile)

    def test_filesystem_root_is_never_used_as_a_protected_subpath(self):
        profile = hosted.sandbox_profile(deny_network=True, denied_roots=[Path("/")])
        self.assertNotIn('(subpath "/")', profile)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-snapshot-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.protected = self.tmp / "protected"
        self.protected.mkdir()

    def test_snapshot_detects_content_and_mode_changes(self):
        target = self.protected / "settings.json"
        target.write_text('{"synthetic": true}', encoding="utf-8")
        before = hosted.snapshot([self.protected])
        target.write_text('{"synthetic": false}', encoding="utf-8")
        self.assertTrue(hosted.verify_snapshot(before, hosted.snapshot([self.protected])))

        target.chmod(0o600)
        before_mode = hosted.snapshot([self.protected])
        target.chmod(0o644)
        self.assertTrue(hosted.verify_snapshot(before_mode, hosted.snapshot([self.protected])))

    def test_snapshot_rejects_symlinked_synthetic_entries(self):
        source = self.tmp / "source"
        source.mkdir()
        link = self.protected / "link"
        try:
            os.symlink(source, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("this platform cannot create directory symlinks")
        with self.assertRaises(hosted.GuardFailed):
            hosted.snapshot([link])

    def test_snapshot_refuses_an_absent_protected_target(self):
        with self.assertRaises(hosted.GuardFailed):
            hosted.snapshot([self.protected / "missing"])


class PathAndProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-path-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.pins_path = HERE / "d1_trusted_pins.json"
        self.pins = hosted.load_trusted_pins(self.pins_path)
        self.pin_hash = hosted.sha256_file(self.pins_path)

    def test_canonical_path_rejects_relative_symlink_and_wrong_type(self):
        file_path = self.tmp / "file"
        file_path.write_text("synthetic", encoding="utf-8")
        with self.assertRaises(hosted.GuardFailed):
            hosted.canonical_existing("relative")
        with self.assertRaises(hosted.GuardFailed):
            hosted.canonical_existing(file_path, kind="dir")
        link = self.tmp / "link"
        try:
            os.symlink(file_path, link)
        except (OSError, NotImplementedError):
            self.skipTest("this platform cannot create symlinks")
        with self.assertRaises(hosted.GuardFailed):
            hosted.canonical_existing(link)

    def test_owned_tree_refuses_escape(self):
        owned = self.tmp / "owned"
        owned.mkdir()
        outside = self.tmp / "outside"
        outside.write_text("synthetic", encoding="utf-8")
        with self.assertRaises(hosted.GuardFailed):
            hosted.validate_owned_tree(outside, owned)

    def provenance(self, **overrides) -> dict:
        document = {
            "repository": "alloto-ai/alloto-desktop",
            "event": "workflow_dispatch",
            "workflow_ref": "refs/heads/main",
            "workflow_sha": "b" * 64,
            "candidate_ref": "refs/pull/17/head",
            "candidate_sha": hosted.CURRENT_APPROVED_SHA,
            "base_sha": hosted.REVIEWED_BASE_SHA,
            "base_is_ancestor": True,
            "pin_list_sha256": self.pin_hash,
            "archive_sha256": "d" * 64,
            "origin_url": "https://github.com/alloto-ai/alloto-desktop",
        }
        document.update(overrides)
        return document

    def test_trusted_pins_current_merge_preserves_reviewed_base(self):
        self.assertEqual(
            self.pins["pins"][hosted.CURRENT_APPROVED_SHA]["preserves"],
            hosted.REVIEWED_BASE_SHA,
        )
        self.assertEqual(
            hosted.select_trusted_pin(self.pins, hosted.REVIEWED_BASE_SHA)["short"],
            "45d1ad4",
        )
        self.assertEqual(
            hosted.select_trusted_pin(self.pins, hosted.CURRENT_APPROVED_SHA)["short"],
            "29b0da0",
        )
        with self.assertRaises(hosted.GuardFailed):
            hosted.select_trusted_pin(self.pins, "f" * 64)

    def test_provenance_requires_main_dispatch_same_repo_and_exact_pin(self):
        self.assertEqual(
            hosted.validate_provenance(
                self.provenance(),
                candidate_sha=hosted.CURRENT_APPROVED_SHA,
                workflow_sha="b" * 64,
                pins=self.pins,
                pin_list_sha256=self.pin_hash,
            )["candidate_sha"],
            hosted.CURRENT_APPROVED_SHA,
        )
        for overrides in (
            {"repository": "other/repo"},
            {"event": "pull_request"},
            {"workflow_ref": "refs/heads/feature"},
            {"origin_url": "https://github.com/other/repo"},
            {"candidate_ref": "refs/pull/18/head"},
            {"candidate_sha": "c" * 64},
            {"workflow_sha": "c" * 64},
            {"pin_list_sha256": "c" * 64},
            {"base_sha": ""},
            {"base_is_ancestor": False},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(hosted.GuardFailed):
                    hosted.validate_provenance(
                        self.provenance(**overrides),
                        candidate_sha=hosted.CURRENT_APPROVED_SHA,
                        workflow_sha="b" * 64,
                        pins=self.pins,
                        pin_list_sha256=self.pin_hash,
                    )


class RefusalTests(unittest.TestCase):
    def invoke(self, argv, *, platform, euid):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = hosted.main(argv, platform=platform, euid=euid)
        return code

    def test_linux_and_windows_refuse_before_any_account_or_probe(self):
        with mock.patch.object(hosted, "create_identity",
                               side_effect=AssertionError("must not provision")):
            self.assertEqual(self.invoke([], platform="linux", euid=0),
                             hosted.EXIT_ISOLATION_UNAVAILABLE)
            self.assertEqual(self.invoke([], platform="win32", euid=0),
                             hosted.EXIT_ISOLATION_UNAVAILABLE)

    def test_darwin_requires_the_reviewed_root_provisioner(self):
        self.assertEqual(self.invoke([], platform="darwin", euid=501),
                         hosted.EXIT_ISOLATION_UNAVAILABLE)

    def test_darwin_root_without_sudo_refuses(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(self.invoke([], platform="darwin", euid=0),
                             hosted.EXIT_ISOLATION_UNAVAILABLE)

    def test_darwin_sudo_root_without_required_arguments_refuses(self):
        with mock.patch.dict(os.environ, {"SUDO_UID": "501"}):
            self.assertEqual(
                self.invoke(["--runner-uid", "501"], platform="darwin", euid=0),
                hosted.EXIT_ISOLATION_UNAVAILABLE,
            )

    def test_sudo_uid_must_match_the_runner_uid(self):
        with mock.patch.dict(os.environ, {"SUDO_UID": "501"}):
            self.assertEqual(
                self.invoke(["--runner-uid", "502"], platform="darwin", euid=0),
                hosted.EXIT_ISOLATION_UNAVAILABLE,
            )

    def test_approved_hosted_launch_without_required_arguments_refuses(self):
        with mock.patch.dict(os.environ, {"SUDO_UID": "501"}):
            self.assertEqual(
                self.invoke(
                    [
                        "--runner-uid", "501",
                        "--approved-hosted-launch", hosted.APPROVED_HOSTED_LAUNCH,
                        "--hosted-runner-environment", "github-hosted",
                        "--hosted-runner-os", "macOS",
                        "--hosted-github-actions", "true",
                        "--hosted-repository", hosted.CANDIDATE_REPOSITORY,
                    ],
                    platform="darwin",
                    euid=0,
                ),
                hosted.EXIT_ISOLATION_UNAVAILABLE,
            )

    def test_approved_hosted_launch_marker_is_required(self):
        with mock.patch.dict(os.environ, {"SUDO_UID": "501"}):
            self.assertEqual(
                self.invoke(
                    [
                        "--runner-uid", "501",
                        "--approved-hosted-launch", "local",
                        "--hosted-runner-environment", "github-hosted",
                        "--hosted-runner-os", "macOS",
                        "--hosted-github-actions", "true",
                        "--hosted-repository", hosted.CANDIDATE_REPOSITORY,
                    ],
                    platform="darwin",
                    euid=0,
                ),
                hosted.EXIT_ISOLATION_UNAVAILABLE,
            )


@unittest.skipIf(os.name == "nt", "POSIX ownership modes are not meaningful on Windows")
class RunnerNamespaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-runner-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.home = self.tmp / "runner-home"
        self.home.mkdir(mode=0o700)
        self.base = self.tmp / "synthetic"
        self.base.mkdir(mode=0o700)

    def test_runner_namespace_requires_owner_and_refuses_overlap(self):
        hosted.validate_runner_namespace(
            runner_home=str(self.home),
            runner_uid=os.geteuid(),
            base=self.base,
        )
        with self.assertRaises(hosted.GuardFailed):
            hosted.validate_runner_namespace(
                runner_home=str(self.home),
                runner_uid=os.geteuid() + 1,
                base=self.base,
            )
        overlap = self.home / "synthetic"
        overlap.mkdir(mode=0o700)
        with self.assertRaises(hosted.GuardFailed):
            hosted.validate_runner_namespace(
                runner_home=str(self.home),
                runner_uid=os.geteuid(),
                base=overlap,
            )

    def test_group_or_world_writable_runner_home_is_refused(self):
        self.home.chmod(0o770)
        with self.assertRaises(hosted.GuardFailed):
            hosted.validate_runner_namespace(
                runner_home=str(self.home),
                runner_uid=os.geteuid(),
                base=self.base,
            )


@unittest.skipIf(os.name == "nt", "POSIX account cleanup is not meaningful on Windows")
class CleanupJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-hosted-cleanup-")).resolve()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        (self.tmp / "base").mkdir()

    def test_partial_creation_rolls_back_every_recorded_user_then_path(self):
        journal = hosted.CleanupJournal()
        journal.add_user("build_user")
        journal.add_user("test_user")
        journal.add_path(self.tmp / "base")
        with (
            mock.patch.object(hosted, "cleanup_identity_name") as delete,
            mock.patch.object(hosted.shutil, "rmtree") as rmtree,
        ):
            errors = journal.rollback()
        self.assertEqual(errors, [])
        self.assertEqual(
            [call.args[0] for call in delete.call_args_list],
            ["test_user", "build_user"],
        )
        self.assertEqual(rmtree.call_count, 1)
        self.assertEqual(rmtree.call_args.args[0], self.tmp / "base")

    def test_cleanup_errors_are_reported_without_stopping_the_rest(self):
        journal = hosted.CleanupJournal()
        journal.add_user("a")
        journal.add_user("b")
        journal.add_path(self.tmp / "base")
        with (
            mock.patch.object(
                hosted, "cleanup_identity_name",
                side_effect=[hosted.IsolationUnavailable("x"), None],
            ),
            mock.patch("pwd.getpwnam", return_value=object()),
            mock.patch.object(
                hosted.shutil, "rmtree",
                side_effect=OSError("y"),
            ),
        ):
            errors = journal.rollback()
        self.assertEqual(len(errors), 2)
        self.assertIn("delete user b", errors[0])
        self.assertIn("remove base", errors[1])


class ProbeContractTests(unittest.TestCase):
    def test_probe_requires_exact_allow_and_deny_outcomes(self):
        expected = {
            "scratch_write": "allowed",
            "scratch_fresh": "allowed",
            "protected_read": "denied",
            "protected_write": "denied",
            "protected_fresh": "denied",
            "network_connect": "denied",
        }
        hosted.verify_probe(dict(expected), expected)
        for key in expected:
            changed = dict(expected)
            changed[key] = "allowed" if expected[key] == "denied" else "denied"
            with self.subTest(key=key):
                with self.assertRaises(hosted.GuardFailed):
                    hosted.verify_probe(changed, expected)
        with self.assertRaises(hosted.GuardFailed):
            hosted.verify_probe({**expected, "extra": "allowed"}, expected)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-isolation.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_dispatch_only_and_never_runs_from_other_refs(self):
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("github.ref == 'refs/heads/main'", self.text)
        for forbidden in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_does_not_touch_the_required_ci_gate(self):
        for forbidden in ("ci-gate", "ci.yml", "desktop-probe", "required by main"):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_uses_explicit_input_and_tracked_pins_not_a_self_pin(self):
        self.assertIn("candidate_sha:", self.text)
        self.assertIn("inputs.candidate_sha", self.text)
        self.assertIn("scripts/tests/d1_trusted_pins.json", self.text)
        self.assertIn("refs/pull/17/head", self.text)
        self.assertIn("alloto-ai/alloto-desktop", self.text)
        self.assertIn("git fetch --no-tags origin", self.text)
        self.assertIn("git merge-base --is-ancestor", self.text)
        self.assertIn("git archive --format=tar -o", self.text)
        # The workflow must not hard-code a candidate; the reviewed pin list is
        # the independent source of truth.
        self.assertNotIn(hosted.CURRENT_APPROVED_SHA, self.text)
        self.assertNotIn(hosted.REVIEWED_BASE_SHA, self.text)

    def test_workflow_is_read_only_macos_without_secrets(self):
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("contents: write", self.text)
        self.assertIn("runs-on: macos-15", self.text)
        self.assertNotIn("-latest", self.text)

    def test_only_the_reviewed_harness_runs_under_sudo(self):
        sudo_lines = [
            line.strip() for line in self.active.splitlines()
            if "sudo " in line
        ]
        self.assertEqual(len(sudo_lines), 1, sudo_lines)
        self.assertIn("sudo python3 scripts/tests/d1_hosted_isolation.py", sudo_lines[0])
        for forbidden in ("sudo bash", "sudo ./", "sudo sh", "sudo zsh"):
            self.assertNotIn(forbidden, self.active)

    def test_no_production_probe_push_or_pull_request_automation(self):
        for forbidden in (
            "api.alloto.ai",
            "curl ",
            "wget ",
            "git push",
            "gh pr",
            "gh pr create",
            "pull_request_target",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_report_is_published_even_when_the_suite_fails(self):
        self.assertEqual(self.text.count("if: always()"), 3)
        self.assertIn("d1-isolation-report", self.text)
        self.assertIn("if-no-files-found: error", self.text)
        self.assertIn("isolation report is not a passing proof", self.text)
        self.assertIn('"passed": 21', self.text)
        self.assertIn('"listed": 21', self.text)
        self.assertIn("cleanup errors", self.text)

    def test_workflow_passes_archive_pins_and_explicit_hosted_identity(self):
        for expected in (
            "ALLOTO_D1_ARCHIVE",
            "ALLOTO_D1_PINS",
            "--candidate-archive",
            "--pins",
            "--approved-hosted-launch",
            "--hosted-runner-environment",
            "--hosted-runner-os",
            "--hosted-github-actions",
            "--hosted-repository",
            "--candidate-sha",
            "--workflow-sha",
            "--provenance",
            "--runner-home",
            "--runner-uid",
            "--toolchain-channel",
        ):
            self.assertIn(expected, self.text)
        self.assertIn('test "$channel" = "1.100.1"', self.text)
        self.assertIn("rm -f \"/private/var/tmp/alloto-d1-candidate-", self.text)


if __name__ == "__main__":
    unittest.main()