#!/usr/bin/env python3
"""Inert contract and unit tests for the hosted post-upgrade undo trial.

Nothing is built, mounted, launched, or written outside a temporary directory.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-post-upgrade-undo.yml"
TRIAL = HERE / "post_upgrade_undo_trial.py"

sys.path.insert(0, str(HERE))
import post_upgrade_undo_trial as trial  # noqa: E402

APPROVED_OLD = "b95fb552cdc50f322dd0f8ab4e269a0570579d06e6929d087ea4f6404e9840f1"
RETIRED_OLD = "e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0"
VALID_NEW = "a" * 64


def write_private(path: Path, data: bytes | str, mode: int = 0o600) -> None:
    data = data.encode() if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_manual_only_hosted_read_only_workflow(self) -> None:
        on_block = self.text.split("on:", 1)[1].split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", on_block)
        for trigger in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
            "workflow_run:",
            "release:",
        ):
            self.assertNotIn(trigger, on_block)
        self.assertIn("runs-on: ${{ inputs.runner }}", self.text)
        self.assertIn("default: macos-15-intel", self.text)
        self.assertIn("          - macos-15-intel\n          - macos-15\n", self.text)
        self.assertIn("permissions:\n  contents: read", self.text)
        for forbidden in (
            "secrets.",
            "actions/upload-artifact",
            "runs-on: self-hosted",
            "codesign",
            "notarytool",
            "gh release",
            "aws s3",
        ):
            self.assertNotIn(forbidden, self.text.lower())
        self.assertNotRegex(self.text, r"(?m)^\s+environment:")
        self.assertNotRegex(self.text, r"(?i)runs-on:\s*\S*tart")

    def test_guard_requires_exact_main_and_native_runner_architecture(self) -> None:
        steps = self.text.split("    steps:\n", 1)[1]
        first = re.search(r"(?m)^\s*- name: (.+)$", steps)
        self.assertIsNotNone(first)
        self.assertEqual(
            first.group(1),
            "Guard exact workflow, repository, main dispatch, runner host/arch, and both reviewed SHAs",
        )
        guard = self.text.index("- name: Guard exact workflow")
        checkout = self.text.index("- name: Checkout the reviewed successor")
        verify = self.text.index("- name: Verify checked-out HEAD")
        self.assertLess(guard, checkout)
        self.assertLess(checkout, verify)
        for exact in (
            '= "desktop-post-upgrade-undo"',
            '= "alloto-ai/alloto-desktop/.github/workflows/desktop-post-upgrade-undo.yml@refs/heads/main"',
            '= "alloto-ai/alloto-desktop"',
            '= "workflow_dispatch"',
            '= "refs/heads/main"',
            '= "github-hosted"',
            '= "macOS"',
            "expected_runner_arch=X64",
            "expected_machine=x86_64",
            "expected_runner_arch=ARM64",
            "expected_machine=arm64",
            "actual_machine=$(uname -m)",
            "/usr/sbin/sysctl -in hw.optional.arm64",
            f"PINNED_OLD_SHA: {APPROVED_OLD}",
            "old and new reviewed commitments must be distinct",
        ):
            self.assertIn(exact, self.text)
        self.assertIn("reviewed_old_sha:", self.text)
        self.assertIn("reviewed_new_sha:", self.text)
        self.assertEqual(self.text.count("required: true"), 3)
        self.assertIn('ref: ${{ github.sha }}', self.text)
        self.assertIn("fetch-depth: 0", self.text)
        self.assertIn("git merge-base --is-ancestor", self.text)

    def test_trial_runs_the_reviewed_snapshot_version_pair_and_package_switch(self) -> None:
        self.assertIn(
            "python3 -B scripts/tests/post_upgrade_undo_trial.py",
            self.text,
        )
        self.assertIn('--runner "${{ inputs.runner }}"', self.text)
        self.assertIn("--old-version 0.1.0", self.text)
        self.assertIn("--new-version 0.1.1", self.text)
        self.assertIn("cargo install cargo-packager --version =0.11.8 --locked", self.text)
        self.assertIn("test_post_upgrade_undo_trial.py", self.text)
        self.assertNotIn('"status"', self.text.split("python3 -B scripts/tests/post_upgrade_undo_trial.py", 1)[1])


class RunnerSelectionTests(unittest.TestCase):
    BASE_ENV = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
    }

    def test_intel_and_arm64_resolve_their_native_arch_and_dmg_suffix(self) -> None:
        self.assertEqual(
            trial.RUNNER_TARGETS,
            {
                "macos-15-intel": ("X64", "x86_64", "x64"),
                "macos-15": ("ARM64", "arm64", "aarch64"),
            },
        )
        for runner, (runner_arch, machine, dmg_arch) in trial.RUNNER_TARGETS.items():
            with (
                self.subTest(runner=runner),
                mock.patch.dict(
                    os.environ,
                    {**self.BASE_ENV, "RUNNER_ARCH": runner_arch},
                    clear=False,
                ),
                mock.patch.object(trial.sys, "platform", "darwin"),
                mock.patch.object(trial.platform, "machine", return_value=machine),
            ):
                self.assertEqual(trial.require_hosted(runner), (machine, dmg_arch))

    def test_inert_without_the_exact_native_host_markers(self) -> None:
        cases = (
            ({"RUNNER_ENVIRONMENT": "self-hosted"}, "macos-15-intel", "x86_64"),
            ({"RUNNER_ARCH": "ARM64"}, "macos-15-intel", "x86_64"),
            ({"RUNNER_ARCH": "X64"}, "macos-15", "arm64"),
            ({"RUNNER_ARCH": "X64"}, "macos-15-intel", "arm64"),
            ({"RUNNER_OS": "Linux"}, "macos-15-intel", "x86_64"),
        )
        for overrides, runner, machine in cases:
            env = {**self.BASE_ENV, **overrides}
            with (
                self.subTest(overrides=overrides, runner=runner),
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(trial.sys, "platform", "darwin"),
                mock.patch.object(trial.platform, "machine", return_value=machine),
                self.assertRaises(trial.TrialError),
            ):
                trial.require_hosted(runner)
        with (
            mock.patch.dict(
                os.environ, {**self.BASE_ENV, "RUNNER_ARCH": "X64"}, clear=False
            ),
            self.assertRaises(trial.TrialError),
        ):
            trial.require_hosted("macos-26-intel")


class PairTests(unittest.TestCase):
    def test_accepts_only_the_pinned_old_and_current_distinct_new(self) -> None:
        with mock.patch.dict(os.environ, {"GITHUB_SHA": VALID_NEW}, clear=False):
            trial.check_pair(APPROVED_OLD, VALID_NEW)
            for old, new in (
                (APPROVED_OLD.upper(), VALID_NEW),
                (APPROVED_OLD[:-1], VALID_NEW),
                (RETIRED_OLD, VALID_NEW),
                ("b" * 64, VALID_NEW),
                (APPROVED_OLD, APPROVED_OLD),
            ):
                with self.subTest(old=old, new=new), self.assertRaises(trial.TrialError):
                    trial.check_pair(old, new)
            with self.assertRaises(trial.TrialError):
                trial.check_pair(APPROVED_OLD, "c" * 64)


class LayoutTests(unittest.TestCase):
    def test_creates_the_shared_private_smoke_root_and_xdg_layout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = trial.prepare_layout(Path(temporary))
            self.assertRegex(root.name, r"^alloto-installed-smoke-[A-Za-z0-9]{6}$")
            self.assertEqual(root.parent, Path(temporary).resolve())
            for relative in (
                "",
                "home",
                "tmp",
                "app-state",
                "app-state/config",
                "app-state/cache",
                "app-state/data",
                "app-state/state",
            ):
                path = root / relative if relative else root
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            env = trial.fixture_env(root)
            self.assertEqual(env["RUNNER_TEMP"], str(root.parent))
            self.assertEqual(env["HOME"], str(root / "home"))
            self.assertEqual(env["TMPDIR"], str(root / "tmp") + "/")
            self.assertEqual(env["XDG_CONFIG_HOME"], str(root / "app-state" / "config"))
            for name in trial.FORBIDDEN_ENV:
                self.assertNotIn(name, env)


class GateAndDmgTests(unittest.TestCase):
    def test_both_write_gates_must_be_true(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            for relative in trial.GATE_FILES:
                write_private(
                    source / relative,
                    "const SETUP_WRITES_AVAILABLE: bool = true;\n",
                )
            trial.assert_write_gates(source)
            write_private(
                source / trial.GATE_FILES[0],
                "const SETUP_WRITES_AVAILABLE: bool = false;\n",
                0o600,
            )
            with self.assertRaises(trial.TrialError):
                trial.assert_write_gates(source)

    def test_test_endpoint_dmg_is_found_and_archives_or_signatures_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            out = source / "target" / "packager" / "macos-one" / "out"
            (out / "Alloto.app").mkdir(parents=True)
            dmg = out / "Alloto_0.1.1_aarch64-test-endpoint.dmg"
            write_private(dmg, b"dmg")
            self.assertEqual(
                trial.find_test_endpoint_dmg(source, "0.1.1", "aarch64"),
                dmg,
            )
            intel = out / "Alloto_0.1.1_x64-test-endpoint.dmg"
            write_private(intel, b"intel dmg")
            self.assertEqual(
                trial.find_test_endpoint_dmg(source, "0.1.1", "x64"),
                intel,
            )
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1", "arm64")
            (source / "target" / "packager" / "macos-two").mkdir()
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1", "aarch64")
            (source / "target" / "packager" / "macos-two").rmdir()
            write_private(out / "Alloto_0.1.1_aarch64.app.tar.gz", b"archive")
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1", "aarch64")
            (out / "Alloto_0.1.1_aarch64.app.tar.gz").unlink()
            write_private(out / "Alloto.app.sig", b"signature")
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1", "aarch64")

    def test_pinned_cli_arch_gate_preflights_the_selected_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            gate = source / trial.DESKTOP_ORDINARY_GATE
            gate.parent.mkdir(parents=True)
            # The retired e1c2f25 snapshot accepts only ARM64. A tuple literal
            # such as ("RUNNER_ARCH", "X64") is a negative test value, not a gate.
            write_private(
                gate,
                'let closed = [("RUNNER_ARCH", "X64")];\n'
                'value("RUNNER_ARCH").as_deref() == Some("ARM64")\n',
            )
            self.assertEqual(trial.accepted_cli_arches(gate.read_text()), {"ARM64"})
            trial.assert_cli_arch_gate(source, "old", RETIRED_OLD, "arm64")
            with self.assertRaisesRegex(trial.TrialError, "not RUNNER_ARCH=X64"):
                trial.assert_cli_arch_gate(source, "old", RETIRED_OLD, "x86_64")
            # The #108 baseline has an ARM64-or-X64 setup-CLI gate.
            write_private(
                gate,
                'matches!(value("RUNNER_ARCH").as_deref(), Some("ARM64" | "X64"))\n',
            )
            self.assertEqual(
                trial.accepted_cli_arches(gate.read_text()), {"ARM64", "X64"}
            )
            for side, sha in (("old", APPROVED_OLD), ("new", VALID_NEW)):
                for runner_arch, machine, _ in trial.RUNNER_TARGETS.values():
                    with self.subTest(side=side, runner_arch=runner_arch):
                        trial.assert_cli_arch_gate(source, side, sha, machine)
            gate.unlink()
            with self.assertRaises(trial.TrialError):
                trial.assert_cli_arch_gate(source, "old", APPROVED_OLD, "arm64")

    def test_native_macho_requires_exactly_one_selected_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "alloto-desktop"
            write_private(executable, b"not really a Mach-O")
            cases = (
                ("x86_64\n", "x86_64", 0),
                ("arm64\n", "arm64", 0),
                ("x86_64\n", "arm64", 0),
                ("arm64\n", "x86_64", 0),
                ("x86_64 arm64\n", "x86_64", 0),
                ("x86_64\n", "x86_64", 1),
            )
            for output, expected, returncode in cases:
                result = SimpleNamespace(
                    returncode=returncode,
                    stdout=output,
                    stderr="" if returncode == 0 else "lipo failed",
                )
                expected_ok = returncode == 0 and output.split() == [expected]
                with (
                    self.subTest(output=output, expected=expected, returncode=returncode),
                    mock.patch.object(trial.subprocess, "run", return_value=result),
                ):
                    if expected_ok:
                        self.assertEqual(
                            trial.require_native_macho(executable, expected, "test"),
                            output.split(),
                        )
                    else:
                        with self.assertRaises(trial.TrialError):
                            trial.require_native_macho(executable, expected, "test")


class BundleVersionTests(unittest.TestCase):
    def _app_with_versions(self, root: Path, short, build) -> Path:
        info: dict[str, object] = {}
        if short is not None:
            info["CFBundleShortVersionString"] = short
        if build is not None:
            info["CFBundleVersion"] = build
        write_private(root / "Alloto.app" / "Contents" / "Info.plist", plistlib.dumps(info))
        return root / "Alloto.app"

    def test_marketing_version_is_read_separately_from_the_packager_build_number(self) -> None:
        # cargo-packager writes CFBundleShortVersionString="0.1.0" and a UTC
        # timestamp CFBundleVersion such as "20261222.114252" in the same bundle.
        with tempfile.TemporaryDirectory() as temporary:
            app = self._app_with_versions(Path(temporary), "0.1.0", "20261222.114252")
            self.assertEqual(trial.read_bundle_version(app), "0.1.0")

    def test_bundle_requires_a_marketing_string_and_a_packager_build_number(self) -> None:
        cases = (
            ("0.1.1", None),
            (None, "20261222.114252"),
            ("0.1.1", ""),
            ("0.1.1", "0.1.1"),
            ("0.1.1", 20261222),
            (0.1, "20261222.114252"),
        )
        for short, build in cases:
            with (
                self.subTest(short=short, build=build),
                tempfile.TemporaryDirectory() as temporary,
            ):
                app = self._app_with_versions(Path(temporary), short, build)
                with self.assertRaises(trial.TrialError):
                    trial.read_bundle_version(app)

    def test_missing_info_plist_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(trial.TrialError):
                trial.read_bundle_version(Path(temporary) / "Alloto.app")


class BackupPathTests(unittest.TestCase):
    def test_private_backup_paths_must_be_contained_and_owner_private(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            target = "codex@native"
            mutation = "a" * 32
            target_root = state / "backups" / trial.sha256_bytes(target.encode())
            baseline_dir = target_root / mutation / "files"
            rollback_dir = target_root / mutation / "rollback"
            for directory in (
                state,
                state / "backups",
                target_root,
                target_root / mutation,
                baseline_dir,
                rollback_dir,
            ):
                directory.mkdir(parents=True, exist_ok=True)
                os.chmod(directory, 0o700)
            baseline = baseline_dir / "0.baseline"
            write_private(baseline, b"baseline")
            official = rollback_dir / "official-0"
            write_private(official, b"auth")
            self.assertEqual(
                trial.read_private_backup(
                    state.parent, state, str(baseline), target_key=target, role="baseline"
                ),
                b"baseline",
            )
            self.assertEqual(
                trial.read_private_backup(
                    state.parent, state, str(official), target_key=target, role="official"
                ),
                b"auth",
            )
            loose = baseline_dir / "1.baseline"
            write_private(loose, b"loose", 0o644)
            link = baseline_dir / "2.baseline"
            os.symlink(baseline, link)
            for raw, role, target_key in (
                (baseline.name, "baseline", target),
                (str(state / "outside.baseline"), "baseline", target),
                (str(baseline_dir / ".." / "0.baseline"), "baseline", target),
                (str(baseline), "baseline", "claude-code@native"),
                (str(baseline_dir / "9.baseline"), "baseline", target),
                (str(loose), "baseline", target),
                (str(link), "baseline", target),
                (str(baseline), "official", target),
            ):
                with self.subTest(raw=raw, role=role), self.assertRaises(trial.TrialError):
                    trial.read_private_backup(
                        state.parent, state, raw, target_key=target_key, role=role
                    )


class DigestTests(unittest.TestCase):
    def test_required_digest_rehashes_a_regular_owned_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "artifact"
            write_private(path, b"artifact")
            digest = trial.sha256_bytes(b"artifact")
            self.assertEqual(trial.require_digest(path, digest, "artifact"), digest)
            for candidate, expected in (
                (path, "0" * 64),
                (Path(temporary) / "missing", digest),
            ):
                with self.subTest(path=candidate), self.assertRaises(trial.TrialError):
                    trial.require_digest(candidate, expected, "artifact")

    def test_run_cli_refuses_before_launch_when_the_digest_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / "Alloto.app"
            executable = app / "Contents" / "MacOS" / "alloto-desktop"
            write_private(executable, b"not launched")
            with mock.patch.object(trial.subprocess, "run") as run:
                with self.assertRaises(trial.TrialError):
                    trial.run_cli(
                        "test",
                        app,
                        ["configure"],
                        {},
                        root,
                        expected_digest="0" * 64,
                    )
                run.assert_not_called()


def writer_fixture(state: Path):
    for relative in ("targets", "backups", "history", "locks"):
        (state / relative).mkdir(parents=True, exist_ok=True)
        os.chmod(state / relative, 0o700)
    os.chmod(state, 0o700)
    claude_bytes = b'{"env": {"KEEP": "yes"}, "other": 1}\n'
    codex_bytes = b'approval_policy = "never"\n'
    auth_bytes = b"\x00synthetic-official-auth\xff"
    records = []
    for client, body in (("claude-code", claude_bytes), ("codex", codex_bytes)):
        mutation = ("1" if client == "claude-code" else "2") * 32
        target = f"{client}@native"
        target_root = state / "backups" / trial.sha256_bytes(target.encode())
        baseline_dir = target_root / mutation / "files"
        baseline_dir.mkdir(parents=True)
        for directory in (target_root, target_root / mutation, baseline_dir):
            os.chmod(directory, 0o700)
        baseline = baseline_dir / "0.baseline"
        write_private(baseline, body)
        files = [
            {
                "path": str(state / "fixture" / client),
                "credential": False,
                "backup": str(baseline),
                "before_hash": trial.sha256_bytes(body),
            }
        ]
        record = {
            "schema_version": 2,
            "client_id": client,
            "scope": "native",
            "target_key": target,
            "mutation_id": mutation,
            "operation": "configure",
            "status": "applied",
            "phase": "applied",
            "files": files,
        }
        if client == "codex":
            auth_path = state / "fixture" / "auth.json"
            files.append(
                {
                    "path": str(auth_path),
                    "credential": True,
                    "backup": None,
                    "before_hash": None,
                }
            )
            rollback_dir = target_root / mutation / "rollback"
            rollback_dir.mkdir()
            os.chmod(rollback_dir, 0o700)
            opaque = rollback_dir / "official-0"
            write_private(opaque, auth_bytes)
            record["opaque"] = [
                {
                    "path": str(auth_path),
                    "backup": str(opaque),
                }
            ]
        records.append(record)
        write_private(
            state / "targets" / f"{mutation}.json",
            json.dumps(record),
        )
    journal = []
    for record in records:
        for phase in ("staged", "written"):
            begin = dict(record, status="pending", phase=phase)
            journal.append(
                json.dumps(
                    {
                        "mutation_id": record["mutation_id"],
                        "target_key": record["target_key"],
                        "phase": "begin",
                        "record": begin,
                    }
                )
            )
        journal.append(
            json.dumps(
                {
                    "mutation_id": record["mutation_id"],
                    "target_key": record["target_key"],
                    "phase": "commit",
                }
            )
        )
    write_private(state / "journal.jsonl", "\n".join(journal) + "\n")
    fixtures = {
        "claude_bytes": claude_bytes,
        "codex_bytes": codex_bytes,
        "auth_bytes": auth_bytes,
    }
    writer = trial.inspect_writer(state.parent, state, fixtures)
    old_journal = (state / "journal.jsonl").read_bytes()
    return records, writer, old_journal, journal, fixtures


def archive_and_append_undo(state: Path, records) -> int:
    for record in records:
        path = state / "targets" / f"{record['mutation_id']}.json"
        path.replace(state / "history" / f"{record['mutation_id']}.json")
    undo_lines = []
    for record in records:
        undo_id = ("3" if record["client_id"] == "claude-code" else "4") * 32
        for phase in ("staged", "written"):
            undo_lines.append(
                json.dumps(
                    {
                        "mutation_id": undo_id,
                        "target_key": record["target_key"],
                        "phase": "begin",
                        "record": {
                            "mutation_id": undo_id,
                            "target_key": record["target_key"],
                            "client_id": record["client_id"],
                            "operation": "undo",
                            "undo_of": record["mutation_id"],
                            "phase": phase,
                        },
                    }
                )
            )
        undo_lines.append(
            json.dumps(
                {
                    "mutation_id": undo_id,
                    "target_key": record["target_key"],
                    "phase": "commit",
                }
            )
        )
    with (state / "journal.jsonl").open("a", encoding="utf-8") as stream:
        stream.write("\n".join(undo_lines) + "\n")
    return len(undo_lines)


class JournalAndReportTests(unittest.TestCase):
    def test_journal_requires_complete_json_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            line = {
                "mutation_id": "a" * 32,
                "target_key": "codex@native",
                "phase": "commit",
            }
            write_private(state / "journal.jsonl", json.dumps(line) + "\n")
            self.assertEqual(len(trial.parse_journal(state, state)), 1)
            write_private(state / "journal.jsonl", json.dumps(line))
            with self.assertRaises(trial.TrialError):
                trial.parse_journal(state, state)

    def test_report_requires_the_exact_successful_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            document = {
                "schema_version": 1,
                "command": "undo",
                "results": [
                    {
                        "client_id": "claude-code",
                        "scope": "native",
                        "state": "not_configured",
                        "can_undo": False,
                    },
                    {
                        "client_id": "codex",
                        "scope": "native",
                        "state": "not_configured",
                        "can_undo": False,
                    },
                ],
            }
            write_private(path, json.dumps(document))
            trial.assert_report(
                path,
                0,
                0,
                "undo",
                {"claude-code": "not_configured", "codex": "not_configured"},
            )
            document["results"][1]["state"] = "configured"
            write_private(path, json.dumps(document))
            with self.assertRaises(trial.TrialError):
                trial.assert_report(
                    path,
                    0,
                    0,
                    "undo",
                    {"claude-code": "not_configured", "codex": "not_configured"},
                )

    def test_writer_and_undo_journal_history_are_validated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            records, writer, old_journal, journal, _ = writer_fixture(state)
            self.assertEqual(set(writer["records"]), {"claude-code", "codex"})
            self.assertEqual(len(writer["auth_backups"]), 1)
            undo_lines = archive_and_append_undo(state, records)
            undo = trial.inspect_undo(state.parent, state, writer, old_journal)
            self.assertEqual(len(undo["archived"]), 2)
            self.assertEqual(undo["undo_begins"], 2)
            self.assertEqual(undo["undo_begin_lines"], 4)
            self.assertEqual(undo["old_journal_lines"], len(journal))
            self.assertEqual(undo["journal_lines"], len(journal) + undo_lines)

    def test_writer_rejects_an_escaped_backup_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            records, _, _, _, fixtures = writer_fixture(state)
            record_path = state / "targets" / f"{records[0]['mutation_id']}.json"
            escaped = json.loads(record_path.read_bytes())
            escaped["files"][0]["backup"] = str(state / "outside.baseline")
            write_private(state / "outside.baseline", fixtures["claude_bytes"])
            write_private(record_path, json.dumps(escaped))
            with self.assertRaises(trial.TrialError):
                trial.inspect_writer(state.parent, state, fixtures)

    def test_writer_and_inventory_reject_unsafe_backup_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            _, _, _, _, fixtures = writer_fixture(state)
            paths = {entry["path"] for entry in trial.state_identity(state.parent, state)}
            self.assertIn("journal.jsonl", paths)
            self.assertEqual(sum(path.endswith("/0.baseline") for path in paths), 2)
            self.assertEqual(sum(path.endswith("/official-0") for path in paths), 1)
            real_lstat = os.lstat
            for name in ("0.baseline", "official-0"):
                for field, value in (
                    ("st_nlink", 2),
                    ("st_uid", os.geteuid() + 1),
                    ("st_mode", stat.S_IFREG | 0o644),
                ):
                    def backup_metadata(path, **kwargs):
                        info = real_lstat(path, **kwargs)
                        if Path(path).name != name:
                            return info
                        fields = {
                            key: getattr(info, key)
                            for key in ("st_nlink", "st_uid", "st_mode", "st_size")
                        }
                        fields[field] = value
                        return SimpleNamespace(**fields)

                    with mock.patch.object(os, "lstat", side_effect=backup_metadata):
                        with self.subTest(name=name, field=field):
                            with self.assertRaises(trial.TrialError):
                                trial.inspect_writer(state.parent, state, fixtures)
                            with self.assertRaises(trial.TrialError):
                                trial.state_identity(state.parent, state)

    def test_writer_and_inventory_reject_nonprivate_state_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / "home"
            home.mkdir(mode=0o700)
            state = home / "state"
            _, _, _, _, fixtures = writer_fixture(state)
            home.chmod(0o755)
            with self.assertRaises(trial.TrialError):
                trial.inspect_writer(root, state, fixtures)
            with self.assertRaises(trial.TrialError):
                trial.state_identity(root, state)
            home.chmod(0o700)
            moved = home.rename(root / "synthetic-home")
            home.symlink_to(moved, target_is_directory=True)
            with self.assertRaises(trial.TrialError):
                trial.inspect_writer(root, state, fixtures)
            with self.assertRaises(trial.TrialError):
                trial.state_identity(root, state)

    def test_undo_requires_complete_archived_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            records, writer, old_journal, _, _ = writer_fixture(state)
            archive_and_append_undo(state, records)
            trial.inspect_undo(state.parent, state, writer, old_journal)
            archive = state / "history" / f"{records[0]['mutation_id']}.json"
            incomplete = json.loads(archive.read_bytes())
            incomplete["note"] = "not part of the captured record"
            write_private(archive, json.dumps(incomplete))
            with self.assertRaises(trial.TrialError):
                trial.inspect_undo(state.parent, state, writer, old_journal)

    def test_undo_requires_byte_identical_archived_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            records, writer, old_journal, _, _ = writer_fixture(state)
            archive_and_append_undo(state, records)
            archive = state / "history" / f"{records[0]['mutation_id']}.json"
            original = archive.read_bytes()
            changes = {
                "whitespace": original + b"\n",
                "type": original.replace(b'"credential": false', b'"credential": 0'),
            }
            for label, changed in changes.items():
                with self.subTest(change=label):
                    self.assertNotEqual(original, changed)
                    self.assertEqual(json.loads(original), json.loads(changed))
                    write_private(archive, changed)
                    with self.assertRaises(trial.TrialError):
                        trial.inspect_undo(state.parent, state, writer, old_journal)

    def test_undo_requires_the_exact_pre_undo_journal_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            records, writer, old_journal, _, _ = writer_fixture(state)
            archive_and_append_undo(state, records)
            trial.inspect_undo(state.parent, state, writer, old_journal)
            journal_path = state / "journal.jsonl"
            current_journal = journal_path.read_bytes()
            byte_changed = current_journal.replace(b", ", b",", 1)
            self.assertNotEqual(byte_changed, current_journal)
            write_private(journal_path, byte_changed)
            with self.assertRaises(trial.TrialError):
                trial.inspect_undo(state.parent, state, writer, old_journal)

    def test_undo_rejects_a_new_begin_for_an_old_configure_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            records, writer, old_journal, journal, _ = writer_fixture(state)
            archive_and_append_undo(state, records)
            trial.inspect_undo(state.parent, state, writer, old_journal)
            # Core begins carry the mutation ID in both the row and its record.
            with (state / "journal.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(journal[0] + "\n")
            with self.assertRaises(trial.TrialError):
                trial.inspect_undo(state.parent, state, writer, old_journal)


class RestoreTests(unittest.TestCase):
    def test_later_edits_survive_and_managed_fields_are_absent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            claude = root / "settings.json"
            codex = root / "config.toml"
            auth = root / "auth.json"
            write_private(
                claude,
                json.dumps({"env": {"KEEP": "yes"}, "other": 1}, indent=2) + "\n",
            )
            write_private(codex, 'approval_policy = "never"\n')
            write_private(auth, trial.ORIGINAL_AUTH)
            fixtures = {"claude": claude, "codex": codex, "auth": auth}
            trial.add_later_edits(fixtures)
            trial.validate_claude(claude, "synthetic-key")
            trial.validate_codex(codex, "synthetic-key")
            self.assertEqual(auth.read_bytes(), trial.ORIGINAL_AUTH)
            self.assertEqual(stat.S_IMODE(auth.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
