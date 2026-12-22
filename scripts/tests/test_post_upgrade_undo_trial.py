#!/usr/bin/env python3
"""Inert contract and unit tests for the hosted post-upgrade undo trial.

Nothing is built, mounted, launched, or written outside a temporary directory.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-post-upgrade-undo.yml"
TRIAL = HERE / "post_upgrade_undo_trial.py"

sys.path.insert(0, str(HERE))
import post_upgrade_undo_trial as trial  # noqa: E402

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
        self.assertIn("runs-on: macos-15", self.text)
        self.assertIn("permissions:\n  contents: read", self.text)
        for forbidden in (
            "secrets.",
            "environment:",
            "actions/upload-artifact",
            "runs-on: self-hosted",
            "codesign",
            "notarytool",
            "gh release",
            "aws s3",
        ):
            self.assertNotIn(forbidden, self.text.lower())
        self.assertNotRegex(self.text, r"(?i)runs-on:\s*\S*tart")

    def test_guard_requires_both_distinct_main_reviewed_shas(self) -> None:
        steps = self.text.split("    steps:\n", 1)[1]
        first = re.search(r"(?m)^\s*- name: (.+)$", steps)
        self.assertIsNotNone(first)
        self.assertEqual(
            first.group(1),
            "Guard exact workflow, repository, main dispatch, and both reviewed SHAs",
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
            "e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0",
            "old and new reviewed commitments must be distinct",
        ):
            self.assertIn(exact, self.text)
        self.assertIn("reviewed_old_sha:", self.text)
        self.assertIn("reviewed_new_sha:", self.text)
        self.assertEqual(self.text.count("required: true"), 2)
        self.assertIn('ref: ${{ github.sha }}', self.text)
        self.assertIn("fetch-depth: 0", self.text)
        self.assertIn("git merge-base --is-ancestor", self.text)

    def test_trial_runs_the_reviewed_snapshot_version_pair_and_package_switch(self) -> None:
        self.assertIn(
            "python3 -B scripts/tests/post_upgrade_undo_trial.py",
            self.text,
        )
        self.assertIn("--old-version 0.1.0", self.text)
        self.assertIn("--new-version 0.1.1", self.text)
        self.assertIn("cargo install cargo-packager --version =0.11.8 --locked", self.text)
        self.assertIn("test_post_upgrade_undo_trial.py", self.text)
        self.assertNotIn('"status"', self.text.split("python3 -B scripts/tests/post_upgrade_undo_trial.py", 1)[1])


class PairTests(unittest.TestCase):
    def test_accepts_only_the_pinned_old_and_current_distinct_new(self) -> None:
        with mock.patch.dict(os.environ, {"GITHUB_SHA": VALID_NEW}, clear=False):
            trial.check_pair(trial.PINNED_OLD_SHA, VALID_NEW)
            for old, new in (
                (trial.PINNED_OLD_SHA.upper(), VALID_NEW),
                (trial.PINNED_OLD_SHA[:-1], VALID_NEW),
                ("b" * 64, VALID_NEW),
                (trial.PINNED_OLD_SHA, trial.PINNED_OLD_SHA),
            ):
                with self.subTest(old=old, new=new), self.assertRaises(trial.TrialError):
                    trial.check_pair(old, new)
            with self.assertRaises(trial.TrialError):
                trial.check_pair(trial.PINNED_OLD_SHA, "c" * 64)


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
                trial.find_test_endpoint_dmg(source, "0.1.1"),
                dmg,
            )
            (source / "target" / "packager" / "macos-two").mkdir()
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1")
            (source / "target" / "packager" / "macos-two").rmdir()
            write_private(out / "Alloto_0.1.1_aarch64.app.tar.gz", b"archive")
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1")
            (out / "Alloto_0.1.1_aarch64.app.tar.gz").unlink()
            write_private(out / "Alloto.app.sig", b"signature")
            with self.assertRaises(trial.TrialError):
                trial.find_test_endpoint_dmg(source, "0.1.1")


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
            self.assertEqual(len(trial.parse_journal(state)), 1)
            write_private(state / "journal.jsonl", json.dumps(line))
            with self.assertRaises(trial.TrialError):
                trial.parse_journal(state)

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
                baseline = state / "backups" / "d" / mutation / "files" / "0.baseline"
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
                    opaque = state / "backups" / "d" / mutation / "rollback" / "official-0"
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
            writer = trial.inspect_writer(state, fixtures)
            self.assertEqual(set(writer["records"]), {"claude-code", "codex"})
            self.assertEqual(len(writer["auth_backups"]), 1)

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
            undo = trial.inspect_undo(state, writer)
            self.assertEqual(len(undo["archived"]), 2)
            self.assertEqual(undo["undo_begins"], 2)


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

    def test_snapshot_tree_changes_for_content_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "tree"
            path.mkdir()
            write_private(path / "file", b"one")
            first = trial.snapshot_tree(path, "tree")
            write_private(path / "link", b"two")
            second = trial.snapshot_tree(path, "tree")
            self.assertNotEqual(first, second)
            (path / "link").unlink()
            os.symlink("file", path / "link")
            third = trial.snapshot_tree(path, "tree")
            self.assertNotEqual(second, third)


if __name__ == "__main__":
    unittest.main()
