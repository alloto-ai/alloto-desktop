"""Synthetic tests for the Round 4 A2 fixed GPUI Git source intake.

These tests never touch the real public GPUI origin, fetch a real repository,
build, run Cargo, use sandbox-exec, create accounts, or execute candidate code.
They check the reviewed #42 pins, the fixed origin/pin plan, the bounded Git
plumbing against deterministic local ``file://`` fixture repositories with
the real ``/usr/bin/git`` binary, the manifest identity parser, the launch
refusal, bounded failure reports and the workflow contract with temporary
synthetic paths only.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

INVENTORY_MODULE_SHA256 = (
    "99989af0d35ad862986a2c65dfa66308ea9258125f599c18cde5ec25bfc6dc7f"
)
HISTORICAL_GIT_SET_SHA256 = (
    "663940a8e63662d5f97dad681c2aa3e0b8771fa56bb99c8835ddc5194246fa75"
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
intake = load_module("d1_git_source_intake", HERE / "d1_git_source_intake.py")


_successor_module = None


def historical_ledger() -> dict:
    global _successor_module
    if _successor_module is None:
        _successor_module = load_module(
            "d1_successor_for_git_tests",
            HERE / "d1_workspace_successor_inputs.py",
        )
    return _successor_module.verified_historical_ledger()

GUARD_ENVIRON = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW_REF": (
        "alloto-ai/alloto-desktop/.github/workflows/"
        "d1-git-source-intake.yml@refs/heads/main"
    ),
    "GITHUB_WORKFLOW": "d1-git-source-intake",
    "GITHUB_SHA": "a" * 64,
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "macOS",
    "RUNNER_ARCH": "ARM64",
}

GIT_BIN = "/usr/bin/git"
FIXTURE_GIT_AUTHOR_NAME = "Alloto Preflight"
FIXTURE_GIT_AUTHOR_EMAIL = (
    "preflight@alloto.invalid"
)
FIXTURE_GIT_DATE = "2000-01-01T00:00:00Z"
FIXTURE_GIT_MESSAGE = "fixture v1"
FIXTURE_COMMIT = "ee2605fc5292204f2046febf0d86a9faba02a7fb"
FIXTURE_TREE = "02231726d2703b5fd52400c204f832d309f4001c"

FIXTURE_FILES = {
    "Cargo.toml": (
        "[workspace]\n"
        'resolver = "2"\n'
        'members = ["crates/gpui", "crates/gpui-macros", "crates/gpui_extra"]\n'
        "\n"
        "[workspace.package]\n"
        'version = "0.3.0"\n'
        'edition = "2021"\n'
    ),
    "crates/gpui/Cargo.toml": (
        "[package]\n"
        'name = "gpui"\n'
        'version = "0.3.0"\n'
        'edition = "2021" # trailing comment\n'
        'description = """\n'
        "A synthetic [not-a-table]\n"
        "# not a comment inside a multi-line string\n"
        'version = "9.9.9"\n'
        '"""\n'
        "keywords = [\n"
        '  "ui",\n'
        '  "gpui",\n'
        "]\n"
        "\n"
        "[dependencies]\n"
        'gpui-macros = { path = "../gpui-macros" }\n'
    ),
    "crates/gpui/src/lib.rs": (
        "pub fn gpui_marker() -> &'static str {\n"
        '    "gpui"\n'
        "}\n"
    ),
    "crates/gpui-macros/Cargo.toml": (
        "[package]\n"
        'name = "gpui-macros"\n'
        "version = { workspace = true }\n"
        "edition.workspace = true\n"
    ),
    "crates/gpui-macros/src/lib.rs": (
        "pub fn macros_marker() -> &'static str {\n"
        '    "gpui-macros"\n'
        "}\n"
    ),
    "crates/gpui_extra/Cargo.toml": (
        "[package]\n"
        'name = "gpui_extra"\n'
        "version.workspace = true\n"
        "edition.workspace = true\n"
    ),
    "crates/gpui_extra/src/lib.rs": (
        "pub fn extra_marker() -> &'static str {\n"
        '    "gpui_extra"\n'
        "}\n"
    ),
}

EXPECTED_GIT_NAMES = [
    "gpui",
    "gpui-macros",
    "gpui_derive_refineable",
    "gpui_http_client",
    "gpui_platform",
    "gpui_platform_apple",
    "gpui_platform_ios",
    "gpui_platform_linux",
    "gpui_platform_macos",
    "gpui_platform_web",
    "gpui_platform_windows",
    "gpui_refineable",
    "gpui_renderer_d3d11",
    "gpui_renderer_wgpu",
    "gpui_scheduler",
    "gpui_shared_string",
    "gpui_sum_tree",
    "gpui_util",
]


def fixture_git_env(base: Path) -> dict:
    for name in ("home", "tmp", "template"):
        (base / name).mkdir(mode=0o700, exist_ok=True)
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(base / "home"),
        "TMPDIR": str(base / "tmp"),
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "0",
        "GIT_CEILING_DIRECTORIES": str(base),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_AUTHOR_NAME": FIXTURE_GIT_AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": FIXTURE_GIT_AUTHOR_EMAIL,
        "GIT_COMMITTER_NAME": FIXTURE_GIT_AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": FIXTURE_GIT_AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": FIXTURE_GIT_DATE,
        "GIT_COMMITTER_DATE": FIXTURE_GIT_DATE,
    }


def run_fixture_git(argv, *, cwd: Path, env: dict):
    result = subprocess.run(
        [GIT_BIN, *argv],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"fixture git failed: {argv}: {result.stderr!r}")
    return result


def build_fixture_repo(
    base: Path,
    files: dict | None = None,
    *,
    name: str = "origin",
    symlinks: dict | None = None,
    gitlinks: dict | None = None,
) -> dict:
    repo = base / name
    repo.mkdir()
    for relative, content in (FIXTURE_FILES if files is None else files).items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    for relative, target in (symlinks or {}).items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)
    env = fixture_git_env(base)
    template = base / "template"
    run_fixture_git(
        [
            "init",
            "-q",
            "-b",
            "main",
            "--object-format=sha1",
            f"--template={template}",
            str(repo),
        ],
        cwd=base,
        env=env,
    )
    run_fixture_git(["add", "-A"], cwd=repo, env=env)
    for relative, oid in (gitlinks or {}).items():
        run_fixture_git(
            ["update-index", "--add", "--cacheinfo", f"160000,{oid},{relative}"],
            cwd=repo,
            env=env,
        )
    run_fixture_git(["commit", "-q", "-m", FIXTURE_GIT_MESSAGE], cwd=repo, env=env)
    commit = run_fixture_git(["rev-parse", "HEAD"], cwd=repo, env=env).stdout.strip()
    tree = run_fixture_git(
        ["rev-parse", "HEAD^{tree}"], cwd=repo, env=env
    ).stdout.strip()
    return {
        "path": repo,
        "url": f"file://{repo}",
        "commit": commit,
        "tree": tree,
        "env": env,
    }


def fixture_packages(fixture: dict, names: list[str] | None = None) -> list[dict]:
    if names is None:
        names = ["gpui", "gpui-macros", "gpui_extra"]
    return [
        {"name": name, "version": "0.3.0", "commit": fixture["commit"]}
        for name in sorted(names)
    ]


def prepare_scratch(base: Path, name: str) -> Path:
    scratch = base / name
    scratch.mkdir(mode=0o700)
    intake.create_scratch_layout(scratch)
    return scratch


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
        self.assertEqual(intake.inventory.REVIEWED_COUNTS, intake.REVIEWED_COUNTS)
        self.assertEqual(intake.inventory.GIT_ORIGIN_URL, intake.GIT_SOURCE_URL)
        self.assertEqual(intake.inventory.GIT_ORIGIN_REV, intake.GIT_SOURCE_REV)

    def test_git_source_origin_and_pin_are_the_reviewed_values(self):
        self.assertEqual(
            intake.GIT_SOURCE_URL, "https://github.com/zed-industries/gpui"
        )
        self.assertEqual(
            intake.GIT_SOURCE_REV,
            "531fd5df2f7fb9c6f8406f885c5254dfa5755ba9",
        )
        self.assertEqual(
            intake.GIT_COMMIT_SOURCE,
            "git+https://github.com/zed-industries/gpui"
            "?rev=531fd5df2f7fb9c6f8406f885c5254dfa5755ba9"
            "#531fd5df2f7fb9c6f8406f885c5254dfa5755ba9",
        )
        self.assertEqual(
            intake.APPROVED_GIT_SOURCE_URLS, frozenset((intake.GIT_SOURCE_URL,))
        )

    def test_baseline_is_the_pinned_ledger(self):
        ledger = historical_ledger()
        self.assertEqual(ledger["lock_sha256"], intake.REVIEWED_LOCK_SHA256)
        self.assertEqual(ledger["ledger_sha256"], intake.REVIEWED_LEDGER_SHA256)
        self.assertEqual(
            ledger["counts"],
            {"packages": 659, "registry": 638, "git": 18, "workspace": 3},
        )
        self.assertEqual(
            ledger["origins"]["git"],
            [{"url": intake.GIT_SOURCE_URL, "rev": intake.GIT_SOURCE_REV}],
        )
        git_entries = [
            entry for entry in ledger["packages"] if entry["kind"] == "git"
        ]
        self.assertEqual(len(git_entries), 18)
        for entry in git_entries:
            self.assertEqual(entry["source"], intake.GIT_COMMIT_SOURCE)
            self.assertEqual(entry["commit"], intake.GIT_SOURCE_REV)
            self.assertEqual(entry["version"], "0.3.0")
            self.assertIsNone(entry["checksum"])

    def test_default_baseline_still_rejects_the_successor_lock(self):
        with self.assertRaises(intake.inventory.LedgerRejected):
            intake.verify_reviewed_baseline()

    def test_historical_seam_plans_only_from_the_reconstructed_42_ledger(self):
        ledger = historical_ledger()
        self.assertEqual(ledger["lock_sha256"], intake.REVIEWED_LOCK_SHA256)
        self.assertEqual(ledger["ledger_sha256"], intake.REVIEWED_LEDGER_SHA256)
        packages = intake.plan_git_packages_from_historical_ledger(ledger)
        self.assertEqual(len(packages), 18)
        self.assertEqual(intake.git_packages_digest(packages), HISTORICAL_GIT_SET_SHA256)
        changed = copy.deepcopy(ledger)
        changed["origins"]["git"] = [{"url": intake.GIT_SOURCE_URL, "rev": "0" * 40}]
        with self.assertRaises(intake.PreflightError):
            intake.plan_git_packages_from_historical_ledger(changed)

    def test_plan_is_derived_from_the_ledger(self):
        packages = intake.plan_git_packages(historical_ledger())
        self.assertEqual(len(packages), 18)
        self.assertEqual([p["name"] for p in packages], EXPECTED_GIT_NAMES)
        self.assertTrue(
            all(
                p["version"] == "0.3.0" and p["commit"] == intake.GIT_SOURCE_REV
                for p in packages
            )
        )
        self.assertEqual(
            packages, sorted(packages, key=lambda p: (p["name"], p["version"]))
        )
        digest = intake.git_packages_digest(packages)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(
            digest, "663940a8e63662d5f97dad681c2aa3e0b8771fa56bb99c8835ddc5194246fa75"
        )

    def test_ordinary_tests_verify_42_bytes_before_exec(self):
        text = (HERE / "test_d1_git_source_intake.py").read_text(encoding="utf-8")
        self.assertLess(
            text.index('verify_pinned_file(HERE / "d1_dependency_inputs.py"'),
            text.index('intake = load_module("d1_git_source_intake"'),
        )
        script = (HERE / "d1_git_source_intake.py").read_text(encoding="utf-8")
        self.assertLess(
            script.index("def load_verified_module("),
            script.index("inventory = load_verified_module("),
        )
        self.assertLess(
            script.index("inventory = load_verified_module("),
            script.index("def verify_baseline_pins("),
        )


class PlanAndPinTests(unittest.TestCase):
    def setUp(self):
        self.ledger = copy.deepcopy(historical_ledger())

    def git_entries(self, ledger: dict) -> list[dict]:
        return sorted(
            (entry for entry in ledger["packages"] if entry["kind"] == "git"),
            key=lambda entry: (entry["name"], entry["version"]),
        )

    def test_origin_validation_rejects_unapproved_urls(self):
        self.assertEqual(
            intake.require_approved_git_source_url(intake.GIT_SOURCE_URL),
            intake.GIT_SOURCE_URL,
        )
        for url in (
            "http://github.com/zed-industries/gpui",
            "https://GitHub.com/zed-industries/gpui",
            "https://user@github.com/zed-industries/gpui",
            "https://github.com:443/zed-industries/gpui",
            "https://github.com/zed-industries/gpui?rev="
            + intake.GIT_SOURCE_REV,
            "https://github.com/zed-industries/gpui#" + intake.GIT_SOURCE_REV,
            "https://github.com/zed-industries/gpui/",
            "https://github.com/zed-industries/gpui.git",
            "https://github.com/zed-industries/gpui%2f",
            "https://github.com/zed-industries/zed",
            "https://github.com/other/gpui",
            "git://github.com/zed-industries/gpui",
            "ext::sh -c true",
            "file:///tmp/gpui",
            "https://github.com\\@evil.example/zed-industries/gpui",
            " " + intake.GIT_SOURCE_URL,
        ):
            with self.subTest(url=url):
                with self.assertRaises(intake.PreflightError):
                    intake.require_approved_git_source_url(url)

    def test_pin_validation_rejects_other_revisions(self):
        self.assertEqual(
            intake.require_approved_git_pin(intake.GIT_SOURCE_REV),
            intake.GIT_SOURCE_REV,
        )
        for rev in (
            intake.GIT_SOURCE_REV.upper(),
            intake.GIT_SOURCE_REV[:39],
            intake.GIT_SOURCE_REV[:7],
            intake.GIT_SOURCE_REV + "0",
            "g" * 40,
            "0" * 40,
            "",
            None,
        ):
            with self.subTest(rev=rev):
                with self.assertRaises(intake.PreflightError):
                    intake.require_approved_git_pin(rev)

    def test_plan_rejects_changed_source_commit_checksum_or_identity(self):
        mutations = (
            (
                "source",
                "git+https://github.com/other/gpui?rev="
                + intake.GIT_SOURCE_REV
                + "#"
                + intake.GIT_SOURCE_REV,
            ),
            ("commit", "0" * 40),
            ("checksum", "a" * 64),
            ("name", "GPUI"),
            ("name", "gpui/../x"),
            ("name", ""),
            ("version", "0.3"),
            ("version", "0.3.0/x"),
        )
        for field, value in mutations:
            with self.subTest(field=field, value=value):
                ledger = copy.deepcopy(self.ledger)
                self.git_entries(ledger)[0][field] = value
                with self.assertRaises(intake.PreflightError):
                    intake.plan_git_packages(ledger)

    def test_plan_rejects_duplicates_missing_git_entries_and_origins(self):
        duplicate = copy.deepcopy(self.ledger)
        entries = self.git_entries(duplicate)
        entries[1]["name"] = entries[0]["name"]
        entries[1]["version"] = entries[0]["version"]
        with self.assertRaisesRegex(intake.PreflightError, "repeated"):
            intake.plan_git_packages(duplicate)

        missing = copy.deepcopy(self.ledger)
        for entry in missing["packages"]:
            if entry["kind"] == "git":
                entry["kind"] = "workspace"
                break
        with self.assertRaisesRegex(intake.PreflightError, "18"):
            intake.plan_git_packages(missing)

        changed_origin = copy.deepcopy(self.ledger)
        changed_origin["origins"]["git"] = [
            {"url": "https://github.com/other/gpui", "rev": intake.GIT_SOURCE_REV}
        ]
        with self.assertRaisesRegex(intake.PreflightError, "ledger Git origin"):
            intake.plan_git_packages(changed_origin)

        with self.assertRaises(intake.PreflightError):
            intake.git_package_identity(["not", "an", "object"])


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
        self.assertEqual(provenance["workflow"], "d1-git-source-intake")
        self.assertEqual(provenance["approved_runner"], "macos-15")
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


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.ledger = historical_ledger()

    def test_baseline_pins_reject_changed_42_origin_or_revision(self):
        self.assertEqual(
            intake.verify_baseline_pins()["git_origin"],
            {"url": intake.GIT_SOURCE_URL, "rev": intake.GIT_SOURCE_REV},
        )
        for name, value in (
            ("GIT_ORIGIN_URL", "https://github.com/other/gpui"),
            ("GIT_ORIGIN_REV", "0" * 40),
            ("REVIEWED_LOCK_SHA256", "0" * 64),
            ("REVIEWED_LEDGER_SHA256", "0" * 64),
        ):
            with self.subTest(name=name):
                with mock.patch.object(intake.inventory, name, value):
                    with self.assertRaises(intake.PreflightError):
                        intake.verify_baseline_pins()

    def test_baseline_accepts_the_exact_reviewed_ledger(self):
        self.assertIs(intake.validate_baseline_ledger(self.ledger), self.ledger)

    def test_baseline_rejects_changed_lock_ledger_count_origin_or_class(self):
        mutations = []
        for field, value in (
            ("lock_sha256", "0" * 64),
            ("ledger_sha256", "0" * 64),
            ("counts", {"packages": 659, "registry": 639, "git": 18, "workspace": 3}),
        ):
            changed = copy.deepcopy(self.ledger)
            changed[field] = value
            mutations.append((field, changed))
        changed = copy.deepcopy(self.ledger)
        changed["origins"]["git"] = [
            {"url": "https://github.com/other/gpui", "rev": intake.GIT_SOURCE_REV}
        ]
        mutations.append(("origin", changed))
        changed = copy.deepcopy(self.ledger)
        for entry in changed["packages"]:
            if entry["kind"] == "git":
                entry["kind"] = "registry"
                break
        mutations.append(("class", changed))
        changed = copy.deepcopy(self.ledger)
        changed["packages"] = changed["packages"][:-1]
        mutations.append(("count", changed))
        for label, changed in mutations:
            with self.subTest(mutation=label):
                with self.assertRaises(intake.PreflightError):
                    intake.validate_baseline_ledger(changed)


class ManifestParserTests(unittest.TestCase):
    def parse(self, text: str) -> dict:
        return intake.parse_manifest_identity(text)

    def test_literal_identity_comments_and_other_tables(self):
        text = (
            "# leading comment\n"
            "[package]\n"
            'name = "gpui" # trailing comment\n'
            "version = '0.3.0'\n"
            'authors = ["A <a@example.invalid>"]\n'
            "keywords = [\n"
            '  "one",\n'
            '  "# not a comment",\n'
            "]\n"
            'description = """\n'
            "[package]\n"
            'name = "wrong"\n'
            'version = "9.9.9"\n'
            '"""\n'
            "\n"
            "[package.metadata.docs.rs]\n"
            "all-features = true\n"
            'version = "8.8.8"\n'
            "\n"
            "[[example]]\n"
            'name = "demo"\n'
            'version = "7.7.7"\n'
            "\n"
            "[dependencies]\n"
            'serde = { version = "1", features = ["derive"] }\n'
            'version = "6.6.6"\n'
        )
        self.assertEqual(
            self.parse(text),
            {
                "name": "gpui",
                "version": "0.3.0",
                "version_inherited": False,
                "workspace": False,
                "workspace_version": None,
            },
        )

    def test_workspace_and_inherited_versions(self):
        root = self.parse(
            '[workspace]\nresolver = "2"\n[workspace.package]\nversion = "0.3.0"\n'
        )
        self.assertTrue(root["workspace"])
        self.assertEqual(root["workspace_version"], "0.3.0")
        dotted = self.parse('[workspace]\npackage.version = "0.4.0"\n')
        self.assertTrue(dotted["workspace"])
        self.assertEqual(dotted["workspace_version"], "0.4.0")
        dotted_table = self.parse(
            '[package]\nname = "gpui"\nversion = "0.3.0"\n'
        )
        self.assertFalse(dotted_table["workspace"])
        for text in (
            '[package]\nname = "gpui-macros"\nversion.workspace = true\n',
            '[package]\nname = "gpui-macros"\nversion = { workspace = true }\n',
        ):
            with self.subTest(text=text):
                parsed = self.parse(text)
                self.assertEqual(parsed["name"], "gpui-macros")
                self.assertIsNone(parsed["version"])
                self.assertTrue(parsed["version_inherited"])
        false_case = self.parse(
            '[package]\nname = "gpui_extra"\nversion.workspace = false\n'
        )
        self.assertIsNone(false_case["version"])
        self.assertFalse(false_case["version_inherited"])

    def test_parser_accepts_utf8_bom_outside_identity(self):
        # parse_manifest_identity itself is BOM-free; scan_workspace_manifests
        # strips a UTF-8 BOM before calling it.
        text = (
            HERE / "d1_git_source_intake.py"
        ).read_text(encoding="utf-8")
        self.assertIn('if text.startswith("\\ufeff"):', text)

    def test_parser_rejects_malformed_or_ambiguous_identities(self):
        cases = {
            "duplicate name": '[package]\nname = "a"\nname = "b"\n',
            "duplicate version": (
                '[package]\nname = "a"\nversion = "1.0.0"\nversion = "1.0.0"\n'
            ),
            "duplicate version workspace": (
                '[package]\nname = "a"\nversion = "1.0.0"\n'
                "version.workspace = true\n"
            ),
            "unquoted name": '[package]\nname = gpui\nversion = "0.3.0"\n',
            "escaped name": '[package]\nname = "gp\\u0075i"\n',
            "invalid name": '[package]\nname = "gpui/../x"\n',
            "inline version not inheritance": (
                '[package]\nname = "a"\nversion = { workspace = false }\n'
            ),
            "duplicate package table": '[package]\nname = "a"\n[package]\n',
            "duplicate workspace table": "[workspace]\n[workspace]\n",
            "unterminated array": (
                '[package]\nname = "a"\nkeywords = [\n "x",\n'
            ),
            "unbalanced close": '[package]\nname = "a"\nkeywords = ]\n',
            "unterminated string": '[package]\nname = "a\n',
            "row without assignment": "[package]\nname\n",
            "malformed header": '[package\nname = "a"\n',
            "duplicate workspace version": (
                '[workspace]\n[workspace.package]\nversion = "1.0.0"\n'
                'version = "2.0.0"\n'
            ),
            "workspace version dotted duplicate": (
                '[workspace]\npackage.version = "1.0.0"\n'
                '[workspace.package]\nversion = "2.0.0"\n'
            ),
            "version.workspace not bool": (
                '[package]\nname = "a"\nversion.workspace = yes\n'
            ),
            "malformed array table": '[[example]\nname = "x"\n',
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(intake.ManifestRejected):
                    self.parse(text)


class TreeListingTests(unittest.TestCase):
    def record(self, mode: str, kind: str, oid: str, path: str) -> bytes:
        return f"{mode} {kind} {oid}\t{path}\0".encode("utf-8")

    def test_valid_records_and_gitlink_count(self):
        oid = "a" * 40
        raw = (
            self.record("100644", "blob", oid, "Cargo.toml")
            + self.record("100755", "blob", "b" * 40, "crates/tool/Cargo.toml")
            + self.record("120000", "blob", "c" * 40, "link/Cargo.toml")
            + self.record("160000", "commit", "d" * 40, "vendor/sub")
        )
        entries, gitlinks = intake.parse_tree_listing(raw)
        self.assertEqual(len(entries), 4)
        self.assertEqual(gitlinks, 1)
        self.assertEqual(entries["vendor/sub"]["type"], "commit")
        self.assertEqual(entries["vendor/sub"]["mode"], "160000")
        self.assertEqual(entries["Cargo.toml"]["oid"], oid)

    def test_invalid_tree_listings_fail_closed(self):
        oid = "a" * 40
        good = self.record("100644", "blob", oid, "Cargo.toml")
        cases = {
            "empty": b"",
            "not terminated": good[:-1],
            "missing tab": f"100644 blob {oid} Cargo.toml\0".encode("utf-8"),
            "bad mode": self.record("100664", "blob", oid, "Cargo.toml"),
            "unknown type": self.record("100644", "tree", oid, "Cargo.toml"),
            "mode type disagree": self.record("160000", "blob", oid, "x"),
            "mode type disagree blob": self.record("100644", "commit", oid, "x"),
            "short oid": self.record("100644", "blob", "a" * 39, "Cargo.toml"),
            "upper oid": self.record("100644", "blob", "A" * 40, "Cargo.toml"),
            "leading slash": self.record("100644", "blob", oid, "/Cargo.toml"),
            "empty path": self.record("100644", "blob", oid, ""),
            "newline path": self.record("100644", "blob", oid, "Cargo.toml\nx"),
            "duplicate path": good + good,
            "non utf8 path": b"100644 blob " + oid.encode() + b"\t\xff\0",
            "extra field": (
                f"100644 blob {oid} extra\tCargo.toml\0".encode("utf-8")
            ),
        }
        for label, raw in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(intake.PreflightError):
                    intake.parse_tree_listing(raw)


@unittest.skipUnless(
    sys.platform == "darwin" and Path(GIT_BIN).is_file(),
    "requires macOS and the reviewed /usr/bin/git binary",
)
class SyntheticGitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._base = tempfile.TemporaryDirectory()
        cls.base = Path(cls._base.name)
        for name in ("home", "tmp", "template"):
            (cls.base / name).mkdir()
        cls.fixture = build_fixture_repo(cls.base)
        cls.packages = fixture_packages(cls.fixture)
        cls.counter = 0

    @classmethod
    def tearDownClass(cls):
        cls._base.cleanup()

    def new_scratch(self) -> Path:
        type(self).counter += 1
        return prepare_scratch(self.base, f"scratch-{self.counter}")

    def sub_base(self) -> Path:
        return Path(tempfile.mkdtemp(dir=str(self.base)))

    def verify(self, scratch: Path, fixture: dict, packages: list[dict], report=None):
        report = intake.new_report() if report is None else report
        result = intake.verify_fixed_git_source(
            scratch,
            url=fixture["url"],
            rev=fixture["commit"],
            packages=packages,
            approved_urls=frozenset((fixture["url"],)),
            approved_revs=frozenset((fixture["commit"],)),
            allowed_protocol="file",
            report=report,
        )
        return result, report

    def test_deterministic_fixture_matches_pinned_commit_and_tree(self):
        self.assertEqual(self.fixture["commit"], FIXTURE_COMMIT)
        self.assertEqual(self.fixture["tree"], FIXTURE_TREE)

    def test_verify_fixed_git_source_matches_workspace_manifest_identities(self):
        scratch = self.new_scratch()
        report = intake.new_report()
        result, _ = self.verify(scratch, self.fixture, self.packages, report)
        self.assertEqual(result["commit"], FIXTURE_COMMIT)
        self.assertEqual(result["tree"], FIXTURE_TREE)
        self.assertEqual(result["depth"], 1)
        self.assertEqual(result["matched"], 3)
        self.assertEqual(result["count"], 3)
        self.assertIsNone(result["current"])
        self.assertEqual(result["shallow"], FIXTURE_COMMIT)
        self.assertEqual(result["refs"], 0)
        self.assertTrue(result["hooks_isolated"])
        self.assertEqual(result["packs"], 1)
        self.assertGreater(result["fetched_bytes"], 0)
        self.assertLessEqual(result["fetched_bytes"], intake.MAX_FETCHED_BYTES)
        self.assertGreater(result["fetched_objects"], 0)
        self.assertLessEqual(result["fetched_objects"], intake.MAX_FETCHED_OBJECTS)
        self.assertEqual(result["workspace_version"], "0.3.0")
        self.assertTrue(result["root_workspace"])
        self.assertEqual(result["manifests_scanned"], 4)
        self.assertEqual(result["manifests_skipped_count"], 0)
        self.assertEqual(result["manifests_unparsed_count"], 0)
        self.assertEqual(result["gitlinks_ignored"], 0)
        self.assertEqual(len(result["packages"]), 3)
        by_name = {entry["name"]: entry for entry in result["packages"]}
        self.assertEqual(
            by_name["gpui"]["manifest_path"], "crates/gpui/Cargo.toml"
        )
        self.assertEqual(
            by_name["gpui-macros"]["manifest_path"],
            "crates/gpui-macros/Cargo.toml",
        )
        self.assertEqual(
            by_name["gpui_extra"]["manifest_path"],
            "crates/gpui_extra/Cargo.toml",
        )
        for entry in result["packages"]:
            self.assertEqual(entry["version"], "0.3.0")
            self.assertEqual(entry["commit"], FIXTURE_COMMIT)
            self.assertRegex(entry["manifest_blob"], r"^[0-9a-f]{40}$")
            self.assertRegex(entry["manifest_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            result["identity_sha256"],
            intake.workspace_identity_digest(result["packages"]),
        )
        contract = result["identity_sha256"] + json.dumps(
            result["packages"], sort_keys=True
        )
        self.assertNotIn("Traceback", contract)
        repo = scratch / "repo.git"
        self.assertFalse((repo / "hooks").exists())
        self.assertFalse((repo / "FETCH_HEAD").exists())
        self.assertFalse((repo / "packed-refs").exists())
        self.assertEqual(list((scratch / "hooks").iterdir()), [])
        config_text = (repo / "config").read_text(encoding="utf-8").lower()
        self.assertNotIn("remote", config_text)
        self.assertNotIn("url", config_text)
        self.assertNotIn("hook", config_text)
        self.assertEqual(list((repo / "refs" / "heads").iterdir()), [])
        self.assertEqual(list((repo / "refs" / "tags").iterdir()), [])
        self.assertTrue((repo / "shallow").is_file())

    def test_depth_one_fetch_excludes_parent_history(self):
        sub = self.sub_base()
        fixture = build_fixture_repo(sub, name="history")
        repo_path = fixture["path"]
        env = fixture["env"]
        (repo_path / "README.md").write_text("second commit\n", encoding="utf-8")
        run_fixture_git(["add", "README.md"], cwd=repo_path, env=env)
        run_fixture_git(
            ["commit", "-q", "-m", "fixture v2"], cwd=repo_path, env=env
        )
        second = run_fixture_git(
            ["rev-parse", "HEAD"], cwd=repo_path, env=env
        ).stdout.strip()
        self.assertNotEqual(second, fixture["commit"])
        packages = [
            {
                "name": "gpui",
                "version": "0.3.0",
                "commit": second,
            }
        ]
        scratch = self.new_scratch()
        second_fixture = dict(fixture)
        second_fixture["commit"] = second
        result, _ = self.verify(scratch, second_fixture, packages)
        self.assertEqual(result["commit"], second)
        self.assertEqual(result["matched"], 1)
        scratch_env = intake.git_environment(scratch, allowed_protocol="file")
        with self.assertRaisesRegex(intake.PreflightError, "failed"):
            intake.run_git(
                ["cat-file", "-e", fixture["commit"] + "^{commit}"],
                cwd=scratch / "repo.git",
                env=scratch_env,
                label="parent history check",
            )
        self.assertEqual(
            intake.run_git(
                ["cat-file", "-e", second + "^{commit}"],
                cwd=scratch / "repo.git",
                env=scratch_env,
                label="pinned commit check",
            ).returncode,
            0,
        )

    def test_fetch_rejects_unapproved_origin_and_bad_pin_before_git(self):
        scratch = self.new_scratch()
        env = intake.git_environment(scratch, allowed_protocol="file")
        repo = scratch / "repo.git"
        with mock.patch.object(intake, "run_git") as run:
            with self.assertRaisesRegex(intake.PreflightError, "not approved"):
                intake.fetch_pinned_commit(
                    repo,
                    url="https://github.com/other/gpui",
                    rev=FIXTURE_COMMIT,
                    approved_urls=intake.APPROVED_GIT_SOURCE_URLS,
                    approved_revs=intake.APPROVED_GIT_SOURCE_REVS,
                    scratch=scratch,
                    env=env,
                )
            with self.assertRaisesRegex(intake.PreflightError, "not approved"):
                intake.fetch_pinned_commit(
                    repo,
                    url=self.fixture["url"],
                    rev=FIXTURE_COMMIT,
                    approved_urls=intake.APPROVED_GIT_SOURCE_URLS,
                    approved_revs=intake.APPROVED_GIT_SOURCE_REVS,
                    scratch=scratch,
                    env=env,
                )
            with self.assertRaisesRegex(intake.PreflightError, "40-character"):
                intake.fetch_pinned_commit(
                    repo,
                    url=self.fixture["url"],
                    rev="abc123",
                    approved_urls=frozenset((self.fixture["url"],)),
                    approved_revs=frozenset((FIXTURE_COMMIT,)),
                    scratch=scratch,
                    env=env,
                )
            with self.assertRaisesRegex(intake.PreflightError, "approved Git origins"):
                intake.fetch_pinned_commit(
                    repo,
                    url=self.fixture["url"],
                    rev=FIXTURE_COMMIT,
                    approved_urls=frozenset(),
                    approved_revs=frozenset((FIXTURE_COMMIT,)),
                    scratch=scratch,
                    env=env,
                )
            with self.assertRaisesRegex(intake.PreflightError, "approved revision"):
                intake.fetch_pinned_commit(
                    repo,
                    url=self.fixture["url"],
                    rev="0" * 40,
                    approved_urls=frozenset((self.fixture["url"],)),
                    approved_revs=frozenset((FIXTURE_COMMIT,)),
                    scratch=scratch,
                    env=env,
                )
            with self.assertRaisesRegex(intake.PreflightError, "approved Git revisions"):
                intake.fetch_pinned_commit(
                    repo,
                    url=self.fixture["url"],
                    rev=FIXTURE_COMMIT,
                    approved_urls=frozenset((self.fixture["url"],)),
                    approved_revs=frozenset(),
                    scratch=scratch,
                    env=env,
                )
        run.assert_not_called()

    def test_fetch_command_and_environment_are_fixed_and_isolated(self):
        scratch = self.new_scratch()
        env = intake.git_environment(scratch, allowed_protocol="https")
        expected = {
            "PATH": intake.TRUSTED_PATH,
            "HOME": str(scratch / "home"),
            "TMPDIR": str(scratch / "tmp"),
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_COUNT": "0",
            "GIT_CEILING_DIRECTORIES": str(scratch),
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/usr/bin/false",
            "SSH_ASKPASS": "/usr/bin/false",
            "GIT_DEFAULT_HASH": "sha1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_ALLOW_PROTOCOL": "https",
        }
        self.assertEqual(env, expected)
        for forbidden in (
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "SSLKEYLOGFILE",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "https_proxy",
            "http_proxy",
            "ALL_PROXY",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_PROXY_COMMAND",
            "GIT_CONFIG_PARAMETERS",
            "XDG_CONFIG_HOME",
            "GIT_DIR",
            "GIT_WORK_TREE",
        ):
            self.assertNotIn(forbidden, env)
        with self.assertRaisesRegex(intake.PreflightError, "protocol"):
            intake.git_environment(scratch, allowed_protocol="ssh")
        fake = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=b"", stderr=b""
        )
        with mock.patch.object(intake, "run_git", return_value=fake) as run:
            info = intake.fetch_pinned_commit(
                scratch / "repo.git",
                url=self.fixture["url"],
                rev=FIXTURE_COMMIT,
                approved_urls=frozenset((self.fixture["url"],)),
                approved_revs=frozenset((FIXTURE_COMMIT,)),
                scratch=scratch,
                env=env,
            )
        self.assertEqual(
            info,
            {"url": self.fixture["url"], "commit": FIXTURE_COMMIT, "depth": 1},
        )
        argv = run.call_args[0][0]
        kwargs = run.call_args[1]
        self.assertEqual(kwargs["timeout"], intake.FETCH_TIMEOUT)
        self.assertEqual(kwargs["cwd"], scratch / "repo.git")
        self.assertEqual(kwargs["env"], env)
        config_pairs = {}
        for index, item in enumerate(argv):
            if item == "-c":
                key, _, value = argv[index + 1].partition("=")
                config_pairs[key] = value
        for key, value in (
            ("core.hooksPath", str(scratch / "hooks")),
            ("gc.auto", "0"),
            ("maintenance.auto", "false"),
            ("submodule.recurse", "false"),
            ("http.followRedirects", "false"),
            ("http.proxy", ""),
            ("http.sslVerify", "true"),
            ("http.emptyAuth", "false"),
            ("http.proactiveAuth", "none"),
            ("credential.helper", ""),
            ("transfer.fsckObjects", "true"),
        ):
            self.assertEqual(config_pairs.get(key), value, key)
        self.assertEqual(
            argv[-8:],
            [
                "fetch",
                "--no-tags",
                "--depth=1",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                "--quiet",
                self.fixture["url"],
                FIXTURE_COMMIT,
            ],
        )

    def test_commit_and_tree_objects_are_independently_rehashed(self):
        env = self.fixture["env"]
        raw_commit = subprocess.run(
            [GIT_BIN, "cat-file", "commit", FIXTURE_COMMIT],
            cwd=str(self.fixture["path"]),
            env=env,
            capture_output=True,
            check=True,
        ).stdout
        self.assertEqual(intake.git_object_id("commit", raw_commit), FIXTURE_COMMIT)
        self.assertNotEqual(
            intake.git_object_id("commit", raw_commit + b"x"), FIXTURE_COMMIT
        )
        raw_tree = subprocess.run(
            [GIT_BIN, "cat-file", "tree", FIXTURE_TREE],
            cwd=str(self.fixture["path"]),
            env=env,
            capture_output=True,
            check=True,
        ).stdout
        self.assertEqual(intake.git_object_id("tree", raw_tree), FIXTURE_TREE)
        self.assertNotEqual(
            intake.git_object_id("tree", raw_tree + b"\0"), FIXTURE_TREE
        )
        scratch = self.new_scratch()
        scratch_env = intake.git_environment(scratch, allowed_protocol="file")
        repo = intake.init_scratch_repository(scratch, env=scratch_env)
        intake.fetch_pinned_commit(
            repo,
            url=self.fixture["url"],
            rev=FIXTURE_COMMIT,
            approved_urls=frozenset((self.fixture["url"],)),
            approved_revs=frozenset((FIXTURE_COMMIT,)),
            scratch=scratch,
            env=scratch_env,
        )
        info = intake.verify_commit_and_tree(
            repo, rev=FIXTURE_COMMIT, scratch=scratch, env=scratch_env
        )
        self.assertEqual(info["tree"], FIXTURE_TREE)
        self.assertEqual(info["tree_entries"], 7)
        with self.assertRaises(intake.PreflightError):
            intake.verify_commit_and_tree(
                repo,
                rev=FIXTURE_COMMIT[:-1] + "0",
                scratch=scratch,
                env=scratch_env,
            )
        with self.assertRaises(intake.PreflightError):
            intake.verify_commit_and_tree(
                repo, rev="0" * 40, scratch=scratch, env=scratch_env
            )

    def test_missing_changed_or_duplicate_workspace_identity_fails(self):
        scratch = self.new_scratch()
        report = intake.new_report()
        missing = [{"name": "gpui", "version": "0.3.1", "commit": FIXTURE_COMMIT}]
        with self.assertRaisesRegex(
            intake.PreflightError, "no workspace manifest matches gpui 0.3.1"
        ):
            self.verify(scratch, self.fixture, missing, report)
        self.assertEqual(report["stage"], "manifest")
        self.assertEqual(
            report["git"]["current"], {"name": "gpui", "version": "0.3.1"}
        )
        self.assertEqual(report["git"]["matched"], 0)

        sub = self.sub_base()
        duplicate_files = dict(FIXTURE_FILES)
        duplicate_files["crates/gpui_duplicate/Cargo.toml"] = (
            '[package]\nname = "gpui"\nversion = "0.3.0"\n'
        )
        duplicate = build_fixture_repo(sub, duplicate_files, name="duplicate")
        scratch = self.new_scratch()
        report = intake.new_report()
        with self.assertRaisesRegex(
            intake.PreflightError, "multiple workspace manifests match gpui 0.3.0"
        ):
            self.verify(
                scratch,
                duplicate,
                [{"name": "gpui", "version": "0.3.0", "commit": duplicate["commit"]}],
                report,
            )

        sub = self.sub_base()
        inherited_files = dict(FIXTURE_FILES)
        inherited_files["Cargo.toml"] = (
            "[workspace]\n"
            '[workspace.package]\nversion = "0.2.0"\n'
        )
        inherited = build_fixture_repo(sub, inherited_files, name="inherited")
        scratch = self.new_scratch()
        with self.assertRaisesRegex(
            intake.PreflightError,
            "no workspace manifest matches gpui-macros 0.3.0",
        ):
            self.verify(
                scratch,
                inherited,
                [{"name": "gpui-macros", "version": "0.3.0", "commit": inherited["commit"]}],
            )

    def test_root_manifest_and_workspace_anchor_fail_closed(self):
        sub = self.sub_base()
        not_workspace = build_fixture_repo(
            sub,
            {
                "Cargo.toml": '[package]\nname = "root"\nversion = "0.1.0"\n',
            },
            name="not-workspace",
        )
        with self.assertRaisesRegex(
            intake.PreflightError, "not a Cargo workspace manifest"
        ):
            self.verify(
                self.new_scratch(),
                not_workspace,
                [{"name": "root", "version": "0.1.0", "commit": not_workspace["commit"]}],
            )

        sub = self.sub_base()
        no_root = build_fixture_repo(
            sub,
            {"crates/gpui/Cargo.toml": '[package]\nname = "gpui"\nversion = "0.3.0"\n'},
            name="no-root",
        )
        with self.assertRaisesRegex(
            intake.PreflightError, "no regular root Cargo.toml manifest"
        ):
            self.verify(self.new_scratch(), no_root, [])

        sub = self.sub_base()
        unparsed_root = build_fixture_repo(
            sub,
            {"Cargo.toml": "[package]\nname = unquoted\n"},
            name="unparsed-root",
        )
        with self.assertRaisesRegex(
            intake.PreflightError, "root Cargo.toml manifest could not be parsed"
        ):
            self.verify(self.new_scratch(), unparsed_root, [])

    def test_symlink_and_gitlink_manifests_are_not_followed(self):
        sub = self.sub_base()
        files = dict(FIXTURE_FILES)
        # If the symlinked manifest were followed, this decoy would create a
        # second manifest with the same gpui identity and the match would fail.
        files["decoy.toml"] = '[package]\nname = "gpui"\nversion = "0.3.0"\n'
        fixture = build_fixture_repo(
            sub,
            files,
            name="links",
            symlinks={"crates/decoy/Cargo.toml": "../../decoy.toml"},
            gitlinks={"vendor/sub": "1" * 40},
        )
        scratch = self.new_scratch()
        result, _ = self.verify(
            scratch,
            fixture,
            [{"name": "gpui", "version": "0.3.0", "commit": fixture["commit"]}],
        )
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["gitlinks_ignored"], 1)
        self.assertEqual(result["manifests_skipped_count"], 1)
        self.assertEqual(
            result["manifests_skipped"][0]["path"], "crates/decoy/Cargo.toml"
        )
        self.assertEqual(result["manifests_skipped"][0]["mode"], "120000")
        self.assertEqual(result["manifests_scanned"], 4)
        self.assertEqual(
            [entry["manifest_path"] for entry in result["packages"]],
            ["crates/gpui/Cargo.toml"],
        )

    def test_fetch_tree_and_manifest_bounds_fail_closed(self):
        cases = (
            ("MAX_FETCHED_BYTES", 64),
            ("MAX_FETCHED_OBJECTS", 1),
            ("MAX_COMMIT_BYTES", 1),
            ("MAX_TREE_OBJECT_BYTES", 1),
            ("MAX_TREE_LIST_BYTES", 1),
            ("MAX_TREE_ENTRIES", 1),
            ("MAX_MANIFEST_BYTES", 16),
            ("MAX_MANIFEST_COUNT", 1),
        )
        for constant, value in cases:
            with self.subTest(constant=constant):
                scratch = self.new_scratch()
                with mock.patch.object(intake, constant, value):
                    with self.assertRaisesRegex(intake.PreflightError, "bound"):
                        self.verify(scratch, self.fixture, self.packages)


class SealedStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._base = tempfile.TemporaryDirectory()
        cls.base = Path(cls._base.name)
        for name in ("home", "tmp", "template"):
            (cls.base / name).mkdir()
        cls.fixture = build_fixture_repo(cls.base)
        cls.packages = fixture_packages(cls.fixture)
        cls.counter = 0

    @classmethod
    def tearDownClass(cls):
        cls._base.cleanup()

    def new_scratch(self) -> Path:
        type(self).counter += 1
        return prepare_scratch(self.base, f"sealed-{self.counter}")

    def verify(self, scratch: Path, *, capture: bool = True, report=None):
        report = intake.new_report() if report is None else report
        result = intake.verify_fixed_git_source(
            scratch,
            url=self.fixture["url"],
            rev=self.fixture["commit"],
            packages=self.packages,
            approved_urls=frozenset((self.fixture["url"],)),
            approved_revs=frozenset((self.fixture["commit"],)),
            allowed_protocol="file",
            report=report,
            _capture_store=capture,
        )
        return result, report

    def capture(self, scratch: Path):
        return intake._capture_verified_store(
            scratch,
            scratch / intake.REPOSITORY_NAME,
            origin=self.fixture["url"],
            revision=self.fixture["commit"],
        )

    def require_store(self, proof, scratch):
        with (
            mock.patch.object(intake, "GIT_SOURCE_URL", self.fixture["url"]),
            mock.patch.object(intake, "GIT_SOURCE_REV", self.fixture["commit"]),
        ):
            return intake.require_verified_git_store(proof, scratch=scratch)

    def test_default_verify_does_not_capture_or_hash_and_returns_plain_report(self):
        scratch = self.new_scratch()
        with mock.patch.object(
            intake,
            "_capture_verified_store",
            side_effect=AssertionError("default path captured the store"),
        ):
            result, report = self.verify(scratch, capture=False)
        self.assertIs(type(result), dict)
        self.assertIs(result, report["git"])
        self.assertEqual(result["commit"], self.fixture["commit"])
        self.assertNotIn("store_sha256", result)
        self.assertNotIn("store_entries", result)

    def test_capture_is_opt_in_and_returns_only_the_immutable_proof(self):
        scratch = self.new_scratch()
        proof, report = self.verify(scratch)
        self.assertNotIn("store_sha256", report["git"])
        self.assertNotIn("proof", report)
        report["git"]["tree"] = None
        summary = self.require_store(proof, scratch)
        self.assertEqual(summary["origin"], self.fixture["url"])
        self.assertEqual(summary["revision"], FIXTURE_COMMIT)
        self.assertEqual(summary["tree"], FIXTURE_TREE)
        self.assertEqual(summary["store_bytes"], report["git"]["fetched_bytes"])
        self.assertLessEqual(summary["store_bytes"], intake.MAX_FETCHED_BYTES)
        self.assertLessEqual(summary["store_entries"], intake.MAX_REPOSITORY_FILES)
        self.assertRegex(summary["store_sha256"], r"^[0-9a-f]{64}$")
        # Neither the mutable report nor the underlying store snapshot is authority.
        with self.assertRaisesRegex(intake.PreflightError, "same-job"):
            self.require_store(report["git"], scratch)
        with self.assertRaisesRegex(intake.PreflightError, "same-job"):
            self.require_store(self.capture(scratch), scratch)

    def test_copied_or_reconstructed_proof_is_rejected(self):
        scratch = self.new_scratch()
        proof, _report = self.verify(scratch)
        with self.assertRaisesRegex(intake.PreflightError, "cannot be copied"):
            copy.copy(proof)
        with self.assertRaisesRegex(intake.PreflightError, "cannot be copied"):
            copy.deepcopy(proof)
        forged = type(proof)()
        with self.assertRaisesRegex(intake.PreflightError, "same-job"):
            self.require_store(forged, scratch)

    def test_expired_proof_is_rejected_before_hashing(self):
        scratch = self.new_scratch()
        proof, _report = self.verify(scratch)
        with (
            mock.patch.object(intake.time, "monotonic", return_value=float("inf")),
            mock.patch.object(intake, "_hash_store", side_effect=AssertionError("hashed after expiry")),
        ):
            with self.assertRaisesRegex(intake.PreflightError, "expired"):
                self.require_store(proof, scratch)

    def test_verified_store_rejects_origin_and_revision_mismatch(self):
        scratch = self.new_scratch()
        proof, _report = self.verify(scratch)
        with mock.patch.object(
            intake, "_hash_store", side_effect=AssertionError("hashed before pin check")
        ):
            with self.assertRaisesRegex(intake.PreflightError, "reviewed Git origin"):
                intake.require_verified_git_store(proof, scratch=scratch)
            with mock.patch.object(intake, "GIT_SOURCE_URL", self.fixture["url"]):
                with self.assertRaisesRegex(intake.PreflightError, "reviewed Git revision"):
                    intake.require_verified_git_store(proof, scratch=scratch)

    def test_recheck_rejects_changed_roots_or_inventory_before_hashing(self):
        for relative, expected_error in (
            (".", "scratch directory changed identity"),
            ("repo.git", "repository changed identity"),
            ("repo.git/objects/pack", "inventory changed"),
            ("repo.git/shallow", "inventory changed"),
            ("repo.git/HEAD", "inventory changed"),
        ):
            with self.subTest(relative=relative):
                scratch = self.new_scratch()
                proof, _report = self.verify(scratch)
                path = scratch / relative
                if path.name == "HEAD":
                    with path.open("ab") as handle:
                        handle.write(b"\n")
                else:
                    # Keep the old inode live so this cannot depend on reuse.
                    old = self.base / f"displaced-{scratch.name}"
                    path.rename(old)
                    if old.is_dir():
                        shutil.copytree(old, path)
                    else:
                        shutil.copyfile(old, path)
                with mock.patch.object(
                    intake, "_hash_store", side_effect=AssertionError("hashed changed store")
                ):
                    with self.assertRaisesRegex(intake.PreflightError, expected_error):
                        self.require_store(proof, scratch)

    def test_proof_exposes_no_writable_tree_claim(self):
        scratch = self.new_scratch()
        proof, _report = self.verify(scratch)
        with self.assertRaises(AttributeError):
            object.__setattr__(proof, "tree", None)

    def test_unrelated_store_with_same_commit_is_rejected(self):
        first = self.new_scratch()
        second = self.new_scratch()
        first_proof, first_report = self.verify(first)
        _, second_report = self.verify(second, capture=False)
        self.assertEqual(first_report["git"]["commit"], second_report["git"]["commit"])
        with self.assertRaisesRegex(
            intake.PreflightError, "original sealed scratch"
        ):
            self.require_store(first_proof, second)

    def test_new_capture_supersedes_previous_handle(self):
        first = self.new_scratch()
        first_proof, _report = self.verify(first)
        second = self.new_scratch()
        second_proof, _report = self.verify(second)
        with self.assertRaisesRegex(intake.PreflightError, "same-job"):
            self.require_store(first_proof, first)
        self.assertEqual(self.require_store(second_proof, second)["tree"], FIXTURE_TREE)

    def test_sealed_store_snapshot_mutation_is_rejected(self):
        scratch = self.new_scratch()
        proof, _report = self.verify(scratch)
        self.require_store(proof, scratch)
        (scratch / intake.REPOSITORY_NAME / "shallow").write_bytes(b"0" * 40 + b"\n")
        with self.assertRaisesRegex(intake.PreflightError, "bytes changed"):
            self.require_store(proof, scratch)

    def test_sealed_store_is_rejected_after_scratch_removal(self):
        scratch = self.new_scratch()
        proof, _report = self.verify(scratch)
        shutil.rmtree(scratch)
        with self.assertRaisesRegex(intake.PreflightError, "no longer available"):
            self.require_store(proof, scratch)

    def test_capture_checks_aggregate_budget_before_any_read(self):
        scratch = self.new_scratch()
        self.verify(scratch)
        with (
            mock.patch.object(intake, "MAX_FETCHED_BYTES", 1),
            mock.patch.object(
                intake,
                "_hash_store",
                side_effect=AssertionError("hashed past the aggregate bound"),
            ),
            mock.patch.object(
                intake.os,
                "read",
                side_effect=AssertionError("read past the aggregate bound"),
            ),
        ):
            with self.assertRaisesRegex(intake.PreflightError, "byte bound"):
                self.capture(scratch)

    def test_hash_entry_never_opens_or_reads_past_its_budget(self):
        scratch = self.new_scratch()
        self.verify(scratch)
        repo = scratch / intake.REPOSITORY_NAME
        descriptor, _identity = intake._open_checked_dir(repo, private=False)
        try:
            files, _directories = intake._scan_store(descriptor)
        finally:
            os.close(descriptor)
        path, record = max(files.items(), key=lambda item: item[1].size)
        parent = os.open(
            str((repo / path).parent),
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            with (
                mock.patch.object(
                    intake.os,
                    "open",
                    side_effect=AssertionError("opened past the budget"),
                ),
                mock.patch.object(
                    intake.os,
                    "read",
                    side_effect=AssertionError("read past the budget"),
                ),
            ):
                with self.assertRaisesRegex(
                    intake.PreflightError, "aggregate byte budget"
                ):
                    intake._hash_store_entry(
                        parent,
                        os.path.basename(path),
                        record,
                        remaining=record.size - 1,
                    )
        finally:
            os.close(parent)

    def test_capture_rejects_symlinked_store_directory(self):
        scratch = self.new_scratch()
        self.verify(scratch)
        outside = Path(tempfile.mkdtemp(dir=str(self.base)))
        objects = scratch / intake.REPOSITORY_NAME / "objects"
        shutil.rmtree(objects)
        os.symlink(outside, objects)
        with self.assertRaisesRegex(intake.PreflightError, "symbolic link"):
            self.capture(scratch)

    def test_capture_rejects_hard_linked_store_entry(self):
        scratch = self.new_scratch()
        self.verify(scratch)
        repo = scratch / intake.REPOSITORY_NAME
        target = repo / "HEAD"
        decoy = repo / "config"
        os.unlink(decoy)
        os.link(target, decoy)
        with self.assertRaisesRegex(intake.PreflightError, "hard link"):
            self.capture(scratch)

    def test_capture_rejects_a_store_outside_the_fixed_repository(self):
        scratch = self.new_scratch()
        self.verify(scratch)
        with self.assertRaisesRegex(
            intake.PreflightError, "fixed scratch repository"
        ):
            intake._capture_verified_store(
                scratch,
                scratch / "other.git",
                origin=self.fixture["url"],
                revision=self.fixture["commit"],
            )


@unittest.skipUnless(os.name == "posix", "requires a POSIX child shell")
class BoundedRunGitTests(unittest.TestCase):
    def setUp(self):
        self._base = tempfile.TemporaryDirectory()
        self.base = Path(self._base.name)
        self.scratch = self.base / "scratch"
        self.scratch.mkdir(mode=0o700)
        intake.create_scratch_layout(self.scratch)
        self.env = intake.git_environment(self.scratch, allowed_protocol="file")

    def tearDown(self):
        self._base.cleanup()

    def script(self, name: str, body: str) -> Path:
        path = self.base / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        os.chmod(path, 0o700)
        return path

    def run_child(
        self,
        script: Path,
        *,
        argv=(),
        timeout: int = 10,
        max_output: int = 1024,
    ):
        with mock.patch.object(intake, "GIT_BIN", script):
            return intake.run_git(
                list(argv),
                cwd=self.scratch,
                env=self.env,
                label="synthetic git",
                timeout=timeout,
                max_output=max_output,
            )

    def assert_child_reaped(self, pidfile: Path) -> None:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_output_overflow_is_detected_while_reading_and_child_is_reaped(self):
        for stream, redirect in (("stdout", ""), ("stderr", " >&2")):
            with self.subTest(stream=stream):
                pidfile = self.base / f"{stream}.pid"
                script = self.script(
                    f"overflow-{stream}.sh",
                    'echo $$ > "$1"\n'
                    f"head -c 4096 /dev/zero | tr '\\0' x{redirect}\n"
                    "exec sleep 30\n",
                )
                started = time.monotonic()
                with self.assertRaisesRegex(
                    intake.PreflightError, "output exceeded its bound"
                ):
                    self.run_child(
                        script,
                        argv=[str(pidfile)],
                        timeout=20,
                        max_output=1024,
                    )
                self.assertLess(time.monotonic() - started, 5)
                self.assert_child_reaped(pidfile)

    def test_timeout_terminates_and_reaps_the_direct_child(self):
        pidfile = self.base / "timeout.pid"
        script = self.script(
            "timeout.sh",
            'echo $$ > "$1"\n'
            "exec sleep 30\n",
        )
        started = time.monotonic()
        with self.assertRaisesRegex(intake.PreflightError, "timed out"):
            self.run_child(
                script, argv=[str(pidfile)], timeout=1, max_output=4096
            )
        self.assertLess(time.monotonic() - started, 6)
        self.assert_child_reaped(pidfile)

    def test_unconfirmed_direct_child_reap_fails_without_retry_or_output(self):
        script = self.script("unconfirmed.sh", "exit 0\n")
        stdout, write_stdout = os.pipe()
        stderr, write_stderr = os.pipe()
        os.close(write_stdout)
        with os.fdopen(write_stderr, "wb") as writer:
            writer.write(b"synthetic-output-do-not-log")
        with os.fdopen(stdout, "rb") as out, os.fdopen(stderr, "rb") as err:
            child = mock.Mock(spec=subprocess.Popen, stdout=out, stderr=err)
            child.poll.return_value = None
            child.wait.side_effect = subprocess.TimeoutExpired(
                ["synthetic-argv-do-not-log"], intake.CHILD_REAP_TIMEOUT
            )
            with mock.patch.object(intake.subprocess, "Popen", return_value=child):
                with self.assertRaisesRegex(
                    intake.PreflightError,
                    "could not confirm direct Git child reaping after kill attempt",
                ) as caught:
                    self.run_child(script, max_output=1)
            self.assertTrue(out.closed)
            self.assertTrue(err.closed)
        message = str(caught.exception)
        self.assertNotIn("do-not-log", message)
        self.assertLessEqual(len(message), 200)
        child.terminate.assert_called_once_with()
        child.kill.assert_called_once_with()
        self.assertEqual(
            child.wait.call_args_list,
            [mock.call(timeout=intake.CHILD_REAP_TIMEOUT)] * 2,
        )

    def test_failure_message_is_bounded_and_does_not_echo_captured_output(self):
        script = self.script(
            "failure.sh",
            "printf 'TOKEN=do-not-log\\n' >&2\n"
            "exit 7\n",
        )
        with self.assertRaises(intake.PreflightError) as caught:
            self.run_child(script, max_output=4096)
        message = str(caught.exception)
        self.assertIn("failed (exit 7)", message)
        self.assertNotIn("do-not-log", message)
        self.assertLessEqual(len(message), 200)

    def test_in_limit_output_is_returned_from_both_streams(self):
        script = self.script(
            "small.sh",
            "printf 'out'\n"
            "printf 'err' >&2\n",
        )
        result = self.run_child(script, max_output=1024)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"out")
        self.assertEqual(result.stderr, b"err")


class RunIntakeTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            intake, "verify_reviewed_baseline", side_effect=historical_ledger
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_run_intake_verifies_fixed_plan_and_removes_scratch(self):
        calls: list[dict] = []

        def fake_verify(
            scratch,
            *,
            url,
            rev,
            packages,
            approved_urls,
            approved_revs,
            allowed_protocol,
            report,
            _capture_store=False,
        ):
            calls.append(
                {
                    "scratch": scratch,
                    "url": url,
                    "rev": rev,
                    "packages": packages,
                    "approved_urls": approved_urls,
                    "approved_revs": approved_revs,
                    "allowed_protocol": allowed_protocol,
                    "_capture_store": _capture_store,
                    "names": sorted(path.name for path in scratch.iterdir()),
                }
            )
            report["git"] = {
                "url": url,
                "commit": rev,
                "tree": "b" * 40,
                "count": len(packages),
                "matched": len(packages),
                "current": None,
                "retained": False,
                "packages": [],
            }
            report["stage"] = "manifest"
            return report["git"]

        report = intake.new_report()
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw)
            with (
                mock.patch.object(intake, "TEMP_PARENT", parent),
                mock.patch.object(
                    intake, "verify_fixed_git_source", side_effect=fake_verify
                ),
            ):
                intake.run_intake(report)
            leftovers = list(parent.glob(intake.SCRATCH_PREFIX + "*"))
        self.assertEqual(leftovers, [])
        self.assertEqual(len(calls), 1)
        call = calls[0]
        self.assertEqual(call["url"], intake.GIT_SOURCE_URL)
        self.assertEqual(call["rev"], intake.GIT_SOURCE_REV)
        self.assertEqual(call["approved_urls"], intake.APPROVED_GIT_SOURCE_URLS)
        self.assertEqual(call["approved_revs"], intake.APPROVED_GIT_SOURCE_REVS)
        self.assertEqual(call["allowed_protocol"], "https")
        self.assertFalse(call["_capture_store"])
        self.assertEqual(call["names"], ["home", "hooks", "template", "tmp"])
        self.assertEqual(len(call["packages"]), 18)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["stage"], "complete")
        self.assertEqual(report["failure"], {})
        self.assertEqual(report["plan"]["count"], 18)
        self.assertEqual(report["plan"]["origin"], intake.GIT_SOURCE_URL)
        self.assertEqual(report["plan"]["commit"], intake.GIT_SOURCE_REV)
        self.assertEqual(report["git"]["matched"], 18)
        self.assertTrue(report["git"]["scratch_removed"])
        self.assertFalse(report["git"]["retained"])
        for check in (
            "reuse_pins",
            "baseline_pins",
            "reviewed_lock",
            "git_count",
            "origin_verified",
            "pin_verified",
            "origin_allowlisted",
            "fixed_depth_one_fetch",
            "no_refs_or_fetch_head",
            "hooks_isolated",
            "no_submodules_followed",
            "fetch_bounds",
            "commit_object_rehashed",
            "tree_object_rehashed",
            "workspace_manifest_identity",
            "scratch_removed",
        ):
            self.assertTrue(report["checks"].get(check), check)

    def test_run_intake_cleans_scratch_on_failure(self):
        def fake_verify(
            scratch,
            *,
            url,
            rev,
            packages,
            approved_urls,
            approved_revs,
            allowed_protocol,
            report,
            _capture_store=False,
        ):
            report["git"] = {
                "url": url,
                "commit": rev,
                "count": len(packages),
                "matched": 17,
                "current": {"name": "gpui", "version": "0.3.0"},
                "retained": False,
            }
            report["stage"] = "manifest"
            raise intake.PreflightError("synthetic manifest mismatch")

        report = intake.new_report()
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw)
            with (
                mock.patch.object(intake, "TEMP_PARENT", parent),
                mock.patch.object(
                    intake, "verify_fixed_git_source", side_effect=fake_verify
                ),
            ):
                with self.assertRaisesRegex(
                    intake.PreflightError, "synthetic manifest mismatch"
                ):
                    intake.run_intake(report)
            leftovers = list(parent.glob(intake.SCRATCH_PREFIX + "*"))
        self.assertEqual(leftovers, [])

    def test_main_reports_manifest_failure_with_identity_and_count(self):
        def fake_verify(
            scratch,
            *,
            url,
            rev,
            packages,
            approved_urls,
            approved_revs,
            allowed_protocol,
            report,
            _capture_store=False,
        ):
            report["git"] = {
                "url": url,
                "commit": rev,
                "count": len(packages),
                "matched": 17,
                "current": {"name": "gpui_util", "version": "0.3.0"},
                "retained": False,
            }
            report["stage"] = "manifest"
            raise intake.PreflightError(
                "no workspace manifest matches gpui_util 0.3.0 at the pinned commit"
            )

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw)
            with (
                mock.patch("sys.stdout", out),
                mock.patch.object(intake, "TEMP_PARENT", parent),
                mock.patch.object(
                    intake, "verify_fixed_git_source", side_effect=fake_verify
                ),
            ):
                code = intake.main(
                    [],
                    system="Darwin",
                    machine="arm64",
                    euid=501,
                    environ=dict(GUARD_ENVIRON),
                )
            leftovers = list(parent.glob(intake.SCRATCH_PREFIX + "*"))
        self.assertEqual(code, intake.EXIT_FAILED)
        self.assertEqual(leftovers, [])
        text = out.getvalue()
        self.assertNotIn("Traceback", text)
        document = json.loads(text)
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "manifest")
        self.assertIsNotNone(document["finished_at"])
        self.assertTrue(document["checks"]["launch"])
        self.assertTrue(document["checks"]["reuse_pins"])
        self.assertTrue(document["checks"]["baseline_pins"])
        self.assertEqual(document["failure"]["error"], "PreflightError")
        self.assertEqual(
            document["failure"]["package"],
            {"name": "gpui_util", "version": "0.3.0"},
        )
        self.assertEqual(document["failure"]["matched"], 17)
        self.assertEqual(document["failure"]["count"], 18)
        self.assertIn("gpui_util 0.3.0", document["reason"])
        self.assertIn("matched 17 of 18", document["reason"])
        self.assertLessEqual(
            len(text.encode("utf-8")), intake.MAX_REPORT_BYTES
        )


class RefusalTests(unittest.TestCase):
    def test_closed_launch_refuses_without_file_or_git_work(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(intake.tempfile, "mkdtemp") as mkdtemp,
            mock.patch.object(intake.subprocess, "run") as run,
            mock.patch.object(
                intake.inventory, "derive_reviewed_ledger"
            ) as derive,
        ):
            code = intake.main(
                [], system="Linux", machine="x86_64", euid=0, environ={}
            )
        self.assertEqual(code, intake.EXIT_FAILED)
        mkdtemp.assert_not_called()
        run.assert_not_called()
        derive.assert_not_called()
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "launch")
        self.assertIn("macOS-only", document["reason"])
        self.assertEqual(
            document["failure"],
            {
                "error": "PreflightError",
                "message": document["failure"]["message"],
                "package": None,
                "matched": 0,
                "count": 18,
            },
        )
        self.assertIsNone(document["failure"]["package"])

    def test_arguments_are_refused_without_file_or_git_work(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(intake.tempfile, "mkdtemp") as mkdtemp,
            mock.patch.object(intake.subprocess, "run") as run,
            mock.patch.object(
                intake.inventory, "derive_reviewed_ledger"
            ) as derive,
        ):
            code = intake.main(
                ["--url", "https://github.com/zed-industries/gpui"],
                system="Darwin",
                machine="arm64",
                euid=501,
                environ=dict(GUARD_ENVIRON),
            )
        self.assertEqual(code, intake.EXIT_FAILED)
        mkdtemp.assert_not_called()
        run.assert_not_called()
        derive.assert_not_called()
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "launch")
        self.assertIn("takes no arguments", document["reason"])

    def test_report_has_reviewed_limits_and_bounded_output(self):
        report = intake.new_report()
        self.assertEqual(report["workflow"], "d1-git-source-intake.yml")
        self.assertEqual(report["check"], "git-source-intake")
        self.assertEqual(report["status"], "running")
        self.assertEqual(report["failure"], {})
        for fragment in (
            "18 Git",
            "638 registry",
            "3 workspace",
            "cold offline",
            "lifecycle",
            "cancellation",
            "no candidate",
            "no client config",
            "hook",
            "submodule",
            "depth-1",
            "redirects refused",
            "no proxy",
            "credential helper",
            "http.emptyAuth=false",
            "http.proactiveAuth=none",
            "SHA-1",
            "not independently pinned",
            "fails explicitly if reaping cannot be confirmed",
            "not a cap on the fetch transport",
            "oversized report",
            "removed after the run",
        ):
            self.assertTrue(
                any(fragment in item for item in report["limits"]), fragment
            )
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            written = intake.finish(report)
        self.assertTrue(written)
        document = json.loads(out.getvalue())
        self.assertEqual(document["check"], "git-source-intake")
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
            written = intake.finish(report)
        self.assertFalse(written)
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertIn("report exceeded", document["reason"])
        self.assertLessEqual(
            len(out.getvalue().encode("utf-8")), intake.MAX_REPORT_BYTES
        )

    def test_main_exits_nonzero_when_a_passed_report_overflows(self):
        def fake_verify(
            scratch,
            *,
            url,
            rev,
            packages,
            approved_urls,
            approved_revs,
            allowed_protocol,
            report,
            _capture_store=False,
        ):
            report["git"] = {
                "url": url,
                "commit": rev,
                "tree": "b" * 40,
                "count": len(packages),
                "matched": len(packages),
                "current": None,
                "retained": False,
                "packages": [],
                "padding": "x" * 4096,
            }
            report["stage"] = "manifest"
            return report["git"]

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw)
            with (
                mock.patch("sys.stdout", out),
                mock.patch.object(intake, "TEMP_PARENT", parent),
                mock.patch.object(intake, "MAX_REPORT_BYTES", 256),
                mock.patch.object(
                    intake, "verify_fixed_git_source", side_effect=fake_verify
                ),
            ):
                code = intake.main(
                    [],
                    system="Darwin",
                    machine="arm64",
                    euid=501,
                    environ=dict(GUARD_ENVIRON),
                )
            leftovers = list(parent.glob(intake.SCRATCH_PREFIX + "*"))
        self.assertEqual(code, intake.EXIT_FAILED)
        self.assertEqual(leftovers, [])
        text = out.getvalue()
        self.assertNotIn("Traceback", text)
        document = json.loads(text)
        self.assertEqual(document["status"], "failed")
        self.assertIn("report exceeded", document["reason"])
        self.assertEqual(
            set(document), {"schema", "kind", "status", "reason"}
        )


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = (
            REPO_ROOT / ".github" / "workflows" / "d1-git-source-intake.yml"
        )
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
        self.assertIn('[[ "$WORKFLOW_NAME" == "d1-git-source-intake" ]]', run_block)
        self.assertIn(
            '[[ "$WORKFLOW_REF" == "alloto-ai/alloto-desktop/.github/workflows/'
            'd1-git-source-intake.yml@refs/heads/main" ]]',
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
        self.assertIn("timeout-minutes: 30", self.active)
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
        self.assertEqual(self.active.count("/usr/bin/python3 -I -B -S"), 3)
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
        self.assertIn("test_d1_git_source_intake.py", tests_commands)
        self.assertIn("test_d1_dependency_inputs.py", tests_commands)
        step = self.active.split(
            "name: Verify the 18 pinned GPUI Git package manifests", 1
        )[1]
        commands = step.split("run: |", 1)[1]
        self.assertIn(
            "exec /usr/bin/python3 -I -B -S scripts/tests/d1_git_source_intake.py",
            commands,
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            stub = root / "scripts/tests/d1_git_source_intake.py"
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
        self.text = (HERE / "d1_git_source_intake.py").read_text(encoding="utf-8")

    def test_script_has_no_shell_candidate_or_unsafe_git_path(self):
        for forbidden in (
            "os.system",
            "subprocess.run",
            "capture_output=True",
            "communicate(",
            "shell=True",
            "add_argument",
            "eval(",
            "input(",
            "--candidate",
            "--report",
            "--url",
            "ThreadPool",
            "actions/cache",
            "TemporaryDirectory",
            "ignore_errors",
            "chmod",
            "unlink",
            "git clone",
            "git submodule",
            "submodule update",
            "--recurse-submodules",
            "git push",
            "git archive",
            "urllib.request",
            "git://",
        ):
            self.assertNotIn(forbidden, self.text)
        for required in (
            "derive_reviewed_ledger",
            "require_approved_git_source_url",
            "require_approved_git_pin",
            "GIT_SOURCE_URL",
            "GIT_SOURCE_REV",
            "531fd5df2f7fb9c6f8406f885c5254dfa5755ba9",
            "https://github.com/zed-industries/gpui",
            "core.hooksPath",
            "gc.auto=0",
            "maintenance.auto=false",
            "submodule.recurse=false",
            "http.followRedirects=false",
            "http.proxy=",
            "http.sslVerify=true",
            "http.emptyAuth=false",
            "http.proactiveAuth=none",
            "credential.helper=",
            "transfer.fsckObjects=true",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_COUNT",
            "GIT_TERMINAL_PROMPT",
            "GIT_ASKPASS",
            "GIT_ALLOW_PROTOCOL",
            "APPROVED_GIT_SOURCE_REVS",
            "Popen",
            "selectors",
            "terminate()",
            "kill()",
            "CHILD_REAP_TIMEOUT",
            "output exceeded its bound",
            "output could not be read",
            "timed out",
            "failed (exit",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "gitlinks",
            "MAX_FETCHED_BYTES",
            "MAX_FETCHED_OBJECTS",
            "MAX_TREE_ENTRIES",
            "MAX_MANIFEST_BYTES",
            "MAX_MANIFEST_COUNT",
            "FETCH_TIMEOUT",
            "workspace manifest",
            "manifest identity",
            "report[\"failure\"]",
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
            "638 registry",
            "three workspace",
            "cold offline build",
            "lifecycle",
            "cancellation",
            "candidate_code_executed\": False",
        ):
            self.assertIn(required, self.text)


if __name__ == "__main__":
    unittest.main()
