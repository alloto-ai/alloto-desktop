#!/usr/bin/env python3
"""Static contract tests for the installed test-endpoint seam acceptance.

Nothing is built, mounted, uploaded, or launched here. The checks run offline
and only read repository text.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-installed-test-endpoint.yml"
SMOKE = REPO_ROOT / "scripts" / "release" / "smoke-installed-macos.sh"
PACKAGE = REPO_ROOT / "scripts" / "release" / "package-macos.sh"
CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"
ORDINARY = REPO_ROOT / "crates" / "alloto-desktop" / "src" / "ui" / "ordinary.rs"
CARGO = REPO_ROOT / "crates" / "alloto-desktop" / "Cargo.toml"


class InstalledTestEndpointContractTests(unittest.TestCase):
    def test_workflow_is_manual_read_only_hosted_and_never_uploads(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:\n")
        self.assertNotRegex(text, r"(?m)^  (pull_request|pull_request_target|push|schedule):")
        self.assertIn("runs-on: macos-15", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertNotRegex(text, r"(?m)^\s*secrets:\s*$")
        self.assertNotIn("secrets.", text)
        self.assertNotIn("environment:", text)
        self.assertNotIn("actions/upload-artifact", text)
        self.assertNotRegex(text, r"(?i)\btart\b")
        self.assertNotIn("self-hosted", text.lower())
        for forbidden in (
            "gh release",
            "aws s3",
            "r2.cloudflarestorage",
            "package-windows.ps1",
            "api.alloto.ai",
        ):
            self.assertNotIn(forbidden, text.lower())

    def test_guard_is_first_and_requires_exact_values_and_reviewed_sha(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        steps = text.split("    steps:\n", 1)[1]
        first_name = re.search(r"(?m)^\s*- name: (.+)$", steps)
        self.assertIsNotNone(first_name)
        self.assertEqual(
            first_name.group(1),
            "Guard exact workflow, repository, main dispatch, and reviewed SHA",
        )
        guard = text.index("- name: Guard exact workflow, repository, main dispatch, and reviewed SHA")
        checkout = text.index("- name: Checkout the reviewed commit")
        verify = text.index("- name: Verify checked-out HEAD is the reviewed commit")
        self.assertLess(guard, checkout)
        self.assertLess(checkout, verify)
        for exact in (
            '= "desktop-installed-test-endpoint"',
            '= "alloto-ai/alloto-desktop/.github/workflows/desktop-installed-test-endpoint.yml@refs/heads/main"',
            '= "alloto-ai/alloto-desktop"',
            '= "workflow_dispatch"',
            '= "refs/heads/main"',
        ):
            self.assertIn(exact, text)
        self.assertIn("reviewed_sha:", text)
        self.assertIn("required: true", text)
        self.assertIn("*[!0-9a-f]*", text)
        self.assertIn("ref: ${{ github.sha }}", text)
        self.assertIn("git rev-parse --verify 'HEAD^{commit}'", text)
        self.assertIn("git status --porcelain", text)

    def test_acceptance_uses_the_explicit_feature_never_a_release_override(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("bash scripts/release/package-macos.sh --test-endpoint", text)
        self.assertIn("--mode test-endpoint", text)
        self.assertIn("--test-endpoint-port 0", text)
        self.assertIn("cargo test --locked -p alloto-desktop --features test-endpoint", text)
        self.assertIn(
            "ordinary_test_action_validates_private_unsaved_draft_without_store_or_key_copy",
            text,
        )
        self.assertIn("ALLOTO_TEST_ENDPOINT_PORT", text)
        self.assertIn("default release binary has no ALLOTO_TEST_ENDPOINT_PORT", text)
        self.assertIn("deny", text)

    def test_invalid_port_job_stays_an_invalid_port_launch_smoke_only(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        invalid = text.split("  window-setup:\n", 1)[0]
        self.assertIn("invalid-port/no-network installed launch smoke only", invalid)
        self.assertIn("This job performs no GUI action", invalid)
        self.assertIn("no GUI action, no Test click, and no Save/reopen step", invalid)
        self.assertIn("--test-endpoint-port 0", invalid)
        self.assertNotIn("macos-input", invalid)
        self.assertNotIn("--mode window-setup", invalid)

    def test_window_setup_job_is_bounded_manual_and_read_only(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("  window-setup:\n", text)
        job = text.split("  window-setup:\n", 1)[1]
        self.assertIn("runs-on: macos-15", job)
        self.assertIn("--mode window-setup", job)
        self.assertIn("--github-summary", job)
        self.assertNotIn("actions/upload-artifact", job)
        self.assertNotIn("secrets.", job)
        self.assertNotRegex(job, r"(?m)^\s*environment:\s*$")
        self.assertNotIn("self-hosted", job.lower())
        self.assertNotIn("--mode test-endpoint", job)
        # The unchanged exact-main guard is repeated verbatim in this job.
        self.assertEqual(text.count("- name: Guard exact workflow, repository, main dispatch, and reviewed SHA"), 2)
        guard = job.index("- name: Guard exact workflow, repository, main dispatch, and reviewed SHA")
        checkout = job.index("- name: Checkout the reviewed commit")
        verify = job.index("- name: Verify checked-out HEAD is the reviewed commit")
        self.assertLess(guard, checkout)
        self.assertLess(checkout, verify)
        self.assertIn("ref: ${{ github.sha }}", job)
        self.assertIn("git rev-parse --verify 'HEAD^{commit}'", job)
        self.assertIn("git status --porcelain", job)

    def test_window_setup_hashes_real_client_config_before_and_after(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        job = text.split("  window-setup:\n", 1)[1]
        before = job.index("Hash the runner real client configuration before the launch")
        smoke = job.index("Drive the installed ordinary window through Test key, Configure, and Undo")
        after = job.index("Compare the runner real client configuration after the launch")
        self.assertLess(before, smoke)
        self.assertLess(smoke, after)
        self.assertIn('"$HOME/.claude"', job)
        self.assertIn('"$HOME/.codex"', job)
        self.assertIn('"$HOME/Library/Application Support/Claude"*', job)
        self.assertIn('"$HOME/Library/Application Support/Alloto"', job)
        self.assertIn("BEFORE_DIGEST", job)
        self.assertIn("BEFORE_COUNT", job)
        self.assertIn("if: always()", job[after:])
        self.assertIn("changed during the window-setup lane", job)
        # Only the hash reads the real paths; there is no copy, delete, or write.
        for forbidden in ("rm -rf \"$HOME/.claude", "cp -R \"$HOME/.claude", ">\"$HOME/.claude"):
            self.assertNotIn(forbidden, job)

    def test_workflow_never_pipes_strings_into_grep(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"\|\s*grep\s+-q")
        self.assertIn("ALLOTO_TEST_ENDPOINT_PORT", text)
        self.assertIn('strings', text)
        self.assertIn('grep -qF', text)

    def test_window_setup_mode_reuses_only_approved_pid_bound_mechanisms(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("--mode window-setup", text)
        self.assertIn("client-verification", text)
        self.assertIn("LoopbackServer", text)
        self.assertIn(".fixture_config()", text)
        self.assertIn("write_loopback_sandbox", text)
        self.assertIn('(allow network-outbound (remote tcp \\"localhost:$port\\"))', text)
        self.assertIn("(deny network-outbound (socket-domain AF_INET6))", text)
        self.assertIn("(deny file-read*", text)
        self.assertIn("(deny file-write*", text)
        self.assertIn("prove_sandbox_allows_only_fixture_loopback", text)
        self.assertIn("prove_real_root_confinement", text)
        self.assertIn("write_loopback_sandbox", text)
        self.assertIn("macos-input.swift", text)
        self.assertIn('"swift", input_helper, "click"', text)
        self.assertIn("assert_frontmost_bounds", text)
        self.assertIn("is not the proven PID/window", text)
        self.assertIn("after the", text)
        self.assertIn("macos-ocr-text.swift", text)
        self.assertIn("macos-window-bounds.swift", text)
        for label in ("Paste", "Test key", "Clients", "Select all", "Configure selected", "Undo"):
            self.assertIn(label, text)
        self.assertIn("assert_configured_settings", text)
        self.assertIn("assert_restored_settings", text)
        self.assertIn("assert_fixture_requests", text)
        self.assertIn("expected 600", text)
        self.assertIn("backup file is not private", text)
        self.assertIn("backup directory is not private", text)
        self.assertIn("backup root is redirected", text)
        self.assertIn("Undo did not restore the exact original settings bytes", text)
        self.assertIn("authenticated", text)
        self.assertIn("visual record only", text)
        self.assertIn("ANTHROPIC_AUTH_TOKEN", text)
        self.assertIn(".baseline", text)
        self.assertIn("fixture did not record the authenticated Models request", text)
        self.assertIn('"-x", "-o"', text)
        # The synthetic key must never be printed or read back into a log.
        self.assertNotRegex(text, r"echo[^\n]*\$key")
        self.assertNotRegex(text, r"cat[^\n]*\$key")
        self.assertNotRegex(text, r"cat[^\n]*loopback-fixture")
        self.assertIn('printf \'%s\' "$key" | "$PBCOPY"', text)
        # The layout is one owned private direct child of RUNNER_TEMP.
        self.assertIn("require_owned_private_layout", text)
        self.assertIn('"HOME=$home_root"', text)
        self.assertIn('"CFFIXED_USER_HOME=$home_root"', text)
        self.assertIn('"TMPDIR=$tmp_root/"', text)
        self.assertIn('"XDG_CONFIG_HOME=$state_root/config"', text)
        self.assertIn('"XDG_CACHE_HOME=$state_root/cache"', text)
        self.assertIn('"XDG_DATA_HOME=$state_root/data"', text)
        self.assertIn('"XDG_STATE_HOME=$state_root/state"', text)
        self.assertIn("env -i", text)
        self.assertIn('"PATH=$stub_root"', text)
        self.assertNotIn('"PATH=$stub_root:$PATH"', text)
        self.assertNotIn("env -u CLAUDE_CONFIG_DIR", text)
        self.assertIn("must not contain a symlink", text)
        self.assertIn("must not carry an ACL", text)
        self.assertIn("not a direct child of RUNNER_TEMP", text)
        # Tool paths are explicit arguments, never inherited exports.
        self.assertNotIn('os.environ["SCREENCAPTURE"]', text)
        self.assertNotIn('os.environ["XCRUN"]', text)
        self.assertIn('"$SCREENCAPTURE" "$XCRUN"', text)

    def test_window_setup_never_relaxes_the_deny_all_ordinary_profile(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        write_network = text.split("write_network_sandbox()", 1)[1].split("\n}", 1)[0]
        self.assertIn("(deny network-outbound)", write_network)
        self.assertIn("(deny network-inbound)", write_network)
        self.assertNotIn("allow network-outbound", write_network)
        self.assertIn("--test-endpoint-port is only valid with --mode test-endpoint", text)
        self.assertIn("run_window_setup", text)

    @unittest.skipUnless(
        sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file(),
        "needs the actual macOS sandbox; do not synthesize a denial",
    )
    def test_bounded_loopback_and_real_root_confinement_profiles(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "scripts" / "client-verification"))
        import loopback_server  # noqa: PLC0415

        server = loopback_server.LoopbackServer().start()
        try:
            with tempfile.TemporaryDirectory() as root:
                real_home = Path(root) / "real-home"
                (real_home / ".claude").mkdir(parents=True)
                (real_home / ".claude" / "settings.json").write_text("real\n", encoding="utf-8")
                driver = r'''
set -euo pipefail
. "$1"
real_home="$4"
write_loopback_sandbox "$2/profile.sb" "$3" "$real_home"
prove_sandbox_allows_only_fixture_loopback "$2" "$2/profile.sb" "$3"
prove_real_root_confinement "$2" "$2/profile.sb" "$real_home"
'''
                env = dict(os.environ, SANDBOX_EXEC="/usr/bin/sandbox-exec", PYTHON=sys.executable)
                accepted = subprocess.run(
                    ["bash", "-c", driver, "_", str(SMOKE), root, str(server.port), str(real_home)],
                    capture_output=True, text=True, env=env, timeout=90)
                self.assertEqual(accepted.returncode, 0, accepted.stderr)
                self.assertIn(
                    "fixture4=connected sameport6=EPERM wrongport4=EPERM udp4=EPERM",
                    accepted.stdout)
                self.assertIn("real_roots=1 all_read_denied; write_rule=denied", accepted.stdout)
                # The attached JSON reader would hold leaked real content; none was read.
                self.assertEqual((real_home / ".claude" / "settings.json").read_text(), "real\n")
                profile = (Path(root) / "profile.sb").read_text(encoding="utf-8")
                self.assertIn(
                    f'(allow network-outbound (remote tcp "localhost:{server.port}"))', profile)
                self.assertIn("(deny network-outbound (socket-domain AF_INET6))", profile)
                self.assertIn("(deny file-read*", profile)
                self.assertIn("(deny file-write*", profile)
                self.assertIn(str(real_home.resolve()), profile)
                self.assertNotIn("localhost:*", profile)
                # Connect-only and stat-only controls never reach the request recorder.
                self.assertEqual(server.evidence, [])
                wrong = server.port + 1 if server.port < 65535 else server.port - 1
                denied = subprocess.run(
                    ["bash", "-c", driver, "_", str(SMOKE), root, str(wrong), str(real_home)],
                    capture_output=True, text=True, env=env, timeout=90)
                self.assertNotEqual(denied.returncode, 0)
                self.assertEqual(denied.stdout, "")
                # The canary write-rule check never touched a real path.
                self.assertFalse((real_home / ".claude" / "canary").exists())
        finally:
            server.stop()

    def test_manual_window_lane_is_local_only_and_fixed(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("--mode local-window-setup", text)
        self.assertIn("LOCAL_WINDOW_PORT=47654", text)
        self.assertIn("MANUAL_HOME_ARG=--manual-synthetic-home", text)
        start = text.index("run_local_window_setup()")
        end = text.index("write_summary()", start)
        lane = text[start:end]
        # The lane refuses hosted markers, takes the checked binary explicitly,
        # launches only the manual opt-in, and never passes the hosted port or
        # marker variables to the app.
        self.assertIn("refuses GitHub-hosted markers", lane)
        self.assertIn("--manual-binary is required", text)
        self.assertIn('"$MANUAL_HOME_ARG" "$root"', lane)
        self.assertIn("Public fixture key (copy it before clicking Paste):", lane)
        self.assertNotIn("PBCOPY", lane, "the lane must not overwrite the clipboard")
        self.assertNotIn("pbcopy", lane)
        self.assertIn('local_monitor phases "$home" "$origin" "$model" "$evidence" "$originals" "$APP_PID"', lane)
        self.assertIn("local_monitor check-restored", lane)
        self.assertIn('local_monitor check-restored "$home" "$origin" "$model" "$evidence" "$originals" ""', lane)
        self.assertNotIn('local_monitor phases "$home" "$origin" "$key"', lane)
        # No kill of the app after Configure; the window must exit normally and
        # only failure cleanup may stop the scoped PID.
        self.assertNotIn('kill "$APP_PID"', lane)
        self.assertIn('while kill -0 "$APP_PID" 2>/dev/null; do', lane)
        self.assertIn("the window exited abnormally", lane)
        self.assertIn("not executed or failed", lane)
        self.assertIn('import tomllib', text)
        for label in ("Paste", "Test key", "Clients", "Configure selected", "Undo"):
            self.assertIn(label, lane)
        self.assertIn('"RUNNER_TEMP=$parent"', lane)
        self.assertNotIn("ALLOTO_TEST_ENDPOINT_PORT", lane)
        self.assertNotIn("GITHUB_ACTIONS=true", lane)
        self.assertNotIn("RUNNER_ENVIRONMENT=", lane)
        self.assertNotIn("RUNNER_ARCH=", lane)

    def test_manual_fixture_authenticates_only_the_public_key_pinned_in_rust(self) -> None:
        public_key = "alloto-public-manual-window-fixture-not-a-credential"
        script_env = dict(os.environ, PYTHON=sys.executable)
        driver = r'''
set -euo pipefail
. "$1"
trap 'stop_loopback_fixture "$3"' EXIT
start_loopback_fixture "$2" "$3" 0 manual
read_fixture_field "$3/loopback-fixture.json" url
read_fixture_field "$3/loopback-fixture.json" api_key
read -r _
'''
        with tempfile.TemporaryDirectory() as root, subprocess.Popen(
            ["/bin/bash", "--noprofile", "--norc", "-c", driver, "_", str(SMOKE), str(REPO_ROOT), root],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=script_env,
        ) as fixture:
            try:
                assert fixture.stdout is not None
                origin, key = (fixture.stdout.readline().strip() for _ in range(2))
                self.assertEqual(key, public_key)
                self.assertRegex(ORDINARY.read_text(encoding="utf-8"),
                                 rf'MANUAL_WINDOW_FIXTURE_KEY: &str =\s*"{re.escape(public_key)}";')
                self.assertRegex(SMOKE.read_text(encoding="utf-8"),
                                 rf'(?m)^LOCAL_WINDOW_PUBLIC_KEY={re.escape(public_key)}$')
                for candidate, status in ((public_key, 200),
                                          ("fixture-bearer-token-not-a-credential", 401)):
                    connection = http.client.HTTPConnection("127.0.0.1", int(origin.rsplit(":", 1)[1]), timeout=5)
                    try:
                        connection.request("GET", "/v1/models", headers={"Authorization": f"Bearer {candidate}"})
                        response = connection.getresponse()
                        self.assertEqual(response.status, status)
                        response.read()
                    finally:
                        connection.close()
            finally:
                fixture.communicate("stop\n", timeout=20)
            self.assertEqual(fixture.returncode, 0)

    def _local_monitor_source(self) -> str:
        text = SMOKE.read_text(encoding="utf-8")
        start = text.index("local_monitor()")
        py_start = text.index("<<'PY'", start) + len("<<'PY'\n")
        py_end = text.index("\nPY\n", py_start)
        return text[py_start:py_end]

    @unittest.skipUnless(sys.version_info >= (3, 11), "tomllib requires Python 3.11+")
    def test_manual_monitor_parses_codex_toml_and_rejects_counterfeits(self) -> None:
        source = self._local_monitor_source()
        self.assertIn("tomllib.load", source)
        key = "alloto-public-manual-window-fixture-not-a-credential"
        origin = "http://127.0.0.1:47654"
        model = "alloto-loopback-fixture-model"
        originals = {
            "claude-settings.json": '{"env":{"KEEP":"original"},"permissions":{"allow":["Read"]}}\n',
            "codex-config.toml": (
                "# synthetic local acceptance fixture\n"
                'model = "gpt-5"\n'
                'approval_policy = "on-request"\n\n'
                "[model_providers.keep]\n"
                'name = "Keep"\n'
                'base_url = "https://keep.example/v1"\n'
            ),
            "codex-auth.json": '{"OPENAI_API_KEY":"placeholder"}\n',
        }
        good_config = (
            "# synthetic local acceptance fixture\n"
            f'model = "{model}"\n'
            f'openai_base_url = "{origin}/v1"\n'
            'approval_policy = "on-request"\n\n'
            "[model_providers.keep]\n"
            'name = "Keep"\n'
            'base_url = "https://keep.example/v1"\n'
        )
        good_claude = json.dumps({
            "env": {
                "KEEP": "original",
                "ANTHROPIC_BASE_URL": origin,
                "ANTHROPIC_AUTH_TOKEN": key,
                "ALLOTO_MANAGED": "1",
            },
            "permissions": {"allow": ["Read"]},
        })
        good_auth = json.dumps({"OPENAI_API_KEY": key}) + "\n"

        def run_probe(mode: str, config: str, auth: str, claude=good_claude) -> subprocess.CompletedProcess:
            with tempfile.TemporaryDirectory(prefix="alloto-manual-probe-") as temp:
                root = Path(temp)
                home = root / "home"
                (home / ".claude").mkdir(parents=True)
                (home / ".codex").mkdir()
                original_dir = root / "originals"
                original_dir.mkdir()
                for name, content in originals.items():
                    path = original_dir / name
                    path.write_text(content, encoding="utf-8")
                    os.chmod(path, 0o600)
                safe = [
                    (home / ".claude/settings.json", claude),
                    (home / ".codex/config.toml", config),
                    (home / ".codex/auth.json", auth),
                ]
                for path, content in safe:
                    path.write_text(content, encoding="utf-8")
                    os.chmod(path, 0o600)
                evidence = root / "loopback-evidence.json"
                evidence.write_text('{"loopback_only": true, "requests": []}', encoding="utf-8")
                return subprocess.run(
                    [
                        sys.executable, "-B", "-c", source,
                        str(home), origin, model, str(evidence),
                        str(original_dir), "1", mode, key,
                    ],
                    capture_output=True, text=True, timeout=30,
                )

        self.assertEqual(run_probe("probe-configured", good_config, good_auth).returncode, 0)
        # A nested `openai_base_url` under the preserved table must not stand in
        # for the true top-level managed field (the old line search accepted it).
        nested = (
            "# synthetic local acceptance fixture\n"
            f'model = "{model}"\n'
            'approval_policy = "on-request"\n\n'
            "[model_providers.keep]\n"
            'name = "Keep"\n'
            'base_url = "https://keep.example/v1"\n'
            f'openai_base_url = "{origin}/v1"\n'
        )
        self.assertEqual(run_probe("probe-configured", nested, good_auth).returncode, 1)
        # Removed preserved key in model_providers.keep fails.
        removed = good_config.replace('name = "Keep"\n', "")
        self.assertEqual(run_probe("probe-configured", removed, good_auth).returncode, 1)
        # Changed auth fixture semantics fails.
        self.assertEqual(
            run_probe("probe-configured", good_config, '{"OPENAI_API_KEY":"other"}\n').returncode,
            1,
        )
        # Restored probe requires original bytes and modes (the synthetic good
        # state is configured, not restored).
        self.assertEqual(run_probe("probe-restored", good_config, good_auth).returncode, 1)
        self.assertEqual(run_probe("probe-restored", originals["codex-config.toml"], good_auth, claude=originals["claude-settings.json"]).returncode, 1)
        self.assertEqual(
            run_probe(
                "probe-restored",
                originals["codex-config.toml"],
                originals["codex-auth.json"],
                claude=originals["claude-settings.json"],
            ).returncode,
            0,
        )

    def test_packaging_switch_builds_only_the_feature_package(self) -> None:
        checker = CHECKER.read_text(encoding="utf-8")
        self.assertIn('"alloto-desktop/test-endpoint"', checker)
        self.assertIn("--test-endpoint is macOS-only", checker)
        self.assertIn("no updater archive was produced", checker)
        self.assertIn("-test-endpoint.dmg", checker)
        package = PACKAGE.read_text(encoding="utf-8")
        self.assertIn("1:--test-endpoint)", package)
        self.assertIn("--package macos --test-endpoint", package)

    def test_smoke_mode_accepts_only_a_bare_decimal_port(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("--test-endpoint-port", text)
        self.assertIn(
            "--mode must be probe, ordinary, test-endpoint, window-setup, or local-window-setup",
            text,
        )
        self.assertIn("--test-endpoint-port must be a bare decimal port", text)
        self.assertIn("ALLOTO_TEST_ENDPOINT_PORT=$endpoint_port", text)
        # The ordinary and test-endpoint launches share the deny-all profile.
        self.assertIn("deny network-outbound", text)
        self.assertIn("deny network-inbound", text)

    def test_smoke_selects_only_its_named_variant_and_checks_the_launch_binary(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("TEST_ENDPOINT_MARKER=ALLOTO_TEST_ENDPOINT_PORT", text)
        self.assertIn("require_dmg_variant", text)
        self.assertIn("Alloto_*_aarch64-test-endpoint.dmg", text)
        self.assertIn("Alloto_*_aarch64.dmg", text)
        self.assertIn("require_test_endpoint_marker", text)
        self.assertIn("require_no_test_endpoint_marker", text)
        # Listing first keeps strings from dying of SIGPIPE under pipefail.
        self.assertIn('"$STRINGS" "$path" >"$listing"', text)
        self.assertNotRegex(text, r"(?m)^[^#\n]*strings[^\n]*\|\s*grep")

    def test_seam_reads_the_environment_only_under_the_feature(self) -> None:
        text = ORDINARY.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r"#\[cfg\(feature = \"test-endpoint\"\)\]\n"
            r"pub const TEST_ENDPOINT_PORT_ENV: &str = \"ALLOTO_TEST_ENDPOINT_PORT\";",
        )
        # A compiled seam has two outcomes only; Production is unreachable.
        self.assertIn("enum TestEndpointLaunch", text)
        self.assertIn("Hosted(u16)", text)
        self.assertIn("Closed", text)
        self.assertIn("fn test_endpoint_launch(", text)
        self.assertIn("fn test_endpoint_session()", text)
        self.assertIn("return test_endpoint_session();", text)
        self.assertIn("fn production_session(", text)
        self.assertIn("Endpoint::test_loopback", text)
        self.assertIn("test_endpoint_disabled", text)
        self.assertIn("std::env::var(name).ok()", text)
        for marker in (
            '"GITHUB_ACTIONS"',
            '"RUNNER_ENVIRONMENT"',
            '"github-hosted"',
            '"RUNNER_OS"',
            '"macOS"',
            '"RUNNER_ARCH"',
            '"ARM64"',
        ):
            self.assertIn(marker, text)
        # The feature build never falls through to the production core.
        feature_start = text.index('#[cfg(feature = "test-endpoint")]\nfn test_endpoint_session()')
        default_start = text.index('#[cfg(not(feature = "test-endpoint"))]\nfn production_session(')
        self.assertLess(feature_start, default_start)
        self.assertIn(
            'pub fn ordinary_session() -> UiSession {\n'
            '    #[cfg(feature = "test-endpoint")]\n'
            '    return test_endpoint_session();\n'
            '    #[cfg(not(feature = "test-endpoint"))]\n'
            '    production_session(Box::new(OrdinaryCore::new()))\n'
            '}',
            text,
        )
        # No CLI parsing and no unconditional environment read in this file.
        self.assertNotIn("std::env::args", text)
        self.assertLess(
            text.index('#[cfg(feature = "test-endpoint")]\npub const TEST_ENDPOINT_PORT_ENV'),
            text.index("fn ordinary_session()"),
        )

    def test_feature_launch_cannot_bind_the_default_stores(self) -> None:
        # Check without invoking the launch: the old hosted branch would read
        # the account's preferences during construction on macOS.
        text = ORDINARY.read_text(encoding="utf-8")
        start = text.index("fn test_endpoint_session()")
        regular = text.index("fn production_session(", start)
        self.assertNotRegex(
            text[start:regular], r"\b(production_session|platform_preferences|platform_credentials)\("
        )
        self.assertIn('#[cfg(not(feature = "test-endpoint"))]\nfn production_session(', text)

    def test_desktop_feature_is_the_existing_core_seam(self) -> None:
        cargo = CARGO.read_text(encoding="utf-8")
        self.assertIn('test-endpoint = ["alloto-core/test-endpoint"]', cargo)
        self.assertNotIn("installed-smoke", cargo)


if __name__ == "__main__":
    unittest.main(verbosity=2)
