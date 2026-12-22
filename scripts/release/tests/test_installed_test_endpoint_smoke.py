#!/usr/bin/env python3
"""Static contract tests for the installed test-endpoint seam acceptance.

Nothing is built, mounted, uploaded, or launched here. The checks run offline
and only read repository text.
"""

from __future__ import annotations

import re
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

    def test_standalone_workflow_is_labeled_an_invalid_port_launch_smoke_only(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("invalid-port/no-network launch smoke only", text)
        self.assertIn("No GUI action, no Test click, and no Save/reopen step is attempted", text)
        self.assertIn("owned by another worker", text)
        # The hosted pair workflow and its GUI action belong to another worker.
        self.assertNotRegex(text, r"(?m)^jobs:\n  [a-z-]*(pair|gui)[a-z-]*:")
        self.assertIn("--test-endpoint-port 0", text)

    def test_workflow_never_pipes_strings_into_grep(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"\|\s*grep\s+-q")
        self.assertIn("ALLOTO_TEST_ENDPOINT_PORT", text)
        self.assertIn('strings', text)
        self.assertIn('grep -qF', text)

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
        self.assertIn("--mode must be probe, ordinary, or test-endpoint", text)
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
