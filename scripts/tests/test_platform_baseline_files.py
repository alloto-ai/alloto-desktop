"""Static check of the platform-baseline build configuration.

Real binaries are checked by scripts/check-macos-minimum.sh and
scripts/check-windows-manifest.ps1 on hosted CI; this test only confirms the
workspace keeps the macOS deployment target locked.
"""

from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CARGO_CONFIG = REPO_ROOT / ".cargo" / "config.toml"


class PlatformBaselineWiringTests(unittest.TestCase):
    def test_cargo_config_forces_macos_deployment_target_12(self):
        config = tomllib.loads(CARGO_CONFIG.read_text(encoding="utf-8"))
        self.assertIn("env", config, "the workspace needs a [env] section")
        entry = config["env"].get("MACOSX_DEPLOYMENT_TARGET")
        self.assertIsNotNone(entry, "MACOSX_DEPLOYMENT_TARGET must be locked")
        if isinstance(entry, dict):
            self.assertEqual(entry.get("value"), "12.0")
            self.assertIs(entry.get("force"), True, "an inherited target must be overridden")
        else:
            self.assertEqual(entry, "12.0")


if __name__ == "__main__":
    unittest.main()
