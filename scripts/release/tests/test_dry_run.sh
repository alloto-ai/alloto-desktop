#!/usr/bin/env bash
# Static/offline tests for the dry-run packaging entry points.
#
# No build, package, sign, network, or upload happens. A fake cargo reports a
# missing/wrong cargo-packager so the pin check can be exercised without the
# real tool installed.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../../.." && pwd)
cd "$repo_root"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

work=$(mktemp -d "${TMPDIR:-/tmp}/alloto-dryrun-test.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT INT TERM HUP

had_out=false
[ -e target/packager ] && had_out=true

# 1. Happy-path dry run prints the plan and creates nothing.
bash scripts/release/dry-run-packaging.sh >"$work/dry.txt" 2>&1
grep -q 'PASS  packaging configs' "$work/dry.txt" || fail "config contract did not pass"
grep -q 'cargo build --locked --release' "$work/dry.txt" || fail "build command missing"
grep -q 'packaging/macos/Packager.toml' "$work/dry.txt" || fail "macOS config missing"
grep -q 'packaging/windows/Packager.toml' "$work/dry.txt" || fail "Windows config missing"
grep -q 'dry run complete' "$work/dry.txt" || fail "dry-run completion line missing"
if [ "$had_out" = false ] && [ -e target/packager ]; then
  fail "dry run created target/packager"
fi

# 2. --require-tool fails when cargo-packager is unavailable.
fake_bin="$work/bin"
mkdir -p "$fake_bin"
cat >"$fake_bin/cargo" <<'FAKE_CARGO'
#!/usr/bin/env bash
if [ "${1:-}" = "packager" ]; then
  echo "error: no such command: packager" >&2
  exit 1
fi
exit 1
FAKE_CARGO
chmod +x "$fake_bin/cargo"
python_dir=$(dirname "$(command -v python3)")
# Keep the real Python (tomllib) and coreutils, but not the user's cargo dir.
fake_path="$fake_bin:$python_dir:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
if PATH="$fake_path" \
  bash scripts/release/dry-run-packaging.sh --require-tool >"$work/notool.txt" 2>&1; then
  fail "--require-tool passed without cargo-packager"
fi
grep -q '0.11.8 is required' "$work/notool.txt" || fail "missing tool-pin error"

# 3. package-macos.sh --dry-run prints its plan and creates nothing.
bash scripts/release/package-macos.sh --dry-run >"$work/pkg.txt" 2>&1
grep -q 'Would run (no build, package, sign, upload, or publication)' "$work/pkg.txt" || fail "package dry-run plan missing"
grep -q 'Alloto.app.tar.gz' "$work/pkg.txt" || fail "updater payload not named"
grep -q 'Signing: out of scope' "$work/pkg.txt" || fail "signing must be out of scope"
if [ "$had_out" = false ] && [ -e target/packager ]; then
  fail "package --dry-run created target/packager"
fi

# 4. Unknown flags are rejected instead of ignored.
if bash scripts/release/dry-run-packaging.sh --nonsense >"$work/bad.txt" 2>&1; then
  fail "dry-run accepted an unknown flag"
fi
if bash scripts/release/package-macos.sh --nonsense >"$work/bad2.txt" 2>&1; then
  fail "package-macos accepted an unknown flag"
fi

echo "PASS: dry-run planning, tool pinning, and argument rejection are inert"
