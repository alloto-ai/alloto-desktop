#!/usr/bin/env bash
# Static/offline tests for the dry-run packaging entry points.
#
# No build, package, sign, network, or upload happens. A fake executable reports a
# missing, exact, pre-release, and failing cargo-packager so the pin check and
# the inherited-signing refusal can be exercised without the real tool.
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

python_dir=$(dirname "$(command -v python3)")
# Keep the real Python (tomllib) and coreutils, but not the user's cargo dir.
base_path="$python_dir:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

write_fake_packager() {
  local mode=$1
  cat >"$fake_bin/cargo-packager" <<FAKE_PACKAGER
#!/usr/bin/env bash
if [ "\$#" -eq 1 ] && [ "\$1" = "--version" ]; then
  case "$mode" in
    exact) echo "cargo-packager 0.11.8"; exit 0 ;;
    rc) echo "cargo-packager 0.11.8-rc.1"; exit 0 ;;
    exact-but-fail) echo "cargo-packager 0.11.8"; exit 1 ;;
    missing) echo "error: no such command: packager" >&2; exit 1 ;;
  esac
fi
exit 1
FAKE_PACKAGER
  chmod +x "$fake_bin/cargo-packager"
}

fake_bin="$work/bin"
mkdir -p "$fake_bin"
# A Cargo alias could print the right version while dispatching elsewhere.
printf '#!/bin/sh\necho "cargo packager 0.11.8"\n' >"$fake_bin/cargo"
chmod +x "$fake_bin/cargo"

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

# 2. Exact tool probe: missing, exact, rc, and a failing exact-looking command.
write_fake_packager missing
if PATH="$fake_bin:$base_path" \
  bash scripts/release/dry-run-packaging.sh --require-tool >"$work/notool.txt" 2>&1; then
  fail "--require-tool passed without cargo-packager"
fi
grep -q 'exactly cargo-packager 0.11.8' "$work/notool.txt" || fail "missing exact tool-pin error"

write_fake_packager exact
PATH="$fake_bin:$base_path" \
  bash scripts/release/dry-run-packaging.sh --require-tool >"$work/exact.txt" 2>&1 \
  || fail "exact cargo-packager 0.11.8 was rejected"

write_fake_packager rc
if PATH="$fake_bin:$base_path" \
  bash scripts/release/dry-run-packaging.sh --require-tool >"$work/rc.txt" 2>&1; then
  fail "a pre-release cargo-packager was accepted"
fi
grep -q '0.11.8-rc.1' "$work/rc.txt" || fail "no pre-release diagnostic"

write_fake_packager exact-but-fail
if PATH="$fake_bin:$base_path" \
  bash scripts/release/dry-run-packaging.sh --require-tool >"$work/fail.txt" 2>&1; then
  fail "a nonzero cargo packager --version exit was accepted"
fi

# 3. package-macos.sh --dry-run prints its plan and creates nothing.
bash scripts/release/package-macos.sh --dry-run >"$work/pkg.txt" 2>&1
grep -q 'Would run (no build, package, sign, upload, or publication)' "$work/pkg.txt" || fail "package dry-run plan missing"
grep -q 'Alloto_<version>_<arch>.app.tar.gz' "$work/pkg.txt" || fail "updater payload not named"
grep -q 'configured 128 MiB trial ceiling' "$work/pkg.txt" || fail "payload size evidence step missing from plan"
grep -q 'Signing: out of scope' "$work/pkg.txt" || fail "signing must be out of scope"
grep -q 'check-macos-minimum.sh' "$work/pkg.txt" || fail "D0 minimum check missing from plan"
if [ "$had_out" = false ] && [ -e target/packager ]; then
  fail "package --dry-run created target/packager"
fi

# 4. Inherited signing/build-target variables are refused, never ignored.
if CARGO_PACKAGER_SIGN_PRIVATE_KEY=dummy \
  bash scripts/release/package-macos.sh --dry-run >"$work/signkey.txt" 2>&1; then
  fail "package-macos accepted CARGO_PACKAGER_SIGN_PRIVATE_KEY"
fi
grep -q 'CARGO_PACKAGER_SIGN_PRIVATE_KEY is set' "$work/signkey.txt" || fail "no signing-key refusal"

if CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD=dummy \
  bash scripts/release/dry-run-packaging.sh >"$work/signpw.txt" 2>&1; then
  fail "dry-run accepted CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD"
fi
grep -q 'CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD is set' "$work/signpw.txt" || fail "no signing-password refusal"

if CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu \
  bash scripts/release/package-macos.sh --dry-run >"$work/target.txt" 2>&1; then
  fail "package-macos accepted CARGO_BUILD_TARGET"
fi
grep -q 'CARGO_BUILD_TARGET is set' "$work/target.txt" || fail "no build-target refusal"

# 5. Unknown flags are rejected instead of ignored.
if bash scripts/release/dry-run-packaging.sh --nonsense >"$work/bad.txt" 2>&1; then
  fail "dry-run accepted an unknown flag"
fi
if bash scripts/release/package-macos.sh --nonsense >"$work/bad2.txt" 2>&1; then
  fail "package-macos accepted an unknown flag"
fi

echo "PASS: dry-run planning, exact tool pinning, env refusal, and argument rejection are inert"
