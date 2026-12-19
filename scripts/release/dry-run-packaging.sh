#!/usr/bin/env bash
# Print (never execute) the exact cargo/cargo-packager commands and artifact
# names for the prototype packaging slice.
#
# Usage:
#   bash scripts/release/dry-run-packaging.sh
#   bash scripts/release/dry-run-packaging.sh --require-tool
#   bash scripts/release/dry-run-packaging.sh --require-binary
#
# The static config contract always runs and fails closed. `--require-tool`
# additionally fails unless `cargo packager --version` is exactly 0.11.8;
# `--require-binary` additionally fails unless the release binary exists.
# Nothing is built, packaged, signed, uploaded, or published here.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
cd "$repo_root"

require_tool=false
require_binary=false
for arg in "$@"; do
  case "$arg" in
    --require-tool) require_tool=true ;;
    --require-binary) require_binary=true ;;
    -h | --help)
      sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

# cargo-packager 0.11.8 binds CARGO_PACKAGER_SIGN_PRIVATE_KEY and
# CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD to its signing config
# (crates/packager/src/cli/mod.rs and crates/packager/src/cli/signer/sign.rs).
# Any inherited value would make a real packaging run sign outputs, so this
# prototype refuses to continue instead of silently signing.
if [ "${CARGO_PACKAGER_SIGN_PRIVATE_KEY+set}" = set ]; then
  echo "error: refusing to continue: CARGO_PACKAGER_SIGN_PRIVATE_KEY is set; unset it (this prototype never signs)" >&2
  exit 1
fi
if [ "${CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD+set}" = set ]; then
  echo "error: refusing to continue: CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD is set; unset it (this prototype never signs)" >&2
  exit 1
fi
# Keep the build output at the repo's target/ so the config's binariesDir and
# outDir stay pinned; a cross target would move the binary to target/<triple>/.
if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  echo "error: refusing to continue: CARGO_BUILD_TARGET is set; native packaging requires the default target" >&2
  exit 1
fi

python3 scripts/release/check-packaging-config.py

pinned=0.11.8
tool_version=""
tool_ok=false
if command -v cargo >/dev/null 2>&1; then
  if tool_version=$(cargo packager --version 2>/dev/null); then
    case "$tool_version" in
      "cargo packager $pinned" | "cargo-packager $pinned" | "cargo-packager-cli $pinned") tool_ok=true ;;
    esac
  fi
fi
if [ "$tool_ok" = true ]; then
  echo "ok    cargo-packager $pinned is installed (exact, no pre-release)"
elif [ "$require_tool" = true ]; then
  echo "FAIL  exactly cargo-packager $pinned (no rc/beta/alpha) is required; found: ${tool_version:-<none>}" >&2
  echo "      install with: cargo install cargo-packager --version $pinned --locked" >&2
  exit 1
else
  echo "note  exact cargo-packager $pinned not installed locally; CI installs it pinned"
fi

version=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["version"])' packaging/macos/Packager.toml)
mac_out="target/packager/macos"
win_out="target/packager/windows"
mac_app="$mac_out/Alloto.app"
mac_tar="$mac_out/Alloto.app.tar.gz"
mac_dmg="${mac_out}/Alloto_${version}_<arch>.dmg"
mac_exe="target/release/alloto-desktop"
win_exe="target/release/alloto-desktop.exe"
win_setup="${win_out}/alloto-desktop_${version}_<x64|arm64>-setup.exe"

cat <<EOF

Planned artifacts (no network, no secrets, no publication):
  macOS arm64/x64 : ${mac_app}, ${mac_dmg}
  updater payload : ${mac_tar} (staged unsigned; the signing helper is a separate slice)
  Windows x64/arm64: ${win_setup}

Planned commands:
  [build]      cargo build --locked --release -p alloto-desktop
  [mac config] cargo packager --config packaging/macos/Packager.toml --formats app,dmg
  [mac stage]  tar -czf ${mac_tar} -C ${mac_out} Alloto.app
  [win config] cargo packager --config packaging/windows/Packager.toml --formats nsis

Signing: out of scope for this slice (no Minisign key, no detached signature).
Env: inherited signing variables are refused; CARGO_TARGET_DIR is pinned to target/.

Host rules:
  macOS arm64 : macos-15
  macOS x64   : macos-15-intel
  Windows x64 : windows-2022
  Windows ARM : windows-11-arm
EOF

if [ "$require_binary" = true ]; then
  status=0
  if [ "$(uname -s)" = "Darwin" ]; then
    if [ -f "$mac_exe" ]; then
      echo "ok    release binary present: $mac_exe"
    else
      echo "FAIL  release binary missing: $mac_exe" >&2
      status=1
    fi
  else
    if [ -f "$win_exe" ]; then
      echo "ok    release binary present: $win_exe"
    else
      echo "FAIL  release binary missing: $win_exe" >&2
      status=1
    fi
  fi
  exit "$status"
fi

echo "ok    dry run complete; nothing was built, packaged, signed, uploaded, or published"
