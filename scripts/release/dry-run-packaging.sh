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

python3 scripts/release/check-packaging-config.py

pinned=0.11.8
tool_version=""
if command -v cargo >/dev/null 2>&1; then
  tool_version=$(cargo packager --version 2>/dev/null || true)
fi
if printf '%s' "$tool_version" | grep -Eq '(^|[^0-9.])0\.11\.8([^0-9.]|$)'; then
  echo "ok    cargo-packager $pinned is installed"
elif [ "$require_tool" = true ]; then
  echo "FAIL  cargo-packager $pinned is required but not installed (found: ${tool_version:-<none>})" >&2
  echo "      install with: cargo install cargo-packager --version $pinned --locked" >&2
  exit 1
else
  echo "note  cargo-packager $pinned not installed locally; CI installs it pinned"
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
