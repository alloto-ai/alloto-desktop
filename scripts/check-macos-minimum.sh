#!/usr/bin/env bash
# Fail-closed macOS minimum check for a built binary.
#
# Usage:
#   bash scripts/check-macos-minimum.sh <executable>
#
# Uses the standard Xcode command-line tools (xcrun lipo/otool/vtool) to read
# the binary itself. Every Mach-O slice must:
#   * be a Mach-O executable (filetype EXECUTE), and
#   * carry a macOS LC_BUILD_VERSION block whose minos is exactly 12.0.0.
#
# Missing or conflicting LC_BUILD_VERSION blocks, a non-macOS platform, a
# non-executable slice, and any tool error all fail. The script never reads
# MACOSX_DEPLOYMENT_TARGET: the linker output is the source of truth.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <executable>" >&2
  exit 2
fi
executable=$1
if [ ! -f "$executable" ]; then
  echo "error: not a regular file: $executable" >&2
  exit 2
fi

# macOS ships bash 3.2, so keep this script free of bash 4 features.
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/alloto-macos-minimum.XXXXXX")
cleanup() { rm -rf "$tmpdir"; }
trap cleanup EXIT INT TERM HUP

if ! architectures=$(xcrun lipo -archs "$executable" 2>"$tmpdir/lipo.err"); then
  echo "FAIL: xcrun lipo -archs failed for $executable" >&2
  sed 's/^/  /' "$tmpdir/lipo.err" >&2 || true
  exit 1
fi
architectures=$(printf '%s' "$architectures" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
if [ -z "$architectures" ]; then
  echo "FAIL: no Mach-O architectures found in $executable" >&2
  exit 1
fi

# Normalize "12", "12.0" and "12.0.0" to "12.0.0". Reject anything else.
normalize_version() {
  local raw=$1 major minor patch extra
  IFS=. read -r major minor patch extra <<<"$raw"
  [ -z "${extra:-}" ] || return 1
  major=${major:-0}
  minor=${minor:-0}
  patch=${patch:-0}
  case "$major" in '' | *[!0-9]*) return 1 ;; esac
  case "$minor" in '' | *[!0-9]*) return 1 ;; esac
  case "$patch" in '' | *[!0-9]*) return 1 ;; esac
  printf '%d.%d.%d' "$((10#$major))" "$((10#$minor))" "$((10#$patch))"
}

status=0
for arch in $architectures; do
  if ! header=$(xcrun otool -arch "$arch" -hv "$executable" 2>"$tmpdir/$arch.otool.err"); then
    echo "FAIL: $arch: xcrun otool -hv failed" >&2
    sed 's/^/  /' "$tmpdir/$arch.otool.err" >&2 || true
    status=1
    continue
  fi
  filetype=$(printf '%s\n' "$header" | awk '$1 ~ /^MH_(MAGIC|CIGAM)/ {print $5; exit}')
  if [ "$filetype" != "EXECUTE" ]; then
    echo "FAIL: $arch: Mach-O filetype is '${filetype:-unknown}', required EXECUTE" >&2
    status=1
    continue
  fi

  if ! build=$(xcrun vtool -arch "$arch" -show-build "$executable" 2>"$tmpdir/$arch.vtool.err"); then
    echo "FAIL: $arch: xcrun vtool -show-build failed" >&2
    sed 's/^/  /' "$tmpdir/$arch.vtool.err" >&2 || true
    status=1
    continue
  fi

  printf '%s\n' "$build" | awk '$1 == "platform" {print $2}' >"$tmpdir/$arch.platforms"
  printf '%s\n' "$build" | awk '$1 == "minos" {print $2}' >"$tmpdir/$arch.minoses"
  platform_count=$(wc -l <"$tmpdir/$arch.platforms" | tr -d ' ')
  minos_count=$(wc -l <"$tmpdir/$arch.minoses" | tr -d ' ')

  if [ "$platform_count" -eq 0 ]; then
    echo "FAIL: $arch: no LC_BUILD_VERSION platform/minos block found" >&2
    status=1
    continue
  fi
  if [ "$platform_count" -ne "$minos_count" ]; then
    echo "FAIL: $arch: malformed LC_BUILD_VERSION output ($platform_count platforms, $minos_count minos)" >&2
    status=1
    continue
  fi

  paste "$tmpdir/$arch.platforms" "$tmpdir/$arch.minoses" >"$tmpdir/$arch.blocks"
  block=0
  slice_ok=1
  while read -r platform minos; do
    block=$((block + 1))
    if [ "$platform" != "MACOS" ]; then
      echo "FAIL: $arch: LC_BUILD_VERSION block $block platform is '$platform', required MACOS" >&2
      slice_ok=0
      continue
    fi
    if ! normalized=$(normalize_version "$minos"); then
      echo "FAIL: $arch: LC_BUILD_VERSION block $block has an unparseable minos '$minos'" >&2
      slice_ok=0
      continue
    fi
    if [ "$normalized" != "12.0.0" ]; then
      echo "FAIL: $arch: LC_BUILD_VERSION block $block minos is $normalized, required 12.0.0" >&2
      slice_ok=0
      continue
    fi
    echo "  $arch: LC_BUILD_VERSION block $block platform MACOS minos $normalized"
  done <"$tmpdir/$arch.blocks"

  if [ "$slice_ok" -ne 1 ]; then
    status=1
  fi
done

if [ "$status" -eq 0 ]; then
  echo "PASS: every Mach-O executable slice requires exactly macOS 12.0.0"
  exit 0
fi
echo "FAIL: the binary does not satisfy the macOS 12.0 minimum" >&2
exit 1
