#!/usr/bin/env bash
# Tests for scripts/check-macos-minimum.sh using a fake xcrun.
#
# These use inert text fixtures that describe lipo/otool/vtool output, so they
# run on any macOS host without building or touching the desktop app.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
validator="$here/../check-macos-minimum.sh"

work=$(mktemp -d "${TMPDIR:-/tmp}/alloto-minos-test.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT INT TERM HUP

bin="$work/bin"
otool_dir="$work/otool"
vtool_dir="$work/vtool"
mkdir -p "$bin" "$otool_dir" "$vtool_dir"
touch "$work/dummy-executable"

cat >"$bin/xcrun" <<'FAKE_XCRUN'
#!/usr/bin/env bash
set -euo pipefail
command=$1
shift
case "$command" in
  lipo)
    if [ "${1:-}" = "-archs" ]; then
      if [ -z "${FAKE_ARCHS:-}" ]; then
        echo "fake lipo: cannot determine architecture" >&2
        exit 1
      fi
      printf '%s\n' "$FAKE_ARCHS"
      exit 0
    fi
    ;;
  otool)
    arch=${2:-}
    [ -n "$arch" ] || { echo "fake otool: missing arch" >&2; exit 1; }
    cat "$FAKE_OTOOL_DIR/$arch" 2>/dev/null || { echo "fake otool: no fixture for $arch" >&2; exit 1; }
    exit 0
    ;;
  vtool)
    arch=${2:-}
    [ -n "$arch" ] || { echo "fake vtool: missing arch" >&2; exit 1; }
    cat "$FAKE_VTOOL_DIR/$arch" 2>/dev/null || { echo "fake vtool: no fixture for $arch" >&2; exit 1; }
    exit 0
    ;;
esac
echo "fake xcrun: unsupported command '$command'" >&2
exit 2
FAKE_XCRUN
chmod +x "$bin/xcrun"

export FAKE_OTOOL_DIR="$otool_dir"
export FAKE_VTOOL_DIR="$vtool_dir"

header_exec='Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64        ALL  0x00     EXECUTE    18       1928   NOUNDEFS DYLDLINK PIE'

header_dylib='Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64        ALL  0x00       DYLIB    18       1928   NOUNDEFS DYLDLINK PIE'

block() {
  printf 'file (architecture %s):\nLoad command 11\n      cmd LC_BUILD_VERSION\n  cmdsize 32\n platform %s\n    minos %s\n      sdk 26.0\n   ntools 1\n     tool LD\n  version 1\n' "$1" "$2" "$3"
}

failures=0

reset_fixtures() {
  rm -f "$otool_dir"/* "$vtool_dir"/*
}

assert_case() {
  name=$1
  expected=$2
  set +e
  PATH="$bin:$PATH" bash "$validator" "$work/dummy-executable" >"$work/out" 2>&1
  actual=$?
  set -e
  if [ "$actual" -eq "$expected" ]; then
    echo "ok - $name (exit $actual)"
  else
    echo "not ok - $name (expected exit $expected, got $actual)"
    sed 's/^/  /' "$work/out"
    failures=$((failures + 1))
  fi
}

# Positive: thin arm64, minos written as 12.0.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
block arm64 MACOS 12.0 >"$vtool_dir/arm64"
export FAKE_ARCHS=arm64
assert_case 'thin arm64 with macOS minos 12.0 passes' 0

# Positive: universal binary, minos written as 12.0.0.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/x86_64"
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
block x86_64 MACOS 12.0.0 >"$vtool_dir/x86_64"
block arm64 MACOS 12.0.0 >"$vtool_dir/arm64"
export FAKE_ARCHS='x86_64 arm64'
assert_case 'universal binary with every slice at 12.0.0 passes' 0

# Positive: a bare major version is equivalent to 12.0.0.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
block arm64 MACOS 12 >"$vtool_dir/arm64"
export FAKE_ARCHS=arm64
assert_case 'minos 12 is equivalent to 12.0.0' 0

# Negative: one slice requires a newer macOS.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/x86_64"
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
block x86_64 MACOS 12.0 >"$vtool_dir/x86_64"
block arm64 MACOS 13.0 >"$vtool_dir/arm64"
export FAKE_ARCHS='x86_64 arm64'
assert_case 'a newer minos on one slice fails' 1

# Negative: not an executable.
reset_fixtures
printf '%s\n' "$header_dylib" >"$otool_dir/arm64"
block arm64 MACOS 12.0 >"$vtool_dir/arm64"
export FAKE_ARCHS=arm64
assert_case 'a dylib slice is rejected' 1

# Negative: explicit target platform must be macOS.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
block arm64 IOS 12.0 >"$vtool_dir/arm64"
export FAKE_ARCHS=arm64
assert_case 'a non-macOS platform is rejected' 1

# Negative: missing LC_BUILD_VERSION.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
: >"$vtool_dir/arm64"
export FAKE_ARCHS=arm64
assert_case 'a missing LC_BUILD_VERSION block fails' 1

# Negative: conflicting blocks in one slice.
reset_fixtures
printf '%s\n' "$header_exec" >"$otool_dir/arm64"
{ block arm64 MACOS 12.0; block arm64 MACOS 12.1; } >"$vtool_dir/arm64"
export FAKE_ARCHS=arm64
assert_case 'conflicting LC_BUILD_VERSION blocks fail' 1

# Negative: the tool itself fails.
reset_fixtures
export FAKE_ARCHS=''
assert_case 'a lipo tool error fails' 1

# Usage error: no executable argument.
set +e
PATH="$bin:$PATH" bash "$validator" >"$work/out" 2>&1
usage_exit=$?
set -e
if [ "$usage_exit" -eq 2 ]; then
  echo 'ok - a missing argument is a usage error (exit 2)'
else
  echo "not ok - a missing argument should exit 2, got $usage_exit"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures macOS minimum test(s) failed" >&2
  exit 1
fi
echo 'all macOS minimum tests passed'
