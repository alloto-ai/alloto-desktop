#!/usr/bin/env bash
# Build and package the macOS prototype payloads with cargo-packager 0.11.8.
#
# Usage:
#   bash scripts/release/package-macos.sh [--dry-run] [--skip-build]
#
# Produces, under target/packager/macos/:
#   Alloto.app                      (packaged application bundle)
#   Alloto_<version>_<arch>.dmg     (drag-to-Applications installer)
#   Alloto.app.tar.gz               (updater payload, always staged here)
#
# The actual release binary is checked by the D0 minimum helper before it is
# packaged, and every expected artifact (including the DMG) is required; a
# missing DMG is a hard failure, not a silent omission.
#
# This slice produces unsigned payloads only. The updater signing/keygen helper
# is a separate slice paired with the reviewed Ed25519 wire contract, so this
# script refuses inherited cargo-packager signing variables and rejects any
# unexpected .sig output. No key is read, generated, or printed.
#
# No upload, release, tag, or publication happens here. `--dry-run` only checks
# the static config and prints the plan; it works on any host.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
cd "$repo_root"

pinned=0.11.8
dry_run=false
skip_build=false
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=true ;;
    --skip-build) skip_build=true ;;
    -h | --help)
      sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
# Any inherited value would make the real packaging run sign outputs; refuse
# instead of silently signing.
if [ "${CARGO_PACKAGER_SIGN_PRIVATE_KEY+set}" = set ]; then
  echo "error: refusing to package: CARGO_PACKAGER_SIGN_PRIVATE_KEY is set; unset it (this prototype never signs)" >&2
  exit 1
fi
if [ "${CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD+set}" = set ]; then
  echo "error: refusing to package: CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD is set; unset it (this prototype never signs)" >&2
  exit 1
fi
# Pin the build output to the repo's target/ so the config's binariesDir and
# outDir always agree; a cross target would move the binary under target/<triple>/.
if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  echo "error: refusing to package: CARGO_BUILD_TARGET is set; use the native target" >&2
  exit 1
fi
export CARGO_TARGET_DIR="$repo_root/target"

python3 scripts/release/check-packaging-config.py

config="packaging/macos/Packager.toml"
out_dir="$CARGO_TARGET_DIR/packager/macos"
app="$out_dir/Alloto.app"
app_tar="$out_dir/Alloto.app.tar.gz"
exe="$CARGO_TARGET_DIR/release/alloto-desktop"
version=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["version"])' "$config")

case "$(uname -m)" in
  arm64) arch=aarch64 ;;
  x86_64) arch=x64 ;;
  *) arch="<unsupported:$(uname -m)>" ;;
esac
dmg="$out_dir/Alloto_${version}_${arch}.dmg"

if [ "$dry_run" = true ]; then
  cat <<EOF
Would run (no build, package, sign, upload, or publication):
  cargo build --locked --release -p alloto-desktop
  bash scripts/check-macos-minimum.sh $exe
  cargo packager --config $config --formats app,dmg
  tar -czf $app_tar -C $out_dir Alloto.app
Expected artifacts (all required):
  $app
  $dmg
  $app_tar
Signing: out of scope for this slice (no Minisign key, no detached signature)
Env: inherited signing variables refused; CARGO_TARGET_DIR pinned to $CARGO_TARGET_DIR
EOF
  exit 0
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "error: package-macos.sh must run on macOS; use --dry-run elsewhere" >&2
  exit 2
fi

tool_version=""
tool_ok=false
if command -v cargo >/dev/null 2>&1; then
  if tool_version=$(cargo packager --version 2>/dev/null); then
    case "$tool_version" in
      "cargo packager $pinned" | "cargo-packager $pinned" | "cargo-packager-cli $pinned") tool_ok=true ;;
    esac
  fi
fi
if [ "$tool_ok" != true ]; then
  echo "error: exactly cargo-packager $pinned (no rc/beta/alpha) is required; found: ${tool_version:-<none>}" >&2
  echo "       install with: cargo install cargo-packager --version $pinned --locked" >&2
  exit 1
fi

if [ "$skip_build" = false ]; then
  cargo build --locked --release -p alloto-desktop
fi

if [ ! -f "$exe" ]; then
  echo "error: expected release binary is missing: $exe" >&2
  exit 1
fi
bash scripts/check-macos-minimum.sh "$exe"

# Clean the whole output directory so stale artifacts from an earlier run can
# never be selected as this run's DMG or updater payload.
rm -rf "$out_dir"

cargo packager --config "$config" --formats app,dmg

status=0
if [ ! -d "$app" ]; then
  echo "error: expected app bundle was not produced: $app" >&2
  status=1
fi
if [ ! -f "$dmg" ]; then
  echo "error: expected DMG was not produced: $dmg" >&2
  status=1
fi

# COPYFILE_DISABLE stops AppleDouble ._ entries from leaking into the updater
# tarball when the workspace lives on a filesystem that carries xattrs.
if [ "$status" -eq 0 ]; then
  COPYFILE_DISABLE=1 tar -czf "$app_tar" -C "$out_dir" "Alloto.app"
fi
if [ ! -f "$app_tar" ]; then
  echo "error: updater payload was not created: $app_tar" >&2
  status=1
fi

# Signing is out of scope. The env guard above makes cargo-packager sign
# nothing; reject any .sig anyway so an unexpected signer cannot hide here.
sig_file=$(find "$out_dir" -type f -name '*.sig' -print -quit)
if [ -n "$sig_file" ]; then
  echo "error: unexpected signature artifact under $out_dir; this prototype must not sign: $sig_file" >&2
  status=1
fi

if [ "$status" -ne 0 ]; then
  exit 1
fi

echo
echo "Artifacts in $out_dir:"
shasum -a 256 "$app_tar" "$dmg"
echo "directory  $app"
echo "ok    packaged unsigned macOS payloads; nothing was signed, uploaded, or published"
