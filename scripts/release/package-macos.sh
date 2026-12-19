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
# This slice produces unsigned payloads only. No key is read, generated, or
# printed, and nothing is signed. The updater signing/keygen helper is a
# separate slice paired with the reviewed Ed25519 wire contract; here we only
# stage Alloto.app.tar.gz so that future tooling has one canonical payload.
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

python3 scripts/release/check-packaging-config.py

config="packaging/macos/Packager.toml"
out_dir="target/packager/macos"
app="$out_dir/Alloto.app"
app_tar="$out_dir/Alloto.app.tar.gz"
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
  cargo packager --config $config --formats app,dmg
  tar -czf $app_tar -C $out_dir Alloto.app
Expected artifacts:
  $app
  $dmg
  $app_tar
Signing: out of scope for this slice (no Minisign key, no detached signature)
EOF
  exit 0
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "error: package-macos.sh must run on macOS; use --dry-run elsewhere" >&2
  exit 2
fi

tool_version=$(cargo packager --version 2>/dev/null || true)
if ! printf '%s' "$tool_version" | grep -Eq '(^|[^0-9.])0\.11\.8([^0-9.]|$)'; then
  echo "error: cargo-packager $pinned is required; found: ${tool_version:-<none>}" >&2
  echo "       install with: cargo install cargo-packager --version $pinned --locked" >&2
  exit 1
fi

if [ "$skip_build" = false ]; then
  cargo build --locked --release -p alloto-desktop
fi

cargo packager --config "$config" --formats app,dmg

if [ ! -d "$app" ]; then
  echo "error: expected app bundle was not produced: $app" >&2
  exit 1
fi

rm -f "$app_tar"
# COPYFILE_DISABLE stops AppleDouble ._ entries from leaking into the updater
# tarball when the workspace lives on a filesystem that carries xattrs.
COPYFILE_DISABLE=1 tar -czf "$app_tar" -C "$out_dir" "Alloto.app"

if [ ! -f "$app_tar" ]; then
  echo "error: updater payload was not created: $app_tar" >&2
  exit 1
fi

echo
echo "Artifacts in $out_dir:"
for file in "$app" "$app_tar" "$dmg"; do
  if [ -e "$file" ]; then
    if [ -f "$file" ]; then
      shasum -a 256 "$file"
    else
      echo "directory  $file"
    fi
  fi
done
echo "ok    packaged unsigned macOS payloads; nothing was signed, uploaded, or published"
