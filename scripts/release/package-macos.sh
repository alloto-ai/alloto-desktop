#!/usr/bin/env bash
# Usage: bash scripts/release/package-macos.sh [--dry-run] (Python 3.11+)
set -euo pipefail
checker="$(dirname "${BASH_SOURCE[0]}")/check-packaging-config.py"
case "$#:${1:-}" in
  0:) exec python3 -B "$checker" --package macos ;;
  1:--dry-run) exec python3 -B "$checker" --dry-run macos ;;
  1:--help | 1:-h) echo 'Usage: bash scripts/release/package-macos.sh [--dry-run]' ;;
  *) echo 'Usage: bash scripts/release/package-macos.sh [--dry-run]' >&2; exit 2 ;;
esac
