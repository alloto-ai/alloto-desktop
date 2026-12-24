#!/bin/bash
# Rebuild Alloto.icns and Alloto.ico from the two SVG files next to this script.
# Run it on a Mac only when the icon changes. Needs rsvg-convert and Python Pillow.
set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"

mkdir "$work/Alloto.iconset"
for size in 16 32 128 256 512; do
  rsvg-convert -w "$size" -h "$size" macos.svg \
    -o "$work/Alloto.iconset/icon_${size}x${size}.png"
  rsvg-convert -w "$((size * 2))" -h "$((size * 2))" macos.svg \
    -o "$work/Alloto.iconset/icon_${size}x${size}@2x.png"
done
iconutil --convert icns --output Alloto.icns "$work/Alloto.iconset"

sizes=(16 20 24 32 40 48 64 256)
for size in "${sizes[@]}"; do
  rsvg-convert -w "$size" -h "$size" windows.svg -o "$work/$size.png"
done
python3 - "$work" "${sizes[@]}" <<'PY'
import sys
from PIL import Image

work, sizes = sys.argv[1], [int(size) for size in sys.argv[2:]]
images = [Image.open(f"{work}/{size}.png").convert("RGBA") for size in sizes]
images[-1].save("Alloto.ico", sizes=[(s, s) for s in sizes], append_images=images[:-1])
PY
