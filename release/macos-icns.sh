#!/bin/bash
# Makes the macOS icon file from the 1024-pixel drawing of the icon.
#
#   release/macos-icns.sh <icon-1024.png> <output.icns>
set -euo pipefail

png="$1"
out="$2"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
set="$work/bmcview.iconset"
mkdir "$set"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$png" --out "$set/icon_${size}x${size}.png" > /dev/null
  double=$((size * 2))
  sips -z "$double" "$double" "$png" --out "$set/icon_${size}x${size}@2x.png" > /dev/null
done
iconutil --convert icns --output "$out" "$set"
test -s "$out"
