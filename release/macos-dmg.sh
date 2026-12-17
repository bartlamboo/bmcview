#!/bin/bash
# Makes the disk image of the macOS release: the application and a link to
# /Applications to drag it onto.
#
#   release/macos-dmg.sh <bmcview.app> <output.dmg>
#
# The image is not signed here; the release workflow does that.
set -euo pipefail

app="$1"
out="$2"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
# ditto keeps the signature and the stapled notarisation of the bundle.
ditto "$app" "$stage/bmcview.app"
ln -s /Applications "$stage/Applications"

# hdiutil on a build machine now and then answers "Resource busy".
for attempt in 1 2 3; do
  rm -f "$out"
  if hdiutil create -volname bmcview -srcfolder "$stage" -fs HFS+ \
      -format UDZO -imagekey zlib-level=9 "$out"; then
    break
  fi
  if [ "$attempt" -eq 3 ]; then
    echo "hdiutil could not make $out" >&2
    exit 1
  fi
  sleep 5
done
hdiutil verify "$out"
