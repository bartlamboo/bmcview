#!/bin/bash
# Makes the disk image of the macOS release: the application and a link to
# /Applications to drag it onto. The opened image carries the icon of the
# application.
#
#   release/macos-dmg.sh <bmcview.app> <output.dmg>
#
# The image is not signed here; the release workflow does that.
set -euo pipefail

app="$1"
out="$2"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/stage"
mkdir "$stage"
# ditto keeps the signature and the stapled notarisation of the bundle.
ditto "$app" "$stage/bmcview.app"
ln -s /Applications "$stage/Applications"
cp "$app/Contents/Resources/bmcview.icns" "$stage/.VolumeIcon.icns"

# hdiutil on a build machine now and then answers "Resource busy".
retry() {
  local attempt
  for attempt in 1 2 3; do
    if "$@"; then
      return 0
    fi
    sleep 5
  done
  echo "failed three times: $*" >&2
  return 1
}

# Writable first: the mark "this volume has an icon of its own" is set on the
# opened volume. Then packed into the read-only image that is handed out.
rw="$work/rw.dmg"
make_rw() {
  rm -f "$rw"
  hdiutil create -volname bmcview -srcfolder "$stage" -fs HFS+ -format UDRW "$rw"
}
retry make_rw
mount="$work/mount"
mkdir "$mount"
retry hdiutil attach "$rw" -nobrowse -noautoopen -mountpoint "$mount"
# Finder information of the volume, flag kHasCustomIcon (0x0400).
xattr -wx com.apple.FinderInfo \
  "0000000000000000040000000000000000000000000000000000000000000000" "$mount"
sync
retry hdiutil detach "$mount"

pack() {
  rm -f "$out"
  hdiutil convert "$rw" -format UDZO -imagekey zlib-level=9 -o "$out"
}
retry pack
hdiutil verify "$out"
