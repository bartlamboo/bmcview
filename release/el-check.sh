#!/bin/bash
# Run inside a Rocky Linux container with the released binary at /b/bmcview:
# the program must start, and its window must open on a virtual display and
# still be there after twelve seconds. Used by the release workflow; see
# docs/RELEASE.md for running it by hand.
set -eu
. /etc/os-release
echo "== $PRETTY_NAME, $(ldd --version | head -1)"
/b/bmcview --version
/b/bmcview --config-dir /tmp/portable list --json
# What a desktop installation has; a container does not.
dnf -y -q --setopt=strict=0 install xorg-x11-server-Xvfb mesa-dri-drivers mesa-libGL \
  mesa-libEGL mesa-vulkan-drivers vulkan-loader libxkbcommon-x11 libX11 libXcursor libXi \
  libXrandr fontconfig >/dev/null
Xvfb :9 -screen 0 1400x900x24 >/tmp/xvfb.log 2>&1 &
sleep 2
DISPLAY=:9 /b/bmcview --config-dir /tmp/window >/tmp/window.log 2>&1 &
pid=$!
sleep 12
if ! kill -0 "$pid" 2>/dev/null; then
  echo "the window did not stay open:"
  cat /tmp/window.log
  exit 1
fi
kill "$pid"
# The line the program logs once it has a renderer to draw with.
grep -o "renderer adapter.*" /tmp/window.log
