#!/usr/bin/env python3
"""Record a raw AMI MegaRAC KVM video stream for the decoder fixtures.

Developer tool, not part of the build or the tests. It borrows the session
handshake from the carlo project (read-only import), opens one KVM session,
saves every video frame exactly as it came off the wire and leaves the BMC
the way the vendor viewer does.

Output: a frame container, repeated

    [u32 LE length][86-byte frame header][compressed data]

in stream order (the stream is differential, so order matters). Nothing else
is written: no credentials, no session tokens, no addresses.

Usage:

    export BMCVIEW_TEST_USER=... BMCVIEW_TEST_PASS=...   # from your own env file
    export CARLO_SERVER_DIR=<carlo checkout>/server
    <carlo venv>/bin/python3 record.py --host <bmc-ip> --out seq.bin \
        [--seconds 10] [--max-frames 200] [--mouse] [--tap shift] [--full-at 5]

Input sent to the host is limited to what cannot change anything: absolute
pointer moves without buttons (--mouse) and taps of a lone modifier key
(--tap shift|ctrl). There is deliberately no way to send any other key or a
mouse button from here.
"""

import argparse
import os
import struct
import sys
import time

# The `server/` directory of a carlo checkout (only read, never changed).
CARLO_SERVER = os.environ.get("CARLO_SERVER_DIR")
if not CARLO_SERVER:
    sys.exit("set CARLO_SERVER_DIR to the server/ directory of a carlo checkout")
sys.path.insert(0, CARLO_SERVER)

from app.core.bmc_kvm import spx_capture as spx  # noqa: E402

HEADER_LEN = 86
MODIFIERS = {"shift": 225, "ctrl": 224}  # USB HID usages (left-hand keys)


class RecordingSession(spx._SpxIvtpSession):
    """The carlo session, but keeping each frame's header bytes verbatim
    (carlo parses the header into a dict and drops the raw bytes)."""

    def _init_state(self, ip, timeout):
        super()._init_state(ip, timeout)
        self.raw_frames = []
        self._raw_head = None

    def _on_video_packet(self, body):
        starting = self._vframe is None
        if starting and len(body) >= 2 + HEADER_LEN:
            self._raw_head = bytes(body[2 : 2 + HEADER_LEN])
        frame = super()._on_video_packet(body)
        if frame is not None and self._raw_head is not None:
            _header, payload = frame
            self.raw_frames.append(self._raw_head + bytes(payload))
        if self._vframe is None:
            self._raw_head = None
        return frame


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", required=True, help="BMC address")
    ap.add_argument("--out", required=True, help="container file to write")
    ap.add_argument("--seconds", type=float, default=10.0)
    ap.add_argument("--max-frames", type=int, default=400)
    ap.add_argument("--max-bytes", type=int, default=6_000_000)
    ap.add_argument("--mouse", action="store_true",
                    help="move the pointer (no buttons) while recording")
    ap.add_argument("--tap", action="append", default=[], choices=sorted(MODIFIERS),
                    help="tap this lone modifier key once per second")
    ap.add_argument("--full-at", type=float, action="append", default=[],
                    help="request a complete screen this many seconds in")
    args = ap.parse_args()

    user = os.environ.get("BMCVIEW_TEST_USER")
    password = os.environ.get("BMCVIEW_TEST_PASS")
    if not user or not password:
        print("BMCVIEW_TEST_USER / BMCVIEW_TEST_PASS are not set", file=sys.stderr)
        return 2

    # One login attempt, never a retry: a failed login must be looked at by
    # a person (BMCs lock accounts and block addresses).
    try:
        sess = RecordingSession(args.host, user, password, 15.0)
    except Exception as e:  # noqa: BLE001
        print(f"connect failed: {type(e).__name__}: {e}", file=sys.stderr)
        spx._drop_session(args.host, logout=True)
        return 1

    try:
        sess.s.settimeout(0.1)
        sess.set_mouse_mode(2)
        sess._send(spx._ivtp(spx.SET_BANDWIDTH,
                             struct.pack("<I", spx.BANDWIDTH_100MBPS), 0))
        start = time.monotonic()
        last_fps = last_input = 0.0
        step = 0
        pending_full = sorted(args.full_at)
        total = 0
        while True:
            now = time.monotonic() - start
            if now >= args.seconds or len(sess.raw_frames) >= args.max_frames:
                break
            if total >= args.max_bytes:
                break
            if now - last_fps >= 0.5:
                last_fps = now
                sess._send(spx._ivtp(spx.FPS_DIFF, b"", 0))
            if pending_full and now >= pending_full[0]:
                pending_full.pop(0)
                sess.request_full_frame()
            if sess.access == "full" and now - last_input >= 0.25:
                last_input = now
                step += 1
                if args.mouse:
                    # A slow diagonal sweep; mask 0 = no button pressed. The
                    # coordinates are scaled against a 1024x768 screen.
                    x = 60 + (step * 37) % 880
                    y = 50 + (step * 23) % 620
                    sess._send_mouse(0, x, y, 1024, 768, 0)
                if args.tap and step % 4 == 0:
                    usage = MODIFIERS[args.tap[(step // 4) % len(args.tap)]]
                    sess._send_key(usage, True)
                    time.sleep(0.05)
                    sess._send_key(usage, False)
            before = len(sess.raw_frames)
            try:
                sess._next_frame()
            except (spx.SpxCaptureError, OSError) as e:
                print(f"stream ended: {e}", file=sys.stderr)
                break
            for f in sess.raw_frames[before:]:
                total += len(f)
    finally:
        # Leave like the vendor viewer (STOP_SESSION_IMMEDIATE, 0.5 s, ws
        # close), then log the web session out.
        try:
            sess.close()
        finally:
            spx._drop_session(args.host, logout=True)

    with open(args.out, "wb") as out:
        for f in sess.raw_frames:
            out.write(struct.pack("<I", len(f)))
            out.write(f)
    sizes = [len(f) - HEADER_LEN for f in sess.raw_frames]
    print(f"{len(sizes)} frames, {sum(sizes)} bytes of video, access={sess.access}, "
          f"largest {max(sizes, default=0)}, stats={sess.video_stats}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
