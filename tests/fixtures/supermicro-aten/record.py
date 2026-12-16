#!/usr/bin/env python3
"""Record the console video stream of a Supermicro (ATEN) BMC as a fixture.

Writes `<out>.rects`: every video rectangle the BMC sends, in order, as its
20-byte wire header (x, y, w, h u16; encoding, mode, payload length i32; all
big-endian) followed by the payload. Nothing else is stored: no credentials,
no session id, no input events.

The expected pictures (`<out>.expect`) are produced separately by running the
vendor's browser decoder over the .rects file; that decoder is not part of
this repository.

The session handshake is reused from the carlo project (read-only import), so
this script needs a carlo checkout:

    BMCVIEW_TEST_USER=... BMCVIEW_TEST_PASS=... \
        /path/to/carlo/.venv-dev/bin/python3 record.py --carlo /path/to/carlo \
        --host 192.0.2.10 --seconds 20 --input mouse out-name

Credentials are read from the environment only. One login attempt: a failed
login ends the script (never loop on logins, the BMC blocks). The websocket is
closed with a close frame and the web session logged out on every exit path;
a leaked session blocks the BMC's single console slot.

--input:
  none   only watch (records what changes by itself)
  mouse  move the pointer along a path (no buttons)
  shift  tap Left Shift / Left Ctrl (no visible effect on most screens)
  type   tap the keys given with --keys (HID usage numbers) -- look at the
         screen first; never use this to confirm anything. Ctrl+U is sent
         at the end so nothing typed stays in the terminal's input line
         (what was echoed stays visible until the screen scrolls).
"""
import argparse
import os
import struct
import sys
import time

ENC_VIDEO = (87, 88)


def pointer(x, y, mask=0):
    return struct.pack(">BBBHH", 5, 0, mask, x, y) + bytes(11)


def key(usage, down):
    return struct.pack(">BBBHI", 4, 0, 1 if down else 0, 0, usage) + bytes(9)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out", help="output path without extension")
    ap.add_argument("--host", required=True)
    ap.add_argument("--carlo", required=True, help="path of a carlo checkout")
    ap.add_argument("--seconds", type=float, default=10.0)
    ap.add_argument("--input", choices=("none", "mouse", "shift", "type"), default="none")
    ap.add_argument("--keys", default="", help="comma separated HID usages for --input type")
    ap.add_argument("--full-every", type=float, default=0.0,
                    help="also request a full (non-incremental) update every N seconds")
    ap.add_argument("--max-bytes", type=int, default=8 << 20)
    args = ap.parse_args()

    user = os.environ.get("BMCVIEW_TEST_USER")
    password = os.environ.get("BMCVIEW_TEST_PASS")
    if not user or not password:
        sys.exit("BMCVIEW_TEST_USER / BMCVIEW_TEST_PASS not set")

    sys.path.insert(0, os.path.join(args.carlo, "server"))
    from app.core.bmc_kvm import aten_capture as ac

    keys = [int(k) for k in args.keys.split(",") if k]
    # One attempt. Any failure here (bad login, busy slot) is final.
    session = ac._AtenRfbSession(args.host, user, password, 20.0)
    recorded = 0
    stats = {"rects": 0, "empty": 0, "enc": {}, "sizes": {}}
    try:
        ws, t = session.ws, session.timeout
        out = open(args.out + ".rects", "wb")
        session._request_full()
        start = last_req = last_full = last_input = time.monotonic()
        step = 0
        while True:
            now = time.monotonic()
            if now - start >= args.seconds or recorded >= args.max_bytes:
                break
            if args.full_every and now - last_full >= args.full_every:
                session._request_full()
                last_full = last_req = now
            elif now - last_req > 0.125:
                session._req_incremental()
                last_req = now
            if args.input != "none" and now - last_input >= 0.15 and stats["rects"] > 0:
                last_input = now
                step += 1
                if args.input == "mouse":
                    w, h = session.fb_w or 1024, session.fb_h or 768
                    x = (step * 37) % max(1, w - 1)
                    y = (step * 23) % max(1, h - 1)
                    ws.send(pointer(x, y))
                elif args.input == "shift":
                    usage = 225 if step % 2 else 224
                    ws.send(key(usage, True))
                    ws.send(key(usage, False))
                elif keys:
                    usage = keys[(step - 1) % len(keys)]
                    ws.send(key(usage, True))
                    ws.send(key(usage, False))
            try:
                mt = ws.take(1, 0.03)[0]
            except ac.AtenCaptureError as e:
                if "timed out" in str(e):
                    continue
                raise
            if mt == 0:                                  # FramebufferUpdate
                ws.take(1, t)
                nrect = struct.unpack(">H", ws.take(2, t))[0]
                got = False
                for _ in range(nrect):
                    hdr = ws.take(20, t)
                    w, h = struct.unpack(">HH", hdr[4:8])
                    enc, _mode, dlen = struct.unpack(">iii", hdr[8:20])
                    data = ws.take(dlen, t) if dlen > 0 else b""
                    if dlen > 0 and enc in ENC_VIDEO:
                        out.write(hdr)
                        out.write(data)
                        recorded += 20 + dlen
                        stats["rects"] += 1
                        stats["enc"][enc] = stats["enc"].get(enc, 0) + 1
                        key_ = "%dx%d" % (w, h)
                        stats["sizes"][key_] = stats["sizes"].get(key_, 0) + 1
                        got = True
                    else:
                        stats["empty"] += 1
                if got:
                    session._req_incremental()
                    last_req = time.monotonic()
            elif mt == 4:                                # cursor position
                _x, _y, qw, qh, valid = struct.unpack(">iiiii", ws.take(20, t))
                if valid == 1:
                    ws.take(4, t)
                    ws.take(qw * qh * 2, t)
            elif mt == 57:
                ws.take(264, t)
            elif mt == 22:
                ws.take(1, t)
            elif mt == 55:
                ws.take(3, t)
            elif mt == 2:
                pass
            else:
                raise SystemExit("unknown server message type %d; stopping" % mt)
        out.close()
        if args.input == "type":
            # Drop whatever is still in the terminal's input line: Ctrl+U.
            # (Backspace alone is not enough: a console without erase-echo
            # keeps showing the characters.)
            for usage, down in ((224, True), (24, True), (24, False), (224, False)):
                ws.send(key(usage, down))
                time.sleep(0.05)
            time.sleep(0.3)
    finally:
        session.close()                                  # close frame + /cgi/logout.cgi
    print("recorded %d bytes: %r" % (recorded, stats))


if __name__ == "__main__":
    main()
