# bmcview — protocol specification (Phase 0)

Derived from carlo (commit `7182cd9`, read-only) plus a
read-only Redfish survey of the three test BMCs. No code was written in this
phase. The specification is split per protocol family; this file is the entry
point, the cross-family summary and the list of deliberate deviations from
carlo.

| Part | Content |
|---|---|
| [`spec/common-core.md`](spec/common-core.md) | session lifecycle, SCSI CD-ROM target (`ScsiCd`), ISO image, Redfish, credentials — what to port, what to drop |
| [`spec/dell-idrac.md`](spec/dell-idrac.md) | Dell iDRAC9/10 (RFB over websocket); iDRAC8 pointer |
| [`spec/ami-megarac.md`](spec/ami-megarac.md) | AMI MegaRAC SP-X (Gigabyte, ASUS, ASRock Rack): IVTP, ASPEED codec, IUSB HID, `/cd-server` |
| [`spec/supermicro-aten.md`](spec/supermicro-aten.md) | Supermicro/ATEN: insyde-RFB, AST2100 codec, TCP :623 media |

Each part has the same sections: identification, authentication, KVM
transport, video, input, virtual media, quirks, open questions — every claim
with a `path:line` reference into carlo and an evidence marker (verified live
by carlo / code only / inferred).

## 1. Who decodes the video in carlo?

| Family | Decoder in carlo | Consequence for bmcview |
|---|---|---|
| AMI MegaRAC | **Vendor JS**: `bmc_kvm/decode_worker.js` (AMI, from the H5 viewer), run in a browser Web Worker (live) and under `py_mini_racer` (stills) | Rust re-implementation from the RE in `ami-megarac.md` §4; the JS run under V8 is the pixel reference |
| Supermicro ATEN | **Vendor JS**: `bmc_kvm/ast2100.js` (minified), browser + `py_mini_racer` | Rust re-implementation from `supermicro-aten.md` §4; same reference method |
| Dell iDRAC9/10 | **carlo itself** (`dell_rfb_capture.py`): RFB Raw + CopyRect, 32-bit B,G,R,X | straight port |
| Dell iDRAC8 | Vendor JS (DVC decoder, `dell_decoder.py`) | separate variant, no test BMC (D-009) |

So for two of the three families carlo contains no decoder of its own. The
vendor JS is the behavioural reference only: bmcview ships no vendor code; the
Rust decoders are written from the specification and proven by pixel
comparison against the JS output on recorded streams.

## 2. Family summary

| | Dell iDRAC9/10 | AMI MegaRAC | Supermicro ATEN (X10) |
|---|---|---|---|
| Detect (unauthenticated) | `GET /sysmgmt/2015/bmc/info` has `Attributes.iDRACName` | index mentions megarac, or `h5viewercfg` → 401/403 **without following redirects** | `/cgi/login.cgi` login page markers |
| Login | `POST /sysmgmt/2015/bmc/session` (Basic → `XSRF-TOKEN`) | `POST /api/session` (cookie + CSRF token) | `POST /cgi/login.cgi` → `SID` cookie |
| Console transport | `wss://:443/vnc/vconsole?vck=<VCSID>`, RFB 3.8 + Dell `f7` messages | `wss://:443/kvm`, subprotocol `binary`, AMI IVTP (8-byte LE header) | `wss://:443/`, "RFB 055.008", security type 16 (insyde) |
| Video | Raw + CopyRect rects | ASPEED JPEG/VQ blocks, differential | AST2100 (enc. 87/88), partial block updates |
| Keyboard | `f6 <down> 00 20 <keysym BE>` | IUSB HID report in IVTP 0x01 | 18-byte insyde message with USB HID usage |
| Mouse | RFB pointer event, absolute px | IUSB absolute, 0..0x7FFF | 18-byte insyde pointer message |
| Clean leave | release keys, `f7 00 f9`, 0.3 s, close | `STOP_SESSION_IMMEDIATE (0x08)`, 0.5 s, ws close | see part §3 |
| ISO in carlo | none (API answers 501) | `/cd-server` IUSB+SCSI | TCP :623 RC4 plug-in + USB-BOT |
| ISO in bmcview | **Redfish InsertMedia** (measured available) | native `/cd-server` (Redfish VM collection empty) | native TCP :623 (Redfish license-gated) |
| System info | Redfish | Redfish | ATEN web CGI (Redfish 403) |

## 3. Variants (D-009)

A family is not one protocol. bmcview detects the variant at connect time.

- **Dell**: iDRAC8 = APCP/AVSP control + DVC video on the KVM port (carlo
  `dell_capture.py`, verified by carlo on 2.86.06 / R730xd); iDRAC9 (14G-16G)
  and iDRAC10 (17G) = the RFB console. Only iDRAC10 1.30 was ever verified —
  by carlo and by us. `ServerGen` in `/sysmgmt/2015/bmc/info` and the Redfish
  firmware version are recorded per connection. Redfish layout differs
  (iDRAC10: VirtualMedia under Systems), so resources are found by walking
  links.
- **ASPEED codecs**: see `supermicro-aten.md` §6A and `ami-megarac.md` §6A.
  carlo never identifies the SoC. Recorded reality is narrow: ATEN = one
  X10DRi keyframe (encoding 87, 4:2:0, Y_Sel 4 / UV_Sel 7, JPEG blocks only);
  AMI = one 1024×768 4:4:4 keyframe of JPEG blocks. Skip/VQ/low-JPEG/pass-2,
  the other chroma mode and other quality selectors exist only as code. Phase 4
  fixtures must be recorded to cover those branches; branches no fixture
  reaches are reported as unverified.

## 4. Deliberate deviations from carlo

| # | carlo | bmcview | Why |
|---|---|---|---|
| 1 | SP-X `prepare()` may **write** the Gigabyte single-port setting (`raw 0x32 0xb8`, `spx_capture.py:1266`) | never; no IPMI at all | brief: no BMC setting changes |
| 2 | One shared `ScsiCd`; READ(12) length little-endian for every transport (`scsi.py:167-173`) | endianness and the other quirks are per driver | LE is an AMI gadget quirk; SCSI says big-endian |
| 3 | ATEN: own lenient websocket client (ignores mask key, drops continuation/ping) | tokio-tungstenite first; a lenient codec only if the X10 proves it necessary | unknown until tested live (Phase 4) |
| 4 | ATEN Python `send_key` (standard RFB KeyEvent) | not ported | dead code; drops the session per carlo history |
| 5 | Browser relay: parking, takeover, stalled-browser detection, PNG/JPEG re-encode | dropped | no browser in between |
| 6 | Frames may be dropped under back-pressure | never drop a frame of a differential stream; request a full frame after any loss | stale blocks |
| 7 | AMI KVM path never logs the web session out | log out on leave, after the console is closed | session table fills |
| 8 | Vendor decoder bugs: ATEN clamp table too short (bright saturated pixels → 0), AMI Cr→G table = copy of Cb→G | **reproduced bit for bit** by default | acceptance is pixel identity with the reference; a "corrected colours" switch is out of scope |
| 9 | Notes say key msg `[1,keyCode,loc,down]` | code is right: HID usage `[1,hid,down]` | notes stale |

Rust-specific trap (common-core §1): dropping a future or a websocket closes
the socket **without** the vendor leave message, which leaves a lingering
console/media slot on the BMC (iDRAC ~6 min, AMI 30-40 s, ATEN CD slot until a
BMC reset). Every session therefore owns an explicit async `leave()` that all
exit paths (window close, error, app quit, timeout) run to completion.

## 5. Risks to settle first in later phases

1. Can rustls (ring, TLS 1.2/1.3 only) talk to the X10 (BMC fw 3.66, 2010s
   TLS stack)? Unknown; if it needs ciphers rustls refuses, the Supermicro
   console needs another TLS backend for that driver only.
2. ATEN websocket framing vs a strict client (deviation 3).
3. iDRAC10 mouse input was never confirmed live by carlo.
4. iDRAC raw 1920×1200 frames ≈ 9 MB; whether the server offers a cheaper
   encoding is unknown.
5. Decoder branches without fixtures (§3).
6. `InsertMedia` on iDRAC10 with an HTTP URL on the BMC network has not been
   exercised yet (carlo never did Redfish media).
