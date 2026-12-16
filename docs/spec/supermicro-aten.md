# Supermicro / ATEN — protocol spec (flavor `aten`)

Scope: what `bmcview` needs to re-implement the Supermicro/ATEN **remote console**
(video + keyboard/mouse) and **ISO virtual media** natively, derived from Carlo at
commit `7182cd9`. Reference hardware: Supermicro **X10DRi**, BMC firmware **3.66**
(`server/app/core/bmc_kvm/aten_capture.py:10-12`; test BMC: 192.0.2.207).

Conventions (same as the sibling specs):
- Paths are relative to the carlo repository root. A bare `:N` refers to the file most
  recently named in the same sentence / table row / table. Default file when none
  is named: §1–§2 `server/app/core/bmc_flavors.py`, §3 and §5
  `server/app/core/bmc_kvm/aten_capture.py`, §4 `server/app/core/bmc_kvm/ast2100.js`,
  §6 `server/app/core/bmc_vmedia/aten_transport.py`.
- `ast2100.js:N` is a line in the **minified original** (103 lines). I re-printed it
  with the TypeScript printer into a scratch dir to read it; the scratch copy is not
  cited and not needed.
- Evidence markers: **[live]** = carlo code/notes/commit message says it was verified
  against a real BMC; **[analysis]** = I derived it by reading the vendor JS and
  running it offline in node on the repo fixture (no network, reproducible);
  **inferred** / **unverified** = hypothesis, treat as such.
- Credentials are never reproduced: `<user>` / `<password>` (carlo reads them from
  the `ipmi` block of `server.json`, `server/app/core/redfish_telemetry.py:114-116`).
- BE = big-endian, LE = little-endian.

Primary sources:

| File | Role |
|---|---|
| `server/app/core/bmc_kvm/aten_capture.py` | login, websocket, RFB/insyde handshake, frame relay (`serve`), screenshot/GIF capture, close |
| `server/app/core/bmc_kvm/aten_decoder.py` | runs vendor `ast2100.js` in embedded V8 (py_mini_racer) server-side |
| `server/app/core/bmc_kvm/ast2100.js` | the **vendor** AST2100 decoder (byte-identical copies in `client/public/` and `server/app/static/spa/`, md5 `9742ed0d…`) — also carries the keysym→HID `Keymap` |
| `client/src/lib/components/KvmViewerModal.svelte` | browser decode (stateful `Ast2100`) + builds the raw insyde input messages |
| `server/app/core/bmc_vmedia/aten_transport.py` + `aten_plugin_body.bin` | virtual media: TCP, RC4 plug-in, USB-BOT |
| `server/app/core/bmc_flavors.py` (`AtenFlavor`, `:337-414`) | detection, `/cgi/login.cgi`, SID cookie, entry paths, logout |
| `server/app/routers/websockets.py` (`ws_kvm`, `:398-783`) | carlo's browser relay (parking, reattach full-frame) |
| `tests/unit/fixtures/bmc_kvm/aten-frame.bin/.json` | one real AST2100 keyframe from the X10DRi — **the decoder test vector** (§4.7) |
| `CLAUDE.md:713-735`, `:775-787`, `:938-948`, `:975-995` | field notes |

## 0. At a glance

| Function | Channel | Carlo status |
|---|---|---|
| KVM video | `POST /cgi/login.cgi` → SID → `wss://<ip>:443/` (subprotocol `binary`) → RFB `055.008` + insyde auth → `FramebufferUpdate` rects, encoding 87 (AST2100) | **[live]** 24–30 fps at 1024×768 (commit `3732e8f`, `ecf7562`) |
| Video decode | **vendor JS** `ast2100.js` — carlo never decodes AST2100 itself (V8 server-side, or the browser) | **[live]** "pixel-identical to the browser canvas" (commit `fac3510`) |
| KVM input | client-built 18-byte insyde `keyEvent` (type 4, **USB-HID usage**, not keysym) / `pointerEvent` (type 5, absolute) relayed verbatim | built "from the vendor source"; a live keyboard check is **not recorded** (commit `1864dea`: "Can't self-test") |
| Screenshot / GIF | same session, `FramebufferUpdateRequest` incremental=0 | **[live]** (`fac3510`, `7be0256`) |
| Virtual media | JNLP → media tokens + port (typ. TCP **623**, plaintext) → RC4-encrypted "plug-in" packet with a USB descriptor template → USB Bulk-Only CBW/CSW | **[live]** 82 SCSI cmds incl. 14 READ(10) (commit `2f9e9c7`); booting from it is **not recorded** |
| Redfish VirtualMedia | not used by carlo; X10DRi Redfish answers 403 `OemLicenseNotPassed` ("SUM DCMS OOB") on every path (measured on the test BMC) | n/a |

---

## 1. Identification

| Signal | How | Ref |
|---|---|---|
| **carlo flavor probe** | `GET https://<ip>/` (aiohttp, TLS verify off, 6 s timeout, redirects **followed** — aiohttp default, not overridden here). Requires HTTP 200; reads the first 64 KiB; gunzips if it starts `1f 8b`; lowercases; match = contains `aten international` **or** `/cgi/login.cgi`. | `:359-376`; TLS off `:676`, `server/app/routers/ipmi.py:177` |
| Example index (test fake, shape only) | `<META NAME="ATEN International Co Ltd."> … <form action="/cgi/login.cgi">` | `tests/unit/test_bmc_proxy.py:286-290` |
| DHCP | vendor-class `udhcp 1.21.1` — shared by **all** AMI/ASPEED BMCs (Gigabyte, ASUS, ASRock Rack, Supermicro); does not distinguish ATEN | `server/app/core/bmc_discovery.py:48-58` |
| Board | carlo baseline lists `chassis_product` `X10DRi` from in-band dmidecode (not from the BMC) | measured |

Detection order, first match wins: `MegaRacSpxFlavor` (index contains `megarac`)
→ **`AtenFlavor`** → `DellIdrac8Flavor` → `DellIdracFlavor` → `AsrockRackFlavor`
→ `NullFlavor` (`:654-665`; ordering rationale `:647-653`). ATEN must stay
**before** `AsrockRackFlavor`, whose catch-all probe (`/api/settings/media/h5viewercfg`
→ 200/401/403) is documented as relying on "ATEN is matched before this" (`:314-316`).

When it runs: once at host registration (`detect_flavor_name_sync`, `:668-683`,
stored as `hardware.bmc.web_flavor = "aten"`), re-probed only if missing/`unknown`
(`:611-622`). `ws_kvm` uses the stored value (`server/app/routers/websockets.py:441-466`);
the vmedia mount endpoint probes **live** on every mount
(`server/app/routers/ipmi.py:155-156`).

Notes:
- `/cgi/login.cgi` is a generic substring; the class docstring says the ATEN web
  stack also ships on "some Gigabyte, ASRock Rack and older boards" (`:338-339`).
  Only Supermicro X10DRi is verified for the KVM/vmedia protocols below.
- Docstring says the RE used "the AST2500 firmware" (`aten_capture.py:10-11`) while
  `aten_decoder.py:3` says "AST2400/2500"; which BMC SoC the X10DRi carries is not
  stated by carlo (**unverified**; it does not affect the protocol as far as carlo
  knows).

---

## 2. Authentication & web session

### 2.1 HTTP calls, in order (all `https://<ip>:443`, TLS verification off)

| # | Purpose | Request | Response used | Ref |
|---|---|---|---|---|
| 1 | Login | `POST /cgi/login.cgi`, `Content-Type: application/x-www-form-urlencoded`, body `name=<user>&pwd=<password>`. No Referer/Origin/CSRF header. | `Set-Cookie: SID=<value>`. Success = a **non-empty** `SID` cookie; carlo does not inspect the body or status (urllib raises on HTTP ≥ 400). | `aten_capture.py:186-204`; flavor variant `:378-395` |
| 2a | KVM websocket | `GET /` upgrade, `Cookie: SID=<sid>` (see §3.1) | `101` | `aten_capture.py:84-99` |
| 2b | Media tokens (vmedia only) | `GET /cgi/url_redirect.cgi?url_name=ikvm&url_type=jwsk` with the SID cookie (cookie jar) | Java Web Start JNLP XML; carlo regex-extracts every `<argument>…</argument>`; needs ≥ 6. `args[1]` = media token user, `args[2]` = media token password, `args[5]` = media TCP port. Comment: `[ip, token_user, token_pw, null, kvm_port, vm_port, …]`. | `aten_transport.py:115-133` |
| 3 | Logout | `GET /cgi/logout.cgi`, header `Cookie: SID=<sid>` | ignored; best-effort, errors swallowed | KVM `aten_capture.py:450-462`; vmedia `aten_transport.py:135-148`; flavor `:405-414` |

Other paths (used only by carlo's reverse proxy for the vendor's own web UI):
home = `/cgi/url_redirect.cgi?url_name=mainmenu`, vendor HTML5 KVM =
`/cgi/url_redirect.cgi?url_name=man_ikvm_html5_bootstrap`; `/` always serves the
login page (`:341-354`).

### 2.2 The SID cookie

- "That cookie alone is the whole session" — no CSRF token, no browser-side storage
  (`:341-345`; commit `a225f49`). The flavor injects it by **replacing** any `SID=`
  in an outgoing `Cookie` header (`:400-403`).
- The KVM websocket is "already authenticated by the SID cookie"; the RFB insyde
  auth "just identifies the RFB session" (`aten_capture.py:20-22`, `CLAUDE.md:716-717`).
- carlo logs in **fresh for every KVM connect** and every vmedia mount (no SID
  reuse), and logs out on every close/unmount. KVM and vmedia hold **separate** SIDs.
- The vmedia SID stays alive for the whole mount and is logged out after the media
  socket closes (`aten_transport.py:169`, `:212`). Whether the media channel needs
  the SID to stay valid is **unverified**.

### 2.3 Session limits (what carlo knows)

| Limit | Evidence |
|---|---|
| **One KVM session per BMC.** A second websocket upgrade is answered **HTTP 503**. | commit `0950dcb`; mapped to "KVM busy" `server/app/routers/websockets.py:655-657` |
| An **abrupt TCP close** leaves the KVM session "active until its long inactivity timeout (a fresh open then 503s)"; a WebSocket close frame + SID logout frees it at once — **[live]** "4 open/close/reopen cycles in a row, no 503". | `aten_capture.py:170-173`; commit `ecf7562` |
| A malformed input message **drops the session**, and the dropped session then lingers as "busy". | commit `1864dea` |
| Wedged KVM (503 forever) → only a cold BMC reset helps (carlo: `POST /api/hosts/{id}/bmc/reset`). | commits `30412dc`, `0950dcb` |
| Web sessions pile up if not logged out ("until the BMC's session table fills and its web API crawls then fails") — stated for SP-X and ATEN together; ATEN-specific numbers (max sessions, idle timeout) are **not recorded**. | `CLAUDE.md:990-995`; commit `3825d9f` |
| Virtual media: an unclean close wedges the single CD slot until a BMC reset. | `CLAUDE.md:989-990` |

---

## 3. KVM transport

Default file for this section: `server/app/core/bmc_kvm/aten_capture.py`.

### 3.1 Connection

| Item | Value | Ref |
|---|---|---|
| TCP | `<ip>:443` | `:81` |
| TLS | Python default context, `check_hostname=False`, `CERT_NONE`, SNI = the IP string | `:78-82` |
| Upgrade request | `GET / HTTP/1.1` · `Host: <ip>` · `Upgrade: websocket` · `Connection: Upgrade` · `Sec-WebSocket-Version: 13` · `Sec-WebSocket-Key: <random 16 B, base64>` · `Sec-WebSocket-Protocol: binary` · `Origin: https://<ip>` · `Cookie: SID=<sid>` | `:83-89` |
| Accept check | carlo only checks that the status line contains ` 101 `; it does **not** verify `Sec-WebSocket-Accept` or the echoed subprotocol. Bytes after the header block are fed to the frame decoder. | `:97-102` |
| Busy | status line `HTTP/1.1 503 …` → error text contains `503` | `:97-99` |

### 3.2 WebSocket framing (carlo's hand-rolled client)

carlo deliberately does **not** use a WebSocket library: the class docstring says
it is "tolerant of the ATEN server's loose framing (masked-frame decode, control
frames surfaced as a clean close) where a strict RFC6455 client aborts" (`:72-75`).
What the code actually does:

| Direction | Behaviour | Ref |
|---|---|---|
| C→S | Every `send()` = **one** frame: `0x82` (FIN + binary), MASK bit set, 7/16/64-bit length, random 4-byte mask key, masked payload. carlo sends exactly **one RFB message per frame**. | `:153-167` |
| S→C | Parses length/extended length; if the MASK bit is set it **skips the 4-byte key but does not unmask** the payload. Opcodes 1 and 2 → payload appended to the RFB byte stream; opcode 8 → error "server closed KVM websocket: <payload>"; **all other opcodes (0 = continuation, 9 = ping, 10 = pong) are silently dropped** (no pong is sent). | `:104-134` |
| Reads | `take(n, timeout)` blocks until n RFB bytes are buffered; socket timeout is floored at 0.1 s. | `:136-151` |

**inferred**: since carlo's decoder skips the mask key without unmasking and works
live, the BMC either never masks or masks with an all-zero key. Together with the
"strict client aborts" remark, a plausible (unverified) reason is that the BMC sets
the MASK bit on server frames, which RFC 6455 forbids and tungstenite rejects.
Likewise, fragmented server messages would break carlo (continuation frames are
dropped), so the BMC evidently does not fragment the traffic carlo has seen. This is
the first thing to test with tokio-tungstenite (§8).

### 3.3 Handshake, byte by byte

| # | Dir | Len | Bytes / meaning | Ref |
|---|---|---|---|---|
| 1 | S→C | 12 | `52 46 42 20 30 35 35 2E 30 30 38 0A` = `"RFB 055.008\n"`. Anything else → abort. | `:54`, `:233-234` |
| 2 | C→S | 12 | the same 12 bytes echoed | `:235` |
| 3 | S→C | 1 + n | `u8 n`, then `n × u8` security types (RFB ≥ 3.7 list form). Must contain **16**. | `:236-239` |
| 4 | C→S | 1 | `0x10` (type 16 = ATEN "insyde") | `:240` |
| 5 | S→C | 24 | "challenge" — read and **ignored** | `:241` |
| 6 | C→S | 48 | insyde auth blob (table below) | `:242`, `:207-213` |
| 7 | S→C | 4 | `u32 BE` SecurityResult; **0 = OK**, anything else → abort (no reason string is read) | `:243-244` |
| 8 | C→S | 1 | ClientInit `0x01` (shared) | `:245` |
| 9 | S→C | 24 | ServerInit fixed part (table below) | `:246-248` |
| 10 | S→C | name_len | desktop name, ignored | `:249` |
| 11 | S→C | 12 | InsydeVNC extension (table below) — **must be consumed**, else it parses as a 0-rect FramebufferUpdate (`CLAUDE.md:718-719`) | `:250-252` |
| 12 | C→S | 1 | `0x19` (message type 25, "insyde cursor-pos/QC request", comment: "enable QC/video engine"); no body | `:65`, `:253` |
| 13 | C→S | 10 | FramebufferUpdateRequest, incremental = 0 (first full frame) | `serve` `:386`; capture `:301` |

Insyde auth blob (step 6):

| Off | Size | Content |
|---|---|---|
| 0 | 24 | username, UTF-8, truncated to 24 bytes, NUL-padded (no terminator if exactly 24) |
| 24 | 24 | password, UTF-8, truncated to 24 bytes, NUL-padded |

Tests: `tests/unit/test_bmc_kvm_aten_capture.py:11-26`. The same BMC credentials as
the HTTP login are used.

ServerInit fixed part (step 9):

| Off | Size | Type | Meaning | Ref |
|---|---|---|---|---|
| 0 | 2 | u16 BE | framebuffer width — a **placeholder**, not the console size (commit `3732e8f`: "ServerInit's 480x640 placeholder"; the real 1024×768 came from the rects). carlo only reuses it as the FBUR rectangle. | `:247` |
| 2 | 2 | u16 BE | framebuffer height (placeholder) | `:247` |
| 4 | 16 | — | RFB PIXEL_FORMAT — ignored | — |
| 20 | 4 | u32 BE | desktop-name length | `:248` |

InsydeVNC extension (step 11, 12 bytes):

| Off | Size | Meaning | Status |
|---|---|---|---|
| 0 | 8 | not parsed. Docstring: "SessionID + VideoEnable/KbMs/KickUser/VM flags" (`:24-25`) | layout **unverified** |
| 8 | 1 | **VideoEnable**; `0` → carlo aborts "BMC reports KVM video disabled" | `:251-252` |
| 9 | 3 | not parsed; by the docstring's ordering probably KbMs / KickUser / VM flags | **unverified** |

Not sent by carlo at any point: SetPixelFormat (0), SetEncodings (2),
ClientCutText (6), the standard 8-byte RFB KeyEvent / 6-byte PointerEvent. The BMC
streams encoding 87 without being asked.

### 3.4 Client → server messages

FramebufferUpdateRequest (10 bytes, `:255-256`, `:355-356`, `:358-367`):

| Off | Size | Type | Value |
|---|---|---|---|
| 0 | 1 | u8 | `3` |
| 1 | 1 | u8 | incremental: `0` = whole screen, `1` = changes only |
| 2 | 2 | u16 BE | x = 0 |
| 4 | 2 | u16 BE | y = 0 |
| 6 | 2 | u16 BE | w = ServerInit width (placeholder) |
| 8 | 2 | u16 BE | h = ServerInit height (placeholder) |

Message 25 (1 byte `0x19`): sent once after ServerInit (`:253`). Nothing else is
known about it.

Input messages (18 bytes each, type 4 key / type 5 pointer) are in §5.

Dead code warning: `send_key` (`:336-340`) builds the **standard** RFB KeyEvent
(`04 down 00 00 <keysym u32 BE>`, 8 bytes) and `send_pointer`/`_inject`
(`:342-353`) are unused. Commit `1864dea` records that the standard KeyEvent
"disconnected the session". Do not port `send_key`.

### 3.5 Server → client messages

| Type | carlo name | Body after the type byte | carlo handling | Ref |
|---|---|---|---|---|
| 0 | FramebufferUpdate | `u8` pad, `u16 BE` nrect, then nrect × (20-byte rect header + `dataLen` bytes) | AST2100 rects (enc 87/88, dataLen > 0) relayed/decoded; every other rect's data is read and discarded | `:264-275`, `:412-426` |
| 2 | Bell | none | ignored | `:289-290`, `:439-440` |
| 4 | cursor position/shape (insyde) | 20 bytes: `x, y, w, h, valid` as 5 × `i32 BE`; if `valid == 1`: 4 more bytes (meaning unknown) + `w·h·2` bytes pattern | skipped | `:276-282`, `:427-432` |
| 22 | "SetCursor" | 1 byte | skipped | `:64`, `:435-436` |
| 55 | "SMC" / GetMouseMode response | **3 bytes** in `serve` (`:437-438`, commit `ecf7562` "its real 3-byte body") — but **1 byte** in the capture path `_read_body` (`:286-288`) | skipped | conflict, see §7 |
| 57 | control "onMessage" | 264 bytes (`4 + 4 + 256`) | skipped | `:62`, `:283-285`, `:433-434` |
| other | — | unknown | `serve`: drops **only the type byte** and continues (`:441-444`, "the vendor client just skips it") — desyncs the stream if the message has a body; capture path: aborts (`:291`) | |

Not handled: type 1 (SetColourMapEntries) and 3 (ServerCutText).

Rect header (20 bytes; standard RFB 12 + 8 ATEN bytes):

| Off | Size | Type | Meaning | Ref |
|---|---|---|---|---|
| 0 | 2 | u16 BE | x (carlo relays it; the decoder ignores it, §4.1) | `:418` |
| 2 | 2 | u16 BE | y | |
| 4 | 2 | u16 BE | w — the **real** console width (1024 on the X10DRi) | `:270` |
| 6 | 2 | u16 BE | h | |
| 8 | 4 | i32 BE | encoding: **87** `AST2100`, **88** (carlo constant name `_ENC_AST2100_JPEG`); both go to the same decoder | `:57-58`, `:271` |
| 12 | 4 | i32 BE | "mode" — ignored; meaning unknown | `:271` |
| 16 | 4 | i32 BE | dataLen; `0` = no data ("no-signal frame", `:29-30`) | `:271-272` |

The fixture's metadata records encoding 87 (`tests/unit/fixtures/bmc_kvm/aten-frame.json`);
carlo has no recorded example of 88.

Cursor pattern **[analysis]**: `ast2100.js` contains a cursor painter
(`display_cursor`, `ast2100.js:89`) that reads 2 bytes per pixel — byte 0 low
nibble = B, high nibble = G, byte 1 low nibble = R (each `<< 4`), drawn only when
non-zero. That matches the `w·h·2` pattern size of message 4, so it is probably the
same data (**unverified**). carlo never draws the BMC cursor.

### 3.6 Pacing (`serve`, `:369-446`)

One blocking thread does all socket I/O (reads and input writes never race):

1. Send FBUR incremental=0 (`:386`).
2. Loop until `stop`:
   - forward up to 128 queued client input messages verbatim (`:390-399`);
   - if more than `1/idle_fps` s (default 8 fps → 125 ms) since the last request,
     send FBUR incremental=1 (`:400-406`);
   - read one message-type byte with a 30 ms timeout (effectively ≥ 100 ms, see
     §3.2) — a timeout means "nothing yet" (`:407-410`);
   - read the body with the full 20 s timeout; on a FramebufferUpdate carrying AST2100
     data, relay every rect as `>HHHHI (x, y, w, h, dataLen) + payload` and
     **immediately** send another FBUR incremental=1 (`:412-426`) — "self-clocks
     like the vendor viewer … → the BMC's native ~30 fps on change" (`:378-381`).
   - a mid-message timeout/close raises → loop exits (`:445-446`).
3. No keep-alive message exists in carlo's ATEN code; the idle FBUR polling is the
   only periodic traffic (also while a session is parked, §3.8).

Screenshot path (`grab_keyframe`, `:293-307`): send FBUR incremental=0, read
messages until a FramebufferUpdate with an AST2100 rect arrives, return the **last**
AST2100 rect of that update. GIF path (`stream_frames`, `:309-333`): FBUR
incremental=0 every 0.4 s, collect every AST2100 frame.

### 3.7 Close (`close`, `:448-462`)

1. WebSocket close frame `88 80 <4-byte mask>` (FIN + close, masked, empty payload) —
   carlo does not wait for the server's close reply (`:169-178`).
2. TCP close (`:180-183`).
3. `GET /cgi/logout.cgi` with `Cookie: SID=<sid>`, 5 s timeout, errors ignored
   (`:450-462`).

There is no RFB-level "goodbye" message.

### 3.8 carlo's relay (`ws_kvm`) — what is ATEN-specific

Not needed for a native client, but it explains the observed behaviour:

| Item | Value | Ref |
|---|---|---|
| Backend | `AtenKvmBackend`: `name = "aten"`, `connect_timeout = 25 s`, per-read timeout 20 s, no `prepare()` | `:537-546`; `server/app/core/bmc_kvm/backend.py:114-116` |
| Codec sent to the SPA | `{"codec": "ast2100"}` (also the default before connect) | `aten_capture.py:224`; `server/app/routers/websockets.py:620`, `:710` |
| Server→browser frame | `x u16 BE, y u16 BE, w u16 BE, h u16 BE, len u32 BE` + AST2100 payload | `:422` |
| Browser→server input | raw insyde bytes, relayed **verbatim and unvalidated** into the RFB stream | `server/app/routers/websockets.py:693-702`; `:390-399` |
| Frame queue | default depth 2, **drop-oldest** (`lossless_frames` not set for ATEN) | `server/app/core/bmc_kvm/backend.py:85-89`; `server/app/routers/websockets.py:526-550` |
| Reattach to a parked session | `request_full_frame()` = FBUR incremental=0 (`:358-367`). Motivation and measurements in commit `3ecfb2f` were taken on an **ASRock (AMI)** BMC, not on ATEN. | `server/app/routers/websockets.py:605-609`; `CLAUDE.md:775-779` |
| Parking | browser disconnect → keep the session 30 s; `serve` keeps polling FBURs, frames discarded | `server/app/routers/websockets.py:347`, `:733-756` |
| Sharing / master | none for ATEN (no `on_event`, no `status_events`); a second client simply gets 503 | `:369-372` |

---

### 3.9 No picture, and a broken connection (bmcview, measured on X10DRi)

Not in carlo. Measured on the test BMC on 2026-11-26.

- While the host shows no picture (off, or between video modes) the BMC
  answers each update request with one rectangle of **width 0xFD80, height
  0xFE20** (-640, -480), encoding 87, mode 0, `dataLen` 0. 34 in a row
  during 40 s of power off; one or two at a mode switch. An unchanged
  picture is answered differently: a rectangle with 16 to 52 bytes of data.
- After it, the next picture is not guaranteed to be whole: ask with
  incremental = 0.
- A connection that breaks leaves nothing behind: a new console right
  after has full access. There is nothing to take up again.

## 4. Video

### 4.1 What carlo does — decoder ownership

**carlo does not decode AST2100 itself.** It runs the **vendor's own** decoder,
`ast2100.js`, "lifted verbatim from the Supermicro noVNC viewer"
(`server/app/core/bmc_kvm/aten_decoder.py:11-14`), in two places:

| Where | How | State across frames | Ref |
|---|---|---|---|
| Browser (live console) | one `Ast2100` instance per resolution; `dec.decode(info, Util, display)` then `dec.drawCtx()` (= `putImageData(_img, 0, 0)`) | **stateful**: the RGBA image buffer persists, so blocks not present in a frame keep their old pixels. A new instance (blank buffer) is created only when the rect `w`/`h` change. | `client/src/lib/components/KvmViewerModal.svelte:165-199` |
| Server (screenshots, GIF) | `Ast2100Decoder` → py_mini_racer V8 → `carlo_decode_ast` creates a **fresh** `Ast2100` + `Display` per call | **stateless**: every frame decodes onto a zeroed (transparent black) buffer — only full frames (FBUR incremental=0) are meaningful | `server/app/core/bmc_kvm/aten_decoder.py:80-94` |

What is handed to the decoder: `info = {x, y, w, h, Mode: 422, Y_Sel: 4, UV_Sel: 7,
Datalen: len, Data: <payload bytes>}` (`KvmViewerModal.svelte:186`,
`aten_decoder.py:90-91`). `x`, `y`, `Mode`, `Y_Sel`, `UV_Sel` and `Datalen` are
**ignored/overwritten** by the decoder: it always paints the whole `w×h` image at
(0,0) and reads `Y_Sel`, `UV_Sel`, `Mode` from the payload header (§4.3). Output:
RGBA, 4 bytes/pixel, `A = 255` for every decoded pixel, row stride = **padded**
width (§4.6).

Docs disagreement: `aten_decoder.py:19-20` says "the decoder is self-contained per
frame … needs no cross-frame state", while `aten_capture.py:374-377` says the client
"runs the vendor decoder statefully (differential frames need the previous frame)".
Both are half right **[analysis]**: there is no inter-frame prediction (every block is
intra-coded, DC predictors and the VQ colour cache reset each frame), but an
incremental frame may carry only *some* blocks (block-addressed "skip" codes, §4.4),
so the persistent RGBA buffer is the cross-frame state. Also, `CLAUDE.md:183-185`
claims one ASPEED decoder covers SP-X and ATEN "once the framing is stripped"; the
code disagrees — ATEN uses `ast2100.js`, SP-X `decode_worker.js`
(`aten_decoder.py:4-9`, `backend.py:12-16`).

### 4.2 `aten_decoder.py` wrapper

| Step | Detail | Ref |
|---|---|---|
| Context | one `MiniRacer` per `Ast2100Decoder`; evaluates a browser shim (`Util` logger no-ops, `performance.now() = 0`, fake `document.createElement` / canvas, a minimal noVNC `Display` whose `createImageData` returns `{width, height, data: Uint8ClampedArray(w·h·4)}`), then `ast2100.js`, then glue | `:35-52`, `:102-108` |
| Marshalling | payload → base64 string → JS `_atob_u8`; output `dec.mOutBuffer` (= the `createImageData` buffer) → base64 → bytes ("a 3 MB framebuffer as a JSON array is far slower") | `:54-79`, `:110-115` |
| Per call | fresh `new Ast2100(null, null)` + `new Display()` because the decoder caches `_display/_img` at the first size it sees | `:80-94` |
| Locking | one `threading.Lock` per instance | `:108`, `:113-114` |
| Output | `(w, h, rgba)`; `decode_png` / `decode_jpeg` via PIL with the **unpadded** `(w, h)` — wrong stride if `w % 16 != 0` (§7) | `:110-141` |
| Dead | `decode_jpeg` is unused (leftover of the first server-decoded viewer, commit `c2e2cf4`) | grep |

### 4.3 Payload layout (one AST2100 rect, `dataLen` bytes)

| Off | Size | Type | Meaning | Ref |
|---|---|---|---|---|
| 0 | 1 | u8 | `Y_Sel` — luma quantisation-table selector 0–11 | `SetOptions`, `ast2100.js:53` |
| 1 | 1 | u8 | `UV_Sel` — chroma selector 0–11 | `:53` |
| 2 | 2 | u16 **BE** | `Mode`: `422` (`0x01A6`) or `444` (`0x01BC`) | `:53` (`b[2]*256 + b[3]`) |
| 4 | … | bitstream | read as **little-endian u32 words**, bits consumed **MSB-first** within each word (§4.4.1); reads past the end return 0 | `get_qbytes_from_mBuffer`, `:56`; `decode`, `:93` (`mIndex = 4`) |

Fixture header: `04 07 01 A6` → `Y_Sel 4`, `UV_Sel 7`, `Mode 422` **[analysis]**.

### 4.4 `ast2100.js` — algorithm (for a Rust port)

The file is closure-compiled but not obfuscated: names are the vendor's. It is a
libjpeg-derived baseline JPEG block decoder (standard Annex K Huffman tables,
AAN fast IDCT) plus ASPEED's VQ (palette) blocks and block addressing. Entry point:
`Ast2100.prototype.decode(DecodeInfo, Util, Display)` (`ast2100.js:93-103`). Other
prototype methods are helpers (list below). Constructor and tables: `:2-51`.

#### 4.4.1 Bit reader (`updatereadbuf` `:63`, `getKbits`/`getKbitsAbs`/`skipKbits` `:64`, `get_qbytes_from_mBuffer` `:56`)

State: `mCodebuf` (32 bits, the next bits MSB-aligned), `mNewbuf` (following bits,
MSB-aligned), `mNewbits` (valid bits in `mNewbuf`), `mIndex` (byte cursor).
Init per frame (`:93`): `mIndex = 4`, `mCodebuf = LEword(4)`, `mNewbuf = LEword(8)`,
`mNewbits = 32` (`LEword(i)` = `b[i] | b[i+1]<<8 | b[i+2]<<16 | b[i+3]<<24`, 0 past end).

```
updatereadbuf(k):                        # consume k bits (1..27 in valid streams)
  nb = mNewbits - k
  if nb <= 0:
     r = LEword(next)                    # mIndex += 4
     mCodebuf = (mCodebuf << k) | ((mNewbuf | (r >>> mNewbits)) >>> (32 - k))
     mNewbuf  = r << (k - mNewbits)
     mNewbits = 32 + nb
  else:
     mCodebuf = (mCodebuf << k) | (mNewbuf >>> (32 - k))
     mNewbuf  = mNewbuf << k
     mNewbits = nb
getKbits(k):  v = (mCodebuf >>> (32-k)) & 0xFFFF; if !(v & (1<<(k-1))) v += mNegPow2[k]   # JPEG EXTEND
              skip k; return v            # mNegPow2[k] = -(2^k - 1), k <= 15
```

This is an ordinary 64-bit MSB-first bit window and can be ported as one. JS shift
counts are taken mod 32; that only differs from a u64 reader for `k = 0`, which a
valid stream never produces **[analysis]**.

#### 4.4.2 Frame loop (`decode`, `:93-103`)

```
mWidth, mHeight = info.w, info.h; mBuffer = info.Data
MB = max(4096, w*h/64)
SetOptions(info)          # header bytes -> Y_Sel, UV_Sel, Mode; builds tables (4.4.4)
VQ_Initialize()           # palette reset, 4.4.6
set_tmp_width_height()    # pad to 16 (Mode 422) or 8 (Mode 444) — 4.6
(first call only) create the RGBA image of the PADDED size
mAdvanceSelector = 0; init_JPG_decoding() (quant tables, 4.4.4)
bit reader init; mTxb = mTyb = 0; mDCY = mDCCb = mDCCr = 0
repeat up to MB+1 times:
   code = mCodebuf >>> 28            # 4-bit block header
   dispatch (table below)
FRAME_END -> return 1;  unknown code or MB exhausted -> return 0
```

Block header codes (`std.*`, `ast2100.js:18`; dispatch `:93-103`):

| Code | Name | Bits consumed for header | Then |
|---|---|---|---|
| 0 | `JPEG_NO_SKIP_CODE` | 4 | JPEG block at the current position, quant set 0; advance |
| 8 | `JPEG_SKIP_CODE` | 20 | position from header; JPEG block, quant set 0; advance |
| 4 | `LOW_JPEG_NO_SKIP_CODE` | 4 | JPEG block, quant set **2**; advance |
| 12 | `LOW_JPEG_SKIP_CODE` | 20 | position; JPEG block, quant set 2; advance |
| 5 / 13 | `VQ_NO_SKIP_1_COLOR` / `VQ_SKIP_1_COLOR` | 4 / 20 | VQ, 1 palette update, 0 bits/pixel |
| 6 / 14 | `VQ_*_2_COLOR` | 4 / 20 | VQ, 2 palette updates, 1 bit/pixel |
| 7 / 15 | `VQ_*_4_COLOR` | 4 / 20 | VQ, 4 palette updates, 2 bits/pixel |
| 9 | `FRAME_END_CODE` | 0 | end of frame, return 1 |
| 1, 2, 3, 10, 11 | — | — | error (dumps via `console.log`), stop, return 0 |

Skip-code header (20 bits, read from `mCodebuf` **before** consuming):
`txb = (mCodebuf & 0x0FF00000) >>> 20`, `tyb = (mCodebuf & 0x000FF000) >>> 12` — block
column/row (in 16-px macroblocks for 422, 8-px blocks for 444), 8 bits each, so at
most 256 blocks per axis.

`MoveBlockIndex` (`:88`): `txb++`; if `txb >= paddedW/B` → `txb = 0`, `tyb++`, and
`tyb` wraps to 0 at `paddedH/B` (`B` = 16 or 8). Called after **every** block type.

Fixture: 3072 blocks, all code 0, then `FRAME_END` — a 64×48-macroblock full frame
**[analysis]**. Which codes the X10DRi emits in incremental updates is not recorded.

#### 4.4.3 JPEG block (`Decompress` `:80-88`, `process_Huffman_data_unit` `:75-77`)

- Zero the 768-byte tile buffer `mTileYuv` and the 384 coefficients.
- Mode 422 (`mMode420 = 1`, **really 4:2:0**): decode 4 Y data units (DC predictor
  `mDCY` chained across them), then Cb (`mDCCb`), then Cr (`mDCCr`) → 6 × 64
  coefficients at offsets 0,64,…,320. Mode 444 (`mMode420 = 0`): Y, Cb, Cr.
- Huffman: Y uses DC/AC table 0, Cb/Cr DC/AC table 1 (`mYDCnr` … `:53`).
- Data unit: DC: `k = table_len[mCodebuf >>> 16]`, `code = top k bits`, skip k,
  `size = V[k + 256·(code − minor_code[k])]`; `DC = prev + (size ? getKbits(size) : 0)`.
  AC loop `nr = 1 … 63`: same lookup with `(code − minor_code[k]) & 0xFF`; `byte → run = byte >> 4, size = byte & 15`;
  `size == 0`: `run == 15` → `nr += 16` (ZRL) else break (EOB); otherwise `nr += run;
  coef[dezigzag[nr++]] = getKbits(size)`. Coefficients are stored in **natural
  (row-major)** order via `dezigzag` (79 entries: 64 + 15 × `63` padding).
- IDCT each unit (4.4.5) **into the same tile buffer** (Y units with quant set `s`,
  chroma with `s + 1`), then `YUVToRGB` (4.4.7).
- DC predictors persist across all JPEG blocks of a frame (skip-addressed ones too)
  and reset at each `decode()`.

Huffman tables (`ast2100.js:2-6`): `std_{dc,ac}_{luminance,chrominance}_{nrcodes,values}`
are the **standard JPEG Annex K** tables (bits arrays 1-indexed with a leading 0).
`load_Huffman_table` (`:43-45`) builds canonical `minor_code[k]`/`major_code[k]`, the
value table `V[k + 256·j]`, and a 64 K `table_len[top16bits] → code length` from the
`*_HUFFMANCODE` `(threshold, length)` pair lists. **[analysis]** For every 16-bit
prefix that starts a valid code, `table_len` equals the length derived from the
canonical codes (checked for all four tables). It differs only in the unassigned
tail: DC-luma prefixes `0xFF80–0xFFFE` → 9 and DC-chroma `0xFFE0–0xFFFE` → 11 (canonical:
no code); `table_len[0xFFFF]` is never written (= 0). A port can build `table_len`
from the canonical codes and fill those tails with 9/11 for bit-exact behaviour on
corrupt data.

#### 4.4.4 Quantisation (`SetOptions` `:53`, `InitParameter` `:47`, `load_*quant_table*` `:65-75`, `set_quant_table` `:64`)

Four tables `mQT[0..3]`, rebuilt every frame (`InitParameter` resets
`mOldYSelector = 255` for modes 422/444, so `init_JPG_decoding` always runs):

| Table | Used for | Base table |
|---|---|---|
| `mQT[0]` | Y, quant set 0 | `Y_Sel` 0..11 → `Tbl_000Y, 014Y, 029Y, 043Y, 057Y, 071Y, 086Y, 100Y, Q08Y, Q09Y, Q10Y, Q11Y` |
| `mQT[1]` | Cb/Cr, quant set 0 | `UV_Sel` 0..11 → the same names with `UV` (`mMapping` is always 0, so the `UV` family is used) |
| `mQT[2]` | Y, quant set 2 ("LOW_JPEG") | `mAdvanceSelector` = **0** (forced in `decode`) → `Tbl_000Y` |
| `mQT[3]` | Cb/Cr, quant set 2 | `Tbl_000UV` |

Construction, per table (scale factors `mScaleFactor*` are 16, so the first step is
the identity):

```
t[i] = clamp(base[i] * 16 / 16, 1, 255) & 255            # set_quant_table
# set_quant_table writes t[zigzag[i]] and the loader reads tmp[zigzag[j]]: the two
# permutations cancel -> q[j] = t[j], NATURAL order (checked: QT0[0] = 9·65536 for Tbl_057Y)
q[8*row+col] = ((t * sf[row]) * sf[col]) * 65536          # f64, keep this evaluation order
sf = [1, 1.387039845, 1.306562965, 1.175875602, 1, .785694958, .5411961, .275899379]
```

`q` stays a JS double (`mQT[i]` are plain Arrays). Tables are 64 entries each in
`ast2100.js:7-15`; copy them verbatim. The fixture uses:
`Tbl_057Y = [9,6,5,9,13,22,28,34, 6,6,7,10,14,32,33,30, 7,7,9,13,22,32,38,31, 7,9,12,16,28,48,45,34, 10,12,20,31,38,61,57,43, 13,19,30,36,45,58,63,51, 27,36,43,48,57,68,67,56, 40,51,53,55,63,56,57,55]`,
`Tbl_100UV = [3,3,4,8,18,18,18,18, 3,3,4,12,18,…(18 for the rest)]` — exactly:
row 0 `3,3,4,8,18,18,18,18`, row 1 `3,3,4,12,18,18,18,18`, row 2 `4,4,10,18,18,18,18,18`,
row 3 `8,12,18,18,18,18,18,18`, rows 4–7 all `18`.

#### 4.4.5 IDCT (`IDCT_transform` `:56-63`, `MULTIPLY` `:56`)

libjpeg `jidctfst` (AAN) structure: column pass then row pass, constants in 8-bit
fixed point `FIX_1_082392200 = 277`, `FIX_1_414213562 = 362`, `FIX_1_847759065 = 473`,
`FIX_2_613125930 = 669`, `MULTIPLY(v, c) = (v·c) >> 8`.

- Dequantise: `ToInt32(coef · q) >> 16` (truncate toward zero, wrap mod 2³², arithmetic
  shift). Column shortcut when rows 1–7 are zero (same result).
- The workspace is a **`Uint32Array`**, the row pass mixes doubles and `ToInt32`.
  **[analysis]** All of it is exactly equivalent to plain **i32 wrapping arithmetic**
  (`wrapping_add/sub/mul`, `>>` arithmetic): an i32 model matched the vendor function
  on 80 000 random blocks × 4 tables with 0 mismatches.
- Output sample = `RL[(384 + (x >> 3)) & 1023]` (no rounding; note JS precedence: the
  `& 1023` applies to the sum — libjpeg masks the value before adding 384). With the
  range-limit table below this gives `v + 128` clamped to 0..255 for `v = x>>3` in
  `[-384, 319]`, but **0** for `v ∈ [320, 639]` (libjpeg: 255) — see 4.4.7.

Rust sketch for the dequantise step: `(((c as f64) * q).trunc() as i64 as i32) >> 16`.

#### 4.4.6 VQ blocks (`VQ_Initialize` `:90`, `VQ_ColorUpdate` `:92`, `VQ_Decompress` `:91`)

- Palette: 4 colours `Color[0..3]` (24-bit `Y<<16 | Cb<<8 | Cr`) + 4 indices
  `Index[0..3]`. Reset at every `decode()` to `Index = [0,1,2,3]`,
  `Color = [0x008080, 0xFF8080, 0x808080, 0xC08080]`; persists across blocks within a frame.
- `VQ_ColorUpdate(n)`: for `i < n`: `Index[i] = (mCodebuf >> 29) & 3`; if bit 31 is 0
  consume 3 bits; else `Color[Index[i]] = (mCodebuf >> 5) & 0xFFFFFF`, consume 27 bits.
  (1 flag bit, 2 index bits, optional 24-bit YCbCr.)
- `VQ_Decompress`: bits/pixel `b` = 0, 1, 2 (for 1, 2, 4 colours). `b = 0`: all 64
  pixels `Color[Index[0]]`; else per pixel `d = top b bits`, colour `Color[Index[d]]`,
  consume `b`. Writes Y/Cb/Cr bytes to tile offsets 0/64/128 (the **4:4:4 layout**),
  no IDCT, then `YUVToRGB`.
- **[analysis]** In Mode 422 `YUVToRGB` reads the 4:2:0 layout (4 Y blocks 0–255, Cb at
  256, Cr at 320), so a VQ block would render garbage (and read stale tile bytes from
  the previous JPEG block). VQ is therefore presumably only emitted in Mode 444
  (**unverified** — never observed). To be pixel-identical anyway, keep `mTileYuv`
  persistent across blocks exactly like the vendor (it is only zeroed by `Decompress`).

#### 4.4.7 Colour conversion and range limiting (`Init_Color_Table` `:46`, `prepare_range_limit_table` `:45`, `YUVToRGB` `:77-80`)

Tables (exact integers, **[analysis]**, from the vendor's `toFixed()` arithmetic):

```
CrToR[i] = (104704*(i-128) + 32768) >> 16      # 1.597656
CbToB[i] = (132097*(i-128) + 32768) >> 16      # 2.015625
CrToG[i] = (-53249*(i-128) + 32768) >> 16      # -0.8125
CbToG[i] = (-25601*(i-128) + 32768) >> 16      # -0.390625
Y[i]     = (76284 *(i-16)  + 32768) >> 16      # 1.164
(>> = arithmetic shift / floor)
R = RL[256 + Y[y] + CrToR[cr]]
G = RL[256 + Y[y] + CbToG[cb] + CrToG[cr]]
B = RL[256 + Y[y] + CbToB[cb]]          A = 255;  written R,G,B,A
```

Range-limit table `RL` — **vendor bug, reproduce or fix deliberately**: the code
allocates `new Uint16Array(new ArrayBuffer(5*256+128))` = **704** elements (bytes
were meant), while `prepare_range_limit_table` writes the libjpeg layout up to
index 1407; writes past 703 are silently dropped. Effective table **[analysis]**:

| Index | Value |
|---|---|
| < 0 | `undefined` → stored as **0** |
| 0–255 | 0 |
| 256–511 | `index − 256` |
| 512–703 | 255 |
| ≥ 704 | `undefined` → stored as **0** (libjpeg: 255 up to 895) |

Consequence: a bright, strongly saturated sample overflows to **0** instead of 255.
Verified offline: `y=255, cb=240, cr=128` → RGB `(255, 234, 0)` (blue channel 0);
`y=235, cb=240` → `(255, 211, 0)`. This can happen at 4:2:0 chroma edges (e.g.
white text on a saturated blue background). The fixture never hits it (all
`RL` reads fall in 232–467). Since the vendor viewer shows the same artefact, a
pixel-identical port must reproduce it; a "fixed" port will differ from the vendor
only on such pixels.

4:2:0 placement: 16×16 output; luma from block `(j>>3)*2 + (i>>3)` (TL, TR, BL, BR)
consumed in raster order; chroma `m = (j>>1)*8 + (i>>1)` — **nearest-neighbour**
upsampling, no interpolation. 4:4:4: 8×8, `m = j*8 + i`. Pixel offset
`pos = (tyb·B)·paddedW + txb·B` (`B` = 16 / 8).

#### 4.4.8 Persistent state (what a port must carry)

| State | Lifetime | Notes |
|---|---|---|
| RGBA framebuffer (`_img.data`, padded size) | decoder instance | the only real inter-frame state; the browser keeps it, carlo's server path does not |
| Huffman tables, colour tables, `RL` | instance (built once, `HT_init`) | constant |
| `mQT[0..3]` | rebuilt per frame | depend on header `Y_Sel`/`UV_Sel` |
| `mMode420` | set per frame from `Mode` (422 → 1, 444 → 0); **any other Mode value keeps the previous value** (initially 1) and also skips the quant-table reload when `Y_Sel` is unchanged | `InitParameter` `:47` |
| DC predictors, VQ palette, block cursor, bit reader | reset per frame | |
| `mTileYuv` (768 B) | instance; zeroed only by JPEG blocks | matters only for VQ in 422 (4.4.6) |

#### 4.4.9 Present but unused by decode

`mRC4Enable/mRC4Key` (RC4 video encryption, never enabled), `JpegHeader*`/`JpegTest*`
byte arrays, grey mode (`mGreyMode`, always 0; its branch even uses odd quant-table
selection), `get_plus_coordinate`, `print_HT(s)`, perf counters, `set_cursor` /
`display_cursor` (only via `drawCtx`, cursor never set by carlo), and `Keymap`
(used by the **input** path, §5.2).

### 4.5 Port checklist

1. Bit reader as u64 window; LE words, MSB-first.
2. Standard JPEG Huffman decode with the exact `table_len` behaviour.
3. Quant tables as f64 with the stated multiplication order; dequantise with
   `trunc → wrap i32 → >> 16`.
4. AAN IDCT with i32 wrapping ops and the `(384 + (x>>3)) & 1023` lookup.
5. `RL` with the 704-entry truncation (or a documented, switchable fix).
6. Persistent padded RGBA buffer; crop to `w×h` for display.

### 4.6 Padding and stride

`set_tmp_width_height` (`:54`) rounds `mWidth`/`mHeight` **up** to multiples of 16
(422) or 8 (444) and uses the padded width as the RGBA row stride; the image is
created at the padded size on the first decode. Typical console sizes (640×480,
720×400, 800×600, 1024×768, 1280×1024) are already multiples of 16; 1920×1080 pads
the height to 1088 (same stride). `aten_decoder.py:130`/`:138` hand PIL the unpadded
`(w, h)` → correct only when `w` is a multiple of the block size.

### 4.7 Test vector (in carlo's repo)

`tests/unit/fixtures/bmc_kvm/aten-frame.bin` — one AST2100 rect payload captured off
the X10DRi by `aten_capture` (`tests/unit/test_bmc_kvm_aten_decoder.py:1-7`),
metadata `{"w": 1024, "h": 768, "enc": 87}`.

| Property | Value **[analysis]** |
|---|---|
| Size / SHA-256 | 158 960 B / `07529a3b69af02e332a6f82e9e30fe86b7b2e88ed84cda954cae816d592d921c` |
| Header | `04 07 01 A6` → Y_Sel 4, UV_Sel 7, Mode 422 |
| Blocks | 3072 × code 0, then FRAME_END (`decode` returns 1) |
| Vendor output (fresh instance, 1024×768×4 RGBA) SHA-256 | `eaa18a10002cc28cde0e1c8e558ccc93487b5edea9e90d55ef01d3c3af65e4a6` |

That RGBA hash is what carlo's server path produces (fresh decoder, zeroed buffer);
a Rust decoder must reproduce it bit-for-bit. carlo's own test only checks size,
a non-black pixel count range and determinism (`test_bmc_kvm_aten_decoder.py:26-52`).
The fixture exercises neither skip codes, VQ, LOW_JPEG, Mode 444, nor the `RL` bug;
more vectors are needed (§8).

---

## 5. Input

Messages are built **in the browser** (`client/src/lib/components/KvmViewerModal.svelte`)
"in the exact vendor RFB 'insyde' format (the same bytes the ATEN viewer sends)"
(`:328-331`) and relayed verbatim by the server (§3.8). Both are **18 bytes**, one
per websocket frame. Read-only mode does not exist for ATEN (no sharing protocol).

### 5.1 Pointer — `pointerEventInsyde` (`ptrMsg`, `:338-345`)

| Off | Size | Type | Value |
|---|---|---|---|
| 0 | 1 | u8 | `5` |
| 1 | 1 | u8 | `0` |
| 2 | 1 | u8 | button mask: bit0 = left, bit1 = middle, bit2 = right (`e.button` 0→1, 1→2, 2→4, `:415`) |
| 3 | 2 | u16 BE | x, **absolute framebuffer pixel** |
| 5 | 2 | u16 BE | y |
| 7 | 11 | — | zero |

- Coordinates: canvas-CSS position scaled to `canvas.width/height` (= rect `w`,`h`),
  rounded, clamped to `[0, w-1]` / `[0, h-1]` (`:398-405`). Sent on every mousemove,
  mousedown and mouseup (`:407-424`), no throttling.
- Same layout in the (unused) Python `send_pointer` (`aten_capture.py:342-346`).
- **No wheel** for ATEN (`onWheel` returns unless the codec is aspeed/dell; `:426-431`).
  Whether ATEN takes wheel via mask bits 3/4 (standard RFB) is unknown.
- Mouse mode: carlo never queries or sets it and assumes **absolute**. Message type
  55 ("GetMouseMode resp", §3.5) shows the BMC has a mouse-mode concept; if the BMC
  is in relative mode, absolute coordinates would misbehave (**unverified**).

### 5.2 Keyboard — `keyEventInsyde` (`keyMsg`, `:346-360`)

| Off | Size | Type | Value |
|---|---|---|---|
| 0 | 1 | u8 | `4` |
| 1 | 1 | u8 | `0` |
| 2 | 1 | u8 | `1` = press, `0` = release |
| 3 | 2 | — | zero |
| 5 | 4 | u32 BE | **USB HID usage** = `Keymap[keysym]` — not the keysym |
| 9 | 9 | — | zero |

Pipeline: browser `KeyboardEvent` → X11 keysym (`keysymFor`, `:141-148`) → linear
search of the vendor table `dec.Keymap` (from `ast2100.js:19`, so the decoder script
must be loaded) → HID usage. Unmapped keysym → nothing sent (`:350-353`).

`keysymFor` order (`:115-148`): (1) modifiers by `e.code`: ShiftLeft `0xffe1`,
ShiftRight `0xffe2`, ControlLeft `0xffe3`, ControlRight `0xffe4`, AltLeft `0xffe9`,
AltRight `0xffea`, MetaLeft `0xffeb`, MetaRight `0xffec`, CapsLock `0xffe5`;
(2) specials by `e.key`: Enter `0xff0d`, Backspace `0xff08`, Tab `0xff09`, Escape
`0xff1b`, Delete `0xffff`, space `0x20`, arrows `0xff51–0xff54`, Home `0xff50`, End
`0xff57`, PageUp `0xff55`, PageDown `0xff56`, Insert `0xff63`; (3) `F1–F12` →
`0xffbe + n − 1`; (4) **physical** US-layout key by `e.code` → the **unshifted**
keysym (`KeyA` → `a`, `Digit1` → `1`, `Minus` → `-`, …); (5) fallback: char code of a
1-character `e.key`. Shift is never folded into the keysym — it travels as its own
key event so the guest applies it (`:127-128`). `KeyboardEvent.location` is not used
for ATEN (left/right come from `e.code`). Numpad keys fall through to (5) and are
sent as **top-row** digits / main Enter; the keypad usages in `Keymap` are never
produced by carlo.

Vendor `Keymap` (198 pairs) **[analysis]**, keysym → HID usage (Keyboard page 0x07
unless noted):

| Keysyms | HID |
|---|---|
| `A–Z` / `a–z` | 4–29 |
| `1`–`9` and `! @ # $ % ^ & * (` | 30–38 |
| `0`, `)` | 39 |
| Return `0xff0d`, Escape `0xff1b`, BackSpace `0xff08`, Tab `0xff09`, space | 40, 41, 42, 43, 44 |
| `- _`, `= +`, `[ {`, `] }`, `\ \|`, `; :`, `' "`, `` ` ~ ``, `, <`, `. >`, `/ ?` | 45, 46, 47, 48, 49, 51, 52, 53, 54, 55, 56 |
| Caps_Lock `0xffe5`, Shift_Lock `0xffe6` | 57 |
| F1–F12 `0xffbe–0xffc9` | 58–69 |
| Print `0xff61`; Scroll_Lock `0xff14` / Sys_Req `0xff15`; Pause `0xff13` | 70; 71; 72 |
| Insert `0xff63`, Home `0xff50`, Prior `0xff55`, Delete `0xffff`, End `0xff57`, Next `0xff56` | 73, 74, 75, 76, 77, 78 |
| Right `0xff53`, Left `0xff51`, Down `0xff54`, Up `0xff52` | 79, 80, 81, 82 |
| Num_Lock `0xff7f`, KP_Space `0xff80` | 83 |
| KP_Divide `0xffaf`, KP_Multiply `0xffaa`, KP_Subtract `0xffad`, KP_Add `0xffab`, KP_Enter `0xff8d` | 84, 85, 86, 87, 88 |
| KP_1 `0xffb1` (KP_End **missing**); KP_2–KP_9 `0xffb2–0xffb9` and their nav aliases (`0xff99 0xff9b 0xff96 0xff9d 0xff98 0xff95 0xff97 0xff9a`) | 89; 90–97 |
| KP_0 `0xffb0` / KP_Insert `0xff9e`; KP_Decimal `0xffae` / KP_Delete `0xff9f` | 98; 99 |
| Menu `0xff67` | 101 |
| Control_L, Shift_L, Alt_L, Super_L, Control_R, Shift_R, Alt_R, Super_R (`0xffe3 0xffe1 0xffe9 0xffeb 0xffe4 0xffe2 0xffea 0xffec`) | 224–231 |
| Hyper_L `0xffed`, Hyper_R `0xffee` | 45 (vendor oddity) |
| synthetic `usage·0x101` (`0x8181–0x8383`, `0x8787–0x8c8c`, `0x9090–0x9494`) | 129–131, 135–140, 144–148 (International / LANG keys) |
| identity: 181, 182, 183, 205, 226, 233, 234, 387, 394, 402, 404, 545, 547–551, 554 | same value — these look like **Consumer page (0x0C)** media usages (e.g. 0xE2 Mute, 0xE9/0xEA Volume) **inferred**; how the BMC tells them from Keyboard-page usages (226 = Left Alt) is unknown. Side effect: a non-ASCII `e.key` such as `â` (0xE2) hits the fallback and sends **Left Alt**. |

Modifiers: no modifier byte — each modifier is its own press/release with usage
224–231. Held keys are tracked per `e.code` and released on close (`:449-457`,
`:559-561`).

Hot-keys (`:459-479`): Ctrl-Alt-Del = press `0xffe3, 0xffe9, 0xffff`, release in
reverse; Ctrl-Alt-F*n* likewise with `0xffbe + n − 1`; Del alone. Paste
(`:481-518`, `client/src/lib/util/kvmText.ts:4-24`): US-layout strokes only (rejects
anything else before sending), Shift as a separate key, 20 ms between events, `\n` =
Return, `\t` = Tab.

Port note (suggestion, not carlo): a native client can map physical keys straight
to the HID usages above and skip keysyms entirely; the wire only carries the usage.

---

## 6. Virtual media

Default file: `server/app/core/bmc_vmedia/aten_transport.py`. Reverse-engineered
"from the X10DRi iKVM Java applet's native media stack (`libSharedLibrary64.so`)"
(`:3-5`). **[live]** on the X10DRi: "82 SCSI cmds incl. 14 READ(10) of real ISO
sectors" (commit `2f9e9c7`, `CLAUDE.md:980-982`). A guest **boot** from it is not
recorded.

### 6.1 Channel

- Dedicated **plaintext TCP** connection — not TLS, not the KVM websocket. Port =
  JNLP `args[5]`, "typically 623" (`:5-6`, `:171`). (TCP 623, unrelated to IPMI's
  UDP 623.) Connect timeout 10 s.
- Generic PDU, both directions: `tag[4] · length u32 LE · payload[length]` (`:21`,
  `:86-104`). The plug-in packet (6.2) is the exception.

### 6.2 Sequence

| # | Dir | Bytes | Ref |
|---|---|---|---|
| 1 | — | HTTP: login → SID; JNLP → `token_user`, `token_pw`, `vm_port` (§2.1) | `:115-133`, `:169` |
| 2 | C→S | **plug-in packet**: `00 80 00 01 2c 00 00 00` + `RC4(body)` (226 bytes total) — sent raw | `:44`, `:150-159`, `:175` |
| 3 | S→C | PDU with tag `00 00 00 02` (ack); any other tag → error. Payload ignored. 15 s timeout. | `:46`, `:176-178` |
| 4 | C→S | PDU tag `00 00 00 07` ("SetEP"), length 8, payload `06 03 01 10 02 20 03 30` | `:45`, `:47`, `:179` |
| 5 | S→C / C→S | BOT loop (6.4) until unmount | `:180-205` |
| 6 | C→S | PDU tag `00 00 00 05` (unmount), length 0 — always sent in `finally` | `:48`, `:206-210` |
| 7 | — | TCP close, then `GET /cgi/logout.cgi` (SID) | `:211-212` |

Note: the plug-in header's `2c 00 00 00` reads as length 44, but 218 body bytes
follow. 44 = 16 + 20 + 4 + 4 matches the token/nonce prefix of the body (6.3) —
**inferred**; carlo sends it as-is and it works live. SetEP payload semantics are
unknown (opaque constant; looks like endpoint pairs, **unverified**).

### 6.3 Plug-in body (`aten_plugin_body.bin`, 218 bytes)

RC4: standard KSA/PRGA (`:53-66`), fresh keystream per packet, applied to the 218-byte
body only (header in clear); key = a 20-byte ASCII constant "hardcoded in the applet"
(`:17-18`, value at `:43` — a vendor-wide protocol constant, not a per-BMC secret; not
reproduced here). Only this packet is encrypted; all later traffic is plaintext.

Layout **[analysis]** (descriptor decoding mine; carlo calls it "a static USB
descriptor blob … a firmware-family constant", `:16-18`):

| Off | Size | Content | Who writes it |
|---|---|---|---|
| 0x00 | 16 | media token user, NUL-padded, truncated to 16 | carlo (`:152-154`) |
| 0x10 | 20 | media token password, NUL-padded, truncated to 20 | carlo (`:155-157`) |
| 0x24 | 4 | client nonce, random per session | carlo (`:158`) |
| 0x28 | 4 | `83 03 00 00` — unknown | template |
| 0x2C | 1 + 18 | `0x12` length prefix + **USB device descriptor**: USB 2.00, class 0, EP0 64 B, VID `0x0EA0`, PID `0x1111`, bcdDevice 2.00, no string indices, 1 configuration | template |
| 0x3F | 1 + 39 | `0x27` + **configuration** (9 B: 1 interface, self/bus-powered `0x80`, 200 mA) + **interface** (class 8 Mass Storage, subclass 6 SCSI, protocol `0x50` Bulk-Only, 3 endpoints) + **EP `0x01` bulk OUT 512**, **EP `0x82` bulk IN 512**, **EP `0x83` interrupt IN 2 B / 1 ms** | template |
| 0x67 | 1 + 4 | string 0: LANGID `0x0409` | template |
| 0x6C | 1 + 34 | string: `"Flash Disk      "` (UTF-16LE) | template |
| 0x8F | 1 + 34 | string: 16-char hex serial | template |
| 0xB2 | 1 + 26 | string: `"SN000PQI009 "` | template |
| 0xCD | 2 | `01 00` — unknown | template |
| 0xCF | 1 + 10 | `0x0A` + **device qualifier** (USB 2.00, EP0 64, 1 config) | template |

The template's bytes 0x00–0x27 still contain the token fields and nonce of the
session it was captured from; they are overwritten before sending. The device is a
Bulk-Only mass-storage gadget whose SCSI identity (CD-ROM, type 5) comes from the
client's INQUIRY reply, not from these descriptors. Test:
`tests/unit/test_bmc_vmedia_transports.py:58-75`.

### 6.4 Bulk-Only loop (`:180-205`)

BMC → client: a PDU whose payload is a 31-byte USB **CBW** (the tag of this PDU is
not checked). carlo skips any PDU whose payload does not start with `USBC` or is
shorter than 15 bytes.

| Off | Size | Type | Field | carlo |
|---|---|---|---|---|
| 0 | 4 | — | `"USBC"` signature | checked |
| 4 | 4 | — | dCBWTag | echoed in CSW |
| 8 | 4 | u32 LE | dCBWDataTransferLength (`dlen`) | used |
| 12 | 1 | u8 | bmCBWFlags (bit 7 = data-in) | used |
| 13 | 1 | u8 | bCBWLUN | ignored |
| 14 | 1 | u8 | bCBWCBLength | used |
| 15 | 16 | — | CDB | `cdb = pl[15 : 15 + len]` → `ScsiCd.handle_cdb` |

Client → BMC:
1. Data-in (`flags & 0x80`): if the SCSI reply is non-empty, one PDU tag
   **`22 00 01 00`** with `data[:dlen]`; residue = `dlen − len(sent)` (`:195-199`).
   Data-out / no-data: no data PDU, residue 0; carlo never reads data-out bytes
   (`:200-201`).
2. Always one PDU tag **`22 00 01 ff`**, length 13, payload = **CSW**:

| Off | Size | Type | Field |
|---|---|---|---|
| 0 | 4 | — | `"USBS"` |
| 4 | 4 | — | dCSWTag (copied from CBW) |
| 8 | 4 | u32 LE | dCSWDataResidue |
| 12 | 1 | u8 | status: `0` = GOOD, `1` = failed (CHECK CONDITION); phase error (2) never sent |

Receive timeout 2 s per poll (unmount latency ≤ ~2 s); a socket error ends the loop
(`:181-186`). The SCSI target itself (opcodes, sense, read cap of 64 sectors,
UNIT ATTENTION on the first TUR) is specified in `docs/spec/common-core.md` §2.

### 6.5 ATEN-specific SCSI notes

- **Enumeration gotcha [live]**: "the ATEN gadget won't enumerate unless GET EVENT
  STATUS reports a NewMedia event on the first poll" (`CLAUDE.md:988-989`, commit
  `2f9e9c7`). `ScsiCd` replies `00 06 04 5e <code> 02 00 00` with code `0x02`
  (NewMedia) once per mount, then `0x00` (`server/app/core/bmc_vmedia/scsi.py:50-53`,
  `:195-204`).
- READ(12) count is parsed little-endian for **all** transports because of AMI
  (`scsi.py:167-174`); on ATEN the CDB is the guest's own (standard, big-endian).
  The `data[:dlen]` truncation masks the misparse for counts ≤ 64; see
  `docs/spec/common-core.md` §2.4 — parse big-endian for ATEN.
- The 64-sector cap (`scsi.py:159`) also applies to ATEN: a READ asking for more than
  64 sectors gets 128 KiB with a non-zero residue and status GOOD. How the X10DRi
  gadget / guest handle that short transfer is **unverified**.
- INQUIRY says vendor `CARLO`, product `Virtual CD-ROM` (`scsi.py:43-48`); the ISO
  name is not advertised on ATEN (`:163`).
- No equivalent of AMI's "Attach vs Auto-Attach" bootability setting is known for
  ATEN; carlo records none.

### 6.6 Redfish, licensing

- carlo uses **no Redfish VirtualMedia** anywhere (no `VirtualMedia`/`InsertMedia`
  in the repo) and nothing Supermicro-specific in Redfish; its Redfish code is
  AMI-shaped (`/redfish/v1/Chassis/Self`, `Managers/Self`, `Systems/Self`,
  e.g. `server/app/core/redfish_telemetry.py:226-229`).
- carlo's code and notes say **nothing** about Supermicro licensing. The bmcview
  survey of the same X10DRi found Redfish answering **403 `OemLicenseNotPassed`**
  ("SUM DCMS OOB") on every path, including the service root
  (measured on the test BMC). So for this BMC the brief's Redfish
  `InsertMedia` path is not available; the native TCP transport above is the only
  known route. Whether the HTML5 KVM or the media channel are licence-gated on other
  Supermicro generations is unknown.

---

## 6A. ASPEED SoC / firmware variants

### 6A.1 What was actually seen live

**Exactly one ATEN board** has ever been exercised by carlo: a Supermicro **X10DRi**,
BMC FW **3.66**, one test BMC
(`HISTORY.md:1186-1188`, `:1219-1235`, `:1296-1300`; `aten_capture.py:10-12`;
commit `a225f49` "verified live on host 196"). Every **[live]** claim in this spec
refers to that one board and firmware. No second ATEN board, no other Supermicro
generation, and no other firmware version appear in carlo's code, notes or history.

Which ASPEED SoC the X10DRi carries is **not stated** by carlo. The code mentions SoCs
only in passing, and inconsistently:

| Statement | Source |
|---|---|
| "Supermicro's ATEN iKVM (ASPEED AST2400/2500) streams … with its own AST2100 codec" | `server/app/core/bmc_kvm/aten_decoder.py:3-5` |
| "Reverse-engineered from the on-BMC `ast2100.js` / `rfb.js` and the AST2500 firmware, verified live against a Supermicro X10DRi" | `server/app/core/bmc_kvm/aten_capture.py:10-11` |
| "AST2500/2600 AMI iKVM" — about the **AMI** fleet's KVM button, not ATEN | `HISTORY.md:479` |
| Gigabyte **AST2500** firmware image used for the **SP-X** RE | `HISTORY.md:1192` |

**inferred**: the "AST2500 firmware" in `aten_capture.py:11` is probably the Gigabyte
SP-X image of `HISTORY.md:1192` (same session), i.e. the ATEN protocol itself was
reverse-engineered from the X10DRi's served JS + live traffic, not from an AST2500
ATEN firmware. AST2600 is never mentioned in connection with ATEN.

### 6A.2 Parameters that vary per frame / SoC / firmware

"Values known" = what carlo's code accepts; "Seen live" = recorded on the X10DRi.

| Parameter | Where decided | Values known to carlo | Seen live (X10DRi FW 3.66) | Behaviour on anything else |
|---|---|---|---|---|
| WebSocket endpoint | `aten_capture.py:81-89` | `wss://<ip>:443/`, path `/`, subprotocol `binary` | yes (`HISTORY.md:1220-1221`: "path empty") | upgrade fails → error |
| RFB version string | `:54`, `:233-235` | exactly `RFB 055.008\n` (exact byte compare, echoed back) | yes | abort "unexpected RFB version banner" — no negotiation, no fallback |
| Security type | `:55`, `:236-240` | 16 ("insyde") must be **in** the offered list; others ignored | yes. `HISTORY.md:1222` notes the 48-byte user+password blob is "NOT noVNC's minified username-only" — i.e. noVNC variants of this auth exist | abort "insyde auth not offered" |
| Auth blob widths | `:56`, `:207-213` | 24 + 24 bytes; challenge 24 bytes read and ignored | yes | fixed; credentials > 24 bytes silently truncated |
| ServerInit size | `:247` | placeholder, real size from rects | yes (placeholder observed, commit `3732e8f`) | n/a |
| ServerInit extension | `:250-252` | fixed **12 bytes**; byte 8 = VideoEnable | yes (`HISTORY.md:1224-1226`) | a firmware with a different length desyncs everything after ServerInit |
| Client start messages | `:253`, `:386` | type 25 + FBUR incremental=0; **no** SetEncodings/SetPixelFormat | yes (`HISTORY.md:1226-1227`) | — |
| Rect header | `:269-272`, `:417-420` | fixed **20 bytes** `x,y,w,h,enc,mode,dataLen` | yes (`HISTORY.md:1227-1229`) | — |
| Video encodings | `:57-58`, `:273`, `:421` | **87** (`_ENC_AST2100`) and **88** (`_ENC_AST2100_JPEG`), both → the same decoder; dataLen 0 = no signal. No other encoding numbers appear anywhere in carlo's ATEN code. | **87 only** (fixture metadata `aten-frame.json`); 88 never recorded | other encodings with dataLen > 0: bytes skipped, nothing drawn |
| Rect `mode` field | `:271` | ignored | value not recorded | — |
| Server message types | `:59-64`, `:258-291`, `:412-444` | 0, 2, 4, 22, 55 (1 vs 3 bytes, §7 #8), 57 (264 bytes, `HISTORY.md:1229`) | 0 yes; 55 implied by the "real 3-byte body" fix (commit `ecf7562`); 57 body size recorded in `HISTORY.md:1229`; 2/4/22 not individually recorded | `serve`: skip type byte; capture: abort |
| Payload `Mode` (sampling) | payload bytes 2-3, `ast2100.js:53`; `InitParameter` `:47` | `422` (→ 4:2:0, `mMode420 = 1`), `444` (→ 4:4:4, `mMode420 = 0`); any other value keeps the previous `mMode420` (initially 1) | **422 only** (fixture) | 444 untested; others undefined |
| `Y_Sel` (luma quant) | payload byte 0; `load_quant_table` `ast2100.js:65-67` | 0-7 → `Tbl_000Y … Tbl_100Y`, 8-11 → `Tbl_Q08Y … Tbl_Q11Y`; > 11 → table left from the previous frame | **4 only** (`Tbl_057Y`) | — |
| `UV_Sel` (chroma quant) | payload byte 1; `load_quant_tableCb` `:67-70` | 0-11 → `Tbl_*UV` (`mMapping` is always 0, so the `Y`-table mapping branch is dead) | **7 only** (`Tbl_100UV`) | — |
| LOW_JPEG quant set | `decode` forces `mAdvanceSelector = 0` (`:93`); `load_advance_quant_table*` `:70-75` accept only 0-7 | always `Tbl_000Y` / `Tbl_000UV` | not seen | — |
| Quant scale factors | `InitParameter` `:47-48` | fixed 16 (identity) | — | never vary |
| Block codes | `decode` `:93-103` | 0, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15 | **0 and 9 only** (fixture: 3072 × code 0 + FRAME_END) | 1, 2, 3, 10, 11 → stop frame |
| Frame size limits | skip-code coordinates 8 bits (`:96-102`) | ≤ 256 blocks per axis → ≤ 4096 px (4:2:0) / 2048 px (4:4:4) for skip-addressed blocks; no limit for sequential blocks | 1024×768 | — |
| Grey mode, RC4 video encryption | `mGreyMode`, `mRC4Enable` (`:38`, `:48`) | never enabled by any code path | — | dead |
| Media tokens / port | `aten_transport.py:126-133` | Java JNLP `url_name=ikvm&url_type=jwsk`, `<argument>` positions 1, 2, 5 | yes (port ~623, `HISTORY.md:1276-1277`, `:1296-1298`) | "JNLP missing media arguments" |
| Plug-in body | `aten_transport.py:16-18`, `aten_plugin_body.bin` | one static 218-byte template, called "a firmware-family constant" | yes | other firmware families: **unknown** |
| RC4 key, SetEP payload | `aten_transport.py:43`, `:45` | single constants ("hardcoded in the applet") | yes | unknown |
| Flavor detection | `bmc_flavors.py:375-376` | index contains `aten international` or `/cgi/login.cgi` | yes (host 196, `HISTORY.md:1100-1105`) | falls through to later flavors |

The decoder **does not** hard-code a SoC: everything per-frame (sampling, quant
selectors) comes from the 4-byte payload header, so in principle one `ast2100.js`
port covers any BMC that emits this bitstream. Whether newer ASPEED/Supermicro
firmware still emits encoding 87 with this bitstream is unknown.

### 6A.3 Decoder branches never exercised by recorded data

All of these exist in `ast2100.js` but no carlo fixture or note shows them being hit:

1. Skip-addressed blocks: codes 8 (`JPEG_SKIP`), 12 (`LOW_JPEG_SKIP`), 13/14/15 (`VQ_SKIP_*`).
2. `LOW_JPEG` blocks (codes 4/12, quant set 2 → `mQT[2]`, `mQT[3]`).
3. All VQ blocks (codes 5/6/7/13/14/15), `VQ_ColorUpdate`, the VQ palette.
4. Mode 444 (`mMode420 = 0`), 8×8 block walk, 4:4:4 `YUVToRGB` branch.
5. Any `Y_Sel` other than 4 and `UV_Sel` other than 7, including the `Tbl_Q08…Q11` tables.
6. Encoding 88.
7. `RL` overflow region (§4.4.7) — the fixture's lookups stay within 232–467.
8. Widths/heights not a multiple of 16 (padding/stride, §4.6).
9. Error path (unknown block code) and the `MB` iteration cap.
10. Incremental (partial) frames in general — the only recorded frame is a full one.
    The browser path decoded live incremental streams at 24-30 fps (commits `3732e8f`,
    `ecf7562`), so *some* of branches 1-5 were presumably executed live, but which
    ones was never logged (**unverified**).

### 6A.4 Newer Supermicro generations (X11, X12, X13)

What carlo says — nothing beyond these:

- `HISTORY.md:444-446`: the firmware-update module lists "newer Supermicro" among
  "Redfish-capable BMCs" (a firmware-flashing remark; no console/vmedia content,
  and no generation named).
- `server/app/core/quote_compare.py:213` names "Supermicro X13/H13 boards" — only as
  a note on onboard NICs for quote comparison; unrelated to the BMC.
- The `AtenFlavor` docstring says the ATEN web stack also ships on "some Gigabyte,
  ASRock Rack and older boards" (`bmc_flavors.py:338-339`).

There is no carlo code path, test, or note for an X11/X12/X13 console, for an
AST2500/AST2600-based Supermicro BMC, for a different HTML5 console, or for Supermicro
Redfish VirtualMedia. The only Supermicro Redfish evidence is the bmcview survey of
the X10DRi itself: 403 `OemLicenseNotPassed` ("SUM DCMS OOB") on every path
(measured for this project).

**inferred (not from carlo, unverified)**: newer Supermicro generations use newer
ASPEED SoCs and newer BMC web firmware; their login, HTML5 console transport, RFB
variant and media channel may differ from everything in §2-§6 (for example, the
Java JNLP that carlo's vmedia path depends on may no longer exist). Treat any
non-X10 Supermicro as unsupported until one is captured.

---

## 7. Known quirks / gotchas

1. **Video is the vendor's JS, not carlo code.** Port `ast2100.js`; validate against
   §4.7. (`server/app/core/bmc_kvm/aten_decoder.py:11-14`)
2. **ServerInit size is a placeholder**; the real resolution is the rect `w×h`.
   (commit `3732e8f`; `aten_capture.py:247`, `:270`)
3. **The 12-byte InsydeVNC extension after the desktop name must be consumed**, else
   it is misparsed as a 0-rect FramebufferUpdate. (`CLAUDE.md:718-719`; `aten_capture.py:250`)
4. **Rect headers are 20 bytes** (`x,y,w,h,enc,mode,dataLen`), not RFB's 12.
   (`aten_capture.py:269-272`; `CLAUDE.md:719-720`)
5. **Keys are 18-byte insyde messages carrying a USB-HID usage.** The standard 8-byte
   RFB KeyEvent dropped the session, which then lingered as busy. `send_key` in
   `aten_capture.py:336-340` is the old, wrong format. (commit `1864dea`)
6. **Single KVM session; 503 on the websocket upgrade when busy.** (commit `0950dcb`)
7. **Always send a WebSocket close frame and log out the SID**; an abrupt close holds
   the slot until a long timeout. (`aten_capture.py:170-173`; commit `ecf7562`)
8. **Message 55 body length disagrees**: 3 bytes in `serve` (`aten_capture.py:437-438`,
   "real 3-byte body", commit `ecf7562`) vs 1 byte in the capture path `_read_body`
   (`:286-288`, never updated). Trust 3 (**unverified** beyond that commit).
9. **Unknown server messages**: `serve` skips just the type byte (`:441-444`); any
   unknown message with a body desyncs the stream. A port should log and drop the
   session instead of guessing (suggestion).
10. **Loose WebSocket framing**: carlo hand-rolls the client; it ignores the mask
    key, drops continuation/ping frames, never pongs. (`:72-75`, `:104-134`) — see §3.2.
11. **Range-limit table truncated to 704 entries** in `ast2100.js` → saturated bright
    samples become 0. Reproduce for pixel identity. (§4.4.7; `ast2100.js:40`, `:45`)
12. **Mode `422` decodes as 4:2:0** (16×16 macroblocks, 4 Y + Cb + Cr). (`ast2100.js:47`, `:80-88`)
13. **Padded stride**: the decoder buffer is padded to 16/8; carlo's PIL path uses the
    unpadded size (wrong for widths not a multiple of 16). (`ast2100.js:54`; `aten_decoder.py:130`, `:138`)
14. **ATEN frames are partial after the first**, yet `AtenKvmBackend` uses the default
    lossy queue (depth 2, drop-oldest), unlike SP-X's `lossless_frames`. A dropped
    incremental update can leave stale blocks until they change again or a full
    frame arrives. Not reported as a problem by carlo; a native client should not
    drop frames. (`server/app/core/bmc_kvm/backend.py:85-89`; `server/app/routers/websockets.py:520-550`)
15. **Reattach needs a full frame** (FBUR incremental=0); verified only on AMI.
    (commit `3ecfb2f`; `CLAUDE.md:775-779`)
16. **Serve loop exit**: a socket closed during the 1-byte boundary read is treated as
    "nothing yet"; the loop only ends when a later FBUR send fails. (`aten_capture.py:407-410`, `:400-405`)
17. **Virtual media: NewMedia on the first GET EVENT STATUS** or the gadget never
    enumerates. (`CLAUDE.md:988-989`; `scsi.py:50-53`)
18. **Virtual media: always send the unmount PDU (`00 00 00 05`) and log out**; an
    unclean close wedges the CD slot until a BMC reset. (`CLAUDE.md:989-995`; `aten_transport.py:206-212`)
19. **Media tokens come from the Java JNLP** (`url_type=jwsk`), not from an HTML5 API;
    the media port is in the JNLP too. (`aten_transport.py:126-133`)
20. **Plug-in header length (44) ≠ body length (218)** — send exactly carlo's bytes.
    (`aten_transport.py:44`, `:159`)
21. **Stale notes**: `CLAUDE.md:731-734` still describes the ATEN viewer as
    "server-decoded JPEG frames … read-only"; since commit `3732e8f` the browser
    decodes and input works. `CLAUDE.md:180-185` ("ATEN … not yet cracked"; "one
    decoder covers both") predates the ATEN work and contradicts the code.
22. **Recovery** for a wedged KVM or CD slot is a cold BMC reset (host OS untouched).
    (commits `30412dc`, `0950dcb`; `CLAUDE.md:989-990`)

---

## 8. Open questions & gaps

1. **tokio-tungstenite vs the BMC's framing.** What exactly makes a strict client
   abort (masked server frames? a malformed 101? fragmentation?) is not recorded.
   First experiment on the X10DRi: log the raw upgrade response and first server
   frames. If tungstenite rejects them, hand-roll framing as carlo does (§3.2).
2. **TLS compatibility with rustls.** carlo connects with Python/OpenSSL defaults;
   the X10DRi's cipher suites / TLS versions are not recorded. rustls has no CBC
   suites and no static-RSA key exchange; check the BMC's offer early (also for the
   HTTP login). A fallback TLS stack may be needed for this family.
3. **Input never recorded as live-verified.** Keyboard was "built from the vendor
   source" without a self-test (commit `1864dea`); pointer layout likewise. Verify
   press/release, modifiers, Ctrl-Alt-Del and absolute pointer on the X10DRi.
4. **Mouse mode** (absolute vs relative), message 55's 3-byte body and any request
   to set the mode: unknown. Wheel support: unknown.
5. **Extension bytes 0–7 and 9–11** of ServerInit (session id / flag offsets),
   message 25, rect `mode` field, encoding 88 vs 87, message 22/57 meaning, the 4
   unknown bytes in message 4: unknown. The vendor's `rfb.js` on the BMC (carlo's
   RE source, `aten_capture.py:10`) is the place to look; its URL is not recorded.
6. **Incremental update shape**: which block codes (skip/VQ/LOW_JPEG/Mode 444) the
   X10DRi actually sends, and whether incremental rects are always full-screen
   sized at (0,0). The decoder ignores `x,y`; carlo's viewer re-creates the decoder
   on any `w/h` change. Record a multi-frame stream (incremental) as a second test
   vector, plus a Mode 444 / VQ sample if the BMC can be made to send one.
7. **Session timeouts**: idle timeout of the KVM session and of the SID, max web
   sessions — none recorded. Is a periodic FBUR enough as keep-alive?
8. **Concurrent KVM + virtual media** on one ATEN BMC (two SIDs, two channels):
   never recorded.
9. **Virtual-media boot**: only "mount + real READ(10)s" is recorded; booting a
   guest (UEFI boot menu entry, installer run) from the ATEN transport is not.
   Short reads beyond 64 sectors and READ(12) parsing (§6.5) need a check.
10. **SetEP payload, plug-in bytes 0x28–0x2B and 0xCD–0xCE**, the ack payload, and
    the PDU tags the BMC uses for CBWs: semantics unknown; port as constants.
11. **Other Supermicro generations** (X11/X12/X13, newer web UI): only the X10DRi
    (BMC FW 3.66) is verified; the `url_type=jwsk` JNLP and `/cgi/login.cgi` may
    not exist on newer firmware.
12. **Licensing**: X10DRi Redfish is licence-gated (403 `OemLicenseNotPassed`);
    whether any HTML5 KVM / media feature is licence-gated on other boards is
    unknown.
13. **`console` in carlo's V8 shim**: the decoder's error path calls `console.log`,
    which the py_mini_racer shim does not define (`aten_decoder.py:35-52`); a bad
    block code would probably raise instead of returning 0 (**unverified**,
    irrelevant to a Rust port).
