# AMI MegaRAC family (Gigabyte "megarac-spx", ASRock Rack "asrock-rack")

Protocol specification for `bmcview`, derived from Carlo at git `7182cd9`.
All paths are relative to the Carlo repo root. `spx:` =
`server/app/core/bmc_kvm/spx_capture.py`, `dw:` =
`server/app/core/bmc_kvm/decode_worker.js`, `vm:` =
`server/app/core/bmc_vmedia/spx_transport.py`, `fl:` =
`server/app/core/bmc_flavors.py`, `ws:` = `server/app/routers/websockets.py`,
`ui:` = `client/src/lib/components/KvmViewerModal.svelte`, `CL:` = `CLAUDE.md`,
`HI:` = `HISTORY.md`. LE = little-endian, BE = big-endian. "C→B" = client to
BMC. Credentials are written `<user>` / `<password>`.

Status legend: **verified-live** = Carlo notes say it was exercised against a
real BMC; **code-only** = what the code does, not independently confirmed;
**unknown** = not determinable from Carlo.

## At a glance

- Two Carlo flavors, one protocol. `megarac-spx` and `asrock-rack` share every
  byte of the web login, the `/kvm` IVTP session, the video codec, HID input
  and the `/cd-server` virtual media. The only behavioural difference is the
  Gigabyte "single-port" IPMI pre-check, which runs for `megarac-spx` only
  (spx:1278-1314, `server/app/core/bmc_vmedia/transports.py:23-32`).
- KVM = websocket `wss://<bmc>:443/kvm` carrying AMI **IVTP** messages (8-byte
  LE header) that wrap **ASPEED** video frames. Input = IUSB HID packets inside
  IVTP cmd 0x01.
- Video decoding: **Carlo does NOT implement the codec.** It runs the
  vendor's own `decode_worker.js` (AMI copyright, taken verbatim from the
  MegaRAC H5 viewer): in the browser as a Web Worker for the live console, and
  under embedded V8 (`py_mini_racer`) for server-side stills
  (`server/app/core/bmc_kvm/decoder.py:1-22`). §4 describes that JS well
  enough to port it.
- Virtual media = websocket `wss://<bmc>:443/cd-server` on which the client
  *emulates a USB CD-ROM* (IUSB-framed SCSI). **Carlo never uses Redfish
  VirtualMedia** for this family or for any other (§6.9).

---

## 1. Identification

### 1.1 Flavor detection probes (in `FLAVORS` order)

Detection walks `FLAVORS` in order; the first `detect()` that returns True
wins, exceptions are logged and skipped, `NullFlavor` ("unknown") is the
catch-all (fl:654-665). All probes use `https://<ip>` with certificate
verification off (`aiohttp.TCPConnector(ssl=False)`, fl:675).

| # | Flavor | Request | Match rule | Ref |
|---|---|---|---|---|
| 1 | `megarac-spx` | `GET /` (redirects followed, aiohttp default), 6 s timeout | status 200; read first 64 KiB; if it starts with `1f 8b` gunzip it (lighttpd serves a pre-gzipped index.html and ignores `Accept-Encoding: identity`); match `b"megarac"` case-insensitive | fl:143-163 |
| 2 | `aten` | `GET /` | `aten international` or `/cgi/login.cgi` in body | fl:359-376 |
| 3 | `dell-idrac8` | `GET /login.html`, no redirects | 200 and body has `tmpDracGEN8` and `data/login` | fl:435-447 |
| 4 | `dell-idrac` | `GET /sysmgmt/2015/bmc/info`, no redirects | 200 JSON with `Attributes.iDRACName` | fl:586-598 |
| 5 | `asrock-rack` | `GET /api/settings/media/h5viewercfg`, **no redirects**, 6 s | status in {200, 401, 403} ("endpoint exists, needs auth") | fl:320-334 |
| 6 | `unknown` | — | always | fl:625-634 |

Why the order matters:
- SP-X is matched first because its index is positively branded "megarac".
  ASRock Rack's MegaRAC has a blank `<title>`, blank Redfish Manufacturer; only
  the board model identifies it (fl:302-316, CL:897-907).
- `dell-idrac` must precede `asrock-rack`: iDRAC10 answers 401 on every
  unknown `/api/...` path, so the h5viewercfg probe claimed Dells as ASRock
  (fl:574-577, CL:1093-1097).
- The h5viewercfg probe must not follow redirects: iDRAC 302s unknown paths to
  `/start.html` (200) (fl:330-331, CL:911-916).
- Don't probe `/api/session` with GET for SP-X: real SP-X returns 404 to
  unauthenticated GET there; only POST exists (fl:144-146).

Carlo detects the flavor once, at host registration, and stores it in
`host.hardware["bmc"]["web_flavor"]` (`server/app/core/host_registration.py:87-124`).
It re-probes only when the stored flavor is missing, `unknown`, or non-Dell on
an IPMI-manufacturer-Dell BMC (fl:611-622). The KVM handler reads the stored
value (ws:449-465). The vmedia mount route probes live on every mount
(`server/app/routers/ipmi.py:155`, `:173-180`). A full probe pass takes
~3.5 s (fl:671-672).

ASUS: Carlo's code comment says "Asus ASMB11 [is an] SP-X derivative"
(fl:117-118), so an ASUS board whose index says "megarac" is `megarac-spx`.
One without the branding would fall through to `asrock-rack`. The code alone
can't tell which ASUS boards land where (§8).

### 1.2 "Single-port" (Gigabyte/AMI OEM)

- Meaning: with single-port **ON**, KVM and media are multiplexed on :443 as
  websockets (`/kvm`, `/cd-server`), proxied by lighttpd `mod_websocket` to
  local daemons: `/kvm` goes to `adviserd` on 127.0.0.1:7578 and `/cd-server`
  to 127.0.0.1:5120 (HI:1196-1197, vm:5-6). With single-port **OFF**, KVM is a
  raw TCP socket on :7582. Carlo no longer uses that path (CL:740-745). ON is
  the fleet default.
- Probe: `ipmitool -I lanplus -H <ip> -U <user> -P <password> raw 0x32 0xb7`.
  The result is ON iff the exit code is 0 and the last whitespace token of
  stdout is `01` (spx:1258-1261; ipmitool wrapper
  `server/app/core/ipmi.py:182-206`).
- Set: `raw 0x32 0xb8 0x01` (ON) / `0x00` (OFF) (spx:1264-1266).
- `ensure_single_port_on`: probe; if not ON, set ON and sleep 12 s ("KVM
  service rebinds after ~10-30 s") (spx:1269-1275). This runs as
  `SpxKvmBackend.prepare` (spx:1294-1295). `ws_kvm` skips it when discovery
  stored `single_port: true` (ws:465, ws:622-627). Discovery stores
  `single_port` only for `megarac-spx` (host_registration.py:114-119).
- ASRock Rack has no such command: `raw 0x32 0xb7` returns nothing, and
  `/kvm` works on :443 regardless. `AsrockRackKvmBackend.prepare` is a no-op
  (spx:1303-1314, CL:901-907).
- **bmcview implication:** `ensure_single_port_on` *writes a BMC setting*. It
  does so even when the probe merely failed: a failed ipmitool run counts as
  "OFF". The bmcview brief forbids changing BMC settings, so at most probe
  this read-only and report it.

---

## 2. Authentication & web session

### 2.1 HTTP calls, in order (KVM path, spx:212-280)

| # | Request | Headers / body | Returns / reused as | Ref |
|---|---|---|---|---|
| 1 | `POST https://<ip>/api/session` | `Content-Type: application/x-www-form-urlencoded`; body `username=<user>&password=<password>`; no CSRF | 200 JSON with `CSRFToken`; `Set-Cookie: QSESSIONID=…` | spx:262-266, fl:120-123, fl:165-183 |
| 2 | `GET https://<ip>/api/settings/media/h5viewercfg` | `X-CSRFTOKEN: <CSRFToken>`, `Cookie` (jar) | JSON: `token` (single-use KVM/media token), `client_ip` and `server_ip` (as the BMC sees them), `session` (web session id) | spx:212-225 |
| 3 | `GET /kvm` websocket upgrade | `Cookie: <all jar cookies>`, `Origin: https://<ip>`, `Sec-WebSocket-Protocol: binary, base64`. No CSRF header | — (§3) | spx:292-302 |
| 4 | `DELETE https://<ip>/api/session` (logout) | `Cookie`, `X-CSRFTOKEN` | — | spx:188-192, fl:226-236 |

- Every API call authenticates with the cookie. Mutating calls also need
  `X-CSRFTOKEN` (fl:120-126). Carlo sends `X-CSRFTOKEN` on the h5viewercfg GET.
- Token semantics (firmware RE, HI:1199-1214): each h5viewercfg GET *appends*
  a token record to the file `/var/session_token`. The `/kvm` VALIDATE compares
  the full 128-byte token field and is **single-use**: the first validate
  consumes it and a second validate of the same token is INVALID. No IP or
  session binding is enforced. **Mint a fresh token per KVM open and per
  vmedia mount.** A token not yet VALIDATEd survives a retry of the websocket
  (spx:546-549).
- TLS: certificate and hostname checks are disabled everywhere (spx:128-132,
  vm:66-70). bmcview's TOFU pinning replaces this. One measured Gigabyte BMC
  did TLS 1.3 with no resumable tickets; the handshake took ~1.3 s on the slow
  BMC CPU (CL:793-794).

### 2.2 Session caching (KVM path only)

- One `requests.Session` (keep-alive TLS plus cookie jar) is cached per BMC IP
  with a 600 s TTL. `ts` is refreshed on every successful token mint
  (spx:158-161, spx:245-254, spx:275-277).
- Fast path: reuse the held connection and only GET h5viewercfg (~0.5 s warm).
  If that raises, drop the entry *without* logout and re-authenticate
  (spx:250-257).
- Slow path: full POST plus GET (~3.9-4 s cold: ~1.3 s TLS plus ~2 s password
  hashing on the BMC) (spx:144-157, CL:791-800).
- A per-IP lock serializes logins to one BMC (a `requests.Session` is not
  thread-safe). The lock wait is bounded at `max(5, timeout)` s so a stuck
  login can't wedge later opens (spx:170-177, spx:240-243).
- **The KVM path never logs out** (code-only): `close()` and failed connects
  keep the cached session (spx:606-613, spx:1230-1231). `_drop_session(...,
  logout=True)` has no caller; both callers pass `logout=False` (spx:257, 205).
  When the TTL expires, the slow path overwrites the cache entry without
  closing or logging out the old session (spx:275-277). That leaks one BMC web
  session per expiry until the BMC's own idle timeout (§8).
- A BMC cold reset (`ipmitool mc reset cold`) kills all sessions. Carlo calls
  `invalidate_session(ip)` afterwards (`server/app/routers/ipmi.py:184-205`).

### 2.3 Virtual-media path (separate login, vm:163-196, vm:225-242)

It does a fresh login per mount (urllib cookie jar, 8 s timeouts) and takes
only `QSESSIONID` from the jar. It mints its own token (GET h5viewercfg with
`X-CSRFTOKEN`) and *always* logs out (`DELETE /api/session` with Cookie and
`X-CSRFTOKEN`) in a `finally` when the mount ends.

### 2.4 Session-slot limits and cooldowns

- "SP-X has only a few [web session] slots." Every login is a new BMC
  session, and the auto-login script waits 4 s between login attempts
  (fl:270-286, CL:421-425). Un-logged-out sessions pile up until the web API
  crawls and then fails (vm:181-184, CL:992-995). A test BMC that hit its
  session limit took ~30 min to recover (HI:1170-1171).
- KVM video: a single slot plus one master (§3.7). An abruptly abandoned
  session leaves a zombie master for ~30-40 s. A proper STOP frees it within
  ~0.3 s (CL:828-837).
- CD (vmedia): a single slot. AMI documents that a busy slot can take **up to
  3 minutes** to free (vm:58-59, CL:1031-1035).
- Don't hammer `/kvm` during teardown. Retrying every 2 s jammed the
  redirection service. Carlo tries once, waits 4 s, tries again, then fails
  (spx:546-583, CL:822-825).
- `/kvm` and `/cd-server` share the redirection service. Churning one can
  degrade the other (spx:596-599, CL:825-827).

---

## 3. KVM transport

### 3.1 Websocket

- URL: `wss://<ip>:443/kvm`, single-port ON (§1.2). Carlo uses a
  hand-written raw-TLS websocket client (spx:283-415):
  - Upgrade request exactly as in §2.1 #3. Carlo only checks that the
    status line contains ` 101 `. It does **not** check
    `Sec-WebSocket-Accept` or which subprotocol the server chose (spx:312-315).
    Upgrade timeout: `min(timeout, 6)` = 6 s (spx:555, spx:304-311).
  - TLS: SNI host is the IP passed as `server_hostname` (spx:294). CPython
    sends no SNI for IP literals.
  - Sending: every `_send(bytes)` becomes **one** masked binary frame with
    FIN set. Several IVTP messages may share one frame (spx:367-381).
  - Receiving: opcodes 1 and 2 are appended to one byte stream and parsed as
    IVTP regardless of websocket message boundaries. Opcode 8 marks the peer's
    close. Ping, pong and continuation frames are silently ignored, so Carlo
    never answers a websocket ping (spx:324-352). It works live, so the BMC
    evidently neither pings nor fragments (unverified).
  - Close: send a Close frame with code 1000, read until the peer's Close or
    1 s, then drop TCP (spx:383-415).
- Subprotocol: Carlo offers `binary, base64` and assumes `binary`. Text frames
  would be mis-parsed (they are not base64-decoded) (spx:301, spx:347-348).
  bmcview should request `binary` and verify the selected protocol.

### 3.2 IVTP header (all IVTP messages, both directions)

`struct "<HIH"` (spx:135-136, spx:638), 8 bytes, no padding:

| Off | Size | Endian | Field |
|---|---|---|---|
| 0 | 2 | LE | `cmd` |
| 2 | 4 | LE | `len`: payload bytes following the header |
| 6 | 2 | LE | `extra`: status / mode / step / backlog, per command |

The reader (`_recv_msg`, spx:631-645) reads 8 bytes, then `len` more. It has
no sanity cap on `len` (§8).

### 3.3 Command IDs Carlo sends or handles

| ID | Carlo name | Dir | `extra` | Payload | Carlo behaviour | Ref |
|---|---|---|---|---|---|---|
| 0x01 | SEND_HID_PACKET | C→B | 0 | IUSB HID packet (§5) | one message per input event | spx:53, 1014-1034 |
| 0x02 | SET_BANDWIDTH | C→B | 0 | u32 LE `13107200` (100 Mbit/s tier) | once at stream start | spx:51-52, 1156-1157 |
| 0x06 | RESUME_REDIRECTION | C→B | 0 | — | inside the handshake frame | spx:49, 593 |
| 0x08 | STOP_SESSION_IMMEDIATE | both | C→B: 0. B→C: stop reason (§3.9) | — | C→B: the goodbye; B→C: echo it, end the session | spx:59-66, 761-769, 1051-1062 |
| 0x0B | GET_FULL_SCREEN | C→B | 0 | — | on reattach and on frame-queue overflow | spx:96, 1098-1119 |
| 0x12 | VALIDATE_VIDEO_SESSION | C→B | 1 | 438 bytes (§3.5) | handshake | spx:47, 586-592 |
| 0x13 | VALIDATE_SESS_RESP | B→C | (unused) | `body[0]` = status | 1 = VALID | spx:48, 97, 662-663, 753-760 |
| 0x15 | GET_WEB_TOKEN | C→B | 0 | `session` id from h5viewercfg, NUL-padded to 35 bytes | part of the 0x35 answer | spx:54, 796 |
| 0x16 | MAX_SESSION_CLOSE | B→C | 1 = this user already has a KVM session, else all slots busy | — | send STOP, fail | spx:67, 770-776 |
| 0x17 | CONNECTION_ALLOWED | B→C | — | — | must be the first message after the upgrade | spx:45, 563-566 |
| 0x19 | VIDEO_PACKETS | B→C | (unused) | 2-byte prefix + frame bytes (§4.1) | reassemble | spx:50, 681-727 |
| 0x1C | SET_MOUSE_MODE | C→B | 2 = absolute, 1 = relative | — | sends 2 once at stream start | spx:55, 1036-1039, 1151 |
| 0x20 | KVM_SHARING | both | step \| answer<<8 | peer: name(64) + ip(65) | §3.7 | spx:73, 847-945 |
| 0x28 | GET_USER_MACRO | C→B | 0 | — | part of the 0x35 answer (reply ignored) | spx:56, 795 |
| 0x32 | SET_NEXT_MASTER | both | step \| answer<<8 | peer (129 bytes) or empty | §3.7 | spx:74-75, 904-911, 947-951 |
| 0x33 | DISPLAY_LOCK_SET | C→B | 0 | 1 byte `0x02` (meaning unknown) | part of the 0x35 answer | spx:57, 794 |
| 0x35 | MEDIA_LICENSE_STATUS | B→C | (ignored) | (ignored) | first time only: send 0x33 + 0x28 + 0x15 in one frame | spx:58, 790-797 |
| 0x36 | KVM_DISCONNECT | (C→B) | — | — | **never send** (see §3.8) | spx:63-65 |
| 0x39 | KEEP_ALIVE_PKT | both | 0 | — | BMC pings ~every 4 s; echo header-only | spx:94, 785-789 |
| 0x3A | CONNECTION_COMPLETE | C→B | 1 | — | first message of the handshake frame | spx:46, 591 |
| 0x3C | FPS_DIFF | C→B | backlog 0..65535 | — | every 0.5 s while streaming | spx:95, 1162-1183 |
| 0x0A, 0x14 | (unnamed) | B→C | — | 0x0A body `02`, 0x14 body `00` seen | logged once, ignored | spx:780-784, CL:950-953 |

Any other control command is logged once (first 48 body bytes, hex) and
otherwise ignored (spx:780-784). Messages handled silently: 0x39, 0x19, 0x35
(spx:102).

### 3.4 Handshake sequence (spx:531-622)

1. HTTP: login, then mint a token (§2.1, cached fast path).
2. Open the websocket (6 s). Set the socket timeout to 3 s and read **one**
   IVTP message (spx:560-563):
   - `0x17 CONNECTION_ALLOWED` → continue.
   - `0x16` or `0x08` → fail with the reason (spx:567-569, 770-776).
   - Timeout or any other message → close the websocket (0.3 s), sleep 4 s,
     retry once with the **same** token. After the second miss, fail with
     "KVM busy" (spx:555-583).
   - Socket closed (empty read) → fail immediately with "KVM socket closed",
     no retry (spx:624-629).
3. Set the timeout to the session timeout (12 s for the live backend,
   spx:1297-1300). Send **one websocket frame** containing
   `CONNECTION_COMPLETE(extra=1)` + `VALIDATE_VIDEO_SESSION(extra=1, 438 B)` +
   `RESUME_REDIRECTION(extra=0)` = 8 + 446 + 8 = 462 bytes (spx:591-593,
   CL:753-754).
4. Wait up to 6 s for `0x13` (`_await_validate`, spx:647-669). Every other
   message goes through the control handler, so a `0x35` arriving now is
   answered now. Outcomes:
   - `body[0] == 1` → VALID.
   - The privilege step WAIT_SLAVE arrives → "pending". Another client is
     master, and the BMC holds the 0x13 reply until that master answers (up to
     30 s). The session goes live in the `waiting` state, and the late 0x13 is
     handled in `_on_control` (spx:753-760): non-1 → send STOP, fail.
   - Nothing → fail: "redirection service is wedged; use Reset BMC"
     (spx:594-603).
   - Other status → fail (spx:604-605).
5. Set the timeout to 1.5 s (spx:622). The session is now live. Master is
   typically granted *unsolicited* via `0x32` step 6 (CL:761-764,
   spx:904-908).
6. On error after CONNECTION_ALLOWED, Carlo leaves cleanly with the full STOP
   close (§3.8). Before CONNECTION_ALLOWED it just closes the websocket. The
   cached HTTP session is kept either way (spx:606-621).

VALIDATE status values seen: 1 = VALID; 3 = INVALID_SESSION_INFO (wrong field
widths) (CL:748-752); 0 = INVALID_SESSION (token wrong or already consumed)
(HI:1213-1215). "SESSION_UNREGISTERED" is mentioned in HI:1168; its numeric
value is unknown.

### 3.5 VALIDATE_VIDEO_SESSION payload (438 bytes, spx:586-590)

All strings are UTF-8, truncated to the field width and NUL-padded (`_cstr`,
spx:139-141). Truncation does **not** guarantee a terminating NUL.

| Off | Size | Field | Value Carlo sends |
|---|---|---|---|
| 0 | 1 | (flag) | `0x00` |
| 1 | 129 | token | h5viewercfg `token` (the BMC compares 128 bytes; HI:1206-1212) |
| 130 | 65 | client_ip | h5viewercfg `client_ip` |
| 195 | 129 | user | literal `"domain/username"` (the viewer's fallback) |
| 324 | 49 | mac | literal `"00-00-00-00-00-00"` |
| 373 | 65 | server_ip | h5viewercfg `server_ip` |

The widths must be exact. Earlier attempts with token 128 or 127 and
server_ip 67 shifted the session-info, and the BMC answered status 3
(CL:748-752, HI:1210-1215).

### 3.6 Keep-alive, input authorization, stream priming

- **Keep-alive:** the BMC sends `0x39` about every 4 s and drops the session
  if it isn't echoed within ~2 s. Carlo echoes a header-only `0x39` from every
  read path, screenshots included (spx:785-789, CL:761-764). A healthy session
  pings; a silent one is wedged (§3.10).
- **HID authorization:** on the first `0x35 MEDIA_LICENSE_STATUS`, send in
  one frame: `0x33` (payload `[0x02]`) + `0x28` (empty) + `0x15` (35-byte
  web-session id). Without the `0x15` answer, video streams but keystrokes
  never reach the host, even as master and admin (spx:790-797, CL:755-760).
  Sent at most once per session (`_licensed`, spx:525, 790-791).
- **Priming** (start of `serve`, spx:1147-1159): send `SET_MOUSE_MODE(extra=2)`
  and then `SET_BANDWIDTH(u32 LE 13107200)`. The BMC caps the frame rate to
  the bandwidth the client declares, and the default is a trickle.
- **FPS_DIFF pacing:** send `0x3C` header-only every 0.5 s with `extra` set
  to the client backlog clamped to 0..0xFFFF. The vendor viewer reports
  `|frames_received − frames_processed|`. Carlo reports frames relayed but not
  yet delivered to the browser (spx:1162-1183, ws:600, ws:618, ws:675).
  Without FPS_DIFF the BMC drops to ~0.5 fps. With it, live streams run at
  7-11 fps (spx:1126-1128, CL:956-959, CL:968-974). For bmcview, report frames received but
  not yet decoded and presented.
- Carlo's one-shot screenshot path (`grab_frames`/`capture_png`) skips the
  priming and may time out on a throttling BMC (CL:968-974). It is also not
  wired in; report screenshots for SP-X go through a headless browser
  (`server/app/core/bmc_capture.py:165-211`).

### 3.7 Master / read-only negotiation (0x20 / 0x32)

One master (read-write); everyone else is a read-only "slave". The payload is
the *other* client: name (64 bytes, NUL-padded) + ip (65 bytes)
(spx:68-72, spx:840-845). `extra = step | (answer << 8)`.

Steps (low byte, spx:76-81):

| Step | Name | Meaning | Carlo reaction (spx:847-913) |
|---|---|---|---|
| 0 | REQ_CANCEL | a pending request was withdrawn | clear the pending request |
| 1 | REQ_MASTER | (to master) someone requests access. Via 0x20 = a new client wants to share; via 0x32 = an existing slave wants read-write | ask the operator (30 s); if no viewer is attached, grant full at once and end the session (`_yielded`) |
| 2 | WAIT_SLAVE | (to requester) the master is being asked | state `waiting` |
| 3 | REQ_TIMEOUT_TO_MASTER | (to master) you didn't answer in 30 s; the requester got full access | state `read-only` |
| 4 | RESPONSE_TO_SLAVE | (to requester) the answer is in the high byte | see answers below |
| 6 | SWITCH_MASTER | master moved; 0x32 = you are master now | via 0x32: state `full`; via 0x20: `read-only` |

Answers (high byte, spx:82-90): 0 ALLOWED → `full`; 1 DENIED / 8
BLOCKED_DENIED → Carlo sends STOP and ends ("denied"); 2 PARTIAL / 6
BLOCKED_PARTIAL → `read-only`; 3 TIMEOUT → `full` (master was silent);
4 NOT_MASTER → request aborted; 7 MASTER_RECONN → `read-only` (BMC holding the
master for a reconnect); 9 MASTER_TERMINATED → info only.

Client actions:
- **Answer a request** (spx:920-945): send `0x20` with `extra = 1 | ans<<8`
  and the requester's 129-byte peer block echoed. For ALLOWED, also send
  `0x32` with the same extra and payload; you are now read-only. Answers:
  full = 0, read-only = 2, deny = 1. For a kind-"full" request (from an
  existing slave), deny is sent as PARTIAL (keep them read-only).
- **Request full access**: header-only `0x32`, `extra = 0` (spx:947-951). The
  BMC replies WAIT_SLAVE, then the master's decision, or full access after
  30 s.
- While `read-only` or `waiting`, Carlo neither sends nor acknowledges
  keyboard or mouse input (spx:1069-1083).
- Before any of this Carlo was silently read-only whenever the BMC's own
  console opened (CL:849-865).

### 3.8 Clean close (spx:1218-1250, CL:828-848)

1. Send `0x08 STOP_SESSION_IMMEDIATE` exactly once (header-only). After this,
   every `_send` raises: no keep-alive echo, FPS_DIFF or HID may follow
   (spx:1041-1062).
2. Wait up to 2 s for the serve loop to stop reading the socket
   (spx:1243).
3. Sleep 500 ms (the vendor's `setTimeout(ws.close, 500)`) (spx:99, 1244-1245).
4. Websocket close handshake (code 1000, ≤1 s), then close TCP (spx:383-415).

Never send `0x36 CMD_KVM_DISCONNECT`. The viewer has it in its table but
never sends it. Sent with an abrupt TCP close, it left the slot and master
role held until the BMC timed out (~30 s+), and reopen reported "busy". With
STOP, the BMC's KVM count (`/api/settings/services` kvm `active_session` − 128)
is 0 within 0.3 s and a reopen connects in 0.1 s (CL:828-837). Unit test:
`tests/unit/test_bmc_kvm_spx_session.py:58-65`.

### 3.9 BMC→client STOP reasons (`extra` of a received 0x08, spx:107-118)

2 KVM service restarted · 5 KVM configuration changed · 7 web session logged
out · 8 KVM license expired · 9 KVM session timed out · 10 KVM session
terminated · 11 BMC web server restarted · 12 BMC warm reset · 13 BMC restored
to defaults · 14 another KVM client option was selected on the BMC. Carlo
echoes STOP and ends (spx:761-769).

### 3.10 Failure modes and how Carlo tells them apart

| Symptom | Diagnosis | Carlo action | Ref |
|---|---|---|---|
| No message within 3 s after upgrade (twice, 4 s apart) | slot held by another session (or not yet released) | "KVM busy" | spx:555-583, CL:810-817 |
| First message 0x16 / 0x08 | refused, with reason | error with reason | spx:567-569, 770-776 |
| Socket closed right after upgrade or CONNECTION_ALLOWED | previous session still tearing down | "KVM socket closed" | spx:624-629, CL:817-818 |
| CONNECTION_ALLOWED, then no 0x13 within 6 s and no WAIT_SLAVE | redirection service **wedged**; waiting never helps, only a cold `mc reset` | error | spx:594-603, CL:815-816 |
| WAIT_SLAVE before 0x13 | normal: another master has up to 30 s to answer | live as `waiting` | spx:647-669, CL:818-820 |
| 0x13 status 3 | VALIDATE field widths wrong | error | CL:748-752 |
| VALID, then only 0x0A/0x14 status messages and silence (no 0x39, no 0x19) | wedged video slot from a session nobody closed; neither FPS_DIFF nor GET_FULL_SCREEN helps | cold `mc reset` | CL:950-967 |
| ~0.5 fps | no SET_BANDWIDTH / FPS_DIFF | priming (§3.6) | CL:968-974 |
| Video but no input reaches the host | no 0x15 answer to 0x35, or read-only | §3.6 / §3.7 | spx:790-797, CL:755-760 |
| Picture shows only moving parts after a reattach | decoder started mid-stream (differential) | GET_FULL_SCREEN | ws:601-612, CL:765-779 |

Before suspecting the firmware, check whether another console already holds
the slot (CL:810-813). Server shutdown must STOP parked sessions, or the slot
leaks (ws:360-377, `server/app/core/lifespan.py:86-87`). A connect that
finishes after its timeout must be closed, not dropped (orphan reaping,
ws:628-644, CL:961-967).

### 3.11 Carlo's live relay (`ws_kvm`, AMI-relevant parts only)

bmcview needs none of the browser relay, but its flow control carries over:
- `SpxKvmBackend`: `frame_queue_size = 64`, `lossless_frames = True`,
  `connect_timeout = 25 s` (spx:1281-1292). The stream is differential, so
  frames are never dropped individually. On overflow Carlo flushes the whole
  queue and asks for one GET_FULL_SCREEN, rate-limited to once per second
  (ws:526-553).
- On reattach to a parked session it sends GET_FULL_SCREEN, because the new
  decoder starts blank. On cold connect the BMC sends a full frame by itself
  (ws:588-612, CL:765-779).
- Parking: after a browser disconnect the BMC session stays alive for 30 s;
  keep-alives continue and frames are discarded (ws:347, ws:733-760). A parked
  session yields at once to any access request (§3.7). A browser that stalls
  10 s on send counts as gone (ws:336, ws:683-688).
- Wire to the browser (informational): binary `<u32 LE hlen><JSON condensed
  header><compressed payload>` (spx:1214-1216). Text JSON
  `{"codec":"aspeed"}`, `{"phase":…}`, `{"kvm_access":{state,message}}`,
  `{"kvm_request":{kind,who,timeout}|null}`, `{"ksent":hid}` (ws:555-577,
  ws:709-719, spx:823-827, 855-856).

---

### 3.12 Taking a session up again, and a host without a picture (bmcview)

Not in carlo. Read from the BMC's `/viewer.min.js` and measured on
the test BMC on 2026-11-26.

- The BMC keeps a session whose connection broke for about a minute, with
  its access. A new console in that time is a second user: read-only, and
  a request for full access is asked of a master that is gone.
- The viewer takes the same session up again: a new `/kvm` websocket, the
  usual first messages, then `RESUME (0x3A)` in place of VALIDATE. Body 374
  bytes: token at 0 (129), client address at 130 (65), user at 195 (129),
  MAC at 324 (49), **session index** at 373. The index is the second byte
  of the VALIDATE answer (`0x13`), or the own entry in `ACTIVE_CLIENTS
  (0x27)`. One byte off and the BMC does not know the session.
- The BMC answers a taken-up session with `0x20`/`0x32` like a new one. A
  goodbye (`0x08`) sent before that answer is lost on it.
- Firmware fault: every connection that breaks without a goodbye leaks
  something. After 8 since the BMC booted it refuses every console until a
  cold `mc reset`.
- No picture: `PAINT_BLANK_SCREEN (0x09)`, or `POWER_STATUS (0x22)` with
  `extra` 0. The first picture afterwards is a difference unless
  `GET_FULL_SCREEN` is sent.

## 4. Video

### 4.1 Reassembly of VIDEO_PACKETS (0x19) (spx:681-727, mirrors the viewer's `cmdOnVideoPackets`)

- **Every** 0x19 payload starts with a 2-byte prefix, continuation packets
  included. Strip it unconditionally (`data = body[2:]`). Its meaning is
  unknown; Carlo ignores it.
- No frame in progress: `data` must hold at least 86 bytes. Parse the 86-byte
  frame header (§4.2); compressed data follows. `CompressSize` must be in
  0..8,000,000, otherwise the packet counts as "bad" and is dropped.
- Frame in progress: append `data`.
- The frame is complete when at least `CompressSize` bytes have arrived. Keep
  exactly `CompressSize` bytes. Any excess is discarded and counted as
  "overrun".
- `CompressSize == 0` (header-only) → nothing to draw.
- Test with multi-packet frames: `tests/unit/test_bmc_kvm_spx_session.py:158-201`.
  On the ASUS BMC no frame ever spanned packets (CL:866-871). The earlier
  "garbled console" bug came from **dropped** frames, not the parser
  (CL:871-879).

### 4.2 ASPEED frame header (86 bytes, packed, LE; `parse_frame_header` spx:420-468)

| Off | Size | Field (Carlo comment) | Used by decoder |
|---|---|---|---|
| 0 | 2 | engine version | no |
| 2 | 2 | header length | no |
| 4 | 2 | SourceModeInfo.X (width) | **yes** |
| 6 | 2 | SourceModeInfo.Y (height) | **yes** |
| 8 | 2 | (unnamed) | no |
| 10 | 2 | (unnamed) | no |
| 12 | 1 | (unnamed) | no |
| 13 | 2 | DestinationModeInfo.X | **yes** |
| 15 | 2 | DestinationModeInfo.Y | **yes** |
| 17 | 2 | (unnamed) | no |
| 19 | 2 | (unnamed) | no |
| 21 | 1 | (unnamed) | no |
| 22 | 4+4+2+2+4+4 | "frame hdr head" (6 unnamed fields) | no |
| 42 | 1 | CompressionMode | no |
| 43 | 1 | JPEGScaleFactor | no (decoder uses a fixed 16) |
| 44 | 1 | JPEGTableSelector | **yes** |
| 45 | 1 | JPEGYUVTableMapping | **yes** |
| 46 | 1 | SharpModeSelection | no |
| 47 | 1 | AdvanceTableSelector | **yes** |
| 48 | 1 | AdvanceScaleFactor | no |
| 49 | 4 | NumberOfMB | no |
| 53 | 1 | RC4Enable | **yes** (path is dead, §4.6) |
| 54 | 1 | RC4Reset | no |
| 55 | 1 | Mode420 (0 = YUV444, 1 = YUV420) | **yes** |
| 56 | 1+1+2+2+1+1+1 | INFData (7 unnamed fields) | no |
| 65 | 4 | SourceFrameSize | no |
| 69 | 4 | CompressSize (bytes of compressed data) | **yes** |
| 73 | 4 | HDebug | no |
| 77 | 4 | VDebug | no |
| 81 | 1 | InputSignal | no |
| 82 | 2 | Cursor (unnamed u16) | no |
| 84 | 2 | Cursor (unnamed u16) | no |

The condensed header Carlo hands to the decoder (spx:456-467). It is
claimed to equal the vendor viewer's `Video.parseFrame` output (decoder.py:15-17):

```json
{"SourceModeInfo":{"X":W,"Y":H}, "DestinationModeInfo":{"X":DW,"Y":DH},
 "FrameHeader":{"JPEGTableSelector":s,"JPEGYUVTableMapping":m,
                "AdvanceTableSelector":a,"RC4Enable":r},
 "Mode420":0|1, "CompressData":{"CompressSize":n}}
```

The real fixture `tests/unit/fixtures/bmc_kvm/spx-frame.json` (an SP-X
keyframe) reads: 1024×768 source and destination, Mode420 = 0,
JPEGTableSelector = 4, AdvanceTableSelector = 7, Mapping = 0, RC4Enable = 0,
CompressSize = 34224.

### 4.3 What Carlo does with frames

- **Live console:** the browser decodes them with the vendor JS in a Web
  Worker (`/static/spa/decode_worker.js`). It is byte-identical to the server
  copy (same md5 for `client/public/`, `server/app/static/spa/` and
  `server/app/core/bmc_kvm/`) (ui:257-295).
- **Server stills** (`AspeedDecoder`, decoder.py:70-95): the same JS under
  `py_mini_racer` V8 with a `self/window/setTimeout` shim (decoder.py:37-43).
  Validated pixel-identical to the in-browser canvas (decoder.py:9-13,
  HI:1155-1160).
- **Decoder input:** `dec.decode(header, i32)`, where `i32 =
  Int32Array(payload.buffer, 0, floor(len/4))`. That is **little-endian
  32-bit words**; trailing 1-3 bytes are dropped (decoder.py:55, ui:284-287).
  Before the first frame and whenever W×H changes, the caller sets the target
  with `dec.setImageBuffer({data: new Uint8ClampedArray(W*H*4)})`, with W, H =
  SourceModeInfo X, Y (decoder.py:56-60, ui:288-292, dw:990-1000). That
  *replaces* the canvas with a blank one.
- **Decoder output:** `dec.imageBuffer.data`, RGBA, row stride W×4. Painted
  pixels get A = 255; untouched pixels keep their previous value (initially
  0,0,0,0). Carlo's PNG export drops alpha (decoder.py:97-103).
- **Worker protocol** (dw:2539-2592): message `{cmd:'imageBuffer'|
  'resolution_changed', imageBuffer}` → setImageBuffer. Message
  `{header, buffer}` → queue it, decode in order, reply `{cmd:'draw',
  ibuf}`. Exceptions inside `decode` are caught and posted as
  `{cmd:'exception'}`; the frame is then silently not drawn (dw:2230-2232,
  2601-2606).
- Decoding must be **strictly in order, without drops** (§4.5). A fresh
  decoder needs a full frame.

### 4.4 Algorithm of `decode_worker.js` (porting guide)

The file is a JPEG-derived ASPEED video-engine decoder: Huffman-coded 8×8
DCT blocks plus VQ colour-palette blocks plus an inter-frame residual
("pass 2"), addressed on a block grid. It is 2608 lines, mostly tables. Code
lives in `Decoder` (dw:729-2472).

**Entry point:** `Decoder.prototype.decode(hdr, words)` (dw:2144-2233), which
calls `decodeBuffer()` (dw:2236-2412).

**Per-frame setup** (`decode`):
1. If (width, height, mode420) ≠ (Src.X, Src.Y, Mode420): set realWidth =
   width = Src.X and realHeight = height = Src.Y, `div = Mode420==1 ? 16 : 8`,
   and round width and height up to a multiple of `div` (realW/realH stay
   unrounded) (dw:2150-2165).
2. If (tmp_w16, tmp_h16, mode420) ≠ (Dst.X, Dst.Y, Mode420): set tmp_w16 and
   tmp_h16 to Dst rounded up to `div`. These define the block grid
   (dw:2167-2184).
3. `mode420 = Mode420`. Note `CompressBufferSize = CompressSize / 4` is a real
   division (dw:2186-2188).
4. If RC4Enable == 1, the code throws (dead path, §4.6).
5. Rebuild quant tables when `firstframe` or JPEGTableSelector /
   AdvanceTableSelector / JPEGYUVTableMapping changed (dw:2199-2213).
6. Reset the bit reader: `cur = w[0]`, `next = w[1]`, `idx = 2`,
   `newbits = 32`, `txb = tyb = 0`, and the DC predictors Y/Cb/Cr = 0 (i16)
   (dw:2215-2223).

**Bit reader** (`lookKbits` dw:1003-1007, `skipKbits` dw:1009-1064,
`updateReadBuf` dw:1746-1766, which is the same algorithm, `getKbits`
dw:1066-1074). Words are LE u32, bits are consumed MSB-first. `cur` always
holds the next 32 bits; `next` holds `newbits` further bits, left-aligned.

```
peek(k)  = cur >> (32-k)                                  // k in 1..=27
skip(k):
  if k >= newbits:                                         // need a new word
      w = (idx < len) ? words[idx] : 0;  idx += 1          // past-end reads as 0*
      cur  = (cur << k) | ((next | (w >> newbits)) >> (32-k))
      next = (w & (0xFFFF_FFFF >> (k-newbits))) << (k-newbits)
      newbits = 32 + newbits - k
  else:
      cur = (cur << k) | (next >> (32-k));  next <<= k;  newbits -= k
get(k)   = v = peek(k); if v & (1<<(k-1)) == 0 { v += 1 - (1<<k) }; skip(k); v   // JPEG EXTEND
```

\* The clamp at dw:1019-1021 is dead: it modifies `this._index` but reads with
the local `_index` and then overwrites `this._index` (dw:1014, 1025-1027,
1063). Out-of-range typed-array reads give `undefined & x = 0`. JS shift
counts are taken mod 32; with k in 1..27 no wrap occurs, but a Rust port
should still guard k = 0 and k = 32.

**Main loop** (`decodeBuffer`, dw:2260-2406): `do { switch (cur >>> 28) … ;
moveBlockIndex() } while (idx < CompressSize/4)`. Block codes (constants at
dw:2241-2256; the prototype copy at dw:949-972 is commented out):

| Code | Name | Header bits | Action | QT pair |
|---|---|---|---|---|
| 0x0 | JPEG_NO_SKIP | 4 | JPEG block at the current position | 0 / 1 |
| 0x8 | JPEG_SKIP | 20 | `txb = (cur>>20)&0xFF`, `tyb = (cur>>12)&0xFF` (`updateXY` dw:2118-2121), then JPEG block | 0 / 1 |
| 0x2 | JPEG_NO_SKIP_PASS2 | 4 | pass-2 residual block | 2 / 3 |
| 0xA | JPEG_SKIP_PASS2 | 20 | position, then pass-2 | 2 / 3 |
| 0x4 | LOW_JPEG_NO_SKIP | 4 | JPEG block with the "advance" tables | 2 / 3 |
| 0xC | LOW_JPEG_SKIP | 20 | position, then LOW_JPEG | 2 / 3 |
| 0x5 / 0xD | VQ_[NO_]SKIP_1_COLOR | 4 / 20 | VQ, 1 palette entry, solid fill | — |
| 0x6 / 0xE | VQ_[NO_]SKIP_2_COLOR | 4 / 20 | VQ, 2 entries, 1 bit/pixel | — |
| 0x7 / 0xF | VQ_[NO_]SKIP_4_COLOR | 4 / 20 | VQ, 4 entries, 2 bits/pixel | — |
| 0x9 | FRAME_END | — | return | — |
| 0x1, 0x3, 0xB | (default) | **3** (sic) | nothing drawn; advance | — |

"SKIP" variants carry an explicit block address (the encoder skipped the
unchanged blocks before them). "NO_SKIP" means the next block in raster
order. The bit cost of a SKIP header is 4 + 8 (x) + 8 (y).

Every case except 0x9 ends with `moveBlockIndex` (dw:2079-2106). With
`B = 8` (444) or `16` (420): `txb += 1; if txb >= tmp_w16/B { tyb += 1; if
tyb >= tmp_h16/B { tyb = 0 }; txb = 0 }`.

Block-type histogram of the only captured SP-X frame (1024×768 444
keyframe; evaluated locally under Node): code 0x0 × 12288 (= 128 × 96, every
block), then 0x9. The other paths (SKIP, PASS2, LOW_JPEG, VQ) are never
exercised by any Carlo fixture.

**JPEG block** (`decompressJPEG` dw:1983-2026). Data units are decoded and
IDCT'd one at a time into `YUVTile` (u8[768]) at offset `off`:
- 444: Y@0 (Huffman set 0, QT `q`), Cb@64 (set 1, QT `q+1`), Cr@128 (set 1,
  QT `q+1`). Each unit's IDCT output is a `YUVTile` block at its offset.
- 420: Y@0, Y@64, Y@128, Y@192 (set 0, QT `q`), Cb@256, Cr@320 (set 1, QT
  `q+1`).
- DC predictors: one shared Y predictor across all Y units; separate Cb and
  Cr predictors. They are reset **only per frame** (dw:2220), not per block,
  and they carry across VQ blocks and skips. Storage is `Int16Array(1)`, so it
  wraps at 16 bits (dw:804-806).
- Then `convertYUVtoRGB(txb, tyb)`.

**Huffman data unit** (`decodeHuffmanDataUnit` dw:1452-1511):

```
coef[0..64] = 0
k = DC.len[cur>>16]; c = peek(k); skip(k); s = DC.V[(k<<8) | ((c - DC.minor[k]) & 0xFF)]
if s != 0 { pred = i16(pred + get(s)) };  coef[0] = pred
n = 1
do { k = AC.len[cur>>16]; c = peek(k); skip(k); rs = AC.V[(k<<8)|((c-AC.minor[k])&0xFF)]
     r = rs>>4; s = rs&15
     if s == 0 { if r != 15 break; n += 16 }
     else { n += r; coef[dezigzag[n]] = get(s); n += 1 }
} while n < 64
```

`dezigzag` (dw:25-37) maps zig-zag order to natural row-major order. It has
15 extra entries (= 63) at indices 64-78 for corrupt input; clamp to 63.

**Huffman tables** (dw:43-113, `loadHuffmanTable` dw:1412-1450,
`initHuffmanTable` dw:1514-1519): set 0 = JPEG Annex K.3 luminance DC/AC,
set 1 = chrominance DC/AC. These are fixed and never transmitted. Y uses set
0, Cb/Cr use set 1 (dw:739-744). `HTDC[2..3]`/`HTAC[2..3]` are unused.
`len[]` is a 65536-entry table from 16-bit prefix to code length, built from
the threshold tables `*_HUFFMANCODE` (dw:115-548). Only their odd (length)
entries matter; the `_LOW_BYTE` tables duplicate those lengths. Local check:
for every valid code this equals canonical JPEG decoding of the Annex K
tables. The only mismatches are invalid all-ones prefixes (127 for DC lum,
31 for DC chroma), which decode to symbol 0 (an unset `V` entry). **A
standard canonical JPEG Huffman decoder over the Annex K tables, peeking 16
bits, is equivalent.**

**Quantization** (`setQuantizationTable` dw:1077-1094, `load*Quant*`
dw:1096-1410). For QT n in 0..3, in natural order j = row·8 + col:

```
base = table(n)[j]          // clamp to 1..255; scale factor is the constant 16, so x*16/16 = x
qt[n][j] = floor(base * aan[row] * aan[col]) * 65536
aan = [1.0, 1.387039845, 1.306562965, 1.175875602, 1.0, 0.785694958, 0.541196100, 0.275899379]
```

The zig-zag write-then-read in `setQuantizationTable` is a no-op round trip.
Tables `Tbl_*` (dw:550-724) are already natural order (Tbl_000Y = standard
luminance × 1.25).

| QT | Source table | Selector |
|---|---|---|
| 0 (Y) | `Tbl_{000,014,029,043,057,071,086,100}Y`[sel] | JPEGTableSelector (0..7) |
| 1 (C) | the `…UV` table for sel, or the `…Y` table if JPEGYUVTableMapping == 1 | JPEGTableSelector |
| 2 (Y) | as QT 0 | AdvanceTableSelector |
| 3 (C) | as QT 1 | AdvanceTableSelector |

A selector outside 0..7 hits no `switch` case and leaves a stale or empty
table (initially `[]` → NaN → 0). This is undefined behaviour; reject it.

**IDCT** (`inverseDCT` dw:1530-1744): the IJG `jidctfst`-style AAN integer
IDCT with 8-bit fixed constants `277, 362, 473, 669` (`>> 8`).
- Column pass: `t = (qt[c+8i] * coef[c+8i]) >> 16`, with a shortcut when rows
  1..7 are zero (output identical).
- Row pass: full butterfly; output `range[((x >> 3) & 1023) + 384]` into
  `YUVTile[off + row*8 + col]`.
- `workspace` is a **Uint32Array**, and JS `>>` applies ToInt32. The
  observable semantics are exactly **i32 wrapping arithmetic**: use
  `wrapping_mul/add/sub` and arithmetic `>>`. The products stay below 2^53, so
  the JS doubles are exact.
- `range` (rangeLimitTable, dw:857-928, 1408 entries, IJG layout, verified by
  evaluation): `[0,256)=0`, `[256,512)=0..255`, `[512,896)=255`,
  `[896,1280)=0`, `[1280,1408)=0..127`. For the IDCT this is
  `clamp(x/8 + 128)` with IJG wrap behaviour for large |x|.

**Colour conversion** (`convertYUVtoRGB` dw:1769-1903):
- Lookup tables, 256 entries each (dw:791-795): `m_Y ≈ round(1.164(y−16))`,
  `m_CrToR ≈ 1.596(cr−128)`, `m_CbToB ≈ 2.018(cb−128)`,
  `m_CbToG ≈ −0.391(cb−128)`, and **`m_CrToG` is an exact copy of
  `m_CbToG`** (verified: identical arrays; BT.601 would be −0.813). Copy the
  tables verbatim for pixel identity (§8).
- Per pixel: `r = Y[y]+CrToR[cr]`, `g = Y[y]+CbToG[cb]+CrToG[cr]`,
  `b = Y[y]+CbToB[cb]`; each output is `v < 0 ? 0 : range[v+256]`
  (= min(v,255)); A = 255.
- **444** (dw:1787-1842): an 8×8 block at (txb·8, tyb·8). For row r and col c:
  `Y = tile[r*8+c]`, `Cb = tile[64+…]`, `Cr = tile[128+…]`. Byte index
  `n = ((py+r)*realW + px + c)*4`. Always store `prevYUV[n..n+2] = (Y,Cb,Cr)`.
  Write RGBA only if `n < realW*realH*4`. Columns per row:
  `t = realW − px; if t == 0 || t > 8 { t = 8 }`. Note: t == 0 → 8 wraps into
  the next row, and t < 0 loops forever (dw:1795-1835). **Clip to x < realW,
  y < realH in a port.**
- **420** (dw:1843-1901): a 16×16 tile at (txb·16, tyb·16). Luma comes from 4
  blocks: `y = tile[blk*64 + (r%8)*8 + c%8]` with `blk = (r/8)*2 + c/8`;
  chroma is subsampled: `cb = tile[256 + (r/2)*8 + c/2]`,
  `cr = tile[320 + …]`. This equals the `s`/`inds`/`mArray` tables
  (dw:800-802), checked by evaluation. Row start: `pos = py*width(padded) +
  px`, then `+= realW` per row (inconsistent if width ≠ realW). There is no x
  clip, and no `prevYUV` store. A hack draws only 8 rows when padded height ==
  608 and tyb == 37 (800×600). Rows past the buffer are dropped by the typed
  array. **Port: clip x/y instead.**

**Pass 2** (`decompressJPEGPass2` dw:2028-2039, `convertYUVToRGBPass2`
dw:1906-1980):
- Always decodes **3** units (Y@0 with set 0 / QT 2, Cb@64 and Cr@128 with
  set 1 / QT 3), even in 420, which keeps the bitstream in sync.
- 444 only: `y = clamp(prevYUV[n] + tile[m] − 128, 0, 255)`, likewise Cb and
  Cr, then convert. A channel is written **only if its pre-clamp value is ≥ 0**,
  otherwise the old byte stays (dw:1959-1964). `prevYUV` is **not** updated.
- 420: no-op (dw:1977-1979).

**VQ block** (`updateVQColor` dw:2128-2142, `decompressVQ` dw:2041-2077):
- After the 4- or 20-bit header, for i in 0..N (N = 1, 2, 4):
  `vq_index[i] = (cur>>29)&3`. If `cur>>31 == 0`, skip 3 bits (cache hit).
  Otherwise `vq_color[vq_index[i]] = (cur>>5) & 0xFFFFFF` (packed Y<<16 |
  Cb<<8 | Cr) and skip 27 bits.
- Pixels: 64 in raster order. With 0 bits/pixel the whole block is
  `vq_color[vq_index[0]]`; otherwise each pixel is
  `vq_color[vq_index[peek(bits)]]` followed by skip(bits).
- Fill `tile[p]=Y`, `tile[64+p]=Cb`, `tile[128+p]=Cr`, then
  `convertYUVtoRGB`. In 420 mode that function would misread this 444 layout;
  presumably the encoder never sends VQ in 420 (unknown).

### 4.5 State that persists across frames

| State | Init | Ref |
|---|---|---|
| RGBA canvas (caller-owned `imageBuffer`): untouched blocks keep the last frame. **This is what makes the stream differential.** | caller | dw:990-1000 |
| `previousYUVData`, `Int32Array(4·1600·1200)`: Y,Cb,Cr per pixel (stride 4), base for pass 2. Pixels past 1.92 Mpx (e.g. the bottom rows of 1920×1080) are silently unsaved, so pass 2 there yields NaN and skips the write | zeros | dw:789 |
| VQ palette `Color[4]` + `Index[4]` | `0x008080, 0xFF8080, 0x808080, 0xC08080`; `0,1,2,3` | dw:833-840 |
| `m_QT[0..3]`, selector, advance_selector, Mapping, firstframe | rebuilt on change | dw:782-786, 2199-2213 |
| width/height/realW/realH/tmp_w16/tmp_h16/mode420 | mode420 = −1 forces setup | dw:819-844 |
| Reset every frame: bit reader, txb/tyb, DC predictors | — | dw:2215-2223 |

### 4.6 Dead or unused code (for this firmware)

- **RC4 decryption is broken three ways:** `this.s` (the RC4State, dw:769) is
  overwritten by the 420 block-selector array (dw:801), so `setupDecodeRC4`
  throws on `this.s.m`. `RC4Crypt` uses an undefined `b` (dw:2464). `decode`
  references a bare `CompressBufferSize` (dw:2196) and applies RC4 to the
  *previous* `m_RecvBuffer`. `decodeKeys = "fedcba9876543210".split()` is a
  one-element array (dw:767). Net effect: a frame with RC4Enable = 1 is never
  decoded (exception caught). Encrypted KVM video is unsupported by this
  decoder.
- Unused: `CompressHeader` (dw:2486-2503), `SOCIVTPPktHdr` (dw:2513-2522),
  `nZeroACTerms`, `HTDC/HTAC[2..3]`, the commented constant block
  (dw:938-988), the `*_LOW_BYTE` value columns, the header fields
  JPEGScaleFactor and AdvanceScaleFactor (SCALEFACTOR is a fixed 16,
  dw:814-817), CompressionMode, SharpMode, NumberOfMB and RC4Reset.
- Unknown block codes 0x1/0x3/0xB consume 3 bits, not 4. Probably never
  emitted.

---

## 5. Input

Carlo's browser sends compact semantic events; the **server** builds the IUSB
packets (ui:361-395, spx:1064-1096):
- `[0x01, hid, down]`: key (3 bytes).
- `[0x02, mask, x u16 LE, y u16 LE, w u16 LE, h u16 LE, wheel i8]`: pointer
  (11 bytes). x/y are framebuffer pixels; w/h are the frame size.
- `[0x20, choice]`: answer a request (0 full, 1 read-only, 2 deny).
- `[0x21]`: request full access.

### 5.1 IUSB HID packet inside IVTP 0x01 (`_iusb_header` spx:977-997)

| Off | Size | Endian | Field | Keyboard | Mouse |
|---|---|---|---|---|---|
| 0 | 2 | LE | IVTP cmd | 0x0001 | 0x0001 |
| 2 | 4 | LE | IVTP len = total − 8 | 41 | 39 |
| 6 | 2 | LE | IVTP extra | 0 | 0 |
| 8 | 8 | — | signature `"IUSB    "` | | |
| 16 | 1 | | major | 1 | 1 |
| 17 | 1 | | minor | 0 | 0 |
| 18 | 1 | | IUSB header size | 32 | 32 |
| 19 | 1 | | checksum: `sum(bytes[8..40]) ≡ 0 mod 256` (the 32 header bytes only) | | |
| 20 | 4 | LE | data length = total − 40 | 9 | 7 |
| 24 | 1 | | (0) | 0 | 0 |
| 25 | 1 | | device | 0x30 (48) | 0x31 (49) |
| 26 | 1 | | protocol | 0x10 (16) | 0x20 (32) |
| 27 | 1 | | direction `IUSB_FROM_REMOTE` | 0x80 | 0x80 |
| 28 | 1 | | devnum | 2 | 2 |
| 29 | 1 | | ifnum | 0 | 1 |
| 30-31 | 2 | | (0) | | |
| 32 | 4 | LE | sequence (separate counters for keyboard and mouse, from 0, +1 per packet) | | |
| 36-39 | 4 | | (0) | | |
| 40 | 1 | | report length | 8 | 6 |
| 41.. | | | report | 8 bytes | 6 bytes |

Keyboard report (spx:999-1021), 49 bytes total:

| Off | Meaning |
|---|---|
| 41 | modifier bitmask (bit = usage − 224: LCtrl, LShift, LAlt, LGUI, RCtrl, RShift, RAlt, RGUI) |
| 42 | "autobreak": 1 on a non-modifier key-down, else 0 (exact BMC semantics unknown) |
| 43 | key usage on a non-modifier down, else 0 |
| 44-48 | 0 |

- A modifier event toggles its bit in the server-held mask and sends a report
  with key = 0.
- A non-modifier up sends key = 0.
- There is only one key slot, so no n-key rollover: a second down replaces the
  first, and any up clears it.

Mouse report (spx:1023-1034), 47 bytes total:

| Off | Meaning |
|---|---|
| 41 | buttons: L = 1, R = 2, M = 4. The browser remaps its own L=1/M=2/R=4 (ui:368-369, 384-386) |
| 42 | i16 LE x = clamp(round(px·32767/w), −32767, 32767). Python `round` is half-to-even |
| 44 | i16 LE y, likewise with h |
| 46 | wheel i8: +1 scroll up (deltaY < 0), −1 down (ui:426-431) |

- `SET_MOUSE_MODE` (0x1C) with `extra = 2` (absolute) is sent once at stream
  start; 1 = relative is never used (spx:1036-1039, 1151).
- Carlo acknowledges a key-down to the UI only after it hit the BMC socket
  (`{"ksent":hid}`), and never in read-only mode (spx:1198-1206).

### 5.2 Key mapping (client side, ui:79-102)

The mapping is from **`KeyboardEvent.code`** (the physical key, independent
of layout) to the HID usage. It lives in the **client**; the server receives
the usage. `KeyboardEvent.location` is no longer used (§8: the notes are
stale).

| code | usage | code | usage |
|---|---|---|---|
| KeyA..KeyZ | 4..29 | Digit1..Digit9 / Digit0 | 30..38 / 39 |
| Enter, Escape, Backspace, Tab, Space | 40, 41, 42, 43, 44 | Minus, Equal, BracketLeft, BracketRight, Backslash | 45..49 |
| Semicolon, Quote, Backquote, Comma, Period, Slash | 51..56 | CapsLock | 57 |
| F1..F12 | 58..69 | PrintScreen, ScrollLock, Pause | 70, 71, 72 |
| Insert, Home, PageUp, Delete, End, PageDown | 73..78 | ArrowRight, ArrowLeft, ArrowDown, ArrowUp | 79, 80, 81, 82 |
| NumLock, NumpadDivide, NumpadMultiply, NumpadSubtract, NumpadAdd, NumpadEnter | 83..88 | Numpad1..Numpad9, Numpad0, NumpadDecimal | 89..97, 98, 99 |
| ContextMenu | 101 | ControlLeft, ShiftLeft, AltLeft, MetaLeft | 224..227 |
| ControlRight, ShiftRight, AltRight, MetaRight | 228..231 | | |

Unmapped keys (e.g. IntlBackslash = 100, F13+, media keys) are dropped
(ui:436-437).

### 5.3 Special combos and helpers (client side)

- Ctrl+Alt+Del (`224, 226, 76`), Del alone, and Ctrl+Alt+F1..F12 (usage
  57+n). Keys are pressed in order and released in reverse (ui:459-479).
- Paste-as-keystrokes: the US layout only (`client/src/lib/util/kvmText.ts:4-23`),
  with Shift for shifted characters and 20 ms between events. Unsupported
  characters abort before anything is sent (ui:481-519).
- On window blur, and before a paste, a key-up is sent for every held key
  (ui:454-457, ui:614-622).
- There is no BMC-side macro use. `GET_USER_MACRO` is only sent as part of
  the 0x35 answer.

---

## 6. Virtual media (Carlo's native transport)

### 6.1 Connection (vm:225-303)

1. Fresh HTTP login plus token mint (§2.3).
2. Read `GET /api/settings/media/remotesession` → `vmedia_attach` (§6.6). If
   it is 1, Carlo only logs a warning (vm:199-238).
3. Open the websocket `wss://<ip>/cd-server` (port 443, single-port ON) with
   subprotocols `["binary","base64"]`, headers `Cookie: QSESSIONID=<qs>` and
   `Origin: https://<ip>`. Certificate verification is off, `max_size=None`,
   and client pings are disabled (vm:245-250). Carlo never runs the
   single-port check on this path (§8).
4. Send `AUTH` and then `DEVICE_INFO` as **two** websocket messages
   (vm:251-252).
5. Loop on `recv` with a 5 s timeout, which just loops (vm:254-298).
6. On stop, send a `MEDIA_DISCONNECT` control packet, close the websocket,
   then do the HTTP logout (vm:299-303, vm:241-242).

### 6.2 IUSB header (offsets absolute; `_hdr` vm:73-81)

| Off | Size | Endian | Field | Value |
|---|---|---|---|---|
| 0 | 8 | — | signature | `"IUSB    "` |
| 8 | 1 | | major | 1 |
| 9 | 1 | | minor | 0 |
| 10 | 1 | | header length | 32 |
| 11 | 1 | | checksum: **whole packet** sums to 0 mod 256 (`_cksum` vm:84-86) | |
| 12 | 4 | LE | **data length = len(wire) − 32**. The BMC uses this to cut messages out of the stream (vm:89-99, CL:1015-1026) | |
| 16 | 1 | | (0) | 0 |
| 17 | 1 | | device (Carlo's KVM name) | 0x05 |
| 18 | 1 | | protocol | 0x01 |
| 19 | 1 | | direction | 0x80 |
| 20-22 | 3 | | devnum / ifnum / (0) | 0 |
| 23 | 1 | | instance | 0 |
| 24 | 4 | LE | sequence | 0 (never incremented) |
| 28 | 4 | | (0) | 0 |

The same 32-byte layout appears in the KVM HID packet at +8 (§5.1), but the
**checksum coverage differs**: header-only there, whole packet here. Both are
as implemented and working live (§8).

### 6.3 SCSI sub-packet (offsets absolute; vm:41-45, vm:105)

| Off | Size | Endian | Field |
|---|---|---|---|
| 32 | 9 | | not interpreted by Carlo; echoed back in replies |
| 41 | 12 | | `O_OPCODE = O_CDB`: the SCSI CDB as forwarded by the BMC (byte 41 = opcode; vendor control opcodes 0xF1-0xF8 sit here too) |
| 53 | 1 | | status: 0 GOOD, 1 otherwise |
| 54 | 1 | | sense key |
| 55 | 1 | | ASC |
| 56 | 1 | | ASCQ |
| 57 | 4 | LE | data length |
| 61 | n | | data |

`_SCSI_PKT = 62` is the size of the packet structure (61 + a 1-byte data
placeholder). Vendor sub-structures start at offset 62.

### 6.4 Packets

| Packet | Dir | Wire size (declared) | Content | Ref |
|---|---|---|---|---|
| AUTH (opcode 0xF2 @41) | C→B | 193 (161) | `[62] = 0` (auth flag); `[63..192]` token from h5viewercfg, NUL-padded, max 130 bytes | vm:115-121 |
| DEVICE_INFO (0xF8) | C→B | 193 (161) | `[62..65]` u32 LE 3 (`_H5VIEWER` client type); `[66..]` filename, NUL-terminated, max 126 bytes + NUL. The BMC shows it under Active Redirections | vm:124-132, session.py:44-49 |
| Control: KEEP_ALIVE (0xF3) echo, MEDIA_DISCONNECT (0xF7) | C→B | 61 (29) | header + opcode only | vm:135-139 |
| DEV_REDIR_ACK (0xF1) | B→C | — | status at `[62]` (§6.5) | vm:267-282 |
| KEEP_ALIVE (0xF3) | B→C | — | answer with the control echo | vm:283-285 |
| KILL_REDIR (0xF6), MEDIA_DISCONNECT (0xF7) | B→C | — | stop serving | vm:286-287 |
| SCSI request (any other opcode) | B→C | — | CDB at 41..52 | vm:288 |
| SCSI reply | C→B | 61 + data | copy `req[0:61]`; `[53]` status; `[54..56]` sense; `[57]` u32 LE data length; data at 61; `[12] = len − 32`; `[19] = 0x80`; whole-packet checksum | vm:149-160 |

Sizes: 193 = 62 + 32 + 98 + 1. The vendor slices its 291-byte DEVICE_INFO
request out of the 193-byte auth buffer, and `ArrayBuffer.slice` clamps, so
both packets are 193 bytes on the wire (vm:101-105). Declaring 31 bytes too
many in the length field desynced the BMC permanently: AUTH was still ACKed,
but DEVICE_INFO never registered and no USB gadget appeared. The tell is ACK
status 1, exactly one READ CAPACITY, then silence (CL:1015-1026).

The sense data for a CHECK CONDITION reply comes from an internal REQUEST
SENSE on the target (vm:142-146, vm:290).

### 6.5 DEV_REDIR_ACK status (vm:46-63)

1 ACCEPTED · 2 CONNECTION_DENIED · 3 LOGIN_FAILED · 4 IN_USE (CD slot held;
up to 3 min) · 5 PERM_DENIED · 6 OTHER_ERROR · 7 MEDIA_IN_DETACH_STATE
(Attach Mode = Detach) · 8 MAX_USER · 9 UNABLE_TO_CONNECT.

Statuses 2-9 are fatal **only before the first SCSI command has been
served**. Later ones are logged and ignored: ASRock Rack sends a spurious
status 8 a few seconds into a working session (vm:269-282, CL:1048-1051).

### 6.6 Bootability gate: `vmedia_attach`

`GET /api/settings/media/remotesession` (Cookie + `X-CSRFTOKEN`) returns
`vmedia_attach`, read straight from the vendor UI's `source.min.js`:
- **0 = Attach**: the virtual CD is always present, including at POST.
- **1 = Auto Attach**: the CD exists only while a redirection session runs.
  It hot-plugs into a running OS but is absent at POST, so it never appears
  in the boot menu (vm:199-219, CL:997-1007).

`local_media_support` is not the gate (CL:1006-1007). Carlo only warns and
never changes the setting. bmcview must not change it either (brief); report
it instead. With both this setting and the length prefix right, firmware POST
went from 1 to 280 SCSI commands, and a full Proxmox VE install ran from a
mounted ISO (verified-live on ASRock Rack, CL:1009-1014, HI:1368-1375).

### 6.7 SCSI quirks of the AMI gadget (`server/app/core/bmc_vmedia/scsi.py`)

1. **READ(12) transfer length is LITTLE-endian** (cdb[6:10] as `<I`). The LBA
   stays BE (cdb[2:6]); READ(10)'s length is BE u16 (cdb[7:9]). Reading it BE
   turned 8 into 0x08000000 sectors, a 1.7 GB reply, a `/cd-server` RST and a
   USB disconnect (scsi.py:162-174, CL:1040-1042).
2. **Max 0x40 sectors per reply** (`MAX_READ_SECTORS`, 128 KiB). Larger
   requests are served short and the guest re-reads (scsi.py:25-27,
   scsi.py:156-159).
3. **Out-of-range read = GOOD + 0 bytes**, never CHECK CONDITION: the vendor
   just Blob-slices past EOF. An error reply to an end-of-disc probe RSTs the
   socket (scsi.py:147-155).
4. **The first TEST UNIT READY returns CHECK CONDITION, UNIT ATTENTION,
   ASC/ASCQ 0x28/0x00** (medium may have changed). Without it the gadget never
   starts forwarding data reads (scsi.py:54-58, scsi.py:81-85).
5. **Eject detection:** opcode 0x1B (START STOP UNIT) whose bytes cdb[2..6]
   read as LE u32 equal `0x00020000`, i.e. `cdb[4] == 0x02` (LoEj = 1,
   Start = 0) with cdb[2], cdb[3], cdb[5] zero → stop serving. The vendor
   reads this "LBA" LE (vm:293-298).
6. INQUIRY, MODE SENSE and REQUEST SENSE are said to be answered by the BMC
   gadget itself; only data-bearing commands are forwarded (vm:14-16,
   code-only claim). The full SCSI target is documented elsewhere.

### 6.8 Unmount

`stop` set → send `MEDIA_DISCONNECT` (0xF7) control → websocket close (the
`async with` exits) → `DELETE /api/session` (vm:299-303, vm:239-242). The API
waits up to 8 s for the task, then cancels it (`server/app/core/bmc_vmedia/session.py:96-108`).
Always unmount cleanly: an unclean close wedges the single CD slot until a
BMC reset (CL:989-992, CL:1051-1053).

### 6.9 Redfish VirtualMedia

**Not used by Carlo, for this family or any other.** A repo-wide search for
`VirtualMedia|virtual_media|InsertMedia|EjectMedia` (excluding `.git`,
`node_modules` and the built SPA) finds nothing, and HISTORY.md has no
mention. The bmcview brief plans Redfish `InsertMedia`/`EjectMedia` for ISO
mounting, but Carlo has no evidence for or against it on AMI BMCs. Carlo's
only validated AMI mount path is `/cd-server`. Whether `vmedia_attach` also
governs Redfish-inserted media is unknown.

---

## 6A. ASPEED SoC / firmware variants

**Bottom line:** Carlo has no notion of the SoC. Neither `decode_worker.js`
nor `spx_capture.py` contains a branch on AST2400/2500/2600, and no SoC or
video-engine version is stored per host. Everything that can differ arrives
per frame in the 86-byte header (§4.2) and the decoder follows it. The SoC of
a given board appears in Carlo only as incidental notes (§6A.2). Statements
marked *inferred* are my reading, not something Carlo states or tested.

### 6A.1 Stream parameters that vary per frame / SoC / firmware

| Parameter | Where (offset, width) | Parsed by Carlo | Effect in decoder | Seen live |
|---|---|---|---|---|
| Engine version | hdr 0, u16 | read, discarded (spx:437) | none | value never recorded |
| Header length | hdr 2, u16 | read, discarded (spx:437); Carlo assumes a fixed 86 (spx:100, 701) | none | never recorded. A firmware with another header length would mis-parse silently (*inferred*) |
| SourceModeInfo X/Y | hdr 4/6, u16 each | yes (spx:438) | canvas size, padded up to a multiple of 8 (444) or 16 (420) (dw:2150-2164); client allocates W·H·4 RGBA (ui:283-292) | 1024×768 only (fixture; HI:1159) |
| DestinationModeInfo X/Y | hdr 13/15, u16 each | yes (spx:439) | block-grid wrap `tmp_w16/tmp_h16` (dw:2167-2184, 2087-2090) | 1024×768, equal to source. Source ≠ destination (scaling) never seen |
| CompressionMode | hdr 42, u8 | discarded (spx:441) | none; the mode is implied by the per-block codes | unknown |
| JPEGScaleFactor / AdvanceScaleFactor | hdr 43 / 48, u8 | discarded (spx:442, 447) | none; decoder uses a fixed 16 (dw:814-817, 1135, 1294) | unknown. A firmware sending ≠ 16 would decode with wrong quantisation (*inferred*) |
| JPEGTableSelector | hdr 44, u8 | yes | picks 1 of 8 base tables `Tbl_000..100` for QT 0/1 (dw:1108, 1172, 1199); used by codes 0x0/0x8 (dw:2265, 2274). No `default:` case, so a value > 7 keeps the previous table | 4 (fixture) |
| JPEGYUVTableMapping | hdr 45, u8 | yes | 1 = chroma uses the Y tables (dw:1171, 1333) | 0 (fixture). Mapping = 1 never seen |
| SharpModeSelection | hdr 46, u8 | discarded | none | unknown |
| AdvanceTableSelector ("Dual-JPEG", dw:1293) | hdr 47, u8 | yes | picks the tables for QT 2/3 (dw:1266, 1334, 1361); used by pass 2 (0x2/0xA; dw:2281, 2290) and LOW_JPEG (0x4/0xC; dw:2375, 2384) | 7 (fixture), but no block in the fixture uses QT 2/3 |
| NumberOfMB | hdr 49, u32 | discarded | none | unknown |
| RC4Enable / RC4Reset | hdr 53 / 54, u8 | RC4Enable yes, Reset discarded | RC4 path is dead (§4.6) | 0 (fixture) |
| Mode420 | hdr 55, u8 | yes | 0 = 444, 8×8 blocks; 1 = 420, 16×16 blocks, 4Y+Cb+Cr (dw:2156, 1787, 1994, 2087). Pass 2 exists only for 444 (dw:1913). Values other than 0/1 are handled inconsistently (grid 8, colour path 420) | 0 (fixture). 420 never seen |
| CompressSize | hdr 69, u32 | yes; capped at 8 000 000 (spx:103, 709) | word count = size/4 (dw:2188) | 34 224 (fixture); 151 KB full frame on an ASRock BMC (CL:777) |
| Block framing `BLOCK_AST2100_*` | bitstream | n/a | 4-bit code (`START_LENGTH`), 20 bits for skip codes = code + 8-bit x + 8-bit y (`SKIP_LENGTH`), 3 bits for unknown codes (dw:2255-2256, 2398-2401, updateXY dw:2118) | only code 0x0 and 0x9 (fixture) |
| 2-byte VIDEO_PACKETS prefix, frames spanning packets | IVTP 0x19 | yes (spx:681-727) | n/a | 0 continuations in 2700+ frames on an ASUS BMC (CL:870) |

Notes:
- The `BLOCK_AST2100_*` names are the only SoC reference in the decoder. The
  vendor ships this one decoder for the whole AMI viewer; the AST2100 block
  format is evidently what later SoCs still emit (*inferred* from the names
  and from it working on the boards in §6A.2).
- **Maximum resolution:** no explicit limit anywhere. Implicit ones: skip
  codes address blocks with 8 bits, i.e. 2048 px in 444 and 4096 px in 420
  (*inferred* from dw:2118, 2255-2256); `previousYUVData` covers 1600×1200
  pixels (dw:789), beyond which pass 2 breaks (§4.5); `_MAX_FRAME` 8 MB.
  1920×1080 and 1920×1200 were never run through this decoder (the 1920×1200
  note at HI:1608 is a Dell iDRAC, a different codec).
- What changes with the SoC in practice (higher resolutions, 420 at high
  resolution or low bandwidth, other engine versions) is **not determinable
  from Carlo**. Treat it as unknown; a recorded stream per SoC is the only
  evidence.

### 6A.2 What Carlo has seen live, and on what

| Board / BMC | SoC per Carlo | What was exercised | Ref |
|---|---|---|---|
| Gigabyte R152-P30 (BMC previously seen as H223/GH200 target) | **AST2500**, AMI fw 12.61.14 (the firmware image the user supplied for RE) | SP-X handshake RE, live video, input | HI:1186-1187, HI:1192-1193 |
| Gigabyte "host 43 / G482" | not recorded | headless-browser capture only (475×359 is the page clip, not a stream size; *inferred*) | HI:1062, HI:1138 |
| ASUS RS501A-E12 | not recorded | close/reopen (STOP 0x08), sharing, 2700+ frames under scrolling | CL:836, CL:870 |
| ASRock Rack W680D4U-2L2T/G5 | not recorded | KVM video incl. GET_FULL_SCREEN on reattach; vmedia end to end (Proxmox install) | CL:777, CL:897, CL:984-985, CL:1011 |
| Unit-test fixture `spx-frame` | board not recorded (captured during the HI:1145-1160 session; SP-X) | 1024×768, 444, selector 4, advance 7, mapping 0, RC4 0 | tests/unit/fixtures/bmc_kvm/spx-frame.json |

- HI:479 calls the fleet's AMI iKVM "AST2500/2600" generically. The firmware
  scraper distinguishes `ast2500_AMI_12.61.x` from `ast2600_v13.06.x` file
  names (server/app/core/firmware/scraper.py:104-105, 148-149), so both
  generations exist in the fleet, but nothing links a KVM observation to an
  AST2600. **No AST2400 AMI board appears anywhere in Carlo** (AST2400 is
  only mentioned for ATEN, server/app/core/bmc_kvm/aten_decoder.py:3).
- The ASUS and ASRock boards are probably AST2600 (*inferred from general
  knowledge of those products, not from Carlo; verify on the BMC, e.g.
  Redfish Manager model or the firmware file name*).
- Header values on the live boards (Mode420, selectors, resolution) were not
  logged; only the fixture's values are known.

### 6A.3 Decoder branches that are therefore untested

Exercised by the fixture: 444 setup, QT 0/1 with selector 4, code 0x0
(JPEG, no skip), code 0x9, Huffman, IDCT, 444 YUV→RGB. Live viewing on the
boards above must also have hit the skip codes (differential updates worked),
but no recording exists to say which.

Never exercised by any test or recorded vector:
- Mode420 = 1: 6-block macroblocks, 420 colour conversion, 16-px grid
  (dw:1994-2013, 2095-).
- Pass 2 (0x2/0xA) and LOW_JPEG (0x4/0xC), i.e. everything that uses
  AdvanceTableSelector / QT 2/3.
- VQ (0x5-0x7, 0xD-0xF) and the persistent palette.
- Skip codes 0x8/0xA/0xC/0xD-0xF as a verified vector.
- JPEGYUVTableMapping = 1; selectors other than 4 / 7.
- Source ≠ destination size; non-multiple-of-8 sizes; anything above 1024×768.
- RC4 (dead in the vendor code anyway).

### 6A.4 AMI web-stack variants Carlo distinguishes

| Variant | How detected | Difference in behaviour | Ref |
|---|---|---|---|
| `megarac-spx` | `GET /` body contains "megarac" (first in `FLAVORS`) | Gigabyte OEM single-port pre-check before KVM | fl:143-163, fl:654-655 |
| `asrock-rack` | not megarac-branded; `GET /api/settings/media/h5viewercfg` without redirects answers 200/401/403; checked after ATEN and Dell | no single-port handling (`prepare` no-op); otherwise the identical session class | fl:320-334, spx:1303-1314, CL:897-916 |
| single-port ON / OFF | `ipmitool raw 0x32 0xb7`, stored as `hardware.bmc.single_port` for megarac-spx only | ON: `/kvm` and `/cd-server` on :443 (the only mode Carlo's native path uses). OFF: Carlo switches it ON (a BMC setting write; see §1.2, §8) | spx:1258-1275, server/app/core/host_registration.py:87-124 |

Detection runs once at registration and is stored; "unknown" or missing is
re-probed (§1). There is no detection of the SP-X firmware generation
(12.x vs 13.x), TLS version or viewer version; the KVM and vmedia code is the
same for all. Which flavor ASUS boards get is still open (§8).

---

## 7. Known quirks / gotchas

1. VALIDATE field widths must be exact (token 129, ip 65, user 129, mac 49,
   server_ip 65; 438 bytes total). Otherwise status 3 (spx:586-590,
   CL:748-752).
2. The h5viewercfg token is single-use. Mint a new one per KVM open or
   vmedia mount (HI:1203-1212).
3. CONNECTION_COMPLETE + VALIDATE + RESUME must go in one websocket frame
   (spx:591-593, CL:753-754).
4. Without a GET_WEB_TOKEN answer to 0x35, video works but HID is ignored
   (spx:790-797, CL:755-760).
5. Echo KEEP_ALIVE (0x39) on every read path, or the BMC drops the session
   in ~2 s (spx:785-789, CL:761-764).
6. Without SET_BANDWIDTH + FPS_DIFF every 0.5 s the BMC trickles at ~0.5 fps
   (spx:1152-1183, CL:968-974).
7. Leave with STOP (0x08) + 500 ms + websocket close; never with 0x36. Abrupt
   exits leave a zombie master for ~30-40 s (spx:1218-1250, CL:828-837).
8. After STOP, send nothing (spx:1041-1049).
9. Concurrent writers interleave and splice IVTP frames. A mangled FPS_DIFF
   throttles the BMC, which looks like input lag. Serialize all writes
   (spx:496-503).
10. The stream is differential: never drop a frame. Request GET_FULL_SCREEN
    after a decoder reset or overflow (ws:517-553, CL:765-779, CL:871-879).
11. Every VIDEO_PACKETS payload has a 2-byte prefix, continuations included
    (spx:681-697, CL:866-871).
12. "No VALIDATE reply" means wedged (needs a cold `mc reset`) unless
    WAIT_SLAVE arrived, which means another master is deciding, ≤30 s
    (spx:647-669, CL:810-820).
13. "VALID but silent" (no keep-alive, no video) = wedged video slot → cold
    `mc reset` (CL:950-967).
14. Don't retry `/kvm` rapidly; one retry after 4 s (spx:546-583,
    CL:822-825).
15. A connect that finishes after its timeout must still be closed, or it
    holds the slot forever (ws:628-644, CL:961-967).
16. When another client asks for the console and nobody can answer, grant it
    immediately. Otherwise that client waits 30 s, then takes over, and you
    drop silently to read-only (spx:861-867, CL:849-865).
17. `megarac-spx` detection must gunzip the index (lighttpd serves
    pre-gzipped content) (fl:147-163).
18. The h5viewercfg probe must not follow redirects (iDRAC) and must run
    after the Dell probes (fl:320-334, fl:654-655).
19. ASRock has no single-port OEM command; never toggle single-port there
    (spx:1303-1314).
20. Carlo's single-port "ensure" writes the setting even when the probe
    merely failed (spx:1258-1275). Read-only in bmcview.
21. Every IUSB packet's length field is `len(wire) − 32`, and AUTH and
    DEVICE_INFO are 193 bytes (vm:89-105, CL:1015-1026).
22. Auto Attach makes the ISO unbootable; an Attach-mode reject is status 7
    (vm:47-60, CL:997-1007).
23. READ(12) length is LE; cap reads at 64 sectors; reads past the end return
    GOOD + empty; the first TUR is UNIT ATTENTION (scsi.py:25-27, 54-58,
    147-174).
24. A late DEV_REDIR_ACK status 8 on ASRock is spurious (vm:269-282).
25. Log out the HTTP session when you're done, or web sessions pile up until
    the API fails (vm:181-184, CL:992-995).
26. `cd_active_sessions: 128` and `cd_port: -1` in
    `/api/settings/media/instance` are not faults. Under single-port,
    `cd_secure_port` is `0x80000000 | 443` (CL:1031-1035).
27. The vendor's media client JS is served readable at `/libs/media/*.js`
    (`cdrom.js`, `cdimage.js`, `iusb-header.js`, `iusb-scsi.js`,
    `scsi-packet.js`, `media-socket.js`). The H5 viewer is `/viewer.html` +
    `/viewer.min.js` (gzip). These are the primary RE sources on a live BMC
    (CL:1027-1030, CL:830-832).
28. The vendor decoder caps pass-2 base storage at 1600×1200 pixels; past it,
    pass-2 refinement silently fails (dw:789).
29. The vendor decoder's `m_CrToG` equals `m_CbToG`, so its colours are not
    BT.601 (dw:794-795).
30. A 420 frame whose width isn't a multiple of 16 is mis-strided by the
    vendor decoder (no x clip; row stride mixes padded and real width)
    (dw:1855, 1890).

---

## 8. Open questions & gaps

Code and notes disagree:
- **Keyboard input format.** CL:780-785 says "JS-keyCode→USB-HID map by
  `KeyboardEvent.location`" and `[1,keyCode,loc,down]`, and the comment at
  ui:366 says `[1, keyCode(u16 LE), location, down]`. The code sends
  `[1, hid, down]` (3 bytes) using a `KeyboardEvent.code` → HID table
  (ui:79-102, ui:370-372, ui:434-443, spx:1084-1086, spx:999-1003). **Code
  wins; the notes are stale.**
- **"Architectural wall" vs fully interactive.** CL:735-737 (single-port `/kvm`
  "revalidate-only", VALID unreachable) is superseded by CL:738-779 (it works;
  the cause was the field widths). The stale note survives in CL:722-737.
- **`cd_active_sessions`.** CL:1031-1033 says "128 + active (128 = zero
  active)"; CL:1048-1050 says "BOGUS constant (survives a cold reset), not a
  live count". Unresolved.
- **DEV_REDIR_ACK 6.** Code aborts on 6 before the first SCSI command
  (vm:63). The comment at vm:61-62 says the firmware client proceeds on
  non-listed statuses, and HI:1305-1307 says the browser "also proceeds on 6".
- **Single-port and vmedia.** CL:995-996 says vmedia relies on single-port ON,
  but the vmedia path never checks or ensures it (`ensure_single_port_on`
  callers: spx:1295 only). What happens with single-port OFF is unknown.
- **Flavor storage.** host_registration.py:88-92 says vmedia opens read the
  stored flavor; the vmedia route live-probes on every mount
  (routers/ipmi.py:155).

Gaps and risks:
- **ASUS classification:** whether ASUS boards are stored as `megarac-spx` or
  `asrock-rack` depends on their index page. If `megarac-spx`, Carlo sends the
  Gigabyte OEM `raw 0x32 0xb7`, and on a failed probe the *write* `0xb8 0x01`
  plus a 12 s sleep. ASUS behaviour for these OEM commands is unknown.
- **HTTP session leak** on the KVM path: no logout ever, and the TTL
  overwrite leaks a session (spx:257, 275-277).
- **Fixtures:** the only video fixture is one 444 keyframe. SKIP, PASS2,
  LOW_JPEG, VQ and every 420 path are unexercised by any test, so the porting
  guide for those is derived from code only. A pixel-identical Rust port needs
  recorded differential streams (live recording per the brief).
- **Colour:** should bmcview replicate the vendor's `m_CrToG` (pixel identity
  with Carlo/vendor) or use BT.601? Visible only on saturated colours. The
  brief's acceptance criterion (pixel-identical to Carlo) implies replicating.
- **Encrypted video** (RC4Enable = 1) is undecodable by the vendor JS. It is
  unknown whether any fleet BMC enables KVM encryption.
- Meaning unknown for: the 2-byte VIDEO_PACKETS prefix, the unnamed header
  fields, the DISPLAY_LOCK_SET value 0x02, the 0x0A/0x14 messages, 0x35's
  payload, keyboard byte 42 ("autobreak"), and the 0x13 status codes besides
  0, 1 and 3.
- **The websocket client is minimal:** it ignores ping and continuation
  frames, never checks the chosen subprotocol, and puts no cap on IVTP `len`
  (spx:324-352, 631-645). tokio-tungstenite fixes the first two; add a length
  cap.
- **Checksum coverage** differs between KVM HID (header-only) and vmedia
  (whole packet). Both work live per the notes, but the vendor JS is not in
  the repo to confirm what the BMC actually checks.
- **The Detach value** of `vmedia_attach` is unknown; only 0 and 1 are
  documented. Status 7 implies a third mode.
- **Sense side effect:** Carlo fetches sense via an internal REQUEST SENSE,
  which resets the target's stored sense to NO SENSE (vm:142-146,
  scsi.py:87-96, 65-67). This only matters if the BMC forwards a REQUEST
  SENSE afterwards.
- **TLS compatibility** with rustls on older AMI firmware is unknown; only
  TLS 1.3 on one Gigabyte BMC is documented.
- **Licensing:** `decode_worker.js` carries "(C) Copyright 2006-2009, American
  Megatrends Inc. All Rights Reserved" (dw:1-11). A Rust port derived from it
  may need a decision in DECISIONS.md.
- **Redfish VirtualMedia** on AMI is completely unvalidated by Carlo (§6.9).
