# Dell iDRAC9/10 — protocol spec (flavor `dell-idrac`)

Scope: what `bmcview` needs to re-implement the Dell iDRAC9/10 **remote console**
(video + keyboard/mouse) natively, derived from Carlo at commit `7182cd9`.
Reference hardware: PowerEdge R7725 / R7715, iDRAC10 fw 1.30 (`1.30.30.54`).
All paths are relative to the carlo repository root. "carlo" = the Python reference
implementation; anything not backed by a reference is marked **unverified** or
**inferred**.

Reference convention: a bare `:N` refers to the file most recently named in the
same sentence / table row / table; with no file named it means
`server/app/core/bmc_kvm/dell_rfb_capture.py`. "test `:N`" =
`tests/unit/test_bmc_kvm_dell_rfb.py`. `bmc_flavors.py`, `bmc_dell_provision.py`,
`bmc_capture.py` live in `server/app/core/`.

Primary sources:

| File | Role |
|---|---|
| `server/app/core/bmc_kvm/dell_rfb_capture.py` | the whole iDRAC9/10 console client (login, RFB + Dell extensions, video, input, sharing, close) |
| `tests/unit/test_bmc_kvm_dell_rfb.py` | scripted fake iDRAC replaying the live iDRAC10 1.30 wire (`:1-8`, `:54-102`) |
| `server/app/core/bmc_flavors.py` | flavor detection (`DellIdracFlavor`, `:569-608`) |
| `server/app/core/bmc_dell_provision.py` | Redfish on Dell: credentials, password policy, IP blocking |
| `CLAUDE.md:1072-1101`, `CLAUDE.md:1114-1139` | field notes (authoritative where the code agrees) |
| `HISTORY.md:1571-1607` | session log of the 2026-11-18 Dell work |

Out of scope — **iDRAC8** (`bmc_kvm/dell_capture.py`, flavor `dell-idrac8`, codec
`dell-dvc`): a different protocol. Web login is `POST /data/login` (form) → XML
`authResult` + `forwardUrl` carrying `ST1`/`ST2`, plus a `-http-session-` cookie
(`dell_capture.py:120-131`); `/session?setTempCredential=<aimSession>` mints
short-lived KVM credentials (`:143`); two TLS websockets on the KVM port
(default 5900, from `rp_int_apcp_port`, subprotocol `lws-dvc-protocol`,
`:137-142`, `:190-198`) carry APCP control (`"APCP"` magic) and AVSP (`"BEEF"`
magic) + Avocent DVC video (`:29-41`, `:144-179`). DVC video is decoded by the
vendor JS (`decompressdvc.js`/`dvcdecoder.js`) in a browser worker or in embedded
V8 (`bmc_kvm/dell_decoder.py:1-56`). Verified on iDRAC8 2.86.06 / R730xd
(`HISTORY.md:1486-1509`). Nothing below applies to iDRAC8.

---

## 1. Identification

| Signal | How | Ref |
|---|---|---|
| **Primary (carlo's flavor probe)** | `GET https://<ip>/sysmgmt/2015/bmc/info`, **unauthenticated**, `allow_redirects=False`, 6 s timeout. Match = HTTP 200 **and** JSON body is an object whose `Attributes` is an object containing key `iDRACName`. | `bmc_flavors.py:586-598` |
| Example body (test fixture, shape only) | `{"Attributes": {"iDRACName": "idrac-X", "ServerGen": "17G"}}` | `tests/unit/test_bmc_kvm_dell_rfb.py:384-386` |
| Redfish root | `GET /redfish/v1/` (no auth, 15 s) → `Vendor` starts with `dell` (case-insensitive). Used only by the provisioning path. | `bmc_dell_provision.py:116-121` |
| IPMI | `ipmitool mc info` manufacturer starting with `dell` (stored as `hardware.bmc.manufacturer`, e.g. `"DELL Inc"`). Gates provisioning and flavor self-heal. | `bmc_dell_provision.py:285-287`, `bmc_flavors.py:621-622`, test `:426-429` |
| DHCP | vendor-class-identifier (option 60) `iDRAC`. | `CLAUDE.md:917-921` |
| iDRAC8 vs 9/10 | iDRAC8 = `GET /login.html` (200) containing both `tmpDracGEN8` and `data/login`; probed **before** the 9/10 probe. | `bmc_flavors.py:435-447`, `:654` |

Detection order (first match wins): `MegaRacSpxFlavor` (`GET /` contains
`megarac`) → `AtenFlavor` (`GET /` contains `aten international` or
`/cgi/login.cgi`) → `DellIdrac8Flavor` → **`DellIdracFlavor`** →
`AsrockRackFlavor` (`GET /api/settings/media/h5viewercfg` → 200/401/403, no
redirects) → `NullFlavor` (`bmc_flavors.py:647-665`).

**Ordering constraint (must keep):** the Dell probe must run before the AMI
`h5viewercfg` probe. iDRAC10 answers **401 on every unknown `/api/...` path**, so
the AMI probe misclassified Dells as `asrock-rack` and the console then tried an
AMI login (`bmc_flavors.py:574-577`, `CLAUDE.md:1093-1098`). Older iDRACs 302
every unknown path to `/start.html` (200 when following redirects) — never follow
redirects on probes (`bmc_flavors.py:330-332`, `CLAUDE.md:911-915`).

Self-heal: a stored flavor is re-probed when missing, `unknown`, or a non-`dell-*`
flavor on a BMC whose IPMI manufacturer is Dell (`bmc_flavors.py:611-622`; test
`:423-433`). Note: `CLAUDE.md:915-916` ("a wrong-but-known stored flavor never
self-heals") predates this and is now only true for non-Dell BMCs.

Inferred, unverified: `ServerGen` (`"17G"`) could distinguish iDRAC9 (14G–16G)
from iDRAC10 (17G); carlo never reads it.

---

## 2. Authentication & web session

### 2.1 Sequence (carlo)

All HTTPS, TLS verification **off** (`http.verify = False`,
`dell_rfb_capture.py:316-317`), one `requests.Session` (cookie jar) per connect.

| # | Request | Details | Success | Ref |
|---|---|---|---|---|
| 1 | `POST /sysmgmt/2015/bmc/session` | headers `Authorization: Basic base64(<user>:<password>)`, `X-OAuth-Flow: 0`; no body; timeout 20 s | HTTP 200 or 201 **and** response header `XSRF-TOKEN` present. Server also sets a `-http-session-` cookie (kept by the cookie jar). | `dell_rfb_capture.py:205-214`, `:9-11` |
| 2 | `GET /sysmgmt/2015/server/vconsole` | header `XSRF-TOKEN: <token>` (+ cookie); timeout 20 s | HTTP 200, JSON `{"Location": "<viewer URL>"}`. Parse the **query string** of `Location`: `VCSID` = key1, `VCSID2` = key2, `kvmport` (default 443 if absent/non-integer). Fail if key1/key2 empty or port ∉ 1..65535. | `dell_rfb_capture.py:225-241`, `:12-13` |
| 3 | websocket + RFB handshake + first picture | see §3 | | `dell_rfb_capture.py:325-328` |
| 4 | `DELETE /sysmgmt/2015/bmc/session` | header `XSRF-TOKEN: <token>`; timeout 10 s; all errors ignored | — | `dell_rfb_capture.py:217-222` |

**Step 1 differs per generation (D-050).** The Basic login above is what
carlo sends and is verified on the tenth generation (fw 1.30) only. A ninth
generation (PowerEdge R740, `ServerGen` "14G", fw 7.00.00.173) answers it
with 401 whatever the password. That BMC's own web interface
(`/restgui/js/loginapp.js`) logs in with the same `POST`, no body, and two
headers whose values are wrapped in double quotes: `user: "<name>"` and
`password: "<password>"`. Answer: 201, header `XSRF-TOKEN`, a session
cookie, body `{"authResult": 0}`. Steps 2 to 4 are the same. bmcview sends
Basic when the unauthenticated `/sysmgmt/2015/bmc/info` names generation 17
or later, the two headers otherwise.

The vendor viewer lives at `/restgui/vconsole/`; carlo's protocol knowledge was
read out of the BMC's own `main.*.js` (`dell_rfb_capture.py:4-7`,
`HISTORY.md:1603-1604`). The vConsole `Location` path itself is not used, only
its query.

### 2.2 Logout timing (commit `7182cd9`)

Logout (step 4) runs in a `finally` **after `_settle()` returns**, i.e. after the
first framebuffer update has arrived and access is resolved — or after any
failure (`dell_rfb_capture.py:319-340`).

- Logging out **before** the console websocket opened made an R7715 (iDRAC10
  1.30) kill the console with `f7 a9 03` ("the session was killed") ~0.25 s
  after ServerInit (`dell_rfb_capture.py:333-337`, `CLAUDE.md:1119-1123`,
  `git show 7182cd9`).
- A **running** console survives the logout, so the console does not hold one
  of the iDRAC's GUI sessions for its lifetime (`dell_rfb_capture.py:335-337`).
- Unit tests pin it: logout happens after SetPixelFormat was sent
  (test `:172-181`) and also when the connect fails (test `:184-188`).
- **Open:** carlo did not establish whether "after ServerInit" would suffice; it
  conservatively waits for the first picture.

### 2.3 Session limits

- The iDRAC has "few" GUI sessions (`dell_rfb_capture.py:336-337`); the number is
  **not** recorded anywhere in carlo.
- Console sessions: shutdown reason 9 = "the maximum number of console sessions
  is in use" (`dell_rfb_capture.py:97`); carlo reports it as `KVM busy: …`
  (`:642-643`). The limit value is **unknown**.
- An unclean console exit lingers ~6 min as an ACTIVE session, visible as
  `VirtualConsole.1.ActiveSessions` in DellAttributes (`CLAUDE.md:1128-1130`;
  carlo never reads that attribute).

### 2.4 IP blocking

- On by default: **3 failed logins within 60 s → 60 s block**, on all interfaces
  (`CLAUDE.md:1086-1087`, `bmc_dell_provision.py:21-23`, `:52-54`).
- A blocked call looks like a refused / reset connection, not an HTTP error
  (`bmc_dell_provision.py:52-53`). Carlo's Redfish wrapper waits 65 s and retries
  once on `ConnectionError`/`Timeout` (`bmc_dell_provision.py:95-113`).
- Every 401 counts — carlo paces retries to ≤ 2 failures per 60 s
  (`bmc_dell_provision.py:186-196`, waits `(20, 45, 45, 45)` s at `:56-58`).
- The console login path (`web_login`) has **no** IP-blocking handling: a wrong
  password + repeated opens will lock the client out. bmcview should cap failed
  logins per BMC (≤ 2 / 60 s) across all features.
- "IPMI over LAN" is only enabled after the fleet credentials work, because an
  IPMI monitor trying 3 passwords per poll would keep the controller's IP blocked
  (`CLAUDE.md:1087-1090`, `bmc_dell_provision.py:20-24`).

---

## 3. KVM transport

### 3.1 Websocket

| Item | Value | Ref |
|---|---|---|
| URL | `wss://<ip>:<kvmport>/vnc/vconsole?vck=<key1>` (kvmport was 443 on the R7725) | `dell_rfb_capture.py:350`, `:14` |
| Origin | `https://<ip>` | `:351` |
| TLS | no hostname check, no cert verification | `:347-349` |
| Subprotocol | none requested (works live) | `:350-353` |
| Websocket pings | disabled (`ping_interval=None`); liveness is the Dell heartbeat (§3.6) | `:352` |
| Message size | unlimited (`max_size=None`) — Raw frames are large (§4) | `:352` |
| Timeouts | open 10 s, close 1 s; handshake deadline 20 s (`:387`); first-picture/sharing wait 40 s (`share_wait_s`, `:290`); backend ceiling 45 s (`connect_timeout`, `:278`) | |
| Text frames | converted to bytes and treated like binary (`:365-366`) | |

Note: the sum of the per-step timeouts exceeds `connect_timeout` (45 s); the
server handler then orphans the connect and closes it when it finishes (see
`common-core.md` §1.4).

### 3.2 Framing rule (critical)

The connection is a byte stream (RFB) **except** Dell messages: a message whose
first byte is `0xF7` runs **to the end of its websocket message**; there is no
length field. The vendor viewer discards the rest of its receive queue after
each one (`dell_rfb_capture.py:19-21`, `CLAUDE.md:1125-1126`).

Carlo's implementation: a byte buffer plus a deque of absolute message-end
offsets (`_Stream`, `dell_rfb_capture.py:246-269`); `take_message()` consumes up
to the end of the websocket message containing the current position (`:267-269`).
A Dell message is only recognised at a **message-type position** (between RFB
server messages, or at the head of the buffer during the handshake for the
pre-connect subtypes, `:372-384`); inside a FramebufferUpdate the parser is in
rectangle mode and never looks for `0xF7` (`:534-547`).

Assumption baked in (unverified): a Dell message never shares a websocket message
with RFB bytes that **follow** it.

### 3.3 Handshake, byte by byte

S = iDRAC, C = client. Each S row is (at least) one websocket message as observed
live / in the fake (test `:59`, `:75-86`).

| # | Dir | Bytes | Meaning | Ref |
|---|---|---|---|---|
| 1 | S→C | `f7 b3` | KEY2_REQUEST (sub 179). Sent **before** the RFB version. | `dell_rfb_capture.py:14-16`, `:76` |
| 2 | C→S | `f7 b3` + ASCII(key2 = `VCSID2`) + `00`×8 | key2 reply. Without it the iDRAC closes the socket. Meaning of the 8 zero bytes unknown (copied from the viewer). | `:177-178`, `:581-582`; test `:161` |
| 3 | S→C | `f7 b2 <led>` | sub 178, LED state; carlo ignores it (bit layout unknown). | `:16`, `:78`; test `:76` |
| 4 | S→C | `52 46 42 20 30 30 33 2e 30 30 38 0a` | `"RFB 003.008\n"`. Carlo accepts any `RFB 003.` prefix. | `:388-390` |
| 5 | C→S | `"RFB 003.008\n"` (12 B) | | `:391` |
| 6 | S→C | `f7 ac …` | client list (§3.5.4) incl. a **fresh key2**; may arrive anywhere during the handshake. | `:17`, `:583-599` |
| 7 | S→C | `<n:u8> <types:n×u8>` | security types; live: `01 01` (one type: None). `n = 0` → `<len:u32 BE><reason>` and fail. Must contain 1. | `:392-399`; test `:77` |
| 8 | C→S | `01` | select security type None. | `:400` |
| 9 | S→C | `00 00 00 00` | SecurityResult u32 BE, 0 = OK; else `<len:u32 BE><reason>` and fail. | `:401-404` |
| 10 | C→S | `01` | ClientInit, shared-flag = 1. Whether the iDRAC honours the flag is unknown. | `:405` |
| 11 | S→C | ServerInit (below) | name `"OpenVNC"` live. | `:406-409`; test `:83-84` |
| 12 | C→S | SetPixelFormat (20 B) | §3.4 | `:410` |
| 13 | C→S | SetEncodings (20 B) | §3.4 | `:411-412` |
| 14 | C→S | FramebufferUpdateRequest, incremental = 0, full screen | | `:413` |
| 15 | | wait for first picture / sharing outcome (§3.7) | | `:417-437` |

During steps 1–11 the subtypes `ac`, `a9`, `b2`, `b3` are handled inline whenever
they are at the head of the buffer (`_PRE_CONNECT_SUBS`, `:78`, `:377-378`). A
`f7 a9` here aborts the connect with the reason text. Other Dell subtypes are not
expected before ServerInit; if one arrived there carlo would mis-parse
(unverified that the iDRAC never does this).

ServerInit (RFB 3.8 standard):

| Off | Size | End | Field |
|---|---|---|---|
| 0 | 2 | BE | framebuffer width |
| 2 | 2 | BE | framebuffer height |
| 4 | 16 | — | server pixel format (**ignored** by carlo; value unknown) |
| 20 | 4 | BE | name length L |
| 24 | L | ASCII | name (`OpenVNC`) |

### 3.4 Messages carlo sends (RFB)

SetPixelFormat — exact bytes `00 00 00 00 20 18 00 01 00 ff 00 ff 00 ff 10 08 00 00 00 00`
(`dell_rfb_capture.py:118-120`):

| Off | Size | Value | Field |
|---|---|---|---|
| 0 | 1 | 0 | type |
| 1 | 3 | 0 | padding |
| 4 | 1 | 32 | bits-per-pixel |
| 5 | 1 | 24 | depth |
| 6 | 1 | 0 | big-endian-flag (→ little-endian pixels) |
| 7 | 1 | 1 | true-colour |
| 8 | 2 BE | 255 | red-max |
| 10 | 2 BE | 255 | green-max |
| 12 | 2 BE | 255 | blue-max |
| 14 | 1 | 16 | red-shift |
| 15 | 1 | 8 | green-shift |
| 16 | 1 | 0 | blue-shift |
| 17 | 3 | 0 | padding |

→ each pixel on the wire is 4 bytes **B, G, R, X** (`:118`, `:482-483`; test `:49-51`).

SetEncodings — exact bytes `02 00 00 04 00 00 00 01 00 00 00 00 ff ff ff 21 ff ff ff 20`
(`:114-116`, `:411-412`): type 2, pad, count u16 BE = 4, then i32 BE each:

| Encoding | i32 | Status |
|---|---|---|
| CopyRect | 1 | requested |
| Raw | 0 | requested |
| DesktopSize (pseudo) | −223 (`ffffff21`) | requested |
| LastRect (pseudo) | −224 (`ffffff20`) | requested |
| ExtendedDesktopSize (pseudo) | −308 (`fffffecc`) | parsed if received, **not** requested |

Any other rectangle encoding raises "unrequested encoding" and ends the session
(`:508-509`).

FramebufferUpdateRequest (10 B): `03 <incr> 00 00 00 00 <w:u16 BE> <h:u16 BE>`,
always the whole framebuffer (`:455-458`). Example 1920×1200 full:
`03 00 00 00 00 00 07 80 04 b0`.

### 3.5 Dell `0xF7` messages

#### 3.5.1 Subtype catalogue (server → client)

| Sub (hex/dec) | Name (carlo) | Layout | carlo action | Ref |
|---|---|---|---|---|
| `a1`/161 | HOST_POWER | unknown | ignored | `:66` |
| `a2`/162 | CLIENT_JOINED | unknown | ignored | `:67` |
| `a3`/163 | CHAT | unknown | ignored | `:68` |
| `a4`/164 | SESSION_SHARED | `f7 a4` + 320 bytes in fixture (content unknown) | someone holds the console → access `waiting`, send `f7 00 f4` | `:600-607`; test `:86` |
| `a5`/165 | SHARING_REQUEST (to holder) | §3.5.3 | ask operator; unwatched session auto-answers full and ends | `:621-634` |
| `a6`/166 | SHARING_APPROVED (to newcomer) | `f7 a6 <mode:u8>` 0 full, 1 read-only, 2 deny | deny → fail; else set access + non-incremental FBU request | `:608-620` |
| `a9`/169 | SHUTDOWN | `f7 a9 <reason:u8>` | §3.5.2 | `:635-644` |
| `ab`/171 | (fixture comment: "Dell FPS message") | `f7 ab e0 01` in test | ignored | test `:199-200` |
| `ac`/172 | CLIENT_LIST | §3.5.4 | refresh key2, record peers | `:583-599` |
| `ad`/173 | CLIENT_EXIT | unknown | clear any pending sharing request | `:647-648` |
| `ae`/174 | FB_CHANGED | unknown | send non-incremental FBU request | `:645-646` |
| `b2`/178 | LED | `f7 b2 <led>` | ignored | `:78` |
| `b3`/179 | KEY2_REQUEST | `f7 b3` | send key2 reply | `:581-582` |

#### 3.5.2 Shutdown `f7 a9 <reason>` (`dell_rfb_capture.py:87-109`)

| Reason | Text (viewer's DisconnectReason table) | carlo |
|---|---|---|
| 1 | idle timeout | end |
| 2 | access denied | end |
| 3 | the session was killed (seen when the web session was logged out too early, §2.2) | end |
| 5 | the last read-write (master) console exited | end |
| 6 | an administrator disconnected it or the iDRAC configuration changed | end |
| 7 | the license expired | end |
| 8 | login denied | end |
| 9 | the maximum number of console sessions is in use | end, prefixed `KVM busy:` |
| 10 | the console holding the session did not answer the sharing request | end |
| 11 | the iDRAC got no client data | end |
| 12 | writing the lifecycle log failed | end |
| 13 | a VNC server session is active | end |
| **15** | no response from the client | **not fatal**: reply with heartbeat `f7 00 f6` (what the viewer does) |
| 18 | a legacy (Java/ActiveX) console plugin is active | end |
| 19 | attaching the virtual keyboard/mouse failed | end |
| 20 | setting the boot device failed | end |
| 21 | internal iDRAC error | end |
| 22 | insufficient privileges | end |
| other (4, 14, 16, 17, ≥23) | unknown → `reason N` | end |

Messages shorter than 3 bytes are ignored (`:635`). Carlo's docstring writes the
sharing timeout as `f7 a9 10` (`:30`); per the table that is reason **10 decimal
(0x0A)** — the byte value has not been confirmed on the wire.

#### 3.5.3 Sharing request to the holder: `f7 a5`

| Off | Size | Field |
|---|---|---|
| 0 | 2 | `f7 a5` |
| 2 | 256 | requester name, NUL-terminated (the requesting `<user>`) |
| 258 | 64 | requester client id, NUL-terminated (opaque, echoed in the answer) |

Carlo requires `len ≥ 258` and reads id as `msg[258:322]` (`:621-623`; test
`:291-294`).

#### 3.5.4 Client list: `f7 ac`

Fixed layout, but the iDRAC **drops the last byte** of the message: 433 bytes with
no peers, 821 with one (`:588-590`, `CLAUDE.md:1126-1127`, test `:26-39`).

| Off | Size | End | Field | Parsed by carlo? |
|---|---|---|---|---|
| 0 | 2 | — | `f7 ac` | — |
| 2 | 4 | LE | unknown (fixture: `1234`) | no |
| 6 | 32 | ASCII-z | **fresh key2** (replaces the stored key2 "for a reconnect"; carlo never actually reconnects with it) | yes (`:584-586`) |
| 38 | 4 | — | unknown | no |
| 42 | 4 | LE | unknown (fixture: `0x6F`; maybe privilege — inferred) | no |
| 46 | ≤256 | ASCII-z | own user name (fixture: a `<user>` string) — inferred | no |
| 302 | 4 | LE | peer count n | yes, capped at 16 (`:587`, `:592`) |
| 306 | ? | ASCII-z | an IP (fixture: `192.0.2.253`; own client IP? — inferred) | no |
| 434 + 388·i | 388 | — | peer record i | yes |

Peer record:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | unknown |
| 4 | 256 | name, ASCII-z |
| 260 | 64 | IP, ASCII-z |
| 324 | 64 | unknown (likely client id — inferred); the last record is 1 byte short |

A record shorter than 324 bytes stops parsing (`:594-595`). Peers are used only
to name the holder in the "waiting" message (`:601-606`; test `:266-279`).

#### 3.5.5 Client → server Dell messages

| Bytes | Len | Meaning | Ref |
|---|---|---|---|
| `f7 b3 <key2 ASCII> 00×8` | 2+k+8 | key2 reply | `:177-178` |
| `f7 00 f4` | 3 | SHARING_REQUEST (newcomer asks the holder) | `:82`, `:607` |
| `f7 00 f5 <mode:u8> <id:64>` | 68 | sharing answer; mode 0 full / 1 read-only / 2 deny; id = requester id from `f7 a5`, NUL-padded/truncated to 64 | `:181-183`; test `:300-302` |
| `f7 00 f6` | 3 | heartbeat, every 20 s; also the answer to `f7 a9 0f` | `:80`, `:83`, `:439-443` |
| `f7 00 f9` | 3 | WINDOW_CLOSE (leave) | `:81` |
| `f6 …` | 8 | key event (§5) | `:163-164` |

### 3.6 Server→client RFB messages handled (`_pump`, `:534-575`)

| Type | Handling |
|---|---|
| 0 FramebufferUpdate | `00 <pad> <n:u16 BE>`, then n rectangles (`>HHHHi` header: x, y, w, h, encoding). `n = 0` ends immediately. LastRect ends early. |
| 1 SetColourMapEntries | skipped: 6-byte header + 6·count |
| 2 Bell | skipped (1 byte) |
| 3 ServerCutText | skipped: 8-byte header (type, 3 pad, len u32 BE) + len |
| `0xF7` | Dell message, framed by websocket message |
| other | fatal "unexpected iDRAC console message" |

### 3.7 First picture, access state, sharing

Access states: `unknown → full` (first FBU arrives and nobody held the console),
`unknown → waiting` (`f7 a4`) → `full` / `read-only` (`f7 a6`) or failure
(`f7 a6 02` deny, `f7 a9 …`, or no answer within `share_wait_s` = 40 s → error
"KVM busy: another iDRAC console session holds the console and did not answer
the sharing request") (`dell_rfb_capture.py:417-437`, `:600-620`).

Connect returns once access is `full`/`read-only` **and** at least one FBU has
completed after the grant (`:426-428`); after an approval carlo re-requests a
non-incremental update (`:619-620`).

Newcomer flow: `S: f7 a4` → `C: f7 00 f4` → holder gets `f7 a5` → holder sends
`f7 00 f5` → newcomer gets `f7 a6 <mode>` (or `f7 a9 0a`) (`:27-30`).

Holder flow: on `f7 a5` carlo raises a `kvm_request` event (UI countdown of 30 s —
a UI constant, the iDRAC's real timeout is **unknown**) and answers with the
operator's choice (`:621-634`, `:678-687`). If no viewer is attached (parked
session, screenshot) it answers `full` immediately and ends its own session
("handed the console to another iDRAC console session", `:630-634`, `:769-772`;
test `:306-316`). `f7 ad` clears a pending request (`:647-648`).

Verified live: approve / read-only / deny with two sessions (`CLAUDE.md:1139`).

### 3.8 Steady-state loop (`serve`, `:744-779`)

Per iteration (≈ every 20 ms recv timeout, `:767`):
1. If a full frame was requested (reattach / overflow), emit the whole stored
   framebuffer — **no BMC request** (`:753-755`, `:741-742`; test `:211-220`).
2. Drain up to 64 input messages (`:756-761`).
3. Heartbeat if 20 s elapsed (`:762`).
4. If the previous FBU completed, no FBU is in progress, and the consumer backlog
   < 4 (`_MAX_BACKLOG`), send the next FramebufferUpdateRequest — incremental
   unless a resize forced a full one (`:763-766`, `:128-130`; test `:223-234`).
   **This is the only video flow control** (RFB is pull-based).
5. Receive one websocket message and parse everything complete (`:767-768`).

### 3.9 Close sequence (`close`, `:781-804`)

1. Release input: key-up for every held keysym, pointer event with mask 0 at the
   last position if any button was down (`:806-812`).
2. Send `f7 00 f9` (WINDOW_CLOSE) (`:797`).
3. Sleep 0.3 s (`LEAVE_GRACE_S`, `:85`, `:798`).
4. Close the websocket (`:802`).

Without `f7 00 f9`: the iDRAC keeps the console as an ACTIVE session for ~6 min;
the next console gets `f7 a4` (shared) and must ask a holder that no longer
exists → no video, then a timeout (`:23-26`, `:794-796`, `CLAUDE.md:1128-1132`).
Test pins the order: held Shift released, then `WINDOW_CLOSE` last
(test `:350-351`).

---

### 3.10 Taking a console up again (bmcview, measured on iDRAC10 1.30)

Not in carlo. Measured on the test BMC on 2026-11-26.

- A console whose connection breaks (no `f7 00 f9`) stays a session on the
  BMC for minutes. A **new** console (new keys) meanwhile gets `f7 a4`
  "shared", asks a holder that is gone, and is refused after about 31 s.
- The same console can be taken up again: open
  `/vnc/vconsole?vck=<the same key1>` on the same port and answer `f7 b3`
  with the **key2 from the last `f7 ac` client list** (§3.5, offset 6).
  Full access after 2.9 s, no sharing prompt, no peers listed. Messages
  seen: `f7 b3`, `f7 ac` (another fresh key2), `f7 b2`, `f7 a7 00`,
  `f7 a1 01`, then RFB as usual.
- With the key2 from the console keys call (stale after the first client
  list) the BMC answers `f7 a9 02` (access denied).
- The web session is not needed: it was logged out when the first picture
  came (§2.2).
- The goodbye (`f7 00 f9`) on the new connection ends the session: a new
  console right after gets full access at once.
- With the host off the BMC keeps sending a picture of its own, white
  "System is powered off" on black (560 lit pixels of 786432).

## 4. Video

- **Carlo decodes itself**; no vendor JS is involved for iDRAC9/10 (the DVC
  decoder in `dell_decoder.py` is iDRAC8 only, used by `dell_capture.py:319-321`).
- Encodings: Raw + CopyRect (+ DesktopSize, LastRect, ExtendedDesktopSize
  pseudo-encodings) (`:114-116`). `CLAUDE.md:1134` says "Raw+CopyRect only";
  whether the iDRAC would offer Tight/ZRLE/Hextile if asked is **unknown**.
- Raw rect: `w·h·4` bytes BGRX (§3.4) pasted at (x, y) (`:477-485`).
- CopyRect rect: 4 bytes `src_x:u16 BE, src_y:u16 BE`; copy the w×h block from
  the **current** framebuffer (`:486-492`).
- DesktopSize: new framebuffer (w, h), whole screen dirty, next request
  non-incremental (`:493-495`, `:512-517`).
- ExtendedDesktopSize: 12-byte rect header, then 4 bytes (`number-of-screens:u8`
  + 3 padding), then 16·n screen records; the rect's `y` field is the status,
  resize only when `y == 0` (`:496-504`).
- LastRect: terminates the current FBU (`:505-507`).
- Framebuffer is kept by the client (server-side in carlo); each completed FBU
  produces **one** dirty rectangle = bounding box (union) of all rects in that
  update (`:460-468`, `:519-532`; test `:198-206`).
- Seen live: text console and a 1920×1200 "NO SIGNAL" screen
  (`HISTORY.md:1606-1607`); first frame 3.9 s cold (`CLAUDE.md:1138-1139`).
  A 1920×1200 Raw full frame is ~9.2 MB — bmcview must not cap websocket message
  size and should expect large first frames.

What carlo sends to its browser (codec `image-rect`, NOT needed by a desktop
app): per dirty rect a 12-byte little-endian header `[fbW, fbH, x, y, w, h]`
(u16 each) followed by a PNG (zlib level 1) or, if that PNG exceeds 256 KiB, a
JPEG (quality 85); the client sniffs the format (`:190-200`, `:125-126`; test
`:237-245`; client `client/src/lib/components/KvmViewerModal.svelte:230-256`).
bmcview should instead upload the dirty region of its own framebuffer straight
into a GPU texture.

Screenshots/GIF reuse the same session: connect, take the stored framebuffer,
close (`:817-850`, dispatched from `server/app/core/bmc_capture.py:176-185`).

---

## 5. Input

Input is accepted only when access is `full`; read-only sessions drop keys and
pointer silently (`:702-703`; test `:250-263`).

### 5.1 Keys

Dell key event (NOT RFB KeyEvent type 4) — 8 bytes (`:163-164`, `:22`,
`CLAUDE.md:1128`):

| Off | Size | End | Value |
|---|---|---|---|
| 0 | 1 | — | `0xF6` |
| 1 | 1 | — | 1 = down, 0 = up |
| 2 | 1 | — | 0 |
| 3 | 1 | — | LED byte; carlo always sends 32 (`_LED_IGNORE`, "the key did not come from a browser event", `:122-123`). Other values' meaning unknown. |
| 4 | 4 | BE | X11 keysym |

Example Shift_L down: `f6 01 00 20 00 00 ff e1` (test `:346`).

Mapping source: carlo's own table `HID_KEYSYM` (USB HID usage → **US-layout**,
unshifted X11 keysym), `dell_rfb_capture.py:139-160`. Shift travels as its own
key (uppercase `A` = Shift_L down, `a` (0x61) down/up, Shift_L up) (`:36-37`;
test `:339-351`). Unmapped usages are dropped (`:705-707`). Table:

| HID usage | Keysym | HID usage | Keysym |
|---|---|---|---|
| 4–29 (a–z) | 0x61–0x7A | 30–38 (1–9) | 0x31–0x39 |
| 39 (0) | 0x30 | 58–69 (F1–F12) | 0xFFBE–0xFFC9 |
| 40 Enter | 0xFF0D | 41 Esc | 0xFF1B |
| 42 Backspace | 0xFF08 | 43 Tab | 0xFF09 |
| 44 Space | 0x20 | 45 `-` | 0x2D |
| 46 `=` | 0x3D | 47 `[` | 0x5B |
| 48 `]` | 0x5D | 49 `\` | 0x5C |
| 50 Non-US `#` | 0x23 | 51 `;` | 0x3B |
| 52 `'` | 0x27 | 53 `` ` `` | 0x60 |
| 54 `,` | 0x2C | 55 `.` | 0x2E |
| 56 `/` | 0x2F | 57 CapsLock | 0xFFE5 |
| 70 PrintScreen | 0xFF61 | 71 ScrollLock | 0xFF14 |
| 72 Pause | 0xFF13 | 73 Insert | 0xFF63 |
| 74 Home | 0xFF50 | 75 PageUp | 0xFF55 |
| 76 Delete | 0xFFFF | 77 End | 0xFF57 |
| 78 PageDown | 0xFF56 | 79 Right | 0xFF53 |
| 80 Left | 0xFF51 | 81 Down | 0xFF54 |
| 82 Up | 0xFF52 | 83 NumLock | 0xFF7F |
| 84 KP `/` | 0xFFAF | 85 KP `*` | 0xFFAA |
| 86 KP `-` | 0xFFAD | 87 KP `+` | 0xFFAB |
| 88 KP Enter | 0xFF8D | 89–97 KP 1–9 | 0xFFB1–0xFFB9 |
| 98 KP 0 | 0xFFB0 | 99 KP `.` | 0xFFAE |
| 100 Non-US `\` | 0x3C | 101 Menu | 0xFF67 |
| 224 LCtrl | 0xFFE3 | 225 LShift | 0xFFE1 |
| 226 LAlt | 0xFFE9 | 227 LGUI | 0xFFEB |
| 228 RCtrl | 0xFFE4 | 229 RShift | 0xFFE2 |
| 230 RAlt | 0xFFEA | 231 RGUI | 0xFFEC |

The browser side maps `KeyboardEvent.code` → HID usage (`CODE_TO_HID` in
`KvmViewerModal.svelte`); a unit test asserts every usage the viewer can send has
a keysym (test `:367-376`). bmcview can map physical egui keys straight to these
keysyms. Carlo tracks pressed keysyms and releases them on blur/close
(`:710-715`, `:731-737`; client `KvmViewerModal.svelte:614-622`).

Verified live: keyboard (Enter reached the login prompt, `HISTORY.md:1607`).

### 5.2 Pointer

Standard RFB PointerEvent (6 bytes, `:167-168`, `:23`):

| Off | Size | End | Field |
|---|---|---|---|
| 0 | 1 | — | 5 |
| 1 | 1 | — | button mask: bit0 left, bit1 middle, bit2 right, bit3 wheel-up, bit4 wheel-down |
| 2 | 2 | BE | x (absolute framebuffer pixel) |
| 4 | 2 | BE | y |

- Coordinates are absolute framebuffer pixels. Carlo receives (x, y) in the
  viewer's canvas space plus that canvas's (w, h); if (w, h) differs from the
  framebuffer it scales `x·fbW/w`, `y·fbH/h` (integer floor), then clamps to
  `[0, fbW−1] × [0, fbH−1]` (`:717-722`; test `:354-364`).
- Wheel: one event with `mask | 8` (up, wheel > 0) or `mask | 16` (down), then
  one with `mask` (`:726-729`).
- Carlo's semantic mask (L=1, R=2, M=4) is converted to RFB (L=1, M=2, R=4)
  (`:171-174`).
- **Unverified live**: no note confirms pointer input on the iDRAC10 (only
  keyboard). Whether the guest sees an absolute (tablet) or relative device is
  unknown.

### 5.3 Other input

- No "request full access after the fact" on iDRAC; carlo's `0x21` is a no-op
  (`:697-698`). A read-only session stays read-only.

---

## 6. Virtual media

- **Carlo has no Dell virtual-media implementation.** `transport_for_flavor`
  returns `None` for `dell-idrac` (and `dell-idrac8`)
  (`server/app/core/bmc_vmedia/transports.py:16-33`); the mount API answers HTTP
  501 "virtual media not yet supported for this BMC (dell-idrac)"
  (`server/app/routers/ipmi.py:155-159`). Explicitly unsupported since the iDRAC8
  work (`HISTORY.md:1504-1505`).
- No Redfish `VirtualMedia` / `InsertMedia` / `EjectMedia` call exists anywhere in
  carlo (repo-wide grep, zero hits).
- The iDRAC eHTML5 vConsole's own "Virtual Media" channel was **not**
  reverse-engineered; nothing in carlo describes it.
- Redfish endpoints carlo uses on Dell (all from `bmc_dell_provision.py`; HTTP
  Basic on every call, TLS unverified, default timeout 40 s, one 65 s-delayed
  retry on connection errors, `:95-113`):

| Method + path | Purpose | Ref (`bmc_dell_provision.py`) |
|---|---|---|
| `GET /redfish/v1/` (no auth) | `Vendor` → is Dell | `:116-121` |
| `GET /redfish/v1/AccountService/Accounts` | credential check (200 ok / 401 wrong) | `:193-194`, `:228`, `:257` |
| `GET /redfish/v1/AccountService/Accounts?$expand=*($levels=1)` | `Members[].UserName` → `Id` | `:151-158` |
| `PATCH /redfish/v1/AccountService/Accounts/{Id}` body `{"Password": …}` | set password | `:210-214` |
| `GET`/`PATCH /redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellAttributes/iDRAC.Embedded.1` (fallback `/redfish/v1/Managers/iDRAC.Embedded.1/Attributes`) body `{"Attributes": {name: value}}`, success 200/202/204 | read/patch `Security.1.MinimumPasswordScore` | `:48-51`, `:124-138`, `:203-209` |

  Error detail is read from `error.@Message.ExtendedInfo[].MessageId/Message`
  (e.g. `IDRAC.SYS474`) (`:141-148`).
- Outside carlo, **unverified on the R7725**: iDRAC9/10 Redfish exposes
  `VirtualMedia` with an `InsertMedia` action whose `Image` is a URL the iDRAC
  fetches itself (HTTP/HTTPS/NFS/CIFS) — a pull model, unlike the AMI/ATEN
  "client serves SCSI sectors" model in `common-core.md` §2. A bmcview
  implementation would have to (a) serve the ISO over HTTP(S) reachable from the
  iDRAC, or (b) reverse-engineer the vConsole virtual-media websocket. Treat both
  as research items.

---

## 7. Known quirks

| # | Quirk | Ref |
|---|---|---|
| 1 | iDRAC10 returns 401 for every unknown `/api/...` path → AMI probes misidentify it. Probe `/sysmgmt/2015/bmc/info` first. | `bmc_flavors.py:574-577`, `CLAUDE.md:1093-1098` |
| 2 | Older iDRACs 302 unknown paths to `/start.html`; never follow redirects on probes. | `bmc_flavors.py:330-332`, `CLAUDE.md:911-915` |
| 3 | `f7 b3` arrives **before** the RFB version; no key2 reply → socket closed. | `dell_rfb_capture.py:14-16`, `CLAUDE.md:1124-1125` |
| 4 | Dell messages have no length; frame by websocket message. | `:19-21`, `CLAUDE.md:1125-1126` |
| 5 | `f7 ac` is one byte shorter than its fixed layout. | `:588-590`, `CLAUDE.md:1126-1127` |
| 6 | Keys are `f6 down 0 32 <keysym BE>`, not RFB KeyEvent. | `:163-164`, `CLAUDE.md:1128` |
| 7 | Leave with `f7 00 f9` (+0.3 s) or the session lingers ~6 min and blocks the next console behind a sharing request. | `:794-798`, `CLAUDE.md:1128-1132` |
| 8 | Log the web session out only after the console shows a picture (R7715 kills the console otherwise with `f7 a9 03`). | `:333-339`, commit `7182cd9` |
| 9 | `f7 a9 0f` (no response from client) is answered with a heartbeat, not treated as fatal. | `:637-639`; test `:328-334` |
| 10 | IP blocking: 3 failed logins / 60 s → 60 s block, shows as refused connections. | `bmc_dell_provision.py:52-58`, `CLAUDE.md:1086-1090` |
| 11 | In-band `ipmitool user set password` fails with a misleading "Insufficient privilege level"; real cause is the password strength score (`IDRAC.SYS474`). | `bmc_dell_provision.py:7-14`, `CLAUDE.md:1074-1082` |
| 12 | ipmitool's default 16-byte password format silently truncates longer passwords. | `bmc_dell_provision.py:69-73`, `CLAUDE.md:1083-1085` |
| 13 | An in-band password reaches Redfish auth only after ~20 s. | `bmc_dell_provision.py:186-189`, `CLAUDE.md:1085-1086` |
| 14 | In-band `ipmitool user test` reports Success for any password. | `CLAUDE.md:1090-1091` |
| 15 | No Redfish host interface (no SMBIOS type 42), no credential bootstrapping. | `CLAUDE.md:1091-1092` |
| 16 | "IPMI over LAN" is factory OFF (channel 1 Access Mode). | `bmc_dell_provision.py:20-24`, `:234-245` |
| 17 | The console path always uses the server.json fleet credentials (`_bmc_creds`), not a per-host stored password — a Dell left on a temporary password cannot be opened natively. | `server/app/routers/websockets.py:436`, `:507`; `bmc_dell_provision.py:26-29` |
| 18 | Admin user slot disagreement: `server/app/core/firmware/bmc_recovery.py:75-82` says "Dell iDRAC uses slot 3 for the operator admin" (overridable via `ipmi.admin_slot`); `bmc_dell_provision.py:169-173` looks the user up in `ipmitool user list 1` and only falls back to slot 2 ("the factory admin slot"). Unresolved. | as cited |
| 19 | Raw-only video means very large frames at 1920×1200. | §4 |

---

## 8. Open questions

1. Does the iDRAC offer more efficient encodings (Tight, ZRLE, Hextile, JPEG)
   if requested? What does the vendor viewer request? (Carlo asks only for
   Raw+CopyRect.)
2. Is logging the web session out right after ServerInit (rather than after the
   first picture) safe? Can the web session be kept and reused for the next
   console open (fewer logins, fewer IP-block risks)?
3. Meaning of the unparsed `f7 ac` fields (offsets 2, 38, 42, 46, 306; peer
   record bytes 0–3 and 324–387) and of the 8 zero bytes after key2.
4. Layout/meaning of `f7 a1`, `a2`, `a3`, `a4` payload (320 bytes in fixture),
   `ab`, `ad`, `ae`, `b2` LED bits; the key event's LED byte semantics.
5. The iDRAC's actual sharing-request timeout (carlo's 30 s is a UI constant)
   and the byte for "request timed out" (`0x0A` assumed).
6. Pointer input on iDRAC10: verified? absolute vs relative at the guest?
7. Maximum concurrent vConsole sessions and GUI sessions; can
   `VirtualConsole.1.ActiveSessions` be used to detect lingering sessions before
   connecting?
8. iDRAC9 (14G–16G) compatibility of everything above — only iDRAC10 1.30 was
   tested.
9. Virtual media: Redfish `InsertMedia` (URL pull) vs the vConsole virtual-media
   channel — neither explored by carlo.
10. Does the iDRAC answer standard websocket pings (carlo disables them; on
    iDRAC8 they were not answered, `HISTORY.md:1495-1496`)?
