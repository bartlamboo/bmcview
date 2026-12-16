# Common core — KVM session model, SCSI CD-ROM target, ISO, Redfish, credentials

Cross-vendor pieces of Carlo (commit `7182cd9`) that `bmcview` (Rust: egui/eframe,
tokio, reqwest+rustls, tokio-tungstenite) should port or consciously replace.
Vendor wire protocols live in the per-vendor specs (e.g. `dell-idrac.md`).

Conventions: paths are relative to the carlo repository root. A bare `:N` refers to the
file most recently named in the same sentence / table row / table. Claims not
backed by a reference are marked **inferred** or **unverified**. Credentials are
never reproduced: `<user>` / `<password>`.

---

## 1. KVM backend abstraction and session lifecycle

### 1.1 Contract (`server/app/core/bmc_kvm/backend.py`)

`KvmBackend` (one per BMC family, stateless factory):

| Member | Semantics | Ref |
|---|---|---|
| `name` | web-flavor name it serves | `:81-82` |
| `connect_timeout` | hard ceiling (s) the caller waits for `connect`; default 35 | `:83-84` |
| `frame_queue_size` | depth of the per-viewer outbound frame queue; default 2 | `:85` |
| `lossless_frames` | True when the stream is differential / rect-based, so a dropped frame corrupts the picture: on queue overflow the caller flushes and calls `request_full_frame()` instead of dropping the oldest | `:86-89` |
| `prepare(ip)` | optional blocking pre-connect step (SP-X: ensure single-port ON) | `:91-94` |
| `connect(ip, user, password, progress)` | blocking; returns a validated interactive session; `progress(text)` reports each step | `:96-100` |

`KvmSession` (one live console):

| Member | Semantics | Ref |
|---|---|---|
| `codec` | which decoder the frames are for (`aspeed`, `ast2100`, `dell-dvc`, `image-rect`) | `:32-33` |
| `end_reason` | why the BMC ended it (shown to the operator) | `:35-36` |
| `serve(*, on_frame, on_ack, in_q, stop, on_event, backlog)` | blocking relay loop (keyword-only — guards against the old SP-X/ATEN arg-order drift, `CLAUDE.md:945-947`). Frames → `on_frame(bytes)`; drain `in_q` to the BMC; `on_ack(hid)` per key-down; `on_event(dict) -> bool` reports status and returns False when **no viewer is attached**; `backlog()` = frames relayed but not yet delivered (flow control). Returns on `stop` or connection loss. | `:38-51` |
| `status_events()` | events a newly attached viewer must replay (e.g. read-only, pending request) | `:53-56` |
| `request_full_frame()` | ask for one complete screen; needed whenever a consumer joins mid-stream on a differential codec | `:58-70` |
| `close()` | clean teardown: tell the BMC, drop the web session, free the single slot promptly | `:72-75` |

Registry `kvm_backend_for(flavor)` with lazy per-vendor import (one broken
backend cannot break the others), `None` = no native console (`:103-123`):

| Flavor | Backend | codec | lossless | queue | connect_timeout | Ref |
|---|---|---|---|---|---|---|
| `megarac-spx` | `SpxKvmBackend` | `aspeed` | yes | 64 | 25 s | `spx_capture.py:489`, `:1278-1294` |
| `asrock-rack` | `AsrockRackKvmBackend` (SP-X, no-op `prepare`) | `aspeed` | yes | 64 | 25 s | `spx_capture.py:1303-1313` |
| `aten` | `AtenKvmBackend` | `ast2100` | no | 2 | 25 s | `aten_capture.py:224`, `:537-542` |
| `dell-idrac8` | `DellKvmBackend` | `dell-dvc` | no | 32 | 35 s (default) | `dell_capture.py:93-105` |
| `dell-idrac` | `DellRfbKvmBackend` | `image-rect` | yes | 16 | 45 s | `dell_rfb_capture.py:272-286` |

(all `server/app/core/bmc_kvm/`)

### 1.2 Semantic input messages (viewer → backend)

The server relays opaque binary input messages; each backend parses them.
SP-X, iDRAC8 and iDRAC9/10 share one compact "semantic" format; ATEN instead gets
raw RFB/insyde bytes built by the browser (`server/app/routers/websockets.py:694-695`).
bmcview can keep this as its internal input enum.

| Type | Bytes | Meaning | Ref |
|---|---|---|---|
| `0x01` | `01 <hid usage:u8> <down:u8>` | key (USB HID usage) | `client/src/lib/components/KvmViewerModal.svelte:370-372`, `spx_capture.py:1084-1086`, `dell_rfb_capture.py:704-715` |
| `0x02` | `02 <mask:u8> <x:u16 LE> <y:u16 LE> <w:u16 LE> <h:u16 LE> <wheel:i8>` | pointer; (x, y) in viewer-canvas pixels, (w, h) = canvas size; mask L=1, R=2, M=4; wheel +1 up / −1 down | `KvmViewerModal.svelte:373-395`, `spx_capture.py:1087-1095` |
| `0x04` | `04` | release all keys/buttons (blur/close; Dell flavors) | `KvmViewerModal.svelte:559-562`, `:614-622`; `dell_rfb_capture.py:699-701` |
| `0x20` | `20 <choice:u8>` | answer a sharing request: 0 full, 1 read-only, other deny | `KvmViewerModal.svelte:550-553`, `spx_capture.py:1075-1078` |
| `0x21` | `21` | request full access (SP-X only; no-op on iDRAC) | `spx_capture.py:1079-1081`, `dell_rfb_capture.py:697-698` |

Read-only / waiting sessions must drop (and not ack) types 1 and 2
(`spx_capture.py:1069-1083`, `dell_rfb_capture.py:702-703`).
Disagreement: `CLAUDE.md:784-785` documents the key event as
`[1,keyCode,loc,down]`; current client and server use `[1, hid, down]`.

Status events (`on_event` / `status_events`), JSON objects:
`{"kvm_access": {"state": "unknown|waiting|full|read-only", "message": str|null}}`,
`{"kvm_request": {"kind": "share", "who": str, "timeout": 30}}` or
`{"kvm_request": null}`, `{"phase": "<progress text>"}`
(`dell_rfb_capture.py:661-676`, `server/app/routers/websockets.py:563-577`).

### 1.3 Server lifecycle (`ws_kvm`, `server/app/routers/websockets.py:398-783`)

Order of operations on `GET /ws/kvm/{host_id}?token=…`:

1. **Auth / lookup**: token check → 4003; host / BMC IP missing → 4004 (`:425-442`).
2. **Flavor**: read the stored `hardware.bmc.web_flavor`; re-probe (12 s cap) and
   persist only if `stored_flavor_is_stale` (`:443-464`). No backend → 4005
   (`:466-471`). Background: the flavor is probed once at registration
   (`CLAUDE.md:880-896`).
3. **Takeover**: if another browser holds this host's console, set its `kick`
   event and wait ≤ 5 s (50 × 0.1 s) for it to park; else 4009 (`:475-492`).
   The kicked window is closed with 4011 "taken over by …" (`:763-766`).
4. **Claim a parked session synchronously** (no `await` between pop and timer
   cancel, so the grace reaper on the same loop cannot race it); a parked session
   whose serve loop already ended is closed and discarded (`:494-505`).
5. Credentials = `_bmc_creds()` (server.json fleet creds, §5) (`:507`).
6. Per-viewer plumbing (`:514-529`): `frames_aq` (size = `frame_queue_size`),
   `notify_aq` (64, JSON text), `_notifier` task started **before** connect so
   `phase` progress shows during the connect (`:579-586`).
7. **Reattach** (parked session found): repoint the `wiring` sinks (frame, ack,
   event, backlog) to this viewer and call `request_full_frame()` off-loop — the
   new viewer's decoder starts blank and the stream is differential
   (`:588-612`). Measured: reattach ~0.00 s vs cold ~2.6–5.3 s
   (`CLAUDE.md:799-801`, `:841-842`).
8. **Fresh connect** (`:613-664`):
   - `prepare(ip)` in a worker thread, 12 s cap, skipped when single-port is
     already known ON (`:622-627`).
   - `connect()` in a worker thread, waited with `asyncio.wait(…, timeout=
     connect_timeout)` — **not cancelled**: on timeout a done-callback is
     attached that closes the session if the connect finishes later
     (`_reap_orphan`, `:628-645`). Root cause it fixes: `wait_for` cancelled the
     future but not the thread, leaving a live session nobody closed that held
     the slot forever (`CLAUDE.md:961-967`).
   - Error → close 4006 with a ≤120-char reason: timeout → "KVM connect timed
     out — …"; text containing `503`/`busy` → keep a `KVM busy…` message; else
     "KVM connect failed: <e>" (`:647-664`).
   - `serve()` runs on a dedicated 16-thread executor (`_SERVE_EXECUTOR`,
     `:355-357`) and reads its sinks **through `wiring` on every call**, so the
     loop survives viewer changes (`:665-677`).
9. **Relay** (`:679-726`): first send `{"codec": …}`, then replay
   `status_events()`; tasks: `_sender` (frames, each send bounded by 10 s —
   a stalled browser is treated as gone, `:334-336`, `:679-688`), `_receiver`
   (binary input → `in_q`), `_kicked`, `_notifier`, plus the serve future;
   whichever finishes first ends the attachment.
10. **Detach** (`:727-783`): cancel tasks; **park** unless `stop` is set or the
    serve loop ended. Parking nulls the sinks (frames discarded, the loop keeps
    answering BMC keep-alives so the slot stays ours; `on_event` now returns
    False so the session yields to any other client asking for the console),
    stores `_PARKED[host]` **before** the close await (a racing reopen
    reattaches instead of reconnecting), and arms a 30 s grace reaper
    (`_KVM_GRACE_S`, `:347`) that sets `stop` and closes the session. A serve
    loop that ends while parked reaps immediately (`:759-760`). Close codes:
    4011 kicked, 4010 + `end_reason` when the session ended, plain close
    otherwise; the close itself is bounded to 3 s (`:761-777`). Not parked →
    `stop.set()` + `session.close()` (`:778-783`).
11. **Process shutdown** closes every parked session (`close_parked_kvm_sessions`,
    `:360-377`, called from `server/app/core/lifespan.py:80-89`); without it every
    restart leaked the BMC's video slot. Attached (non-parked) sessions and
    vmedia mounts get no explicit shutdown close (**unverified** what happens to
    them).

Frame queue policy (`_push_frame`, `:531-553`): non-lossless → drop-oldest
(keeps a slow viewer current); lossless → on overflow flush the whole queue and
call `request_full_frame()` (rate-limited to 1/s). For Dell iDRAC9/10
`request_full_frame` re-emits the stored framebuffer (no BMC round-trip); for
SP-X it sends IVTP `GET_FULL_SCREEN` (`spx_capture.py:1098-1110`). Comment
`:517-525` explains the history ("garbled text" from dropped differential SP-X
frames, `CLAUDE.md:866-879`).

Disagreement: the parking comment at `:338-346` still says the BMC slot linger
is "an inactivity timeout nothing on our side shortcuts"; `CLAUDE.md:828-848`
(2026-11-17) corrects this — the linger was caused by carlo's wrong leave command
(0x36 instead of STOP_SESSION_IMMEDIATE 0x08); parking is now only an
instant-reattach optimisation.

### 1.4 What bmcview should keep vs drop

| Keep (semantics) | Why / ref |
|---|---|
| Backend trait + flavor registry; per-backend `connect_timeout`, `prepare`, `codec`/decoder choice, `lossless` | `backend.py:78-123` |
| Progress phases during connect; `end_reason` on BMC-initiated end | `dell_rfb_capture.py:320-327`, `websockets.py:767-768` |
| Access state machine + sharing-request answers; **a session with no visible viewer yields** to another client instead of holding the console | `websockets.py:348-353`, `dell_rfb_capture.py:630-634` |
| `request_full_frame` when a renderer (re)starts mid-stream on a differential codec | `backend.py:58-70` |
| Back-pressure from the renderer to the BMC (Dell: no new FramebufferUpdateRequest while backlog ≥ 4; SP-X: `FPS_DIFF` carries queue depth) | `dell_rfb_capture.py:128-130`, `:763-766`; `CLAUDE.md:874-877` |
| Never abandon a connect that may still succeed — close the orphan when it completes | `websockets.py:628-645` |
| Clean vendor leave on **every** exit path, including app shutdown | `lifespan.py:80-89` |
| One session per BMC per app instance (the console is single-slot) | `websockets.py:328-333` |
| Optional: keep a session alive ~30 s after its window closes for instant reopen | `websockets.py:338-347` |

| Drop (browser/server-only) | Note |
|---|---|
| Token auth, `_ACTIVE_KVM` cross-browser takeover, 40xx close codes | single local user |
| Stalled-browser detection (`_SEND_STALL_S`) | renderer is in-process |
| `image-rect` PNG/JPEG re-encoding, JSON text control channel, `{"codec"}` handshake | decode and blit locally; for Dell upload the dirty rect straight to a texture (`egui::TextureHandle::set_partial`) |
| `wiring` indirection, `frames_aq`, `_SERVE_EXECUTOR` | a tokio task owning the session + a shared framebuffer / channel is enough |
| Flavor persistence in the DB | cache per BMC (IP/MAC) in a local file |

Rust-specific hazard (inferred): dropping a future on `tokio::time::timeout`
cancels it at its next `.await`, and dropping a `WebSocketStream` closes TCP
**without** the vendor leave message — this recreates exactly the lingering-slot
bugs above (SP-X zombie master 30–40 s, `CLAUDE.md:833-836`; iDRAC ~6 min,
`CLAUDE.md:1128-1132`). Run `connect` in a spawned task that owns the session,
let the timeout only stop *waiting*, and give the session an explicit async
`close()`; on app exit await `close()` on all sessions before the runtime shuts
down.

---

## 2. SCSI/MMC CD-ROM target (`ScsiCd`, `server/app/core/bmc_vmedia/scsi.py`)

Used by both live-validated vmedia transports (ATEN TCP :623 USB-BOT, AMI SP-X
`/cd-server` IUSB; `CLAUDE.md:975-996`). Transport-agnostic:
`handle_cdb(cdb) -> (data_in, status)` (`:70-78`).

### 2.1 State, status, sense

| Item | Value | Ref |
|---|---|---|
| Status | `GOOD = 0x00`, `CHECK_CONDITION = 0x02` | `:22-23` |
| Identity | vendor `CARLO` (8, space-padded), product `Virtual CD-ROM` (16), revision `1.0` (4) | `:43-48` |
| Sense register | `(key, asc, ascq)`; **every successful command resets it to NO SENSE (0,0,0)**, including REQUEST SENSE itself; every failure sets it | `:49`, `:61-67` |
| `_media_event_pending` | True per instance; first GET EVENT STATUS reports NewMedia, then cleared (ATEN gadget won't enumerate without it) | `:50-53`, `:195-204`; `CLAUDE.md:988-989` |
| `_first_tur` | True per instance; the first TEST UNIT READY fails UNIT ATTENTION 28/00 (AMI gadget won't start data READs without it) | `:54-58`, `:81-85`; `CLAUDE.md:1046-1047` |
| Instance lifetime | one `ScsiCd` per mount | `session.py:72-73` |
| Dispatch | method `_op_<opcode as 2 lowercase hex digits>`; missing method or empty CDB → CHECK CONDITION, ILLEGAL REQUEST, ASC/ASCQ 24/00 | `:70-78` |
| Defined but unused | `NOT_READY (02)`, `LBA OUT OF RANGE 21/00`, `MEDIUM NOT PRESENT 3A/00` | `:31`, `:37-38` |
| Allocation length | replies are truncated to the CDB's allocation length, **except alloc = 0 returns the full reply** (deviation from SPC, where 0 = no data) | e.g. `:96`, `:114` |

Sense keys / ASC used: `00` NO SENSE; `05` ILLEGAL REQUEST + `24/00` INVALID
FIELD IN CDB; `06` UNIT ATTENTION + `28/00` NOT READY TO READY / MEDIUM MAY HAVE
CHANGED (`:29-39`).

### 2.2 Opcode table

N = `iso.num_sectors`. All multi-byte reply fields big-endian unless noted.

| Op | Command | CDB fields used | Reply (status GOOD unless noted) | Ref |
|---|---|---|---|---|
| `00` | TEST UNIT READY | — | 1st call: CHECK CONDITION, sense 06/28/00, no data. Later: empty | `:81-85` |
| `03` | REQUEST SENSE | alloc = `cdb[4]` | 18-byte fixed sense (§2.3), then sense cleared | `:87-96` |
| `12` | INQUIRY | EVPD = `cdb[1]&1`; page = `cdb[2]`; alloc = `cdb[3..5]` u16 BE | EVPD: `05 <page> 00 00` for **any** page. Std: 36 bytes (§2.3) | `:98-114` |
| `15` | MODE SELECT(6) | — | empty | `:128-129` |
| `1a` | MODE SENSE(6) | alloc = `cdb[4]`; page/PC/DBD **ignored** | `03 05 80 00` | `:116-121` |
| `1b` | START STOP UNIT | — | empty (eject ignored at SCSI level) | `:134-135` |
| `1e` | PREVENT/ALLOW MEDIUM REMOVAL | — | empty | `:137-138` |
| `23` | READ FORMAT CAPACITIES | alloc = `cdb[7..9]` | 12 bytes: `00 00 00 08` + N:u32 + `02` + 2048 as u24 (`00 08 00`) | `:230-236` |
| `25` | READ CAPACITY(10) | — | `max(0, N−1)`:u32 + 2048:u32 | `:143-145` |
| `28` | READ(10) | LBA = `cdb[2..6]` u32 BE; count = `cdb[7..9]` u16 BE | §2.4 | `:162-165` |
| `35` | SYNCHRONIZE CACHE | — | empty | `:140-141` |
| `43` | READ TOC/PMA/ATIP | MSF = `cdb[1]&0x02`; alloc = `cdb[7..9]`; **format and start track ignored** | §2.3 | `:176-186` |
| `46` | GET CONFIGURATION | alloc = `cdb[7..9]`; RT / start feature ignored | `00 00 00 04 00 00 00 08` (len 4, current profile 0x0008 CD-ROM, no feature descriptors) | `:188-193` |
| `4a` | GET EVENT STATUS NOTIFICATION | alloc = `cdb[7..9]`; polled bit / class mask **ignored** | `00 06 04 5e <ev> 02 00 00`; ev = `02` NewMedia on the first call, `00` NoChg after | `:195-204` |
| `51` | READ DISC INFORMATION | alloc = `cdb[7..9]` | 34 bytes (§2.3) | `:219-228` |
| `52` | READ TRACK INFORMATION | alloc = `cdb[7..9]`; address/type ignored | 36 bytes (§2.3) | `:206-217` |
| `55` | MODE SELECT(10) | — | empty | `:131-132` |
| `5a` | MODE SENSE(10) | alloc = `cdb[7..9]`; page ignored | `00 06 05 80 00 00 00 00` | `:123-126` |
| `a8` | READ(12) | LBA = `cdb[2..6]` u32 BE; count = `cdb[6..10]` u32 **LITTLE-endian** | §2.4 | `:167-174` |
| other | e.g. `08` READ(6), `1d`, `2b`, `2f`, `42`, `44`, `9e`, `a0`, `ad`, `bb`, `bd`, `be` | — | CHECK CONDITION, 05/24/00 | `:75-77` |

### 2.3 Reply layouts

REQUEST SENSE (18 bytes, fixed format, `:87-96`):

| Off | Value |
|---|---|
| 0 | `0x70` (current error, fixed format) |
| 2 | sense key |
| 7 | `0x0A` additional sense length |
| 12 | ASC |
| 13 | ASCQ |
| others | 0 |

INQUIRY standard data (36 bytes, `:105-114`):

| Off | Size | Value | Note |
|---|---|---|---|
| 0 | 1 | `0x05` | peripheral device type CD/DVD |
| 1 | 1 | `0x80` | RMB (removable) |
| 2 | 1 | `0x00` | version (no standard claimed) |
| 3 | 1 | `0x21` | carlo's comment says "response data format 2, HiSup", but `0x21` = NormACA + RDF 1. **Port the byte as-is** (live-validated on ATEN and ASRock); `0x12` would match the comment but is untested |
| 4 | 1 | `31` | additional length |
| 5–7 | 3 | 0 | |
| 8 | 8 | `CARLO   ` | vendor |
| 16 | 16 | `Virtual CD-ROM  ` | product |
| 32 | 4 | `1.0 ` | revision |

Hex: `05 80 00 21 1f 00 00 00 43 41 52 4c 4f 20 20 20 56 69 72 74 75 61 6c 20 43 44 2d 52 4f 4d 20 20 31 2e 30 20`.

MODE SENSE(6) header `03 05 80 00`: mode data length 3, medium type 0x05,
device-specific 0x80 (write-protected), block-descriptor length 0; no pages.
MODE SENSE(10): `00 06` length, `05` medium type, `80` WP, 2 reserved, `00 00`
block-descriptor length (`:116-126`).

READ TOC (format 0 always, `:176-186`, `:239-243`):

| Off | Size | Value |
|---|---|---|
| 0 | 2 | TOC data length = 18 |
| 2 | 1 | first track = 1 |
| 3 | 1 | last track = 1 |
| 4 | 8 | track 1 descriptor: `00 14 01 00` + address(LBA 0) |
| 12 | 8 | lead-out: `00 14 aa 00` + address(LBA N) |

Address: LBA mode → u32 BE; MSF mode → `00 M S F` with `LBA+150 = M·4500 + S·75 + F`,
each byte `& 0xFF` (M wraps at 256 min = 1,152,000 sectors ≈ 2.36 GB — a
lead-out MSF quirk for DVD-sized ISOs). `0x14` = ADR 1 / CONTROL 4 (data
track). Example N = 1000:
LBA `00 12 01 01 00 14 01 00 00 00 00 00 00 14 aa 00 00 00 03 e8`;
MSF `00 12 01 01 00 14 01 00 00 00 02 00 00 14 aa 00 00 00 0f 19`.

READ DISC INFORMATION (34 bytes, `:219-228`): `[0..2]` length 32; `[2]` `0x0E`
(last session complete, disc complete); `[3]` first track 1; `[4]` sessions LSB 1;
`[5]` first track in last session LSB 1; `[6]` last track in last session LSB 1;
rest 0.

READ TRACK INFORMATION (36 bytes, `:206-217`): `[0..2]` length 34; `[2]` track
LSB 1; `[3]` session LSB 1; `[5]` `0x04` track mode (data); `[6]` `0x01` data
mode 1; `[8..12]` track start 0; `[24..28]` track size N; rest 0.

GET EVENT STATUS NOTIFICATION (8 bytes, `:195-204`): `[0..2]` event descriptor
length 6; `[2]` `0x04` notification class = media (NEA 0); `[3]` `0x5e`
supported classes; `[4]` media event code; `[5]` `0x02` media present (door
closed); `[6]` start slot 0; `[7]` end slot 0.

### 2.4 Read path (`_read`, `:147-160`)

1. `count == 0` or `lba >= N` → GOOD with **0 bytes** (never CHECK CONDITION):
   mirrors AMI's `cdimage.js` Blob.slice; an error reply to an end-of-disc probe
   RSTs the AMI `/cd-server` socket (`:148-153`, `CLAUDE.md:1044-1046`).
2. `count = min(count, N − lba, 0x40)` — at most 64 sectors (128 KiB) per reply,
   matching AMI `CDROM.MAX_READ_SECTORS`; larger requests are served short and
   the guest re-reads (`:25-27`, `:156-159`, `CLAUDE.md:1042-1044`).
3. `data = iso.read(lba, count)` (§3).

READ(12) count is parsed **little-endian** because the AMI gadget delivers it so
(`scsi-packet.js` reads it off an LE stream); BE parsing turned 8 into
0x08000000 sectors → 1.7 GB reply → socket RST (`:167-174`,
`CLAUDE.md:1040-1042`). Carlo applies this to **all** transports. Whether ATEN
delivers READ(12) little-endian is **unverified**; the ATEN path masks a misparse
because it truncates the reply to the CBW's `dCBWDataTransferLength` and reports
the residue (`aten_transport.py:195-204`). Port suggestion: make READ(12)
endianness a transport parameter.

### 2.5 How transports consume it

| Transport | Status on wire | Sense delivery | CDB length | Ref |
|---|---|---|---|---|
| ATEN (USB-BOT) | CSW status `0` GOOD / `1` failed; data-in truncated to `dlen`, residue = `dlen − sent` | guest issues its own REQUEST SENSE | `bCBWCBLength` from the CBW | `server/app/core/bmc_vmedia/aten_transport.py:187-204` |
| AMI SP-X (IUSB) | reply byte `O_STATUS` = 0/1 | transport immediately calls `handle_cdb(03 00 00 00 12 00)` and puts key/ASC/ASCQ at reply bytes 54/55/56 (fallback `05/20/00`) | always 12 bytes (`msg[O_CDB:O_CDB+12]`) | `server/app/core/bmc_vmedia/spx_transport.py:142-160`, `:288-291` |

Porting notes: pad CDBs to 16 bytes before field access (carlo would raise on a
short CDB, e.g. a 6-byte CDB carrying a 10-byte opcode, since `struct.unpack` on
a short slice fails and nothing catches it — inferred from `:70-78`); never
panic, answer ILLEGAL REQUEST instead. UNIT ATTENTION is raised only on the first
TUR, not on the first command of any kind (deviation from SPC unit-attention
semantics; matches AMI's own client).

---

## 3. ISO handling

`IsoImage` (`server/app/core/bmc_vmedia/iso.py`):

- `CD_SECTOR = 2048` (`:14`); `num_sectors = ceil(file_size / 2048)` from `stat`
  (`:18-24`). No ISO9660 parsing or validation — any file is served as a disc.
- `read(lba, count)`: seek `lba·2048`, read `count·2048` under a mutex (thread-safe
  concurrent reads), **zero-fill** a short read (only reachable for the final
  partial sector, because `ScsiCd` clamps the count) (`:30-43`); negative args →
  `ValueError` (`:35-36`).
- `close()` idempotent; context manager (`:45-54`).

Store (`server/app/core/bmc_vmedia/store.py`), server-side only: directory
`CARLO_VMEDIA_DIR` (default `/var/lib/carlo/vmedia`, created on demand,
`:16`, `:34-39`); names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` and end in
`.iso` (case-insensitive) — rules out path traversal (`:18`, `:25-31`); upload
writes `<name>.part` then atomic rename (`:59-65`); listing globs `*.iso`
case-sensitively, so an accepted `X.ISO` is never listed (`:45`; quirk).

Mount sessions (`server/app/core/bmc_vmedia/session.py`):
- `VmediaTransport.serve(ip, username, password, scsi, stop, iso_name)` — connect,
  vendor handshake advertising the medium (`iso_name` shows in the BMC's Active
  Redirections page), loop CDB → `handle_cdb` → reply until `stop` or link drop;
  must clean up its socket (`:34-49`).
- `VmediaMount.start`: open `IsoImage`, new `ScsiCd`, spawn the serve task
  (`:69-76`); errors land in `.error` (`:78-90`).
- `stop`: set `stop`, wait ≤ 8 s (shielded) for a graceful exit — the transport
  sends its disconnect and logs the BMC session out — then cancel (`:96-108`).
- Registry keyed by host; mounting replaces (stops) an existing mount
  (`:120-144`). Transport per flavor: `aten`, `megarac-spx`, `asrock-rack`; all
  others `None` → HTTP 501 (`transports.py:16-33`, `server/app/routers/ipmi.py:155-159`).
- Unrelated but reusable: `core/netinstall.py` has an ISO9660 + Rock Ridge locator
  (`iso_locate`) used to cut kernel/initrd out of remote ISOs via HTTP ranges
  (`CLAUDE.md:566-568`).

---

## 4. Redfish usage in carlo

Auth and transport, everywhere:
- **HTTP Basic on every request** (`requests` `auth=(<user>, <password>)`); no
  Redfish SessionService / `X-Auth-Token` anywhere (repo grep: zero hits).
- **TLS verification disabled** (`verify=False`) with the urllib3 warning
  suppressed (`server/app/core/redfish_telemetry.py:67`, `:165`;
  `server/app/core/bmc_dell_provision.py:46`, `:104`). The only `verify=True` in
  core is firmware download from vendor CDNs (`server/app/core/firmware/cache.py:71`).
- Non-200 or unparsable JSON → treated as "no data" (`redfish_telemetry.py:163-175`).

| Path | Fields read | Timeout | Ref |
|---|---|---|---|
| `/redfish/v1/Chassis/Self/Thermal` | `Temperatures[].Name/ReadingCelsius`; `Fans[].Name/Reading/ReadingUnits/MaxReadingRange` | 3 s | `redfish_telemetry.py:226-227`, `:243-263` |
| `/redfish/v1/Chassis/Self/Power` | `PowerControl[].PowerConsumedWatts` (first numeric), `PowerSupplies[].PowerCapacityWatts` (0 < v < 65000), `Redundancy[0].Mode/MinNumNeeded/MaxNumSupported` | 3 s | `:228`, `:265-299` |
| `/redfish/v1/Managers/Self` | `FirmwareVersion` (BMC fw), `Manufacturer` | 3 s / 8 s | `:229`, `:234-237`; `firmware/catalog.py:537-540`; `firmware/redfish_discovery.py:317-319` |
| `/redfish/v1/Systems/Self` | `UUID` (fallback when IPMI `mc guid` fails), `BiosVersion` | 8 s | `firmware/uuid_capture.py:185-193`; `firmware/methods.py:370-373` |
| `/redfish/v1/Managers` → `Members[].@odata.id` → `/EthernetInterfaces` → `MACAddress` (≤4 managers, ≤8 NICs) | BMC MACs for identity checks | 8 s | `firmware/uuid_capture.py:60-93` |
| `/redfish/v1/UpdateService`, `/FirmwareInventory/…`, `TaskService/Tasks/…` | firmware flashing (out of scope) | 8 s | `firmware/methods.py:290-330`, `firmware/redfish_discovery.py:207-321` |
| Dell-only paths | see `dell-idrac.md` §6 | 40 s | `bmc_dell_provision.py:48-49`, `:116-231` |

(`firmware/…` = `server/app/core/firmware/…`)

What carlo does **not** take from Redfish:
- **Serial number / model**: from in-band `dmidecode -t 1` by the PXE-booted
  client (`client/app/discovery/system.py:41-56`).
- **Power state**: IPMI `raw 0x00 0x01` (Get Chassis Status: byte 1 bit 0 =
  power on; byte 3 bit 6 = identify supported, bits 5:4 = identify state)
  (`server/app/core/ipmi.py:366-398`). Power actions: `ipmitool chassis power
  <action>` (`server/app/routers/ipmi.py:36`).
- **BMC manufacturer**: client-side `ipmitool mc info`
  (`client/app/discovery/bmc.py:57`).

Telemetry poller: every 10 s, only hosts with a `running`/`dispatched` job,
thread pool ≤ 20; 3 consecutive failures flip the host to client-side collection
(`redfish_telemetry.py:71-73`, `:367-388`, `:390-435`, `:588-604`). Multi-node
quirk: per-node power comes from IPMI `NODE_PWR` (presence cached per BMC),
overriding Redfish `PowerConsumedWatts` (`:119-160`, `:301-307`).

Portability warning: the `…/Self` member IDs are AMI-specific. Dell uses
`System.Embedded.1` / `iDRAC.Embedded.1` (`bmc_dell_provision.py:48`), so carlo's
telemetry/version paths presumably 404 on Dell (**inferred**, not observed in
code or notes). bmcview should resolve `Systems`/`Chassis`/`Managers` members
via their collections (`Members[0].@odata.id`) instead of hard-coding IDs.

---

## 5. Credential / configuration handling (structure only)

Config file: `<CARLO_CONFIG_DIR>/server.json`, default `/etc/carlo/server.json`
(`server/app/core/config.py:29`, `:64`); seeded from `server/default-server.json`
(`config.py:85`). Read on **every** call (no caching), so edits apply immediately
(`redfish_telemetry.py:114-116`, `ipmi.py:54-61`).

```
server.json
├── ipmi
│   ├── user          string   BMC user for IPMI, Redfish, web/KVM, vmedia
│   ├── password      string   fleet BMC password
│   └── admin_slot    int      optional; IPMI user slot used by credential restore
├── ssh  { user, password }    PXE-booted host SSH (not BMC)
├── crm  { host, port, user, password, database, charset, timeout }
├── claude { api_key, model }
├── smtp { … }                 email (core/email.py:53)
├── netinstall { … }           mirror overrides (CLAUDE.md:570-571)
└── theme, server_url, zfs_root
```
(keys from `server/default-server.json`; `admin_slot` from
`server/app/core/firmware/bmc_recovery.py:75-82`). When `ipmi.user` /
`ipmi.password` are missing, hard-coded defaults are used
(`redfish_telemetry.py:116`, `ipmi.py:56`, `ipmi.py:61`; values intentionally
omitted here).

Two credential paths, **inconsistently used**:

| Path | Used by | Behaviour | Ref |
|---|---|---|---|
| `_bmc_creds()` | native KVM (`ws_kvm`), vmedia mount, Redfish telemetry, firmware verify, KVM screenshot capture | server.json `ipmi.user/password` only | `redfish_telemetry.py:114-116`; `routers/websockets.py:436`, `:507`; `routers/ipmi.py:160`; `server/app/core/bmc_capture.py:159-164`; `firmware/methods.py:311-312`, `:378` |
| `_password_candidates(ip)` / `_resolve_bmc_password(ip)` | ipmitool wrapper, IPMI monitor, SOL, Redfish UUID/MAC probes | ordered, de-duplicated: cached per-IP working password → server.json password → a hard-coded fallback list; only an **auth failure** (regex on ipmitool output) advances to the next candidate, so a mutating command is never re-sent | `ipmi.py:30-33`, `:47-51`, `:64-81`, `:133-147`, `:182-206`; `firmware/uuid_capture.py:69-72` |

Per-BMC override storage: the first password that authenticates is cached in
memory and persisted to `Host.bmc_password` (NULL when it equals the fleet
default); the cache is seeded from the DB at monitor start (`ipmi.py:84-121`).
Dell provisioning stores a temporary password there during rotation so a
half-done rotation never leaves an unknown password (`bmc_dell_provision.py:26-29`,
`:180-184`).

Secret hygiene: ipmitool gets the password via `-P` on argv (visible in `ps`)
(`ipmi.py:194-195`, `redfish_telemetry.py:139-141`); the Dell provisioner pipes
scripts containing passwords over stdin to avoid exactly that
(`bmc_dell_provision.py:82-92`). bmcview: OS keyring, never argv, never logs;
per-BMC credentials with an optional fleet default.

---

## 6. Cross-cutting quirks

| # | Rule | Ref |
|---|---|---|
| 1 | **Logout discipline / session pile-up.** Every web login mints a BMC session; tables are small and logins crawl then fail when full. Log out what you mint (vmedia: SP-X `DELETE /api/session`, ATEN `/cgi/logout.cgi` on unmount), or deliberately hold **one** session per BMC (SP-X KVM: cached `requests.Session` per IP, TTL 600 s, serialized per IP, no DELETE per close). Dell: log out only after the console shows a picture. | `CLAUDE.md:990-995`, `:791-807`; `spx_capture.py:158-201`; `spx_transport.py:182-189`; `aten_transport.py:136-142`; `dell_rfb_capture.py:332-340` |
| 2 | **Single-slot consoles.** One master (read-write) per BMC; others read-only or must ask. Handle the sharing negotiation and surface access state; never type silently into a read-only session. | `CLAUDE.md:849-865`, `:810-814`; `dell_rfb_capture.py:600-634` |
| 3 | **Leave the vendor way.** SP-X: `STOP_SESSION_IMMEDIATE (0x08)`, ~500 ms, ws close (abrupt exit → zombie master 30–40 s; the old `0x36` leave was a carlo bug). Dell: `f7 00 f9`, 0.3 s, close (else ~6 min). Vmedia: transport disconnect on exit (an unclean close wedges the CD slot until a BMC reset). | `CLAUDE.md:788-790`, `:828-837`, `:1128-1132`, `:990-991` |
| 4 | **Never cancel a thread/task that holds or is acquiring a scarce BMC resource**; keep its handle and close the orphan when it finishes. | `routers/websockets.py:628-645`; `CLAUDE.md:961-967` |
| 5 | **Close everything on process shutdown** (parked sessions leaked the slot across restarts). | `routers/websockets.py:360-377`; `lifespan.py:80-89`; `CLAUDE.md:821-823` |
| 6 | **Reconnect: try once immediately, then back off**; hammering AMI `/kvm` every 2 s during teardown jams the redirection service. | `CLAUDE.md:823-825` |
| 7 | **Unwatched sessions yield** (parked, screenshot) to any other client asking for the console, instead of holding master. | `routers/websockets.py:348-353`; `dell_rfb_capture.py:630-634`; `CLAUDE.md:862-863` |
| 8 | **Differential video must be lossless** to the decoder; on overflow flush + request a full frame; request one on every renderer (re)start. | `backend.py:58-70`, `:86-89`; `routers/websockets.py:517-553`; `CLAUDE.md:866-879` |
| 9 | **KVM and vmedia share the AMI redirection service**; interleaving can degrade it. A busy CD slot can take up to 3 min to free. | `CLAUDE.md:825-827`, `:1034-1035` |
| 10 | **Detect the flavor once, cache it**, re-probe only when unknown/stale; probe order matters (Dell before the AMI `h5viewercfg` catch-all); never follow redirects on probes. | `CLAUDE.md:880-916`; `bmc_flavors.py:611-665` |
| 11 | **Diagnose "busy" before resetting**: is another console open? SP-X: no CONNECTION_ALLOWED = slot held; no VALIDATE reply = wedged (or ~30 s while another master decides); socket closed after CONNECTION_ALLOWED = previous session still tearing down. | `CLAUDE.md:810-821` |
| 12 | **Cold `mc reset` is the escape hatch** for a wedged KVM/CD slot (host OS untouched, ~1–2 min); afterwards invalidate cached web sessions. | `routers/ipmi.py:183-198`; `CLAUDE.md:956-958`, `:1051-1053` |
| 13 | **Login-failure budgets**: Dell IP blocking (3 failures / 60 s → 60 s block on all interfaces); a multi-password probe loop will lock the client out. | `bmc_dell_provision.py:52-58`; `CLAUDE.md:1086-1090` |
| 14 | **All BMC TLS is self-signed and unverified** in carlo. bmcview (rustls) needs an explicit "accept invalid certs" path; trust-on-first-use pinning is a suggestion, not carlo behaviour. | §4 |
| 15 | **AMI counters lie**: `cd_active_sessions` ≈ 128/129 is a constant (`128 + active` on KVM `active_session`); don't use it as a health signal. | `CLAUDE.md:1031-1035`, `:1048-1051`, `:833` |
| 16 | **Gadget gating on media events**: ATEN needs NewMedia on the first GET EVENT STATUS; AMI needs UNIT ATTENTION on the first TUR; AMI also needs `vmedia_attach = 0` (Attach) to be bootable at POST. | `scsi.py:50-58`; `CLAUDE.md:988-989`, `:997-1003` |
