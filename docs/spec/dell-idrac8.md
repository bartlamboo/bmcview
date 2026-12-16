# Dell iDRAC8 — protocol spec (flavor `dell-idrac8`)

Scope: what `bmcview` needs to re-implement the Dell iDRAC8 **remote console**
natively, derived from Carlo at commit `7182cd9`. Reference hardware (carlo's,
not bmcview's): PowerEdge R730xd, iDRAC8 fw 2.86.06 (`HISTORY.md:1486-1509`).
All paths are relative to the carlo repository root. "carlo" = the Python reference
implementation.

**bmcview has no iDRAC8 to test against.** Nothing in this document was
checked by bmcview on hardware, and no byte captured from a real iDRAC8 has
been through bmcview's code. See "Video / What is and is not proven".

Evidence markers used below:

- **live (carlo)** — carlo exercised this against the R730xd and it worked.
- **code only** — read from carlo's code or from the vendor decoder; carlo has
  no record of the case occurring on hardware.
- **reference-run** — behaviour of the vendor decoder, observed by running it
  (under carlo's shim and glue) and compared byte for byte with bmcview.
- **inferred** — a conclusion of ours, not stated by any source.

Reference convention: a bare `:N` refers to the file most recently named in the
same sentence / table row. `dell_decoder.py`, `dell_capture.py` live in
`server/app/core/bmc_kvm/`; `worker.js`, `dvcdecoder.js`, `decompressdvc.js`
in `server/app/static/spa/dell/`. The two vendor files are minified onto a
single line (line 5), so they are cited by function name, not line.

Primary sources:

| File | Role |
|---|---|
| `server/app/static/spa/dell/dvcdecoder.js`, `decompressdvc.js` | the Avocent decoder as served by iDRAC8 2.86.06 at `/js/ViewerJS/viewer/` (`server/app/static/spa/dell/README.md:1-6`) — the video reference |
| `server/app/core/bmc_kvm/dell_decoder.py` | carlo's server-side wrapper: DOM shim (`:8-20`) and glue (`:21-39`) around the vendor decoder in embedded V8 |
| `server/app/static/spa/dell/worker.js` | carlo's browser-side wrapper; the same rules as the glue plus length checks |
| `server/app/core/bmc_kvm/dell_capture.py` | the iDRAC8 console client (login, APCP/AVSP, relay of video packets, acks) |
| `tests/unit/test_bmc_kvm_dell.py` | unit tests, including the only DVC test vector carlo has (`:164-176`) |
| `HISTORY.md:1486-1509` | session log of the iDRAC8 work |

---

## Identification

## Authentication

## Console transport

## Video

Implemented in `drivers/dell-idrac8/src/video.rs` (bmcview). The codec is
Avocent "DVC" (Dambrackas Video Compression) carried in AVSP video packets.

### What is and is not proven

- **Proven (reference-run):** for every packet sequence in the test corpus,
  bmcview's decoder produces exactly the picture the vendor decoder produces,
  after every packet. Numbers under "Verification".
- **Not proven:** that real iDRAC8 firmware sends what the test streams
  contain. The test streams were produced by an encoder written for the tests
  (from the decoder's command set) and by mutating / randomising them. carlo
  kept no capture of real video bytes; its one vector (test
  `test_bmc_kvm_dell.py:164-176`) is hand-made too.
- carlo's live result on the R730xd (**live (carlo)**, `HISTORY.md:1486-1509`:
  picture at 1680x1050) shows that the *vendor decoder under carlo's glue*
  handles the real stream. bmcview equals that decoder on everything tested,
  so it should handle the real stream too — **inferred**, and only as far as
  the real stream stays inside what the corpus covers.

Assumptions about real streams that nobody checked for bmcview:

1. Which packet kinds and depths a real iDRAC8 sends. carlo's log does not
   record them. All five kinds and all depths are implemented and compared.
2. Height before width in the header: from the vendor decoder and carlo's
   vector only (`test_bmc_kvm_dell.py:168`, header packed `kind, len, user,
   h, w`).
3. That frames arrive complete and in order (the transport's job; see
   "Acknowledgement window").
4. Pixels that were never drawn stay `0,0,0,0` (alpha 0). A real refresh frame
   presumably draws every pixel; whether it always does is unknown.

### Packet layout

One AVSP packet, big-endian (`dell_capture.py:29-30`, `:73-90`,
**live (carlo)**):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic: `VIDS` or `VID ` for video, `BEEF` for control (`dell_capture.py:268-277`) |
| 4 | 2 | kind |
| 6 | 2 | length of the whole packet (the decoder does not use it) |
| 8 | 4 | user field (unused by the decoder) |
| 12 | 2 | picture **height** |
| 14 | 2 | picture **width** |
| 16 | 1 | flags |
| 17 | 3 | reserved |
| 20 | … | payload (command bytes) |

Offsets 12-19 exist in video packets only. Flags (vendor `AvspVideo` accessors
in `dvcdecoder.js`, **code only**): `0x01` start of frame, `0x02` end of frame,
`0x04` refresh (full) frame, `0x10` start of block, and `0x08` alpha, `0x20`
end of block, `0x40` palette, `0x80` packed — the last four are never read by
the decode path (**reference-run**: V8 coverage shows their accessors unused).

Control packet on the video path, kind `0x8204`: byte 8 = colour depth, byte 9
= colour mode (0 = greyscale). carlo forwards it to the decoder
(`dell_capture.py:271-277`; glue `dell_decoder.py:27-30`; `worker.js:34-40`,
which acts only when the packet has ≥ 10 bytes). **live (carlo)** that the
packet is relayed; which values a BMC sends is not recorded.

### Which packets are decoded

bmcview accepts the domain of carlo's browser adapter (`worker.js`):

| Case | carlo | bmcview `feed` |
|---|---|---|
| shorter than 8 bytes | ignored (`worker.js:32`) | `Err(TooShort)` |
| magic starts with `B`, kind `0x8204`, ≥ 10 bytes | sets depth + colour mode | same, `Ok(None)` |
| magic starts with `B`, anything else | ignored | `Ok(None)` |
| kind not `0x81/0x82/0x83/0x8a/0x8f` | error posted (`worker.js:41-45`) | `Err(UnsupportedKind)` |
| video kind, shorter than 20 bytes | error posted (`:41-45`) | `Err(TooShort)` |

The kind selects depth and command set (glue `dell_decoder.py:31-33`,
`worker.js:46-49`; **code only** — carlo does not record which occur live):

| Kind | Effect |
|---|---|
| `0x81` | depth stays as announced (initially 15) |
| `0x82`, `0x83` | depth := 7 |
| `0x8a`, `0x8f` | if depth < 18: depth := 23 |
| `0x8f` | the delta command set; all others the classic one |

The kind's depth assignment happens before the "waiting for a refresh frame"
drop below, so it takes effect even for a dropped packet (**reference-run**).

### Frame assembly

Vendor `receiveVideoDataBlockDVC` / `checkVideoFormat` (`dvcdecoder.js`), all
**reference-run**:

1. Until a packet with both start-of-frame and refresh flags arrives, video
   packets are dropped.
2. Depth below 7 becomes 7; greyscale mode forces 7.
3. Depth picks a format family: 7; 9/12/15; 18/21/23; or one of 8/16/24/32.
   Any other depth: the packet is dropped (bmcview: `Err(UnsupportedDepth)`,
   picture untouched).
4. A size different from the current one re-creates the picture: all pixels
   `0,0,0,0`, write cursor 0. Sizes of 0 or above 4096 are refused by carlo's
   wrappers (`dell_decoder.py:14-15`, `worker.js:16`): the shim throws, leaving
   the vendor decoder half-updated. bmcview returns `Err(InvalidResolution)`,
   drops the picture and waits for the next refresh frame (deliberate
   difference; the corpus streams end at that point).
5. A new size or a new format family discards a half-assembled frame.
6. Start-of-frame or start-of-block empties the assembly buffer and rewinds
   the write cursor to pixel 0.
7. The payload is appended, unless buffer + payload would exceed
   `pixels × (depth+1)/8` bytes (9/12 counted as 15, 18/21 as 23); then this
   packet's payload is dropped and the frame goes on with what it has.
8. End-of-frame decodes the buffer. A frame may span any number of packets.

The write cursor is **not** reset at end-of-frame, only by rule 4 and 6; a
frame without a start flag continues where the previous one stopped.

### Classic command set (kinds `0x81`, `0x82`, `0x83`, `0x8a`)

Vendor `uncompress_dvc4_data` (`decompressdvc.js`), **reference-run**. One
command per byte, top three bits select it:

| Bits 7-5 | Command |
|---|---|
| `000` | leave N pixels unchanged |
| `001` | repeat the pixel to the left N times |
| `010` | copy N pixels from the line above |
| `011` | two-colour series |
| `1xx` | literal pixel |

- **Run length:** the low 5 bits; directly following bytes with the *same*
  command add further 5-bit groups, least significant first. With one-byte
  pixels (depth 7) every run gets +2 — **except** a run that is the last thing
  in the frame data, which gets none.
- **Series:** the two colours are the pixel before the cursor ("current") and
  the nearest earlier pixel that differs from it ("other"). Bits 3-0 give four
  pixels (1 = other); bit 4 set means another byte follows with seven more
  pixels in bits 6-0 and its own continuation flag in bit 7.
- **Literal:** depth 7: the low 7 bits index the palette (greyscale mode:
  grey level = index × 2). 15-bit family: 2 bytes, 15 bits. 23-bit family: 3
  bytes, 23 bits. Depths 8/16/24/32 have no literal layout: a literal is
  counted as one pixel but neither read further nor stored.

### Delta command set (kind `0x8f`)

Vendor `uncompress_dvc23X_data`, **reference-run**. Top four bits:

| Bits 7-4 | Command |
|---|---|
| `0000`, `0010`, `0100` | unchanged / repeat left / copy above; run length in 4-bit groups, no bias |
| `0001`, `0011`, `0101` | 2 bytes: pixel = (same position / left / above) + three signed 4-bit steps (R, G, B) |
| `0110`, `0111` | 1 byte: pixel = (left / above) + the same signed 4-bit step on all three channels |
| `1xxx` | 3-byte literal, 23 bits |

Steps apply to 8/8/8-bit channels, where the 7-bit blue is first widened by
repeating its top bit, and wrap modulo 256.

### Pixel values and colour

**reference-run** (`decompressdvc.js`, `updatePixelImageData`):

| Depth | Stored value | R, G, B |
|---|---|---|
| 7 | palette entry | as in the palette |
| 9, 12, 15 | 15 bits, 5-5-5 | each × 8 (low 3 bits 0) |
| 18, 21, 23 | 23 bits, 8-8-7 | R, G as is; B × 2 |
| 8, 16, 24, 32 | — | low three bytes of the value |

Alpha is 255 for every drawn pixel. The 7-bit palette (vendor `dvc7ColorMap`):
indices 0-63 are 2 bits each of R, G, B over the levels 0, 70, 127, 191;
64-124 are the combinations with one, two or three channels at 255; 125-127
are the greys `0x5f`, `0x9f`, `0xdf`. The colour conversion uses the depth in
force when the pixel is written, which a `0x8204` packet can change between
frames without touching stored pixels.

### Malformed data

The vendor decoder is JavaScript on typed arrays, so it stays defined where C
would not; bmcview reproduces it (**reference-run**, all in the corpus):
reads past the end of the frame data give 0; writes outside the picture are
dropped while the cursor still moves; a source pixel outside the picture reads
as 0; run lengths wrap at 32 bits and may become negative (a negative
"unchanged" run moves the cursor backwards, the others do nothing); a frame
that would draw more pixels than the picture has stops at the offending
command.

One deliberate difference besides rule 4: the series command's backward search
is unbounded in the vendor decoder, so a frame of series commands over a
single-colour picture costs pixels × frame-bytes steps (measured in bmcview
before the limit: 31 s for one 1024x1024 frame of 262,144 bytes). bmcview
allows 64 × pixels of search per frame, then returns `Err(TooExpensive)` and
drops the picture. No stream in the corpus comes near the limit. This path is
not comparable with the reference and is tested on its own.

After `InvalidResolution` or `TooExpensive` the transport should ask the BMC
for a full frame (carlo's refresh request: `dell_capture.py:244-248`).

### Acknowledgement window (transport, not decoder)

The BMC stops sending video unless packets are acknowledged. The vendor
decoder counts every video packet (`updateVideoPacketCount`, `dvcdecoder.js`)
and reports the count once it reaches 10 or 15 s have passed; carlo then sends
AVSP kind 0 with payload `[count] + 7 zero bytes` on the video socket
(`dell_capture.py:226-229`), counts outstanding packets per `VIDS`/`VID `
(`:268-270`), and sizes its queue to the 32-packet window (`:93-97`). The
screenshot path acknowledges each packet singly (`:329-330`).
**live (carlo)**. bmcview's `Decoder` does not count; the driver's transport
must acknowledge every video packet it reads, whether or not `feed` accepts it.

### Verification

Reproduce with `tests/fixtures/dell-idrac8/record.mjs` (bmcview; needs node and
a carlo checkout — it loads the vendor files and carlo's shim/glue text at run
time, nothing of them is stored in bmcview) and
`cargo test -p bmcview-driver-dell-idrac8`.

- Fixture `tests/fixtures/dell-idrac8/corpus.bin` (4.9 MB): 1902 streams,
  17,894 packets; for each packet the reference's verdict and, when the
  picture changed, the whole expected RGBA picture. Streams: encoder output in
  16 modes (every kind × depth combination, greyscale, both command sets),
  sizes from 1x1 to 640x480 with resolution and depth changes, frames split
  over several packets, hand-made corner cases, 1500 mutated streams, random
  streams. Test `corpus_matches_reference_after_every_packet`: zero differing
  bytes.
- Not stored (too large), run once: 64,017 streams / 595,080 packets /
  1,874,001,368 bytes of pictures, including 1680x1050 in all 16 modes and
  4096x4096: zero differing bytes.
- Coverage: the decoder counts 73 internal paths; the fixture reaches 72. The
  73rd is the work limit above (not reference behaviour). A path reached at
  run time without being in the fixture logs a warning once
  (`corpus_coverage_matches_unverified_list` keeps the list honest).
- Vendor side (V8 coverage of the fixture run): nothing inside the two command
  decoders is unexecuted. Unexecuted: unused accessors/setters, the palette
  out-of-range branch (unreachable, index is 7 bits), the offscreen-canvas and
  recording-player paths, and `checkVideoFormat` branches for arguments carlo
  passes as constants.
- The comparison can fail: flipping one byte of an expected picture, or of a
  packet, is detected (`negative_control_one_byte_difference_is_detected`);
  14 deliberate one-line bugs put into the decoder were all caught.
- Truncated and random input: no panic (`truncated_packets_do_not_panic`,
  `random_data_does_not_panic`); the crate has no `unsafe`.

## Input

## Virtual media

## Quirks
