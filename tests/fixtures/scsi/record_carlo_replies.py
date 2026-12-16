#!/usr/bin/env python3
"""Record carlo's ScsiCd replies as the reference for bmcview-kit's SCSI target.

Runs lists of CDBs through carlo's `ScsiCd` (read-only import of carlo's
module) against generated images and writes `carlo_replies.json` next to this
script. The Rust test `scsi_carlo_equivalence` rebuilds the same images from
the description in the JSON and requires identical replies.

    CARLO=/path/to/carlo /path/to/carlo/.venv-dev/bin/python3 \
        record_carlo_replies.py <scratch-dir>

Image content: byte i of sector n = (n*251 + i*7 + (i>>8)*13 + 0x5A) & 0xFF for
"patterned" sectors, zero elsewhere (sparse). No network, no BMC.
"""
import hashlib
import json
import os
import random
import struct
import sys
from pathlib import Path

if not os.environ.get("CARLO"):
    sys.exit("set CARLO to the path of a carlo checkout")
sys.path.insert(0, os.path.join(os.environ["CARLO"], "server"))
from app.core.bmc_vmedia.iso import IsoImage  # noqa: E402
from app.core.bmc_vmedia.scsi import ScsiCd  # noqa: E402

SECTOR = 2048
INLINE_MAX = 512           # longer replies are stored as length + sha256

IMAGES = {
    # name: (size in bytes, "all" or list of patterned sectors)
    "exact100": (100 * SECTOR, "all"),
    "partial": (100 * SECTOR + 700, "all"),       # 101 sectors, last one short
    "tiny3": (3 * SECTOR, "all"),
    "empty": (0, "all"),
    # 2,200,000 sectors = 4.2 GiB sparse: offsets beyond 4 GiB, MSF minute wrap
    "big": (2_200_000 * SECTOR, [0, 16, 1_048_575, 1_048_576, 2_097_151,
                                 2_097_152, 2_097_153, 2_199_998, 2_199_999]),
}


def sector_bytes(n: int) -> bytes:
    return bytes((n * 251 + i * 7 + (i >> 8) * 13 + 0x5A) & 0xFF
                 for i in range(SECTOR))


def build_image(path: Path, size: int, pattern) -> None:
    with open(path, "wb") as fh:
        fh.truncate(size)
        sectors = range((size + SECTOR - 1) // SECTOR) if pattern == "all" else pattern
        for n in sectors:
            fh.seek(n * SECTOR)
            fh.write(sector_bytes(n)[: max(0, min(SECTOR, size - n * SECTOR))])
        fh.truncate(size)


def read10(lba, count, tail=0):
    return bytes([0x28, 0]) + struct.pack(">I", lba) + bytes([0]) + \
        struct.pack(">H", count) + bytes([tail, 0, 0])


def read12(lba, raw_count: bytes):
    return bytes([0xA8, 0]) + struct.pack(">I", lba) + raw_count + bytes([0, 0])


def le(n):
    return struct.pack("<I", n)


def with_alloc10(op, alloc, b1=0, b2=0):
    return bytes([op, b1, b2, 0, 0, 0, 0]) + struct.pack(">H", alloc) + bytes([0, 0, 0])


TUR = bytes(6)
SENSE = bytes([0x03, 0, 0, 0, 18, 0])


def s_sweep():
    return [bytes([op]) + bytes(11) for op in range(256)]


def s_sweep_alloc():
    return [bytes([op, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0]) for op in range(256)]


def s_state():
    ev = lambda a: with_alloc10(0x4A, a, 1, 0)  # noqa: E731
    return [
        SENSE, TUR, SENSE, SENSE, TUR, TUR, SENSE,
        bytes([0xFF]) + bytes(5), SENSE, SENSE,
        bytes([0x08]) + bytes(5), bytes([0x03, 0, 0, 0, 4, 0]), SENSE,
        bytes([0xBE]) + bytes(11), TUR, SENSE,
        b"", SENSE, b"", bytes([0x25]) + bytes(9), SENSE,
        bytes([0xAD]) + bytes(11), bytes([0x03, 0, 0, 0, 0, 0]), SENSE,
        bytes([0x03, 0, 0, 0, 255, 0]), bytes([0x03, 0, 0, 0, 1, 0]),
        ev(8), ev(8), ev(8), ev(0), ev(4),
        # failure then read: sense cleared by a successful read
        bytes([0x2B]) + bytes(9), read10(0, 1), SENSE,
    ]


def s_event_first_truncated():
    ev = lambda a: with_alloc10(0x4A, a, 1, 0x10)  # noqa: E731
    return [ev(4), ev(8), TUR, TUR, TUR, SENSE]


def s_reads(n):
    out = []
    lbas = sorted({0, 1, 2, 16, max(0, n - 65), max(0, n - 64), max(0, n - 63),
                   max(0, n - 2), max(0, n - 1), n, n + 1, n + 64, 0x7FFFFFFF,
                   0xFFFFFFFE, 0xFFFFFFFF})
    counts = [0, 1, 2, 3, 63, 64, 65, 128, 0xFFFF]
    for lba in lbas:
        for c in counts:
            out.append(read10(lba, c))
    for lba in lbas:
        for c in [0, 1, 8, 64, 65, 256, 1 << 20, 1 << 24, 8 << 24, 0xFFFFFFFF]:
            out.append(read12(lba, le(c)))
    # flag / group / control bytes must not matter
    out.append(bytes([0x28, 0xFF]) + struct.pack(">I", 5) + bytes([0xFF]) +
               struct.pack(">H", 2) + bytes([0xFF]))
    out.append(bytes([0xA8, 0xFF]) + struct.pack(">I", 5) + le(2) + bytes([0xFF, 0xFF]))
    # 10-byte READ(12) (no group/control bytes) and 16-byte CDBs
    out.append(bytes([0xA8, 0]) + struct.pack(">I", 7) + le(3))
    out.append(read10(9, 1) + bytes(4))
    return out


def s_alloc():
    out = []
    for a in [0, 1, 2, 3, 4, 5, 17, 18, 19, 35, 36, 37, 255]:
        out.append(bytes([0x03, 0, 0, 0, a, 0]))
        out.append(bytes([0x1A, 0, 0x3F, 0, a, 0]))
        out.append(bytes([0x1A, 0x08, 0x2A, 0, a, 0]))
    for a in [0, 1, 4, 5, 35, 36, 37, 255, 256, 0x0100, 0x2400, 0xFFFF]:
        out.append(bytes([0x12, 0, 0]) + struct.pack(">H", a) + bytes([0]))
        for page in (0x00, 0x80, 0x83, 0xFF):
            out.append(bytes([0x12, 1, page]) + struct.pack(">H", a) + bytes([0]))
    for a in [0, 1, 2, 3, 4, 7, 8, 9, 11, 12, 13, 19, 20, 21, 33, 34, 35, 36,
              37, 255, 256, 0xFFFF]:
        for op in (0x23, 0x46, 0x4A, 0x51, 0x52, 0x5A):
            out.append(with_alloc10(op, a))
        out.append(with_alloc10(0x43, a))            # LBA
        out.append(with_alloc10(0x43, a, 0x02))      # MSF
    # ignored fields: TOC format / track, GET CONFIGURATION RT, MODE SENSE page
    out.append(bytes([0x43, 0x02, 0x01, 0, 0, 0, 0xAA, 0x03, 0x24, 0x40]))
    out.append(bytes([0x43, 0x00, 0x02, 0, 0, 0, 0x01, 0x00, 0x0C, 0x80]))
    out.append(bytes([0x43, 0xFD, 0, 0, 0, 0, 0, 0, 0xFF, 0]))
    out.append(bytes([0x46, 0x02, 0x00, 0x1E, 0, 0, 0, 0, 0x10, 0]))
    out.append(bytes([0x5A, 0x08, 0x2A, 0, 0, 0, 0, 0, 0x1C, 0]))
    out.append(bytes([0x52, 0x01, 0, 0, 0, 0x01, 0, 0, 0x24, 0]))
    for op in (0x15, 0x55, 0x1B, 0x1E, 0x35):
        out.append(bytes([op, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
    return out


LENGTH_SENSITIVE = [0x00, 0x03, 0x12, 0x15, 0x1A, 0x1B, 0x1E, 0x23, 0x25, 0x28,
                    0x35, 0x43, 0x46, 0x4A, 0x51, 0x52, 0x55, 0x5A, 0xA8, 0xFF]


def s_short():
    """Every implemented opcode at every CDB length 1..12. carlo raises on some
    (recorded as such); a good TUR between probes keeps the sense register in
    step, because bmcview answers CHECK CONDITION where carlo raises."""
    out = [TUR, TUR]
    for op in LENGTH_SENSITIVE:
        for n in range(1, 13):
            cdb = bytearray([op]) + bytes([0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0])
            out.append(bytes(cdb[:n]))
            out.append(TUR)
    return out


def s_fuzz(seed, steps, n):
    rnd = random.Random(seed)
    known = [op for op in LENGTH_SENSITIVE if op != 0xFF]
    out = []
    for _ in range(steps):
        op = rnd.choice(known) if rnd.random() < 0.8 else rnd.randrange(256)
        cdb = bytearray(rnd.randrange(256) for _ in range(rnd.choice((12, 12, 16))))
        cdb[0] = op
        r = rnd.random()
        if r < 0.5:        # plausible LBA near the medium, small counts/allocs
            struct.pack_into(">I", cdb, 2, rnd.randrange(0, n + 8))
            cdb[6] = rnd.choice((0, 0, 1, 70))
            cdb[7] = rnd.choice((0, 0, 0, 1))
            cdb[8] = rnd.randrange(256)
            cdb[9] = rnd.choice((0, 0, 0, 1))
        elif r < 0.7:
            cdb[1:] = bytes(len(cdb) - 1)
            cdb[4] = rnd.randrange(40)
            cdb[8] = rnd.randrange(40)
        out.append(bytes(cdb))
    return out


def s_big():
    n = 2_200_000
    out = [TUR, TUR, bytes([0x25]) + bytes(9), with_alloc10(0x43, 0),
           with_alloc10(0x43, 0, 0x02), with_alloc10(0x52, 0), with_alloc10(0x23, 0)]
    for lba in [0, 16, 1_048_575, 1_048_576, 2_097_151, 2_097_152, 2_097_153,
                n - 2, n - 1, n, n + 1]:
        out.append(read10(lba, 1))
        out.append(read10(lba, 2))
        out.append(read12(lba, le(3)))
    out.append(read10(n - 10, 64))
    out.append(read12(2_097_100, le(1 << 30)))
    return out


def sessions():
    yield "sweep", "exact100", s_sweep()
    yield "sweep_alloc", "exact100", s_sweep_alloc()
    yield "state", "exact100", s_state()
    yield "event_first_truncated", "exact100", s_event_first_truncated()
    yield "reads_exact100", "exact100", s_reads(100)
    yield "alloc_exact100", "exact100", s_alloc()
    yield "short", "exact100", s_short()
    yield "fuzz_exact100", "exact100", s_fuzz(20261124, 1500, 100)
    yield "reads_partial", "partial", s_reads(101)
    yield "alloc_partial", "partial", s_alloc()
    yield "fuzz_partial", "partial", s_fuzz(7, 400, 101)
    yield "reads_tiny3", "tiny3", s_reads(3)
    yield "alloc_tiny3", "tiny3", s_alloc()
    yield "sweep_empty", "empty", s_sweep()
    yield "reads_empty", "empty", s_reads(0)
    yield "alloc_empty", "empty", s_alloc()
    yield "big", "big", s_big()


def main() -> None:
    scratch = Path(sys.argv[1])
    scratch.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, (size, pattern) in IMAGES.items():
        paths[name] = scratch / f"{name}.iso"
        build_image(paths[name], size, pattern)

    out_sessions = []
    total = raised = 0
    for name, image, cdbs in sessions():
        iso = IsoImage(paths[image])
        cd = ScsiCd(iso)                      # one target per session (= mount)
        steps = []
        for cdb in cdbs:
            total += 1
            step = {"cdb": cdb.hex()}
            try:
                data, status = cd.handle_cdb(cdb)
            except Exception as exc:          # carlo has no reply here
                step["raises"] = type(exc).__name__
                raised += 1
                assert name == "short", (name, cdb.hex(), exc)
            else:
                step["status"] = status
                step["len"] = len(data)
                if len(data) <= INLINE_MAX:
                    step["data"] = data.hex()
                else:
                    step["sha256"] = hashlib.sha256(data).hexdigest()
            steps.append(step)
        iso.close()
        out_sessions.append({"name": name, "image": image, "steps": steps})

    doc = {
        "about": "carlo ScsiCd.handle_cdb replies; written by record_carlo_replies.py",
        "identity": {"vendor": "CARLO", "product": "Virtual CD-ROM", "revision": "1.0"},
        "pattern": "byte i of sector n = (n*251 + i*7 + (i>>8)*13 + 0x5A) & 0xFF; other sectors zero",
        "images": {k: {"size": v[0], "patterned_sectors": v[1]} for k, v in IMAGES.items()},
        "sessions": out_sessions,
    }
    dest = Path(__file__).with_name("carlo_replies.json")
    with open(dest, "w") as fh:
        fh.write('{\n')
        for key in ("about", "identity", "pattern", "images"):
            fh.write(f' {json.dumps(key)}: {json.dumps(doc[key])},\n')
        fh.write(' "sessions": [\n')
        for si, s in enumerate(out_sessions):
            fh.write(f'  {{"name": {json.dumps(s["name"])}, "image": {json.dumps(s["image"])}, "steps": [\n')
            fh.write(",\n".join("   " + json.dumps(st) for st in s["steps"]))
            fh.write("\n  ]}" + ("," if si + 1 < len(out_sessions) else "") + "\n")
        fh.write(" ]\n}\n")
    json.loads(dest.read_text())              # must parse
    print(f"{dest}: {len(out_sessions)} sessions, {total} steps, {raised} raised")


if __name__ == "__main__":
    main()
