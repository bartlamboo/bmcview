#!/usr/bin/env python3
"""Builds crates/bmcview-kit/src/textscreen/console8x16.bin.

The Linux console draws a few characters differently from the VGA BIOS font
(vga8x16.bin, public domain). This table is the BIOS font with those glyphs
replaced by what our own console captures show: for every cell of the
transcribed console frames whose picture is not the BIOS glyph, the observed
two-colour pattern is taken, provided every occurrence of that character
shows the same pattern. Characters that never occur in a capture keep the
BIOS glyph. Nothing here comes from a font file.

Needs Pillow. Run from the repository root.
"""
import sys
from PIL import Image

KIT = "crates/bmcview-kit/"
FRAMES = [
    ("tests/fixtures/console-frames/supermicro-aten.png",
     KIT + "tests/fixtures/textscreen/supermicro-aten-console.txt"),
    ("tests/fixtures/console-frames/dell-idrac10.png",
     KIT + "tests/fixtures/textscreen/dell-idrac10-console.txt"),
]
font = bytearray(open(KIT + "src/textscreen/vga8x16.bin", "rb").read())
chars = open(KIT + "src/textscreen/cp437.txt", encoding="utf-8").read()
seen = {}
for picture, transcript in FRAMES:
    im = Image.open(picture).convert("RGB")
    px = im.load()
    for row, line in enumerate(open(transcript, encoding="utf-8").read().split("\n")):
        for col, c in enumerate(line):
            if c == " " or c == "�" or c not in chars:
                continue
            cell = [[px[col * 8 + x, row * 16 + y] for x in range(8)] for y in range(16)]
            lum = [[sum(p) for p in r] for r in cell]
            lo, hi = min(map(min, lum)), max(map(max, lum))
            if hi - lo < 96:
                continue
            mid = (lo + hi) / 2
            bits = bytes(sum(0x80 >> x for x in range(8) if r[x] > mid) for r in lum)
            seen.setdefault(c, set()).add(bits)
changed = []
for c, patterns in sorted(seen.items()):
    if len(patterns) != 1:
        sys.exit(f"{c!r}: {len(patterns)} different pictures; not a clean capture")
    bits = next(iter(patterns))
    i = chars.index(c)
    if bytes(font[i * 16:(i + 1) * 16]) != bits:
        font[i * 16:(i + 1) * 16] = bits
        changed.append(c)
open(KIT + "src/textscreen/console8x16.bin", "wb").write(font)
print(f"{len(seen)} characters observed, {len(changed)} differ from the BIOS font: {''.join(changed)}")
