#!/usr/bin/env python3
"""Extracts the four levels of the 48 character keys from xkeyboard-config.

Usage: extract.py <xkb symbols dir> <keysymdef.h> <out dir>

Written for the layout test of bmcview-kit: the output files are an
independent statement of what each key types, taken from xkeyboard-config
(MIT/X11 licence), against which the hand-written tables in
`src/layouts.rs` are compared. Re-run it to refresh the fixtures.
"""
import re, sys, os

SYMDIR, KEYSYMDEF, OUT = sys.argv[1:4]
LAYOUTS = [("us", "us", "basic"), ("uk", "gb", "basic"), ("de", "de", "basic"),
           ("fr", "fr", "basic"), ("es", "es", "basic"), ("it", "it", "basic"),
           ("be", "be", "basic"), ("ch-de", "ch", "basic"), ("ch-fr", "ch", "fr"),
           ("dk", "dk", "basic"), ("no", "no", "basic"), ("se", "se", "basic"),
           ("fi", "fi", None)]
KEYS = (["TLDE"] + ["AE%02d" % i for i in range(1, 13)] + ["AD%02d" % i for i in range(1, 13)]
        + ["AC%02d" % i for i in range(1, 12)] + ["BKSL", "LSGT"] + ["AB%02d" % i for i in range(1, 11)])

names = {}
for line in open(KEYSYMDEF, encoding="latin-1"):
    m = re.match(r"#define XK_(\w+)\s+0x([0-9a-fA-F]+)\s*(?:/\*[ (]*U\+([0-9A-Fa-f]{4,6}))?", line)
    if not m or m.group(1) in names:
        continue
    if m.group(3):
        names[m.group(1)] = chr(int(m.group(3), 16))
    elif 0x20 <= int(m.group(2), 16) <= 0xFF:
        # Deprecated aliases carry no U+ comment; a Latin-1 keysym is its
        # own code point.
        names[m.group(1)] = chr(int(m.group(2), 16))

def sym(name):
    if name in ("NoSymbol", "VoidSymbol"):
        return None
    if name.startswith("dead_"):
        return "dead:" + name[5:]
    if re.fullmatch(r"U[0-9A-Fa-f]{4,6}", name):
        return chr(int(name[1:], 16))
    if re.fullmatch(r"0x100[0-9A-Fa-f]{4}", name):
        return chr(int(name[5:], 16))
    if len(name) == 1:
        return name
    return names.get(name, "?" + name)

def strip(text):
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)

def blocks(file):
    text = strip(open(os.path.join(SYMDIR, file), encoding="utf-8").read())
    out, default = {}, None
    for m in re.finditer(r'((?:\w+\s+)*)xkb_symbols\s+"([^"]+)"\s*\{', text):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out[m.group(2)] = text[m.end():i - 1]
        if "default" in m.group(1) or default is None:
            default = m.group(2) if ("default" in m.group(1) or default is None) else default
    first = next(iter(out))
    for m in re.finditer(r'((?:\w+\s+)*)xkb_symbols\s+"([^"]+)"', text):
        if "default" in m.group(1):
            first = m.group(2)
            break
    return out, first

def resolve(file, variant, table, seen):
    all_blocks, default = blocks(file)
    variant = variant or default
    if (file, variant) in seen:
        return
    seen.add((file, variant))
    body = all_blocks[variant]
    for m in re.finditer(r'include\s+"([^"]+)"|key\s+<(\w+)>\s*\{(.*?)\}\s*;', body, flags=re.S):
        if m.group(1):
            for part in m.group(1).split("+"):
                part = part.split(":")[0]
                f, _, v = part.partition("(")
                resolve(f, v.rstrip(")") or None, table, seen)
        else:
            lists = re.findall(r"\[([^\[\]]*)\]", re.sub(r"\w+\[\w+\]\s*=\s*(?=\")", "", m.group(3)))
            lists = [l for l in lists if not re.fullmatch(r"\s*\w*[Gg]roup\w*\s*", l)]
            if not lists:
                continue
            syms = [s.strip() for s in lists[0].split(",")]
            old = table.setdefault(m.group(2), [None] * 4)
            for level, s in enumerate(syms[:4]):
                value = sym(s)
                if value is not None:
                    old[level] = value

for ident, file, variant in LAYOUTS:
    table = {}
    # The rules build every layout as "pc+<layout>": symbols/pc holds the
    # keys a layout file does not mention (the ISO key next to left Shift).
    resolve("pc", "pc105", table, set())
    resolve(file, variant, table, set())
    with open(os.path.join(OUT, ident + ".txt"), "w", encoding="utf-8") as out:
        out.write("# %s: xkeyboard-config symbols/%s(%s), on pc(pc105), levels 1-4 (plain, Shift, AltGr, Shift+AltGr)\n"
                  % (ident, file, variant or "default"))
        for key in KEYS:
            cells = table.get(key, [None] * 4)
            out.write(key + "\t" + "\t".join("-" if c is None else ("U+%04X" % ord(c) if len(c) == 1 else c) for c in cells) + "\n")
