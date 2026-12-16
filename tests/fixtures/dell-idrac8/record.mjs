// Fixture recorder for the iDRAC8 DVC video decoder (drivers/dell-idrac8).
//
// It builds synthetic video-channel packet streams (a test-side DVC encoder,
// hand-made edge cases and mutated/random streams), runs each through the
// REFERENCE decoder (the vendor JavaScript that carlo ships, loaded at run time
// from a carlo checkout with carlo's own shim and glue from dell_decoder.py)
// and records, after every packet, the reference picture.
//
// Nothing of the vendor code is contained here; without a carlo checkout this
// script cannot run. `cargo test` does not need it: it replays corpus.bin.
//
//   node record.mjs corpus <out.bin>               the committed corpus
//   node record.mjs fuzz <out.bin> <seed> <count>  extra streams (not committed)
//   node record.mjs large <out.bin>                full-screen streams (not committed)
//   node record.mjs coverage <v8-coverage-dir>     reference code never executed
//                                                  (run a mode with NODE_V8_COVERAGE=<dir> first)
//
// Environment: CARLO=/path/to/carlo (required).
//
// IMPORTANT: no stream here comes from a real iDRAC8. Equality with the
// reference on these streams shows the Rust decoder IS the reference decoder
// on them; it does not show that they look like what a BMC sends.

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const CARLO = process.env.CARLO;
if (!CARLO) throw new Error("set CARLO to the path of a carlo checkout");
const JS_DIR = path.join(CARLO, "server/app/static/spa/dell");
const GLUE_PY = path.join(CARLO, "server/app/core/bmc_kvm/dell_decoder.py");

// ---------------------------------------------------------------- reference

function pyString(source, name) {
  const m = source.match(new RegExp(`^${name} = r?"""([\\s\\S]*?)"""`, "m"));
  if (!m) throw new Error(`cannot find ${name} in ${GLUE_PY}`);
  return m[1];
}

const glueSource = fs.readFileSync(GLUE_PY, "utf8");
const SHIM = new vm.Script(pyString(glueSource, "_SHIM"), { filename: "carlo:shim" });
const GLUE = new vm.Script(pyString(glueSource, "_GLUE"), { filename: "carlo:glue" });
const VENDOR = ["decompressdvc.js", "dvcdecoder.js"].map(
  (f) => new vm.Script(fs.readFileSync(path.join(JS_DIR, f), "utf8"), { filename: `vendor:${f}` }),
);
const FEED = new vm.Script("carlo_dell(__packet)", { filename: "carlo:feed" });

/** A fresh reference decoder, assembled exactly like carlo's DellDecoder. */
class Reference {
  constructor() {
    this.ctx = vm.createContext({});
    SHIM.runInContext(this.ctx);
    for (const s of VENDOR) s.runInContext(this.ctx);
    // carlo passes packets as base64 and gets the picture back as base64.
    // The transport encoding is irrelevant to decoding, so the packet goes in
    // as bytes and the picture is read from the decoder directly.
    this.ctx._atob_u8 = (bytes) => bytes;
    this.ctx._btoa_u8 = () => "";
    GLUE.runInContext(this.ctx);
  }

  /** Returns {updated, threw, hung}. */
  feed(packet) {
    this.ctx.__packet = new Uint8Array(packet);
    try {
      const r = FEED.runInContext(this.ctx, { timeout: 20000 });
      return { updated: !!r };
    } catch (e) {
      if (e && e.code === "ERR_SCRIPT_EXECUTION_TIMEOUT") return { hung: true };
      return { threw: String(e && e.message) };
    }
  }

  picture() {
    const s = vm.runInContext(
      "[x_resolution, y_resolution, VideoModel.getCanvasImgData()]",
      this.ctx,
    );
    const data = s[2] ? Buffer.from(s[2].data.buffer, s[2].data.byteOffset, s[2].data.length) : Buffer.alloc(0);
    return { width: s[0], height: s[1], data };
  }
}

// ------------------------------------------------------------------- random

function rngFrom(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const r = (n) => Math.floor(next() * n);
  r.float = next;
  r.pick = (list) => list[r(list.length)];
  r.chance = (p) => next() < p;
  r.range = (lo, hi) => lo + r(hi - lo + 1);
  return r;
}

// ------------------------------------------------------------------ packets

const SOF = 1, EOF = 2, REF = 4, SOB = 0x10;
const VIDEO_KINDS = [0x81, 0x82, 0x83, 0x8a, 0x8f];

function videoPacket(kind, width, height, flags, payload, magic = "VIDS") {
  const p = Buffer.alloc(20 + payload.length);
  p.write(magic, 0, "latin1");
  p.writeUInt16BE(kind, 4);
  p.writeUInt16BE((20 + payload.length) & 0xffff, 6);
  p.writeUInt32BE(0xdeadbeef, 8);
  p.writeUInt16BE(height, 12); // height first
  p.writeUInt16BE(width, 14);
  p[16] = flags;
  Buffer.from(payload).copy(p, 20);
  return p;
}

function controlPacket(kind, payload) {
  const p = Buffer.alloc(8 + payload.length);
  p.write("BEEF", 0, "latin1");
  p.writeUInt16BE(kind, 4);
  p.writeUInt16BE(8 + payload.length, 6);
  Buffer.from(payload).copy(p, 8);
  return p;
}

const depthPacket = (depth, colour = 1) => controlPacket(0x8204, [depth, colour, 0, 0, 0, 0, 0, 0]);

/** What carlo's browser adapter (worker.js) does with a packet before decoding. */
function classify(packet) {
  if (packet.length < 8) return "reject";
  const kind = (packet[4] << 8) | packet[5];
  if (packet[0] === 66) return kind === 0x8204 && packet.length < 10 ? "ignore" : "feed";
  if (!VIDEO_KINDS.includes(kind) || packet.length < 20) return "reject";
  return "feed";
}

// ----------------------------------------------------- test-side DVC encoder
//
// A frame is an array of "symbols", one per pixel: the 7-bit palette index, or
// the 15-bit / 23-bit pixel value. `state` is what the decoder holds (same
// symbols; -1 = not expressible, e.g. never drawn in this colour mode).

function runBytes(command, count, groupBits) {
  const mask = (1 << groupBits) - 1;
  const out = [command | (count & mask)];
  let rest = Math.floor(count / (1 << groupBits));
  while (rest > 0) {
    out.push(command | (rest & mask));
    rest = Math.floor(rest / (1 << groupBits));
  }
  return out;
}

/** Signed 4-bit steps that turn 23-bit `from` into `to`, or null. */
function deltaSteps(from, to) {
  const b7 = from & 0x7f;
  const have = [(from >>> 15) & 0xff, (from >>> 7) & 0xff, (b7 << 1) | (b7 >> 6)];
  const want = [(to >>> 15) & 0xff, (to >>> 7) & 0xff, to & 0x7f];
  const steps = [];
  for (let c = 0; c < 3; c++) {
    let found = -1;
    for (let n = 0; n < 16 && found < 0; n++) {
      const moved = (have[c] + (n & 8 ? n - 16 : n)) & 0xff;
      if ((c === 2 ? moved >> 1 : moved) === want[c]) found = n;
    }
    if (found < 0) return null;
    steps.push(found);
  }
  return steps;
}

function uniformStep(from, to) {
  const b7 = from & 0x7f;
  const have = [(from >>> 15) & 0xff, (from >>> 7) & 0xff, (b7 << 1) | (b7 >> 6)];
  for (let n = 0; n < 16; n++) {
    const d = n & 8 ? n - 16 : n;
    const r = (have[0] + d) & 0xff, g = (have[1] + d) & 0xff, b = ((have[2] + d) & 0xff) >> 1;
    if (((r << 15) | (g << 7) | b) === to) return n;
  }
  return -1;
}

/**
 * Encode `next` given decoder `state`. mode: 1/2/3 = classic commands with
 * that many bytes per literal pixel, "delta" = the delta command set.
 * style: "greedy" picks the longest command, "mixed" picks at random with
 * random lengths, "literal" uses literals wherever it may. fresh: the picture
 * was just created; a pixel left alone would stay undrawn (alpha 0), so "no
 * change" is not used.
 */
function encodeFrame(state, next, width, mode, rng, style, fresh) {
  const total = next.length;
  const delta = mode === "delta";
  const bias = mode === 1 ? 2 : 0;
  const zero = mode === 1 ? -1 : 0; // symbol of raw value 0
  const out = [];
  let lastRun = -1;
  let i = 0;
  while (i < total) {
    const left = i === 0 ? zero : next[i - 1];
    const options = [];
    const runLength = (same) => {
      let n = 0;
      while (i + n < total && same(i + n)) n++;
      return n;
    };
    const addRun = (command, n) => {
      if (command === lastRun) return;
      // A run in the middle of the data is stored minus the bias; the run that
      // ends the data is stored as is.
      const min = bias ? 2 : 1;
      if (n >= min || (n >= 1 && i + n === total)) options.push({ type: "run", command, max: n, min });
    };
    if (!fresh) addRun(0x00, runLength((k) => state[k] === next[k] && state[k] !== -1));
    addRun(0x20, runLength((k) => next[k] === left && left !== -1));
    if (i >= width) addRun(0x40, runLength((k) => next[k] === next[k - width]));
    if (!delta && i >= 1) {
      let other = -2;
      for (let k = i - 1; k >= 0; k--) if (next[k] !== left) { other = next[k]; break; }
      if (other !== -2) {
        let n = 0;
        const fits = (len) => {
          if (i + len > total) return false;
          for (let k = i + n; k < i + len; k++) if (next[k] !== left && next[k] !== other) return false;
          return true;
        };
        if (fits(4)) {
          n = 4;
          while (fits(n + 7)) n += 7;
          options.push({ type: "series", max: n, other });
        }
      }
    }
    if (delta) {
      const anchors = [[0x10, state[i]], [0x30, left], [0x50, i >= width ? next[i - width] : -1]];
      for (const [command, from] of anchors) {
        if (from < 0) continue;
        const steps = deltaSteps(from, next[i]);
        if (steps) options.push({ type: "delta", command, steps });
      }
      for (const [command, from] of [[0x60, left], [0x70, i >= width ? next[i - width] : -1]]) {
        if (from < 0) continue;
        const n = uniformStep(from, next[i]);
        if (n >= 0) options.push({ type: "uniform", command, n });
      }
    }
    let choice = null;
    if (style === "greedy") {
      for (const o of options) if (o.max && (!choice || o.max > choice.max)) choice = o;
      if (!choice && options.length) choice = options[0];
    } else if (style === "mixed") {
      if (options.length && rng.chance(0.85)) choice = rng.pick(options);
    }
    if (!choice) {
      // Literal pixel.
      const v = next[i];
      if (delta || mode === 3) out.push(0x80 | (v >>> 16), (v >>> 8) & 0xff, v & 0xff);
      else if (mode === 2) out.push(0x80 | (v >>> 8), v & 0xff);
      else out.push(0x80 | v);
      i += 1;
      lastRun = -1;
    } else if (choice.type === "run") {
      let n = choice.max;
      if (style === "mixed" && rng.chance(0.5)) {
        n = rng.range(Math.min(choice.min, choice.max), choice.max);
        if (n < choice.min && i + n !== total) n = choice.max;
      }
      const ends = i + n === total;
      if (!ends && n < choice.min) throw new Error("encoder: run too short");
      out.push(...runBytes(choice.command, ends ? n : n - bias, delta ? 4 : 5));
      i += n;
      lastRun = choice.command;
    } else if (choice.type === "series") {
      let n = choice.max;
      if (style === "mixed") n = 4 + 7 * rng(Math.floor((n - 4) / 7) + 1);
      const bit = (k) => (next[k] === choice.other ? 1 : 0);
      let b = 0x60 | (n > 4 ? 0x10 : 0);
      for (let k = 0; k < 4; k++) b |= bit(i + k) << (3 - k);
      out.push(b);
      for (let at = i + 4; at < i + n; at += 7) {
        b = at + 7 < i + n ? 0x80 : 0;
        for (let k = 0; k < 7; k++) b |= bit(at + k) << (6 - k);
        out.push(b);
      }
      i += n;
      lastRun = -1;
    } else if (choice.type === "delta") {
      out.push(choice.command | choice.steps[0], (choice.steps[1] << 4) | choice.steps[2]);
      i += 1;
      lastRun = -1;
    } else {
      out.push(choice.command | choice.n);
      i += 1;
      lastRun = -1;
    }
  }
  return Buffer.from(out);
}

// ------------------------------------------------------------ colour models

const LEVEL = [0, 70, 127, 191, 255];
/** Screen colour of a 7-bit palette value, written from the protocol description. */
function paletteRgb(i) {
  const lo = i & 3, hi = (i >> 2) & 3;
  const l = (r, g, b) => [LEVEL[r], LEVEL[g], LEVEL[b]];
  if (i < 64) return l((i >> 4) & 3, hi, lo);
  if (i < 80) return l(lo, hi, 4);
  if (i < 96) return l(hi, 4, lo);
  if (i < 112) return l(4, hi, lo);
  if (i < 116) return l(lo, 4, 4);
  if (i < 120) return l(4, lo, 4);
  if (i < 124) return l(4, 4, lo);
  if (i === 124) return l(4, 4, 4);
  return i === 125 ? [0x5f, 0x5f, 0x5f] : i === 126 ? [0x9f, 0x9f, 0x9f] : [0xdf, 0xdf, 0xdf];
}

const MODES = {
  // name: how to announce it, which kind carries it, literal size, colour of a symbol
  d15: { depth: 15, kind: 0x81, mode: 2, bits: 15 },
  d12: { depth: 12, kind: 0x81, mode: 2, bits: 15 },
  d9: { depth: 9, kind: 0x81, mode: 2, bits: 15 },
  d7: { depth: 7, kind: 0x81, mode: 1, bits: 7 },
  d7k82: { kind: 0x82, mode: 1, bits: 7 },
  d7k83: { kind: 0x83, mode: 1, bits: 7 },
  grey: { depth: 7, colour: 0, kind: 0x81, mode: 1, bits: 7, grey: true },
  greyk82: { depth: 15, colour: 0, kind: 0x82, mode: 1, bits: 7, grey: true },
  d23: { depth: 23, kind: 0x81, mode: 3, bits: 23 },
  d21: { depth: 21, kind: 0x81, mode: 3, bits: 23 },
  d18: { depth: 18, kind: 0x81, mode: 3, bits: 23 },
  d23k8a: { kind: 0x8a, mode: 3, bits: 23 },
  d21k8a: { depth: 21, kind: 0x8a, mode: 3, bits: 23 },
  x23: { kind: 0x8f, mode: "delta", bits: 23 },
  x18: { depth: 18, kind: 0x8f, mode: "delta", bits: 23 },
  x23k81: { depth: 23, kind: 0x8f, mode: "delta", bits: 23 },
};

function symbolRgb(m, v) {
  if (m.grey) return [v << 1, v << 1, v << 1];
  if (m.bits === 7) return paletteRgb(v);
  if (m.bits === 15) return [(v & 0x7c00) >> 7, (v & 0x3e0) >> 2, (v & 0x1f) << 3];
  return [(v >>> 15) & 0xff, (v >>> 7) & 0xff, (v & 0x7f) << 1];
}

// ------------------------------------------------------------------- images

function makeImage(kind, w, h, bits, rng, prev) {
  const n = w * h, max = 2 ** bits;
  const img = new Int32Array(n);
  const colour = () => rng(max);
  if (kind === "noise") {
    for (let i = 0; i < n; i++) img[i] = colour();
  } else if (kind === "solid") {
    img.fill(colour());
  } else if (kind === "bands") {
    let c = colour();
    for (let y = 0; y < h; y++) {
      if (rng.chance(0.4)) c = colour();
      img.fill(c, y * w, (y + 1) * w);
    }
  } else if (kind === "stripes") {
    const cols = Array.from({ length: w }, () => 0);
    let c = colour();
    for (let x = 0; x < w; x++) { if (rng.chance(0.3)) c = colour(); cols[x] = c; }
    for (let i = 0; i < n; i++) img[i] = cols[i % w];
  } else if (kind === "text") {
    const bg = colour(), fg = colour();
    for (let i = 0; i < n; i++) img[i] = rng.chance(0.3) ? fg : bg;
    for (let y = 0; y < h; y += 3) img.fill(bg, y * w, (y + 1) * w);
  } else if (kind === "gradient") {
    // Smooth in every channel: what the delta commands are for.
    const base = colour();
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      if (bits === 23) {
        const r = ((base >>> 15) + x * 3 + y) & 0xff, g = ((base >>> 7) + y * 5) & 0xff, b = (base + x + y) & 0x7f;
        img[y * w + x] = (r << 15) | (g << 7) | b;
      } else img[y * w + x] = (base + x + y * 2) % max;
    }
  } else if (kind === "patch") {
    img.set(prev);
    for (let k = rng.range(1, 3); k > 0; k--) {
      const x0 = rng(w), y0 = rng(h), x1 = rng.range(x0, w - 1), y1 = rng.range(y0, h - 1);
      const c = colour(), noisy = rng.chance(0.4);
      for (let y = y0; y <= y1; y++) for (let x = x0; x <= x1; x++) img[y * w + x] = noisy ? colour() : c;
    }
  } else if (kind === "scroll") {
    img.set(prev.subarray(w), 0);
    for (let i = n - w; i < n; i++) img[i] = rng.chance(0.5) ? prev[i] : colour();
  } else if (kind === "nudge") {
    // Small per-channel changes of the previous picture.
    for (let i = 0; i < n; i++) {
      let v = prev[i];
      if (rng.chance(0.5)) {
        if (bits === 23) {
          const r = ((v >>> 15) + rng.range(-8, 7)) & 0xff, g = (((v >>> 7) & 0xff) + rng.range(-8, 7)) & 0xff;
          const b = ((v & 0x7f) + rng.range(-3, 3)) & 0x7f;
          v = (r << 15) | (g << 7) | b;
        } else v = (v + rng.range(0, 2)) % max;
      }
      img[i] = v;
    }
  } else if (kind === "same") {
    img.set(prev);
  } else throw new Error(kind);
  return img;
}

const FIRST_IMAGES = ["noise", "solid", "bands", "stripes", "text", "gradient"];
const NEXT_IMAGES = ["patch", "scroll", "nudge", "same", "patch", "text", "bands", "noise", "gradient"];

// ------------------------------------------------------------------ streams

/** Split a frame's payload into packets with the frame flags. */
function packetise(m, w, h, payload, refresh, rng, opts = {}) {
  const cuts = [];
  if (!opts.single) {
    const parts = rng.chance(0.5) ? 1 : rng.range(2, 5);
    for (let k = 1; k < parts; k++) cuts.push(rng(payload.length + 1));
    cuts.sort((a, b) => a - b);
  }
  const bounds = [0, ...cuts, payload.length];
  const packets = [];
  for (let k = 0; k + 1 < bounds.length; k++) {
    let flags = 0;
    if (k === 0) flags |= (opts.blockStart ? SOB : SOF) | (refresh ? REF : 0);
    if (k + 2 === bounds.length) flags |= EOF;
    if (opts.noise) flags |= rng.pick([0, 0x08, 0x20, 0x40, 0x80, 0xe8]);
    const part = payload.subarray(bounds[k], bounds[k + 1]);
    // A middle packet of a 7-bit frame may be of either 7-bit kind.
    packets.push(videoPacket(m.kind, w, h, flags, part, opts.magic || "VIDS"));
  }
  return packets;
}

/**
 * A clean stream in one colour mode: refresh frame, then differential frames,
 * optionally with a size change. Returns packets plus, per frame end, the
 * picture the encoder intends (checked against the reference by the caller).
 */
function cleanStream(modeName, w, h, frames, rng, style, opts = {}) {
  const m = MODES[modeName];
  const items = [];
  if (m.depth !== undefined || m.colour !== undefined) {
    items.push({ packet: depthPacket(m.depth ?? 15, m.colour ?? 1) });
  }
  let state = null, cw = w, ch = h;
  for (let f = 0; f < frames; f++) {
    if (opts.resizeAt === f) { cw = opts.resizeTo[0]; ch = opts.resizeTo[1]; state = null; }
    const refresh = state === null;
    const kind = refresh ? rng.pick(opts.first || FIRST_IMAGES) : rng.pick(opts.next || NEXT_IMAGES);
    const next = makeImage(kind, cw, ch, m.bits, rng, state);
    const from = state || new Int32Array(cw * ch).fill(m.mode === 1 ? -1 : 0);
    const payload = encodeFrame(from, next, cw, m.mode, rng, style, refresh);
    const budget = cw * ch * (m.mode === "delta" ? 3 : m.mode);
    if (payload.length > budget) throw new Error("encoder: frame over budget");
    const packets = packetise(m, cw, ch, payload, refresh, rng, {
      single: opts.single, noise: opts.flagNoise, magic: opts.magic,
      blockStart: !refresh && opts.blockStart && rng.chance(0.5),
    });
    const want = Buffer.alloc(cw * ch * 4);
    for (let i = 0; i < next.length; i++) {
      const [r, g, b] = symbolRgb(m, next[i]);
      want[i * 4] = r; want[i * 4 + 1] = g; want[i * 4 + 2] = b; want[i * 4 + 3] = 255;
    }
    packets.forEach((packet, k) => items.push({
      packet,
      want: k === packets.length - 1 ? { width: cw, height: ch, data: want } : undefined,
    }));
    state = next;
  }
  return items;
}

const raw = (kind, w, h, flags, bytes, magic) => ({ packet: videoPacket(kind, w, h, flags, Buffer.from(bytes), magic) });
const lit15 = (v) => [0x80 | (v >> 8), v & 0xff];
const lit23 = (v) => [0x80 | (v >>> 16), (v >>> 8) & 0xff, v & 0xff];
const F = SOF | EOF | REF;

/** Hand-made streams, one decoder corner each. */
function edgeStreams() {
  const s = {};
  const fill15 = (n) => Array.from({ length: n }, (_, i) => lit15((i * 2731 + 77) & 0x7fff)).flat();
  const fill23 = (n) => Array.from({ length: n }, (_, i) => lit23((i * 104729 + 5) & 0x7fffff)).flat();
  const fill7 = (n) => Array.from({ length: n }, (_, i) => 0x80 | ((i * 37 + 3) & 0x7f));

  // carlo's own regression vector (tests/unit/test_bmc_kvm_dell.py).
  s["carlo-vector"] = [raw(0x81, 1, 1, 7, [0xfc, 0x00]), raw(0x81, 1, 1, 3, [0x01])];

  s["palette-all-values"] = [raw(0x82, 16, 8, F, Array.from({ length: 128 }, (_, i) => 0x80 | i))];
  s["grey-all-values"] = [{ packet: depthPacket(7, 0) }, raw(0x81, 16, 8, F, Array.from({ length: 128 }, (_, i) => 0x80 | i))];
  s["grey-forced-on-23bit-kind"] = [{ packet: depthPacket(23, 0) }, raw(0x8a, 4, 2, F, fill7(8)), raw(0x8f, 4, 2, SOF | EOF, [0x81, 0x02, 0x03, 0x08])];

  s["before-refresh-dropped"] = [
    raw(0x81, 4, 2, SOF | EOF, fill15(8)), raw(0x81, 4, 2, EOF | REF, fill15(8)), raw(0x81, 4, 2, 0, fill15(2)),
    raw(0x81, 4, 2, F, fill15(8)),
  ];
  s["zero-size-at-start"] = [raw(0x81, 0, 0, F, []), raw(0x81, 0, 0, SOF | EOF, [0x81, 0x00]), raw(0x81, 3, 2, SOF | EOF, fill15(6))];
  s["zero-width-only"] = [raw(0x81, 0, 5, F, [0x80, 0x01])];
  s["size-to-zero-throws"] = [raw(0x81, 3, 2, F, fill15(6)), raw(0x81, 0, 0, SOF | EOF, [])];
  s["size-too-large-throws"] = [raw(0x81, 3, 2, F, fill15(6)), raw(0x81, 4097, 2, SOF | EOF, [])];
  s["size-max-edge"] = [raw(0x81, 4096, 1, F, [...lit15(0x7fff), 0x3f, 0x3f])];
  s["size-max-edge-tall"] = [raw(0x81, 1, 4096, F, [...lit15(0x1234), 0x5f, 0x5f, 0x21])];

  s["resize-without-frame-end"] = [
    raw(0x81, 3, 2, F, fill15(6)), raw(0x81, 2, 2, SOF, lit15(0x7c00)), raw(0x81, 2, 2, EOF, fill15(3)),
    raw(0x81, 5, 1, 0, lit15(0x03e0)), raw(0x81, 5, 1, EOF, fill15(4)),
  ];
  s["format-change-drops-half-frame"] = [
    raw(0x81, 3, 2, F, fill15(6)), raw(0x81, 3, 2, SOF, fill15(2)),
    raw(0x8a, 3, 2, EOF, fill23(2)), raw(0x82, 3, 2, EOF, fill7(2)), raw(0x81, 3, 2, EOF, fill7(2)),
  ];
  s["cursor-survives-frames"] = [
    raw(0x81, 4, 3, F, fill15(5)), raw(0x81, 4, 3, EOF, fill15(3)), raw(0x81, 4, 3, EOF, [0x02, ...lit15(0x001f)]),
    raw(0x81, 4, 3, EOF, fill15(4)), raw(0x81, 4, 3, EOF, fill15(4)), raw(0x81, 4, 3, SOB | EOF, lit15(0x7fff)),
    raw(0x81, 4, 3, 0, lit15(0x4210)), raw(0x81, 4, 3, SOB, lit15(0x0421)), raw(0x81, 4, 3, EOF, lit15(0x7c1f)),
  ];
  s["empty-frames"] = [raw(0x81, 2, 2, F, []), raw(0x81, 2, 2, SOF | EOF, []), raw(0x81, 2, 2, EOF, []), raw(0x81, 2, 2, SOF | EOF, fill15(4)), raw(0x81, 2, 2, SOF | EOF, [])];
  s["payload-over-budget"] = [
    raw(0x81, 2, 2, F, fill15(5)), raw(0x81, 2, 2, SOF, fill15(3)), raw(0x81, 2, 2, 0, fill15(2)), raw(0x81, 2, 2, EOF, fill15(1)),
    raw(0x8f, 2, 2, SOF | EOF, fill23(5)), raw(0x8f, 2, 2, SOF | EOF, fill23(4)),
  ];
  s["vid-space-magic"] = [raw(0x81, 2, 1, F, fill15(2), "VID "), raw(0x81, 2, 1, SOF | EOF, [0x01, ...lit15(0x7fff)], "XYZ!")];

  // Depth handling.
  for (const d of [8, 16, 24, 32]) {
    s[`odd-depth-${d}`] = [
      { packet: depthPacket(d) }, raw(0x81, 4, 2, F, [0x80, 0x90, 0xff, 0x25, 0xa0, 0x41, 0x63, 0x80]),
      raw(0x81, 4, 2, SOF | EOF, [0x22, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]),
      raw(0x8a, 4, 2, SOF | EOF, fill23(8)), raw(0x8f, 4, 2, SOF | EOF, fill23(8)),
    ];
  }
  for (const d of [0, 3, 6]) {
    s[`low-depth-${d}`] = [{ packet: depthPacket(d) }, raw(0x81, 4, 2, F, fill7(8)), raw(0x81, 4, 2, SOF | EOF, fill7(8))];
  }
  for (const d of [10, 14, 17, 22, 25, 33, 255]) {
    s[`unsupported-depth-${d}`] = [
      raw(0x81, 2, 2, F, fill15(4)), { packet: depthPacket(d) }, raw(0x81, 2, 2, SOF | EOF, fill15(4)),
      raw(0x8a, 2, 2, SOF | EOF, fill23(4)), raw(0x82, 2, 2, SOF | EOF, fill7(4)),
    ];
  }
  s["unsupported-depth-before-start"] = [{ packet: depthPacket(11) }, raw(0x81, 2, 2, F, fill15(4)), { packet: depthPacket(15) }, raw(0x81, 2, 2, SOF | EOF, fill15(4))];
  s["depth-render-lags-format"] = [
    // The depth message changes how pixels are coloured at once, the kind only for itself.
    { packet: depthPacket(23) }, raw(0x82, 3, 1, F, fill7(3)), raw(0x81, 3, 1, SOF | EOF, fill7(3)),
    { packet: depthPacket(15) }, raw(0x8a, 3, 1, SOF | EOF, fill23(3)), raw(0x81, 3, 1, SOF | EOF, fill23(3)),
    { packet: depthPacket(3, 0) }, raw(0x8f, 3, 1, SOF | EOF, fill23(3)), raw(0x81, 3, 1, SOF | EOF, fill7(3)),
    { packet: depthPacket(9, 1) }, raw(0x81, 3, 1, SOF | EOF, fill15(3)),
    { packet: depthPacket(12, 1) }, raw(0x81, 3, 1, SOF | EOF, fill15(3)),
    { packet: depthPacket(18, 1) }, raw(0x81, 3, 1, SOF | EOF, fill23(3)),
    { packet: depthPacket(21, 1) }, raw(0x8f, 3, 1, SOF | EOF, fill23(3)),
  ];
  s["control-packets"] = [
    { packet: controlPacket(0x8204, [7]) }, { packet: controlPacket(0x8204, []) }, { packet: controlPacket(0x8301, [0, 0, 0, 0]) },
    { packet: controlPacket(0x0000, []) }, raw(0x81, 2, 1, F, fill15(2)),
    { packet: controlPacket(0x8204, [23, 1]) }, raw(0x81, 2, 1, SOF | EOF, fill23(2)),
  ];
  s["rejected-packets"] = [
    { packet: Buffer.from([]) }, { packet: Buffer.from("VIDS") }, { packet: Buffer.from("BEEF\0\0\0") },
    { packet: Buffer.from("VIDS\0\x81\0\x13\0\0\0\0\0\x01\0\x01\x07\0\0", "latin1") },
    raw(0x80, 1, 1, F, lit15(1)), raw(0x84, 1, 1, F, lit15(1)), raw(0x8204, 1, 1, F, lit15(1)), raw(0xffff, 1, 1, F, lit15(1)),
    raw(0x81, 1, 1, F, lit15(0x7c00)), raw(0x90, 1, 1, SOF | EOF, lit15(0)), { packet: Buffer.from("VID") },
    raw(0x81, 1, 1, SOF | EOF, [0x01]),
  ];

  // Classic command set corners (15-bit unless said).
  const base15 = raw(0x81, 8, 4, F, fill15(32));
  const c = (name, ...frames) => { s[`classic-${name}`] = [base15, ...frames.map((b) => raw(0x81, 8, 4, SOF | EOF, b))]; };
  c("run-at-end", [0x05], [0x25], [0x45], [...lit15(1), 0x3f], [...fill15(8), 0x58]);
  c("run-zero", [0x00, ...lit15(2), 0x20, ...lit15(3), 0x40, ...lit15(4), 0x00], [0x20], [0x40]);
  c("run-extended", [0x00, 0x01], [0x20, 0x21], [...fill15(8), 0x48, 0x40, 0x40, ...lit15(5)], [0x1f, 0x00, 0x00, 0x1f]);
  c("run-wraps-32-bits", [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, ...lit15(6)], [0x21, 0x20, 0x20, 0x20, 0x20, 0x20, 0x21, 0x20, ...lit15(7)]);
  c("run-negative", [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, ...lit15(8), 0x3f, 0x3f, 0x21],
    [0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x43, ...lit15(9)], [0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x22, ...fill15(40)],
    [0x1e, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x03, ...fill15(3), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x26, 0x21, 0x48, 0x23]);
  c("repeat-at-origin", [0x23, ...lit15(10)], [0x43, ...lit15(11)], [0x28, 0x48]);
  c("copy-above-overlaps", [...fill15(3), 0x5d], [...lit15(12), 0x5f]);
  c("overflow-at-run", [0x1f, 0x01, ...lit15(13)], [...fill15(30), 0x23, ...lit15(14)], [...fill15(31), 0x42]);
  c("overflow-at-end", [...fill15(30), 0x03], [0x3f, 0x21]);
  c("overflow-at-command", [...fill15(32), ...lit15(15)], [0x1f, 0x21, 0x41, 0x21], [...fill15(32), 0x05]);
  c("overflow-at-pixel", [0x1f, 0x00, 0x80, 0x01], [0x1f, 0x20, 0xff]);
  c("literal-cut-short", [0x9f], [...fill15(3), 0xff], [0x05, 0x80]);
  c("series", [...lit15(0x7c00), ...lit15(0x03e0), 0x65, 0x6a, 0x7f, 0x55, 0x60], [...lit15(1), ...lit15(2), 0x75, 0xff, 0x80, 0x12]);
  c("series-one-colour", [0x27, 0x6f, 0x7f, 0x7f], [...lit15(0x1111), 0x6f]);
  c("series-at-origin", [0x6a, ...lit15(20)], [0x7a, 0xd5, 0x2a]);
  c("series-continued-past-end", [...lit15(1), ...lit15(2), 0x7a], [...lit15(1), ...lit15(2), 0x7a, 0xd5]);
  c("series-overflow", [...fill15(26), 0x7f, 0xff, ...lit15(21)], [...fill15(30), 0x6f, ...lit15(22)], [...fill15(21), 0x7f, 0xff, 0xff]);
  c("series-after-run-outside", [0x1f, 0x07, 0x6a], [0x1f, 0x1f, 0x6a]);
  s["classic-series-cursor-outside"] = [
    base15, raw(0x81, 8, 4, SOF | EOF, fill15(32)), raw(0x81, 8, 4, EOF, [0x6f, ...lit15(1)]),
    raw(0x81, 8, 4, EOF, [0x1f, 0x6a, 0x25]), raw(0x81, 8, 4, SOF | EOF, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x6a, 0x7f, 0x80]),
  ];
  s["classic-7bit-bias"] = [
    raw(0x82, 8, 4, F, fill7(32)), raw(0x83, 8, 4, SOF | EOF, [0x00, 0x85, 0x20, 0x86, 0x44, 0x87, 0x1f]),
    raw(0x82, 8, 4, SOF | EOF, [0x1e, 0x81]), raw(0x82, 8, 4, SOF | EOF, [0x1f, 0x81]), raw(0x82, 8, 4, SOF | EOF, [0x1f, 0x00, 0x81]),
    raw(0x82, 8, 4, SOF | EOF, [0x81, 0x82, 0x6a, 0x7a, 0x55, 0x3d, 0x20]), raw(0x82, 8, 4, SOF | EOF, [0x1e]), raw(0x82, 8, 4, SOF | EOF, [0x1f, 0x00]),
    raw(0x82, 8, 4, SOF | EOF, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x81, 0x3f]),
  ];
  s["classic-24bit"] = [
    raw(0x8a, 6, 3, F, fill23(18)), raw(0x8a, 6, 3, SOF | EOF, [0x02, ...lit23(0x7fffff), 0x23, 0x46, 0x6a, 0x9f]),
    raw(0x8a, 6, 3, SOF | EOF, [...fill23(2), 0xff, 0xff]), raw(0x8a, 6, 3, SOF | EOF, [0x11, 0x81]),
  ];

  // Delta command set corners.
  const base23 = raw(0x8f, 8, 4, F, fill23(32));
  const d = (name, ...frames) => { s[`delta-${name}`] = [base23, ...frames.map((b) => raw(0x8f, 8, 4, SOF | EOF, b))]; };
  d("every-step", ...Array.from({ length: 16 }, (_, n) => [
    0x10 | n, (n << 4) | n, 0x30 | n, ((15 - n) << 4) | n, ...fill23(6), 0x50 | n, (n << 4) | (15 - n), 0x60 | n, 0x70 | n, 0x10 | (15 - n), 0x00, 0x30, n,
  ]));
  d("wraps-channels", [...lit23(0x7fffff), 0x37, 0x77, 0x67, ...lit23(0), 0x38, 0x88, 0x68, 0x1f, 0xff],
    [...lit23(0x00003f), 0x30, 0x07, ...lit23(0x000040), 0x30, 0x08, 0x60, 0x6f, 0x61]);
  d("anchors-outside", [0x30, 0x12, 0x61, 0x50, 0x34, 0x72], [0x0f, 0x0f, 0x00, 0x01, 0x10, 0x11, 0x50, 0x22, 0x71, 0x30, 0x33],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x10, 0x12, 0x30, 0x12, 0x50, 0x12, 0x62, 0x72]);
  d("run-at-end", [0x05], [0x25], [0x45], [...lit23(1), 0x2f, 0x21], [...fill23(8), 0x48, 0x41]);
  d("run-zero", [0x00, ...lit23(2), 0x20, ...lit23(3), 0x40, ...lit23(4), 0x00], [0x20], [0x40]);
  d("run-extended", [0x00, 0x01], [0x20, 0x21], [...fill23(8), 0x48, 0x41, ...lit23(5)], [0x0f, 0x00, 0x00, 0x01]);
  d("run-wraps-32-bits", [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, ...lit23(6)], [0x21, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x21, ...lit23(7)]);
  d("run-negative", [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, ...lit23(8), 0x2f, 0x2f, 0x21],
    [0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x4c, ...lit23(9)], [0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x28, ...fill23(31)],
    [0x0e, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, ...fill23(3), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x26, 0x21, 0x48, 0x41]);
  d("repeat-at-origin", [0x23, ...lit23(10)], [0x43, ...lit23(11)], [0x28, 0x48]);
  d("overflow-at-run", [0x0f, 0x02, ...lit23(13)], [...fill23(30), 0x23, ...lit23(14)], [...fill23(31), 0x42]);
  d("overflow-at-end", [...fill23(30), 0x03], [0x2f, 0x22]);
  d("overflow-at-command", [...fill23(32), ...lit23(15)], [0x0f, 0x21, 0x41, 0x4f, 0x21], [...fill23(32), 0x05]);
  d("overflow-at-pixel", [0x00, 0x02, 0x80, 0x01, 0x02], [0x00, 0x02, 0x10, 0x11]);
  d("literal-cut-short", [0x9f], [0x9f, 0x01], [...fill23(3), 0xff], [0x05, 0x10], [0x35], [0x04, 0x55]);
  s["delta-cursor-outside"] = [
    base23, raw(0x8f, 8, 4, EOF, [0x10, 0x11, 0x61, 0x71, ...lit23(1), 0x22, 0x42]),
    raw(0x8f, 8, 4, SOF | EOF, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x10, 0x11, 0x61, 0x71, ...lit23(2), 0x22, 0x42]),
  ];
  s["delta-on-7bit-and-15bit-layout"] = [
    // The command set follows the packet kind of the frame's last packet.
    raw(0x82, 4, 2, F, fill7(8)), raw(0x8f, 4, 2, SOF | EOF, fill23(8)), raw(0x81, 4, 2, SOF, lit15(0x7c00)), raw(0x8f, 4, 2, EOF, [0x11, 0x23, 0x61]),
    raw(0x8f, 4, 2, SOF, lit23(0x123456)), raw(0x81, 4, 2, EOF, fill23(2)), raw(0x8f, 4, 2, SOF, [0x61]), raw(0x8a, 4, 2, EOF, [0x9f, 0x01, 0x02]),
  ];
  return s;
}

// ------------------------------------------------------------------- fuzzing

function mutate(items, rng) {
  const out = items.map((it) => ({ packet: Buffer.from(it.packet) }));
  for (let n = rng.range(1, 4); n > 0; n--) {
    const at = rng(out.length);
    const p = out[at].packet;
    const how = rng(13);
    if (how <= 3 && p.length > 20) {
      // Payload bytes: where the command decoder is.
      for (let k = rng.range(1, 3); k > 0; k--) p[rng.range(20, p.length - 1)] = rng.chance(0.5) ? rng(256) : rng.pick([0x00, 0x1f, 0x20, 0x3f, 0x40, 0x5f, 0x60, 0x7f, 0x80, 0xff, 0x0f, 0x2f, 0x4f, 0x10, 0x30, 0x50, 0x70]);
    } else if (how === 4 && p.length > 16) {
      p[16] = rng.chance(0.5) ? rng(256) : rng.pick([0, 1, 2, 3, 4, 5, 6, 7, 0x10, 0x12, 0x13]);
    } else if (how === 5 && p.length > 5) {
      p[5] = rng.pick([0x81, 0x82, 0x83, 0x8a, 0x8f, 0x8f, 0x8a, 0x80, rng(256)]);
    } else if (how === 6 && p.length > 15) {
      // Size: mostly small changes, rarely anything.
      const o = rng.pick([13, 15]);
      p[o] = rng.chance(0.8) ? Math.max(0, p[o] + rng.range(-2, 2)) & 0xff : rng(256);
      if (rng.chance(0.03)) p[o - 1] = rng.pick([0, 0, 1, 0x0f, 0x10, 0x11]);
    } else if (how === 7) {
      out[at].packet = p.subarray(0, rng(p.length + 1));
    } else if (how === 8) {
      out.splice(at, 1);
      if (!out.length) out.push({ packet: Buffer.from(p) });
    } else if (how === 9) {
      out.splice(rng(out.length + 1), 0, { packet: Buffer.from(p) });
    } else if (how === 10) {
      const d = rng.chance(0.7) ? rng.pick([7, 9, 12, 15, 18, 21, 23, 8, 16, 24, 32]) : rng(256);
      out.splice(at, 0, { packet: depthPacket(d, rng.chance(0.8) ? 1 : 0) });
    } else if (how === 11) {
      const extra = Buffer.from(Array.from({ length: rng.range(1, 12) }, () => rng(256)));
      out[at].packet = Buffer.concat([p, extra]);
    } else if (p.length > 0) {
      p[rng(p.length)] ^= 1 << rng(8);
    }
  }
  return out;
}

function randomStream(rng) {
  const w = rng.range(1, 12), h = rng.range(1, 8);
  const items = [];
  const weighted = () => rng.pick([0x00, 0x20, 0x40, 0x60, 0x80, 0x10, 0x30, 0x50, 0x70, 0xe0]) | rng(32);
  for (let n = rng.range(2, 10); n > 0; n--) {
    if (rng.chance(0.15)) items.push({ packet: depthPacket(rng.pick([7, 9, 12, 15, 18, 21, 23, 8, 16, 24, 32, rng(256)]), rng.chance(0.8) ? 1 : 0) });
    const len = rng(rng.pick([4, 16, w * h * 3 + 4]));
    const bytes = Array.from({ length: len }, () => (rng.chance(0.5) ? rng(256) : weighted()));
    const flags = items.length < 2 ? F : rng.pick([SOF | EOF, SOF | EOF, EOF, SOF, 0, F, SOB | EOF, rng(256)]);
    items.push(raw(rng.pick(VIDEO_KINDS), w, h, flags, bytes));
  }
  return items;
}

function randomClean(rng, big) {
  const name = rng.pick(Object.keys(MODES));
  const w = big ? rng.range(20, 64) : rng.range(1, 20), h = big ? rng.range(12, 40) : rng.range(1, 12);
  return cleanStream(name, w, h, rng.range(2, 6), rng, rng.pick(["greedy", "mixed", "mixed", "literal"]), {
    resizeAt: rng.chance(0.3) ? rng.range(1, 3) : -1, resizeTo: [rng.range(1, 24), rng.range(1, 12)],
    flagNoise: rng.chance(0.3), blockStart: rng.chance(0.3),
  });
}

// ------------------------------------------------------------------- record

function rle(data) {
  // (count u16, pixel 4 bytes) over RGBA pixels.
  const out = [];
  const n = data.length / 4;
  let i = 0;
  while (i < n) {
    const v = data.readUInt32LE(i * 4);
    let run = 1;
    while (i + run < n && run < 0xffff && data.readUInt32LE((i + run) * 4) === v) run++;
    const b = Buffer.alloc(6);
    b.writeUInt16LE(run, 0);
    b.writeUInt32LE(v, 2);
    out.push(b);
    i += run;
  }
  return Buffer.concat(out);
}

class Recorder {
  constructor(file) {
    this.fd = fs.openSync(file, "w");
    fs.writeSync(this.fd, Buffer.from("DVCFIX1\n"));
    this.stats = { streams: 0, packets: 0, frames: 0, rejected: 0, threw: 0, skippedHung: 0, intendedChecked: 0, bytes: 8 };
  }

  /** Run a stream through a fresh reference decoder and append the record. */
  add(name, items) {
    const ref = new Reference();
    const chunks = [];
    let prev = { width: 0, height: 0, data: Buffer.alloc(0) };
    let count = 0;
    const local = { packets: 0, frames: 0, rejected: 0, threw: 0, intendedChecked: 0 };
    for (const item of items) {
      const packet = item.packet;
      let status = 0;
      const what = classify(packet);
      if (what === "reject") {
        status = 2;
        local.rejected++;
      } else if (what === "feed") {
        const r = ref.feed(packet);
        if (r.hung) { this.stats.skippedHung++; return false; }
        if (r.threw !== undefined) {
          if (!/Invalid Dell resolution/.test(r.threw)) throw new Error(`${name}: reference threw unexpectedly: ${r.threw}`);
          status = 3;
          local.threw++;
        } else if (r.updated) { status = 1; local.frames++; }
      }
      const head = Buffer.alloc(4);
      head.writeUInt32LE(packet.length);
      const tail = Buffer.alloc(6);
      tail[0] = status;
      count++;
      local.packets++;
      if (status === 3) {
        // The reference is in an inconsistent state now; the stream ends here.
        tail.writeUInt16LE(prev.width, 1);
        tail.writeUInt16LE(prev.height, 3);
        chunks.push(head, packet, tail);
        break;
      }
      const pic = ref.picture();
      if (pic.data.length !== pic.width * pic.height * 4 && pic.data.length !== 0) throw new Error(`${name}: picture size mismatch`);
      const w = pic.data.length ? pic.width : 0, h = pic.data.length ? pic.height : 0;
      tail.writeUInt16LE(w, 1);
      tail.writeUInt16LE(h, 3);
      const changed = w !== prev.width || h !== prev.height || !pic.data.equals(prev.data);
      tail[5] = changed ? 1 : 0;
      chunks.push(head, packet, tail);
      if (changed) {
        const body = rle(pic.data);
        const len = Buffer.alloc(4);
        len.writeUInt32LE(body.length);
        chunks.push(len, body);
        prev = { width: w, height: h, data: Buffer.from(pic.data) };
      }
      if (item.want) {
        // Encoder self-check: the reference shows the picture that was encoded.
        if (item.want.width !== w || item.want.height !== h || !item.want.data.equals(pic.data)) {
          let i = 0;
          while (i < pic.data.length && item.want.data[i] === pic.data[i]) i++;
          throw new Error(`${name}: reference picture ${w}x${h} differs from the encoded image ${item.want.width}x${item.want.height} `
            + `at pixel ${i >> 2} (packet ${count - 1}): ${[...pic.data.subarray(i & ~3, (i & ~3) + 4)]} vs ${[...item.want.data.subarray(i & ~3, (i & ~3) + 4)]} (encoder bug)`);
        }
        local.intendedChecked++;
      }
    }
    const nameBytes = Buffer.from(name);
    const header = Buffer.alloc(1 + 2 + nameBytes.length + 4);
    header[0] = 1;
    header.writeUInt16LE(nameBytes.length, 1);
    nameBytes.copy(header, 3);
    header.writeUInt32LE(count, 3 + nameBytes.length);
    const all = Buffer.concat([header, ...chunks]);
    fs.writeSync(this.fd, all);
    this.stats.streams++;
    this.stats.bytes += all.length;
    for (const k of Object.keys(local)) this.stats[k] += local[k];
    return true;
  }

  close() {
    fs.writeSync(this.fd, Buffer.from([0]));
    fs.closeSync(this.fd);
    return this.stats;
  }
}

function corpus(out) {
  const rec = new Recorder(out);
  for (const [name, items] of Object.entries(edgeStreams())) rec.add(`edge/${name}`, items);
  const rng = rngFrom(0x1d8ac8);
  let n = 0;
  for (const mode of Object.keys(MODES)) {
    for (const style of ["greedy", "mixed", "literal"]) {
      const frames = style === "literal" ? 2 : 6;
      rec.add(`clean/${mode}/${style}`, cleanStream(mode, 37, 21, frames, rng, style, { resizeAt: 4, resizeTo: [16, 9], blockStart: true }));
    }
    rec.add(`clean/${mode}/flag-noise`, cleanStream(mode, 9, 5, 4, rng, "mixed", { flagNoise: true }));
  }
  rec.add("clean/d15/vid-space-magic", cleanStream("d15", 12, 6, 3, rng, "greedy", { magic: "VID " }));
  // Console-sized pictures with screen-like content.
  rec.add("large/d15-640x480", cleanStream("d15", 640, 480, 3, rng, "greedy", { first: ["text"], next: ["patch", "scroll"] }));
  rec.add("large/x23-400x300", cleanStream("x23", 400, 300, 3, rng, "greedy", { first: ["bands"], next: ["patch", "nudge"] }));
  rec.add("large/d7-320x240", cleanStream("d7k82", 320, 240, 3, rng, "greedy", { first: ["text"], next: ["patch", "scroll"] }));
  // Mode switches inside one stream.
  for (let k = 0; k < 12; k++) {
    const items = [];
    const w = rng.range(4, 24), h = rng.range(3, 12);
    for (let part = 0; part < 4; part++) {
      const piece = cleanStream(rng.pick(Object.keys(MODES)), w, h, 2, rng, "mixed", {});
      // After the first part the stream is running: no claim about the picture
      // intended (earlier modes left their pixels), only reference == Rust.
      items.push(...(part ? piece.map((i) => ({ packet: i.packet })) : piece));
    }
    rec.add(`switch/${k}`, items);
  }
  for (let k = 0; k < 1500; k++) {
    const seed = randomClean(rng, false);
    if (rec.add(`mutated/${n}`, mutate(seed, rng))) n++;
  }
  for (let k = 0; k < 250; k++) rec.add(`random/${k}`, randomStream(rng));
  return rec.close();
}

function fuzz(out, seed, count) {
  const rec = new Recorder(out);
  const rng = rngFrom(seed);
  for (let k = 0; k < count; k++) {
    const roll = rng(10);
    if (roll < 2) rec.add(`clean/${seed}/${k}`, randomClean(rng, rng.chance(0.3)));
    else if (roll < 8) rec.add(`mutated/${seed}/${k}`, mutate(randomClean(rng, false), rng));
    else rec.add(`random/${seed}/${k}`, randomStream(rng));
  }
  return rec.close();
}

/** Full-screen streams at the size carlo saw on a real R730xd (1680x1050). */
function large(out) {
  const rec = new Recorder(out);
  const rng = rngFrom(0x1680);
  for (const mode of Object.keys(MODES)) {
    rec.add(`large/${mode}-1680x1050`, cleanStream(mode, 1680, 1050, 4, rng, "greedy", {
      first: ["text", "bands", "gradient"], next: ["patch", "scroll", "nudge", "same"], blockStart: true,
    }));
  }
  rec.add("large/d15-4096x4096", cleanStream("d15", 4096, 4096, 2, rng, "greedy", { first: ["bands"], next: ["patch"] }));
  return rec.close();
}

/** List reference code V8 never executed, as source excerpts. */
function coverage(dir) {
  const sources = Object.fromEntries(["decompressdvc.js", "dvcdecoder.js"].map((f) => [`vendor:${f}`, fs.readFileSync(path.join(JS_DIR, f), "utf8")]));
  const dead = {};
  for (const file of fs.readdirSync(dir)) {
    const data = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"));
    for (const script of data.result || []) {
      const src = sources[script.url];
      if (!src) continue;
      const counts = (dead[script.url] ||= new Map());
      for (const fn of script.functions) {
        for (const range of fn.ranges) {
          const key = `${range.startOffset}-${range.endOffset}`;
          counts.set(key, (counts.get(key) || 0) + range.count);
        }
      }
    }
  }
  for (const [url, counts] of Object.entries(dead)) {
    const src = sources[url];
    const zero = [...counts].filter(([, c]) => c === 0).map(([k]) => k.split("-").map(Number)).sort((a, b) => a[0] - b[0]);
    console.log(`== ${url}: ${zero.length} never-executed ranges`);
    for (const [a, b] of zero) console.log(`  [${a}-${b}] ${src.slice(a, Math.min(b, a + 150)).replace(/\s+/g, " ")}`);
  }
}

const [mode, ...args] = process.argv.slice(2);
if (mode === "corpus") console.log(JSON.stringify(corpus(args[0])));
else if (mode === "fuzz") console.log(JSON.stringify(fuzz(args[0], Number(args[1]), Number(args[2]))));
else if (mode === "large") console.log(JSON.stringify(large(args[0])));
else if (mode === "coverage") coverage(args[0]);
else {
  console.error("usage: record.mjs corpus <out> | fuzz <out> <seed> <count> | large <out> | coverage <dir>");
  process.exit(2);
}
