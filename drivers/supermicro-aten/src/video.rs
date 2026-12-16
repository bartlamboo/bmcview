//! Video decoder for the console stream (RFB encodings 87 and 88).
//!
//! Protocol description: `docs/spec/supermicro-aten.md` §4. The picture is
//! sent as rectangles that always cover the whole screen; inside a rectangle
//! the BMC sends only the blocks that changed, so the decoder keeps the
//! picture between calls.
//!
//! # Interface
//!
//! ```
//! use bmcview_driver_supermicro_aten::video::{Decoder, RectHeader};
//!
//! let mut decoder = Decoder::new();
//! // header: 4:2:0, quality selectors 4 / 7; then a single "end of frame" code
//! let payload = [4, 7, 0x01, 0xA6, 0, 0, 0, 0x90];
//! let frame = decoder
//!     .decode(&RectHeader { width: 64, height: 48 }, &payload)
//!     .unwrap();
//! assert!(frame.resized && frame.dirty.is_none());
//! assert_eq!(decoder.rgba().len(), 64 * 48 * 4);
//! ```
//!
//! * [`Decoder::decode`] takes one rectangle (its width and height from the
//!   20-byte rectangle header, plus its payload) and updates the picture.
//!   The rectangle's x/y, its `mode` field and the encoding number (87 or 88)
//!   do not influence decoding and are therefore not part of [`RectHeader`].
//! * [`Decoder::rgba`] is the whole picture, `width * height * 4` bytes,
//!   RGBA8, rows top to bottom. Pixels that were never painted are
//!   `00 00 00 00` (alpha 0); painted pixels have alpha 255.
//! * A rectangle whose size differs from the previous one starts a new
//!   picture ([`Frame::resized`]).
//!
//! # Exactness
//!
//! The output is byte-identical to the vendor's browser viewer, including
//! its defects: bright saturated pixels wrap to 0 instead of clamping to 255
//! (the viewer's clamp table is too short), vector-quantised blocks in 4:2:0
//! mode reuse stale samples of the previous block, and a block addressed
//! outside the picture wraps into following rows. `tests/it/video_pixels.rs`
//! checks every step of recorded and synthetic streams against pictures
//! produced by the vendor decoder.
//!
//! # Malformed input
//!
//! No input makes the decoder panic or read out of bounds; there is no
//! `unsafe`. Reading past the end of the payload yields zero bits, as in the
//! viewer. A stream that does not end in an "end of frame" code returns an
//! error *after* painting whatever it decoded, again like the viewer — the
//! caller should treat the whole picture as dirty in that case. Work per
//! call is bounded by the block budget (`max(4096, width * height / 64) + 1`
//! blocks).

mod tables;

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use tables::{
    AC_CHROMA, AC_LUMA, CHROMA_QUANT, COEF_ORDER, CodeBook, DC_CHROMA, DC_LUMA, LUMA_QUANT,
};

/// Largest accepted rectangle side. The hardware tops out at 1920x1200; the
/// cap only bounds the allocation a hostile peer can cause.
pub const MAX_DIMENSION: u16 = 4096;

/// The fields of a rectangle header the decoder needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RectHeader {
    /// Picture width in pixels (a rectangle always covers the whole screen).
    pub width: u16,
    /// Picture height in pixels.
    pub height: u16,
}

/// A pixel rectangle inside the picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Result of decoding one rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// The picture size changed (or this is the first rectangle); the
    /// previous picture was discarded.
    pub resized: bool,
    /// Bounding box of the pixels this rectangle may have changed, `None`
    /// if it painted nothing.
    pub dirty: Option<Rect>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("rectangle has no area ({width}x{height})")]
    EmptyRect { width: u16, height: u16 },
    #[error("rectangle {width}x{height} exceeds the supported size")]
    TooLarge { width: u16, height: u16 },
    /// The header names a quantisation table that does not exist and no
    /// earlier rectangle loaded one. Nothing was painted.
    #[error("unknown quantisation selector and no table loaded yet")]
    UnknownQuantSelector,
    /// Block number `block` starts with a code that is not defined. The
    /// blocks before it were painted.
    #[error("undefined block code {code} at block {block}")]
    InvalidBlockCode { code: u8, block: u32 },
    /// The block budget ran out before an "end of frame" code (typically a
    /// truncated payload). The blocks decoded so far were painted.
    #[error("no end-of-frame code within {blocks} blocks")]
    MissingFrameEnd { blocks: u32 },
}

/// A header byte that is missing because the payload is too short.
const ABSENT: i32 = -1;

/// Stateful decoder; one per console session.
pub struct Decoder {
    width: u32,
    height: u32,
    /// Working picture. Its size is the first rectangle's size rounded up
    /// to whole blocks; it is not reallocated until the size changes.
    canvas: Vec<u8>,
    canvas_width: usize,
    /// `width * height` copy of the canvas, kept only when the canvas is
    /// wider than the picture (otherwise the canvas itself is the picture).
    cropped: Vec<u8>,
    subsampled: bool,
    /// Luma selector the dequantisation tables were last built for
    /// (`ABSENT`, 0..=255).
    loaded_luma_selector: i32,
    luma_base: Option<&'static [u8; 64]>,
    chroma_base: Option<&'static [u8; 64]>,
    /// Dequantisation multipliers: luma, chroma, low-quality luma,
    /// low-quality chroma.
    dequant: [[f64; 64]; 4],
    /// Samples of the block being painted; deliberately kept between blocks
    /// and rectangles (see module docs).
    samples: [u8; 768],
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Self {
        Decoder {
            width: 0,
            height: 0,
            canvas: Vec::new(),
            canvas_width: 0,
            cropped: Vec::new(),
            subsampled: true,
            loaded_luma_selector: ABSENT,
            luma_base: None,
            chroma_base: None,
            dequant: [[f64::NAN; 64]; 4],
            samples: [0; 768],
        }
    }

    /// Picture width in pixels; 0 before the first rectangle.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Picture height in pixels; 0 before the first rectangle.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The whole picture: `width() * height() * 4` bytes RGBA8, row-major.
    pub fn rgba(&self) -> &[u8] {
        let len = self.width as usize * self.height as usize * 4;
        let picture = if self.canvas_width == self.width as usize {
            &self.canvas
        } else {
            &self.cropped
        };
        picture.get(..len).unwrap_or(&[])
    }

    /// Decodes one rectangle into the picture.
    ///
    /// On `Err` the picture may have been partly updated (see the error
    /// variants); the decoder stays usable.
    pub fn decode(&mut self, rect: &RectHeader, payload: &[u8]) -> Result<Frame, DecodeError> {
        let (width, height) = (rect.width, rect.height);
        if width == 0 || height == 0 {
            return Err(DecodeError::EmptyRect { width, height });
        }
        if width > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err(DecodeError::TooLarge { width, height });
        }
        let resized = self.width != u32::from(width) || self.height != u32::from(height);
        if resized {
            *self = Decoder::new();
            self.width = u32::from(width);
            self.height = u32::from(height);
        }
        let (width, height) = (usize::from(width), usize::from(height));

        let luma_selector = payload.first().map_or(ABSENT, |&b| i32::from(b));
        let chroma_selector = payload.get(1).map_or(ABSENT, |&b| i32::from(b));
        // 422 is what the BMC calls its 4:2:0 mode. Any other value keeps
        // the mode of the previous rectangle, and its tables unless the luma
        // selector changed.
        match payload.get(2..4) {
            Some(&[0x01, 0xA6]) => {
                self.subsampled = true;
                self.loaded_luma_selector = 255;
            }
            Some(&[0x01, 0xBC]) => {
                self.subsampled = false;
                self.loaded_luma_selector = 255;
            }
            _ => warn_once(&WARNED_SAMPLING, "rectangle with an unknown sampling mode"),
        }

        // Budget: one block per 8x8 pixels of the unpadded picture, at
        // least 4096, plus one.
        let budget = (width * height / 64).max(4096) as u32 + 1;

        let block = if self.subsampled { 16 } else { 8 };
        let frame_width = width.next_multiple_of(block);
        let frame_height = height.next_multiple_of(block);
        if self.canvas.is_empty() {
            self.canvas = vec![0; frame_width * frame_height * 4];
            self.canvas_width = frame_width;
            if frame_width != width {
                self.cropped = vec![0; width * height * 4];
            }
        }

        if self.loaded_luma_selector != luma_selector {
            self.load_dequant(luma_selector, chroma_selector)?;
            self.loaded_luma_selector = luma_selector;
        }

        let mut painter = Painter {
            canvas: &mut self.canvas,
            canvas_width: self.canvas_width,
            frame_width,
            block,
            dirty: DirtyBox::default(),
            wrapped: None,
        };
        let result = decode_blocks(
            payload,
            self.subsampled,
            frame_width / block,
            frame_height / block,
            budget,
            &self.dequant,
            &mut self.samples,
            &mut painter,
        );
        let dirty = painter.finish(width, height);

        if let Some(rect) = dirty
            && self.canvas_width != width
        {
            let (x, w) = (rect.x as usize * 4, rect.width as usize * 4);
            for y in rect.y as usize..(rect.y + rect.height) as usize {
                let from = y * self.canvas_width * 4 + x;
                let to = y * width * 4 + x;
                if let (Some(src), Some(dst)) = (
                    self.canvas.get(from..from + w),
                    self.cropped.get_mut(to..to + w),
                ) {
                    dst.copy_from_slice(src);
                }
            }
        }

        result.map(|()| Frame {
            width: self.width,
            height: self.height,
            resized,
            dirty,
        })
    }

    /// Rebuilds the four dequantisation tables. An unknown selector keeps
    /// the base table that was selected last, which after any successful
    /// load is the lowest-quality one.
    fn load_dequant(&mut self, luma: i32, chroma: i32) -> Result<(), DecodeError> {
        if !(0..12).contains(&luma) || !(0..12).contains(&chroma) {
            warn_once(&WARNED_SELECTOR, "quantisation selector outside 0..=11");
        }
        if let Some(base) = usize::try_from(luma).ok().and_then(|i| LUMA_QUANT.get(i)) {
            self.luma_base = Some(base);
        }
        self.dequant[0] = scaled(self.luma_base.ok_or(DecodeError::UnknownQuantSelector)?);
        if let Some(base) = usize::try_from(chroma)
            .ok()
            .and_then(|i| CHROMA_QUANT.get(i))
        {
            self.chroma_base = Some(base);
        }
        self.dequant[1] = scaled(self.chroma_base.ok_or(DecodeError::UnknownQuantSelector)?);
        self.luma_base = Some(&LUMA_QUANT[0]);
        self.dequant[2] = scaled(&LUMA_QUANT[0]);
        self.chroma_base = Some(&CHROMA_QUANT[0]);
        self.dequant[3] = scaled(&CHROMA_QUANT[0]);
        Ok(())
    }
}

static WARNED_SAMPLING: AtomicBool = AtomicBool::new(false);
static WARNED_SELECTOR: AtomicBool = AtomicBool::new(false);
static WARNED_LOOKAHEAD: AtomicBool = AtomicBool::new(false);

/// Logs once per process that a code path was taken which no real BMC
/// recording exercises (see the test coverage notes in `tests/it/video_pixels.rs`).
fn warn_once(flag: &AtomicBool, what: &str) {
    if !flag.swap(true, Ordering::Relaxed) {
        tracing::warn!("console video: {what}; this path was never seen from a real BMC");
    }
}

/// Dequantisation multipliers for one base table: the base value times the
/// row and column scale of the inverse transform, in 16.16 fixed point kept
/// as a float (the multiplication order matters for the last bit).
fn scaled(base: &[u8; 64]) -> [f64; 64] {
    const SCALE: [f64; 8] = [
        1.0,
        1.387039845,
        1.306562965,
        1.175875602,
        1.0,
        0.785694958,
        0.5411961,
        0.275899379,
    ];
    let mut out = [0.0; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        let value = f64::from(base[i].max(1));
        *slot = value * SCALE[i / 8] * SCALE[i % 8] * 65536.0;
    }
    out
}

// ---------------------------------------------------------------- bit reader

/// The viewer's two-register bit reader, reproduced register for register:
/// `head` holds the next 32 bits, `next` the bits after those, `filled` how
/// many of `next` are valid. The payload is consumed as little-endian 32-bit
/// words, most significant bit first; past its end it reads as zero.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    head: u32,
    next: u32,
    filled: u32,
    /// Set by one malformed-input case (see `read_dc`): from then on no
    /// further payload is read for this rectangle.
    starved: bool,
}

impl<'a> BitReader<'a> {
    fn new(payload: &'a [u8]) -> Self {
        let mut reader = BitReader {
            data: payload,
            pos: 4,
            head: 0,
            next: 0,
            filled: 32,
            starved: false,
        };
        reader.head = reader.word();
        reader.next = reader.word();
        reader
    }

    fn word(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        if let Some(rest) = self.data.get(self.pos..) {
            let n = rest.len().min(4);
            bytes[..n].copy_from_slice(&rest[..n]);
            self.pos += n;
        }
        u32::from_le_bytes(bytes)
    }

    /// Drops `count` bits (0..=27). Shift amounts wrap at 32 as they do in
    /// the viewer, which makes a zero-bit skip OR `next` into `head`.
    #[inline]
    fn skip(&mut self, count: u32) {
        if self.starved || count < self.filled {
            self.head =
                self.head.wrapping_shl(count) | self.next.wrapping_shr(32u32.wrapping_sub(count));
            self.next = self.next.wrapping_shl(count);
            if !self.starved {
                self.filled -= count;
            }
        } else {
            let word = self.word();
            self.head = self.head.wrapping_shl(count)
                | (self.next | word.wrapping_shr(self.filled))
                    .wrapping_shr(32u32.wrapping_sub(count));
            self.next = word.wrapping_shl(count - self.filled);
            self.filled = 32 + self.filled - count;
        }
    }

    /// The top `count` bits (1..=16) without consuming them.
    #[inline]
    fn peek(&self, count: u32) -> u32 {
        (self.head >> (32 - count)) & 0xFFFF
    }

    /// A signed coefficient of `size` bits (1..=15): values with the top bit
    /// clear are negative.
    #[inline]
    fn signed(&mut self, size: u32) -> i32 {
        let mut value = self.peek(size) as i32;
        if value & (1 << (size - 1)) == 0 {
            value -= (1 << size) - 1;
        }
        self.skip(size);
        value
    }
}

// ------------------------------------------------------------------ Huffman

/// Per 16-bit lookahead: code length in the low byte, symbol in the high
/// byte. Length 0 marks the one lookahead (all ones) no code book covers.
struct Lookup {
    dc: [Box<[u16]>; 2],
    ac: [Box<[u16]>; 2],
}

fn lookup() -> &'static Lookup {
    static LOOKUP: OnceLock<Lookup> = OnceLock::new();
    LOOKUP.get_or_init(|| Lookup {
        dc: [build_lookup(&DC_LUMA), build_lookup(&DC_CHROMA)],
        ac: [build_lookup(&AC_LUMA), build_lookup(&AC_CHROMA)],
    })
}

fn build_lookup(book: &CodeBook) -> Box<[u16]> {
    // Canonical code assignment: first code and first symbol of each length.
    let mut first_code = [0u32; 17];
    let mut first_symbol = [0usize; 17];
    let (mut code, mut symbol) = (0u32, 0usize);
    for length in 1..=16 {
        first_code[length] = code;
        first_symbol[length] = symbol;
        let count = usize::from(book.counts[length - 1]);
        code = (code + count as u32) * 2;
        symbol += count;
    }
    let mut table = vec![0u16; 65536].into_boxed_slice();
    for (i, &(start, length)) in book.length_runs.iter().enumerate() {
        let end = book
            .length_runs
            .get(i + 1)
            .map_or(65536, |&(next, _)| usize::from(next));
        let length_index = usize::from(length);
        for lookahead in usize::from(start)..end {
            // A lookahead that is no valid code (only the tail of a book)
            // decodes as symbol 0, like an unset entry of the viewer's table.
            let mut value = 0u8;
            if length != 0 {
                let code = (lookahead >> (16 - length_index)) as u32;
                let offset = code.wrapping_sub(first_code[length_index]) as usize;
                if offset < usize::from(book.counts[length_index - 1]) {
                    value = book.symbols[first_symbol[length_index] + offset];
                }
            }
            table[lookahead] = u16::from(length) | u16::from(value) << 8;
        }
    }
    table
}

/// Reads the DC difference of a data unit and returns the new predictor.
///
/// The predictor is a float because one malformed case makes it NaN in the
/// viewer, and a NaN coefficient there dequantises to 0.
#[inline]
fn read_dc(bits: &mut BitReader<'_>, table: &[u16], predictor: f64) -> f64 {
    let entry = table[(bits.head >> 16) as usize];
    let length = u32::from(entry & 0xFF);
    if length != 0 {
        bits.skip(length);
        let size = u32::from(entry >> 8);
        return if size == 0 {
            predictor
        } else {
            predictor + f64::from(bits.signed(size))
        };
    }
    // Lookahead of sixteen 1 bits: no code. The viewer then indexes its
    // symbol table with the *low* half of the register. Up to 255 that
    // finds an empty entry (difference 0); above, nothing at all, which
    // leaves its bit reader unable to fetch payload for the rest of the
    // rectangle.
    warn_once(&WARNED_LOOKAHEAD, "all-ones Huffman lookahead");
    let low = bits.head & 0xFFFF;
    bits.skip(0);
    if low < 256 {
        return predictor;
    }
    let value = bits.head & 0xFFFF;
    bits.skip(0);
    bits.starved = true;
    if value & 1 == 0 {
        f64::NAN
    } else {
        predictor + f64::from(value)
    }
}

/// Reads the AC coefficients of a data unit into `coefs` (row-major).
#[inline]
fn read_ac(bits: &mut BitReader<'_>, table: &[u16], coefs: &mut [i32; 64]) {
    let mut n = 1usize;
    while n < 64 {
        let entry = table[(bits.head >> 16) as usize];
        bits.skip(u32::from(entry & 0xFF));
        let size = u32::from(entry >> 8) & 15;
        let run = usize::from(entry >> 12);
        if size == 0 {
            if run != 15 {
                break;
            }
            n += 16;
        } else {
            n += run;
            coefs[usize::from(COEF_ORDER[n])] = bits.signed(size);
            n += 1;
        }
    }
}

// -------------------------------------------------------- inverse transform

/// ECMAScript ToInt32: truncate, then wrap modulo 2^32.
#[inline]
fn wrap_to_i32(value: f64) -> i32 {
    if value.abs() < 2_147_483_648.0 {
        value as i32
    } else if value.is_finite() {
        (value.trunc() % 4_294_967_296.0) as i64 as i32
    } else {
        0
    }
}

#[inline]
fn dequantise(coef: i32, multiplier: f64) -> i32 {
    if coef == 0 {
        // Also covers a NaN multiplier: both give 0 in the viewer.
        0
    } else {
        wrap_to_i32(f64::from(coef) * multiplier) >> 16
    }
}

#[inline]
fn mul(value: i32, constant: i32) -> i32 {
    value.wrapping_mul(constant) >> 8
}

/// The 8-point butterfly of the scaled integer inverse DCT (AAN, 8-bit
/// constants). Output order is sample 0..=7; all arithmetic wraps.
#[inline]
fn butterfly(v: [i32; 8]) -> [i32; 8] {
    let t10 = v[0].wrapping_add(v[4]);
    let t11 = v[0].wrapping_sub(v[4]);
    let t13 = v[2].wrapping_add(v[6]);
    let t12 = mul(v[2].wrapping_sub(v[6]), 362).wrapping_sub(t13);
    let e0 = t10.wrapping_add(t13);
    let e3 = t10.wrapping_sub(t13);
    let e1 = t11.wrapping_add(t12);
    let e2 = t11.wrapping_sub(t12);

    let z13 = v[5].wrapping_add(v[3]);
    let z10 = v[5].wrapping_sub(v[3]);
    let z11 = v[1].wrapping_add(v[7]);
    let z12 = v[1].wrapping_sub(v[7]);
    let o7 = z11.wrapping_add(z13);
    let z5 = mul(z10.wrapping_add(z12), 473);
    let o6 = mul(z10, -669).wrapping_add(z5).wrapping_sub(o7);
    let o5 = mul(z11.wrapping_sub(z13), 362).wrapping_sub(o6);
    let o4 = mul(z12, 277).wrapping_sub(z5).wrapping_add(o5);
    [
        e0.wrapping_add(o7),
        e1.wrapping_add(o6),
        e2.wrapping_add(o5),
        e3.wrapping_sub(o4),
        e3.wrapping_add(o4),
        e2.wrapping_sub(o5),
        e1.wrapping_sub(o6),
        e0.wrapping_sub(o7),
    ]
}

/// The viewer's sample clamp. Its table has 704 entries where 1408 were
/// intended, so only indices 256..=703 hold what a clamp should; everything
/// else reads as 0.
#[inline]
fn clamp_table(index: i32) -> u8 {
    match index {
        256..=511 => (index - 256) as u8,
        512..=703 => 255,
        _ => 0,
    }
}

/// Dequantises one data unit and writes its 64 samples.
fn inverse_transform(dc: f64, coefs: &[i32; 64], multipliers: &[f64; 64], out: &mut [u8]) {
    let mut work = [0i32; 64];
    let dc_value = wrap_to_i32(dc * multipliers[0]) >> 16;
    for column in 0..8 {
        let top = if column == 0 {
            dc_value
        } else {
            dequantise(coefs[column], multipliers[column])
        };
        let rest_is_zero = (1..8).all(|row| coefs[row * 8 + column] == 0);
        if rest_is_zero {
            for row in 0..8 {
                work[row * 8 + column] = top;
            }
            continue;
        }
        let mut input = [top; 8];
        for (row, slot) in input.iter_mut().enumerate().skip(1) {
            let i = row * 8 + column;
            *slot = dequantise(coefs[i], multipliers[i]);
        }
        let output = butterfly(input);
        for row in 0..8 {
            work[row * 8 + column] = output[row];
        }
    }
    for (row, out_row) in out.as_chunks_mut::<8>().0.iter_mut().take(8).enumerate() {
        let mut input = [0i32; 8];
        input.copy_from_slice(&work[row * 8..row * 8 + 8]);
        let output = butterfly(input);
        for (sample, value) in out_row.iter_mut().zip(output) {
            *sample = clamp_table((384i32.wrapping_add(value >> 3)) & 1023);
        }
    }
}

// ------------------------------------------------------------------- colour

struct ColourTables {
    luma: [i32; 256],
    cr_to_red: [i32; 256],
    cb_to_blue: [i32; 256],
    cr_to_green: [i32; 256],
    cb_to_green: [i32; 256],
}

const COLOUR: ColourTables = {
    let mut t = ColourTables {
        luma: [0; 256],
        cr_to_red: [0; 256],
        cb_to_blue: [0; 256],
        cr_to_green: [0; 256],
        cb_to_green: [0; 256],
    };
    let mut i = 0;
    while i < 256 {
        let v = i as i32;
        t.luma[i] = (76_284 * (v - 16) + 32_768) >> 16;
        t.cr_to_red[i] = (104_704 * (v - 128) + 32_768) >> 16;
        t.cb_to_blue[i] = (132_097 * (v - 128) + 32_768) >> 16;
        t.cr_to_green[i] = (-53_249 * (v - 128) + 32_768) >> 16;
        t.cb_to_green[i] = (-25_601 * (v - 128) + 32_768) >> 16;
        i += 1;
    }
    t
};

#[inline]
fn to_rgba(y: u8, cb: u8, cr: u8) -> [u8; 4] {
    let luma = 256 + COLOUR.luma[usize::from(y)];
    let (cb, cr) = (usize::from(cb), usize::from(cr));
    [
        clamp_table(luma + COLOUR.cr_to_red[cr]),
        clamp_table(luma + COLOUR.cb_to_green[cb] + COLOUR.cr_to_green[cr]),
        clamp_table(luma + COLOUR.cb_to_blue[cb]),
        255,
    ]
}

// ------------------------------------------------------------------ painter

#[derive(Default)]
struct DirtyBox {
    /// x0, y0, x1, y1 (exclusive) in canvas pixels.
    bounds: Option<(usize, usize, usize, usize)>,
}

impl DirtyBox {
    fn add(&mut self, x0: usize, y0: usize, x1: usize, y1: usize) {
        self.bounds = Some(match self.bounds {
            None => (x0, y0, x1, y1),
            Some((a, b, c, d)) => (a.min(x0), b.min(y0), c.max(x1), d.max(y1)),
        });
    }
}

/// Writes converted blocks into the canvas and tracks what changed.
struct Painter<'a> {
    canvas: &'a mut [u8],
    canvas_width: usize,
    /// Row length the current rectangle assumes; differs from the canvas
    /// only if the sampling mode changed after the canvas was created.
    frame_width: usize,
    block: usize,
    dirty: DirtyBox,
    /// First and last linear pixel index written by blocks that did not lie
    /// inside the canvas as a plain square.
    wrapped: Option<(usize, usize)>,
}

impl Painter<'_> {
    /// Paints the block at block coordinates (`bx`, `by`) from `samples`.
    fn paint(&mut self, bx: usize, by: usize, subsampled: bool, samples: &[u8; 768]) {
        let size = self.block;
        let (x0, y0) = (bx * size, by * size);
        let canvas_height = self.canvas.len() / 4 / self.canvas_width.max(1);
        let plain = self.frame_width == self.canvas_width
            && x0 + size <= self.canvas_width
            && y0 + size <= canvas_height;
        if plain {
            self.dirty.add(x0, y0, x0 + size, y0 + size);
        }
        for row in 0..size {
            // Linear index: a block right of the picture wraps into the
            // following rows, one below it falls off the canvas.
            let start = (y0 + row) * self.frame_width + x0;
            let Some(line) = self.canvas.get_mut(start * 4..) else {
                break;
            };
            let mut written = 0;
            for (column, pixel) in line
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .take(size)
                .enumerate()
            {
                let (y, cb, cr) = if subsampled {
                    let luma_unit = (row >> 3) * 2 + (column >> 3);
                    let chroma = (row >> 1) * 8 + (column >> 1);
                    (
                        samples[luma_unit * 64 + (row & 7) * 8 + (column & 7)],
                        samples[256 + chroma],
                        samples[320 + chroma],
                    )
                } else {
                    let i = row * 8 + column;
                    (samples[i], samples[64 + i], samples[128 + i])
                };
                pixel.copy_from_slice(&to_rgba(y, cb, cr));
                written = column + 1;
            }
            if !plain && written > 0 {
                let last = start + written - 1;
                self.wrapped = Some(match self.wrapped {
                    None => (start, last),
                    Some((a, b)) => (a.min(start), b.max(last)),
                });
            }
        }
    }

    /// The dirty box clipped to the `width` x `height` picture.
    fn finish(mut self, width: usize, height: usize) -> Option<Rect> {
        if let Some((first, last)) = self.wrapped {
            let w = self.canvas_width.max(1);
            self.dirty.add(0, first / w, w, last / w + 1);
        }
        let (x0, y0, x1, y1) = self.dirty.bounds?;
        let (x1, y1) = (x1.min(width), y1.min(height));
        (x0 < x1 && y0 < y1).then(|| Rect {
            x: x0 as u32,
            y: y0 as u32,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        })
    }
}

// --------------------------------------------------------------- block loop

/// Palette of the vector-quantised blocks; reset for every rectangle.
struct Palette {
    slots: [u8; 4],
    colours: [u32; 4],
}

impl Palette {
    /// Reads `count` palette entries: a 2-bit colour slot each, optionally
    /// with a new 24-bit Y/Cb/Cr colour for that slot.
    fn update(&mut self, bits: &mut BitReader<'_>, count: usize) {
        for entry in 0..count {
            let slot = ((bits.head >> 29) & 3) as u8;
            self.slots[entry] = slot;
            if bits.head >> 31 == 0 {
                bits.skip(3);
            } else {
                self.colours[usize::from(slot)] = (bits.head >> 5) & 0x00FF_FFFF;
                bits.skip(27);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_blocks(
    payload: &[u8],
    subsampled: bool,
    blocks_wide: usize,
    blocks_high: usize,
    budget: u32,
    dequant: &[[f64; 64]; 4],
    samples: &mut [u8; 768],
    painter: &mut Painter<'_>,
) -> Result<(), DecodeError> {
    let tables = lookup();
    let mut bits = BitReader::new(payload);
    let (mut bx, mut by) = (0usize, 0usize);
    // DC predictors: Y, Cb, Cr.
    let mut predictors = [0f64; 3];
    let mut palette = Palette {
        slots: [0, 1, 2, 3],
        colours: [0x0000_8080, 0x00FF_8080, 0x0080_8080, 0x00C0_8080],
    };

    for block in 0..budget {
        let code = (bits.head >> 28) as u8;
        // Codes 8..=15 except 9 carry explicit block coordinates.
        let (kind, positioned) = match code {
            0 | 4..=7 => (code, false),
            8 | 12..=15 => (code - 8, true),
            9 => return Ok(()),
            _ => return Err(DecodeError::InvalidBlockCode { code, block }),
        };
        if positioned {
            bx = ((bits.head >> 20) & 0xFF) as usize;
            by = ((bits.head >> 12) & 0xFF) as usize;
            bits.skip(20);
        } else {
            bits.skip(4);
        }

        match kind {
            // Transform-coded block: 0 at the rectangle's quality, 4 at the
            // fixed low quality.
            0 | 4 => {
                let quality = usize::from(kind / 2);
                samples.fill(0);
                let units: &[usize] = if subsampled {
                    &[0, 0, 0, 0, 1, 2]
                } else {
                    &[0, 1, 2]
                };
                let mut dcs = [0f64; 6];
                let mut coefs = [[0i32; 64]; 6];
                for (unit, &component) in units.iter().enumerate() {
                    let book = usize::from(component != 0);
                    let dc = read_dc(&mut bits, &tables.dc[book], predictors[component]);
                    predictors[component] = dc;
                    dcs[unit] = dc;
                    read_ac(&mut bits, &tables.ac[book], &mut coefs[unit]);
                }
                for (unit, &component) in units.iter().enumerate() {
                    let multipliers = &dequant[quality + usize::from(component != 0)];
                    inverse_transform(
                        dcs[unit],
                        &coefs[unit],
                        multipliers,
                        &mut samples[unit * 64..unit * 64 + 64],
                    );
                }
            }
            // Vector-quantised block with 1, 2 or 4 colours. The samples
            // always go to the 4:4:4 positions, also in 4:2:0 mode.
            _ => {
                let index_bits = u32::from(kind - 5);
                palette.update(&mut bits, 1 << index_bits);
                for i in 0..64 {
                    let index = if index_bits == 0 {
                        0
                    } else {
                        let index = bits.peek(index_bits) as usize;
                        bits.skip(index_bits);
                        index
                    };
                    let colour = palette.colours[usize::from(palette.slots[index & 3])];
                    samples[i] = (colour >> 16) as u8;
                    samples[64 + i] = (colour >> 8) as u8;
                    samples[128 + i] = colour as u8;
                }
            }
        }
        painter.paint(bx, by, subsampled, samples);

        bx += 1;
        if bx >= blocks_wide {
            by += 1;
            if by >= blocks_high {
                by = 0;
            }
            bx = 0;
        }
    }
    Err(DecodeError::MissingFrameEnd { blocks: budget })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fnv1a(bytes: impl Iterator<Item = u8>) -> u64 {
        bytes.fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    }

    /// The derived Huffman lookups equal the ones dumped from the vendor
    /// decoder (checksums over (length, symbol) per 16-bit lookahead).
    #[test]
    fn huffman_lookups_match_reference() {
        let tables = lookup();
        let sum = |t: &[u16]| fnv1a(t.iter().flat_map(|e| e.to_le_bytes()));
        assert_eq!(sum(&tables.dc[0]), 0x8259_c819_2f46_74b4);
        assert_eq!(sum(&tables.ac[0]), 0x7c73_d466_eb9e_e334);
        assert_eq!(sum(&tables.dc[1]), 0x45f6_0c35_5dbe_84c6);
        assert_eq!(sum(&tables.ac[1]), 0x94f7_65c0_2a20_aefa);
    }

    /// Same for the colour conversion tables.
    #[test]
    fn colour_tables_match_reference() {
        let all = [
            &COLOUR.cr_to_red,
            &COLOUR.cb_to_blue,
            &COLOUR.cr_to_green,
            &COLOUR.cb_to_green,
            &COLOUR.luma,
        ];
        let sum = fnv1a(
            all.iter()
                .flat_map(|t| t.iter().flat_map(|v| v.to_le_bytes())),
        );
        assert_eq!(sum, 0xbf53_dcea_4680_df28);
    }

    #[test]
    fn to_int32_wraps_like_ecmascript() {
        assert_eq!(wrap_to_i32(f64::NAN), 0);
        assert_eq!(wrap_to_i32(f64::INFINITY), 0);
        assert_eq!(wrap_to_i32(-1.9), -1);
        assert_eq!(wrap_to_i32(2_147_483_648.0), i32::MIN);
        assert_eq!(wrap_to_i32(4_294_967_297.5), 1);
        assert_eq!(wrap_to_i32(-4_294_967_297.5), -1);
    }
}
