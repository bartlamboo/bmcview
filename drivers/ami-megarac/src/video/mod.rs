//! Video decoder for the AMI MegaRAC H5 KVM stream (ASPEED video engine:
//! Huffman-coded 8x8 DCT blocks, vector-quantised palette blocks, and
//! differential frames that only carry the blocks that changed).
//!
//! # Interface
//!
//! ```
//! use bmcview_driver_ami_megarac::video::Decoder;
//!
//! let mut decoder = Decoder::new();
//! // `frame` = the 86-byte frame header exactly as on the wire, followed by
//! // the compressed data (`CompressSize` bytes; extra bytes are ignored).
//! let frame = [0u8; 10];
//! match decoder.decode(&frame) {
//!     Ok(info) => {
//!         // info.width / info.height: picture size; info.resized: the size
//!         // changed (or this is the first picture) and the canvas started
//!         // blank; info.dirty: bounding box of the pixels this frame wrote,
//!         // `None` if it wrote nothing.
//!         let _pixels: &[u8] = decoder.rgba(); // RGBA8, row-major, full picture
//!         let _ = info;
//!     }
//!     Err(_e) => { /* malformed input; the decoder stays usable */ }
//! }
//! ```
//!
//! * The stream is differential: frames must be decoded in order, none
//!   dropped. A fresh decoder needs a full frame first (the BMC sends one at
//!   session start and on request).
//! * Pixels no frame has written yet are `0,0,0,0`; written pixels have
//!   alpha 255.
//! * `decode` never panics and never reads out of bounds, whatever the input.
//!   Input is not validated beyond what memory safety and bounded run time
//!   need: a corrupt but well-sized frame decodes to garbage pixels, exactly
//!   as the vendor's viewer would show it.
//!
//! # Fidelity
//!
//! The acceptance criterion is pixel identity with the vendor's browser
//! decoder, including its quirks:
//!
//! * the Cr contribution to green uses the Cb table (colours are slightly
//!   off compared to BT.601);
//! * a bitstream prefix that is no Huffman code still decodes (see
//!   `tables::build_lookup`);
//! * reads past the end of the data yield zero bits;
//! * the YUV history used by residual ("pass 2") blocks covers only the
//!   first 1 920 000 pixels of the picture and survives resolution changes;
//!   residual blocks beyond it only set alpha;
//! * in 4:2:0 mode pixel rows advance by the unpadded width while a block's
//!   origin uses the padded width, blocks are not clipped at the right edge,
//!   and an 800x600 picture gets only 8 rows for its last block row;
//! * a frame ends when the read position reaches `CompressSize`, checked
//!   after each block. The reader holds two 32-bit words ahead, so blocks
//!   (and an end code) inside the last two words are normally not looked at,
//!   and the end code only ends a frame when at least two words follow it,
//!   as they do in real streams;
//! * a chroma mode byte other than 0 or 1 decodes like 4:2:0 on a block
//!   grid rounded to 8;
//! * a quantisation selector above 7 keeps the base table selected last;
//! * a picture whose size equals the previous picture's size rounded up to
//!   whole blocks keeps the previous row length (see `set_geometry`).
//!
//! Deliberate differences, all outside what a sane stream contains:
//!
//! * a frame with RC4 encryption flagged is rejected (the reference throws
//!   and draws nothing);
//! * a picture larger than [`MAX_DIMENSION`] in either direction, or of zero
//!   size, is rejected;
//! * a 4:4:4 block addressed beyond the right edge of the picture is
//!   rejected (the reference never returns from it);
//! * a frame with `CompressSize == 0` is ignored (the session layer does
//!   not hand those to the reference either).
//!
//! # Verification
//!
//! `tests/it/video_fixtures.rs` compares the full picture after every frame of
//! recorded and generated sequences with the reference decoder's output.
//! The [`Coverage`] counters record which paths a decode took; the test
//! asserts that the fixtures reach every one of them, so there is no path
//! left that would need a "not verified" warning at run time.
//!
//! Wire format and algorithm: `docs/spec/ami-megarac.md` §4.

mod tables;

use std::fmt;
use std::sync::OnceLock;

use tables::{BaseKind, BaseTable, ColourTables, NATURAL_ORDER};

/// Length of the frame header that precedes the compressed data.
pub const HEADER_LEN: usize = 86;

/// Largest accepted picture width or height. Block addresses are 8 bits, so
/// 4:2:0 (16-pixel blocks) can address at most 4096 pixels.
pub const MAX_DIMENSION: u32 = 4096;

/// Pixels covered by the YUV history that residual blocks build on.
const HISTORY_PIXELS: usize = 1600 * 1200;

/// A rectangle in picture pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Result of decoding one frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// The picture size differs from the previous frame's (or there was no
    /// previous frame): the canvas was replaced by a blank one before
    /// decoding.
    pub resized: bool,
    /// Bounding box of every pixel this frame wrote. `None` = nothing
    /// changed. Written does not imply a different value.
    pub dirty: Option<Rect>,
}

/// Why a frame was not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than a frame header.
    TooShort { len: usize },
    /// The header announces more compressed data than was supplied.
    Truncated { announced: usize, available: usize },
    /// Zero-sized picture or larger than [`MAX_DIMENSION`].
    UnsupportedSize { width: u32, height: u32 },
    /// The frame is flagged as RC4-encrypted; not supported (nor by the
    /// vendor's own viewer).
    Encrypted,
    /// A 4:4:4 block is addressed beyond the right edge of the picture. The
    /// picture may be partly updated.
    BlockOutsidePicture { block_x: u32, block_y: u32 },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            DecodeError::TooShort { len } => {
                write!(
                    f,
                    "video frame of {len} bytes is shorter than its {HEADER_LEN}-byte header"
                )
            }
            DecodeError::Truncated {
                announced,
                available,
            } => write!(
                f,
                "video frame announces {announced} bytes of data but carries {available}"
            ),
            DecodeError::UnsupportedSize { width, height } => {
                write!(f, "unsupported video size {width}x{height}")
            }
            DecodeError::Encrypted => write!(f, "encrypted video frames are not supported"),
            DecodeError::BlockOutsidePicture { block_x, block_y } => write!(
                f,
                "video block ({block_x}, {block_y}) lies outside the picture"
            ),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Which code paths a decoder instance has taken. Test instrumentation: the
/// fixture tests assert on it so that "verified" always means "reached by a
/// fixture that was compared with the reference".
#[doc(hidden)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Blocks seen per 4-bit block code.
    pub block_codes: [u64; 16],
    pub frames_444: u64,
    pub frames_420: u64,
    /// Frames whose chroma mode byte is neither 0 nor 1.
    pub frames_other_mode: u64,
    /// DCT blocks (codes 0x0/0x8) per primary quality selector.
    pub primary_selector: [u64; 8],
    /// DCT blocks of the second table pair (codes 0x2/0xA/0x4/0xC) per
    /// advance selector.
    pub advance_selector: [u64; 8],
    /// DCT blocks decoded while "chroma uses the luminance table" was set.
    pub chroma_mapped_blocks: u64,
    /// Frames with a selector outside 0..=7 (tables keep a stale base).
    pub selector_out_of_range: u64,
    pub palette_reused: u64,
    pub palette_set: u64,
    /// Palette blocks in a non-4:4:4 mode.
    pub palette_blocks_subsampled: u64,
    /// Residual blocks in a non-4:4:4 mode (decoded, not drawn).
    pub residual_blocks_subsampled: u64,
    /// Residual pixels outside the YUV history (alpha only).
    pub residual_untracked_pixels: u64,
    /// Residual channel writes suppressed because the value was negative.
    pub residual_negative_channels: u64,
    pub zero_run_16: u64,
    pub end_of_block: u64,
    /// Data units that ended because coefficient 63 was reached.
    pub full_blocks: u64,
    /// Bitstream prefixes that are no Huffman code.
    pub invalid_codes: u64,
    /// Frames in which bits were read past the end of the data.
    pub frames_read_past_end: u64,
    /// Frames that ended on the explicit end code / by running out of data.
    pub ended_by_code: u64,
    pub ended_by_length: u64,
    /// 4:4:4 blocks narrower than 8 pixels (right picture edge).
    pub blocks_clipped_right: u64,
    /// 4:4:4 blocks starting exactly at the right edge (wrap to next row).
    pub blocks_wrapped: u64,
    /// Blocks with at least one pixel row below the picture.
    pub blocks_clipped_bottom: u64,
    /// 4:2:0 blocks drawn with the 8-row special case.
    pub half_height_blocks: u64,
    /// Frames whose block grid (destination size) differs from the picture.
    pub frames_grid_differs: u64,
    /// Block index wrapped from the last grid row back to the top.
    pub grid_wraps: u64,
    pub resizes: u64,
    /// Frames laid out with the previous picture's size (see `set_geometry`).
    pub frames_stale_layout: u64,
}

impl Coverage {
    /// Add the counts of another decoder instance.
    pub fn add(&mut self, other: &Coverage) {
        for (a, b) in self.block_codes.iter_mut().zip(other.block_codes) {
            *a += b;
        }
        for (a, b) in self.primary_selector.iter_mut().zip(other.primary_selector) {
            *a += b;
        }
        for (a, b) in self.advance_selector.iter_mut().zip(other.advance_selector) {
            *a += b;
        }
        self.frames_444 += other.frames_444;
        self.frames_420 += other.frames_420;
        self.frames_other_mode += other.frames_other_mode;
        self.chroma_mapped_blocks += other.chroma_mapped_blocks;
        self.selector_out_of_range += other.selector_out_of_range;
        self.palette_reused += other.palette_reused;
        self.palette_set += other.palette_set;
        self.palette_blocks_subsampled += other.palette_blocks_subsampled;
        self.residual_blocks_subsampled += other.residual_blocks_subsampled;
        self.residual_untracked_pixels += other.residual_untracked_pixels;
        self.residual_negative_channels += other.residual_negative_channels;
        self.zero_run_16 += other.zero_run_16;
        self.end_of_block += other.end_of_block;
        self.full_blocks += other.full_blocks;
        self.invalid_codes += other.invalid_codes;
        self.frames_read_past_end += other.frames_read_past_end;
        self.ended_by_code += other.ended_by_code;
        self.ended_by_length += other.ended_by_length;
        self.blocks_clipped_right += other.blocks_clipped_right;
        self.blocks_wrapped += other.blocks_wrapped;
        self.blocks_clipped_bottom += other.blocks_clipped_bottom;
        self.half_height_blocks += other.half_height_blocks;
        self.frames_grid_differs += other.frames_grid_differs;
        self.grid_wraps += other.grid_wraps;
        self.resizes += other.resizes;
        self.frames_stale_layout += other.frames_stale_layout;
    }
}

struct Lookups {
    dc: [Vec<u16>; 2],
    ac: [Vec<u16>; 2],
    colour: ColourTables,
}

fn lookups() -> &'static Lookups {
    static LOOKUPS: OnceLock<Lookups> = OnceLock::new();
    LOOKUPS.get_or_init(|| Lookups {
        dc: [
            tables::build_lookup(&tables::DC_LUMA),
            tables::build_lookup(&tables::DC_CHROMA),
        ],
        ac: [
            tables::build_lookup(&tables::AC_LUMA),
            tables::build_lookup(&tables::AC_CHROMA),
        ],
        colour: ColourTables::new(),
    })
}

/// The fields of the frame header the decoder uses.
struct Header {
    width: u32,
    height: u32,
    grid_width: u32,
    grid_height: u32,
    selector: u8,
    chroma_mapping: u8,
    advance_selector: u8,
    encrypted: bool,
    chroma_mode: u8,
    data_len: usize,
}

impl Header {
    fn parse(h: &[u8; HEADER_LEN]) -> Self {
        let u16_at = |o: usize| u32::from(u16::from_le_bytes([h[o], h[o + 1]]));
        Header {
            width: u16_at(4),
            height: u16_at(6),
            grid_width: u16_at(13),
            grid_height: u16_at(15),
            selector: h[44],
            chroma_mapping: h[45],
            advance_selector: h[47],
            encrypted: h[53] == 1,
            chroma_mode: h[55],
            data_len: u32::from_le_bytes([h[69], h[70], h[71], h[72]]) as usize,
        }
    }
}

/// MSB-first reader over little-endian 32-bit words. `cur` always holds the
/// next 32 bits of the stream; `next` holds `fill` further bits, left
/// aligned. Words past the end of the data read as zero.
struct Bits<'a> {
    data: &'a [u8],
    words: usize,
    /// Index of the next word to load.
    index: usize,
    cur: u32,
    next: u32,
    fill: u32,
    past_end: bool,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut bits = Bits {
            data,
            words: data.len() / 4,
            index: 2,
            cur: 0,
            next: 0,
            fill: 32,
            past_end: false,
        };
        bits.cur = bits.word(0);
        bits.next = bits.word(1);
        bits
    }

    fn word(&mut self, i: usize) -> u32 {
        if i < self.words {
            match self.data.get(i * 4..i * 4 + 4) {
                Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
                _ => 0,
            }
        } else {
            self.past_end = true;
            0
        }
    }

    /// The next `k` bits (1..=31) without consuming them.
    #[inline]
    fn peek(&self, k: u32) -> u32 {
        self.cur.wrapping_shr(32u32.wrapping_sub(k))
    }

    /// Consume `k` bits, 0..=27. All shifts use the count modulo 32, which
    /// makes `k == 0` merge `next` into `cur`; the reference decoder does
    /// exactly that on the one bitstream prefix that maps to length 0.
    #[inline]
    fn skip(&mut self, k: u32) {
        let up = 32u32.wrapping_sub(k);
        if k >= self.fill {
            let w = self.word(self.index);
            self.index += 1;
            let spill = k - self.fill;
            self.cur =
                self.cur.wrapping_shl(k) | (self.next | w.wrapping_shr(self.fill)).wrapping_shr(up);
            self.next = (w & u32::MAX.wrapping_shr(spill)).wrapping_shl(spill);
            self.fill = 32 + self.fill - k;
        } else {
            self.cur = self.cur.wrapping_shl(k) | self.next.wrapping_shr(up);
            self.next = self.next.wrapping_shl(k);
            self.fill -= k;
        }
    }

    /// Read a `k`-bit (1..=16) magnitude-coded signed value.
    #[inline]
    fn signed(&mut self, k: u32) -> i32 {
        let mut v = self.peek(k) as i32;
        if v & (1 << (k - 1)) == 0 {
            v += 1 - (1 << k);
        }
        self.skip(k);
        v
    }
}

/// Bounding box accumulator over linear pixel spans.
#[derive(Default)]
struct Dirty {
    any: bool,
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
}

impl Dirty {
    fn add(&mut self, x0: u32, x1: u32, y0: u32, y1: u32) {
        if self.any {
            self.x0 = self.x0.min(x0);
            self.x1 = self.x1.max(x1);
            self.y0 = self.y0.min(y0);
            self.y1 = self.y1.max(y1);
        } else {
            *self = Dirty {
                any: true,
                x0,
                x1,
                y0,
                y1,
            };
        }
    }

    /// Record `count` written pixels starting at linear pixel index `start`
    /// of a picture `width` wide holding `total` pixels.
    fn span(&mut self, start: usize, count: usize, width: usize, total: usize) {
        let end = start.saturating_add(count).min(total);
        if start >= end || width == 0 {
            return;
        }
        let (y0, x0) = (start / width, start % width);
        let (y1, x1) = ((end - 1) / width, (end - 1) % width);
        if y0 == y1 {
            self.add(x0 as u32, x1 as u32, y0 as u32, y0 as u32);
        } else {
            self.add(0, width as u32 - 1, y0 as u32, y1 as u32);
        }
    }

    fn rect(&self) -> Option<Rect> {
        self.any.then(|| Rect {
            x: self.x0,
            y: self.y0,
            width: self.x1 - self.x0 + 1,
            height: self.y1 - self.y0 + 1,
        })
    }
}

/// Stateful decoder for one video session.
pub struct Decoder {
    /// Picture size as announced (not padded).
    width: u32,
    height: u32,
    /// Size the block positions are computed with. Normally the picture
    /// size; see `set_geometry` for when it is not.
    layout_width: u32,
    layout_height: u32,
    /// Layout size rounded up to the block size.
    padded_width: u32,
    padded_height: u32,
    /// Size of the block grid in pixels (destination size, rounded up).
    grid_width: u32,
    grid_height: u32,
    /// Chroma mode byte of the last frame: 0 = 4:4:4, 1 = 4:2:0.
    chroma_mode: u8,
    canvas: Vec<u8>,

    /// Y, Cb, Cr of the first `HISTORY_PIXELS` pixels by linear index, as
    /// left by the last DCT or palette block that covered them.
    history: Vec<[u8; 3]>,

    /// Dequantisers: primary luminance, primary chrominance, advance
    /// luminance, advance chrominance.
    dequant: [[i32; 64]; 4],
    tables_valid: bool,
    selector: u8,
    advance_selector: u8,
    chroma_mapping: u8,
    /// Base tables most recently selected with an in-range selector; an
    /// out-of-range selector leaves them in place.
    last_luma_base: Option<BaseTable>,
    last_chroma_base: Option<BaseTable>,

    /// Palette: four packed Y<<16 | Cb<<8 | Cr colours and the slot order.
    palette: [u32; 4],
    palette_slot: [u8; 4],

    /// Decoded samples of the block in progress: up to six 8x8 units. It
    /// persists across blocks and frames, and some odd paths read stale
    /// parts of it.
    samples: [u8; 768],

    coverage: Coverage,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-frame decoding state.
struct Pass<'a> {
    bits: Bits<'a>,
    block_x: u32,
    block_y: u32,
    /// DC predictors: Y, Cb, Cr.
    dc: [i16; 3],
    dirty: Dirty,
}

impl Decoder {
    pub fn new() -> Self {
        Decoder {
            width: 0,
            height: 0,
            layout_width: 0,
            layout_height: 0,
            padded_width: 0,
            padded_height: 0,
            grid_width: 0,
            grid_height: 0,
            chroma_mode: 0,
            canvas: Vec::new(),
            history: vec![[0; 3]; HISTORY_PIXELS],
            dequant: [[0; 64]; 4],
            tables_valid: false,
            selector: 0,
            advance_selector: 0,
            chroma_mapping: 0,
            last_luma_base: None,
            last_chroma_base: None,
            palette: [0x00_80_80, 0xFF_80_80, 0x80_80_80, 0xC0_80_80],
            palette_slot: [0, 1, 2, 3],
            samples: [0; 768],
            coverage: Coverage::default(),
        }
    }

    /// Picture width in pixels; 0 before the first frame.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Picture height in pixels; 0 before the first frame.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Full picture after the last decode, RGBA8, row-major,
    /// `width * height * 4` bytes.
    pub fn rgba(&self) -> &[u8] {
        &self.canvas
    }

    /// Code paths taken so far (test instrumentation).
    #[doc(hidden)]
    pub fn coverage(&self) -> &Coverage {
        &self.coverage
    }

    /// Decode one frame: the 86-byte frame header exactly as on the wire,
    /// followed by the compressed data.
    ///
    /// On error the decoder remains usable. The picture is untouched, except
    /// that [`DecodeError::Encrypted`] still takes over a new picture size
    /// (blank canvas) and [`DecodeError::BlockOutsidePicture`] leaves the
    /// blocks decoded before it in place.
    pub fn decode(&mut self, frame: &[u8]) -> Result<Frame, DecodeError> {
        let Some((head, body)) = frame.split_first_chunk::<HEADER_LEN>() else {
            return Err(DecodeError::TooShort { len: frame.len() });
        };
        let header = Header::parse(head);
        let Some(data) = body.get(..header.data_len) else {
            return Err(DecodeError::Truncated {
                announced: header.data_len,
                available: body.len(),
            });
        };
        if data.is_empty() {
            return Ok(Frame {
                width: self.width,
                height: self.height,
                resized: false,
                dirty: None,
            });
        }
        if header.width == 0
            || header.height == 0
            || header.width > MAX_DIMENSION
            || header.height > MAX_DIMENSION
        {
            return Err(DecodeError::UnsupportedSize {
                width: header.width,
                height: header.height,
            });
        }
        let resized = self.set_geometry(&header);
        if header.encrypted {
            return Err(DecodeError::Encrypted);
        }
        self.select_tables(&header);

        let mut pass = Pass {
            bits: Bits::new(data),
            block_x: 0,
            block_y: 0,
            dc: [0; 3],
            dirty: Dirty::default(),
        };
        let outcome = self.decode_blocks(&mut pass, data.len());
        if pass.bits.past_end {
            self.coverage.frames_read_past_end += 1;
        }
        outcome?;
        Ok(Frame {
            width: self.width,
            height: self.height,
            resized,
            dirty: pass.dirty.rect(),
        })
    }

    /// Take over the frame's geometry; returns whether the canvas was
    /// replaced.
    ///
    /// The reference decoder compares the announced size with its stored
    /// *padded* size and keeps its layout when they are equal. A picture
    /// whose size equals the previous picture's padded size (say 1024x768
    /// after 1020x764) is therefore still laid out with the old row length
    /// and pixel count. Reproduced as is.
    fn set_geometry(&mut self, header: &Header) -> bool {
        let block = if header.chroma_mode == 1 { 16 } else { 8 };
        let round_up = |v: u32| v.div_ceil(block) * block;
        let resized =
            self.canvas.is_empty() || (self.width, self.height) != (header.width, header.height);
        self.width = header.width;
        self.height = header.height;
        if (self.padded_width, self.padded_height, self.chroma_mode)
            != (header.width, header.height, header.chroma_mode)
        {
            self.layout_width = header.width;
            self.layout_height = header.height;
            self.padded_width = round_up(header.width);
            self.padded_height = round_up(header.height);
        }
        if (self.layout_width, self.layout_height) != (self.width, self.height) {
            self.coverage.frames_stale_layout += 1;
        }
        self.grid_width = round_up(header.grid_width);
        self.grid_height = round_up(header.grid_height);
        self.chroma_mode = header.chroma_mode;
        if resized {
            let len = header.width as usize * header.height as usize * 4;
            self.canvas.clear();
            self.canvas.resize(len, 0);
            self.coverage.resizes += 1;
        }
        match header.chroma_mode {
            0 => self.coverage.frames_444 += 1,
            1 => self.coverage.frames_420 += 1,
            _ => self.coverage.frames_other_mode += 1,
        }
        if (header.grid_width, header.grid_height) != (header.width, header.height) {
            self.coverage.frames_grid_differs += 1;
        }
        resized
    }

    /// Rebuild the four dequantisers when the header's selection changed.
    fn select_tables(&mut self, header: &Header) {
        if header.selector > 7 || header.advance_selector > 7 {
            self.coverage.selector_out_of_range += 1;
        }
        if self.tables_valid
            && self.selector == header.selector
            && self.advance_selector == header.advance_selector
            && self.chroma_mapping == header.chroma_mapping
        {
            return;
        }
        self.selector = header.selector;
        self.advance_selector = header.advance_selector;
        self.chroma_mapping = header.chroma_mapping;
        self.tables_valid = true;

        let chroma_kind = if header.chroma_mapping == 1 {
            BaseKind::Luma
        } else {
            BaseKind::Chroma
        };
        // Order matters: an out-of-range selector reuses whatever base table
        // of that family was selected last, across the two pairs.
        for (pair, selector) in [(0usize, header.selector), (2, header.advance_selector)] {
            if selector <= 7 {
                self.last_luma_base = Some(BaseTable {
                    kind: BaseKind::Luma,
                    selector,
                });
            }
            self.dequant[pair] = tables::dequantiser(self.last_luma_base);
            if selector <= 7 {
                self.last_chroma_base = Some(BaseTable {
                    kind: chroma_kind,
                    selector,
                });
            }
            self.dequant[pair + 1] = tables::dequantiser(self.last_chroma_base);
        }
    }

    fn decode_blocks(&mut self, pass: &mut Pass<'_>, data_len: usize) -> Result<(), DecodeError> {
        loop {
            let code = pass.bits.cur >> 28;
            if let Some(n) = self.coverage.block_codes.get_mut(code as usize) {
                *n += 1;
            }
            if code == 0x9 {
                self.coverage.ended_by_code += 1;
                return Ok(());
            }
            if code & 0x8 != 0 && code != 0xB {
                // Explicit block address: the encoder skipped unchanged blocks.
                pass.block_x = (pass.bits.cur >> 20) & 0xFF;
                pass.block_y = (pass.bits.cur >> 12) & 0xFF;
                pass.bits.skip(20);
            } else if code == 0x1 || code == 0x3 || code == 0xB {
                pass.bits.skip(3);
            } else {
                pass.bits.skip(4);
            }
            match code & 0x7 {
                0x0 => self.dct_block(pass, 0)?,
                0x4 => self.dct_block(pass, 2)?,
                0x2 => self.residual_block(pass),
                0x5 => self.palette_block(pass, 1)?,
                0x6 => self.palette_block(pass, 2)?,
                0x7 => self.palette_block(pass, 4)?,
                _ => {} // 0x1, 0x3, 0xB: no payload
            }
            self.advance_block(pass);
            // The end condition compares the word index with the data length
            // in (fractional) words, after at least one block.
            if pass.bits.index.saturating_mul(4) >= data_len {
                self.coverage.ended_by_length += 1;
                return Ok(());
            }
        }
    }

    /// Step to the next block in raster order of the block grid.
    fn advance_block(&mut self, pass: &mut Pass<'_>) {
        // 4:4:4 grids are multiples of 8. Any other mode steps by 16; for
        // mode bytes above 1 the grid is only a multiple of 8, hence the
        // multiplied comparison.
        let block = if self.chroma_mode == 0 { 8 } else { 16 };
        pass.block_x = pass.block_x.wrapping_add(1);
        if pass.block_x.saturating_mul(block) >= self.grid_width {
            pass.block_y = pass.block_y.wrapping_add(1);
            if pass.block_y.saturating_mul(block) >= self.grid_height {
                pass.block_y = 0;
                self.coverage.grid_wraps += 1;
            }
            pass.block_x = 0;
        }
    }

    /// One Huffman-coded 8x8 unit, dequantised and inverse transformed into
    /// `samples[offset..offset + 64]`.
    fn data_unit(
        &mut self,
        pass: &mut Pass<'_>,
        chroma: bool,
        predictor: usize,
        dequant: usize,
        offset: usize,
    ) {
        let lut = lookups();
        let set = usize::from(chroma);
        let mut coef = [0i16; 64];

        let entry = lookup(&lut.dc[set], pass.bits.cur);
        let (len, size) = (u32::from(entry & 0xFF), u32::from(entry >> 8));
        self.note_code(&pass.bits, len, &tables_spec(false, chroma));
        pass.bits.skip(len);
        if let Some(dc) = pass.dc.get_mut(predictor) {
            if size != 0 {
                *dc = (i32::from(*dc) + pass.bits.signed(size)) as i16;
            }
            coef[0] = *dc;
        }

        let mut k = 1usize;
        loop {
            let entry = lookup(&lut.ac[set], pass.bits.cur);
            let (len, symbol) = (u32::from(entry & 0xFF), u32::from(entry >> 8));
            self.note_code(&pass.bits, len, &tables_spec(true, chroma));
            pass.bits.skip(len);
            let (run, size) = ((symbol >> 4) as usize, symbol & 0xF);
            if size == 0 {
                if run != 15 {
                    self.coverage.end_of_block += 1;
                    break;
                }
                self.coverage.zero_run_16 += 1;
                k += 16;
            } else {
                k += run;
                let value = pass.bits.signed(size) as i16;
                let at = NATURAL_ORDER.get(k).copied().unwrap_or(63);
                if let Some(c) = coef.get_mut(usize::from(at)) {
                    *c = value;
                }
                k += 1;
            }
            if k >= 64 {
                self.coverage.full_blocks += 1;
                break;
            }
        }

        let Some(q) = self.dequant.get(dequant) else {
            return;
        };
        if let Some(out) = self
            .samples
            .get_mut(offset..offset + 64)
            .and_then(|s| <&mut [u8; 64]>::try_from(s).ok())
        {
            inverse_dct(&coef, q, out);
        }
    }

    fn note_code(&mut self, bits: &Bits<'_>, len: u32, spec: &tables::HuffSpec) {
        // A valid code of length `len` exists iff the prefix decodes
        // canonically; cheap check only for the two lengths that can be
        // invalid (0, and the table's longest).
        if len == 0 || (len >= 9 && !is_valid_code(spec, bits.cur >> 16, len)) {
            self.coverage.invalid_codes += 1;
        }
    }

    /// DCT block (block codes 0x0/0x8 with `pair == 0`, 0x4/0xC with
    /// `pair == 2`).
    fn dct_block(&mut self, pass: &mut Pass<'_>, pair: usize) -> Result<(), DecodeError> {
        let sel = if pair == 0 {
            self.coverage
                .primary_selector
                .get_mut(usize::from(self.selector))
        } else {
            self.coverage
                .advance_selector
                .get_mut(usize::from(self.advance_selector))
        };
        if let Some(n) = sel {
            *n += 1;
        }
        if self.chroma_mapping == 1 {
            self.coverage.chroma_mapped_blocks += 1;
        }
        self.data_unit(pass, false, 0, pair, 0);
        if self.chroma_mode == 1 {
            self.data_unit(pass, false, 0, pair, 64);
            self.data_unit(pass, false, 0, pair, 128);
            self.data_unit(pass, false, 0, pair, 192);
            self.data_unit(pass, true, 1, pair + 1, 256);
            self.data_unit(pass, true, 2, pair + 1, 320);
        } else {
            self.data_unit(pass, true, 1, pair + 1, 64);
            self.data_unit(pass, true, 2, pair + 1, 128);
        }
        self.paint(pass)
    }

    /// Residual block (codes 0x2/0xA): a DCT-coded correction added to the
    /// YUV history. Always three units, whatever the chroma mode.
    fn residual_block(&mut self, pass: &mut Pass<'_>) {
        if let Some(n) = self
            .coverage
            .advance_selector
            .get_mut(usize::from(self.advance_selector))
        {
            *n += 1;
        }
        if self.chroma_mapping == 1 {
            self.coverage.chroma_mapped_blocks += 1;
        }
        self.data_unit(pass, false, 0, 2, 0);
        self.data_unit(pass, true, 1, 3, 64);
        self.data_unit(pass, true, 2, 3, 128);
        if self.chroma_mode != 0 {
            self.coverage.residual_blocks_subsampled += 1;
            return;
        }

        let lut = &lookups().colour;
        let width = self.layout_width as usize;
        let canvas_width = self.width as usize;
        let total = (width * self.layout_height as usize).min(self.canvas.len() / 4);
        let px = pass.block_x as usize * 8;
        let mut pos = pass.block_y as usize * 8 * width + px;
        // Columns: up to the right edge; a block starting exactly on the
        // edge is 8 wide (and wraps), one starting beyond it is empty.
        let cols = match width as i64 - px as i64 {
            0 => 8,
            t if t >= 8 => 8,
            t if t < 0 => 0,
            t => t as usize,
        };
        for row in 0..8usize {
            let end = (pos + cols).min(total);
            if pos < end {
                pass.dirty.span(pos, end - pos, canvas_width, total);
            }
            for col in 0..cols {
                let pix = pos + col;
                if pix >= total {
                    break;
                }
                let Some(out) = self.canvas.get_mut(pix * 4..pix * 4 + 4) else {
                    break;
                };
                if let Some(&[y0, cb0, cr0]) = self.history.get(pix) {
                    let m = row * 8 + col;
                    let delta = |base: u8, at: usize| {
                        (i32::from(base) + i32::from(self.samples[at]) - 128).clamp(0, 255) as usize
                    };
                    let y = delta(y0, m);
                    let cb = delta(cb0, m + 64);
                    let cr = delta(cr0, m + 128);
                    let r = lut.luma[y] + lut.cr_to_r[cr];
                    let g = lut.luma[y] + lut.cb_to_g[cb] + lut.cr_to_g[cr];
                    let b = lut.luma[y] + lut.cb_to_b[cb];
                    // A negative channel keeps its old value.
                    for (o, v) in out.iter_mut().zip([r, g, b]) {
                        if v >= 0 {
                            *o = v.min(255) as u8;
                        } else {
                            self.coverage.residual_negative_channels += 1;
                        }
                    }
                } else {
                    self.coverage.residual_untracked_pixels += 1;
                }
                out[3] = 0xFF;
            }
            pos += width;
        }
    }

    /// Palette block (codes 0x5..0x7 / 0xD..0xF) with 1, 2 or 4 colours.
    fn palette_block(&mut self, pass: &mut Pass<'_>, colours: usize) -> Result<(), DecodeError> {
        for i in 0..colours {
            let cur = pass.bits.cur;
            let slot = ((cur >> 29) & 3) as u8;
            if let Some(s) = self.palette_slot.get_mut(i) {
                *s = slot;
            }
            if cur >> 31 == 0 {
                self.coverage.palette_reused += 1;
                pass.bits.skip(3);
            } else {
                self.coverage.palette_set += 1;
                if let Some(c) = self.palette.get_mut(usize::from(slot)) {
                    *c = (cur >> 5) & 0xFF_FFFF;
                }
                pass.bits.skip(27);
            }
        }
        let index_bits = match colours {
            1 => 0,
            2 => 1,
            _ => 2,
        };
        for p in 0..64usize {
            let which = if index_bits == 0 {
                0
            } else {
                let v = pass.bits.peek(index_bits) as usize;
                pass.bits.skip(index_bits);
                v
            };
            let slot = self.palette_slot.get(which).copied().unwrap_or(0);
            let colour = self.palette.get(usize::from(slot)).copied().unwrap_or(0);
            self.samples[p] = (colour >> 16) as u8;
            self.samples[p + 64] = (colour >> 8) as u8;
            self.samples[p + 128] = colour as u8;
        }
        if self.chroma_mode != 0 {
            self.coverage.palette_blocks_subsampled += 1;
        }
        self.paint(pass)
    }

    /// Convert `samples` to RGB at the current block position.
    fn paint(&mut self, pass: &mut Pass<'_>) -> Result<(), DecodeError> {
        let lut = &lookups().colour;
        let width = self.layout_width as usize;
        let canvas_width = self.width as usize;
        let canvas_total = self.canvas.len() / 4;
        let rgb = |y: u8, cb: u8, cr: u8| -> [u8; 4] {
            let (y, cb, cr) = (usize::from(y), usize::from(cb), usize::from(cr));
            let r = lut.luma[y] + lut.cr_to_r[cr];
            let g = lut.luma[y] + lut.cb_to_g[cb] + lut.cr_to_g[cr];
            let b = lut.luma[y] + lut.cb_to_b[cb];
            [
                r.clamp(0, 255) as u8,
                g.clamp(0, 255) as u8,
                b.clamp(0, 255) as u8,
                0xFF,
            ]
        };

        if self.chroma_mode == 0 {
            let px = pass.block_x as usize * 8;
            let py = pass.block_y as usize * 8;
            let cols = match width as i64 - px as i64 {
                0 => {
                    self.coverage.blocks_wrapped += 1;
                    8
                }
                t if t >= 8 => 8,
                t if t < 0 => {
                    return Err(DecodeError::BlockOutsidePicture {
                        block_x: pass.block_x,
                        block_y: pass.block_y,
                    });
                }
                t => {
                    self.coverage.blocks_clipped_right += 1;
                    t as usize
                }
            };
            if py + 8 > self.layout_height as usize {
                self.coverage.blocks_clipped_bottom += 1;
            }
            let total = (width * self.layout_height as usize).min(canvas_total);
            let mut pos = py * width + px;
            for row in 0..8usize {
                pass.dirty.span(pos, cols, canvas_width, total);
                for col in 0..cols {
                    let pix = pos + col;
                    let m = row * 8 + col;
                    let (y, cb, cr) =
                        (self.samples[m], self.samples[m + 64], self.samples[m + 128]);
                    // The history is kept even for pixels below the picture.
                    if let Some(h) = self.history.get_mut(pix) {
                        *h = [y, cb, cr];
                    }
                    if pix < total
                        && let Some(out) = self.canvas.get_mut(pix * 4..pix * 4 + 4)
                    {
                        out.copy_from_slice(&rgb(y, cb, cr));
                    }
                }
                pos += width;
            }
        } else {
            // 16x16: four luminance units (2x2), chrominance at half
            // resolution. Not clipped at the right edge; rows advance by the
            // unpadded width from an origin computed with the padded width.
            let px = pass.block_x as usize * 16;
            let py = pass.block_y as usize * 16;
            let rows = if self.padded_height == 608 && pass.block_y == 37 {
                self.coverage.half_height_blocks += 1;
                8
            } else {
                16
            };
            if py + rows > self.layout_height as usize {
                self.coverage.blocks_clipped_bottom += 1;
            }
            let mut pos = py * self.padded_width as usize + px;
            for row in 0..rows {
                pass.dirty.span(pos, 16, canvas_width, canvas_total);
                for col in 0..16usize {
                    let pix = pos + col;
                    let unit = (row / 8) * 2 + col / 8;
                    let y = self.samples[unit * 64 + (row % 8) * 8 + col % 8];
                    let c = (row / 2) * 8 + col / 2;
                    let (cb, cr) = (self.samples[256 + c], self.samples[320 + c]);
                    if let Some(out) = self.canvas.get_mut(pix * 4..pix * 4 + 4) {
                        out.copy_from_slice(&rgb(y, cb, cr));
                    }
                }
                pos += width;
            }
        }
        Ok(())
    }
}

#[inline]
fn lookup(table: &[u16], cur: u32) -> u16 {
    table.get((cur >> 16) as usize).copied().unwrap_or(0)
}

fn tables_spec(ac: bool, chroma: bool) -> tables::HuffSpec {
    match (ac, chroma) {
        (false, false) => tables::DC_LUMA,
        (false, true) => tables::DC_CHROMA,
        (true, false) => tables::AC_LUMA,
        (true, true) => tables::AC_CHROMA,
    }
}

/// Whether the top `len` bits of the 16-bit `prefix` are a code of `spec`.
fn is_valid_code(spec: &tables::HuffSpec, prefix: u32, len: u32) -> bool {
    let mut code = 0u32;
    for l in 1..=len.min(16) {
        let count = u32::from(spec.counts[l as usize - 1]);
        if l == len {
            let got = prefix >> (16 - len);
            return got >= code && got < code + count;
        }
        code = (code + count) << 1;
    }
    false
}

/// Scaled integer inverse DCT (AAN "fast" variant with 8-bit constants).
/// All arithmetic wraps at 32 bits; the output is level-shifted and limited.
fn inverse_dct(coef: &[i16; 64], q: &[i32; 64], out: &mut [u8; 64]) {
    const C_1_082: i32 = 277;
    const C_1_414: i32 = 362;
    const C_1_847: i32 = 473;
    const C_2_613: i32 = 669;
    #[inline(always)]
    fn mul(a: i32, c: i32) -> i32 {
        a.wrapping_mul(c) >> 8
    }
    #[inline(always)]
    fn butterfly(v: [i32; 8]) -> [i32; 8] {
        // v = inputs 0..7 of one column/row.
        let t10 = v[0].wrapping_add(v[4]);
        let t11 = v[0].wrapping_sub(v[4]);
        let t13 = v[2].wrapping_add(v[6]);
        let t12 = mul(v[2].wrapping_sub(v[6]), C_1_414).wrapping_sub(t13);
        let e0 = t10.wrapping_add(t13);
        let e3 = t10.wrapping_sub(t13);
        let e1 = t11.wrapping_add(t12);
        let e2 = t11.wrapping_sub(t12);

        let z13 = v[5].wrapping_add(v[3]);
        let z10 = v[5].wrapping_sub(v[3]);
        let z11 = v[1].wrapping_add(v[7]);
        let z12 = v[1].wrapping_sub(v[7]);
        let o7 = z11.wrapping_add(z13);
        let t11 = mul(z11.wrapping_sub(z13), C_1_414);
        let z5 = mul(z10.wrapping_add(z12), C_1_847);
        let t10 = mul(z12, C_1_082).wrapping_sub(z5);
        let t12 = mul(z10, -C_2_613).wrapping_add(z5);
        let o6 = t12.wrapping_sub(o7);
        let o5 = t11.wrapping_sub(o6);
        let o4 = t10.wrapping_add(o5);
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
    // Dequantise: the 64-bit product is truncated to 32 bits before the shift.
    #[inline(always)]
    fn dq(q: i32, c: i16) -> i32 {
        ((i64::from(q) * i64::from(c)) as i32) >> 16
    }

    let mut work = [0i32; 64];
    for col in 0..8 {
        let ac_zero = (1..8).all(|r| coef[col + r * 8] == 0);
        if ac_zero {
            let dc = dq(q[col], coef[col]);
            for r in 0..8 {
                work[col + r * 8] = dc;
            }
            continue;
        }
        let mut v = [0i32; 8];
        for (r, x) in v.iter_mut().enumerate() {
            *x = dq(q[col + r * 8], coef[col + r * 8]);
        }
        for (r, x) in butterfly(v).into_iter().enumerate() {
            work[col + r * 8] = x;
        }
    }
    for row in 0..8 {
        let mut v = [0i32; 8];
        v.copy_from_slice(&work[row * 8..row * 8 + 8]);
        for (c, x) in butterfly(v).into_iter().enumerate() {
            out[row * 8 + c] = tables::idct_limit(x >> 3);
        }
    }
}
