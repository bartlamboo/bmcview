//! DVC video decoder (Avocent "Dambrackas Video Compression") for the iDRAC8
//! console video channel. Protocol: `docs/spec/dell-idrac8.md`, section Video.
//!
//! # Interface
//!
//! ```
//! use bmcview_driver_dell_idrac8::video::Decoder;
//!
//! let mut dec = Decoder::new();
//! // One 1x1 refresh frame, 15-bit colour, one literal red pixel.
//! let packet = [
//!     b'V', b'I', b'D', b'S', 0x00, 0x81, 0x00, 0x16, 0, 0, 0, 0, // magic, kind, length, user
//!     0x00, 0x01, 0x00, 0x01, 0x07, 0, 0, 0, // height, width, flags, reserved
//!     0xfc, 0x00, // payload
//! ];
//! let frame = dec.feed(&packet).unwrap().unwrap();
//! assert_eq!((frame.width, frame.height, frame.resized), (1, 1, true));
//! assert_eq!(dec.rgba(), &[248, 0, 0, 255]);
//! ```
//!
//! * [`Decoder::feed`] takes one complete packet of the video channel, header
//!   included: a video packet (`VIDS` / `VID `) or the colour-depth control
//!   packet (`BEEF`, kind `0x8204`). Packets must be fed in wire order; the
//!   stream is differential.
//! * `Ok(None)`: the picture did not change. `Ok(Some(frame))`: it did;
//!   `frame.dirty` bounds every pixel this call wrote, `frame.resized` says the
//!   picture was re-created (then blank where `dirty` does not cover it).
//! * [`Decoder::rgba`] is the whole picture, RGBA8, row-major. A pixel that was
//!   never drawn since the last resize is `0,0,0,0` (alpha 0), exactly like
//!   the reference; every drawn pixel has alpha 255.
//!
//! # Fidelity
//!
//! The behaviour is that of the decoder the BMC itself serves to browsers,
//! including what that decoder does with malformed data where it stays
//! well-defined (reads past the end of the data yield 0, writes outside the
//! picture are dropped, run lengths wrap at 32 bits). This matters because a
//! differential stream cannot be resynchronised: guessing differently from the
//! reference on one odd command corrupts every later frame. The equality is
//! proven by `tests/it/dvc_corpus.rs` against recorded reference output.
//!
//! Where the reference throws, or carlo's browser adapter refuses a packet,
//! `feed` returns a [`DecodeError`]; see the variants for the state afterwards.
//! Nothing here panics or reads out of bounds, whatever the input.
//!
//! One deliberate difference: the reference's two-colour command searches
//! backwards for its second colour without limit, which makes a hostile or
//! corrupt frame cost (pixels x frame bytes) steps. Here a frame gets
//! [`SERIES_SCAN_PER_PIXEL`] x pixels of that search, then
//! [`DecodeError::TooExpensive`].
//!
//! No byte from a real iDRAC8 has been through this decoder: the proof is
//! against the reference decoder on synthetic streams (see the spec).

use std::sync::atomic::{AtomicU64, Ordering};

pub use bmcview_driver_api::Rect;

/// Largest picture edge accepted (carlo's limit around the reference decoder).
pub const MAX_EDGE: u32 = 4096;

/// Work limit of one frame: pixels looked at while searching for the second
/// colour of two-colour commands, per pixel of the picture. See
/// [`DecodeError::TooExpensive`].
pub const SERIES_SCAN_PER_PIXEL: u64 = 64;

const HEADER_LEN: usize = 20;

const FLAG_START: u8 = 0x01;
const FLAG_END: u8 = 0x02;
const FLAG_REFRESH: u8 = 0x04;
const FLAG_BLOCK_START: u8 = 0x10;

const KIND_COLOR_DEPTH: u16 = 0x8204;

/// What one [`Decoder::feed`] call changed in the picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// The picture was re-created by this packet (new size, contents blank
    /// except for `dirty`).
    pub resized: bool,
    /// Bounding box of the pixels written by this packet; `None` when none
    /// were (a bare resize).
    pub dirty: Option<Rect>,
}

/// Why a packet was not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than its header (8 bytes for any packet, 20 for video).
    /// Decoder state is untouched.
    TooShort { len: usize },
    /// A video packet of a kind the reference adapter does not decode.
    /// Decoder state is untouched.
    UnsupportedKind { kind: u16 },
    /// The colour depth announced by the BMC is none the decoder knows; the
    /// packet is dropped, as the reference does (silently). The picture is
    /// untouched and later packets decode normally once the depth is valid.
    UnsupportedDepth { depth: u8 },
    /// A picture size of 0 or above [`MAX_EDGE`]. The reference ends up in an
    /// inconsistent state here; this decoder instead drops the picture
    /// (`width() == height() == 0`) and waits for the next refresh frame. The
    /// colour-depth settings are kept. The caller should request a full frame.
    InvalidResolution { width: u32, height: u32 },
    /// A frame whose two-colour commands made the decoder search back through
    /// more than [`SERIES_SCAN_PER_PIXEL`] times the picture. The reference
    /// has no such limit (it would decode on, for minutes); no stream a
    /// console can plausibly produce comes near it. The frame is abandoned
    /// half-drawn, so the picture is dropped as for `InvalidResolution`.
    TooExpensive,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::TooShort { len } => write!(f, "DVC packet too short ({len} bytes)"),
            Self::UnsupportedKind { kind } => {
                write!(f, "unsupported video packet kind {kind:#06x}")
            }
            Self::UnsupportedDepth { depth } => write!(f, "unsupported colour depth {depth}"),
            Self::InvalidResolution { width, height } => {
                write!(f, "invalid picture size {width}x{height}")
            }
            Self::TooExpensive => write!(f, "video frame too expensive to decode"),
        }
    }
}

impl std::error::Error for DecodeError {}

macro_rules! paths {
    ($($name:ident),* $(,)?) => {
        /// Every distinguishable route through the decoder. Used to measure
        /// what the test corpus reaches and to warn about what it does not.
        #[doc(hidden)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Path { $($name),* }

        impl Path {
            pub const ALL: &'static [Path] = &[$(Path::$name),*];
            pub fn name(self) -> &'static str {
                match self { $(Path::$name => stringify!($name)),* }
            }
        }
    };
}

paths! {
    // Packet level.
    ControlColorDepth,
    ControlColorDepthShort,
    ControlOther,
    Kind81,
    Kind82,
    Kind83,
    Kind8a,
    Kind8f,
    DroppedBeforeRefresh,
    DepthRaisedTo7,
    MonochromeForcesDepth7,
    FormatChanged,
    UnsupportedDepth,
    Resized,
    InvalidResolution,
    BufferResetStart,
    BufferResetBlock,
    PayloadFirst,
    PayloadAppended,
    PayloadOverBudget,
    PacketWithoutEnd,
    FrameWithoutPicture,
    // Colour conversion of a written pixel.
    RenderDepth7,
    RenderDepth9,
    RenderDepth12,
    RenderDepth15,
    RenderDepth18,
    RenderDepth21,
    RenderDepth23,
    RenderDepthOther,
    // Classic command set.
    ClassicSkip,
    ClassicRepeat,
    ClassicCopyAbove,
    ClassicRunExtended,
    ClassicRunBias2,
    ClassicSeries,
    ClassicSeriesContinued,
    ClassicSeriesContinuedPastEnd,
    ClassicSeriesNoPixelBefore,
    ClassicSeriesSingleColour,
    ClassicSeriesOverflow,
    ClassicPixelPalette,
    ClassicPixelGrey,
    ClassicPixel2,
    ClassicPixel3,
    ClassicPixelOddDepth,
    ClassicOverflowAtCommand,
    ClassicOverflowAtRun,
    ClassicOverflowAtPixel,
    ClassicOverflowAtEnd,
    ClassicRunAtEnd,
    // Delta ("23X") command set.
    DeltaSkip,
    DeltaRepeat,
    DeltaCopyAbove,
    DeltaRunExtended,
    DeltaFromSame,
    DeltaFromLeft,
    DeltaFromAbove,
    DeltaUniformLeft,
    DeltaUniformAbove,
    DeltaPixel,
    DeltaOverflowAtCommand,
    DeltaOverflowAtRun,
    DeltaOverflowAtPixel,
    DeltaOverflowAtEnd,
    DeltaRunAtEnd,
    // Anomalies both command sets share.
    RunNegative,
    RunZero,
    RepeatAtOrigin,
    ReadPastEnd,
    WriteOutsidePicture,
    SourceOutsidePicture,
    CursorNotAtEndOfPicture,
    // Deliberately not the reference's behaviour (it has no work limit).
    SeriesScanLimit,
}

const PATH_COUNT: usize = Path::ALL.len();
const _: () = assert!(PATH_COUNT <= 128);

/// Paths the differential corpus does not reach: their behaviour is derived
/// from reading the reference only. Taking one logs a warning, once per
/// process. `tests/it/dvc_corpus.rs` fails if this list and the corpus disagree.
#[doc(hidden)]
pub const UNVERIFIED: &[Path] = &[Path::SeriesScanLimit];

static WARNED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn warn_unverified(path: Path) {
    let i = path as usize;
    let bit = 1u64 << (i % 64);
    if WARNED[i / 64].fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        tracing::warn!(
            path = path.name(),
            "DVC decoder took a path that was never compared with the reference decoder"
        );
    }
}

/// Which family of formats a colour depth belongs to. A change of family
/// restarts the frame assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Depth7,
    Depth15,
    Depth23,
    /// Raw bits-per-pixel formats the protocol names but the command decoder
    /// has no literal-pixel layout for.
    Bpp(u8),
}

/// How many bytes a literal pixel occupies in the classic command set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PixelBytes {
    One,
    Two,
    Three,
    /// Odd depths: a literal is counted but neither read nor stored.
    None,
}

/// Frame assembly parameters, fixed while size and format family stay.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// A frame's payload may not exceed `pixels * eighths / 8` bytes.
    eighths: u64,
    pixel_bytes: PixelBytes,
}

impl Layout {
    fn for_depth(depth: u8) -> Self {
        let effective = match depth {
            18 | 21 => 23,
            9 | 12 => 15,
            d => d,
        };
        let eighths = u64::from(effective) + 1;
        let pixel_bytes = match eighths {
            8 => PixelBytes::One,
            16 => PixelBytes::Two,
            24 => PixelBytes::Three,
            _ => PixelBytes::None,
        };
        Layout {
            eighths,
            pixel_bytes,
        }
    }
}

/// Reference pixel of a delta command.
#[derive(Debug, Clone, Copy)]
enum Anchor {
    Same,
    Left,
    Above,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    Skip,
    Repeat,
    CopyAbove,
}

/// Stateful DVC decoder for one video channel.
pub struct Decoder {
    /// Colour depth as announced / implied by the packet kinds.
    depth: u8,
    /// False = the BMC switched to greyscale; forces 7-bit.
    color: bool,
    /// Depth the colour conversion uses; lags `depth` by design (see spec).
    render_depth: u8,
    /// A refresh frame start has been seen.
    started: bool,
    format: Option<Format>,
    layout: Option<Layout>,
    width: u32,
    height: u32,
    /// Raw pixel values as sent (palette/15-bit/23-bit), one per pixel.
    raw: Vec<u32>,
    rgba: Vec<u8>,
    /// Payload of the frame being assembled.
    pending: Vec<u8>,
    /// Write position in pixels. Survives frames; only a frame/block start
    /// rewinds it. May leave the picture on malformed data.
    cursor: i64,
    palette: [u32; 128],
    dirty_lo: usize,
    dirty_hi: usize,
    /// Pixels the current frame may still look at in two-colour searches.
    scan_left: u64,
    scan_exceeded: bool,
    hits: [u64; PATH_COUNT],
    unverified: [bool; PATH_COUNT],
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("depth", &self.depth)
            .field("color", &self.color)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    pub fn new() -> Self {
        let mut unverified = [false; PATH_COUNT];
        for p in UNVERIFIED {
            unverified[*p as usize] = true;
        }
        Decoder {
            depth: 15,
            color: true,
            render_depth: 15,
            started: false,
            format: None,
            layout: None,
            width: 0,
            height: 0,
            raw: Vec::new(),
            rgba: Vec::new(),
            pending: Vec::new(),
            cursor: 0,
            palette: palette(),
            dirty_lo: usize::MAX,
            dirty_hi: 0,
            scan_left: 0,
            scan_exceeded: false,
            hits: [0; PATH_COUNT],
            unverified,
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// The whole picture: RGBA8, row-major, `width * height * 4` bytes.
    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// How often each [`Path`] was taken by this decoder.
    #[doc(hidden)]
    pub fn path_hits(&self) -> impl Iterator<Item = (Path, u64)> + '_ {
        Path::ALL.iter().map(|p| (*p, self.hits[*p as usize]))
    }

    #[inline]
    fn hit(&mut self, path: Path) {
        let i = path as usize;
        self.hits[i] += 1;
        if self.unverified[i] {
            warn_unverified(path);
        }
    }

    /// One complete packet from the video channel, header included.
    pub fn feed(&mut self, packet: &[u8]) -> Result<Option<Frame>, DecodeError> {
        if packet.len() < 8 {
            return Err(DecodeError::TooShort { len: packet.len() });
        }
        let kind = u16::from_be_bytes([packet[4], packet[5]]);
        if packet[0] == b'B' {
            // Control packet relayed on the video path.
            if kind != KIND_COLOR_DEPTH {
                self.hit(Path::ControlOther);
            } else if packet.len() < 10 {
                self.hit(Path::ControlColorDepthShort);
            } else {
                self.hit(Path::ControlColorDepth);
                self.depth = packet[8];
                self.color = packet[9] != 0;
                self.render_depth = self.depth;
            }
            return Ok(None);
        }
        if !matches!(kind, 0x81 | 0x82 | 0x83 | 0x8a | 0x8f) {
            return Err(DecodeError::UnsupportedKind { kind });
        }
        if packet.len() < HEADER_LEN {
            return Err(DecodeError::TooShort { len: packet.len() });
        }
        match kind {
            0x81 => self.hit(Path::Kind81),
            0x82 => {
                self.hit(Path::Kind82);
                self.depth = 7;
            }
            0x83 => {
                self.hit(Path::Kind83);
                self.depth = 7;
            }
            _ => {
                self.hit(if kind == 0x8a {
                    Path::Kind8a
                } else {
                    Path::Kind8f
                });
                if self.depth < 18 {
                    self.depth = 23;
                }
            }
        }
        let delta_commands = kind == 0x8f;
        self.render_depth = self.depth;

        let flags = packet[16];
        if !self.started && flags & (FLAG_START | FLAG_REFRESH) != (FLAG_START | FLAG_REFRESH) {
            self.hit(Path::DroppedBeforeRefresh);
            return Ok(None);
        }
        self.started = true;

        // Height comes first on the wire.
        let height = u32::from(u16::from_be_bytes([packet[12], packet[13]]));
        let width = u32::from(u16::from_be_bytes([packet[14], packet[15]]));

        if self.depth < 7 {
            self.hit(Path::DepthRaisedTo7);
            self.depth = 7;
        }
        if !self.color {
            self.hit(Path::MonochromeForcesDepth7);
            self.depth = 7;
        }
        let format = match self.depth {
            7 => Format::Depth7,
            9 | 12 | 15 => Format::Depth15,
            18 | 21 | 23 => Format::Depth23,
            d @ (8 | 16 | 24 | 32) => Format::Bpp(d),
            depth => {
                self.hit(Path::UnsupportedDepth);
                return Err(DecodeError::UnsupportedDepth { depth });
            }
        };
        if self.format != Some(format) {
            self.hit(Path::FormatChanged);
            self.format = Some(format);
            self.layout = None;
        }

        let mut resized = false;
        if (width, height) != (self.width, self.height) {
            if width < 1 || height < 1 || width > MAX_EDGE || height > MAX_EDGE {
                self.hit(Path::InvalidResolution);
                self.drop_picture();
                return Err(DecodeError::InvalidResolution { width, height });
            }
            self.hit(Path::Resized);
            let pixels = width as usize * height as usize;
            self.width = width;
            self.height = height;
            self.raw.clear();
            self.raw.resize(pixels, 0);
            self.rgba.clear();
            self.rgba.resize(pixels * 4, 0);
            self.cursor = 0;
            self.layout = None;
            self.clear_dirty();
            resized = true;
        }
        let layout = match self.layout {
            Some(layout) => layout,
            None => {
                // A new size or format family abandons a half-assembled frame
                // (but not the cursor).
                self.pending.clear();
                *self.layout.insert(Layout::for_depth(self.depth))
            }
        };

        if flags & (FLAG_START | FLAG_BLOCK_START) != 0 {
            self.hit(if flags & FLAG_START != 0 {
                Path::BufferResetStart
            } else {
                Path::BufferResetBlock
            });
            self.pending.clear();
            self.cursor = 0;
        }

        let payload = &packet[HEADER_LEN..];
        let pixels = u64::from(self.width) * u64::from(self.height);
        if (self.pending.len() as u64 + payload.len() as u64) * 8 > pixels * layout.eighths {
            // Dropped whole; the frame goes on with what it has.
            self.hit(Path::PayloadOverBudget);
        } else {
            self.hit(if self.pending.is_empty() {
                Path::PayloadFirst
            } else {
                Path::PayloadAppended
            });
            self.pending.extend_from_slice(payload);
        }

        if flags & FLAG_END == 0 {
            self.hit(Path::PacketWithoutEnd);
        } else {
            let data = std::mem::take(&mut self.pending);
            self.scan_left = pixels.saturating_mul(SERIES_SCAN_PER_PIXEL);
            self.scan_exceeded = false;
            if delta_commands {
                self.run_delta(&data);
            } else {
                self.run_classic(&data, layout.pixel_bytes);
            }
            if self.cursor != pixels as i64 {
                self.hit(Path::CursorNotAtEndOfPicture);
            }
            // Keep the allocation for the next frame.
            self.pending = data;
            self.pending.clear();
            if self.scan_exceeded {
                self.drop_picture();
                return Err(DecodeError::TooExpensive);
            }
            if self.rgba.is_empty() {
                self.hit(Path::FrameWithoutPicture);
            }
        }

        let dirty = self.take_dirty();
        if !resized && dirty.is_none() {
            return Ok(None);
        }
        Ok(Some(Frame {
            width: self.width,
            height: self.height,
            resized,
            dirty,
        }))
    }

    fn drop_picture(&mut self) {
        self.started = false;
        self.format = None;
        self.layout = None;
        self.width = 0;
        self.height = 0;
        self.raw = Vec::new();
        self.rgba = Vec::new();
        self.pending.clear();
        self.cursor = 0;
        self.clear_dirty();
    }

    fn clear_dirty(&mut self) {
        self.dirty_lo = usize::MAX;
        self.dirty_hi = 0;
    }

    fn take_dirty(&mut self) -> Option<Rect> {
        if self.dirty_lo == usize::MAX {
            return None;
        }
        let w = self.width as usize;
        let (lo, hi) = (self.dirty_lo, self.dirty_hi);
        self.clear_dirty();
        let (y0, y1) = (lo / w, hi / w);
        let (x0, x1) = if y0 == y1 {
            (lo % w, hi % w)
        } else {
            (0, w - 1)
        };
        Some(Rect {
            x: x0 as u32,
            y: y0 as u32,
            w: (x1 - x0 + 1) as u32,
            h: (y1 - y0 + 1) as u32,
        })
    }

    // ---- picture access -------------------------------------------------

    /// Raw pixel at `index`; `None` outside the picture.
    fn pixel(&self, index: i64) -> Option<u32> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.raw.get(i))
            .copied()
    }

    /// Raw pixel at `index` as the reference's arithmetic sees it: 0 outside.
    fn pixel_or_zero(&mut self, index: i64) -> u32 {
        match self.pixel(index) {
            Some(v) => v,
            None => {
                self.hit(Path::SourceOutsidePicture);
                0
            }
        }
    }

    fn left_pixel(&mut self) -> u32 {
        let index = self.cursor - 1;
        if index < 0 {
            0
        } else {
            self.pixel_or_zero(index)
        }
    }

    fn put(&mut self, index: usize, value: u32) {
        self.raw[index] = value;
        let v = value;
        let rgb = match self.render_depth {
            9 | 12 | 15 => [
                ((v & 0x7c00) >> 7) as u8,
                ((v & 0x03e0) >> 2) as u8,
                ((v & 0x001f) << 3) as u8,
            ],
            18 | 21 | 23 => [
                ((v & 0x7f_8000) >> 15) as u8,
                ((v & 0x7f80) >> 7) as u8,
                ((v & 0x007f) << 1) as u8,
            ],
            _ => [(v >> 16) as u8, (v >> 8) as u8, v as u8],
        };
        let o = index * 4;
        self.rgba[o..o + 3].copy_from_slice(&rgb);
        self.rgba[o + 3] = 255;
    }

    fn mark(&mut self, lo: usize, hi: usize) {
        self.dirty_lo = self.dirty_lo.min(lo);
        self.dirty_hi = self.dirty_hi.max(hi);
        self.hit(match self.render_depth {
            7 => Path::RenderDepth7,
            9 => Path::RenderDepth9,
            12 => Path::RenderDepth12,
            15 => Path::RenderDepth15,
            18 => Path::RenderDepth18,
            21 => Path::RenderDepth21,
            23 => Path::RenderDepth23,
            _ => Path::RenderDepthOther,
        });
    }

    /// Write one pixel at the cursor and advance. Outside the picture only the
    /// cursor moves.
    fn store(&mut self, value: u32) {
        match usize::try_from(self.cursor) {
            Ok(i) if i < self.raw.len() => {
                self.put(i, value);
                self.mark(i, i);
            }
            _ => self.hit(Path::WriteOutsidePicture),
        }
        self.cursor += 1;
    }

    /// The part of `count` pixels from the cursor that lies in the picture.
    fn span(&mut self, count: i64) -> std::ops::Range<usize> {
        let len = self.raw.len() as i64;
        let end = self.cursor.saturating_add(count);
        let lo = self.cursor.clamp(0, len);
        let hi = end.clamp(0, len);
        if hi - lo != count {
            self.hit(Path::WriteOutsidePicture);
        }
        lo as usize..hi.max(lo) as usize
    }

    fn run(&mut self, kind: Run, count: i64) {
        if count < 0 {
            self.hit(Path::RunNegative);
        } else if count == 0 {
            self.hit(Path::RunZero);
        }
        match kind {
            Run::Skip => {}
            Run::Repeat if count > 0 => {
                if self.cursor < 1 {
                    self.hit(Path::RepeatAtOrigin);
                }
                let value = self.left_pixel();
                let span = self.span(count);
                if !span.is_empty() {
                    for i in span.clone() {
                        self.put(i, value);
                    }
                    self.mark(span.start, span.end - 1);
                }
            }
            Run::CopyAbove if count > 0 => {
                let width = self.width as usize;
                let span = self.span(count);
                if !span.is_empty() {
                    for i in span.clone() {
                        // The source may be a pixel this same run just wrote.
                        let value = if i >= width {
                            self.raw[i - width]
                        } else {
                            self.hit(Path::SourceOutsidePicture);
                            0
                        };
                        self.put(i, value);
                    }
                    self.mark(span.start, span.end - 1);
                }
            }
            // A zero or negative repeat/copy draws nothing and leaves the
            // cursor alone.
            Run::Repeat | Run::CopyAbove => return,
        }
        self.cursor = self.cursor.saturating_add(count);
    }

    // ---- classic command set ---------------------------------------------

    fn run_classic(&mut self, data: &[u8], pixel_bytes: PixelBytes) {
        let total = i64::from(self.width) * i64::from(self.height);
        let mut reader = Reader::new(data);
        // Pixels accounted for in this frame; independent of the cursor.
        let mut done: i64 = 0;
        let mut open: Option<Run> = None;
        let mut count: i64 = 0;
        let mut groups: u32 = 0;

        while reader.remaining > 0 && !self.scan_exceeded {
            if done >= total {
                self.hit(Path::ClassicOverflowAtCommand);
                break;
            }
            let byte = reader.next(self);
            let command = byte & 0xe0;
            let this_run = match command {
                0x00 => Some(Run::Skip),
                0x20 => Some(Run::Repeat),
                0x40 => Some(Run::CopyAbove),
                _ => None,
            };
            if let Some(kind) = open {
                if this_run == Some(kind) {
                    // Further 5-bit group of the same run, least significant
                    // first. The shift wraps at 32 bits like the reference.
                    self.hit(Path::ClassicRunExtended);
                    groups = groups.wrapping_add(1);
                    let group = i32::from(byte & 0x1f).wrapping_shl(groups.wrapping_mul(5));
                    count = i64::from(count as i32 | group);
                    continue;
                }
                if pixel_bytes == PixelBytes::One {
                    self.hit(Path::ClassicRunBias2);
                    count += 2;
                }
                if done + count > total {
                    self.hit(Path::ClassicOverflowAtRun);
                    break;
                }
                self.classic_run(kind, count);
                done += count;
                open = None;
                count = 0;
            }
            match this_run {
                Some(kind) => {
                    groups = 0;
                    count = i64::from(byte & 0x1f);
                    open = Some(kind);
                }
                None if command == 0x60 => {
                    let (current, other) = self.series_colours();
                    self.series_bits(byte << 4, 4, current, other);
                    done += 4;
                    let mut more = byte & 0x10 != 0;
                    while more {
                        if done + 7 > total {
                            self.hit(Path::ClassicSeriesOverflow);
                            break;
                        }
                        self.hit(Path::ClassicSeriesContinued);
                        if reader.remaining == 0 {
                            self.hit(Path::ClassicSeriesContinuedPastEnd);
                        }
                        let next = reader.next_keep_zero(self);
                        self.series_bits(next << 1, 7, current, other);
                        done += 7;
                        more = next & 0x80 != 0;
                    }
                }
                None => {
                    if done >= total {
                        // The literal's remaining bytes are not consumed.
                        self.hit(Path::ClassicOverflowAtPixel);
                        continue;
                    }
                    match pixel_bytes {
                        PixelBytes::One => {
                            let index = u32::from(byte & 0x7f);
                            let value = if self.color {
                                self.hit(Path::ClassicPixelPalette);
                                self.palette[index as usize]
                            } else {
                                self.hit(Path::ClassicPixelGrey);
                                let grey = index << 1;
                                0xff00_0000 | grey << 16 | grey << 8 | grey
                            };
                            self.store(value);
                        }
                        PixelBytes::Two => {
                            self.hit(Path::ClassicPixel2);
                            let low = u32::from(reader.next(self));
                            self.store(u32::from(byte & 0x7f) << 8 | low);
                        }
                        PixelBytes::Three => {
                            self.hit(Path::ClassicPixel3);
                            let mid = u32::from(reader.next(self));
                            let low = u32::from(reader.next(self));
                            self.store(u32::from(byte & 0x7f) << 16 | mid << 8 | low);
                        }
                        PixelBytes::None => self.hit(Path::ClassicPixelOddDepth),
                    }
                    done += 1;
                }
            }
        }
        if let Some(kind) = open {
            // The run that ends the data gets no bias.
            if done + count > total {
                self.hit(Path::ClassicOverflowAtEnd);
            } else {
                self.hit(Path::ClassicRunAtEnd);
                self.classic_run(kind, count);
            }
        }
    }

    fn classic_run(&mut self, kind: Run, count: i64) {
        self.hit(match kind {
            Run::Skip => Path::ClassicSkip,
            Run::Repeat => Path::ClassicRepeat,
            Run::CopyAbove => Path::ClassicCopyAbove,
        });
        self.run(kind, count);
    }

    /// The two colours of a series: the pixel before the cursor, and the
    /// nearest earlier pixel that differs from it (the same one if none does).
    /// `None` stands for "no such pixel" and draws as value 0.
    fn series_colours(&mut self) -> (Option<u32>, Option<u32>) {
        self.hit(Path::ClassicSeries);
        let before = self.cursor - 1;
        let current = self.pixel(before);
        if current.is_none() {
            self.hit(Path::ClassicSeriesNoPixelBefore);
        }
        let mut other = current;
        if before >= 0 && !self.raw.is_empty() {
            // Beyond the picture every pixel is "none", so the search can
            // start at its last pixel.
            let from = (before.min(self.raw.len() as i64 - 1)) as usize;
            let found = self.raw[..=from]
                .iter()
                .rev()
                .position(|p| Some(*p) != current);
            let looked_at = found.map_or(from + 1, |back| back + 1) as u64;
            if looked_at > self.scan_left {
                self.hit(Path::SeriesScanLimit);
                self.scan_exceeded = true;
            }
            self.scan_left = self.scan_left.saturating_sub(looked_at);
            if let Some(back) = found {
                other = Some(self.raw[from - back]);
            }
        }
        if other == current {
            self.hit(Path::ClassicSeriesSingleColour);
        }
        (current, other)
    }

    /// Draw `n` pixels from the top bits of `bits`: 1 = other, 0 = current.
    fn series_bits(&mut self, bits: u8, n: u32, current: Option<u32>, other: Option<u32>) {
        let mut bits = bits;
        for _ in 0..n {
            let colour = if bits & 0x80 != 0 { other } else { current };
            self.store(colour.unwrap_or(0));
            bits <<= 1;
        }
    }

    // ---- delta command set -----------------------------------------------

    fn run_delta(&mut self, data: &[u8]) {
        let total = i64::from(self.width) * i64::from(self.height);
        let mut reader = Reader::new(data);
        let mut done: i64 = 0;
        let mut open: Option<Run> = None;
        let mut count: i32 = 0;
        let mut groups: u32 = 0;

        while reader.remaining > 0 {
            if done >= total {
                self.hit(Path::DeltaOverflowAtCommand);
                break;
            }
            let byte = reader.next(self);
            let command = byte & 0xf0;
            let this_run = match command {
                0x00 => Some(Run::Skip),
                0x20 => Some(Run::Repeat),
                0x40 => Some(Run::CopyAbove),
                _ => None,
            };
            if let Some(kind) = open {
                if this_run == Some(kind) {
                    self.hit(Path::DeltaRunExtended);
                    groups = groups.wrapping_add(1);
                    count |= i32::from(byte & 0x0f).wrapping_shl(groups.wrapping_mul(4));
                    continue;
                }
                if done + i64::from(count) > total {
                    self.hit(Path::DeltaOverflowAtRun);
                    break;
                }
                self.delta_run(kind, i64::from(count));
                done += i64::from(count);
                open = None;
                count = 0;
            }
            match (this_run, command) {
                (Some(kind), _) => {
                    groups = 0;
                    count = i32::from(byte & 0x0f);
                    open = Some(kind);
                }
                (None, 0x10 | 0x30 | 0x50) => {
                    let anchor = match command {
                        0x10 => {
                            self.hit(Path::DeltaFromSame);
                            Anchor::Same
                        }
                        0x30 => {
                            self.hit(Path::DeltaFromLeft);
                            Anchor::Left
                        }
                        _ => {
                            self.hit(Path::DeltaFromAbove);
                            Anchor::Above
                        }
                    };
                    let second = reader.next(self);
                    self.delta_pixel(anchor, [byte & 0x0f, second >> 4, second & 0x0f]);
                    done += 1;
                }
                (None, 0x60 | 0x70) => {
                    let anchor = if command == 0x60 {
                        self.hit(Path::DeltaUniformLeft);
                        Anchor::Left
                    } else {
                        self.hit(Path::DeltaUniformAbove);
                        Anchor::Above
                    };
                    self.delta_pixel(anchor, [byte & 0x0f; 3]);
                    done += 1;
                }
                (None, _) => {
                    if done >= total {
                        self.hit(Path::DeltaOverflowAtPixel);
                        continue;
                    }
                    self.hit(Path::DeltaPixel);
                    done += 1;
                    let mid = u32::from(reader.next(self));
                    let low = u32::from(reader.next(self));
                    self.store(u32::from(byte & 0x7f) << 16 | mid << 8 | low);
                }
            }
        }
        if let Some(kind) = open {
            if done + i64::from(count) > total {
                self.hit(Path::DeltaOverflowAtEnd);
            } else {
                self.hit(Path::DeltaRunAtEnd);
                self.delta_run(kind, i64::from(count));
            }
        }
    }

    fn delta_run(&mut self, kind: Run, count: i64) {
        self.hit(match kind {
            Run::Skip => Path::DeltaSkip,
            Run::Repeat => Path::DeltaRepeat,
            Run::CopyAbove => Path::DeltaCopyAbove,
        });
        self.run(kind, count);
    }

    /// One pixel as the anchor pixel plus a signed 4-bit step per channel.
    /// Channels are 8/8/7 bits; blue is widened to 8 by repeating its top bit.
    fn delta_pixel(&mut self, anchor: Anchor, steps: [u8; 3]) {
        let from = match anchor {
            Anchor::Same => self.pixel_or_zero(self.cursor),
            Anchor::Left => self.left_pixel(),
            Anchor::Above => self.pixel_or_zero(self.cursor - i64::from(self.width)),
        };
        let blue7 = from & 0x7f;
        let channels = [
            (from >> 15) & 0xff,
            (from >> 7) & 0xff,
            blue7 << 1 | blue7 >> 6,
        ];
        let mut out = [0u32; 3];
        for i in 0..3 {
            let step = u32::from(steps[i]);
            // Two's complement nibble: 8..15 are -8..-1.
            let moved = if step & 8 != 0 {
                channels[i].wrapping_sub(16 - step)
            } else {
                channels[i] + step
            };
            out[i] = moved & 0xff;
        }
        self.store(out[0] << 15 | out[1] << 7 | out[2] >> 1);
    }
}

/// Byte source of one frame. Mirrors the reference's separate "bytes left"
/// counter: a read past the end yields 0 and still counts, which ends the
/// command loop.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    remaining: i64,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader {
            data,
            pos: 0,
            remaining: data.len() as i64,
        }
    }

    fn fetch(&mut self, dec: &mut Decoder) -> u8 {
        let byte = match self.data.get(self.pos) {
            Some(b) => *b,
            None => {
                dec.hit(Path::ReadPastEnd);
                0
            }
        };
        self.pos = self.pos.saturating_add(1);
        byte
    }

    fn next(&mut self, dec: &mut Decoder) -> u8 {
        self.remaining -= 1;
        self.fetch(dec)
    }

    /// Like `next`, but the counter stops at zero (series continuation).
    fn next_keep_zero(&mut self, dec: &mut Decoder) -> u8 {
        if self.remaining != 0 {
            self.remaining -= 1;
        }
        self.fetch(dec)
    }
}

/// The 7-bit palette: values 0..=63 are 2-bit R/G/B (bits 5-4, 3-2, 1-0) over
/// the four lower levels; 64..=124 add the combinations with one or more
/// channels at full level; 125..=127 are three extra greys. Returned as raw
/// pixel values `0xFF_RR_GG_BB`.
fn palette() -> [u32; 128] {
    const LEVEL: [u32; 5] = [0, 70, 127, 191, 255];
    let rgb =
        |r: usize, g: usize, b: usize| 0xff00_0000 | LEVEL[r] << 16 | LEVEL[g] << 8 | LEVEL[b];
    let mut table = [0u32; 128];
    for (i, slot) in table.iter_mut().enumerate() {
        let (lo, hi) = (i & 3, (i >> 2) & 3);
        *slot = match i {
            0..=63 => rgb((i >> 4) & 3, hi, lo),
            64..=79 => rgb(lo, hi, 4),
            80..=95 => rgb(hi, 4, lo),
            96..=111 => rgb(4, hi, lo),
            112..=115 => rgb(lo, 4, 4),
            116..=119 => rgb(4, lo, 4),
            120..=123 => rgb(4, 4, lo),
            124 => rgb(4, 4, 4),
            125 => 0xff5f_5f5f,
            126 => 0xff9f_9f9f,
            _ => 0xffdf_dfdf,
        };
    }
    table
}
