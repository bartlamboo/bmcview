//! Constant tables of the codec, all derived from public JPEG material
//! (ITU-T T.81 Annex K) plus a handful of scale factors.

/// Zig-zag position -> natural (row-major) coefficient index. Entries past 63
/// absorb run lengths that overshoot the block on corrupt input.
pub(super) const NATURAL_ORDER: [u8; 80] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63,
    63, 63, 63, 63, 63, 63,
];

/// T.81 table K.1 (luminance quantisation), natural order.
const K1_LUMA: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

/// T.81 table K.2 (chrominance quantisation), natural order.
const K2_CHROMA: [u8; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

/// Quality selector 0..=7 -> numerator of the scale (denominator 32) applied
/// to K.1 for the luminance base table. Selector 0 is the coarsest.
const LUMA_SCALE_32: [u32; 8] = [40, 35, 29, 23, 18, 12, 6, 4];
/// Same for K.2 / chrominance.
const CHROMA_SCALE_32: [u32; 8] = [60, 52, 43, 35, 26, 18, 9, 6];

/// Which family of base table a quantiser is built from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum BaseKind {
    Luma,
    Chroma,
}

/// A base quantisation table: `kind` scaled for quality `selector` (0..=7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct BaseTable {
    pub kind: BaseKind,
    pub selector: u8,
}

impl BaseTable {
    /// The 64 base step sizes in natural order, each in 1..=255.
    pub(super) fn steps(self) -> [u8; 64] {
        let sel = usize::from(self.selector & 7);
        let (src, num) = match self.kind {
            BaseKind::Luma => (&K1_LUMA, LUMA_SCALE_32[sel]),
            BaseKind::Chroma => (&K2_CHROMA, CHROMA_SCALE_32[sel]),
        };
        let mut out = [0u8; 64];
        for (o, &s) in out.iter_mut().zip(src.iter()) {
            *o = (u32::from(s) * num / 32).clamp(1, 255) as u8;
        }
        out
    }
}

/// Scaling of the "fast" AAN inverse DCT, folded into the dequantiser.
const AAN: [f64; 8] = [
    1.0,
    1.387039845,
    1.306562965,
    1.175875602,
    1.0,
    0.785694958,
    0.541196100,
    0.275899379,
];

/// Dequantiser used by the IDCT: `floor(step * aan[row] * aan[col]) << 16`.
/// `None` (no base table was ever selected) gives an all-zero table.
pub(super) fn dequantiser(base: Option<BaseTable>) -> [i32; 64] {
    let mut out = [0i32; 64];
    let Some(base) = base else { return out };
    let steps = base.steps();
    for (j, (slot, &step)) in out.iter_mut().zip(steps.iter()).enumerate() {
        // Evaluation order matters for the last bit: (step * row) * col.
        let v = (f64::from(step) * AAN[j / 8] * AAN[j % 8]).floor() as i32;
        *slot = v << 16;
    }
    out
}

/// T.81 Annex K.3 Huffman specifications: (number of codes of length 1..=16,
/// symbols in code order).
pub(super) struct HuffSpec {
    pub counts: [u8; 16],
    pub symbols: &'static [u8],
}

pub(super) const DC_LUMA: HuffSpec = HuffSpec {
    counts: [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
    symbols: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
};

pub(super) const DC_CHROMA: HuffSpec = HuffSpec {
    counts: [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
    symbols: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
};

pub(super) const AC_LUMA: HuffSpec = HuffSpec {
    counts: [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d],
    symbols: &[
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
        0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
        0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
        0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
        0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
        0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ],
};

pub(super) const AC_CHROMA: HuffSpec = HuffSpec {
    counts: [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77],
    symbols: &[
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
        0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33,
        0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18,
        0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
        0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
        0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
        0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
        0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ],
};

/// One entry per 16-bit bitstream prefix: low byte = code length in bits,
/// high byte = decoded symbol.
///
/// Prefixes that match no code are resolved the way the reference decoder
/// resolves them, because a corrupt stream must still decode to the same
/// picture: such a prefix consumes as many bits as the longest code of the
/// table and yields symbol 0, except the all-ones prefix, which consumes
/// nothing (length 0) and yields symbol 0.
pub(super) fn build_lookup(spec: &HuffSpec) -> Vec<u16> {
    let longest = (1..=16u32)
        .rev()
        .find(|&l| spec.counts[l as usize - 1] != 0)
        .unwrap_or(1);
    let mut table = vec![longest as u16; 1 << 16];
    let mut code: u32 = 0;
    let mut next_symbol = 0usize;
    for len in 1..=16u32 {
        for _ in 0..spec.counts[len as usize - 1] {
            let symbol = spec.symbols.get(next_symbol).copied().unwrap_or(0);
            next_symbol += 1;
            let first = (code << (16 - len)) as usize;
            let span = 1usize << (16 - len);
            let entry = (u16::from(symbol) << 8) | len as u16;
            if let Some(slots) = table.get_mut(first..first + span) {
                slots.fill(entry);
            }
            code += 1;
        }
        code <<= 1;
    }
    table[0xFFFF] = 0;
    table
}

/// Colour conversion tables, indexed by an 8-bit sample.
pub(super) struct ColourTables {
    pub luma: [i32; 256],
    pub cr_to_r: [i32; 256],
    pub cb_to_b: [i32; 256],
    pub cb_to_g: [i32; 256],
    /// In the reference decoder this table is a copy of `cb_to_g` (BT.601
    /// would use about -0.813 * (Cr - 128)). Pixel identity with the
    /// reference requires the same values, so the copy is deliberate.
    pub cr_to_g: [i32; 256],
}

impl ColourTables {
    pub(super) fn new() -> Self {
        let mut t = ColourTables {
            luma: [0; 256],
            cr_to_r: [0; 256],
            cb_to_b: [0; 256],
            cb_to_g: [0; 256],
            cr_to_g: [0; 256],
        };
        for i in 0..256usize {
            let v = i as i32;
            t.luma[i] = (76284 * (v - 16) + 32768) >> 16;
            t.cr_to_r[i] = (409 * (v - 128) + 128) >> 8;
            t.cb_to_b[i] = (516 * (v - 128) + 128) >> 8;
            t.cb_to_g[i] = (-100 * (v - 128) + 128) >> 8;
            t.cr_to_g[i] = t.cb_to_g[i];
        }
        t
    }
}

/// Output stage of the IDCT: a 10-bit two's-complement value plus the level
/// shift of 128, limited to 0..=255.
pub(super) fn idct_limit(v: i32) -> u8 {
    match v & 1023 {
        v @ 0..=127 => (v + 128) as u8,
        128..=511 => 255,
        512..=895 => 0,
        v => (v - 896) as u8,
    }
}
