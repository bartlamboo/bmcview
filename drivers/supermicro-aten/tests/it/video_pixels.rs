//! Pixel identity of the video decoder against the vendor's browser viewer.
//!
//! Every fixture under `tests/fixtures/supermicro-aten/` is a sequence of
//! rectangles as sent by a BMC (`.rects`) plus the picture the vendor's
//! JavaScript decoder shows after each of them (`.expect`); see
//! `tests/it/support/mod.rs` for the format. The sequences are decoded in order
//! with one [`Decoder`] and the whole picture is compared after every
//! rectangle: zero differing bytes.
//!
//! Where the fixtures come from:
//!
//! * `live-console` — recorded from a Supermicro X10DRi
//!   with `record.py`: full updates and the partial updates caused by typing
//!   on a Linux text console. Real BMC output only ever contained plain and
//!   positioned transform-coded blocks, 4:2:0, quality selectors 4 / 7,
//!   encoding 87.
//! * `synthetic-*` — streams built with an encoder written for this purpose,
//!   for everything the BMC did not send: vector-quantised blocks, the
//!   low-quality block type, 4:4:4, all quality selectors, odd picture
//!   sizes, mode switches, the viewer's clamp defect, and malformed input.
//!   Their expected pictures also come from the vendor decoder.

use crate::support;

use bmcview_driver_supermicro_aten::video::{DecodeError, Decoder, MAX_DIMENSION, RectHeader};

const FIXTURES: &[&str] = &[
    "live-console",
    "synthetic-444",
    "synthetic-badstart",
    "synthetic-badstart2",
    "synthetic-clamp",
    "synthetic-enc88",
    "synthetic-low",
    "synthetic-malformed",
    "synthetic-modes",
    "synthetic-selectors",
    "synthetic-sizes",
    "synthetic-vq",
];

fn fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/supermicro-aten")
}

fn load(name: &str) -> (Vec<u8>, Vec<u8>) {
    let dir = fixture_dir();
    let read = |ext: &str| {
        let path = dir.join(format!("{name}.{ext}"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    (read("rects"), read("expect"))
}

#[test]
fn every_fixture_is_pixel_identical_to_the_vendor_viewer() {
    let mut rects = 0;
    for name in FIXTURES {
        let (stream, expect) = load(name);
        match support::compare(&stream, &expect) {
            Ok(totals) => {
                assert!(totals.rects > 0, "{name}: empty fixture");
                rects += totals.rects;
            }
            Err(error) => panic!("{name}: {error}"),
        }
    }
    // Guards against a fixture silently shrinking.
    assert_eq!(rects, 400, "number of rectangles compared");
}

#[test]
fn no_fixture_file_is_left_out() {
    let mut on_disk: Vec<String> = std::fs::read_dir(fixture_dir())
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            (path.extension()? == "rects").then(|| path.file_stem()?.to_str().map(String::from))?
        })
        .collect();
    on_disk.sort();
    assert_eq!(on_disk, FIXTURES);
}

/// Negative control: the comparison notices a single wrong bit, both in the
/// expected picture and in the decoder's input.
#[test]
fn comparison_detects_a_one_bit_difference() {
    for name in ["live-console", "synthetic-clamp", "synthetic-vq"] {
        let (stream, expect) = load(name);
        let rects = support::parse_rects(&stream);
        let mut pictures = support::parse_expect(&expect);
        // The first few steps are enough (and keep a debug build quick).
        let steps = rects.len().min(6);

        // One bit of one colour channel of one expected picture.
        let target = &mut pictures[steps - 1].rgba;
        let painted = target.iter().position(|&b| b != 0).unwrap();
        target[painted] ^= 0x01;
        let mut decoder = Decoder::new();
        let mut differing = 0;
        for (rect, want) in rects.iter().zip(&pictures).take(steps) {
            let header = RectHeader {
                width: rect.width,
                height: rect.height,
            };
            let _ = decoder.decode(&header, rect.payload);
            assert_eq!(decoder.rgba().len(), want.rgba.len());
            differing += decoder
                .rgba()
                .iter()
                .zip(&want.rgba)
                .filter(|(a, b)| a != b)
                .count();
        }
        assert_eq!(differing, 1, "{name}");
    }

    // One payload bit: the type of the first block of the first rectangle.
    for name in ["synthetic-444", "synthetic-low", "synthetic-vq"] {
        let (stream, expect) = load(name);
        assert!(support::compare(&stream, &expect).is_ok(), "{name}");
        let mut damaged = stream.clone();
        damaged[20 + 7] ^= 0x10;
        assert!(support::compare(&damaged, &expect).is_err(), "{name}");
    }
}

/// The viewer's range clamp has a defect: a colour component that
/// overshoots 255 by more than 192 comes out as 0, not 255. The decoder has
/// to reproduce that, so a "corrected" clamp must not pass. The expected
/// pixel here is what the vendor viewer paints for this 12-byte rectangle
/// (checked with the reference harness); a correct clamp would give
/// `[255, 175, 255]`. `synthetic-clamp` holds the same effect at scale.
#[test]
fn clamp_defect_is_reproduced() {
    let mut payload = vec![4, 7, 0x01, 0xBC];
    // Block code 5 (one colour), new palette colour Y=255 Cb=128 Cr=255 in
    // slot 0, then the end-of-frame code.
    let bits: u32 = 0x5 << 28 | 1 << 27 | 0xFF_80FF << 1 | 1;
    payload.extend_from_slice(&bits.to_le_bytes());
    payload.extend_from_slice(&0x2000_0000u32.to_le_bytes());
    let mut decoder = Decoder::new();
    let header = RectHeader {
        width: 8,
        height: 8,
    };
    decoder.decode(&header, &payload).unwrap();
    for pixel in decoder.rgba().as_chunks::<4>().0 {
        assert_eq!(pixel, &[0, 175, 255, 255]);
    }
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn check_picture(decoder: &Decoder, header: &RectHeader) {
    assert_eq!(decoder.width(), u32::from(header.width));
    assert_eq!(decoder.height(), u32::from(header.height));
    assert_eq!(
        decoder.rgba().len(),
        usize::from(header.width) * usize::from(header.height) * 4
    );
}

#[test]
fn truncated_input_never_panics() {
    // Prefixes of small rectangles that use all block types.
    let (stream, _) = load("synthetic-vq");
    let rects = support::parse_rects(&stream);
    for rect in rects.iter().take(3) {
        let header = RectHeader {
            width: rect.width,
            height: rect.height,
        };
        for length in (0..12).chain((12..rect.payload.len()).step_by(131)) {
            let mut decoder = Decoder::new();
            let _ = decoder.decode(&header, &rect.payload[..length]);
            check_picture(&decoder, &header);
        }
    }

    // A real full-screen update cut short never decodes completely.
    let (stream, _) = load("live-console");
    let rects = support::parse_rects(&stream);
    let full = &rects[0];
    let header = RectHeader {
        width: full.width,
        height: full.height,
    };
    let size = full.payload.len();
    for length in [0, 1, 3, 4, 5, 8, 9, 100, size / 3, size / 2, size * 3 / 4] {
        let mut decoder = Decoder::new();
        match decoder.decode(&header, &full.payload[..length]) {
            Ok(frame) => panic!("truncated to {length} bytes decoded completely: {frame:?}"),
            Err(
                DecodeError::MissingFrameEnd { .. }
                | DecodeError::InvalidBlockCode { .. }
                | DecodeError::UnknownQuantSelector,
            ) => {}
            Err(other) => panic!("unexpected error {other:?}"),
        }
        check_picture(&decoder, &header);
    }
    // Truncations in the middle of a sequence, on a decoder with state.
    let mut decoder = Decoder::new();
    for (index, rect) in rects.iter().enumerate().take(24) {
        let keep = if index % 3 == 1 {
            rect.payload.len() / 2
        } else {
            rect.payload.len()
        };
        let _ = decoder.decode(&header, &rect.payload[..keep]);
        check_picture(&decoder, &header);
    }
}

#[test]
fn random_input_never_panics() {
    let mut random = XorShift(0x9E37_79B9_7F4A_7C15);
    let sizes = [
        (1, 1),
        (7, 9),
        (16, 16),
        (100, 50),
        (640, 480),
        (1024, 768),
        (MAX_DIMENSION, 3),
        (3, MAX_DIMENSION),
    ];
    let mut decoder = Decoder::new();
    for round in 0..600u32 {
        let (width, height) = sizes[(random.next() % sizes.len() as u64) as usize];
        let header = RectHeader { width, height };
        let length = (random.next() % 2048) as usize;
        let mut payload: Vec<u8> = (0..length).map(|_| random.next() as u8).collect();
        // Mostly plausible headers so the block loop is reached; bursts of
        // 0xFF to reach the "no code" paths of the entropy decoder.
        if !round.is_multiple_of(4) && payload.len() >= 4 {
            payload[0] = (random.next() % 14) as u8;
            payload[1] = (random.next() % 14) as u8;
            payload[2] = 0x01;
            payload[3] = if random.next().is_multiple_of(2) {
                0xA6
            } else {
                0xBC
            };
        }
        if round.is_multiple_of(5) {
            for byte in payload.iter_mut().skip(8).step_by(3) {
                *byte = 0xFF;
            }
        }
        let _ = decoder.decode(&header, &payload);
        check_picture(&decoder, &header);
    }
}

#[test]
fn impossible_sizes_are_rejected_without_touching_the_picture() {
    let mut decoder = Decoder::new();
    let good = RectHeader {
        width: 64,
        height: 48,
    };
    decoder
        .decode(&good, &[4, 7, 0x01, 0xA6, 0, 0, 0, 0x90])
        .unwrap();
    for (width, height) in [(0, 48), (64, 0), (MAX_DIMENSION + 1, 48), (64, u16::MAX)] {
        let result = decoder.decode(&RectHeader { width, height }, &[4, 7, 0x01, 0xA6]);
        assert!(matches!(
            result,
            Err(DecodeError::EmptyRect { .. } | DecodeError::TooLarge { .. })
        ));
        check_picture(&decoder, &good);
    }
}
