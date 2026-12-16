//! The text reader against real console pictures and against pictures
//! damaged the way console codecs damage them.
//!
//! Real frames (captured from BMC consoles for the driver evidence, already
//! in the repository): two 1024×768 Linux consoles (one through a lossy
//! DCT codec, one through a lossless one) with their text transcribed in
//! `tests/fixtures/textscreen/*.txt`, and two pictures of a graphical
//! installer.
//!
//! The codec damage is MODELLED here (no encoder for any console codec
//! exists in this repository, only decoders): 8×8 DCT blocks with
//! quantisation and 4:2:0 colour subsampling, as the DCT codecs do, and
//! reduced colour depth, as the palette codecs do.

use std::fs::File;
use std::path::PathBuf;

use bmcview_kit::textscreen::{Cell, UNMATCHED_MARK, read, render};

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn png(path: &str) -> (u32, u32, Vec<u8>) {
    let mut decoder = png::Decoder::new(std::io::BufReader::new(File::open(repo(path)).unwrap()));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut buf).unwrap();
    buf.truncate(info.buffer_size());
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .chunks(3)
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        other => panic!("{path}: unexpected colour type {other:?}"),
    };
    (info.width, info.height, rgba)
}

#[test]
fn real_console_frames_read_as_their_transcribed_text() {
    for (picture, transcript, unmatched) in [
        (
            "tests/fixtures/console-frames/supermicro-aten.png",
            include_str!("../fixtures/textscreen/supermicro-aten-console.txt"),
            // The cursor on the last line is no character.
            1,
        ),
        (
            "tests/fixtures/console-frames/dell-idrac10.png",
            include_str!("../fixtures/textscreen/dell-idrac10-console.txt"),
            0,
        ),
    ] {
        let (w, h, rgba) = png(picture);
        let screen = read(w, h, &rgba).unwrap_or_else(|| panic!("{picture}: not read as text"));
        assert_eq!(
            (screen.columns, screen.rows, screen.cell),
            (128, 48, (8, 16)),
            "{picture}"
        );
        assert_eq!(screen.unmatched(), unmatched, "{picture}");
        let expected: Vec<&str> = transcript.lines().collect();
        assert!(expected.len() >= 47, "{picture}: the transcript is short");
        assert_eq!(screen.lines(), expected, "{picture}");
    }
}

#[test]
fn the_cursor_of_a_real_frame_is_marked_not_read_as_a_character() {
    let (w, h, rgba) = png("tests/fixtures/console-frames/supermicro-aten.png");
    let screen = read(w, h, &rgba).unwrap();
    assert_eq!(screen.cell_at(0, 47), Cell::Unmatched);
    assert_eq!(screen.lines()[47], UNMATCHED_MARK.to_string());
}

#[test]
fn real_graphical_frames_are_not_text_mode() {
    for picture in [
        "tests/fixtures/ami-megarac/real-static-002.png",
        "tests/fixtures/ami-megarac/real-pointer-068.png",
    ] {
        let (w, h, rgba) = png(picture);
        assert_eq!((w, h), (1024, 768));
        assert_eq!(read(w, h, &rgba), None, "{picture}");
    }
}

// ---- models of what console codecs do to a picture ----------------------

/// JPEG's luminance and chrominance quantisation tables.
const LUMA: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];
const CHROMA: [u8; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

fn dct(block: &mut [f32; 64], inverse: bool) {
    let c = |k: usize| if k == 0 { (0.5f32).sqrt() } else { 1.0 };
    let mut table = [[0f32; 8]; 8];
    for (n, row) in table.iter_mut().enumerate() {
        for (k, v) in row.iter_mut().enumerate() {
            *v = ((2 * n + 1) as f32 * k as f32 * std::f32::consts::PI / 16.0).cos();
        }
    }
    let basis = |n: usize, k: usize| table[n][k];
    let mut out = [0f32; 64];
    for a in 0..8 {
        for b in 0..8 {
            let mut sum = 0.0;
            for y in 0..8 {
                for x in 0..8 {
                    sum += if inverse {
                        c(x) * c(y) * block[y * 8 + x] * basis(b, x) * basis(a, y)
                    } else {
                        block[y * 8 + x] * basis(x, b) * basis(y, a)
                    };
                }
            }
            out[a * 8 + b] = if inverse {
                sum / 4.0
            } else {
                sum * c(a) * c(b) / 4.0
            };
        }
    }
    *block = out;
}

/// One plane through 8×8 DCT blocks quantised with `table` at `quality`
/// (JPEG's scale: 50 is the table itself, lower is coarser).
fn quantise_plane(plane: &mut [f32], width: usize, height: usize, table: &[u8; 64], quality: u32) {
    let scale = if quality < 50 {
        5000 / quality
    } else {
        200 - 2 * quality
    };
    for by in (0..height).step_by(8) {
        for bx in (0..width).step_by(8) {
            let mut block = [0f32; 64];
            for y in 0..8 {
                for x in 0..8 {
                    let (sx, sy) = ((bx + x).min(width - 1), (by + y).min(height - 1));
                    block[y * 8 + x] = plane[sy * width + sx] - 128.0;
                }
            }
            dct(&mut block, false);
            for (v, q) in block.iter_mut().zip(table) {
                let q = ((u32::from(*q) * scale + 50) / 100).clamp(1, 255) as f32;
                *v = (*v / q).round() * q;
            }
            dct(&mut block, true);
            for y in 0..8 {
                for x in 0..8 {
                    if bx + x < width && by + y < height {
                        plane[(by + y) * width + bx + x] = block[y * 8 + x] + 128.0;
                    }
                }
            }
        }
    }
}

/// A picture through a DCT codec with 4:2:0 colour.
fn dct_codec(width: u32, height: u32, rgba: &[u8], quality: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    let mut y = vec![0f32; w * h];
    let mut cb = vec![0f32; cw * ch];
    let mut cr = vec![0f32; cw * ch];
    for (i, px) in rgba.chunks(4).enumerate() {
        let (r, g, b) = (f32::from(px[0]), f32::from(px[1]), f32::from(px[2]));
        y[i] = 0.299 * r + 0.587 * g + 0.114 * b;
        let at = (i / w / 2) * cw + (i % w) / 2;
        cb[at] += (128.0 - 0.168_736 * r - 0.331_264 * g + 0.5 * b) / 4.0;
        cr[at] += (128.0 + 0.5 * r - 0.418_688 * g - 0.081_312 * b) / 4.0;
    }
    quantise_plane(&mut y, w, h, &LUMA, quality);
    quantise_plane(&mut cb, cw, ch, &CHROMA, quality);
    quantise_plane(&mut cr, cw, ch, &CHROMA, quality);
    let mut out = Vec::with_capacity(rgba.len());
    for (i, &l) in y.iter().enumerate() {
        let at = (i / w / 2) * cw + (i % w) / 2;
        let (b, r) = (cb[at] - 128.0, cr[at] - 128.0);
        let clamp = |v: f32| v.round().clamp(0.0, 255.0) as u8;
        out.extend([
            clamp(l + 1.402 * r),
            clamp(l - 0.344_136 * b - 0.714_136 * r),
            clamp(l + 1.772 * b),
            255,
        ]);
    }
    out
}

/// A picture with `bits` bits kept per colour channel.
fn depth_codec(rgba: &[u8], bits: u32) -> Vec<u8> {
    let levels = (1u32 << bits) - 1;
    rgba.chunks(4)
        .flat_map(|px| {
            let q = |v: u8| ((u32::from(v) * levels + 127) / 255 * 255 / levels) as u8;
            [q(px[0]), q(px[1]), q(px[2]), 255]
        })
        .collect()
}

const LINES: [&str; 8] = [
    "Aptio Setup - AMI                                  Version 2.22.1289",
    "┌─────────────────────────────────┬──────────────────────────────┐",
    "│ Boot mode select       [UEFI]   │ Sets the boot mode: 0-9 a-z  │",
    "│ Quiet Boot             [Enabled]│ {}[]()<>#$%&*+-=/\\|~^_`'\";:,.│",
    "│ Boot Option #1  [UEFI: PXE IPv4 Intel(R) I350 Gigabit Network] │",
    "└─────────────────────────────────┴──────────────────────────────┘",
    "",
    "F1: General Help   F10: Save & Exit   ESC: Exit   The Quick Brown Fox",
];

fn schemes() -> [([u8; 3], [u8; 3]); 4] {
    [
        ([170, 170, 170], [0, 0, 0]),
        ([255, 255, 255], [0, 0, 170]),
        ([0, 0, 0], [170, 170, 170]),
        ([255, 255, 85], [0, 0, 170]),
    ]
}

/// Compares what was read with what was drawn: (wrong, unmatched) cells.
fn errors(lines: &[String], unmatched_mark: char) -> (usize, usize) {
    let (mut wrong, mut unmatched) = (0, 0);
    for (row, expected) in LINES.iter().enumerate() {
        let got: Vec<char> = lines
            .get(row)
            .map(|l| l.chars().collect())
            .unwrap_or_default();
        for (column, c) in expected.chars().enumerate() {
            match got.get(column).copied().unwrap_or(' ') {
                g if g == c => {}
                g if g == unmatched_mark => unmatched += 1,
                _ => wrong += 1,
            }
        }
    }
    (wrong, unmatched)
}

#[test]
fn text_survives_reduced_colour_depth_exactly() {
    for cell in [(8, 16), (9, 16), (8, 14)] {
        for (ink, paper) in schemes() {
            for bits in [5, 3, 2] {
                let (w, h, rgba) = render(&LINES, 80, 9, cell, ink, paper);
                let screen = read(w, h, &depth_codec(&rgba, bits))
                    .unwrap_or_else(|| panic!("{cell:?} {bits} bits: not read"));
                assert_eq!(screen.lines(), LINES, "{cell:?} {ink:?} {bits} bits");
            }
        }
    }
}

#[test]
fn text_through_a_dct_codec_is_read_or_marked_but_never_read_wrong() {
    let mut cells = 0;
    let mut marked = 0;
    for cell in [(8, 16), (9, 16), (8, 14)] {
        for (ink, paper) in schemes() {
            for quality in [90, 75, 50, 30] {
                let (w, h, rgba) = render(&LINES, 80, 9, cell, ink, paper);
                let damaged = dct_codec(w, h, &rgba, quality);
                assert_ne!(damaged, rgba, "the codec model changed nothing");
                let screen = read(w, h, &damaged)
                    .unwrap_or_else(|| panic!("{cell:?} {ink:?} q{quality}: not read"));
                let (wrong, unmatched) = errors(&screen.lines(), UNMATCHED_MARK);
                assert_eq!(
                    wrong,
                    0,
                    "{cell:?} {ink:?} q{quality}: {:#?}",
                    screen.lines()
                );
                cells += LINES.iter().map(|l| l.chars().count()).sum::<usize>();
                marked += unmatched;
            }
        }
    }
    // Printed with --nocapture: how much the coarse settings cost.
    println!("dct model: {marked} of {cells} cells marked unmatched");
    assert!(
        marked * 50 < cells,
        "{marked} of {cells} cells were not read"
    );
}

#[test]
fn a_real_graphical_frame_stays_not_text_through_the_codec_models() {
    let (w, h, rgba) = png("tests/fixtures/ami-megarac/real-static-002.png");
    assert_eq!(read(w, h, &dct_codec(w, h, &rgba, 50)), None);
    assert_eq!(read(w, h, &depth_codec(&rgba, 3)), None);
}
