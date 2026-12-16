//! Pixel identity of the video decoder against the vendor's browser decoder.
//!
//! The fixtures under `tests/fixtures/ami-megarac/` hold wire bytes in and
//! expected pixels out, nothing else:
//!
//! * `<name>.bin`: one frame sequence, repeated
//!   `[u32 LE length][86-byte frame header + compressed data]`;
//! * `<name>.pack`: many sequences, repeated
//!   `[u32 LE frame count]` followed by that many frames as above;
//! * `<name>.expect`: what the vendor decoder produced, one line per frame:
//!   `<width> <height> <sha256 of the full RGBA picture>`. `ERR ` in front
//!   means the vendor decoder threw (the picture is still compared), `HANG`
//!   means it never returned (the rest of that sequence has no reference).
//!   A line starting with `#` begins the next sequence of a pack;
//! * `<name>-<frame>.png`: the vendor decoder's complete picture after that
//!   frame of `<name>.bin`, compared byte for byte.
//!
//! `real-*` were recorded from a BMC with `record.py`; `synthetic` was
//! generated to reach the decoder paths the recordings do not.

use std::path::PathBuf;

use bmcview_driver_ami_megarac::video::{Coverage, DecodeError, Decoder, Frame, HEADER_LEN};
use sha2::{Digest, Sha256};

const REAL: &[&str] = &["real-static", "real-pointer"];
const PACKS: &[&str] = &["synthetic"];
/// (sequence, zero-based frame index) of the reference pictures.
const PICTURES: &[(&str, usize)] = &[
    ("real-static", 2),
    ("real-pointer", 68),
    ("real-pointer", 120),
];

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/ami-megarac")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    let path = fixture(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn take_u32(buf: &mut &[u8]) -> Option<usize> {
    let (head, rest) = buf.split_first_chunk::<4>()?;
    *buf = rest;
    Some(u32::from_le_bytes(*head) as usize)
}

fn take_frame<'a>(buf: &mut &'a [u8]) -> &'a [u8] {
    let len = take_u32(buf).expect("frame length");
    let (frame, rest) = buf.split_at_checked(len).expect("frame body");
    *buf = rest;
    frame
}

/// The frames of a single-sequence container.
fn sequence(mut buf: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    while !buf.is_empty() {
        frames.push(take_frame(&mut buf));
    }
    frames
}

/// The sequences of a pack.
fn pack(mut buf: &[u8]) -> Vec<Vec<&[u8]>> {
    let mut sequences = Vec::new();
    while let Some(count) = take_u32(&mut buf) {
        sequences.push((0..count).map(|_| take_frame(&mut buf)).collect());
    }
    sequences
}

/// The expectation lines, one list per sequence.
fn expectations(text: &str) -> Vec<Vec<&str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            out.push(Vec::new());
        } else if !line.is_empty() {
            if out.is_empty() {
                out.push(Vec::new());
            }
            out.last_mut().expect("just pushed").push(line);
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The line the reference harness prints for this picture.
fn picture_line(width: u32, height: u32, rgba: &[u8]) -> String {
    format!("{width} {height} {}", hex(&Sha256::digest(rgba)))
}

/// THE comparison every identity test goes through: is `rgba` the picture
/// the expectation line describes?
fn picture_matches(expected: &str, width: u32, height: u32, rgba: &[u8]) -> bool {
    let expected = expected.strip_prefix("ERR ").unwrap_or(expected);
    rgba.len() == width as usize * height as usize * 4
        && expected == picture_line(width, height, rgba)
}

/// Number of bytes that differ (length difference counts in full).
fn differing_bytes(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).filter(|(x, y)| x != y).count() + a.len().abs_diff(b.len())
}

/// Checks that `dirty` covers every pixel that changed between two
/// pictures of the same size.
fn check_dirty(before: &[u8], after: &[u8], info: &Frame) -> Result<(), String> {
    let width = info.width as usize;
    let inside = |x: u32, y: u32| {
        info.dirty
            .is_some_and(|r| x >= r.x && y >= r.y && x - r.x < r.width && y - r.y < r.height)
    };
    if let Some(r) = info.dirty
        && (r.width == 0
            || r.height == 0
            || r.x + r.width > info.width
            || r.y + r.height > info.height)
    {
        return Err(format!(
            "dirty rectangle {r:?} outside {}x{}",
            info.width, info.height
        ));
    }
    let pixels = before
        .as_chunks::<4>()
        .0
        .iter()
        .zip(after.as_chunks::<4>().0);
    for (i, (a, b)) in pixels.enumerate() {
        if a != b && !inside((i % width) as u32, (i / width) as u32) {
            return Err(format!(
                "pixel {},{} changed outside the dirty rectangle {:?}",
                i % width,
                i / width,
                info.dirty
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
struct Tally {
    frames: usize,
    reference_exceptions: usize,
    reference_hangs: usize,
    partial_updates: usize,
}

/// Decodes one sequence in order and compares the full picture after every
/// frame with the reference. `Err` names the first frame that differs.
fn check_sequence(
    frames: &[&[u8]],
    expected: &[&str],
    coverage: &mut Coverage,
    tally: &mut Tally,
) -> Result<(), String> {
    if frames.len() < expected.len() {
        return Err(format!(
            "{} frames but {} expectations",
            frames.len(),
            expected.len()
        ));
    }
    let mut decoder = Decoder::new();
    let mut previous: Vec<u8> = Vec::new();
    let mut outcome = Ok(());
    for (i, frame) in frames.iter().enumerate() {
        let Some(line) = expected.get(i) else {
            outcome = Err(format!("frame {i}: no expectation"));
            break;
        };
        previous.clear();
        previous.extend_from_slice(decoder.rgba());
        let result = decoder.decode(frame);
        if *line == "HANG" {
            // The reference never returned; the decoder has to refuse.
            tally.reference_hangs += 1;
            if !matches!(result, Err(DecodeError::BlockOutsidePicture { .. })) {
                outcome = Err(format!(
                    "frame {i}: reference hangs, decoder said {result:?}"
                ));
            }
            break;
        }
        tally.frames += 1;
        if line.starts_with("ERR ") {
            tally.reference_exceptions += 1;
            if !matches!(result, Err(DecodeError::Encrypted)) {
                outcome = Err(format!(
                    "frame {i}: reference threw, decoder said {result:?}"
                ));
                break;
            }
        }
        if !picture_matches(line, decoder.width(), decoder.height(), decoder.rgba()) {
            outcome = Err(format!(
                "frame {i}: expected {line}, got {}",
                picture_line(decoder.width(), decoder.height(), decoder.rgba())
            ));
            break;
        }
        match result {
            Ok(info) => {
                if (info.width, info.height) != (decoder.width(), decoder.height()) {
                    outcome = Err(format!("frame {i}: frame size differs from decoder size"));
                    break;
                }
                if !info.resized {
                    if let Err(e) = check_dirty(&previous, decoder.rgba(), &info) {
                        outcome = Err(format!("frame {i}: {e}"));
                        break;
                    }
                    let whole = info
                        .dirty
                        .is_some_and(|r| r.width == info.width && r.height == info.height);
                    if !whole {
                        tally.partial_updates += 1;
                    }
                }
            }
            Err(_) => {
                // A rejected frame of unchanged size draws nothing.
                if previous.len() == decoder.rgba().len() && previous != decoder.rgba() {
                    outcome = Err(format!("frame {i}: rejected frame changed the picture"));
                    break;
                }
            }
        }
    }
    coverage.add(decoder.coverage());
    outcome
}

/// Reads a single-sequence fixture and runs it through [`check_sequence`].
fn check_recording(name: &str) -> (Coverage, Tally) {
    let data = read(&format!("{name}.bin"));
    let text = String::from_utf8(read(&format!("{name}.expect"))).expect("utf-8");
    let expected = expectations(&text);
    assert_eq!(expected.len(), 1, "{name}: one sequence");
    let frames = sequence(&data);
    assert_eq!(frames.len(), expected[0].len(), "{name}: frame count");
    let (mut coverage, mut tally) = (Coverage::default(), Tally::default());
    check_sequence(&frames, &expected[0], &mut coverage, &mut tally)
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(tally.frames, frames.len(), "{name}");
    assert_eq!(
        tally.reference_exceptions + tally.reference_hangs,
        0,
        "{name}"
    );
    (coverage, tally)
}

#[test]
fn real_recordings_are_pixel_identical_to_reference() {
    let mut coverage = Coverage::default();
    let mut partial_updates = 0;
    let mut frames = 0;
    for name in REAL {
        let (c, tally) = check_recording(name);
        coverage.add(&c);
        partial_updates += tally.partial_updates;
        frames += tally.frames;
    }
    println!("{frames} frames compared, {partial_updates} partial updates");
    println!("{coverage:?}");
    // The recordings have to contain full frames and real differential
    // frames. What a live stream of this BMC consists of: 4:4:4 DCT blocks
    // (codes 0/8), residual blocks (2/A) and the end code (9).
    assert!(frames >= 100);
    assert!(
        partial_updates >= 50,
        "only {partial_updates} partial updates"
    );
    assert!(coverage.resizes >= REAL.len() as u64);
    for code in [0x0, 0x2, 0x8, 0x9, 0xA] {
        assert!(
            coverage.block_codes[code] > 0,
            "block code {code:#x} not in the recordings"
        );
    }
    assert!(coverage.frames_444 > 0 && coverage.ended_by_code > 0);
}

/// The synthetic sequences reach what the recordings do not; this test
/// also pins down that they really do reach it.
#[test]
fn synthetic_sequences_are_pixel_identical_and_cover_the_decoder() {
    let mut coverage = Coverage::default();
    let mut tally = Tally::default();
    let mut count = 0;
    for name in PACKS {
        let data = read(&format!("{name}.pack"));
        let text = String::from_utf8(read(&format!("{name}.expect"))).expect("utf-8");
        let expected = expectations(&text);
        let sequences = pack(&data);
        assert_eq!(sequences.len(), expected.len(), "{name}: sequence count");
        for (n, (frames, expected)) in sequences.iter().zip(&expected).enumerate() {
            check_sequence(frames, expected, &mut coverage, &mut tally)
                .unwrap_or_else(|e| panic!("{name} sequence {n}: {e}"));
            count += 1;
        }
    }
    let c = &coverage;
    println!(
        "{count} sequences, {} frames compared, {} reference exceptions, {} reference hangs",
        tally.frames, tally.reference_exceptions, tally.reference_hangs
    );
    println!("{c:?}");
    assert!(tally.frames >= 1000);
    assert!(
        tally.reference_exceptions > 0,
        "no encrypted frame in the fixtures"
    );
    assert!(
        tally.reference_hangs > 0,
        "no out-of-picture block in the fixtures"
    );

    // Every block code the bitstream can carry.
    for (code, &count) in c.block_codes.iter().enumerate() {
        assert!(count > 0, "block code {code:#x} is not covered");
    }
    for (selector, &count) in c.primary_selector.iter().enumerate() {
        assert!(count > 0, "quantisation selector {selector} is not covered");
    }
    for (selector, &count) in c.advance_selector.iter().enumerate() {
        assert!(
            count > 0,
            "advance quantisation selector {selector} is not covered"
        );
    }
    let counters = [
        ("frames_444", c.frames_444),
        ("frames_420", c.frames_420),
        ("frames_other_mode", c.frames_other_mode),
        ("chroma_mapped_blocks", c.chroma_mapped_blocks),
        ("selector_out_of_range", c.selector_out_of_range),
        ("palette_reused", c.palette_reused),
        ("palette_set", c.palette_set),
        ("palette_blocks_subsampled", c.palette_blocks_subsampled),
        ("residual_blocks_subsampled", c.residual_blocks_subsampled),
        ("residual_untracked_pixels", c.residual_untracked_pixels),
        ("residual_negative_channels", c.residual_negative_channels),
        ("zero_run_16", c.zero_run_16),
        ("end_of_block", c.end_of_block),
        ("full_blocks", c.full_blocks),
        ("invalid_codes", c.invalid_codes),
        ("frames_read_past_end", c.frames_read_past_end),
        ("ended_by_code", c.ended_by_code),
        ("ended_by_length", c.ended_by_length),
        ("blocks_clipped_right", c.blocks_clipped_right),
        ("blocks_wrapped", c.blocks_wrapped),
        ("blocks_clipped_bottom", c.blocks_clipped_bottom),
        ("half_height_blocks", c.half_height_blocks),
        ("frames_grid_differs", c.frames_grid_differs),
        ("grid_wraps", c.grid_wraps),
        ("resizes", c.resizes),
        ("frames_stale_layout", c.frames_stale_layout),
    ];
    for (name, count) in counters {
        assert!(count > 0, "{name} is not covered by any fixture");
    }
}

fn load_png(name: &str) -> (u32, u32, Vec<u8>) {
    let data = read(name);
    let mut reader = png::Decoder::new(std::io::Cursor::new(data))
        .read_info()
        .expect("png header");
    let (width, height) = (reader.info().width, reader.info().height);
    assert_eq!(reader.info().color_type, png::ColorType::Rgba, "{name}");
    assert_eq!(reader.info().bit_depth, png::BitDepth::Eight, "{name}");
    let mut pixels = vec![0; width as usize * height as usize * 4];
    reader.next_frame(&mut pixels).expect("png data");
    (width, height, pixels)
}

fn decode_up_to(name: &str, last: usize) -> Decoder {
    let data = read(&format!("{name}.bin"));
    let mut decoder = Decoder::new();
    for frame in &sequence(&data)[..=last] {
        decoder.decode(frame).expect("fixture frame decodes");
    }
    decoder
}

#[test]
fn reference_pictures_match_byte_for_byte() {
    for &(name, index) in PICTURES {
        let (width, height, pixels) = load_png(&format!("{name}-{index:03}.png"));
        let decoder = decode_up_to(name, index);
        assert_eq!(
            (decoder.width(), decoder.height()),
            (width, height),
            "{name} {index}"
        );
        assert_eq!(
            differing_bytes(decoder.rgba(), &pixels),
            0,
            "{name} frame {index}"
        );
        // The picture file and the hash list describe the same reference.
        let text = String::from_utf8(read(&format!("{name}.expect"))).expect("utf-8");
        assert!(picture_matches(
            expectations(&text)[0][index],
            width,
            height,
            &pixels
        ));
    }
}

/// Negative control: the comparisons above must fail when the output is
/// wrong by a single byte, or the input by a single bit.
#[test]
fn comparison_fails_on_a_single_wrong_byte() {
    let (name, index) = PICTURES[0];
    let (width, height, reference) = load_png(&format!("{name}-{index:03}.png"));
    let text = String::from_utf8(read(&format!("{name}.expect"))).expect("utf-8");
    let expected = expectations(&text);
    let line = expected[0][index];
    let decoder = decode_up_to(name, index);
    assert!(picture_matches(line, width, height, decoder.rgba()));

    // One output byte off by one, at the start, in the middle, at the end.
    for position in [0, reference.len() / 2 + 1, reference.len() - 1] {
        let mut wrong = decoder.rgba().to_vec();
        wrong[position] ^= 1;
        assert!(
            !picture_matches(line, width, height, &wrong),
            "byte {position}"
        );
        assert_eq!(differing_bytes(&wrong, &reference), 1, "byte {position}");
    }
    // A picture one byte short.
    let short = &decoder.rgba()[..reference.len() - 1];
    assert!(!picture_matches(line, width, height, short));
    assert_eq!(differing_bytes(short, &reference), 1);

    // One input bit flipped in the first frame: the sequence check has to
    // notice, at that very frame.
    let data = read(&format!("{name}.bin"));
    let frames = sequence(&data);
    let mut tampered = frames[0].to_vec();
    tampered[HEADER_LEN + 1000] ^= 0x10;
    let mut altered: Vec<&[u8]> = frames.clone();
    altered[0] = &tampered;
    let verdict = check_sequence(
        &altered,
        &expected[0],
        &mut Coverage::default(),
        &mut Tally::default(),
    );
    let message = verdict.expect_err("a corrupted frame must not pass");
    assert!(message.starts_with("frame 0: expected"), "{message}");

    // One hex digit of an expectation changed.
    let mut lines: Vec<String> = expected[0].iter().map(|l| l.to_string()).collect();
    let last = lines[1].pop().expect("non-empty");
    lines[1].push(if last == '0' { '1' } else { '0' });
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let verdict = check_sequence(
        &frames,
        &lines,
        &mut Coverage::default(),
        &mut Tally::default(),
    );
    assert!(
        verdict
            .expect_err("a wrong hash must not pass")
            .starts_with("frame 1: expected")
    );

    // Frames out of order: the differential stream no longer adds up.
    let data = read("real-pointer.bin");
    let text = String::from_utf8(read("real-pointer.expect")).expect("utf-8");
    let mut frames = sequence(&data);
    frames.swap(3, 4);
    let verdict = check_sequence(
        &frames,
        &expectations(&text)[0],
        &mut Coverage::default(),
        &mut Tally::default(),
    );
    assert!(verdict.is_err(), "swapped frames must not pass");
}
