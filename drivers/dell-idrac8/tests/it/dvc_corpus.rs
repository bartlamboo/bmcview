//! Differential proof of the DVC decoder: replays recorded packet streams and
//! compares the whole picture, after every packet, with what the reference
//! decoder (the vendor JavaScript, run by
//! `tests/fixtures/dell-idrac8/record.mjs`) produced for the same packets.
//!
//! All streams are synthetic. No stream comes from a real iDRAC8.

use std::collections::BTreeMap;

use bmcview_driver_dell_idrac8::video::{DecodeError, Decoder, Path, UNVERIFIED};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/dell-idrac8/corpus.bin"
);

/// What the recorder saw the reference do with one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Decoded, no "picture updated" notification.
    Quiet,
    /// Decoded, the reference announced an updated picture.
    Updated,
    /// carlo's browser adapter refuses the packet before the decoder.
    Rejected,
    /// The reference threw on an invalid picture size; the stream ends.
    Threw,
}

#[derive(Debug, Clone)]
struct Step {
    packet: Vec<u8>,
    status: Status,
    width: u32,
    height: u32,
    /// The reference picture after this packet, when it differs from before.
    picture: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct Stream {
    name: String,
    steps: Vec<Step>,
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let part = self
            .data
            .get(self.at..self.at + n)
            .expect("corpus file is cut short");
        self.at += n;
        part
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> u32 {
        let b = self.take(2);
        u32::from(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> usize {
        let b = self.take(4);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize
    }
}

fn parse(data: &[u8]) -> Vec<Stream> {
    let mut c = Cursor { data, at: 0 };
    assert_eq!(c.take(8), b"DVCFIX1\n", "not a DVC corpus file");
    let mut streams = Vec::new();
    loop {
        match c.u8() {
            0 => break,
            1 => {}
            tag => panic!("unknown corpus record {tag}"),
        }
        let name_len = c.u16() as usize;
        let name = String::from_utf8(c.take(name_len).to_vec()).unwrap();
        let count = c.u32();
        let mut steps = Vec::with_capacity(count);
        for _ in 0..count {
            let len = c.u32();
            let packet = c.take(len).to_vec();
            let status = match c.u8() {
                0 => Status::Quiet,
                1 => Status::Updated,
                2 => Status::Rejected,
                3 => Status::Threw,
                s => panic!("unknown status {s}"),
            };
            let width = c.u16();
            let height = c.u16();
            let picture = if c.u8() != 0 {
                let len = c.u32();
                let body = c.take(len);
                let mut rgba = Vec::with_capacity((width * height * 4) as usize);
                for run in body.as_chunks::<6>().0 {
                    let n = u16::from_le_bytes([run[0], run[1]]);
                    for _ in 0..n {
                        rgba.extend_from_slice(&run[2..6]);
                    }
                }
                assert_eq!(rgba.len(), (width * height * 4) as usize, "{name}");
                Some(rgba)
            } else {
                None
            };
            steps.push(Step {
                packet,
                status,
                width,
                height,
                picture,
            });
        }
        streams.push(Stream { name, steps });
    }
    assert_eq!(c.at, data.len(), "trailing bytes in corpus");
    streams
}

fn load() -> Vec<Stream> {
    let data = std::fs::read(CORPUS).unwrap_or_else(|e| panic!("{CORPUS}: {e}"));
    parse(&data)
}

#[derive(Default)]
struct Totals {
    packets: u64,
    pictures_compared: u64,
    bytes_compared: u64,
    frames: u64,
    hits: BTreeMap<&'static str, u64>,
}

fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    if a.len() != b.len() {
        return Some(a.len().min(b.len()));
    }
    a.iter().zip(b).position(|(x, y)| x != y)
}

/// Replay one stream. `Err` describes the first disagreement with the record.
fn replay(stream: &Stream, totals: &mut Totals) -> Result<(), String> {
    let mut dec = Decoder::new();
    let mut expected: Vec<u8> = Vec::new();
    let mut before: Vec<u8> = Vec::new();
    for (n, step) in stream.steps.iter().enumerate() {
        let at = format!("{} packet {n}", stream.name);
        before.clear();
        before.extend_from_slice(dec.rgba());
        let before_size = (dec.width(), dec.height());
        let result = dec.feed(&step.packet);
        totals.packets += 1;

        match (step.status, &result) {
            (
                Status::Rejected,
                Err(DecodeError::TooShort { .. } | DecodeError::UnsupportedKind { .. }),
            ) => {}
            (Status::Rejected, other) => {
                return Err(format!("{at}: adapter rejects, decoder said {other:?}"));
            }
            (Status::Threw, Err(DecodeError::InvalidResolution { .. })) => {
                if dec.width() != 0 || dec.height() != 0 || !dec.rgba().is_empty() {
                    return Err(format!("{at}: picture kept after an invalid size"));
                }
                // The reference is inconsistent from here on; the recorder
                // stopped the stream.
                if n + 1 != stream.steps.len() {
                    return Err(format!("{at}: record continues after a throw"));
                }
                break;
            }
            (Status::Threw, other) => {
                return Err(format!("{at}: reference threw, decoder said {other:?}"));
            }
            (_, Ok(_) | Err(DecodeError::UnsupportedDepth { .. })) => {}
            (_, Err(e)) => return Err(format!("{at}: unexpected error {e:?}")),
        }

        if let Some(picture) = &step.picture {
            expected.clone_from(picture);
        }
        // The whole picture, every packet.
        if (dec.width(), dec.height()) != (step.width, step.height) {
            return Err(format!(
                "{at}: size {}x{}, reference {}x{}",
                dec.width(),
                dec.height(),
                step.width,
                step.height
            ));
        }
        if let Some(i) = first_difference(dec.rgba(), &expected) {
            return Err(format!(
                "{at}: picture differs at byte {i} (pixel {}, channel {}): {:?} vs reference {:?}",
                i / 4,
                i % 4,
                dec.rgba().get(i),
                expected.get(i)
            ));
        }
        totals.pictures_compared += 1;
        totals.bytes_compared += expected.len() as u64;

        // What `feed` reported must be true of the picture.
        match result {
            Ok(Some(frame)) => {
                totals.frames += 1;
                if (frame.width, frame.height) != (dec.width(), dec.height()) {
                    return Err(format!("{at}: frame size is not the picture size"));
                }
                if frame.resized != (before_size != (dec.width(), dec.height())) {
                    return Err(format!("{at}: wrong `resized`"));
                }
                if !frame.resized && frame.dirty.is_none() {
                    return Err(format!("{at}: frame without any change"));
                }
                let (w, h) = (frame.width as usize, frame.height as usize);
                let now = dec.rgba();
                for y in 0..h {
                    for x in 0..w {
                        let inside = frame.dirty.is_some_and(|d| {
                            let (x, y) = (x as u32, y as u32);
                            x >= d.x && x < d.x + d.w && y >= d.y && y < d.y + d.h
                        });
                        if inside {
                            continue;
                        }
                        let i = (y * w + x) * 4;
                        let unchanged = if frame.resized {
                            now[i..i + 4] == [0, 0, 0, 0]
                        } else {
                            now[i..i + 4] == before[i..i + 4]
                        };
                        if !unchanged {
                            return Err(format!("{at}: pixel {x},{y} changed outside dirty"));
                        }
                    }
                }
                if let Some(d) = frame.dirty
                    && (d.w == 0 || d.h == 0 || d.x + d.w > frame.width || d.y + d.h > frame.height)
                {
                    return Err(format!("{at}: dirty rectangle {d:?} outside the picture"));
                }
            }
            Ok(None) | Err(_) => {
                if dec.rgba() != before.as_slice() || before_size != (dec.width(), dec.height()) {
                    return Err(format!("{at}: picture changed without a frame"));
                }
            }
        }
    }
    for (path, n) in dec.path_hits() {
        *totals.hits.entry(path.name()).or_default() += n;
    }
    Ok(())
}

#[test]
fn corpus_matches_reference_after_every_packet() {
    let streams = load();
    let mut totals = Totals::default();
    for stream in &streams {
        if let Err(e) = replay(stream, &mut totals) {
            panic!("{e}");
        }
    }
    println!(
        "{} streams, {} packets, {} pictures compared ({} bytes), {} frames reported",
        streams.len(),
        totals.packets,
        totals.pictures_compared,
        totals.bytes_compared,
        totals.frames
    );
    // The corpus must be what it claims to be, not an empty file that passes.
    assert!(
        streams.len() >= 500,
        "corpus has only {} streams",
        streams.len()
    );
    assert!(totals.pictures_compared >= 5000);
    assert!(totals.bytes_compared >= 10_000_000);
}

/// Every decoder path is either reached by the corpus (so: compared with the
/// reference) or listed as UNVERIFIED, never both, never neither.
#[test]
fn corpus_coverage_matches_unverified_list() {
    let streams = load();
    let mut totals = Totals::default();
    for stream in &streams {
        replay(stream, &mut totals).unwrap_or_else(|e| panic!("{e}"));
    }
    let mut unreached = Vec::new();
    let mut wrongly_listed = Vec::new();
    for path in Path::ALL {
        let hits = totals.hits.get(path.name()).copied().unwrap_or(0);
        println!("{:>10}  {}", hits, path.name());
        let listed = UNVERIFIED.contains(path);
        if hits == 0 && !listed {
            unreached.push(path.name());
        }
        if hits > 0 && listed {
            wrongly_listed.push(path.name());
        }
    }
    assert!(
        unreached.is_empty(),
        "paths no corpus stream reaches, missing from video::UNVERIFIED: {unreached:?}"
    );
    assert!(
        wrongly_listed.is_empty(),
        "paths listed in video::UNVERIFIED that the corpus does reach: {wrongly_listed:?}"
    );
}

/// The comparison must be able to fail: one byte off, in the expected picture
/// or in the packet data, has to be reported.
#[test]
fn negative_control_one_byte_difference_is_detected() {
    let streams = load();
    let mut expected_flips = 0;
    for stream in &streams {
        // One channel of one pixel of the last recorded picture, off by one.
        let Some(last) = stream.steps.iter().rposition(|s| {
            s.picture.as_ref().is_some_and(|p| !p.is_empty()) && s.status != Status::Threw
        }) else {
            continue;
        };
        for which in [0usize, 1] {
            let mut broken = stream.clone();
            let picture = broken.steps[last].picture.as_mut().unwrap();
            let i = if which == 0 { 0 } else { picture.len() - 1 };
            picture[i] ^= 1;
            let result = replay(&broken, &mut Totals::default());
            let err = result.expect_err(&format!(
                "{}: a changed expected byte went unnoticed",
                stream.name
            ));
            assert!(err.contains("picture differs at byte"), "{err}");
            expected_flips += 1;
        }
    }
    assert!(expected_flips >= 1000, "only {expected_flips} controls ran");

    // One bit of one payload byte: carlo's own vector, red pixel `fc 00`.
    let vector = streams
        .iter()
        .find(|s| s.name == "edge/carlo-vector")
        .expect("carlo vector missing from corpus");
    replay(vector, &mut Totals::default()).expect("the unmodified vector must pass");
    let mut broken = vector.clone();
    assert_eq!(broken.steps[0].packet[20..], [0xfc, 0x00]);
    broken.steps[0].packet[21] ^= 1;
    let err = replay(&broken, &mut Totals::default()).expect_err("changed packet byte unnoticed");
    assert!(err.contains("picture differs at byte 2"), "{err}");

    // Width and height swapped in the header (a 3x2 picture read as 2x3).
    let mut dec = Decoder::new();
    let mut packet = b"VIDS\x00\x81\x00\x20\0\0\0\0\x00\x02\x00\x03\x07\0\0\0".to_vec();
    packet.extend_from_slice(&[0xfc, 0x00, 0x83, 0xe0, 0x80, 0x1f, 0x22]);
    dec.feed(&packet).unwrap();
    assert_eq!((dec.width(), dec.height()), (3, 2));
}

/// carlo's regression vector (`tests/unit/test_bmc_kvm_dell.py`), spelled out.
#[test]
fn carlo_unit_vector() {
    let mut dec = Decoder::new();
    let first = b"VIDS\x00\x81\x00\x16\0\0\0\0\x00\x01\x00\x01\x07\0\0\0\xfc\x00";
    let frame = dec.feed(first).unwrap().expect("a refresh frame");
    assert_eq!((frame.width, frame.height, frame.resized), (1, 1, true));
    assert_eq!(dec.rgba(), &[248, 0, 0, 255]);
    // "No change" for one pixel: nothing written, picture as before.
    let second = b"VIDS\x00\x81\x00\x15\0\0\0\0\x00\x01\x00\x01\x03\0\0\0\x01";
    assert_eq!(dec.feed(second).unwrap(), None);
    assert_eq!(dec.rgba(), &[248, 0, 0, 255]);
}

fn check_sane(dec: &Decoder) {
    let (w, h) = (dec.width() as usize, dec.height() as usize);
    assert!(w <= 4096 && h <= 4096);
    assert_eq!(dec.rgba().len(), w * h * 4);
}

/// Every packet of every stream, cut at every length, at the point in the
/// stream where it occurs: no panic, picture stays consistent.
#[test]
fn truncated_packets_do_not_panic() {
    let streams = load();
    let mut cuts = 0u64;
    for stream in streams.iter().filter(|s| {
        // Small pictures only: each cut clones the decoder state.
        s.steps.iter().all(|p| p.width * p.height <= 400)
    }) {
        for (n, step) in stream.steps.iter().enumerate() {
            for len in 0..step.packet.len() {
                // The decoder is one live stream (not `Clone`): rebuild it.
                let mut dec = Decoder::new();
                for earlier in &stream.steps[..n] {
                    let _ = dec.feed(&earlier.packet);
                }
                let _ = dec.feed(&step.packet[..len]);
                check_sane(&dec);
                // And it keeps working afterwards.
                let _ = dec.feed(&step.packet);
                check_sane(&dec);
                cuts += 1;
            }
        }
    }
    println!("{cuts} truncated packets fed");
    assert!(cuts > 20_000);
}

fn video_packet(kind: u8, width: u16, height: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = b"VIDS\x00".to_vec();
    p.push(kind);
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    p.extend_from_slice(&height.to_be_bytes());
    p.extend_from_slice(&width.to_be_bytes());
    p.extend_from_slice(&[flags, 0, 0, 0]);
    p.extend_from_slice(payload);
    p
}

/// The one deliberate difference from the reference: a frame that makes the
/// two-colour search walk the whole picture again and again is cut off
/// instead of decoded for minutes. (Not compared with the reference.)
#[test]
fn hostile_two_colour_frame_is_cut_off() {
    let mut dec = Decoder::new();
    // 1024x1024 in one colour: a literal pixel, then "repeat" for the rest.
    let pixels = 1024usize * 1024;
    let mut solid = vec![0x80, 0x01];
    let mut rest = pixels - 1;
    while rest > 0 {
        solid.push(0x20 | (rest & 0x1f) as u8);
        rest >>= 5;
    }
    let frame = dec.feed(&video_packet(0x81, 1024, 1024, 7, &solid));
    assert!(matches!(frame, Ok(Some(f)) if f.resized));
    assert_eq!(&dec.rgba()[pixels * 4 - 4..], &[0, 0, 8, 255]);

    // Two-colour commands with no second colour anywhere: each one searches
    // back to the first pixel. Unlimited, this frame takes ~30 s in release.
    let started = std::time::Instant::now();
    let hostile = vec![0x60u8; pixels / 4];
    assert_eq!(
        dec.feed(&video_packet(0x81, 1024, 1024, 3, &hostile)),
        Err(DecodeError::TooExpensive)
    );
    println!("cut off after {:?}", started.elapsed());
    assert_eq!((dec.width(), dec.height(), dec.rgba().len()), (0, 0, 0));
    let hits: BTreeMap<_, _> = dec.path_hits().map(|(p, n)| (p.name(), n)).collect();
    assert_eq!(hits["SeriesScanLimit"], 1);

    // Differential frames are ignored until the next refresh frame.
    assert_eq!(
        dec.feed(&video_packet(0x81, 2, 1, 3, &[0x80, 0x1f, 0x21])),
        Ok(None)
    );
    let frame = dec.feed(&video_packet(0x81, 2, 1, 7, &[0x80, 0x1f, 0x21]));
    assert!(matches!(frame, Ok(Some(f)) if f.resized));
    assert_eq!(dec.rgba(), &[0, 0, 248, 255, 0, 0, 248, 255]);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

/// Random bytes behind plausible and implausible headers: no panic, no
/// out-of-bounds, sizes stay within the limit. (Not compared with anything.)
#[test]
fn random_data_does_not_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let kinds = [0x81u8, 0x82, 0x83, 0x8a, 0x8f];
    let mut frames = 0u64;
    let mut errors = 0u64;
    for _ in 0..3000 {
        let mut dec = Decoder::new();
        let (w, h) = (1 + rng.below(40) as u16, 1 + rng.below(24) as u16);
        for _ in 0..12 {
            let roll = rng.below(100);
            let mut packet: Vec<u8>;
            if roll < 4 {
                // Anything at all.
                packet = (0..rng.below(64)).map(|_| rng.byte()).collect();
            } else if roll < 12 {
                packet = b"BEEF\x82\x04\x00\x10".to_vec();
                packet.push(
                    [7, 9, 12, 15, 18, 21, 23, 8, 16, 24, 32, 0, 200][rng.below(13) as usize],
                );
                packet.push((rng.below(5) != 0) as u8);
            } else {
                packet = b"VIDS\x00".to_vec();
                packet.push(kinds[rng.below(5) as usize]);
                packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                let (mut pw, mut ph) = (w, h);
                if roll < 16 {
                    // Any size, including 0 and far too large.
                    pw = rng.next() as u16;
                    ph = rng.next() as u16;
                } else if roll < 20 {
                    pw = 1 + rng.below(64) as u16;
                }
                packet.extend_from_slice(&ph.to_be_bytes());
                packet.extend_from_slice(&pw.to_be_bytes());
                packet.push(if rng.below(4) == 0 { rng.byte() } else { 7 });
                packet.extend_from_slice(&[0, 0, 0]);
                let len = rng.below(1 + u64::from(w) * u64::from(h) * 3);
                packet.extend((0..len).map(|_| rng.byte()));
            }
            match dec.feed(&packet) {
                Ok(Some(frame)) => {
                    frames += 1;
                    assert_eq!((frame.width, frame.height), (dec.width(), dec.height()));
                }
                Ok(None) => {}
                Err(_) => errors += 1,
            }
            check_sane(&dec);
        }
    }
    println!("{frames} frames, {errors} errors");
    assert!(frames > 5000 && errors > 100);
}

/// Extra reference-recorded streams (`record.mjs fuzz`), too large to commit:
/// `DVC_EXTRA_CORPUS=<file>[:<file>...] cargo test -- --ignored`.
#[test]
#[ignore = "needs DVC_EXTRA_CORPUS, files recorded with record.mjs fuzz"]
fn extra_corpus_matches_reference() {
    let files = std::env::var("DVC_EXTRA_CORPUS").expect("DVC_EXTRA_CORPUS is not set");
    let mut totals = Totals::default();
    let mut streams = 0;
    for file in files.split(':') {
        for stream in parse(&std::fs::read(file).unwrap()) {
            replay(&stream, &mut totals).unwrap_or_else(|e| panic!("{file}: {e}"));
            streams += 1;
        }
    }
    println!(
        "{streams} streams, {} packets, {} pictures compared ({} bytes)",
        totals.packets, totals.pictures_compared, totals.bytes_compared
    );
    assert!(streams > 0);
}
