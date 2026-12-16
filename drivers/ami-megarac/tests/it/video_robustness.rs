//! The video decoder must survive any input: truncated frames, random
//! bytes, hostile headers. It may return an error or garbage pixels, but it
//! must not panic, read out of bounds, or run away.

use bmcview_driver_ami_megarac::video::{DecodeError, Decoder, HEADER_LEN, MAX_DIMENSION};

/// Small deterministic generator (xorshift64*), so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 33) as usize % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 56) as u8).collect()
    }
}

/// A header with the given picture size, mode byte and data length.
fn header(width: u16, height: u16, mode: u8, compress_size: u32) -> Vec<u8> {
    let mut h = vec![0u8; HEADER_LEN];
    h[4..6].copy_from_slice(&width.to_le_bytes());
    h[6..8].copy_from_slice(&height.to_le_bytes());
    h[13..15].copy_from_slice(&width.to_le_bytes());
    h[15..17].copy_from_slice(&height.to_le_bytes());
    h[44] = 4;
    h[47] = 7;
    h[55] = mode;
    h[69..73].copy_from_slice(&compress_size.to_le_bytes());
    h
}

fn frame(width: u16, height: u16, mode: u8, data: &[u8]) -> Vec<u8> {
    let mut f = header(width, height, mode, data.len() as u32);
    f.extend_from_slice(data);
    f
}

/// After whatever happened, the decoder's own invariants must hold.
fn check_invariants(decoder: &Decoder) {
    assert_eq!(
        decoder.rgba().len(),
        decoder.width() as usize * decoder.height() as usize * 4
    );
    assert!(decoder.width() <= MAX_DIMENSION && decoder.height() <= MAX_DIMENSION);
}

fn real_frames() -> Vec<Vec<u8>> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/ami-megarac/real-pointer.bin");
    let data = std::fs::read(path).expect("fixture");
    let mut buf = &data[..];
    let mut frames = Vec::new();
    while let Some((len, rest)) = buf.split_first_chunk::<4>() {
        let n = u32::from_le_bytes(*len) as usize;
        frames.push(rest[..n].to_vec());
        buf = &rest[n..];
    }
    frames
}

#[test]
fn short_input_is_an_error() {
    let mut decoder = Decoder::new();
    let full = frame(64, 48, 0, &[0u8; 64]);
    for len in 0..HEADER_LEN {
        assert_eq!(
            decoder.decode(&full[..len]),
            Err(DecodeError::TooShort { len })
        );
    }
    check_invariants(&decoder);
    assert_eq!((decoder.width(), decoder.height()), (0, 0));
    assert!(decoder.rgba().is_empty());
}

#[test]
fn data_shorter_than_announced_is_an_error() {
    let frames = real_frames();
    let full = &frames[0];
    let announced = full.len() - HEADER_LEN;
    let mut decoder = Decoder::new();
    let mut rng = Rng(7);
    let mut cuts: Vec<usize> = (0..200)
        .map(|_| HEADER_LEN + rng.below(full.len() - HEADER_LEN))
        .collect();
    cuts.extend([
        HEADER_LEN,
        HEADER_LEN + 1,
        HEADER_LEN + 3,
        HEADER_LEN + 4,
        full.len() - 1,
    ]);
    for cut in cuts {
        assert_eq!(
            decoder.decode(&full[..cut]),
            Err(DecodeError::Truncated {
                announced,
                available: cut - HEADER_LEN
            }),
            "cut at {cut}"
        );
        check_invariants(&decoder);
    }
    // The decoder is still usable afterwards.
    let info = decoder.decode(full).expect("intact frame");
    assert_eq!((info.width, info.height), (1024, 768));
    assert!(info.resized);
}

#[test]
fn truncated_streams_with_a_consistent_header_do_not_panic() {
    // The data is cut short and the header says so: the decoder runs off
    // the end of real compressed data at many different places.
    let frames = real_frames();
    let mut rng = Rng(11);
    let mut decoder = Decoder::new();
    for round in 0..60 {
        let source = &frames[if round % 3 == 0 {
            0
        } else {
            3 + rng.below(frames.len() - 3)
        }];
        let keep = rng.below(source.len() - HEADER_LEN + 1);
        let mut cut = source[..HEADER_LEN + keep].to_vec();
        cut[69..73].copy_from_slice(&(keep as u32).to_le_bytes());
        let _ = decoder.decode(&cut);
        check_invariants(&decoder);
    }
}

#[test]
fn corrupted_real_frames_do_not_panic() {
    let frames = real_frames();
    let mut rng = Rng(23);
    let mut decoder = Decoder::new();
    for round in 0..60 {
        let mut f = frames[3 + rng.below(frames.len() - 3)].clone();
        for _ in 0..1 + rng.below(8) {
            // Mostly the data, sometimes the header too.
            let at = if round % 4 == 0 {
                rng.below(f.len())
            } else {
                HEADER_LEN + rng.below(f.len() - HEADER_LEN)
            };
            f[at] ^= 1 << rng.below(8);
        }
        let _ = decoder.decode(&f);
        check_invariants(&decoder);
    }
}

#[test]
fn random_data_does_not_panic() {
    let mut rng = Rng(42);
    let sizes: [(u16, u16); 9] = [
        (1, 1),
        (8, 8),
        (17, 9),
        (64, 48),
        (100, 75),
        (320, 200),
        (640, 480),
        (800, 600),
        (1024, 768),
    ];
    let mut decoder = Decoder::new();
    for round in 0..400 {
        let (w, h) = sizes[rng.below(sizes.len())];
        let mode = [0, 0, 1, 1, 2, 255][rng.below(6)];
        let len = rng.below(if round % 10 == 0 { 20_000 } else { 600 });
        let mut f = frame(w, h, mode, &rng.bytes(len));
        f[44] = rng.below(256) as u8; // quantisation selectors, in and out of range
        f[45] = rng.below(3) as u8;
        f[47] = rng.below(256) as u8;
        if round % 7 == 0 {
            // A destination size unrelated to the source size.
            let (dw, dh) = sizes[rng.below(sizes.len())];
            f[13..15].copy_from_slice(&dw.to_le_bytes());
            f[15..17].copy_from_slice(&dh.to_le_bytes());
        }
        let _ = decoder.decode(&f);
        check_invariants(&decoder);
    }
}

#[test]
fn fully_random_frames_do_not_panic() {
    // Header and all: sizes up to 65535, lengths that lie, any flag set.
    let mut rng = Rng(1234);
    let mut decoder = Decoder::new();
    let mut accepted = 0;
    for round in 0..3000 {
        let len = rng.below(400);
        let mut f = rng.bytes(len);
        if round % 2 == 0 && f.len() >= HEADER_LEN {
            // Keep the size small enough to get past the size check often.
            f[5] &= 0x03;
            f[7] &= 0x03;
            let fits = (f.len() - HEADER_LEN) as u32;
            f[69..73].copy_from_slice(&rng.below(fits as usize + 1).to_le_bytes()[..4]);
            f[53] = 0;
        }
        if decoder.decode(&f).is_ok() {
            accepted += 1;
        }
        check_invariants(&decoder);
    }
    assert!(
        accepted > 100,
        "only {accepted} random frames got past the header checks"
    );
}

#[test]
fn hostile_headers_are_rejected() {
    let mut decoder = Decoder::new();
    let data = [0u8; 32];
    for (w, h) in [
        (0u16, 0u16),
        (0, 768),
        (1024, 0),
        (4097, 768),
        (1024, 4097),
        (65535, 65535),
    ] {
        assert_eq!(
            decoder.decode(&frame(w, h, 0, &data)),
            Err(DecodeError::UnsupportedSize {
                width: u32::from(w),
                height: u32::from(h)
            })
        );
        check_invariants(&decoder);
    }
    // The largest picture the decoder accepts, in both chroma modes.
    for mode in [0, 1] {
        let info = decoder
            .decode(&frame(4096, 4096, mode, &data))
            .expect("largest size");
        assert_eq!((info.width, info.height), (4096, 4096));
        check_invariants(&decoder);
    }

    // RC4 flagged.
    let mut encrypted = frame(64, 48, 0, &data);
    encrypted[53] = 1;
    assert_eq!(decoder.decode(&encrypted), Err(DecodeError::Encrypted));

    // CompressSize larger than anything that could follow.
    let mut lying = frame(64, 48, 0, &data);
    lying[69..73].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decoder.decode(&lying),
        Err(DecodeError::Truncated {
            announced: u32::MAX as usize,
            available: 32
        })
    );

    // CompressSize 0: nothing to draw, nothing changes.
    let mut decoder = Decoder::new();
    decoder
        .decode(&frame(64, 48, 0, &data))
        .expect("plain frame");
    let before = decoder.rgba().to_vec();
    let info = decoder.decode(&frame(64, 48, 0, &[])).expect("empty frame");
    assert_eq!(info.dirty, None);
    assert!(!info.resized);
    assert_eq!(decoder.rgba(), &before[..]);
}

#[test]
fn block_outside_the_picture_is_rejected_not_looped_on() {
    // 4:4:4, explicit-address DCT block (code 8) at block column 200 of a
    // 64-pixel-wide picture. The vendor decoder never returns from this.
    // Bits, MSB first in each little-endian 32-bit word:
    // 1000 | x = 200 (8 bits) | y = 0 (8 bits) | zeros.
    let word: u32 = (0x8 << 28) | (200 << 20);
    let mut data = word.to_le_bytes().to_vec();
    data.extend_from_slice(&[0u8; 28]);
    let mut decoder = Decoder::new();
    let result = decoder.decode(&frame(64, 48, 0, &data));
    assert!(
        matches!(
            result,
            Err(DecodeError::BlockOutsidePicture {
                block_x: 200,
                block_y: 0
            })
        ),
        "{result:?}"
    );
    check_invariants(&decoder);
    // Still usable.
    decoder
        .decode(&frame(64, 48, 0, &[0u8; 32]))
        .expect("next frame");
}
