//! Fixture format shared by `tests/it/video_pixels.rs` and
//! `examples/video_compare.rs`.
//!
//! A fixture is a pair of files:
//!
//! * `<name>.rects` — what the BMC sent: for every framebuffer-update
//!   rectangle, in order, its 20-byte wire header (x, y, width, height as
//!   u16; encoding, mode, payload length as i32; all big-endian) followed by
//!   the payload.
//! * `<name>.expect` — what the vendor's viewer shows after each of those
//!   rectangles: the magic `ATENEXP1`, then per rectangle a u8 status
//!   (0 = decoded to the end-of-frame code, anything else = the viewer gave
//!   up on the rectangle), u16 width, u16 height, u8 kind (0 = picture,
//!   1 = XOR against the previous picture), u32 length and that many bytes
//!   of zlib-compressed RGBA (`width * height * 4` bytes).
#![allow(dead_code)]

use bmcview_driver_supermicro_aten::video::{Decoder, RectHeader};

pub struct WireRect<'a> {
    pub width: u16,
    pub height: u16,
    pub encoding: i32,
    pub payload: &'a [u8],
}

pub fn parse_rects(mut data: &[u8]) -> Vec<WireRect<'_>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (header, rest) = data.split_at(20);
        let be16 = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
        let be32 = |at: usize| i32::from_be_bytes(header[at..at + 4].try_into().unwrap());
        let (payload, rest) = rest.split_at(usize::try_from(be32(16)).unwrap());
        out.push(WireRect {
            width: be16(4),
            height: be16(6),
            encoding: be32(8),
            payload,
        });
        data = rest;
    }
    out
}

pub struct Expected {
    /// The viewer reached the end-of-frame code.
    pub complete: bool,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

pub fn parse_expect(data: &[u8]) -> Vec<Expected> {
    let mut data = data.strip_prefix(b"ATENEXP1").expect("expect-file magic");
    let mut out: Vec<Expected> = Vec::new();
    while !data.is_empty() {
        let (header, rest) = data.split_at(10);
        let width = u16::from_be_bytes([header[1], header[2]]);
        let height = u16::from_be_bytes([header[3], header[4]]);
        let length = u32::from_be_bytes(header[6..10].try_into().unwrap()) as usize;
        let (body, rest) = rest.split_at(length);
        let mut rgba = miniz_oxide::inflate::decompress_to_vec_zlib(body).expect("zlib");
        assert_eq!(rgba.len(), usize::from(width) * usize::from(height) * 4);
        if header[5] == 1 {
            let previous = &out.last().expect("delta needs a previous picture").rgba;
            assert_eq!(previous.len(), rgba.len());
            for (byte, old) in rgba.iter_mut().zip(previous) {
                *byte ^= old;
            }
        }
        out.push(Expected {
            complete: header[0] == 0,
            width,
            height,
            rgba,
        });
        data = rest;
    }
    out
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    pub rects: usize,
    pub complete: usize,
    pub bytes_compared: u64,
}

/// Decodes `rects` in order with one decoder and compares after every
/// rectangle: the whole picture byte for byte, success against the viewer's
/// status, and that nothing outside the reported dirty box changed.
pub fn compare(rects: &[u8], expect: &[u8]) -> Result<Totals, String> {
    let rects = parse_rects(rects);
    let expect = parse_expect(expect);
    if rects.len() != expect.len() {
        return Err(format!(
            "{} rectangles but {} expected pictures",
            rects.len(),
            expect.len()
        ));
    }
    let mut decoder = Decoder::new();
    let mut previous: Vec<u8> = Vec::new();
    let mut totals = Totals::default();
    for (step, (rect, want)) in rects.iter().zip(&expect).enumerate() {
        if (rect.width, rect.height) != (want.width, want.height) {
            return Err(format!("step {step}: fixture size mismatch"));
        }
        let size_changed =
            (decoder.width(), decoder.height()) != (u32::from(rect.width), u32::from(rect.height));
        let header = RectHeader {
            width: rect.width,
            height: rect.height,
        };
        let result = decoder.decode(&header, rect.payload);
        if result.is_ok() != want.complete {
            return Err(format!(
                "step {step}: decoder said {result:?}, viewer complete = {}",
                want.complete
            ));
        }
        let got = decoder.rgba();
        if got.len() != want.rgba.len() {
            return Err(format!("step {step}: picture is {} bytes", got.len()));
        }
        let differing = got.iter().zip(&want.rgba).filter(|(a, b)| a != b).count();
        if differing != 0 {
            let first = got
                .iter()
                .zip(&want.rgba)
                .position(|(a, b)| a != b)
                .unwrap();
            let pixel = first / 4;
            return Err(format!(
                "step {step}: {differing} differing bytes, first at x={} y={} channel {}",
                pixel % usize::from(rect.width),
                pixel / usize::from(rect.width),
                first % 4
            ));
        }
        if let Ok(frame) = result {
            if frame.resized != size_changed {
                return Err(format!("step {step}: resized = {}", frame.resized));
            }
            if !size_changed {
                let width = usize::from(rect.width);
                let inside = |pixel: usize| {
                    frame.dirty.is_some_and(|d| {
                        let (x, y) = ((pixel % width) as u32, (pixel / width) as u32);
                        x >= d.x && x < d.x + d.width && y >= d.y && y < d.y + d.height
                    })
                };
                let stray = got
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(previous.as_chunks::<4>().0)
                    .enumerate()
                    .find(|(pixel, (new, old))| new != old && !inside(*pixel));
                if let Some((pixel, _)) = stray {
                    return Err(format!(
                        "step {step}: pixel x={} y={} changed outside dirty box {:?}",
                        pixel % width,
                        pixel / width,
                        frame.dirty
                    ));
                }
            }
        }
        previous.clear();
        previous.extend_from_slice(got);
        totals.rects += 1;
        totals.complete += usize::from(want.complete);
        totals.bytes_compared += got.len() as u64;
    }
    Ok(totals)
}
