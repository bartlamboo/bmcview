//! Decode a recorded frame sequence and print one line per frame:
//! `<width> <height> <sha256 of the full RGBA picture>`, prefixed with `ERR`
//! and followed by the reason when the frame was rejected.
//!
//! Usage: `video_dump <container>... [--coverage] [--bench N] [--raw DIR]`
//!
//! Container format (also used by the test fixtures): repeated
//! `[u32 LE length][86-byte frame header + compressed data]`.

use std::time::Instant;

use bmcview_driver_ami_megarac::video::{Coverage, Decoder};
use sha2::{Digest, Sha256};

fn frames(mut buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some((len, rest)) = buf.split_first_chunk::<4>() {
        let n = u32::from_le_bytes(*len) as usize;
        let Some(frame) = rest.get(..n) else { break };
        out.push(frame);
        buf = &rest[n..];
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value_of = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
    };
    let bench = value_of("--bench").and_then(|n| n.parse::<u32>().ok());
    let raw_dir = value_of("--raw");
    let mut skip = false;
    let mut paths = Vec::new();
    for a in &args {
        if skip {
            skip = false;
        } else if a == "--bench" || a == "--raw" {
            skip = true;
        } else if !a.starts_with("--") {
            paths.push(a);
        }
    }
    if paths.is_empty() {
        eprintln!("usage: video_dump <container>... [--coverage] [--bench N] [--raw DIR]");
        std::process::exit(2);
    }
    let mut total = Coverage::default();
    for path in &paths {
        let data = std::fs::read(path).expect("read container");
        let frames = frames(&data);

        if let Some(n) = bench {
            let start = Instant::now();
            let mut pixels = 0u64;
            for _ in 0..n {
                let mut decoder = Decoder::new();
                for frame in &frames {
                    if let Ok(f) = decoder.decode(frame) {
                        pixels += u64::from(f.width) * u64::from(f.height);
                    }
                }
            }
            let elapsed = start.elapsed();
            let count = (n as usize * frames.len()).max(1);
            println!(
                "{path}: {count} frames in {elapsed:?}: {:?} per frame, {} pixels per frame",
                elapsed / count as u32,
                pixels / count as u64
            );
            continue;
        }

        if paths.len() > 1 {
            println!("# {path}");
        }
        let mut decoder = Decoder::new();
        for (i, frame) in frames.iter().enumerate() {
            let result = decoder.decode(frame);
            let line = format!(
                "{} {} {}",
                decoder.width(),
                decoder.height(),
                hex(&Sha256::digest(decoder.rgba()))
            );
            match result {
                Ok(_) => println!("{line}"),
                Err(e) => println!("ERR {line} ({e})"),
            }
            if let Some(dir) = raw_dir {
                std::fs::write(format!("{dir}/frame-{i:04}.rgba"), decoder.rgba())
                    .expect("write raw");
            }
        }
        total.add(decoder.coverage());
    }
    if args.iter().any(|a| a == "--coverage") {
        eprintln!("{total:#?}");
    }
}
