//! Compares the decoder with reference pictures outside `cargo test`, and
//! times it.
//!
//! ```text
//! cargo run --release -p bmcview-driver-supermicro-aten --example video_compare -- \
//!     [--time N] <name.rects> <name.expect> [<name.rects> <name.expect> ...]
//! ```
//!
//! Exit status 1 if any pair differs. With `--time N` every rectangle of the
//! first file is additionally decoded N times on a fresh decoder and the
//! mean time per rectangle is printed.

#[path = "../tests/it/support/mod.rs"]
mod support;

use std::time::Instant;

use bmcview_driver_supermicro_aten::video::{Decoder, RectHeader};

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut repeat = 0u32;
    if args.first().map(String::as_str) == Some("--time") {
        repeat = args[1].parse().expect("--time N");
        args.drain(..2);
    }
    let mut failed = 0;
    let mut totals = support::Totals::default();
    for pair in args.chunks(2) {
        let rects = std::fs::read(&pair[0]).expect("read rects");
        let expect = std::fs::read(&pair[1]).expect("read expect");
        match support::compare(&rects, &expect) {
            Ok(t) => {
                totals.rects += t.rects;
                totals.complete += t.complete;
                totals.bytes_compared += t.bytes_compared;
            }
            Err(error) => {
                failed += 1;
                println!("MISMATCH {}: {error}", pair[0]);
            }
        }
    }
    println!(
        "{} file pairs, {failed} mismatching; {} rectangles ({} complete), {} bytes compared",
        args.len() / 2,
        totals.rects,
        totals.complete,
        totals.bytes_compared
    );
    if repeat > 0 {
        let data = std::fs::read(&args[0]).expect("read rects");
        for (index, rect) in support::parse_rects(&data).iter().enumerate() {
            let header = RectHeader {
                width: rect.width,
                height: rect.height,
            };
            let start = Instant::now();
            for _ in 0..repeat {
                let mut decoder = Decoder::new();
                let _ = std::hint::black_box(decoder.decode(&header, rect.payload));
            }
            println!(
                "rect {index}: {}x{} {} payload bytes, {:.3} ms per decode (fresh decoder)",
                rect.width,
                rect.height,
                rect.payload.len(),
                start.elapsed().as_secs_f64() * 1000.0 / f64::from(repeat)
            );
        }
    }
    if failed != 0 {
        std::process::exit(1);
    }
}
