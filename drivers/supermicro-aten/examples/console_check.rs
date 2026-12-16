//! `console_check <host> <prefix> [keys]`: reads the system information of
//! one real BMC through this driver, opens its console, saves
//! `<prefix>-first.png`, and — when `keys` is given (HID usages in hex,
//! comma separated, `+` for chords) — types them and saves
//! `<prefix>-before.png` / `<prefix>-after.png` with a count of the pixels
//! that changed. The same steps as the application's `livecheck` example,
//! for when only this crate is to be built.
//!
//! Credentials come from `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS`. The
//! certificate is pinned on first sight for this run only. A failed login is
//! never retried. Nothing here changes power state or BMC settings.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{Console, Credentials, Driver, Event, Input, Phase, Target};
use bmcview_driver_supermicro_aten::Plugin;

type Picture = (u32, u32, Vec<u8>);

fn save(path: &Path, picture: &Picture) {
    let file = std::fs::File::create(path).expect("create png");
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), picture.0, picture.1);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()
        .and_then(|mut wr| wr.write_image_data(&picture.2))
        .expect("write png");
    println!("  saved {} ({}x{})", path.display(), picture.0, picture.1);
}

/// Pixels that differ, and the box around them.
fn diff(a: &Picture, b: &Picture) -> String {
    if (a.0, a.1) != (b.0, b.1) {
        return format!("size changed {}x{} -> {}x{}", a.0, a.1, b.0, b.1);
    }
    let (mut n, mut x0, mut y0, mut x1, mut y1) = (0u64, u32::MAX, u32::MAX, 0, 0);
    for (i, (p, q)) in a.2.chunks(4).zip(b.2.chunks(4)).enumerate() {
        if p != q {
            let (x, y) = (i as u32 % a.0, i as u32 / a.0);
            n += 1;
            x0 = x0.min(x);
            y0 = y0.min(y);
            x1 = x1.max(x);
            y1 = y1.max(y);
        }
    }
    if n == 0 {
        "0 pixels differ".into()
    } else {
        format!("{n} pixels differ, box x {x0}..={x1} y {y0}..={y1}")
    }
}

fn drain(console: &mut Console) -> bool {
    let mut ended = false;
    while let Ok(ev) = console.events.try_recv() {
        println!("  event {ev:?}");
        ended |= matches!(ev, Event::Ended(_));
    }
    ended
}

fn parse_keys(spec: &str) -> Vec<Vec<u8>> {
    spec.split(',')
        .map(|chord| {
            chord
                .split('+')
                .map(|u| u8::from_str_radix(u.trim_start_matches("0x"), 16).expect("hex usage"))
                .collect()
        })
        .collect()
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let usage = "usage: console_check <host> <prefix> [keys]";
    let host = args.next().expect(usage);
    let prefix = args.next().expect(usage);
    let keys = args.next().map(|spec| parse_keys(&spec));
    let user = std::env::var("BMCVIEW_TEST_USER").expect("BMCVIEW_TEST_USER");
    let pass = std::env::var("BMCVIEW_TEST_PASS").expect("BMCVIEW_TEST_PASS");
    let creds = Credentials::new(user, pass);

    let pins = Arc::new(PinStore::in_memory());
    match tofu::check(pins.clone(), &host, 443, Duration::from_secs(10)).await {
        Ok(Verdict::NewCertificate { fingerprint }) => {
            pins.trust(&tofu::endpoint(&host, 443), &fingerprint)
                .unwrap();
        }
        other => panic!("unexpected certificate check result: {other:?}"),
    }
    let target = Target::new(host, 443, Arc::new(PinTrust(pins)));

    let started = Instant::now();
    match Plugin.probe(&target).await {
        Ok(Some(probe)) => println!("probe: {probe:?} after {:?}", started.elapsed()),
        Ok(None) => {
            println!("probe: not this driver's BMC");
            return;
        }
        Err(e) => {
            println!("probe: {:?}: {e}", e.kind);
            return;
        }
    }
    let started = Instant::now();
    match Plugin.system_info(&target, &creds).await {
        Ok(info) => println!("system info after {:?}: {info:#?}", started.elapsed()),
        Err(e) => {
            println!("system info: {:?}: {e}", e.kind);
            return;
        }
    }

    let started = Instant::now();
    let mut console = match Plugin.open_console(&target, &creds, None).await {
        Ok(c) => c,
        Err(e) => {
            println!("console: {:?}: {e}", e.kind);
            return;
        }
    };
    println!("console: opened after {:?}", started.elapsed());
    let mut live = false;
    while started.elapsed() < Duration::from_secs(45) && !live {
        match tokio::time::timeout(Duration::from_secs(1), console.events.recv()).await {
            Ok(Some(ev)) => {
                println!("  event {ev:?} at {:?}", started.elapsed());
                if matches!(ev, Event::Ended(_)) {
                    return;
                }
                live = ev == Event::Phase(Phase::Live);
            }
            Ok(None) => return,
            Err(_) => {}
        }
    }
    if !live {
        println!(
            "console: never went live; leaving: {}",
            console.leave().await
        );
        return;
    }
    println!("console: FIRST FRAME after {:?}", started.elapsed());
    tokio::time::sleep(Duration::from_secs(2)).await;
    let first = console.framebuffer.snapshot();
    save(&PathBuf::from(format!("{prefix}-first.png")), &first);
    if let Some(chords) = &keys {
        // Control: how much does the screen change by itself?
        tokio::time::sleep(Duration::from_secs(3)).await;
        let before = console.framebuffer.snapshot();
        println!("console: idle 3 s without input: {}", diff(&first, &before));
        for chord in chords {
            for &usage in chord {
                let _ = console.input.send(Input::Key { usage, down: true }).await;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
            for &usage in chord.iter().rev() {
                let _ = console.input.send(Input::Key { usage, down: false }).await;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let after = console.framebuffer.snapshot();
        println!("console: after typing: {}", diff(&before, &after));
        save(&PathBuf::from(format!("{prefix}-before.png")), &before);
        save(&PathBuf::from(format!("{prefix}-after.png")), &after);
    }
    let ended = drain(&mut console);
    println!(
        "console: ended by itself: {ended}; leaving: {}",
        console.leave().await
    );
}
