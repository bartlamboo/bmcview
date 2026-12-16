//! `livecheck <host> [steps…]`: acceptance against one real BMC, through the
//! driver registry exactly as the app uses it.
//!
//! Steps (run in the order given):
//!   info                    read system information
//!   iso=<path>              mount, show who fetched what, eject
//!   console=<prefix>        open the console, save `<prefix>-first.png`
//!   pin=<port>              also pin the certificate of that port for this run
//!   hold=<seconds>          with `console`: stay open that long, print events
//!   snap=<seconds>          with `hold`: save `<prefix>-snap.png` that far into it
//!   leavelost               with `hold`: leave as soon as the connection is lost
//!   askfull                 with `hold`: ask for full access while read-only
//!   latekeys=<hex usages>   like `keys`, but after the hold
//!   keys=<hex usages>       with `console`: type these HID usages (comma
//!                           separated, `+` chords), save before/after pictures
//!                           and report what changed on screen
//!
//! Credentials come from `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS`. The
//! certificate is pinned on first sight for this run only. A failed login is
//! never retried. Nothing here changes power state or BMC settings.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{
    Console, Credentials, Event, Input, MediaRequest, MediaState, Phase, Target,
};
use bmcview_kit::isoserver::IsoServer;

fn save(path: &Path, w: u32, h: u32, rgba: &[u8]) {
    let file = std::fs::File::create(path).expect("create png");
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()
        .and_then(|mut wr| wr.write_image_data(rgba))
        .expect("write png");
    println!("  saved {} ({w}x{h})", path.display());
}

/// Types the chords and reports what changed on screen, with a control
/// measurement of how much it changes by itself.
async fn type_and_compare(console: &Console, chords: &[Vec<u8>], prefix: &str, tag: &str) {
    let start = console.framebuffer.snapshot();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = console.framebuffer.snapshot();
    println!("console: idle 3 s without input: {}", diff(&start, &before));
    for chord in chords {
        for &usage in chord {
            console
                .input
                .send(Input::Key { usage, down: true })
                .await
                .ok();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        for &usage in chord.iter().rev() {
            console
                .input
                .send(Input::Key { usage, down: false })
                .await
                .ok();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = console.framebuffer.snapshot();
    println!("console: after typing: {}", diff(&before, &after));
    for (name, shot) in [("before", &before), ("after", &after)] {
        save(
            &PathBuf::from(format!("{prefix}-{tag}{name}.png")),
            shot.0,
            shot.1,
            &shot.2,
        );
    }
}

/// Pixels that differ, and the box around them.
fn diff(a: &(u32, u32, Vec<u8>), b: &(u32, u32, Vec<u8>)) -> String {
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

fn drain(console: &mut Console, label: &str) -> bool {
    let mut ended = false;
    while let Ok(ev) = console.events.try_recv() {
        println!("  [{label}] event {ev:?}");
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
    let host = args.next().expect("usage: livecheck <host> [steps]");
    let steps: Vec<String> = args.collect();
    let user = std::env::var("BMCVIEW_TEST_USER").expect("BMCVIEW_TEST_USER");
    let pass = std::env::var("BMCVIEW_TEST_PASS").expect("BMCVIEW_TEST_PASS");
    let creds = Credentials::new(user, pass);

    let pins = Arc::new(PinStore::in_memory());
    match tofu::check(pins.clone(), &host, 443, Duration::from_secs(10)).await {
        Ok(Verdict::NewCertificate { fingerprint }) => {
            println!("certificate {fingerprint}");
            pins.trust(&tofu::endpoint(&host, 443), &fingerprint)
                .unwrap();
        }
        other => panic!("unexpected TOFU result: {other:?}"),
    }
    // A console on a port of its own shows a certificate of its own.
    for port in steps.iter().filter_map(|s| s.strip_prefix("pin=")) {
        let port: u16 = port.parse().expect("pin=<port>");
        match tofu::check(pins.clone(), &host, port, Duration::from_secs(10)).await {
            Ok(Verdict::NewCertificate { fingerprint }) => {
                println!("certificate of port {port}: {fingerprint}");
                pins.trust(&tofu::endpoint(&host, port), &fingerprint)
                    .unwrap();
            }
            other => println!("port {port}: {other:?}"),
        }
    }
    let target = Target::new(host.clone(), 443, Arc::new(PinTrust(pins)));

    let registry = bmcview_drivers::registry();
    let mut found = None;
    for driver in registry.iter() {
        let id = driver.descriptor().id;
        match driver.probe(&target).await {
            Ok(Some(probe)) => {
                println!("probe: {id} says yes: {probe:?}");
                found = Some((driver.clone(), probe.variant));
                break;
            }
            Ok(None) => println!("probe: {id} says no"),
            Err(e) => println!("probe: {id} failed: {:?}: {e}", e.kind),
        }
    }
    let Some((driver, variant)) = found else {
        println!("no driver recognises this BMC");
        return;
    };

    let keys = steps
        .iter()
        .find_map(|s| s.strip_prefix("keys="))
        .map(parse_keys);
    let late_keys = steps
        .iter()
        .find_map(|s| s.strip_prefix("latekeys="))
        .map(parse_keys);
    let hold: Option<u64> = steps
        .iter()
        .find_map(|s| s.strip_prefix("hold="))
        .and_then(|s| s.parse().ok());
    let ask_full = steps.iter().any(|s| s == "askfull");
    let leave_lost = steps.iter().any(|s| s == "leavelost");
    let mut snap: Option<u64> = steps
        .iter()
        .find_map(|s| s.strip_prefix("snap="))
        .and_then(|s| s.parse().ok());
    for step in &steps {
        if step == "info" {
            match driver.system_info(&target, &creds).await {
                Ok(info) => println!("system info: {info:#?}"),
                Err(e) => {
                    println!("system info: {:?}: {e}", e.kind);
                    return;
                }
            }
        } else if let Some(path) = step.strip_prefix("iso=") {
            let bind = std::env::var("LIVECHECK_BIND").unwrap_or_else(|_| "0.0.0.0:0".into());
            let server = Arc::new(
                IsoServer::start(bind.parse().expect("LIVECHECK_BIND"), None)
                    .await
                    .unwrap(),
            );
            println!("iso: serving on {}", server.local_addr());
            let request = MediaRequest::Local {
                image: PathBuf::from(path),
                publisher: server.clone(),
            };
            let started = Instant::now();
            let media = match driver
                .mount_iso(&target, &creds, Some(&variant), request)
                .await
            {
                Ok(m) => m,
                Err(e) => {
                    println!("iso: mount failed: {:?}: {e}", e.kind);
                    for a in server.access_log() {
                        println!("  access {a:?}");
                    }
                    return;
                }
            };
            println!("iso: mount returned after {:?}", started.elapsed());
            let hold: u64 = std::env::var("LIVECHECK_HOLD")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(15);
            tokio::time::sleep(Duration::from_secs(hold)).await;
            println!("iso: state {:?}", media.status.borrow().state);
            assert_eq!(media.status.borrow().state, MediaState::Mounted);
            let log = server.access_log();
            println!("iso: {} requests while mounted", log.len());
            for a in &log {
                println!(
                    "  {} {} range={:?} -> {} ({} bytes) {}",
                    a.peer, a.method, a.range, a.status, a.bytes, a.file
                );
            }
            if let Ok(pause) = std::env::var("LIVECHECK_PAUSE_FILE") {
                println!("iso: holding until {pause} exists");
                while !Path::new(&pause).exists() {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            match media.eject().await {
                Ok(()) => println!("iso: ejected"),
                Err(e) => println!("iso: eject failed: {:?}: {e}", e.kind),
            }
            println!("iso: {} requests in total", server.access_log().len());
        } else if let Some(prefix) = step.strip_prefix("console=") {
            let started = Instant::now();
            let mut console = match driver.open_console(&target, &creds, Some(&variant)).await {
                Ok(c) => c,
                Err(e) => {
                    println!("console: {:?}: {e}", e.kind);
                    return;
                }
            };
            println!("console: opened after {:?}", started.elapsed());
            let mut live = false;
            let mut read_only = false;
            while started.elapsed() < Duration::from_secs(45) && !live {
                match tokio::time::timeout(Duration::from_secs(1), console.events.recv()).await {
                    Ok(Some(ev)) => {
                        println!("  event {ev:?} at {:?}", started.elapsed());
                        if matches!(ev, Event::Ended(_)) {
                            return;
                        }
                        read_only |= ev == Event::Access(bmcview_driver_api::Access::ReadOnly);
                        live = ev == Event::Phase(Phase::Live);
                    }
                    Ok(None) => return,
                    Err(_) => {}
                }
            }
            if !live {
                println!("console: never went live");
                console.leave().await;
                return;
            }
            println!("console: FIRST FRAME after {:?}", started.elapsed());
            tokio::time::sleep(Duration::from_secs(2)).await;
            let first = console.framebuffer.snapshot();
            save(
                &PathBuf::from(format!("{prefix}-first.png")),
                first.0,
                first.1,
                &first.2,
            );
            if let Some(chords) = &keys {
                type_and_compare(&console, chords, prefix, "").await;
            }
            if let Some(seconds) = hold {
                if ask_full && read_only {
                    println!("console: asking for full access");
                    console.input.send(Input::RequestFullAccess).await.ok();
                }
                let from = Instant::now();
                let until = from + Duration::from_secs(seconds);
                let mut asked = Instant::now();
                while Instant::now() < until {
                    if snap.is_some_and(|s| from.elapsed() >= Duration::from_secs(s)) {
                        snap = None;
                        let (w, h, rgba) = console.framebuffer.snapshot();
                        let lit = rgba.chunks(4).filter(|p| p[..3] != [0, 0, 0]).count();
                        println!(
                            "console: snapshot at {:?}: {lit} of {} pixels not black",
                            started.elapsed(),
                            w * h
                        );
                        save(&PathBuf::from(format!("{prefix}-snap.png")), w, h, &rgba);
                    }
                    if ask_full && read_only && asked.elapsed() > Duration::from_secs(15) {
                        asked = Instant::now();
                        println!("console: asking again at {:?}", started.elapsed());
                        console.input.send(Input::RequestFullAccess).await.ok();
                    }
                    if let Ok(Some(ev)) =
                        tokio::time::timeout(Duration::from_secs(1), console.events.recv()).await
                    {
                        println!("  [hold] event {ev:?} at {:?}", started.elapsed());
                        if ev == Event::Access(bmcview_driver_api::Access::Full) {
                            read_only = false;
                        }
                        if leave_lost && ev == Event::Phase(bmcview_driver_api::Phase::Reconnecting)
                        {
                            println!("console: leaving while the connection is gone");
                            break;
                        }
                        if ev == Event::Phase(bmcview_driver_api::Phase::NoSignal) {
                            let (w, h, rgba) = console.framebuffer.snapshot();
                            let lit = rgba.chunks(4).filter(|p| p[..3] != [0, 0, 0]).count();
                            println!("console: at no signal: {lit} of {} pixels not black", w * h);
                        }
                        if matches!(ev, Event::Ended(_)) {
                            return;
                        }
                        if ask_full && ev == Event::Access(bmcview_driver_api::Access::ReadOnly) {
                            println!("console: asking for full access");
                            console.input.send(Input::RequestFullAccess).await.ok();
                        }
                    }
                }
            }
            if hold.is_some() {
                let held = console.framebuffer.snapshot();
                println!("console: after the hold: {}", diff(&first, &held));
                save(
                    &PathBuf::from(format!("{prefix}-held.png")),
                    held.0,
                    held.1,
                    &held.2,
                );
            }
            if let Some(chords) = &late_keys {
                type_and_compare(&console, chords, prefix, "late-").await;
            }
            let ended = drain(&mut console, "console");
            println!(
                "console: ended by itself: {ended}; leaving: {}",
                console.leave().await
            );
        }
    }
}
