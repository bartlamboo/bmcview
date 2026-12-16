//! `livecheck2 <state-dir> <host[,host…]> <command> [arguments]`: live
//! acceptance of the management, flow and fleet functions against real BMCs,
//! through the same core and driver calls the window makes.
//!
//! The state directory holds what the application's config directory holds:
//! `known_hosts.toml` (certificate pins; a certificate is pinned on first
//! sight HERE, by this acceptance tool only) and `sessions.jsonl` (the
//! session ledger). Every target carries that ledger, as in the window.
//!
//! Commands (one host unless noted):
//!   state                       power, boot override, light, sessions (+owner)
//!   logs                        newest page of the event log, health roll-up
//!   led on|off                  switch the identify light, read it back
//!   boot none|cd|pxe|hdd|bios   one-time boot override, read it back
//!   power <action> [on|off]     the action, then wait for that state
//!   diagnose                    core `Diagnostics::run` with the login stage
//!   watch [seconds]             `Watches` power-on watch over `open_monitor`
//!   monitor <n> <gap-seconds>   n power reads over ONE monitor session
//!   cleanup leftovers|all       `Ledger::cleanup`
//!   urlmount <url> <hold-s>     mount from a URL, hold, eject
//!   install <iso> <prefix>      `flows::install_os`, console pictures every
//!                               20 s until `<prefix>.stop` exists, then undo
//!   forward <seconds>           `Forward::start`, hold it open
//!   serial <seconds>            the family's serial console over SSH
//!   fleet                       (several hosts) reach + `Fleet::refresh`
//!   bulk refresh|led-on|led-off (several hosts) `bulk::run`, CSV result
//!
//! Credentials come from `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS` and are
//! never printed. A failed login is never retried.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview_core::bulk::{self, BulkAction, BulkPlan, BulkSettings, BulkTarget, MediaShelf};
use bmcview_core::config::Bmc;
use bmcview_core::diagnose::{Diagnostics, Login, Request};
use bmcview_core::fleet::{self, Fleet, NetDialer};
use bmcview_core::flows::{self, InstallPlan, Restart};
use bmcview_core::forward::Forward;
use bmcview_core::guard::AuthGuard;
use bmcview_core::jobs::{CancelToken, JobRunner, JobTarget};
use bmcview_core::ledger::{Ledger, Scope};
use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_core::watch::{NoNotifier, PowerProbe, WatchFor, WatchProbe, WatchSpec, Watches};
use bmcview_driver_api::{
    BootTarget, Credentials, Driver, Event, MediaRequest, Phase, PowerAction, PowerState,
    SessionLedger, Target,
};
use bmcview_kit::isoserver::IsoServer;

struct One {
    host: String,
    driver: Arc<dyn Driver>,
    variant: String,
    target: Target,
    bmc: Bmc,
}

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

async fn resolve(host: &str, pins: &Arc<PinStore>, ledger: &Arc<Ledger>) -> Option<One> {
    let endpoint = tofu::endpoint(host, 443);
    match tofu::check(pins.clone(), host, 443, Duration::from_secs(10)).await {
        Ok(Verdict::NewCertificate { fingerprint }) => {
            println!("[{host}] certificate pinned on first sight: {fingerprint}");
            pins.trust(&endpoint, &fingerprint).unwrap();
        }
        Ok(Verdict::Trusted { .. }) => {}
        other => {
            println!("[{host}] certificate check: {other:?}");
            return None;
        }
    }
    let target = Target::new(host.to_owned(), 443, Arc::new(PinTrust(pins.clone())))
        .with_sessions(Some(ledger.clone() as Arc<dyn SessionLedger>));
    let registry = bmcview_drivers::registry();
    for driver in registry.iter() {
        let id = driver.descriptor().id;
        match driver.probe(&target).await {
            Ok(Some(probe)) => {
                println!("[{host}] driver {id}, variant {}", probe.variant);
                let mut bmc = Bmc::new(host, host, id, "");
                bmc.id = host.replace('.', "-");
                return Some(One {
                    host: host.to_owned(),
                    driver: driver.clone(),
                    variant: probe.variant,
                    target,
                    bmc,
                });
            }
            Ok(None) => {}
            Err(e) => println!("[{host}] probe {id} failed: {:?}: {e}", e.kind),
        }
    }
    println!("[{host}] no driver recognises this BMC");
    None
}

fn boot_target(word: &str) -> BootTarget {
    match word {
        "none" => BootTarget::None,
        "cd" => BootTarget::Cd,
        "pxe" => BootTarget::Pxe,
        "hdd" => BootTarget::Hdd,
        "bios" => BootTarget::BiosSetup,
        other => panic!("unknown boot target {other}"),
    }
}

fn power_action(word: &str) -> PowerAction {
    match word {
        "on" => PowerAction::On,
        "graceful-shutdown" => PowerAction::GracefulShutdown,
        "force-off" => PowerAction::ForceOff,
        "graceful-restart" => PowerAction::GracefulRestart,
        "force-restart" => PowerAction::ForceRestart,
        "power-cycle" => PowerAction::PowerCycle,
        "nmi" => PowerAction::Nmi,
        other => panic!("unknown power action {other}"),
    }
}

async fn sessions(one: &One, creds: &Credentials, ledger: &Ledger) {
    match one.driver.sessions(&one.target, creds).await {
        Ok(list) => {
            println!("sessions: {} listed by the BMC", list.len());
            match ledger.annotate(&one.host, 443, list) {
                Ok(listed) => {
                    for l in listed {
                        println!(
                            "  id={} user={:?} client={:?} kind={:?} current={} owner={:?}",
                            l.session.id,
                            l.session.user,
                            l.session.client,
                            l.session.kind,
                            l.session.current,
                            l.owner
                        );
                    }
                }
                Err(e) => println!("  ledger: {e}"),
            }
        }
        Err(e) => println!("sessions: {:?}: {e}", e.kind),
    }
    match ledger.ours(&one.host, 443) {
        Ok(ours) => {
            println!("ledger: {} open record(s) for this BMC", ours.len());
            for r in ours {
                println!("  {r:?}");
            }
        }
        Err(e) => println!("ledger: {e}"),
    }
}

async fn state(one: &One, creds: &Credentials, ledger: &Ledger) -> bool {
    match one.driver.system_info(&one.target, creds).await {
        Ok(i) => println!(
            "info: {:?} {:?} serial={:?} bmc_mac={:?} bios={:?} bmc_fw={:?} power={:?} actions={:?} source={}",
            i.manufacturer,
            i.model,
            i.serial,
            i.bmc_mac,
            i.bios_version,
            i.bmc_firmware,
            i.power,
            i.power_actions,
            i.source
        ),
        Err(e) => {
            // The first authenticated call. When it is refused, stop here.
            println!("info: {:?}: {e}", e.kind);
            return false;
        }
    }
    match one.driver.boot_state(&one.target, creds).await {
        Ok(b) => println!("boot: {b:?}"),
        Err(e) => println!("boot: {:?}: {e}", e.kind),
    }
    match one.driver.indicator(&one.target, creds).await {
        Ok(l) => println!("indicator: {l:?}"),
        Err(e) => println!("indicator: {:?}: {e}", e.kind),
    }
    sessions(one, creds, ledger).await;
    true
}

async fn wait_power(one: &One, creds: &Credentials, want: PowerState, limit: Duration) -> bool {
    let started = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(6)).await;
        match one.driver.system_info(&one.target, creds).await {
            Ok(i) => {
                println!(
                    "  power read back after {:?}: {:?}",
                    started.elapsed(),
                    i.power
                );
                if i.power == want {
                    return true;
                }
            }
            Err(e) => {
                println!("  power read back failed: {:?}: {e}", e.kind);
                return false;
            }
        }
        if started.elapsed() > limit {
            return false;
        }
    }
}

async fn console_shot(one: &One, creds: &Credentials, path: &Path) -> bool {
    let started = Instant::now();
    let mut console = match one
        .driver
        .open_console(&one.target, creds, Some(&one.variant))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            println!("  console: {:?}: {e}", e.kind);
            return false;
        }
    };
    let mut live = false;
    while started.elapsed() < Duration::from_secs(40) && !live {
        match tokio::time::timeout(Duration::from_secs(1), console.events.recv()).await {
            Ok(Some(Event::Ended(r))) => {
                println!("  console ended: {r:?}");
                return false;
            }
            Ok(Some(ev)) => live = ev == Event::Phase(Phase::Live),
            Ok(None) => return false,
            Err(_) => {}
        }
    }
    if live {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (w, h, rgba) = console.framebuffer.snapshot();
        save(path, w, h, &rgba);
    } else {
        println!("  console: never went live");
    }
    println!("  console left cleanly: {}", console.leave().await);
    live
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let usage = "usage: livecheck2 <state-dir> <host[,host]> <command> [arguments]";
    let dir = PathBuf::from(args.next().expect(usage));
    let hosts: Vec<String> = args
        .next()
        .expect(usage)
        .split(',')
        .map(str::to_owned)
        .collect();
    let command = args.next().expect(usage);
    let rest: Vec<String> = args.collect();
    let arg = |i: usize| rest.get(i).map(String::as_str);
    let user = std::env::var("BMCVIEW_TEST_USER").expect("BMCVIEW_TEST_USER");
    let pass = std::env::var("BMCVIEW_TEST_PASS").expect("BMCVIEW_TEST_PASS");
    let creds = Credentials::new(user.clone(), pass);

    std::fs::create_dir_all(&dir).expect("state dir");
    let pins = Arc::new(PinStore::load(&dir.join("known_hosts.toml")).expect("pins"));
    let ledger = Arc::new(Ledger::open(&dir.join("sessions.jsonl")));
    let guard = Arc::new(AuthGuard::new());

    let mut ones = Vec::new();
    for host in &hosts {
        match resolve(host, &pins, &ledger).await {
            Some(one) => ones.push(one),
            None => return,
        }
    }
    let one = &ones[0];
    let job = |o: &One| JobTarget {
        bmc_id: o.bmc.id.clone(),
        label: o.host.clone(),
        key: Some(format!("bmc:{}", o.bmc.id)),
    };

    match command.as_str() {
        "state" => {
            state(one, &creds, &ledger).await;
        }
        "logs" => {
            match one.driver.health(&one.target, &creds).await {
                Ok(h) => println!(
                    "health: rollup={:?} sensors={} boot_progress={:?}",
                    h.rollup,
                    h.sensors.len(),
                    h.boot_progress
                ),
                Err(e) => println!("health: {:?}: {e}", e.kind),
            }
            match one.driver.event_log(&one.target, &creds, None).await {
                Ok(p) => {
                    println!(
                        "log: {} entries, bmc_time={:?}, more={}",
                        p.entries.len(),
                        p.bmc_time,
                        p.next.is_some()
                    );
                    for e in p.entries.iter().take(5) {
                        println!("  {:?} {:?} [{}] {}", e.time, e.severity, e.log, e.message);
                    }
                }
                Err(e) => println!("log: {:?}: {e}", e.kind),
            }
        }
        "led" => {
            let on = arg(0) == Some("on");
            match one.driver.set_indicator(&one.target, &creds, on).await {
                Ok(()) => println!("led: set {} accepted", if on { "on" } else { "off" }),
                Err(e) => {
                    println!("led: {:?}: {e}", e.kind);
                    return;
                }
            }
            match one.driver.indicator(&one.target, &creds).await {
                Ok(l) => println!("led: read back {l:?}"),
                Err(e) => println!("led: read back {:?}: {e}", e.kind),
            }
        }
        "boot" => {
            let want = boot_target(arg(0).expect("target"));
            match one.driver.set_boot_once(&one.target, &creds, want).await {
                Ok(()) => println!("boot: set {want:?} accepted"),
                Err(e) => println!("boot: set {want:?}: {:?}: {e}", e.kind),
            }
            match one.driver.boot_state(&one.target, &creds).await {
                Ok(b) => println!("boot: read back {b:?}"),
                Err(e) => println!("boot: read back {:?}: {e}", e.kind),
            }
        }
        "power" => {
            let action = power_action(arg(0).expect("action"));
            match one.driver.power(&one.target, &creds, action).await {
                Ok(()) => println!("power: {action:?} accepted"),
                Err(e) => {
                    println!("power: {action:?}: {:?}: {e}", e.kind);
                    return;
                }
            }
            let want = match arg(1) {
                Some("on") => PowerState::On,
                Some("off") => PowerState::Off,
                _ => return,
            };
            let ok = wait_power(one, &creds, want, Duration::from_secs(240)).await;
            println!("power: reached {want:?}: {ok}");
        }
        "diagnose" => {
            let diag = Diagnostics {
                dialer: Arc::new(NetDialer),
                pins: pins.clone(),
                guard: guard.clone(),
                registry: bmcview_drivers::registry(),
            };
            let report = diag
                .run(
                    Request {
                        target: one.target.clone(),
                        driver: None,
                        variant: None,
                        login: Some(Login {
                            creds: creds.clone(),
                            key: format!("bmc:{}", one.bmc.id),
                            bmc_id: one.bmc.id.clone(),
                        }),
                    },
                    None,
                )
                .await;
            for s in &report.stages {
                println!("  {:?}: {:?}", s.stage, s.state);
            }
            println!(
                "diagnose: driver={:?} variant={:?} firmware={:?} session_count={:?} next={:?}",
                report.driver,
                report.variant,
                report.firmware,
                report.session_count,
                report.next_steps
            );
        }
        "monitor" => {
            let n: u32 = arg(0).and_then(|s| s.parse().ok()).unwrap_or(3);
            let gap: u64 = arg(1).and_then(|s| s.parse().ok()).unwrap_or(5);
            let mut m = match one.driver.open_monitor(&one.target, &creds).await {
                Ok(m) => m,
                Err(e) => {
                    println!("monitor: {:?}: {e}", e.kind);
                    return;
                }
            };
            println!("monitor: opened (one login)");
            for i in 0..n {
                match m.power().await {
                    Ok(p) => println!("  read {i}: {p:?}"),
                    Err(e) => println!("  read {i}: {:?}: {e}", e.kind),
                }
                tokio::time::sleep(Duration::from_secs(gap)).await;
            }
            m.close().await;
            println!("monitor: closed");
        }
        "watch" => {
            let limit: u64 = arg(0).and_then(|s| s.parse().ok()).unwrap_or(300);
            let watches = Watches::new(guard.clone(), Arc::new(NoNotifier));
            let (driver, target, c) = (one.driver.clone(), one.target.clone(), creds.clone());
            watches
                .start(
                    WatchSpec {
                        bmc_id: one.bmc.id.clone(),
                        bmc_name: one.host.clone(),
                        what: WatchFor::PowerOn,
                        key: Some(format!("bmc:{}", one.bmc.id)),
                    },
                    move || async move {
                        let m = driver.open_monitor(&target, &c).await?;
                        Ok(Box::new(PowerProbe(m)) as Box<dyn WatchProbe>)
                    },
                )
                .expect("start watch");
            let started = Instant::now();
            let mut last = None;
            loop {
                let view = watches.get(&one.bmc.id).expect("watch exists");
                if last.as_ref() != Some(&view.state) {
                    println!("  watch after {:?}: {:?}", started.elapsed(), view.state);
                    last = Some(view.state.clone());
                }
                if view.state.is_final() {
                    break;
                }
                if started.elapsed() > Duration::from_secs(limit) {
                    println!("  watch: cancelling after {limit} s");
                    watches.cancel(&one.bmc.id);
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            // The watch task logs its session out after the state is final.
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        "cleanup" => {
            let scope = if arg(0) == Some("all") {
                Scope::AllOurs
            } else {
                Scope::Leftovers
            };
            match ledger
                .cleanup(one.driver.as_ref(), &one.target, &creds, scope)
                .await
            {
                Ok(r) => println!("cleanup: {r:?}"),
                Err(e) => println!("cleanup: {:?}: {e}", e.kind),
            }
        }
        "mount" => {
            let iso = PathBuf::from(arg(0).expect("iso"));
            let hold: u64 = arg(1).and_then(|s| s.parse().ok()).unwrap_or(30);
            let bind = std::env::var("LIVECHECK_BIND").unwrap_or_else(|_| "0.0.0.0:0".into());
            let server = Arc::new(
                IsoServer::start(bind.parse().expect("LIVECHECK_BIND"), None)
                    .await
                    .unwrap(),
            );
            let started = Instant::now();
            let media = match one
                .driver
                .mount_iso(
                    &one.target,
                    &creds,
                    Some(&one.variant),
                    MediaRequest::local(iso, server.clone()),
                )
                .await
            {
                Ok(m) => m,
                Err(e) => {
                    println!("mount: failed: {:?}: {e}", e.kind);
                    return;
                }
            };
            println!("mount: returned after {:?}", started.elapsed());
            for tick in 1..=hold / 5 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let s = media.status.borrow().clone();
                let log = server.access_log();
                println!(
                    "  {:>3} s: {:?}, {} reads, {} bytes pushed; {} HTTP request(s), {} bytes fetched by {:?}",
                    tick * 5,
                    s.state,
                    s.reads,
                    s.bytes,
                    log.len(),
                    log.iter().map(|a| a.bytes).sum::<u64>(),
                    log.iter()
                        .map(|a| a.peer.to_string())
                        .collect::<std::collections::BTreeSet<_>>(),
                );
            }
            match media.eject().await {
                Ok(()) => println!("mount: ejected"),
                Err(e) => println!("mount: eject failed: {:?}: {e}", e.kind),
            }
        }
        "urlmount" => {
            let url = arg(0).expect("url");
            let hold: u64 = arg(1).and_then(|s| s.parse().ok()).unwrap_or(30);
            println!(
                "urlmount: driver accepts a URL: {}",
                one.driver.accepts_media_url(Some(&one.variant))
            );
            let request = MediaRequest::url(url).expect("url");
            let started = Instant::now();
            let media = match one
                .driver
                .mount_iso(&one.target, &creds, Some(&one.variant), request)
                .await
            {
                Ok(m) => m,
                Err(e) => {
                    println!("urlmount: mount failed: {:?}: {e}", e.kind);
                    return;
                }
            };
            println!("urlmount: mount returned after {:?}", started.elapsed());
            tokio::time::sleep(Duration::from_secs(hold)).await;
            println!("urlmount: state {:?}", media.status.borrow().state);
            match media.eject().await {
                Ok(()) => println!("urlmount: ejected"),
                Err(e) => println!("urlmount: eject failed: {:?}: {e}", e.kind),
            }
        }
        "install" => {
            let iso = PathBuf::from(arg(0).expect("iso"));
            let prefix = arg(1).expect("prefix").to_owned();
            let bind = std::env::var("LIVECHECK_BIND").unwrap_or_else(|_| "0.0.0.0:0".into());
            let server = Arc::new(
                IsoServer::start(bind.parse().expect("LIVECHECK_BIND"), None)
                    .await
                    .unwrap(),
            );
            println!("install: iso server on {}", server.local_addr());
            let plan = InstallPlan {
                media: MediaRequest::local(iso, server.clone()),
                restart: Restart::Auto,
            };
            let report = flows::install_os(
                one.driver.as_ref(),
                &one.target,
                &creds,
                Some(&one.variant),
                plan,
                &|step, state| println!("  step {}: {state:?}", step.name()),
            )
            .await;
            println!(
                "install: done={:?} failed={:?} applied={:?}",
                report.done.iter().map(|s| s.name()).collect::<Vec<_>>(),
                report.failed,
                report.applied
            );
            let stop = PathBuf::from(format!("{prefix}.stop"));
            let mut n = 0;
            let started = Instant::now();
            while report.succeeded()
                && !stop.exists()
                && started.elapsed() < Duration::from_secs(600)
            {
                tokio::time::sleep(Duration::from_secs(20)).await;
                n += 1;
                println!("install: picture {n} at {:?}", started.elapsed());
                console_shot(one, &creds, &PathBuf::from(format!("{prefix}-{n}.png"))).await;
                println!(
                    "install: {} requests to the iso server so far, {} bytes",
                    server.access_log().len(),
                    server.access_log().iter().map(|a| a.bytes).sum::<u64>()
                );
            }
            match one.driver.boot_state(&one.target, &creds).await {
                Ok(b) => println!("install: boot override before undo: {b:?}"),
                Err(e) => println!("install: boot read {:?}: {e}", e.kind),
            }
            let undo = flows::undo(
                one.driver.as_ref(),
                &one.target,
                &creds,
                report.applied,
                report.media,
            )
            .await;
            println!("install: undo {undo:?}");
        }
        "shot" => {
            let path = PathBuf::from(arg(0).expect("png file"));
            console_shot(one, &creds, &path).await;
        }
        "serial" => {
            let secs: u64 = arg(0).and_then(|s| s.parse().ok()).unwrap_or(15);
            let Some(profile) = one.driver.serial_profile(Some(&one.variant)) else {
                println!("serial: the driver has no serial console");
                return;
            };
            println!(
                "serial: profile port {} command {:?} provenance {:?}",
                profile.ssh_port, profile.command, profile.provenance
            );
            let endpoint = bmcview_ssh::endpoint(&one.target.host, profile.ssh_port);
            let options = bmcview_ssh::SshOptions {
                legacy_algorithms: profile.legacy_algorithms,
                ..Default::default()
            };
            let verdict = match bmcview_kit::net::dial(&one.target, profile.ssh_port).await {
                Ok(stream) => {
                    bmcview_ssh::probe_host_key(stream, &endpoint, pins.clone(), &options, "BMC")
                        .await
                }
                Err(e) => Err(e),
            };
            match verdict {
                Ok(bmcview_ssh::HostKeyVerdict::Trusted) => println!("serial: host key is pinned"),
                Ok(bmcview_ssh::HostKeyVerdict::New { fingerprint }) => {
                    println!("serial: host key {fingerprint} pinned on first sight");
                    pins.trust(&endpoint, &fingerprint).unwrap();
                }
                Ok(other) => {
                    println!("serial: host key refused: {other:?}");
                    return;
                }
                Err(e) => {
                    println!("serial: no SSH service: {:?}: {e}", e.kind);
                    return;
                }
            }
            let request = bmcview_driver_api::SerialRequest {
                transport: Arc::new(bmcview_ssh::SshSerial::new(pins.clone())),
                cols: 80,
                rows: 24,
                log: None,
            };
            // One login, never repeated.
            let mut serial = match one
                .driver
                .open_serial(&one.target, &creds, Some(&one.variant), request)
                .await
            {
                Ok(serial) => serial,
                Err(e) => {
                    println!("serial: open failed: {:?}: {e}", e.kind);
                    return;
                }
            };
            let started = Instant::now();
            let mut bytes = 0usize;
            let mut text = Vec::new();
            while started.elapsed() < Duration::from_secs(secs) {
                match tokio::time::timeout(Duration::from_secs(1), serial.events.recv()).await {
                    Ok(Some(bmcview_driver_api::SerialEvent::Data(d))) => {
                        bytes += d.len();
                        text.extend_from_slice(&d);
                    }
                    Ok(Some(other)) => {
                        println!("  serial event after {:?}: {other:?}", started.elapsed())
                    }
                    Ok(None) => break,
                    Err(_) => {}
                }
            }
            let shown: String = String::from_utf8_lossy(&text)
                .chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .collect();
            println!("serial: {bytes} bytes received; text:");
            for line in shown.lines().filter(|l| !l.trim().is_empty()).take(30) {
                println!("  | {}", line.chars().take(120).collect::<String>());
            }
            println!("serial: left: {:?}", serial.leave().await);
        }
        "forward" => {
            let secs: u64 = arg(0).and_then(|s| s.parse().ok()).unwrap_or(30);
            let fwd = Forward::start(one.target.clone(), Duration::from_secs(900))
                .await
                .expect("forward");
            println!("forward: {}", fwd.url());
            tokio::time::sleep(Duration::from_secs(secs)).await;
            println!("forward: {} connection(s) relayed", fwd.connections());
            fwd.close();
        }
        "fleet" => {
            let fleet = Fleet::new(Arc::new(NetDialer), pins.clone(), guard.clone());
            for o in &ones {
                let r = fleet::reach(&NetDialer, pins.clone(), &o.target).await;
                println!("[{}] reach: {r:?}", o.host);
            }
            let by: std::collections::HashMap<String, (Arc<dyn Driver>, Target)> = ones
                .iter()
                .map(|o| (o.bmc.id.clone(), (o.driver.clone(), o.target.clone())))
                .collect();
            let by = Arc::new(by);
            let c = creds.clone();
            let refreshed = fleet
                .refresh(
                    ones.iter().map(job).collect(),
                    CancelToken::new(),
                    None,
                    move |j| {
                        let (by, c) = (by.clone(), c.clone());
                        async move {
                            let (driver, target) = by.get(&j.bmc_id).unwrap().clone();
                            fleet::read(driver.as_ref(), &target, &c).await
                        }
                    },
                )
                .await;
            for r in &refreshed.results {
                println!("refresh result: {r:?}");
            }
            for o in &ones {
                let s = fleet.status(&o.bmc.id);
                println!(
                    "[{}] status: reach={:?} power={:?} health={:?} error={:?} dot={:?}",
                    o.host,
                    s.reach,
                    s.power,
                    s.health,
                    s.refresh_error,
                    s.dot()
                );
            }
        }
        "bulk" => {
            let action = match arg(0) {
                Some("refresh") => BulkAction::RefreshInfo,
                Some("led-on") => BulkAction::Indicator(true),
                Some("led-off") => BulkAction::Indicator(false),
                other => panic!("unknown bulk action {other:?}"),
            };
            let targets: Vec<BulkTarget> = ones
                .iter()
                .map(|o| BulkTarget {
                    bmc: o.bmc.clone(),
                    driver: o.driver.clone(),
                    target: o.target.clone(),
                    creds: creds.clone(),
                    variant: Some(o.variant.clone()),
                })
                .collect();
            let plan = BulkPlan::new(action, targets)
                .map_err(|e| format!("{e:?}"))
                .expect("plan");
            println!(
                "bulk: {} on {} BMCs, typed count needed: {}",
                plan.action().name(),
                plan.count(),
                plan.needs_typed_count()
            );
            let confirmed = plan
                .confirm(None)
                .map_err(|e| format!("{e:?}"))
                .expect("confirm");
            let runner = JobRunner::new(guard.clone());
            let report = bulk::run(
                &runner,
                confirmed,
                &BulkSettings::default(),
                Arc::new(MediaShelf::new()),
                CancelToken::new(),
                None,
            )
            .await;
            for row in &report.rows {
                println!(
                    "  {} -> {:?} power={:?}",
                    row.bmc.host,
                    row.outcome,
                    row.info.as_ref().map(|i| i.power)
                );
            }
            println!("bulk: CSV\n{}", report.to_csv());
        }
        other => panic!("unknown command {other}"),
    }
}
