//! `readonly <host>`: every READ of the generic Redfish driver, through the
//! `Driver` trait, against one BMC. Nothing is written: no power, boot
//! override, light, reset, session delete or media. Each call logs in and
//! out once, as the driver always does; the run stops at the first refused
//! login. Credentials come from `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS`;
//! the certificate is pinned on first sight for this run only. Session ids
//! and tokens are not printed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{Credentials, Driver, Error, ErrorKind, SessionInfo, Target};
use bmcview_driver_generic_redfish::Plugin;
use bmcview_kit::redfish::Redfish;

/// Prints the outcome of one call; ends the run on a refused login.
fn settle<T>(what: &str, started: Instant, result: Result<T, Error>) -> Option<T> {
    let took = started.elapsed().as_secs_f32();
    match result {
        Ok(v) => {
            println!("== {what}: ok in {took:.1} s");
            Some(v)
        }
        Err(e) => {
            println!("== {what}: {:?} in {took:.1} s: {e}", e.kind);
            if e.kind == ErrorKind::AuthFailed {
                println!("login refused: stopping, no second attempt");
                std::process::exit(2);
            }
            None
        }
    }
}

fn show_sessions(sessions: &[SessionInfo]) -> usize {
    for s in sessions {
        println!(
            "   user={:?} client={:?} kind={:?} current={}",
            s.user, s.client, s.kind, s.current
        );
    }
    sessions.iter().filter(|s| !s.current).count()
}

/// `readonly <host> detail`: the documents behind the read-outs, in one
/// session: the system's boot object, each chassis, each log and its size.
async fn detail(target: &Target, creds: &Credentials) {
    let rf = match Redfish::login(target, creds).await {
        Ok(rf) => rf,
        Err(e) => {
            println!("login: {:?}: {e}", e.kind);
            return;
        }
    };
    match rf.system().await {
        Ok((path, system)) => {
            println!("system {path}");
            println!("   Boot = {}", system["Boot"]);
            println!("   Links = {}", system["Links"]);
        }
        Err(e) => println!("system: {:?}: {e}", e.kind),
    }
    if let Some(chassis) = rf
        .root()
        .pointer("/Chassis/@odata.id")
        .and_then(|v| v.as_str())
    {
        for path in rf.members(chassis).await.unwrap_or_default() {
            match rf.get(&path).await {
                Ok(c) => println!(
                    "chassis {path}: type={} model={} serial={} part={}",
                    c["ChassisType"], c["Model"], c["SerialNumber"], c["PartNumber"]
                ),
                Err(e) => println!("chassis {path}: {:?}: {e}", e.kind),
            }
        }
    }
    match rf.log_services().await {
        Ok(logs) => {
            for (name, entries) in logs {
                match rf.get(&entries).await {
                    Ok(page) => println!(
                        "log {name:?} at {entries}: count={} on this page={} next={}",
                        page["Members@odata.count"],
                        page["Members"].as_array().map_or(0, Vec::len),
                        page["Members@odata.nextLink"]
                    ),
                    Err(e) => println!("log {name:?} at {entries}: {:?}: {e}", e.kind),
                }
            }
        }
        Err(e) => println!("logs: {:?}: {e}", e.kind),
    }
    rf.logout().await;
    println!("logged out");
}

#[tokio::main]
async fn main() {
    let host = std::env::args().nth(1).expect("usage: readonly <host>");
    let user = std::env::var("BMCVIEW_TEST_USER").expect("BMCVIEW_TEST_USER");
    let pass = std::env::var("BMCVIEW_TEST_PASS").expect("BMCVIEW_TEST_PASS");
    let pins = Arc::new(PinStore::in_memory());
    match tofu::check(pins.clone(), &host, 443, Duration::from_secs(10)).await {
        Ok(Verdict::NewCertificate { fingerprint }) => {
            println!("certificate {fingerprint}");
            pins.trust(&tofu::endpoint(&host, 443), &fingerprint)
                .unwrap();
        }
        other => panic!("unexpected TOFU result: {other:?}"),
    }
    let target = Target::new(host, 443, Arc::new(PinTrust(pins)));
    let creds = Credentials::new(user, pass);
    let driver = Plugin;
    if std::env::args().nth(2).as_deref() == Some("detail") {
        detail(&target, &creds).await;
        return;
    }

    let t = Instant::now();
    match settle("probe (no credentials)", t, driver.probe(&target).await) {
        Some(Some(p)) => println!("   variant={} firmware={:?}", p.variant, p.firmware),
        Some(None) => {
            println!("   not a Redfish service root: stopping");
            return;
        }
        None => return,
    }

    let t = Instant::now();
    let before = settle(
        "sessions (before)",
        t,
        driver.sessions(&target, &creds).await,
    )
    .map(|s| show_sessions(&s));

    let t = Instant::now();
    if let Some(info) = settle("system_info", t, driver.system_info(&target, &creds).await) {
        println!("{info:#?}");
    }

    let t = Instant::now();
    if let Some(h) = settle("health", t, driver.health(&target, &creds).await) {
        println!(
            "   rollup={:?} boot_progress={:?} sensors={}",
            h.rollup,
            h.boot_progress,
            h.sensors.len()
        );
        for s in h.sensors.iter().take(8) {
            println!(
                "   {:?} {:?} {:?} {:?} {:?}",
                s.kind, s.name, s.reading, s.unit, s.state
            );
        }
    }

    let t = Instant::now();
    if let Some(page) = settle(
        "event_log (first page)",
        t,
        driver.event_log(&target, &creds, None).await,
    ) {
        println!(
            "   entries={} bmc_time={:?} more={}",
            page.entries.len(),
            page.bmc_time,
            page.next.is_some()
        );
        for e in page.entries.iter().take(5) {
            println!(
                "   [{}] {:?} {:?} {:?} {:?}",
                e.log, e.id, e.time, e.severity, e.message
            );
        }
    }

    let t = Instant::now();
    if let Some(b) = settle("boot_state", t, driver.boot_state(&target, &creds).await) {
        println!("   {b:?}");
    }

    let t = Instant::now();
    if let Some(i) = settle("indicator", t, driver.indicator(&target, &creds).await) {
        println!("   {i:?}");
    }

    let t = Instant::now();
    let after = settle(
        "sessions (after)",
        t,
        driver.sessions(&target, &creds).await,
    )
    .map(|s| show_sessions(&s));
    // Each call above logged in and out. If one had leaked its session, the
    // number of sessions other than the listing's own would have grown.
    println!("sessions other than the listing's own: before={before:?} after={after:?}");
}
