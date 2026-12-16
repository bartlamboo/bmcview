//! `mount_check <host> <image> [seconds]`: mounts an image on one real BMC
//! through this driver, prints the read counters every five seconds while
//! holding the mount, then ejects. Stops early (and still ejects) when the
//! file named by `MOUNT_CHECK_STOP` appears.
//!
//! Credentials come from `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS`. The
//! certificate is pinned on first sight for this run only. A failed login is
//! never retried.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{
    Credentials, Driver, Error, ErrorKind, MediaRequest, MediaState, Published, Publisher, Target,
};
use bmcview_driver_supermicro_aten::Plugin;

/// This driver carries the data itself; nothing is to be published.
struct Unused;

impl Publisher for Unused {
    fn publish(&self, _: &Path, _: &str) -> Result<Published, Error> {
        Err(Error::new(ErrorKind::Local, "the publisher was asked"))
    }
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let usage = "usage: mount_check <host> <image> [seconds]";
    let host = args.next().expect(usage);
    let image = PathBuf::from(args.next().expect(usage));
    let hold: u64 = args.next().map_or(30, |s| s.parse().expect("seconds"));
    let stop = std::env::var("MOUNT_CHECK_STOP").ok().map(PathBuf::from);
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
    let request = MediaRequest::Local {
        image,
        publisher: Arc::new(Unused),
    };
    let media = match Plugin.mount_iso(&target, &creds, None, request).await {
        Ok(media) => media,
        Err(e) => {
            println!("mount failed: {:?}: {e}", e.kind);
            return;
        }
    };
    println!("mounted after {:?}", started.elapsed());
    let held = Instant::now();
    while held.elapsed() < Duration::from_secs(hold) {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let status = media.status.borrow().clone();
        println!(
            "  {:>4} s: {:?}, {} reads, {} bytes ({} sectors)",
            held.elapsed().as_secs(),
            status.state,
            status.reads,
            status.bytes,
            status.bytes / 2048
        );
        if status.state != MediaState::Mounted {
            println!("the mount ended by itself: {:?}", status.error);
            break;
        }
        if stop.as_deref().is_some_and(Path::exists) {
            println!("stop file seen");
            break;
        }
    }
    let ejecting = Instant::now();
    match media.eject().await {
        Ok(()) => println!("ejected after {:?}", ejecting.elapsed()),
        Err(e) => println!("eject failed: {:?}: {e}", e.kind),
    }
}
