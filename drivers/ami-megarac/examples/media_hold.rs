//! Mounts an image on a real BMC, holds it, and ejects — printing this
//! driver's own read counters, which is the evidence that the BMC (or the
//! host behind it) actually read the disc.
//!
//!   cargo run -p bmcview-driver-ami-megarac --example media_hold -- <host> <image> [seconds]
//!
//! Credentials come from `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS`. The login
//! is tried once. Nothing here changes a BMC setting; the eject (clean
//! disconnect and web logout) runs however the hold ends.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_ami_megarac::Plugin;
use bmcview_driver_api::{
    Credentials, Driver, Error, MediaRequest, MediaState, Published, Publisher, Target,
};

/// This driver serves the image itself.
struct Unused;

impl Publisher for Unused {
    fn publish(&self, _path: &Path, _bmc_host: &str) -> Result<Published, Error> {
        Err(Error::protocol("this driver does not publish images"))
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    let mut args = std::env::args().skip(1);
    let usage = "usage: media_hold <host> <image> [seconds]";
    let host = args.next().expect(usage);
    let image = PathBuf::from(args.next().expect(usage));
    let hold: u64 = args.next().map_or(30, |s| s.parse().expect("seconds"));
    let user = std::env::var("BMCVIEW_TEST_USER").expect("BMCVIEW_TEST_USER");
    let pass = std::env::var("BMCVIEW_TEST_PASS").expect("BMCVIEW_TEST_PASS");
    let creds = Credentials::new(user, pass);

    let pins = Arc::new(PinStore::in_memory());
    match tofu::check(pins.clone(), &host, 443, Duration::from_secs(10)).await {
        Ok(Verdict::NewCertificate { fingerprint }) => {
            if let Err(e) = pins.trust(&tofu::endpoint(&host, 443), &fingerprint) {
                println!("cannot pin the certificate: {e}");
                return;
            }
        }
        other => {
            println!("unexpected certificate check result: {other:?}");
            return;
        }
    }
    let target = Target::new(host, 443, Arc::new(PinTrust(pins)));

    let request = MediaRequest::Local {
        image,
        publisher: Arc::new(Unused),
    };
    let started = Instant::now();
    let media = match Plugin.mount_iso(&target, &creds, None, request).await {
        Ok(media) => media,
        Err(e) => {
            println!(
                "mount failed after {:?}: {:?}: {e}",
                started.elapsed(),
                e.kind
            );
            return;
        }
    };
    println!("mounted after {:?}", started.elapsed());
    let until = Instant::now() + Duration::from_secs(hold);
    while Instant::now() < until {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let status = media.status.borrow().clone();
        println!(
            "  {:>3} s: {:?}, {} reads, {} bytes",
            started.elapsed().as_secs(),
            status.state,
            status.reads,
            status.bytes
        );
        if status.state != MediaState::Mounted {
            println!("the mount ended by itself: {:?}", status.error);
            break;
        }
    }
    let status = media.status.borrow().clone();
    match media.eject().await {
        Ok(()) => println!("ejected"),
        Err(e) => println!("eject failed: {:?}: {e}", e.kind),
    }
    println!("total: {} reads, {} bytes", status.reads, status.bytes);
}
