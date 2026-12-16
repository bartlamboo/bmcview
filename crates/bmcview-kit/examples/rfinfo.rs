//! `rfinfo <host>`: logs in over Redfish, prints system information and the
//! virtual-media slots, logs out. Read-only. Credentials come from
//! `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS`; the certificate is pinned on
//! first sight for this run only and its fingerprint is printed.

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{Credentials, Target};
use bmcview_kit::redfish::Redfish;

#[tokio::main]
async fn main() {
    let host = std::env::args().nth(1).expect("usage: rfinfo <host>");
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
    let rf = match Redfish::login(&target, &Credentials::new(user, pass)).await {
        Ok(rf) => rf,
        Err(e) => {
            println!("login: {:?}: {e}", e.kind);
            return;
        }
    };
    match rf.system_info().await {
        Ok(info) => println!("{info:#?}"),
        Err(e) => println!("system info: {:?}: {e}", e.kind),
    }
    match rf.media_slots().await {
        Ok(slots) => println!("{slots:#?}"),
        Err(e) => println!("media: {:?}: {e}", e.kind),
    }
    rf.logout().await;
    println!("logged out");
}
