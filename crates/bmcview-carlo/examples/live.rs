//! One read-only round against a real Carlo server: certificate check,
//! sign-in, list, and the login hand-out for the BMCs named by MAC.
//!
//! `CARLO_URL`, `CARLO_USER`, `CARLO_PASS`; arguments: BMC MAC addresses.
//! With `EXPECT_USER` / `EXPECT_PASS` set, says whether the hand-out equals
//! them. Prints no secret.

use std::sync::Arc;

use bmcview_carlo::{CarloConnector, KIND};
use bmcview_core::remote::{Connector, Context, RemoteDef};
use bmcview_core::secrets::Secret;
use bmcview_core::tofu::PinStore;

#[tokio::main]
async fn main() {
    let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} not set"));
    let def = RemoteDef {
        name: "live".into(),
        kind: KIND.into(),
        url: env("CARLO_URL"),
        username: env("CARLO_USER"),
        browser_sign_in: false,
        proxy: None,
    };
    let cx = Context {
        pins: Arc::new(PinStore::in_memory()),
        anchors: None,
    };
    let connector = CarloConnector::new();

    let checked = connector.check(&def, &cx).await.expect("certificate check");
    println!(
        "certificate: trusted by a system authority = {}",
        checked.trusted_by_ca
    );

    let started = std::time::Instant::now();
    let session = connector
        .sign_in(&def, &Secret::new(env("CARLO_PASS")), &cx)
        .await
        .expect("sign-in");
    println!("signed in ({} ms)", started.elapsed().as_millis());

    let hosts = session.hosts().await.expect("list");
    let with_address = hosts.iter().filter(|h| !h.address.is_empty()).count();
    println!(
        "listed {} BMCs, {with_address} with an address",
        hosts.len()
    );

    let expect_user = std::env::var("EXPECT_USER").ok();
    let expect_pass = std::env::var("EXPECT_PASS").ok();
    let mut failed = false;
    for mac in std::env::args().skip(1) {
        let mac = mac.to_lowercase();
        let Some(host) = hosts.iter().find(|h| h.key == mac) else {
            println!("{mac}: NOT LISTED");
            failed = true;
            continue;
        };
        match session.access(host).await {
            Ok(access) => println!(
                "{mac}: {} model {:?} status {:?} -> address {} driver {:?} user matches {:?} password matches {:?}",
                host.name,
                host.model,
                host.status,
                access.address,
                access.driver,
                expect_user.as_deref().map(|u| u == access.username),
                expect_pass.as_deref().map(|p| p == access.secret.expose()),
            ),
            Err(e) => {
                println!("{mac}: hand-out FAILED: {e}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
