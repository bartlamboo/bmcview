//! `certcheck <host> [port]`: TLS handshake only, prints the TOFU verdict.
//! Sends no request and no credentials.

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::tofu::{self, PinStore, Verdict};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let host = args.next().expect("usage: certcheck <host> [port]");
    let port = args.next().map(|p| p.parse().expect("port")).unwrap_or(443);
    let pins = Arc::new(PinStore::in_memory());
    let t = Duration::from_secs(10);
    match tofu::check(pins.clone(), &host, port, t).await {
        Ok(Verdict::NewCertificate { fingerprint }) => {
            println!("{host}:{port} new certificate {fingerprint}");
            // Pin it in memory and connect again: `Trusted` means the whole
            // handshake completed with this TLS stack.
            pins.trust(&tofu::endpoint(&host, port), &fingerprint)
                .unwrap();
            match tofu::check(pins, &host, port, t).await {
                Ok(v) => println!("{host}:{port} pinned -> {v:?}"),
                Err(e) => println!("{host}:{port} pinned -> ERROR {e}"),
            }
        }
        Ok(v) => println!("{host}:{port} {v:?}"),
        Err(e) => println!("{host}:{port} ERROR {e}"),
    }
}
