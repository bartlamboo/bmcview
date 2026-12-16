//! A target with an HTTP `CONNECT` proxy: every connection goes through it,
//! the proxy fake records what it was asked for, and a proxy that refuses or
//! is dead never becomes a direct connection.
//!
//! "Only through the proxy" is shown without name tricks: the target's port
//! has no listener; only the proxy fake knows where the fake BMC really is.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::ws::{Message as AxMessage, WebSocketUpgrade};
use axum::routing::get;
use bmcview_driver_api::{ErrorKind, Proxy, Target};
use bmcview_kit::testkit::{FakeBmc, FakeHttpProxy, FakeSocks};
use bmcview_kit::{http, net, ws};
use futures_util::{SinkExt, StreamExt};

/// A fake BMC that counts the requests it serves.
fn router(hits: Arc<AtomicUsize>) -> Router {
    Router::new()
        .route(
            "/hello",
            get(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async { "hi" }
            }),
        )
        .route(
            "/echo",
            get(|up: WebSocketUpgrade| async move {
                up.on_upgrade(|mut socket| async move {
                    while let Some(Ok(m)) = socket.recv().await {
                        if let AxMessage::Binary(b) = m {
                            let _ = socket.send(AxMessage::Binary(b)).await;
                        }
                    }
                })
            }),
        )
}

/// A port on localhost that nothing listens on.
fn vacant_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

async fn hello(target: &Target) -> Result<String, reqwest::Error> {
    http::client(target)
        .unwrap()
        .get(format!("{}/hello", target.base_url()))
        .send()
        .await?
        .text()
        .await
}

#[tokio::test]
async fn http_tls_and_websocket_go_through_the_http_proxy() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bmc = FakeBmc::start(router(hits.clone())).await;
    let proxy = FakeHttpProxy::start(None).await;
    let target = bmc.target().with_proxy(Some(proxy.proxy(None)));
    let via = format!("localhost:{}", bmc.port);

    assert_eq!(hello(&target).await.unwrap(), "hi");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        proxy.connects(),
        vec![via.clone()],
        "the name goes to the proxy unresolved"
    );

    net::dial_tls(&target, target.port).await.unwrap();
    assert_eq!(proxy.connects().len(), 2);

    let mut socket = ws::connect(&target, "/echo", ws::Options::default())
        .await
        .unwrap();
    socket
        .send(ws::Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    let got = socket.next().await.unwrap().unwrap();
    assert_eq!(got.into_data().as_ref(), &[1, 2, 3]);
    assert_eq!(proxy.connects(), vec![via.clone(), via.clone(), via]);
    // Nothing but accepted CONNECTs, and none carried credentials.
    assert!(
        proxy
            .requests()
            .iter()
            .all(|r| r.status == 200 && r.credentials.is_none())
    );
}

/// The fake BMC is reachable only through the proxy fake: nothing listens
/// where the target points.
#[tokio::test]
async fn bmc_behind_an_http_proxy_is_reached_only_through_it() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bmc = FakeBmc::start(router(hits.clone())).await;
    let proxy = FakeHttpProxy::start(None).await;
    let mut target = bmc.target();
    target.port = vacant_port();
    proxy.route("localhost", target.port, bmc.port);

    // Direct: there is nothing there.
    let e = net::dial(&target, target.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable);
    assert!(hello(&target).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(proxy.requests().is_empty());

    // Through the proxy: served, and the proxy's log is the only way there.
    let target = target.with_proxy(Some(proxy.proxy(None)));
    assert_eq!(hello(&target).await.unwrap(), "hi");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.connects(), vec![format!("localhost:{}", target.port)]);
}

/// The same proof for SOCKS5.
#[tokio::test]
async fn bmc_behind_a_socks_proxy_is_reached_only_through_it() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bmc = FakeBmc::start(router(hits.clone())).await;
    let socks = FakeSocks::start(None).await;
    let mut target = bmc.target();
    target.port = vacant_port();
    socks.route("localhost", target.port, bmc.port);

    let e = net::dial(&target, target.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(socks.connects().is_empty());

    let target = target.with_proxy(Some(socks.proxy(None)));
    assert_eq!(hello(&target).await.unwrap(), "hi");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(socks.connects(), vec![format!("localhost:{}", target.port)]);
}

#[tokio::test]
async fn http_proxy_with_password() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bmc = FakeBmc::start(router(hits.clone())).await;
    let proxy = FakeHttpProxy::start(Some(("jump", "s3cret-proxy"))).await;
    let good = bmc
        .target()
        .with_proxy(Some(proxy.proxy(Some(("jump", "s3cret-proxy")))));
    net::dial_tls(&good, good.port).await.unwrap();
    assert_eq!(hello(&good).await.unwrap(), "hi");
    let seen = proxy.requests();
    assert_eq!(seen.len(), 2);
    // The fake decodes the header itself: this is what went over the wire.
    assert!(
        seen.iter()
            .all(|r| r.status == 200 && r.credentials.as_deref() == Some("jump:s3cret-proxy"))
    );
}

/// A wrong proxy password is sent once and the refusal is final.
#[tokio::test]
async fn wrong_http_proxy_password_is_tried_exactly_once() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bmc = FakeBmc::start(router(hits.clone())).await;
    let proxy = FakeHttpProxy::start(Some(("jump", "s3cret-proxy"))).await;
    let bad = bmc
        .target()
        .with_proxy(Some(proxy.proxy(Some(("jump", "nope-nope")))));

    let e = net::dial(&bad, bad.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AccessDenied);
    assert!(!e.to_string().contains("nope-nope"), "{e}");
    assert!(!format!("{e:?}").contains("nope-nope"));
    assert!(!format!("{:?}", bad.proxy).contains("nope-nope"));
    let seen = proxy.requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].status, 407);
    assert_eq!(seen[0].credentials.as_deref(), Some("jump:nope-nope"));

    // The HTTP client: one attempt as well, and its error is clean.
    let e = hello(&bad).await.unwrap_err();
    assert!(!format!("{e:?}").contains("nope-nope"), "{e:?}");
    let seen = proxy.requests();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|r| r.status == 407));

    // No credentials at all: refused the same way, once.
    let none = bmc.target().with_proxy(Some(proxy.proxy(None)));
    let e = net::dial(&none, none.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AccessDenied);
    assert_eq!(proxy.requests().len(), 3);

    assert!(proxy.connects().is_empty(), "nothing was let through");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "and nothing went direct");
}

#[tokio::test]
async fn dead_http_proxy_is_never_bypassed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bmc = FakeBmc::start(router(hits.clone())).await;
    let target = bmc
        .target()
        .with_proxy(Some(Proxy::http_connect("127.0.0.1", vacant_port())));
    let e = net::dial(&target, target.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable);
    assert!(
        hello(&target).await.is_err(),
        "the BMC is reachable directly, but must not be used directly"
    );
    assert!(
        ws::connect(&target, "/echo", ws::Options::default())
            .await
            .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http_proxy_reports_an_unreachable_bmc() {
    let proxy = FakeHttpProxy::start(None).await;
    let bmc = FakeBmc::start(router(Arc::default())).await;
    let mut target = bmc.target().with_proxy(Some(proxy.proxy(None)));
    target.port = vacant_port();
    let e = net::dial(&target, target.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable);
    let seen = proxy.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].status, 502);
}

/// A host name cannot smuggle a second header or request to the proxy.
#[tokio::test]
async fn host_name_cannot_inject_into_the_connect_request() {
    let proxy = FakeHttpProxy::start(None).await;
    let bmc = FakeBmc::start(router(Arc::default())).await;
    for host in ["a\r\nProxy-Authorization: Basic eA==", "a b", "a\tb", ""] {
        let mut target = bmc.target().with_proxy(Some(proxy.proxy(None)));
        target.host = host.to_owned();
        let e = net::dial(&target, 443).await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Local, "{host:?}: {e}");
    }
    // Give a request that was wrongly sent the time to be recorded.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());
}

/// An IPv6 literal is bracketed in the request target.
#[tokio::test]
async fn ipv6_literal_is_bracketed() {
    let proxy = FakeHttpProxy::start(None).await;
    let bmc = FakeBmc::start(router(Arc::default())).await;
    let port = vacant_port();
    // The fake is told where "2001:db8::7" is; nothing leaves this machine.
    proxy.route("2001:db8::7", port, bmc.port);
    let mut target = bmc.target().with_proxy(Some(proxy.proxy(None)));
    target.host = "[2001:db8::7]".to_owned();
    net::dial(&target, port).await.unwrap();
    assert_eq!(proxy.connects(), vec![format!("[2001:db8::7]:{port}")]);
}
