//! Every connection of a target with a proxy goes through that proxy: the
//! raw dial, TLS, HTTP and websocket. A dead proxy never becomes a direct
//! connection.

use axum::Router;
use axum::extract::ws::{Message as AxMessage, WebSocketUpgrade};
use axum::routing::get;
use bmcview_driver_api::{ErrorKind, Proxy};
use bmcview_kit::testkit::{FakeBmc, FakeSocks};
use bmcview_kit::{http, net, ws};
use futures_util::{SinkExt, StreamExt};

fn router() -> Router {
    Router::new().route("/hello", get(|| async { "hi" })).route(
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

#[tokio::test]
async fn http_tls_and_websocket_go_through_the_proxy() {
    let bmc = FakeBmc::start(router()).await;
    let socks = FakeSocks::start(None).await;
    let target = bmc.target().with_proxy(Some(socks.proxy(None)));
    let via = format!("localhost:{}", bmc.port);

    let body = http::client(&target)
        .unwrap()
        .get(format!("{}/hello", target.base_url()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "hi");
    assert_eq!(
        socks.connects(),
        vec![via.clone()],
        "the name goes to the proxy unresolved"
    );

    net::dial_tls(&target, target.port).await.unwrap();
    assert_eq!(socks.connects().len(), 2);

    let mut socket = ws::connect(&target, "/echo", ws::Options::default())
        .await
        .unwrap();
    socket
        .send(ws::Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    let got = socket.next().await.unwrap().unwrap();
    assert_eq!(got.into_data().as_ref(), &[1, 2, 3]);
    assert_eq!(socks.connects(), vec![via.clone(), via.clone(), via]);
}

#[tokio::test]
async fn proxy_with_password() {
    let bmc = FakeBmc::start(router()).await;
    let socks = FakeSocks::start(Some(("jump", "s3cret-proxy"))).await;
    let good = bmc
        .target()
        .with_proxy(Some(socks.proxy(Some(("jump", "s3cret-proxy")))));
    net::dial_tls(&good, good.port).await.unwrap();
    let r = http::client(&good)
        .unwrap()
        .get(format!("{}/hello", good.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let bad = bmc
        .target()
        .with_proxy(Some(socks.proxy(Some(("jump", "nope")))));
    let e = net::dial(&bad, bad.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AccessDenied);
    assert!(!e.to_string().contains("nope"));
    assert!(!format!("{:?}", bad.proxy).contains("nope"));
}

#[tokio::test]
async fn dead_proxy_is_never_bypassed() {
    let bmc = FakeBmc::start(router()).await;
    // A port nothing listens on.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let target = bmc
        .target()
        .with_proxy(Some(Proxy::socks5("127.0.0.1", dead)));
    let e = net::dial(&target, target.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable);
    let r = http::client(&target)
        .unwrap()
        .get(format!("{}/hello", target.base_url()))
        .send()
        .await;
    assert!(
        r.is_err(),
        "the BMC is reachable directly, but must not be used directly"
    );
    assert!(
        ws::connect(&target, "/echo", ws::Options::default())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn proxy_reports_an_unreachable_bmc() {
    let socks = FakeSocks::start(None).await;
    let bmc = FakeBmc::start(router()).await;
    let mut target = bmc.target().with_proxy(Some(socks.proxy(None)));
    target.port = bmcview_kit::testkit::vacant_port();
    let e = net::dial(&target, target.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable);
    assert!(e.to_string().contains("connection refused"), "{e}");
}
