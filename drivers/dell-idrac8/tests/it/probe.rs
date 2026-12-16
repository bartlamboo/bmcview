//! The probe against fake BMCs: what carlo recognises as iDRAC8
//! (`server/app/core/bmc_flavors.py:435-446`: `GET /login.html` without
//! following redirects, status 200, the words `tmpDracGEN8` and `data/login`
//! in a page that may arrive gzip-compressed without a header saying so), and
//! nothing that looks like another family. Not checked against a real BMC.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bmcview_driver_api::Driver;
use bmcview_driver_dell_idrac8::Plugin;
use bmcview_kit::testkit::FakeBmc;

/// A page with the two markers, shaped like a login page.
const PAGE: &str = "<html><head><script>var tmpDracGEN8 = true;</script></head>\
                    <body><form action=\"/data/login\" method=\"post\"></form></body></html>";

type Log = Arc<Mutex<Vec<String>>>;

async fn record(State(log): State<Log>, request: Request, next: Next) -> Response {
    log.lock()
        .unwrap()
        .push(format!("{} {}", request.method(), request.uri().path()));
    next.run(request).await
}

async fn bmc(routes: Router) -> (FakeBmc, Log) {
    let log = Log::default();
    let router = routes.layer(axum::middleware::from_fn_with_state(log.clone(), record));
    (FakeBmc::start(router).await, log)
}

async fn variant(routes: Router) -> (Option<String>, Vec<String>) {
    let (bmc, log) = bmc(routes).await;
    let found = Plugin.probe(&bmc.target()).await.unwrap();
    let log = log.lock().unwrap().clone();
    // A probe never logs in and never changes anything.
    assert!(log.iter().all(|l| l.starts_with("GET ")), "{log:?}");
    assert!(!log.iter().any(|l| l.contains("/data/login")), "{log:?}");
    (found.map(|p| p.variant), log)
}

fn gzip(text: &str) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(text.as_bytes()).unwrap();
    z.finish().unwrap()
}

fn info(generation: &'static str) -> Router {
    Router::new()
        .route("/login.html", get(|| async { PAGE }))
        .route(
            "/sysmgmt/2015/bmc/info",
            get(move || async move {
                axum::Json(serde_json::json!({"Attributes": {
                    "ServerGen": generation, "iDRACName": "idrac-test"}}))
            }),
        )
}

#[tokio::test]
async fn recognises_the_login_page() {
    let (found, log) = variant(Router::new().route("/login.html", get(|| async { PAGE }))).await;
    assert_eq!(found.as_deref(), Some("idrac8"));
    assert_eq!(log[0], "GET /login.html");

    // Compressed, and not labelled as such (bmc_flavors.py:442-443).
    let (found, _) = variant(Router::new().route(
        "/login.html",
        get(|| async { ([("content-type", "text/html")], gzip(PAGE)) }),
    ))
    .await;
    assert_eq!(found.as_deref(), Some("idrac8"));

    // A generation 13 server that happens to have the info document.
    assert_eq!(variant(info("13G")).await.0.as_deref(), Some("idrac8"));
}

#[tokio::test]
async fn does_not_claim_other_families() {
    // The later generations: even with the old page, their info document
    // names generation 14 or up.
    for generation in ["14G", "16G", "17G"] {
        assert_eq!(variant(info(generation)).await.0, None, "{generation}");
    }
    // The later generations as they really answer: no such page.
    let later = Router::new().route(
        "/sysmgmt/2015/bmc/info",
        get(|| async { axum::Json(serde_json::json!({"Attributes": {"ServerGen": "17G"}})) }),
    );
    assert_eq!(variant(later).await.0, None);

    // A redirect to a login page is not followed (bmc_flavors.py:438).
    let redirect = Router::new()
        .route(
            "/login.html",
            get(|| async { (StatusCode::FOUND, [("location", "/start.html")]).into_response() }),
        )
        .route("/start.html", get(|| async { PAGE }));
    let (found, log) = variant(redirect).await;
    assert_eq!(found, None);
    assert_eq!(log, ["GET /login.html"]);

    // Another vendor's web interface: a page at that path, an API that
    // answers 401 everywhere.
    let other = Router::new()
        .route(
            "/login.html",
            get(|| async {
                "<html><title>MegaRAC SP-X</title><form action=\"/api/session\"></form></html>"
            }),
        )
        .fallback(|| async { StatusCode::UNAUTHORIZED });
    assert_eq!(variant(other).await.0, None);

    // One marker is not enough.
    for page in [
        "<script>var tmpDracGEN8 = true;</script>",
        "<form action=\"/data/login\"></form>",
    ] {
        let half = Router::new().route("/login.html", get(move || async move { page }));
        assert_eq!(variant(half).await.0, None, "{page}");
    }
    // Nothing there at all.
    assert_eq!(variant(Router::new()).await.0, None);
    let denied = Router::new().fallback(|| async { StatusCode::UNAUTHORIZED });
    assert_eq!(variant(denied).await.0, None);
}
