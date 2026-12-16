//! The probe claims a BMC only for a real Redfish service root, and asks for
//! nothing but that root.

use crate::common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use bmcview_driver_api::Driver;
use bmcview_driver_generic_redfish::Plugin;
use bmcview_kit::testkit::FakeBmc;
use common::{ilo_like, minimal, openbmc_like, start};
use serde_json::{Value, json};

/// What a bare fake saw: (path, carried credentials).
type Log = Arc<Mutex<Vec<(String, bool)>>>;

#[derive(Clone)]
struct Bare {
    log: Log,
    answer: fn(&str) -> Response,
}

async fn bare(State(b): State<Bare>, uri: Uri, headers: HeaderMap) -> Response {
    let authed = headers.contains_key("Authorization")
        || headers.contains_key("X-Auth-Token")
        || headers.contains_key("Cookie");
    b.log.lock().unwrap().push((uri.path().to_owned(), authed));
    (b.answer)(uri.path())
}

async fn serve(answer: fn(&str) -> Response) -> (FakeBmc, Log) {
    let log = Log::default();
    let state = Bare {
        log: log.clone(),
        answer,
    };
    let bmc = FakeBmc::start(Router::new().fallback(bare).with_state(state)).await;
    (bmc, log)
}

fn is_root(path: &str) -> bool {
    path == "/redfish/v1" || path == "/redfish/v1/"
}

fn json_or_404(path: &str, doc: Value) -> Response {
    if is_root(path) {
        axum::Json(doc).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// The probe found nothing, asked only for the root, and sent no credentials.
fn assert_only_the_root(log: &Log) {
    let log = log.lock().unwrap();
    assert!(!log.is_empty(), "the probe did not ask at all");
    for (path, authed) in log.iter() {
        assert!(is_root(path), "the probe asked for {path}");
        assert!(!authed, "the probe sent credentials");
    }
}

#[tokio::test]
async fn the_three_trees_are_recognised_without_credentials() {
    for fake in [openbmc_like(), ilo_like(), minimal()] {
        let (bmc, state) = start(fake, |_| {}).await;
        let probe = Plugin.probe(&bmc.target()).await.unwrap().expect("a probe");
        assert_eq!(probe.variant, "redfish");
        assert_eq!(probe.firmware, None);
        let f = state.lock().unwrap();
        assert!(!f.seen.is_empty());
        for s in &f.seen {
            assert_eq!(s.method, "GET");
            assert_eq!(s.path, "/redfish/v1");
            assert_eq!(s.auth, None);
        }
    }
}

#[tokio::test]
async fn a_root_that_only_answers_with_its_slash_is_found_without_following_the_redirect() {
    let (bmc, state) = start(openbmc_like(), |f| assert!(f.root_needs_slash)).await;
    assert!(Plugin.probe(&bmc.target()).await.unwrap().is_some());
    let f = state.lock().unwrap();
    assert!(f.seen.iter().any(|s| s.raw == "/redfish/v1/"));
}

#[tokio::test]
async fn a_root_that_only_answers_without_its_slash_is_found() {
    let (bmc, log) = serve(|path| {
        if path == "/redfish/v1" {
            axum::Json(json!({
                "RedfishVersion": "1.9.0",
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
            }))
            .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        }
    })
    .await;
    assert!(Plugin.probe(&bmc.target()).await.unwrap().is_some());
    assert_only_the_root(&log);
}

#[tokio::test]
async fn a_login_page_is_not_redfish() {
    // A web UI that answers every path with its page, 200.
    let (bmc, log) = serve(|_| {
        Html("<html><title>Login</title><form><input name=RedfishVersion></form></html>")
            .into_response()
    })
    .await;
    assert_eq!(Plugin.probe(&bmc.target()).await.unwrap(), None);
    assert_only_the_root(&log);
}

#[tokio::test]
async fn a_root_behind_authentication_is_not_claimed() {
    let (bmc, log) = serve(|_| {
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({
                "RedfishVersion": "1.9.0",
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
            })),
        )
            .into_response()
    })
    .await;
    assert_eq!(Plugin.probe(&bmc.target()).await.unwrap(), None);
    assert_only_the_root(&log);
    // Both spellings were asked once each, and that is all: no retry.
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn json_that_is_not_a_service_root_is_not_claimed() {
    let cases: [fn(&str) -> Response; 6] = [
        // An error document.
        |p| json_or_404(p, json!({"error": {"code": "Base.1.0.GeneralError"}})),
        // A version, but nothing to follow.
        |p| json_or_404(p, json!({"RedfishVersion": "1.9.0"})),
        // Links, but no version: some other API living at that path.
        |p| json_or_404(p, json!({"Systems": {"@odata.id": "/redfish/v1/Systems"}})),
        // The version document of `/redfish`.
        |p| json_or_404(p, json!({"v1": "/redfish/v1/"})),
        // A link that is not a path on this BMC.
        |p| {
            json_or_404(
                p,
                json!({"RedfishVersion": "1.9.0", "Systems": {"@odata.id": "https://elsewhere/"}}),
            )
        },
        |p| json_or_404(p, json!([1, 2, 3])),
    ];
    for (i, answer) in cases.into_iter().enumerate() {
        let (bmc, log) = serve(answer).await;
        assert_eq!(Plugin.probe(&bmc.target()).await.unwrap(), None, "case {i}");
        assert_only_the_root(&log);
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed_and_not_claimed() {
    // Everything redirects to a page that, if fetched, would look like a
    // service root.
    let (bmc, log) = serve(|path| {
        if path == "/portal" {
            axum::Json(json!({
                "RedfishVersion": "1.9.0",
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
            }))
            .into_response()
        } else {
            (StatusCode::FOUND, [("Location", "/portal")]).into_response()
        }
    })
    .await;
    assert_eq!(Plugin.probe(&bmc.target()).await.unwrap(), None);
    assert_only_the_root(&log);
    assert_eq!(
        log.lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/portal")
            .count(),
        0
    );
}

#[tokio::test]
async fn no_redfish_at_all_is_not_claimed() {
    let (bmc, log) = serve(|_| StatusCode::NOT_FOUND.into_response()).await;
    assert_eq!(Plugin.probe(&bmc.target()).await.unwrap(), None);
    assert_only_the_root(&log);
}
