//! The update check, against a made-up release server on 127.0.0.1. Every
//! claim about what is sent is checked against what that server recorded.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use bmcview_core::tofu::{CaBundle, CaPinTrust, PinStore};
use bmcview_core::update::{Source, Version};
use bmcview_driver_api::{ErrorKind, Target};
use bmcview_kit::testkit::{FakeBmc, TestCa};

const PATH: &str = "/repos/someone/program/releases/latest";

/// What the server was asked: every header of every request.
type Seen = Arc<Mutex<Vec<HeaderMap>>>;

/// A server that answers the question with `status` and `body`.
async fn server(status: StatusCode, body: String) -> (FakeBmc, Seen) {
    let seen = Seen::default();
    let record = seen.clone();
    let router = Router::new()
        .route(
            PATH,
            get(move |headers: HeaderMap| {
                record.lock().unwrap().push(headers);
                let body = body.clone();
                async move { (status, body) }
            }),
        )
        .route(
            "/elsewhere",
            get(|| async { r#"{"tag_name":"v99.0.0"}"#.into_response() }),
        );
    (FakeBmc::start(router).await, seen)
}

async fn release(tag: &str) -> (FakeBmc, Seen) {
    server(
        StatusCode::OK,
        format!(r#"{{"tag_name":"{tag}","name":"x"}}"#),
    )
    .await
}

fn v(major: u32, minor: u32, patch: u32) -> Version {
    Version {
        major,
        minor,
        patch,
    }
}

#[tokio::test]
async fn the_newest_release_is_read_from_its_tag() {
    let (fake, seen) = release("v1.4.2").await;
    let source = Source::at(fake.target(), PATH);
    assert_eq!(source.latest().await.unwrap(), v(1, 4, 2));
    assert_eq!(seen.lock().unwrap().len(), 1, "one question");
}

#[tokio::test]
async fn only_a_higher_version_is_newer() {
    let (fake, _seen) = release("v1.4.2").await;
    let source = Source::at(fake.target(), PATH);
    assert_eq!(
        source.newer_than(v(1, 4, 1)).await.unwrap(),
        Some(v(1, 4, 2))
    );
    assert_eq!(
        source.newer_than(v(0, 99, 99)).await.unwrap(),
        Some(v(1, 4, 2))
    );
    // The same, and a program that is ahead of what is published.
    assert_eq!(source.newer_than(v(1, 4, 2)).await.unwrap(), None);
    assert_eq!(source.newer_than(v(1, 4, 10)).await.unwrap(), None);
    assert_eq!(source.newer_than(v(2, 0, 0)).await.unwrap(), None);
}

/// The whole of what leaves the program: a GET with these headers. No
/// cookie, no login, no identifier, no body.
#[tokio::test]
async fn the_question_carries_the_program_version_and_nothing_about_the_user() {
    let (fake, seen) = release("v1.4.2").await;
    Source::at(fake.target(), PATH).latest().await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let mut sent: Vec<(String, String)> = seen[0]
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    sent.sort();
    let agent = format!("bmcview/{}", env!("CARGO_PKG_VERSION"));
    let host = format!("localhost:{}", fake.port);
    assert_eq!(
        sent,
        [
            ("accept", "application/vnd.github+json"),
            ("accept-encoding", "gzip"),
            ("host", host.as_str()),
            ("user-agent", agent.as_str()),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
}

#[tokio::test]
async fn a_tag_that_is_no_plain_version_is_never_offered() {
    for tag in ["v1.4.2-rc1", "nightly", "", "1.4", "v1.4.2+build"] {
        let (fake, _seen) = release(tag).await;
        let source = Source::at(fake.target(), PATH);
        let e = source.newer_than(v(0, 0, 1)).await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Protocol, "{tag:?}: {e}");
    }
}

#[tokio::test]
async fn an_answer_that_is_not_a_release_is_an_error() {
    for body in ["", "<html>busy</html>", "{}", r#"{"tag_name":7}"#, "[]"] {
        let (fake, _seen) = server(StatusCode::OK, body.to_owned()).await;
        let e = Source::at(fake.target(), PATH).latest().await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Protocol, "{body:?}: {e}");
    }
}

/// 404 is what the published place says while nothing is published; 403
/// and 429 are its ways to say "too often".
#[tokio::test]
async fn a_refusal_is_an_error_whatever_its_body_says() {
    for status in [
        StatusCode::NOT_FOUND,
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let (fake, seen) = server(status, r#"{"tag_name":"v99.0.0"}"#.to_owned()).await;
        let source = Source::at(fake.target(), PATH);
        assert!(source.newer_than(v(0, 0, 1)).await.is_err(), "{status}");
        assert_eq!(seen.lock().unwrap().len(), 1, "{status}: asked once");
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let seen = Seen::default();
    let record = seen.clone();
    let router = Router::new()
        .route(
            PATH,
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/elsewhere")]) }),
        )
        .route(
            "/elsewhere",
            get(move |headers: HeaderMap| {
                record.lock().unwrap().push(headers);
                async { r#"{"tag_name":"v99.0.0"}"# }
            }),
        );
    let fake = FakeBmc::start(router).await;
    let source = Source::at(fake.target(), PATH);
    assert!(source.newer_than(v(0, 0, 1)).await.is_err());
    assert!(seen.lock().unwrap().is_empty(), "the other place was asked");
}

#[tokio::test]
async fn an_answer_of_more_than_a_megabyte_is_refused() {
    let padding = "x".repeat(1024 * 1024);
    let body = format!(r#"{{"tag_name":"v99.0.0","body":"{padding}"}}"#);
    let (fake, _seen) = server(StatusCode::OK, body).await;
    let e = Source::at(fake.target(), PATH).latest().await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e}");
    assert!(e.to_string().contains("longer than"), "{e}");
}

/// The trust the published place gets: certificate authorities, and no
/// pin that could stand in for one. A server whose certificate no listed
/// authority signed is not asked anything.
#[tokio::test]
async fn a_server_no_authority_vouches_for_is_not_asked() {
    let (fake, seen) = release("v99.0.0").await;
    let stranger = TestCa::new("made-up other authority");
    for anchors in [
        Some(Arc::new(
            CaBundle::from_pem(stranger.pem().as_bytes(), "test").unwrap(),
        )),
        None,
    ] {
        let trust = Arc::new(CaPinTrust {
            pins: Arc::new(PinStore::in_memory()),
            anchors,
        });
        let source = Source::at(Target::new("localhost", fake.port, trust), PATH);
        let e = source.newer_than(v(0, 0, 1)).await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
    }
    assert!(seen.lock().unwrap().is_empty(), "a request got through");
}
