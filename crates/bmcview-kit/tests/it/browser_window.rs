//! The sign-in window against a real browser (no visible window) and two
//! fake servers: the server itself and an identity provider on another
//! origin. The session is an `HttpOnly` cookie, as with the real thing, so a
//! token can only come out through the exchange.
//!
//! Every test with a real browser runs once per family that can be driven.
//! Needs a Chromium-family browser (or one named in `BMCVIEW_BROWSER`) AND a
//! Firefox (or one named in `BMCVIEW_FIREFOX`). Without them these tests
//! FAIL (they do not skip).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::{get, post};
use bmcview_driver_api::ErrorKind;
use bmcview_kit::browser_window::{
    Family, Launch, Page, find_browser, installed, sign_in, sign_in_blocking,
};

#[derive(Default)]
struct Seen {
    /// Statuses the exchange answered, in order.
    exchange: Vec<u16>,
    /// `Sec-Fetch-Site` of every exchange request.
    fetch_site: Vec<String>,
    /// Method and path of everything the identity provider was asked.
    provider: Vec<String>,
}

#[derive(Clone)]
struct World {
    seen: Arc<Mutex<Seen>>,
    provider: Arc<Mutex<String>>,
    /// What the exchange answers once signed in.
    signed: (u16, &'static str),
    /// Does the identity provider ever send the user back?
    returns: bool,
}

const COOKIE: &str = "session=s3ss10n";

fn signed_in(headers: &HeaderMap) -> bool {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains(COOKIE))
}

async fn serve(router: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    addr
}

/// Starts both servers; returns the server's origin.
async fn world(signed: (u16, &'static str), returns: bool) -> (String, World) {
    let w = World {
        seen: Arc::default(),
        provider: Arc::default(),
        signed,
        returns,
    };
    let server = Router::new()
        .route(
            "/welcome",
            get(|| async {
                // Goes on only once the server was asked: how soon a browser
                // looks at its first page differs a lot per machine.
                Html(
                    "<p>welcome</p><script>const t=setInterval(async()=>{\
                     if(await (await fetch('/asked')).text()==='1'){\
                     clearInterval(t);location='/sso-login'}},200)</script>",
                )
            }),
        )
        .route(
            "/asked",
            get(|State(w): State<World>| async move {
                if w.seen.lock().unwrap().exchange.is_empty() {
                    "0"
                } else {
                    "1"
                }
            }),
        )
        .route(
            "/sso-login",
            get(|State(w): State<World>| async move {
                let to = format!("{}/authorize", w.provider.lock().unwrap());
                Redirect::to(&to)
            }),
        )
        .route(
            "/redirect_uri",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [
                        (header::SET_COOKIE, format!("{COOKIE}; Path=/; HttpOnly")),
                        (header::LOCATION, "/".to_owned()),
                    ],
                )
            }),
        )
        .route("/", get(|| async { Html("<p>signed in</p>") }))
        .route(
            "/api/auth/sso",
            post(|State(w): State<World>, headers: HeaderMap| async move {
                let (status, body) = if signed_in(&headers) {
                    w.signed
                } else {
                    (401, r#"{"detail":"No sign-in identity received."}"#)
                };
                let mut seen = w.seen.lock().unwrap();
                seen.exchange.push(status);
                seen.fetch_site.push(
                    headers
                        .get("sec-fetch-site")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned(),
                );
                (StatusCode::from_u16(status).unwrap(), body).into_response()
            }),
        )
        .with_state(w.clone());
    let origin = format!("http://{}", serve(server).await);

    let back = format!("{origin}/redirect_uri?code=1");
    let w2 = w.clone();
    let provider = Router::new().fallback(move |req: axum::extract::Request| {
        let w = w2.clone();
        let back = back.clone();
        async move {
            w.seen
                .lock()
                .unwrap()
                .provider
                .push(format!("{} {}", req.method(), req.uri().path()));
            if w.returns {
                Html(format!(
                    "<p>provider</p><script>setTimeout(()=>location={back:?},1200)</script>"
                ))
            } else {
                Html("<p>provider, waiting for the user</p>".to_owned())
            }
        }
    });
    *w.provider.lock().unwrap() = format!("http://{}", serve(provider).await);
    (origin, w)
}

fn launch(family: Family, profile: &std::path::Path) -> Launch {
    let mut launch = match family {
        Family::Chromium => {
            let browser = find_browser()
                .filter(|p| Family::of(p) != Some(Family::Firefox))
                .or_else(|| installed(Family::Chromium))
                .expect(
                    "no Chromium-family browser found: install one or name its program in \
                     BMCVIEW_BROWSER",
                );
            let mut launch = Launch::new(browser, profile.to_owned());
            launch.family = Family::Chromium;
            launch.extra = vec![
                "--headless=new".into(),
                "--no-sandbox".into(),
                "--disable-gpu".into(),
            ];
            launch
        }
        Family::Firefox => {
            let browser = std::env::var_os("BMCVIEW_FIREFOX")
                .map(std::path::PathBuf::from)
                .or_else(|| installed(Family::Firefox))
                .expect("no Firefox found: install it or name its program in BMCVIEW_FIREFOX");
            let mut launch = Launch::new(browser, profile.to_owned());
            launch.family = Family::Firefox;
            launch.extra = vec!["--headless".into()];
            launch
        }
    };
    launch.limit = Duration::from_secs(90);
    launch
}

fn page(origin: &str) -> Page {
    Page {
        start: format!("{origin}/welcome"),
        origin: origin.to_owned(),
        exchange: "/api/auth/sso".into(),
        waiting: 401,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_comes_once_the_window_is_back_at_the_server() {
    the_answer_comes_once_the_window_is_back_at_the_server_in(Family::Chromium).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_comes_once_the_window_is_back_at_the_server_in_firefox() {
    the_answer_comes_once_the_window_is_back_at_the_server_in(Family::Firefox).await;
}

async fn the_answer_comes_once_the_window_is_back_at_the_server_in(family: Family) {
    let (origin, w) = world((200, r#"{"access_token":"t0k3n"}"#), true).await;
    let dir = tempfile::tempdir().unwrap();
    let answer = sign_in(launch(family, dir.path()), page(&origin))
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, r#"{"access_token":"t0k3n"}"#);

    let seen = w.seen.lock().unwrap();
    // Asked while nobody was signed in, then once more: the answer.
    assert!(seen.exchange.len() >= 2, "{:?}", seen.exchange);
    assert_eq!(seen.exchange.last(), Some(&200));
    assert!(
        seen.exchange[..seen.exchange.len() - 1]
            .iter()
            .all(|s| *s == 401),
        "{:?}",
        seen.exchange
    );
    // Every one of them from a page of the server itself.
    assert!(
        seen.fetch_site.iter().all(|s| s == "same-origin"),
        "{:?}",
        seen.fetch_site
    );
    // The identity provider got its own page asked and nothing else.
    assert!(!seen.provider.is_empty());
    assert!(
        seen.provider
            .iter()
            .all(|r| r == "GET /authorize" || r == "GET /favicon.ico"),
        "{:?}",
        seen.provider
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_an_answer_too() {
    a_refusal_is_an_answer_too_in(Family::Chromium).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_an_answer_too_in_firefox() {
    a_refusal_is_an_answer_too_in(Family::Firefox).await;
}

async fn a_refusal_is_an_answer_too_in(family: Family) {
    let (origin, w) = world((403, r#"{"detail":"This account has no access."}"#), true).await;
    let dir = tempfile::tempdir().unwrap();
    let answer = sign_in(launch(family, dir.path()), page(&origin))
        .await
        .unwrap();
    assert_eq!(answer.status, 403);
    assert!(answer.body.contains("no access"));
    // Asked once after the refusal: not again.
    let seen = w.seen.lock().unwrap();
    assert_eq!(seen.exchange.iter().filter(|s| **s == 403).count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_nobody_completes_ends_at_the_limit() {
    a_sign_in_nobody_completes_ends_at_the_limit_in(Family::Chromium).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_nobody_completes_ends_at_the_limit_in_firefox() {
    a_sign_in_nobody_completes_ends_at_the_limit_in(Family::Firefox).await;
}

async fn a_sign_in_nobody_completes_ends_at_the_limit_in(family: Family) {
    let (origin, w) = world((200, "{}"), false).await;
    let dir = tempfile::tempdir().unwrap();
    let mut launch = launch(family, dir.path());
    // Long enough for a slow machine to start the browser and load the
    // page: six seconds were not, on a macOS runner.
    launch.limit = Duration::from_secs(40);
    let started = std::time::Instant::now();
    let error = sign_in(launch, page(&origin)).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Timeout, "{error}");
    assert!(started.elapsed() < Duration::from_secs(120));
    let seen = w.seen.lock().unwrap();
    // The window reached the identity provider and was left alone there.
    assert_eq!(
        seen.provider
            .iter()
            .filter(|r| *r != "GET /favicon.ico")
            .count(),
        1,
        "{:?}",
        seen.provider
    );
    assert!(seen.exchange.iter().all(|s| *s == 401));
}

/// A browser that goes away is a window that was closed.
#[cfg(unix)]
#[test]
fn a_browser_that_leaves_is_a_closed_window() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("browser");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let launch = Launch::new(fake, dir.path().join("profile"));
    let error = sign_in_blocking(&launch, &page("http://127.0.0.1:9")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::Disconnected, "{error}");
}

#[test]
fn a_browser_that_is_not_there_is_a_local_error() {
    let dir = tempfile::tempdir().unwrap();
    let launch = Launch::new(dir.path().join("nothing-here"), dir.path().join("profile"));
    let error = sign_in_blocking(&launch, &page("http://127.0.0.1:9")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::Local, "{error}");
}

/// One request over a control channel, the answer as JSON.
fn bidi(
    ws: &mut tungstenite::WebSocket<std::net::TcpStream>,
    id: u64,
    method: &str,
) -> serde_json::Value {
    let params = if method == "session.new" {
        serde_json::json!({"capabilities": {}})
    } else {
        serde_json::json!({})
    };
    let ask = serde_json::json!({"id": id, "method": method, "params": params});
    ws.send(tungstenite::Message::text(ask.to_string()))
        .unwrap();
    loop {
        let tungstenite::Message::Text(text) = ws.read().unwrap() else {
            continue;
        };
        let answer: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
        if answer["id"] == id {
            return answer;
        }
    }
}

/// Firefox's control channel is a port on the loopback address. While a
/// sign-in runs, somebody else who connects to it gets no session and,
/// without one, nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_connection_to_firefox_gets_nothing() {
    let (origin, _w) = world((200, "{}"), false).await;
    let dir = tempfile::tempdir().unwrap();
    let mut launch = launch(Family::Firefox, dir.path());
    launch.limit = Duration::from_secs(40);
    let port_file = dir.path().join("firefox").join("WebDriverBiDiServer.json");
    let running = tokio::spawn(sign_in(launch, page(&origin)));

    let intruder = tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let port = loop {
            let port = std::fs::read_to_string(&port_file)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v["ws_port"].as_u64());
            if let Some(port) = port {
                break u16::try_from(port).unwrap();
            }
            assert!(started.elapsed() < Duration::from_secs(60), "no port file");
            std::thread::sleep(Duration::from_millis(100));
        };
        // Give the application the time to take the session, as it does
        // right after the port appears.
        std::thread::sleep(Duration::from_secs(2));
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let (mut ws, _) =
            tungstenite::client(format!("ws://127.0.0.1:{port}/session"), stream).unwrap();
        let new = bidi(&mut ws, 1, "session.new");
        let tree = bidi(&mut ws, 2, "browsingContext.getTree");
        // A made-up session id is not a way in either.
        let guess = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let joined = tungstenite::client(
            format!("ws://127.0.0.1:{port}/session/00000000-0000-4000-8000-000000000000"),
            guess,
        )
        .is_ok();
        (new, tree, joined)
    });
    let (new, tree, joined) = intruder.await.unwrap();
    assert_eq!(new["type"], "error", "{new}");
    assert_eq!(new["error"], "session not created", "{new}");
    assert_eq!(tree["type"], "error", "{tree}");
    assert_eq!(tree["error"], "invalid session id", "{tree}");
    assert!(!joined);

    // The sign-in itself was not disturbed: it runs to its limit.
    let error = running.await.unwrap().unwrap_err();
    assert_eq!(error.kind, ErrorKind::Timeout, "{error}");
}

/// A browser whose one control session is already somebody else's is not
/// a window to sign in in: it is stopped and the sign-in fails.
#[cfg(unix)]
#[test]
fn a_firefox_somebody_else_drives_is_stopped() {
    use std::os::unix::fs::PermissionsExt;

    // A control channel that answers as Firefox does when its session is
    // taken.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        while let Ok(message) = ws.read() {
            let tungstenite::Message::Text(text) = message else {
                continue;
            };
            let ask: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
            let answer = serde_json::json!({
                "type": "error",
                "id": ask["id"],
                "error": "session not created",
                "message": "Maximum number of active sessions",
            });
            if ws
                .send(tungstenite::Message::text(answer.to_string()))
                .is_err()
            {
                break;
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("firefox");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\n\
             while [ $# -gt 0 ]; do [ \"$1\" = --profile ] && p=\"$2\"; shift; done\n\
             echo $$ > \"$p/pid\"\n\
             echo '{{\"ws_host\":\"127.0.0.1\",\"ws_port\":{port}}}' > \"$p/WebDriverBiDiServer.json\"\n\
             exec sleep 120\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profile = dir.path().join("profile");
    let launch = Launch::new(fake, profile.clone());
    assert_eq!(launch.family, Family::Firefox);

    let started = std::time::Instant::now();
    let error = sign_in_blocking(&launch, &page("http://127.0.0.1:9")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::Protocol, "{error}");
    assert!(error.to_string().contains("another program"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(20));

    // The browser is gone.
    let pid = std::fs::read_to_string(profile.join("firefox").join("pid")).unwrap();
    let alive = std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(!alive, "the browser still runs");
}
