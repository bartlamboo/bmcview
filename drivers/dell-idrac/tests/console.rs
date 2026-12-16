//! The console against a fake BMC over real TLS and a real websocket. Every
//! assertion is on what the fake **received**, in order — not on what the
//! driver reports about itself.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_api::{
    Access, Console, Credentials, Driver, EndReason, ErrorKind, Event, Input, Phase, ShareAnswer,
    buttons,
};
use bmcview_driver_dell_idrac::Plugin;
use bmcview_kit::keys::usage;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use serde_json::json;

const USER: &str = "operator";
const PASS: &str = "correct horse";
/// base64("operator:correct horse")
const BASIC: &str = "Basic b3BlcmF0b3I6Y29ycmVjdCBob3JzZQ==";
const TOKEN: &str = "tok-123";
/// What a BMC before the tenth generation is sent instead: both quoted.
const HEADERS: &str = "user=\"operator\" password=\"correct horse\"";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Nobody else on the console.
    Free,
    /// Somebody holds it and answers the sharing request with this byte.
    Held(u8),
    /// Somebody holds it and never answers.
    HeldSilent,
    /// The BMC ends the console with this reason before any picture.
    Kill(u8),
    /// A second user asks to share once the picture is up.
    Asked,
    /// The login is refused.
    Refuse,
    /// The first connection breaks after two pictures, having given a
    /// fresh second key. This many connections after it get no answer;
    /// the ones after those are the same console again, for that key only.
    Drops(usize),
    /// The first connection breaks likewise; the BMC then knows the
    /// console no more.
    Forgets,
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Login(String),
    Keys(String),
    Logout(String),
    WsOpen(String),
    /// A picture went out.
    Frame,
    /// Everything the client sent except picture requests.
    Got(Vec<u8>),
    Request(Vec<u8>),
    WsClosed,
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    log: Arc<Mutex<Vec<Ev>>>,
    /// Websockets opened so far.
    opens: Arc<AtomicUsize>,
    /// The server generation the info document names.
    generation: u32,
}

impl Fake {
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
    fn events(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    /// Everything the client sent over the websocket, bar picture requests.
    fn got(&self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Got(b) => Some(b),
                _ => None,
            })
            .collect()
    }
    fn count(&self, f: impl Fn(&Ev) -> bool) -> usize {
        self.events().iter().filter(|e| f(e)).count()
    }
    fn position(&self, f: impl Fn(&Ev) -> bool) -> Option<usize> {
        self.events().iter().position(f)
    }
}

fn header(h: &HeaderMap, name: &str) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Like the real ones: the tenth generation takes Basic, the ones before
/// it take the two headers and answer Basic with 401.
async fn login(State(f): State<Fake>, h: HeaderMap) -> Response {
    let sent = if h.contains_key("authorization") {
        header(&h, "authorization")
    } else {
        format!(
            "user={} password={}",
            header(&h, "user"),
            header(&h, "password")
        )
    };
    f.push(Ev::Login(sent.clone()));
    let want = if f.generation >= 17 { BASIC } else { HEADERS };
    if f.mode == Mode::Refuse || sent != want {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if f.generation >= 17 && header(&h, "x-oauth-flow") != "0" {
        return StatusCode::BAD_REQUEST.into_response();
    }
    (StatusCode::CREATED, [("XSRF-TOKEN", TOKEN)], "{}").into_response()
}

async fn logout(State(f): State<Fake>, h: HeaderMap) -> StatusCode {
    f.push(Ev::Logout(header(&h, "xsrf-token")));
    StatusCode::OK
}

async fn vconsole(State(f): State<Fake>, h: HeaderMap) -> Response {
    f.push(Ev::Keys(header(&h, "xsrf-token")));
    if header(&h, "xsrf-token") != TOKEN {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let host = header(&h, "host");
    let port = host.rsplit(':').next().unwrap_or("443").to_owned();
    axum::Json(json!({
        "Location": format!(
            "https://{host}/restgui/vconsole/index.html?ip=localhost&kvmport={port}&VCSID=KEYONE&VCSID2=KEYTWO"
        )
    }))
    .into_response()
}

#[derive(serde::Deserialize)]
struct Vck {
    vck: Option<String>,
}

async fn socket(State(f): State<Fake>, Query(q): Query<Vck>, up: WebSocketUpgrade) -> Response {
    f.push(Ev::WsOpen(q.vck.unwrap_or_default()));
    let index = f.opens.fetch_add(1, Ordering::SeqCst);
    up.on_upgrade(move |ws| async move {
        serve(&f, ws, index).await;
        f.push(Ev::WsClosed);
    })
}

async fn say(ws: &mut WebSocket, bytes: &[u8]) -> bool {
    ws.send(Message::Binary(bytes.to_vec().into()))
        .await
        .is_ok()
}

/// The next data message; `None` when the client is gone.
async fn hear(f: &Fake, ws: &mut WebSocket) -> Option<Vec<u8>> {
    loop {
        match ws.recv().await? {
            Ok(Message::Binary(b)) => {
                let b = b.to_vec();
                if b.first() == Some(&3) {
                    f.push(Ev::Request(b.clone()));
                } else {
                    f.push(Ev::Got(b.clone()));
                }
                return Some(b);
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// A 4x2 picture, every pixel B=1 G=2 R=3.
fn picture() -> Vec<u8> {
    picture_of([1, 2, 3])
}

fn picture_of(bgr: [u8; 3]) -> Vec<u8> {
    let mut m = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0];
    for _ in 0..8 {
        m.extend_from_slice(&bgr);
        m.push(0);
    }
    m
}

/// The client list as a real BMC sends it (one byte short of its layout),
/// with nobody else on the console and a fresh second key.
fn client_list(key: &str) -> Vec<u8> {
    let mut m = vec![0u8; 433];
    m[0] = 0xF7;
    m[1] = 0xAC;
    m[6..6 + key.len()].copy_from_slice(key.as_bytes());
    m
}

fn share_request(user: &str, id: u8) -> Vec<u8> {
    let mut m = vec![0xF7, 0xA5];
    let mut name = [0u8; 256];
    name[..user.len()].copy_from_slice(user.as_bytes());
    m.extend_from_slice(&name);
    m.extend_from_slice(&[id; 64]);
    m
}

async fn serve(f: &Fake, mut ws: WebSocket, index: usize) {
    let breaks = matches!(f.mode, Mode::Drops(_) | Mode::Forgets);
    if let Mode::Drops(silent) = f.mode
        && (1..=silent).contains(&index)
    {
        while hear(f, &mut ws).await.is_some() {}
        return;
    }
    // The BMC speaks first and wants the second key before anything else.
    say(&mut ws, &[0xF7, 0xB3]).await;
    let Some(key) = hear(f, &mut ws).await else {
        return;
    };
    let mut want = vec![0xF7, 0xB3];
    // A console taken up again answers with the key given last.
    want.extend_from_slice(if breaks && index > 0 {
        b"KEYNEW"
    } else {
        b"KEYTWO"
    });
    want.extend_from_slice(&[0; 8]);
    if key != want || (f.mode == Mode::Forgets && index > 0) {
        say(&mut ws, &[0xF7, 0xA9, 2]).await;
        return;
    }
    say(&mut ws, b"RFB 003.008\n").await;
    hear(f, &mut ws).await;
    say(&mut ws, &[1, 1]).await;
    hear(f, &mut ws).await;
    say(&mut ws, &[0, 0, 0, 0]).await;
    hear(f, &mut ws).await;
    let mut init = vec![0, 4, 0, 2];
    init.extend_from_slice(&[0; 16]);
    init.extend_from_slice(&[0, 0, 0, 1, b'x']);
    say(&mut ws, &init).await;
    if breaks {
        say(&mut ws, &client_list("KEYNEW")).await;
    }

    let mut granted = true;
    match f.mode {
        Mode::Kill(reason) => {
            say(&mut ws, &[0xF7, 0xA9, reason]).await;
        }
        Mode::Held(_) | Mode::HeldSilent => {
            granted = false;
            say(&mut ws, &[0xF7, 0xA4]).await;
        }
        _ => {}
    }
    let mut frames = 0u32;
    while let Some(m) = hear(f, &mut ws).await {
        if m == [0xF7, 0x00, 0xF4] {
            if let Mode::Held(answer) = f.mode {
                say(&mut ws, &[0xF7, 0xA6, answer]).await;
                granted = answer < 2;
            }
            continue;
        }
        if m.first() == Some(&3) && granted && !matches!(f.mode, Mode::Kill(_)) {
            // Slow enough that a test's log stays readable.
            tokio::time::sleep(Duration::from_millis(40)).await;
            if breaks && index > 0 {
                say(&mut ws, &picture_of([7, 8, 9])).await;
            } else {
                say(&mut ws, &picture()).await;
            }
            f.push(Ev::Frame);
            frames += 1;
            if breaks && index == 0 && frames == 2 {
                // Gone without a word.
                return;
            }
            if frames == 1 && f.mode == Mode::Asked {
                say(&mut ws, &share_request("bob", 7)).await;
            }
        }
    }
}

async fn fake(mode: Mode) -> (FakeBmc, Fake) {
    fake_of(mode, 17).await
}

async fn fake_of(mode: Mode, generation: u32) -> (FakeBmc, Fake) {
    let state = Fake {
        mode,
        log: Arc::default(),
        opens: Arc::default(),
        generation,
    };
    let info =
        json!({"Attributes": {"iDRACName": "idrac-1", "ServerGen": format!("{generation}G")}});
    let router = Router::new()
        .route(
            "/sysmgmt/2015/bmc/info",
            get(move || async move { axum::Json(info) }),
        )
        .route("/sysmgmt/2015/bmc/session", post(login).delete(logout))
        .route("/sysmgmt/2015/server/vconsole", get(vconsole))
        .route("/vnc/vconsole", get(socket))
        .with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

fn creds() -> Credentials {
    Credentials::new(USER, PASS)
}

async fn next(console: &mut Console) -> Event {
    tokio::time::timeout(Duration::from_secs(10), console.events.recv())
        .await
        .expect("an event within 10 s")
        .expect("the session is still there")
}

/// The key presses the driver said it wrote, of the events waiting now.
fn keys_sent(console: &mut Console) -> Vec<u8> {
    let mut sent = Vec::new();
    while let Ok(e) = console.events.try_recv() {
        if let Event::KeySent { usage } = e {
            sent.push(usage);
        }
    }
    sent
}

/// Events up to and including the one `stop` accepts.
async fn until(console: &mut Console, stop: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut seen = Vec::new();
    loop {
        let e = next(console).await;
        let done = stop(&e);
        seen.push(e);
        if done {
            return seen;
        }
    }
}

fn is_live(e: &Event) -> bool {
    matches!(e, Event::Phase(Phase::Live))
}

/// The fake handles messages one by one; give it time to record the last.
/// Waits until `done` holds: for what must happen, on a slow machine too.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(250)).await;
}

#[tokio::test]
async fn free_console_goes_live_with_the_documented_requests() {
    let (bmc, fake) = fake(Mode::Free).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, is_live).await;
    assert!(seen.contains(&Event::Access(Access::Full)), "{seen:?}");

    // The picture really is the one the fake sent, converted to RGBA.
    let (w, h, px) = console.framebuffer.snapshot();
    assert_eq!((w, h), (4, 2));
    assert_eq!(px, [3u8, 2, 1, 255].repeat(8));

    settle().await;
    let log = fake.events();
    assert_eq!(log[0], Ev::Login(BASIC.into()));
    assert_eq!(log[1], Ev::Keys(TOKEN.into()));
    assert_eq!(log[2], Ev::WsOpen("KEYONE".into()));
    // First request is for the whole picture, not incremental.
    let first = log.iter().find_map(|e| match e {
        Ev::Request(r) => Some(r.clone()),
        _ => None,
    });
    assert_eq!(first, Some(vec![3, 0, 0, 0, 0, 0, 0, 4, 0, 2]));
    // The web session is logged out, with its token, and only after a picture.
    let frame = fake.position(|e| *e == Ev::Frame).unwrap();
    let out = fake
        .position(|e| *e == Ev::Logout(TOKEN.into()))
        .expect("logged out");
    assert!(out > frame, "logout at {out}, first picture at {frame}");

    assert!(console.leave().await);
    settle().await;
    assert_eq!(
        fake.got().last().unwrap(),
        &vec![0xF7, 0x00, 0xF9],
        "goodbye is the last word"
    );
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
    assert_eq!(fake.events().last(), Some(&Ev::WsClosed));
}

#[tokio::test]
async fn keys_and_pointer_arrive_as_the_documented_bytes() {
    let (bmc, fake) = fake(Mode::Free).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    settle().await;
    let before = fake.got().len();

    let send = |i: Input| console.input.send(i);
    send(Input::Key {
        usage: usage::A,
        down: true,
    })
    .await
    .unwrap();
    send(Input::Key {
        usage: usage::A,
        down: false,
    })
    .await
    .unwrap();
    // Right button far outside the 4x2 picture: clamped, and right is 4 on the wire.
    send(Input::Pointer {
        x: 900,
        y: 900,
        buttons: buttons::RIGHT,
        wheel: 0,
    })
    .await
    .unwrap();
    send(Input::Pointer {
        x: 1,
        y: 1,
        buttons: 0,
        wheel: -1,
    })
    .await
    .unwrap();
    // Held key and button are let go on leave.
    send(Input::Key {
        usage: usage::ENTER,
        down: true,
    })
    .await
    .unwrap();
    send(Input::Pointer {
        x: 2,
        y: 0,
        buttons: buttons::LEFT | buttons::MIDDLE,
        wheel: 0,
    })
    .await
    .unwrap();
    settle().await;
    // Each press that was written is reported once; a release is not.
    assert_eq!(keys_sent(&mut console), [usage::A, usage::ENTER]);
    assert!(console.leave().await);
    settle().await;

    let got = fake.got()[before..].to_vec();
    assert_eq!(
        got,
        vec![
            vec![0xF6, 1, 0, 32, 0, 0, 0, 0x61],
            vec![0xF6, 0, 0, 32, 0, 0, 0, 0x61],
            vec![5, 4, 0, 3, 0, 1],
            vec![5, 16, 0, 1, 0, 1],
            vec![5, 0, 0, 1, 0, 1],
            vec![0xF6, 1, 0, 32, 0, 0, 0xFF, 0x0D],
            vec![5, 3, 0, 2, 0, 0],
            vec![0xF6, 0, 0, 32, 0, 0, 0xFF, 0x0D],
            vec![5, 0, 0, 2, 0, 0],
            vec![0xF7, 0x00, 0xF9],
        ]
    );
}

#[tokio::test]
async fn read_only_session_sends_no_input_at_all() {
    let (bmc, fake) = fake(Mode::Held(1)).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, is_live).await;
    assert!(
        seen.contains(&Event::Phase(Phase::WaitingForApproval)),
        "{seen:?}"
    );
    assert!(seen.contains(&Event::Access(Access::ReadOnly)), "{seen:?}");
    assert!(!seen.contains(&Event::Access(Access::Full)), "{seen:?}");

    for input in [
        Input::Key {
            usage: usage::A,
            down: true,
        },
        Input::Key {
            usage: usage::A,
            down: false,
        },
        Input::Pointer {
            x: 1,
            y: 1,
            buttons: buttons::LEFT,
            wheel: 0,
        },
        Input::Pointer {
            x: 1,
            y: 1,
            buttons: 0,
            wheel: 3,
        },
        Input::RequestFullAccess,
        Input::ReleaseAll,
    ] {
        console.input.send(input).await.unwrap();
    }
    settle().await;
    // Nothing was written, so nothing is reported as sent.
    assert_eq!(keys_sent(&mut console), [0u8; 0]);
    assert!(console.leave().await);
    settle().await;
    let input = fake.count(|e| matches!(e, Ev::Got(b) if matches!(b.first(), Some(0xF6 | 5 | 4))));
    assert_eq!(input, 0, "{:?}", fake.got());
    // The sharing request went out once; the goodbye still does.
    assert_eq!(fake.count(|e| *e == Ev::Got(vec![0xF7, 0x00, 0xF4])), 1);
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
}

#[tokio::test]
async fn refused_sharing_ends_as_denied_and_cleans_up() {
    let (bmc, fake) = fake(Mode::Held(2)).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    assert_eq!(seen.last(), Some(&Event::Ended(EndReason::Denied)));
    assert!(!seen.iter().any(is_live));
    settle().await;
    assert_eq!(fake.count(|e| *e == Ev::Frame), 0);
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
    assert_eq!(fake.count(|e| *e == Ev::Logout(TOKEN.into())), 1);
}

/// The driver waits 40 s for a picture: nobody answers the sharing question,
/// so the console must end as busy, not hang or go live.
#[tokio::test]
async fn holder_that_never_answers_ends_as_busy_and_cleans_up() {
    let (bmc, fake) = fake(Mode::HeldSilent).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let clock = fast_clock(FAST);
    let started = tokio::time::Instant::now();
    let mut seen = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(55), async {
        loop {
            let e = console.events.recv().await.expect("Ended comes first");
            let done = matches!(e, Event::Ended(_));
            seen.push(e);
            if done {
                break;
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "still waiting after 55 s: {seen:?}");
    // Not given up early either: the holder had the time to answer.
    assert!(
        started.elapsed() >= Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    drop(clock);
    match seen.last() {
        Some(Event::Ended(EndReason::Failed(e))) => assert_eq!(e.kind, ErrorKind::Busy),
        other => panic!("{other:?}"),
    }
    assert!(!seen.iter().any(is_live));
    settle().await;
    assert_eq!(fake.count(|e| *e == Ev::Frame), 0);
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
    assert_eq!(fake.count(|e| *e == Ev::Logout(TOKEN.into())), 1);
}

#[tokio::test]
async fn session_limit_is_reported_as_such_and_cleans_up() {
    let (bmc, fake) = fake(Mode::Kill(9)).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    match seen.last() {
        Some(Event::Ended(EndReason::Failed(e))) => assert_eq!(e.kind, ErrorKind::SessionLimit),
        other => panic!("{other:?}"),
    }
    assert!(!seen.iter().any(is_live), "no picture, so never live");
    settle().await;
    assert_eq!(fake.count(|e| *e == Ev::Logout(TOKEN.into())), 1);
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
}

#[tokio::test]
async fn sharing_request_is_answered_with_the_requesters_id() {
    let (bmc, fake) = fake(Mode::Asked).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, |e| matches!(e, Event::ShareRequest { .. })).await;
    let Some(Event::ShareRequest { request, user, .. }) = seen.last().cloned() else {
        unreachable!()
    };
    assert_eq!(user, "bob");
    let answer = |request| Input::AnswerShare {
        request,
        answer: ShareAnswer::ReadOnly,
    };
    // An answer to a request that does not exist sends nothing.
    console.input.send(answer(request + 1000)).await.unwrap();
    console.input.send(answer(request)).await.unwrap();
    // A second answer to the same request sends nothing either.
    console.input.send(answer(request)).await.unwrap();
    settle().await;
    let mut want = vec![0xF7, 0x00, 0xF5, 1];
    want.extend_from_slice(&[7; 64]);
    let answers: Vec<_> = fake
        .got()
        .into_iter()
        .filter(|m| m.get(2) == Some(&0xF5))
        .collect();
    assert_eq!(answers, vec![want]);
    assert!(console.leave().await);
}

#[tokio::test]
async fn refused_login_is_tried_exactly_once() {
    let (bmc, fake) = fake(Mode::Refuse).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    assert!(!format!("{err:?} {err}").contains(PASS));
    settle().await;
    assert_eq!(fake.events(), vec![Ev::Login(BASIC.into())]);
}

/// A BMC before the tenth generation refuses Basic whatever the password
/// (seen live: 401). It is logged in to the way its own web interface
/// does, and the console then works the same.
#[tokio::test]
async fn an_older_generation_is_logged_in_to_with_the_two_headers() {
    for variant in [Some("idrac9"), None] {
        let (bmc, fake) = fake_of(Mode::Free, 14).await;
        let mut console = Plugin
            .open_console(&bmc.target(), &creds(), variant)
            .await
            .unwrap_or_else(|e| panic!("{variant:?}: {e}"));
        until(&mut console, is_live).await;
        let log = fake.events();
        assert_eq!(log[0], Ev::Login(HEADERS.into()), "{variant:?}");
        assert_eq!(log[1], Ev::Keys(TOKEN.into()));
        assert!(console.leave().await);
        settle().await;
        assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
        assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    }
}

/// The variant the probe stored decides, without asking again; unknown,
/// the info document does. A tenth generation keeps Basic either way.
#[tokio::test]
async fn the_tenth_generation_keeps_basic_whether_probed_before_or_not() {
    for variant in [Some("idrac10"), None] {
        let (bmc, fake) = fake_of(Mode::Free, 17).await;
        let mut console = Plugin
            .open_console(&bmc.target(), &creds(), variant)
            .await
            .unwrap_or_else(|e| panic!("{variant:?}: {e}"));
        until(&mut console, is_live).await;
        assert_eq!(fake.events()[0], Ev::Login(BASIC.into()), "{variant:?}");
        assert!(console.leave().await);
    }
}

/// A refusal on an older generation is one request too, and the password
/// is in no message.
#[tokio::test]
async fn refused_login_on_an_older_generation_is_tried_exactly_once() {
    let (bmc, fake) = fake_of(Mode::Refuse, 14).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), Some("idrac9"))
        .await
        .err()
        .expect("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    assert!(!format!("{err:?} {err}").contains(PASS));
    settle().await;
    assert_eq!(fake.events(), vec![Ev::Login(HEADERS.into())]);
}

/// A password a header cannot carry is refused before anything is sent.
#[tokio::test]
async fn a_password_with_a_line_break_sends_nothing_to_an_older_generation() {
    let (bmc, fake) = fake_of(Mode::Free, 14).await;
    let err = Plugin
        .open_console(
            &bmc.target(),
            &Credentials::new(USER, "two\nlines"),
            Some("idrac9"),
        )
        .await
        .err()
        .expect("refused locally");
    assert_eq!(err.kind, ErrorKind::Local);
    assert!(!format!("{err:?} {err}").contains("lines"));
    settle().await;
    assert_eq!(fake.events(), vec![]);
}

#[tokio::test]
async fn dropping_the_handle_still_says_goodbye() {
    let (bmc, fake) = fake(Mode::Free).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    drop(console);
    eventually("the connection closes", || {
        fake.events().last() == Some(&Ev::WsClosed)
    })
    .await;
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
    assert_eq!(fake.events().last(), Some(&Ev::WsClosed));
}

#[tokio::test]
async fn probe_recognises_only_this_family() {
    let info = |body: serde_json::Value| {
        Router::new().route(
            "/sysmgmt/2015/bmc/info",
            get(move || async move { axum::Json(body) }),
        )
    };
    let bmc = FakeBmc::start(info(
        json!({"Attributes": {"iDRACName": "idrac-1", "ServerGen": "17G", "FwVer": "1.30.30.54"}}),
    ))
    .await;
    let p = Plugin.probe(&bmc.target()).await.unwrap().unwrap();
    assert_eq!(
        (p.variant.as_str(), p.firmware.as_deref()),
        ("idrac10", Some("1.30.30.54"))
    );

    let other = FakeBmc::start(info(json!({"Attributes": {"Something": 1}}))).await;
    assert_eq!(Plugin.probe(&other.target()).await.unwrap(), None);
    // A BMC that answers every unknown path with a login page or a redirect.
    let page = FakeBmc::start(
        Router::new().fallback(|| async { (StatusCode::FOUND, [("location", "/start.html")], "") }),
    )
    .await;
    assert_eq!(Plugin.probe(&page.target()).await.unwrap(), None);
    let denied =
        FakeBmc::start(Router::new().fallback(|| async { StatusCode::UNAUTHORIZED })).await;
    assert_eq!(Plugin.probe(&denied.target()).await.unwrap(), None);
}

fn opened(fake: &Fake) -> Vec<Ev> {
    fake.events()
        .into_iter()
        .filter(|e| matches!(e, Ev::WsOpen(_)))
        .collect()
}

#[tokio::test]
async fn a_broken_connection_takes_the_same_console_up_again() {
    let (bmc, fake) = fake(Mode::Drops(0)).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    let seen = until(&mut console, is_live).await;
    assert_eq!(
        seen,
        vec![Event::Phase(Phase::Reconnecting), Event::Phase(Phase::Live)],
        "no end, and access unchanged"
    );
    // The picture is the one the new connection brought.
    settle().await;
    let (w, h, px) = console.framebuffer.snapshot();
    assert_eq!((w, h), (4, 2));
    assert_eq!(px, [9u8, 8, 7, 255].repeat(8));

    // The same console: its first key again, no new login, no new keys.
    assert_eq!(
        opened(&fake),
        vec![Ev::WsOpen("KEYONE".into()), Ev::WsOpen("KEYONE".into())]
    );
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Keys(_))), 1);
    // And the whole picture was asked for on the new connection.
    let reopened = fake.position(|e| *e == Ev::WsClosed).unwrap();
    let first = fake.events()[reopened..].iter().find_map(|e| match e {
        Ev::Request(r) => Some(r.clone()),
        _ => None,
    });
    assert_eq!(first, Some(vec![3, 0, 0, 0, 0, 0, 0, 4, 0, 2]));

    // Typing works on it.
    console
        .input
        .send(Input::Key {
            usage: usage::A,
            down: true,
        })
        .await
        .unwrap();
    settle().await;
    assert_eq!(keys_sent(&mut console), vec![usage::A]);
    assert!(fake.got().contains(&vec![0xF6, 1, 0, 32, 0, 0, 0, 0x61]));

    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
}

#[tokio::test]
async fn leaving_while_the_connection_is_gone_still_says_goodbye() {
    let (bmc, fake) = fake(Mode::Drops(1)).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, |e| *e == Event::Phase(Phase::Reconnecting)).await;
    // The try under way gets no answer.
    eventually("a second connection", || opened(&fake).len() == 2).await;
    settle().await;
    assert_eq!(opened(&fake).len(), 2);
    assert!(console.leave().await);
    // One more connection, for the goodbye alone.
    eventually("the goodbye", || {
        opened(&fake).len() == 3 && fake.got().last() == Some(&vec![0xF7, 0x00, 0xF9])
    })
    .await;
    settle().await;
    assert_eq!(opened(&fake).len(), 3);
    assert_eq!(fake.got().last().unwrap(), &vec![0xF7, 0x00, 0xF9]);
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
}

#[tokio::test]
async fn a_console_the_bmc_no_longer_knows_ends_without_more_tries() {
    let (bmc, fake) = fake(Mode::Forgets).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    assert_eq!(
        seen,
        vec![
            Event::Phase(Phase::Reconnecting),
            Event::Ended(EndReason::ClosedByBmc)
        ]
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(opened(&fake).len(), 2, "one try, and its answer was final");
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
}
