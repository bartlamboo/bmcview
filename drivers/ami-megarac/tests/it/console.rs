//! Probe, login and the console against a fake BMC over real TLS and a real
//! websocket. Every assertion is on what the fake **received**, in order —
//! not on what the driver reports about itself. The pictures the fake sends
//! are recordings from a real BMC, so the picture is checked end to end.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_ami_megarac::Plugin;
use bmcview_driver_api::{
    Access, Console, Credentials, Driver, EndReason, ErrorKind, Event, Input, Phase, ShareAnswer,
    buttons,
};
use bmcview_kit::keys::usage;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use serde_json::json;
use sha2::{Digest, Sha256};

const USER: &str = "operator";
const PASS: &str = "correct horse";
const FORM: &str = "username=operator&password=correct+horse";
const CSRF: &str = "csrf-1";
const COOKIE: &str = "QSESSIONID=sess-1";
const TOKEN: &str = "tok-abc";
const CLIENT_IP: &str = "192.0.2.7";
const SERVER_IP: &str = "192.0.2.1";
const WEB_SESSION: &str = "websession-0123456789";

const STOP: u16 = 0x08;
const FULL_SCREEN: u16 = 0x0B;
const HID: u16 = 0x01;
const SHARING: u16 = 0x20;
const NEXT_MASTER: u16 = 0x32;
const KEEP_ALIVE: u16 = 0x39;
const FPS_DIFF: u16 = 0x3C;
const RESUME: u16 = 0x3A;
const CLIENTS: u16 = 0x27;
/// The number the fake gives the session.
const INDEX: u8 = 7;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Nobody else on the console; sends the named recording.
    Free(&'static str),
    /// Like `Free`, then another user asks for the console.
    Asked,
    /// Somebody holds the console and answers the request with this code.
    Held(u8),
    /// The session request is answered with this status.
    Invalid(u8),
    /// The websocket opens but the BMC never greets.
    Silent,
    /// All console sessions are taken.
    Full,
    /// The session is accepted but no picture ever comes.
    NoVideo,
    /// The BMC ends the session with this reason after the pictures.
    Stops(u16),
    /// The login is refused.
    Refuse,
    /// The login answers 200 without a session.
    HollowLogin,
    /// The console is not on the web port.
    SinglePortOff,
    /// The connection breaks after the pictures. The next `silent`
    /// connections are not greeted; the one after is, and a session taken
    /// up on it is told it came back with this answer.
    Drops { answer: u8, silent: usize },
    /// Read-write is kept for a session that lost its connection; that
    /// session then goes from the list of clients.
    Reserved,
    /// After the pictures this message, and a second later the pictures
    /// again.
    Blanks(u16, u16),
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Login(String),
    Config(String),
    Settings(String),
    Logout(String, String),
    WsOpen {
        cookie: String,
        protocol: String,
    },
    /// The recording went out.
    Pictures,
    /// One websocket message from the client, as received.
    Got(Vec<u8>),
    WsClosed,
    /// A request the driver has no business making.
    Other(String, String),
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    log: Arc<Mutex<Vec<Ev>>>,
    /// When the goodbye arrived and when the websocket closed.
    times: Arc<Mutex<Vec<(&'static str, Instant)>>>,
    /// Console connections so far.
    opens: Arc<AtomicUsize>,
}

type Msg = (u16, u16, Vec<u8>);

fn parse(mut bytes: &[u8]) -> Vec<Msg> {
    let mut out = Vec::new();
    while bytes.len() >= 8 {
        let cmd = u16::from_le_bytes([bytes[0], bytes[1]]);
        let len = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
        let extra = u16::from_le_bytes([bytes[6], bytes[7]]);
        out.push((cmd, extra, bytes[8..8 + len].to_vec()));
        bytes = &bytes[8 + len..];
    }
    assert!(bytes.is_empty(), "a message cut by the websocket frame");
    out
}

fn msg(cmd: u16, extra: u16, body: &[u8]) -> Vec<u8> {
    let mut m = cmd.to_le_bytes().to_vec();
    m.extend_from_slice(&(body.len() as u32).to_le_bytes());
    m.extend_from_slice(&extra.to_le_bytes());
    m.extend_from_slice(body);
    m
}

impl Fake {
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
    fn events(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    /// The websocket messages the client sent, as received.
    fn raw(&self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Got(b) => Some(b),
                _ => None,
            })
            .collect()
    }
    /// Every protocol message the client sent, in order.
    fn msgs(&self) -> Vec<Msg> {
        self.raw().iter().flat_map(|b| parse(b)).collect()
    }
    /// The same without the half-second pacing reports.
    fn said(&self) -> Vec<Msg> {
        self.msgs()
            .into_iter()
            .filter(|m| m.0 != FPS_DIFF)
            .collect()
    }
    fn sent(&self, cmd: u16) -> usize {
        self.msgs().iter().filter(|m| m.0 == cmd).count()
    }
    fn count(&self, f: impl Fn(&Ev) -> bool) -> usize {
        self.events().iter().filter(|e| f(e)).count()
    }
    fn position(&self, f: impl Fn(&Ev) -> bool) -> Option<usize> {
        self.events().iter().position(f)
    }
    fn logouts(&self) -> usize {
        self.count(|e| *e == Ev::Logout(CSRF.into(), COOKIE.into()))
    }
    /// The driver only ever logs in, reads and logs out.
    fn assert_nothing_else_was_asked(&self) {
        assert_eq!(
            self.count(|e| matches!(e, Ev::Other(..))),
            0,
            "{:?}",
            self.events()
        );
        assert!(self.count(|e| matches!(e, Ev::Login(_))) <= 1);
    }
}

fn header(h: &HeaderMap, name: &str) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn login(State(f): State<Fake>, body: String) -> Response {
    f.push(Ev::Login(body.clone()));
    if f.mode == Mode::Refuse || body != FORM {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if f.mode == Mode::HollowLogin {
        return axum::Json(json!({"ok": 0})).into_response();
    }
    (
        [("set-cookie", format!("{COOKIE}; path=/; secure; HttpOnly"))],
        axum::Json(json!({"ok": 0, "privilege": 4, "CSRFToken": CSRF})),
    )
        .into_response()
}

async fn logout(State(f): State<Fake>, h: HeaderMap) -> StatusCode {
    f.push(Ev::Logout(header(&h, "x-csrftoken"), header(&h, "cookie")));
    StatusCode::OK
}

fn authorised(h: &HeaderMap) -> bool {
    header(h, "x-csrftoken") == CSRF && header(h, "cookie") == COOKIE
}

async fn config(State(f): State<Fake>, h: HeaderMap) -> Response {
    f.push(Ev::Config(header(&h, "x-csrftoken")));
    if !authorised(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::Json(json!({
        "token": TOKEN, "client_ip": CLIENT_IP, "server_ip": SERVER_IP, "session": WEB_SESSION,
    }))
    .into_response()
}

async fn remote_session(State(f): State<Fake>, h: HeaderMap) -> Response {
    f.push(Ev::Settings("remotesession".into()));
    if !authorised(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let single_port = i32::from(f.mode != Mode::SinglePortOff);
    axum::Json(json!({"single_port": single_port, "vmedia_attach": 0})).into_response()
}

async fn services(State(f): State<Fake>, h: HeaderMap) -> Response {
    f.push(Ev::Settings("services".into()));
    if !authorised(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::Json(json!([{"service_name": "kvm", "state": 1, "active_session": 128}])).into_response()
}

async fn other(State(f): State<Fake>, method: Method, uri: Uri) -> StatusCode {
    f.push(Ev::Other(method.to_string(), uri.path().to_owned()));
    StatusCode::NOT_FOUND
}

async fn socket(State(f): State<Fake>, h: HeaderMap, up: WebSocketUpgrade) -> Response {
    f.push(Ev::WsOpen {
        cookie: header(&h, "cookie"),
        protocol: header(&h, "sec-websocket-protocol"),
    });
    if f.mode == Mode::SinglePortOff {
        return StatusCode::NOT_FOUND.into_response();
    }
    let nth = f.opens.fetch_add(1, Ordering::SeqCst) + 1;
    up.protocols(["binary"]).on_upgrade(move |ws| async move {
        match f.mode {
            Mode::Drops { answer, silent } if nth > 1 => {
                serve_again(&f, ws, answer, nth - 2 < silent).await;
            }
            _ => serve(&f, ws).await,
        }
        f.times.lock().unwrap().push(("closed", Instant::now()));
        f.push(Ev::WsClosed);
    })
}

async fn say(ws: &mut WebSocket, bytes: &[u8]) -> bool {
    ws.send(Message::Binary(bytes.to_vec().into()))
        .await
        .is_ok()
}

/// The next websocket message; `None` when the client is gone.
async fn hear(f: &Fake, ws: &mut WebSocket) -> Option<Vec<Msg>> {
    loop {
        match ws.recv().await? {
            Ok(Message::Binary(b)) => {
                let b = b.to_vec();
                f.push(Ev::Got(b.clone()));
                let msgs = parse(&b);
                if msgs.iter().any(|m| m.0 == STOP) {
                    f.times.lock().unwrap().push(("stop", Instant::now()));
                }
                return Some(msgs);
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

async fn drain(f: &Fake, ws: &mut WebSocket) {
    while hear(f, ws).await.is_some() {}
}

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/ami-megarac")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The frames of a recording.
fn frames(name: &str) -> Vec<Vec<u8>> {
    let all = fixture(&format!("{name}.bin"));
    let mut rest = &all[..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        out.push(rest[4..4 + len].to_vec());
        rest = &rest[4 + len..];
    }
    out
}

/// What the vendor's decoder shows after the last frame of a recording.
fn expected_picture(name: &str) -> (u32, u32, String) {
    let text = String::from_utf8(fixture(&format!("{name}.expect"))).unwrap();
    let mut parts = text.lines().last().unwrap().split(' ');
    let mut next = || parts.next().unwrap().to_owned();
    (next().parse().unwrap(), next().parse().unwrap(), next())
}

/// A recording as the BMC sends it: every frame in video messages of at most
/// 50 000 bytes, each with two leading bytes that are not picture data, and
/// the byte stream cut into websocket messages without regard for either.
async fn send_recording(ws: &mut WebSocket, name: &str) {
    let mut stream = Vec::new();
    for (i, frame) in frames(name).iter().enumerate() {
        for chunk in frame.chunks(50_000) {
            let mut body = vec![i as u8, 0xEE];
            body.extend_from_slice(chunk);
            stream.extend(msg(0x19, 0, &body));
        }
    }
    for part in stream.chunks(30_011) {
        say(ws, part).await;
    }
}

fn peer(name: &str, address: &str) -> Vec<u8> {
    let mut body = vec![0u8; 129];
    body[..name.len()].copy_from_slice(name.as_bytes());
    body[64..64 + address.len()].copy_from_slice(address.as_bytes());
    body
}

async fn serve(f: &Fake, mut ws: WebSocket) {
    match f.mode {
        Mode::Silent => return drain(f, &mut ws).await,
        Mode::Full => {
            say(&mut ws, &msg(0x16, 0, &[])).await;
            return drain(f, &mut ws).await;
        }
        _ => {}
    }
    say(&mut ws, &msg(0x17, 0, &[])).await;
    let Some(hello) = hear(f, &mut ws).await else {
        return;
    };
    // The token sits right after the first byte of the session request.
    let token_ok = hello
        .iter()
        .any(|m| m.0 == 0x12 && m.2[1..1 + TOKEN.len()] == *TOKEN.as_bytes());
    say(&mut ws, &msg(0x35, 0, &[1])).await;
    let recording = match f.mode {
        Mode::Free(name) => name,
        _ => "real-static",
    };
    match f.mode {
        _ if !token_ok => {
            say(&mut ws, &msg(0x13, 0, &[0])).await;
            return drain(f, &mut ws).await;
        }
        Mode::Invalid(status) => {
            say(&mut ws, &msg(0x13, 0, &[status])).await;
            return drain(f, &mut ws).await;
        }
        Mode::Held(answer) => {
            say(&mut ws, &msg(SHARING, 2, &peer("alice", "192.0.2.50"))).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let extra = u16::from_le_bytes([4, answer]);
            say(&mut ws, &msg(SHARING, extra, &peer("alice", "192.0.2.50"))).await;
            if answer != 2 {
                return drain(f, &mut ws).await;
            }
            say(&mut ws, &msg(0x13, 0, &[1])).await;
        }
        Mode::Reserved => {
            say(&mut ws, &msg(SHARING, 2, &peer("alice", "192.0.2.50"))).await;
            let extra = u16::from_le_bytes([4, 7]);
            say(&mut ws, &msg(SHARING, extra, &peer("alice", "192.0.2.50"))).await;
            say(&mut ws, &msg(0x13, 0, &[1, INDEX])).await;
        }
        _ => {
            say(&mut ws, &msg(0x13, 0, &[1, INDEX])).await;
            // Nobody else is there: read-write is granted unasked.
            say(&mut ws, &msg(NEXT_MASTER, 6, &[])).await;
        }
    }
    let mut sent = false;
    while let Some(msgs) = hear(f, &mut ws).await {
        if msgs.iter().any(|m| m.0 == STOP) {
            return drain(f, &mut ws).await;
        }
        if msgs.iter().any(|m| m.0 == FULL_SCREEN) && !sent && f.mode != Mode::NoVideo {
            sent = true;
            send_recording(&mut ws, recording).await;
            f.push(Ev::Pictures);
            say(&mut ws, &msg(KEEP_ALIVE, 0, &[])).await;
            match f.mode {
                Mode::Asked => {
                    say(&mut ws, &msg(SHARING, 1, &peer("bob", "192.0.2.9"))).await;
                }
                Mode::Stops(reason) => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    say(&mut ws, &msg(STOP, reason, &[])).await;
                }
                Mode::Drops { .. } => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    // No close, no goodbye: the connection is just gone.
                    return;
                }
                Mode::Reserved => {
                    say(&mut ws, &msg(CLIENTS, 0, &[0; 268])).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    say(&mut ws, &msg(CLIENTS, 0, &[0; 134])).await;
                }
                Mode::Blanks(cmd, extra) => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    say(&mut ws, &msg(cmd, extra, &[])).await;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    send_recording(&mut ws, recording).await;
                    f.push(Ev::Pictures);
                }
                _ => {}
            }
        }
        if f.mode == Mode::Reserved && msgs.contains(&(NEXT_MASTER, 0, vec![])) {
            say(&mut ws, &msg(NEXT_MASTER, 6, &[])).await;
        }
    }
}

/// A connection after the one that broke.
async fn serve_again(f: &Fake, mut ws: WebSocket, answer: u8, silent: bool) {
    if silent {
        return drain(f, &mut ws).await;
    }
    say(&mut ws, &msg(0x17, 0, &[])).await;
    let Some(first) = hear(f, &mut ws).await else {
        return;
    };
    if !first.iter().any(|m| m.0 == RESUME) {
        return drain(f, &mut ws).await;
    }
    say(&mut ws, &msg(SHARING, u16::from_le_bytes([6, answer]), &[])).await;
    let mut sent = false;
    while let Some(msgs) = hear(f, &mut ws).await {
        if msgs.iter().any(|m| m.0 == STOP) {
            return drain(f, &mut ws).await;
        }
        if msgs.iter().any(|m| m.0 == FULL_SCREEN) && !sent {
            sent = true;
            send_recording(&mut ws, "real-static").await;
            f.push(Ev::Pictures);
        }
    }
}

async fn fake(mode: Mode) -> (FakeBmc, Fake) {
    let state = Fake {
        mode,
        log: Arc::default(),
        times: Arc::default(),
        opens: Arc::default(),
    };
    let router = Router::new()
        .route("/api/session", post(login).delete(logout))
        .route("/api/settings/media/h5viewercfg", get(config))
        .route("/api/settings/media/remotesession", get(remote_session))
        .route("/api/settings/services", get(services))
        .route("/kvm", get(socket))
        .fallback(other)
        .with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

fn creds() -> Credentials {
    Credentials::new(USER, PASS)
}

async fn open(mode: Mode) -> (FakeBmc, Fake, Console) {
    let (bmc, fake) = fake(mode).await;
    let console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    (bmc, fake, console)
}

async fn next(console: &mut Console) -> Event {
    tokio::time::timeout(Duration::from_secs(15), console.events.recv())
        .await
        .expect("an event within 15 s")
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

fn is_ended(e: &Event) -> bool {
    matches!(e, Event::Ended(_))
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
    tokio::time::sleep(Duration::from_millis(300)).await;
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Waits until the console shows exactly the picture the vendor's decoder
/// shows after the whole recording.
async fn shows(console: &Console, name: &str) {
    let (width, height, want) = expected_picture(name);
    let mut last = String::new();
    for _ in 0..100 {
        let (w, h, rgba) = console.framebuffer.snapshot();
        last = sha(&rgba);
        if (w, h) == (width, height) && last == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the picture never became the recording's last one (now {last}, want {want})");
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn stop_message() -> Msg {
    (STOP, 0, vec![])
}

/// The last thing the client did, ignoring the fake's own "socket closed"
/// note: the fake writes that from its reader task, which may run after it
/// has already served the logout, so its position is not evidence.
fn last_sent(log: &[Ev]) -> Option<&Ev> {
    log.iter()
        .rev()
        .find(|e| !matches!(e, Ev::WsClosed | Ev::Got(_)))
}

#[tokio::test]
async fn free_console_goes_live_with_the_documented_bytes() {
    let (_bmc, fake, mut console) = open(Mode::Free("real-static")).await;
    let seen = until(&mut console, is_live).await;
    assert!(
        seen.contains(&Event::Phase(Phase::WaitingForVideo)),
        "{seen:?}"
    );
    shows(&console, "real-static").await;
    // Long enough for at least one pacing report.
    tokio::time::sleep(Duration::from_millis(700)).await;

    let log = fake.events();
    assert_eq!(log[0], Ev::Login(FORM.into()));
    assert_eq!(log[1], Ev::Config(CSRF.into()));
    assert_eq!(
        log[2],
        Ev::WsOpen {
            cookie: COOKIE.into(),
            protocol: "binary".into()
        }
    );

    // The opening: three messages in ONE websocket message, 462 bytes, with
    // the exact field widths.
    let raw = fake.raw();
    let mut hello = vec![0x3A, 0, 0, 0, 0, 0, 1, 0];
    hello.extend_from_slice(&[0x12, 0, 0xB6, 0x01, 0, 0, 1, 0]);
    let mut body = vec![0u8];
    for (text, width) in [
        (TOKEN, 129),
        (CLIENT_IP, 65),
        ("domain/username", 129),
        ("00-00-00-00-00-00", 49),
        (SERVER_IP, 65),
    ] {
        let mut field = text.as_bytes().to_vec();
        field.resize(width, 0);
        body.extend(field);
    }
    assert_eq!(body.len(), 438);
    hello.extend(body);
    hello.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(hello.len(), 462);
    assert_eq!(raw[0], hello);

    // The licence answer with the web session id, again one message.
    let mut licence = vec![0x33, 0, 1, 0, 0, 0, 0, 0, 2];
    licence.extend_from_slice(&[0x28, 0, 0, 0, 0, 0, 0, 0]);
    licence.extend_from_slice(&[0x15, 0, 35, 0, 0, 0, 0, 0]);
    let mut id = WEB_SESSION.as_bytes().to_vec();
    id.resize(35, 0);
    licence.extend(id);
    assert_eq!(raw.iter().filter(|m| **m == licence).count(), 1);

    // Absolute pointer and the top bandwidth, then the request for a whole
    // picture: exactly one.
    let priming = [
        0x1C, 0, 0, 0, 0, 0, 2, 0, 0x02, 0, 4, 0, 0, 0, 0, 0, 0x00, 0x00, 0xC8, 0x00,
    ];
    assert_eq!(raw.iter().filter(|m| **m == priming).count(), 1);
    assert_eq!(fake.sent(FULL_SCREEN), 1);
    // The BMC's ping was echoed, once.
    assert_eq!(fake.sent(KEEP_ALIVE), 1);
    // The pacing reports flow, each saying "no backlog".
    let pacing: Vec<Msg> = fake
        .msgs()
        .into_iter()
        .filter(|m| m.0 == FPS_DIFF)
        .collect();
    assert!(!pacing.is_empty());
    assert!(pacing.iter().all(|m| m.1 == 0 && m.2.is_empty()));
    // No input was asked for, so none was sent.
    assert_eq!(fake.sent(HID), 0);
    assert_eq!(fake.logouts(), 0, "still in session");

    assert!(console.leave().await);
    settle().await;
    assert_eq!(
        fake.msgs().last(),
        Some(&stop_message()),
        "goodbye is the last word"
    );
    assert_eq!(fake.sent(STOP), 1);
    // The BMC needs the pause between goodbye and close.
    let times = fake.times.lock().unwrap().clone();
    assert_eq!(
        times.iter().map(|t| t.0).collect::<Vec<_>>(),
        ["stop", "closed"]
    );
    let pause = times[1].1 - times[0].1;
    assert!(pause >= Duration::from_millis(450), "{pause:?}");
    // Logout once, with the session's token, after the websocket closed.
    assert_eq!(fake.logouts(), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(..))), 1);
    // Both happened; the fake notes them from different tasks, so their
    // order in its log is not evidence.
    assert!(fake.position(|e| *e == Ev::WsClosed).is_some());
    fake.assert_nothing_else_was_asked();
}

/// 121 frames that each carry only what changed: the last picture is right
/// only if every frame was decoded, in order, and painted where it belongs.
#[tokio::test]
async fn a_long_recording_ends_on_the_right_picture() {
    let (_bmc, _fake, mut console) = open(Mode::Free("real-pointer")).await;
    until(&mut console, is_live).await;
    shows(&console, "real-pointer").await;
    assert!(console.leave().await);
}

#[tokio::test]
async fn keys_and_pointer_arrive_as_the_documented_bytes() {
    let (_bmc, fake, mut console) = open(Mode::Free("real-static")).await;
    let seen = until(&mut console, is_live).await;
    assert!(seen.contains(&Event::Access(Access::Full)), "{seen:?}");
    shows(&console, "real-static").await;
    settle().await;
    let before = fake.said().len();

    let key = |usage, down| Input::Key { usage, down };
    let pointer = |x, y, buttons, wheel| Input::Pointer {
        x,
        y,
        buttons,
        wheel,
    };
    for input in [
        key(usage::A, true),
        key(usage::A, false),
        key(0xE1, true), // left Shift
        key(usage::A, true),
        key(0, true), // no key at all
        pointer(512, 384, buttons::RIGHT, 0),
        // Far outside the picture: clamped to its last column.
        pointer(5000, 767, 0, -1),
        pointer(10, 10, buttons::LEFT | buttons::MIDDLE, 0),
        Input::RequestFullFrame,
    ] {
        console.input.send(input).await.unwrap();
    }
    settle().await;
    // Each press that was written is reported once; "no key" and the
    // releases are not.
    assert_eq!(keys_sent(&mut console), [usage::A, 0xE1, usage::A]);
    // Shift, "a" and two buttons are still held: leaving lets go of them.
    assert!(console.leave().await);
    settle().await;

    // Reference packets, built with the BMC vendor's layout by a separate
    // script (header checksum included): keyboard sequence 0..4, mouse 0..3.
    let want = [
        "01002900000000004955534220202020010020610900000000301080020000000000000000000000080001040000000000",
        "01002900000000004955534220202020010020600900000000301080020000000100000000000000080000000000000000",
        "010029000000000049555342202020200100205f0900000000301080020000000200000000000000080200000000000000",
        "010029000000000049555342202020200100205e0900000000301080020000000300000000000000080201040000000000",
        "0100270000000000495553422020202001002051070000000031208002010000000000000000000006020040004000",
        "010027000000000049555342202020200100205007000000003120800201000001000000000000000600df7fd47fff",
        "010027000000000049555342202020200100204f070000000031208002010000020000000000000006054001ab0100",
        "0b00000000000000",
        "010029000000000049555342202020200100205d0900000000301080020000000400000000000000080000000000000000",
        "010027000000000049555342202020200100204e070000000031208002010000030000000000000006004001ab0100",
        "0800000000000000",
    ];
    let got: Vec<Vec<u8>> = fake.said()[before..]
        .iter()
        .map(|m| msg(m.0, m.1, &m.2))
        .collect();
    let want: Vec<Vec<u8>> = want.iter().map(|w| unhex(w)).collect();
    assert_eq!(got, want);

    // The licence answer (which makes the BMC pass input on) came before the
    // first input.
    let said = fake.said();
    let licence = said.iter().position(|m| m.0 == 0x15).expect("answered");
    let first_input = said.iter().position(|m| m.0 == HID).expect("input sent");
    assert!(licence < first_input);
}

#[tokio::test]
async fn read_only_session_sends_no_input_at_all() {
    let (_bmc, fake, mut console) = open(Mode::Held(2)).await;
    let seen = until(&mut console, is_live).await;
    assert!(
        seen.contains(&Event::Phase(Phase::WaitingForApproval)),
        "{seen:?}"
    );
    assert!(seen.contains(&Event::Access(Access::ReadOnly)), "{seen:?}");
    assert!(!seen.contains(&Event::Access(Access::Full)), "{seen:?}");
    shows(&console, "real-static").await;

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
    assert_eq!(fake.sent(HID), 0, "{:?}", fake.said());
    // The request for read-write went out once, as a bare message.
    let asked: Vec<Msg> = fake
        .said()
        .into_iter()
        .filter(|m| m.0 == NEXT_MASTER)
        .collect();
    assert_eq!(asked, vec![(NEXT_MASTER, 0, vec![])]);
    assert_eq!(fake.msgs().last(), Some(&stop_message()));
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn refused_request_ends_as_denied_and_cleans_up() {
    let (_bmc, fake, mut console) = open(Mode::Held(1)).await;
    let seen = until(&mut console, is_ended).await;
    assert_eq!(seen.last(), Some(&Event::Ended(EndReason::Denied)));
    assert!(!seen.iter().any(is_live));
    settle().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(fake.count(|e| *e == Ev::Pictures), 0);
    assert_eq!(fake.sent(HID), 0);
    assert_eq!(fake.msgs().last(), Some(&stop_message()));
    assert_eq!(fake.sent(STOP), 1);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn share_request_is_answered_with_the_requesters_own_record() {
    let (_bmc, fake, mut console) = open(Mode::Asked).await;
    let seen = until(&mut console, |e| matches!(e, Event::ShareRequest { .. })).await;
    let Some(Event::ShareRequest {
        request,
        user,
        address,
    }) = seen.last().cloned()
    else {
        unreachable!()
    };
    assert_eq!((user.as_str(), address.as_str()), ("bob", "192.0.2.9"));
    let answer = |request| Input::AnswerShare {
        request,
        answer: ShareAnswer::ReadOnly,
    };
    // An answer to a request that does not exist sends nothing.
    console.input.send(answer(request + 1000)).await.unwrap();
    console.input.send(answer(request)).await.unwrap();
    // A second answer to the same request sends nothing either.
    console.input.send(answer(request)).await.unwrap();
    // We keep the keyboard.
    console
        .input
        .send(Input::Key {
            usage: usage::A,
            down: true,
        })
        .await
        .unwrap();
    settle().await;
    let answers: Vec<Msg> = fake
        .said()
        .into_iter()
        .filter(|m| matches!(m.0, SHARING | NEXT_MASTER))
        .collect();
    // Step 1 with answer 2 ("watch only"), and the requester's record back.
    assert_eq!(answers, vec![(SHARING, 0x0201, peer("bob", "192.0.2.9"))]);
    assert_eq!(fake.sent(HID), 1);
    assert!(console.leave().await);
}

#[tokio::test]
async fn granting_read_write_hands_the_keyboard_over() {
    let (_bmc, fake, mut console) = open(Mode::Asked).await;
    let seen = until(&mut console, |e| matches!(e, Event::ShareRequest { .. })).await;
    let Some(Event::ShareRequest { request, .. }) = seen.last().cloned() else {
        unreachable!()
    };
    console
        .input
        .send(Input::AnswerShare {
            request,
            answer: ShareAnswer::FullAccess,
        })
        .await
        .unwrap();
    until(&mut console, |e| *e == Event::Access(Access::ReadOnly)).await;
    console
        .input
        .send(Input::Key {
            usage: usage::A,
            down: true,
        })
        .await
        .unwrap();
    settle().await;
    let answers: Vec<Msg> = fake
        .said()
        .into_iter()
        .filter(|m| matches!(m.0, SHARING | NEXT_MASTER))
        .collect();
    let record = peer("bob", "192.0.2.9");
    assert_eq!(
        answers,
        vec![
            (SHARING, 0x0001, record.clone()),
            (NEXT_MASTER, 0x0001, record)
        ]
    );
    assert_eq!(fake.sent(HID), 0, "the keyboard is no longer ours");
    assert!(console.leave().await);
}

#[tokio::test]
async fn refusing_a_newcomer_sends_the_refusal() {
    let (_bmc, fake, mut console) = open(Mode::Asked).await;
    let seen = until(&mut console, |e| matches!(e, Event::ShareRequest { .. })).await;
    let Some(Event::ShareRequest { request, .. }) = seen.last().cloned() else {
        unreachable!()
    };
    console
        .input
        .send(Input::AnswerShare {
            request,
            answer: ShareAnswer::Deny,
        })
        .await
        .unwrap();
    settle().await;
    let answers: Vec<Msg> = fake
        .said()
        .into_iter()
        .filter(|m| matches!(m.0, SHARING | NEXT_MASTER))
        .collect();
    assert_eq!(answers, vec![(SHARING, 0x0101, peer("bob", "192.0.2.9"))]);
    assert!(console.leave().await);
}

#[tokio::test]
async fn rejected_session_request_is_an_error_and_cleans_up() {
    let (bmc, fake) = fake(Mode::Invalid(3)).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("rejected");
    assert_eq!(err.kind, ErrorKind::Protocol);
    settle().await;
    assert_eq!(fake.msgs().last(), Some(&stop_message()));
    assert_eq!(fake.sent(FULL_SCREEN), 0);
    assert_eq!(fake.logouts(), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::WsOpen { .. })), 1);
    assert_eq!(
        last_sent(&fake.events()).map(|e| matches!(e, Ev::Logout(..))),
        Some(true)
    );
    fake.assert_nothing_else_was_asked();
}

/// The driver waits for the greeting, pauses, and knocks exactly once more.
#[tokio::test]
async fn console_that_never_greets_is_busy_after_one_more_attempt() {
    let (bmc, fake) = fake(Mode::Silent).await;
    let clock = fast_clock(FAST);
    let started = Instant::now();
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("busy");
    assert_eq!(err.kind, ErrorKind::Busy);
    // Not hammered: the second attempt came after the pause.
    assert!(started.elapsed() >= Duration::from_secs(9));
    drop(clock);
    settle().await;
    assert_eq!(fake.count(|e| matches!(e, Ev::WsOpen { .. })), 2);
    assert_eq!(fake.raw(), Vec::<Vec<u8>>::new(), "nothing was said");
    // One token for both attempts, one login, one logout.
    assert_eq!(fake.count(|e| matches!(e, Ev::Config(_))), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn full_console_is_reported_as_such_without_another_attempt() {
    let (bmc, fake) = fake(Mode::Full).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("full");
    assert_eq!(err.kind, ErrorKind::SessionLimit);
    settle().await;
    assert_eq!(fake.count(|e| matches!(e, Ev::WsOpen { .. })), 1);
    assert_eq!(fake.raw(), Vec::<Vec<u8>>::new(), "nothing was said");
    assert_eq!(fake.logouts(), 1);
}

/// The twin of "goes live": the BMC accepts everything and sends no picture.
/// That must not look like a working console.
#[tokio::test]
async fn accepted_session_without_a_picture_is_not_live() {
    let (_bmc, fake, mut console) = open(Mode::NoVideo).await;
    let clock = fast_clock(FAST);
    let seen = until(&mut console, |e| *e == Event::Phase(Phase::NoSignal)).await;
    drop(clock);
    assert!(!seen.iter().any(is_live), "{seen:?}");
    let (w, h, _) = console.framebuffer.snapshot();
    assert_eq!((w, h), (0, 0));
    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.count(|e| *e == Ev::Pictures), 0);
    assert_eq!(fake.msgs().last(), Some(&stop_message()));
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn bmc_ending_the_session_is_echoed_and_reported() {
    for (reason, by_bmc) in [(10u16, true), (7, false)] {
        let (_bmc, fake, mut console) = open(Mode::Stops(reason)).await;
        let seen = until(&mut console, is_ended).await;
        match seen.last() {
            Some(Event::Ended(EndReason::ClosedByBmc)) => assert!(by_bmc),
            Some(Event::Ended(EndReason::Failed(e))) => {
                assert!(!by_bmc);
                assert_eq!(e.kind, ErrorKind::Disconnected);
                assert!(e.to_string().contains("logged out"), "{e}");
            }
            other => panic!("{other:?}"),
        }
        settle().await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        // The goodbye is echoed exactly once and nothing follows it.
        assert_eq!(fake.sent(STOP), 1);
        assert_eq!(fake.msgs().last(), Some(&stop_message()));
        assert_eq!(fake.logouts(), 1);
    }
}

#[tokio::test]
async fn dropping_the_handle_still_says_goodbye() {
    let (_bmc, fake, mut console) = open(Mode::Free("real-static")).await;
    until(&mut console, is_live).await;
    drop(console);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(fake.msgs().last(), Some(&stop_message()));
    assert_eq!(fake.logouts(), 1);
    assert_eq!(
        last_sent(&fake.events()).map(|e| matches!(e, Ev::Logout(..))),
        Some(true)
    );
    assert!(fake.position(|e| *e == Ev::WsClosed).is_some());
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
    assert!(!format!("{err:?} {err}").contains("correct+horse"));
    settle().await;
    assert_eq!(fake.events(), vec![Ev::Login(FORM.into())]);
}

/// The twin of a login: 200, but no session came with it.
#[tokio::test]
async fn login_without_a_session_is_an_error() {
    let (bmc, fake) = fake(Mode::HollowLogin).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("no session");
    assert_eq!(err.kind, ErrorKind::Protocol);
    settle().await;
    assert_eq!(fake.events(), vec![Ev::Login(FORM.into())]);
}

#[tokio::test]
async fn console_off_the_web_port_is_reported_and_nothing_is_changed() {
    let (bmc, fake) = fake(Mode::SinglePortOff).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("not reachable");
    assert_eq!(err.kind, ErrorKind::DisabledOnBmc);
    assert!(err.to_string().contains("single port"), "{err}");
    settle().await;
    assert_eq!(fake.logouts(), 1);
    // Only reads: no request other than the known GETs reached the BMC.
    fake.assert_nothing_else_was_asked();
    assert_eq!(fake.count(|e| matches!(e, Ev::WsOpen { .. })), 1);
}

#[tokio::test]
async fn probe_recognises_only_this_family() {
    let gzip = |text: &[u8]| {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text).unwrap();
        e.finish().unwrap()
    };
    let variant = |bmc: &FakeBmc| {
        let target = bmc.target();
        async move { Plugin.probe(&target).await.unwrap().map(|p| p.variant) }
    };

    // The branded firmware: its index page says so, as plain text ...
    let plain = FakeBmc::start(Router::new().route(
        "/",
        get(|| async { "<html><title>MegaRAC SP-X</title></html>" }),
    ))
    .await;
    assert_eq!(variant(&plain).await.as_deref(), Some("megarac-spx"));
    // ... or still compressed, with no header announcing that.
    let page = gzip(b"<html><!-- MEGARAC --></html>");
    let packed = FakeBmc::start(Router::new().route(
        "/",
        get(move || {
            let page = page.clone();
            async move { page }
        }),
    ))
    .await;
    assert_eq!(variant(&packed).await.as_deref(), Some("megarac-spx"));

    // The unbranded one: the viewer configuration exists (and wants a
    // login), other paths do not.
    let unbranded = FakeBmc::start(
        Router::new()
            .route("/", get(|| async { "<html><title></title></html>" }))
            .route(
                "/api/settings/media/h5viewercfg",
                get(|| async { StatusCode::UNAUTHORIZED }),
            )
            .fallback(|| async { StatusCode::NOT_FOUND }),
    )
    .await;
    assert_eq!(variant(&unbranded).await.as_deref(), Some("asrock-rack"));

    // A BMC of another family that refuses every unknown path alike.
    let denied =
        FakeBmc::start(Router::new().fallback(|| async { StatusCode::UNAUTHORIZED })).await;
    assert_eq!(variant(&denied).await, None);
    // One that redirects everything to a login page that names the brand:
    // redirects are not followed.
    let redirecting = FakeBmc::start(
        Router::new()
            .route("/start.html", get(|| async { "megarac" }))
            .fallback(|| async { (StatusCode::FOUND, [("location", "/start.html")], "") }),
    )
    .await;
    assert_eq!(variant(&redirecting).await, None);
    let nothing = FakeBmc::start(Router::new().fallback(|| async { StatusCode::NOT_FOUND })).await;
    assert_eq!(variant(&nothing).await, None);
    // An error page that names the brand is not an index page.
    let error_page = FakeBmc::start(
        Router::new().fallback(|| async { (StatusCode::NOT_FOUND, "megarac not found") }),
    )
    .await;
    assert_eq!(variant(&error_page).await, None);
}

/// What the client sent on each console connection, in order.
fn per_connection(fake: &Fake) -> Vec<Vec<Msg>> {
    let mut out: Vec<Vec<Msg>> = Vec::new();
    for e in fake.events() {
        match e {
            Ev::WsOpen { .. } => out.push(Vec::new()),
            Ev::Got(bytes) => out
                .last_mut()
                .expect("a connection")
                .extend(parse(&bytes).into_iter().filter(|m| m.0 != FPS_DIFF)),
            _ => {}
        }
    }
    out
}

/// The documented packet that takes a session up again.
fn resume_message() -> Msg {
    let mut body = vec![0u8; 374];
    body[..TOKEN.len()].copy_from_slice(TOKEN.as_bytes());
    body[130..130 + CLIENT_IP.len()].copy_from_slice(CLIENT_IP.as_bytes());
    body[195..195 + 15].copy_from_slice(b"domain/username");
    body[324..324 + 17].copy_from_slice(b"00-00-00-00-00-00");
    body[373] = INDEX;
    (RESUME, 1, body)
}

#[tokio::test]
async fn a_broken_connection_takes_the_same_session_up_again() {
    for (answer, access) in [(0u8, Access::Full), (2, Access::ReadOnly)] {
        let (_bmc, fake, mut console) = open(Mode::Drops { answer, silent: 0 }).await;
        until(&mut console, is_live).await;
        let seen = until(&mut console, is_live).await;
        assert!(!seen.iter().any(is_ended), "{seen:?}");
        let at = |want: &Event| seen.iter().position(|e| e == want);
        let lost = at(&Event::Phase(Phase::Reconnecting)).expect("said so");
        let back = at(&Event::Access(access)).expect("told how it came back");
        assert!(lost < back, "{seen:?}");
        shows(&console, "real-static").await;

        // Typing works again exactly when the BMC says so.
        console
            .input
            .send(Input::Key {
                usage: usage::A,
                down: true,
            })
            .await
            .unwrap();
        settle().await;
        let conns = per_connection(&fake);
        assert_eq!(conns.len(), 2, "one new connection, no new session");
        assert_eq!(conns[1][0], resume_message());
        assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
        assert_eq!(fake.count(|e| matches!(e, Ev::Config(_))), 1);
        let typed = conns[1].iter().filter(|m| m.0 == HID).count();
        assert_eq!(typed, usize::from(access == Access::Full));

        assert!(console.leave().await);
        settle().await;
        assert_eq!(per_connection(&fake)[1].last(), Some(&stop_message()));
        assert_eq!(fake.logouts(), 1);
        fake.assert_nothing_else_was_asked();
    }
}

#[tokio::test]
async fn leaving_while_the_connection_is_gone_still_says_goodbye() {
    let (_bmc, fake, mut console) = open(Mode::Drops {
        answer: 0,
        silent: 1,
    })
    .await;
    until(&mut console, |e| *e == Event::Phase(Phase::Reconnecting)).await;
    // The second connection is open and waits for a greeting that never
    // comes.
    eventually("a second connection", || per_connection(&fake).len() == 2).await;
    settle().await;
    assert!(console.leave().await);
    eventually("the goodbye", || {
        let conns = per_connection(&fake);
        conns.len() == 3 && conns[2].last() == Some(&stop_message())
    })
    .await;
    settle().await;
    let conns = per_connection(&fake);
    assert_eq!(conns.len(), 3, "{conns:?}");
    assert!(conns[1].is_empty(), "{:?}", conns[1]);
    // Taken up only to end it: the session's packet, then the goodbye.
    assert_eq!(conns[2].first(), Some(&resume_message()));
    assert_eq!(conns[2].last(), Some(&stop_message()));
    assert!(
        !conns[2].iter().any(|m| m.0 == FULL_SCREEN),
        "{:?}",
        conns[2]
    );
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn a_session_the_bmc_no_longer_takes_back_ends_as_disconnected() {
    let (_bmc, fake, mut console) = open(Mode::Drops {
        answer: 0,
        silent: usize::MAX,
    })
    .await;
    let clock = fast_clock(FAST);
    until(&mut console, |e| *e == Event::Phase(Phase::Reconnecting)).await;
    let started = Instant::now();
    let ended = tokio::time::timeout(Duration::from_secs(70), async {
        loop {
            if let Some(Event::Ended(reason)) = console.events.recv().await {
                return reason;
            }
        }
    })
    .await
    .expect("gives up within the BMC's window");
    // The BMC keeps such a session for about 45 s; trying longer is no use,
    // giving up much sooner throws a session away that could be had back.
    let took = started.elapsed();
    assert!(
        took > Duration::from_secs(30) && took < Duration::from_secs(60),
        "{took:?}"
    );
    match ended {
        EndReason::Failed(e) => assert_eq!(e.kind, ErrorKind::Disconnected, "{e}"),
        EndReason::ClosedByBmc => {}
        other => panic!("{other:?}"),
    }
    drop(clock);
    settle().await;
    assert!(per_connection(&fake).len() > 3);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn access_kept_for_a_lost_session_is_said_and_asked_for_when_it_goes() {
    let (_bmc, fake, mut console) = open(Mode::Reserved).await;
    let seen = until(&mut console, |e| *e == Event::Access(Access::Full)).await;
    let at = |want: &Event| seen.iter().position(|e| e == want);
    let read_only = at(&Event::Access(Access::ReadOnly)).expect("read-only first");
    let reserved = at(&Event::AccessReserved).expect("told why");
    assert!(read_only < reserved, "{seen:?}");
    settle().await;
    // Asked once, by itself, and only after the lost session went from the
    // list.
    assert_eq!(fake.sent(NEXT_MASTER), 1);
    let asked = fake
        .position(|e| matches!(e, Ev::Got(b) if parse(b).contains(&(NEXT_MASTER, 0, vec![]))))
        .unwrap();
    assert!(fake.position(|e| *e == Ev::Pictures).unwrap() < asked);
    assert!(console.leave().await);
}

fn is_black(rgba: &[u8]) -> bool {
    rgba.chunks(4).all(|p| p == [0, 0, 0, 255])
}

#[tokio::test]
async fn a_host_without_a_picture_shows_none() {
    // The blank message, and the power status "off".
    for (cmd, extra) in [(0x09u16, 1u16), (0x22, 0)] {
        let (_bmc, fake, mut console) = open(Mode::Blanks(cmd, extra)).await;
        until(&mut console, is_live).await;
        shows(&console, "real-static").await;
        let seen = until(&mut console, |e| *e == Event::Phase(Phase::NoSignal)).await;
        assert!(!seen.iter().any(is_ended), "{seen:?}");
        let (width, height, _) = expected_picture("real-static");
        let (w, h, rgba) = console.framebuffer.snapshot();
        assert_eq!((w, h), (width, height));
        assert!(is_black(&rgba), "the last picture is still there");
        let before = fake.sent(FULL_SCREEN);

        // The picture comes back whole, and a whole one is asked for.
        until(&mut console, is_live).await;
        shows(&console, "real-static").await;
        settle().await;
        assert_eq!(fake.sent(FULL_SCREEN), before + 1);
        assert!(console.leave().await);
    }
}

#[tokio::test]
async fn a_host_that_is_on_keeps_its_picture() {
    let (_bmc, fake, mut console) = open(Mode::Blanks(0x22, 1)).await;
    until(&mut console, is_live).await;
    eventually("the second pictures", || {
        fake.count(|e| *e == Ev::Pictures) == 2
    })
    .await;
    settle().await;
    assert_eq!(fake.count(|e| *e == Ev::Pictures), 2);
    let mut later = Vec::new();
    while let Ok(e) = console.events.try_recv() {
        later.push(e);
    }
    assert!(!later.contains(&Event::Phase(Phase::NoSignal)), "{later:?}");
    shows(&console, "real-static").await;
    assert!(console.leave().await);
}
