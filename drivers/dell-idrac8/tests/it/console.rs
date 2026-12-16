//! The console against a fake BMC that speaks carlo's description of the
//! iDRAC8 protocol. NOT a recording of a real BMC: there was none to test
//! against. The fake's packet builders and checks are written from carlo's
//! client (file:line in the comments), not from this crate's `wire` module,
//! and the assertions are on what the fake received.
//!
//! Paths in the carlo repository at the time of writing:
//! - `server/app/core/bmc_kvm/dell_capture.py` ("capture")
//! - `server/app/core/bmc_flavors.py` ("flavors")
//! - `tests/unit/test_bmc_kvm_dell.py` ("carlo test")

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_api::{
    Access, Console, Credentials, Driver, EndReason, ErrorKind, Event, Input, Phase, buttons,
};
use bmcview_driver_dell_idrac8::Plugin;
use bmcview_kit::keys::usage;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use tokio::sync::watch;

const USER: &str = "operator";
const PASS: &str = "correct horse";
const COOKIE: &str = "-http-session-=web-session-1";
const ST2: &str = "c0ffee42";
/// One-time console credentials the fake hands out.
const TEMP_USER: &str = "temp-user";
const TEMP_PASS: &str = "temp-pass";
/// The BMC's half of the video attach.
const APPLIANCE: u32 = 0xA1B2_C3D4;
/// What the session close must name (carlo test:139-141 uses 36).
const SESSION_ID: u32 = 36;
/// capture:93-95: "ten-packet receive window".
const WINDOW: usize = 10;

// ---- corpus (format: tests/it/dvc_corpus.rs) ---------------------------------

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/dell-idrac8/corpus.bin"
);

struct Stream {
    packets: Vec<Vec<u8>>,
    width: u32,
    height: u32,
    /// The reference decoder's picture after the last packet.
    picture: Vec<u8>,
}

fn stream(wanted: &str) -> Stream {
    let data = std::fs::read(CORPUS).unwrap();
    assert_eq!(&data[..8], b"DVCFIX1\n");
    let mut at = 8;
    let mut take = |n: usize| {
        let part = &data[at..at + n];
        at += n;
        part
    };
    let le = |b: &[u8]| b.iter().rev().fold(0usize, |v, x| v << 8 | usize::from(*x));
    while take(1)[0] == 1 {
        let name_len = le(take(2));
        let name = String::from_utf8(take(name_len).to_vec()).unwrap();
        let count = le(take(4));
        let mut out = Stream {
            packets: Vec::new(),
            width: 0,
            height: 0,
            picture: Vec::new(),
        };
        for _ in 0..count {
            let len = le(take(4));
            out.packets.push(take(len).to_vec());
            let status = take(1)[0];
            let (w, h) = (le(take(2)), le(take(2)));
            let has_picture = take(1)[0] != 0;
            let body = if has_picture {
                let len = le(take(4));
                take(len)
            } else {
                &[]
            };
            if name != wanted {
                continue;
            }
            assert!(status <= 1, "{name}: only streams the reference accepts");
            (out.width, out.height) = (w as u32, h as u32);
            if has_picture {
                out.picture.clear();
                for run in body.as_chunks::<6>().0 {
                    for _ in 0..u16::from_le_bytes([run[0], run[1]]) {
                        out.picture.extend_from_slice(&run[2..6]);
                    }
                }
                assert_eq!(out.picture.len(), w * h * 4);
            }
        }
        if name == wanted {
            return out;
        }
    }
    panic!("no corpus stream {wanted}");
}

/// The reference leaves never-drawn pixels transparent black; on the screen
/// they are opaque black. Everything else must be identical.
fn assert_picture(console: &Console, want: &Stream) {
    let (w, h, px) = console.framebuffer.snapshot();
    assert_eq!((w, h), (want.width, want.height));
    assert_eq!(px.len(), want.picture.len());
    let mut drawn = 0;
    for (i, (got, want)) in px
        .as_chunks::<4>()
        .0
        .iter()
        .zip(want.picture.as_chunks::<4>().0)
        .enumerate()
    {
        assert_eq!(got[..3], want[..3], "pixel {i}");
        assert_eq!(got[3], 255, "pixel {i} alpha");
        drawn += usize::from(want[..3] != [0, 0, 0]);
    }
    assert!(drawn > 0, "a picture of only black proves nothing");
}

// ---- packets, as carlo builds them ----------------------------------------

/// capture:29-30.
fn avsp(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = b"BEEF".to_vec();
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// capture:29: the default payload is eight zero bytes.
fn avsp8(kind: u16, head: &[u8]) -> Vec<u8> {
    let mut payload = [0u8; 8];
    payload[..head.len()].copy_from_slice(head);
    avsp(kind, &payload)
}

/// capture:33-34.
fn apcp(kind: u16, payload: &[u8], version: u16) -> Vec<u8> {
    let mut p = b"APCP".to_vec();
    p.extend_from_slice(&(12 + payload.len() as u32).to_be_bytes());
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&version.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// capture:37-41.
fn setup(video: bool) -> Vec<u8> {
    let mut body = [0u8; 56];
    body[0] = if video { 4 } else { 3 };
    body[1] = 2;
    body[2] = 41;
    body[4..8].copy_from_slice(&0x605u32.to_be_bytes());
    body[8] = 32;
    body[41..43].copy_from_slice(&20u16.to_be_bytes());
    body[44..46].copy_from_slice(&180u16.to_be_bytes());
    body[46..48].copy_from_slice(&30u16.to_be_bytes());
    apcp(0x100, &body, 0x104)
}

/// capture:44-57. `legacy` = the layout for a BMC that announced a version
/// below 2.41.
fn login_packet(user: &str, password: &str, nonce: u32, legacy: bool) -> Vec<u8> {
    let (u, p) = (user.as_bytes(), password.as_bytes());
    let mut body = Vec::new();
    if legacy {
        for field in [u, p] {
            body.push(field.len() as u8);
            body.extend_from_slice(field);
            body.resize(body.len() + 96 - field.len(), 0);
        }
        body.extend_from_slice(&[0; 8]);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&nonce.to_be_bytes());
        body.push(0);
        return avsp(0x102, &body);
    }
    for n in [u.len(), 31, p.len(), 31 + u.len()] {
        body.extend_from_slice(&(n as u16).to_be_bytes());
    }
    body.extend_from_slice(&[0; 8]);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&nonce.to_be_bytes());
    body.push(0);
    body.extend_from_slice(u);
    body.extend_from_slice(p);
    avsp(0x104, &body)
}

/// capture:60-61.
fn keyboard(hid: u8, down: bool) -> Vec<u8> {
    avsp(0x200, &[0, u8::from(!down), 0, hid, 0, 0, 0, 0])
}

/// capture:64-70, already clamped.
fn mouse(mask: u8, x: u16, y: u16, wheel: i16) -> Vec<u8> {
    let mut payload = vec![0, mask];
    payload.extend_from_slice(&x.to_be_bytes());
    payload.extend_from_slice(&y.to_be_bytes());
    payload.extend_from_slice(&wheel.to_be_bytes());
    avsp(0x201, &payload)
}

/// capture:226-229.
fn video_ack(count: u8) -> Vec<u8> {
    avsp8(0, &[count])
}

/// capture:169-171: what the client sends on the control socket once the
/// video socket is attached.
fn start_sequence() -> Vec<Vec<u8>> {
    vec![
        avsp8(0x30e, &[1, 1]),
        avsp8(0x304, &[]),
        avsp8(0x301, &[]),
        avsp8(0x202, &[]),
        avsp8(0x403, &[1]),
    ]
}

/// capture:272-273 and capture:294.
fn goodbye() -> Vec<u8> {
    apcp(0x1ff, &SESSION_ID.to_be_bytes(), 0)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_video(p: &[u8]) -> bool {
    // capture:262.
    p.starts_with(b"VIDS") || p.starts_with(b"VID ")
}

// ---- the fake ---------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Free,
    /// The web login answers 200 with this authResult.
    WebRefused,
    /// The web login answers 401.
    WebUnauthorized,
    /// Login "succeeds" but sets no cookie / names no token.
    NoCookie,
    NoToken,
    NoPrivilege,
    ConsoleOff,
    /// The console login answers with this status (capture:153-157).
    LoginStatus(u8),
    /// The console answers the setup with something else.
    BadSetup,
    /// The BMC announces version 2.40 (capture:49, 54-57).
    Legacy,
    /// Session up, but no video ever.
    Silent,
    /// BEEF 0x8301 once the session is up (capture:267-268).
    Kill,
    /// The BMC drops the control socket once the session is up.
    Drop,
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Http(String, String),
    Login {
        user: String,
        password: String,
    },
    /// A `/session` query, and whether it carried cookie and token.
    Session(String, bool),
    Logout(bool),
    WsOpen {
        protocol: String,
        origin: String,
    },
    /// A message on the control / video socket.
    Ctl(Vec<u8>),
    Vid(Vec<u8>),
    /// A video packet went out.
    Sent,
    CtlClosed,
    VidClosed,
    Violation(String),
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    stream: Arc<Vec<Vec<u8>>>,
    /// The leading colour-depth packet travels on the control socket.
    depth_on_control: bool,
    /// Video packets go out cut in two websocket messages.
    chop: bool,
    log: Arc<Mutex<Vec<Ev>>>,
    nonce: Arc<Mutex<Option<u32>>>,
    armed: Arc<watch::Sender<bool>>,
}

impl Fake {
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
    fn violation(&self, what: impl Into<String>) {
        self.push(Ev::Violation(what.into()));
    }
    fn events(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    fn ctl(&self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Ctl(b) => Some(b),
                _ => None,
            })
            .collect()
    }
    fn vid(&self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Vid(b) => Some(b),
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
    fn violations(&self) -> Vec<Ev> {
        self.events()
            .into_iter()
            .filter(|e| matches!(e, Ev::Violation(_)))
            .collect()
    }
    fn sessions(&self, prefix: &str) -> usize {
        self.count(|e| matches!(e, Ev::Session(q, _) if q.starts_with(prefix)))
    }
    fn logins(&self) -> usize {
        self.count(|e| matches!(e, Ev::Login { .. }))
    }
    fn logouts(&self) -> usize {
        self.count(|e| matches!(e, Ev::Logout(_)))
    }
    fn ws_opens(&self) -> usize {
        self.count(|e| matches!(e, Ev::WsOpen { .. }))
    }
}

fn header(h: &HeaderMap, name: &str) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// capture:136 (`self._http.headers["ST2"]`) plus the session cookie.
fn authed(h: &HeaderMap) -> bool {
    header(h, "cookie").split("; ").any(|c| c == COOKIE) && header(h, "st2") == ST2
}

async fn record(State(f): State<Fake>, request: Request, next: Next) -> Response {
    f.push(Ev::Http(
        request.method().to_string(),
        request.uri().path().to_owned(),
    ));
    next.run(request).await
}

#[derive(serde::Deserialize)]
struct LoginForm {
    user: String,
    password: String,
}

/// capture:120-131, flavors:451-467: form fields `user` and `password`; XML
/// answer with authResult and forwardUrl; cookie `-http-session-`.
async fn login(State(f): State<Fake>, axum::Form(form): axum::Form<LoginForm>) -> Response {
    let ok = form.user == USER && form.password == PASS;
    f.push(Ev::Login {
        user: form.user,
        password: form.password,
    });
    if f.mode == Mode::WebUnauthorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if f.mode == Mode::WebRefused || !ok {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root><status>ok</status>\
                <authResult>1</authResult><forwardUrl>index.html</forwardUrl></root>"
            .into_response();
    }
    let forward = if f.mode == Mode::NoToken {
        "index.html".to_owned()
    } else {
        format!("index.html?ST1=0123abcd,ST2={ST2}")
    };
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root><status>ok</status>\
         <authResult>0</authResult><forwardUrl>{forward}</forwardUrl></root>"
    );
    if f.mode == Mode::NoCookie {
        return body.into_response();
    }
    ([("set-cookie", format!("{COOKIE}; path=/; secure"))], body).into_response()
}

/// capture:132-143.
async fn session(State(f): State<Fake>, h: HeaderMap, RawQuery(q): RawQuery) -> Response {
    let q = q.unwrap_or_default();
    let ok = authed(&h);
    f.push(Ev::Session(q.clone(), ok));
    if !ok {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let port: u16 = header(&h, "host")
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap();
    let privilege = if f.mode == Mode::NoPrivilege {
        "0"
    } else {
        "1"
    };
    let enabled = u8::from(f.mode != Mode::ConsoleOff);
    // The BMC does not label these as JSON (capture reads them with
    // `content_type=None`), so neither does the fake.
    let body = match q.as_str() {
        "getSsnVar=aimSession,accessConsoleRedirection" => format!(
            "{{\"getSsnVar\":{{\"aimSession\":4,\"accessConsoleRedirection\":\"{privilege}\"}}}}"
        ),
        "aimGetIntProp=rp_int_apcp_port,vkvm_bool_enabled" => format!(
            "{{\"aimGetIntProp\":{{\"rp_int_apcp_port\":{port},\"vkvm_bool_enabled\":{enabled}}}}}"
        ),
        "setTempCredential=4" => format!(
            "{{\"aimGetProp\":{{\"tempUser\":\"{TEMP_USER}\",\"tempPass\":\"{TEMP_PASS}\"}}}}"
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    body.into_response()
}

/// The last thing the client SENT. The fake notes "socket closed" when its
/// own reader task finishes, which may be after it has already served the
/// logout — that marker's position says nothing about the client's order.
fn last_sent(log: &[Ev]) -> Option<&Ev> {
    log.iter()
        .rev()
        .find(|e| !matches!(e, Ev::CtlClosed | Ev::VidClosed | Ev::Ctl(_) | Ev::Vid(_)))
}

/// capture:298-301.
async fn logout(State(f): State<Fake>, h: HeaderMap) -> StatusCode {
    f.push(Ev::Logout(authed(&h)));
    StatusCode::OK
}

/// capture:183-192: `wss://ip:port/`, subprotocol `lws-dvc-protocol`.
async fn socket(State(f): State<Fake>, h: HeaderMap, up: WebSocketUpgrade) -> Response {
    f.push(Ev::WsOpen {
        protocol: header(&h, "sec-websocket-protocol"),
        origin: header(&h, "origin"),
    });
    up.protocols(["lws-dvc-protocol"])
        .on_upgrade(move |mut ws| async move {
            // The first packet says which of the two sockets this is
            // (capture:39: 4 = video, 3 = control).
            let Some(first) = raw(&mut ws).await else {
                return;
            };
            if first.get(12) == Some(&4) {
                f.push(Ev::Vid(first.clone()));
                video(&f, &mut ws, &first).await;
                f.push(Ev::VidClosed);
            } else {
                f.push(Ev::Ctl(first.clone()));
                control(&f, &mut ws, &first).await;
                f.push(Ev::CtlClosed);
            }
        })
}

async fn say(ws: &mut WebSocket, bytes: &[u8]) -> bool {
    ws.send(Message::Binary(bytes.to_vec().into()))
        .await
        .is_ok()
}

/// The next data message; `None` when the client is gone.
async fn raw(ws: &mut WebSocket) -> Option<Vec<u8>> {
    loop {
        match ws.recv().await? {
            Ok(Message::Binary(b)) => return Some(b.to_vec()),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

async fn hear_ctl(f: &Fake, ws: &mut WebSocket) -> Option<Vec<u8>> {
    let b = raw(ws).await?;
    f.push(Ev::Ctl(b.clone()));
    Some(b)
}

async fn control(f: &Fake, ws: &mut WebSocket, first: &[u8]) {
    // capture:144.
    if first != setup(false) {
        f.violation(format!("control setup {}", hex(first)));
    }
    // carlo test:93: the setup answer names the protocol version.
    let version = if f.mode == Mode::Legacy { 40 } else { 41 };
    let mut answer = vec![2, version];
    answer.resize(56, 0);
    if f.mode == Mode::BadSetup {
        say(ws, b"HTTP\0\0\0\x08").await;
    } else {
        say(ws, &apcp(0x8100, &answer, 0x104)).await;
    }

    // capture:149-150: the login, with the one-time credentials.
    let Some(login) = hear_ctl(f, ws).await else {
        return;
    };
    let legacy = f.mode == Mode::Legacy;
    // The nonce sits five bytes before the credentials (capture:51, 56).
    let nonce_at = if legacy {
        8 + 194 + 8 + 2
    } else {
        8 + 8 + 8 + 2
    };
    let nonce = login
        .get(nonce_at..nonce_at + 4)
        .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
        .unwrap_or(0);
    let known = login == login_packet(TEMP_USER, TEMP_PASS, nonce, legacy);
    if !known {
        f.violation("console login is not carlo's packet for the one-time credentials");
    }
    *f.nonce.lock().unwrap() = Some(nonce);
    let status = match f.mode {
        Mode::LoginStatus(s) => s,
        // carlo test:119: a refusal that is not "busy".
        _ if !known => 0x23,
        _ => 0,
    };
    // capture:152-158: status at packet[8], the BMC's nonce at packet[12].
    // carlo test:94: 107 payload bytes.
    let mut body = vec![0u8; 107];
    body[0] = status;
    body[4..8].copy_from_slice(&APPLIANCE.to_be_bytes());
    let mut reply = avsp(0x8305, &body);
    if status == 0 {
        // capture:258-260: the session's number. In the same websocket
        // message as the login answer: a message may hold several packets
        // (capture:73-90).
        reply.extend_from_slice(&apcp(0x8102, &SESSION_ID.to_be_bytes(), 0));
    }
    say(ws, &reply).await;

    let last = start_sequence().pop().unwrap();
    while let Some(message) = hear_ctl(f, ws).await {
        if status != 0 || message != last {
            continue;
        }
        if f.depth_on_control {
            say(ws, &f.stream[0]).await;
        }
        f.armed.send_replace(true);
        match f.mode {
            Mode::Kill => {
                say(ws, &avsp8(0x8301, &[])).await;
            }
            Mode::Drop => return,
            _ => {}
        }
    }
}

async fn video(f: &Fake, ws: &mut WebSocket, first: &[u8]) {
    // capture:162.
    if first != setup(true) {
        f.violation(format!("video setup {}", hex(first)));
    }
    let mut answer = vec![2, 41];
    answer.resize(56, 0);
    say(ws, &apcp(0x8100, &answer, 0x104)).await;

    // capture:166: both nonces attach the video to the control session.
    let Some(attach) = raw(ws).await else {
        return;
    };
    f.push(Ev::Vid(attach.clone()));
    let nonce = f.nonce.lock().unwrap().unwrap_or(0);
    let mut want = nonce.to_be_bytes().to_vec();
    want.extend_from_slice(&APPLIANCE.to_be_bytes());
    let attached = attach == avsp(1, &want);
    if !attached {
        f.violation(format!("video attach {}", hex(&attach)));
    }

    // Video flows once the control socket asked for it (capture:167-171).
    let mut armed = f.armed.subscribe();
    let _ = armed.wait_for(|a| *a).await;

    let mut unacked = 0usize;
    if attached && !matches!(f.mode, Mode::Silent | Mode::Kill | Mode::Drop) {
        let skip = usize::from(f.depth_on_control);
        for packet in f.stream.iter().skip(skip) {
            // The window: no eleventh packet until the client acknowledged.
            while is_video(packet) && unacked == WINDOW {
                let Some(message) = raw(ws).await else {
                    return;
                };
                f.push(Ev::Vid(message.clone()));
                on_ack(f, &message, &mut unacked);
            }
            let sent = if f.chop && packet.len() > 12 {
                say(ws, &packet[..5]).await && say(ws, &packet[5..]).await
            } else {
                say(ws, packet).await
            };
            if !sent {
                return;
            }
            if is_video(packet) {
                unacked += 1;
                f.push(Ev::Sent);
            }
        }
    }
    while let Some(message) = raw(ws).await {
        f.push(Ev::Vid(message.clone()));
        on_ack(f, &message, &mut unacked);
    }
}

/// capture:226-229: AVSP kind 0 on the video socket, count in the first
/// payload byte.
fn on_ack(f: &Fake, message: &[u8], unacked: &mut usize) {
    if message.len() != 16 || message[..8] != avsp8(0, &[])[..8] {
        f.violation(format!("on the video socket: {}", hex(message)));
        return;
    }
    let count = usize::from(message[8]);
    if count == 0 || count > *unacked {
        f.violation(format!("acknowledged {count} of {unacked} packets"));
        return;
    }
    *unacked -= count;
}

async fn start(
    mode: Mode,
    corpus: Option<&str>,
    depth_on_control: bool,
    chop: bool,
) -> (FakeBmc, Fake, Option<Stream>) {
    let stream = corpus.map(stream);
    let state = Fake {
        mode,
        stream: Arc::new(
            stream
                .as_ref()
                .map(|s| s.packets.clone())
                .unwrap_or_default(),
        ),
        depth_on_control,
        chop,
        log: Arc::default(),
        nonce: Arc::default(),
        armed: Arc::new(watch::channel(false).0),
    };
    let router = Router::new()
        .route("/data/login", post(login))
        .route("/data/logout", get(logout))
        .route("/session", get(session))
        .route("/", get(socket))
        .layer(axum::middleware::from_fn_with_state(state.clone(), record))
        .with_state(state.clone());
    (FakeBmc::start(router).await, state, stream)
}

const BIG: &str = "large/d15-640x480";

async fn fake(mode: Mode) -> (FakeBmc, Fake, Stream) {
    let (bmc, fake, stream) = start(mode, Some(BIG), false, false).await;
    (bmc, fake, stream.unwrap())
}

fn creds() -> Credentials {
    Credentials::new(USER, PASS)
}

async fn open(bmc: &FakeBmc) -> Console {
    Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap()
}

async fn next(console: &mut Console, within: Duration) -> Event {
    tokio::time::timeout(within, console.events.recv())
        .await
        .expect("an event in time")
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
        let e = next(console, Duration::from_secs(30)).await;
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
async fn settle() {
    tokio::time::sleep(Duration::from_millis(250)).await;
}

/// Waits until the fake's log satisfies `done`.
async fn wait_for(fake: &Fake, what: &str, done: impl Fn(&Fake) -> bool) {
    for _ in 0..200 {
        if done(fake) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the fake never saw: {what}\n{:?}", fake.events());
}

async fn all_sent(fake: &Fake) {
    let want = fake.stream.iter().filter(|p| is_video(p)).count();
    wait_for(fake, "all video sent", |f| {
        f.count(|e| *e == Ev::Sent) == want
    })
    .await;
    settle().await;
}

/// Opens a console and waits until the whole picture stream arrived.
async fn live(bmc: &FakeBmc, fake: &Fake) -> Console {
    let mut console = open(bmc).await;
    until(&mut console, is_live).await;
    all_sent(fake).await;
    console
}

async fn send(console: &Console, inputs: impl IntoIterator<Item = Input>) {
    for input in inputs {
        console.input.send(input).await.unwrap();
    }
    settle().await;
}

fn key(usage: u8, down: bool) -> Input {
    Input::Key { usage, down }
}

// ---- tests ------------------------------------------------------------------

#[tokio::test]
async fn console_goes_live_with_carlos_handshake_and_leaves_cleanly() {
    let (bmc, fake, want) = fake(Mode::Free).await;
    let mut console = open(&bmc).await;
    let seen = until(&mut console, is_live).await;
    assert!(seen.contains(&Event::Access(Access::Full)), "{seen:?}");
    assert!(
        seen.contains(&Event::Phase(Phase::WaitingForVideo)),
        "{seen:?}"
    );
    all_sent(&fake).await;

    // The picture is the reference decoder's, pixel for pixel.
    assert_picture(&console, &want);

    // Web side: one login, then the three queries in carlo's order
    // (capture:132-143), each with cookie and token.
    let log = fake.events();
    let web: Vec<&Ev> = log
        .iter()
        .filter(|e| matches!(e, Ev::Login { .. } | Ev::Session(..) | Ev::Logout(_)))
        .collect();
    assert_eq!(
        web,
        [
            &Ev::Login {
                user: USER.into(),
                password: PASS.into()
            },
            &Ev::Session("getSsnVar=aimSession,accessConsoleRedirection".into(), true),
            &Ev::Session(
                "aimGetIntProp=rp_int_apcp_port,vkvm_bool_enabled".into(),
                true
            ),
            &Ev::Session("setTempCredential=4".into(), true),
        ]
    );
    // Both sockets ask for the vendor's subprotocol.
    let opens: Vec<&Ev> = log
        .iter()
        .filter(|e| matches!(e, Ev::WsOpen { .. }))
        .collect();
    let open = Ev::WsOpen {
        protocol: "lws-dvc-protocol".into(),
        origin: bmc.target().base_url(),
    };
    assert_eq!(opens, [&open, &open]);

    // Control socket, byte for byte (capture:144-171). The fake checked the
    // login packet against carlo's layout for the one-time credentials.
    let ctl = fake.ctl();
    assert_eq!(ctl[0], setup(false));
    assert_eq!(ctl[1][..8], avsp(0x104, &[0; 41])[..8], "2.41 login");
    assert_eq!(ctl[2], apcp(0x102, &[0; 4], 0));
    assert_eq!(ctl[3], avsp8(0x208, &[1]));
    assert_eq!(ctl[4..], start_sequence());
    // Video socket: setup, then the attach with both nonces.
    let nonce = fake.nonce.lock().unwrap().unwrap();
    let mut both = nonce.to_be_bytes().to_vec();
    both.extend_from_slice(&APPLIANCE.to_be_bytes());
    assert_eq!(fake.vid(), [setup(true), avsp(1, &both)]);
    // The video socket opens after the control login (capture:160-161) and
    // the start sequence follows the attach (capture:166-171).
    let at = |e: Ev| fake.position(|x| *x == e).unwrap();
    assert!(at(Ev::Ctl(avsp8(0x208, &[1]))) < at(Ev::Vid(setup(true))));
    // The start sequence is sent after the attach, but on the OTHER socket:
    // the fake reads the two sockets in separate tasks, so their relative
    // order in its log is not evidence (it differed on Windows). What can be
    // shown is that both arrived.
    at(Ev::Vid(avsp(1, &both)));
    at(Ev::Ctl(avsp8(0x30e, &[1, 1])));
    // The web password stays on the web side.
    for message in ctl.iter().chain(&fake.vid()) {
        assert!(!message.windows(PASS.len()).any(|w| w == PASS.as_bytes()));
    }
    assert_eq!(
        fake.logouts(),
        0,
        "the web session lives as long as the console"
    );

    assert!(console.leave().await);
    settle().await;
    // capture:281-303: session close with the BMC's number, sockets, logout.
    assert_eq!(fake.ctl().last().unwrap(), &goodbye());
    assert_eq!(fake.ctl().len(), ctl.len() + 1, "nothing else on leave");
    let log = fake.events();
    let pos = |e: &Ev| log.iter().position(|x| x == e).unwrap();
    assert!(pos(&Ev::Ctl(goodbye())) < pos(&Ev::Logout(true)));
    assert!(log.contains(&Ev::CtlClosed) && log.contains(&Ev::VidClosed));
    assert_eq!(fake.logouts(), 1);
    assert_eq!(fake.logins(), 1);
    assert_eq!(fake.violations(), []);
}

#[tokio::test]
async fn long_stream_needs_acknowledgements_and_survives_split_messages() {
    // 25 video packets and 3 colour-depth changes, every packet cut in two
    // websocket messages. The fake stops at ten unacknowledged packets.
    let (bmc, fake, want) = start(Mode::Free, Some("switch/7"), false, true).await;
    let want = want.unwrap();
    let console = live(&bmc, &fake).await;
    assert_eq!(fake.count(|e| *e == Ev::Sent), 25);
    assert_picture(&console, &want);
    // Two full windows acknowledged, on the video socket, nothing more yet.
    assert_eq!(fake.vid()[2..], [video_ack(10), video_ack(10)]);
    assert!(!fake.ctl().contains(&video_ack(10)));

    // Asking for a full picture acknowledges the rest first (capture:245-247).
    let before = fake.ctl().len();
    send(&console, [Input::RequestFullFrame]).await;
    assert_eq!(fake.vid()[4..], [video_ack(5)]);
    assert_eq!(fake.ctl()[before..], [avsp8(0x301, &[])]);

    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.violations(), []);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn colour_depth_on_the_control_socket_and_the_other_video_magic() {
    // capture:269-271: the colour depth may arrive as a control packet.
    let (bmc, fake, want) = start(Mode::Free, Some("switch/7"), true, false).await;
    let console = live(&bmc, &fake).await;
    assert_picture(&console, &want.unwrap());
    assert!(console.leave().await);
    assert_eq!(fake.violations(), []);

    // capture:262: "VID " is video too. Eight packets: no acknowledgement
    // is due yet, and none may be made up.
    let (bmc, fake, want) =
        start(Mode::Free, Some("clean/d15/vid-space-magic"), false, false).await;
    let console = live(&bmc, &fake).await;
    assert_picture(&console, &want.unwrap());
    assert_eq!(fake.vid().len(), 2, "setup and attach only");
    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.violations(), []);
}

#[tokio::test]
async fn keys_arrive_as_carlos_bytes() {
    let (bmc, fake, _) = fake(Mode::Free).await;
    let mut console = live(&bmc, &fake).await;
    let before = fake.ctl().len();

    send(
        &console,
        [
            key(usage::ENTER, true),
            key(usage::ENTER, false),
            key(usage::LEFT_SHIFT, true),
            key(usage::A, true),
            key(usage::A, false),
            key(usage::LEFT_SHIFT, false),
            // Outside what the protocol carries (capture:205-206): dropped.
            key(0x00, true),
            key(0x03, true),
            key(0x74, true),
            key(0xDF, true),
            key(0xE8, true),
            key(0xFF, true),
            // The edges of what it does carry.
            key(0x73, true),
            key(0xE7, true),
        ],
    )
    .await;
    let got: Vec<String> = fake.ctl()[before..].iter().map(|m| hex(m)).collect();
    assert_eq!(
        got,
        [
            // carlo test:23-24, literally.
            "42454546020000100000002800000000",
            "42454546020000100001002800000000",
            "4245454602000010000000e100000000",
            "42454546020000100000000400000000",
            "42454546020000100001000400000000",
            "4245454602000010000100e100000000",
            "42454546020000100000007300000000",
            "4245454602000010000000e700000000",
        ]
    );
    // The fake's own builder (capture:60-61) agrees with carlo's vectors.
    assert_eq!(got[0], hex(&keyboard(0x28, true)));
    assert_eq!(got[1], hex(&keyboard(0x28, false)));
    // Each press that was written is reported once; the ones the protocol
    // does not carry are not reported as sent.
    assert_eq!(
        keys_sent(&mut console),
        [usage::ENTER, usage::LEFT_SHIFT, usage::A, 0x73, 0xE7]
    );

    assert!(console.leave().await);
    settle().await;
    // The two keys still held go up before the goodbye.
    assert_eq!(
        fake.ctl()[before + 8..],
        [keyboard(0x73, false), keyboard(0xE7, false), goodbye()]
    );
    assert_eq!(fake.violations(), []);
}

#[tokio::test]
async fn pointer_arrives_as_carlos_bytes() {
    let (bmc, fake, want) = fake(Mode::Free).await;
    assert_eq!((want.width, want.height), (640, 480));
    let console = live(&bmc, &fake).await;
    let before = fake.ctl().len();

    let pointer = |x, y, buttons, wheel| Input::Pointer {
        x,
        y,
        buttons,
        wheel,
    };
    send(
        &console,
        [
            pointer(561, 327, buttons::LEFT, 0),
            pointer(561, 326, 0, -1),
            pointer(3, 4, buttons::RIGHT | buttons::MIDDLE, 1),
            // Outside the picture: clamped to its last pixel (capture:67-68);
            // only the three button bits travel (capture:70).
            pointer(9999, 9999, 0xFF, 0),
        ],
    )
    .await;
    let got: Vec<String> = fake.ctl()[before..].iter().map(|m| hex(m)).collect();
    assert_eq!(
        got,
        [
            // carlo test:25-28, literally.
            "42454546020100100001023101470000",
            "4245454602010010000002310146ffff",
            "42454546020100100006000300040001",
            "42454546020100100007027f01df0000",
        ]
    );
    assert_eq!(got[0], hex(&mouse(1, 561, 327, 0)));

    // Focus lost: buttons up where the pointer is (capture:231-235).
    send(&console, [Input::ReleaseAll]).await;
    assert_eq!(fake.ctl()[before + 4..], [mouse(0, 639, 479, 0)]);

    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.ctl()[before + 5..], [mouse(0, 639, 479, 0), goodbye()]);
    assert_eq!(fake.violations(), []);
}

/// Ctrl and A held, left button down.
async fn hold(console: &Console) {
    send(
        console,
        [
            key(usage::LEFT_CTRL, true),
            key(usage::A, true),
            Input::Pointer {
                x: 10,
                y: 20,
                buttons: buttons::LEFT,
                wheel: 0,
            },
        ],
    )
    .await;
}

/// What must follow `hold` when the session ends: keys up in press order,
/// buttons up, session close.
fn farewell() -> Vec<Vec<u8>> {
    vec![
        keyboard(usage::LEFT_CTRL, false),
        keyboard(usage::A, false),
        mouse(0, 10, 20, 0),
        goodbye(),
    ]
}

#[tokio::test]
async fn leaving_releases_what_is_held_and_says_goodbye() {
    let (bmc, fake, _) = fake(Mode::Free).await;
    let console = live(&bmc, &fake).await;
    hold(&console).await;
    let before = fake.ctl().len();

    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.ctl()[before..], farewell());
    let log = fake.events();
    assert!(log.contains(&Ev::CtlClosed) && log.contains(&Ev::VidClosed));
    assert_eq!(last_sent(&log), Some(&Ev::Logout(true)), "{log:?}");
    assert_eq!(fake.logouts(), 1);
    assert_eq!(fake.violations(), []);
}

#[tokio::test]
async fn a_dropped_handle_still_releases_and_says_goodbye() {
    let (bmc, fake, _) = fake(Mode::Free).await;
    let console = live(&bmc, &fake).await;
    hold(&console).await;
    let before = fake.ctl().len();

    drop(console);
    wait_for(&fake, "logout", |f| f.logouts() == 1).await;
    assert_eq!(fake.ctl()[before..], farewell());
    let log = fake.events();
    assert!(log.contains(&Ev::CtlClosed) && log.contains(&Ev::VidClosed));
    assert_eq!(last_sent(&log), Some(&Ev::Logout(true)));
    assert_eq!(fake.violations(), []);
}

#[tokio::test]
async fn release_all_releases_once() {
    let (bmc, fake, _) = fake(Mode::Free).await;
    let console = live(&bmc, &fake).await;
    hold(&console).await;
    let before = fake.ctl().len();

    send(&console, [Input::ReleaseAll]).await;
    let mut want = farewell();
    let bye = want.pop().unwrap();
    assert_eq!(fake.ctl()[before..], want);

    // Nothing is held any more: leaving sends no second key-up.
    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.ctl()[before + 3..], [mouse(0, 10, 20, 0), bye]);
}

#[tokio::test]
async fn heartbeat_goes_out_on_the_control_socket() {
    let (bmc, fake, _) = fake(Mode::Free).await;
    let console = live(&bmc, &fake).await;
    let before = fake.ctl().len();
    // capture:252-254: every five seconds.
    tokio::time::sleep(Duration::from_millis(5600)).await;
    assert_eq!(fake.ctl()[before..], [apcp(0x400, &[0; 8], 0)]);
    assert_eq!(fake.vid().len(), 2, "nothing on the video socket");
    assert!(console.leave().await);
}

#[tokio::test]
async fn input_before_the_first_picture() {
    let (bmc, fake, _) = fake(Mode::Silent).await;
    let console = open(&bmc).await;
    wait_for(&fake, "start sequence", |f| f.ctl().len() == 9).await;
    send(
        &console,
        [
            // No picture, so no size to scale by: nowhere to point.
            Input::Pointer {
                x: 1,
                y: 1,
                buttons: buttons::LEFT,
                wheel: 0,
            },
            key(usage::A, true),
        ],
    )
    .await;
    assert_eq!(fake.ctl()[9..], [keyboard(usage::A, true)]);
    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.ctl()[10..], [keyboard(usage::A, false), goodbye()]);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn older_firmware_gets_the_older_login_packet() {
    let (bmc, fake, want) = fake(Mode::Legacy).await;
    let console = live(&bmc, &fake).await;
    assert_picture(&console, &want);
    let login = &fake.ctl()[1];
    // capture:54-57: fixed 96-byte fields, kind 0x102.
    assert_eq!(login.len(), 217);
    assert_eq!(login[..8], avsp(0x102, &[0; 209])[..8]);
    assert!(console.leave().await);
    // The fake compared the whole packet with carlo's layout.
    assert_eq!(fake.violations(), []);
}

async fn refused(mode: Mode) -> (Fake, bmcview_driver_api::Error) {
    let (bmc, fake, _) = fake(mode).await;
    let error = match Plugin.open_console(&bmc.target(), &creds(), None).await {
        Ok(_) => panic!("a console despite {:?}", fake.events()),
        Err(e) => e,
    };
    settle().await;
    let text = format!("{error} {error:?}");
    for secret in [PASS, TEMP_PASS, ST2, "web-session-1"] {
        assert!(!text.contains(secret), "{text}");
    }
    (fake, error)
}

#[tokio::test]
async fn a_refused_login_is_tried_once_and_reported_without_the_password() {
    for mode in [Mode::WebRefused, Mode::WebUnauthorized] {
        let (fake, error) = refused(mode).await;
        assert_eq!(error.kind, ErrorKind::AuthFailed, "{error}");
        assert_eq!(fake.logins(), 1);
        assert_eq!(
            fake.count(|e| matches!(e, Ev::Http(..))),
            1,
            "{:?}",
            fake.events()
        );
        assert_eq!(fake.ws_opens(), 0);
    }
}

#[tokio::test]
async fn a_login_that_says_ok_without_a_session_is_an_error() {
    // The BMC says "0" but hands out no cookie: nothing was logged in.
    let (fake, error) = refused(Mode::NoCookie).await;
    assert_eq!(error.kind, ErrorKind::Protocol, "{error}");
    assert_eq!(
        (fake.logins(), fake.ws_opens(), fake.sessions("")),
        (1, 0, 0)
    );

    // A cookie but no token: the half-made session is ended.
    let (fake, error) = refused(Mode::NoToken).await;
    assert_eq!(error.kind, ErrorKind::Protocol, "{error}");
    assert_eq!(
        (fake.logins(), fake.ws_opens(), fake.sessions("")),
        (1, 0, 0)
    );
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn console_switched_off_or_not_allowed() {
    let (fake, error) = refused(Mode::ConsoleOff).await;
    assert_eq!(error.kind, ErrorKind::DisabledOnBmc, "{error}");
    assert_eq!(fake.sessions("setTempCredential"), 0);
    assert_eq!(fake.ws_opens(), 0);
    assert_eq!(last_sent(&fake.events()), Some(&Ev::Logout(true)));
    assert_eq!((fake.logins(), fake.logouts()), (1, 1));

    let (fake, error) = refused(Mode::NoPrivilege).await;
    assert_eq!(error.kind, ErrorKind::AccessDenied, "{error}");
    assert_eq!(fake.sessions("aimGetIntProp"), 0);
    assert_eq!(fake.sessions("setTempCredential"), 0);
    assert_eq!(fake.ws_opens(), 0);
    assert_eq!((fake.logins(), fake.logouts()), (1, 1));
}

#[tokio::test]
async fn a_held_console_is_busy_and_the_web_session_is_ended() {
    // capture:154-155: the statuses that mean "another session".
    for status in [4, 5, 7, 8, 12, 13] {
        let (fake, error) = refused(Mode::LoginStatus(status)).await;
        assert_eq!(error.kind, ErrorKind::Busy, "status {status}: {error}");
        // Setup and login, nothing after: no session to close.
        assert_eq!(fake.ctl().len(), 2);
        assert_eq!(fake.ws_opens(), 1, "no video socket");
        let log = fake.events();
        assert!(log.contains(&Ev::CtlClosed));
        assert_eq!(last_sent(&log), Some(&Ev::Logout(true)));
        assert_eq!((fake.logins(), fake.logouts()), (1, 1));
    }
    // carlo test:119: any other status is a refusal, not "busy".
    let (fake, error) = refused(Mode::LoginStatus(0x23)).await;
    assert_eq!(error.kind, ErrorKind::Protocol, "{error}");
    assert!(error.to_string().contains("35"), "{error}");
    assert_eq!(fake.ctl().len(), 2);
    assert_eq!((fake.logins(), fake.logouts()), (1, 1));
}

#[tokio::test]
async fn a_wrong_setup_answer_ends_everything() {
    let (fake, error) = refused(Mode::BadSetup).await;
    assert_eq!(error.kind, ErrorKind::Protocol, "{error}");
    assert_eq!(
        fake.ctl(),
        [setup(false)],
        "no credentials after a bad answer"
    );
    assert!(fake.events().contains(&Ev::CtlClosed));
    assert_eq!((fake.logins(), fake.logouts()), (1, 1));
}

#[tokio::test]
async fn no_picture_is_a_timeout_with_a_clean_exit() {
    let (bmc, fake, _) = fake(Mode::Silent).await;
    let mut console = open(&bmc).await;
    let clock = fast_clock(FAST);
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    drop(clock);
    assert!(!seen.iter().any(is_live), "{seen:?}");
    match seen.last() {
        Some(Event::Ended(EndReason::Failed(e))) => assert_eq!(e.kind, ErrorKind::Timeout),
        other => panic!("{other:?}"),
    }
    settle().await;
    assert_eq!(fake.ctl().last(), Some(&goodbye()));
    let log = fake.events();
    assert!(log.contains(&Ev::CtlClosed) && log.contains(&Ev::VidClosed));
    assert_eq!(last_sent(&log), Some(&Ev::Logout(true)));
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn the_bmc_ending_the_session_is_reported_and_logged_out() {
    // capture:267-268.
    let (bmc, fake, _) = fake(Mode::Kill).await;
    let mut console = open(&bmc).await;
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    assert_eq!(seen.last(), Some(&Event::Ended(EndReason::ClosedByBmc)));
    wait_for(&fake, "logout", |f| f.logouts() == 1).await;
    assert!(fake.events().contains(&Ev::VidClosed));

    // The control socket just goes away.
    let (bmc, fake, _) = self::fake(Mode::Drop).await;
    let mut console = open(&bmc).await;
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    assert_eq!(seen.last(), Some(&Event::Ended(EndReason::ClosedByBmc)));
    wait_for(&fake, "logout", |f| f.logouts() == 1).await;
    assert!(fake.events().contains(&Ev::VidClosed));
    assert!(!fake.ctl().contains(&goodbye()), "nowhere to send it");
    assert_eq!(fake.logins(), 1);
}
