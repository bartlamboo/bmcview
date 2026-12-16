//! The console against a fake BMC over real TLS and a real websocket. Every
//! assertion is on what the fake **received**, in order — not on what the
//! driver reports about itself.

use crate::support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_api::{
    Access, Console, Credentials, Driver, EndReason, ErrorKind, Event, Input, Phase, buttons,
};
use bmcview_driver_supermicro_aten::Plugin;
use bmcview_kit::keys::usage;
use bmcview_kit::testkit::FakeBmc;

const USER: &str = "operator";
const PASS: &str = "correct horse";
const SID: &str = "sidsidsid123";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Plays the recorded pictures, one per request.
    Recorded,
    /// The host shows nothing: every answer is an empty rectangle.
    NoSignal,
    /// The web login is refused.
    RefuseLogin,
    /// No free console session.
    Busy,
    /// The console answers the authentication with this result.
    AuthResult(u32),
    /// ServerInit says video is switched off.
    VideoOff,
    /// A message type this protocol does not have.
    UnknownMessage,
    /// The BMC closes the websocket after the first picture.
    Hangup,
    /// The recorded pictures, then this many answers without one, then the
    /// recorded pictures again.
    Lost(usize),
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    /// The login form body.
    Login(String),
    /// The `Cookie` header of the logout.
    Logout(String),
    WsOpen {
        cookie: String,
        protocol: String,
        origin: String,
    },
    /// A picture went out (index into the recording).
    Frame(usize),
    /// Everything the client sent except picture requests.
    Got(Vec<u8>),
    Request(Vec<u8>),
    /// The client sent a websocket close frame.
    CloseFrame,
    /// The connection ended without one.
    Dropped,
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    log: Arc<Mutex<Vec<Ev>>>,
    rects: Arc<Vec<Vec<u8>>>,
}

impl Fake {
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
    fn events(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    fn got(&self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Got(b) => Some(b),
                _ => None,
            })
            .collect()
    }
    fn requests(&self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Request(b) => Some(b),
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

async fn login(State(f): State<Fake>, body: String) -> Response {
    f.push(Ev::Login(body.clone()));
    // A refusal looks like a success without the cookie.
    if f.mode == Mode::RefuseLogin || body != "name=operator&pwd=correct+horse" {
        return (StatusCode::OK, "<html>login</html>").into_response();
    }
    (
        StatusCode::OK,
        [("set-cookie", format!("SID={SID}; path=/"))],
        "<html>ok</html>",
    )
        .into_response()
}

async fn logout(State(f): State<Fake>, h: HeaderMap) -> StatusCode {
    f.push(Ev::Logout(header(&h, "cookie")));
    StatusCode::OK
}

async fn socket(State(f): State<Fake>, h: HeaderMap, up: WebSocketUpgrade) -> Response {
    f.push(Ev::WsOpen {
        cookie: header(&h, "cookie"),
        protocol: header(&h, "sec-websocket-protocol"),
        origin: header(&h, "origin"),
    });
    if f.mode == Mode::Busy {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if header(&h, "cookie") != format!("SID={SID}") {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Like the real BMC: the answer names no subprotocol.
    up.on_upgrade(move |ws| async move { serve(&f, ws).await })
}

/// Sends bytes the way the BMC does: a long message is cut into websocket
/// frames of 65504 bytes.
async fn say(ws: &mut WebSocket, bytes: &[u8]) -> bool {
    for piece in bytes.chunks(65504) {
        if ws
            .send(Message::Binary(piece.to_vec().into()))
            .await
            .is_err()
        {
            return false;
        }
    }
    true
}

/// The next data message; `None` when the client is gone.
async fn hear(f: &Fake, ws: &mut WebSocket) -> Option<Vec<u8>> {
    loop {
        match ws.recv().await {
            Some(Ok(Message::Binary(b))) => {
                let b = b.to_vec();
                if b.first() == Some(&3) {
                    f.push(Ev::Request(b.clone()));
                } else {
                    f.push(Ev::Got(b.clone()));
                }
                return Some(b);
            }
            Some(Ok(Message::Close(_))) => {
                f.push(Ev::CloseFrame);
                return None;
            }
            None | Some(Err(_)) => {
                f.push(Ev::Dropped);
                return None;
            }
            Some(Ok(_)) => {}
        }
    }
}

fn empty_rect() -> Vec<u8> {
    let mut m = vec![0, 0, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(&1024u16.to_be_bytes());
    m.extend_from_slice(&768u16.to_be_bytes());
    m.extend_from_slice(&87i32.to_be_bytes());
    m.extend_from_slice(&[0; 8]);
    m
}

/// What a real BMC answers while its host shows no picture: no data, and
/// -640 by -480 as the size.
fn lost_rect() -> Vec<u8> {
    let mut m = vec![0, 0, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(&0xFD80u16.to_be_bytes());
    m.extend_from_slice(&0xFE20u16.to_be_bytes());
    m.extend_from_slice(&87i32.to_be_bytes());
    m.extend_from_slice(&[0; 8]);
    m
}

/// The messages a real BMC sends around its pictures, plus the ones only
/// its viewer's source knows: text (57), cursor (4), type 22, mouse mode
/// (55, three bytes) and bell (2).
fn chatter() -> Vec<u8> {
    let mut m = vec![57, 0, 0, 0, 1, 0, 0, 0, 3];
    m.extend_from_slice(&[b'x'; 256]);
    m.push(4);
    m.extend_from_slice(&[0; 20]);
    m.extend_from_slice(&[22, 1]);
    m.extend_from_slice(&[55, 0, 1, 0]);
    m.push(2);
    m
}

async fn serve(f: &Fake, mut ws: WebSocket) {
    say(&mut ws, b"RFB 055.008\n").await;
    hear(f, &mut ws).await;
    say(&mut ws, &[2, 2, 16]).await;
    hear(f, &mut ws).await;
    say(&mut ws, &[0x5A; 24]).await;
    hear(f, &mut ws).await;
    if let Mode::AuthResult(result) = f.mode {
        say(&mut ws, &result.to_be_bytes()).await;
        hear(f, &mut ws).await;
        return;
    }
    say(&mut ws, &[0, 0, 0, 0]).await;
    hear(f, &mut ws).await;
    // A placeholder size, as the real BMC sends, then name and extension.
    let mut init = vec![0x01, 0xE0, 0x02, 0x80];
    init.extend_from_slice(&[0; 16]);
    init.extend_from_slice(&[0, 0, 0, 4]);
    init.extend_from_slice(b"fake");
    let video = u8::from(f.mode != Mode::VideoOff);
    init.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9, video, 1, 1, 1]);
    say(&mut ws, &init).await;
    if f.mode == Mode::UnknownMessage {
        say(&mut ws, &[99, 1, 2, 3]).await;
    }

    let mut next = 0;
    while let Some(m) = hear(f, &mut ws).await {
        if m.first() != Some(&3) {
            continue;
        }
        if f.mode == Mode::Recorded && next < f.rects.len() {
            let mut update = if next == 0 { chatter() } else { Vec::new() };
            update.extend_from_slice(&[0, 0, 0, 1]);
            update.extend_from_slice(&f.rects[next]);
            say(&mut ws, &update).await;
            f.push(Ev::Frame(next));
            next += 1;
        } else if let Mode::Lost(empties) = f.mode
            && next < 2 * f.rects.len() + empties
        {
            let count = f.rects.len();
            if (count..count + empties).contains(&next) {
                say(&mut ws, &lost_rect()).await;
            } else {
                let mut update = vec![0, 0, 0, 1];
                update.extend_from_slice(&f.rects[next % (count + empties)]);
                say(&mut ws, &update).await;
            }
            f.push(Ev::Frame(next));
            next += 1;
        } else if matches!(f.mode, Mode::Lost(_)) {
            // An unchanged picture is not answered at all here.
        } else if f.mode == Mode::Hangup && next == 0 {
            let mut update = vec![0, 0, 0, 1];
            update.extend_from_slice(&f.rects[0]);
            say(&mut ws, &update).await;
            next += 1;
        } else if f.mode == Mode::Hangup {
            return;
        } else {
            say(&mut ws, &empty_rect()).await;
        }
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/supermicro-aten")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The recording's rectangles as they were on the wire: header and payload.
fn recorded(limit: usize) -> Vec<Vec<u8>> {
    let data = fixture("live-console.rects");
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() && out.len() < limit {
        let length = u32::from_be_bytes(data[at + 16..at + 20].try_into().unwrap()) as usize;
        out.push(data[at..at + 20 + length].to_vec());
        at += 20 + length;
    }
    out
}

async fn fake_with(mode: Mode, rects: Vec<Vec<u8>>) -> (FakeBmc, Fake) {
    let state = Fake {
        mode,
        log: Arc::default(),
        rects: Arc::new(rects),
    };
    let router = Router::new()
        .route("/cgi/login.cgi", post(login))
        .route("/cgi/logout.cgi", get(logout))
        .route("/", get(socket))
        .with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

async fn fake(mode: Mode) -> (FakeBmc, Fake) {
    fake_with(mode, recorded(3)).await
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
async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

async fn wait_for(fake: &Fake, what: &str, f: impl Fn(&Ev) -> bool) {
    for _ in 0..600 {
        if fake.count(&f) > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the fake never saw {what}: {:?}", fake.events().len());
}

fn key(usage: u8, down: bool) -> Vec<u8> {
    let mut m = vec![4, 0, u8::from(down), 0, 0, 0, 0, 0, usage];
    m.extend_from_slice(&[0; 9]);
    m
}

fn pointer(mask: u8, x: u16, y: u16) -> Vec<u8> {
    let mut m = vec![5, 0, mask];
    m.extend_from_slice(&x.to_be_bytes());
    m.extend_from_slice(&y.to_be_bytes());
    m.extend_from_slice(&[0; 11]);
    m
}

/// The last request on the web side. What the websocket task noted (close
/// frame, bytes it read) is left out: the fake writes those from another
/// task, possibly after it has already served the logout, so their position
/// relative to the logout is not evidence.
fn last_sent(log: &[Ev]) -> Option<&Ev> {
    log.iter()
        .rev()
        .find(|e| matches!(e, Ev::Login(_) | Ev::Logout(_) | Ev::WsOpen { .. }))
}

#[tokio::test]
async fn handshake_is_the_documented_one_and_leave_logs_out() {
    let (bmc, fake) = fake(Mode::Recorded).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, is_live).await;
    assert!(seen.contains(&Event::Access(Access::Full)), "{seen:?}");
    settle().await;

    let log = fake.events();
    assert_eq!(log[0], Ev::Login("name=operator&pwd=correct+horse".into()));
    assert_eq!(
        log[1],
        Ev::WsOpen {
            cookie: format!("SID={SID}"),
            // None offered: the real BMC answers without one, and an offer
            // would make that answer a failed upgrade.
            protocol: String::new(),
            origin: format!("https://localhost:{}", bmc.port),
        }
    );
    // Version echo, security type, the 48-byte block, ClientInit, the cursor
    // request; then the first picture request.
    let mut block = [0u8; 48];
    block[..USER.len()].copy_from_slice(USER.as_bytes());
    block[24..24 + PASS.len()].copy_from_slice(PASS.as_bytes());
    assert_eq!(
        log[2..8],
        [
            Ev::Got(b"RFB 055.008\n".to_vec()),
            Ev::Got(vec![16]),
            Ev::Got(block.to_vec()),
            Ev::Got(vec![1]),
            Ev::Got(vec![25]),
            // Whole screen, with the size ServerInit named.
            Ev::Request(vec![3, 0, 0, 0, 0, 0, 0x01, 0xE0, 0x02, 0x80]),
        ]
    );
    // Every later request asks for changes only.
    let requests = fake.requests();
    assert!(requests.len() > 3, "{}", requests.len());
    for request in &requests[1..] {
        assert_eq!(request, &vec![3, 1, 0, 0, 0, 0, 0x01, 0xE0, 0x02, 0x80]);
    }
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 0);

    assert!(console.leave().await);
    settle().await;
    let log = fake.events();
    let closed = fake
        .position(|e| *e == Ev::CloseFrame)
        .expect("close frame");
    let out = fake
        .position(|e| *e == Ev::Logout(format!("SID={SID}")))
        .expect("logged out with the session's cookie");
    // Both happened; their order in the fake's log is not evidence (the
    // close frame is noted by the socket task, the logout by the HTTP task).
    let _ = (out, closed);
    assert_eq!(last_sent(&log), Some(&Ev::Logout(format!("SID={SID}"))));
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
    assert_eq!(fake.count(|e| *e == Ev::Dropped), 0);
    // Nothing but the handshake was sent besides requests.
    assert_eq!(fake.got().len(), 5);
}

#[tokio::test]
async fn recorded_pictures_arrive_pixel_for_pixel() {
    let rects = recorded(usize::MAX);
    let expect = support::parse_expect(&fixture("live-console.expect"));
    assert_eq!(rects.len(), expect.len());
    assert!(expect.iter().all(|e| e.complete));
    let count = rects.len();
    let (bmc, fake) = fake_with(Mode::Recorded, rects).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;

    // The first picture alone, before the fake is given its next request's
    // worth of time, cannot be pinned down; the last one can.
    wait_for(&fake, "the last picture going out", |e| {
        *e == Ev::Frame(count - 1)
    })
    .await;
    // One request per picture, and more after the last: it was consumed.
    let before = fake.requests().len();
    for _ in 0..100 {
        if fake.requests().len() >= before + 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fake.requests().len() >= before + 2);

    let last = expect.last().unwrap();
    let (w, h, pixels) = console.framebuffer.snapshot();
    assert_eq!((w, h), (u32::from(last.width), u32::from(last.height)));
    assert_eq!((w, h), (1024, 768));
    assert!(pixels == last.rgba, "the final picture differs");
    // The recording is not one picture repeated.
    assert!(expect[0].rgba != last.rgba);

    // No session ended on the way: the stream was followed to the end.
    assert!(!console.is_finished());
    assert!(console.leave().await);
}

#[tokio::test]
async fn keys_and_pointer_go_out_as_the_vendor_messages() {
    let (bmc, fake) = fake(Mode::Recorded).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    let handshake = fake.got().len();

    let inputs = [
        Input::Key {
            usage: usage::LEFT_SHIFT,
            down: true,
        },
        Input::Key {
            usage: usage::A,
            down: true,
        },
        Input::Key {
            usage: usage::A,
            down: false,
        },
        Input::Key {
            usage: usage::LEFT_SHIFT,
            down: false,
        },
        Input::Pointer {
            x: 300,
            y: 200,
            buttons: 0,
            wheel: 0,
        },
        // Right and left held; beyond the picture's edge.
        Input::Pointer {
            x: 5000,
            y: 9000,
            buttons: buttons::LEFT | buttons::RIGHT,
            wheel: 0,
        },
        Input::Pointer {
            x: 10,
            y: 20,
            buttons: buttons::MIDDLE,
            wheel: 3,
        },
        Input::Pointer {
            x: 10,
            y: 20,
            buttons: 0,
            wheel: 0,
        },
    ];
    for input in inputs {
        console.input.send(input).await.unwrap();
    }
    settle().await;
    assert_eq!(
        fake.got()[handshake..],
        [
            key(0xE1, true),
            key(0x04, true),
            key(0x04, false),
            key(0xE1, false),
            pointer(0, 300, 200),
            pointer(0b101, 1023, 767),
            pointer(0b010, 10, 20),
            pointer(0, 10, 20),
        ]
    );
    // Each is 18 bytes and a websocket message of its own.
    assert!(fake.got()[handshake..].iter().all(|m| m.len() == 18));
    // Each press that was written is reported once; a release is not.
    assert_eq!(keys_sent(&mut console), [0xE1, 0x04]);
    assert!(console.leave().await);
}

#[tokio::test]
async fn held_keys_and_buttons_are_released_on_leave() {
    let (bmc, fake) = fake(Mode::Recorded).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    let handshake = fake.got().len();
    for input in [
        Input::Key {
            usage: usage::LEFT_CTRL,
            down: true,
        },
        Input::Key {
            usage: usage::A,
            down: true,
        },
        Input::Pointer {
            x: 40,
            y: 50,
            buttons: buttons::LEFT,
            wheel: 0,
        },
    ] {
        console.input.send(input).await.unwrap();
    }
    assert!(console.leave().await);
    settle().await;
    assert_eq!(
        fake.got()[handshake..],
        [
            key(0xE0, true),
            key(0x04, true),
            pointer(1, 40, 50),
            // Last pressed, first released.
            key(0x04, false),
            key(0xE0, false),
            pointer(0, 40, 50),
        ]
    );
    let log = fake.events();
    let n = log.len();
    assert_eq!(
        log[n - 2..],
        [Ev::CloseFrame, Ev::Logout(format!("SID={SID}"))]
    );
}

#[tokio::test]
async fn release_all_lets_go_once() {
    let (bmc, fake) = fake(Mode::Recorded).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    let handshake = fake.got().len();
    for input in [
        Input::Key {
            usage: usage::A,
            down: true,
        },
        Input::ReleaseAll,
    ] {
        console.input.send(input).await.unwrap();
    }
    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.got()[handshake..], [key(0x04, true), key(0x04, false)]);
}

#[tokio::test]
async fn dropped_handle_closes_and_logs_out() {
    let (bmc, fake) = fake(Mode::Recorded).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    console
        .input
        .send(Input::Key {
            usage: 0x05,
            down: true,
        })
        .await
        .unwrap();
    settle().await;
    drop(console);
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    let log = fake.events();
    let n = log.len();
    assert_eq!(
        log[n - 3..],
        [
            Ev::Got(key(0x05, false)),
            Ev::CloseFrame,
            Ev::Logout(format!("SID={SID}"))
        ]
    );
    assert_eq!(fake.count(|e| *e == Ev::Dropped), 0);
}

#[tokio::test]
async fn full_frame_request_asks_for_the_whole_screen_again() {
    let (bmc, fake) = fake(Mode::Recorded).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    settle().await;
    let whole = |fake: &Fake| fake.requests().iter().filter(|r| r[1] == 0).count();
    assert_eq!(whole(&fake), 1);
    console.input.send(Input::RequestFullFrame).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(whole(&fake), 2);
    // And back to changes only.
    assert_eq!(fake.requests().last().unwrap()[1], 1);
    assert!(console.leave().await);
}

#[tokio::test]
async fn nothing_to_show_is_no_signal_and_polled_slowly() {
    let (bmc, fake) = fake(Mode::NoSignal).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, |e| {
        matches!(e, Event::Phase(Phase::NoSignal | Phase::Live))
    })
    .await;
    assert_eq!(seen.last(), Some(&Event::Phase(Phase::NoSignal)));
    let before = fake.requests().len();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let polls = fake.requests().len() - before;
    // Eight a second, give or take scheduling.
    assert!((4..=10).contains(&polls), "{polls} polls in a second");
    assert_eq!(console.framebuffer.status().2, 0, "no picture was drawn");
    assert!(console.leave().await);
    settle().await;
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
}

#[tokio::test]
async fn refused_login_is_tried_once_and_keeps_the_password_out() {
    let (bmc, fake) = fake(Mode::RefuseLogin).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    let text = format!("{err:?} {err}");
    assert!(!text.contains(PASS) && !text.contains("correct"), "{text}");
    settle().await;
    assert_eq!(
        fake.events(),
        vec![Ev::Login("name=operator&pwd=correct+horse".into())]
    );
}

#[tokio::test]
async fn busy_console_is_reported_and_the_session_logged_out() {
    let (bmc, fake) = fake(Mode::Busy).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("busy");
    assert_eq!(err.kind, ErrorKind::Busy);
    settle().await;
    assert_eq!(fake.count(|e| matches!(e, Ev::WsOpen { .. })), 1);
    assert_eq!(
        last_sent(&fake.events()),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
}

#[tokio::test]
async fn console_authentication_refusals_map_to_their_kinds() {
    for (result, kind) in [
        (1, ErrorKind::AuthFailed),
        (2, ErrorKind::LockedOut),
        (7, ErrorKind::Protocol),
    ] {
        let (bmc, fake) = fake(Mode::AuthResult(result)).await;
        let err = Plugin
            .open_console(&bmc.target(), &creds(), None)
            .await
            .err()
            .expect("refused");
        assert_eq!(err.kind, kind, "result {result}");
        let text = format!("{err:?} {err}");
        assert!(!text.contains(PASS), "{text}");
        settle().await;
        // One login, one websocket, no ClientInit after the refusal, and
        // the web session is given back.
        assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
        assert_eq!(fake.count(|e| matches!(e, Ev::WsOpen { .. })), 1);
        assert_eq!(fake.got().len(), 3, "result {result}: {:?}", fake.got());
        assert_eq!(fake.count(|e| *e == Ev::CloseFrame), 1);
        assert_eq!(
            last_sent(&fake.events()),
            Some(&Ev::Logout(format!("SID={SID}")))
        );
    }
}

#[tokio::test]
async fn video_switched_off_is_reported_as_disabled() {
    let (bmc, fake) = fake(Mode::VideoOff).await;
    let err = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .err()
        .expect("disabled");
    assert_eq!(err.kind, ErrorKind::DisabledOnBmc);
    settle().await;
    assert_eq!(fake.requests().len(), 0);
    assert_eq!(fake.count(|e| *e == Ev::CloseFrame), 1);
    assert_eq!(
        last_sent(&fake.events()),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
}

#[tokio::test]
async fn unknown_message_ends_the_session_cleanly() {
    let (bmc, fake) = fake(Mode::UnknownMessage).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    match seen.last() {
        Some(Event::Ended(EndReason::Failed(e))) => {
            assert_eq!(e.kind, ErrorKind::Protocol);
            assert!(e.to_string().contains("99"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    settle().await;
    assert_eq!(fake.count(|e| *e == Ev::CloseFrame), 1);
    assert_eq!(
        last_sent(&fake.events()),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
}

#[tokio::test]
async fn bmc_hanging_up_ends_the_session_and_logs_out() {
    let (bmc, fake) = fake(Mode::Hangup).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    let seen = until(&mut console, |e| matches!(e, Event::Ended(_))).await;
    assert!(seen.contains(&Event::Phase(Phase::Live)), "{seen:?}");
    assert_eq!(seen.last(), Some(&Event::Ended(EndReason::ClosedByBmc)));
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
}

#[tokio::test]
async fn a_host_that_stops_showing_a_picture_shows_none() {
    let rects = recorded(3);
    let expect = support::parse_expect(&fixture("live-console.expect"));
    let (bmc, fake) = fake_with(Mode::Lost(3), rects).await;
    let mut console = Plugin
        .open_console(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    until(&mut console, is_live).await;
    let seen = until(&mut console, |e| *e == Event::Phase(Phase::NoSignal)).await;
    assert!(
        !seen.iter().any(|e| matches!(e, Event::Ended(_))),
        "{seen:?}"
    );
    let (w, h, pixels) = console.framebuffer.snapshot();
    assert_eq!((w, h), (1024, 768));
    assert!(
        pixels.chunks(4).all(|p| p == [0, 0, 0, 255]),
        "the last picture is still there"
    );
    // Said once, not with every empty answer.
    wait_for(&fake, "the last empty answer", |e| *e == Ev::Frame(5)).await;

    // The picture comes back whole, and the whole screen was asked for.
    let seen = until(&mut console, is_live).await;
    assert_eq!(seen, vec![Event::Phase(Phase::Live)]);
    wait_for(&fake, "the last picture", |e| *e == Ev::Frame(8)).await;
    settle().await;
    let (w, h, pixels) = console.framebuffer.snapshot();
    assert_eq!((w, h), (1024, 768));
    assert!(
        pixels == expect[2].rgba,
        "the picture after the signal came back differs"
    );
    let requests = fake.requests();
    let full: Vec<usize> = (0..requests.len())
        .filter(|&i| requests[i][1] == 0)
        .collect();
    // The first of the session, and the first after the signal went.
    assert_eq!(full, vec![0, 4], "{requests:?}");
    assert!(console.leave().await);
}
