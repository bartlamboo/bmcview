//! Virtual media against a fake BMC over real TLS and a real websocket. The
//! fake plays the BMC's side of the media channel: it forwards SCSI commands
//! and checks, on its own side, what came back.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_ami_megarac::Plugin;
use bmcview_driver_api::{
    Credentials, Driver, Error, ErrorKind, Media, MediaRequest, MediaState, Published, Publisher,
};
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use serde_json::json;

const USER: &str = "operator";
const PASS: &str = "correct horse";
const FORM: &str = "username=operator&password=correct+horse";
const CSRF: &str = "csrf-1";
const COOKIE: &str = "QSESSIONID=sess-1";
const TOKEN: &str = "media-token-1";

const SECTOR: usize = 2048;
const SECTORS: usize = 40;

const ACK: u8 = 0xF1;
const AUTH: u8 = 0xF2;
const KEEP_ALIVE: u8 = 0xF3;
const DISCONNECT: u8 = 0xF7;
const DEVICE_INFO: u8 = 0xF8;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Accepts, asks for the size, reads sectors, pings.
    Works,
    /// Acknowledges the session with this status.
    Refuses(u8),
    /// Accepts the session and never touches the medium.
    AcceptsOnly,
    /// Never answers.
    Silent,
    /// The media service is switched off.
    ServiceOff,
    /// The media channel is not on the web port.
    SinglePortOff,
    /// The login is refused.
    RefuseLogin,
    /// The host ejects the disc.
    HostEjects,
    /// The drive stays attached while the host powers on.
    Attach,
    /// The BMC ends the redirection.
    BmcEnds,
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Login(String),
    Config,
    Settings(String),
    Logout(String, String),
    WsOpen { cookie: String, protocol: String },
    Got(Vec<u8>),
    WsClosed,
    Other(String, String),
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    log: Arc<Mutex<Vec<Ev>>>,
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
    fn count(&self, f: impl Fn(&Ev) -> bool) -> usize {
        self.events().iter().filter(|e| f(e)).count()
    }
    fn logouts(&self) -> usize {
        self.count(|e| *e == Ev::Logout(CSRF.into(), COOKIE.into()))
    }
    fn opens(&self) -> usize {
        self.count(|e| matches!(e, Ev::WsOpen { .. }))
    }
    /// Packets of one kind the client sent.
    fn sent(&self, command: u8) -> usize {
        self.got().iter().filter(|p| p[41] == command).count()
    }
    fn assert_only_reads(&self) {
        assert_eq!(
            self.count(|e| matches!(e, Ev::Other(..))),
            0,
            "{:?}",
            self.events()
        );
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
    if f.mode == Mode::RefuseLogin || body != FORM {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        [("set-cookie", format!("{COOKIE}; path=/"))],
        axum::Json(json!({"ok": 0, "CSRFToken": CSRF})),
    )
        .into_response()
}

async fn logout(State(f): State<Fake>, h: HeaderMap) -> StatusCode {
    f.push(Ev::Logout(header(&h, "x-csrftoken"), header(&h, "cookie")));
    StatusCode::OK
}

async fn config(State(f): State<Fake>) -> Response {
    f.push(Ev::Config);
    axum::Json(json!({
        "token": TOKEN, "client_ip": "192.0.2.7", "server_ip": "192.0.2.1", "session": "s",
    }))
    .into_response()
}

async fn remote_session(State(f): State<Fake>) -> Response {
    f.push(Ev::Settings("remotesession".into()));
    let single_port = i32::from(f.mode != Mode::SinglePortOff);
    let auto_attach = i32::from(f.mode != Mode::Attach);
    axum::Json(json!({"single_port": single_port, "vmedia_attach": auto_attach})).into_response()
}

async fn services(State(f): State<Fake>) -> Response {
    f.push(Ev::Settings("services".into()));
    let state = i32::from(f.mode != Mode::ServiceOff);
    axum::Json(json!([
        {"service_name": "kvm", "state": 1, "active_session": 128},
        {"service_name": "cd-media", "state": state, "active_session": 128},
    ]))
    .into_response()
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
    up.protocols(["binary"]).on_upgrade(move |ws| async move {
        serve(&f, ws).await;
        f.push(Ev::WsClosed);
    })
}

/// A packet as the BMC builds it: 61 bytes, the command at 41.
fn bmc_packet(command: &[u8], tag: u8) -> Vec<u8> {
    let mut p = vec![0u8; 61];
    p[..8].copy_from_slice(b"IUSB    ");
    p[8] = 1;
    p[10] = 32;
    p[12] = 29;
    // Bytes the answer has to carry back unchanged.
    p[24] = tag;
    p[41..41 + command.len()].copy_from_slice(command);
    p
}

fn ack(status: u8) -> Vec<u8> {
    let mut p = bmc_packet(&[ACK], 0);
    p.extend_from_slice(&[0, status]);
    p
}

async fn say(ws: &mut WebSocket, bytes: Vec<u8>) {
    let _ = ws.send(Message::Binary(bytes.into())).await;
}

async fn hear(f: &Fake, ws: &mut WebSocket) -> Option<Vec<u8>> {
    loop {
        match ws.recv().await? {
            Ok(Message::Binary(b)) => {
                f.push(Ev::Got(b.to_vec()));
                return Some(b.to_vec());
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

async fn drain(f: &Fake, ws: &mut WebSocket) {
    while hear(f, ws).await.is_some() {}
}

fn read10(lba: u32, count: u16) -> Vec<u8> {
    let mut cdb = vec![0x28, 0];
    cdb.extend_from_slice(&lba.to_be_bytes());
    cdb.push(0);
    cdb.extend_from_slice(&count.to_be_bytes());
    cdb.push(0);
    cdb
}

async fn serve(f: &Fake, mut ws: WebSocket) {
    // The two opening packets, as two messages.
    for _ in 0..2 {
        if hear(f, &mut ws).await.is_none() {
            return;
        }
    }
    match f.mode {
        Mode::Silent => return drain(f, &mut ws).await,
        Mode::Refuses(status) => {
            say(&mut ws, ack(status)).await;
            return drain(f, &mut ws).await;
        }
        _ => say(&mut ws, ack(1)).await,
    }
    if f.mode == Mode::AcceptsOnly {
        return drain(f, &mut ws).await;
    }
    // READ CAPACITY, two reads, a ping; each answer is recorded by `hear`.
    let mut script = vec![
        bmc_packet(&[0x25], 0xA1),
        bmc_packet(&read10(3, 2), 0xA2),
        bmc_packet(&read10(39, 1), 0xA3),
        bmc_packet(&[KEEP_ALIVE], 0xA4),
    ];
    match f.mode {
        // START STOP UNIT with the eject marker.
        Mode::HostEjects => script.push(bmc_packet(&[0x1B, 0, 0, 0, 2, 0], 0xA5)),
        Mode::BmcEnds => script.push(bmc_packet(&[DISCONNECT], 0xA5)),
        _ => {}
    }
    let last = script.len() - 1;
    for (i, packet) in script.into_iter().enumerate() {
        say(&mut ws, packet).await;
        if (i == last && f.mode == Mode::BmcEnds) || hear(f, &mut ws).await.is_none() {
            break;
        }
    }
    drain(f, &mut ws).await;
}

async fn fake(mode: Mode) -> (FakeBmc, Fake) {
    let state = Fake {
        mode,
        log: Arc::default(),
    };
    let router = Router::new()
        .route("/api/session", post(login).delete(logout))
        .route("/api/settings/media/h5viewercfg", get(config))
        .route("/api/settings/media/remotesession", get(remote_session))
        .route("/api/settings/services", get(services))
        .route("/cd-server", get(socket))
        .fallback(other)
        .with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

/// This driver serves the image itself; nothing is ever published.
struct NoPublisher(Arc<Mutex<u32>>);

impl Publisher for NoPublisher {
    fn publish(&self, _path: &Path, _bmc_host: &str) -> Result<Published, Error> {
        *self.0.lock().unwrap() += 1;
        Err(Error::protocol("not used"))
    }
}

struct Image {
    file: tempfile::NamedTempFile,
    bytes: Vec<u8>,
    published: Arc<Mutex<u32>>,
}

/// An image whose every sector differs.
fn image() -> Image {
    let bytes: Vec<u8> = (0..SECTORS * SECTOR)
        .map(|i| ((i / SECTOR) as u8).wrapping_mul(31) ^ (i % 251) as u8)
        .collect();
    let mut file = tempfile::Builder::new()
        .prefix("disc")
        .suffix(".iso")
        .tempfile()
        .unwrap();
    file.write_all(&bytes).unwrap();
    file.flush().unwrap();
    Image {
        file,
        bytes,
        published: Arc::default(),
    }
}

impl Image {
    fn request(&self) -> MediaRequest {
        MediaRequest::Local {
            image: self.file.path().to_owned(),
            publisher: Arc::new(NoPublisher(self.published.clone())),
        }
    }
    fn name(&self) -> String {
        self.file
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }
}

async fn mount(bmc: &FakeBmc, image: &Image) -> Result<Media, Error> {
    Plugin
        .mount_iso(
            &bmc.target(),
            &Credentials::new(USER, PASS),
            None,
            image.request(),
        )
        .await
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

fn sums_to_zero(p: &[u8]) -> bool {
    p.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
}

fn declared(p: &[u8]) -> usize {
    u32::from_le_bytes([p[12], p[13], p[14], p[15]]) as usize
}

#[tokio::test]
async fn mount_serves_the_images_own_sectors_and_leaves_cleanly() {
    let (bmc, fake) = fake(Mode::Works).await;
    let disc = image();
    let media = mount(&bmc, &disc).await.unwrap();
    // Wait for both reads to be counted.
    let mut status = media.status.clone();
    tokio::time::timeout(
        Duration::from_secs(5),
        status.wait_for(|s| s.reads == 2 && s.state == MediaState::Mounted),
    )
    .await
    .expect("two reads counted")
    .unwrap();
    assert_eq!(media.status.borrow().bytes, 3 * SECTOR as u64);
    settle().await;

    let log = fake.events();
    assert_eq!(log[0], Ev::Login(FORM.into()));
    let open = log.iter().find(|e| matches!(e, Ev::WsOpen { .. })).unwrap();
    assert_eq!(
        *open,
        Ev::WsOpen {
            cookie: COOKIE.into(),
            protocol: "binary".into()
        }
    );

    let got = fake.got();
    // Every packet: signature, a length field that counts exactly what
    // follows the 32-byte header, and bytes that sum to zero.
    for p in &got {
        assert_eq!(&p[..8], b"IUSB    ");
        assert_eq!(declared(p), p.len() - 32, "{p:02x?}");
        assert!(sums_to_zero(p));
    }
    // The opening: the token, then the medium, 193 bytes each.
    let (auth, info) = (&got[0], &got[1]);
    assert_eq!((auth.len(), info.len()), (193, 193));
    assert_eq!((auth[41], info[41]), (AUTH, DEVICE_INFO));
    assert_eq!(
        &auth[63..63 + TOKEN.len() + 1],
        format!("{TOKEN}\0").as_bytes()
    );
    assert_eq!(&info[62..66], &[3, 0, 0, 0]);
    let name = disc.name();
    assert_eq!(
        &info[66..66 + name.len() + 1],
        format!("{name}\0").as_bytes()
    );

    // READ CAPACITY: last sector and sector size, the request echoed.
    let capacity = &got[2];
    assert_eq!(capacity.len(), 61 + 8);
    assert_eq!((capacity[24], capacity[41], capacity[53]), (0xA1, 0x25, 0));
    assert_eq!(&capacity[57..61], &8u32.to_le_bytes());
    assert_eq!(&capacity[61..65], &(SECTORS as u32 - 1).to_be_bytes());
    assert_eq!(&capacity[65..69], &(SECTOR as u32).to_be_bytes());
    // The reads carry exactly the image's bytes at those sectors.
    let first = &got[3];
    assert_eq!((first[24], first[41], first[53]), (0xA2, 0x28, 0));
    assert_eq!(&first[57..61], &(2 * SECTOR as u32).to_le_bytes());
    assert_eq!(first[61..], disc.bytes[3 * SECTOR..5 * SECTOR]);
    let second = &got[4];
    assert_eq!(second[24], 0xA3);
    assert_eq!(second[61..], disc.bytes[39 * SECTOR..40 * SECTOR]);
    // The ping is echoed as a bare 61-byte packet.
    assert_eq!((got[5].len(), got[5][41]), (61, KEEP_ALIVE));
    assert_eq!(got.len(), 6, "nothing unasked");
    assert_eq!(fake.logouts(), 0, "still mounted");

    media.eject().await.unwrap();
    settle().await;
    let got = fake.got();
    let bye = got.last().unwrap();
    assert_eq!((bye.len(), bye[41]), (61, DISCONNECT));
    assert_eq!(fake.sent(DISCONNECT), 1);
    assert_eq!(fake.sent(AUTH), 1);
    // Logout once, after the channel closed.
    assert_eq!(fake.logouts(), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(..))), 1);
    let log = fake.events();
    // The fake notes "closed" and the logout from different tasks: their
    // relative order is not evidence, only that both are there.
    assert!(log.contains(&Ev::WsClosed));
    assert!(matches!(
        log.iter().rev().find(|e| **e != Ev::WsClosed),
        Some(Ev::Logout(..))
    ));
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
    assert_eq!(fake.opens(), 1);
    fake.assert_only_reads();
    assert_eq!(*disc.published.lock().unwrap(), 0);
}

/// The twin of a mount: the BMC says "accepted" and never opens the medium.
#[tokio::test]
async fn accepted_session_without_a_medium_is_not_a_mount() {
    let (bmc, fake) = fake(Mode::AcceptsOnly).await;
    let disc = image();
    let clock = fast_clock(FAST);
    let err = mount(&bmc, &disc).await.err().expect("not mounted");
    drop(clock);
    assert_eq!(err.kind, ErrorKind::Timeout);
    assert!(err.to_string().contains("never opened"), "{err}");
    settle().await;
    assert_eq!(fake.got().last().map(|p| p[41]), Some(DISCONNECT));
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn silent_media_channel_is_a_timeout_with_cleanup() {
    let (bmc, fake) = fake(Mode::Silent).await;
    let disc = image();
    let clock = fast_clock(FAST);
    let err = mount(&bmc, &disc).await.err().expect("not mounted");
    drop(clock);
    assert_eq!(err.kind, ErrorKind::Timeout);
    assert!(err.to_string().contains("did not answer"), "{err}");
    settle().await;
    assert_eq!(fake.got().last().map(|p| p[41]), Some(DISCONNECT));
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn refusals_are_named_and_cleaned_up() {
    for (status, kind) in [
        (2u8, ErrorKind::AccessDenied),
        (3, ErrorKind::Protocol),
        (4, ErrorKind::Busy),
        (7, ErrorKind::DisabledOnBmc),
        (8, ErrorKind::SessionLimit),
        (6, ErrorKind::Protocol),
    ] {
        let (bmc, fake) = fake(Mode::Refuses(status)).await;
        let disc = image();
        let err = mount(&bmc, &disc).await.err().expect("refused");
        assert_eq!(err.kind, kind, "status {status}");
        settle().await;
        // The BMC opened nothing, so there is nothing to disconnect; the
        // opening went out once and the web session is gone.
        assert_eq!(fake.got().len(), 2, "status {status}");
        assert_eq!(fake.opens(), 1);
        assert_eq!(fake.logouts(), 1);
        fake.assert_only_reads();
    }
}

#[tokio::test]
async fn switched_off_media_is_reported_and_left_alone() {
    for mode in [Mode::ServiceOff, Mode::SinglePortOff] {
        let (bmc, fake) = fake(mode).await;
        let disc = image();
        let err = mount(&bmc, &disc).await.err().expect("disabled");
        assert_eq!(err.kind, ErrorKind::DisabledOnBmc);
        settle().await;
        assert_eq!(fake.opens(), 0, "the channel was not even tried");
        assert_eq!(fake.count(|e| *e == Ev::Config), 0, "no token was spent");
        assert_eq!(fake.logouts(), 1);
        // Nothing but the login, two reads and the logout reached the BMC.
        fake.assert_only_reads();
    }
}

/// A mount works in "auto attach" (the disc appears in a running system);
/// booting from it does not, and that is said before a flow restarts a host.
#[tokio::test]
async fn auto_attach_is_named_as_not_bootable_and_attach_is_not() {
    for (mode, bootable) in [(Mode::Works, false), (Mode::Attach, true)] {
        let (bmc, fake) = fake(mode).await;
        let answer = Plugin
            .boot_media_ready(&bmc.target(), &Credentials::new(USER, PASS), None)
            .await;
        match answer {
            Ok(()) => assert!(bootable),
            Err(e) => {
                assert!(!bootable);
                assert_eq!(e.kind, ErrorKind::DisabledOnBmc);
                assert!(e.to_string().contains("auto attach"), "{e}");
            }
        }
        assert_eq!(fake.opens(), 0);
        assert_eq!(fake.logouts(), 1);
        fake.assert_only_reads();
    }
}

#[tokio::test]
async fn refused_login_is_tried_exactly_once() {
    let (bmc, fake) = fake(Mode::RefuseLogin).await;
    let disc = image();
    let err = mount(&bmc, &disc).await.err().expect("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    assert!(!format!("{err:?} {err}").contains(PASS));
    settle().await;
    assert_eq!(fake.events(), vec![Ev::Login(FORM.into())]);
}

#[tokio::test]
async fn missing_image_needs_no_login() {
    let (bmc, fake) = fake(Mode::Works).await;
    let request = MediaRequest::Local {
        image: "/nonexistent/disc.iso".into(),
        publisher: Arc::new(NoPublisher(Arc::default())),
    };
    let err = Plugin
        .mount_iso(&bmc.target(), &Credentials::new(USER, PASS), None, request)
        .await
        .err()
        .expect("no image");
    assert_eq!(err.kind, ErrorKind::Local);
    assert_eq!(fake.events(), vec![]);
}

async fn finished(media: &Media) -> bmcview_driver_api::MediaStatus {
    let mut status = media.status.clone();
    tokio::time::timeout(
        Duration::from_secs(5),
        status.wait_for(|s| s.state == MediaState::Ended),
    )
    .await
    .expect("the mount ends")
    .unwrap()
    .clone()
}

#[tokio::test]
async fn host_eject_ends_the_mount_cleanly() {
    let (bmc, fake) = fake(Mode::HostEjects).await;
    let disc = image();
    let media = mount(&bmc, &disc).await.unwrap();
    let status = finished(&media).await;
    assert_eq!(status.error, None, "{status:?}");
    settle().await;
    let got = fake.got();
    // The eject was answered, then the goodbye.
    assert_eq!(got[got.len() - 2][41], 0x1B);
    assert_eq!(got[got.len() - 1][41], DISCONNECT);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn bmc_ending_the_redirection_is_an_error_not_a_silent_unmount() {
    let (bmc, fake) = fake(Mode::BmcEnds).await;
    let disc = image();
    let media = mount(&bmc, &disc).await.unwrap();
    let status = finished(&media).await;
    assert_eq!(
        status.error.as_ref().map(|e| e.kind),
        Some(ErrorKind::Disconnected),
        "{status:?}"
    );
    settle().await;
    assert_eq!(fake.sent(DISCONNECT), 1);
    assert_eq!(fake.logouts(), 1);
}

#[tokio::test]
async fn dropped_handle_still_disconnects_and_logs_out() {
    let (bmc, fake) = fake(Mode::Works).await;
    let disc = image();
    let media = mount(&bmc, &disc).await.unwrap();
    drop(media);
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(fake.got().last().map(|p| p[41]), Some(DISCONNECT));
    assert_eq!(fake.logouts(), 1);
    assert!(matches!(fake.events().last(), Some(Ev::Logout(..))));
}

#[tokio::test]
async fn a_url_is_refused_without_contacting_the_bmc() {
    // This BMC serves the image from the desk; it cannot fetch one itself.
    let (bmc, fake) = fake(Mode::Works).await;
    assert!(!Plugin.accepts_media_url(None));
    let request = MediaRequest::url("https://images.example.net/a.iso").unwrap();
    let err = Plugin
        .mount_iso(&bmc.target(), &Credentials::new(USER, PASS), None, request)
        .await
        .err()
        .expect("refused");
    assert_eq!(err.kind, ErrorKind::Unsupported);
    settle().await;
    assert_eq!(fake.events(), vec![]);
}
