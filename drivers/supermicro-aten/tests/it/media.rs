//! Virtual media against a fake BMC: the web side over real TLS, the media
//! channel on a plain TCP listener that plays the BMC's part. Assertions are
//! on what that listener **received**.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_api::{
    Credentials, Driver, Error, ErrorKind, Media, MediaRequest, MediaState, Published, Publisher,
};
use bmcview_driver_supermicro_aten::Plugin;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USER: &str = "operator";
const PASS: &str = "correct horse";
const SID: &str = "sidsidsid123";
const MEDIA_USER: &str = "Tk9uZVRpbWVVc2Vy";
const MEDIA_PASS: &str = "T25lVGltZVBhc3N3b3Jk";
const SECTOR: usize = 2048;
const SECTORS: usize = 40;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Acknowledges, then plays a host reading the disc.
    Host,
    /// Accepts the connection and says nothing.
    Silent,
    /// Answers the plug-in with something that is no acknowledgement.
    WrongAck,
    /// Acknowledges, then drops the connection.
    Hangup,
    RefuseLogin,
    /// The launch file is a page without parameters.
    NoParameters,
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Login,
    /// Query string and cookie of the launch-file request.
    Launch(String, String),
    Logout(String),
    Connected,
    /// The clear header and the deciphered body of the plug-in message.
    PlugIn(Vec<u8>, Vec<u8>),
    /// A framed message from the client: tag and payload.
    Pdu([u8; 4], Vec<u8>),
    /// The script of host commands has run.
    ScriptDone,
    /// The client closed the connection.
    Eof,
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    media_port: u16,
    log: Arc<Mutex<Vec<Ev>>>,
}

impl Fake {
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
    fn events(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    fn count(&self, f: impl Fn(&Ev) -> bool) -> usize {
        self.events().iter().filter(|e| f(e)).count()
    }
    fn pdus(&self) -> Vec<([u8; 4], Vec<u8>)> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Pdu(tag, payload) => Some((tag, payload)),
                _ => None,
            })
            .collect()
    }
}

fn cookie(h: &HeaderMap) -> String {
    h.get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn login(State(f): State<Fake>, body: String) -> Response {
    f.push(Ev::Login);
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
    f.push(Ev::Logout(cookie(&h)));
    StatusCode::OK
}

async fn launch(State(f): State<Fake>, RawQuery(q): RawQuery, h: HeaderMap) -> Response {
    f.push(Ev::Launch(q.unwrap_or_default(), cookie(&h)));
    if cookie(&h) != format!("SID={SID}") || f.mode == Mode::NoParameters {
        return "<html><META HTTP-EQUIV=\"refresh\" CONTENT=\"0;URL=/\"></html>".into_response();
    }
    format!(
        "<jnlp spec=\"1.0+\" codebase=\"http://localhost:80/\">\n\
         <application-desc main-class=\"tw.com.aten.ikvm.KVMMain\">\n\
         <argument>localhost</argument>\n<argument>{MEDIA_USER}</argument>\n\
         <argument>{MEDIA_PASS}</argument>\n<argument>null</argument>\n\
         <argument>5900</argument>\n<argument>{}</argument>\n<argument>0</argument>\n\
         <argument>0</argument>\n</application-desc>\n</jnlp>\n",
        f.media_port
    )
    .into_response()
}

fn rc4(key: &[u8], data: &mut [u8]) {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    for byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[usize::from(i)]);
        s.swap(usize::from(i), usize::from(j));
        *byte ^= s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))];
    }
}

async fn pdu(stream: &mut TcpStream) -> Option<([u8; 4], Vec<u8>)> {
    let mut head = [0u8; 8];
    stream.read_exact(&mut head).await.ok()?;
    let length = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await.ok()?;
    Some(([head[0], head[1], head[2], head[3]], payload))
}

async fn say(stream: &mut TcpStream, tag: [u8; 4], payload: &[u8]) {
    let mut m = tag.to_vec();
    m.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    m.extend_from_slice(payload);
    let _ = stream.write_all(&m).await;
}

/// A Bulk-Only command block as the BMC forwards it.
fn command(tag: u32, expect: u32, data_in: bool, cdb: &[u8]) -> Vec<u8> {
    let mut m = b"USBC".to_vec();
    m.extend_from_slice(&tag.to_be_bytes());
    m.extend_from_slice(&expect.to_le_bytes());
    m.push(if data_in { 0x80 } else { 0 });
    m.push(0);
    m.push(cdb.len() as u8);
    m.extend_from_slice(cdb);
    m.resize(31, 0);
    m
}

const READ_3_2: [u8; 10] = [0x28, 0, 0, 0, 0, 3, 0, 0, 2, 0];
const READ_CAPACITY: [u8; 10] = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const INQUIRY: [u8; 6] = [0x12, 0, 0, 0, 96, 0];
const READ_BEYOND: [u8; 10] = [0x28, 0, 0, 0, 0x10, 0, 0, 0, 1, 0];
const WRITE_10: [u8; 10] = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
/// READ(12), 1 sector at LBA 7, length big-endian as a host sends it.
const READ12_7_1: [u8; 12] = [0xA8, 0, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0];

async fn bmc(f: Fake, listener: TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        f.push(Ev::Connected);
        let mut message = [0u8; 226];
        if stream.read_exact(&mut message).await.is_err() {
            f.push(Ev::Eof);
            continue;
        }
        let mut body = message[8..].to_vec();
        rc4(b"BX80570E3110Q814A447", &mut body);
        f.push(Ev::PlugIn(message[..8].to_vec(), body));
        match f.mode {
            Mode::Silent => {}
            Mode::WrongAck => say(&mut stream, [0, 0, 0, 9], &[]).await,
            Mode::Hangup => {
                say(&mut stream, [0, 0, 0, 2], &[]).await;
                if let Some((tag, payload)) = pdu(&mut stream).await {
                    f.push(Ev::Pdu(tag, payload));
                }
                drop(stream);
                continue;
            }
            _ => {
                say(&mut stream, [0, 0, 0, 2], &[1, 0, 0, 0]).await;
                if let Some((tag, payload)) = pdu(&mut stream).await {
                    f.push(Ev::Pdu(tag, payload));
                }
                // Something that is no command block: to be ignored.
                say(&mut stream, [0, 0, 0, 3], &[9, 9]).await;
                let script: [(u32, u32, bool, &[u8]); 6] = [
                    (0xA1A2_A3A4, 4096, true, &READ_3_2),
                    (0xB1B2_B3B4, 8, true, &READ_CAPACITY),
                    (0xC1C2_C3C4, 96, true, &INQUIRY),
                    (0xD1D2_D3D4, 2048, true, &READ_BEYOND),
                    (0xE1E2_E3E4, 2048, false, &WRITE_10),
                    (0xF1F2_F3F4, 2048, true, &READ12_7_1),
                ];
                for (tag, expect, data_in, cdb) in script {
                    say(
                        &mut stream,
                        [0x22, 0, 1, 0],
                        &command(tag, expect, data_in, cdb),
                    )
                    .await;
                    // Everything up to and including the status block.
                    while let Some((tag, payload)) = pdu(&mut stream).await {
                        let status = tag == [0x22, 0, 1, 0xff];
                        f.push(Ev::Pdu(tag, payload));
                        if status {
                            break;
                        }
                    }
                }
                f.push(Ev::ScriptDone);
            }
        }
        while let Some((tag, payload)) = pdu(&mut stream).await {
            f.push(Ev::Pdu(tag, payload));
        }
        f.push(Ev::Eof);
    }
}

async fn fake(mode: Mode) -> (FakeBmc, Fake) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let state = Fake {
        mode,
        media_port: listener.local_addr().unwrap().port(),
        log: Arc::default(),
    };
    tokio::spawn(bmc(state.clone(), listener));
    let router = Router::new()
        .route("/cgi/login.cgi", post(login))
        .route("/cgi/logout.cgi", get(logout))
        .route("/cgi/url_redirect.cgi", get(launch))
        .with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

/// Must never be asked: this driver carries the data itself.
struct NoPublisher(Arc<Mutex<u32>>);

impl Publisher for NoPublisher {
    fn publish(&self, _: &Path, _: &str) -> Result<Published, Error> {
        *self.0.lock().unwrap() += 1;
        Err(Error::new(ErrorKind::Local, "not to be used"))
    }
}

fn pattern() -> Vec<u8> {
    (0..SECTORS * SECTOR)
        .map(|i| ((i / SECTOR) as u8) ^ ((i % 251) as u8))
        .collect()
}

struct Disc {
    _dir: tempfile::TempDir,
    request: MediaRequest,
    published: Arc<Mutex<u32>>,
}

fn disc() -> Disc {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disc.iso");
    std::fs::write(&path, pattern()).unwrap();
    let published = Arc::new(Mutex::new(0));
    Disc {
        _dir: dir,
        request: MediaRequest::Local {
            image: path,
            publisher: Arc::new(NoPublisher(published.clone())),
        },
        published,
    }
}

fn creds() -> Credentials {
    Credentials::new(USER, PASS)
}

async fn wait_for(fake: &Fake, what: &str, f: impl Fn(&Ev) -> bool) {
    for _ in 0..400 {
        if fake.count(&f) > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the fake never saw {what}: {:?}", fake.events());
}

async fn mounted(mode: Mode) -> (FakeBmc, Fake, Disc, Media) {
    let (bmc, fake) = fake(mode).await;
    let disc = disc();
    let media = Plugin
        .mount_iso(&bmc.target(), &creds(), None, disc.request.clone())
        .await
        .expect("mounted");
    (bmc, fake, disc, media)
}

fn status_block(tag: u32, residue: u32, failed: bool) -> ([u8; 4], Vec<u8>) {
    let mut block = b"USBS".to_vec();
    block.extend_from_slice(&tag.to_be_bytes());
    block.extend_from_slice(&residue.to_le_bytes());
    block.push(u8::from(failed));
    ([0x22, 0, 1, 0xff], block)
}

#[tokio::test]
async fn mount_plugs_in_serves_the_hosts_reads_and_ejects_cleanly() {
    let (_bmc, fake, disc, media) = mounted(Mode::Host).await;
    wait_for(&fake, "the script's end", |e| *e == Ev::ScriptDone).await;

    let log = fake.events();
    assert_eq!(log[0], Ev::Login);
    assert_eq!(
        log[1],
        Ev::Launch("url_name=ikvm&url_type=jwsk".into(), format!("SID={SID}"))
    );
    assert_eq!(log[2], Ev::Connected);
    // The plug-in message: clear header, then the one-time credentials from
    // the launch file at their offsets, and a USB device descriptor.
    let Ev::PlugIn(header, body) = &log[3] else {
        panic!("{:?}", log[3]);
    };
    assert_eq!(header, &[0x00, 0x80, 0x00, 0x01, 0x2c, 0x00, 0x00, 0x00]);
    assert_eq!(body.len(), 218);
    assert_eq!(&body[..0x10], MEDIA_USER.as_bytes());
    assert_eq!(&body[0x10..0x24], MEDIA_PASS.as_bytes());
    assert_eq!(&body[0x28..0x2d], [0x83, 0x03, 0x00, 0x00, 0x12]);
    // Device descriptor: length 18, type 1, USB 2.0.
    assert_eq!(&body[0x2d..0x31], [0x12, 0x01, 0x00, 0x02]);
    // Interface: mass storage, SCSI, bulk-only.
    assert_eq!(
        &body[0x49..0x52],
        [0x09, 0x04, 0, 0, 3, 0x08, 0x06, 0x50, 0]
    );
    // Neither the web login nor its password travels on this channel.
    let whole = String::from_utf8_lossy(body);
    assert!(!whole.contains(USER) && !whole.contains("correct"));
    assert_eq!(
        log[4],
        Ev::Pdu(
            [0, 0, 0, 7],
            vec![0x06, 0x03, 0x01, 0x10, 0x02, 0x20, 0x03, 0x30]
        )
    );

    // The host's commands, each answered with data and a status block that
    // carries the command's tag.
    let image = pattern();
    let answers = fake.pdus()[1..].to_vec();
    let data = |bytes: &[u8]| ([0x22, 0, 1, 0], bytes.to_vec());
    assert_eq!(answers.len(), 10, "{answers:02x?}");
    assert!(answers[0] == data(&image[3 * SECTOR..5 * SECTOR]));
    assert_eq!(answers[1], status_block(0xA1A2_A3A4, 0, false));
    // Capacity: last block, block size.
    let mut capacity = (SECTORS as u32 - 1).to_be_bytes().to_vec();
    capacity.extend_from_slice(&2048u32.to_be_bytes());
    assert_eq!(answers[2], data(&capacity));
    assert_eq!(answers[3], status_block(0xB1B2_B3B4, 0, false));
    // Inquiry: a CD-ROM (type 5, removable), shorter than asked for.
    assert_eq!(answers[4].0, [0x22, 0, 1, 0]);
    assert_eq!(answers[4].1[..2], [0x05, 0x80]);
    let short = 96 - answers[4].1.len() as u32;
    assert!(short > 0);
    assert_eq!(answers[5], status_block(0xC1C2_C3C4, short, false));
    // A read past the end: no data, everything missing.
    assert_eq!(answers[6].0, [0x22, 0, 1, 0xff]);
    assert_eq!(answers[6].1[4..12], [0xD1, 0xD2, 0xD3, 0xD4, 0, 8, 0, 0]);
    // A write is refused, with no data message.
    assert_eq!(answers[7], status_block(0xE1E2_E3E4, 0, true));
    // READ(12) with a big-endian length is one sector, not 16 million.
    assert!(answers[8] == data(&image[7 * SECTOR..8 * SECTOR]));
    assert_eq!(answers[9], status_block(0xF1F2_F3F4, 0, false));

    // The read counters show what the host really read.
    let status = media.status.borrow().clone();
    assert_eq!(status.state, MediaState::Mounted);
    assert!(status.reads >= 2, "{status:?}");
    assert!(status.bytes >= 3 * SECTOR as u64, "{status:?}");
    assert!(status.bytes <= 4 * SECTOR as u64, "{status:?}");
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 0);

    media.eject().await.expect("ejected");
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    let log = fake.events();
    let n = log.len();
    // Unmount message, the connection closed, then the web logout.
    assert_eq!(
        log[n - 3..],
        [
            Ev::Pdu([0, 0, 0, 5], vec![]),
            Ev::Eof,
            Ev::Logout(format!("SID={SID}"))
        ]
    );
    assert_eq!(fake.count(|e| *e == Ev::Login), 1);
    assert_eq!(fake.count(|e| *e == Ev::Connected), 1);
    assert_eq!(*disc.published.lock().unwrap(), 0);
}

#[tokio::test]
async fn dropped_handle_unmounts_and_logs_out() {
    let (_bmc, fake, _disc, media) = mounted(Mode::Host).await;
    wait_for(&fake, "the script's end", |e| *e == Ev::ScriptDone).await;
    drop(media);
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    let log = fake.events();
    let n = log.len();
    assert_eq!(
        log[n - 3..],
        [
            Ev::Pdu([0, 0, 0, 5], vec![]),
            Ev::Eof,
            Ev::Logout(format!("SID={SID}"))
        ]
    );
}

#[tokio::test]
async fn second_mount_after_an_eject_works() {
    let (bmc, fake, disc, media) = mounted(Mode::Host).await;
    wait_for(&fake, "the script's end", |e| *e == Ev::ScriptDone).await;
    media.eject().await.expect("ejected");
    let media = Plugin
        .mount_iso(&bmc.target(), &creds(), None, disc.request.clone())
        .await
        .expect("mounted again");
    for _ in 0..200 {
        if fake.count(|e| *e == Ev::ScriptDone) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    media.eject().await.expect("ejected again");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.count(|e| *e == Ev::ScriptDone), 2);
    assert_eq!(fake.count(|e| *e == Ev::Pdu([0, 0, 0, 5], vec![])), 2);
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 2);
    assert_eq!(fake.count(|e| *e == Ev::Login), 2);
    // Each session brought its own nonce.
    let nonces: Vec<Vec<u8>> = fake
        .events()
        .into_iter()
        .filter_map(|e| match e {
            Ev::PlugIn(_, body) => Some(body[0x24..0x28].to_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(nonces.len(), 2);
    assert_ne!(nonces[0], nonces[1]);
}

/// The BMC handed out its parameters and took the connection, but no device
/// came of it: that is a failed mount, and the slot and session are given
/// back.
#[tokio::test]
async fn unacknowledged_device_is_an_error_and_cleans_up() {
    let (bmc, fake) = fake(Mode::Silent).await;
    let disc = disc();
    let started = tokio::time::Instant::now();
    // The clock runs fast only for the wait this test is about. The login
    // before it keeps its real limits: on a busy machine a fast clock made
    // one of those run out first, which is a timeout too, but not this one.
    let (target, creds) = (bmc.target(), creds());
    let (result, clock) = tokio::join!(
        Plugin.mount_iso(&target, &creds, None, disc.request.clone()),
        async {
            wait_for(&fake, "the device", |e| matches!(e, Ev::PlugIn(..))).await;
            fast_clock(FAST)
        }
    );
    let err = result.err().expect("no device");
    assert_eq!(err.kind, ErrorKind::Timeout, "{err}");
    assert!(err.to_string().contains("did not acknowledge"), "{err}");
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(14), "{took:?}");
    drop(clock);
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    let log = fake.events();
    let n = log.len();
    assert_eq!(
        log[n - 3..],
        [
            Ev::Pdu([0, 0, 0, 5], vec![]),
            Ev::Eof,
            Ev::Logout(format!("SID={SID}"))
        ]
    );
    // No endpoint message without the acknowledgement.
    assert_eq!(fake.count(|e| matches!(e, Ev::Pdu([0, 0, 0, 7], _))), 0);
}

#[tokio::test]
async fn wrong_answer_to_the_plug_in_is_an_error_and_cleans_up() {
    let (bmc, fake) = fake(Mode::WrongAck).await;
    let disc = disc();
    let err = Plugin
        .mount_iso(&bmc.target(), &creds(), None, disc.request.clone())
        .await
        .err()
        .expect("no device");
    assert_eq!(err.kind, ErrorKind::Protocol);
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    assert_eq!(fake.count(|e| *e == Ev::Pdu([0, 0, 0, 5], vec![])), 1);
    assert_eq!(fake.count(|e| matches!(e, Ev::Pdu([0, 0, 0, 7], _))), 0);
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
}

#[tokio::test]
async fn bmc_dropping_the_channel_ends_the_mount_with_an_error() {
    let (_bmc, fake, _disc, media) = mounted(Mode::Hangup).await;
    let mut status = media.status.clone();
    let ended = tokio::time::timeout(
        Duration::from_secs(10),
        status.wait_for(|s| s.state == MediaState::Ended),
    )
    .await
    .expect("ended within 10 s")
    .unwrap()
    .clone();
    assert_eq!(ended.error.map(|e| e.kind), Some(ErrorKind::Disconnected));
    wait_for(&fake, "the logout", |e| matches!(e, Ev::Logout(_))).await;
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    // Ejecting what is already gone reports that it went wrong.
    assert!(media.eject().await.is_err());
}

#[tokio::test]
async fn refused_login_is_tried_once_and_opens_no_channel() {
    let (bmc, fake) = fake(Mode::RefuseLogin).await;
    let disc = disc();
    let err = Plugin
        .mount_iso(&bmc.target(), &creds(), None, disc.request.clone())
        .await
        .err()
        .expect("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    let text = format!("{err:?} {err}");
    assert!(!text.contains(PASS) && !text.contains("correct"), "{text}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.events(), vec![Ev::Login]);
}

#[tokio::test]
async fn launch_file_without_parameters_is_an_error_and_logs_out() {
    let (bmc, fake) = fake(Mode::NoParameters).await;
    let disc = disc();
    let err = Plugin
        .mount_iso(&bmc.target(), &creds(), None, disc.request.clone())
        .await
        .err()
        .expect("no parameters");
    assert_eq!(err.kind, ErrorKind::Protocol);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.count(|e| *e == Ev::Connected), 0);
    assert_eq!(
        fake.events().last(),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
}

#[tokio::test]
async fn missing_image_fails_before_any_contact() {
    let (bmc, fake) = fake(Mode::Host).await;
    let request = MediaRequest::Local {
        image: "/nonexistent/disc.iso".into(),
        publisher: Arc::new(NoPublisher(Arc::default())),
    };
    let err = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request)
        .await
        .err()
        .expect("no image");
    assert_eq!(err.kind, ErrorKind::Local);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.events(), vec![]);
}

#[tokio::test]
async fn a_url_is_refused_without_contacting_the_bmc() {
    // This BMC serves the image from the desk; it cannot fetch one itself.
    let (bmc, fake) = fake(Mode::Host).await;
    assert!(!Plugin.accepts_media_url(None));
    let request = MediaRequest::url("https://images.example.net/a.iso").unwrap();
    let err = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request)
        .await
        .err()
        .expect("refused");
    assert_eq!(err.kind, ErrorKind::Unsupported);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.events(), vec![]);
}
