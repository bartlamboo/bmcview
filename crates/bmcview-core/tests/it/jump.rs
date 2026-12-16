//! The SSH jump host, against a scripted SSH server on 127.0.0.1. Every
//! claim is checked against what that server recorded.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use bmcview_core::config::ProxyDef;
use bmcview_core::jump::{JumpHosts, pin_endpoint};
use bmcview_core::tofu::PinStore;
use bmcview_driver_api::{ErrorKind, Proxy, Publisher};
use bmcview_kit::isoserver::IsoServer;
use bmcview_kit::testkit::FakeBmc;
use bmcview_kit::{http, net};
use bmcview_ssh::HostKeyVerdict;
use bmcview_ssh::testserver::{ForwardMode, Record, Script, TestSshServer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PASSWORD: &str = "test-ssh-secret";
/// The jump host's name on the BMC side of the test network.
const INSIDE: &str = "bastion.test";

fn def(ssh: &TestSshServer) -> ProxyDef {
    toml::from_str(&format!(
        "name = \"lab\"\nkind = \"ssh-jump\"\nhost = \"127.0.0.1\"\nport = {}\n\
         username = \"operator\"\nauth = \"password\"\n",
        ssh.port()
    ))
    .unwrap()
}

async fn server(script: Script) -> TestSshServer {
    TestSshServer::start(Script {
        known_hosts: vec!["localhost".into(), INSIDE.into()],
        ..script
    })
    .await
}

/// A jump host whose key the user has already accepted.
fn trusted(ssh: &TestSshServer) -> (JumpHosts, ProxyDef) {
    let pins = Arc::new(PinStore::in_memory());
    let def = def(ssh);
    pins.trust(&pin_endpoint(&def), &ssh.fingerprint()).unwrap();
    (JumpHosts::new(pins), def)
}

fn router() -> Router {
    Router::new().route("/hello", get(|| async { "hi" }))
}

async fn hello(bmc: &FakeBmc, proxy: &Proxy) -> Result<String, String> {
    let target = bmc.target().with_proxy(Some(proxy.clone()));
    let r = http::client(&target)
        .unwrap()
        .get(format!("{}/hello", target.base_url()))
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?;
    r.text().await.map_err(|e| e.to_string())
}

async fn settled(ssh: &TestSshServer, done: impl Fn(&Record) -> bool) -> Record {
    for _ in 0..250 {
        let record = ssh.record();
        if done(&record) {
            return record;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    ssh.record()
}

#[tokio::test]
async fn every_connection_is_a_channel_on_one_shared_ssh_connection() {
    let ssh = server(Script::default()).await;
    let (jumps, def) = trusted(&ssh);
    let a = FakeBmc::start(router()).await;
    let b = FakeBmc::start(router()).await;

    let proxy = jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    assert_eq!(proxy.host, "127.0.0.1");
    assert_eq!(hello(&a, &proxy).await.unwrap(), "hi");
    assert_eq!(hello(&b, &proxy).await.unwrap(), "hi");
    // Asking again gives the same endpoint, not a second login.
    let again = jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    assert_eq!(again, proxy);
    assert_eq!(hello(&a, &again).await.unwrap(), "hi");

    let record = ssh.record();
    assert_eq!(record.connections, 1);
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert_eq!(record.auth[0].method, "password");
    assert!(record.auth[0].accepted);
    // The names went to the jump host unresolved, each with its port.
    assert_eq!(
        record.direct,
        vec![
            ("localhost".to_owned(), u32::from(a.port), true),
            ("localhost".to_owned(), u32::from(b.port), true),
            ("localhost".to_owned(), u32::from(a.port), true),
        ]
    );

    // A place the jump host cannot reach is an error, not a direct
    // connection: nothing listens for it but the jump host heard of it.
    let target = a.target().with_proxy(Some(proxy.clone()));
    let e = net::dial(&target, 9).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable, "{e}");
    assert_eq!(
        ssh.record().direct.last().unwrap(),
        &("localhost".to_owned(), 9, false)
    );
    jumps.close_all().await;
}

/// Speaks SOCKS5 by hand up to the point where the endpoint answers the
/// authentication; returns that answer.
async fn knock(proxy: &Proxy, methods: &[u8], login: Option<(&str, &str)>) -> Vec<u8> {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    let mut hello = vec![5, methods.len() as u8];
    hello.extend_from_slice(methods);
    tcp.write_all(&hello).await.unwrap();
    let mut answer = [0u8; 2];
    tcp.read_exact(&mut answer).await.unwrap();
    let Some((user, pass)) = login else {
        // Whatever was answered, try to CONNECT anyway.
        let _ = tcp
            .write_all(&[
                5, 1, 0, 3, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0, 80,
            ])
            .await;
        let rest = to_end(&mut tcp).await;
        assert!(rest.is_empty(), "answered a CONNECT: {rest:?}");
        return answer.to_vec();
    };
    assert_eq!(answer, [5, 2]);
    let mut m = vec![1, user.len() as u8];
    m.extend_from_slice(user.as_bytes());
    m.push(pass.len() as u8);
    m.extend_from_slice(pass.as_bytes());
    // The CONNECT rides along, as an impatient client would send it.
    m.extend_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
    tcp.write_all(&m).await.unwrap();
    to_end(&mut tcp).await
}

/// Everything the endpoint sends until it hangs up. An endpoint that keeps
/// the connection open has let the client in.
async fn to_end(tcp: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    match tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut rest)).await {
        Ok(_) => rest,
        Err(_) => panic!("not turned away: connection still open after {rest:?}"),
    }
}

#[tokio::test]
async fn loopback_endpoint_turns_away_clients_without_the_per_run_credential() {
    let ssh = server(Script::default()).await;
    let (jumps, def) = trusted(&ssh);
    let bmc = FakeBmc::start(router()).await;
    let proxy = jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    let (user, pass) = proxy.auth.clone().expect("the endpoint has credentials");
    assert!(user.len() >= 32 && pass.len() >= 32);
    assert_ne!(user, pass);

    // No authentication offered: "no acceptable method", then nothing.
    assert_eq!(knock(&proxy, &[0], None).await, [5, 0xff]);
    // Right user, wrong password; wrong user, right password; the jump
    // host's own SSH login.
    assert_eq!(knock(&proxy, &[0, 2], Some((&user, "guess"))).await, [1, 1]);
    assert_eq!(knock(&proxy, &[2], Some(("guess", &pass))).await, [1, 1]);
    assert_eq!(
        knock(&proxy, &[2], Some(("operator", PASSWORD))).await,
        [1, 1]
    );
    // The kit's own client, without and with wrong credentials.
    let bare = Proxy::socks5("127.0.0.1", proxy.port);
    let e = hello(&bmc, &bare).await.unwrap_err();
    assert!(!e.is_empty());
    let wrong = bare.clone().with_auth(&user, "guess");
    let target = bmc.target().with_proxy(Some(wrong));
    let e = net::dial(&target, bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AccessDenied, "{e}");

    // None of that became a channel on the jump host.
    let record = ssh.record();
    assert_eq!(record.direct, vec![], "{:?}", record.direct);
    assert_eq!(record.connections, 1);

    // The control: the same request with the credential does.
    assert_eq!(hello(&bmc, &proxy).await.unwrap(), "hi");
    assert_eq!(ssh.record().direct.len(), 1);

    // Another run has other credentials.
    let (other, def2) = trusted(&ssh);
    let second = other.proxy(&def2, Some(PASSWORD)).await.unwrap();
    assert_ne!(second.auth, proxy.auth);
}

#[tokio::test]
async fn wrong_password_is_tried_once_however_many_bmcs_ask() {
    let ssh = server(Script::default()).await;
    let (jumps, def) = trusted(&ssh);
    for _ in 0..4 {
        let e = jumps
            .proxy(&def, Some("not-the-password"))
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
        assert!(!format!("{e} {e:?}").contains("not-the-password"));
    }
    let record = ssh.record();
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert!(!record.auth[0].accepted);
    assert_eq!(record.connections, 1);
    assert!(record.direct.is_empty());

    // The user corrects the password: forgotten, one new attempt.
    jumps.forget(&def).await;
    jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    let record = ssh.record();
    assert_eq!(record.auth.len(), 2);
    assert!(record.auth[1].accepted);
}

#[tokio::test]
async fn password_login_without_a_stored_password_contacts_nothing() {
    let ssh = server(Script::default()).await;
    let (jumps, def) = trusted(&ssh);
    let e = jumps.proxy(&def, None).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Local, "{e}");
    assert_eq!(ssh.record().connections, 0);
}

#[tokio::test]
async fn unknown_and_changed_host_keys_are_refused_before_any_login() {
    let ssh = server(Script::default()).await;
    let pins = Arc::new(PinStore::in_memory());
    let jumps = JumpHosts::new(pins.clone());
    let def = def(&ssh);

    // First contact: refused, and the prompt gets the server's fingerprint.
    let e = jumps.proxy(&def, Some(PASSWORD)).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
    assert!(ssh.record().auth.is_empty());
    let HostKeyVerdict::New { fingerprint } = jumps.host_key(&def).await.unwrap() else {
        panic!("not new");
    };
    assert_eq!(fingerprint, ssh.fingerprint());
    assert!(ssh.record().auth.is_empty(), "looking is not logging in");
    assert_eq!(
        pins.get(&pin_endpoint(&def)),
        None,
        "looking is not trusting"
    );

    // The user says yes.
    jumps.trust(&def, &fingerprint).unwrap();
    assert_eq!(jumps.host_key(&def).await.unwrap(), HostKeyVerdict::Trusted);
    jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    assert_eq!(ssh.record().auth.len(), 1);

    // The key changes under the pin.
    let old = ssh.fingerprint();
    ssh.replace_host_key();
    assert_ne!(ssh.fingerprint(), old);
    jumps.forget(&def).await;
    let e = jumps.proxy(&def, Some(PASSWORD)).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
    assert_eq!(ssh.record().auth.len(), 1, "no credential to a changed key");
    assert_eq!(
        jumps.host_key(&def).await.unwrap(),
        HostKeyVerdict::Changed {
            pinned: old,
            presented: ssh.fingerprint()
        }
    );
    // A refused key is not remembered as a refused login: once the user
    // accepts the new key, the next use works without `forget`.
    jumps.trust(&def, &ssh.fingerprint()).unwrap();
    jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    assert_eq!(ssh.record().auth.len(), 2);
}

fn image(dir: &tempfile::TempDir) -> (std::path::PathBuf, Vec<u8>) {
    let bytes: Vec<u8> = (0..300_000u32).map(|n| (n * 31 % 251) as u8).collect();
    let path = dir.path().join("install disc.iso");
    std::fs::write(&path, &bytes).unwrap();
    (path, bytes)
}

/// What a BMC does with a media URL: connect to the host in it and GET.
/// `INSIDE` is 127.0.0.1 on this test network.
async fn fetch_as_bmc(url: &str) -> (String, Vec<u8>) {
    let rest = url.strip_prefix("http://").expect("an http URL");
    let (authority, path) = rest.split_once('/').unwrap();
    let (host, port) = authority.rsplit_once(':').unwrap();
    assert_eq!(
        host, INSIDE,
        "the URL names the jump host as the BMC sees it"
    );
    let mut tcp = TcpStream::connect(("127.0.0.1", port.parse::<u16>().unwrap()))
        .await
        .unwrap();
    tcp.write_all(
        format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut all = Vec::new();
    tcp.read_to_end(&mut all).await.unwrap();
    let split = all
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("an HTTP answer");
    let head = String::from_utf8_lossy(&all[..split]).into_owned();
    (head, all[split + 4..].to_vec())
}

#[tokio::test]
async fn bmc_fetches_the_image_through_a_port_on_the_jump_host() {
    let ssh = server(Script::default()).await;
    let (jumps, def) = trusted(&ssh);
    let dir = tempfile::tempdir().unwrap();
    let (path, bytes) = image(&dir);
    let iso = Arc::new(
        IsoServer::start("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap(),
    );

    let publisher = jumps
        .publisher(&def, Some(PASSWORD), iso.clone(), Some(INSIDE))
        .await
        .unwrap();
    let record = ssh.record();
    assert_eq!(record.forwards.len(), 1, "{:?}", record.forwards);
    let (bind, asked, Some(port)) = record.forwards[0].clone() else {
        panic!("refused: {:?}", record.forwards);
    };
    assert_eq!((bind.as_str(), asked), ("", 0), "every address, any port");
    assert_eq!(publisher.authority(), format!("{INSIDE}:{port}"));
    assert_eq!(record.connections, 1);

    let published = publisher.publish(&path, "10.0.0.7").unwrap();
    assert!(
        published
            .url
            .starts_with(&format!("http://{INSIDE}:{port}/iso/")),
        "{}",
        published.url
    );
    assert!(published.url.ends_with(".iso"));
    // The ISO server's own port is in no URL.
    assert!(!published.url.contains(&iso.local_addr().port().to_string()));

    let (head, body) = fetch_as_bmc(&published.url).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body.len(), bytes.len());
    assert_eq!(
        hex::encode(Sha256::digest(&body)),
        hex::encode(Sha256::digest(&bytes))
    );
    let log = iso.access_log();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!((log[0].status, log[0].bytes), (200, bytes.len() as u64));
    // The self-test connection and the fetch both came in at the jump host.
    assert_eq!(ssh.record().forwarded_connections, 2);

    // Withdrawn: the same URL is gone.
    drop(published);
    let (head, _) = fetch_as_bmc(&format!("http://{INSIDE}:{port}/iso/x/y.iso")).await;
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");

    // Closing tells the jump host to stop listening.
    publisher.close().await;
    let record = settled(&ssh, |r| !r.cancelled_forwards.is_empty()).await;
    assert_eq!(record.cancelled_forwards.len(), 1);
}

#[tokio::test]
async fn jump_host_that_refuses_to_listen_is_reported_with_the_alternative() {
    let ssh = server(Script {
        forward: ForwardMode::Refuse,
        ..Script::default()
    })
    .await;
    let (jumps, def) = trusted(&ssh);
    let iso = Arc::new(
        IsoServer::start("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap(),
    );
    let Err(e) = jumps
        .publisher(&def, Some(PASSWORD), iso.clone(), Some(INSIDE))
        .await
    else {
        panic!("published");
    };
    assert_eq!(e.kind, ErrorKind::AccessDenied, "{e}");
    assert!(e.detail.contains("refused to listen"), "{e}");
    assert!(e.detail.contains("mount the image by URL"), "{e}");
    let record = ssh.record();
    assert_eq!(record.forwards, vec![(String::new(), 0, None)]);
    assert_eq!(record.forwarded_connections, 0);
    // The jump host itself stays usable.
    jumps.proxy(&def, Some(PASSWORD)).await.unwrap();
    assert_eq!(ssh.record().connections, 1);
}

/// The twin: the jump host says yes, but nothing a BMC could connect to
/// listens. A URL handed out now would be a mount that never loads.
#[tokio::test]
async fn jump_host_that_agrees_but_does_not_listen_is_a_failure() {
    let ssh = server(Script {
        forward: ForwardMode::AcceptUnreachable,
        ..Script::default()
    })
    .await;
    let (jumps, def) = trusted(&ssh);
    let iso = Arc::new(
        IsoServer::start("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap(),
    );
    let Err(e) = jumps
        .publisher(&def, Some(PASSWORD), iso.clone(), Some(INSIDE))
        .await
    else {
        panic!("published");
    };
    assert_eq!(e.kind, ErrorKind::Unreachable, "{e}");
    assert!(e.detail.contains("does not answer"), "{e}");
    assert!(e.detail.contains("mount the image by URL"), "{e}");
    let record = settled(&ssh, |r| !r.cancelled_forwards.is_empty()).await;
    assert!(matches!(record.forwards[..], [(_, 0, Some(_))]));
    assert_eq!(record.cancelled_forwards.len(), 1, "the request is undone");
    assert!(iso.access_log().is_empty());
}
