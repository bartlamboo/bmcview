//! F30 (ruling R7): the web-UI hand-off. The forward listens on 127.0.0.1
//! only, relays HTTP to the BMC under the BMC's own name (a BMC that refuses
//! any other `Host` answers through it), checks the BMC's certificate
//! against the pins itself, closes when idle, and the browser gets its URL
//! through a trait.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::forward::{self, BrowserLauncher, Forward, Forwards};
use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{ErrorKind, Target};
use bmcview_kit::testkit::{FakeHttpProxy, FakeSocks, FakeTls, TlsIdentity, blob};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const LONG: Duration = Duration::from_secs(900);
const TIMEOUT: Duration = Duration::from_secs(10);

fn vacant_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

/// A fake BMC that only the proxy fake can reach, and a target for it.
async fn behind_proxy() -> (FakeTls, FakeHttpProxy, Target, Arc<PinStore>) {
    let tls = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
    let proxy = FakeHttpProxy::start(None).await;
    let port = vacant_port();
    proxy.route("127.0.0.1", port, tls.port);
    let pins = Arc::new(PinStore::in_memory());
    let target = Target::new("127.0.0.1", port, Arc::new(PinTrust(pins.clone())))
        .with_proxy(Some(proxy.proxy(None)));
    (tls, proxy, target, pins)
}

/// One request as the fake BMC received it.
#[derive(Debug, Clone, Default)]
struct Seen {
    line: String,
    host: String,
    origin: String,
    referer: String,
}

/// A fake BMC that is strict the way a real one was seen to be: a request
/// whose `Host` is not its own address gets 400. It keeps connections
/// alive, redirects, sets cookies and upgrades `/ws` to an echo.
struct StrictBmc {
    port: u16,
    leaf: Vec<u8>,
    /// The `host:port` it answers to.
    name: Arc<Mutex<String>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<Mutex<usize>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StrictBmc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StrictBmc {
    async fn start() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["bmc.invalid".to_owned()]).unwrap();
        let leaf = made.cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let name = Arc::new(Mutex::new(format!("127.0.0.1:{port}")));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0));
        let (n, s, c) = (name.clone(), seen.clone(), connections.clone());
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                *c.lock().unwrap() += 1;
                let (acceptor, n, s) = (acceptor.clone(), n.clone(), s.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = Self::session(tls, &n, &s).await;
                    }
                });
            }
        });
        Self {
            port,
            leaf,
            name,
            seen,
            connections,
            task,
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        *self.connections.lock().unwrap()
    }

    async fn session(
        mut tls: tokio_rustls::server::TlsStream<TcpStream>,
        name: &Mutex<String>,
        seen: &Mutex<Vec<Seen>>,
    ) -> std::io::Result<()> {
        loop {
            let (head, _) = read_head(&mut tls).await?;
            let field = |wanted: &str| {
                head.lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case(wanted))
                    .map(|(_, v)| v.trim().to_owned())
                    .unwrap_or_default()
            };
            let request = Seen {
                line: head.lines().next().unwrap_or_default().to_owned(),
                host: field("host"),
                origin: field("origin"),
                referer: field("referer"),
            };
            seen.lock().unwrap().push(request.clone());
            let name = name.lock().unwrap().clone();
            let path = request
                .line
                .split(' ')
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let (status, extra, body): (&str, String, Vec<u8>) = if request.host != name {
                ("400 Bad Request", String::new(), b"bad host".to_vec())
            } else if path == "/blob" {
                ("200 OK", String::new(), blob())
            } else if path == "/redirect" {
                (
                    "302 Found",
                    format!("Location: https://{name}/login?next=1\r\n"),
                    Vec::new(),
                )
            } else if path == "/elsewhere" {
                (
                    "302 Found",
                    "Location: https://vendor.invalid/help\r\n".to_owned(),
                    Vec::new(),
                )
            } else if path == "/cookie" {
                (
                    "200 OK",
                    "Set-Cookie: sid=abc; Path=/; Domain=127.0.0.1; Secure; HttpOnly\r\n\
                     Set-Cookie: plain=1; Path=/\r\n"
                        .to_owned(),
                    b"cookies".to_vec(),
                )
            } else if path == "/ws" {
                tls.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                      Upgrade: websocket\r\n\r\n",
                )
                .await?;
                let mut buf = [0u8; 256];
                loop {
                    let n = tls.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    tls.write_all(&buf[..n]).await?;
                }
            } else {
                (
                    "200 OK",
                    String::new(),
                    format!("origin={};referer={}", request.origin, request.referer).into_bytes(),
                )
            };
            let head = format!(
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\n\r\n",
                body.len()
            );
            tls.write_all(head.as_bytes()).await?;
            tls.write_all(&body).await?;
        }
    }
}

/// Reads up to the end of an HTTP head; returns it and what came after.
async fn read_head<S: AsyncReadExt + Unpin>(stream: &mut S) -> std::io::Result<(String, Vec<u8>)> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&seen[..end]).into_owned();
            return Ok((head, seen[end + 4..].to_vec()));
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        seen.extend_from_slice(&buf[..n]);
    }
}

/// A strict fake BMC behind a proxy, its certificate pinned as the
/// application would have it after a first connection.
async fn strict_behind_proxy() -> (StrictBmc, FakeHttpProxy, Target) {
    let bmc = StrictBmc::start().await;
    let proxy = FakeHttpProxy::start(None).await;
    let port = vacant_port();
    proxy.route("127.0.0.1", port, bmc.port);
    *bmc.name.lock().unwrap() = format!("127.0.0.1:{port}");
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(
        &tofu::endpoint("127.0.0.1", port),
        &tofu::fingerprint(&bmc.leaf),
    )
    .unwrap();
    let target = Target::new("127.0.0.1", port, Arc::new(PinTrust(pins)))
        .with_proxy(Some(proxy.proxy(None)));
    (bmc, proxy, target)
}

/// What a browser does: a TLS connection to the forward, accepting the
/// certificate it shows (after the warning). Returns that certificate's
/// fingerprint too.
async fn as_browser(forward: &Forward) -> (bmcview_kit::net::Secure, String) {
    let pins = Arc::new(PinStore::in_memory());
    let seen = tofu::check(pins.clone(), "127.0.0.1", forward.port(), TIMEOUT)
        .await
        .unwrap();
    let Verdict::NewCertificate { fingerprint } = seen else {
        panic!("{seen:?}");
    };
    pins.trust(&tofu::endpoint("127.0.0.1", forward.port()), &fingerprint)
        .unwrap();
    let local = Target::new("127.0.0.1", forward.port(), Arc::new(PinTrust(pins)));
    let stream = bmcview_kit::net::dial_tls(&local, forward.port())
        .await
        .unwrap();
    (stream, fingerprint)
}

/// Sends one request (`extra` = further header lines, each ending in CRLF)
/// with the `Host` a browser sends to the forward; returns head and body.
async fn get(
    stream: &mut bmcview_kit::net::Secure,
    forward: &Forward,
    path: &str,
    extra: &str,
) -> (String, Vec<u8>) {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{extra}\r\n",
        forward.port()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let (head, mut body) = read_head(stream).await.unwrap();
    let length: usize = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.trim().parse().unwrap());
    while body.len() < length {
        let mut buf = vec![0u8; 65536];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(
            n > 0,
            "the body ended after {} of {length} bytes",
            body.len()
        );
        body.extend_from_slice(&buf[..n]);
    }
    (head, body)
}

fn status(head: &str) -> &str {
    head.lines().next().unwrap_or_default()
}

fn fields<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect()
}

#[derive(Default)]
struct Recorder {
    urls: Mutex<Vec<String>>,
    fail: bool,
}

impl BrowserLauncher for Recorder {
    fn open(&self, url: &str) -> Result<(), String> {
        self.urls.lock().unwrap().push(url.to_owned());
        if self.fail {
            Err("no browser here".into())
        } else {
            Ok(())
        }
    }
}

async fn connects(addr: &str) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

async fn wait_closed(forward: &Forward) {
    for _ in 0..1000 {
        if forward.is_closed() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the forward did not close within 10 s");
}

#[tokio::test]
async fn listens_on_loopback_only() {
    let (_tls, _proxy, target, _pins) = behind_proxy().await;
    let forward = Forward::start(target, LONG).await.unwrap();
    let port = forward.port();
    assert_eq!(
        forward.local_addr().to_string(),
        format!("127.0.0.1:{port}")
    );
    assert!(connects(&format!("127.0.0.1:{port}")).await);
    // Other addresses of this machine: nobody listens there.
    assert!(!connects(&format!("127.0.0.2:{port}")).await);
    assert!(!connects(&format!("[::1]:{port}")).await);
}

/// The reason the forward is an HTTP relay: seen live, a BMC that answers
/// 400 unless `Host` is its own address.
#[tokio::test]
async fn a_bmc_that_insists_on_its_own_host_name_answers_through_the_forward() {
    let (bmc, proxy, target) = strict_behind_proxy().await;
    let name = format!("127.0.0.1:{}", target.port);

    // The fake really is strict: what a byte pipe would deliver is refused.
    let mut direct = bmcview_kit::net::dial_tls(&target, target.port)
        .await
        .unwrap();
    direct
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
        .await
        .unwrap();
    let (refused, _) = read_head(&mut direct).await.unwrap();
    assert_eq!(status(&refused), "HTTP/1.1 400 Bad Request");
    drop(direct);
    let before = proxy.connects().len();

    let forward = Forward::start(target.clone(), LONG).await.unwrap();
    assert_eq!(proxy.connects().len(), before, "nothing is dialled yet");
    let (mut tls, shown) = as_browser(&forward).await;
    // TLS ends at the forward: the browser sees a certificate of its own,
    // not the BMC's.
    assert_ne!(shown, tofu::fingerprint(&bmc.leaf));

    // 1 MiB, byte for byte, and a second request on the same connection.
    let (head, body) = get(&mut tls, &forward, "/blob", "").await;
    assert_eq!(status(&head), "HTTP/1.1 200 OK");
    assert!(body == blob(), "{} bytes", body.len());
    let local = format!("https://127.0.0.1:{}", forward.port());
    let (head, body) = get(
        &mut tls,
        &forward,
        "/who",
        &format!("Origin: {local}\r\nReferer: {local}/index.html?a=1\r\n"),
    )
    .await;
    assert_eq!(status(&head), "HTTP/1.1 200 OK");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("origin=https://{name};referer=https://{name}/index.html?a=1")
    );

    let seen = bmc.seen();
    let through: Vec<&Seen> = seen.iter().skip(1).collect();
    assert_eq!(through.len(), 2, "{seen:?}");
    assert_eq!(through[0].line, "GET /blob HTTP/1.1");
    assert!(through.iter().all(|s| s.host == name), "{seen:?}");
    // One connection to the BMC for the one browser connection, through
    // the proxy.
    assert_eq!(proxy.connects().len(), before + 1);
    assert!(proxy.connects().iter().all(|c| *c == name));
}

#[tokio::test]
async fn redirects_and_cookies_come_back_under_the_local_name() {
    let (_bmc, _proxy, target) = strict_behind_proxy().await;
    let forward = Forward::start(target, LONG).await.unwrap();
    let (mut tls, _) = as_browser(&forward).await;

    let (head, _) = get(&mut tls, &forward, "/redirect", "").await;
    assert_eq!(status(&head), "HTTP/1.1 302 Found");
    assert_eq!(
        fields(&head, "location"),
        vec![format!("https://127.0.0.1:{}/login?next=1", forward.port())]
    );
    // A redirect to somewhere else is not ours to change.
    let (head, _) = get(&mut tls, &forward, "/elsewhere", "").await;
    assert_eq!(
        fields(&head, "location"),
        vec!["https://vendor.invalid/help"]
    );
    // An origin that is not the forward's is passed as it came.
    let (_, body) = get(
        &mut tls,
        &forward,
        "/who",
        "Origin: https://other.invalid\r\n",
    )
    .await;
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "origin=https://other.invalid;referer="
    );

    let (head, body) = get(&mut tls, &forward, "/cookie", "").await;
    assert_eq!(body, b"cookies");
    assert_eq!(
        fields(&head, "set-cookie"),
        vec!["sid=abc; Path=/; Secure; HttpOnly", "plain=1; Path=/"]
    );
}

#[tokio::test]
async fn an_upgraded_connection_passes_bytes_both_ways() {
    let (bmc, _proxy, target) = strict_behind_proxy().await;
    let forward = Forward::start(target.clone(), LONG).await.unwrap();
    let mut tls = upgraded(&forward).await;
    for chunk in [&b"\x81\x05hello"[..], &[0u8, 255, 13, 10, 13, 10][..]] {
        tls.write_all(chunk).await.unwrap();
        let mut back = vec![0u8; chunk.len()];
        tls.read_exact(&mut back).await.unwrap();
        assert_eq!(back, chunk);
    }
    let seen = bmc.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, format!("127.0.0.1:{}", target.port));
}

/// A browser connection to the forward that asked for `/ws` and got 101.
async fn upgraded(forward: &Forward) -> bmcview_kit::net::Secure {
    let (mut tls, _) = as_browser(forward).await;
    let (head, rest) = get(
        &mut tls,
        forward,
        "/ws",
        "Connection: Upgrade\r\nUpgrade: websocket\r\n",
    )
    .await;
    assert_eq!(status(&head), "HTTP/1.1 101 Switching Protocols");
    assert_eq!(fields(&head, "upgrade"), vec!["websocket"]);
    assert!(rest.is_empty());
    tls
}

/// The forward speaks for the application, so it holds the BMC to the
/// application's pins: an unknown or changed certificate is not relayed.
#[tokio::test]
async fn a_bmc_whose_certificate_is_not_the_pinned_one_gets_nothing() {
    for pinned in [None, Some(tofu::fingerprint(b"another certificate"))] {
        let tls = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
        let pins = Arc::new(PinStore::in_memory());
        if let Some(pin) = &pinned {
            pins.trust(&tofu::endpoint("127.0.0.1", tls.port), pin)
                .unwrap();
        }
        let target = Target::new("127.0.0.1", tls.port, Arc::new(PinTrust(pins)));
        let forward = Forward::start(target, LONG).await.unwrap();
        let (mut client, _) = as_browser(&forward).await;
        let (head, body) = get(&mut client, &forward, "/", "Cookie: sid=secret\r\n").await;
        assert_eq!(status(&head), "HTTP/1.1 502 Bad Gateway", "{pinned:?}");
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("bmcview: "), "{text}");
        assert!(text.contains("certificate"), "{text}");
        tls.settled(1).await;
        assert_eq!(tls.app_bytes(), 0, "the request reached an untrusted BMC");
        assert!(tls.requests().is_empty());
    }
}

/// A SOCKS5 target works the same way.
#[tokio::test]
async fn forwards_through_socks_too() {
    let bmc = StrictBmc::start().await;
    let socks = FakeSocks::start(None).await;
    let port = vacant_port();
    socks.route("127.0.0.1", port, bmc.port);
    *bmc.name.lock().unwrap() = format!("127.0.0.1:{port}");
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(
        &tofu::endpoint("127.0.0.1", port),
        &tofu::fingerprint(&bmc.leaf),
    )
    .unwrap();
    let target = Target::new("127.0.0.1", port, Arc::new(PinTrust(pins)))
        .with_proxy(Some(socks.proxy(None)));
    let forward = Forward::start(target, LONG).await.unwrap();
    let (mut tls, _) = as_browser(&forward).await;
    let (head, _) = get(&mut tls, &forward, "/who", "").await;
    assert_eq!(status(&head), "HTTP/1.1 200 OK");
    assert_eq!(socks.connects(), vec![format!("127.0.0.1:{port}")]);
}

#[tokio::test]
async fn closes_after_idle_and_cuts_its_connections() {
    let (bmc, _proxy, target) = strict_behind_proxy().await;
    let idle = Duration::from_millis(1000);
    let forward = Forward::start(target, idle).await.unwrap();
    let port = forward.port();
    let mut client = upgraded(&forward).await;

    // Traffic keeps it open well past the idle time.
    let started = std::time::Instant::now();
    let mut answer = [0u8; 1];
    while started.elapsed() < idle * 5 / 2 {
        client.write_all(b"x").await.unwrap();
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"x");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!forward.is_closed(), "closed while in use");

    // Silence closes it: not before the idle time, and then for good.
    let quiet = std::time::Instant::now();
    wait_closed(&forward).await;
    assert!(
        quiet.elapsed() >= idle - Duration::from_millis(250),
        "{:?}",
        quiet.elapsed()
    );
    // The open connection is cut...
    let cut = tokio::time::timeout(Duration::from_secs(5), client.read(&mut answer)).await;
    assert!(matches!(cut, Ok(Ok(0) | Err(_))), "{cut:?}");
    // ...and the port is gone.
    assert!(!connects(&format!("127.0.0.1:{port}")).await);
    assert_eq!(bmc.connections(), 1);
}

#[tokio::test]
async fn close_stops_listening_and_cuts_connections() {
    let (_bmc, _proxy, target) = strict_behind_proxy().await;
    let forward = Forward::start(target, LONG).await.unwrap();
    let port = forward.port();
    let mut client = upgraded(&forward).await;
    client.write_all(b"ping").await.unwrap();
    let mut answer = [0u8; 4];
    client.read_exact(&mut answer).await.unwrap();
    // A second browser connection that is between requests.
    let (mut waiting, _) = as_browser(&forward).await;
    get(&mut waiting, &forward, "/who", "").await;

    forward.close();
    assert!(forward.is_closed());
    for stream in [&mut client, &mut waiting] {
        let cut = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut answer)).await;
        assert!(matches!(cut, Ok(Ok(0) | Err(_))), "{cut:?}");
    }
    // The listener is dropped when the aborted task is; give it a moment.
    let mut refused = false;
    for _ in 0..200 {
        if !connects(&format!("127.0.0.1:{port}")).await {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(refused, "still listening after close");
}

#[tokio::test]
async fn browser_gets_the_bmc_address_when_it_is_directly_reachable() {
    let tls = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
    let trust = Arc::new(PinTrust(Arc::new(PinStore::in_memory())));
    let forwards = Forwards::default();
    let browser = Recorder::default();

    let target = Target::new("localhost", tls.port, trust.clone());
    let url = forward::open_web_ui(&forwards, "id-1", &target, &browser)
        .await
        .unwrap();
    assert_eq!(url, format!("https://localhost:{}/", tls.port));
    // Default port and an IPv6 literal.
    let target = Target::new("2001:db8::7", 443, trust);
    forward::open_web_ui(&forwards, "id-2", &target, &browser)
        .await
        .unwrap();
    assert_eq!(
        *browser.urls.lock().unwrap(),
        vec![
            format!("https://localhost:{}/", tls.port),
            "https://[2001:db8::7]/".to_owned()
        ]
    );
    // No forward, and bmcview itself contacted nothing.
    assert_eq!(forwards.live(), 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(tls.connections(), 0);
}

#[tokio::test]
async fn browser_gets_the_local_forward_when_there_is_a_proxy() {
    let (tls, proxy, target, pins) = behind_proxy().await;
    pins.trust(
        &tofu::endpoint("127.0.0.1", target.port),
        &tofu::fingerprint(&tls.leaf_der()),
    )
    .unwrap();
    let forwards = Forwards::new(LONG);
    let browser = Recorder::default();

    let url = forward::open_web_ui(&forwards, "id-1", &target, &browser)
        .await
        .unwrap();
    let live = forwards.get("id-1").expect("a forward for this BMC");
    assert_eq!(url, format!("https://127.0.0.1:{}/", live.port()));
    assert_eq!(*browser.urls.lock().unwrap(), vec![url.clone()]);
    assert_eq!(forwards.live(), 1);
    assert!(
        proxy.requests().is_empty(),
        "opening the browser dials nothing"
    );

    // The URL the browser got leads to the fake BMC.
    let (mut client, _) = as_browser(&live).await;
    let (head, body) = get(&mut client, &live, "/", "").await;
    assert_eq!(status(&head), "HTTP/1.1 200 OK");
    assert_eq!(body, FakeTls::BODY.as_bytes());
    assert_eq!(tls.requests(), vec!["GET / HTTP/1.1"]);

    // Asking again reuses the forward; another BMC gets its own.
    let again = forward::open_web_ui(&forwards, "id-1", &target, &browser)
        .await
        .unwrap();
    assert_eq!(again, url);
    let other = forward::open_web_ui(&forwards, "id-2", &target, &browser)
        .await
        .unwrap();
    assert_ne!(other, url);
    assert_eq!(forwards.live(), 2);
    assert_eq!(browser.urls.lock().unwrap().len(), 3);

    // App exit.
    let port = live.port();
    forwards.close_all();
    assert_eq!(forwards.live(), 0);
    assert!(live.is_closed());
    let mut refused = false;
    for _ in 0..200 {
        if !connects(&format!("127.0.0.1:{port}")).await {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(refused, "still listening after close_all");
}

#[tokio::test]
async fn a_browser_that_does_not_start_is_reported() {
    let trust = Arc::new(PinTrust(Arc::new(PinStore::in_memory())));
    let target = Target::new("localhost", 443, trust);
    let browser = Recorder {
        fail: true,
        ..Recorder::default()
    };
    let e = forward::open_web_ui(&Forwards::default(), "id", &target, &browser)
        .await
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Local);
    assert!(e.to_string().contains("no browser here"), "{e}");
}

/// The real launcher only takes what this module builds.
#[test]
fn system_browser_refuses_anything_but_a_plain_https_url() {
    for url in [
        "file:///etc/passwd",
        "http://127.0.0.1/",
        "https://a b/",
        "-https://x",
        "",
    ] {
        assert!(forward::SystemBrowser.open(url).is_err(), "{url:?}");
    }
}
