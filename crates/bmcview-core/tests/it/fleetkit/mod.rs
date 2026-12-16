//! A fake network for the fleet tests: TLS servers on loopback ports that
//! record what reached them, a dialer that maps made-up addresses to those
//! ports (and to nothing else), and a driver that talks to them.
//!
//! Nothing in here can open a connection to anything but 127.0.0.1.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::fleet::Dialer;
use bmcview_core::tofu;
use bmcview_driver_api::{
    Capabilities, Check, Credentials, Descriptor, Diagnosis, Driver, Error, ErrorKind, Health,
    Probe, SessionInfo, Severity, SystemInfo, Target, async_trait,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn new() -> Self {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        Self {
            cert: ck.cert.der().clone(),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
        }
    }

    pub fn fingerprint(&self) -> String {
        tofu::fingerprint(self.cert.as_ref())
    }
}

/// One HTTP request as the server saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Default)]
pub struct Record {
    /// TCP connections accepted.
    pub accepts: usize,
    /// TLS handshakes the server completed.
    pub handshakes: usize,
    /// Connections the server is done with (closed on its side).
    pub finished: usize,
    pub requests: Vec<Seen>,
}

/// Counts how many connections are being held at the same moment, over all
/// hosts that share it. A connection is "held" from its accept until the
/// server starts the handshake, a time in which its client is certainly
/// still busy with it.
#[derive(Default)]
pub struct Gauge {
    now: AtomicUsize,
    max: AtomicUsize,
}

impl Gauge {
    fn enter(&self) {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.max.fetch_max(now, Ordering::SeqCst);
    }

    fn leave(&self) {
        self.now.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn max(&self) -> usize {
        self.max.load(Ordering::SeqCst)
    }
}

type Handler = Arc<dyn Fn(&Seen) -> (u16, String) + Send + Sync>;

/// A TLS server on a loopback port.
pub struct FakeHost {
    pub port: u16,
    pub fingerprint: String,
    record: Arc<Mutex<Record>>,
    handler: Arc<Mutex<Handler>>,
}

pub struct HostOptions {
    /// Wait this long after the accept before starting the handshake.
    pub hold: Duration,
    pub gauge: Option<Arc<Gauge>>,
    /// False: accept the connection and close it without speaking TLS.
    pub tls: bool,
}

impl Default for HostOptions {
    fn default() -> Self {
        Self {
            hold: Duration::ZERO,
            gauge: None,
            tls: true,
        }
    }
}

impl FakeHost {
    pub async fn start(identity: &Identity) -> Self {
        Self::start_with(identity, HostOptions::default()).await
    }

    pub async fn start_with(identity: &Identity, options: HostOptions) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let record: Arc<Mutex<Record>> = Arc::default();
        let not_found: Handler = Arc::new(|_| (404, String::new()));
        let handler = Arc::new(Mutex::new(not_found));
        let (rec, han) = (record.clone(), handler.clone());
        let options = Arc::new(options);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                rec.lock().unwrap().accepts += 1;
                let (acceptor, rec, han, options) =
                    (acceptor.clone(), rec.clone(), han.clone(), options.clone());
                tokio::spawn(async move {
                    serve(tcp, acceptor, &rec, han, &options).await;
                    rec.lock().unwrap().finished += 1;
                });
            }
        });
        Self {
            port,
            fingerprint: identity.fingerprint(),
            record,
            handler,
        }
    }

    /// Answers every request with what `handler` returns (status, body).
    pub fn handle(&self, handler: impl Fn(&Seen) -> (u16, String) + Send + Sync + 'static) {
        *self.handler.lock().unwrap() = Arc::new(handler);
    }

    pub fn accepts(&self) -> usize {
        self.record.lock().unwrap().accepts
    }

    /// Waits until the server is done with every connection it accepted,
    /// so that nothing can still arrive, and returns the requests.
    pub async fn settled(&self) -> Vec<Seen> {
        eventually("every connection closed", || {
            let rec = self.record.lock().unwrap();
            rec.finished == rec.accepts
        })
        .await;
        self.requests()
    }

    pub fn handshakes(&self) -> usize {
        self.record.lock().unwrap().handshakes
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.record.lock().unwrap().requests.clone()
    }

    /// How many requests of `method` to `path` arrived.
    pub fn count(&self, method: &str, path: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.method == method && r.path == path)
            .count()
    }
}

async fn serve(
    tcp: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    rec: &Mutex<Record>,
    han: Arc<Mutex<Handler>>,
    options: &HostOptions,
) {
    if let Some(gauge) = &options.gauge {
        gauge.enter();
    }
    tokio::time::sleep(options.hold).await;
    if let Some(gauge) = &options.gauge {
        gauge.leave();
    }
    if !options.tls {
        return;
    }
    let Ok(mut tls) = acceptor.accept(tcp).await else {
        return;
    };
    rec.lock().unwrap().handshakes += 1;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    let head = loop {
        match tls.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break String::from_utf8_lossy(&bytes[..end]).into_owned();
        }
    };
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let seen = Seen {
        method: first.next().unwrap_or_default().to_owned(),
        path: first.next().unwrap_or_default().to_owned(),
        headers: lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_lowercase(), v.trim().to_owned()))
            .collect(),
    };
    let handler = han.lock().unwrap().clone();
    let (status, body) = handler(&seen);
    rec.lock().unwrap().requests.push(seen);
    let answer = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.write_all(answer.as_bytes()).await;
    let _ = tls.shutdown().await;
}

/// A loopback port nothing listens on.
pub async fn closed_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

/// One dial the code under test made.
#[derive(Debug, Clone)]
pub struct Dial {
    pub host: String,
    pub port: u16,
    pub at: tokio::time::Instant,
}

/// The fake network: made-up addresses and names mapped to loopback ports.
/// An address that is not in the table is unreachable at once, without a
/// socket.
#[derive(Default)]
pub struct Net {
    ports: Mutex<HashMap<String, u16>>,
    names: Mutex<HashMap<String, Vec<IpAddr>>>,
    dials: Mutex<Vec<Dial>>,
    /// Connections made by the test drivers (not through [`Dialer`]).
    driver_dials: Mutex<Vec<String>>,
    resolves: Mutex<Vec<String>>,
}

impl Net {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn map(&self, host: &str, real_port: u16) {
        self.ports
            .lock()
            .unwrap()
            .insert(host.to_owned(), real_port);
    }

    pub fn name(&self, name: &str, addresses: &[&str]) {
        let addresses = addresses.iter().map(|a| a.parse().unwrap()).collect();
        self.names
            .lock()
            .unwrap()
            .insert(name.to_owned(), addresses);
    }

    pub fn dials(&self) -> Vec<Dial> {
        self.dials.lock().unwrap().clone()
    }

    pub fn dials_to(&self, host: &str) -> usize {
        self.dials().iter().filter(|d| d.host == host).count()
    }

    pub fn driver_dials(&self) -> Vec<String> {
        self.driver_dials.lock().unwrap().clone()
    }

    pub fn resolves(&self) -> Vec<String> {
        self.resolves.lock().unwrap().clone()
    }

    async fn open(&self, host: &str) -> Result<TcpStream, Error> {
        let port = self.ports.lock().unwrap().get(host).copied();
        let Some(port) = port else {
            return Err(Error::new(ErrorKind::Unreachable, "no such host (test)"));
        };
        TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| Error::new(ErrorKind::Unreachable, e.to_string()))
    }

    /// One HTTPS request by a test driver: returns status and body.
    pub async fn request(
        &self,
        target: &Target,
        method: &str,
        path: &str,
        authorization: Option<&str>,
    ) -> Result<(u16, String), Error> {
        self.driver_dials.lock().unwrap().push(target.host.clone());
        let tcp = self.open(&target.host).await?;
        let name = ServerName::try_from(target.host.clone()).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(target.tls())
            .connect(name, tcp)
            .await
            .map_err(|e| Error::new(ErrorKind::Certificate, e.to_string()))?;
        let auth = authorization
            .map(|a| format!("Authorization: {a}\r\n"))
            .unwrap_or_default();
        let request =
            format!("{method} {path} HTTP/1.1\r\nHost: bmc\r\n{auth}Connection: close\r\n\r\n");
        let io = |e: std::io::Error| Error::new(ErrorKind::Disconnected, e.to_string());
        tls.write_all(request.as_bytes()).await.map_err(io)?;
        let mut answer = Vec::new();
        // Some stacks end a closed TLS stream with an error instead of EOF.
        let _ = tls.read_to_end(&mut answer).await;
        let text = String::from_utf8_lossy(&answer).into_owned();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| Error::protocol("no HTTP answer"))?;
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::protocol("no HTTP status"))?;
        Ok((status, body.to_owned()))
    }
}

#[async_trait]
impl Dialer for Net {
    async fn dial(&self, target: &Target, port: u16) -> Result<TcpStream, Error> {
        self.dials.lock().unwrap().push(Dial {
            host: target.host.clone(),
            port,
            at: tokio::time::Instant::now(),
        });
        self.open(&target.host).await
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, Error> {
        self.resolves.lock().unwrap().push(host.to_owned());
        self.names
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .ok_or_else(|| Error::new(ErrorKind::Unreachable, "no such name (test)"))
    }
}

/// The password the tests log in with. It must never show up in a report.
pub const PASSWORD: &str = "canary-Pw-7781";

pub fn creds() -> Credentials {
    Credentials::new("admin", PASSWORD)
}

/// A driver for the fake hosts. It recognises a host whose `GET /id` answers
/// 200 with a body that starts with the driver's id; the rest of the body is
/// the firmware string. Everything that needs a login sends an
/// `Authorization` header and is written into `calls`. Its `diagnose` is its
/// own: one login (`POST /session`), three service checks, a logout.
pub struct TestDriver {
    descriptor: Descriptor,
    net: Arc<Net>,
    /// Every trait method that was called, in order.
    pub calls: Arc<Mutex<Vec<String>>>,
}

impl TestDriver {
    pub fn new(id: &'static str, net: Arc<Net>, capabilities: Capabilities) -> Self {
        Self {
            descriptor: Descriptor {
                id,
                name: id,
                badge: id,
                icon: None,
                default_port: 443,
                variants: &["v1"],
                capabilities,
            },
            net,
            calls: Arc::default(),
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn called(&self, what: &str) {
        self.calls.lock().unwrap().push(what.to_owned());
    }

    fn basic(creds: &Credentials) -> String {
        format!("Basic {}:{}", creds.username, creds.password())
    }

    /// An authenticated request; maps the fake's status codes to error kinds.
    async fn authed(
        &self,
        target: &Target,
        creds: &Credentials,
        method: &str,
        path: &str,
    ) -> Result<String, Error> {
        let (status, body) = self
            .net
            .request(target, method, path, Some(&Self::basic(creds)))
            .await?;
        match status {
            200 => Ok(body),
            401 => Err(Error::new(ErrorKind::AuthFailed, "login refused")),
            409 => Err(Error::new(ErrorKind::Busy, "in use")),
            503 => Err(Error::new(ErrorKind::SessionLimit, "no free session")),
            other => Err(Error::protocol(format!("HTTP {other}"))),
        }
    }
}

#[async_trait]
impl Driver for TestDriver {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        self.called("probe");
        let (status, body) = self.net.request(target, "GET", "/id", None).await?;
        match body.strip_prefix(self.descriptor.id) {
            Some(rest) if status == 200 => Ok(Some(Probe {
                variant: "v1".into(),
                firmware: Some(rest.trim().to_owned()).filter(|f| !f.is_empty()),
            })),
            _ => Ok(None),
        }
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        self.called("system_info");
        let body = self.authed(target, creds, "GET", "/system").await?;
        Ok(SystemInfo {
            power: if body.contains("on") {
                bmcview_driver_api::PowerState::On
            } else {
                bmcview_driver_api::PowerState::Off
            },
            ..SystemInfo::default()
        })
    }

    async fn health(&self, target: &Target, creds: &Credentials) -> Result<Health, Error> {
        self.called("health");
        let body = self.authed(target, creds, "GET", "/health").await?;
        Ok(Health {
            rollup: if body.contains("critical") {
                Severity::Critical
            } else {
                Severity::Ok
            },
            ..Health::default()
        })
    }

    async fn sessions(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        self.called("sessions");
        let body = self.authed(target, creds, "GET", "/sessions").await?;
        let count: usize = body.trim().parse().unwrap_or(0);
        Ok((0..count)
            .map(|i| SessionInfo {
                id: i.to_string(),
                user: None,
                client: None,
                kind: None,
                current: i == 0,
            })
            .collect())
    }

    async fn diagnose(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
    ) -> Result<Diagnosis, Error> {
        self.called("diagnose");
        let _ = variant;
        // The login. Its failure is the hook's failure.
        self.authed(target, creds, "POST", "/session").await?;
        let check = |result: Result<String, Error>| match result {
            Ok(_) => Check::Passed,
            Err(e) => Check::Failed(e),
        };
        let token = Some("Token t1");
        let get = |path: &'static str| async move {
            let (status, body) = self.net.request(target, "GET", path, token).await?;
            match status {
                200 => Ok(body),
                409 => Err(Error::new(ErrorKind::Busy, "in use")),
                other => Err(Error::protocol(format!("HTTP {other}"))),
            }
        };
        let console = check(get("/console").await);
        let media = check(get("/media").await);
        let sessions = get("/sessions").await;
        let session_count = sessions.as_ref().ok().and_then(|b| b.trim().parse().ok());
        let diagnosis = Diagnosis {
            console,
            media,
            sessions: check(sessions),
            session_count,
        };
        let _ = self.net.request(target, "DELETE", "/session", token).await;
        Ok(diagnosis)
    }
}

/// Waits until `done` holds, at most five seconds.
pub async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

/// The same driver without a `diagnose` of its own: the trait's default.
pub struct DefaultHook(pub TestDriver);

#[async_trait]
impl Driver for DefaultHook {
    fn descriptor(&self) -> &Descriptor {
        self.0.descriptor()
    }

    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        self.0.probe(target).await
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        self.0.system_info(target, creds).await
    }

    async fn sessions(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        self.0.sessions(target, creds).await
    }
}

/// Every capability claimed, so that a test notices when one is used.
pub const EVERYTHING: Capabilities = Capabilities {
    system_info: true,
    power_control: true,
    console: true,
    keyboard: true,
    mouse: true,
    virtual_media: true,
    boot_override: true,
    indicator: true,
    health: true,
    event_log: true,
    sessions: true,
    bmc_reset: true,
};

pub fn target(host: &str, pins: &Arc<tofu::PinStore>) -> Target {
    Target::new(host, 443, Arc::new(tofu::PinTrust(pins.clone())))
}
