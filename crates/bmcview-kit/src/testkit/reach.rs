//! Fakes for reachability and trust tests: an HTTP `CONNECT` proxy, a bare
//! TLS server whose certificate can be replaced, and a test CA.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// `(host, port)` a proxy fake was asked for → the localhost port it really
/// connects to. This is how a fake BMC is made reachable *only* through the
/// proxy: the address the client knows has no listener.
pub type Routes = Arc<Mutex<HashMap<String, u16>>>;

pub(super) async fn connect_routed(routes: &Routes, host: &str, port: u16) -> Option<TcpStream> {
    let routed = routes
        .lock()
        .unwrap()
        .get(&format!("{host}:{port}"))
        .copied();
    match routed {
        Some(real) => TcpStream::connect(("127.0.0.1", real)).await.ok(),
        None => TcpStream::connect((host, port)).await.ok(),
    }
}

/// One `CONNECT` request as the proxy fake saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    /// The request target, `host:port`.
    pub target: String,
    /// Decoded `Proxy-Authorization: Basic`, as `user:password`.
    pub credentials: Option<String>,
    /// The status the fake answered with.
    pub status: u16,
}

/// A minimal HTTP proxy on localhost that only knows `CONNECT` and records
/// every request. With `auth`, it demands exactly that user name and password.
pub struct FakeHttpProxy {
    pub port: u16,
    requests: Arc<Mutex<Vec<ConnectRequest>>>,
    routes: Routes,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHttpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeHttpProxy {
    pub async fn start(auth: Option<(&str, &str)>) -> Self {
        let expected = auth.map(|(u, p)| format!("{u}:{p}"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let routes = Routes::default();
        let (log, map) = (requests.clone(), routes.clone());
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (expected, log, map) = (expected.clone(), log.clone(), map.clone());
                tokio::spawn(async move {
                    let _ = http_proxy_session(tcp, expected, log, map).await;
                });
            }
        });
        Self {
            port,
            requests,
            routes,
            task,
        }
    }

    /// Makes `host:port` (as the client names it) lead to `real_port` on
    /// localhost.
    pub fn route(&self, host: &str, port: u16, real_port: u16) {
        self.routes
            .lock()
            .unwrap()
            .insert(format!("{host}:{port}"), real_port);
    }

    /// Every request, in order of arrival.
    pub fn requests(&self) -> Vec<ConnectRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// `host:port` of every `CONNECT` that was let through.
    pub fn connects(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter(|r| r.status == 200)
            .map(|r| r.target)
            .collect()
    }

    pub fn proxy(&self, auth: Option<(&str, &str)>) -> bmcview_driver_api::Proxy {
        let proxy = bmcview_driver_api::Proxy::http_connect("127.0.0.1", self.port);
        match auth {
            Some((u, p)) => proxy.with_auth(u, p),
            None => proxy,
        }
    }
}

async fn read_head(tcp: &mut TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        if tcp.read(&mut byte).await? == 0 || head.len() > 64 * 1024 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

async fn http_proxy_session(
    mut tcp: TcpStream,
    expected: Option<String>,
    log: Arc<Mutex<Vec<ConnectRequest>>>,
    routes: Routes,
) -> std::io::Result<()> {
    use base64::Engine;
    let head = read_head(&mut tcp).await?;
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (
        first.next().unwrap_or_default(),
        first.next().unwrap_or_default().to_owned(),
    );
    let credentials = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        .and_then(|(_, value)| value.trim().strip_prefix("Basic ").map(str::to_owned))
        .and_then(|b64| {
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .ok()
        })
        .map(|raw| String::from_utf8_lossy(&raw).into_owned());
    let record = |status: u16| {
        log.lock().unwrap().push(ConnectRequest {
            target: target.clone(),
            credentials: credentials.clone(),
            status,
        });
    };
    if method != "CONNECT" {
        record(405);
        tcp.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    }
    if expected.is_some() && expected != credentials {
        record(407);
        tcp.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"fake\"\r\nContent-Length: 0\r\n\r\n",
        )
        .await?;
        return Ok(());
    }
    let upstream = match target.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            Ok(port) => connect_routed(&routes, host.trim_matches(['[', ']']), port).await,
            Err(_) => None,
        },
        None => None,
    };
    let Some(mut upstream) = upstream else {
        record(502);
        tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };
    record(200);
    tcp.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut upstream).await;
    Ok(())
}

/// A certificate chain and its private key.
pub struct TlsIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Clone for TlsIdentity {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

impl TlsIdentity {
    /// A fresh self-signed certificate for `names`, as a BMC has.
    pub fn self_signed(names: &[&str]) -> Self {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let ck = rcgen::generate_simple_self_signed(names).expect("self-signed certificate");
        Self {
            chain: vec![ck.cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
        }
    }

    /// The server's own certificate (DER).
    pub fn leaf_der(&self) -> &[u8] {
        self.chain[0].as_ref()
    }

    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(self.chain.clone(), self.key.clone_key())
                .unwrap(),
        )
    }
}

/// A certificate authority made up for one test.
pub struct TestCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl TestCa {
    pub fn new(common_name: &str) -> Self {
        let key = rcgen::KeyPair::generate().expect("CA key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let pem = params.self_signed(&key).expect("CA certificate").pem();
        Self {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    /// The CA certificate as PEM: what a user puts in a CA bundle.
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// A server certificate for `names` (DNS names or IP addresses), signed
    /// by this CA.
    pub fn issue(&self, names: &[&str]) -> TlsIdentity {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let mut params = rcgen::CertificateParams::new(names).expect("leaf params");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params
            .signed_by(&key, &self.issuer)
            .expect("leaf certificate");
        TlsIdentity {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
    }
}

/// The body [`FakeTls`] answers `GET /blob` with: 1 MiB that is not
/// compressible to a pattern a broken relay could reproduce by accident.
pub fn blob() -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    (0..1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

#[derive(Default)]
struct TlsLog {
    accepted: AtomicUsize,
    finished: AtomicUsize,
    handshakes: AtomicUsize,
    app_bytes: AtomicUsize,
    requests: Mutex<Vec<String>>,
}

/// A bare TLS server on localhost standing in for a BMC's web port. It
/// records TCP connections, completed handshakes, application bytes and HTTP
/// request lines, and answers any request with a small body. Its certificate
/// can be replaced while it runs (a BMC after a firmware update).
pub struct FakeTls {
    pub port: u16,
    identity: Arc<Mutex<TlsIdentity>>,
    log: Arc<TlsLog>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeTls {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeTls {
    pub const BODY: &'static str = "fake-bmc-says-hello";

    pub async fn start(identity: TlsIdentity) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let identity = Arc::new(Mutex::new(identity));
        let log = Arc::new(TlsLog::default());
        let (id, l) = (identity.clone(), log.clone());
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                l.accepted.fetch_add(1, Ordering::SeqCst);
                let config = id.lock().unwrap().server_config();
                let l = l.clone();
                tokio::spawn(async move {
                    let _ = tls_session(tcp, config, &l).await;
                    l.finished.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            port,
            identity,
            log,
            task,
        }
    }

    /// From now on the server presents this certificate.
    pub fn set_identity(&self, identity: TlsIdentity) {
        *self.identity.lock().unwrap() = identity;
    }

    /// The certificate currently presented (DER).
    pub fn leaf_der(&self) -> Vec<u8> {
        self.identity.lock().unwrap().leaf_der().to_vec()
    }

    /// TCP connections accepted so far.
    pub fn connections(&self) -> usize {
        self.log.accepted.load(Ordering::SeqCst)
    }

    /// TLS handshakes the server saw complete.
    pub fn handshakes(&self) -> usize {
        self.log.handshakes.load(Ordering::SeqCst)
    }

    /// Bytes of application data received inside TLS.
    pub fn app_bytes(&self) -> usize {
        self.log.app_bytes.load(Ordering::SeqCst)
    }

    /// The request line of every HTTP request received.
    pub fn requests(&self) -> Vec<String> {
        self.log.requests.lock().unwrap().clone()
    }

    /// Waits until at least `connections` were accepted and every accepted
    /// connection has ended, so the counters are final. Panics after 10 s.
    pub async fn settled(&self, connections: usize) {
        for _ in 0..1000 {
            let accepted = self.log.accepted.load(Ordering::SeqCst);
            if accepted >= connections && accepted == self.log.finished.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "fake TLS server: {} connections accepted, {} finished, {connections} expected",
            self.log.accepted.load(Ordering::SeqCst),
            self.log.finished.load(Ordering::SeqCst),
        );
    }
}

async fn tls_session(
    tcp: TcpStream,
    config: Arc<rustls::ServerConfig>,
    log: &TlsLog,
) -> std::io::Result<()> {
    let accept = tokio_rustls::TlsAcceptor::from(config).accept(tcp);
    let mut tls = tokio::time::timeout(Duration::from_secs(5), accept).await??;
    log.handshakes.fetch_add(1, Ordering::SeqCst);
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tls.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        log.app_bytes.fetch_add(n, Ordering::SeqCst);
        seen.extend_from_slice(&buf[..n]);
        let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&seen[..end]).into_owned();
        let line = head.lines().next().unwrap_or_default().to_owned();
        let body = if line.split(' ').nth(1) == Some("/blob") {
            blob()
        } else {
            FakeTls::BODY.as_bytes().to_vec()
        };
        log.requests.lock().unwrap().push(line);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(head.as_bytes()).await?;
        tls.write_all(&body).await?;
        tls.shutdown().await?;
        return Ok(());
    }
}
