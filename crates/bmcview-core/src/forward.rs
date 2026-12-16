//! Hand-off of a BMC's own web UI to the system browser.
//!
//! A BMC that is directly reachable needs nothing: the browser gets
//! `https://host:port/`. A BMC behind a proxy gets a [`Forward`]: a listener
//! on `127.0.0.1` (never another address) with a random port that relays
//! every connection through the same dialling as everything else.
//!
//! The forward is an HTTP relay, not a byte pipe. Seen live: a BMC that
//! answers 400 to every request whose `Host` is not its own address, which
//! is what a browser sends to a local port. So TLS ends here on both sides:
//! the browser talks to a certificate made for this one forward (it warns,
//! as it does for a BMC's own certificate), and the application talks to the
//! BMC under its usual trust policy, so a BMC whose certificate is not the
//! pinned one is not relayed at all. Each browser connection has its own
//! connection to the BMC. Rewritten: `Host`, `Origin` and `Referer` on the
//! way in; `Location` and a cookie's `Domain` on the way out. Bodies and
//! upgraded connections (websockets) pass unmodified. The user logs in on
//! the BMC's page by hand; no session is injected.
//!
//! A forward closes itself after [`DEFAULT_IDLE`] without traffic, and
//! [`Forwards::close_all`] closes all of them when the app exits.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind, Target};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

/// A forward without traffic for this long closes itself.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(15 * 60);

/// Opens a URL in the user's browser. Behind a trait so that tests (and a
/// GUI toolkit with its own way of doing it) can stand in.
pub trait BrowserLauncher: Send + Sync {
    /// `Err` carries technical English for the log and the error dialog.
    fn open(&self, url: &str) -> Result<(), String>;
}

/// The operating system's default browser, started as a separate process.
pub struct SystemBrowser;

impl BrowserLauncher for SystemBrowser {
    fn open(&self, url: &str) -> Result<(), String> {
        // The URL becomes a program argument: only what this module builds.
        if !url.starts_with("https://") || url.chars().any(|c| c.is_control() || c == ' ') {
            return Err(format!("refusing to open {url:?}"));
        }
        let mut command = if cfg!(target_os = "windows") {
            let mut c = std::process::Command::new("rundll32");
            c.arg("url.dll,FileProtocolHandler");
            c
        } else if cfg!(target_os = "macos") {
            std::process::Command::new("open")
        } else {
            std::process::Command::new("xdg-open")
        };
        command
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("cannot start the browser: {e}"))
    }
}

struct Shared {
    started: Instant,
    /// Milliseconds after `started` of the last byte or connection.
    last_activity_ms: AtomicU64,
    closed: AtomicBool,
    connections: AtomicU64,
}

impl Shared {
    fn touch(&self) {
        let now = self.started.elapsed().as_millis() as u64;
        self.last_activity_ms.fetch_max(now, Ordering::Relaxed);
    }

    fn last_activity(&self) -> Instant {
        self.started + Duration::from_millis(self.last_activity_ms.load(Ordering::Relaxed))
    }
}

/// A local port that leads to one BMC's web port.
pub struct Forward {
    addr: SocketAddr,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Forward {
    fn drop(&mut self) {
        self.close();
    }
}

impl Forward {
    /// Starts listening on `127.0.0.1` with a port the system picks. Every
    /// connection is relayed to `target.host:target.port` the way `target`
    /// says (its proxy). Nothing is contacted until a client connects.
    pub async fn start(target: Target, idle: Duration) -> Result<Self, Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| Error::new(ErrorKind::Local, format!("cannot open a local port: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| Error::new(ErrorKind::Local, format!("cannot open a local port: {e}")))?;
        let acceptor = local_tls()?;
        let shared = Arc::new(Shared {
            started: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            connections: AtomicU64::new(0),
        });
        let task = tokio::spawn(serve(listener, acceptor, target, idle, shared.clone()));
        Ok(Self { addr, shared, task })
    }

    /// The local port.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The address the forward listens on: always `127.0.0.1`.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// What the browser is given.
    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}/", self.addr.port())
    }

    /// Connections accepted so far.
    pub fn connections(&self) -> u64 {
        self.shared.connections.load(Ordering::Relaxed)
    }

    /// True once the forward stopped listening (idle or [`Forward::close`]).
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    /// Stops listening and cuts every connection through it.
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        self.task.abort();
    }
}

/// A TLS identity for one forward: a fresh key and a certificate for
/// `127.0.0.1`, kept in memory only.
fn local_tls() -> Result<TlsAcceptor, Error> {
    let local = |e: &dyn std::fmt::Display| {
        Error::new(
            ErrorKind::Local,
            format!("cannot set up the local port: {e}"),
        )
    };
    let made =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).map_err(|e| local(&e))?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| local(&e))?
    .with_no_client_auth()
    .with_single_cert(vec![made.cert.der().clone()], key)
    .map_err(|e| local(&e))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    target: Target,
    idle: Duration,
    shared: Arc<Shared>,
) {
    let origins = Arc::new(Origins {
        local: format!(
            "https://127.0.0.1:{}",
            listener.local_addr().map_or(0, |a| a.port())
        ),
        remote: target.base_url(),
    });
    // Dropping the set aborts every connection: that is what "closed" means.
    let mut relays = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((local, _)) = accepted else { continue };
                shared.touch();
                shared.connections.fetch_add(1, Ordering::Relaxed);
                let (acceptor, target) = (acceptor.clone(), target.clone());
                let (shared, origins) = (shared.clone(), origins.clone());
                relays.spawn(async move {
                    if let Ok(local) = acceptor.accept(local).await {
                        connection(local, target, origins, shared).await;
                    }
                });
            }
            Some(_) = relays.join_next(), if !relays.is_empty() => {}
            () = tokio::time::sleep_until(shared.last_activity() + idle) => {
                if shared.last_activity() + idle <= Instant::now() {
                    break;
                }
            }
        }
    }
    shared.closed.store(true, Ordering::SeqCst);
}

/// The browser's name for the forward and the BMC's own, both without a
/// trailing slash.
struct Origins {
    local: String,
    remote: String,
}

type Body = BoxBody<Bytes, hyper::Error>;

/// What one browser connection owns: its connection to the BMC (opened by
/// the first request) and the tasks that live as long as it does.
struct Conn {
    target: Target,
    origins: Arc<Origins>,
    shared: Arc<Shared>,
    upstream: tokio::sync::Mutex<Option<SendRequest<Incoming>>>,
    tasks: Mutex<tokio::task::JoinSet<()>>,
}

async fn connection<S>(local: S, target: Target, origins: Arc<Origins>, shared: Arc<Shared>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let conn = Arc::new(Conn {
        target,
        origins,
        shared,
        upstream: tokio::sync::Mutex::new(None),
        tasks: Mutex::new(tokio::task::JoinSet::new()),
    });
    let service = hyper::service::service_fn(|request| {
        let conn = conn.clone();
        async move { Ok::<_, std::convert::Infallible>(conn.handle(request).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(local), service)
        .with_upgrades()
        .await;
    // The browser's connection is over, or was upgraded. Let go of the BMC
    // side, then wait for an upgraded relay; when this task is aborted the
    // set is dropped and everything in it ends.
    conn.upstream.lock().await.take();
    let mut tasks = std::mem::take(&mut *conn.tasks.lock().unwrap_or_else(|e| e.into_inner()));
    while tasks.join_next().await.is_some() {}
}

fn page(status: StatusCode, text: &str) -> Response<Body> {
    let body = Full::new(Bytes::from(format!("bmcview: {text}\n")))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// `value` with the origin `from` at its start replaced by `to`.
fn swap_origin(value: &HeaderValue, from: &str, to: &str) -> Option<HeaderValue> {
    let rest = value.to_str().ok()?.strip_prefix(from)?;
    if !(rest.is_empty() || rest.starts_with(['/', '?', '#'])) {
        return None;
    }
    HeaderValue::from_str(&format!("{to}{rest}")).ok()
}

/// A `Set-Cookie` value without its `Domain` attribute: the browser would
/// refuse a cookie for a domain that is not the one it talks to.
fn without_domain(value: &HeaderValue) -> Option<HeaderValue> {
    let text = value.to_str().ok()?;
    let kept: Vec<&str> = text
        .split(';')
        .filter(|part| {
            !part
                .trim_start()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("domain="))
        })
        .collect();
    HeaderValue::from_str(&kept.join(";")).ok()
}

impl Conn {
    async fn handle(&self, mut request: Request<Incoming>) -> Response<Body> {
        self.shared.touch();
        let (local, remote) = (&self.origins.local, &self.origins.remote);
        let authority = remote.strip_prefix("https://").unwrap_or(remote);
        let Ok(host) = HeaderValue::from_str(authority) else {
            return page(
                StatusCode::BAD_GATEWAY,
                "the BMC's address is not a host name",
            );
        };
        let headers = request.headers_mut();
        headers.insert(header::HOST, host);
        for name in [header::ORIGIN, header::REFERER] {
            if let Some(new) = headers
                .get(&name)
                .and_then(|v| swap_origin(v, local, remote))
            {
                headers.insert(name, new);
            }
        }
        let upgrading = request.headers().contains_key(header::UPGRADE);
        let from_browser = upgrading.then(|| hyper::upgrade::on(&mut request));

        let mut upstream = self.upstream.lock().await;
        if upstream.as_ref().is_none_or(SendRequest::is_closed) {
            match self.open().await {
                Ok(sender) => *upstream = Some(sender),
                Err(e) => {
                    return page(
                        StatusCode::BAD_GATEWAY,
                        &format!("the BMC could not be reached: {e}"),
                    );
                }
            }
        }
        let Some(sender) = upstream.as_mut() else {
            return page(StatusCode::BAD_GATEWAY, "the BMC could not be reached");
        };
        if sender.ready().await.is_err() {
            *upstream = None;
            return page(StatusCode::BAD_GATEWAY, "the BMC closed the connection");
        }
        let mut response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(e) => {
                *upstream = None;
                return page(
                    StatusCode::BAD_GATEWAY,
                    &format!("the BMC did not answer: {e}"),
                );
            }
        };
        drop(upstream);

        let headers = response.headers_mut();
        if let Some(new) = headers
            .get(header::LOCATION)
            .and_then(|v| swap_origin(v, remote, local))
        {
            headers.insert(header::LOCATION, new);
        }
        let cookies: Vec<HeaderValue> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| without_domain(v).unwrap_or_else(|| v.clone()))
            .collect();
        if !cookies.is_empty() {
            headers.remove(header::SET_COOKIE);
            for cookie in cookies {
                headers.append(header::SET_COOKIE, cookie);
            }
        }

        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(from_browser) = from_browser
        {
            let from_bmc = hyper::upgrade::on(&mut response);
            let shared = self.shared.clone();
            self.tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .spawn(async move {
                    if let (Ok(a), Ok(b)) = tokio::join!(from_browser, from_bmc) {
                        relay(TokioIo::new(a), TokioIo::new(b), &shared).await;
                    }
                });
        }
        response.map(BodyExt::boxed)
    }

    /// A TLS connection to the BMC under the target's trust policy.
    async fn open(&self) -> Result<SendRequest<Incoming>, Error> {
        let remote = bmcview_kit::net::dial_tls(&self.target, self.target.port).await?;
        let (sender, driver) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(remote))
            .await
            .map_err(|e| Error::protocol(format!("HTTP to the BMC: {e}")))?;
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spawn(async move {
                let _ = driver.with_upgrades().await;
            });
        Ok(sender)
    }
}

async fn relay<A, B>(a: A, b: B, shared: &Shared)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    // Either direction ending ends the relay, so that neither side is left
    // talking to nobody.
    tokio::select! {
        () = pump(&mut a_read, &mut b_write, shared) => {}
        () = pump(&mut b_read, &mut a_write, shared) => {}
    }
}

async fn pump<R, W>(from: &mut R, to: &mut W, shared: &Shared)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                shared.touch();
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown().await;
}

/// The open forwards of the app, one per BMC.
pub struct Forwards {
    idle: Duration,
    open: Mutex<HashMap<String, Arc<Forward>>>,
}

impl Default for Forwards {
    fn default() -> Self {
        Self::new(DEFAULT_IDLE)
    }
}

impl Drop for Forwards {
    fn drop(&mut self) {
        self.close_all();
    }
}

impl Forwards {
    pub fn new(idle: Duration) -> Self {
        Self {
            idle,
            open: Mutex::new(HashMap::new()),
        }
    }

    /// The forward for the BMC `key` (its config id), started if there is
    /// none or the last one closed.
    pub async fn open(&self, key: &str, target: &Target) -> Result<Arc<Forward>, Error> {
        if let Some(forward) = self.get(key) {
            return Ok(forward);
        }
        let forward = Arc::new(Forward::start(target.clone(), self.idle).await?);
        let mut open = self.open.lock().unwrap();
        open.retain(|_, f| !f.is_closed());
        open.insert(key.to_owned(), forward.clone());
        Ok(forward)
    }

    /// The live forward of a BMC, if any.
    pub fn get(&self, key: &str) -> Option<Arc<Forward>> {
        let open = self.open.lock().unwrap();
        open.get(key).filter(|f| !f.is_closed()).cloned()
    }

    /// Closes the forward of one BMC (it was deleted, or the user asked).
    pub fn close(&self, key: &str) {
        if let Some(forward) = self.open.lock().unwrap().remove(key) {
            forward.close();
        }
    }

    /// Closes every forward. Call at app exit.
    pub fn close_all(&self) {
        for (_, forward) in self.open.lock().unwrap().drain() {
            forward.close();
        }
    }

    /// Number of forwards that still listen.
    pub fn live(&self) -> usize {
        let open = self.open.lock().unwrap();
        open.values().filter(|f| !f.is_closed()).count()
    }
}

/// Opens the BMC's web UI in the browser and returns the URL handed over.
/// Directly reachable: the BMC's own address, and nothing is opened here.
/// Behind a proxy: a forward (reused while it lives) and its local URL.
pub async fn open_web_ui(
    forwards: &Forwards,
    key: &str,
    target: &Target,
    launcher: &dyn BrowserLauncher,
) -> Result<String, Error> {
    let url = match target.proxy {
        None => format!("{}/", target.base_url()),
        Some(_) => forwards.open(key, target).await?.url(),
    };
    launcher
        .open(&url)
        .map_err(|e| Error::new(ErrorKind::Local, e))?;
    Ok(url)
}
