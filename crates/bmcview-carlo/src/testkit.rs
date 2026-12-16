//! A recording fake Carlo server on localhost, for tests: the four calls
//! this crate makes, answered the way the real server answers them, over
//! TLS with a certificate from a made-up authority. Every request, and every
//! TCP connection, is counted. Only built with the `testkit` feature.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;

/// One machine the fake knows.
#[derive(Debug, Clone)]
pub struct FakeHost {
    pub id: i64,
    /// The BMC's MAC address, as Carlo spells it.
    pub mac: String,
    pub hostname: String,
    /// What the list says; `None` for a BMC without a lease.
    pub bmc_ip: Option<String>,
    pub model: String,
    /// The monitor's state: "on", "off", "offline", "no_lease", ...
    pub status: String,
    /// What `bmc-access` hands out.
    pub access_ip: Option<String>,
    /// The MAC `bmc-access` answers with, when not the host's own.
    pub access_mac: Option<String>,
    pub username: String,
    pub password: String,
    pub flavor: Option<String>,
    /// The type the list names for this machine; `None` = the list has no
    /// such field (a server older than it).
    pub listed_flavor: Option<String>,
    /// Where the fake itself reaches this BMC when it relays; `None` = at
    /// `access_ip`. Lets a test list an address nothing can connect to.
    pub relay_ip: Option<String>,
}

impl FakeHost {
    pub fn new(id: i64, mac: &str, hostname: &str, ip: &str) -> Self {
        Self {
            id,
            mac: mac.to_owned(),
            hostname: hostname.to_owned(),
            bmc_ip: Some(ip.to_owned()),
            model: "Model X".to_owned(),
            status: "on".to_owned(),
            access_ip: Some(ip.to_owned()),
            access_mac: None,
            username: "fleet".to_owned(),
            password: format!("bmc-secret-{id}"),
            flavor: None,
            listed_flavor: None,
            relay_ip: None,
        }
    }
}

/// An account and the hosts it may see.
#[derive(Debug, Clone)]
pub struct FakeUser {
    pub name: String,
    pub password: String,
    pub sees: Vec<i64>,
}

/// What `GET /api/hosts/{id}/bmc-access` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRoute {
    Present,
    /// A server from before the endpoint: no such path.
    Missing,
    /// The same, behind something that answers 405.
    NotAllowed,
}

/// What the websocket `/ws/bmc-tunnel/{id}` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRoute {
    Present,
    /// A server from before the endpoint: the upgrade is refused (403).
    Missing,
    /// Accepts, then closes with this code instead of relaying.
    Closes(u16),
}

/// One tunnel the fake opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnelled {
    pub host: i64,
    pub port: u16,
}

/// One request as it arrived.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub query: String,
    /// The bearer token it carried, if any.
    pub bearer: Option<String>,
    pub body: String,
}

/// The fake's sign-in page: the stand-in for an identity provider in front
/// of the server. Visiting [`Sso::PAGE`] signs the browser in as `user`
/// (an `HttpOnly` cookie); the exchange then hands out a token for them.
#[derive(Debug, Clone)]
pub struct Sso {
    pub user: String,
    /// What the options route names as the sign-in page; `None` = the
    /// fake's own.
    pub page: Option<String>,
    /// The exchange refuses the signed-in account with this.
    pub refuse: Option<(u16, String)>,
}

impl Sso {
    pub const PAGE: &str = "/sso-login";
    const COOKIE: &str = "fake_sso=signed";

    pub fn for_user(user: &str) -> Self {
        Self {
            user: user.to_owned(),
            page: None,
            refuse: None,
        }
    }
}

struct Knobs {
    sso: Option<Sso>,
    hosts: Vec<FakeHost>,
    users: Vec<FakeUser>,
    access: AccessRoute,
    tunnel: TunnelRoute,
    /// Every token is refused, as after the server's key changed.
    expired: bool,
    /// Every API call answers this status.
    failing: Option<u16>,
    /// The host list is padded to at least this many bytes.
    pad: usize,
    tokens: HashMap<String, String>,
}

struct Inner {
    knobs: Mutex<Knobs>,
    seen: Mutex<Vec<Seen>>,
    tunnels: Mutex<Vec<Tunnelled>>,
    connections: AtomicUsize,
    handshakes: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Listener {
    tcp: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    inner: Arc<Inner>,
}

impl axum::serve::Listener for Listener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((tcp, addr)) = self.tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            self.inner.connections.fetch_add(1, Ordering::SeqCst);
            let handshake = self.acceptor.accept(tcp);
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), handshake).await {
                self.inner.handshakes.fetch_add(1, Ordering::SeqCst);
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// A running fake Carlo. Dropping it stops accepting connections.
pub struct FakeCarlo {
    pub port: u16,
    ca_pem: String,
    leaf: Vec<u8>,
    inner: Arc<Inner>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeCarlo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeCarlo {
    /// Serves on a free localhost port with a certificate for "localhost"
    /// and 127.0.0.1, signed by an authority made up for this instance.
    pub async fn start(users: Vec<FakeUser>, hosts: Vec<FakeHost>) -> Self {
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Fake Carlo test CA");
        ca.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_pem = ca.self_signed(&ca_key).expect("CA certificate").pem();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let mut leaf =
            rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                .expect("leaf params");
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = leaf.signed_by(&key, &issuer).expect("leaf certificate");
        let der: CertificateDer<'static> = cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .expect("server certificate");

        let inner = Arc::new(Inner {
            knobs: Mutex::new(Knobs {
                sso: None,
                hosts,
                users,
                access: AccessRoute::Present,
                tunnel: TunnelRoute::Present,
                expired: false,
                failing: None,
                pad: 0,
                tokens: HashMap::new(),
            }),
            seen: Mutex::new(Vec::new()),
            tunnels: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            handshakes: AtomicUsize::new(0),
        });
        let tcp = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = tcp.local_addr().expect("address").port();
        let listener = Listener {
            tcp,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server)),
            inner: inner.clone(),
        };
        let router = axum::Router::new()
            .route("/ws/bmc-tunnel/{id}", axum::routing::get(tunnel))
            .fallback(answer)
            .with_state(inner.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            port,
            ca_pem,
            leaf: der.as_ref().to_vec(),
            inner,
            task,
        }
    }

    /// `https://localhost:<port>`.
    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    /// The authority that signed the server's certificate, as PEM.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The server's certificate (DER).
    pub fn leaf_der(&self) -> &[u8] {
        &self.leaf
    }

    /// Gives the fake a sign-in page (or takes it away).
    pub fn set_sso(&self, sso: Option<Sso>) {
        lock(&self.inner.knobs).sso = sso;
    }

    /// What the exchange answers a browser that completed the sign-in
    /// page: status and body, for a test that has no browser to send it.
    /// Hands out a token like the route does.
    pub fn signed_in_answer(&self) -> (u16, String) {
        let mut knobs = lock(&self.inner.knobs);
        let Some(sso) = knobs.sso.clone() else {
            return (404, r#"{"detail":"Not Found"}"#.to_owned());
        };
        if let Some((status, why)) = sso.refuse {
            return (status, serde_json::json!({ "detail": why }).to_string());
        }
        let token = format!("fake-carlo-token-{}-{}", knobs.tokens.len() + 1, sso.user);
        knobs.tokens.insert(token.clone(), sso.user);
        (
            200,
            serde_json::json!({ "access_token": token, "token_type": "bearer" }).to_string(),
        )
    }

    pub fn set_access(&self, route: AccessRoute) {
        lock(&self.inner.knobs).access = route;
    }

    /// From now on no token is accepted.
    pub fn set_tunnel(&self, route: TunnelRoute) {
        lock(&self.inner.knobs).tunnel = route;
    }

    /// Every tunnel opened so far, in order.
    pub fn tunnels(&self) -> Vec<Tunnelled> {
        lock(&self.inner.tunnels).clone()
    }

    pub fn expire_tokens(&self) {
        lock(&self.inner.knobs).expired = true;
    }

    /// From now on tokens are accepted again.
    pub fn accept_tokens(&self) {
        lock(&self.inner.knobs).expired = false;
    }

    /// Every API call answers `status`; `None` ends that.
    pub fn fail_with(&self, status: Option<u16>) {
        lock(&self.inner.knobs).failing = status;
    }

    pub fn pad_list(&self, bytes: usize) {
        lock(&self.inner.knobs).pad = bytes;
    }

    pub fn set_hosts(&self, hosts: Vec<FakeHost>) {
        lock(&self.inner.knobs).hosts = hosts;
    }

    /// TCP connections accepted so far.
    pub fn connections(&self) -> usize {
        self.inner.connections.load(Ordering::SeqCst)
    }

    /// TLS handshakes completed so far.
    pub fn handshakes(&self) -> usize {
        self.inner.handshakes.load(Ordering::SeqCst)
    }

    /// Every request so far, in the order it arrived.
    pub fn seen(&self) -> Vec<Seen> {
        lock(&self.inner.seen).clone()
    }

    /// How many requests had this method and exactly this path.
    pub fn count(&self, method: &str, path: &str) -> usize {
        lock(&self.inner.seen)
            .iter()
            .filter(|s| s.method == method && s.path == path)
            .count()
    }

    /// How many requests had a path containing `part`, whatever the method.
    pub fn count_containing(&self, part: &str) -> usize {
        lock(&self.inner.seen)
            .iter()
            .filter(|s| s.path.contains(part))
            .count()
    }

    /// Every token handed out so far.
    pub fn tokens(&self) -> Vec<String> {
        lock(&self.inner.knobs).tokens.keys().cloned().collect()
    }
}

fn json(status: StatusCode, value: serde_json::Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}

fn detail(status: StatusCode, text: &str) -> Response {
    json(status, serde_json::json!({ "detail": text }))
}

async fn answer(
    State(inner): State<Arc<Inner>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);
    let path = uri.path().to_owned();
    lock(&inner.seen).push(Seen {
        method: method.to_string(),
        path: path.clone(),
        query: uri.query().unwrap_or("").to_owned(),
        bearer: bearer.clone(),
        body: String::from_utf8_lossy(&body).into_owned(),
    });
    let mut knobs = lock(&inner.knobs);
    if let Some(status) = knobs.failing {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return detail(status, "the fake is failing");
    }

    if method == Method::POST && path == "/api/auth/login" {
        let asked: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let name = asked["username"].as_str().unwrap_or("");
        let password = asked["password"].as_str().unwrap_or("");
        let known = knobs
            .users
            .iter()
            .any(|u| u.name == name && u.password == password);
        if !known {
            return detail(StatusCode::UNAUTHORIZED, "Invalid credentials");
        }
        let token = format!("fake-carlo-token-{}-{name}", knobs.tokens.len() + 1);
        knobs.tokens.insert(token.clone(), name.to_owned());
        return json(
            StatusCode::OK,
            serde_json::json!({ "access_token": token, "token_type": "bearer" }),
        );
    }

    // The sign-in page and what belongs to it. A fake without one answers
    // like a server older than the feature: no such route.
    if let Some(sso) = knobs.sso.clone() {
        let signed = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains(Sso::COOKIE));
        if method == Method::GET && path == "/api/auth/options" {
            let here = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("localhost");
            let own = format!("https://{here}{}", Sso::PAGE);
            return json(
                StatusCode::OK,
                serde_json::json!({ "sso_login_url": sso.page.unwrap_or(own) }),
            );
        }
        if method == Method::GET && path == Sso::PAGE {
            return (
                StatusCode::FOUND,
                [
                    (
                        header::SET_COOKIE,
                        format!("{}; Path=/; HttpOnly; Secure", Sso::COOKIE),
                    ),
                    (header::LOCATION, "/".to_owned()),
                ],
            )
                .into_response();
        }
        if method == Method::GET && path == "/" {
            return axum::response::Html("<p>fake carlo</p>").into_response();
        }
        if method == Method::POST && path == "/api/auth/sso" {
            if !signed {
                return detail(
                    StatusCode::UNAUTHORIZED,
                    "No sign-in identity received from the proxy.",
                );
            }
            if let Some((status, why)) = &sso.refuse {
                let status = StatusCode::from_u16(*status).unwrap_or(StatusCode::FORBIDDEN);
                return detail(status, why);
            }
            let token = format!("fake-carlo-token-{}-{}", knobs.tokens.len() + 1, sso.user);
            knobs.tokens.insert(token.clone(), sso.user.clone());
            return json(
                StatusCode::OK,
                serde_json::json!({ "access_token": token, "token_type": "bearer" }),
            );
        }
    } else if path == "/api/auth/options" || path == "/api/auth/sso" {
        return detail(StatusCode::NOT_FOUND, "Not Found");
    }

    // Everything else needs a token.
    let user = bearer
        .as_deref()
        .filter(|_| !knobs.expired)
        .and_then(|t| knobs.tokens.get(t))
        .and_then(|name| knobs.users.iter().find(|u| &u.name == name))
        .cloned();
    let Some(user) = user else {
        return detail(StatusCode::UNAUTHORIZED, "Not authenticated");
    };

    if method == Method::GET && path == "/api/hosts" {
        let list: Vec<serde_json::Value> = knobs
            .hosts
            .iter()
            .filter(|h| user.sees.contains(&h.id))
            .map(|h| {
                let row = serde_json::json!({
                    "id": h.id,
                    "identifier": h.mac,
                    "bmc_mac": h.mac,
                    "hostname": h.hostname,
                    "ip_address": null,
                    "bmc_ip": h.bmc_ip,
                    "status": "idle",
                    "last_seen": null,
                    "chassis_product": h.model,
                    "is_alive": false,
                });
                // A server older than the field sends no key at all.
                let mut row = row;
                if let Some(flavor) = &h.listed_flavor {
                    row["bmc_flavor"] = serde_json::json!(flavor);
                }
                row
            })
            .collect();
        let mut text = serde_json::Value::Array(list).to_string();
        if text.len() < knobs.pad {
            text.push_str(&" ".repeat(knobs.pad - text.len()));
        }
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            text,
        )
            .into_response();
    }

    if method == Method::GET && path == "/api/ipmi/status" {
        // Like the real one: every BMC, whoever asks.
        let all: serde_json::Map<String, serde_json::Value> = knobs
            .hosts
            .iter()
            .map(|h| {
                (
                    h.mac.clone(),
                    serde_json::json!({
                        "ip": h.bmc_ip,
                        "pingable": h.status != "offline" && h.status != "no_lease",
                        "power": null,
                        "status": h.status,
                        "identify": null,
                        "identifier": h.mac,
                    }),
                )
            })
            .collect();
        return json(StatusCode::OK, serde_json::Value::Object(all));
    }

    let access = path
        .strip_prefix("/api/hosts/")
        .and_then(|rest| rest.strip_suffix("/bmc-access"))
        .and_then(|id| id.parse::<i64>().ok());
    if let Some(id) = access {
        match knobs.access {
            AccessRoute::Missing => return detail(StatusCode::NOT_FOUND, "Not Found"),
            AccessRoute::NotAllowed => {
                return detail(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            }
            AccessRoute::Present => {}
        }
        if method != Method::GET {
            return detail(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        }
        let host = knobs
            .hosts
            .iter()
            .find(|h| h.id == id && user.sees.contains(&id));
        let Some(host) = host else {
            return detail(StatusCode::NOT_FOUND, "Host not found");
        };
        let Some(ip) = &host.access_ip else {
            return detail(
                StatusCode::BAD_REQUEST,
                "No BMC IP found for this host (no DHCP lease for BMC MAC)",
            );
        };
        return json(
            StatusCode::OK,
            serde_json::json!({
                "bmc_ip": ip,
                "bmc_mac": host.access_mac.as_ref().unwrap_or(&host.mac),
                "username": host.username,
                "password": host.password,
                "flavor": host.flavor,
            }),
        );
    }

    detail(StatusCode::NOT_FOUND, "Not Found")
}

/// The tunnel endpoint, with the real one's wire: accept, then either
/// `{"connected": true}` and bytes both ways, or a close code.
async fn tunnel(
    State(inner): State<Arc<Inner>>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);
    lock(&inner.seen).push(Seen {
        method: "GET".to_owned(),
        path: uri.path().to_owned(),
        query: uri.query().unwrap_or("").to_owned(),
        bearer: bearer.clone(),
        body: String::new(),
    });
    let route = lock(&inner.knobs).tunnel;
    let upgrade = match (route, upgrade) {
        (TunnelRoute::Missing, _) | (_, Err(_)) => {
            return (StatusCode::FORBIDDEN, "").into_response();
        }
        (_, Ok(upgrade)) => upgrade,
    };
    let port = uri
        .query()
        .and_then(|q| q.strip_prefix("port="))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0);
    // What the real server decides before it connects, in its order.
    let verdict: Result<(i64, String, u16), u16> = {
        let knobs = lock(&inner.knobs);
        let user = bearer
            .as_deref()
            .filter(|_| !knobs.expired)
            .and_then(|t| knobs.tokens.get(t))
            .and_then(|name| knobs.users.iter().find(|u| &u.name == name));
        match (user, port, id.parse::<i64>().ok()) {
            (None, _, _) => Err(4401),
            (_, None, _) => Err(4400),
            (Some(user), Some(port), id) => {
                match knobs
                    .hosts
                    .iter()
                    .find(|h| Some(h.id) == id && user.sees.contains(&h.id))
                {
                    None => Err(4404),
                    Some(host) => match host.relay_ip.as_ref().or(host.access_ip.as_ref()) {
                        Some(ip) if ip != "0.0.0.0" => Ok((host.id, ip.clone(), port)),
                        _ => Err(4409),
                    },
                }
            }
        }
    };
    upgrade.on_upgrade(move |mut socket| async move {
        let refuse = |code: u16| {
            Message::Close(Some(CloseFrame {
                code,
                reason: "".into(),
            }))
        };
        if let TunnelRoute::Closes(code) = route {
            let _ = socket.send(refuse(code)).await;
            return;
        }
        let (host, ip, port) = match verdict {
            Ok(found) => found,
            Err(code) => {
                let _ = socket.send(refuse(code)).await;
                return;
            }
        };
        let Ok(Ok(bmc)) = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect((ip.as_str(), port)),
        )
        .await
        else {
            let _ = socket.send(refuse(4502)).await;
            return;
        };
        lock(&inner.tunnels).push(Tunnelled { host, port });
        if socket
            .send(Message::Text(r#"{"connected": true}"#.into()))
            .await
            .is_err()
        {
            return;
        }
        let (mut reader, mut writer) = bmc.into_split();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            tokio::select! {
                message = socket.recv() => match message {
                    Some(Ok(Message::Binary(data))) => {
                        if writer.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                },
                read = reader.read(&mut buffer) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if socket.send(Message::Binary(buffer[..n].to_vec().into())).await.is_err() {
                            break;
                        }
                    }
                },
            }
        }
        let _ = socket.send(refuse(1000)).await;
    })
}
