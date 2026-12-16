//! Carlo as a remote inventory source: sign in with a Carlo account, list
//! the BMCs that account may see, and fetch the address and login of one of
//! them when the user connects to it.
//!
//! The contract with the server is written down, with references into its
//! source, in `docs/spec/carlo-source.md`. In short:
//!
//! | what | request |
//! |---|---|
//! | sign in | `POST /api/auth/login` `{username, password}` → `{access_token}` |
//! | the list | `GET /api/hosts?include_hidden=false&light=true` |
//! | reachability | `GET /api/ipmi/status` |
//! | one BMC's login | `GET /api/hosts/{id}/bmc-access` |
//! | a connection to one BMC | websocket `/ws/bmc-tunnel/{id}?port=N` |
//!
//! The BMCs of a Carlo server are on a network only that server is in, so
//! every connection to one of them is made by the server and relayed over
//! that websocket ([`Session::connect`]); this crate hands out no way to
//! reach a BMC that goes around it.
//!
//! Nothing else is ever requested. In particular `POST
//! /api/hosts/{id}/bmc-proxy` is not: it opens a listener on the server and
//! logs in to the BMC from there.
//!
//! Every connection is made by `bmcview_kit::http` with the application's
//! trust policy (pins and authorities), extended by the operating system's
//! trust store: a Carlo server behind a public certificate needs no pin.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bmcview_core::remote::{
    Access, Connector, Context, Reach, RelayStream, RemoteDef, RemoteHost, Session,
};
use bmcview_core::secrets::Secret;
use bmcview_core::tofu::{self, CaBundle, CaPinTrust, Checked, TofuError};
use bmcview_driver_api::{Error, ErrorKind, Target, async_trait};
use bmcview_kit::browser_window::{Answer, Page};
use bmcview_kit::http::{self, Method, StatusCode};
use bmcview_kit::ws;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "testkit")]
pub mod testkit;

/// The `kind` of a Carlo server in the config.
pub const KIND: &str = "carlo";

/// What the user is told when the server lacks the endpoint this crate
/// needs. Without it there is no login to connect with; the older
/// `bmc-proxy` call is deliberately not a fallback.
pub const TOO_OLD: &str = "this Carlo server is too old for bmcview (no bmc-access endpoint)";

/// What the user is told when the server cannot relay. There is no other
/// way to its BMCs, so nothing else is tried.
pub const NO_TUNNEL: &str = "this Carlo server is too old for bmcview (no bmc-tunnel endpoint); \
     its BMCs can only be reached through the server";

/// How long the server may take to say whether the BMC answered. It gives
/// up on the BMC itself after 10 s.
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(20);

/// A ping this often keeps an idle tunnel from being cut by what sits
/// between here and the server.
const TUNNEL_PING: Duration = Duration::from_secs(20);

/// The close codes of the tunnel endpoint.
mod closed {
    pub const AUTH: u16 = 4401;
    pub const NOT_FOUND: u16 = 4404;
    pub const NO_ADDRESS: u16 = 4409;
    pub const TOO_MANY: u16 = 4429;
    pub const UNREACHABLE: u16 = 4502;
}

const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bounds for what a server may answer, in bytes.
const MAX_SMALL: usize = 64 * 1024;
const MAX_LIST: usize = 16 * 1024 * 1024;

/// The driver a Carlo web flavor maps to; `None` for a flavor Carlo could
/// not classify or that has no driver here (the type is then detected the
/// normal way).
pub fn driver_for(flavor: Option<&str>) -> Option<&'static str> {
    match flavor? {
        "megarac-spx" | "asrock-rack" => Some("ami-megarac"),
        "aten" => Some("supermicro-aten"),
        "dell-idrac" => Some("dell-idrac"),
        _ => None,
    }
}

/// Carlo's rule for "this BMC answers" (the web interface uses the same):
/// every state but "offline" and "no_lease".
fn reach_of(status: &str) -> Reach {
    match status {
        "offline" | "no_lease" => Reach::Unreachable,
        "" => Reach::Unknown,
        _ => Reach::Reachable,
    }
}

enum Roots {
    /// The operating system's trust store, read on first use.
    System(OnceLock<Option<Arc<CaBundle>>>),
    Fixed(Option<Arc<CaBundle>>),
}

/// Speaks to Carlo servers.
pub struct CarloConnector {
    roots: Roots,
}

impl Default for CarloConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl CarloConnector {
    /// Trusts what the application trusts, plus the operating system's
    /// certificate authorities.
    pub fn new() -> Self {
        Self {
            roots: Roots::System(OnceLock::new()),
        }
    }

    /// With these authorities in place of the operating system's (tests).
    pub fn with_roots(roots: Option<Arc<CaBundle>>) -> Self {
        Self {
            roots: Roots::Fixed(roots),
        }
    }

    async fn roots(&self) -> Option<Arc<CaBundle>> {
        match &self.roots {
            Roots::Fixed(roots) => roots.clone(),
            Roots::System(cell) => {
                if let Some(known) = cell.get() {
                    return known.clone();
                }
                // Reads files (or asks the platform's store): off the runtime.
                let loaded = tokio::task::spawn_blocking(system_roots)
                    .await
                    .unwrap_or(None);
                cell.get_or_init(|| loaded).clone()
            }
        }
    }

    /// The authorities for a Carlo server: the system's and the user's own.
    async fn anchors(&self, cx: &Context) -> Option<Arc<CaBundle>> {
        match (self.roots().await, cx.anchors.clone()) {
            (Some(a), Some(b)) => CaBundle::merged([a.as_ref(), b.as_ref()])
                .ok()
                .map(Arc::new)
                .or(Some(b)),
            (a, b) => a.or(b),
        }
    }

    async fn place(&self, def: &RemoteDef, cx: &Context) -> Result<Place, Error> {
        // First of all: an address without TLS is refused, unconnected.
        let at = def.https().map_err(bmcview_core::remote::refused)?;
        let anchors = self.anchors(cx).await;
        Ok(Place { at, anchors })
    }
}

fn system_roots() -> Option<Arc<CaBundle>> {
    let found = rustls_native_certs::load_native_certs();
    for e in &found.errors {
        tracing::debug!(error = %e, "reading the system trust store");
    }
    let bundle = CaBundle::from_system(found.certs.into_iter().map(|c| c.as_ref().to_vec()));
    if bundle.is_none() {
        tracing::warn!("no usable certificate authority in the system trust store");
    }
    bundle.map(Arc::new)
}

struct Place {
    at: bmcview_core::remote::Https,
    anchors: Option<Arc<CaBundle>>,
}

fn tofu_error(e: &TofuError) -> Error {
    let kind = match e {
        TofuError::Connect { .. } => ErrorKind::Unreachable,
        TofuError::Timeout { .. } => ErrorKind::Timeout,
        TofuError::Tls { .. } => ErrorKind::Protocol,
        TofuError::NoCommonEncryption { .. } => ErrorKind::Unsupported,
        TofuError::Proxy { kind, .. } => *kind,
        _ => ErrorKind::Local,
    };
    Error::new(kind, e.to_string())
}

#[async_trait]
impl Connector for CarloConnector {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn label(&self) -> &'static str {
        "Carlo"
    }

    fn url_hint(&self) -> &'static str {
        "https://carlo.example.net"
    }

    async fn check(&self, def: &RemoteDef, cx: &Context) -> Result<Checked, Error> {
        let place = self.place(def, cx).await?;
        let route = tofu::Route {
            proxy: None,
            anchors: place.anchors,
        };
        tofu::check_route(
            cx.pins.clone(),
            &place.at.host,
            place.at.port,
            &route,
            CHECK_TIMEOUT,
        )
        .await
        .map_err(|e| tofu_error(&e))
    }

    async fn sign_in(
        &self,
        def: &RemoteDef,
        password: &Secret,
        cx: &Context,
    ) -> Result<Arc<dyn Session>, Error> {
        let open = self.open(def, cx).await?;
        let Open { client, base, .. } = &open;

        let body = serde_json::json!({
            "username": def.username,
            "password": password.expose(),
        });
        let response = client
            .post(format!("{base}/api/auth/login"))
            .json(&body)
            .send()
            .await
            .map_err(|e| http::error("Carlo sign-in", e))?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(Error::new(
                ErrorKind::AuthFailed,
                "Carlo refused the user name or password",
            ));
        }
        if !status.is_success() {
            // The body is not quoted: a validation error echoes the request,
            // password included.
            return Err(status_error("Carlo sign-in", status, None));
        }
        let text = bounded(response, MAX_SMALL, "Carlo sign-in").await?;
        let login: Login = parse(&text, "Carlo sign-in")?;
        if login.access_token.is_empty() {
            return Err(Error::new(
                ErrorKind::Protocol,
                "Carlo sign-in: the answer holds no token",
            ));
        }
        Ok(open.session(login.access_token))
    }

    async fn sign_in_page(&self, def: &RemoteDef, cx: &Context) -> Result<Option<Page>, Error> {
        let open = self.open(def, cx).await?;
        let what = "Carlo sign-in options";
        let response = open
            .client
            .get(format!("{}/api/auth/options", open.base))
            .send()
            .await
            .map_err(|e| http::error(what, e))?;
        let status = response.status();
        // A Carlo older than its sign-in page has no such route.
        if matches!(status.as_u16(), 404 | 405) {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(status_error(what, status, None));
        }
        let text = bounded(response, MAX_SMALL, what).await?;
        let options: Options = parse(&text, what)?;
        let Some(url) = options.sso_login_url.filter(|u| !u.trim().is_empty()) else {
            return Ok(None);
        };
        // The page must be on the server the user named: this address comes
        // from the server, and the window that opens it will be trusted
        // with the user's sign-in.
        let origin = open.at.origin();
        let there = bmcview_core::remote::parse_https(&url)
            .ok()
            .filter(|t| t.origin() == origin)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Protocol,
                    format!("{what}: the sign-in page is not on {origin}"),
                )
            })?;
        Ok(Some(Page {
            start: format!("{origin}{}", there.base),
            origin,
            exchange: format!("{}/api/auth/sso", open.at.base),
            waiting: 401,
        }))
    }

    async fn sign_in_with(
        &self,
        def: &RemoteDef,
        answer: &Answer,
        cx: &Context,
    ) -> Result<Arc<dyn Session>, Error> {
        let what = "Carlo sign-in";
        let status = StatusCode::from_u16(answer.status)
            .map_err(|_| Error::new(ErrorKind::Protocol, format!("{what}: no usable answer")))?;
        if matches!(status.as_u16(), 401 | 403 | 409) {
            // Carlo's own words: which account it saw and why it is refused.
            let why = detail_of(&answer.body).unwrap_or_else(|| format!("HTTP {status}"));
            return Err(Error::new(
                ErrorKind::AuthFailed,
                format!("Carlo refused this account: {why}"),
            ));
        }
        if !status.is_success() {
            return Err(status_error(what, status, None));
        }
        let login: Login = parse(&answer.body, what)?;
        if login.access_token.is_empty() {
            return Err(Error::new(
                ErrorKind::Protocol,
                "Carlo sign-in: the answer holds no token",
            ));
        }
        Ok(self.open(def, cx).await?.session(login.access_token))
    }
}

/// A client for one Carlo server, not signed in.
struct Open {
    at: bmcview_core::remote::Https,
    client: http::Client,
    target: Target,
    base: String,
}

impl Open {
    fn session(self, token: String) -> Arc<dyn Session> {
        Arc::new(CarloSession {
            client: self.client,
            target: self.target,
            path_base: self.at.base,
            base: self.base,
            token: Secret::new(token),
        })
    }
}

impl CarloConnector {
    async fn open(&self, def: &RemoteDef, cx: &Context) -> Result<Open, Error> {
        let place = self.place(def, cx).await?;
        let trust = Arc::new(CaPinTrust {
            pins: cx.pins.clone(),
            anchors: place.anchors,
        });
        let target = Target::new(place.at.host.clone(), place.at.port, trust);
        let client = http::client(&target)?;
        let host = if place.at.host.contains(':') {
            format!("[{}]", place.at.host)
        } else {
            place.at.host.clone()
        };
        let base = format!("https://{host}:{}{}", place.at.port, place.at.base);
        Ok(Open {
            at: place.at,
            client,
            target,
            base,
        })
    }
}

#[derive(Deserialize)]
struct Options {
    #[serde(default)]
    sso_login_url: Option<String>,
}

/// A signed-in Carlo account. The token lives here and nowhere else.
struct CarloSession {
    client: http::Client,
    /// Where the server is, for the websocket of a tunnel.
    target: Target,
    /// The path in front of the server's own paths.
    path_base: String,
    base: String,
    token: Secret,
}

#[derive(Deserialize)]
struct Login {
    access_token: String,
}

#[derive(Deserialize)]
struct Host {
    id: i64,
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    bmc_mac: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    bmc_ip: Option<String>,
    #[serde(default)]
    chassis_product: Option<String>,
    /// Absent from a server older than this field.
    #[serde(default)]
    bmc_flavor: Option<String>,
}

#[derive(Deserialize)]
struct BmcState {
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct BmcAccess {
    bmc_ip: String,
    #[serde(default)]
    bmc_mac: Option<String>,
    username: String,
    password: String,
    #[serde(default)]
    flavor: Option<String>,
}

fn text_of(value: Option<String>) -> String {
    value.map(|s| s.trim().to_owned()).unwrap_or_default()
}

/// A MAC address as the key of a machine: lower case, colons.
fn mac_key(mac: &str) -> String {
    mac.trim().to_ascii_lowercase().replace('-', ":")
}

impl CarloSession {
    /// One GET with the token. A 401 means the token is no longer good.
    async fn get(&self, path: &str, what: &str, limit: usize) -> Result<String, Error> {
        let response = self
            .client
            .request(Method::GET, format!("{}{path}", self.base))
            .bearer_auth(self.token.expose())
            .send()
            .await
            .map_err(|e| http::error(what, e))?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(Error::new(
                ErrorKind::AuthFailed,
                format!("{what}: Carlo no longer accepts this sign-in"),
            ));
        }
        if !status.is_success() {
            let detail = bounded(response, MAX_SMALL, what)
                .await
                .ok()
                .and_then(|text| detail_of(&text));
            return Err(status_error(what, status, detail.as_deref()));
        }
        bounded(response, limit, what).await
    }
}

#[async_trait]
impl Session for CarloSession {
    async fn hosts(&self) -> Result<Vec<RemoteHost>, Error> {
        let what = "Carlo host list";
        let text = self
            .get("/api/hosts?include_hidden=false&light=true", what, MAX_LIST)
            .await?;
        let hosts: Vec<Host> = parse(&text, what)?;
        // What Carlo's own monitor says about each BMC. Without it the list
        // still stands; only an expired sign-in ends it.
        let states: std::collections::HashMap<String, BmcState> = match self
            .get("/api/ipmi/status", "Carlo BMC status", MAX_LIST)
            .await
        {
            Ok(text) => {
                parse::<std::collections::HashMap<String, BmcState>>(&text, "Carlo BMC status")?
                    .into_iter()
                    .map(|(mac, state)| (mac_key(&mac), state))
                    .collect()
            }
            Err(e) if e.kind == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                tracing::warn!(error = %e, "Carlo gave no BMC status");
                Default::default()
            }
        };
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for host in hosts {
            let key = mac_key(
                host.bmc_mac
                    .as_deref()
                    .filter(|m| !m.trim().is_empty())
                    .or(host.identifier.as_deref())
                    .unwrap_or(""),
            );
            if key.is_empty() || !seen.insert(key.clone()) {
                continue;
            }
            let state = states.get(&key);
            let status = text_of(state.and_then(|s| s.status.clone()));
            let mut address = text_of(host.bmc_ip);
            if address.is_empty() {
                address = text_of(state.and_then(|s| s.ip.clone()));
            }
            // The unspecified address is what a BMC without a lease reports
            // about itself. Nothing can be reached there, whatever a ping
            // of it said.
            let nowhere = address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified());
            if nowhere {
                address.clear();
            }
            let name = text_of(host.hostname);
            out.push(RemoteHost {
                name: if name.is_empty() { key.clone() } else { name },
                handle: host.id.to_string(),
                address,
                model: text_of(host.chassis_product),
                driver: driver_for(host.bmc_flavor.as_deref()).map(str::to_owned),
                reach: if nowhere {
                    Reach::Unreachable
                } else {
                    reach_of(&status)
                },
                status,
                key,
            });
        }
        Ok(out)
    }

    async fn access(&self, host: &RemoteHost) -> Result<Access, Error> {
        let what = "Carlo BMC login";
        if host.handle.is_empty() || !host.handle.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::new(
                ErrorKind::Protocol,
                format!("{what}: {:?} is not a Carlo host id", host.handle),
            ));
        }
        let path = format!("/api/hosts/{}/bmc-access", host.handle);
        let text = match self.get(&path, what, MAX_SMALL).await {
            Ok(text) => text,
            // The host is in the list this account was given, so a missing
            // path is a missing endpoint. Nothing else is tried.
            Err(e) if e.kind == ErrorKind::Unsupported => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!(
                        "{TOO_OLD}; if the server is current, {:?} was removed from it since the list was read",
                        host.name
                    ),
                ));
            }
            Err(e) => return Err(e),
        };
        let access: BmcAccess = serde_json::from_str(&text).map_err(|_| {
            // Not the parser's message: it can quote the text, which holds
            // the password.
            Error::new(
                ErrorKind::Protocol,
                format!("{what}: the answer is not what bmc-access returns"),
            )
        })?;
        if let Some(mac) = access.bmc_mac.as_deref().filter(|m| !m.trim().is_empty())
            && mac_key(mac) != host.key
        {
            return Err(Error::new(
                ErrorKind::Protocol,
                format!(
                    "{what}: asked for {} and got the login of {}",
                    host.key,
                    mac_key(mac)
                ),
            ));
        }
        let address = access.bmc_ip.trim().to_owned();
        if address.is_empty() || access.username.is_empty() {
            return Err(Error::new(
                ErrorKind::Protocol,
                format!("{what}: the answer has no address or no user name"),
            ));
        }
        Ok(Access {
            address,
            username: access.username,
            secret: Secret::new(access.password),
            driver: driver_for(access.flavor.as_deref()).map(str::to_owned),
        })
    }

    fn relays(&self) -> bool {
        true
    }

    async fn connect(&self, host: &RemoteHost, port: u16) -> Result<RelayStream, Error> {
        let what = "Carlo tunnel";
        if host.handle.is_empty() || !host.handle.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::new(
                ErrorKind::Protocol,
                format!("{what}: {:?} is not a Carlo host id", host.handle),
            ));
        }
        let path = format!(
            "{}/ws/bmc-tunnel/{}?port={port}",
            self.path_base, host.handle
        );
        let bearer = format!("Bearer {}", self.token.expose());
        let options = ws::Options {
            extra_headers: &[("Authorization", &bearer)],
            ..ws::Options::default()
        };
        let mut socket = match ws::connect(&self.target, &path, options).await {
            Ok(socket) => socket,
            // A server without the endpoint refuses the upgrade (403, or
            // 404 from what sits in front of it).
            Err(e) if matches!(e.kind, ErrorKind::AccessDenied | ErrorKind::Unsupported) => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("{NO_TUNNEL} ({})", e.detail),
                ));
            }
            Err(e) => return Err(Error::new(e.kind, format!("{what}: {}", e.detail))),
        };
        // The server says "connected" once the BMC answered it, or closes
        // with the reason.
        let first = tokio::time::timeout(TUNNEL_TIMEOUT, socket.next())
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::Timeout,
                    format!("{what}: the server did not say whether the BMC answered"),
                )
            })?;
        match first {
            Some(Ok(ws::Message::Text(text))) if text.as_str().contains("\"connected\"") => {}
            Some(Ok(ws::Message::Close(frame))) => {
                let code = frame.as_ref().map(|f| u16::from(f.code)).unwrap_or(0);
                return Err(refusal(what, code, &host.name, port));
            }
            Some(Err(e)) => return Err(ws::error(what, &e)),
            _ => {
                return Err(Error::new(
                    ErrorKind::Protocol,
                    format!("{what}: the server did not answer like a tunnel"),
                ));
            }
        }
        let (near, far) = tokio::io::duplex(256 * 1024);
        tokio::spawn(pump(socket, far));
        Ok(near)
    }
}

/// Why the server closed a tunnel instead of opening it.
fn refusal(what: &str, code: u16, name: &str, port: u16) -> Error {
    match code {
        closed::AUTH => Error::new(
            ErrorKind::AuthFailed,
            format!("{what}: Carlo no longer accepts this sign-in"),
        ),
        closed::NOT_FOUND => Error::new(
            ErrorKind::AccessDenied,
            format!("{what}: Carlo no longer lists {name:?} for this account"),
        ),
        closed::NO_ADDRESS => Error::new(
            ErrorKind::Unreachable,
            format!("{what}: Carlo knows no address for the BMC of {name:?}"),
        ),
        closed::TOO_MANY => Error::new(
            ErrorKind::Busy,
            format!("{what}: this account has too many connections open through Carlo"),
        ),
        closed::UNREACHABLE => Error::new(
            ErrorKind::Unreachable,
            format!("{what}: the BMC of {name:?} did not answer Carlo on port {port}"),
        ),
        other => Error::new(
            ErrorKind::Protocol,
            format!("{what}: the server closed it (code {other})"),
        ),
    }
}

/// Carries bytes between the websocket and the local end until either side
/// is done.
async fn pump(socket: ws::Socket, local: RelayStream) {
    let (mut sink, mut stream) = socket.split();
    let (mut reader, mut writer) = tokio::io::split(local);
    let mut buffer = vec![0u8; 64 * 1024];
    let mut ping = tokio::time::interval(TUNNEL_PING);
    ping.tick().await;
    loop {
        tokio::select! {
            message = stream.next() => match message {
                Some(Ok(ws::Message::Binary(data))) => {
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Some(Ok(ws::Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
            read = reader.read(&mut buffer) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = ws::Message::Binary(buffer[..n].to_vec().into());
                    if sink.send(data).await.is_err() {
                        break;
                    }
                }
            },
            _ = ping.tick() => {
                if sink.send(ws::Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = sink.close().await;
    let _ = writer.shutdown().await;
}

/// Reads a body up to `limit` bytes; more is an error, not a truncation.
async fn bounded(mut response: http::Response, limit: usize, what: &str) -> Result<String, Error> {
    let too_long = || {
        Error::new(
            ErrorKind::Protocol,
            format!("{what}: the answer is longer than {limit} bytes"),
        )
    };
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_long());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| http::error(what, e))? {
        if body.len() + chunk.len() > limit {
            return Err(too_long());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| {
        Error::new(
            ErrorKind::Protocol,
            format!("{what}: the answer is not text"),
        )
    })
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T, Error> {
    serde_json::from_str(text).map_err(|e| {
        // Line and column only: the parser's full message can quote input.
        Error::new(
            ErrorKind::Protocol,
            format!(
                "{what}: unexpected answer (line {}, column {})",
                e.line(),
                e.column()
            ),
        )
    })
}

/// FastAPI's `{"detail": "..."}` of an error answer, shortened.
fn detail_of(text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let detail = value.get("detail")?.as_str()?;
    Some(detail.chars().take(200).collect())
}

fn status_error(what: &str, status: StatusCode, detail: Option<&str>) -> Error {
    let kind = match status.as_u16() {
        400 => ErrorKind::Unreachable,
        403 => ErrorKind::AccessDenied,
        404 | 405 | 501 => ErrorKind::Unsupported,
        408 | 504 => ErrorKind::Timeout,
        429 | 503 => ErrorKind::Busy,
        _ => ErrorKind::Protocol,
    };
    match detail {
        Some(detail) => Error::new(kind, format!("{what}: HTTP {status}: {detail}")),
        None => Error::new(kind, format!("{what}: HTTP {status}")),
    }
}
