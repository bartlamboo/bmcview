//! Remote inventory sources: a server that knows which BMCs exist and hands
//! out the address and login of one of them when it is asked.
//!
//! This module is the neutral half. It says what such a server must be able
//! to do ([`Connector`], [`Session`]) and what the application keeps about
//! one ([`RemoteDef`], in the config). The protocol of a particular product
//! lives in a crate of its own that implements the two traits.
//!
//! Rules every implementation follows:
//! - `https://` only. A URL with another scheme is refused by
//!   [`RemoteDef::https`] before anything is connected.
//! - The server's certificate goes through the same pin store and authority
//!   bundle as a BMC's ([`Context`]); [`Connector::check`] is a handshake and
//!   nothing else, so the user can be asked before a request is sent.
//! - One sign-in attempt per call of [`Connector::sign_in`], never a retry.
//!   What the server hands out for the session (a token) stays in memory.
//! - A server that signs its users in on a page of its own, through an
//!   identity provider, is given that page in a browser window
//!   (`bmcview_kit::browser_window`): [`Connector::sign_in_page`] says where
//!   it is and [`Connector::sign_in_with`] makes the session from what the
//!   server answered there. No password of such an account is ever typed
//!   into, kept by or seen by the application.
//! - A later call that the server answers with "not signed in" returns
//!   [`ErrorKind::AuthFailed`]; the caller drops the session and asks the
//!   user to sign in again. Nothing signs in again by itself.
//! - A source whose BMCs only the server can reach says so
//!   ([`Session::relays`]) and carries every connection to them itself
//!   ([`Session::connect`], `crate::relay`).
//! - [`Session::hosts`] never asks for a BMC's login; [`Session::access`]
//!   asks for exactly one BMC's and is called when the user connects.

use std::sync::Arc;

use bmcview_driver_api::{Error, ErrorKind, async_trait};
use bmcview_kit::browser_window::{Answer, Page};
use serde::{Deserialize, Serialize};

use crate::config::{Bmc, ConfigError, id_is_safe};
use crate::secrets::Secret;
use crate::tofu::{CaBundle, Checked, PinStore};

/// Keychain entry of a remote source's password.
pub fn remote_entry(name: &str) -> String {
    format!("remote:{name}")
}

/// One remote source as the config holds it. The password is in the
/// keychain ([`remote_entry`]), never here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteDef {
    /// The user's name for it; also part of the ids of its entries.
    pub name: String,
    /// Which [`Connector`] speaks to it.
    pub kind: String,
    /// `https://host[:port][/path]`.
    pub url: String,
    /// Empty for a source that signs in through a browser window.
    #[serde(default)]
    pub username: String,
    /// Sign in on the server's own sign-in page, in a browser window,
    /// instead of with a user name and a password from the keychain.
    #[serde(default, skip_serializing_if = "is_false")]
    pub browser_sign_in: bool,
    /// The proxy (by name) every BMC of this source is reached through. A
    /// server on a public address usually lists BMCs on private ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde asks for"
)]
fn is_false(v: &bool) -> bool {
    !*v
}

/// Where an `https://` URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Https {
    pub host: String,
    pub port: u16,
    /// The path in front of the server's own paths, without a trailing
    /// slash; empty for a server at the root.
    pub base: String,
}

impl RemoteDef {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !id_is_safe(&self.name) {
            return Err(ConfigError::Invalid(format!(
                "Server name {:?} may only contain letters, digits, '-', '_' and '.'.",
                self.name
            )));
        }
        if self.kind.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "Server {:?} has no kind.",
                self.name
            )));
        }
        if !self.browser_sign_in && self.username.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "Server {:?} needs a user name.",
                self.name
            )));
        }
        self.https()
            .map(|_| ())
            .map_err(|e| ConfigError::Invalid(format!("Server {:?}: {e}", self.name)))
    }

    /// Host, port and base path of the URL. Anything but a plain `https://`
    /// URL is refused: no other scheme, no user name or password in it, no
    /// query.
    pub fn https(&self) -> Result<Https, String> {
        parse_https(&self.url)
    }

    /// The id of the list entry for the BMC with this key (its MAC address).
    pub fn entry_id(&self, key: &str) -> String {
        let key: String = key
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        format!("remote.{}.{key}", self.name)
    }
}

impl Https {
    /// `https://host[:port]` the way a browser writes the origin of a page
    /// there: lower case, no port when it is 443.
    pub fn origin(&self) -> String {
        let host = self.host.to_ascii_lowercase();
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        if self.port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{}", self.port)
        }
    }
}

/// Host, port and base path of a plain `https://` URL; see
/// [`RemoteDef::https`].
pub fn parse_https(url: &str) -> Result<Https, String> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://").map(|_| &url[8..]) else {
        return Err("the address must start with https:// (nothing is sent without TLS)".into());
    };
    if rest.contains(['?', '#', '@', ' ', '\\']) {
        return Err("the address may only hold a host, a port and a path".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        // An IPv6 literal.
        let Some((host, after)) = inner.split_once(']') else {
            return Err("the address has an unclosed '['".into());
        };
        match after.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if after.is_empty() => (host, None),
            None => return Err("the address has text after ']'".into()),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() || (host.contains(':') && !authority.starts_with('[')) {
        return Err("the address has no host name".into());
    }
    let port = match port {
        None => 443,
        Some(p) => match p.parse::<u16>() {
            Ok(p) if p != 0 => p,
            _ => return Err(format!("{p:?} is not a port")),
        },
    };
    Ok(Https {
        host: host.to_owned(),
        port,
        base: path.trim_end_matches('/').to_owned(),
    })
}

/// What the server says about reaching a BMC. Its opinion, not a check made
/// from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Reachable,
    Unreachable,
    /// The server does not say.
    Unknown,
}

/// One BMC as a remote source lists it. Holds no login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHost {
    /// The BMC's MAC address, lower case: what identifies the machine.
    pub key: String,
    /// What the server wants to be asked with for this BMC's login.
    pub handle: String,
    /// The server's name for the machine.
    pub name: String,
    /// The BMC's address as the server knows it; empty when it knows none.
    pub address: String,
    pub model: String,
    /// The driver id the server's knowledge of the BMC maps to, when its
    /// list says so already. What is handed out on connect goes first.
    pub driver: Option<String>,
    pub reach: Reach,
    /// The server's own word for the state, shown as it is.
    pub status: String,
}

/// Address and login of one BMC, handed out for one connection. Lives in
/// memory only; `Debug` shows no secret.
#[derive(Debug, Clone)]
pub struct Access {
    pub address: String,
    pub username: String,
    pub secret: Secret,
    /// The driver id the server's knowledge of the BMC maps to, if any. The
    /// caller uses it only when that driver is installed.
    pub driver: Option<String>,
}

/// What a connector needs from the application to decide about the
/// server's certificate: the same pins and authorities as for a BMC.
#[derive(Clone)]
pub struct Context {
    pub pins: Arc<PinStore>,
    /// The authorities the user configured, if any.
    pub anchors: Option<Arc<CaBundle>>,
}

/// The local end of a connection a server relays; see [`Session::connect`].
pub type RelayStream = tokio::io::DuplexStream;

/// One kind of remote source.
#[async_trait]
pub trait Connector: Send + Sync {
    /// The `kind` of the [`RemoteDef`]s this connector serves.
    fn kind(&self) -> &'static str;
    /// The product's name, for the user.
    fn label(&self) -> &'static str;
    /// An example address for the form.
    fn url_hint(&self) -> &'static str;

    /// A TLS handshake with the server and nothing else: what the trust
    /// policy says about its certificate.
    async fn check(&self, def: &RemoteDef, cx: &Context) -> Result<Checked, Error>;

    /// Signs in, once.
    async fn sign_in(
        &self,
        def: &RemoteDef,
        password: &Secret,
        cx: &Context,
    ) -> Result<Arc<dyn Session>, Error>;

    /// The server's own sign-in page, for a source that signs in through a
    /// browser window, and what to ask the server there. `None`: this
    /// server has no such page. Sends no login.
    async fn sign_in_page(&self, def: &RemoteDef, cx: &Context) -> Result<Option<Page>, Error> {
        let _ = (def, cx);
        Ok(None)
    }

    /// Makes the session from what the server answered in the sign-in
    /// window. An answer that is a refusal is [`ErrorKind::AuthFailed`].
    async fn sign_in_with(
        &self,
        def: &RemoteDef,
        answer: &Answer,
        cx: &Context,
    ) -> Result<Arc<dyn Session>, Error> {
        let _ = (answer, cx);
        Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "{:?} cannot be signed in to through a browser window",
                def.name
            ),
        ))
    }
}

/// A signed-in session with a remote source.
#[async_trait]
pub trait Session: Send + Sync {
    /// The BMCs this account may see. Asks for no login of any BMC.
    async fn hosts(&self) -> Result<Vec<RemoteHost>, Error>;
    /// Address and login of one BMC. One request for exactly this BMC.
    async fn access(&self, host: &RemoteHost) -> Result<Access, Error>;

    /// `true` when the BMCs of this source are reached through the server
    /// ([`Self::connect`]) and never from this machine: their network is
    /// one only the server is in. The application then makes no connection
    /// to an address of such a BMC by itself, and does not fall back to one
    /// when the server cannot relay.
    fn relays(&self) -> bool {
        false
    }

    /// One connection to `port` of this BMC, made by the server and handed
    /// over as a byte stream. The server decides where the BMC is; the
    /// caller names the BMC and a port, never an address.
    async fn connect(&self, host: &RemoteHost, port: u16) -> Result<RelayStream, Error> {
        let _ = port;
        Err(Error::new(
            ErrorKind::Unsupported,
            format!("the server of {:?} does not relay connections", host.name),
        ))
    }
}

/// The list entry of a remote host. `driver` is what is known about its
/// type so far (empty: detect on connect).
pub fn entry(def: &RemoteDef, host: &RemoteHost, driver: &str) -> Bmc {
    let mut bmc = Bmc::new(&host.name, &host.address, driver, "");
    bmc.id = def.entry_id(&host.key);
    if bmc.name.trim().is_empty() {
        bmc.name = host.key.clone();
    }
    bmc.proxy = def.proxy.clone();
    bmc.notes = host.model.clone();
    bmc
}

/// An error for a URL that is refused before anything is connected.
pub fn refused(reason: impl Into<String>) -> Error {
    Error::new(ErrorKind::Local, reason)
}
