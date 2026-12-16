//! The SSH connection: pinned host key, one authentication, channels.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind};
use bmcview_kit::net;
use russh::client::{self, AuthResult, Handle, Msg};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelStream, Disconnect, MethodKind, Preferred};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::hostkey::{HostKeyVerdict, HostKeys};

/// Key exchange plus authentication must finish within this.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// At most this many agent keys are offered: servers count every offer
/// against their attempt limit.
pub const MAX_AGENT_KEYS: usize = 5;

/// How to authenticate. Exactly one of these is used per connection; there
/// is no fallback from one method to another.
#[derive(Clone)]
pub enum SshAuth {
    /// One attempt. Keyboard-interactive is never used.
    Password(String),
    KeyFile {
        path: PathBuf,
        passphrase: Option<String>,
    },
    /// The user's running SSH agent.
    Agent,
}

impl std::fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshAuth::Password(_) => f.write_str("Password(<hidden>)"),
            SshAuth::KeyFile { path, passphrase } => write!(
                f,
                "KeyFile({}{})",
                path.display(),
                if passphrase.is_some() {
                    ", <passphrase>"
                } else {
                    ""
                }
            ),
            SshAuth::Agent => f.write_str("Agent"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SshOptions {
    /// Send a keep-alive when the connection was silent this long; three
    /// unanswered ones end it.
    pub keepalive: Option<Duration>,
    /// Also offer SHA-1 key exchange, CBC ciphers and SHA-1 MACs, last.
    pub legacy_algorithms: bool,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            keepalive: Some(Duration::from_secs(30)),
            legacy_algorithms: false,
        }
    }
}

fn preferred(legacy: bool) -> Preferred {
    let mut p = Preferred::DEFAULT;
    if legacy {
        let mut kex = p.kex.to_vec();
        kex.extend([
            russh::kex::DH_GEX_SHA1,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_G1_SHA1,
        ]);
        p.kex = kex.into();
        let mut cipher = p.cipher.to_vec();
        cipher.extend([
            russh::cipher::AES_256_CBC,
            russh::cipher::AES_192_CBC,
            russh::cipher::AES_128_CBC,
        ]);
        p.cipher = cipher.into();
        let mut mac = p.mac.to_vec();
        mac.extend([russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1]);
        p.mac = mac.into();
    }
    p
}

struct Forward {
    local: SocketAddr,
    opened: Arc<AtomicU64>,
}

type Forwards = Arc<Mutex<HashMap<u32, Forward>>>;

struct Handler {
    endpoint: String,
    host_keys: Arc<dyn HostKeys>,
    /// Never accept, only report what was presented.
    probe: bool,
    verdict: Arc<Mutex<Option<HostKeyVerdict>>>,
    forwards: Forwards,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // A host certificate is never requested (no certificate algorithm
        // is advertised); if one arrives anyway it is not a pinned key.
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Ok(false);
        };
        let presented = key.fingerprint(HashAlg::Sha256).to_string();
        let verdict = match self.host_keys.pinned(&self.endpoint) {
            Some(pinned) if pinned == presented => HostKeyVerdict::Trusted,
            Some(pinned) => HostKeyVerdict::Changed { pinned, presented },
            None => HostKeyVerdict::New {
                fingerprint: presented,
            },
        };
        let trusted = verdict == HostKeyVerdict::Trusted;
        *self.verdict.lock().unwrap() = Some(verdict);
        Ok(trusted && !self.probe)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = {
            let forwards = self.forwards.lock().unwrap();
            forwards
                .get(&connected_port)
                .map(|f| (f.local, f.opened.clone()))
        };
        // Dropping `reply` rejects: a channel for a port nobody asked for.
        let Some((local, opened)) = target else {
            return Ok(());
        };
        reply.accept().await;
        opened.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let Ok(mut tcp) =
                net::connect_tcp(&local.ip().to_string(), local.port(), "local server").await
            else {
                return;
            };
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
        });
        Ok(())
    }
}

fn map_error(what: &str, e: russh::Error) -> Error {
    use russh::Error as E;
    match e {
        E::IO(io) => net::io_error(what, &io),
        E::Disconnect | E::HUP | E::SendError | E::RecvError => Error::new(
            ErrorKind::Disconnected,
            format!("{what}: the SSH connection was closed"),
        ),
        E::ConnectionTimeout | E::KeepaliveTimeout | E::InactivityTimeout | E::Elapsed(_) => {
            Error::new(ErrorKind::Timeout, format!("{what}: SSH timed out"))
        }
        E::NoCommonAlgo { kind, .. } => Error::protocol(format!(
            "{what}: no SSH {kind:?} algorithm in common with the server"
        )),
        E::RequestDenied => Error::new(
            ErrorKind::AccessDenied,
            format!("{what}: the SSH server denied the request"),
        ),
        other => Error::protocol(format!("{what}: SSH: {other}")),
    }
}

fn host_key_error(what: &str, verdict: Option<HostKeyVerdict>) -> Error {
    let detail = match verdict {
        Some(HostKeyVerdict::New { fingerprint }) => {
            format!("{what}: SSH host key not yet trusted ({fingerprint})")
        }
        Some(HostKeyVerdict::Changed { pinned, presented }) => format!(
            "{what}: SSH HOST KEY CHANGED: trusted {pinned}, the server now presents {presented}"
        ),
        _ => format!("{what}: the SSH server presented a key that cannot be pinned"),
    };
    Error::new(ErrorKind::Certificate, detail)
}

fn config(options: &SshOptions) -> Arc<client::Config> {
    Arc::new(client::Config {
        keepalive_interval: options.keepalive,
        keepalive_max: 3,
        inactivity_timeout: None,
        preferred: preferred(options.legacy_algorithms),
        nodelay: true,
        ..Default::default()
    })
}

/// Connects far enough to see the server's host key, then hangs up. Nothing
/// is authenticated. This is what the "trust this key?" prompt is fed from.
pub async fn probe_host_key<S>(
    stream: S,
    endpoint: &str,
    host_keys: Arc<dyn HostKeys>,
    options: &SshOptions,
    what: &str,
) -> Result<HostKeyVerdict, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let verdict = Arc::new(Mutex::new(None));
    let handler = Handler {
        endpoint: endpoint.to_owned(),
        host_keys,
        probe: true,
        verdict: verdict.clone(),
        forwards: Forwards::default(),
    };
    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        client::connect_stream(config(options), stream, handler),
    )
    .await;
    let seen = verdict.lock().unwrap().take();
    match (seen, result) {
        (Some(v), _) => Ok(v),
        (None, Err(_)) => Err(Error::new(
            ErrorKind::Timeout,
            format!("{what}: SSH key exchange timed out"),
        )),
        (None, Ok(Err(e))) => Err(map_error(what, e)),
        (None, Ok(Ok(_))) => Err(Error::protocol(format!(
            "{what}: the SSH server presented no host key"
        ))),
    }
}

/// An authenticated SSH connection.
pub struct SshClient {
    handle: Handle<Handler>,
    forwards: Forwards,
    what: String,
}

impl SshClient {
    /// Key exchange over `stream`, the host key checked against the pin for
    /// `endpoint`, then ONE authentication as `user`. `what` names the peer
    /// in errors ("BMC", "jump host").
    pub async fn connect<S>(
        stream: S,
        endpoint: &str,
        host_keys: Arc<dyn HostKeys>,
        user: &str,
        auth: &SshAuth,
        options: &SshOptions,
        what: &str,
    ) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let work = Self::connect_inner(stream, endpoint, host_keys, user, auth, options, what);
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, work).await {
            Ok(r) => r,
            Err(_) => Err(Error::new(
                ErrorKind::Timeout,
                format!("{what}: SSH login timed out"),
            )),
        }
    }

    async fn connect_inner<S>(
        stream: S,
        endpoint: &str,
        host_keys: Arc<dyn HostKeys>,
        user: &str,
        auth: &SshAuth,
        options: &SshOptions,
        what: &str,
    ) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let verdict = Arc::new(Mutex::new(None));
        let forwards = Forwards::default();
        let handler = Handler {
            endpoint: endpoint.to_owned(),
            host_keys,
            probe: false,
            verdict: verdict.clone(),
            forwards: forwards.clone(),
        };
        let mut handle = match client::connect_stream(config(options), stream, handler).await {
            Ok(h) => h,
            Err(e) => {
                let seen = verdict.lock().unwrap().take();
                return Err(match (e, seen) {
                    (_, Some(v)) if v != HostKeyVerdict::Trusted => host_key_error(what, Some(v)),
                    (russh::Error::UnknownKey, v) => host_key_error(what, v),
                    (e, _) => map_error(what, e),
                });
            }
        };
        let result = authenticate(&mut handle, user, auth, what).await;
        if let Err(e) = result {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
            return Err(e);
        }
        Ok(Self {
            handle,
            forwards,
            what: what.to_owned(),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Asks the server to connect to `host:port` and returns the byte
    /// stream. The server resolves the name.
    pub async fn direct_tcpip(&self, host: &str, port: u16) -> Result<ChannelStream<Msg>, Error> {
        match self
            .handle
            .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0)
            .await
        {
            Ok(channel) => Ok(channel.into_stream()),
            Err(russh::Error::ChannelOpenFailure(reason)) => {
                use russh::ChannelOpenFailure as F;
                let (kind, why) = match reason {
                    F::AdministrativelyProhibited => {
                        (ErrorKind::AccessDenied, "not allowed by the server")
                    }
                    F::ConnectFailed => (ErrorKind::Unreachable, "connection failed"),
                    _ => (ErrorKind::Unreachable, "refused"),
                };
                Err(Error::new(
                    kind,
                    format!("{}: cannot reach {host}:{port}: {why}", self.what),
                ))
            }
            Err(e) => Err(map_error(&self.what, e)),
        }
    }

    /// Asks the server to listen on `bind_host` (port chosen by the server)
    /// and to hand every connection made there to `local`. Returns the port
    /// the server listens on and a counter of connections handed over.
    ///
    /// `AccessDenied` = the server refused the request. A server may also
    /// accept and then listen somewhere nobody can reach; the caller has to
    /// test that the port really answers.
    pub async fn remote_forward(
        &self,
        bind_host: &str,
        local: SocketAddr,
    ) -> Result<RemoteForward, Error> {
        let port = match self.handle.tcpip_forward(bind_host, 0).await {
            Ok(0) => {
                return Err(Error::protocol(format!(
                    "{}: the SSH server did not say which port it listens on",
                    self.what
                )));
            }
            Ok(port) => port,
            Err(e) => return Err(map_error(&self.what, e)),
        };
        let opened = Arc::new(AtomicU64::new(0));
        self.forwards.lock().unwrap().insert(
            port,
            Forward {
                local,
                opened: opened.clone(),
            },
        );
        Ok(RemoteForward {
            bind_host: bind_host.to_owned(),
            port: port as u16,
            opened,
        })
    }

    /// Asks the server to stop listening. Best effort.
    pub async fn cancel_remote_forward(&self, forward: &RemoteForward) {
        self.forwards
            .lock()
            .unwrap()
            .remove(&u32::from(forward.port));
        let _ = self
            .handle
            .cancel_tcpip_forward(forward.bind_host.clone(), u32::from(forward.port))
            .await;
    }

    /// A session channel with a terminal and the user's shell on it.
    pub(crate) async fn shell(&self, cols: u16, rows: u16) -> Result<Channel<Msg>, Error> {
        let err = |e| map_error(&self.what, e);
        let channel = self.handle.channel_open_session().await.map_err(err)?;
        channel
            .request_pty(false, "vt100", u32::from(cols), u32::from(rows), 0, 0, &[])
            .await
            .map_err(err)?;
        channel.request_shell(false).await.map_err(err)?;
        Ok(channel)
    }

    pub async fn disconnect(&self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// A listening port on the SSH server whose connections arrive here.
#[derive(Debug, Clone)]
pub struct RemoteForward {
    pub bind_host: String,
    pub port: u16,
    opened: Arc<AtomicU64>,
}

impl RemoteForward {
    /// How many connections the server has handed over so far.
    pub fn connections(&self) -> u64 {
        self.opened.load(Ordering::SeqCst)
    }
}

fn refused(what: &str, how: &str, remaining: &russh::MethodSet, wanted: MethodKind) -> Error {
    let hint = if remaining.contains(&wanted) {
        ""
    } else {
        " (the server does not offer this kind of login)"
    };
    Error::new(
        ErrorKind::AuthFailed,
        format!("{what}: the SSH server refused the {how}{hint}"),
    )
}

async fn authenticate(
    handle: &mut Handle<Handler>,
    user: &str,
    auth: &SshAuth,
    what: &str,
) -> Result<(), Error> {
    match auth {
        SshAuth::Password(password) => {
            // Once. No keyboard-interactive, no second try.
            match handle
                .authenticate_password(user, password.as_str())
                .await
                .map_err(|e| map_error(what, e))?
            {
                AuthResult::Success => Ok(()),
                AuthResult::Failure {
                    remaining_methods, ..
                } => Err(refused(
                    what,
                    "password",
                    &remaining_methods,
                    MethodKind::Password,
                )),
            }
        }
        SshAuth::KeyFile { path, passphrase } => {
            let key = russh::keys::load_secret_key(path, passphrase.as_deref()).map_err(|e| {
                Error::new(
                    ErrorKind::Local,
                    format!("cannot use the key file {}: {e}", path.display()),
                )
            })?;
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| map_error(what, e))?
                .flatten();
            let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
            match handle
                .authenticate_publickey(user, key)
                .await
                .map_err(|e| map_error(what, e))?
            {
                AuthResult::Success => Ok(()),
                AuthResult::Failure {
                    remaining_methods, ..
                } => Err(refused(
                    what,
                    "key",
                    &remaining_methods,
                    MethodKind::PublicKey,
                )),
            }
        }
        SshAuth::Agent => agent::authenticate(handle, user, what).await,
    }
}

mod agent {
    use super::*;
    use russh::keys::agent::AgentIdentity;
    use russh::keys::agent::client::AgentClient;

    fn no_agent(detail: impl std::fmt::Display) -> Error {
        Error::new(
            ErrorKind::Local,
            format!("no SSH agent to ask for a key: {detail}"),
        )
    }

    async fn with_agent<S>(
        handle: &mut Handle<Handler>,
        user: &str,
        what: &str,
        mut agent: AgentClient<S>,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let identities = agent
            .request_identities()
            .await
            .map_err(|e| no_agent(format!("it did not list its keys ({e})")))?;
        let keys: Vec<_> = identities
            .into_iter()
            .filter_map(|identity| match identity {
                AgentIdentity::PublicKey { key, .. } => Some(key),
                AgentIdentity::Certificate { .. } => None,
            })
            .take(MAX_AGENT_KEYS)
            .collect();
        if keys.is_empty() {
            return Err(no_agent("the agent holds no keys"));
        }
        let hash = handle
            .best_supported_rsa_hash()
            .await
            .map_err(|e| map_error(what, e))?
            .flatten();
        let mut remaining = russh::MethodSet::empty();
        for key in keys {
            let hash = if key.algorithm().is_rsa() { hash } else { None };
            match handle
                .authenticate_publickey_with(user, key, hash, &mut agent)
                .await
            {
                Ok(AuthResult::Success) => return Ok(()),
                Ok(AuthResult::Failure {
                    remaining_methods, ..
                }) => remaining = remaining_methods,
                Err(e) => {
                    return Err(Error::new(
                        ErrorKind::Local,
                        format!("the SSH agent did not sign: {e}"),
                    ));
                }
            }
            if handle.is_closed() {
                break;
            }
        }
        Err(refused(
            what,
            "keys of the SSH agent",
            &remaining,
            MethodKind::PublicKey,
        ))
    }

    #[cfg(unix)]
    pub(super) async fn authenticate(
        handle: &mut Handle<Handler>,
        user: &str,
        what: &str,
    ) -> Result<(), Error> {
        let agent = AgentClient::connect_env().await.map_err(no_agent)?;
        with_agent(handle, user, what, agent).await
    }

    #[cfg(windows)]
    pub(super) async fn authenticate(
        handle: &mut Handle<Handler>,
        user: &str,
        what: &str,
    ) -> Result<(), Error> {
        // The agent that ships with Windows first, then Pageant.
        match AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            Ok(agent) => with_agent(handle, user, what, agent).await,
            Err(_) => {
                let agent = AgentClient::connect_pageant().await.map_err(no_agent)?;
                with_agent(handle, user, what, agent).await
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub(super) async fn authenticate(
        _handle: &mut Handle<Handler>,
        _user: &str,
        _what: &str,
    ) -> Result<(), Error> {
        Err(Error::unsupported("SSH agent on this platform"))
    }
}
