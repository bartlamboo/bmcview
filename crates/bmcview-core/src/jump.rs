//! BMCs behind an SSH jump host.
//!
//! One SSH connection per jump host, opened on first use, shared by
//! everything that goes through it and kept alive. Drivers never see SSH:
//! they get a SOCKS5 proxy on `127.0.0.1` (never another address) that this
//! module runs and that turns every CONNECT into a channel on that
//! connection. Other programs on this machine can reach a loopback port
//! too, so the endpoint demands a user name and password made up for this
//! run; a client without them gets nothing and causes no channel.
//!
//! The jump host's key is pinned on first use like a BMC certificate
//! ([`JumpHosts::host_key`] feeds the prompt, [`JumpHosts::trust`] stores
//! the answer); a login is tried once, and a refused login is remembered
//! until [`JumpHosts::forget`] so that many BMCs behind one jump host do not
//! turn one wrong password into many attempts.
//!
//! A BMC that fetches its media itself cannot reach this machine through
//! the jump host. [`JumpHosts::publisher`] asks the jump host to listen
//! instead and hands the BMC that address.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind, Proxy, Published, Publisher};
use bmcview_kit::isoserver::IsoServer;
use bmcview_kit::net;
use bmcview_ssh::{
    HostKeys, RemoteForward, SshAuth, SshClient, SshOptions, endpoint, probe_host_key,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::config::{JumpAuth, ProxyDef};
use crate::socks;
use crate::tofu::{PinStore, TofuError};

/// What looking at a jump host's key found; see [`JumpHosts::host_key`].
pub use bmcview_ssh::HostKeyVerdict;

const WHAT: &str = "jump host";

/// What the user is told to do when the jump host cannot listen for a BMC.
const ALTERNATIVE: &str = "Alternative: mount the image by URL from a server the BMC can reach.";

impl HostKeys for PinStore {
    fn pinned(&self, endpoint: &str) -> Option<String> {
        self.get(endpoint)
    }
}

/// The pin-store key of a jump host's SSH host key.
pub fn pin_endpoint(def: &ProxyDef) -> String {
    endpoint(&def.host, def.port)
}

fn key(def: &ProxyDef) -> String {
    format!("{}@{}", def.username, pin_endpoint(def))
}

struct Link {
    client: Option<Arc<SshClient>>,
    /// A refused login. Nothing is tried again while this is set.
    refused: Option<Error>,
}

struct Tunnel {
    host: String,
    port: u16,
    user: String,
    auth: SshAuth,
    pins: Arc<PinStore>,
    options: SshOptions,
    link: tokio::sync::Mutex<Link>,
    /// The loopback endpoint and its per-run credentials.
    proxy: Proxy,
    listener: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(task) = self.listener.lock().unwrap().take() {
            task.abort();
        }
    }
}

impl Tunnel {
    /// The shared connection, opened (or reopened after it dropped) when
    /// needed.
    async fn client(&self) -> Result<Arc<SshClient>, Error> {
        let mut link = self.link.lock().await;
        if let Some(e) = &link.refused {
            return Err(e.clone());
        }
        if let Some(client) = &link.client
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        link.client = None;
        let tcp = net::connect_tcp(&self.host, self.port, WHAT).await?;
        let connected = SshClient::connect(
            tcp,
            &endpoint(&self.host, self.port),
            self.pins.clone(),
            &self.user,
            &self.auth,
            &self.options,
            WHAT,
        )
        .await;
        match connected {
            Ok(client) => {
                let client = Arc::new(client);
                link.client = Some(client.clone());
                Ok(client)
            }
            Err(e) => {
                if e.kind.is_auth_failure() {
                    link.refused = Some(e.clone());
                }
                Err(e)
            }
        }
    }
}

/// Every jump host in use.
pub struct JumpHosts {
    pins: Arc<PinStore>,
    /// Applied to connections opened from now on.
    pub options: SshOptions,
    tunnels: tokio::sync::Mutex<HashMap<String, Arc<Tunnel>>>,
}

impl JumpHosts {
    pub fn new(pins: Arc<PinStore>) -> Self {
        Self {
            pins,
            options: SshOptions::default(),
            tunnels: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Looks at the jump host's key without logging in. `New` and `Changed`
    /// are for the user to decide; [`Self::trust`] records a yes.
    pub async fn host_key(&self, def: &ProxyDef) -> Result<HostKeyVerdict, Error> {
        let tcp = net::connect_tcp(&def.host, def.port, WHAT).await?;
        probe_host_key(
            tcp,
            &pin_endpoint(def),
            self.pins.clone(),
            &self.options,
            WHAT,
        )
        .await
    }

    /// Pins `fingerprint` as the jump host's key, replacing an earlier pin.
    pub fn trust(&self, def: &ProxyDef, fingerprint: &str) -> Result<(), TofuError> {
        self.pins.trust(&pin_endpoint(def), fingerprint)
    }

    /// The proxy to put in `Target::with_proxy` for a BMC behind `def`.
    /// Connects and logs in when this jump host is not connected yet.
    /// `password` is only read when `def` says the login is by password.
    pub async fn proxy(&self, def: &ProxyDef, password: Option<&str>) -> Result<Proxy, Error> {
        let tunnel = self.tunnel(def, password).await?;
        tunnel.client().await?;
        Ok(tunnel.proxy.clone())
    }

    /// Drops the connection to `def` and what is remembered about it (a
    /// refused login included). The next use connects and logs in afresh.
    pub async fn forget(&self, def: &ProxyDef) {
        let tunnel = self.tunnels.lock().await.remove(&key(def));
        if let Some(tunnel) = tunnel
            && let Some(client) = tunnel.link.lock().await.client.take()
        {
            client.disconnect().await;
        }
    }

    /// Closes every connection and loopback endpoint (application exit).
    pub async fn close_all(&self) {
        let tunnels: Vec<_> = self.tunnels.lock().await.drain().collect();
        for (_, tunnel) in tunnels {
            if let Some(client) = tunnel.link.lock().await.client.take() {
                client.disconnect().await;
            }
        }
    }

    /// A publisher for BMCs behind `def` that fetch their media themselves:
    /// the jump host listens on a port of its own and hands what connects
    /// there to `iso`. `advertise_host` is the jump host's address as the
    /// BMCs see it; `None` = the address this machine uses for it.
    ///
    /// Fails with `AccessDenied` when the jump host refuses to listen, and
    /// with `Unreachable` when it agrees but the port does not answer on
    /// that address (a server that only listens on its own loopback says
    /// yes too). Both name the alternative.
    pub async fn publisher(
        &self,
        def: &ProxyDef,
        password: Option<&str>,
        iso: Arc<IsoServer>,
        advertise_host: Option<&str>,
    ) -> Result<JumpPublisher, Error> {
        let client = self.tunnel(def, password).await?.client().await?;
        let mut local = iso.local_addr();
        if local.ip().is_unspecified() {
            local.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let forward = client.remote_forward("", local).await.map_err(|e| {
            if e.kind == ErrorKind::AccessDenied {
                Error::new(
                    ErrorKind::AccessDenied,
                    format!(
                        "{WHAT} {}: it refused to listen for the BMC (remote forwarding is \
                         switched off there). {ALTERNATIVE}",
                        def.host
                    ),
                )
            } else {
                e
            }
        })?;
        let host = advertise_host.unwrap_or(&def.host).to_owned();
        // The answer "yes" proves nothing: see that a connection made the
        // way the BMC will make it really arrives here.
        if let Err(e) = arrives(&client, &forward, &host).await {
            client.cancel_remote_forward(&forward).await;
            return Err(Error::new(
                ErrorKind::Unreachable,
                format!(
                    "{WHAT} {}: it agreed to listen, but its port {} does not answer on {host} \
                     (it probably listens on its own loopback only; {}). {ALTERNATIVE}",
                    def.host, forward.port, e.detail
                ),
            ));
        }
        let authority = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", forward.port)
        } else {
            format!("{host}:{}", forward.port)
        };
        Ok(JumpPublisher {
            iso,
            authority,
            forward: Some((client, forward)),
        })
    }

    async fn tunnel(&self, def: &ProxyDef, password: Option<&str>) -> Result<Arc<Tunnel>, Error> {
        let mut tunnels = self.tunnels.lock().await;
        if let Some(t) = tunnels.get(&key(def)) {
            return Ok(t.clone());
        }
        let auth = match &def.auth {
            None | Some(JumpAuth::Agent) => SshAuth::Agent,
            Some(JumpAuth::KeyFile { path }) => SshAuth::KeyFile {
                path: PathBuf::from(path),
                passphrase: None,
            },
            Some(JumpAuth::Password) => SshAuth::Password(
                password
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::Local,
                            format!("{WHAT} {:?}: no password is stored for it", def.name),
                        )
                    })?
                    .to_owned(),
            ),
        };
        let (listener, proxy) = socks::listen(WHAT).await?;
        let tunnel = Arc::new(Tunnel {
            host: def.host.clone(),
            port: def.port,
            user: def.username.clone(),
            auth,
            pins: self.pins.clone(),
            options: self.options.clone(),
            link: tokio::sync::Mutex::new(Link {
                client: None,
                refused: None,
            }),
            proxy,
            listener: std::sync::Mutex::new(None),
        });
        let weak = Arc::downgrade(&tunnel);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Some(tunnel) = weak.upgrade() else { break };
                tokio::spawn(async move {
                    if let Err(e) = serve(tcp, &tunnel).await {
                        tracing::debug!(error = %e, "jump host endpoint: client dropped");
                    }
                });
            }
        });
        *tunnel.listener.lock().unwrap() = Some(task);
        tunnels.insert(key(def), tunnel.clone());
        Ok(tunnel)
    }
}

/// Connects through the jump host to its own forwarded port and waits for
/// that connection to come out at our end.
async fn arrives(client: &SshClient, forward: &RemoteForward, host: &str) -> Result<(), Error> {
    let before = forward.connections();
    let _probe = client.direct_tcpip(host, forward.port).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while forward.connections() == before {
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::new(
                ErrorKind::Timeout,
                "a test connection to it did not come back",
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// Publishes images at a port the jump host listens on. Dropping it (or
/// [`Self::close`]) makes the jump host stop listening.
pub struct JumpPublisher {
    iso: Arc<IsoServer>,
    authority: String,
    forward: Option<(Arc<SshClient>, RemoteForward)>,
}

impl JumpPublisher {
    /// `host:port` on the jump host, as it appears in the URLs.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Asks the jump host to stop listening and waits for the request to be
    /// sent.
    pub async fn close(mut self) {
        if let Some((client, forward)) = self.forward.take() {
            client.cancel_remote_forward(&forward).await;
        }
    }
}

impl Drop for JumpPublisher {
    fn drop(&mut self) {
        if let Some((client, forward)) = self.forward.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move { client.cancel_remote_forward(&forward).await });
        }
    }
}

impl Publisher for JumpPublisher {
    fn publish(&self, path: &Path, _bmc_host: &str) -> Result<Published, Error> {
        self.iso.publish_through(path, &self.authority)
    }
}

/// One client of the loopback endpoint.
async fn serve(mut tcp: TcpStream, tunnel: &Tunnel) -> std::io::Result<()> {
    let Some((host, port)) = socks::accept(&mut tcp, &tunnel.proxy).await? else {
        return Ok(());
    };
    let opened = match tunnel.client().await {
        Ok(client) => client.direct_tcpip(&host, port).await,
        Err(e) => Err(e),
    };
    match opened {
        Ok(mut channel) => {
            tcp.write_all(&socks::reply(0)).await?;
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut channel).await;
            Ok(())
        }
        Err(e) => {
            tracing::warn!(error = %e, %host, port, "jump host: connection not made");
            // 2 = not allowed, 4 = host unreachable, 1 = general failure.
            let code = match e.kind {
                ErrorKind::AccessDenied => 2,
                ErrorKind::Unreachable => 4,
                _ => 1,
            };
            tcp.write_all(&socks::reply(code)).await
        }
    }
}
