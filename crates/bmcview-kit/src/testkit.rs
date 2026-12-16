//! A fake BMC for tests: an `axum` router served over TLS with a fresh
//! self-signed certificate, and a [`Target`] that trusts exactly that
//! certificate. Only built with the `testkit` feature.

mod clock;
mod port;
mod reach;
pub use clock::{FAST, FastClock, fast_clock};
pub use port::vacant_port;
pub use reach::{ConnectRequest, FakeHttpProxy, FakeTls, Routes, TestCa, TlsIdentity, blob};

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::{Target, Trust};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;

struct TlsListener {
    tcp: TcpListener,
    /// The same port on `::1`, where the machine has one. `localhost` names
    /// both addresses, and a client that tries `::1` first and finds nothing
    /// there loses a second or more on some systems before it tries the
    /// other.
    tcp6: Option<TcpListener>,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let accepted = match &self.tcp6 {
                Some(tcp6) => tokio::select! {
                    a = self.tcp.accept() => a,
                    a = tcp6.accept() => a,
                },
                None => self.tcp.accept().await,
            };
            let Ok((tcp, addr)) = accepted else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let handshake = self.acceptor.accept(tcp);
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), handshake).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// A listener on a free port of `127.0.0.1` and, where the machine has it,
/// one on the same port of `::1`.
async fn loopback_listeners() -> (TcpListener, Option<TcpListener>) {
    for _ in 0..50 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        match TcpListener::bind(("::1", port)).await {
            Ok(tcp6) => return (tcp, Some(tcp6)),
            // Somebody has this number on `::1`: take another.
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            // No `::1` here.
            Err(_) => return (tcp, None),
        }
    }
    panic!("no port free on both loopback addresses");
}

struct TrustOne(Arc<rustls::ClientConfig>);

impl Trust for TrustOne {
    fn tls_config(&self, _host: &str, _port: u16) -> Arc<rustls::ClientConfig> {
        self.0.clone()
    }
}

/// A running fake BMC. Dropping it stops the server.
pub struct FakeBmc {
    pub port: u16,
    trust: Arc<dyn Trust>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeBmc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeBmc {
    /// Serves `router` over TLS on a free localhost port.
    pub async fn start(router: axum::Router) -> Self {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("self-signed certificate");
        let cert: CertificateDer<'static> = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (tcp, tcp6) = loopback_listeners().await;
        let port = tcp.local_addr().unwrap().port();
        let listener = TlsListener {
            tcp,
            tcp6,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server)),
        };
        let task = tokio::spawn(async move {
            let service = router.into_make_service();
            let _ = axum::serve(listener, service).await;
        });
        Self {
            port,
            trust: Arc::new(TrustOne(Arc::new(client))),
            task,
        }
    }

    /// A target pointing at this fake.
    pub fn target(&self) -> Target {
        Target::new("localhost", self.port, self.trust.clone())
    }
}

/// A minimal SOCKS5 proxy on localhost that records where it was asked to
/// connect. With `auth`, it demands exactly that user name and password.
pub struct FakeSocks {
    pub port: u16,
    routes: Routes,
    connects: Arc<std::sync::Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSocks {
    pub async fn start(auth: Option<(&str, &str)>) -> Self {
        let auth = auth.map(|(u, p)| (u.to_owned(), p.to_owned()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connects = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = connects.clone();
        let routes = Routes::default();
        let map = routes.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (auth, log, map) = (auth.clone(), log.clone(), map.clone());
                tokio::spawn(async move {
                    let _ = socks_session(tcp, auth, log, map).await;
                });
            }
        });
        Self {
            port,
            routes,
            connects,
            task,
        }
    }

    /// Makes `host:port` (as the client names it) lead to `real_port` on
    /// localhost, so a fake BMC can be reachable only through this proxy.
    pub fn route(&self, host: &str, port: u16, real_port: u16) {
        self.routes
            .lock()
            .unwrap()
            .insert(format!("{host}:{port}"), real_port);
    }

    /// `host:port` of every CONNECT request, in order.
    pub fn connects(&self) -> Vec<String> {
        self.connects.lock().unwrap().clone()
    }

    pub fn proxy(&self, auth: Option<(&str, &str)>) -> bmcview_driver_api::Proxy {
        bmcview_driver_api::Proxy {
            kind: bmcview_driver_api::ProxyKind::Socks5,
            host: "127.0.0.1".to_owned(),
            port: self.port,
            auth: auth.map(|(u, p)| (u.to_owned(), p.to_owned())),
        }
    }
}

async fn socks_session(
    mut tcp: TcpStream,
    auth: Option<(String, String)>,
    log: Arc<std::sync::Mutex<Vec<String>>>,
    routes: Routes,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut head = [0u8; 2];
    tcp.read_exact(&mut head).await?;
    let mut methods = vec![0u8; head[1] as usize];
    tcp.read_exact(&mut methods).await?;
    if let Some((user, pass)) = &auth {
        if !methods.contains(&2) {
            tcp.write_all(&[5, 0xFF]).await?;
            return Ok(());
        }
        tcp.write_all(&[5, 2]).await?;
        let mut h = [0u8; 2];
        tcp.read_exact(&mut h).await?;
        let mut u = vec![0u8; h[1] as usize];
        tcp.read_exact(&mut u).await?;
        let mut n = [0u8; 1];
        tcp.read_exact(&mut n).await?;
        let mut p = vec![0u8; n[0] as usize];
        tcp.read_exact(&mut p).await?;
        let ok = u == user.as_bytes() && p == pass.as_bytes();
        tcp.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Ok(());
        }
    } else {
        tcp.write_all(&[5, 0]).await?;
    }
    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            tcp.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            tcp.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            let mut n = [0u8; 1];
            tcp.read_exact(&mut n).await?;
            let mut name = vec![0u8; n[0] as usize];
            tcp.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    log.lock().unwrap().push(format!("{host}:{port}"));
    let Some(mut upstream) = reach::connect_routed(&routes, &host, port).await else {
        tcp.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    };
    tcp.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut upstream).await;
    Ok(())
}
