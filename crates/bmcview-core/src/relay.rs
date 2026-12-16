//! BMCs that only their inventory server can reach.
//!
//! Such a server relays: it makes the connection to the BMC and hands the
//! byte stream over ([`Session::connect`]). Drivers never see that. Per BMC
//! they get a SOCKS5 proxy on `127.0.0.1` that this module runs, and every
//! CONNECT there becomes one relayed connection to *that* BMC, on the port
//! the driver asked for. The address in the CONNECT is not used: where the
//! BMC is, is the server's decision, so nothing on this machine can make
//! the server connect anywhere else.
//!
//! Nothing here ever connects to a BMC's address from this machine, and
//! there is no fallback that does.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bmcview_driver_api::{Error, Proxy};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::remote::{RemoteHost, Session};
use crate::socks;

const WHAT: &str = "relay";

struct Endpoint {
    session: Arc<dyn Session>,
    host: RemoteHost,
    proxy: Proxy,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The loopback endpoints of every relayed BMC in use.
#[derive(Default)]
pub struct Relays {
    endpoints: std::sync::Mutex<HashMap<String, Arc<Endpoint>>>,
    made: Arc<AtomicU64>,
    refused: Refused,
}

/// Why the server last did not make a connection, per entry. A driver only
/// learns "the proxy refused"; this keeps the server's own words.
type Refused = Arc<std::sync::Mutex<HashMap<String, (Instant, Error)>>>;

/// A refusal older than this explains nothing about a failure now.
const REFUSAL_FRESH: Duration = Duration::from_secs(30);

impl Relays {
    /// The proxy to put in `Target::with_proxy` for the BMC `host` of
    /// `session`; `id` is the list entry's id. Connects nothing.
    pub async fn proxy(
        &self,
        id: &str,
        session: &Arc<dyn Session>,
        host: &RemoteHost,
    ) -> Result<Proxy, Error> {
        if let Some(proxy) = self.existing(id, session, host) {
            return Ok(proxy);
        }
        let (listener, proxy) = socks::listen(WHAT).await?;
        let mut endpoints = self.lock();
        // Another caller was first while this one opened its listener.
        if let Some(e) = endpoints.get(id)
            && same(e, session, host)
        {
            return Ok(e.proxy.clone());
        }
        let (session, host) = (session.clone(), host.clone());
        let task = {
            let (session, host, proxy) = (session.clone(), host.clone(), proxy.clone());
            let made = self.made.clone();
            let refused = self.refused.clone();
            let id = id.to_owned();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let (session, host, proxy) = (session.clone(), host.clone(), proxy.clone());
                    let (made, refused, id) = (made.clone(), refused.clone(), id.clone());
                    tokio::spawn(async move {
                        let relay = Relay {
                            session: session.as_ref(),
                            host: &host,
                            made: &made,
                            refused: &refused,
                            id: &id,
                        };
                        if let Err(e) = relay.serve(tcp, &proxy).await {
                            tracing::debug!(error = %e, "relay endpoint: client dropped");
                        }
                    });
                }
            })
        };
        endpoints.insert(
            id.to_owned(),
            Arc::new(Endpoint {
                session,
                host,
                proxy: proxy.clone(),
                task,
            }),
        );
        Ok(proxy)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Endpoint>>> {
        self.endpoints.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn existing(&self, id: &str, session: &Arc<dyn Session>, host: &RemoteHost) -> Option<Proxy> {
        let endpoints = self.lock();
        let e = endpoints.get(id)?;
        same(e, session, host).then(|| e.proxy.clone())
    }

    /// Closes the endpoints of entries `keep` says no to (a source signed
    /// out, its sign-in ended, a machine left its list). From then on
    /// nothing that still holds such an endpoint's address reaches the
    /// server through it.
    pub fn keep(&self, keep: impl Fn(&str) -> bool) {
        self.lock().retain(|id, _| keep(id));
    }

    /// [`Self::keep`], for callers that are asynchronous anyway.
    pub async fn retain(&self, keep: impl Fn(&str) -> bool) {
        self.keep(keep);
    }

    /// Closes every endpoint (application exit).
    pub async fn close_all(&self) {
        self.lock().clear();
    }

    /// Why the server just refused a connection for entry `id`, if it did
    /// and made none for it since. Asking takes the answer away.
    pub fn refusal(&self, id: &str) -> Option<Error> {
        let (at, error) = self
            .refused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)?;
        (at.elapsed() < REFUSAL_FRESH).then_some(error)
    }

    /// How many connections were relayed since the start.
    pub fn made(&self) -> u64 {
        self.made.load(Ordering::Relaxed)
    }
}

/// What one client of a loopback endpoint is served with.
fn same(e: &Endpoint, session: &Arc<dyn Session>, host: &RemoteHost) -> bool {
    Arc::ptr_eq(&e.session, session) && e.host.handle == host.handle && e.host.key == host.key
}

struct Relay<'a> {
    session: &'a dyn Session,
    host: &'a RemoteHost,
    made: &'a AtomicU64,
    refused: &'a Refused,
    id: &'a str,
}

impl Relay<'_> {
    async fn serve(&self, mut tcp: TcpStream, proxy: &Proxy) -> std::io::Result<()> {
        let Some((asked, port)) = socks::accept(&mut tcp, proxy).await? else {
            return Ok(());
        };
        let host = self.host;
        if asked != host.address {
            tracing::debug!(%asked, listed = %host.address, "relay: the server decides the address");
        }
        let connected = self.session.connect(host, port).await;
        {
            let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
            match &connected {
                Ok(_) => refused.remove(self.id),
                Err(e) => refused.insert(self.id.to_owned(), (Instant::now(), e.clone())),
            };
        }
        match connected {
            Ok(mut stream) => {
                self.made.fetch_add(1, Ordering::Relaxed);
                tcp.write_all(&socks::reply(0)).await?;
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                Ok(())
            }
            Err(e) => {
                tracing::warn!(error = %e, bmc = %host.key, port, "relay: connection not made");
                tcp.write_all(&socks::reply(socks::code_of(e.kind))).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bmcview_driver_api::{ErrorKind, Target, async_trait};
    use bmcview_kit::net::dial;
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::remote::{Access, Reach, RelayStream};

    /// A server whose BMCs answer every byte with the next one.
    #[derive(Default)]
    struct Server {
        asked: Mutex<Vec<(String, u16)>>,
        refuse: Mutex<Option<Error>>,
    }

    #[async_trait]
    impl Session for Server {
        async fn hosts(&self) -> Result<Vec<RemoteHost>, Error> {
            Ok(vec![])
        }
        async fn access(&self, _host: &RemoteHost) -> Result<Access, Error> {
            Err(Error::unsupported("not in this test"))
        }
        fn relays(&self) -> bool {
            true
        }
        async fn connect(&self, host: &RemoteHost, port: u16) -> Result<RelayStream, Error> {
            self.asked.lock().unwrap().push((host.handle.clone(), port));
            if let Some(e) = self.refuse.lock().unwrap().clone() {
                return Err(e);
            }
            let (ours, mut theirs) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                while theirs.read_exact(&mut byte).await.is_ok() {
                    if theirs.write_all(&[byte[0].wrapping_add(1)]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(ours)
        }
    }

    fn host(handle: &str) -> RemoteHost {
        RemoteHost {
            key: format!("00:00:00:00:00:{handle}"),
            handle: handle.into(),
            name: "node".into(),
            // Reserved for documentation: nothing here can connect to it.
            address: "192.0.2.7".into(),
            model: String::new(),
            driver: None,
            reach: Reach::Unknown,
            status: String::new(),
        }
    }

    fn target(proxy: Proxy) -> Target {
        Target::new("192.0.2.7", 443, Arc::new(NoTls)).with_proxy(Some(proxy))
    }

    /// These tests stop below TLS.
    struct NoTls;
    impl bmcview_driver_api::Trust for NoTls {
        fn tls_config(&self, _host: &str, _port: u16) -> Arc<rustls::ClientConfig> {
            unreachable!("no TLS in these tests")
        }
    }

    #[tokio::test]
    async fn a_connect_at_the_endpoint_is_one_connection_made_by_the_server() {
        let relays = Relays::default();
        let server = Arc::new(Server::default());
        let session: Arc<dyn Session> = server.clone();
        let proxy = relays.proxy("a", &session, &host("11")).await.unwrap();
        assert_eq!(*server.asked.lock().unwrap(), vec![], "connected early");

        let mut stream = dial(&target(proxy.clone()), 5900).await.unwrap();
        stream.write_all(&[1, 41]).await.unwrap();
        let mut back = [0u8; 2];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(back, [2, 42]);
        assert_eq!(*server.asked.lock().unwrap(), vec![("11".to_owned(), 5900)]);
        assert_eq!(relays.made(), 1);
        assert_eq!(relays.refusal("a"), None);

        // The same entry keeps its endpoint; another one gets its own, and
        // each leads to its own BMC.
        let again = relays.proxy("a", &session, &host("11")).await.unwrap();
        assert!(again == proxy);
        let other = relays.proxy("b", &session, &host("22")).await.unwrap();
        assert!(other != proxy);
        dial(&target(other), 443).await.unwrap();
        assert_eq!(server.asked.lock().unwrap()[1], ("22".to_owned(), 443));
    }

    #[tokio::test]
    async fn a_refusal_of_the_server_fails_the_connect_and_its_reason_is_kept() {
        let relays = Relays::default();
        let server = Arc::new(Server::default());
        let said = Error::new(ErrorKind::Unsupported, "this server cannot relay");
        *server.refuse.lock().unwrap() = Some(said.clone());
        let session: Arc<dyn Session> = server.clone();
        let proxy = relays.proxy("a", &session, &host("11")).await.unwrap();

        assert!(dial(&target(proxy.clone()), 443).await.is_err());
        assert_eq!(relays.made(), 0);
        assert_eq!(relays.refusal("a"), Some(said));
        assert_eq!(relays.refusal("a"), None, "asking takes it away");

        // A connection that is made says nothing was refused.
        assert!(dial(&target(proxy.clone()), 443).await.is_err());
        *server.refuse.lock().unwrap() = None;
        dial(&target(proxy), 443).await.unwrap();
        assert_eq!(relays.refusal("a"), None);
    }

    #[tokio::test]
    async fn an_endpoint_ends_with_its_entry_and_a_new_session_gets_a_new_one() {
        let relays = Relays::default();
        let server = Arc::new(Server::default());
        let session: Arc<dyn Session> = server.clone();
        let proxy = relays.proxy("a", &session, &host("11")).await.unwrap();

        // Signed in again: the old session must not be asked any more.
        let fresh = Arc::new(Server::default());
        let session: Arc<dyn Session> = fresh.clone();
        let renewed = relays.proxy("a", &session, &host("11")).await.unwrap();
        assert!(renewed != proxy);
        dial(&target(renewed.clone()), 443).await.unwrap();
        assert_eq!(*server.asked.lock().unwrap(), vec![]);
        assert_eq!(fresh.asked.lock().unwrap().len(), 1);

        relays.retain(|id| id != "a").await;
        tokio::task::yield_now().await;
        assert!(dial(&target(renewed), 443).await.is_err());
        assert!(dial(&target(proxy), 443).await.is_err());
        assert_eq!(fresh.asked.lock().unwrap().len(), 1);
    }
}
