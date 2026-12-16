use std::fmt;
use std::sync::Arc;

/// Supplies TLS client configurations whose certificate verification is the
/// application's trust-on-first-use policy. Drivers use it for every TLS
/// connection and never build a verifier of their own.
pub trait Trust: Send + Sync {
    /// Configuration for `host:port`. ALPN is empty; a driver that needs to
    /// change protocol settings clones the config.
    fn tls_config(&self, host: &str, port: u16) -> Arc<rustls::ClientConfig>;

    /// The certificate check of [`Trust::tls_config`] by itself, for a
    /// handshake the TLS library cannot do. `None`: this source has none to
    /// give, and such a handshake is not attempted.
    fn verifier(
        &self,
        _host: &str,
        _port: u16,
    ) -> Option<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
        None
    }
}

/// The BMC to talk to.
#[derive(Clone)]
pub struct Target {
    pub host: String,
    /// The HTTPS port of the BMC's web interface.
    pub port: u16,
    pub trust: Arc<dyn Trust>,
    /// When set, every connection to the BMC goes through this proxy.
    pub proxy: Option<Proxy>,
    /// When set, a driver records every session it opens on the BMC here
    /// before its login returns (see [`crate::SessionLedger`]).
    pub sessions: Option<Arc<dyn crate::SessionLedger>>,
}

/// The protocol a [`Proxy`] speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    /// SOCKS5 (RFC 1928), user name and password per RFC 1929.
    Socks5,
    /// An HTTP proxy asked to `CONNECT` (RFC 9110 §9.3.6), Basic
    /// authentication.
    HttpConnect,
}

/// A proxy on the way to the BMC. Host names are resolved by the proxy, not
/// locally. A jump host is presented to drivers as a SOCKS5 one (the
/// application runs the local end).
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    /// User name and password, when the proxy wants them.
    pub auth: Option<(String, String)>,
}

impl Proxy {
    pub fn socks5(host: impl Into<String>, port: u16) -> Self {
        Self {
            kind: ProxyKind::Socks5,
            host: host.into(),
            port,
            auth: None,
        }
    }

    pub fn http_connect(host: impl Into<String>, port: u16) -> Self {
        Self {
            kind: ProxyKind::HttpConnect,
            host: host.into(),
            port,
            auth: None,
        }
    }

    pub fn with_auth(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.auth = Some((user.into(), password.into()));
        self
    }
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth = if self.auth.is_some() { ", <auth>" } else { "" };
        let kind = match self.kind {
            ProxyKind::Socks5 => "socks5",
            ProxyKind::HttpConnect => "http-connect",
        };
        write!(f, "Proxy({kind} {}:{}{auth})", self.host, self.port)
    }
}

impl Target {
    pub fn new(host: impl Into<String>, port: u16, trust: Arc<dyn Trust>) -> Self {
        Self {
            host: host.into(),
            port,
            trust,
            proxy: None,
            sessions: None,
        }
    }

    pub fn with_sessions(mut self, ledger: Option<Arc<dyn crate::SessionLedger>>) -> Self {
        self.sessions = ledger;
        self
    }

    pub fn with_proxy(mut self, proxy: Option<Proxy>) -> Self {
        self.proxy = proxy;
        self
    }

    /// TLS configuration for the web port.
    pub fn tls(&self) -> Arc<rustls::ClientConfig> {
        self.trust.tls_config(&self.host, self.port)
    }

    /// TLS configuration for another port of the same BMC (a console port).
    pub fn tls_for_port(&self, port: u16) -> Arc<rustls::ClientConfig> {
        self.trust.tls_config(&self.host, port)
    }

    /// `https://host[:port]`, IPv6 literals bracketed.
    pub fn base_url(&self) -> String {
        let host = self.url_host();
        if self.port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{}", self.port)
        }
    }

    /// `wss://host[:port]`.
    pub fn ws_base_url(&self) -> String {
        format!("wss{}", &self.base_url()[5..])
    }

    pub fn url_host(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Target({}:{})", self.host, self.port)
    }
}

/// A user name and password. The password is only reachable through
/// [`Credentials::password`]; `Debug` does not show it.
#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    password: String,
}

impl Credentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credentials({}, <redacted>)", self.username)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoTrust;
    impl Trust for NoTrust {
        fn tls_config(&self, _: &str, _: u16) -> Arc<rustls::ClientConfig> {
            unreachable!()
        }
    }

    #[test]
    fn urls() {
        let t = Target::new("10.0.0.1", 443, Arc::new(NoTrust));
        assert_eq!(t.base_url(), "https://10.0.0.1");
        assert_eq!(t.ws_base_url(), "wss://10.0.0.1");
        let t = Target::new("fe80::1", 8443, Arc::new(NoTrust));
        assert_eq!(t.base_url(), "https://[fe80::1]:8443");
        assert_eq!(t.ws_base_url(), "wss://[fe80::1]:8443");
    }

    #[test]
    fn proxy_debug_hides_the_password() {
        let p = Proxy::http_connect("gw", 3128).with_auth("ops", "proxy-canary-pw");
        let shown = format!("{p:?}");
        assert_eq!(shown, "Proxy(http-connect gw:3128, <auth>)");
        assert_eq!(
            format!("{:?}", Proxy::socks5("gw", 1080)),
            "Proxy(socks5 gw:1080)"
        );
    }

    #[test]
    fn debug_hides_the_password() {
        let c = Credentials::new("admin", "hunter2-canary");
        let shown = format!("{c:?}");
        assert!(shown.contains("admin"));
        assert!(!shown.contains("hunter2-canary"));
    }
}
