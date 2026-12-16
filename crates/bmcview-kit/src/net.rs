//! Connections to a BMC: one dial function, TLS with the application's
//! trust policy, an HTTP client and a websocket on top of it.
//!
//! Everything a driver opens goes through [`dial`], so a proxy or jump host
//! is added in exactly one place.

use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind, Proxy, ProxyKind, Target};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub fn io_error(context: &str, e: &std::io::Error) -> Error {
    use std::io::ErrorKind as K;
    let kind = match e.kind() {
        K::TimedOut => ErrorKind::Timeout,
        K::ConnectionRefused | K::HostUnreachable | K::NetworkUnreachable | K::AddrNotAvailable => {
            ErrorKind::Unreachable
        }
        K::InvalidData if is_refused_handshake(e) => {
            return Error::new(
                ErrorKind::Unsupported,
                format!("{context}: {e}. {NO_COMMON_ENCRYPTION}"),
            );
        }
        K::InvalidData => {
            // rustls reports certificate refusals as InvalidData.
            if is_certificate_error(e) {
                ErrorKind::Certificate
            } else {
                ErrorKind::Protocol
            }
        }
        _ => ErrorKind::Disconnected,
    };
    Error::new(kind, format!("{context}: {e}"))
}

/// What a refused handshake means, for the user.
pub const NO_COMMON_ENCRYPTION: &str = "The other side accepts none of the encryption methods \
     offered: TLS 1.2 or 1.3, key exchange by ECDHE, by DHE with a standard group of 2048 bits \
     or more or (TLS 1.2 only) by an RSA key of 2048 bits or more, AES-GCM or ChaCha20. Its firmware is probably too old; a newer firmware may add them.";

/// The peer ended the handshake because nothing we offer suits it: no
/// common TLS version, cipher suite or key exchange. Trying again cannot
/// help.
pub fn is_refused_handshake(e: &std::io::Error) -> bool {
    use rustls::AlertDescription as A;
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| {
            matches!(
                r,
                rustls::Error::AlertReceived(
                    A::HandshakeFailure | A::ProtocolVersion | A::InsufficientSecurity
                )
            )
        })
}

fn is_certificate_error(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| {
            matches!(
                r,
                rustls::Error::InvalidCertificate(_) | rustls::Error::General(_)
            )
        })
}

/// Opens a TCP connection straight to `host:port`. This is the only place
/// in the workspace that connects a socket; `what` names the peer in errors
/// ("BMC", "proxy", "jump host"). For a BMC use [`dial`], which honours the
/// target's proxy.
pub async fn connect_tcp(host: &str, port: u16, what: &str) -> Result<TcpStream, Error> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::Timeout,
                format!("connect to {what} {host}:{port} timed out"),
            )
        })?
        .map_err(|e| {
            let mut err = io_error(&format!("connect to {what} {host}:{port}"), &e);
            if err.kind == ErrorKind::Disconnected {
                err.kind = ErrorKind::Unreachable;
            }
            err
        })?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// Opens a TCP connection to a port of the target, through the target's
/// proxy when it has one. A proxy that fails is never bypassed.
pub async fn dial(target: &Target, port: u16) -> Result<TcpStream, Error> {
    let host = target.host.trim_matches(['[', ']']);
    let Some(proxy) = &target.proxy else {
        return connect_tcp(host, port, "BMC").await;
    };
    let mut tcp = connect_tcp(&proxy.host, proxy.port, "proxy").await?;
    let tunnel = async {
        match proxy.kind {
            ProxyKind::Socks5 => socks5_connect(&mut tcp, proxy, host, port).await,
            ProxyKind::HttpConnect => http_connect(&mut tcp, proxy, host, port).await,
        }
    };
    tokio::time::timeout(CONNECT_TIMEOUT, tunnel)
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "proxy did not answer in time"))??;
    Ok(tcp)
}

/// The largest answer to `CONNECT` that is read before giving up.
const MAX_CONNECT_ANSWER: usize = 16 * 1024;

/// HTTP `CONNECT` (RFC 9110 §9.3.6) with optional Basic authentication. The
/// proxy resolves names. One request, one answer: a refusal is final, the
/// credentials are never sent a second time.
async fn http_connect(
    tcp: &mut TcpStream,
    proxy: &Proxy,
    host: &str,
    port: u16,
) -> Result<(), Error> {
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io = |e: std::io::Error| io_error("proxy", &e);

    // Nothing that could end the request line or start another header.
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::new(ErrorKind::Local, "bad host name for the proxy"));
    }
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((user, pass)) = &proxy.auth {
        if user.contains(':') || user.chars().any(char::is_control) {
            return Err(Error::new(
                ErrorKind::Local,
                "the proxy user name contains a colon or control character",
            ));
        }
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    tcp.write_all(request.as_bytes()).await.map_err(io)?;

    // Byte by byte up to the blank line: whatever follows it already belongs
    // to the tunnel and must stay in the socket.
    let mut answer = Vec::with_capacity(128);
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= MAX_CONNECT_ANSWER {
            return Err(Error::protocol("proxy: answer to CONNECT is too long"));
        }
        let mut byte = [0u8; 1];
        if tcp.read(&mut byte).await.map_err(io)? == 0 {
            return Err(Error::new(
                ErrorKind::Disconnected,
                "proxy closed the connection instead of answering CONNECT",
            ));
        }
        answer.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&answer);
    let status_line = text.lines().next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let status = match (parts.next(), parts.next()) {
        (Some(version), Some(code)) if version.starts_with("HTTP/1.") && code.len() == 3 => {
            code.parse::<u16>().ok()
        }
        _ => None,
    };
    let Some(status) = status else {
        return Err(Error::protocol("proxy: not an HTTP proxy"));
    };
    match status {
        200..=299 => Ok(()),
        407 if proxy.auth.is_some() => Err(Error::new(
            ErrorKind::AccessDenied,
            "proxy refused the proxy credentials",
        )),
        407 => Err(Error::new(
            ErrorKind::AccessDenied,
            "proxy wants a user name and password",
        )),
        403 => Err(Error::new(
            ErrorKind::AccessDenied,
            format!("proxy: connection to {authority} not allowed by the proxy's rules"),
        )),
        504 => Err(Error::new(
            ErrorKind::Unreachable,
            format!("proxy: cannot reach {authority}: timed out"),
        )),
        other => Err(Error::new(
            ErrorKind::Unreachable,
            format!("proxy: cannot reach {authority}: HTTP {other}"),
        )),
    }
}

/// SOCKS5 CONNECT (RFC 1928, user/password per RFC 1929). The proxy resolves
/// names.
async fn socks5_connect(
    tcp: &mut TcpStream,
    proxy: &Proxy,
    host: &str,
    port: u16,
) -> Result<(), Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io = |e: std::io::Error| io_error("proxy", &e);
    let refused = |detail: String| Error::new(ErrorKind::Unreachable, format!("proxy: {detail}"));

    let methods: &[u8] = if proxy.auth.is_some() { &[0, 2] } else { &[0] };
    let mut hello = vec![5, methods.len() as u8];
    hello.extend_from_slice(methods);
    tcp.write_all(&hello).await.map_err(io)?;
    let mut answer = [0u8; 2];
    tcp.read_exact(&mut answer).await.map_err(io)?;
    if answer[0] != 5 {
        return Err(Error::protocol("proxy: not a SOCKS5 server"));
    }
    match answer[1] {
        0 => {}
        2 => {
            let (user, pass) = proxy
                .auth
                .as_ref()
                .ok_or_else(|| Error::protocol("proxy: chose a method that was not offered"))?;
            if user.len() > 255 || pass.len() > 255 {
                return Err(Error::new(ErrorKind::Local, "proxy credentials too long"));
            }
            let mut m = vec![1, user.len() as u8];
            m.extend_from_slice(user.as_bytes());
            m.push(pass.len() as u8);
            m.extend_from_slice(pass.as_bytes());
            tcp.write_all(&m).await.map_err(io)?;
            let mut r = [0u8; 2];
            tcp.read_exact(&mut r).await.map_err(io)?;
            if r[1] != 0 {
                return Err(Error::new(
                    ErrorKind::AccessDenied,
                    "proxy refused the proxy credentials",
                ));
            }
        }
        _ => {
            return Err(Error::new(
                ErrorKind::AccessDenied,
                "proxy accepts none of the offered authentication methods",
            ));
        }
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(Error::new(ErrorKind::Local, "host name too long"));
            }
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&request).await.map_err(io)?;
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head).await.map_err(io)?;
    if head[0] != 5 {
        return Err(Error::protocol("proxy: malformed answer"));
    }
    if head[1] != 0 {
        let why = match head[1] {
            1 => "general failure",
            2 => "connection not allowed by the proxy's rules",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "timed out",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(refused(format!("cannot reach {host}:{port}: {why}")));
    }
    // Skip the bound address.
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            tcp.read_exact(&mut n).await.map_err(io)?;
            n[0] as usize
        }
        _ => return Err(Error::protocol("proxy: malformed answer")),
    };
    let mut rest = vec![0u8; skip + 2];
    tcp.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

/// Opens a TLS connection to a port of the target, verified by the
/// application's trust policy.
///
/// A peer that refuses every key exchange with forward secrecy is then
/// tried with the one it may still have ([`crate::rsa_kx`]), under the same
/// trust policy.
pub async fn dial_tls(target: &Target, port: u16) -> Result<Secure, Error> {
    let tcp = dial(target, port).await?;
    let name = ServerName::try_from(target.host.trim_matches(['[', ']']).to_owned())
        .map_err(|_| Error::new(ErrorKind::Local, format!("bad host name {:?}", target.host)))?;
    let connector = tokio_rustls::TlsConnector::from(target.tls_for_port(port));
    let refused = match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name.clone(), tcp))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "TLS handshake timed out"))?
    {
        Ok(tls) => return Ok(Secure::Tls(Box::new(tls))),
        Err(e) if is_refused_handshake(&e) => e,
        Err(e) => return Err(io_error("TLS handshake", &e)),
    };
    let Some(verifier) = target.trust.verifier(&target.host, port) else {
        return Err(io_error("TLS handshake", &refused));
    };
    let tcp = dial(target, port).await?;
    match tokio::time::timeout(CONNECT_TIMEOUT, crate::rsa_kx::connect(tcp, name, verifier))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "TLS handshake timed out"))?
    {
        Ok(stream) => {
            tracing::warn!(
                host = %target.host,
                port,
                "TLS with RSA key exchange: the only kind this port accepts. \
                 The connection is encrypted and the certificate was checked, \
                 but it has no forward secrecy"
            );
            Ok(Secure::RsaKeyExchange(stream))
        }
        // It has nothing of this either: the first refusal says it all.
        Err(e) if is_refused_handshake(&e) => Err(io_error("TLS handshake", &refused)),
        Err(e) => Err(io_error("TLS handshake", &e)),
    }
}

/// An encrypted connection made by [`dial_tls`].
pub enum Secure {
    /// By the TLS library.
    Tls(Box<TlsStream<TcpStream>>),
    /// By [`crate::rsa_kx`], for a peer with nothing better.
    RsaKeyExchange(tokio::io::DuplexStream),
}

impl tokio::io::AsyncRead for Secure {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Secure::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Secure::RsaKeyExchange(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Secure {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Secure::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Secure::RsaKeyExchange(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Secure::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            Secure::RsaKeyExchange(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Secure::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Secure::RsaKeyExchange(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}
