//! The loopback SOCKS5 endpoint drivers are pointed at when a BMC is
//! reached through something this application runs itself (an SSH jump
//! host, a relaying server).
//!
//! Other programs on this machine can reach a loopback port too, so the
//! endpoint demands a user name and password made up for this run; a client
//! without them gets nothing and causes no connection.

use std::net::Ipv4Addr;
use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How long a client of the endpoint may take over its greeting.
const GREETING_TIMEOUT: Duration = Duration::from_secs(10);

/// A listener on `127.0.0.1` (never another address) and the proxy, with
/// credentials for this run only, that leads to it.
pub(crate) async fn listen(what: &str) -> Result<(TcpListener, Proxy), Error> {
    let local =
        |e: std::io::Error| Error::new(ErrorKind::Local, format!("{what}: local endpoint: {e}"));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(local)?;
    let port = listener.local_addr().map_err(local)?.port();
    // Random, for this run only, never stored or shown.
    let user = uuid::Uuid::new_v4().simple().to_string();
    let secret = uuid::Uuid::new_v4().simple().to_string();
    Ok((
        listener,
        Proxy::socks5("127.0.0.1", port).with_auth(user, secret),
    ))
}

/// The reply to a CONNECT. 0 = made, 1 = general failure, 2 = not allowed,
/// 4 = host unreachable.
pub(crate) fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// The reply code for a connection that was not made.
pub(crate) fn code_of(kind: ErrorKind) -> u8 {
    match kind {
        ErrorKind::AccessDenied | ErrorKind::AuthFailed => 2,
        ErrorKind::Unreachable | ErrorKind::Timeout => 4,
        _ => 1,
    }
}

/// What a client asked for, once it showed the credentials of `proxy`.
/// `None` = it was turned away (and told so) or took too long.
pub(crate) async fn accept(
    tcp: &mut TcpStream,
    proxy: &Proxy,
) -> std::io::Result<Option<(String, u16)>> {
    match tokio::time::timeout(GREETING_TIMEOUT, greet(tcp, proxy)).await {
        Ok(result) => result,
        Err(_) => Ok(None),
    }
}

/// Lets a refusal reach the client before the socket goes away.
///
/// A client may already have sent more (a CONNECT riding along with its
/// login). Closing a socket with unread input makes some systems reset the
/// connection and throw away what was just written, so the refusal would
/// never arrive. So: finish our side, then read off a bounded amount for a
/// bounded time.
async fn turn_away(tcp: &mut TcpStream) {
    let _ = tcp.shutdown().await;
    let mut sink = [0u8; 512];
    let mut left = 4096usize;
    let drain = async {
        while left > 0 {
            match tcp.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), drain).await;
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The SOCKS5 greeting, the credential check and the request. `None` = the
/// client was turned away (and told so).
async fn greet(tcp: &mut TcpStream, proxy: &Proxy) -> std::io::Result<Option<(String, u16)>> {
    let mut head = [0u8; 2];
    tcp.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Ok(None);
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    tcp.read_exact(&mut methods).await?;
    // Only user name + password will do; "no authentication" is not offered
    // back even when the client asks for it.
    if !methods.contains(&2) {
        tcp.write_all(&[5, 0xff]).await?;
        turn_away(tcp).await;
        return Ok(None);
    }
    tcp.write_all(&[5, 2]).await?;
    let mut ver = [0u8; 2];
    tcp.read_exact(&mut ver).await?;
    let mut user = vec![0u8; usize::from(ver[1])];
    tcp.read_exact(&mut user).await?;
    let mut len = [0u8; 1];
    tcp.read_exact(&mut len).await?;
    let mut pass = vec![0u8; usize::from(len[0])];
    tcp.read_exact(&mut pass).await?;
    let (want_user, want_pass) = proxy.auth.as_ref().expect("endpoint has credentials");
    let ok = ver[0] == 1 && same(&user, want_user.as_bytes()) & same(&pass, want_pass.as_bytes());
    if !ok {
        tcp.write_all(&[1, 1]).await?;
        turn_away(tcp).await;
        return Ok(None);
    }
    tcp.write_all(&[1, 0]).await?;

    let mut request = [0u8; 4];
    tcp.read_exact(&mut request).await?;
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            tcp.read_exact(&mut n).await?;
            let mut name = vec![0u8; usize::from(n[0])];
            tcp.read_exact(&mut name).await?;
            match String::from_utf8(name) {
                Ok(name) => name,
                Err(_) => {
                    tcp.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Ok(None);
                }
            }
        }
        _ => {
            tcp.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(None);
        }
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port).await?;
    // CONNECT only.
    if request[0] != 5 || request[1] != 1 {
        tcp.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(None);
    }
    Ok(Some((host, u16::from_be_bytes(port))))
}
