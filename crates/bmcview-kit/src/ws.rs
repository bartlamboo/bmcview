//! A websocket to a BMC over the kit's TLS dialer.

use bmcview_driver_api::{Error, ErrorKind, Target};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

pub use tokio_tungstenite::tungstenite::Message;
pub use tokio_tungstenite::tungstenite::protocol::CloseFrame;

pub type Socket = WebSocketStream<crate::net::Secure>;

#[derive(Debug, Clone, Default)]
pub struct Options<'a> {
    /// Port, when not the target's web port.
    pub port: Option<u16>,
    /// `Sec-WebSocket-Protocol` to offer.
    pub subprotocol: Option<&'a str>,
    /// `Cookie` header value. Never logged.
    pub cookie: Option<&'a str>,
    /// `Origin` header; defaults to the target's base URL (BMC web servers
    /// commonly check it).
    pub origin: Option<&'a str>,
    pub extra_headers: &'a [(&'a str, &'a str)],
}

/// Opens `wss://target[:port]{path}`. `path` may carry a query string with a
/// token; it is not included in errors.
pub async fn connect(target: &Target, path: &str, options: Options<'_>) -> Result<Socket, Error> {
    let port = options.port.unwrap_or(target.port);
    let tls = crate::net::dial_tls(target, port).await?;
    let host = target.url_host();
    let url = if port == 443 {
        format!("wss://{host}{path}")
    } else {
        format!("wss://{host}:{port}{path}")
    };
    let bad = |what: &str| Error::new(ErrorKind::Local, format!("websocket request: bad {what}"));
    let mut request = url.into_client_request().map_err(|_| bad("URL"))?;
    let headers = request.headers_mut();
    let origin = options
        .origin
        .map(str::to_owned)
        .unwrap_or(target.base_url());
    headers.insert(
        "Origin",
        HeaderValue::from_str(&origin).map_err(|_| bad("origin"))?,
    );
    if let Some(p) = options.subprotocol {
        headers.insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_str(p).map_err(|_| bad("subprotocol"))?,
        );
    }
    if let Some(c) = options.cookie {
        let mut v = HeaderValue::from_str(c).map_err(|_| bad("cookie"))?;
        v.set_sensitive(true);
        headers.insert("Cookie", v);
    }
    for (name, value) in options.extra_headers {
        let name: tokio_tungstenite::tungstenite::http::HeaderName =
            name.parse().map_err(|_| bad("header name"))?;
        headers.insert(
            name,
            HeaderValue::from_str(value).map_err(|_| bad("header"))?,
        );
    }
    // Video frames can be large; the defaults (16 MiB frame) are enough, but
    // do not let a BMC make us buffer without bound.
    let config = WebSocketConfig::default()
        .max_message_size(Some(64 << 20))
        .max_frame_size(Some(32 << 20));
    let attempt = tokio_tungstenite::client_async_with_config(request, tls, Some(config));
    let (socket, _response) = tokio::time::timeout(crate::net::CONNECT_TIMEOUT, attempt)
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "websocket upgrade timed out"))?
        .map_err(|e| upgrade_error(&e))?;
    Ok(socket)
}

fn upgrade_error(e: &tokio_tungstenite::tungstenite::Error) -> Error {
    use tokio_tungstenite::tungstenite::Error as E;
    match e {
        E::Http(response) => {
            let status = response.status();
            let kind = match status.as_u16() {
                401 => ErrorKind::AuthFailed,
                403 => ErrorKind::AccessDenied,
                404 => ErrorKind::Unsupported,
                503 => ErrorKind::Busy,
                _ => ErrorKind::Protocol,
            };
            Error::new(kind, format!("websocket upgrade refused: HTTP {status}"))
        }
        E::Io(io) => crate::net::io_error("websocket upgrade", io),
        other => Error::new(ErrorKind::Protocol, format!("websocket upgrade: {other}")),
    }
}

/// Maps an error on an established socket.
pub fn error(context: &str, e: &tokio_tungstenite::tungstenite::Error) -> Error {
    use tokio_tungstenite::tungstenite::Error as E;
    match e {
        E::ConnectionClosed | E::AlreadyClosed => {
            Error::new(ErrorKind::Disconnected, format!("{context}: closed"))
        }
        E::Io(io) => crate::net::io_error(context, io),
        other => Error::new(ErrorKind::Protocol, format!("{context}: {other}")),
    }
}
