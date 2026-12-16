//! An HTTP client for one BMC.

use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind, Target};

pub use reqwest::{Client, Method, Response, StatusCode, Url, header};

/// Builds a client for the target's web port: TLS through the application's
/// trust policy, a cookie jar, no redirects (a BMC that redirects every
/// unknown path must not be mistaken for one that knows the path), no proxy
/// from the environment.
pub fn client(target: &Target) -> Result<reqwest::Client, Error> {
    builder(target)
        .build()
        .map_err(|e| Error::new(ErrorKind::Local, format!("HTTP client: {e}")))
}

/// The same, for callers that need to adjust the builder.
pub fn builder(target: &Target) -> reqwest::ClientBuilder {
    let tls = (*target.tls()).clone();
    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        // Never a proxy from the environment; only the target's own.
        .no_proxy();
    if let Some(proxy) = &target.proxy {
        let host = if proxy.host.contains(':') {
            format!("[{}]", proxy.host)
        } else {
            proxy.host.clone()
        };
        // socks5h: the proxy resolves the BMC's name. An HTTP proxy is asked
        // to CONNECT (every BMC URL is https) and resolves it too.
        let scheme = match proxy.kind {
            bmcview_driver_api::ProxyKind::Socks5 => "socks5h",
            bmcview_driver_api::ProxyKind::HttpConnect => "http",
        };
        if let Ok(mut p) = reqwest::Proxy::all(format!("{scheme}://{host}:{}", proxy.port)) {
            if let Some((user, pass)) = &proxy.auth {
                p = p.basic_auth(user, pass);
            }
            builder = builder.proxy(p);
        } else {
            // An unusable proxy must not silently become a direct connection.
            builder = builder
                .proxy(reqwest::Proxy::all("socks5h://127.0.0.1:1").expect("constant proxy URL"));
        }
    }
    builder
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(2)
        .user_agent(concat!("bmcview/", env!("CARGO_PKG_VERSION")))
}

/// Maps a transport error. Never includes the URL's query string (it can
/// carry a session token).
pub fn error(context: &str, e: reqwest::Error) -> Error {
    let kind = if e.is_timeout() {
        ErrorKind::Timeout
    } else if chain_has_certificate_error(&e) {
        ErrorKind::Certificate
    } else if e.is_connect() {
        ErrorKind::Unreachable
    } else if e.is_decode() || e.is_body() {
        ErrorKind::Protocol
    } else {
        ErrorKind::Disconnected
    };
    let e = e.without_url();
    let mut detail = format!("{context}: {e}");
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        detail.push_str(&format!(": {s}"));
        source = s.source();
    }
    Error::new(kind, detail)
}

fn chain_has_certificate_error(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(c) = cur {
        if let Some(r) = c.downcast_ref::<rustls::Error>() {
            return matches!(
                r,
                rustls::Error::InvalidCertificate(_) | rustls::Error::General(_)
            );
        }
        if let Some(io) = c.downcast_ref::<std::io::Error>()
            && let Some(inner) = io.get_ref()
            && chain_has_certificate_error(inner)
        {
            return true;
        }
        cur = c.source();
    }
    false
}

/// Maps an HTTP status that means failure to an error kind.
pub fn status_error(context: &str, status: StatusCode, body: &str) -> Error {
    let kind = match status.as_u16() {
        401 => ErrorKind::AuthFailed,
        403 => ErrorKind::AccessDenied,
        404 | 405 | 501 => ErrorKind::Unsupported,
        408 | 504 => ErrorKind::Timeout,
        429 | 503 => ErrorKind::Busy,
        _ => ErrorKind::Protocol,
    };
    let snippet: String = body.chars().take(300).collect();
    Error::new(kind, format!("{context}: HTTP {status}: {snippet}"))
}
