//! The embedded HTTP server a BMC fetches an ISO from (Redfish
//! `InsertMedia`): GET/HEAD with single-range support, an access log, and
//! unguessable per-mount URLs.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as UrlPath, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use bmcview_driver_api::{Error, ErrorKind, Published, Publisher};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// One request as the server saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub time: SystemTime,
    pub peer: IpAddr,
    pub method: String,
    /// The `Range` header as sent, if any.
    pub range: Option<String>,
    pub status: u16,
    /// Body bytes the response was to carry.
    pub bytes: u64,
    pub file: String,
}

struct Entry {
    path: PathBuf,
    name: String,
    len: u64,
    /// Only this address may fetch (None = anyone who knows the URL).
    peer: Option<IpAddr>,
}

#[derive(Default)]
struct Shared {
    entries: Mutex<HashMap<String, Entry>>,
    log: Mutex<Vec<Access>>,
}

/// A running server. Dropping it stops serving.
pub struct IsoServer {
    shared: Arc<Shared>,
    addr: SocketAddr,
    /// When set, URLs use this host instead of the address that routes to
    /// the BMC (for NAT or a name the BMC resolves).
    advertise: Option<String>,
    /// Refuse fetches from any address but the BMC the file was published
    /// for.
    pub restrict_to_bmc: bool,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for IsoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn token() -> String {
    let mut bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .expect("system random source");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses a `Range` header for a body of `len` bytes. `Ok(None)` = no usable
/// range, serve everything; `Err(())` = unsatisfiable.
#[allow(clippy::result_unit_err)]
pub fn parse_range(value: &str, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        // Multiple ranges: answer with the whole body, which is allowed.
        return Ok(None);
    }
    let Some((a, b)) = spec.split_once('-') else {
        return Ok(None);
    };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| ())?;
        if n == 0 || len == 0 {
            return Err(());
        }
        return Ok(Some((len.saturating_sub(n), len - 1)));
    }
    let start: u64 = a.parse().map_err(|_| ())?;
    if start >= len {
        return Err(());
    }
    let end = if b.is_empty() {
        len - 1
    } else {
        b.parse::<u64>().map_err(|_| ())?.min(len - 1)
    };
    if end < start {
        return Err(());
    }
    Ok(Some((start, end)))
}

impl IsoServer {
    /// Starts serving on `bind` (port 0 = any free port).
    pub async fn start(bind: SocketAddr, advertise: Option<String>) -> Result<Self, Error> {
        let listener = tokio::net::TcpListener::bind(bind).await.map_err(|e| {
            Error::new(
                ErrorKind::Local,
                format!("ISO server: cannot listen on {bind}: {e}"),
            )
        })?;
        let addr = listener
            .local_addr()
            .map_err(|e| Error::new(ErrorKind::Local, format!("ISO server: {e}")))?;
        let shared = Arc::new(Shared::default());
        let app = axum::Router::new()
            .route("/iso/{token}/{name}", axum::routing::get(serve).head(serve))
            .with_state(shared.clone());
        let task = tokio::spawn(async move {
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(listener, service).await {
                tracing::error!(error = %e, "ISO server stopped");
            }
        });
        Ok(Self {
            shared,
            addr,
            advertise,
            restrict_to_bmc: true,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Everything requested so far, oldest first.
    pub fn access_log(&self) -> Vec<Access> {
        self.shared.log.lock().unwrap().clone()
    }

    /// The local address packets to `host` leave from. Sends nothing.
    fn address_towards(host: &str) -> Option<IpAddr> {
        let remote: IpAddr = host.trim_matches(['[', ']']).parse().ok().or_else(|| {
            use std::net::ToSocketAddrs;
            (host, 443).to_socket_addrs().ok()?.next().map(|a| a.ip())
        })?;
        let bind: SocketAddr = if remote.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = std::net::UdpSocket::bind(bind).ok()?;
        socket.connect((remote, 9)).ok()?;
        socket.local_addr().ok().map(|a| a.ip())
    }

    fn resolve(host: &str) -> Option<IpAddr> {
        use std::net::ToSocketAddrs;
        host.trim_matches(['[', ']'])
            .parse()
            .ok()
            .or_else(|| (host, 443).to_socket_addrs().ok()?.next().map(|a| a.ip()))
    }
}

impl Publisher for IsoServer {
    fn publish(&self, path: &Path, bmc_host: &str) -> Result<Published, Error> {
        self.publish_as(path, bmc_host, None)
    }
}

impl IsoServer {
    /// Publishes `path` under a URL at `authority` (`host:port`): an address
    /// elsewhere whose connections are forwarded to this server, e.g. a port
    /// an SSH jump host listens on. The fetch then arrives from this
    /// machine itself, so that is the only peer allowed.
    pub fn publish_through(&self, path: &Path, authority: &str) -> Result<Published, Error> {
        self.publish_as(path, "", Some(authority))
    }

    fn publish_as(
        &self,
        path: &Path,
        bmc_host: &str,
        through: Option<&str>,
    ) -> Result<Published, Error> {
        let meta = std::fs::metadata(path)
            .map_err(|e| Error::new(ErrorKind::Local, format!("{}: {e}", path.display())))?;
        if !meta.is_file() {
            return Err(Error::new(
                ErrorKind::Local,
                format!("{} is not a file", path.display()),
            ));
        }
        // A URL-safe name ending in .iso: some BMCs decide the media type
        // from the extension.
        let stem: String = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let name = format!("{stem}.iso");
        let host = match (&self.advertise, through) {
            (_, Some(_)) => String::new(),
            (Some(h), None) => h.clone(),
            (None, None) => {
                let ip = if self.addr.ip().is_unspecified() {
                    Self::address_towards(bmc_host).ok_or_else(|| {
                        Error::new(
                            ErrorKind::Local,
                            format!("no local address routes to {bmc_host}"),
                        )
                    })?
                } else {
                    self.addr.ip()
                };
                match ip {
                    IpAddr::V4(v4) => v4.to_string(),
                    IpAddr::V6(v6) => format!("[{v6}]"),
                }
            }
        };
        let token = token();
        let url = match through {
            Some(authority) => format!("http://{authority}/iso/{token}/{name}"),
            None => format!("http://{host}:{}/iso/{token}/{name}", self.addr.port()),
        };
        let peer = match through {
            _ if !self.restrict_to_bmc => None,
            None => Self::resolve(bmc_host),
            Some(_) if self.addr.ip().is_unspecified() => {
                Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            }
            Some(_) => Some(self.addr.ip()),
        };
        self.shared.entries.lock().unwrap().insert(
            token.clone(),
            Entry {
                path: path.to_owned(),
                name,
                len: meta.len(),
                peer,
            },
        );
        struct Guard(Arc<Shared>, String);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.entries.lock().unwrap().remove(&self.1);
            }
        }
        Ok(Published {
            url,
            guard: Box::new(Guard(self.shared.clone(), token)),
        })
    }
}

fn same_host(a: IpAddr, b: IpAddr) -> bool {
    let canon = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    canon(a) == canon(b)
}

async fn serve(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    UrlPath((token, name)): UrlPath<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let range_header = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let found = {
        let entries = shared.entries.lock().unwrap();
        entries
            .get(&token)
            .filter(|e| e.name == name)
            .map(|e| (e.path.clone(), e.len, e.peer, e.name.clone()))
    };
    let log = |status: StatusCode, bytes: u64, file: &str| {
        shared.log.lock().unwrap().push(Access {
            time: SystemTime::now(),
            peer: peer.ip(),
            method: method.to_string(),
            range: range_header.clone(),
            status: status.as_u16(),
            bytes,
            file: file.to_owned(),
        });
        tracing::info!(peer = %peer.ip(), %method, range = ?range_header, status = status.as_u16(), bytes, file, "ISO request");
    };
    let plain = |status: StatusCode| {
        Response::builder()
            .status(status)
            .header(header::CONTENT_LENGTH, 0)
            .body(Body::empty())
            .unwrap()
    };
    let Some((path, len, allowed, name)) = found else {
        log(StatusCode::NOT_FOUND, 0, "");
        return plain(StatusCode::NOT_FOUND);
    };
    if let Some(allowed) = allowed
        && !same_host(allowed, peer.ip())
    {
        log(StatusCode::FORBIDDEN, 0, &name);
        return plain(StatusCode::FORBIDDEN);
    }
    let range = match range_header.as_deref().map(|r| parse_range(r, len)) {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(r))) => Some(r),
        Some(Err(())) => {
            log(StatusCode::RANGE_NOT_SATISFIABLE, 0, &name);
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{len}"))
                .header(header::CONTENT_LENGTH, 0)
                .body(Body::empty())
                .unwrap();
        }
    };
    let (start, end, status) = match range {
        Some((s, e)) => (s, e, StatusCode::PARTIAL_CONTENT),
        None => (0, len.saturating_sub(1), StatusCode::OK),
    };
    let count = if len == 0 { 0 } else { end - start + 1 };
    let mut builder = Response::builder()
        .status(status)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, count);
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    if method == Method::HEAD {
        log(status, 0, &name);
        return builder.body(Body::empty()).unwrap();
    }
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "ISO file cannot be opened");
            log(StatusCode::INTERNAL_SERVER_ERROR, 0, &name);
            return plain(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        log(StatusCode::INTERNAL_SERVER_ERROR, 0, &name);
        return plain(StatusCode::INTERNAL_SERVER_ERROR);
    }
    log(status, count, &name);
    let stream = futures_util::stream::unfold((file, count), |(mut file, left)| async move {
        if left == 0 {
            return None;
        }
        let mut buf = vec![0u8; left.min(256 * 1024) as usize];
        match file.read(&mut buf).await {
            Ok(0) => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "file shrank while being served",
                )),
                (file, 0),
            )),
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(bytes::Bytes::from(buf)), (file, left - n as u64)))
            }
            Err(e) => Some((Err(e), (file, 0))),
        }
    });
    builder.body(Body::from_stream(stream)).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-99", 1000), Ok(Some((0, 99))));
        assert_eq!(parse_range("bytes=900-", 1000), Ok(Some((900, 999))));
        assert_eq!(parse_range("bytes=-100", 1000), Ok(Some((900, 999))));
        assert_eq!(parse_range("bytes=-5000", 1000), Ok(Some((0, 999))));
        assert_eq!(parse_range("bytes=990-5000", 1000), Ok(Some((990, 999))));
        assert_eq!(parse_range("bytes=1000-", 1000), Err(()));
        assert_eq!(parse_range("bytes=5-2", 1000), Err(()));
        assert_eq!(parse_range("bytes=0-1,5-6", 1000), Ok(None));
        assert_eq!(parse_range("items=0-1", 1000), Ok(None));
    }
}
