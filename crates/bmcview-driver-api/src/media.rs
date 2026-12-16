//! The virtual-media contract: present one ISO image as a CD/DVD.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::{Error, ErrorKind};

/// Makes a local file reachable over HTTP for a BMC that fetches its media
/// itself (Redfish `InsertMedia`). Implemented by the application; drivers
/// that push the data over their own connection ignore it.
pub trait Publisher: Send + Sync {
    /// Publishes `path` for the BMC at `bmc_host` and returns the URL to give
    /// it. The file stays published until the returned value is dropped.
    fn publish(&self, path: &Path, bmc_host: &str) -> Result<Published, Error>;
}

pub struct Published {
    pub url: String,
    /// Dropping this withdraws the file.
    pub guard: Box<dyn Send + Sync>,
}

/// What to present as the disc.
#[derive(Clone)]
pub enum MediaRequest {
    /// A file on this machine. A driver that pushes the data reads it; a
    /// driver whose BMC fetches the image itself asks `publisher` for a URL.
    Local {
        image: PathBuf,
        publisher: Arc<dyn Publisher>,
    },
    /// An image on a server the BMC can reach by itself. Nothing is read or
    /// published here. Only a driver whose BMC fetches its media accepts
    /// this; every other driver answers `Unsupported` before it sends
    /// anything.
    Url(RemoteUrl),
}

impl MediaRequest {
    pub fn local(image: impl Into<PathBuf>, publisher: Arc<dyn Publisher>) -> Self {
        Self::Local {
            image: image.into(),
            publisher,
        }
    }

    /// A remote image. Fails for anything [`RemoteUrl::parse`] refuses, a
    /// URL with a user name or password in it above all.
    pub fn url(text: &str) -> Result<Self, Error> {
        RemoteUrl::parse(text).map(Self::Url)
    }

    /// The local file, for a driver that serves the data itself. A remote
    /// URL is `Unsupported`: such a driver has no way to make the BMC fetch
    /// it. Call this before the first request to the BMC.
    pub fn local_image(&self) -> Result<&Path, Error> {
        match self {
            Self::Local { image, .. } => Ok(image),
            Self::Url(_) => Err(Error::new(
                ErrorKind::Unsupported,
                "this BMC does not fetch media from a URL; mount a local image instead",
            )),
        }
    }
}

/// The URL of an image a BMC fetches by itself: `http`, `https` or `nfs`,
/// and never with credentials in it.
///
/// A password in a URL would travel to the BMC in the request body and come
/// back in every read-out of the media slot, so such a URL is refused here,
/// where no request has been made yet. The text is otherwise kept exactly as
/// given: a BMC compares the image it reports with the one it was asked for.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RemoteUrl {
    text: String,
    scheme_len: usize,
    authority_end: usize,
}

impl RemoteUrl {
    pub const SCHEMES: [&'static str; 3] = ["http", "https", "nfs"];
    pub const MAX_LEN: usize = 2048;

    pub fn parse(text: &str) -> Result<Self, Error> {
        let refuse = |why: &str| Err(Error::new(ErrorKind::Local, format!("image URL: {why}")));
        let text = text.trim();
        if text.is_empty() {
            return refuse("empty");
        }
        if text.len() > Self::MAX_LEN {
            return refuse("too long");
        }
        if text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return refuse("contains a space, a control character or a backslash");
        }
        let Some((scheme, rest)) = text.split_once("://") else {
            return refuse("must start with http://, https:// or nfs://");
        };
        if !Self::SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(scheme)) {
            return refuse("must start with http://, https:// or nfs://");
        }
        let authority = rest.split('/').next().unwrap_or_default();
        // Everything up to the first slash is looked at as the authority.
        // Parsers disagree on where it ends when a `?` or `#` comes first,
        // so those are refused rather than interpreted.
        if authority.contains('@') {
            // Deliberately does not repeat the URL.
            return refuse(
                "must not contain a user name or password; \
                 use a server that needs none for this image",
            );
        }
        if authority.contains(['?', '#']) {
            return refuse("the server name is followed by something other than a path");
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => match v6.split_once(']') {
                Some((host, "")) => (host, None),
                Some((host, port)) => match port.strip_prefix(':') {
                    Some(port) => (host, Some(port)),
                    None => return refuse("unusable server address"),
                },
                None => return refuse("unusable server address"),
            },
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let bracketed = authority.starts_with('[');
        let host_ok = !host.is_empty()
            && if bracketed {
                host.contains(':')
                    && host
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
            } else {
                host.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
            };
        if !host_ok {
            return refuse("unusable server name");
        }
        if let Some(port) = port
            && !port.parse::<u16>().is_ok_and(|p| p != 0)
        {
            return refuse("unusable port");
        }
        let path = &rest[authority.len()..];
        if path.split(['?', '#']).next().unwrap_or_default().len() < 2 {
            return refuse("names no file on the server");
        }
        Ok(Self {
            text: text.to_owned(),
            scheme_len: scheme.len(),
            authority_end: scheme.len() + 3 + authority.len(),
        })
    }

    /// The URL exactly as it was given (trimmed).
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Lower case.
    pub fn scheme(&self) -> String {
        self.text[..self.scheme_len].to_ascii_lowercase()
    }

    /// Server and port as written.
    pub fn authority(&self) -> &str {
        &self.text[self.scheme_len + 3..self.authority_end]
    }

    /// Without the query and the fragment, for logs and the audit trail: a
    /// query can carry an access token.
    pub fn without_query(&self) -> &str {
        let end = self.text[self.authority_end..]
            .find(['?', '#'])
            .map_or(self.text.len(), |i| self.authority_end + i);
        &self.text[..end]
    }
}

impl fmt::Debug for RemoteUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RemoteUrl({})", self.without_query())
    }
}

impl fmt::Display for RemoteUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.without_query())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MediaState {
    #[default]
    Connecting,
    /// The BMC has the media; the host can see a disc.
    Mounted,
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MediaStatus {
    pub state: MediaState,
    /// Read requests served / bytes sent, as far as the route can tell.
    pub reads: u64,
    pub bytes: u64,
    /// Set when the mount ended by itself.
    pub error: Option<Error>,
}

/// The application's handle on a mounted image.
pub struct Media {
    pub status: watch::Receiver<MediaStatus>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), Error>>,
}

impl Media {
    pub const EJECT_TIMEOUT: Duration = Duration::from_secs(20);

    /// Ejects and waits until the driver has confirmed it. An error means the
    /// BMC may still hold the media.
    pub async fn eject(self) -> Result<(), Error> {
        let Media { stop, mut task, .. } = self;
        let _ = stop.send(());
        match tokio::time::timeout(Self::EJECT_TIMEOUT, &mut task).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => Err(Error::new(
                ErrorKind::Local,
                format!("media task failed: {e}"),
            )),
            Err(_) => {
                task.abort();
                Err(Error::new(
                    ErrorKind::Timeout,
                    "eject was not confirmed in time",
                ))
            }
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// The driver's side of a mount.
pub struct MediaBackend {
    pub status: watch::Sender<MediaStatus>,
    /// Resolves when the application asks for an eject (or drops the handle).
    pub stop: oneshot::Receiver<()>,
}

impl MediaBackend {
    /// `run` holds the mount until `stop` resolves, then ejects and logs out;
    /// it returns `Ok` only when the eject was confirmed.
    pub fn spawn<F, Fut>(run: F) -> Media
    where
        F: FnOnce(MediaBackend) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), Error>> + Send + 'static,
    {
        let (status_tx, status_rx) = watch::channel(MediaStatus::default());
        let (stop_tx, stop_rx) = oneshot::channel();
        let tail = status_tx.clone();
        let task = tokio::spawn(async move {
            let result = run(MediaBackend {
                status: status_tx,
                stop: stop_rx,
            })
            .await;
            tail.send_modify(|s| {
                s.state = MediaState::Ended;
                s.error = result.clone().err();
            });
            result
        });
        Media {
            status: status_rx,
            stop: stop_tx,
            task,
        }
    }

    pub fn set_state(&self, state: MediaState) {
        self.status.send_modify(|s| s.state = state);
    }

    pub fn count_read(&self, bytes: u64) {
        self.status.send_modify(|s| {
            s.reads += 1;
            s.bytes += bytes;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn eject_waits_for_the_driver() {
        let media = MediaBackend::spawn(|b| async move {
            b.set_state(MediaState::Mounted);
            b.count_read(2048);
            let _ = b.stop.await;
            Ok(())
        });
        let mut status = media.status.clone();
        status
            .wait_for(|s| s.state == MediaState::Mounted)
            .await
            .unwrap();
        assert_eq!(status.borrow().bytes, 2048);
        media.eject().await.unwrap();
        assert_eq!(status.borrow().state, MediaState::Ended);
    }

    #[test]
    fn a_url_with_credentials_is_refused_and_not_repeated() {
        for text in [
            "http://user:url-canary-pw@192.0.2.1/a.iso",
            "https://user@files.example/a.iso",
            "nfs://:url-canary-pw@192.0.2.1/export/a.iso",
            "http://@192.0.2.1/a.iso",
            "HTTP://user:url-canary-pw@192.0.2.1:8080/a.iso",
            "http://192.0.2.1:80@198.51.100.7/a.iso",
        ] {
            let e = RemoteUrl::parse(text).expect_err(text);
            assert_eq!(e.kind, ErrorKind::Local, "{text}");
            assert!(e.detail.contains("user name or password"), "{text}: {e}");
            assert!(!e.detail.contains("canary"), "{text}: {e}");
            assert!(!e.detail.contains("192.0.2.1"), "{text}: {e}");
            assert!(MediaRequest::url(text).is_err());
        }
    }

    #[test]
    fn only_fetchable_urls_are_accepted() {
        for text in [
            "",
            "   ",
            "a.iso",
            "/srv/a.iso",
            "ftp://192.0.2.1/a.iso",
            "file:///srv/a.iso",
            "smb://192.0.2.1/share/a.iso",
            "cifs://192.0.2.1/share/a.iso",
            "http:/192.0.2.1/a.iso",
            "http:///a.iso",
            "http://192.0.2.1",
            "http://192.0.2.1/",
            "http://192.0.2.1:0/a.iso",
            "http://192.0.2.1:99999/a.iso",
            "http://192.0.2.1:http/a.iso",
            "http://192.0.2.1/a b.iso",
            "http://192.0.2.1/a\\b.iso",
            "http://192.0.2.1\\@198.51.100.7/a.iso",
            "http://192.0.2.1/a.iso\nX-Injected: 1",
            "http://192.0.2.1?x=@y/a.iso",
            "http://192.0.2.1#@y/a.iso",
            "http://[fe80::1/a.iso",
            "http://[fe80::1]x/a.iso",
            "http://[files.example]/a.iso",
            "http://fe80::1/a.iso",
            "http://exa mple/a.iso",
        ] {
            assert!(RemoteUrl::parse(text).is_err(), "accepted {text:?}");
        }
        for text in [
            "http://192.0.2.1/a.iso",
            "http://192.0.2.1:8000/dir/a.iso",
            "https://files.example/images/a%20b.iso",
            "HTTPS://Files.Example/A.ISO",
            "nfs://192.0.2.1/export/images/a.iso",
            "http://[2001:db8::1]/a.iso",
            "http://[2001:db8::1]:8080/a.iso",
            "http://files.example/a.iso?mail=a@b",
            "http://files.example/dir@2x/a.iso",
        ] {
            let url = RemoteUrl::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(url.as_str(), text, "kept verbatim");
        }
    }

    #[test]
    fn the_parts_and_the_form_for_logs() {
        let url =
            RemoteUrl::parse("  HTTPS://Files.Example:8443/a/b.iso?token=url-canary#x \n").unwrap();
        assert_eq!(
            url.as_str(),
            "HTTPS://Files.Example:8443/a/b.iso?token=url-canary#x"
        );
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.authority(), "Files.Example:8443");
        assert_eq!(url.without_query(), "HTTPS://Files.Example:8443/a/b.iso");
        assert!(!format!("{url:?} {url}").contains("canary"));
        let plain = RemoteUrl::parse("nfs://192.0.2.1/export/a.iso").unwrap();
        assert_eq!(plain.without_query(), plain.as_str());
    }

    struct NoPublisher;

    impl Publisher for NoPublisher {
        fn publish(&self, _: &Path, _: &str) -> Result<Published, Error> {
            unreachable!("nothing is published in this test")
        }
    }

    #[test]
    fn a_pushing_driver_gets_the_file_or_unsupported() {
        let local = MediaRequest::local("images/a.iso", Arc::new(NoPublisher));
        assert_eq!(local.local_image().unwrap(), Path::new("images/a.iso"));
        let remote = MediaRequest::url("http://192.0.2.1/a.iso").unwrap();
        assert_eq!(
            remote.local_image().unwrap_err().kind,
            ErrorKind::Unsupported
        );
    }
}
