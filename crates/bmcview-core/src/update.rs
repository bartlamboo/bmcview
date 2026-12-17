//! The update check: asks where the releases are published which version
//! is the newest, and says whether that is newer than this program.
//!
//! This is the one address in the program that the user did not type
//! (DECISIONS D-059). It can be switched off in the settings; nothing is
//! downloaded or installed, and nothing but the question is sent. The
//! connection is made where every other one is made (`bmcview_kit::http`),
//! checked against the operating system's certificate authorities.

use std::fmt;
use std::sync::Arc;

use bmcview_driver_api::{Error, ErrorKind, Target};
use bmcview_kit::http::{self, header};
use serde::Deserialize;

use crate::tofu::{CaBundle, CaPinTrust, PinStore};

/// Where the question goes.
const HOST: &str = "api.github.com";
const PATH: &str = "/repos/bartlamboo/bmcview/releases/latest";
/// Where a person reads about a release and gets it.
const RELEASES: &str = "https://github.com/bartlamboo/bmcview/releases";

/// The answer names one release; a megabyte is far more than that takes.
const MAX_ANSWER: usize = 1024 * 1024;

/// A released version: three numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    /// `0.1.12` or the tag `v0.1.12`. Anything else (a pre-release, a tag
    /// of another shape) is no version: it is never offered.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let mut parts = text.split('.');
        let mut number = || {
            let part = parts.next()?;
            let plain =
                !part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit());
            plain.then(|| part.parse().ok()).flatten()
        };
        let version = Self {
            major: number()?,
            minor: number()?,
            patch: number()?,
        };
        parts.next().is_none().then_some(version)
    }

    /// The version of this program.
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("the package version is three numbers")
    }

    /// The page of this release. Built from the three numbers: no text of
    /// the answer ends up in a link.
    pub fn page(&self) -> String {
        format!("{RELEASES}/tag/v{self}")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Clone)]
enum Place {
    /// Where the releases of this program are published.
    Published,
    /// Somewhere else (tests).
    At(Target),
}

/// Whom to ask.
#[derive(Clone)]
pub struct Source {
    place: Place,
    path: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

impl Source {
    /// Where the releases of this program are published.
    pub fn published() -> Self {
        Self {
            place: Place::Published,
            path: PATH.to_owned(),
        }
    }

    /// Another server, with its own trust (tests).
    pub fn at(target: Target, path: &str) -> Self {
        Self {
            place: Place::At(target),
            path: path.to_owned(),
        }
    }

    async fn target(&self) -> Target {
        match &self.place {
            Place::At(target) => target.clone(),
            Place::Published => {
                // Reads files (or asks the platform's store): off the runtime.
                let anchors = tokio::task::spawn_blocking(CaBundle::system)
                    .await
                    .unwrap_or(None);
                // No pin can stand in for an authority here: the store is
                // empty and stays so.
                let trust = Arc::new(CaPinTrust {
                    pins: Arc::new(PinStore::in_memory()),
                    anchors,
                });
                Target::new(HOST, 443, trust)
            }
        }
    }

    /// The newest published version. One GET; no redirect is followed.
    pub async fn latest(&self) -> Result<Version, Error> {
        let what = "update check";
        let target = self.target().await;
        let host = if target.host.contains(':') {
            format!("[{}]", target.host)
        } else {
            target.host.clone()
        };
        let url = format!("https://{host}:{}{}", target.port, self.path);
        let mut response = http::client(&target)?
            .get(url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| http::error(what, e))?;
        let status = response.status();
        if !status.is_success() {
            // A 404 is the answer when nothing is published yet.
            return Err(http::status_error(what, status, ""));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| http::error(what, e))? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err(Error::new(
                    ErrorKind::Protocol,
                    format!("{what}: the answer is longer than {MAX_ANSWER} bytes"),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let release: Release = serde_json::from_slice(&body)
            .map_err(|e| Error::new(ErrorKind::Protocol, format!("{what}: {e}")))?;
        Version::parse(&release.tag_name).ok_or_else(|| {
            Error::new(
                ErrorKind::Protocol,
                format!("{what}: the newest release has no version of three numbers"),
            )
        })
    }

    /// The newest published version when it is newer than `current`.
    pub async fn newer_than(&self, current: Version) -> Result<Option<Version>, Error> {
        let latest = self.latest().await?;
        Ok((latest > current).then_some(latest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(major: u32, minor: u32, patch: u32) -> Version {
        Version {
            major,
            minor,
            patch,
        }
    }

    #[test]
    fn a_version_is_three_numbers_with_or_without_the_v_of_a_tag() {
        assert_eq!(Version::parse("0.1.12"), Some(v(0, 1, 12)));
        assert_eq!(Version::parse("v0.1.12"), Some(v(0, 1, 12)));
        assert_eq!(Version::parse("v10.0.0"), Some(v(10, 0, 0)));
        for no in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1.2.3-rc1",
            "v1.2.3+build",
            "vv1.2.3",
            "1..3",
            "1.2.",
            " 1.2.3",
            "1.2.3 ",
            "+1.2.3",
            "1.-2.3",
            "1.2.99999999999",
            "latest",
        ] {
            assert_eq!(Version::parse(no), None, "{no:?}");
        }
    }

    #[test]
    fn versions_compare_by_number_and_not_by_text() {
        assert!(v(0, 1, 12) > v(0, 1, 9));
        assert!(v(0, 2, 0) > v(0, 1, 99));
        assert!(v(1, 0, 0) > v(0, 99, 99));
        assert!(v(0, 1, 12) == v(0, 1, 12));
        assert!(v(0, 1, 11) < v(0, 1, 12));
    }

    #[test]
    fn this_program_has_a_version_and_a_release_has_a_page() {
        assert_eq!(Version::current().to_string(), env!("CARGO_PKG_VERSION"));
        assert_eq!(
            v(0, 1, 13).page(),
            "https://github.com/bartlamboo/bmcview/releases/tag/v0.1.13"
        );
    }
}
