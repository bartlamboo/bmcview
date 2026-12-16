//! The web session everything else hangs on: probe, login, the CGI calls,
//! logout. `docs/spec/supermicro-aten.md` §1–§2.

use std::time::Duration;

use bmcview_driver_api::{Credentials, Error, ErrorKind, Probe, Target};
use bmcview_kit::http;

const LOGIN: &str = "/cgi/login.cgi";
const LOGOUT: &str = "/cgi/logout.cgi";
const IPMI: &str = "/cgi/ipmi.cgi";
const FORM: &str = "application/x-www-form-urlencoded";
/// How much of the index page the probe looks at.
const PROBE_BYTES: usize = 64 * 1024;

/// Unauthenticated: the login page of this web stack. No login, and no
/// redirects (the client never follows them).
pub async fn probe(target: &Target) -> Result<Option<Probe>, Error> {
    let client = http::client(target)?;
    let mut response = client
        .get(format!("{}/", target.base_url()))
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|e| http::error("probe", e))?;
    if response.status() != http::StatusCode::OK {
        return Ok(None);
    }
    let mut page = Vec::new();
    while page.len() < PROBE_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => page.extend_from_slice(&chunk),
            Ok(None) => break,
            // What arrived decides.
            Err(_) => break,
        }
    }
    page.truncate(PROBE_BYTES);
    Ok(is_login_page(&page).then(|| Probe {
        variant: "x10".to_owned(),
        firmware: None,
    }))
}

fn is_login_page(page: &[u8]) -> bool {
    let page = page.to_ascii_lowercase();
    let has = |needle: &[u8]| page.windows(needle.len()).any(|w| w == needle);
    has(b"aten international") || has(b"/cgi/login.cgi")
}

/// A logged-in web session: the `SID` cookie is all of it. Log it out; the
/// BMC has few.
pub struct WebSession {
    client: http::Client,
    base: String,
    sid: String,
}

impl WebSession {
    /// Exactly one login request. A refusal is never retried here: the BMC
    /// blocks an address after a few failed logins.
    pub async fn login(target: &Target, creds: &Credentials) -> Result<Self, Error> {
        let client = http::client(target)?;
        let base = target.base_url();
        let response = client
            .post(format!("{base}{LOGIN}"))
            .header(http::header::CONTENT_TYPE, FORM)
            .body(form(&[
                ("name", &creds.username),
                ("pwd", creds.password()),
            ]))
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error("login", e))?;
        let status = response.status();
        if status.is_client_error() || status.is_server_error() {
            // The body of a refusal is not shown: it can echo the request.
            return Err(http::status_error("login", status, ""));
        }
        let sid = response
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(session_id)
            .next_back();
        // A refused login answers like an accepted one, without the cookie.
        let Some(sid) = sid else {
            return Err(Error::new(
                ErrorKind::AuthFailed,
                "the BMC did not accept the user name and password",
            ));
        };
        Ok(Self { client, base, sid })
    }

    /// The `Cookie` header value that carries this session. Secret.
    pub fn cookie(&self) -> String {
        format!("SID={}", self.sid)
    }

    /// One query or command of the web interface's XML interface; `body` is
    /// the form body naming it. Returns the XML text.
    pub async fn ipmi(&self, what: &str, body: &str) -> Result<String, Error> {
        let response = self
            .client
            .post(format!("{}{IPMI}", self.base))
            .header(http::header::CONTENT_TYPE, FORM)
            .header(http::header::COOKIE, self.cookie())
            .body(body.to_owned())
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error(what, e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            return Err(http::status_error(what, status, ""));
        }
        let text = response.text().await.map_err(|e| http::error(what, e))?;
        // A session the BMC no longer knows, or a request it does not
        // understand, gets the page that sends a browser back to the login
        // form, with status 200.
        if text.to_ascii_lowercase().contains("<html") {
            return Err(Error::protocol(format!(
                "{what}: the BMC answered with a page instead of data"
            )));
        }
        Ok(text)
    }

    /// A page of the web interface, as text.
    pub async fn page(&self, what: &str, path: &str) -> Result<String, Error> {
        let response = self
            .client
            .get(format!("{}{path}", self.base))
            .header(http::header::COOKIE, self.cookie())
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error(what, e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            return Err(http::status_error(what, status, ""));
        }
        response.text().await.map_err(|e| http::error(what, e))
    }

    /// Errors are ignored: there is nothing to do about a failed logout.
    pub async fn logout(self) {
        let _ = self
            .client
            .get(format!("{}{LOGOUT}", self.base))
            .header(http::header::COOKIE, self.cookie())
            .timeout(Duration::from_secs(8))
            .send()
            .await;
    }
}

/// The value of a non-empty `SID` in one `Set-Cookie` header.
fn session_id(set_cookie: &str) -> Option<String> {
    let pair = set_cookie.split(';').next()?;
    let (name, value) = pair.split_once('=')?;
    let value = value.trim().trim_matches('"');
    let usable = !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic() && b != b';');
    (name.trim() == "SID" && usable).then(|| value.to_owned())
}

/// `application/x-www-form-urlencoded`.
pub fn form(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (name, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(name);
        out.push('=');
        for b in value.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                    out.push(b as char);
                }
                b' ' => out.push('+'),
                other => out.push_str(&format!("%{other:02X}")),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_page_is_recognised_by_either_marker() {
        assert!(is_login_page(b"<META NAME=\"ATEN International Co Ltd.\">"));
        assert!(is_login_page(b"<form action=\"/cgi/login.cgi\">"));
        assert!(!is_login_page(b"<title>MegaRAC</title> /api/session"));
        assert!(!is_login_page(b""));
    }

    #[test]
    fn only_a_non_empty_sid_is_a_session() {
        assert_eq!(session_id("SID=abc123; path=/").as_deref(), Some("abc123"));
        assert_eq!(session_id("SID=abc"), Some("abc".to_owned()));
        assert_eq!(session_id("SID=; path=/"), None);
        assert_eq!(session_id("langSetFlag=0; path=/"), None);
        assert_eq!(session_id("XSID=abc"), None);
    }

    #[test]
    fn form_values_are_escaped() {
        assert_eq!(
            form(&[("name", "ad min"), ("pwd", "p&s=s%+w/rd!")]),
            "name=ad+min&pwd=p%26s%3Ds%25%2Bw%2Frd%21"
        );
    }
}
