//! The web session a console needs: probe, login, console keys, logout.
//!
//! Everything here is carlo's description of iDRAC8 2.86.06
//! (`server/app/core/bmc_flavors.py:417-503`,
//! `server/app/core/bmc_kvm/dell_capture.py:120-140`); bmcview never saw an
//! iDRAC8.

use std::io::Read;
use std::time::Duration;

use bmcview_driver_api::{Credentials, Error, ErrorKind, Probe, Target};
use bmcview_kit::http;
use serde_json::Value;

const LOGIN_PAGE: &str = "/login.html";
const LOGIN: &str = "/data/login";
const LOGOUT: &str = "/data/logout";
/// The info document of the later generations (their driver's probe).
const LATER_INFO: &str = "/sysmgmt/2015/bmc/info";
const COOKIE: &str = "-http-session-";
/// How much of the login page is searched for the markers.
const PAGE_LIMIT: usize = 131_072;
const DEFAULT_CONSOLE_PORT: u16 = 5900;

/// Unauthenticated: the login page of this generation's web interface names
/// its generation and posts to `data/login`. No login, no redirects.
pub async fn probe(target: &Target) -> Result<Option<Probe>, Error> {
    let client = http::client(target)?;
    let base = target.base_url();
    let response = client
        .get(format!("{base}{LOGIN_PAGE}"))
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|e| http::error("probe", e))?;
    if response.status() != http::StatusCode::OK {
        return Ok(None);
    }
    let Ok(body) = response.bytes().await else {
        return Ok(None);
    };
    if !is_login_page(&plain(&body, PAGE_LIMIT)) {
        return Ok(None);
    }
    // A later generation that kept the old page is not ours: its info
    // document names the server generation.
    let later = client
        .get(format!("{base}{LATER_INFO}"))
        .timeout(Duration::from_secs(6))
        .send()
        .await;
    if let Ok(response) = later
        && response.status() == http::StatusCode::OK
        && let Ok(info) = response.json::<Value>().await
        && server_generation(&info).is_some_and(|g| g >= 14)
    {
        return Ok(None);
    }
    Ok(Some(Probe {
        variant: "idrac8".to_owned(),
        firmware: None,
    }))
}

/// The two markers carlo looks for (`bmc_flavors.py:444`).
fn is_login_page(page: &[u8]) -> bool {
    let has = |needle: &[u8]| page.windows(needle.len()).any(|w| w == needle);
    has(b"tmpDracGEN8") && has(b"data/login")
}

/// "14G" → 14. iDRAC8 runs on generation 12 and 13 servers.
fn server_generation(info: &Value) -> Option<u32> {
    info.pointer("/Attributes/ServerGen")?
        .as_str()?
        .trim_end_matches(['G', 'g'])
        .parse()
        .ok()
}

/// The BMC serves some documents gzip-compressed without saying so; undo
/// that. At most `limit` bytes come out; a cut-short stream yields what
/// decoded.
fn plain(body: &[u8], limit: usize) -> Vec<u8> {
    if !body.starts_with(&[0x1f, 0x8b]) {
        return body[..body.len().min(limit)].to_vec();
    }
    let mut out = Vec::new();
    let _ = flate2::read::GzDecoder::new(body)
        .take(limit as u64)
        .read_to_end(&mut out);
    out
}

/// Text of the first `<tag>…</tag>` in a small XML answer.
fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))?;
    Some(xml[start..start + end].trim())
}

/// The token after `ST2=` in the dashboard URL the login names
/// (`index.html?ST1=<hex>,ST2=<hex>`).
fn st2(forward: &str) -> Option<&str> {
    let at = forward.find("ST2=")? + 4;
    let token = forward[at..].split(['&', ',']).next()?;
    (!token.is_empty() && token.len() <= 128 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(token)
}

/// What the console sockets need.
pub struct ConsoleKeys {
    pub port: u16,
    /// One-time console credentials. Never log them.
    pub user: String,
    pub password: String,
}

/// A logged-in web session. Log it out; the BMC has few.
pub struct WebSession {
    client: http::Client,
    base: String,
    /// Sent as the `ST2` header next to the session cookie (which the
    /// client's cookie store carries).
    token: String,
}

impl WebSession {
    /// Exactly one login request. A refusal is never retried here: the BMC
    /// blocks an address after a few failed logins.
    pub async fn login(target: &Target, creds: &Credentials) -> Result<Self, Error> {
        let client = http::client(target)?;
        let base = target.base_url();
        let response = client
            .post(format!("{base}{LOGIN}"))
            .form(&[
                ("user", creds.username.as_str()),
                ("password", creds.password()),
            ])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error("login", e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            // The body of a refusal is not shown: it can echo the request.
            return Err(http::status_error("login", status, ""));
        }
        let has_cookie = response
            .cookies()
            .any(|c| c.name() == COOKIE && !c.value().is_empty());
        let body = response
            .bytes()
            .await
            .map_err(|e| http::error("login", e))?;
        let body = plain(&body, 65_536);
        let xml = String::from_utf8_lossy(&body);
        match xml_text(&xml, "authResult") {
            Some("0") => {}
            // The answer's other fields are not shown either.
            Some(code) if code.len() <= 4 && code.bytes().all(|b| b.is_ascii_digit()) => {
                return Err(Error::new(
                    ErrorKind::AuthFailed,
                    format!("the BMC refused the login (result {code})"),
                ));
            }
            _ => return Err(Error::protocol("login: answer without a result")),
        }
        let token = xml_text(&xml, "forwardUrl")
            .and_then(st2)
            .map(str::to_owned);
        let session = token.map(|token| Self {
            client: client.clone(),
            base: base.clone(),
            token,
        });
        match session {
            Some(session) if has_cookie => Ok(session),
            // The BMC said yes, so it may hold a session: end what there is.
            Some(session) => {
                session.logout().await;
                Err(Error::protocol("login accepted without a session cookie"))
            }
            None => {
                if has_cookie {
                    let _ = client
                        .get(format!("{base}{LOGOUT}"))
                        .timeout(Duration::from_secs(10))
                        .send()
                        .await;
                }
                Err(Error::protocol("login accepted without a session token"))
            }
        }
    }

    async fn json(&self, what: &str, query: &str) -> Result<Value, Error> {
        let response = self
            .client
            .get(format!("{}/session?{query}", self.base))
            .header("ST2", &self.token)
            .timeout(Duration::from_secs(8))
            .send()
            .await
            .map_err(|e| http::error(what, e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            return Err(http::status_error(what, status, ""));
        }
        let body = response.bytes().await.map_err(|e| http::error(what, e))?;
        // The BMC does not label these as JSON.
        serde_json::from_slice(&plain(&body, 65_536))
            .map_err(|_| Error::protocol(format!("{what}: unreadable answer")))
    }

    /// The console's port and one-time credentials; checks first that this
    /// user may use the console and that it is switched on.
    pub async fn console_keys(&self) -> Result<ConsoleKeys, Error> {
        let vars = self
            .json(
                "console access",
                "getSsnVar=aimSession,accessConsoleRedirection",
            )
            .await?;
        let vars = &vars["getSsnVar"];
        if scalar(&vars["accessConsoleRedirection"]).as_deref() != Some("1") {
            return Err(Error::new(
                ErrorKind::AccessDenied,
                "this user has no virtual console privilege on the BMC",
            ));
        }
        let config = self
            .json(
                "console settings",
                "aimGetIntProp=rp_int_apcp_port,vkvm_bool_enabled",
            )
            .await?;
        let config = &config["aimGetIntProp"];
        if !truthy(&config["vkvm_bool_enabled"]) {
            return Err(Error::new(
                ErrorKind::DisabledOnBmc,
                "the virtual console is switched off on the BMC",
            ));
        }
        let port = match &config["rp_int_apcp_port"] {
            Value::Null => DEFAULT_CONSOLE_PORT,
            other => scalar(other)
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| Error::protocol("console settings: invalid console port"))?,
        };
        // Goes into a URL.
        let aim = scalar(&vars["aimSession"])
            .filter(|s| {
                !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .ok_or_else(|| Error::protocol("console access: no usable session number"))?;
        let temp = self
            .json("console credentials", &format!("setTempCredential={aim}"))
            .await?;
        let temp = &temp["aimGetProp"];
        match (temp["tempUser"].as_str(), temp["tempPass"].as_str()) {
            (Some(user), Some(password)) if !user.is_empty() && !password.is_empty() => {
                Ok(ConsoleKeys {
                    port,
                    user: user.to_owned(),
                    password: password.to_owned(),
                })
            }
            _ => Err(Error::protocol("console credentials: the BMC gave none")),
        }
    }

    /// Errors are ignored: there is nothing to do about a failed logout.
    pub async fn logout(self) {
        let _ = self
            .client
            .get(format!("{}{LOGOUT}", self.base))
            .header("ST2", &self.token)
            .timeout(Duration::from_secs(10))
            .send()
            .await;
    }
}

/// A JSON string or number as text.
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty() && s != "0",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn login_page_needs_both_markers() {
        assert!(is_login_page(b"var tmpDracGEN8 = 1; post('data/login')"));
        assert!(!is_login_page(b"var tmpDracGEN8 = 1;"));
        assert!(!is_login_page(b"post('data/login')"));
        assert!(!is_login_page(b""));
    }

    #[test]
    fn generation_from_info() {
        assert_eq!(
            server_generation(&json!({"Attributes": {"ServerGen": "14G"}})),
            Some(14)
        );
        assert_eq!(
            server_generation(&json!({"Attributes": {"ServerGen": "13G"}})),
            Some(13)
        );
        assert_eq!(server_generation(&json!({"Attributes": {}})), None);
        assert_eq!(
            server_generation(&json!({"Attributes": {"ServerGen": "new"}})),
            None
        );
    }

    #[test]
    fn gzip_is_undone_and_bounded() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&b"abc".repeat(1000)).unwrap();
        let packed = gz.finish().unwrap();
        assert_eq!(plain(&packed, 100_000), b"abc".repeat(1000));
        assert_eq!(plain(&packed, 10), b"abcabcabca");
        // Cut short: what decoded, no panic.
        let part = plain(&packed[..packed.len() / 2], 100_000);
        assert!(b"abc".repeat(1000).starts_with(&part));
        assert_eq!(plain(b"plain text", 5), b"plain");
    }

    #[test]
    fn login_answer_fields() {
        let xml = "<?xml version=\"1.0\"?><root><status>ok</status><authResult>0</authResult>\
                   <forwardUrl>index.html?ST1=0a1b,ST2=c2d3e4</forwardUrl></root>";
        assert_eq!(xml_text(xml, "authResult"), Some("0"));
        assert_eq!(xml_text(xml, "forwardUrl").and_then(st2), Some("c2d3e4"));
        assert_eq!(xml_text(xml, "missing"), None);
        assert_eq!(st2("index.html?ST1=0a1b"), None);
        assert_eq!(st2("index.html?ST1=0a1b,ST2="), None);
        assert_eq!(st2("index.html?ST1=0a1b,ST2=zz"), None);
        assert_eq!(st2("index.html?ST1=0a1b,ST2=ab\r\nX: y"), None);
    }

    #[test]
    fn loose_json_values() {
        assert!(truthy(&json!(1)) && truthy(&json!(true)) && truthy(&json!("1")));
        assert!(!truthy(&json!(0)) && !truthy(&json!(null)) && !truthy(&json!("")));
        assert!(!truthy(&json!("0")) && !truthy(&json!(false)));
        assert_eq!(scalar(&json!(5900)).as_deref(), Some("5900"));
        assert_eq!(scalar(&json!("x")).as_deref(), Some("x"));
        assert_eq!(scalar(&json!(null)), None);
    }
}
