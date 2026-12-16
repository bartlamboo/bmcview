//! The web session a console needs: probe, login, console keys, logout.
//! `docs/spec/dell-idrac.md` §1–§2.

use std::time::Duration;

use bmcview_driver_api::{Credentials, Error, ErrorKind, Probe, Target};
use bmcview_kit::http;
use serde_json::Value;

const INFO: &str = "/sysmgmt/2015/bmc/info";
const SESSION: &str = "/sysmgmt/2015/bmc/session";
const VCONSOLE: &str = "/sysmgmt/2015/server/vconsole";
const TOKEN: &str = "XSRF-TOKEN";
const TENTH: &str = "idrac10";

/// `"value"` as a header value, as the web interface sends it. A value a
/// header cannot carry is refused here, before anything is sent.
fn quoted(value: &str, sensitive: bool) -> Result<http::header::HeaderValue, Error> {
    let mut header = http::header::HeaderValue::from_bytes(format!("\"{value}\"").as_bytes())
        .map_err(|_| {
            Error::new(
                ErrorKind::Local,
                "the user name or password contains a character this BMC's login cannot carry \
                 (a line break or control character)",
            )
        })?;
    header.set_sensitive(sensitive);
    Ok(header)
}

/// Unauthenticated: the info document only this family serves. No login, no
/// redirects (the client never follows them).
pub async fn probe(target: &Target) -> Result<Option<Probe>, Error> {
    let client = http::client(target)?;
    let response = client
        .get(format!("{}{INFO}", target.base_url()))
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|e| http::error("probe", e))?;
    if response.status() != http::StatusCode::OK {
        return Ok(None);
    }
    let Ok(body) = response.json::<Value>().await else {
        return Ok(None);
    };
    Ok(read_info(&body))
}

fn read_info(body: &Value) -> Option<Probe> {
    let attributes = body.get("Attributes")?.as_object()?;
    attributes.get("iDRACName")?;
    // "17G" and later are the tenth generation; inferred, see DECISIONS.
    let generation = attributes
        .get("ServerGen")
        .and_then(Value::as_str)
        .and_then(|g| g.trim_end_matches(['G', 'g']).parse::<u32>().ok());
    let variant = match generation {
        Some(g) if g >= 17 => TENTH,
        _ => "idrac9",
    };
    let firmware = attributes
        .get("FwVer")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(Probe {
        variant: variant.to_owned(),
        firmware,
    })
}

/// What the console websocket needs.
pub struct ConsoleKeys {
    pub key1: String,
    pub key2: String,
    pub port: u16,
}

/// A logged-in web session. Log it out; the BMC has few.
pub struct WebSession {
    client: http::Client,
    base: String,
    token: String,
}

impl WebSession {
    /// Exactly one login request. A refusal is never retried here: the BMC
    /// blocks an address after a few failed logins.
    ///
    /// The tenth generation is logged in to with Basic authentication (as
    /// verified there). Older ones refuse that with 401 whatever the
    /// password; they get what their own web interface sends: the name and
    /// the password as two quoted headers. `variant` is what the probe
    /// said; without it the probe is done here first (no login).
    pub async fn login(
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
    ) -> Result<Self, Error> {
        let tenth = match variant {
            Some(v) => v == TENTH,
            None => probe(target).await?.is_some_and(|p| p.variant == TENTH),
        };
        let client = http::client(target)?;
        let base = target.base_url();
        let request = client.post(format!("{base}{SESSION}"));
        let request = if tenth {
            request
                .basic_auth(&creds.username, Some(creds.password()))
                .header("X-OAuth-Flow", "0")
        } else {
            request
                .header("user", quoted(&creds.username, false)?)
                .header("password", quoted(creds.password(), true)?)
        };
        let response = request
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error("login", e))?;
        let status = response.status();
        let token = response
            .headers()
            .get(TOKEN)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if !matches!(status.as_u16(), 200 | 201) {
            // The body of a refusal is not shown: it can echo the request.
            return Err(http::status_error("login", status, ""));
        }
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Err(Error::protocol("login accepted without a session token"));
        };
        Ok(Self {
            client,
            base,
            token,
        })
    }

    pub async fn console_keys(&self) -> Result<ConsoleKeys, Error> {
        let response = self
            .client
            .get(format!("{}{VCONSOLE}", self.base))
            .header(TOKEN, &self.token)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error("console keys", e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            return Err(http::status_error("console keys", status, ""));
        }
        let body: Value = response
            .json()
            .await
            .map_err(|e| http::error("console keys", e))?;
        let location = body
            .get("Location")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::protocol("console keys: no viewer location"))?;
        parse_location(location)
    }

    /// Errors are ignored: there is nothing to do about a failed logout.
    pub async fn logout(self) {
        let _ = self
            .client
            .delete(format!("{}{SESSION}", self.base))
            .header(TOKEN, &self.token)
            .timeout(Duration::from_secs(10))
            .send()
            .await;
    }
}

/// Only the query of the viewer URL matters.
fn parse_location(location: &str) -> Result<ConsoleKeys, Error> {
    let bad = |what: &str| Error::new(ErrorKind::Protocol, format!("console keys: {what}"));
    let url = http::Url::parse("https://bmc.invalid/")
        .and_then(|base| base.join(location))
        .map_err(|_| bad("unreadable viewer location"))?;
    let (mut key1, mut key2, mut port) = (String::new(), String::new(), 443u16);
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "VCSID" => key1 = value.into_owned(),
            "VCSID2" => key2 = value.into_owned(),
            "kvmport" => match value.parse::<u32>() {
                Ok(p) if (1..=65535).contains(&p) => port = p as u16,
                Ok(_) => return Err(bad("console port out of range")),
                // Absent or not a number: the web port.
                Err(_) => {}
            },
            _ => {}
        }
    }
    // The keys go into a URL and a fixed-size message.
    let usable = |k: &str| {
        !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_graphic() && b != b'&')
    };
    if !usable(&key1) || !usable(&key2) {
        return Err(bad("the BMC gave no usable console keys"));
    }
    Ok(ConsoleKeys { key1, key2, port })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn info_document_decides_family_and_generation() {
        let p = read_info(
            &json!({"Attributes": {"iDRACName": "x", "ServerGen": "17G", "FwVer": "1.30.30.54"}}),
        )
        .unwrap();
        assert_eq!(p.variant, "idrac10");
        assert_eq!(p.firmware.as_deref(), Some("1.30.30.54"));
        let p = read_info(&json!({"Attributes": {"iDRACName": "x", "ServerGen": "15G"}})).unwrap();
        assert_eq!((p.variant.as_str(), p.firmware), ("idrac9", None));
        assert_eq!(
            read_info(&json!({"Attributes": {"iDRACName": ""}}))
                .unwrap()
                .variant,
            "idrac9"
        );
        for other in [
            json!({"Attributes": {"Name": "x"}}),
            json!({"Attributes": "iDRACName"}),
            json!(["iDRACName"]),
            json!({"iDRACName": "x"}),
        ] {
            assert_eq!(read_info(&other), None, "{other}");
        }
    }

    #[test]
    fn viewer_location_yields_keys_and_port() {
        let k = parse_location(
            "https://192.0.2.1/restgui/vconsole/index.html?ip=192.0.2.1&kvmport=5900&VCSID=abc123&VCSID2=def456",
        )
        .unwrap();
        assert_eq!(
            (k.key1.as_str(), k.key2.as_str(), k.port),
            ("abc123", "def456", 5900)
        );
        let k = parse_location("/restgui/vconsole/?VCSID=a&VCSID2=b&kvmport=x").unwrap();
        assert_eq!(k.port, 443);
        for bad in [
            "/v?VCSID=a",
            "/v?VCSID=&VCSID2=b",
            "/v?VCSID=a&VCSID2=b&kvmport=0",
            "/v?VCSID=a&VCSID2=b&kvmport=70000",
            "/v?VCSID=a%20b&VCSID2=b",
            "/v",
        ] {
            assert!(parse_location(bad).is_err(), "{bad}");
        }
    }
}
