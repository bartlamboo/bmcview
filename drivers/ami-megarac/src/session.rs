//! The web side: probe, login, the viewer configuration with its single-use
//! token, the settings this driver reads (never writes), logout.
//! `docs/spec/ami-megarac.md` §1–§2.

use std::io::Read;
use std::time::Duration;

use bmcview_driver_api::{Credentials, Error, ErrorKind, Probe, Target};
use bmcview_kit::http;
use serde_json::Value;

const SESSION: &str = "/api/session";
const VIEWER_CONFIG: &str = "/api/settings/media/h5viewercfg";
const REMOTE_SESSION: &str = "/api/settings/media/remotesession";
const SERVICES: &str = "/api/settings/services";
/// A path this web API does not have. Asked without a login, this family
/// answers "no such call"; a BMC that answers every unknown path with 401 is
/// another family.
const NO_SUCH_CALL: &str = "/api/settings/media/h5viewercfg-none";
const CSRF: &str = "X-CSRFTOKEN";
const COOKIE: &str = "QSESSIONID";
/// How much of the index page is searched for the brand.
const INDEX_PREFIX: usize = 64 << 10;

pub const BRANDED: &str = "megarac-spx";
pub const UNBRANDED: &str = "asrock-rack";

/// Unauthenticated. The branded firmware names itself on its index page;
/// the unbranded one is recognised by its viewer-configuration call, which
/// exists (401/403 without a login) while a made-up sibling does not.
/// Redirects are never followed: other BMCs redirect unknown paths to a
/// login page.
pub async fn probe(target: &Target) -> Result<Option<Probe>, Error> {
    let client = http::client(target)?;
    let base = target.base_url();
    let get = |path: &'static str| {
        client
            .get(format!("{base}{path}"))
            .timeout(Duration::from_secs(6))
            .send()
    };
    let found = |variant: &str| {
        Ok(Some(Probe {
            variant: variant.to_owned(),
            firmware: None,
        }))
    };
    let index = get("/").await.map_err(|e| http::error("probe", e))?;
    if index.status() == http::StatusCode::OK
        && let Ok(body) = index.bytes().await
        && names_the_brand(&body)
    {
        return found(BRANDED);
    }
    let config = get(VIEWER_CONFIG)
        .await
        .map_err(|e| http::error("probe", e))?;
    let status = config.status().as_u16();
    match status {
        // A viewer configuration handed out without a login.
        200 => {
            let has_token = config
                .json::<Value>()
                .await
                .ok()
                .is_some_and(|v| v.get("token").is_some());
            if has_token {
                found(UNBRANDED)
            } else {
                Ok(None)
            }
        }
        401 | 403 => {
            let other = get(NO_SUCH_CALL)
                .await
                .map_err(|e| http::error("probe", e))?;
            if matches!(other.status().as_u16(), 401 | 403) {
                // Everything is refused alike: not evidence of this family.
                Ok(None)
            } else {
                found(UNBRANDED)
            }
        }
        _ => Ok(None),
    }
}

/// The index page may arrive still gzip-compressed: the web server keeps it
/// compressed on disk.
fn names_the_brand(body: &[u8]) -> bool {
    let mut text = Vec::new();
    if body.starts_with(&[0x1F, 0x8B]) {
        // A cut-off stream still yields its beginning.
        let _ = flate2::read::GzDecoder::new(body)
            .take(INDEX_PREFIX as u64)
            .read_to_end(&mut text);
    } else {
        text.extend_from_slice(&body[..body.len().min(INDEX_PREFIX)]);
    }
    text.make_ascii_lowercase();
    text.windows(7).any(|w| w == b"megarac")
}

/// What the console and the media redirection need from the web session.
/// The token is good for one session only.
pub struct ViewerConfig {
    pub token: String,
    pub client_ip: String,
    pub server_ip: String,
    /// The web session's id.
    pub session: String,
}

/// Settings read for diagnosis; `None` = the firmware does not say.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RemoteSettings {
    /// Console and media share the web port (they must, for this driver).
    pub single_port: Option<bool>,
    /// The virtual CD exists only while a session runs, so not at power-on.
    pub auto_attach: Option<bool>,
}

/// A logged-in web session. Log it out; the BMC has few.
pub struct WebSession {
    client: http::Client,
    base: String,
    csrf: String,
    cookie: String,
}

impl WebSession {
    /// Exactly one login request. A refusal is never retried here: the BMC
    /// blocks an address after a few failed logins.
    pub async fn login(target: &Target, creds: &Credentials) -> Result<Self, Error> {
        let client = http::client(target)?;
        let base = target.base_url();
        let mut form = http::Url::parse("https://form.invalid/").expect("constant URL");
        form.query_pairs_mut()
            .append_pair("username", &creds.username)
            .append_pair("password", creds.password());
        let body = form.query().unwrap_or_default().to_owned();
        let response = client
            .post(format!("{base}{SESSION}"))
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| http::error("login", e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            // The body of a refusal is not shown: it can echo the request.
            return Err(http::status_error("login", status, ""));
        }
        let cookie = response
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                let (name, value) = v.split(';').next()?.split_once('=')?;
                (name.trim() == COOKIE && !value.trim().is_empty())
                    .then(|| format!("{COOKIE}={}", value.trim()))
            });
        let body: Value = response.json().await.map_err(|e| http::error("login", e))?;
        let csrf = body
            .get("CSRFToken")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        let (Some(cookie), Some(csrf)) = (cookie, csrf) else {
            // Without either there is no session we could even log out.
            return Err(Error::protocol(
                "login answered without a session cookie and token",
            ));
        };
        Ok(Self {
            client,
            base,
            csrf,
            cookie,
        })
    }

    /// The `Cookie` header for the websockets.
    pub fn cookie(&self) -> &str {
        &self.cookie
    }

    async fn get(&self, context: &str, path: &str) -> Result<Value, Error> {
        let response = self
            .client
            .get(format!("{}{path}", self.base))
            .header(CSRF, &self.csrf)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| http::error(context, e))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            return Err(http::status_error(context, status, ""));
        }
        response.json().await.map_err(|e| http::error(context, e))
    }

    /// Mints a fresh token. Each call leaves a token record on the BMC, so
    /// call it once per session.
    pub async fn viewer_config(&self) -> Result<ViewerConfig, Error> {
        let body = self.get("viewer configuration", VIEWER_CONFIG).await?;
        read_viewer_config(&body)
    }

    pub async fn remote_settings(&self) -> Result<RemoteSettings, Error> {
        let body = self.get("remote session settings", REMOTE_SESSION).await?;
        Ok(read_remote_settings(&body))
    }

    /// Whether the named service (`kvm`, `cd-media`) is switched on; `None`
    /// when the BMC does not list it.
    pub async fn service_enabled(&self, name: &str) -> Result<Option<bool>, Error> {
        let body = self.get("service settings", SERVICES).await?;
        Ok(read_service_state(&body, name))
    }

    /// Errors are ignored: there is nothing to do about a failed logout.
    pub async fn logout(self) {
        let _ = self
            .client
            .delete(format!("{}{SESSION}", self.base))
            .header(CSRF, &self.csrf)
            .timeout(Duration::from_secs(5))
            .send()
            .await;
    }
}

fn read_viewer_config(body: &Value) -> Result<ViewerConfig, Error> {
    let text = |name: &str| {
        body.get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let config = ViewerConfig {
        token: text("token"),
        client_ip: text("client_ip"),
        server_ip: text("server_ip"),
        session: text("session"),
    };
    // These go into fixed-width fields; a value that does not fit would be
    // cut and then refused by the BMC with a misleading status.
    let fits = |value: &str, max: usize| !value.is_empty() && value.len() <= max;
    if !fits(&config.token, 128) {
        return Err(Error::protocol(
            "viewer configuration: the BMC gave no usable session token",
        ));
    }
    if !fits(&config.client_ip, 64) || !fits(&config.server_ip, 64) || config.session.len() > 35 {
        return Err(Error::protocol(
            "viewer configuration: unusable address or session id",
        ));
    }
    Ok(config)
}

fn read_remote_settings(body: &Value) -> RemoteSettings {
    let flag = |name: &str| match body.get(name).and_then(Value::as_i64) {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => None,
    };
    RemoteSettings {
        single_port: flag("single_port"),
        auto_attach: flag("vmedia_attach"),
    }
}

fn read_service_state(body: &Value, name: &str) -> Option<bool> {
    body.as_array()?
        .iter()
        .find(|s| s.get("service_name").and_then(Value::as_str) == Some(name))?
        .get("state")
        .and_then(Value::as_i64)
        .map(|state| state != 0)
}

/// The error for a console or media channel that cannot be reached because
/// of how the BMC is set up. This driver never changes a BMC setting.
pub fn disabled(what: &str) -> Error {
    Error::new(ErrorKind::DisabledOnBmc, what.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    fn gzip(text: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn brand_is_found_plain_compressed_and_in_any_case() {
        assert!(names_the_brand(b"<title>MegaRAC SP-X</title>"));
        assert!(names_the_brand(&gzip(b"<html><!-- megarac --></html>")));
        assert!(!names_the_brand(b"<html><title></title></html>"));
        assert!(!names_the_brand(&gzip(b"<html>another BMC</html>")));
        // Only the beginning of the page counts.
        let mut late = vec![b' '; INDEX_PREFIX];
        late.extend_from_slice(b"megarac");
        assert!(!names_the_brand(&late));
        assert!(!names_the_brand(&gzip(&late)));
        // A cut-off compressed page still shows its beginning.
        let mut page = b"megarac ".to_vec();
        page.extend((0..20_000u32).flat_map(|i| i.to_le_bytes()));
        let cut = gzip(&page);
        assert!(names_the_brand(&cut[..cut.len() / 2]));
        assert!(!names_the_brand(&[0x1F, 0x8B, 0xFF, 0xFF]));
    }

    #[test]
    fn viewer_config_needs_values_that_fit_their_fields() {
        let good = json!({"token": "t0k", "client_ip": "192.0.2.7", "server_ip": "192.0.2.1", "session": "abc"});
        let c = read_viewer_config(&good).unwrap();
        assert_eq!(
            (
                c.token.as_str(),
                c.client_ip.as_str(),
                c.server_ip.as_str(),
                c.session.as_str()
            ),
            ("t0k", "192.0.2.7", "192.0.2.1", "abc")
        );
        for (name, value) in [
            ("token", json!("")),
            ("token", json!("x".repeat(129))),
            ("token", json!(null)),
            ("client_ip", json!("")),
            ("server_ip", json!("y".repeat(65))),
            ("session", json!("z".repeat(36))),
        ] {
            let mut bad = good.clone();
            bad[name] = value;
            assert!(read_viewer_config(&bad).is_err(), "{name}");
        }
    }

    #[test]
    fn settings_say_only_what_the_bmc_said() {
        let s = read_remote_settings(&json!({"single_port": 1, "vmedia_attach": 0}));
        assert_eq!((s.single_port, s.auto_attach), (Some(true), Some(false)));
        let s = read_remote_settings(&json!({"single_port": 0, "vmedia_attach": 1}));
        assert_eq!((s.single_port, s.auto_attach), (Some(false), Some(true)));
        assert_eq!(read_remote_settings(&json!({})), RemoteSettings::default());
        let services = json!([
            {"service_name": "kvm", "state": 1},
            {"service_name": "cd-media", "state": 0}
        ]);
        assert_eq!(read_service_state(&services, "kvm"), Some(true));
        assert_eq!(read_service_state(&services, "cd-media"), Some(false));
        assert_eq!(read_service_state(&services, "ssh"), None);
        assert_eq!(read_service_state(&json!({}), "kvm"), None);
    }
}
