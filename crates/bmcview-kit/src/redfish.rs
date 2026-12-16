//! A small Redfish client: session, system information, power, virtual
//! media. It follows links from the service root; no path is assumed beyond
//! `/redfish/v1`.
//!
//! Lock-out care: a 401 is returned as [`ErrorKind::AuthFailed`] and never
//! retried here (some BMCs block an address after three failed logins).

use std::sync::Arc;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, OpenedSession, PowerAction, PowerState, SessionLedger,
    SystemInfo, Target,
};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::http;

pub const ROOT: &str = "/redfish/v1";

enum Auth {
    /// `X-Auth-Token` plus the session resource to delete on logout.
    Session {
        token: String,
        location: Option<String>,
    },
    Basic(Credentials),
}

pub struct Redfish {
    client: reqwest::Client,
    base: String,
    auth: Auth,
    root: Value,
    paths: Paths,
    /// Where this login's session is on record, when the application keeps
    /// a ledger.
    ledger: Option<(Arc<dyn SessionLedger>, String, u16)>,
}

/// Where the system, its manager and its chassis live. Looked up once per
/// login; the documents themselves are always read fresh.
#[derive(Default)]
struct Paths {
    system: OnceCell<String>,
    manager: OnceCell<Option<String>>,
    chassis: OnceCell<Option<String>>,
}

/// One virtual-media slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSlot {
    pub path: String,
    pub media_types: Vec<String>,
    pub inserted: bool,
    pub image: Option<String>,
    pub insert_target: Option<String>,
    pub eject_target: Option<String>,
}

impl MediaSlot {
    pub fn takes_cd(&self) -> bool {
        self.media_types.iter().any(|t| t == "CD" || t == "DVD")
    }
}

/// Unauthenticated read of the service root. `Ok(None)` when the BMC has no
/// Redfish service there (404 and friends); a 401/403 is passed on as an
/// error because it says something (e.g. a licence gate).
pub async fn service_root(target: &Target) -> Result<Option<Value>, Error> {
    let client = http::client(target)?;
    // The standard's root is `/redfish/v1/`; a service has to serve or
    // redirect the form without the slash, and some only know one of the two.
    // Redirects are not followed, so both are asked.
    for path in ["/redfish/v1/", ROOT] {
        let response = client
            .get(format!("{}{path}", target.base_url()))
            .send()
            .await
            .map_err(|e| http::error("Redfish root", e))?;
        let status = response.status();
        if status.is_success() {
            let v = response
                .json::<Value>()
                .await
                .map_err(|e| http::error("Redfish root", e))?;
            return Ok(Some(v));
        }
        if status.is_redirection() || matches!(status.as_u16(), 404 | 405 | 501) {
            continue;
        }
        let body = response.text().await.unwrap_or_default();
        return Err(http::status_error("Redfish root", status, &body));
    }
    Ok(None)
}

/// Every `MessageId` in a Redfish answer (an error body's
/// `error.@Message.ExtendedInfo`, or the annotations of a 2xx answer).
pub(crate) fn message_ids(v: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, v) in map {
                    match v {
                        Value::String(id) if k == "MessageId" => {
                            if !out.contains(id) {
                                out.push(id.clone());
                            }
                        }
                        _ => walk(v, out),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out
}

/// A failed request. The HTTP status decides the kind, unless the body's
/// message ids say something more precise (a licence, a full session table).
fn failure(context: &str, status: reqwest::StatusCode, body: &str) -> Error {
    let mut e = http::status_error(context, status, body);
    let ids = serde_json::from_str::<Value>(body)
        .map(|v| message_ids(&v))
        .unwrap_or_default();
    let has = |needle: &str| ids.iter().any(|id| id.contains(needle));
    if has("License") || has("Licence") {
        e.kind = ErrorKind::LicenceRequired;
    } else if has("SessionLimitExceeded") {
        e.kind = ErrorKind::SessionLimit;
    }
    e
}

/// A refused login. The body is never shown (it can echo the request, and
/// with it the password); only its message ids are. Some BMCs answer a wrong
/// password with 400 and an "unauthorized login attempt" message instead of
/// 401, or with 400 and no message: that is an authentication failure too,
/// and must stop further tries.
fn login_failure(status: reqwest::StatusCode, body: &str) -> Error {
    let ids = serde_json::from_str::<Value>(body)
        .map(|v| message_ids(&v))
        .unwrap_or_default();
    let mut e = http::status_error("Redfish login", status, "");
    let has = |needle: &str| ids.iter().any(|id| id.contains(needle));
    if has("SessionLimitExceeded") {
        e.kind = ErrorKind::SessionLimit;
    } else if matches!(status.as_u16(), 400 | 403)
        && (has("Unauthorized") || has("InvalidCredentials") || has("NoValidSession"))
    {
        e.kind = ErrorKind::AuthFailed;
    } else if status.as_u16() == 400 && ids.is_empty() {
        // An old firmware answers a wrong password with a bare error page:
        // 400 and no Redfish message at all (seen live). The request is
        // fixed apart from the name and the password, so a 400 that names
        // no other reason is about those, and must stop further tries.
        e.kind = ErrorKind::AuthFailed;
    }
    // Message ids are fixed registry names; anything else is not passed on.
    let ids: Vec<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|id| {
            id.len() <= 80
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        })
        .take(4)
        .collect();
    if !ids.is_empty() {
        e.detail.push_str(&ids.join(", "));
    }
    e
}

/// The collection a session is created in: the root's `Links.Sessions`, or
/// for a root without it the `Sessions` collection the schema puts under the
/// session service. The flag tells whether the root named it itself.
pub(crate) fn session_collection(root: &Value) -> Option<(String, bool)> {
    if let Some(p) = root
        .pointer("/Links/Sessions/@odata.id")
        .and_then(Value::as_str)
    {
        return Some((p.to_owned(), true));
    }
    let service = link(root, "SessionService")?;
    Some((format!("{}/Sessions", service.trim_end_matches('/')), false))
}

pub(crate) fn link(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.get("@odata.id")?.as_str().map(str::to_owned)
}

pub(crate) fn text(v: &Value, key: &str) -> Option<String> {
    let s = v.get(key)?.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

/// Redfish `ResetType` for an action.
pub fn reset_type(action: PowerAction) -> &'static str {
    match action {
        PowerAction::On => "On",
        PowerAction::GracefulShutdown => "GracefulShutdown",
        PowerAction::ForceOff => "ForceOff",
        PowerAction::GracefulRestart => "GracefulRestart",
        PowerAction::ForceRestart => "ForceRestart",
        PowerAction::PowerCycle => "PowerCycle",
        PowerAction::Nmi => "Nmi",
    }
}

/// The value to send for an action, out of the ones a BMC offers. A BMC
/// that only knows `ForceOn` gets that for "on".
fn reset_value(action: PowerAction, offered: &[String]) -> Option<&'static str> {
    let has = |v: &str| offered.iter().any(|o| o == v);
    let wanted = reset_type(action);
    if has(wanted) {
        Some(wanted)
    } else if action == PowerAction::On && has("ForceOn") {
        Some("ForceOn")
    } else {
        None
    }
}

impl Redfish {
    /// Logs in. Uses a Redfish session when the service offers one, HTTP
    /// Basic otherwise. Exactly one request carries the password.
    pub async fn login(target: &Target, creds: &Credentials) -> Result<Self, Error> {
        let client = http::client(target)?;
        let base = target.base_url();
        let root = service_root(target)
            .await?
            .ok_or_else(|| Error::new(ErrorKind::Unsupported, "no Redfish service on this BMC"))?;
        let Some((sessions, declared)) = session_collection(&root) else {
            return Self::basic(client, base, root, creds).await;
        };
        let response = client
            .post(format!("{base}{sessions}"))
            .json(&json!({"UserName": creds.username, "Password": creds.password()}))
            .send()
            .await
            .map_err(|e| http::error("Redfish login", e))?;
        let status = response.status();
        if !declared && matches!(status.as_u16(), 404 | 405 | 501) {
            // The guessed collection is not there: nothing judged the
            // password, so this is not a second attempt.
            return Self::basic(client, base, root, creds).await;
        }
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(login_failure(status, &body));
        }
        let token = response
            .headers()
            .get("X-Auth-Token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| Error::protocol("Redfish login: no X-Auth-Token in the answer"))?;
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|l| match l.find("/redfish/") {
                Some(i) => l[i..].to_owned(),
                None => l.to_owned(),
            });
        let body: Value = response.json().await.unwrap_or(Value::Null);
        let location = location.or_else(|| {
            body.get("@odata.id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        // On record before anybody can use the session: a crash from here
        // on leaves a session the application still knows to be its own. A
        // ledger that cannot be written does not stop the login; the session
        // is then simply never taken for ours.
        let mut ledger = None;
        if let (Some(book), Some(id)) = (&target.sessions, &location) {
            let entry = OpenedSession {
                host: target.host.clone(),
                port: target.port,
                id: id.clone(),
                user: creds.username.clone(),
            };
            match book.opened(&entry) {
                Ok(()) => ledger = Some((book.clone(), target.host.clone(), target.port)),
                Err(e) => tracing::warn!(error = %e, "session ledger not written"),
            }
        }
        Ok(Self {
            client,
            base,
            auth: Auth::Session { token, location },
            root,
            paths: Paths::default(),
            ledger,
        })
    }

    /// HTTP Basic on every request, for a service without sessions.
    async fn basic(
        client: reqwest::Client,
        base: String,
        root: Value,
        creds: &Credentials,
    ) -> Result<Self, Error> {
        let rf = Self {
            client,
            base,
            auth: Auth::Basic(creds.clone()),
            root,
            paths: Paths::default(),
            ledger: None,
        };
        // Prove the credentials with one authenticated read.
        let probe = link(&rf.root, "Systems")
            .or_else(|| link(&rf.root, "Managers"))
            .unwrap_or(format!("{ROOT}/Systems"));
        rf.get(&probe).await?;
        Ok(rf)
    }

    /// Ends the session. Call on every exit path: BMC session tables are
    /// small.
    pub async fn logout(self) {
        if let Auth::Session {
            token,
            location: Some(location),
        } = &self.auth
        {
            let result = self
                .client
                .delete(format!("{}{location}", self.base))
                .header("X-Auth-Token", token)
                .send()
                .await;
            match result {
                // Gone, or already gone: off the record. Anything else
                // stays on it for a later clean-up.
                Ok(r) if r.status().is_success() || r.status().as_u16() == 404 => {
                    if let Some((book, host, port)) = &self.ledger {
                        book.closed(host, *port, location);
                    }
                }
                Ok(r) => {
                    tracing::warn!(status = %r.status(), "Redfish logout refused");
                }
                Err(e) => {
                    tracing::warn!(error = %e.without_url(), "Redfish logout failed");
                }
            }
        }
    }

    pub fn root(&self) -> &Value {
        &self.root
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let r = self.client.request(method, format!("{}{path}", self.base));
        match &self.auth {
            Auth::Session { token, .. } => r.header("X-Auth-Token", token),
            Auth::Basic(c) => r.basic_auth(&c.username, Some(c.password())),
        }
    }

    pub async fn get(&self, path: &str) -> Result<Value, Error> {
        let response = self
            .request(reqwest::Method::GET, path)
            .send()
            .await
            .map_err(|e| http::error(path, e))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(failure(&format!("GET {path}"), status, &body));
        }
        response.json().await.map_err(|e| http::error(path, e))
    }

    /// POST with a JSON body. Success is any 2xx; the body may be empty.
    pub async fn post(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let response = self
            .request(reqwest::Method::POST, path)
            .json(body)
            .send()
            .await
            .map_err(|e| http::error(path, e))?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(failure(&format!("POST {path}"), status, &text));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn post_raw(
        &self,
        path: &str,
        body: &Value,
    ) -> Result<(reqwest::StatusCode, String), Error> {
        let response = self
            .request(reqwest::Method::POST, path)
            .json(body)
            .send()
            .await
            .map_err(|e| http::error(path, e))?;
        let status = response.status();
        Ok((status, response.text().await.unwrap_or_default()))
    }

    pub async fn patch(&self, path: &str, body: &Value) -> Result<(), Error> {
        let response = self
            .request(reqwest::Method::PATCH, path)
            .json(body)
            .send()
            .await
            .map_err(|e| http::error(path, e))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(failure(&format!("PATCH {path}"), status, &text));
        }
        Ok(())
    }

    /// PATCH that sends `If-Match` with the resource's current ETag when it
    /// has one (several BMCs answer 428 without it).
    pub async fn patch_matching(&self, path: &str, body: &Value) -> Result<(), Error> {
        self.patch_reporting(path, body).await.map(|_| ())
    }

    /// [`Redfish::patch_matching`], returning the message ids of an accepted
    /// answer that are not plain successes. A BMC may answer 200 and say
    /// there that it ignored a property; callers still read the resource back
    /// and only use these to explain a write that did not land.
    pub async fn patch_reporting(&self, path: &str, body: &Value) -> Result<Vec<String>, Error> {
        let current = self
            .request(reqwest::Method::GET, path)
            .send()
            .await
            .map_err(|e| http::error(path, e))?;
        if !current.status().is_success() {
            let status = current.status();
            let text = current.text().await.unwrap_or_default();
            return Err(failure(&format!("GET {path}"), status, &text));
        }
        // The header, or for a BMC that only states it in the document, the
        // `@odata.etag` annotation.
        let mut etag = current
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if etag.is_none()
            && let Ok(doc) = current.json::<Value>().await
        {
            etag = text(&doc, "@odata.etag");
        }
        let mut conditional = etag.is_some();
        loop {
            let mut request = self.request(reqwest::Method::PATCH, path).json(body);
            if conditional && let Some(etag) = &etag {
                request = request.header(reqwest::header::IF_MATCH, etag);
            }
            let response = request.send().await.map_err(|e| http::error(path, e))?;
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::PRECONDITION_FAILED && conditional {
                // The ETag moved between the read and the write (some BMCs
                // derive it from volatile readings). The condition protects
                // nothing here: the write names its properties and is read
                // back. Once more without it.
                conditional = false;
                continue;
            }
            if !status.is_success() {
                return Err(failure(&format!("PATCH {path}"), status, &text));
            }
            let ids = serde_json::from_str::<Value>(&text)
                .map(|v| message_ids(&v))
                .unwrap_or_default();
            return Ok(ids
                .into_iter()
                .filter(|id| !id.ends_with(".Success"))
                .collect());
        }
    }

    pub async fn delete(&self, path: &str) -> Result<(), Error> {
        let response = self
            .request(reqwest::Method::DELETE, path)
            .send()
            .await
            .map_err(|e| http::error(path, e))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(failure(&format!("DELETE {path}"), status, &text));
        }
        Ok(())
    }

    /// Path of the session this client is logged in with, if it has one.
    pub fn session_path(&self) -> Option<&str> {
        match &self.auth {
            Auth::Session { location, .. } => location.as_deref(),
            Auth::Basic(_) => None,
        }
    }

    /// Paths of a collection's members, following `Members@odata.nextLink`
    /// as long as it stays inside the collection.
    pub async fn members(&self, collection: &str) -> Result<Vec<String>, Error> {
        const MAX_PAGES: usize = 20;
        let inside = collection
            .split('?')
            .next()
            .unwrap_or(collection)
            .trim_end_matches('/');
        let mut out = Vec::new();
        let mut page = collection.to_owned();
        for _ in 0..MAX_PAGES {
            let v = self.get(&page).await?;
            for e in v
                .get("Members")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(p) = e.get("@odata.id").and_then(Value::as_str)
                    && !out.iter().any(|o| o == p)
                {
                    out.push(p.to_owned());
                }
            }
            match text(&v, "Members@odata.nextLink") {
                Some(next) if next.starts_with(inside) && next != page => page = next,
                _ => break,
            }
        }
        Ok(out)
    }

    async fn first_member(&self, key: &str) -> Result<Option<String>, Error> {
        let Some(collection) = link(&self.root, key) else {
            return Ok(None);
        };
        Ok(self.members(&collection).await?.into_iter().next())
    }

    /// The path of the resource the system names under `Links.<key>`, or the
    /// first member of the root's collection `collection`. A tree can hold
    /// several managers and chassis (enclosures, expanders, sub-modules);
    /// the first of the collection is not necessarily the system's.
    async fn of_system(&self, key: &str, collection: &str) -> Result<Option<String>, Error> {
        if let Ok((_, system)) = self.system().await
            && let Some(p) = system
                .pointer(&format!("/Links/{key}/0/@odata.id"))
                .and_then(Value::as_str)
        {
            return Ok(Some(p.to_owned()));
        }
        self.first_member(collection).await
    }

    /// The (first) computer system.
    pub async fn system(&self) -> Result<(String, Value), Error> {
        let path = self
            .paths
            .system
            .get_or_try_init(|| async {
                self.first_member("Systems")
                    .await?
                    .ok_or_else(|| Error::protocol("Redfish: no computer system"))
            })
            .await?
            .clone();
        let v = self.get(&path).await?;
        Ok((path, v))
    }

    /// The manager (BMC) of the system.
    pub async fn manager(&self) -> Result<Option<(String, Value)>, Error> {
        let path = self
            .paths
            .manager
            .get_or_try_init(|| self.of_system("ManagedBy", "Managers"))
            .await?
            .clone();
        match path {
            Some(path) => {
                let v = self.get(&path).await?;
                Ok(Some((path, v)))
            }
            None => Ok(None),
        }
    }

    /// The chassis of the system.
    pub async fn chassis(&self) -> Result<Option<(String, Value)>, Error> {
        let path = self
            .paths
            .chassis
            .get_or_try_init(|| self.of_system("Chassis", "Chassis"))
            .await?
            .clone();
        match path {
            Some(path) => {
                let v = self.get(&path).await?;
                Ok(Some((path, v)))
            }
            None => Ok(None),
        }
    }

    /// The reset values the system advertises, from the inline annotation or
    /// its ActionInfo.
    pub async fn reset_values(&self, system: &Value) -> Vec<String> {
        let Some(action) = system.pointer("/Actions/#ComputerSystem.Reset") else {
            return Vec::new();
        };
        let strings = |v: &Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        if let Some(v) = action.get("ResetType@Redfish.AllowableValues") {
            return strings(v);
        }
        if let Some(info) = action.get("@Redfish.ActionInfo").and_then(Value::as_str)
            && let Ok(info) = self.get(info).await
            && let Some(params) = info.get("Parameters").and_then(Value::as_array)
        {
            for p in params {
                if p.get("Name").and_then(Value::as_str) == Some("ResetType")
                    && let Some(v) = p.get("AllowableValues")
                {
                    return strings(v);
                }
            }
        }
        Vec::new()
    }

    pub async fn system_info(&self) -> Result<SystemInfo, Error> {
        let (_, system) = self.system().await?;
        let manager = self.manager().await.ok().flatten().map(|m| m.1);
        let chassis = self.chassis().await.ok().flatten().map(|c| c.1);
        let power = match system.get("PowerState").and_then(Value::as_str) {
            Some("On") | Some("PoweringOn") => PowerState::On,
            Some("Off") | Some("PoweringOff") => PowerState::Off,
            _ => PowerState::Unknown,
        };
        // In the fixed order of `PowerAction::ALL`, whatever order the BMC
        // lists them in.
        let offered = self.reset_values(&system).await;
        let power_actions = PowerAction::ALL
            .into_iter()
            .filter(|a| reset_value(*a, &offered).is_some())
            .collect();
        let mut bmc_mac = None;
        if let Some(m) = &manager
            && let Some(collection) = link(m, "EthernetInterfaces")
        {
            bmc_mac = self.macs(&collection, 4).await.into_iter().next();
        }
        let nic_macs = match link(&system, "EthernetInterfaces") {
            Some(collection) => self.macs(&collection, 16).await,
            None => Vec::new(),
        };
        Ok(SystemInfo {
            manufacturer: text(&system, "Manufacturer"),
            model: text(&system, "Model"),
            serial: text(&system, "SerialNumber").or_else(|| text(&system, "SKU")),
            board_serial: None,
            chassis_serial: chassis.as_ref().and_then(|c| text(c, "SerialNumber")),
            asset_tag: text(&system, "AssetTag")
                .or_else(|| chassis.as_ref().and_then(|c| text(c, "AssetTag"))),
            hostname: text(&system, "HostName"),
            bmc_mac,
            nic_macs,
            bios_version: text(&system, "BiosVersion"),
            bmc_firmware: manager.as_ref().and_then(|m| text(m, "FirmwareVersion")),
            power,
            power_actions,
            variant: None,
            source: "redfish",
        })
    }

    /// MAC addresses of the interfaces in a collection (at most `limit`
    /// interfaces are read). Best effort: an unreadable interface is skipped.
    async fn macs(&self, collection: &str, limit: usize) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(members) = self.members(collection).await else {
            return out;
        };
        for path in members.into_iter().take(limit) {
            if let Ok(v) = self.get(&path).await
                && let Some(mac) =
                    text(&v, "PermanentMACAddress").or_else(|| text(&v, "MACAddress"))
            {
                let mac = mac.to_ascii_lowercase();
                if !out.contains(&mac) {
                    out.push(mac);
                }
            }
        }
        out
    }

    /// Requests a reset. Returns when the BMC accepted the request; the power
    /// state follows later.
    pub async fn reset(&self, action: PowerAction) -> Result<(), Error> {
        let (path, system) = self.system().await?;
        if system.pointer("/Actions/#ComputerSystem.Reset").is_none() {
            // Nothing is sent to an action the system does not have.
            return Err(Error::unsupported("power control"));
        }
        let target = system
            .pointer("/Actions/#ComputerSystem.Reset/target")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or(format!(
                "{}/Actions/ComputerSystem.Reset",
                path.trim_end_matches('/')
            ));
        let offered = self.reset_values(&system).await;
        let wanted = if offered.is_empty() {
            reset_type(action)
        } else {
            reset_value(action, &offered).ok_or_else(|| {
                Error::new(
                    ErrorKind::Unsupported,
                    format!(
                        "the BMC does not offer reset type {} (offers {offered:?})",
                        reset_type(action)
                    ),
                )
            })?
        };
        self.post(&target, &json!({"ResetType": wanted})).await?;
        Ok(())
    }

    /// Every virtual-media slot, looked for under the manager and under the
    /// system (BMCs differ in where they hang the collection).
    pub async fn media_slots(&self) -> Result<Vec<MediaSlot>, Error> {
        let mut slots = Vec::new();
        for c in self.media_collections().await {
            for path in self.members(&c).await? {
                slots.push(self.media_slot(&path).await?);
            }
        }
        Ok(slots)
    }

    /// The virtual-media collections the BMC has.
    async fn media_collections(&self) -> Vec<String> {
        let mut collections = Vec::new();
        if let Ok(Some((_, m))) = self.manager().await
            && let Some(c) = link(&m, "VirtualMedia")
        {
            collections.push(c);
        }
        if let Ok((_, s)) = self.system().await
            && let Some(c) = link(&s, "VirtualMedia")
            && !collections.contains(&c)
        {
            collections.push(c);
        }
        collections
    }

    pub async fn media_slot(&self, path: &str) -> Result<MediaSlot, Error> {
        let v = self.get(path).await?;
        let target = |name: &str| {
            v.pointer(&format!("/Actions/#VirtualMedia.{name}/target"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        Ok(MediaSlot {
            path: path.to_owned(),
            media_types: v
                .get("MediaTypes")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            inserted: v.get("Inserted").and_then(Value::as_bool).unwrap_or(false),
            image: text(&v, "Image"),
            insert_target: target("InsertMedia"),
            eject_target: target("EjectMedia"),
        })
    }

    pub async fn insert_media(&self, slot: &MediaSlot, url: &str) -> Result<(), Error> {
        let target = slot
            .insert_target
            .as_deref()
            .ok_or_else(|| Error::new(ErrorKind::Unsupported, "slot has no InsertMedia action"))?;
        let full = json!({"Image": url, "Inserted": true, "WriteProtected": true});
        let (status, text) = self.post_raw(target, &full).await?;
        if status.is_success() {
            return Ok(());
        }
        if status != reqwest::StatusCode::BAD_REQUEST {
            return Err(failure(&format!("POST {target}"), status, &text));
        }
        // Some BMCs refuse parameters they do not know. The image alone is
        // the one required parameter; whether it landed is read back by the
        // caller either way.
        self.post(target, &json!({"Image": url})).await?;
        Ok(())
    }

    pub async fn eject_media(&self, slot: &MediaSlot) -> Result<(), Error> {
        let target = slot
            .eject_target
            .as_deref()
            .ok_or_else(|| Error::new(ErrorKind::Unsupported, "slot has no EjectMedia action"))?;
        self.post(target, &json!({})).await?;
        Ok(())
    }
}
