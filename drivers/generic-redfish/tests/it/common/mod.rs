//! A fake Redfish service for the driver tests: a document store over real
//! TLS that records every request, with switches for the ways real services
//! differ, and three differently shaped trees.
//!
//! None of the trees is a copy of a product. "OpenBMC-like" and "iLO-like"
//! only name the shape they follow.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bmcview_driver_api::{Credentials, Error, MediaRequest, Published, Publisher};
use bmcview_kit::testkit::FakeBmc;
use serde_json::{Value, json};

pub const USER: &str = "operator";
pub const PASSWORD: &str = "correct-horse-battery";
pub const WRONG: &str = "tr0ub4dor-and-3";
pub const URL: &str = "http://192.0.2.10:8000/abc/image.iso";
pub const FOREIGN: &str = "http://192.0.2.99/other.iso";
pub const ROOT: &str = "/redfish/v1";

#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    /// Without a trailing slash, with the query when there was one.
    pub path: String,
    /// The path exactly as it was asked for.
    pub raw: String,
    pub if_match: Option<String>,
    /// "basic", "token" or nothing.
    pub auth: Option<&'static str>,
    /// Never the login body.
    pub body: Value,
    /// When the request arrived.
    pub at: tokio::time::Instant,
}

#[derive(Default)]
pub struct Fake {
    pub docs: BTreeMap<String, Value>,
    pub seen: Vec<Seen>,
    /// The collection a POST creates a session in. None: HTTP Basic only.
    pub sessions: Option<String>,
    /// Session locations carry a trailing slash.
    pub slash: bool,
    /// `/redfish/v1` without the slash is a redirect.
    pub root_needs_slash: bool,
    /// A wrong password is answered 400 with a vendor message (and, to be
    /// hostile, an echo of the request) instead of 401.
    pub wrong_password_is_400: bool,
    /// PATCH without `If-Match` is 428.
    pub etag_required: bool,
    /// No ETag header; the documents carry `@odata.etag` instead.
    pub etag_in_body: bool,
    /// The ETag changes on every read, so `If-Match` is always stale.
    pub volatile_etag: bool,
    /// InsertMedia refuses every parameter but `Image`.
    pub strict_insert: bool,
    /// Answer 2xx and change nothing.
    pub ignore_writes: bool,
    pub ignore_insert: bool,
    pub ignore_eject: bool,
    pub ignore_delete: bool,
    /// Message id sent along with an ignored PATCH.
    pub patch_note: Option<&'static str>,
    /// A system reset changes `PowerState` (otherwise it is only recorded).
    pub apply_resets: bool,
    /// (method, path, status): an authenticated request that is answered
    /// with this status and changes nothing.
    pub fail: Vec<(&'static str, String, u16)>,
    /// Every request is answered this much later: a slow BMC.
    pub slow: std::time::Duration,
    pub version: u64,
    /// (token, session path)
    pub tokens: Vec<(String, String)>,
    next_session: u32,
}

pub type S = Arc<Mutex<Fake>>;

impl Fake {
    pub fn count(&self, method: &str, path: &str) -> usize {
        self.seen
            .iter()
            .filter(|s| s.method == method && s.path == path)
            .count()
    }

    /// Every request that is not a read, the login and the logout of our own
    /// session excluded.
    pub fn writes(&self) -> Vec<&Seen> {
        let sessions = self.sessions.clone().unwrap_or_default();
        self.seen
            .iter()
            .filter(|s| s.method != "GET")
            .filter(|s| !(s.method == "POST" && s.path == sessions))
            .filter(|s| !(s.method == "DELETE" && s.auth_is_own_logout()))
            .collect()
    }

    pub fn logins(&self) -> usize {
        match &self.sessions {
            Some(p) => self.count("POST", p),
            None => 0,
        }
    }

    pub fn with_auth(&self, kind: &str) -> usize {
        self.seen.iter().filter(|s| s.auth == Some(kind)).count()
    }

    pub fn open_sessions(&self) -> usize {
        self.tokens.len()
    }

    fn etag(&self) -> String {
        format!("W/\"{}\"", self.version)
    }

    fn id(&self, path: &str) -> String {
        if self.slash {
            format!("{path}/")
        } else {
            path.to_owned()
        }
    }

    /// A session nobody in the test logged in for.
    pub fn add_session(&mut self, user: &str, client: &str) -> String {
        let collection = self.sessions.clone().expect("a session collection");
        self.next_session += 1;
        let path = format!("{collection}/{}", self.next_session);
        let id = self.id(&path);
        self.docs.insert(
            path,
            json!({
                "@odata.id": id,
                "Id": self.next_session.to_string(),
                "UserName": user,
                "ClientOriginIPAddress": client,
                "SessionType": "Redfish",
            }),
        );
        self.sync_sessions();
        id
    }

    fn sync_sessions(&mut self) {
        let Some(collection) = self.sessions.clone() else {
            return;
        };
        let prefix = format!("{collection}/");
        let members: Vec<Value> = self
            .docs
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .map(|k| json!({"@odata.id": self.id(k)}))
            .collect();
        self.docs.insert(
            collection.clone(),
            json!({"@odata.id": self.id(&collection), "Members": members}),
        );
    }
}

impl Seen {
    fn auth_is_own_logout(&self) -> bool {
        self.body == json!("own-logout")
    }
}

fn merge(into: &mut Value, from: &Value) {
    match (into, from) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (a, b) => *a = b.clone(),
    }
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn json_response(status: StatusCode, etag: Option<String>, body: Value) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    if let Some(etag) = etag {
        response
            .headers_mut()
            .insert("ETag", etag.parse().expect("an ETag"));
    }
    response
}

async fn handle(
    State(state): State<S>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let slow = state.lock().unwrap().slow;
    if !slow.is_zero() {
        tokio::time::sleep(slow).await;
    }
    let mut f = state.lock().unwrap();
    let raw = uri.path().to_owned();
    let path = raw.trim_end_matches('/').to_owned();
    let key = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.clone(),
    };
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let token = header("X-Auth-Token");
    let authorization = header("Authorization");
    let is_login = method == Method::POST && f.sessions.as_deref() == Some(path.as_str());
    let own_session = token
        .as_ref()
        .and_then(|t| f.tokens.iter().find(|(x, _)| x == t))
        .map(|(_, p)| p.clone());
    let own_logout = method == Method::DELETE && own_session.as_deref() == Some(path.as_str());
    f.seen.push(Seen {
        method: method.to_string(),
        path: key.clone(),
        raw: raw.clone(),
        if_match: header("If-Match"),
        auth: if authorization.is_some() {
            Some("basic")
        } else if token.is_some() {
            Some("token")
        } else {
            None
        },
        body: if is_login || body.get("Password").is_some() {
            Value::Null
        } else if own_logout {
            json!("own-logout")
        } else {
            body.clone()
        },
        at: tokio::time::Instant::now(),
    });

    if path == ROOT && method == Method::GET {
        if f.root_needs_slash && raw == ROOT {
            return (
                StatusCode::PERMANENT_REDIRECT,
                [("Location", "/redfish/v1/")],
            )
                .into_response();
        }
        return json_response(StatusCode::OK, None, f.docs[ROOT].clone());
    }

    if is_login {
        if body["UserName"] != USER || body["Password"] != PASSWORD {
            if f.wrong_password_is_400 {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    None,
                    json!({
                        "error": {
                            "code": "Vendor.0.10.ExtendedInfo",
                            "message": "See @Message.ExtendedInfo for more information.",
                            "@Message.ExtendedInfo": [
                                {"MessageId": "Vendor.2.14.UnauthorizedLoginAttempt"}
                            ],
                        },
                        "YouSent": body,
                    }),
                );
            }
            return StatusCode::UNAUTHORIZED.into_response();
        }
        f.next_session += 1;
        let collection = f.sessions.clone().unwrap();
        let session = format!("{collection}/{}", f.next_session);
        let location = f.id(&session);
        let doc = json!({
            "@odata.id": location,
            "Id": f.next_session.to_string(),
            "UserName": USER,
            "ClientOriginIPAddress": "192.0.2.7",
            "SessionType": "Redfish",
        });
        f.docs.insert(session.clone(), doc);
        f.sync_sessions();
        let token = format!("tok-{}", f.next_session);
        f.tokens.push((token.clone(), session));
        return (
            StatusCode::CREATED,
            [("X-Auth-Token", token), ("Location", location)],
            "{}",
        )
            .into_response();
    }

    if f.sessions.is_none() && method == Method::POST && path.ends_with("/Sessions") {
        // A session service that is linked but not there.
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let authed = match &f.sessions {
        Some(_) => own_session.is_some(),
        None => {
            authorization
                == Some(format!(
                    "Basic {}",
                    base64(format!("{USER}:{PASSWORD}").as_bytes())
                ))
        }
    };
    if !authed {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    if let Some((_, _, status)) = f
        .fail
        .iter()
        .find(|(m, p, _)| *m == method.as_str() && *p == path)
    {
        return StatusCode::from_u16(*status)
            .expect("a status")
            .into_response();
    }

    match method {
        Method::GET => {
            let etag = f.etag();
            if f.volatile_etag {
                f.version += 1;
            }
            let Some(mut doc) = f.docs.get(&key).or_else(|| f.docs.get(&path)).cloned() else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if f.etag_in_body {
                doc["@odata.etag"] = json!(etag);
                return json_response(StatusCode::OK, None, doc);
            }
            json_response(StatusCode::OK, Some(etag), doc)
        }
        Method::PATCH => {
            if !f.docs.contains_key(&path) {
                return StatusCode::NOT_FOUND.into_response();
            }
            match header("If-Match") {
                None if f.etag_required => {
                    return StatusCode::PRECONDITION_REQUIRED.into_response();
                }
                Some(m) if m != f.etag() => {
                    return StatusCode::PRECONDITION_FAILED.into_response();
                }
                _ => {}
            }
            if f.ignore_writes {
                let note = match f.patch_note {
                    Some(id) => json!({"@Message.ExtendedInfo": [{"MessageId": id}]}),
                    None => json!({}),
                };
                return json_response(StatusCode::OK, None, note);
            }
            merge(f.docs.get_mut(&path).unwrap(), &body);
            f.version += 1;
            json_response(
                StatusCode::OK,
                None,
                json!({"@Message.ExtendedInfo": [{"MessageId": "Base.1.8.Success"}]}),
            )
        }
        Method::POST => {
            let Some((owner, action)) = path.split_once("/Actions/") else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let offered = f
                .docs
                .get(owner)
                .and_then(|d| d.get("Actions"))
                .is_some_and(|a| a.get(format!("#{action}")).is_some());
            if !offered {
                return StatusCode::NOT_FOUND.into_response();
            }
            let owner = owner.to_owned();
            match action {
                "VirtualMedia.InsertMedia" => {
                    let extra = body
                        .as_object()
                        .is_some_and(|o| o.keys().any(|k| k != "Image"));
                    if f.strict_insert && extra {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            None,
                            json!({"error": {"@Message.ExtendedInfo": [
                                {"MessageId": "Base.1.4.ActionParameterUnknown"}
                            ]}}),
                        );
                    }
                    if !f.ignore_insert {
                        let slot = f.docs.get_mut(&owner).unwrap();
                        slot["Image"] = body["Image"].clone();
                        slot["Inserted"] = json!(true);
                    }
                }
                "VirtualMedia.EjectMedia" if !f.ignore_eject => {
                    let slot = f.docs.get_mut(&owner).unwrap();
                    slot["Image"] = Value::Null;
                    slot["Inserted"] = json!(false);
                }
                "ComputerSystem.Reset" if f.apply_resets => {
                    let state = match body["ResetType"].as_str() {
                        Some("ForceOff" | "GracefulShutdown") => Some("Off"),
                        Some(
                            "On" | "ForceOn" | "ForceRestart" | "GracefulRestart" | "PowerCycle",
                        ) => Some("On"),
                        _ => None,
                    };
                    if let Some(state) = state {
                        f.docs.get_mut(&owner).unwrap()["PowerState"] = json!(state);
                    }
                }
                // Otherwise resets are only recorded.
                _ => {}
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Method::DELETE => {
            let in_sessions = f
                .sessions
                .as_ref()
                .is_some_and(|c| path.starts_with(&format!("{c}/")));
            if !in_sessions || !f.docs.contains_key(&path) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if f.ignore_delete && !own_logout {
                return StatusCode::NO_CONTENT.into_response();
            }
            f.docs.remove(&path);
            f.tokens.retain(|(_, p)| p != &path);
            f.sync_sessions();
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

pub async fn start(mut fake: Fake, change: impl FnOnce(&mut Fake)) -> (FakeBmc, S) {
    fake.sync_sessions();
    change(&mut fake);
    let state: S = Arc::new(Mutex::new(fake));
    let bmc = FakeBmc::start(Router::new().fallback(handle).with_state(state.clone())).await;
    (bmc, state)
}

pub fn creds() -> Credentials {
    Credentials::new(USER, PASSWORD)
}

pub fn wrong_creds() -> Credentials {
    Credentials::new(USER, WRONG)
}

fn link(path: &str) -> Value {
    json!({"@odata.id": path})
}

fn collection(path: &str, members: &[&str]) -> (String, Value) {
    (
        path.trim_end_matches('/').to_owned(),
        json!({
            "@odata.id": path,
            "Members": members.iter().map(|m| link(m)).collect::<Vec<_>>(),
            "Members@odata.count": members.len(),
        }),
    )
}

fn put(docs: &mut BTreeMap<String, Value>, doc: Value) {
    let path = doc["@odata.id"]
        .as_str()
        .expect("a document with an id")
        .trim_end_matches('/')
        .to_owned();
    docs.insert(path, doc);
}

pub mod a {
    //! OpenBMC-like tree.
    pub const SYSTEM: &str = "/redfish/v1/Systems/system";
    pub const BMC: &str = "/redfish/v1/Managers/bmc";
    pub const CHASSIS: &str = "/redfish/v1/Chassis/chassis";
    pub const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";
    pub const SLOT: &str = "/redfish/v1/Systems/system/VirtualMedia/Slot_0";
    pub const SYSTEM_RESET: &str = "/redfish/v1/Systems/system/Actions/ComputerSystem.Reset";
    pub const BMC_RESET: &str = "/redfish/v1/Managers/bmc/Actions/Manager.Reset";
    pub const TASKS: &str = "/redfish/v1/TaskService/Tasks";
}

/// OpenBMC-like: the root only answers with its slash, sessions through
/// `Links.Sessions`, the modern indicator property, reset values in an
/// ActionInfo, readings only in the chassis' sensor collection, virtual
/// media under the system, and a second manager and chassis listed before
/// the system's own.
pub fn openbmc_like() -> Fake {
    use a::*;
    let mut docs = BTreeMap::new();
    docs.insert(
        ROOT.to_owned(),
        json!({
            "@odata.id": "/redfish/v1",
            "RedfishVersion": "1.17.0",
            "Systems": link("/redfish/v1/Systems"),
            "Managers": link("/redfish/v1/Managers"),
            "Chassis": link("/redfish/v1/Chassis"),
            "SessionService": link("/redfish/v1/SessionService"),
            "Tasks": link("/redfish/v1/TaskService"),
            "Links": {"Sessions": link(SESSIONS)},
        }),
    );
    for (path, doc) in [
        collection("/redfish/v1/Systems", &[SYSTEM]),
        collection(
            "/redfish/v1/Managers",
            &["/redfish/v1/Managers/satellite", BMC],
        ),
        collection(
            "/redfish/v1/Chassis",
            &["/redfish/v1/Chassis/powersupply0", CHASSIS],
        ),
        collection(&format!("{SYSTEM}/VirtualMedia"), &[SLOT]),
        collection(
            &format!("{SYSTEM}/LogServices"),
            &["/redfish/v1/Systems/system/LogServices/EventLog"],
        ),
        collection(
            &format!("{BMC}/LogServices"),
            &["/redfish/v1/Managers/bmc/LogServices/Journal"],
        ),
        collection(
            &format!("{BMC}/EthernetInterfaces"),
            &["/redfish/v1/Managers/bmc/EthernetInterfaces/eth0"],
        ),
        collection(
            &format!("{CHASSIS}/Sensors"),
            &[
                "/redfish/v1/Chassis/chassis/Sensors/temperature_ambient",
                "/redfish/v1/Chassis/chassis/Sensors/fan_tach_fan0",
                "/redfish/v1/Chassis/chassis/Sensors/power_total",
                "/redfish/v1/Chassis/chassis/Sensors/fan_tach_fan7",
            ],
        ),
        collection(TASKS, &[]),
    ] {
        docs.insert(path, doc);
    }
    put(
        &mut docs,
        json!({
            "@odata.id": SYSTEM,
            "Manufacturer": "Example Open Systems",
            "Model": "Tree-A",
            "SerialNumber": "SN-A-001",
            "AssetTag": "rack 4",
            "HostName": "tree-a",
            "BiosVersion": "A.1.2",
            "PowerState": "On",
            "Status": {"Health": "OK", "HealthRollup": "Warning", "State": "Enabled"},
            "BootProgress": {"LastState": "OSRunning"},
            "LocationIndicatorActive": false,
            "Boot": {
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideTarget": "None",
                "BootSourceOverrideMode": "UEFI",
                "BootSourceOverrideTarget@Redfish.AllowableValues":
                    ["None", "Pxe", "Hdd", "Cd", "Diags", "BiosSetup", "Usb"],
            },
            "Actions": {"#ComputerSystem.Reset": {
                "target": SYSTEM_RESET,
                "@Redfish.ActionInfo": "/redfish/v1/Systems/system/ResetActionInfo",
            }},
            "Links": {"Chassis": [link(CHASSIS)], "ManagedBy": [link(BMC)]},
            "LogServices": link("/redfish/v1/Systems/system/LogServices"),
            "VirtualMedia": link("/redfish/v1/Systems/system/VirtualMedia"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Systems/system/ResetActionInfo",
            "Parameters": [{
                "Name": "ResetType",
                "Required": true,
                "AllowableValues": [
                    "On", "ForceOff", "ForceOn", "ForceRestart", "GracefulRestart",
                    "GracefulShutdown", "PowerCycle", "Nmi"
                ],
            }],
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/satellite",
            "FirmwareVersion": "not-the-bmc",
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": BMC,
            "FirmwareVersion": "2.14.0",
            "DateTime": "2026-11-24T10:00:00+00:00",
            "EthernetInterfaces": link("/redfish/v1/Managers/bmc/EthernetInterfaces"),
            "LogServices": link("/redfish/v1/Managers/bmc/LogServices"),
            "Actions": {"#Manager.Reset": {
                "target": BMC_RESET,
                "ResetType@Redfish.AllowableValues": ["GracefulRestart", "ForceRestart"],
            }},
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/bmc/EthernetInterfaces/eth0",
            "MACAddress": "02:00:00:AA:00:01",
        }),
    );
    put(
        &mut docs,
        json!({"@odata.id": "/redfish/v1/Chassis/powersupply0", "SerialNumber": "not-the-chassis"}),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": CHASSIS,
            "SerialNumber": "CH-A-9",
            "Sensors": link("/redfish/v1/Chassis/chassis/Sensors"),
        }),
    );
    for (id, name, kind, reading, unit, state) in [
        (
            "temperature_ambient",
            "Ambient",
            "Temperature",
            json!(23.5),
            "Cel",
            "Enabled",
        ),
        (
            "fan_tach_fan0",
            "Fan 0",
            "Rotational",
            json!(8040),
            "RPM",
            "Enabled",
        ),
        (
            "power_total",
            "Total power",
            "Power",
            json!(212.0),
            "W",
            "Enabled",
        ),
        (
            "fan_tach_fan7",
            "Fan 7",
            "Rotational",
            Value::Null,
            "RPM",
            "Absent",
        ),
    ] {
        put(
            &mut docs,
            json!({
                "@odata.id": format!("/redfish/v1/Chassis/chassis/Sensors/{id}"),
                "Id": id,
                "Name": name,
                "ReadingType": kind,
                "Reading": reading,
                "ReadingUnits": unit,
                "Status": {"Health": "OK", "State": state},
            }),
        );
    }
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Systems/system/LogServices/EventLog",
            "Name": "Event Log",
            "Entries": link("/redfish/v1/Systems/system/LogServices/EventLog/Entries"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Systems/system/LogServices/EventLog/Entries",
            "Members": [
                {"Id": "1", "Created": "2026-11-20T08:00:00+00:00", "Severity": "Critical",
                 "MessageId": "OpenBMC.0.1.PowerSupplyFailed"},
                {"Id": "2", "Created": "2026-11-20T08:05:00+00:00", "Severity": "OK",
                 "Message": "Host started"},
            ],
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/bmc/LogServices/Journal",
            "Name": "BMC Journal",
            "Entries": link("/redfish/v1/Managers/bmc/LogServices/Journal/Entries"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/bmc/LogServices/Journal/Entries",
            "Members": [{"Id": "j1", "Severity": "OK", "Message": "service started"}],
        }),
    );
    put(
        &mut docs,
        json!({"@odata.id": "/redfish/v1/TaskService", "Tasks": link(TASKS)}),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": SLOT,
            "MediaTypes": ["CD", "USBStick"],
            "Inserted": false,
            "Image": null,
            "Actions": {
                "#VirtualMedia.InsertMedia":
                    {"target": format!("{SLOT}/Actions/VirtualMedia.InsertMedia")},
                "#VirtualMedia.EjectMedia":
                    {"target": format!("{SLOT}/Actions/VirtualMedia.EjectMedia")},
            },
        }),
    );
    Fake {
        docs,
        sessions: Some(SESSIONS.to_owned()),
        root_needs_slash: true,
        ..Fake::default()
    }
}

pub mod b {
    //! iLO-like tree. Every id carries a trailing slash; the fake stores
    //! documents without it.
    pub const SYSTEM: &str = "/redfish/v1/Systems/1";
    pub const MANAGER: &str = "/redfish/v1/Managers/1";
    pub const CHASSIS: &str = "/redfish/v1/Chassis/1";
    pub const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";
    pub const FLOPPY: &str = "/redfish/v1/Managers/1/VirtualMedia/1";
    pub const CD: &str = "/redfish/v1/Managers/1/VirtualMedia/2";
    pub const SYSTEM_RESET: &str = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset";
    pub const MANAGER_RESET: &str = "/redfish/v1/Managers/1/Actions/Manager.Reset";
    pub const IML: &str = "/redfish/v1/Systems/1/LogServices/IML/Entries";
}

/// iLO-like: trailing slashes everywhere, a wrong password answered 400,
/// PATCH only with `If-Match`, the older indicator property, virtual media
/// under the manager with a strict InsertMedia, a paged log, a BMC restart
/// action that names no types, and no task service.
pub fn ilo_like() -> Fake {
    use b::*;
    let slot = |path: &str, types: &[&str]| {
        json!({
            "@odata.id": format!("{path}/"),
            "MediaTypes": types,
            "Inserted": false,
            "Image": "",
            "Actions": {
                "#VirtualMedia.InsertMedia":
                    {"target": format!("{path}/Actions/VirtualMedia.InsertMedia/")},
                "#VirtualMedia.EjectMedia":
                    {"target": format!("{path}/Actions/VirtualMedia.EjectMedia/")},
            },
        })
    };
    let mut docs = BTreeMap::new();
    docs.insert(
        ROOT.to_owned(),
        json!({
            "@odata.id": "/redfish/v1/",
            "RedfishVersion": "1.6.0",
            "Systems": link("/redfish/v1/Systems/"),
            "Managers": link("/redfish/v1/Managers/"),
            "Chassis": link("/redfish/v1/Chassis/"),
            "SessionService": link("/redfish/v1/SessionService/"),
            "Links": {"Sessions": link("/redfish/v1/SessionService/Sessions/")},
        }),
    );
    for (path, doc) in [
        collection("/redfish/v1/Systems/", &["/redfish/v1/Systems/1/"]),
        collection("/redfish/v1/Managers/", &["/redfish/v1/Managers/1/"]),
        collection("/redfish/v1/Chassis/", &["/redfish/v1/Chassis/1/"]),
        collection(
            "/redfish/v1/Managers/1/VirtualMedia/",
            &[
                "/redfish/v1/Managers/1/VirtualMedia/1/",
                "/redfish/v1/Managers/1/VirtualMedia/2/",
            ],
        ),
        collection(
            "/redfish/v1/Systems/1/LogServices/",
            &["/redfish/v1/Systems/1/LogServices/IML/"],
        ),
        collection(
            "/redfish/v1/Managers/1/LogServices/",
            &["/redfish/v1/Managers/1/LogServices/IEL/"],
        ),
        collection(
            "/redfish/v1/Managers/1/EthernetInterfaces/",
            &["/redfish/v1/Managers/1/EthernetInterfaces/1/"],
        ),
        collection(
            "/redfish/v1/Systems/1/EthernetInterfaces/",
            &[
                "/redfish/v1/Systems/1/EthernetInterfaces/1/",
                "/redfish/v1/Systems/1/EthernetInterfaces/2/",
            ],
        ),
    ] {
        docs.insert(path, doc);
    }
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Systems/1/",
            "Manufacturer": "Example Enterprise",
            "Model": "Tree-B Gen10",
            "SerialNumber": "SN-B-777",
            "BiosVersion": "U30 v2.90",
            "PowerState": "Off",
            "Status": {"Health": "OK", "State": "Enabled"},
            "IndicatorLED": "Off",
            "Boot": {
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideTarget": "None",
                "BootSourceOverrideMode": "UEFI",
                "BootSourceOverrideTarget@Redfish.AllowableValues":
                    ["None", "Cd", "Hdd", "Usb", "Utilities", "Diags", "BiosSetup", "Pxe"],
            },
            "Actions": {"#ComputerSystem.Reset": {
                "target": "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset/",
                "ResetType@Redfish.AllowableValues":
                    ["On", "ForceOff", "ForceRestart", "Nmi", "PushPowerButton"],
            }},
            "LogServices": link("/redfish/v1/Systems/1/LogServices/"),
            "EthernetInterfaces": link("/redfish/v1/Systems/1/EthernetInterfaces/"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/1/",
            "FirmwareVersion": "Tree-B BMC 2.44",
            "DateTime": "2026-11-24T10:00:00Z",
            "EthernetInterfaces": link("/redfish/v1/Managers/1/EthernetInterfaces/"),
            "LogServices": link("/redfish/v1/Managers/1/LogServices/"),
            "VirtualMedia": link("/redfish/v1/Managers/1/VirtualMedia/"),
            "Actions": {"#Manager.Reset": {
                "target": "/redfish/v1/Managers/1/Actions/Manager.Reset/",
            }},
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/1/",
            "PermanentMACAddress": "02:00:00:BB:00:01",
            "MACAddress": "02:00:00:BB:00:01",
        }),
    );
    for (n, mac) in [(1, "02:00:00:BB:10:01"), (2, "02:00:00:BB:10:02")] {
        put(
            &mut docs,
            json!({
                "@odata.id": format!("/redfish/v1/Systems/1/EthernetInterfaces/{n}/"),
                "MACAddress": mac,
            }),
        );
    }
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Chassis/1/",
            "SerialNumber": "CH-B-5",
            "Thermal": link("/redfish/v1/Chassis/1/Thermal/"),
            "Power": link("/redfish/v1/Chassis/1/Power/"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Chassis/1/Thermal/",
            "Temperatures": [
                {"Name": "01-Inlet Ambient", "ReadingCelsius": 21,
                 "Status": {"Health": "OK", "State": "Enabled"}},
                {"Name": "02-CPU 2", "ReadingCelsius": 0, "Status": {"State": "Absent"}},
            ],
            "Fans": [
                {"Name": "Fan 1", "Reading": 14, "ReadingUnits": "Percent",
                 "Status": {"Health": "OK", "State": "Enabled"}},
            ],
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Chassis/1/Power/",
            "PowerControl": [{"Name": "System", "PowerConsumedWatts": 96}],
            "PowerSupplies": [
                {"Name": "PSU 1", "LastPowerOutputWatts": 48,
                 "Status": {"Health": "Critical", "State": "Enabled"}},
            ],
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Systems/1/LogServices/IML/",
            "Name": "Integrated Management Log",
            "Entries": link("/redfish/v1/Systems/1/LogServices/IML/Entries/"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Systems/1/LogServices/IML/Entries/",
            "Members": [
                {"Id": "1", "Created": "2026-01-01T00:00:00Z", "Severity": "OK",
                 "Message": "IML cleared"},
                {"Id": "2", "Created": "2026-01-02T00:00:00Z", "Severity": "Warning",
                 "Message": "Fan degraded"},
            ],
            "Members@odata.nextLink": "/redfish/v1/Systems/1/LogServices/IML/Entries/?$skip=2",
        }),
    );
    docs.insert(
        format!("{IML}?$skip=2"),
        json!({
            "@odata.id": "/redfish/v1/Systems/1/LogServices/IML/Entries/",
            "Members": [
                {"Id": "3", "Created": "2026-01-03T00:00:00Z", "Severity": "Critical",
                 "Message": "Power supply failed"},
            ],
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/1/LogServices/IEL/",
            "Name": "BMC Event Log",
            "Entries": link("/redfish/v1/Managers/1/LogServices/IEL/Entries/"),
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": "/redfish/v1/Managers/1/LogServices/IEL/Entries/",
            "Members": [{"Id": "1", "Severity": "OK", "Message": "Browser login"}],
        }),
    );
    put(&mut docs, slot(FLOPPY, &["Floppy", "USBStick"]));
    put(&mut docs, slot(CD, &["CD", "DVD"]));
    Fake {
        docs,
        sessions: Some(SESSIONS.to_owned()),
        slash: true,
        wrong_password_is_400: true,
        etag_required: true,
        strict_insert: true,
        ..Fake::default()
    }
}

pub mod c {
    pub const SYSTEM: &str = "/redfish/v1/Systems/Self";
}

/// Minimal: a root with a version and one system. No session service (HTTP
/// Basic only), no manager, no chassis, no actions, no boot object, no
/// indicator, no logs, no virtual media.
pub fn minimal() -> Fake {
    let mut docs = BTreeMap::new();
    docs.insert(
        ROOT.to_owned(),
        json!({
            "@odata.id": "/redfish/v1/",
            "RedfishVersion": "1.0.0",
            "Systems": link("/redfish/v1/Systems"),
        }),
    );
    let (path, doc) = collection("/redfish/v1/Systems", &[c::SYSTEM]);
    docs.insert(path, doc);
    put(
        &mut docs,
        json!({
            "@odata.id": c::SYSTEM,
            "Model": "Tree-C",
            "PowerState": "On",
            "Status": {"Health": "OK"},
        }),
    );
    Fake {
        docs,
        ..Fake::default()
    }
}

/// Hands out one fixed URL and tells whether it is still published.
#[derive(Default)]
pub struct Shelf {
    pub published: Arc<AtomicBool>,
    pub calls: AtomicUsize,
}

struct Withdraw(Arc<AtomicBool>);

impl Drop for Withdraw {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Publisher for Shelf {
    fn publish(&self, _path: &Path, _bmc_host: &str) -> Result<Published, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.published.store(true, Ordering::SeqCst);
        Ok(Published {
            url: URL.to_owned(),
            guard: Box::new(Withdraw(self.published.clone())),
        })
    }
}

impl Shelf {
    pub fn is_published(&self) -> bool {
        self.published.load(Ordering::SeqCst)
    }
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

pub fn request(shelf: &Arc<Shelf>) -> MediaRequest {
    MediaRequest::Local {
        image: "/nowhere/image.iso".into(),
        publisher: shelf.clone(),
    }
}
