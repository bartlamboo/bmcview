//! The Redfish client against services that differ from the reference tree
//! the other Redfish tests use: where things hang, how a login is refused,
//! how a PATCH is conditioned, how a collection is paged.
//!
//! The fake is a document store over real TLS that records every request,
//! with a switch per difference. Assertions are on what it received and
//! holds.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bmcview_driver_api::{
    BootTarget, Credentials, Error, ErrorKind, MediaRequest, PowerAction, Published, Publisher,
    SensorKind,
};
use bmcview_kit::redfish::Redfish;
use bmcview_kit::redfish_media;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use serde_json::{Value, json};

const USER: &str = "operator";
const PASSWORD: &str = "correct-horse-battery";
const WRONG: &str = "tr0ub4dor-and-3";
const URL: &str = "http://192.0.2.10:8000/abc/image.iso";
const ROOT: &str = "/redfish/v1";
const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";
const SYSTEM: &str = "/redfish/v1/Systems/1";
const MANAGER: &str = "/redfish/v1/Managers/1";
const CHASSIS: &str = "/redfish/v1/Chassis/1";
const SLOT: &str = "/redfish/v1/Managers/1/VirtualMedia/CD";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    /// Without a trailing slash, with the query when there was one.
    path: String,
    /// The path exactly as it was asked for.
    raw: String,
    if_match: Option<String>,
    /// "basic", "token" or nothing.
    auth: Option<&'static str>,
    /// Never the login body.
    body: Value,
}

#[derive(Default)]
struct Fake {
    docs: BTreeMap<String, Value>,
    seen: Vec<Seen>,
    /// The collection a POST creates a session in. None: HTTP Basic only.
    sessions: Option<String>,
    /// Session locations carry a trailing slash.
    slash: bool,
    /// `/redfish/v1` without the slash is a redirect.
    root_needs_slash: bool,
    /// A wrong password is answered 400 with a vendor message (and, to be
    /// hostile, an echo of the request) instead of 401.
    wrong_password_is_400: bool,
    /// A wrong password is answered 400 with an error page, not Redfish.
    wrong_password_is_a_bare_400: bool,
    /// PATCH without `If-Match` is 428.
    etag_required: bool,
    /// No ETag header; the documents carry `@odata.etag` instead.
    etag_in_body: bool,
    /// The ETag changes on every read, so `If-Match` is always stale.
    volatile_etag: bool,
    /// InsertMedia refuses every parameter but `Image`.
    strict_insert: bool,
    /// Answer 2xx and change nothing.
    ignore_writes: bool,
    ignore_insert: bool,
    ignore_eject: bool,
    ignore_delete: bool,
    /// Every login is refused, 400, with this message id.
    login_refusal: Option<&'static str>,
    /// Message id sent along with an ignored PATCH.
    patch_note: Option<&'static str>,
    version: u64,
    /// (token, session path)
    tokens: Vec<(String, String)>,
    next_session: u32,
}

type S = Arc<Mutex<Fake>>;

impl Fake {
    fn count(&self, method: &str, path: &str) -> usize {
        self.seen
            .iter()
            .filter(|s| s.method == method && s.path == path)
            .count()
    }

    /// Every request that is not a read, the login and the logout of our own
    /// session excluded.
    fn writes(&self) -> Vec<&Seen> {
        let sessions = self.sessions.clone().unwrap_or_default();
        self.seen
            .iter()
            .filter(|s| s.method != "GET")
            .filter(|s| !(s.method == "POST" && s.path == sessions))
            .filter(|s| !(s.method == "DELETE" && s.auth_is_own_logout()))
            .collect()
    }

    fn logins(&self) -> usize {
        match &self.sessions {
            Some(p) => self.count("POST", p),
            None => 0,
        }
    }

    fn with_auth(&self, kind: &str) -> usize {
        self.seen.iter().filter(|s| s.auth == Some(kind)).count()
    }

    fn open_sessions(&self) -> usize {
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
    fn add_session(&mut self, user: &str, client: &str) -> String {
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
        if let Some(id) = f.login_refusal {
            return json_response(
                StatusCode::BAD_REQUEST,
                None,
                json!({"error": {"@Message.ExtendedInfo": [{"MessageId": id}]}}),
            );
        }
        if body["UserName"] != USER || body["Password"] != PASSWORD {
            if f.wrong_password_is_a_bare_400 {
                return (
                    StatusCode::BAD_REQUEST,
                    "<html><body><h2>Access Error: 400 -- Bad Request</h2></body></html>",
                )
                    .into_response();
            }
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
                // Resets are only recorded.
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

async fn start(mut fake: Fake, change: impl FnOnce(&mut Fake)) -> (FakeBmc, S) {
    fake.sync_sessions();
    change(&mut fake);
    let state: S = Arc::new(Mutex::new(fake));
    let bmc = FakeBmc::start(Router::new().fallback(handle).with_state(state.clone())).await;
    (bmc, state)
}

fn link(path: &str) -> Value {
    json!({"@odata.id": path})
}

fn put(docs: &mut BTreeMap<String, Value>, doc: Value) {
    let path = doc["@odata.id"]
        .as_str()
        .expect("a document with an id")
        .trim_end_matches('/')
        .to_owned();
    docs.insert(path, doc);
}

fn members(path: &str, of: &[&str]) -> Value {
    json!({"@odata.id": path, "Members": of.iter().map(|m| link(m)).collect::<Vec<_>>()})
}

/// One system, manager and chassis, sessions through `Links.Sessions`, one
/// CD slot under the manager.
fn tree() -> Fake {
    let mut docs = BTreeMap::new();
    put(
        &mut docs,
        json!({
            "@odata.id": ROOT,
            "RedfishVersion": "1.15.0",
            "Systems": link("/redfish/v1/Systems"),
            "Managers": link("/redfish/v1/Managers"),
            "Chassis": link("/redfish/v1/Chassis"),
            "SessionService": link("/redfish/v1/SessionService"),
            "Links": {"Sessions": link(SESSIONS)},
        }),
    );
    put(&mut docs, members("/redfish/v1/Systems", &[SYSTEM]));
    put(&mut docs, members("/redfish/v1/Managers", &[MANAGER]));
    put(&mut docs, members("/redfish/v1/Chassis", &[CHASSIS]));
    put(
        &mut docs,
        json!({
            "@odata.id": SYSTEM,
            "Model": "Variant",
            "PowerState": "Off",
            "Status": {"Health": "OK"},
            "IndicatorLED": "Off",
            "Boot": {
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideTarget": "None",
                "BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Cd", "Hdd"],
            },
            "Actions": {"#ComputerSystem.Reset": {
                "target": format!("{SYSTEM}/Actions/ComputerSystem.Reset"),
                "ResetType@Redfish.AllowableValues": ["On", "ForceOff"],
            }},
        }),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": MANAGER,
            "FirmwareVersion": "1.0",
            "VirtualMedia": link("/redfish/v1/Managers/1/VirtualMedia"),
        }),
    );
    put(
        &mut docs,
        json!({"@odata.id": CHASSIS, "SerialNumber": "CH-1"}),
    );
    put(
        &mut docs,
        members("/redfish/v1/Managers/1/VirtualMedia", &[SLOT]),
    );
    put(
        &mut docs,
        json!({
            "@odata.id": SLOT,
            "MediaTypes": ["CD"],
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
        ..Fake::default()
    }
}

fn creds() -> Credentials {
    Credentials::new(USER, PASSWORD)
}

async fn login(fake: Fake, change: impl FnOnce(&mut Fake)) -> (FakeBmc, S, Redfish) {
    let (bmc, state) = start(fake, change).await;
    let rf = Redfish::login(&bmc.target(), &creds()).await.unwrap();
    (bmc, state, rf)
}

async fn refused(fake: Fake, change: impl FnOnce(&mut Fake), password: &str) -> (S, Error) {
    let (bmc, state) = start(fake, change).await;
    let e = Redfish::login(&bmc.target(), &Credentials::new(USER, password))
        .await
        .err()
        .expect("a refused login");
    (state, e)
}

fn assert_clean(e: &Error) {
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains(WRONG), "{shown}");
    assert!(!shown.contains(PASSWORD), "{shown}");
}

// --------------------------------------------------------------- root, login

#[tokio::test]
async fn a_root_that_redirects_without_its_slash_is_read_with_it() {
    let (_bmc, state, rf) = login(tree(), |f| f.root_needs_slash = true).await;
    assert_eq!(rf.root()["RedfishVersion"], "1.15.0");
    rf.logout().await;
    let f = state.lock().unwrap();
    assert!(f.seen.iter().any(|s| s.raw == "/redfish/v1/"));
    assert_eq!(f.logins(), 1);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn a_session_is_created_without_links_sessions() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs
            .get_mut(ROOT)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("Links");
    })
    .await;
    assert!(rf.session_path().is_some());
    let listed = rf.sessions().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].current);
    rf.logout().await;
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.with_auth("basic"), 0);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn a_session_location_with_a_trailing_slash_is_ours_and_is_deleted() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.slash = true;
        f.add_session("someone", "192.0.2.7");
    })
    .await;
    let listed = rf.sessions().await.unwrap();
    assert_eq!(listed.len(), 2);
    let ours: Vec<_> = listed.iter().filter(|s| s.current).collect();
    assert_eq!(ours.len(), 1);
    assert_eq!(ours[0].user.as_deref(), Some(USER));
    rf.logout().await;
    // Ours is gone, the other one is untouched.
    let f = state.lock().unwrap();
    assert_eq!(f.open_sessions(), 0);
    assert_eq!(f.docs[SESSIONS]["Members"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_linked_session_service_that_is_not_there_means_basic_auth() {
    let basic = |f: &mut Fake| {
        f.sessions = None;
        f.docs
            .get_mut(ROOT)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("Links");
    };
    let (_bmc, state, rf) = login(tree(), basic).await;
    assert_eq!(rf.session_path(), None);
    assert_eq!(rf.system().await.unwrap().0, SYSTEM);
    {
        let f = state.lock().unwrap();
        assert_eq!(f.count("POST", SESSIONS), 1);
        assert!(f.with_auth("basic") >= 2);
    }
    let (state, e) = refused(tree(), basic, WRONG).await;
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    assert_eq!(state.lock().unwrap().with_auth("basic"), 1);
}

#[tokio::test]
async fn a_declared_session_collection_that_refuses_is_not_retried_with_basic() {
    // `Links.Sessions` is the service's own word: a 401 there is final.
    let (state, e) = refused(tree(), |_| {}, WRONG).await;
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.with_auth("basic"), 0);
}

#[tokio::test]
async fn a_wrong_password_answered_400_is_an_auth_failure_and_its_echo_is_not_shown() {
    let (state, e) = refused(tree(), |f| f.wrong_password_is_400 = true, WRONG).await;
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    // The registry name of what the BMC said is passed on.
    assert!(
        e.detail.contains("UnauthorizedLoginAttempt"),
        "{}",
        e.detail
    );
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.with_auth("basic"), 0);
}

/// Seen live on a 13th-generation BMC with firmware 2.50: a wrong password
/// gets an HTML error page with 400. The right one is still let in.
#[tokio::test]
async fn a_wrong_password_answered_with_a_bare_400_page_is_an_auth_failure() {
    let (state, e) = refused(tree(), |f| f.wrong_password_is_a_bare_400 = true, WRONG).await;
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    assert_eq!(state.lock().unwrap().logins(), 1);
    assert_eq!(state.lock().unwrap().with_auth("basic"), 0);

    let (_bmc, state, _rf) = login(tree(), |f| f.wrong_password_is_a_bare_400 = true).await;
    assert_eq!(state.lock().unwrap().logins(), 1);
}

#[tokio::test]
async fn a_full_session_table_is_reported_as_that() {
    let (state, e) = refused(
        tree(),
        |f| f.login_refusal = Some("Base.1.8.SessionLimitExceeded"),
        PASSWORD,
    )
    .await;
    assert_eq!(e.kind, ErrorKind::SessionLimit);
    assert_clean(&e);
    assert_eq!(state.lock().unwrap().logins(), 1);
}

#[tokio::test]
async fn a_400_login_refusal_that_names_no_credentials_is_not_an_auth_failure() {
    let (_state, e) = refused(
        tree(),
        |f| f.login_refusal = Some("Base.1.8.MalformedJSON"),
        PASSWORD,
    )
    .await;
    assert_eq!(e.kind, ErrorKind::Protocol);
}

// ------------------------------------------------------------- collections

#[tokio::test]
async fn a_paged_collection_is_read_to_its_end_but_not_beyond_itself() {
    let (_bmc, state, rf) = login(tree(), |f| {
        let c = "/redfish/v1/Chassis";
        f.docs.insert(
            c.into(),
            json!({
                "Members": [link("/redfish/v1/Chassis/1")],
                "Members@odata.nextLink": "/redfish/v1/Chassis?$skip=1",
            }),
        );
        f.docs.insert(
            format!("{c}?$skip=1"),
            json!({
                "Members": [link("/redfish/v1/Chassis/2"), link("/redfish/v1/Chassis/1")],
                "Members@odata.nextLink": "/redfish/v1/Systems",
            }),
        );
    })
    .await;
    let found = rf.members("/redfish/v1/Chassis").await.unwrap();
    assert_eq!(found, ["/redfish/v1/Chassis/1", "/redfish/v1/Chassis/2"]);
    let f = state.lock().unwrap();
    assert_eq!(f.count("GET", "/redfish/v1/Chassis?$skip=1"), 1);
    // The link out of the collection was not followed (the one read of the
    // systems would be a member lookup, and there was none yet).
    assert_eq!(f.count("GET", "/redfish/v1/Systems"), 0);
}

#[tokio::test]
async fn a_collection_whose_next_link_loops_ends() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs.insert(
            "/redfish/v1/Chassis".into(),
            json!({
                "Members": [link(CHASSIS)],
                "Members@odata.nextLink": "/redfish/v1/Chassis?$skip=0",
            }),
        );
        f.docs.insert(
            "/redfish/v1/Chassis?$skip=0".into(),
            json!({
                "Members": [link(CHASSIS)],
                "Members@odata.nextLink": "/redfish/v1/Chassis?$skip=0",
            }),
        );
    })
    .await;
    assert_eq!(rf.members("/redfish/v1/Chassis").await.unwrap(), [CHASSIS]);
    assert!(
        state
            .lock()
            .unwrap()
            .count("GET", "/redfish/v1/Chassis?$skip=0")
            <= 1
    );
}

#[tokio::test]
async fn the_systems_own_manager_and_chassis_are_used_not_the_first_listed() {
    let (_bmc, state, rf) = login(tree(), |f| {
        let other_m = "/redfish/v1/Managers/0";
        let other_c = "/redfish/v1/Chassis/0";
        f.docs.insert(
            "/redfish/v1/Managers".into(),
            members("/redfish/v1/Managers", &[other_m, MANAGER]),
        );
        f.docs.insert(
            "/redfish/v1/Chassis".into(),
            members("/redfish/v1/Chassis", &[other_c, CHASSIS]),
        );
        put(
            &mut f.docs,
            json!({"@odata.id": other_m, "FirmwareVersion": "other"}),
        );
        put(
            &mut f.docs,
            json!({"@odata.id": other_c, "SerialNumber": "other"}),
        );
        f.docs.get_mut(SYSTEM).unwrap()["Links"] =
            json!({"ManagedBy": [link(MANAGER)], "Chassis": [link(CHASSIS)]});
    })
    .await;
    let info = rf.system_info().await.unwrap();
    assert_eq!(info.bmc_firmware.as_deref(), Some("1.0"));
    assert_eq!(info.chassis_serial.as_deref(), Some("CH-1"));
    let f = state.lock().unwrap();
    assert_eq!(f.count("GET", "/redfish/v1/Managers/0"), 0);
    assert_eq!(f.count("GET", "/redfish/v1/Chassis/0"), 0);
}

// -------------------------------------------------------------------- PATCH

#[tokio::test]
async fn an_etag_only_in_the_document_goes_into_if_match() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.etag_in_body = true;
        f.etag_required = true;
        f.version = 12;
    })
    .await;
    rf.set_boot_once(BootTarget::Pxe).await.unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].if_match.as_deref(), Some("W/\"12\""));
    assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"], "Pxe");
}

#[tokio::test]
async fn a_precondition_failure_is_retried_once_without_the_condition() {
    let _clock = fast_clock(FAST);
    let (_bmc, state, rf) = login(tree(), |f| f.volatile_etag = true).await;
    rf.set_indicator(true).await.unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 2);
    assert!(writes[0].if_match.is_some());
    assert_eq!(writes[1].if_match, None);
    assert_eq!(f.docs[SYSTEM]["IndicatorLED"], "Lit");
}

#[tokio::test]
async fn a_precondition_failure_without_a_condition_is_not_retried() {
    // Stale every time AND required: the retry without the header is 428,
    // and that is the end of it.
    let (_bmc, state, rf) = login(tree(), |f| {
        f.volatile_etag = true;
        f.etag_required = true;
    })
    .await;
    assert!(rf.set_indicator(true).await.is_err());
    let f = state.lock().unwrap();
    assert_eq!(f.writes().len(), 2);
    assert_eq!(f.docs[SYSTEM]["IndicatorLED"], "Off");
}

#[tokio::test]
async fn what_the_bmc_says_about_an_ignored_patch_is_in_the_error() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.ignore_writes = true;
        f.patch_note = Some("Base.1.8.PropertyNotWritable");
    })
    .await;
    let said = rf
        .patch_reporting(SYSTEM, &json!({"IndicatorLED": "Lit"}))
        .await
        .unwrap();
    assert_eq!(said, ["Base.1.8.PropertyNotWritable"]);
    let e = rf.set_boot_once(BootTarget::Cd).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol);
    assert!(e.detail.contains("PropertyNotWritable"), "{}", e.detail);
    assert_eq!(
        state.lock().unwrap().docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"],
        "None"
    );
}

#[tokio::test]
async fn a_plain_success_message_is_not_reported() {
    let (_bmc, _state, rf) = login(tree(), |_| {}).await;
    let said = rf
        .patch_reporting(SYSTEM, &json!({"IndicatorLED": "Lit"}))
        .await
        .unwrap();
    assert!(said.is_empty(), "{said:?}");
}

// --------------------------------------------------------------- boot, power

#[tokio::test]
async fn a_system_without_the_override_properties_gets_no_patch() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs.get_mut(SYSTEM).unwrap()["Boot"] = json!({"BootOrder": ["Boot0001"]});
    })
    .await;
    let e = rf.set_boot_once(BootTarget::Pxe).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(state.lock().unwrap().writes().is_empty());
}

#[tokio::test]
async fn clearing_sends_no_target_the_bmc_does_not_list() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs.get_mut(SYSTEM).unwrap()["Boot"] = json!({
            "BootSourceOverrideEnabled": "Once",
            "BootSourceOverrideTarget": "Cd",
            "BootSourceOverrideTarget@Redfish.AllowableValues": ["Pxe", "Cd"],
        });
    })
    .await;
    rf.set_boot_once(BootTarget::None).await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(
        f.writes()[0].body,
        json!({"Boot": {"BootSourceOverrideEnabled": "Disabled"}})
    );
    assert_eq!(
        f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"],
        "Disabled"
    );
}

#[tokio::test]
async fn a_system_without_a_reset_action_is_sent_nothing() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs
            .get_mut(SYSTEM)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("Actions");
    })
    .await;
    let e = rf.reset(PowerAction::On).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(rf.system_info().await.unwrap().power_actions.is_empty());
    assert!(state.lock().unwrap().writes().is_empty());
}

#[tokio::test]
async fn on_is_sent_as_force_on_where_only_that_is_offered() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs.get_mut(SYSTEM).unwrap()["Actions"]["#ComputerSystem.Reset"]
            ["ResetType@Redfish.AllowableValues"] = json!(["ForceOn", "ForceOff"]);
    })
    .await;
    assert_eq!(
        rf.system_info().await.unwrap().power_actions,
        [PowerAction::On, PowerAction::ForceOff]
    );
    rf.reset(PowerAction::On).await.unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].body, json!({"ResetType": "ForceOn"}));
}

#[tokio::test]
async fn on_is_sent_as_on_where_both_are_offered() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.docs.get_mut(SYSTEM).unwrap()["Actions"]["#ComputerSystem.Reset"]
            ["ResetType@Redfish.AllowableValues"] = json!(["ForceOn", "On"]);
    })
    .await;
    rf.reset(PowerAction::On).await.unwrap();
    assert_eq!(
        state.lock().unwrap().writes()[0].body,
        json!({"ResetType": "On"})
    );
}

// ------------------------------------------------------- health, logs, lists

#[tokio::test]
async fn readings_come_from_the_sensor_collection_when_there_is_no_thermal_or_power() {
    let (_bmc, _state, rf) = login(tree(), |f| {
        let c = "/redfish/v1/Chassis/1/Sensors";
        f.docs.get_mut(CHASSIS).unwrap()["Sensors"] = link(c);
        let names = ["t", "f", "v", "h", "gone"];
        let paths: Vec<String> = names.iter().map(|n| format!("{c}/{n}")).collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        f.docs.insert(c.into(), members(c, &refs));
        for (n, kind, reading, unit, state) in [
            ("t", "Temperature", json!(40), "Cel", "Enabled"),
            ("f", "Rotational", json!(1200), "RPM", "Enabled"),
            ("v", "Voltage", json!(12.1), "V", "Enabled"),
            ("h", "Humidity", json!(30), "%", "Enabled"),
            ("gone", "Temperature", Value::Null, "Cel", "Absent"),
        ] {
            put(
                &mut f.docs,
                json!({
                    "@odata.id": format!("{c}/{n}"),
                    "Name": n,
                    "ReadingType": kind,
                    "Reading": reading,
                    "ReadingUnits": unit,
                    "Status": {"State": state, "Health": "OK"},
                }),
            );
        }
    })
    .await;
    let health = rf.health().await.unwrap();
    let seen: Vec<_> = health
        .sensors
        .iter()
        .map(|s| (s.name.as_str(), s.kind, s.reading, s.unit.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("t", SensorKind::Temperature, Some(40.0), "°C"),
            ("f", SensorKind::Fan, Some(1200.0), "RPM"),
            ("v", SensorKind::Voltage, Some(12.1), "V"),
            ("h", SensorKind::Other, Some(30.0), "%"),
        ]
    );
}

#[tokio::test]
async fn a_log_under_the_chassis_is_found_and_an_entry_without_text_shows_its_message_id() {
    let (_bmc, _state, rf) = login(tree(), |f| {
        let services = "/redfish/v1/Chassis/1/LogServices";
        let log = "/redfish/v1/Chassis/1/LogServices/Log";
        f.docs.get_mut(CHASSIS).unwrap()["LogServices"] = link(services);
        f.docs.insert(services.into(), members(services, &[log]));
        put(
            &mut f.docs,
            json!({"@odata.id": log, "Name": "Chassis log", "Entries": link(&format!("{log}/Entries"))}),
        );
        f.docs.insert(
            format!("{log}/Entries"),
            json!({"Members": [
                {"Id": "1", "MessageId": "Vendor.1.0.DoorOpened", "Message": "  "},
                {"Id": "2", "Message": "Door closed", "MessageId": "Vendor.1.0.DoorClosed"},
                {"Id": "3"},
            ]}),
        );
    })
    .await;
    let logs = rf.log_services().await.unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].0, "Chassis log");
    let page = rf.log_page(&logs[0].0, &logs[0].1).await.unwrap();
    let seen: Vec<_> = page
        .entries
        .iter()
        .map(|e| (e.id.as_str(), e.message.as_str()))
        .collect();
    assert_eq!(seen, [("1", "Vendor.1.0.DoorOpened"), ("2", "Door closed")]);
}

#[tokio::test]
async fn a_service_without_a_session_service_has_no_session_list() {
    let (_bmc, state, rf) = login(tree(), |f| {
        f.sessions = None;
        let root = f.docs.get_mut(ROOT).unwrap().as_object_mut().unwrap();
        root.remove("Links");
        root.remove("SessionService");
    })
    .await;
    let e = rf.sessions().await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    // Nothing was asked for at a path the service never named.
    assert_eq!(state.lock().unwrap().count("GET", SESSIONS), 0);
}

// -------------------------------------------------------------------- media

#[derive(Default)]
struct Shelf {
    calls: AtomicUsize,
}

impl Publisher for Shelf {
    fn publish(&self, _path: &Path, _bmc_host: &str) -> Result<Published, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Published {
            url: URL.to_owned(),
            guard: Box::new(()),
        })
    }
}

fn request(shelf: &Arc<Shelf>) -> MediaRequest {
    MediaRequest::Local {
        image: "/nowhere/image.iso".into(),
        publisher: shelf.clone(),
    }
}

#[tokio::test]
async fn an_insert_refused_for_its_optional_parameters_is_sent_again_with_the_image_alone() {
    let (bmc, state) = start(tree(), |f| f.strict_insert = true).await;
    let shelf = Arc::new(Shelf::default());
    let media = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .unwrap();
    {
        let f = state.lock().unwrap();
        let insert = format!("{SLOT}/Actions/VirtualMedia.InsertMedia");
        let sent: Vec<_> = f.seen.iter().filter(|s| s.path == insert).collect();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].body, json!({"Image": URL}));
        assert_eq!(f.docs[SLOT]["Image"], URL);
    }
    media.eject().await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.docs[SLOT]["Inserted"], false);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn an_insert_refused_for_another_reason_is_not_sent_again() {
    let (bmc, state) = start(tree(), |f| {
        // 404: the fake does not know the action target.
        f.docs.get_mut(SLOT).unwrap()["Actions"]["#VirtualMedia.InsertMedia"]["target"] =
            json!("/redfish/v1/Managers/1/Nowhere/Actions/VirtualMedia.InsertMedia");
    })
    .await;
    let shelf = Arc::new(Shelf::default());
    assert!(
        redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
            .await
            .is_err()
    );
    let f = state.lock().unwrap();
    assert_eq!(f.writes().len(), 1);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn cd_slots_without_the_insert_action_are_unsupported_and_nothing_is_published() {
    let (bmc, state) = start(tree(), |f| {
        f.docs
            .get_mut(SLOT)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("Actions");
    })
    .await;
    let shelf = Arc::new(Shelf::default());
    let e = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .err()
        .expect("no mount");
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert_eq!(shelf.calls.load(Ordering::SeqCst), 0);
    let f = state.lock().unwrap();
    assert!(f.writes().is_empty());
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn media_under_the_system_is_found_when_the_manager_has_none() {
    let (_bmc, _state, rf) = login(tree(), |f| {
        f.docs
            .get_mut(MANAGER)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("VirtualMedia");
        f.docs.get_mut(SYSTEM).unwrap()["VirtualMedia"] =
            link("/redfish/v1/Managers/1/VirtualMedia");
    })
    .await;
    let slots = rf.media_slots().await.unwrap();
    assert_eq!(slots.len(), 1);
    assert!(slots[0].takes_cd());
}

#[tokio::test]
async fn a_boot_override_kept_in_the_settings_object_is_written_and_read_there() {
    // Seen live on an AMI service: the system's Boot lists no targets, a
    // PATCH of it is refused ("moved to FutureState URI"), and the override
    // lives in the object `@Redfish.Settings` points at.
    const SETTINGS: &str = "/redfish/v1/Systems/1/SD";
    let (_bmc, state, rf) = login(tree(), |f| {
        let system = f.docs.get_mut(SYSTEM).unwrap();
        system["Boot"] = json!({
            "BootSourceOverrideEnabled": "Disabled",
            "BootSourceOverrideTarget": "None",
        });
        system["@Redfish.Settings"] = json!({"SettingsObject": {"@odata.id": SETTINGS}});
        f.docs.insert(
            SETTINGS.to_owned(),
            json!({"Boot": {
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideTarget": "None",
                "BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Cd"],
            }}),
        );
    })
    .await;
    assert_eq!(
        rf.boot_state().await.unwrap().allowed,
        vec![BootTarget::None, BootTarget::Pxe, BootTarget::Cd]
    );
    rf.set_boot_once(BootTarget::Cd).await.unwrap();
    assert_eq!(rf.boot_state().await.unwrap().pending, Some(BootTarget::Cd));
    {
        let f = state.lock().unwrap();
        assert_eq!(f.docs[SETTINGS]["Boot"]["BootSourceOverrideTarget"], "Cd");
        assert_eq!(
            f.docs[SETTINGS]["Boot"]["BootSourceOverrideEnabled"],
            "Once"
        );
        assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"], "None");
    }
    rf.set_boot_once(BootTarget::None).await.unwrap();
    assert_eq!(rf.boot_state().await.unwrap().pending, None);
}

#[tokio::test]
async fn an_override_on_a_uefi_host_names_uefi_where_the_bmc_would_pick_legacy() {
    // Seen live on an AMI service: the settings object's mode was unset and
    // became "Legacy" on the first write, on a host whose boot order is all
    // UEFI variables. The fake does the same.
    const SETTINGS: &str = "/redfish/v1/Systems/1/SD";
    let shape = |order: Value| {
        move |f: &mut Fake| {
            let system = f.docs.get_mut(SYSTEM).unwrap();
            system["Boot"] = json!({
                "BootOrder": order,
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideMode": null,
                "BootSourceOverrideTarget": "None",
            });
            system["@Redfish.Settings"] = json!({"SettingsObject": {"@odata.id": SETTINGS}});
            f.docs.insert(
                SETTINGS.to_owned(),
                json!({"Boot": {
                    "BootSourceOverrideEnabled": "Disabled",
                    "BootSourceOverrideMode": "Legacy",
                    "BootSourceOverrideMode@Redfish.AllowableValues": ["Legacy", "UEFI"],
                    "BootSourceOverrideTarget": "None",
                    "BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Cd"],
                }}),
            );
        }
    };
    let (_bmc, state, rf) = login(tree(), shape(json!(["Boot0001", "Boot000A"]))).await;
    rf.set_boot_once(BootTarget::Cd).await.unwrap();
    assert_eq!(
        state.lock().unwrap().docs[SETTINGS]["Boot"]["BootSourceOverrideMode"],
        "UEFI"
    );
    assert_eq!(rf.boot_state().await.unwrap().mode.as_deref(), Some("UEFI"));
    // Clearing does not touch the mode.
    rf.set_boot_once(BootTarget::None).await.unwrap();
    assert_eq!(state.lock().unwrap().writes().len(), 2);

    // The twin: no evidence of UEFI, so the mode is the BMC's business.
    let (_bmc, state, rf) = login(tree(), shape(json!(["Hdd", "Pxe"]))).await;
    rf.set_boot_once(BootTarget::Cd).await.unwrap();
    assert_eq!(
        state.lock().unwrap().docs[SETTINGS]["Boot"]["BootSourceOverrideMode"],
        "Legacy"
    );
}

#[tokio::test]
async fn a_boot_object_that_lists_no_targets_is_still_written_and_read_back() {
    // Seen live on an AMI service: the override properties, no
    // AllowableValues. What is offered is unknown; the BMC judges the write.
    let shape = |f: &mut Fake| {
        f.docs.get_mut(SYSTEM).unwrap()["Boot"] = json!({
            "BootSourceOverrideEnabled": "Disabled",
            "BootSourceOverrideMode": null,
            "BootSourceOverrideTarget": "None",
        });
    };
    let (_bmc, state, rf) = login(tree(), shape).await;
    assert!(rf.boot_state().await.unwrap().allowed.is_empty());
    rf.set_boot_once(BootTarget::Pxe).await.unwrap();
    {
        let f = state.lock().unwrap();
        assert_eq!(f.writes().len(), 1);
        assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"], "Once");
        assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"], "Pxe");
    }
    // And the twin: accepted, nothing changed.
    let (_bmc, state, rf) = login(tree(), |f| {
        shape(f);
        f.ignore_writes = true;
    })
    .await;
    let e = rf.set_boot_once(BootTarget::Pxe).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol);
    assert_eq!(
        state.lock().unwrap().docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"],
        "None"
    );
}
