//! The Redfish monitor (one session, repeated power reads) and the read-only
//! "Diagnose" against a fake BMC over real TLS. Every claim is checked on
//! what the fake received and on what it holds afterwards.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bmcview_driver_api::{Check, Credentials, ErrorKind, PowerState};
use bmcview_kit::redfish_monitor;
use bmcview_kit::testkit::FakeBmc;
use serde_json::{Value, json};

const PASSWORD: &str = "correct-horse";
const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";
const SYSTEM: &str = "/redfish/v1/Systems/1";
const MANAGER: &str = "/redfish/v1/Managers/1";
const MEDIA: &str = "/redfish/v1/Managers/1/VirtualMedia";

#[derive(Default)]
struct Fake {
    docs: BTreeMap<String, Value>,
    tokens: Vec<String>,
    /// Method and path of every request, in arrival order (one client, one
    /// request at a time).
    seen: Vec<(String, String)>,
    /// Requests that carried a token the fake never handed out.
    strangers: usize,
}

type S = Arc<Mutex<Fake>>;

impl Fake {
    fn count(&self, method: &str, path: &str) -> usize {
        self.seen
            .iter()
            .filter(|(m, p)| m == method && p == path)
            .count()
    }

    fn logins(&self) -> usize {
        self.count("POST", SESSIONS)
    }

    /// Everything that is not a GET, the login and the logout of the own
    /// session excepted.
    fn writes(&self) -> Vec<(String, String)> {
        self.seen
            .iter()
            .filter(|(m, p)| m != "GET" && !p.starts_with(SESSIONS))
            .cloned()
            .collect()
    }

    fn open_sessions(&self) -> usize {
        self.docs
            .keys()
            .filter(|k| k.starts_with(SESSIONS) && *k != SESSIONS)
            .count()
    }

    fn sync_sessions(&mut self) {
        let members: Vec<Value> = self
            .docs
            .keys()
            .filter(|k| k.starts_with(SESSIONS) && *k != SESSIONS)
            .map(|k| json!({"@odata.id": k}))
            .collect();
        self.docs
            .insert(SESSIONS.into(), json!({"Members": members}));
    }
}

async fn handle(
    State(state): State<S>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut f = state.lock().unwrap();
    let path = uri.path().trim_end_matches('/').to_owned();
    f.seen.push((method.to_string(), path.clone()));
    if method == Method::POST && path == SESSIONS {
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if body["Password"] != PASSWORD {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let n = f.tokens.len() + 1;
        let location = format!("{SESSIONS}/{n}");
        f.docs
            .insert(location.clone(), json!({"UserName": "admin"}));
        f.sync_sessions();
        let token = format!("tok-{n}");
        f.tokens.push(token.clone());
        return (
            StatusCode::CREATED,
            [("X-Auth-Token", token), ("Location", location)],
            "{}",
        )
            .into_response();
    }
    if path != "/redfish/v1" {
        let token = headers.get("X-Auth-Token").and_then(|v| v.to_str().ok());
        if !token.is_some_and(|t| f.tokens.iter().any(|x| x == t)) {
            f.strangers += 1;
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    match method {
        Method::GET => match f.docs.get(&path) {
            Some(doc) => axum::Json(doc.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        Method::DELETE => {
            if f.docs.remove(&path).is_none() {
                return StatusCode::NOT_FOUND.into_response();
            }
            f.sync_sessions();
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn base_docs() -> BTreeMap<String, Value> {
    let mut d = BTreeMap::new();
    let mut put = |k: &str, v: Value| {
        d.insert(k.to_owned(), v);
    };
    put(
        "/redfish/v1",
        json!({
            "Systems": {"@odata.id": "/redfish/v1/Systems"},
            "Managers": {"@odata.id": "/redfish/v1/Managers"},
            "Links": {"Sessions": {"@odata.id": SESSIONS}}
        }),
    );
    put(
        "/redfish/v1/Systems",
        json!({"Members": [{"@odata.id": SYSTEM}]}),
    );
    put(
        "/redfish/v1/Managers",
        json!({"Members": [{"@odata.id": MANAGER}]}),
    );
    put(SYSTEM, json!({"PowerState": "Off"}));
    put(MANAGER, json!({"VirtualMedia": {"@odata.id": MEDIA}}));
    put(
        MEDIA,
        json!({"Members": [{"@odata.id": format!("{MEDIA}/CD")}]}),
    );
    put(
        &format!("{MEDIA}/CD"),
        json!({"MediaTypes": ["CD", "DVD"], "Inserted": false}),
    );
    put(SESSIONS, json!({"Members": []}));
    d
}

async fn fake() -> (FakeBmc, S) {
    let state: S = Arc::new(Mutex::new(Fake {
        docs: base_docs(),
        ..Fake::default()
    }));
    let router = Router::new().fallback(handle).with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

fn creds(password: &str) -> Credentials {
    Credentials::new("admin", password)
}

fn set_power(state: &S, value: &str) {
    state
        .lock()
        .unwrap()
        .docs
        .insert(SYSTEM.into(), json!({"PowerState": value}));
}

#[tokio::test]
async fn a_monitor_logs_in_once_reads_the_power_state_each_time_and_logs_out_once() {
    let (bmc, state) = fake().await;
    let mut monitor = redfish_monitor::open(&bmc.target(), &creds(PASSWORD))
        .await
        .unwrap();
    assert_eq!(state.lock().unwrap().logins(), 1);
    assert_eq!(state.lock().unwrap().open_sessions(), 1);

    assert_eq!(monitor.power().await.unwrap(), PowerState::Off);
    assert_eq!(monitor.power().await.unwrap(), PowerState::Off);
    // The answer follows the BMC, not a remembered value.
    set_power(&state, "On");
    assert_eq!(monitor.power().await.unwrap(), PowerState::On);
    set_power(&state, "Mystery");
    assert_eq!(monitor.power().await.unwrap(), PowerState::Unknown);
    {
        let f = state.lock().unwrap();
        assert_eq!(f.count("GET", SYSTEM), 4, "{:?}", f.seen);
        assert_eq!(f.logins(), 1, "a read logged in again: {:?}", f.seen);
        assert_eq!(f.count("DELETE", &format!("{SESSIONS}/1")), 0);
        assert_eq!(f.open_sessions(), 1);
    }

    monitor.close().await;
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.count("DELETE", &format!("{SESSIONS}/1")), 1);
    assert_eq!(f.open_sessions(), 0, "the session is still on the BMC");
    assert_eq!(f.writes(), Vec::<(String, String)>::new());
    assert_eq!(f.strangers, 0);
    // Nothing but the login, reads and the logout.
    assert!(
        f.seen
            .iter()
            .all(|(m, p)| m == "GET" || p.starts_with(SESSIONS)),
        "{:?}",
        f.seen
    );
}

#[tokio::test]
async fn a_wrong_password_is_tried_once_and_opens_no_monitor() {
    let (bmc, state) = fake().await;
    let wrong = "wrong-Pw-5512";
    let error = match redfish_monitor::open(&bmc.target(), &creds(wrong)).await {
        Ok(_) => panic!("a monitor was opened with a wrong password"),
        Err(e) => e,
    };
    assert_eq!(error.kind, ErrorKind::AuthFailed);
    assert!(!error.detail.contains(wrong), "{}", error.detail);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1, "{:?}", f.seen);
    assert_eq!(f.open_sessions(), 0);
    // Only the open service root was read besides.
    assert!(
        f.seen
            .iter()
            .all(|(m, p)| (m == "GET" && p == "/redfish/v1") || (m == "POST" && p == SESSIONS)),
        "{:?}",
        f.seen
    );
}

#[tokio::test]
async fn diagnose_reads_sessions_and_media_on_one_session_and_writes_nothing() {
    let (bmc, state) = fake().await;
    let found = redfish_monitor::diagnose(&bmc.target(), &creds(PASSWORD))
        .await
        .unwrap();
    assert_eq!(found.sessions, Check::Passed);
    // Its own session is the only one.
    assert_eq!(found.session_count, Some(1));
    assert_eq!(found.media, Check::Passed);
    assert_eq!(found.console, Check::NotChecked);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1, "{:?}", f.seen);
    assert_eq!(f.count("DELETE", &format!("{SESSIONS}/1")), 1);
    assert_eq!(f.open_sessions(), 0);
    assert_eq!(f.writes(), Vec::<(String, String)>::new());
    assert_eq!(f.count("GET", &format!("{MEDIA}/CD")), 1);
    assert_eq!(f.count("GET", SESSIONS), 1);
}

#[tokio::test]
async fn diagnose_reports_a_held_media_slot_as_busy_without_touching_it() {
    let (bmc, state) = fake().await;
    state.lock().unwrap().docs.insert(
        format!("{MEDIA}/CD"),
        json!({"MediaTypes": ["CD"], "Inserted": true, "Image": "http://192.0.2.9/a.iso",
               "Actions": {"#VirtualMedia.EjectMedia": {"target": format!("{MEDIA}/CD/Actions/VirtualMedia.EjectMedia")}}}),
    );
    let found = redfish_monitor::diagnose(&bmc.target(), &creds(PASSWORD))
        .await
        .unwrap();
    match &found.media {
        Check::Failed(e) => assert_eq!(e.kind, ErrorKind::Busy),
        other => panic!("{other:?}"),
    }
    assert_eq!(found.sessions, Check::Passed);
    let f = state.lock().unwrap();
    assert_eq!(f.writes(), Vec::<(String, String)>::new());
    // The image is still in the slot.
    assert_eq!(f.docs[&format!("{MEDIA}/CD")]["Inserted"], json!(true));
    assert_eq!(f.logins(), 1);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn diagnose_says_not_checked_when_the_bmc_lists_no_media_slot() {
    let (bmc, state) = fake().await;
    state.lock().unwrap().docs.insert(MANAGER.into(), json!({}));
    let found = redfish_monitor::diagnose(&bmc.target(), &creds(PASSWORD))
        .await
        .unwrap();
    assert_eq!(found.media, Check::NotChecked);
    assert_eq!(found.sessions, Check::Passed);
    let f = state.lock().unwrap();
    assert_eq!(f.count("GET", MEDIA), 0);
    assert_eq!(f.writes(), Vec::<(String, String)>::new());
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn diagnose_with_a_wrong_password_is_one_login_and_an_error() {
    let (bmc, state) = fake().await;
    let error = redfish_monitor::diagnose(&bmc.target(), &creds("wrong-Pw-5512"))
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AuthFailed);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1, "{:?}", f.seen);
    assert_eq!(f.count("GET", SESSIONS), 0);
    assert_eq!(f.count("GET", MEDIA), 0);
}
