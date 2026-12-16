//! ISO mount through Redfish virtual media against a fake BMC over real TLS.
//!
//! Assertions are on what the fake received and holds, not on what the
//! client returns. Insert and eject each have a twin in which the BMC says
//! 2xx and changes nothing: that must come back as an error.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bmcview_driver_api::{
    Credentials, Error, ErrorKind, MediaRequest, MediaState, Published, Publisher,
};
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use bmcview_kit::{redfish_media, redfish_ops};
use serde_json::{Value, json};

const PASSWORD: &str = "correct-horse";
const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";
const MEDIA: &str = "/redfish/v1/Managers/1/VirtualMedia";
const URL: &str = "http://192.0.2.10:8000/abc/image.iso";
const FOREIGN: &str = "http://192.0.2.99/other.iso";

#[derive(Default)]
struct Fake {
    docs: BTreeMap<String, Value>,
    /// method, path, body — logins excluded from the body.
    seen: Vec<(String, String, Value)>,
    open_sessions: usize,
    ignore_insert: bool,
    ignore_eject: bool,
}

type S = Arc<Mutex<Fake>>;

impl Fake {
    fn posts(&self, suffix: &str) -> Vec<(String, Value)> {
        self.seen
            .iter()
            .filter(|(m, p, _)| m == "POST" && p.ends_with(suffix))
            .map(|(_, p, b)| (p.clone(), b.clone()))
            .collect()
    }
    fn slot(&self, n: u8) -> &Value {
        &self.docs[&format!("{MEDIA}/CD{n}")]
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
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let kept = if path == SESSIONS {
        Value::Null
    } else {
        body.clone()
    };
    f.seen.push((method.to_string(), path.clone(), kept));
    if method == Method::POST && path == SESSIONS {
        if body["Password"] != PASSWORD {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        f.open_sessions += 1;
        return (
            StatusCode::CREATED,
            [
                ("X-Auth-Token", "tok"),
                ("Location", "/redfish/v1/SessionService/Sessions/1"),
            ],
            "{}",
        )
            .into_response();
    }
    if path != "/redfish/v1" && headers.get("X-Auth-Token").is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method == Method::DELETE && path.starts_with(SESSIONS) {
        f.open_sessions -= 1;
        return StatusCode::NO_CONTENT.into_response();
    }
    if method == Method::POST {
        let Some((slot, action)) = path.split_once("/Actions/VirtualMedia.") else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let (ignore_insert, ignore_eject) = (f.ignore_insert, f.ignore_eject);
        let Some(doc) = f.docs.get_mut(slot) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        match action {
            "InsertMedia" if !ignore_insert => {
                doc["Image"] = body["Image"].clone();
                doc["Inserted"] = json!(true);
            }
            "EjectMedia" if !ignore_eject => {
                doc["Image"] = Value::Null;
                doc["Inserted"] = json!(false);
            }
            _ => {}
        }
        return StatusCode::NO_CONTENT.into_response();
    }
    match f.docs.get(&path) {
        Some(doc) if method == Method::GET => axum::Json(doc.clone()).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn slot(n: u8, types: &[&str], image: Option<&str>) -> (String, Value) {
    let path = format!("{MEDIA}/CD{n}");
    let doc = json!({
        "MediaTypes": types,
        "Inserted": image.is_some(),
        "Image": image,
        "Actions": {
            "#VirtualMedia.InsertMedia": {"target": format!("{path}/Actions/VirtualMedia.InsertMedia")},
            "#VirtualMedia.EjectMedia": {"target": format!("{path}/Actions/VirtualMedia.EjectMedia")}
        }
    });
    (path, doc)
}

async fn fake(slots: Vec<(String, Value)>) -> (FakeBmc, S) {
    let mut f = Fake::default();
    let mut put = |k: &str, v: Value| {
        f.docs.insert(k.to_owned(), v);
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
        json!({"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]}),
    );
    put(
        "/redfish/v1/Managers",
        json!({"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]}),
    );
    put(
        "/redfish/v1/Systems/1",
        json!({"LogServices": {"@odata.id": "/redfish/v1/Systems/1/LogServices"}}),
    );
    put(
        "/redfish/v1/Managers/1",
        json!({
            "VirtualMedia": {"@odata.id": MEDIA},
            "LogServices": {"@odata.id": "/redfish/v1/Managers/1/LogServices"}
        }),
    );
    let members: Vec<Value> = slots.iter().map(|(p, _)| json!({"@odata.id": p})).collect();
    put(MEDIA, json!({"Members": members}));
    for (p, d) in slots {
        put(&p, d);
    }
    let state = Arc::new(Mutex::new(f));
    let router = Router::new().fallback(handle).with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

/// Hands out one fixed URL and tells whether it is still published.
#[derive(Default)]
struct Shelf {
    published: Arc<AtomicBool>,
    calls: AtomicUsize,
    asked_for: Mutex<String>,
}

struct Withdraw(Arc<AtomicBool>);

impl Drop for Withdraw {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Publisher for Shelf {
    fn publish(&self, _path: &Path, bmc_host: &str) -> Result<Published, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.asked_for.lock().unwrap() = bmc_host.to_owned();
        self.published.store(true, Ordering::SeqCst);
        Ok(Published {
            url: URL.to_owned(),
            guard: Box::new(Withdraw(self.published.clone())),
        })
    }
}

fn request(shelf: &Arc<Shelf>) -> MediaRequest {
    MediaRequest::Local {
        image: "/nowhere/image.iso".into(),
        publisher: shelf.clone(),
    }
}

fn creds() -> Credentials {
    Credentials::new("admin", PASSWORD)
}

#[tokio::test]
async fn mount_takes_the_free_slot_and_eject_empties_only_that_one() {
    let (bmc, state) = fake(vec![
        slot(1, &["CD", "DVD"], Some(FOREIGN)),
        slot(2, &["CD", "DVD"], None),
    ])
    .await;
    let shelf = Arc::new(Shelf::default());
    let media = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .unwrap();
    {
        let f = state.lock().unwrap();
        assert_eq!(
            f.posts("InsertMedia"),
            vec![(
                format!("{MEDIA}/CD2/Actions/VirtualMedia.InsertMedia"),
                json!({"Image": URL, "Inserted": true, "WriteProtected": true})
            )]
        );
        assert_eq!(f.slot(2)["Image"], URL);
        assert_eq!(f.slot(2)["Inserted"], true);
        assert_eq!(f.open_sessions, 1, "the session is held while mounted");
    }
    assert_eq!(*shelf.asked_for.lock().unwrap(), "localhost");
    assert!(shelf.published.load(Ordering::SeqCst));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(media.status.borrow().state, MediaState::Mounted);

    media.eject().await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.slot(2)["Inserted"], false);
    assert_eq!(f.posts("EjectMedia").len(), 1);
    assert!(f.posts("EjectMedia")[0].0.contains("/CD2/"));
    // The other user's media was never touched.
    assert_eq!(f.slot(1)["Image"], FOREIGN);
    assert!(
        !f.seen
            .iter()
            .any(|(m, p, _)| m == "POST" && p.contains("/CD1/"))
    );
    assert_eq!(f.open_sessions, 0, "logged out");
    assert!(!shelf.published.load(Ordering::SeqCst), "withdrawn");
    assert_eq!(shelf.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn insert_that_the_bmc_accepts_but_ignores_is_an_error() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = fake(vec![slot(1, &["CD"], None)]).await;
    state.lock().unwrap().ignore_insert = true;
    let shelf = Arc::new(Shelf::default());
    let err = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::Protocol);
    let f = state.lock().unwrap();
    assert_eq!(f.posts("InsertMedia").len(), 1, "asked once, not hammered");
    assert_eq!(f.open_sessions, 0);
    assert!(!shelf.published.load(Ordering::SeqCst));
}

#[tokio::test]
async fn eject_that_the_bmc_accepts_but_ignores_is_an_error() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = fake(vec![slot(1, &["CD"], None)]).await;
    let shelf = Arc::new(Shelf::default());
    let media = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .unwrap();
    state.lock().unwrap().ignore_eject = true;
    let err = media.eject().await.expect_err("still inserted");
    assert_eq!(err.kind, ErrorKind::Protocol);
    let f = state.lock().unwrap();
    assert_eq!(f.slot(1)["Inserted"], true);
    assert_eq!(f.posts("EjectMedia").len(), 1);
    assert_eq!(f.open_sessions, 0);
}

#[tokio::test]
async fn full_slots_are_busy_and_nothing_is_written() {
    let (bmc, state) = fake(vec![
        slot(1, &["CD"], Some(FOREIGN)),
        // Free, but cannot take a CD image.
        slot(2, &["USBStick"], None),
    ])
    .await;
    let shelf = Arc::new(Shelf::default());
    let err = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::Busy);
    let f = state.lock().unwrap();
    assert!(f.posts("Media").is_empty());
    assert_eq!(shelf.calls.load(Ordering::SeqCst), 0, "nothing published");
    assert_eq!(f.open_sessions, 0);
}

#[tokio::test]
async fn no_slots_means_switched_off() {
    let (bmc, state) = fake(vec![]).await;
    let shelf = Arc::new(Shelf::default());
    let err = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::DisabledOnBmc);
    assert_eq!(state.lock().unwrap().open_sessions, 0);
}

#[tokio::test]
async fn media_somebody_else_put_in_our_slot_is_not_ejected() {
    let (bmc, state) = fake(vec![slot(1, &["CD"], None)]).await;
    let shelf = Arc::new(Shelf::default());
    let media = redfish_media::mount(&bmc.target(), &creds(), request(&shelf))
        .await
        .unwrap();
    state
        .lock()
        .unwrap()
        .docs
        .get_mut(&format!("{MEDIA}/CD1"))
        .unwrap()["Image"] = json!(FOREIGN);
    media.eject().await.unwrap();
    let f = state.lock().unwrap();
    assert!(f.posts("EjectMedia").is_empty());
    assert_eq!(f.slot(1)["Image"], FOREIGN);
    assert_eq!(f.open_sessions, 0);
}

#[tokio::test]
async fn wrong_password_is_tried_once_and_nothing_is_published() {
    let (bmc, state) = fake(vec![slot(1, &["CD"], None)]).await;
    let shelf = Arc::new(Shelf::default());
    let bad = Credentials::new("admin", "wrong-battery");
    let err = redfish_media::mount(&bmc.target(), &bad, request(&shelf))
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    let f = state.lock().unwrap();
    assert_eq!(
        f.seen
            .iter()
            .filter(|(m, p, _)| m == "POST" && p == SESSIONS)
            .count(),
        1
    );
    assert_eq!(shelf.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_empty_first_log_does_not_hide_the_logs_after_it() {
    // Seen live: the system's log was empty, the manager's logs were not,
    // and the first page said "the log is empty".
    let (bmc, state) = fake(vec![]).await;
    {
        let mut f = state.lock().unwrap();
        let mut put = |k: &str, v: Value| {
            f.docs.insert(k.to_owned(), v);
        };
        let bios = "/redfish/v1/Systems/1/LogServices/Bios";
        let sel = "/redfish/v1/Managers/1/LogServices/Sel";
        put(
            "/redfish/v1/Systems/1/LogServices",
            json!({"Members": [{"@odata.id": bios}]}),
        );
        put(
            "/redfish/v1/Managers/1/LogServices",
            json!({"Members": [{"@odata.id": sel}]}),
        );
        put(
            bios,
            json!({"Name": "Bios", "Entries": {"@odata.id": format!("{bios}/Entries")}}),
        );
        put(
            sel,
            json!({"Name": "Sel", "Entries": {"@odata.id": format!("{sel}/Entries")}}),
        );
        put(&format!("{bios}/Entries"), json!({"Members": []}));
        put(
            &format!("{sel}/Entries"),
            json!({"Members": [{"Id": "1", "Message": "fan failed"}]}),
        );
    }
    let first = redfish_ops::event_log(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    assert_eq!(first.entries.len(), 1);
    assert_eq!(first.entries[0].message, "fan failed");
    assert_eq!(first.entries[0].log, "Sel");
    assert_eq!(first.next, None);
    assert_eq!(state.lock().unwrap().open_sessions, 0);
}

#[tokio::test]
async fn event_log_cursor_walks_pages_and_then_the_next_log() {
    let (bmc, state) = fake(vec![]).await;
    {
        let mut f = state.lock().unwrap();
        let mut put = |k: &str, v: Value| {
            f.docs.insert(k.to_owned(), v);
        };
        let sel = "/redfish/v1/Systems/1/LogServices/Sel";
        let lc = "/redfish/v1/Managers/1/LogServices/Lc";
        put(
            "/redfish/v1/Systems/1/LogServices",
            json!({"Members": [{"@odata.id": sel}]}),
        );
        put(
            "/redfish/v1/Managers/1/LogServices",
            json!({"Members": [{"@odata.id": lc}]}),
        );
        put(
            sel,
            json!({"Name": "Sel", "Entries": {"@odata.id": format!("{sel}/Entries")}}),
        );
        put(
            lc,
            json!({"Name": "Lc", "Entries": {"@odata.id": format!("{lc}/Entries")}}),
        );
        put(
            &format!("{sel}/Entries"),
            json!({"Members": [{"Id": "2", "Message": "second"}],
                   "Members@odata.nextLink": format!("{sel}/Entries?$skip=1")}),
        );
        put(
            &format!("{lc}/Entries"),
            json!({"Members": [{"Id": "9", "Message": "lifecycle"}],
                   // A link out of the log must not be followed.
                   "Members@odata.nextLink": "/redfish/v1/Managers/1"}),
        );
    }
    let t = bmc.target();
    let first = redfish_ops::event_log(&t, &creds(), None).await.unwrap();
    assert_eq!(first.entries.len(), 1);
    assert_eq!(first.entries[0].message, "second");
    let cursor = first.next.expect("more");
    // The fake has no page behind the link: the walk reports that instead of
    // silently ending.
    assert!(cursor.starts_with("0|"), "{cursor}");
    let lifecycle = redfish_ops::event_log(&t, &creds(), Some("1|"))
        .await
        .unwrap();
    assert_eq!(lifecycle.entries[0].message, "lifecycle");
    assert_eq!(lifecycle.next, None, "nothing after the last log");
    for bad in [
        "x",
        "7|",
        "0|/redfish/v1/Managers/1",
        "1|/redfish/v1/Systems/1/LogServices/Sel/Entries",
    ] {
        let r = redfish_ops::event_log(&t, &creds(), Some(bad)).await;
        assert!(r.is_err(), "{bad}: {r:?}");
    }
    let f = state.lock().unwrap();
    assert_eq!(f.open_sessions, 0, "every call logs out");
    assert!(
        !f.seen
            .iter()
            .any(|(m, _, _)| m != "GET" && m != "POST" && m != "DELETE")
    );
}
