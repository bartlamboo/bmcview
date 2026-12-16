//! Redfish management functions against a fake BMC over real TLS.
//!
//! The fake is a small document store that records every request. Tests
//! assert on what the server received and on what it holds afterwards, not on
//! what the client returns. Every write also has a twin in which the server
//! answers 2xx without changing anything: that must be reported as a failure.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bmcview_driver_api::{
    BmcReset, BootTarget, Credentials, ErrorKind, Indicator, SensorKind, Severity, TaskCheck,
};
use bmcview_kit::redfish::Redfish;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use serde_json::{Value, json};

const PASSWORD: &str = "correct-horse";
const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";
const SYSTEM: &str = "/redfish/v1/Systems/1";
const CHASSIS: &str = "/redfish/v1/Chassis/1";
const MANAGER: &str = "/redfish/v1/Managers/1";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    if_match: Option<String>,
    body: Value,
}

#[derive(Default)]
struct Fake {
    docs: BTreeMap<String, Value>,
    version: u64,
    tokens: Vec<String>,
    seen: Vec<Seen>,
    /// Answer writes with 2xx but change nothing.
    ignore_writes: bool,
    /// Turn a requested one-time override into a permanent one.
    make_continuous: bool,
    /// Paths whose identify light shows a new value for one read and
    /// then falls back to off.
    light_lapses: Vec<String>,
    lapse_due: Option<String>,
}

type S = Arc<Mutex<Fake>>;

impl Fake {
    fn count(&self, method: &str, path: &str) -> usize {
        self.seen
            .iter()
            .filter(|s| s.method == method && s.path == path)
            .count()
    }

    fn writes(&self) -> Vec<&Seen> {
        self.seen
            .iter()
            .filter(|s| s.method != "GET" && s.path != SESSIONS)
            .collect()
    }

    fn etag(&self) -> String {
        format!("W/\"{}\"", self.version)
    }

    fn add_session(&mut self, user: &str) -> String {
        let n = self
            .docs
            .keys()
            .filter(|k| k.starts_with(SESSIONS) && *k != SESSIONS)
            .count()
            + 1;
        let path = format!("{SESSIONS}/{n}");
        self.docs.insert(
            path.clone(),
            json!({"UserName": user, "ClientOriginIPAddress": "192.0.2.7", "SessionType": "Redfish"}),
        );
        self.sync_sessions();
        path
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

fn merge(into: &mut Value, patch: &Value) {
    match (into, patch) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (a, b) => *a = b.clone(),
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
    f.seen.push(Seen {
        method: method.to_string(),
        path: path.clone(),
        if_match: headers
            .get("If-Match")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        // The login body holds the password; it is never kept.
        body: if path == SESSIONS {
            Value::Null
        } else {
            body.clone()
        },
    });
    if method == Method::POST && path == SESSIONS {
        if body["Password"] != PASSWORD {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let location = f.add_session("admin");
        let token = format!("tok-{}", f.tokens.len());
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
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    match method {
        Method::GET => {
            let Some(doc) = f.docs.get(&path).cloned() else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let answer = ([("ETag", f.etag())], axum::Json(doc)).into_response();
            if f.lapse_due.as_deref() == Some(path.as_str()) {
                f.lapse_due = None;
                f.docs.get_mut(&path).unwrap()["LocationIndicatorActive"] = json!(false);
                f.version += 1;
            }
            answer
        }
        Method::PATCH => {
            if !f.docs.contains_key(&path) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if headers.get("If-Match").and_then(|v| v.to_str().ok()) != Some(f.etag().as_str()) {
                return StatusCode::PRECONDITION_REQUIRED.into_response();
            }
            if !f.ignore_writes {
                let mut patch = body;
                if f.make_continuous
                    && patch.pointer("/Boot/BootSourceOverrideEnabled") == Some(&json!("Once"))
                {
                    patch["Boot"]["BootSourceOverrideEnabled"] = json!("Continuous");
                }
                if patch.get("LocationIndicatorActive").is_some() && f.light_lapses.contains(&path)
                {
                    f.lapse_due = Some(path.clone());
                }
                merge(f.docs.get_mut(&path).unwrap(), &patch);
                f.version += 1;
            }
            StatusCode::OK.into_response()
        }
        Method::DELETE => {
            if !f.docs.contains_key(&path) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if !f.ignore_writes {
                f.docs.remove(&path);
                f.sync_sessions();
                f.version += 1;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Method::POST => StatusCode::NO_CONTENT.into_response(),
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
            "Chassis": {"@odata.id": "/redfish/v1/Chassis"},
            "Tasks": {"@odata.id": "/redfish/v1/TaskService"},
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
    put(
        "/redfish/v1/Chassis",
        json!({"Members": [{"@odata.id": CHASSIS}]}),
    );
    put(
        SYSTEM,
        json!({
            "Manufacturer": "Example", "Model": "Box 1", "SerialNumber": "SYS1",
            "AssetTag": "rack-12", "HostName": "node7", "PowerState": "On",
            "Status": {"Health": "OK", "HealthRollup": "Warning"},
            "BootProgress": {"LastState": "OSRunning"},
            "LocationIndicatorActive": false,
            "Boot": {
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideTarget": "None",
                "BootSourceOverrideMode": "UEFI",
                "BootSourceOverrideTarget@Redfish.AllowableValues":
                    ["None", "Pxe", "Hdd", "BiosSetup", "Floppy"]
            },
            "EthernetInterfaces": {"@odata.id": "/redfish/v1/Systems/1/EthernetInterfaces"},
            "LogServices": {"@odata.id": "/redfish/v1/Systems/1/LogServices"}
        }),
    );
    put(
        "/redfish/v1/Systems/1/EthernetInterfaces",
        json!({"Members": [
            {"@odata.id": "/redfish/v1/Systems/1/EthernetInterfaces/1"},
            {"@odata.id": "/redfish/v1/Systems/1/EthernetInterfaces/2"}
        ]}),
    );
    put(
        "/redfish/v1/Systems/1/EthernetInterfaces/1",
        json!({"PermanentMACAddress": "AA:BB:CC:00:00:01", "MACAddress": "02:00:00:00:00:99"}),
    );
    put(
        "/redfish/v1/Systems/1/EthernetInterfaces/2",
        json!({"MACAddress": "AA:BB:CC:00:00:02"}),
    );
    put(
        "/redfish/v1/Systems/1/LogServices",
        json!({"Members": [{"@odata.id": "/redfish/v1/Systems/1/LogServices/Sel"}]}),
    );
    put(
        "/redfish/v1/Systems/1/LogServices/Sel",
        json!({"Name": "Event log",
               "Entries": {"@odata.id": "/redfish/v1/Systems/1/LogServices/Sel/Entries"}}),
    );
    put(
        "/redfish/v1/Systems/1/LogServices/Sel/Entries",
        json!({
            "Members": [
                {"Id": "9", "Created": "2025-01-01T00:00:09Z", "Severity": "Critical",
                 "Message": "PSU 2 lost input"},
                {"Id": "8", "Created": "2025-01-01T00:00:08Z", "Severity": "OK",
                 "Message": "Fan 3 inserted"},
                {"@odata.id": "/redfish/v1/Systems/1/LogServices/Sel/Entries/7"}
            ],
            "Members@odata.nextLink": "/redfish/v1/Systems/1/LogServices/Sel/Entries/page2"
        }),
    );
    put(
        "/redfish/v1/Systems/1/LogServices/Sel/Entries/page2",
        json!({"Members": [{"Id": "1", "Severity": "Warning", "Message": "Oldest"}]}),
    );
    put(
        CHASSIS,
        json!({
            "SerialNumber": "CH1",
            "Thermal": {"@odata.id": "/redfish/v1/Chassis/1/Thermal"},
            "Power": {"@odata.id": "/redfish/v1/Chassis/1/Power"}
        }),
    );
    put(
        "/redfish/v1/Chassis/1/Thermal",
        json!({
            "Temperatures": [
                {"Name": "CPU1", "ReadingCelsius": 71.5, "Status": {"Health": "Warning", "State": "Enabled"}},
                {"Name": "CPU2", "ReadingCelsius": null, "Status": {"State": "Absent"}}
            ],
            "Fans": [
                {"Name": "FAN1", "Reading": 8400, "ReadingUnits": "RPM", "Status": {"Health": "OK"}}
            ]
        }),
    );
    put(
        "/redfish/v1/Chassis/1/Power",
        json!({
            "PowerControl": [{"Name": "System", "PowerConsumedWatts": 312}],
            "PowerSupplies": [{"Name": "PSU1", "PowerInputWatts": 180, "Status": {"Health": "Critical"}}],
            "Voltages": [{"Name": "12V", "ReadingVolts": 12.1, "Status": {"Health": "OK"}}]
        }),
    );
    put(
        MANAGER,
        json!({
            "FirmwareVersion": "1.2.3", "DateTime": "2025-01-01T00:01:00Z",
            "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces"},
            "Actions": {"#Manager.Reset": {
                "target": "/redfish/v1/Managers/1/Actions/Manager.Reset",
                "ResetType@Redfish.AllowableValues": ["GracefulRestart"]
            }}
        }),
    );
    put(
        "/redfish/v1/Managers/1/EthernetInterfaces",
        json!({"Members": [{"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/1"}]}),
    );
    put(
        "/redfish/v1/Managers/1/EthernetInterfaces/1",
        json!({"MACAddress": "AA:BB:CC:00:00:FF"}),
    );
    put(
        "/redfish/v1/TaskService",
        json!({"Tasks": {"@odata.id": "/redfish/v1/TaskService/Tasks"}}),
    );
    put(
        "/redfish/v1/TaskService/Tasks",
        json!({"Members": [{"@odata.id": "/redfish/v1/TaskService/Tasks/1"}]}),
    );
    put(
        "/redfish/v1/TaskService/Tasks/1",
        json!({"TaskState": "Completed"}),
    );
    d
}

async fn start(change: impl FnOnce(&mut Fake)) -> (FakeBmc, S, Redfish) {
    let mut fake = Fake {
        docs: base_docs(),
        ..Fake::default()
    };
    fake.sync_sessions();
    change(&mut fake);
    let state: S = Arc::new(Mutex::new(fake));
    let bmc = FakeBmc::start(Router::new().fallback(handle).with_state(state.clone())).await;
    let rf = Redfish::login(&bmc.target(), &Credentials::new("admin", PASSWORD))
        .await
        .unwrap();
    (bmc, state, rf)
}

fn boot(state: &S) -> (Value, Value) {
    let f = state.lock().unwrap();
    let b = &f.docs[SYSTEM]["Boot"];
    (
        b["BootSourceOverrideEnabled"].clone(),
        b["BootSourceOverrideTarget"].clone(),
    )
}

#[tokio::test]
async fn boot_once_is_sent_with_etag_and_read_back() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let before = rf.boot_state().await.unwrap();
    assert_eq!(
        before.allowed,
        vec![
            BootTarget::None,
            BootTarget::Pxe,
            BootTarget::Hdd,
            BootTarget::BiosSetup
        ]
    );
    assert_eq!(before.pending, None);
    assert_eq!(before.mode.as_deref(), Some("UEFI"));

    rf.set_boot_once(BootTarget::Pxe).await.unwrap();
    {
        let f = state.lock().unwrap();
        let writes = f.writes();
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert_eq!(writes[0].method, "PATCH");
        assert_eq!(writes[0].path, SYSTEM);
        assert_eq!(writes[0].if_match.as_deref(), Some("W/\"0\""));
        assert_eq!(
            writes[0].body,
            json!({"Boot": {"BootSourceOverrideEnabled": "Once",
                            "BootSourceOverrideTarget": "Pxe"}})
        );
    }
    assert_eq!(boot(&state), (json!("Once"), json!("Pxe")));
    let after = rf.boot_state().await.unwrap();
    assert_eq!(after.pending, Some(BootTarget::Pxe));
    assert!(!after.continuous);

    rf.set_boot_once(BootTarget::None).await.unwrap();
    assert_eq!(boot(&state), (json!("Disabled"), json!("None")));
    let f = state.lock().unwrap();
    assert_eq!(
        f.writes()[1].body,
        json!({"Boot": {"BootSourceOverrideEnabled": "Disabled",
                        "BootSourceOverrideTarget": "None"}})
    );
    // Nothing ever asked for a permanent override.
    assert!(
        f.seen
            .iter()
            .all(|s| !s.body.to_string().contains("Continuous"))
    );
}

#[tokio::test]
async fn boot_once_accepted_but_unchanged_is_a_failure() {
    let (_bmc, state, rf) = start(|f| f.ignore_writes = true).await;
    let e = rf.set_boot_once(BootTarget::Pxe).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e:?}");
    assert_eq!(state.lock().unwrap().count("PATCH", SYSTEM), 1);
    assert_eq!(boot(&state), (json!("Disabled"), json!("None")));
}

#[tokio::test]
async fn boot_override_made_permanent_is_a_failure() {
    let (_bmc, state, rf) = start(|f| f.make_continuous = true).await;
    let e = rf.set_boot_once(BootTarget::Pxe).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e:?}");
    assert_eq!(boot(&state).0, json!("Continuous"));
}

#[tokio::test]
async fn boot_target_not_offered_sends_nothing() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let e = rf.set_boot_once(BootTarget::Cd).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(state.lock().unwrap().writes().is_empty());
}

#[tokio::test]
async fn identify_light_modern_property() {
    let _clock = fast_clock(FAST);
    let (_bmc, state, rf) = start(|_| {}).await;
    assert_eq!(rf.indicator().await.unwrap(), Indicator::Off);
    rf.set_indicator(true).await.unwrap();
    {
        let f = state.lock().unwrap();
        let w = f.writes();
        assert_eq!(w.len(), 1);
        assert_eq!(
            (w[0].method.as_str(), w[0].path.as_str()),
            ("PATCH", SYSTEM)
        );
        assert_eq!(w[0].body, json!({"LocationIndicatorActive": true}));
        assert!(w[0].if_match.is_some());
        assert_eq!(f.docs[SYSTEM]["LocationIndicatorActive"], json!(true));
    }
    assert_eq!(rf.indicator().await.unwrap(), Indicator::On);
    rf.set_indicator(false).await.unwrap();
    assert_eq!(
        state.lock().unwrap().docs[SYSTEM]["LocationIndicatorActive"],
        json!(false)
    );
}

#[tokio::test]
async fn identify_light_older_property_on_chassis_uses_an_offered_value() {
    let _clock = fast_clock(FAST);
    let (_bmc, state, rf) = start(|f| {
        f.docs
            .get_mut(SYSTEM)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("LocationIndicatorActive");
        let chassis = f.docs.get_mut(CHASSIS).unwrap();
        chassis["IndicatorLED"] = json!("Off");
        chassis["IndicatorLED@Redfish.AllowableValues"] = json!(["Blinking", "Off"]);
    })
    .await;
    assert_eq!(rf.indicator().await.unwrap(), Indicator::Off);
    rf.set_indicator(true).await.unwrap();
    let f = state.lock().unwrap();
    let w = f.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].path, CHASSIS);
    assert_eq!(w[0].body, json!({"IndicatorLED": "Blinking"}));
    assert_eq!(f.docs[CHASSIS]["IndicatorLED"], json!("Blinking"));
}

#[tokio::test]
async fn identify_light_accepted_but_unchanged_is_a_failure() {
    let (_bmc, state, rf) = start(|f| f.ignore_writes = true).await;
    let e = rf.set_indicator(true).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e:?}");
    assert_eq!(state.lock().unwrap().count("PATCH", SYSTEM), 1);
}

/// Seen on a real BMC: the system resource takes the request, shows the
/// light as on for one read and drops it within a second, while the
/// chassis resource holds it.
#[tokio::test]
async fn identify_light_that_lapses_in_one_place_is_switched_in_the_other() {
    let _clock = fast_clock(FAST);
    let (_bmc, state, rf) = start(|f| {
        f.docs.get_mut(CHASSIS).unwrap()["LocationIndicatorActive"] = json!(false);
        f.light_lapses = vec![SYSTEM.to_owned()];
    })
    .await;
    rf.set_indicator(true).await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.count("PATCH", SYSTEM), 1);
    assert_eq!(f.count("PATCH", CHASSIS), 1);
    assert_eq!(f.docs[SYSTEM]["LocationIndicatorActive"], json!(false));
    assert_eq!(f.docs[CHASSIS]["LocationIndicatorActive"], json!(true));
}

#[tokio::test]
async fn identify_light_that_lapses_everywhere_is_a_failure() {
    let _clock = fast_clock(FAST);
    let (_bmc, state, rf) = start(|f| f.light_lapses = vec![SYSTEM.to_owned()]).await;
    let e = rf.set_indicator(true).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e:?}");
    assert!(e.to_string().contains("dropped it again"), "{e}");
    assert_eq!(state.lock().unwrap().count("PATCH", SYSTEM), 1);
}

#[tokio::test]
async fn identify_light_absent_is_unsupported() {
    let (_bmc, state, rf) = start(|f| {
        f.docs
            .get_mut(SYSTEM)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("LocationIndicatorActive");
    })
    .await;
    assert_eq!(
        rf.indicator().await.unwrap_err().kind,
        ErrorKind::Unsupported
    );
    assert_eq!(
        rf.set_indicator(true).await.unwrap_err().kind,
        ErrorKind::Unsupported
    );
    assert!(state.lock().unwrap().writes().is_empty());
}

#[tokio::test]
async fn health_reads_rollup_and_sensors_without_writing() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let h = rf.health().await.unwrap();
    assert_eq!(h.rollup, Severity::Warning);
    assert_eq!(h.boot_progress.as_deref(), Some("OSRunning"));
    let got: Vec<_> = h
        .sensors
        .iter()
        .map(|s| (s.name.as_str(), s.kind, s.reading, s.unit.as_str(), s.state))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "CPU1",
                SensorKind::Temperature,
                Some(71.5),
                "°C",
                Severity::Warning
            ),
            ("FAN1", SensorKind::Fan, Some(8400.0), "RPM", Severity::Ok),
            (
                "System",
                SensorKind::Power,
                Some(312.0),
                "W",
                Severity::Unknown
            ),
            (
                "PSU1",
                SensorKind::Power,
                Some(180.0),
                "W",
                Severity::Critical
            ),
            ("12V", SensorKind::Voltage, Some(12.1), "V", Severity::Ok),
        ]
    );
    assert!(state.lock().unwrap().writes().is_empty());
}

#[tokio::test]
async fn event_log_is_read_one_page_per_call() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let logs = rf.log_services().await.unwrap();
    assert_eq!(
        logs,
        vec![(
            "Event log".to_owned(),
            "/redfish/v1/Systems/1/LogServices/Sel/Entries".to_owned()
        )]
    );
    let page = rf.log_page(&logs[0].0, &logs[0].1).await.unwrap();
    assert_eq!(page.bmc_time.as_deref(), Some("2025-01-01T00:01:00Z"));
    let got: Vec<_> = page
        .entries
        .iter()
        .map(|e| {
            (
                e.id.as_str(),
                e.severity,
                e.message.as_str(),
                e.time.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "9",
                Severity::Critical,
                "PSU 2 lost input",
                Some("2025-01-01T00:00:09Z")
            ),
            (
                "8",
                Severity::Ok,
                "Fan 3 inserted",
                Some("2025-01-01T00:00:08Z")
            ),
        ]
    );
    assert_eq!(page.entries[0].log, "Event log");
    let next = page.next.clone().unwrap();
    {
        let f = state.lock().unwrap();
        assert_eq!(f.count("GET", &logs[0].1), 1);
        // The second page and the linked-only entry were not fetched.
        assert_eq!(f.count("GET", &next), 0);
        assert_eq!(
            f.count("GET", "/redfish/v1/Systems/1/LogServices/Sel/Entries/7"),
            0
        );
    }
    let page2 = rf.log_page("Event log", &next).await.unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].severity, Severity::Warning);
    assert_eq!(page2.next, None);
    let f = state.lock().unwrap();
    assert_eq!(f.count("GET", &next), 1);
    assert!(f.writes().is_empty());
}

#[tokio::test]
async fn sessions_are_listed_and_one_can_be_ended() {
    let (_bmc, state, rf) = start(|f| {
        f.add_session("operator");
    })
    .await;
    let list = rf.sessions().await.unwrap();
    assert_eq!(list.len(), 2);
    let other = list.iter().find(|s| !s.current).unwrap().clone();
    let mine = list.iter().find(|s| s.current).unwrap().clone();
    assert_eq!(other.user.as_deref(), Some("operator"));
    assert_eq!(other.client.as_deref(), Some("192.0.2.7"));
    assert_eq!(mine.user.as_deref(), Some("admin"));

    rf.end_session(&other.id).await.unwrap();
    let f = state.lock().unwrap();
    let w = f.writes();
    assert_eq!(w.len(), 1);
    assert_eq!(
        (w[0].method.as_str(), w[0].path.as_str()),
        ("DELETE", other.id.as_str())
    );
    assert!(!f.docs.contains_key(&other.id));
    assert!(f.docs.contains_key(&mine.id));
}

#[tokio::test]
async fn ending_a_session_accepted_but_still_listed_is_a_failure() {
    let (_bmc, state, rf) = start(|f| {
        f.add_session("operator");
        f.ignore_writes = true;
    })
    .await;
    let other = rf
        .sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.current)
        .unwrap();
    let e = rf.end_session(&other.id).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e:?}");
    assert_eq!(state.lock().unwrap().count("DELETE", &other.id), 1);
}

#[tokio::test]
async fn ending_a_session_that_is_not_listed_sends_nothing() {
    let (_bmc, state, rf) = start(|_| {}).await;
    // A real resource, but not a session: it must not be deleted.
    let e = rf.end_session(SYSTEM).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Local);
    let f = state.lock().unwrap();
    assert!(f.writes().is_empty());
    assert!(f.docs.contains_key(SYSTEM));
}

const RESET: &str = "/redfish/v1/Managers/1/Actions/Manager.Reset";

#[tokio::test]
async fn bmc_restart_when_idle_sends_one_request() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let options = rf.bmc_reset_options().await.unwrap();
    assert_eq!(options.kinds, vec![BmcReset::Graceful]);
    assert_eq!(options.tasks, TaskCheck::Idle);
    assert!(state.lock().unwrap().writes().is_empty());

    rf.reset_bmc(BmcReset::Graceful, false).await.unwrap();
    let f = state.lock().unwrap();
    let w = f.writes();
    assert_eq!(w.len(), 1);
    assert_eq!((w[0].method.as_str(), w[0].path.as_str()), ("POST", RESET));
    assert_eq!(w[0].body, json!({"ResetType": "GracefulRestart"}));
}

#[tokio::test]
async fn bmc_restart_is_refused_while_a_task_runs() {
    let (_bmc, state, rf) = start(|f| {
        f.docs.insert(
            "/redfish/v1/TaskService/Tasks/1".into(),
            json!({"TaskState": "Running"}),
        );
    })
    .await;
    assert_eq!(
        rf.bmc_reset_options().await.unwrap().tasks,
        TaskCheck::Running(1)
    );
    for despite in [false, true] {
        let e = rf.reset_bmc(BmcReset::Graceful, despite).await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Busy);
    }
    assert_eq!(state.lock().unwrap().count("POST", RESET), 0);
}

#[tokio::test]
async fn bmc_restart_with_unknown_tasks_needs_the_explicit_flag() {
    let (_bmc, state, rf) = start(|f| {
        f.docs
            .get_mut("/redfish/v1")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("Tasks");
    })
    .await;
    assert_eq!(
        rf.bmc_reset_options().await.unwrap().tasks,
        TaskCheck::Unknown
    );
    let e = rf.reset_bmc(BmcReset::Graceful, false).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Busy);
    assert_eq!(state.lock().unwrap().count("POST", RESET), 0);
    rf.reset_bmc(BmcReset::Graceful, true).await.unwrap();
    assert_eq!(state.lock().unwrap().count("POST", RESET), 1);
}

#[tokio::test]
async fn bmc_restart_type_not_offered_sends_nothing() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let e = rf.reset_bmc(BmcReset::Force, true).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert_eq!(state.lock().unwrap().count("POST", RESET), 0);
}

#[tokio::test]
async fn system_info_carries_inventory_fields() {
    let (_bmc, state, rf) = start(|_| {}).await;
    let info = rf.system_info().await.unwrap();
    assert_eq!(info.serial.as_deref(), Some("SYS1"));
    assert_eq!(info.chassis_serial.as_deref(), Some("CH1"));
    assert_eq!(info.board_serial, None);
    assert_eq!(info.asset_tag.as_deref(), Some("rack-12"));
    assert_eq!(info.hostname.as_deref(), Some("node7"));
    assert_eq!(info.bmc_mac.as_deref(), Some("aa:bb:cc:00:00:ff"));
    assert_eq!(
        info.nic_macs,
        vec!["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]
    );
    assert!(state.lock().unwrap().writes().is_empty());
}
