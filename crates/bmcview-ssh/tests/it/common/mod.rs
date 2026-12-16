//! A fake BMC management interface for the serial console tests: records
//! every request, so "never enabled" is a zero count.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, body};
use bmcview_driver_api::{SerialEnd, SerialEvent, SerialPhase};
use serde_json::{Value, json};

pub const USER: &str = "operator";
pub const PASSWORD: &str = "test-ssh-secret";
const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";

#[derive(Default)]
pub struct Fake {
    /// `Manager.SerialConsole`, when the manager has one.
    pub manager_console: Option<Value>,
    /// `ComputerSystem.SerialConsole`, when the system has one.
    pub system_console: Option<Value>,
    /// Passwords of the login requests, in order.
    pub logins: Vec<String>,
    pub live_sessions: Vec<String>,
    pub logouts: usize,
    /// Every request that is neither a GET nor the login/logout.
    pub writes: Vec<String>,
}

pub type Shared = Arc<Mutex<Fake>>;

pub fn router(state: Shared) -> Router {
    Router::new().fallback(handle).with_state(state)
}

async fn handle(State(state): State<Shared>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().trim_end_matches('/').to_owned();
    let token = request
        .headers()
        .get("X-Auth-Token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = body::to_bytes(request.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    let mut f = state.lock().unwrap();
    if method == Method::GET && path == "/redfish/v1" {
        return Json(json!({
            "Systems": {"@odata.id": "/redfish/v1/Systems"},
            "Managers": {"@odata.id": "/redfish/v1/Managers"},
            "Links": {"Sessions": {"@odata.id": SESSIONS}}
        }))
        .into_response();
    }
    if method == Method::POST && path == SESSIONS {
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let password = v["Password"].as_str().unwrap_or("").to_owned();
        let ok = v["UserName"] == USER && password == PASSWORD;
        f.logins.push(password);
        if !ok {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let id = format!("s{}", f.logins.len());
        f.live_sessions.push(id.clone());
        return (
            StatusCode::CREATED,
            [
                ("X-Auth-Token", id.clone()),
                ("Location", format!("{SESSIONS}/{id}")),
            ],
            Json(json!({})),
        )
            .into_response();
    }
    if !token.is_some_and(|t| f.live_sessions.contains(&t)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method == Method::DELETE
        && let Some(id) = path.strip_prefix(&format!("{SESSIONS}/"))
    {
        f.live_sessions.retain(|s| s != id);
        f.logouts += 1;
        return StatusCode::NO_CONTENT.into_response();
    }
    if method != Method::GET {
        f.writes.push(format!("{method} {path}"));
        return StatusCode::NO_CONTENT.into_response();
    }
    let answer = match path.as_str() {
        "/redfish/v1/Systems" => json!({"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]}),
        "/redfish/v1/Managers" => json!({"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]}),
        "/redfish/v1/Systems/1" => {
            let mut v = json!({"Id": "1", "PowerState": "On"});
            if let Some(c) = &f.system_console {
                v["SerialConsole"] = c.clone();
            }
            v
        }
        "/redfish/v1/Managers/1" => {
            let mut v = json!({"Id": "1"});
            if let Some(c) = &f.manager_console {
                v["SerialConsole"] = c.clone();
            }
            v
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    Json(answer).into_response()
}

/// What a serial session reported, up to and including its end.
#[derive(Debug, Default)]
pub struct Seen {
    pub phases: Vec<SerialPhase>,
    /// Bytes received before the console went live.
    pub before_live: Vec<u8>,
    /// Bytes received from then on.
    pub live: Vec<u8>,
    pub log_failures: usize,
    pub end: Option<SerialEnd>,
}

impl Seen {
    pub fn take(&mut self, event: SerialEvent) {
        match event {
            SerialEvent::Phase(p) => self.phases.push(p),
            SerialEvent::Data(d) => {
                if self.phases.contains(&SerialPhase::Live) {
                    self.live.extend(d);
                } else {
                    self.before_live.extend(d);
                }
            }
            SerialEvent::LogFailed(_) => self.log_failures += 1,
            SerialEvent::Ended(e) => self.end = Some(e),
        }
    }

    pub fn all(&self) -> Vec<u8> {
        [self.before_live.as_slice(), self.live.as_slice()].concat()
    }
}
