//! The Redfish client against a fake BMC over real TLS.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bmcview_driver_api::{Credentials, ErrorKind, PowerAction, PowerState};
use bmcview_kit::redfish::{self, Redfish};
use bmcview_kit::testkit::FakeBmc;
use serde_json::{Value, json};

const PASSWORD: &str = "correct-horse";

#[derive(Default)]
struct Fake {
    logins: u32,
    live_sessions: Vec<String>,
    resets: Vec<String>,
    inserted: Option<String>,
    unauthenticated: u32,
}

type S = Arc<Mutex<Fake>>;

fn authed(state: &S, headers: &HeaderMap) -> bool {
    let token = headers.get("X-Auth-Token").and_then(|v| v.to_str().ok());
    let mut s = state.lock().unwrap();
    let ok = token.is_some_and(|t| s.live_sessions.iter().any(|l| l == t));
    if !ok {
        s.unauthenticated += 1;
    }
    ok
}

macro_rules! guard {
    ($state:expr, $headers:expr) => {
        if !authed(&$state, &$headers) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };
}

fn router(state: S) -> Router {
    Router::new()
        .route(
            "/redfish/v1",
            get(|| async {
                Json(json!({
                    "Systems": {"@odata.id": "/redfish/v1/Systems"},
                    "Managers": {"@odata.id": "/redfish/v1/Managers"},
                    "Chassis": {"@odata.id": "/redfish/v1/Chassis"},
                    "Links": {"Sessions": {"@odata.id": "/redfish/v1/SessionService/Sessions"}}
                }))
            }),
        )
        .route(
            "/redfish/v1/SessionService/Sessions",
            post(|State(s): State<S>, Json(body): Json<Value>| async move {
                let mut f = s.lock().unwrap();
                f.logins += 1;
                if body["Password"] != PASSWORD {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let token = format!("tok{}", f.logins);
                f.live_sessions.push(token.clone());
                (
                    StatusCode::CREATED,
                    [
                        ("X-Auth-Token", token.clone()),
                        (
                            "Location",
                            format!("/redfish/v1/SessionService/Sessions/{token}"),
                        ),
                    ],
                    Json(json!({})),
                )
                    .into_response()
            }),
        )
        .route(
            "/redfish/v1/SessionService/Sessions/{id}",
            delete(
                |State(s): State<S>, axum::extract::Path(id): axum::extract::Path<String>| async move {
                    s.lock().unwrap().live_sessions.retain(|t| *t != id);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/redfish/v1/Systems",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({"Members": [{"@odata.id": "/redfish/v1/Systems/Sys1"}]})).into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({
                    "Manufacturer": "Example", "Model": "Box 9000", "SerialNumber": " SN123 ",
                    "BiosVersion": "1.2.3", "PowerState": "On",
                    "VirtualMedia": {"@odata.id": "/redfish/v1/Systems/Sys1/VirtualMedia"},
                    "Actions": {"#ComputerSystem.Reset": {
                        "target": "/redfish/v1/Systems/Sys1/Actions/ComputerSystem.Reset",
                        "@Redfish.ActionInfo": "/redfish/v1/Systems/Sys1/ResetActionInfo"
                    }}
                }))
                .into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1/ResetActionInfo",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({"Parameters": [{"Name": "ResetType",
                    "AllowableValues": ["On", "ForceOff", "GracefulShutdown", "PushPowerButton"]}]}))
                .into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1/Actions/ComputerSystem.Reset",
            post(|State(s): State<S>, h: HeaderMap, Json(b): Json<Value>| async move {
                guard!(s, h);
                s.lock().unwrap().resets.push(b["ResetType"].as_str().unwrap_or("").to_owned());
                StatusCode::NO_CONTENT.into_response()
            }),
        )
        .route(
            "/redfish/v1/Managers",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({"Members": [{"@odata.id": "/redfish/v1/Managers/M"}]})).into_response()
            }),
        )
        .route(
            "/redfish/v1/Managers/M",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({"FirmwareVersion": "9.9"})).into_response()
            }),
        )
        .route(
            "/redfish/v1/Chassis",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({"Members": []})).into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1/VirtualMedia",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                Json(json!({"Members": [{"@odata.id": "/redfish/v1/Systems/Sys1/VirtualMedia/1"}]}))
                    .into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1/VirtualMedia/1",
            get(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                let image = s.lock().unwrap().inserted.clone();
                Json(json!({
                    "MediaTypes": ["CD", "DVD"], "Inserted": image.is_some(), "Image": image,
                    "Actions": {
                        "#VirtualMedia.InsertMedia": {"target": "/redfish/v1/Systems/Sys1/VirtualMedia/1/Actions/VirtualMedia.InsertMedia"},
                        "#VirtualMedia.EjectMedia": {"target": "/redfish/v1/Systems/Sys1/VirtualMedia/1/Actions/VirtualMedia.EjectMedia"}
                    }
                }))
                .into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1/VirtualMedia/1/Actions/VirtualMedia.InsertMedia",
            post(|State(s): State<S>, h: HeaderMap, Json(b): Json<Value>| async move {
                guard!(s, h);
                s.lock().unwrap().inserted = b["Image"].as_str().map(str::to_owned);
                StatusCode::NO_CONTENT.into_response()
            }),
        )
        .route(
            "/redfish/v1/Systems/Sys1/VirtualMedia/1/Actions/VirtualMedia.EjectMedia",
            post(|State(s): State<S>, h: HeaderMap| async move {
                guard!(s, h);
                s.lock().unwrap().inserted = None;
                StatusCode::NO_CONTENT.into_response()
            }),
        )
        .with_state(state)
}

#[tokio::test]
async fn login_info_power_media_logout() {
    let state = S::default();
    let bmc = FakeBmc::start(router(state.clone())).await;
    let target = bmc.target();
    let rf = Redfish::login(&target, &Credentials::new("admin", PASSWORD))
        .await
        .unwrap();

    let info = rf.system_info().await.unwrap();
    assert_eq!(info.model.as_deref(), Some("Box 9000"));
    assert_eq!(info.serial.as_deref(), Some("SN123"));
    assert_eq!(info.bios_version.as_deref(), Some("1.2.3"));
    assert_eq!(info.bmc_firmware.as_deref(), Some("9.9"));
    assert_eq!(info.board_serial, None);
    assert_eq!(info.chassis_serial, None);
    assert_eq!(info.power, PowerState::On);
    // Only what the BMC advertises AND bmcview knows; PushPowerButton is dropped.
    assert_eq!(
        info.power_actions,
        vec![
            PowerAction::On,
            PowerAction::GracefulShutdown,
            PowerAction::ForceOff
        ]
    );

    // An action the BMC does not offer is refused locally: nothing is sent.
    let e = rf.reset(PowerAction::Nmi).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(state.lock().unwrap().resets.is_empty());
    rf.reset(PowerAction::ForceOff).await.unwrap();
    assert_eq!(state.lock().unwrap().resets, vec!["ForceOff"]);

    let slots = rf.media_slots().await.unwrap();
    assert_eq!(slots.len(), 1);
    assert!(slots[0].takes_cd() && !slots[0].inserted);
    rf.insert_media(&slots[0], "http://10.0.0.1:1/iso/x/a.iso")
        .await
        .unwrap();
    let now = rf.media_slot(&slots[0].path).await.unwrap();
    assert!(now.inserted);
    assert_eq!(now.image.as_deref(), Some("http://10.0.0.1:1/iso/x/a.iso"));
    rf.eject_media(&now).await.unwrap();
    assert!(!rf.media_slot(&slots[0].path).await.unwrap().inserted);

    assert_eq!(state.lock().unwrap().live_sessions.len(), 1);
    rf.logout().await;
    let f = state.lock().unwrap();
    assert!(f.live_sessions.is_empty(), "logout must end the session");
    assert_eq!(f.logins, 1);
    assert_eq!(f.unauthenticated, 0);
}

#[tokio::test]
async fn wrong_password_is_auth_failed_and_tried_once() {
    let state = S::default();
    let bmc = FakeBmc::start(router(state.clone())).await;
    let e = Redfish::login(
        &bmc.target(),
        &Credentials::new("admin", "wrong-secret-xyz"),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert!(!e.to_string().contains("wrong-secret-xyz"));
    assert_eq!(
        state.lock().unwrap().logins,
        1,
        "a failed login is never retried"
    );
}

#[tokio::test]
async fn no_redfish_service_is_none() {
    let bmc = FakeBmc::start(Router::new()).await;
    assert!(
        redfish::service_root(&bmc.target())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn untrusted_certificate_is_a_certificate_error() {
    // Two fakes: the target of one with the port of the other = wrong cert.
    let a = FakeBmc::start(router(S::default())).await;
    let b = FakeBmc::start(router(S::default())).await;
    let mut target = a.target();
    target.port = b.port;
    let e = redfish::service_root(&target).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
}
