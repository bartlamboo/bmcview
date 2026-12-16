//! Probe, system information and power against a fake BMC that answers with
//! the documents a real X10 board gave (identity values included: they are
//! the board's, not secrets). Assertions on requests are on what the fake
//! **received**.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bmcview_driver_api::{Credentials, Driver, ErrorKind, PowerAction, PowerState};
use bmcview_driver_supermicro_aten::Plugin;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};

const USER: &str = "operator";
const PASS: &str = "correct horse";
const SID: &str = "sidsidsid123";

const LOGIN_PAGE: &str = "<html><head><META NAME=\"ATEN International Co Ltd.\" CONTENT=\"(c) ATEN International Co Ltd. 2010\"></head><body><form name=\"form1\" action=\"/cgi/login.cgi\" method=\"post\"></form></body></html>";
const EXPIRED: &str = "<HTML><HEAD><META HTTP-EQUIV=\"refresh\" CONTENT=\"0;URL=/\"></HEAD></HTML>";
const GENERIC: &str = r#"<?xml version="1.0"?>  <IPMI>  <GENERIC_INFO>  <GENERIC BMC_IP="192.000.002.207" BMC_MAC="00:00:5E:00:53:FA" WEB_VERSION="1.1" IPMIFW_TAG="BL_SUPERMICRO_X7SB3_2018-01-30_B" IPMIFW_VERSION="0366" IPMIFW_BLDTIME="01/30/2018" SESSION_TIMEOUT="00" SDR_VERSION="0000" FRU_VERSION="0000" BIOS_VERSION="        " />  <KERNAL VERSION="2.6.28.9 "/>  </GENERIC_INFO>  </IPMI>"#;
const PLATFORM: &str = r#"<?xml version="1.0"?> <IPMI> <PLATFORM_INFO MB_MAC_NUM="2" MB_MAC_ADDR1="00:00:5e:00:53:3c" MB_MAC_ADDR2="00:00:5e:00:53:3d" CPLD_REV="" BIOS_VERSION="3.0a" BIOS_BUILD_DATE="02/06/2018" REDFISH_REV="1.0.1"> <HOST_AND_USER HOSTNAME="" BMC_IP="192.000.002.207" SESS_USER_NAME="admin" USER_ACCESS="04" DHCP6C_DUID="no value"/> </PLATFORM_INFO> </IPMI>"#;
const FRU: &str = r#"<?xml version="1.0"?> <IPMI> <FRU_INFO RES="1"> <DEVICE ID="0"/> <CHASSIS TYPE="0" PART_NUM="" SERIAL_NUM=""/> <BOARD LAN="0" MFG_DATE="2014/03/30 12:00:00" PROD_NAME="X10DRI" MFC_NAME="SUPERMICRO" SERIAL_NUM="EXAMPLE000001" PART_NUM=""/> <PRODUCT LAN="0" MFC_NAME="SUPERMICRO" PROD_NAME="X10DRI" PART_NUM="" VERSION="1.02" SERIAL_NUM="          " ASSET_TAG=""/> </FRU_INFO> </IPMI>"#;
const SMBIOS: &str = r#"<?xml version="1.0"?> <IPMI> <BIOS VENDOR="American Megatrends Inc." VER="3.0a" REL_DATE="02/06/2018"/> <SYSTEM MANUFACTURER="Supermicro" PN="X10DRi" SN="123456789" SKUN="072815D9"/> <CPU TYPE="03h" SPEED="2400 MHz" PROC_UPGRADE="2bh" CORE="6" CORE_ENABLED="6" SOCKET="CPU1" MANUFACTURER="Intel" VER="Intel(R) Xeon(R) CPU E5-2620 v3 @ 2.40GHz"/> <DIMM TYPE="1ah" SPEED="2133 MHz" SIZE="16384 MB" LOCATION="P1-DIMMA1" MANUFACTURER="Samsung" SN="12345678"/> </IPMI>"#;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Answers everything; a power action takes effect.
    Normal,
    /// Says OK to a power action and changes nothing.
    IgnoresPower,
    /// Like `Normal`, but the first question after a power action finds the
    /// connection closed, as a real board does while its host powers on.
    DropsAfterPower,
    /// Answers a power action with the "session is gone" page.
    RejectsPower,
    /// Only the general document exists.
    Bare,
    /// Every data request gets the "session is gone" page.
    Expired,
    RefuseLogin,
    /// The front page of some other product.
    Foreign,
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Front,
    Login(String),
    /// Body and cookie of a data request.
    Data(String, String),
    Logout(String),
}

#[derive(Clone)]
struct Fake {
    mode: Mode,
    on: Arc<Mutex<bool>>,
    dropped: Arc<Mutex<bool>>,
    log: Arc<Mutex<Vec<Ev>>>,
}

impl Fake {
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
    fn events(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    fn bodies(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Data(body, _) => Some(body),
                _ => None,
            })
            .collect()
    }
    fn actions(&self) -> Vec<String> {
        self.bodies()
            .into_iter()
            .filter(|b| b.starts_with("POWER_INFO.XML=(1,"))
            .collect()
    }
    fn count(&self, f: impl Fn(&Ev) -> bool) -> usize {
        self.events().iter().filter(|e| f(e)).count()
    }
}

fn cookie(h: &HeaderMap) -> String {
    h.get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn front(State(f): State<Fake>) -> Response {
    f.push(Ev::Front);
    if f.mode == Mode::Foreign {
        return "<html><title>Some other management controller</title></html>".into_response();
    }
    LOGIN_PAGE.into_response()
}

async fn login(State(f): State<Fake>, body: String) -> Response {
    f.push(Ev::Login(body.clone()));
    if f.mode == Mode::RefuseLogin || body != "name=operator&pwd=correct+horse" {
        return LOGIN_PAGE.into_response();
    }
    (
        StatusCode::OK,
        [("set-cookie", format!("SID={SID}; path=/"))],
        "<html>ok</html>",
    )
        .into_response()
}

async fn logout(State(f): State<Fake>, h: HeaderMap) -> StatusCode {
    f.push(Ev::Logout(cookie(&h)));
    StatusCode::OK
}

fn power_document(on: bool) -> String {
    format!(
        "<?xml version=\"1.0\"?>  <IPMI>  <POWER_INFO>  <POWER STATUS=\"{}\"/>  </POWER_INFO>  </IPMI>",
        if on { "ON" } else { "OFF" }
    )
}

async fn data(State(f): State<Fake>, h: HeaderMap, body: String) -> Response {
    f.push(Ev::Data(body.clone(), cookie(&h)));
    if cookie(&h) != format!("SID={SID}") || f.mode == Mode::Expired {
        return EXPIRED.into_response();
    }
    let bare = f.mode == Mode::Bare;
    match body.as_str() {
        "GENERIC_INFO.XML=(0,0)" => GENERIC.into_response(),
        "Get_PlatformInfo.XML=(0,0)" if !bare => PLATFORM.into_response(),
        "FRU_INFO.XML=(0,0)" if !bare => FRU.into_response(),
        "SMBIOS_INFO.XML=(0,0)" if !bare => SMBIOS.into_response(),
        "POWER_INFO.XML=(0,0)" if !bare => {
            if f.mode == Mode::DropsAfterPower && f.actions().len() == 1 && {
                let mut dropped = f.dropped.lock().unwrap();
                !std::mem::replace(&mut *dropped, true)
            } {
                // The server drops the connection of a handler that panics.
                panic!("fake BMC: connection dropped on purpose");
            }
            power_document(*f.on.lock().unwrap()).into_response()
        }
        action if action.starts_with("POWER_INFO.XML=(1,") && !bare => {
            if f.mode == Mode::RejectsPower {
                return EXPIRED.into_response();
            }
            let mut on = f.on.lock().unwrap();
            if matches!(f.mode, Mode::Normal | Mode::DropsAfterPower) {
                match action {
                    "POWER_INFO.XML=(1,0)" => *on = false,
                    "POWER_INFO.XML=(1,1)" => *on = true,
                    _ => {}
                }
            }
            // What the BMC says after an action is its state at that moment.
            power_document(*on).into_response()
        }
        _ => EXPIRED.into_response(),
    }
}

async fn fake(mode: Mode, on: bool) -> (FakeBmc, Fake) {
    let state = Fake {
        mode,
        on: Arc::new(Mutex::new(on)),
        dropped: Arc::default(),
        log: Arc::default(),
    };
    let router = Router::new()
        .route("/", get(front))
        .route("/cgi/login.cgi", post(login))
        .route("/cgi/logout.cgi", get(logout))
        .route("/cgi/ipmi.cgi", post(data))
        .with_state(state.clone());
    (FakeBmc::start(router).await, state)
}

fn creds() -> Credentials {
    Credentials::new(USER, PASS)
}

#[tokio::test]
async fn probe_recognises_the_login_page_without_logging_in() {
    let (bmc, fake) = fake(Mode::Normal, true).await;
    let probe = Plugin.probe(&bmc.target()).await.unwrap().expect("ours");
    assert_eq!(probe.variant, "x10");
    assert_eq!(fake.events(), vec![Ev::Front]);
}

#[tokio::test]
async fn probe_leaves_other_products_alone() {
    let (bmc, fake) = fake(Mode::Foreign, true).await;
    assert!(Plugin.probe(&bmc.target()).await.unwrap().is_none());
    assert_eq!(fake.events(), vec![Ev::Front]);
}

#[tokio::test]
async fn system_info_is_what_the_board_reports() {
    let (bmc, fake) = fake(Mode::Normal, true).await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.manufacturer.as_deref(), Some("Supermicro"));
    assert_eq!(info.model.as_deref(), Some("X10DRi"));
    assert_eq!(info.serial.as_deref(), Some("123456789"));
    assert_eq!(info.board_serial.as_deref(), Some("EXAMPLE000001"));
    assert_eq!(info.chassis_serial, None);
    assert_eq!(info.asset_tag, None);
    assert_eq!(info.hostname, None);
    assert_eq!(info.bmc_mac.as_deref(), Some("00:00:5e:00:53:fa"));
    assert_eq!(info.nic_macs, ["00:00:5e:00:53:3c", "00:00:5e:00:53:3d"]);
    assert_eq!(info.bios_version.as_deref(), Some("3.0a"));
    assert_eq!(info.bmc_firmware.as_deref(), Some("3.66"));
    assert_eq!(info.power, PowerState::On);
    assert_eq!(
        info.power_actions,
        [
            PowerAction::GracefulShutdown,
            PowerAction::ForceOff,
            PowerAction::ForceRestart,
            PowerAction::PowerCycle
        ]
    );
    assert_eq!(info.variant.as_deref(), Some("x10"));

    // One login, reads only, each with the session's cookie, one logout.
    let log = fake.events();
    assert_eq!(log[0], Ev::Login("name=operator&pwd=correct+horse".into()));
    assert_eq!(log.last(), Some(&Ev::Logout(format!("SID={SID}"))));
    let mut bodies = fake.bodies();
    bodies.sort();
    assert_eq!(
        bodies,
        [
            "FRU_INFO.XML=(0,0)",
            "GENERIC_INFO.XML=(0,0)",
            "Get_PlatformInfo.XML=(0,0)",
            "POWER_INFO.XML=(0,0)",
            "SMBIOS_INFO.XML=(0,0)",
        ]
    );
    assert_eq!(log.len(), 7);
    assert!(log.iter().all(|e| match e {
        Ev::Data(_, cookie) => *cookie == format!("SID={SID}"),
        _ => true,
    }));
}

#[tokio::test]
async fn powered_off_host_offers_power_on_only() {
    let (bmc, _fake) = fake(Mode::Normal, false).await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.power, PowerState::Off);
    assert_eq!(info.power_actions, [PowerAction::On]);
}

#[tokio::test]
async fn missing_detail_documents_leave_fields_empty_not_invented() {
    let (bmc, fake) = fake(Mode::Bare, true).await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.bmc_mac.as_deref(), Some("00:00:5e:00:53:fa"));
    assert_eq!(info.bmc_firmware.as_deref(), Some("3.66"));
    assert_eq!(info.model, None);
    assert_eq!(info.board_serial, None);
    // The general document's BIOS field is blank on this board: not a version.
    assert_eq!(info.bios_version, None);
    assert_eq!(info.power, PowerState::Unknown);
    assert!(info.power_actions.is_empty());
    assert_eq!(
        fake.events().last(),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
}

#[tokio::test]
async fn a_page_instead_of_data_is_an_error_and_still_logs_out() {
    let (bmc, fake) = fake(Mode::Expired, true).await;
    let err = Plugin
        .system_info(&bmc.target(), &creds())
        .await
        .expect_err("no data");
    assert_eq!(err.kind, ErrorKind::Protocol);
    assert_eq!(
        fake.events().last(),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
    assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
}

#[tokio::test]
async fn refused_login_is_tried_once_and_keeps_the_password_out() {
    let (bmc, fake) = fake(Mode::RefuseLogin, true).await;
    let err = Plugin
        .system_info(&bmc.target(), &creds())
        .await
        .expect_err("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    let text = format!("{err:?} {err}");
    assert!(!text.contains(PASS) && !text.contains("correct"), "{text}");
    let err = Plugin
        .power(&bmc.target(), &creds(), PowerAction::On)
        .await
        .expect_err("refused");
    assert_eq!(err.kind, ErrorKind::AuthFailed);
    // One attempt per call, nothing else.
    assert_eq!(
        fake.events(),
        vec![
            Ev::Login("name=operator&pwd=correct+horse".into()),
            Ev::Login("name=operator&pwd=correct+horse".into())
        ]
    );
}

#[tokio::test]
async fn power_actions_send_the_power_pages_request() {
    for (action, on, body) in [
        (PowerAction::ForceOff, true, "POWER_INFO.XML=(1,0)"),
        (PowerAction::On, false, "POWER_INFO.XML=(1,1)"),
        (PowerAction::PowerCycle, true, "POWER_INFO.XML=(1,2)"),
        (PowerAction::ForceRestart, true, "POWER_INFO.XML=(1,3)"),
        (PowerAction::GracefulShutdown, true, "POWER_INFO.XML=(1,5)"),
    ] {
        let (bmc, fake) = fake(Mode::Normal, on).await;
        Plugin
            .power(&bmc.target(), &creds(), action)
            .await
            .unwrap_or_else(|e| panic!("{action:?}: {e}"));
        assert_eq!(fake.actions(), [body], "{action:?}");
        // The state was looked at before anything was sent.
        let bodies = fake.bodies();
        assert_eq!(bodies[0], "POWER_INFO.XML=(0,0)", "{action:?}");
        assert_eq!(bodies[1], body, "{action:?}");
        let log = fake.events();
        assert!(log.iter().all(|e| match e {
            Ev::Data(_, cookie) => *cookie == format!("SID={SID}"),
            _ => true,
        }));
        assert_eq!(log.last(), Some(&Ev::Logout(format!("SID={SID}"))));
        assert_eq!(fake.count(|e| matches!(e, Ev::Login(_))), 1);
    }
}

/// Seen on a real board: the read right after power-on met a closed
/// connection although the host did come up.
#[tokio::test]
async fn a_connection_dropped_while_the_host_powers_on_is_not_a_failed_action() {
    let (bmc, fake) = fake(Mode::DropsAfterPower, false).await;
    Plugin
        .power(&bmc.target(), &creds(), PowerAction::On)
        .await
        .expect("the host came up");
    assert!(*fake.dropped.lock().unwrap(), "the drop happened");
    assert_eq!(fake.actions(), ["POWER_INFO.XML=(1,1)"]);
    assert_eq!(
        fake.events().last(),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
}

/// The twin of the test above: the BMC says OK and the power state stays.
#[tokio::test]
async fn power_action_the_bmc_accepts_but_ignores_is_an_error() {
    for (action, on) in [(PowerAction::On, false), (PowerAction::ForceOff, true)] {
        let (bmc, fake) = fake(Mode::IgnoresPower, on).await;
        let clock = fast_clock(FAST);
        let started = tokio::time::Instant::now();
        let err = Plugin
            .power(&bmc.target(), &creds(), action)
            .await
            .expect_err("nothing changed");
        // Not said after one look: the host had the time to change.
        assert!(started.elapsed() >= Duration::from_secs(15), "{action:?}");
        drop(clock);
        assert_eq!(err.kind, ErrorKind::Protocol, "{action:?}");
        assert!(err.to_string().contains("did not change"), "{err}");
        // Sent once, not repeated while waiting.
        assert_eq!(fake.actions().len(), 1, "{action:?}");
        assert_eq!(
            fake.events().last(),
            Some(&Ev::Logout(format!("SID={SID}")))
        );
    }
}

#[tokio::test]
async fn power_action_answered_with_a_page_is_an_error() {
    let (bmc, fake) = fake(Mode::RejectsPower, true).await;
    let err = Plugin
        .power(&bmc.target(), &creds(), PowerAction::ForceRestart)
        .await
        .expect_err("rejected");
    assert_eq!(err.kind, ErrorKind::Protocol);
    assert_eq!(fake.actions(), ["POWER_INFO.XML=(1,3)"]);
    assert_eq!(
        fake.events().last(),
        Some(&Ev::Logout(format!("SID={SID}")))
    );
}

#[tokio::test]
async fn power_action_already_in_effect_sends_nothing() {
    for (action, on) in [(PowerAction::On, true), (PowerAction::ForceOff, false)] {
        let (bmc, fake) = fake(Mode::Normal, on).await;
        Plugin.power(&bmc.target(), &creds(), action).await.unwrap();
        assert_eq!(fake.actions().len(), 0, "{action:?}");
        assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    }
}

#[tokio::test]
async fn actions_that_need_a_running_host_are_refused_when_it_is_off() {
    for action in [
        PowerAction::GracefulShutdown,
        PowerAction::ForceRestart,
        PowerAction::PowerCycle,
    ] {
        let (bmc, fake) = fake(Mode::Normal, false).await;
        let err = Plugin
            .power(&bmc.target(), &creds(), action)
            .await
            .expect_err("refused");
        assert_eq!(err.kind, ErrorKind::Unsupported, "{action:?}");
        assert_eq!(fake.actions().len(), 0, "{action:?}");
        assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
    }
}

#[tokio::test]
async fn unknown_power_state_sends_nothing() {
    let (bmc, fake) = fake(Mode::Bare, true).await;
    let err = Plugin
        .power(&bmc.target(), &creds(), PowerAction::ForceOff)
        .await
        .expect_err("unknown state");
    assert_eq!(err.kind, ErrorKind::Protocol);
    assert_eq!(fake.actions().len(), 0);
    assert_eq!(fake.count(|e| matches!(e, Ev::Logout(_))), 1);
}

#[tokio::test]
async fn actions_this_bmc_does_not_have_never_reach_it() {
    let (bmc, fake) = fake(Mode::Normal, true).await;
    for action in [PowerAction::GracefulRestart, PowerAction::Nmi] {
        let err = Plugin
            .power(&bmc.target(), &creds(), action)
            .await
            .expect_err("unsupported");
        assert_eq!(err.kind, ErrorKind::Unsupported);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fake.events(), vec![]);
}

/// A real X10 board announces "press <Enter>, <Esc>, and then <T> to
/// terminate session"; with Esc and T alone it kept the session.
#[test]
fn the_serial_console_is_left_with_enter_esc_t() {
    let profile = Plugin.serial_profile(Some("x10")).expect("a profile");
    assert_eq!(profile.exit_sequence, [b'\r', 0x1b, b'T']);
}
