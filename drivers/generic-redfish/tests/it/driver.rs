//! The generic Redfish driver, through the `Driver` trait, against three
//! differently shaped fake Redfish trees. Assertions are on what the fake
//! recorded and on the state it holds, not on the driver's word.
//!
//! Power and BMC restart have no "accepted but nothing happened" twin: the
//! effect of a reset follows later and is not read back by the driver. Those
//! tests pin the exact request, and that nothing is sent when it is not
//! offered.

use crate::common;

use std::sync::Arc;

use bmcview_driver_api::{
    BmcReset, BootTarget, Driver, Error, ErrorKind, Indicator, MediaState, PowerAction, PowerState,
    SensorKind, Severity, TaskCheck,
};
use bmcview_driver_generic_redfish::Plugin;
use bmcview_kit::testkit::{FAST, fast_clock};
use common::*;
use serde_json::{Value, json};

fn kind<T>(r: Result<T, Error>) -> ErrorKind {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.kind,
    }
}

/// After every operation: nothing but our own login and logout was written,
/// and no session is left.
fn assert_read_only(f: &Fake) {
    let writes: Vec<String> = f
        .writes()
        .iter()
        .map(|s| format!("{} {}", s.method, s.path))
        .collect();
    assert!(writes.is_empty(), "unexpected writes: {writes:?}");
    assert_eq!(f.open_sessions(), 0, "a session was left open");
}

// ---------------------------------------------------------------- descriptor

#[test]
fn the_descriptor_promises_no_console() {
    let d = Plugin.descriptor();
    assert_eq!(d.id, "redfish");
    assert_eq!(d.variants, ["redfish"]);
    let c = &d.capabilities;
    assert!(!c.console && !c.keyboard && !c.mouse);
    assert!(c.system_info && c.power_control && c.virtual_media && c.boot_override);
    assert!(c.indicator && c.health && c.event_log && c.sessions && c.bmc_reset);
}

#[tokio::test]
async fn open_console_is_unsupported_and_contacts_nothing() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let r = Plugin.open_console(&bmc.target(), &creds(), None).await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    assert!(state.lock().unwrap().seen.is_empty());
}

// --------------------------------------------------------------------- reads

#[tokio::test]
async fn system_info_follows_the_systems_own_manager_and_chassis() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.manufacturer.as_deref(), Some("Example Open Systems"));
    assert_eq!(info.model.as_deref(), Some("Tree-A"));
    assert_eq!(info.serial.as_deref(), Some("SN-A-001"));
    assert_eq!(info.asset_tag.as_deref(), Some("rack 4"));
    assert_eq!(info.hostname.as_deref(), Some("tree-a"));
    assert_eq!(info.bios_version.as_deref(), Some("A.1.2"));
    // Not the first manager / chassis of the collections.
    assert_eq!(info.bmc_firmware.as_deref(), Some("2.14.0"));
    assert_eq!(info.chassis_serial.as_deref(), Some("CH-A-9"));
    assert_eq!(info.bmc_mac.as_deref(), Some("02:00:00:aa:00:01"));
    assert_eq!(info.power, PowerState::On);
    // Out of the ActionInfo document.
    assert_eq!(info.power_actions, PowerAction::ALL);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.with_auth("basic"), 0);
    assert_eq!(f.count("GET", "/redfish/v1/Managers/satellite"), 0);
    assert_eq!(f.count("GET", "/redfish/v1/Chassis/powersupply0"), 0);
    assert_read_only(&f);
}

#[tokio::test]
async fn system_info_with_trailing_slashes_and_inline_reset_values() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.model.as_deref(), Some("Tree-B Gen10"));
    assert_eq!(info.serial.as_deref(), Some("SN-B-777"));
    assert_eq!(info.chassis_serial.as_deref(), Some("CH-B-5"));
    assert_eq!(info.bmc_firmware.as_deref(), Some("Tree-B BMC 2.44"));
    assert_eq!(info.bmc_mac.as_deref(), Some("02:00:00:bb:00:01"));
    assert_eq!(info.nic_macs, ["02:00:00:bb:10:01", "02:00:00:bb:10:02"]);
    assert_eq!(info.power, PowerState::Off);
    assert_eq!(
        info.power_actions,
        [
            PowerAction::On,
            PowerAction::ForceOff,
            PowerAction::ForceRestart,
            PowerAction::Nmi
        ]
    );
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn the_minimal_tree_works_over_basic_auth() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.model.as_deref(), Some("Tree-C"));
    assert_eq!(info.power, PowerState::On);
    assert!(info.power_actions.is_empty());
    assert_eq!(info.bmc_firmware, None);
    let f = state.lock().unwrap();
    assert!(f.with_auth("basic") > 0);
    assert_eq!(f.with_auth("token"), 0);
    // No session to create, none to delete.
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

#[tokio::test]
async fn health_reads_the_sensor_collection_when_that_is_all_there_is() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let health = Plugin.health(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(health.rollup, Severity::Warning);
    assert_eq!(health.boot_progress.as_deref(), Some("OSRunning"));
    let seen: Vec<_> = health
        .sensors
        .iter()
        .map(|s| (s.name.as_str(), s.kind, s.reading, s.unit.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("Ambient", SensorKind::Temperature, Some(23.5), "°C"),
            ("Fan 0", SensorKind::Fan, Some(8040.0), "RPM"),
            ("Total power", SensorKind::Power, Some(212.0), "W"),
        ]
    );
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn health_reads_thermal_and_power() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    let health = Plugin.health(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(health.rollup, Severity::Ok);
    let seen: Vec<_> = health
        .sensors
        .iter()
        .map(|s| (s.name.as_str(), s.reading, s.unit.as_str(), s.state))
        .collect();
    assert_eq!(
        seen,
        [
            ("01-Inlet Ambient", Some(21.0), "°C", Severity::Ok),
            ("Fan 1", Some(14.0), "Percent", Severity::Ok),
            ("System", Some(96.0), "W", Severity::Unknown),
            ("PSU 1", Some(48.0), "W", Severity::Critical),
        ]
    );
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn health_of_the_minimal_tree_is_the_systems_status_alone() {
    let (bmc, _state) = start(minimal(), |_| {}).await;
    let health = Plugin.health(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(health.rollup, Severity::Ok);
    assert!(health.sensors.is_empty());
}

#[tokio::test]
async fn the_event_log_walks_system_and_manager_logs() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let first = Plugin
        .event_log(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    assert_eq!(first.bmc_time.as_deref(), Some("2026-11-24T10:00:00+00:00"));
    let seen: Vec<_> = first
        .entries
        .iter()
        .map(|e| {
            (
                e.id.as_str(),
                e.severity,
                e.message.as_str(),
                e.log.as_str(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            // An entry that only names a registry message.
            (
                "1",
                Severity::Critical,
                "OpenBMC.0.1.PowerSupplyFailed",
                "Event Log"
            ),
            ("2", Severity::Ok, "Host started", "Event Log"),
        ]
    );
    let second = Plugin
        .event_log(&bmc.target(), &creds(), first.next.as_deref())
        .await
        .unwrap();
    assert_eq!(second.entries.len(), 1);
    assert_eq!(second.entries[0].log, "BMC Journal");
    assert_eq!(second.next, None);
    let f = state.lock().unwrap();
    assert_eq!(
        f.count(
            "GET",
            "/redfish/v1/Managers/bmc/LogServices/Journal/Entries"
        ),
        1
    );
    assert_read_only(&f);
}

#[tokio::test]
async fn the_event_log_follows_the_bmcs_paging() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    let mut cursor = None;
    let mut messages = Vec::new();
    let mut pages = 0;
    loop {
        let page = Plugin
            .event_log(&bmc.target(), &creds(), cursor.as_deref())
            .await
            .unwrap();
        pages += 1;
        messages.extend(page.entries.into_iter().map(|e| (e.log, e.message)));
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
        assert!(pages < 10, "the log does not end");
    }
    assert_eq!(pages, 3);
    let messages: Vec<_> = messages
        .iter()
        .map(|(l, m)| (l.as_str(), m.as_str()))
        .collect();
    assert_eq!(
        messages,
        [
            ("Integrated Management Log", "IML cleared"),
            ("Integrated Management Log", "Fan degraded"),
            ("Integrated Management Log", "Power supply failed"),
            ("BMC Event Log", "Browser login"),
        ]
    );
    let f = state.lock().unwrap();
    // The second page was asked for at the BMC's own link, once.
    assert_eq!(f.count("GET", &format!("{}?$skip=2", b::IML)), 1);
    assert_read_only(&f);
}

#[tokio::test]
async fn a_tree_without_logs_has_an_empty_event_log() {
    let (bmc, _state) = start(minimal(), |_| {}).await;
    let page = Plugin
        .event_log(&bmc.target(), &creds(), None)
        .await
        .unwrap();
    assert!(page.entries.is_empty());
    assert_eq!(page.next, None);
}

#[tokio::test]
async fn boot_state_and_indicator_are_read() {
    let (bmc, state) = start(openbmc_like(), |f| {
        let boot = &mut f.docs.get_mut(a::SYSTEM).unwrap()["Boot"];
        boot["BootSourceOverrideEnabled"] = json!("Continuous");
        boot["BootSourceOverrideTarget"] = json!("Hdd");
    })
    .await;
    let boot = Plugin.boot_state(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(boot.allowed, BootTarget::ALL);
    assert_eq!(boot.pending, Some(BootTarget::Hdd));
    assert!(boot.continuous);
    assert_eq!(boot.mode.as_deref(), Some("UEFI"));
    let light = Plugin.indicator(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(light, Indicator::Off);
    assert_read_only(&state.lock().unwrap());

    let (bmc, _state) = start(ilo_like(), |f| {
        f.docs.get_mut(b::SYSTEM).unwrap()["IndicatorLED"] = json!("Blinking");
    })
    .await;
    let light = Plugin.indicator(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(light, Indicator::On);
}

// --------------------------------------------------------------------- power

#[tokio::test]
async fn power_posts_the_offered_reset_type_to_the_systems_action() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    Plugin
        .power(&bmc.target(), &creds(), PowerAction::ForceRestart)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].method, "POST");
    assert_eq!(writes[0].path, a::SYSTEM_RESET);
    assert_eq!(writes[0].body, json!({"ResetType": "ForceRestart"}));
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn power_uses_the_action_target_as_the_bmc_spells_it() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    Plugin
        .power(&bmc.target(), &creds(), PowerAction::On)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].raw, format!("{}/", b::SYSTEM_RESET));
    assert_eq!(writes[0].body, json!({"ResetType": "On"}));
}

#[tokio::test]
async fn a_reset_type_the_bmc_does_not_offer_is_not_sent() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    for action in [
        PowerAction::GracefulShutdown,
        PowerAction::GracefulRestart,
        PowerAction::PowerCycle,
    ] {
        let r = Plugin.power(&bmc.target(), &creds(), action).await;
        assert_eq!(kind(r), ErrorKind::Unsupported, "{action:?}");
    }
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn on_falls_back_to_force_on_when_that_is_all_the_bmc_knows() {
    let (bmc, state) = start(ilo_like(), |f| {
        f.docs.get_mut(b::SYSTEM).unwrap()["Actions"]["#ComputerSystem.Reset"]
            ["ResetType@Redfish.AllowableValues"] = json!(["ForceOn", "ForceOff"]);
    })
    .await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.power_actions, [PowerAction::On, PowerAction::ForceOff]);
    Plugin
        .power(&bmc.target(), &creds(), PowerAction::On)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].body, json!({"ResetType": "ForceOn"}));
}

#[tokio::test]
async fn a_system_without_a_reset_action_gets_no_reset() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    for action in PowerAction::ALL {
        let r = Plugin.power(&bmc.target(), &creds(), action).await;
        assert_eq!(kind(r), ErrorKind::Unsupported, "{action:?}");
    }
    let f = state.lock().unwrap();
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

// ------------------------------------------------------------- boot override

#[tokio::test]
async fn set_boot_once_patches_the_system_and_it_lands() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::Pxe)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(
        (writes[0].method.as_str(), writes[0].path.as_str()),
        ("PATCH", a::SYSTEM)
    );
    assert_eq!(
        writes[0].body,
        json!({"Boot": {
            "BootSourceOverrideEnabled": "Once",
            "BootSourceOverrideTarget": "Pxe",
        }})
    );
    let boot = &f.docs[a::SYSTEM]["Boot"];
    assert_eq!(boot["BootSourceOverrideEnabled"], "Once");
    assert_eq!(boot["BootSourceOverrideTarget"], "Pxe");
    // What was not named was left alone.
    assert_eq!(boot["BootSourceOverrideMode"], "UEFI");
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn set_boot_once_that_the_bmc_accepts_but_ignores_is_an_error() {
    for note in [None, Some("Base.1.8.PropertyNotWritable")] {
        let (bmc, state) = start(openbmc_like(), |f| {
            f.ignore_writes = true;
            f.patch_note = note;
        })
        .await;
        let e = Plugin
            .set_boot_once(&bmc.target(), &creds(), BootTarget::Cd)
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Protocol);
        if let Some(note) = note {
            // What the BMC said about it is passed on.
            assert!(e.detail.contains(note), "{}", e.detail);
        }
        let f = state.lock().unwrap();
        // The BMC did get the request, and did answer 200.
        assert_eq!(f.count("PATCH", a::SYSTEM), 1);
        assert_eq!(
            f.docs[a::SYSTEM]["Boot"]["BootSourceOverrideTarget"],
            "None"
        );
        assert_eq!(f.open_sessions(), 0);
    }
}

#[tokio::test]
async fn a_patch_carries_if_match_where_the_bmc_demands_it() {
    let (bmc, state) = start(ilo_like(), |f| f.version = 41).await;
    Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::Hdd)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1, "the PATCH was not accepted first time");
    assert_eq!(writes[0].if_match.as_deref(), Some("W/\"41\""));
    assert_eq!(writes[0].raw, format!("{}/", b::SYSTEM));
    assert_eq!(f.docs[b::SYSTEM]["Boot"]["BootSourceOverrideTarget"], "Hdd");
    assert_eq!(
        f.docs[b::SYSTEM]["Boot"]["BootSourceOverrideEnabled"],
        "Once"
    );
}

#[tokio::test]
async fn an_etag_that_is_only_in_the_document_is_used() {
    let (bmc, state) = start(ilo_like(), |f| {
        f.etag_in_body = true;
        f.version = 7;
    })
    .await;
    Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::Pxe)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].if_match.as_deref(), Some("W/\"7\""));
    assert_eq!(f.docs[b::SYSTEM]["Boot"]["BootSourceOverrideTarget"], "Pxe");
}

#[tokio::test]
async fn a_stale_etag_is_retried_once_without_the_condition() {
    let (bmc, state) = start(openbmc_like(), |f| f.volatile_etag = true).await;
    Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::BiosSetup)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 2);
    assert!(writes[0].if_match.is_some());
    assert_eq!(writes[1].if_match, None);
    assert_eq!(writes[0].body, writes[1].body);
    assert_eq!(
        f.docs[a::SYSTEM]["Boot"]["BootSourceOverrideTarget"],
        "BiosSetup"
    );
}

#[tokio::test]
async fn clearing_the_override_lands() {
    let (bmc, state) = start(openbmc_like(), |f| {
        let boot = &mut f.docs.get_mut(a::SYSTEM).unwrap()["Boot"];
        boot["BootSourceOverrideEnabled"] = json!("Once");
        boot["BootSourceOverrideTarget"] = json!("Pxe");
    })
    .await;
    Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::None)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    assert_eq!(
        f.writes()[0].body,
        json!({"Boot": {
            "BootSourceOverrideEnabled": "Disabled",
            "BootSourceOverrideTarget": "None",
        }})
    );
    assert_eq!(
        f.docs[a::SYSTEM]["Boot"]["BootSourceOverrideEnabled"],
        "Disabled"
    );
}

#[tokio::test]
async fn clearing_does_not_send_a_target_the_bmc_does_not_list() {
    let (bmc, state) = start(openbmc_like(), |f| {
        let boot = &mut f.docs.get_mut(a::SYSTEM).unwrap()["Boot"];
        boot["BootSourceOverrideEnabled"] = json!("Once");
        boot["BootSourceOverrideTarget"] = json!("Pxe");
        boot["BootSourceOverrideTarget@Redfish.AllowableValues"] = json!(["Pxe", "Hdd", "Cd"]);
    })
    .await;
    Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::None)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(
        writes[0].body,
        json!({"Boot": {"BootSourceOverrideEnabled": "Disabled"}})
    );
    assert_eq!(
        f.docs[a::SYSTEM]["Boot"]["BootSourceOverrideEnabled"],
        "Disabled"
    );
}

#[tokio::test]
async fn a_boot_target_the_bmc_does_not_list_is_not_sent() {
    let (bmc, state) = start(openbmc_like(), |f| {
        f.docs.get_mut(a::SYSTEM).unwrap()["Boot"]
            ["BootSourceOverrideTarget@Redfish.AllowableValues"] = json!(["None", "Pxe", "Hdd"]);
    })
    .await;
    let r = Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::BiosSetup)
        .await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn a_system_without_boot_override_gets_no_patch() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let boot = Plugin.boot_state(&bmc.target(), &creds()).await.unwrap();
    assert!(boot.allowed.is_empty());
    assert_eq!(boot.pending, None);
    let r = Plugin
        .set_boot_once(&bmc.target(), &creds(), BootTarget::Pxe)
        .await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let f = state.lock().unwrap();
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

// ----------------------------------------------------------------- indicator

#[tokio::test]
async fn the_modern_indicator_property_is_switched() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    Plugin
        .set_indicator(&bmc.target(), &creds(), true)
        .await
        .unwrap();
    {
        let f = state.lock().unwrap();
        let writes = f.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].path, a::SYSTEM);
        assert_eq!(writes[0].body, json!({"LocationIndicatorActive": true}));
        assert_eq!(f.docs[a::SYSTEM]["LocationIndicatorActive"], true);
    }
    Plugin
        .set_indicator(&bmc.target(), &creds(), false)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.docs[a::SYSTEM]["LocationIndicatorActive"], false);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn the_older_indicator_property_is_switched_with_if_match() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    Plugin
        .set_indicator(&bmc.target(), &creds(), true)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].body, json!({"IndicatorLED": "Lit"}));
    assert!(writes[0].if_match.is_some());
    assert_eq!(f.docs[b::SYSTEM]["IndicatorLED"], "Lit");
}

#[tokio::test]
async fn an_indicator_on_the_chassis_is_found() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(ilo_like(), |f| {
        f.docs
            .get_mut(b::SYSTEM)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("IndicatorLED");
        let chassis = f.docs.get_mut(b::CHASSIS).unwrap();
        chassis["IndicatorLED"] = json!("Off");
        chassis["IndicatorLED@Redfish.AllowableValues"] = json!(["Blinking", "Off"]);
        f.docs.get_mut(b::SYSTEM).unwrap()["Links"] =
            json!({"Chassis": [{"@odata.id": "/redfish/v1/Chassis/1/"}]});
    })
    .await;
    Plugin
        .set_indicator(&bmc.target(), &creds(), true)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].path, b::CHASSIS);
    // "Lit" is not among the values this chassis takes.
    assert_eq!(writes[0].body, json!({"IndicatorLED": "Blinking"}));
    assert_eq!(f.docs[b::CHASSIS]["IndicatorLED"], "Blinking");
}

#[tokio::test]
async fn set_indicator_that_the_bmc_accepts_but_ignores_is_an_error() {
    for (fake, path) in [(openbmc_like(), a::SYSTEM), (ilo_like(), b::SYSTEM)] {
        let (bmc, state) = start(fake, |f| f.ignore_writes = true).await;
        let e = Plugin
            .set_indicator(&bmc.target(), &creds(), true)
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Protocol);
        let f = state.lock().unwrap();
        assert_eq!(f.count("PATCH", path), 1);
        assert_eq!(f.open_sessions(), 0);
    }
}

#[tokio::test]
async fn a_tree_without_an_indicator_gets_no_patch() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let r = Plugin.indicator(&bmc.target(), &creds()).await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let r = Plugin.set_indicator(&bmc.target(), &creds(), true).await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let f = state.lock().unwrap();
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

// ------------------------------------------------------------------ sessions

#[tokio::test]
async fn sessions_are_listed_and_ours_is_marked() {
    for fake in [openbmc_like(), ilo_like()] {
        let (bmc, state) = start(fake, |f| {
            f.add_session("alice", "198.51.100.4");
        })
        .await;
        let list = Plugin.sessions(&bmc.target(), &creds()).await.unwrap();
        assert_eq!(list.len(), 2);
        let other = list.iter().find(|s| !s.current).expect("the other one");
        assert_eq!(other.user.as_deref(), Some("alice"));
        assert_eq!(other.client.as_deref(), Some("198.51.100.4"));
        let mine = list.iter().find(|s| s.current).expect("our own");
        assert_eq!(mine.user.as_deref(), Some(USER));
        let f = state.lock().unwrap();
        assert_read_only(&f);
        // Ours is gone again; the other one is untouched.
        let left = f.docs[f.sessions.as_ref().unwrap()]["Members"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(left, 1);
    }
}

#[tokio::test]
async fn end_session_deletes_exactly_that_session() {
    for fake in [openbmc_like(), ilo_like()] {
        let (bmc, state) = start(fake, |f| {
            f.add_session("alice", "198.51.100.4");
            f.add_session("bob", "198.51.100.5");
        })
        .await;
        let list = Plugin.sessions(&bmc.target(), &creds()).await.unwrap();
        let alice = list
            .iter()
            .find(|s| s.user.as_deref() == Some("alice"))
            .unwrap()
            .id
            .clone();
        Plugin
            .end_session(&bmc.target(), &creds(), &alice)
            .await
            .unwrap();
        let f = state.lock().unwrap();
        let writes = f.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].method, "DELETE");
        assert_eq!(writes[0].raw, alice);
        let users: Vec<Value> = f
            .docs
            .iter()
            .filter(|(k, _)| k.starts_with(&format!("{}/", f.sessions.as_ref().unwrap())))
            .map(|(_, v)| v["UserName"].clone())
            .collect();
        assert_eq!(users, [json!("bob")]);
        assert_eq!(f.open_sessions(), 0);
    }
}

#[tokio::test]
async fn end_session_that_the_bmc_accepts_but_ignores_is_an_error() {
    let (bmc, state) = start(openbmc_like(), |f| {
        f.add_session("alice", "198.51.100.4");
        f.ignore_delete = true;
    })
    .await;
    let id = format!("{}/1", a::SESSIONS);
    let e = Plugin
        .end_session(&bmc.target(), &creds(), &id)
        .await
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol);
    let f = state.lock().unwrap();
    assert_eq!(f.count("DELETE", &id), 1);
    assert!(f.docs.contains_key(&id));
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn end_session_only_deletes_what_the_bmc_lists() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    for id in [
        "/redfish/v1/SessionService/Sessions/999",
        "/redfish/v1/Systems/system",
        "/redfish/v1/AccountService/Accounts/1",
    ] {
        let r = Plugin.end_session(&bmc.target(), &creds(), id).await;
        assert_eq!(kind(r), ErrorKind::Local, "{id}");
    }
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn a_service_without_sessions_lists_none() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let r = Plugin.sessions(&bmc.target(), &creds()).await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let r = Plugin.end_session(&bmc.target(), &creds(), "/x").await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let f = state.lock().unwrap();
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

// ----------------------------------------------------------------- BMC reset

#[tokio::test]
async fn reset_bmc_posts_to_the_systems_own_manager_when_no_task_runs() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let options = Plugin
        .bmc_reset_options(&bmc.target(), &creds())
        .await
        .unwrap();
    assert_eq!(options.kinds, [BmcReset::Graceful, BmcReset::Force]);
    assert_eq!(options.tasks, TaskCheck::Idle);
    assert_read_only(&state.lock().unwrap());
    Plugin
        .reset_bmc(&bmc.target(), &creds(), BmcReset::Graceful, false)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].path, a::BMC_RESET);
    assert_eq!(writes[0].body, json!({"ResetType": "GracefulRestart"}));
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn reset_bmc_is_not_sent_while_a_task_runs() {
    let (bmc, state) = start(openbmc_like(), |f| {
        let task = format!("{}/7", a::TASKS);
        f.docs.insert(
            task.clone(),
            json!({"@odata.id": task, "TaskState": "Running"}),
        );
        f.docs.get_mut(a::TASKS).unwrap()["Members"] = json!([{"@odata.id": task}]);
    })
    .await;
    let options = Plugin
        .bmc_reset_options(&bmc.target(), &creds())
        .await
        .unwrap();
    assert_eq!(options.tasks, TaskCheck::Running(1));
    for despite in [false, true] {
        let r = Plugin
            .reset_bmc(&bmc.target(), &creds(), BmcReset::Force, despite)
            .await;
        assert_eq!(kind(r), ErrorKind::Busy);
    }
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn a_restart_action_that_names_no_types_is_not_guessed_at() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    let options = Plugin
        .bmc_reset_options(&bmc.target(), &creds())
        .await
        .unwrap();
    assert!(options.kinds.is_empty());
    assert_eq!(options.tasks, TaskCheck::Unknown);
    for kind_ in [BmcReset::Graceful, BmcReset::Force] {
        let r = Plugin.reset_bmc(&bmc.target(), &creds(), kind_, true).await;
        assert_eq!(kind(r), ErrorKind::Unsupported);
    }
    assert_read_only(&state.lock().unwrap());
}

#[tokio::test]
async fn unknown_tasks_block_a_restart_unless_overridden() {
    let (bmc, state) = start(ilo_like(), |f| {
        f.docs.get_mut(b::MANAGER).unwrap()["Actions"]["#Manager.Reset"]
            ["ResetType@Redfish.AllowableValues"] = json!(["ForceRestart"]);
    })
    .await;
    let r = Plugin
        .reset_bmc(&bmc.target(), &creds(), BmcReset::Force, false)
        .await;
    assert_eq!(kind(r), ErrorKind::Busy);
    assert_read_only(&state.lock().unwrap());
    Plugin
        .reset_bmc(&bmc.target(), &creds(), BmcReset::Force, true)
        .await
        .unwrap();
    let f = state.lock().unwrap();
    let writes = f.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].raw, format!("{}/", b::MANAGER_RESET));
    assert_eq!(writes[0].body, json!({"ResetType": "ForceRestart"}));
}

#[tokio::test]
async fn a_tree_without_a_manager_has_no_bmc_restart() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let r = Plugin.bmc_reset_options(&bmc.target(), &creds()).await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let r = Plugin
        .reset_bmc(&bmc.target(), &creds(), BmcReset::Force, true)
        .await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    let f = state.lock().unwrap();
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

// --------------------------------------------------------------------- media

#[tokio::test]
async fn an_iso_is_mounted_in_the_slot_under_the_system_and_ejected() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let shelf = Arc::new(Shelf::default());
    let media = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await
        .unwrap();
    let mut status = media.status.clone();
    status
        .wait_for(|s| s.state == MediaState::Mounted)
        .await
        .unwrap();
    {
        let f = state.lock().unwrap();
        assert_eq!(f.docs[a::SLOT]["Image"], URL);
        assert_eq!(f.docs[a::SLOT]["Inserted"], true);
        let insert = format!("{}/Actions/VirtualMedia.InsertMedia", a::SLOT);
        assert_eq!(f.count("POST", &insert), 1);
        let sent = f.seen.iter().find(|s| s.path == insert).unwrap();
        assert_eq!(sent.body["Image"], URL);
        assert!(shelf.is_published());
        // The mount holds its session.
        assert_eq!(f.open_sessions(), 1);
    }
    media.eject().await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.docs[a::SLOT]["Inserted"], false);
    assert_eq!(f.docs[a::SLOT]["Image"], Value::Null);
    assert_eq!(
        f.count(
            "POST",
            &format!("{}/Actions/VirtualMedia.EjectMedia", a::SLOT)
        ),
        1
    );
    assert!(!shelf.is_published());
    assert_eq!(shelf.calls(), 1);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn media_under_the_manager_takes_the_cd_slot_and_drops_refused_parameters() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    let shelf = Arc::new(Shelf::default());
    let media = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await
        .unwrap();
    {
        let f = state.lock().unwrap();
        // The floppy slot comes first in the collection and is left alone.
        assert_eq!(f.docs[b::FLOPPY]["Inserted"], false);
        assert_eq!(f.docs[b::CD]["Image"], URL);
        let insert = format!("{}/Actions/VirtualMedia.InsertMedia", b::CD);
        let sent: Vec<_> = f.seen.iter().filter(|s| s.path == insert).collect();
        // Refused with the optional parameters, accepted with the image alone.
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].body, json!({"Image": URL}));
        assert_eq!(
            f.seen
                .iter()
                .filter(|s| s.method == "POST" && s.path.starts_with(b::FLOPPY))
                .count(),
            0
        );
    }
    media.eject().await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.docs[b::CD]["Inserted"], false);
    assert!(!shelf.is_published());
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn an_insert_that_the_bmc_accepts_but_ignores_is_an_error() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(openbmc_like(), |f| f.ignore_insert = true).await;
    let shelf = Arc::new(Shelf::default());
    let e = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await
        .err()
        .expect("a mount that is not there");
    assert_eq!(e.kind, ErrorKind::Protocol);
    let f = state.lock().unwrap();
    assert_eq!(
        f.count(
            "POST",
            &format!("{}/Actions/VirtualMedia.InsertMedia", a::SLOT)
        ),
        1
    );
    assert_eq!(f.docs[a::SLOT]["Inserted"], false);
    assert!(!shelf.is_published(), "the image is still served");
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn an_eject_that_the_bmc_accepts_but_ignores_is_an_error() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(openbmc_like(), |f| f.ignore_eject = true).await;
    let shelf = Arc::new(Shelf::default());
    let media = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await
        .unwrap();
    let e = media.eject().await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol);
    let f = state.lock().unwrap();
    assert_eq!(
        f.count(
            "POST",
            &format!("{}/Actions/VirtualMedia.EjectMedia", a::SLOT)
        ),
        1
    );
    assert_eq!(f.docs[a::SLOT]["Inserted"], true);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn somebody_elses_media_is_not_touched() {
    let (bmc, state) = start(openbmc_like(), |f| {
        let slot = f.docs.get_mut(a::SLOT).unwrap();
        slot["Image"] = json!(FOREIGN);
        slot["Inserted"] = json!(true);
    })
    .await;
    let shelf = Arc::new(Shelf::default());
    let r = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await;
    assert_eq!(kind(r), ErrorKind::Busy);
    let f = state.lock().unwrap();
    assert_read_only(&f);
    assert_eq!(f.docs[a::SLOT]["Image"], FOREIGN);
    assert_eq!(shelf.calls(), 0);
}

#[tokio::test]
async fn slots_without_the_standard_insert_action_are_unsupported() {
    let (bmc, state) = start(ilo_like(), |f| {
        for slot in [b::FLOPPY, b::CD] {
            f.docs.get_mut(slot).unwrap()["Actions"] = json!({
                "Oem": {"#Vendor.InsertVirtualMedia": {"target": format!("{slot}/Actions/Oem/X")}},
            });
        }
    })
    .await;
    let shelf = Arc::new(Shelf::default());
    let r = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await;
    assert_eq!(kind(r), ErrorKind::Unsupported);
    assert_read_only(&state.lock().unwrap());
    assert_eq!(shelf.calls(), 0);
}

#[tokio::test]
async fn a_tree_without_virtual_media_says_so() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let shelf = Arc::new(Shelf::default());
    let r = Plugin
        .mount_iso(&bmc.target(), &creds(), None, request(&shelf))
        .await;
    assert_eq!(kind(r), ErrorKind::DisabledOnBmc);
    assert_eq!(shelf.calls(), 0);
    let f = state.lock().unwrap();
    assert!(f.seen.iter().all(|s| s.method == "GET"));
}

// --------------------------------------------------------------------- login

/// The password is in no error text.
fn assert_clean(e: &Error) {
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains(WRONG), "{shown}");
    assert!(!shown.contains(PASSWORD), "{shown}");
}

#[tokio::test]
async fn a_wrong_password_is_tried_exactly_once() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let e = Plugin
        .system_info(&bmc.target(), &wrong_creds())
        .await
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.with_auth("basic"), 0);
    assert_eq!(f.with_auth("token"), 0);
    // The root (asked twice at most: with and without slash) and the login.
    assert!(f.seen.len() <= 3, "{:?}", f.seen);
}

#[tokio::test]
async fn a_wrong_password_answered_400_is_an_auth_failure_tried_once() {
    let (bmc, state) = start(ilo_like(), |_| {}).await;
    // Every operation, so none of them has a second go of its own.
    let t = bmc.target();
    let c = wrong_creds();
    let shelf = Arc::new(Shelf::default());
    let mut errors = vec![
        Plugin.system_info(&t, &c).await.unwrap_err(),
        Plugin.power(&t, &c, PowerAction::On).await.unwrap_err(),
        Plugin.boot_state(&t, &c).await.unwrap_err(),
        Plugin
            .set_boot_once(&t, &c, BootTarget::Pxe)
            .await
            .unwrap_err(),
        Plugin.indicator(&t, &c).await.unwrap_err(),
        Plugin.set_indicator(&t, &c, true).await.unwrap_err(),
        Plugin.health(&t, &c).await.unwrap_err(),
        Plugin.event_log(&t, &c, None).await.unwrap_err(),
        Plugin.sessions(&t, &c).await.unwrap_err(),
        Plugin.end_session(&t, &c, "/x").await.unwrap_err(),
        Plugin.bmc_reset_options(&t, &c).await.unwrap_err(),
        Plugin
            .reset_bmc(&t, &c, BmcReset::Force, true)
            .await
            .unwrap_err(),
    ];
    errors.push(
        Plugin
            .mount_iso(&t, &c, None, request(&shelf))
            .await
            .err()
            .unwrap(),
    );
    for e in &errors {
        assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
        assert_clean(e);
    }
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), errors.len());
    assert_eq!(f.with_auth("basic"), 0);
    assert_eq!(f.with_auth("token"), 0);
    assert_eq!(shelf.calls(), 0);
}

#[tokio::test]
async fn a_wrong_password_over_basic_auth_is_tried_exactly_once() {
    let (bmc, state) = start(minimal(), |_| {}).await;
    let e = Plugin
        .system_info(&bmc.target(), &wrong_creds())
        .await
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    let f = state.lock().unwrap();
    assert_eq!(f.with_auth("basic"), 1);
}

#[tokio::test]
async fn a_root_without_links_sessions_still_gets_a_session() {
    let (bmc, state) = start(openbmc_like(), |f| {
        f.docs
            .get_mut(ROOT)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("Links");
    })
    .await;
    let list = Plugin.sessions(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].current);
    let f = state.lock().unwrap();
    assert_eq!(f.logins(), 1);
    assert_eq!(f.with_auth("basic"), 0);
    assert_read_only(&f);
}

#[tokio::test]
async fn a_session_service_that_is_not_there_falls_back_to_basic_auth() {
    let (bmc, state) = start(minimal(), |f| {
        f.docs.get_mut(ROOT).unwrap()["SessionService"] =
            json!({"@odata.id": "/redfish/v1/SessionService"});
    })
    .await;
    let info = Plugin.system_info(&bmc.target(), &creds()).await.unwrap();
    assert_eq!(info.model.as_deref(), Some("Tree-C"));
    {
        let mut f = state.lock().unwrap();
        assert_eq!(f.count("POST", "/redfish/v1/SessionService/Sessions"), 1);
        assert!(f.with_auth("basic") > 0);
        f.seen.clear();
    }

    // And a wrong password there is judged once: by the one Basic request.
    let e = Plugin
        .system_info(&bmc.target(), &wrong_creds())
        .await
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_clean(&e);
    assert_eq!(state.lock().unwrap().with_auth("basic"), 1);
}
