//! bmcview driver: any BMC that speaks standard DMTF Redfish and has no
//! driver of its own (DECISIONS D-018). Management and Redfish virtual media
//! only: Redfish defines no remote console, so there is none here.
//!
//! This driver claims every Redfish service, so it has to be the last one in
//! the probe order.

use std::time::Duration;

use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Capabilities, Credentials, Descriptor,
    Driver, Error, Health, Indicator, LogPage, Media, MediaRequest, PowerAction, Probe,
    SessionInfo, SystemInfo, Target, async_trait,
};
use bmcview_kit::{http, redfish_media, redfish_ops};
use serde_json::Value;

const VARIANT: &str = "redfish";

static DESCRIPTOR: Descriptor = Descriptor {
    id: "redfish",
    name: "Redfish (generic)",
    badge: "Redfish",
    icon: Some(bmcview_driver_api::Icon {
        tile: [0, 136, 150],
        mark: bmcview_driver_api::Mark::Fish,
    }),
    default_port: 443,
    variants: &[VARIANT],
    capabilities: Capabilities {
        system_info: true,
        power_control: true,
        console: false,
        keyboard: false,
        mouse: false,
        virtual_media: true,
        boot_override: true,
        indicator: true,
        health: true,
        event_log: true,
        sessions: true,
        bmc_reset: true,
    },
};

/// The service root, with and without the trailing slash: a service has to
/// know both, and some only answer one (redirects are not followed).
const ROOTS: [&str; 2] = ["/redfish/v1/", "/redfish/v1"];

/// True for a Redfish service root: it states its protocol version and links
/// to the systems or the managers. A login page, a portal's JSON or an error
/// document does not.
fn is_service_root(v: &Value) -> bool {
    let version = v
        .get("RedfishVersion")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let linked = |key: &str| {
        v.pointer(&format!("/{key}/@odata.id"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with('/'))
    };
    version && (linked("Systems") || linked("Managers"))
}

async fn probe(target: &Target) -> Result<Option<Probe>, Error> {
    let client = http::client(target)?;
    for path in ROOTS {
        let response = client
            .get(format!("{}{path}", target.base_url()))
            .timeout(Duration::from_secs(6))
            .send()
            .await
            .map_err(|e| http::error("probe", e))?;
        // Only a plain 200 counts: a redirect leads to a login page, and a
        // 401 means the root is not the open document the standard demands.
        if response.status() != http::StatusCode::OK {
            continue;
        }
        let Ok(body) = response.json::<Value>().await else {
            continue;
        };
        if is_service_root(&body) {
            return Ok(Some(Probe {
                variant: VARIANT.to_owned(),
                // The root does not carry the firmware version.
                firmware: None,
            }));
        }
    }
    Ok(None)
}

pub struct Plugin;

#[async_trait]
impl Driver for Plugin {
    fn descriptor(&self) -> &Descriptor {
        &DESCRIPTOR
    }

    /// UNVERIFIED on hardware: port and entry command are taken from what
    /// the BMC advertises (`ComputerSystem.SerialConsole.SSH`); a BMC that
    /// advertises none answers `Unsupported`. There is no exit sequence:
    /// leaving closes the SSH connection.
    fn serial_profile(&self, _variant: Option<&str>) -> Option<bmcview_driver_api::SerialProfile> {
        Some(bmcview_driver_api::SerialProfile {
            ssh_port: 22,
            prompts: vec![],
            command: String::new(),
            exit_sequence: Vec::new(),
            check_service_state: true,
            discover: true,
            legacy_algorithms: false,
            provenance: bmcview_driver_api::Provenance::Documented,
        })
    }

    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        probe(target).await
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        redfish_ops::system_info(target, creds).await
    }

    async fn power(
        &self,
        target: &Target,
        creds: &Credentials,
        action: PowerAction,
    ) -> Result<(), Error> {
        redfish_ops::power(target, creds, action).await
    }

    // `open_console` is the trait's default: unsupported.

    /// The BMC fetches its media itself, so a remote URL works as well.
    fn accepts_media_url(&self, _variant: Option<&str>) -> bool {
        true
    }

    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        redfish_media::mount(target, creds, request).await
    }

    async fn boot_state(&self, target: &Target, creds: &Credentials) -> Result<BootState, Error> {
        redfish_ops::boot_state(target, creds).await
    }

    async fn set_boot_once(
        &self,
        target: &Target,
        creds: &Credentials,
        boot: BootTarget,
    ) -> Result<(), Error> {
        redfish_ops::set_boot_once(target, creds, boot).await
    }

    async fn indicator(&self, target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
        redfish_ops::indicator(target, creds).await
    }

    async fn set_indicator(
        &self,
        target: &Target,
        creds: &Credentials,
        on: bool,
    ) -> Result<(), Error> {
        redfish_ops::set_indicator(target, creds, on).await
    }

    async fn health(&self, target: &Target, creds: &Credentials) -> Result<Health, Error> {
        redfish_ops::health(target, creds).await
    }

    async fn event_log(
        &self,
        target: &Target,
        creds: &Credentials,
        cursor: Option<&str>,
    ) -> Result<LogPage, Error> {
        redfish_ops::event_log(target, creds, cursor).await
    }

    async fn sessions(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        redfish_ops::sessions(target, creds).await
    }

    async fn end_session(
        &self,
        target: &Target,
        creds: &Credentials,
        id: &str,
    ) -> Result<(), Error> {
        redfish_ops::end_session(target, creds, id).await
    }

    async fn bmc_reset_options(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<BmcResetOptions, Error> {
        redfish_ops::bmc_reset_options(target, creds).await
    }

    async fn reset_bmc(
        &self,
        target: &Target,
        creds: &Credentials,
        kind: BmcReset,
        despite_unknown_tasks: bool,
    ) -> Result<(), Error> {
        redfish_ops::reset_bmc(target, creds, kind, despite_unknown_tasks).await
    }

    async fn open_monitor(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Box<dyn bmcview_driver_api::Monitor>, Error> {
        bmcview_kit::redfish_monitor::open(target, creds).await
    }

    /// Sessions and virtual media are Redfish here: both are looked at with
    /// GET requests on one session. The console is not looked at.
    async fn diagnose(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<bmcview_driver_api::Diagnosis, Error> {
        bmcview_kit::redfish_monitor::diagnose(target, creds).await
    }
}
