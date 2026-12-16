//! bmcview driver: AMI MegaRAC (SP-X and its unbranded siblings). Protocol:
//! `docs/spec/ami-megarac.md`.

mod console;
mod ivtp;
mod media;
mod session;
pub mod video;

use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Capabilities, Console, Credentials,
    Descriptor, Driver, Error, Health, Indicator, LogPage, Media, MediaRequest, PowerAction, Probe,
    SessionInfo, SystemInfo, Target, async_trait,
};
use bmcview_kit::redfish_ops;

static DESCRIPTOR: Descriptor = Descriptor {
    id: "ami-megarac",
    name: "AMI MegaRAC (ASUS, Gigabyte, ASRock Rack)",
    badge: "AMI MegaRAC",
    icon: Some(bmcview_driver_api::Icon {
        tile: [196, 38, 46],
        mark: bmcview_driver_api::Mark::Letters("AMI"),
    }),
    default_port: 443,
    variants: &[session::BRANDED, session::UNBRANDED],
    capabilities: Capabilities {
        system_info: true,
        power_control: true,
        console: true,
        keyboard: true,
        mouse: true,
        virtual_media: true,
        boot_override: true,
        indicator: true,
        health: true,
        event_log: true,
        sessions: true,
        bmc_reset: true,
    },
};

pub struct Plugin;

#[async_trait]
impl Driver for Plugin {
    fn descriptor(&self) -> &Descriptor {
        &DESCRIPTOR
    }

    /// UNVERIFIED, and deliberately without a fixed command: what the SSH
    /// service of this firmware family offers differs per board vendor, so
    /// only a serial console the BMC itself advertises through its standard
    /// management interface (port and entry command) is used. A BMC that
    /// advertises none answers `Unsupported`.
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
        session::probe(target).await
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

    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        console::open(target, creds).await
    }

    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        media::mount(target, creds, request).await
    }

    async fn boot_media_ready(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<(), Error> {
        media::present_at_power_on(target, creds).await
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
}
