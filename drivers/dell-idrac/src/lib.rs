//! bmcview driver: Dell iDRAC9 and iDRAC10. Protocol:
//! `docs/spec/dell-idrac.md`. The older generation speaks another console
//! protocol and has its own driver.

mod console;
mod rfb;
mod session;

use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Capabilities, Console, Credentials,
    Descriptor, Driver, Error, Health, Indicator, LogPage, Media, MediaRequest, PowerAction, Probe,
    SessionInfo, SystemInfo, Target, async_trait,
};
use bmcview_kit::{redfish_media, redfish_ops};

static DESCRIPTOR: Descriptor = Descriptor {
    id: "dell-idrac",
    name: "Dell iDRAC9 / iDRAC10",
    badge: "iDRAC9/10",
    icon: Some(bmcview_driver_api::Icon {
        tile: [0, 112, 200],
        mark: bmcview_driver_api::Mark::Letters("iD"),
    }),
    default_port: 443,
    variants: &["idrac9", "idrac10"],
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

    /// UNVERIFIED (from the vendor's documentation, never run against a
    /// BMC): `console com2` at the SSH command prompt connects to the host's
    /// serial port, Ctrl+\ (the default quit key) leaves it.
    fn serial_profile(&self, _variant: Option<&str>) -> Option<bmcview_driver_api::SerialProfile> {
        Some(bmcview_driver_api::SerialProfile {
            ssh_port: 22,
            prompts: vec!["racadm>>".to_owned(), "->".to_owned()],
            command: "console com2".to_owned(),
            exit_sequence: vec![0x1c],
            check_service_state: true,
            discover: false,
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
        variant: Option<&str>,
    ) -> Result<Console, Error> {
        console::open(target, creds, variant).await
    }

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
