//! Supermicro BMCs with the ATEN web stack (X10 generation): console over
//! the BMC's HTML5 viewer websocket, ISO mounting over its media channel,
//! system information and power through its web interface.
//! `docs/spec/supermicro-aten.md`.

mod console;
mod manage;
mod media;
mod rfb;
mod session;
pub mod video;

use bmcview_driver_api::{
    Capabilities, Console, Credentials, Descriptor, Driver, Error, Media, MediaRequest,
    PowerAction, Probe, SystemInfo, Target, async_trait,
};

static DESCRIPTOR: Descriptor = Descriptor {
    id: "supermicro-aten",
    name: "Supermicro (ATEN)",
    badge: "Supermicro",
    icon: Some(bmcview_driver_api::Icon {
        tile: [0, 132, 80],
        mark: bmcview_driver_api::Mark::Letters("SM"),
    }),
    default_port: 443,
    variants: &["x10"],
    capabilities: Capabilities {
        system_info: true,
        power_control: true,
        console: true,
        keyboard: true,
        mouse: true,
        virtual_media: true,
        ..Capabilities::NONE
    },
};

pub struct Plugin;

#[async_trait]
impl Driver for Plugin {
    fn descriptor(&self) -> &Descriptor {
        &DESCRIPTOR
    }

    /// The SSH service is a SMASH command line; `start /system1/sol1`
    /// connects to the host's serial port. Entering and leaving were seen
    /// on a real X10 board, bytes from a host's serial port never were
    /// (hence still `Documented`). The BMC itself says how to leave:
    /// "press <Enter>, <Esc>, and then <T>" - without the Enter it does
    /// not return to its prompt. The SSH service of these boards is old,
    /// hence `legacy_algorithms`.
    fn serial_profile(&self, _variant: Option<&str>) -> Option<bmcview_driver_api::SerialProfile> {
        Some(bmcview_driver_api::SerialProfile {
            ssh_port: 22,
            prompts: vec!["->".to_owned()],
            command: "start /system1/sol1".to_owned(),
            exit_sequence: vec![b'\r', 0x1b, b'T'],
            check_service_state: false,
            discover: false,
            legacy_algorithms: true,
            provenance: bmcview_driver_api::Provenance::Documented,
        })
    }

    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        session::probe(target).await
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        manage::system_info(target, creds).await
    }

    async fn power(
        &self,
        target: &Target,
        creds: &Credentials,
        action: PowerAction,
    ) -> Result<(), Error> {
        manage::power(target, creds, action).await
    }

    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        console::open(target, creds).await
    }

    /// The image travels over the driver's own connection; the request's
    /// publisher is not used.
    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        media::mount(target, creds, request).await
    }
}
