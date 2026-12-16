//! The interface between bmcview and a BMC driver (DECISIONS D-011).
//!
//! The application and `bmcview-core` only ever see this crate. A BMC type is
//! added by writing a crate that implements [`Driver`] and listing it in
//! `bmcview-drivers`; nothing else changes.
//!
//! Rules a driver must keep:
//!
//! * **No user-interface text.** A driver reports typed states and
//!   [`ErrorKind`]s; the application words them (D-015). [`Error::detail`] is
//!   technical English for the log and a "details" box.
//! * **Clean leave.** A console or media session runs in a task the driver
//!   spawns. Dropping the handle is not a leave: the task must run until it
//!   receives [`Input::Leave`] / the eject signal (or the BMC ends it), then
//!   send the vendor's leave messages and log the web session out. The
//!   application always calls [`Console::leave`] / [`Media::eject`].
//! * **No settings.** A driver never changes BMC configuration. If a function
//!   needs a setting the BMC has off, it fails with
//!   [`ErrorKind::DisabledOnBmc`].
//! * **Never log a password.** [`Credentials`] has no `Debug` that shows it.

mod console;
mod error;
mod macros;
mod manage;
mod media;
mod registry;
mod serial;
mod target;

pub use async_trait::async_trait;
pub use console::{
    Access, Console, ConsoleBackend, EndReason, Event, EventSink, Framebuffer, Input, Phase, Rect,
    Screen, ShareAnswer, buttons,
};
pub use error::{Error, ErrorKind};
pub use macros::{Macro, MacroStep};
pub use manage::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Check, Diagnosis, Health, Indicator,
    LogEntry, LogPage, Monitor, OpenedSession, Sensor, SensorKind, SessionInfo, SessionLedger,
    Severity, TaskCheck,
};
pub use media::{
    Media, MediaBackend, MediaRequest, MediaState, MediaStatus, Published, Publisher, RemoteUrl,
};
pub use registry::Registry;
pub use serial::{
    Provenance, Serial, SerialBackend, SerialEnd, SerialEvent, SerialInput, SerialPhase,
    SerialProfile, SerialRequest, SerialTransport,
};
pub use target::{Credentials, Proxy, ProxyKind, Target, Trust};

/// What a driver can do. The UI greys out what is missing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub system_info: bool,
    pub power_control: bool,
    pub console: bool,
    pub keyboard: bool,
    pub mouse: bool,
    pub virtual_media: bool,
    /// One-time boot override.
    pub boot_override: bool,
    /// Identify light.
    pub indicator: bool,
    /// Health and sensors.
    pub health: bool,
    pub event_log: bool,
    /// Listing and ending BMC sessions.
    pub sessions: bool,
    /// Restarting the BMC itself.
    pub bmc_reset: bool,
}

impl Capabilities {
    /// Nothing supported; the base for `..Capabilities::NONE` in a static.
    pub const NONE: Self = Self {
        system_info: false,
        power_control: false,
        console: false,
        keyboard: false,
        mouse: false,
        virtual_media: false,
        boot_override: false,
        indicator: false,
        health: false,
        event_log: false,
        sessions: false,
        bmc_reset: false,
    };
}

/// The mark on an [`Icon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// One to three letters.
    Letters(&'static str),
    /// A drawn fish.
    Fish,
}

/// A small icon for a type of BMC: a coloured tile with a mark, drawn by
/// the application. Not a maker's logo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icon {
    /// The tile's colour, as red, green, blue.
    pub tile: [u8; 3],
    pub mark: Mark,
}

/// Static facts about a driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Stable identifier stored in the config file. Never rename.
    pub id: &'static str,
    /// Name shown in the "family" selector. A product name, not translated.
    pub name: &'static str,
    /// Short text for the badge on a card.
    pub badge: &'static str,
    /// The icon shown on a card in place of the badge text, if the type
    /// has one.
    pub icon: Option<Icon>,
    /// HTTPS port used when the user gives none.
    pub default_port: u16,
    /// Firmware variants this driver distinguishes (DECISIONS D-009).
    pub variants: &'static [&'static str],
    pub capabilities: Capabilities,
}

/// Result of an unauthenticated look at a BMC: "this is mine".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// One of [`Descriptor::variants`].
    pub variant: String,
    /// Whatever the BMC says about itself without a login (may be empty).
    pub firmware: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PowerState {
    On,
    Off,
    #[default]
    Unknown,
}

/// Power actions, named by effect. A driver maps them to what its BMC offers
/// and lists only those in [`SystemInfo::power_actions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerAction {
    On,
    /// Ask the operating system to shut down.
    GracefulShutdown,
    /// Cut power now.
    ForceOff,
    /// Ask the operating system to restart.
    GracefulRestart,
    /// Reset now, power stays on.
    ForceRestart,
    /// Power off, then on.
    PowerCycle,
    /// Non-maskable interrupt (diagnostic).
    Nmi,
}

impl PowerAction {
    pub const ALL: [PowerAction; 7] = [
        PowerAction::On,
        PowerAction::GracefulShutdown,
        PowerAction::ForceOff,
        PowerAction::GracefulRestart,
        PowerAction::ForceRestart,
        PowerAction::PowerCycle,
        PowerAction::Nmi,
    ];

    /// True for everything that can lose the host's unsaved state.
    pub fn is_disruptive(self) -> bool {
        !matches!(self, PowerAction::On)
    }
}

/// What a BMC reports about its machine after a login.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemInfo {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub board_serial: Option<String>,
    /// Serial of the enclosure, where the BMC keeps one apart from the
    /// system serial.
    pub chassis_serial: Option<String>,
    pub asset_tag: Option<String>,
    pub hostname: Option<String>,
    /// MAC address of the BMC's own network port.
    pub bmc_mac: Option<String>,
    /// MAC addresses of the host's network ports, as far as the BMC knows.
    pub nic_macs: Vec<String>,
    pub bios_version: Option<String>,
    pub bmc_firmware: Option<String>,
    pub power: PowerState,
    /// Actions this BMC offers right now, as it advertises them.
    pub power_actions: Vec<PowerAction>,
    /// The variant as established with a login (may refine the probe).
    pub variant: Option<String>,
    /// Where the data came from, e.g. `redfish` or `web` (for the report).
    pub source: &'static str,
}

#[async_trait]
pub trait Driver: Send + Sync {
    fn descriptor(&self) -> &Descriptor;

    /// Unauthenticated: is this BMC one of mine? `Ok(None)` = no. Must not
    /// attempt a login and must not follow redirects blindly (a BMC that
    /// redirects every unknown path would be claimed by the wrong driver).
    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        let _ = target;
        Ok(None)
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("system information"))
    }

    async fn power(
        &self,
        target: &Target,
        creds: &Credentials,
        action: PowerAction,
    ) -> Result<(), Error> {
        let _ = (target, creds, action);
        Err(Error::unsupported("power control"))
    }

    /// Key macros that are useful on this family of BMCs (key positions
    /// only), offered in the console next to the user's own.
    fn macros(&self) -> Vec<Macro> {
        Vec::new()
    }

    /// Opens the remote console. Returns once the session is established
    /// (logged in, console accepted); the first picture may follow later.
    /// `variant` is what the probe / stored record says, if known.
    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
    ) -> Result<Console, Error> {
        let _ = (target, creds, variant);
        Err(Error::unsupported("remote console"))
    }

    /// True when [`Driver::mount_iso`] takes [`MediaRequest::Url`]: the BMC
    /// fetches the image itself. A driver that pushes the data answers
    /// `Unsupported` to a URL without sending anything.
    fn accepts_media_url(&self, variant: Option<&str>) -> bool {
        let _ = variant;
        false
    }

    /// Presents an ISO image to the host as a virtual CD/DVD. Returns once
    /// the BMC has accepted the media.
    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        let _ = (target, creds, variant, request);
        Err(Error::unsupported("virtual media"))
    }

    /// Fails when an image mounted now would NOT be in the drive while the
    /// host powers on, so the host could not boot from it. Asked before a
    /// flow that mounts and then restarts; a plain mount does not ask.
    /// "Cannot tell" is `Ok`: only a known obstacle is an error, and its
    /// text says what to change on the BMC.
    async fn boot_media_ready(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
    ) -> Result<(), Error> {
        let _ = (target, creds, variant);
        Ok(())
    }

    /// Reads the boot override.
    async fn boot_state(&self, target: &Target, creds: &Credentials) -> Result<BootState, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("boot override"))
    }

    /// Sets a ONE-TIME boot override (or clears it with
    /// [`BootTarget::None`]) and reads it back; a BMC that accepts the
    /// request without changing anything is an error. There is no way to ask
    /// for a permanent override.
    async fn set_boot_once(
        &self,
        target: &Target,
        creds: &Credentials,
        boot: BootTarget,
    ) -> Result<(), Error> {
        let _ = (target, creds, boot);
        Err(Error::unsupported("boot override"))
    }

    async fn indicator(&self, target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("identify light"))
    }

    /// Switches the identify light and reads it back.
    async fn set_indicator(
        &self,
        target: &Target,
        creds: &Credentials,
        on: bool,
    ) -> Result<(), Error> {
        let _ = (target, creds, on);
        Err(Error::unsupported("identify light"))
    }

    async fn health(&self, target: &Target, creds: &Credentials) -> Result<Health, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("health"))
    }

    /// One page of the event log, newest first where the BMC orders it so.
    /// `cursor` is [`LogPage::next`] of the previous page.
    async fn event_log(
        &self,
        target: &Target,
        creds: &Credentials,
        cursor: Option<&str>,
    ) -> Result<LogPage, Error> {
        let _ = (target, creds, cursor);
        Err(Error::unsupported("event log"))
    }

    async fn sessions(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("session list"))
    }

    /// Ends one BMC session by the id [`Driver::sessions`] gave.
    async fn end_session(
        &self,
        target: &Target,
        creds: &Credentials,
        id: &str,
    ) -> Result<(), Error> {
        let _ = (target, creds, id);
        Err(Error::unsupported("ending a session"))
    }

    /// What this family's serial console over SSH needs, as data. `None` =
    /// the family has no such console (or none is known).
    fn serial_profile(&self, variant: Option<&str>) -> Option<SerialProfile> {
        let _ = variant;
        None
    }

    /// Opens the host's serial console. The connection is made by
    /// `request.transport`; the driver only supplies [`Driver::serial_profile`].
    async fn open_serial(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
        request: SerialRequest,
    ) -> Result<Serial, Error> {
        match self.serial_profile(variant) {
            Some(profile) => {
                request
                    .transport
                    .open(target, creds, &profile, &request)
                    .await
            }
            None => Err(Error::unsupported("serial console")),
        }
    }

    async fn bmc_reset_options(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<BmcResetOptions, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("BMC restart"))
    }

    /// Restarts the BMC. Refused with [`ErrorKind::Busy`] while the BMC runs
    /// a task; when the BMC does not say whether it does, refused unless
    /// `despite_unknown_tasks`.
    async fn reset_bmc(
        &self,
        target: &Target,
        creds: &Credentials,
        kind: BmcReset,
        despite_unknown_tasks: bool,
    ) -> Result<(), Error> {
        let _ = (target, creds, kind, despite_unknown_tasks);
        Err(Error::unsupported("BMC restart"))
    }

    /// "Diagnose": logs in ONCE and looks at the BMC's services without
    /// using them. `Err` means the login itself failed (wrong password, full
    /// session table, ...); what is wrong with a service after a good login
    /// goes into the [`Diagnosis`].
    ///
    /// The default makes one authenticated read (the session list where the
    /// driver has one, else the system information) and cannot tell a failed
    /// login from a failed read: both are reported as the login failing. A
    /// driver that can look at its console and media services overrides this.
    async fn diagnose(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
    ) -> Result<Diagnosis, Error> {
        let _ = variant;
        if self.descriptor().capabilities.sessions {
            let sessions = self.sessions(target, creds).await?;
            Ok(Diagnosis {
                sessions: Check::Passed,
                session_count: Some(sessions.len()),
                ..Diagnosis::default()
            })
        } else {
            self.system_info(target, creds).await?;
            Ok(Diagnosis::default())
        }
    }

    /// Logs in once and keeps the session for repeated power-state reads
    /// (see [`Monitor`]). A driver without this cannot be watched for a
    /// power change: logging in again for every read is not an alternative.
    async fn open_monitor(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Box<dyn Monitor>, Error> {
        let _ = (target, creds);
        Err(Error::unsupported("watching the power state"))
    }
}
