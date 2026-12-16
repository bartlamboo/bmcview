//! Management functions beyond power: boot override, identify light, health,
//! event log, BMC sessions and BMC restart. All optional for a driver.

use crate::{Error, PowerState};

/// Where the host boots from on its next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BootTarget {
    /// No override: the host's own boot order.
    None,
    Pxe,
    Cd,
    Hdd,
    BiosSetup,
}

impl BootTarget {
    pub const ALL: [BootTarget; 5] = [
        BootTarget::None,
        BootTarget::Pxe,
        BootTarget::Cd,
        BootTarget::Hdd,
        BootTarget::BiosSetup,
    ];
}

/// The boot override as the BMC reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootState {
    /// Targets the BMC accepts, in [`BootTarget::ALL`] order. Empty when the
    /// BMC does not say (seen live on two firmwares): see
    /// [`BootState::choices`].
    pub allowed: Vec<BootTarget>,
    /// The override waiting for the next boot, if any.
    pub pending: Option<BootTarget>,
    /// True when the pending override is permanent rather than one-time.
    /// bmcview never sets this; it only shows it.
    pub continuous: bool,
    /// Boot mode as the BMC names it (UEFI / Legacy).
    pub mode: Option<String>,
}

impl BootState {
    /// What to offer the user: the targets the BMC lists, or every target
    /// when it lists none and judges the write itself.
    pub fn choices(&self) -> Vec<BootTarget> {
        if self.allowed.is_empty() {
            BootTarget::ALL.to_vec()
        } else {
            self.allowed.clone()
        }
    }
}

/// The identify light.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Indicator {
    On,
    Off,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    #[default]
    Unknown,
    Ok,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorKind {
    Temperature,
    Fan,
    Power,
    Voltage,
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sensor {
    pub name: String,
    pub kind: SensorKind,
    pub reading: Option<f64>,
    /// The unit as the BMC states it. Empty when it states none; a driver
    /// never invents one.
    pub unit: String,
    pub state: Severity,
}

/// Health at one moment. Not a history.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Health {
    pub rollup: Severity,
    pub sensors: Vec<Sensor>,
    /// How far the host got in booting, as the BMC names it.
    pub boot_progress: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub id: String,
    /// Timestamp exactly as the BMC gave it. BMC clocks are often wrong;
    /// entries are never re-dated.
    pub time: Option<String>,
    pub severity: Severity,
    pub message: String,
    /// Name of the log it came from.
    pub log: String,
}

/// One page of event log entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogPage {
    pub entries: Vec<LogEntry>,
    /// The BMC's own clock when the page was read.
    pub bmc_time: Option<String>,
    /// Opaque cursor for the next page; `None` at the end.
    pub next: Option<String>,
}

/// A session on the BMC (web, console, media).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Opaque id; pass it back to end the session.
    pub id: String,
    pub user: Option<String>,
    pub client: Option<String>,
    pub kind: Option<String>,
    /// True for the session this read-out itself is using.
    pub current: bool,
}

/// A session a driver opened on a BMC, as it is written to the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedSession {
    pub host: String,
    pub port: u16,
    /// The same id [`SessionInfo::id`] carries for this session.
    pub id: String,
    pub user: String,
}

/// The application's record of the sessions it opened itself. "Ours" means
/// "in this ledger", never "same user name" or "same address".
///
/// A driver calls [`SessionLedger::opened`] as soon as the BMC has handed
/// out a session and before the login returns to its caller, so that a
/// session survives in the record even when the program dies right after.
/// It never carries a token or a password.
pub trait SessionLedger: Send + Sync {
    /// Must be durable when it returns.
    fn opened(&self, session: &OpenedSession) -> Result<(), Error>;
    /// The BMC confirmed that the session is gone.
    fn closed(&self, host: &str, port: u16, id: &str);
}

/// How to restart the BMC itself (the host keeps running).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BmcReset {
    Graceful,
    Force,
}

/// Whether the BMC is busy with a task (a firmware update, for instance).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskCheck {
    Idle,
    /// This many tasks are running; a BMC restart would break them.
    Running(usize),
    /// The BMC does not say.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmcResetOptions {
    pub kinds: Vec<BmcReset>,
    pub tasks: TaskCheck,
}

/// The outcome of one service check of [`crate::Driver::diagnose`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Check {
    /// The service answered and is free to use.
    Passed,
    /// The service is not usable now: [`crate::ErrorKind::Busy`] for a held
    /// slot, [`crate::ErrorKind::DisabledOnBmc`] for a setting, and so on.
    Failed(Error),
    /// This driver has no way to look at the service without using it.
    #[default]
    NotChecked,
}

/// What [`crate::Driver::diagnose`] found after ONE login.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diagnosis {
    /// Does the console service answer, and is its slot free? Checked without
    /// opening a console.
    pub console: Check,
    /// Is a virtual-media slot free?
    pub media: Check,
    /// Could the session table be read?
    pub sessions: Check,
    /// Sessions on the BMC right now (this one included), when it says.
    pub session_count: Option<usize>,
}

/// One logged-in session kept open for repeated cheap reads (a watch on a
/// single BMC). The session is created once by
/// [`crate::Driver::open_monitor`]; a read never logs in again.
#[async_trait::async_trait]
pub trait Monitor: Send {
    /// The host's power state, read over the session this monitor holds.
    /// When the BMC has dropped the session, this fails; it must not log in
    /// again.
    async fn power(&mut self) -> Result<PowerState, Error>;

    /// Logs the session out.
    async fn close(self: Box<Self>);
}
