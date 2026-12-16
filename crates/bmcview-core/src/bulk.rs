//! Bulk actions: one action on a frozen list of BMCs, through the job
//! runner, with every rail of ruling R1.
//!
//! * The list is taken by value when the plan is made and never looked up
//!   again ([`BulkPlan`]); a BMC appears in it once.
//! * A disruptive power action on more than one BMC needs the number of
//!   BMCs typed ([`BulkPlan::confirm`]); [`run`] only takes a [`Confirmed`]
//!   plan, and nothing but `confirm` makes one.
//! * Disruptive actions run one BMC at a time, at least [`MIN_STAGGER`]
//!   apart, and halt on the first failure; going on is a new, explicit call
//!   ([`BulkReport::continue_plan`]). Power-on runs at most
//!   [`POWER_ON_AT_ONCE`] at a time.
//! * The first BMC of each credential runs alone and must succeed; a
//!   refused login stops that credential (both in the job runner).
//! * A BMC already in the requested state is skipped after a read, without
//!   a write; an action the BMC does not offer fails without a write.
//! * The non-maskable interrupt is not a bulk action: [`BulkPower`] has no
//!   such value.
//!
//! There is no way in from a command line or a link: a plan is built from
//! resolved targets in memory and from nothing else.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{
    BootTarget, Credentials, Driver, Error, ErrorKind, Indicator, Media, MediaRequest, PowerAction,
    PowerState, RemoteUrl, SystemInfo, Target,
};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::audit::{Event, Open};
use crate::config::Bmc;
use crate::csvio;
use crate::jobs::{CancelToken, Done, HALTED, JobOptions, JobRunner, JobTarget, Outcome, Progress};

/// Least time between two disruptive actions. A setting can raise it, not
/// lower it.
pub const MIN_STAGGER: Duration = Duration::from_secs(2);
/// Most power-on actions in flight at once.
pub const POWER_ON_AT_ONCE: usize = 4;
/// Most reads or light/boot/media changes in flight at once.
pub const QUIET_AT_ONCE: usize = 4;
/// How long a power-on or forced power-off may take to show.
pub const POWER_CONFIRM: Duration = Duration::from_secs(30);
const POWER_CONFIRM_STEP: Duration = Duration::from_millis(500);

/// Skip reasons, as stable text the caller can map to its own wording.
pub const ALREADY_IN_STATE: &str = "already in the requested state";
pub const ALREADY_MOUNTED: &str = "this program already holds a mounted image here";
pub const NOTHING_MOUNTED: &str = "nothing mounted by this program";

/// The power actions offered in bulk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BulkPower {
    On,
    GracefulShutdown,
    ForceOff,
    GracefulRestart,
    ForceRestart,
    PowerCycle,
}

impl BulkPower {
    pub const ALL: [BulkPower; 6] = [
        BulkPower::On,
        BulkPower::GracefulShutdown,
        BulkPower::ForceOff,
        BulkPower::GracefulRestart,
        BulkPower::ForceRestart,
        BulkPower::PowerCycle,
    ];

    pub fn action(self) -> PowerAction {
        match self {
            BulkPower::On => PowerAction::On,
            BulkPower::GracefulShutdown => PowerAction::GracefulShutdown,
            BulkPower::ForceOff => PowerAction::ForceOff,
            BulkPower::GracefulRestart => PowerAction::GracefulRestart,
            BulkPower::ForceRestart => PowerAction::ForceRestart,
            BulkPower::PowerCycle => PowerAction::PowerCycle,
        }
    }

    /// The bulk form of a power action; `None` for the one that has none.
    pub fn of(action: PowerAction) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.action() == action)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkAction {
    /// Reads the system information. Changes nothing.
    RefreshInfo,
    /// Identify light on (`true`) or off.
    Indicator(bool),
    Power(BulkPower),
    /// `BootTarget::None` clears the override.
    BootOnce(BootTarget),
    /// The BMC fetches the image itself. Local images are not offered in
    /// bulk.
    MountUrl(RemoteUrl),
    /// Ejects what a bulk mount of this program holds.
    Eject,
}

impl BulkAction {
    /// Stable name, for the result table and the audit log.
    pub fn name(&self) -> &'static str {
        match self {
            BulkAction::RefreshInfo => "refresh-info",
            BulkAction::Indicator(true) => "indicator-on",
            BulkAction::Indicator(false) => "indicator-off",
            BulkAction::Power(_) => "power",
            BulkAction::BootOnce(_) => "boot-once",
            BulkAction::MountUrl(_) => "mount-url",
            BulkAction::Eject => "eject",
        }
    }

    /// Can lose a host's unsaved state.
    pub fn is_disruptive(&self) -> bool {
        matches!(self, BulkAction::Power(p) if p.action().is_disruptive())
    }
}

/// One BMC of a bulk action, fully resolved: nothing is looked up later.
#[derive(Clone)]
pub struct BulkTarget {
    pub bmc: Bmc,
    pub driver: Arc<dyn Driver>,
    pub target: Target,
    pub creds: Credentials,
    pub variant: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No BMC in the list.
    Empty,
    /// The number of BMCs must be typed and was not, or was wrong.
    Count,
}

/// An action and the BMCs it is for, frozen.
#[derive(Clone)]
pub struct BulkPlan {
    action: BulkAction,
    targets: Vec<BulkTarget>,
}

impl BulkPlan {
    /// Freezes the list. A BMC named twice is taken once.
    pub fn new(action: BulkAction, targets: Vec<BulkTarget>) -> Result<Self, Refusal> {
        let mut seen = std::collections::HashSet::new();
        let targets: Vec<BulkTarget> = targets
            .into_iter()
            .filter(|t| seen.insert(t.bmc.id.clone()))
            .collect();
        if targets.is_empty() {
            return Err(Refusal::Empty);
        }
        Ok(Self { action, targets })
    }

    pub fn action(&self) -> &BulkAction {
        &self.action
    }

    /// The BMCs, in the order they will run. This is what a dialog shows.
    pub fn bmcs(&self) -> impl Iterator<Item = &Bmc> {
        self.targets.iter().map(|t| &t.bmc)
    }

    pub fn count(&self) -> usize {
        self.targets.len()
    }

    /// Must the user type the number of BMCs?
    pub fn needs_typed_count(&self) -> bool {
        self.action.is_disruptive() && self.targets.len() > 1
    }

    /// The only way to a plan that can run. `typed` is what the user typed
    /// as the number of BMCs; it is needed exactly when
    /// [`needs_typed_count`](Self::needs_typed_count).
    pub fn confirm(self, typed: Option<&str>) -> Result<Confirmed, Refusal> {
        if self.needs_typed_count() {
            let typed = typed.map(str::trim).unwrap_or("");
            // Digits only: "+3", "3.0" or "03" is not the number shown.
            let plain = !typed.is_empty()
                && typed.bytes().all(|b| b.is_ascii_digit())
                && !typed.starts_with('0');
            if !plain || typed.parse::<usize>().ok() != Some(self.targets.len()) {
                return Err(Refusal::Count);
            }
        }
        Ok(Confirmed(self))
    }
}

/// A plan the user confirmed. Made by [`BulkPlan::confirm`] and by
/// [`BulkReport::continue_plan`] only.
pub struct Confirmed(BulkPlan);

impl Confirmed {
    pub fn plan(&self) -> &BulkPlan {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkSettings {
    /// Time between two disruptive actions; below [`MIN_STAGGER`] counts as
    /// [`MIN_STAGGER`].
    pub stagger: Duration,
    /// How long to wait for a power-on or forced power-off to show in the
    /// power state. An action that is accepted and does not show in this
    /// time is a failure. Other power actions are reported as accepted.
    pub power_confirm: Duration,
}

impl Default for BulkSettings {
    fn default() -> Self {
        Self {
            stagger: MIN_STAGGER,
            power_confirm: POWER_CONFIRM,
        }
    }
}

/// How the runner is set for an action. Not a setting: the rails.
pub fn job_options(action: &BulkAction, settings: &BulkSettings) -> JobOptions {
    let (concurrency, stagger, halt_on_failure) = if action.is_disruptive() {
        (1, settings.stagger.max(MIN_STAGGER), true)
    } else if matches!(action, BulkAction::Power(_)) {
        (POWER_ON_AT_ONCE, Duration::ZERO, false)
    } else {
        (QUIET_AT_ONCE, Duration::ZERO, false)
    };
    JobOptions {
        concurrency,
        stagger,
        canary: true,
        halt_on_failure,
        block: None,
    }
}

/// The images bulk mounts hold, by BMC id. A mounted image lives as long as
/// its handle: keep this for as long as the application runs. Dropping it
/// ejects everything.
#[derive(Default)]
pub struct MediaShelf(Mutex<HashMap<String, Media>>);

impl MediaShelf {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Media>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True while a mount for this BMC is held and has not ended by itself.
    pub fn holds(&self, bmc_id: &str) -> bool {
        self.lock().get(bmc_id).is_some_and(|m| !m.is_finished())
    }

    pub fn put(&self, bmc_id: &str, media: Media) -> Option<Media> {
        self.lock().insert(bmc_id.to_owned(), media)
    }

    pub fn take(&self, bmc_id: &str) -> Option<Media> {
        self.lock().remove(bmc_id)
    }

    pub fn bmc_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.lock().keys().cloned().collect();
        ids.sort();
        ids
    }
}

/// One line of the result table.
#[derive(Debug, Clone)]
pub struct BulkRow {
    pub bmc: Bmc,
    pub outcome: Outcome,
    /// What "refresh info" read.
    pub info: Option<SystemInfo>,
}

pub struct BulkReport {
    action: BulkAction,
    pub rows: Vec<BulkRow>,
    targets: Vec<BulkTarget>,
}

fn outcome_name(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Ok => "ok",
        Outcome::Failed { kind, .. } => kind.name(),
        Outcome::Skipped(_) => "skipped",
        Outcome::Cancelled => "cancelled",
        Outcome::NotRun(_) => "not-run",
    }
}

fn outcome_detail(outcome: &Outcome) -> &str {
    match outcome {
        Outcome::Ok | Outcome::Cancelled => "",
        Outcome::Failed { detail, .. } => detail,
        Outcome::Skipped(reason) | Outcome::NotRun(reason) => reason,
    }
}

impl BulkReport {
    pub const CSV_HEADER: [&'static str; 7] = [
        "bmc_id", "bmc_name", "bmc_host", "action", "argument", "outcome", "detail",
    ];

    pub fn action(&self) -> &BulkAction {
        &self.action
    }

    fn argument(&self) -> String {
        match &self.action {
            BulkAction::RefreshInfo | BulkAction::Indicator(_) | BulkAction::Eject => String::new(),
            BulkAction::Power(p) => format!("{:?}", p.action()),
            BulkAction::BootOnce(t) => format!("{t:?}"),
            // Never the query: it can carry a token.
            BulkAction::MountUrl(url) => url.without_query().to_owned(),
        }
    }

    /// True when a failure halted the run and BMCs were left out for it.
    pub fn halted(&self) -> bool {
        self.rows
            .iter()
            .any(|r| matches!(&r.outcome, Outcome::NotRun(why) if why == HALTED))
    }

    /// The BMCs a halt left out, as a plan that can run: the user's
    /// explicit "continue". The list was confirmed with the first run and
    /// only shrinks; `None` when nothing was halted.
    pub fn continue_plan(&self) -> Option<Confirmed> {
        let targets: Vec<BulkTarget> = self
            .rows
            .iter()
            .zip(&self.targets)
            .filter(|(r, _)| matches!(&r.outcome, Outcome::NotRun(why) if why == HALTED))
            .map(|(_, t)| t.clone())
            .collect();
        if targets.is_empty() {
            return None;
        }
        Some(Confirmed(BulkPlan {
            action: self.action.clone(),
            targets,
        }))
    }

    /// The result table as CSV, one line per BMC.
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        csvio::write_row(&mut out, &Self::CSV_HEADER);
        let argument = self.argument();
        for row in &self.rows {
            csvio::write_row(
                &mut out,
                &[
                    row.bmc.id.as_str(),
                    row.bmc.name.as_str(),
                    row.bmc.host.as_str(),
                    self.action.name(),
                    argument.as_str(),
                    outcome_name(&row.outcome),
                    outcome_detail(&row.outcome),
                ],
            );
        }
        out
    }

    /// One audit event per BMC of the list, also for those that were not
    /// reached (the user asked for them too).
    pub fn audit_events(&self) -> Vec<Event> {
        let open = match &self.action {
            BulkAction::RefreshInfo => Open::Bulk,
            BulkAction::Indicator(_) => Open::Indicator,
            BulkAction::Power(_) => Open::Power,
            BulkAction::BootOnce(_) => Open::BootOverride,
            BulkAction::MountUrl(_) => Open::Mount,
            BulkAction::Eject => Open::Eject,
        };
        let argument = self.argument();
        self.rows
            .iter()
            .map(|row| {
                let mut b = Event::of(open, Some(&row.bmc))
                    .param("bulk", true)
                    .param("operation", self.action.name())
                    .param("of", self.rows.len());
                if !argument.is_empty() {
                    b = b.param("argument", argument.as_str());
                }
                match &row.outcome {
                    Outcome::Ok => b.ok(),
                    Outcome::Skipped(reason) => b.param("skipped", reason.as_str()).ok(),
                    Outcome::Failed { kind, detail } => b.failed_with(*kind, detail),
                    Outcome::Cancelled => b
                        .param("not_run", true)
                        .failed_with(ErrorKind::Local, "cancelled before it started"),
                    Outcome::NotRun(reason) => b
                        .param("not_run", true)
                        .failed_with(ErrorKind::Local, reason),
                }
            })
            .collect()
    }
}

/// Runs a confirmed plan and returns one row per BMC, in the order of the
/// plan. `shelf` keeps the images a bulk mount inserts; "eject" ejects from
/// it and from nowhere else.
pub async fn run(
    runner: &JobRunner,
    confirmed: Confirmed,
    settings: &BulkSettings,
    shelf: Arc<MediaShelf>,
    cancel: CancelToken,
    progress: Option<mpsc::UnboundedSender<Progress>>,
) -> BulkReport {
    let BulkPlan { action, targets } = confirmed.0;
    let options = job_options(&action, settings);
    let jobs: Vec<JobTarget> = targets
        .iter()
        .map(|t| JobTarget {
            bmc_id: t.bmc.id.clone(),
            label: t.bmc.title().to_owned(),
            key: Some(crate::credentials::guard_key(&t.bmc)),
        })
        .collect();
    let by_id: Arc<HashMap<String, BulkTarget>> = Arc::new(
        targets
            .iter()
            .map(|t| (t.bmc.id.clone(), t.clone()))
            .collect(),
    );
    let infos: Arc<Mutex<HashMap<String, SystemInfo>>> = Arc::default();
    let results = {
        let action = action.clone();
        let infos = infos.clone();
        let power_confirm = settings.power_confirm;
        runner
            .run(jobs, options, cancel, progress, move |job| {
                let action = action.clone();
                let by_id = by_id.clone();
                let infos = infos.clone();
                let shelf = shelf.clone();
                async move {
                    let Some(t) = by_id.get(&job.bmc_id) else {
                        return Err(Error::new(ErrorKind::Local, "not in the plan"));
                    };
                    one(t, &action, &shelf, &infos, power_confirm).await
                }
            })
            .await
    };
    let mut infos = std::mem::take(&mut *infos.lock().unwrap_or_else(|e| e.into_inner()));
    let rows = results
        .into_iter()
        .zip(&targets)
        .map(|(result, t)| BulkRow {
            bmc: t.bmc.clone(),
            outcome: result.outcome,
            info: infos.remove(&t.bmc.id),
        })
        .collect();
    BulkReport {
        action,
        rows,
        targets,
    }
}

fn unsupported(what: &str) -> Error {
    Error::unsupported(what)
}

/// A power action on a host in this state changes nothing.
fn power_is_moot(action: PowerAction, state: PowerState) -> bool {
    match action {
        PowerAction::On => state == PowerState::On,
        PowerAction::ForceOff | PowerAction::GracefulShutdown => state == PowerState::Off,
        _ => false,
    }
}

async fn one(
    t: &BulkTarget,
    action: &BulkAction,
    shelf: &MediaShelf,
    infos: &Mutex<HashMap<String, SystemInfo>>,
    power_confirm: Duration,
) -> Result<Done, Error> {
    let caps = t.driver.descriptor().capabilities;
    let (driver, target, creds) = (t.driver.as_ref(), &t.target, &t.creds);
    match action {
        BulkAction::RefreshInfo => {
            let info = driver.system_info(target, creds).await?;
            infos
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(t.bmc.id.clone(), info);
            Ok(Done::Done)
        }
        BulkAction::Indicator(on) => {
            if !caps.indicator {
                return Err(unsupported("identify light"));
            }
            let wanted = if *on { Indicator::On } else { Indicator::Off };
            if driver.indicator(target, creds).await? == wanted {
                return Ok(Done::Skipped(ALREADY_IN_STATE.into()));
            }
            driver.set_indicator(target, creds, *on).await?;
            Ok(Done::Done)
        }
        BulkAction::Power(power) => {
            if !caps.power_control {
                return Err(unsupported("power control"));
            }
            let action = power.action();
            let info = driver.system_info(target, creds).await?;
            if power_is_moot(action, info.power) {
                return Ok(Done::Skipped(ALREADY_IN_STATE.into()));
            }
            // Only what this BMC offers right now. A BMC that lists
            // nothing leaves it to its driver.
            if !info.power_actions.is_empty() && !info.power_actions.contains(&action) {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("the BMC does not offer {action:?} right now"),
                ));
            }
            driver.power(target, creds, action).await?;
            let wanted = match action {
                PowerAction::On => PowerState::On,
                PowerAction::ForceOff => PowerState::Off,
                // The others take as long as the operating system takes.
                _ => return Ok(Done::Done),
            };
            let deadline = Instant::now() + power_confirm;
            loop {
                if driver.system_info(target, creds).await?.power == wanted {
                    return Ok(Done::Done);
                }
                if Instant::now() >= deadline {
                    return Err(Error::protocol(
                        "the BMC accepted the power action but the power state did not change",
                    ));
                }
                tokio::time::sleep(POWER_CONFIRM_STEP).await;
            }
        }
        BulkAction::BootOnce(boot) => {
            if !caps.boot_override {
                return Err(unsupported("boot override"));
            }
            let state = driver.boot_state(target, creds).await?;
            let pending = state.pending.unwrap_or(BootTarget::None);
            if pending == *boot && (!state.continuous || *boot == BootTarget::None) {
                return Ok(Done::Skipped(ALREADY_IN_STATE.into()));
            }
            if *boot != BootTarget::None
                && !state.allowed.is_empty()
                && !state.allowed.contains(boot)
            {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("the BMC does not offer a one-time boot from {boot:?}"),
                ));
            }
            driver.set_boot_once(target, creds, *boot).await?;
            Ok(Done::Done)
        }
        BulkAction::MountUrl(url) => {
            if !caps.virtual_media || !driver.accepts_media_url(t.variant.as_deref()) {
                return Err(unsupported("mounting an image from a URL"));
            }
            if shelf.holds(&t.bmc.id) {
                return Ok(Done::Skipped(ALREADY_MOUNTED.into()));
            }
            let media = driver
                .mount_iso(
                    target,
                    creds,
                    t.variant.as_deref(),
                    MediaRequest::Url(url.clone()),
                )
                .await?;
            // A handle that ended by itself is replaced; dropping it is all
            // that is left to do with it.
            drop(shelf.put(&t.bmc.id, media));
            Ok(Done::Done)
        }
        BulkAction::Eject => match shelf.take(&t.bmc.id) {
            None => Ok(Done::Skipped(NOTHING_MOUNTED.into())),
            Some(media) => {
                media.eject().await?;
                Ok(Done::Done)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interrupt_has_no_bulk_form() {
        assert_eq!(BulkPower::of(PowerAction::Nmi), None);
        // Every other power action has one, and it maps back to itself.
        for action in PowerAction::ALL {
            if action != PowerAction::Nmi {
                assert_eq!(BulkPower::of(action).unwrap().action(), action);
            }
        }
        assert!(
            BulkPower::ALL
                .iter()
                .all(|p| p.action() != PowerAction::Nmi)
        );
        assert_eq!(BulkPower::ALL.len(), PowerAction::ALL.len() - 1);
    }

    #[test]
    fn the_rails_are_not_settings() {
        let fast = BulkSettings {
            stagger: Duration::ZERO,
            ..BulkSettings::default()
        };
        for power in BulkPower::ALL {
            let o = job_options(&BulkAction::Power(power), &fast);
            assert!(o.canary, "{power:?}");
            if power == BulkPower::On {
                assert_eq!((o.concurrency, o.halt_on_failure), (4, false));
            } else {
                // One at a time, never closer than the floor, halt.
                assert_eq!(o.concurrency, 1, "{power:?}");
                assert_eq!(o.stagger, MIN_STAGGER, "{power:?}");
                assert!(o.halt_on_failure, "{power:?}");
            }
        }
        let slow = BulkSettings {
            stagger: Duration::from_secs(30),
            ..BulkSettings::default()
        };
        assert_eq!(
            job_options(&BulkAction::Power(BulkPower::ForceOff), &slow).stagger,
            Duration::from_secs(30)
        );
        for action in [
            BulkAction::RefreshInfo,
            BulkAction::Indicator(true),
            BulkAction::BootOnce(BootTarget::Pxe),
            BulkAction::Eject,
        ] {
            let o = job_options(&action, &fast);
            assert!(o.canary && !o.halt_on_failure && o.concurrency <= 4);
        }
    }

    #[test]
    fn moot_power_actions() {
        use PowerAction::*;
        assert!(power_is_moot(On, PowerState::On));
        assert!(power_is_moot(ForceOff, PowerState::Off));
        assert!(power_is_moot(GracefulShutdown, PowerState::Off));
        assert!(!power_is_moot(On, PowerState::Off));
        assert!(!power_is_moot(On, PowerState::Unknown));
        assert!(!power_is_moot(ForceOff, PowerState::Unknown));
        for state in [PowerState::On, PowerState::Off, PowerState::Unknown] {
            for action in [GracefulRestart, ForceRestart, PowerCycle] {
                assert!(!power_is_moot(action, state));
            }
        }
    }
}
