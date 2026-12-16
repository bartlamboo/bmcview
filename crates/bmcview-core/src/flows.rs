//! Guided flows: several driver calls in a fixed order that stop at the
//! first step that fails and say exactly what was applied by then.
//!
//! "Install an operating system" is: mount the image, set a one-time boot
//! from CD, read the override back, restart the host. Nothing here is
//! retried and nothing is undone silently: [`undo`] is a separate call the
//! user decides on, because after a failed restart the mounted image and the
//! override are exactly what the user needs to go on by hand.

use bmcview_driver_api::{
    BootTarget, Credentials, Driver, Error, ErrorKind, Media, MediaRequest, PowerAction,
    PowerState, Target,
};

use crate::audit::{Event, Open};
use crate::config::Bmc;

/// The steps of the install flow, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// Reads only: does the BMC offer what the flow needs, and which
    /// restart fits the host's power state.
    Check,
    Mount,
    BootOnce,
    /// Reads the override back, apart from the driver's own check.
    ReadBack,
    Restart,
}

impl Step {
    pub const ALL: [Step; 5] = [
        Step::Check,
        Step::Mount,
        Step::BootOnce,
        Step::ReadBack,
        Step::Restart,
    ];

    /// Stable name, for logs and tests.
    pub fn name(self) -> &'static str {
        match self {
            Step::Check => "check",
            Step::Mount => "mount",
            Step::BootOnce => "boot-once",
            Step::ReadBack => "read-back",
            Step::Restart => "restart",
        }
    }
}

/// How the host is started into the installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// Power on when the host is off, otherwise a forced restart (or a
    /// power cycle when the BMC offers no forced restart).
    Auto,
    /// This action. Only actions that leave the host running are taken:
    /// power on, graceful restart, forced restart, power cycle.
    With(PowerAction),
    /// Do not touch the power; the user restarts the host.
    Leave,
}

pub struct InstallPlan {
    pub media: MediaRequest,
    pub restart: Restart,
}

/// Progress of one step, for a caller that shows the flow while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepState {
    Started,
    Done,
    Failed(Error),
}

/// What the flow changed on the BMC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// The image is mounted (and [`InstallReport::media`] holds it).
    pub mounted: bool,
    /// The one-time boot from CD was accepted by the BMC.
    pub boot_once: bool,
    /// The override was read back as set, one-time.
    pub boot_once_confirmed: bool,
    /// The power action the BMC accepted.
    pub restarted: Option<PowerAction>,
}

pub struct InstallReport {
    /// The steps that ran to their end, in order.
    pub done: Vec<Step>,
    /// The step that failed. Every later step was not started: it sent
    /// nothing.
    pub failed: Option<(Step, Error)>,
    pub applied: Applied,
    /// The mounted image. Keep it for as long as the installer needs the
    /// disc; hand it to [`undo`] or eject it.
    pub media: Option<Media>,
}

impl InstallReport {
    pub fn succeeded(&self) -> bool {
        self.failed.is_none()
    }

    /// One audit event per step that changed, or tried to change, the BMC.
    /// `image` is the name of the image for the log (a file name, or a URL
    /// without its query).
    pub fn audit_events(&self, bmc: &Bmc, image: &str) -> Vec<Event> {
        let mut events = Vec::new();
        let failure = |step: Step| match &self.failed {
            Some((s, e)) if *s == step => Some(e),
            _ => None,
        };
        let attempted = |step: Step| self.done.contains(&step) || failure(step).is_some();
        let finish = |builder: crate::audit::EventBuilder, error: Option<&Error>| match error {
            None => builder.param("flow", "install").ok(),
            Some(e) => builder.param("flow", "install").failed(e),
        };
        if attempted(Step::Mount) {
            let b = Event::of(Open::Mount, Some(bmc)).param("image", image);
            events.push(finish(b, failure(Step::Mount)));
        }
        if attempted(Step::BootOnce) {
            let b = Event::of(Open::BootOverride, Some(bmc)).param("target", "cd");
            // An override that did not read back is a failed override.
            events.push(finish(
                b,
                failure(Step::BootOnce).or(failure(Step::ReadBack)),
            ));
        }
        if attempted(Step::Restart) && self.applied.restarted.is_some()
            || failure(Step::Restart).is_some()
        {
            let b = Event::of(Open::Power, Some(bmc)).param(
                "action",
                self.applied
                    .restarted
                    .map_or_else(|| "restart".to_owned(), |a| format!("{a:?}")),
            );
            events.push(finish(b, failure(Step::Restart)));
        }
        events
    }
}

fn restart_is_allowed(action: PowerAction) -> bool {
    matches!(
        action,
        PowerAction::On
            | PowerAction::GracefulRestart
            | PowerAction::ForceRestart
            | PowerAction::PowerCycle
    )
}

/// The restart for a host in this power state, among what the BMC offers.
/// An empty `offered` means the BMC does not say: the driver decides.
fn pick_restart(
    choice: Restart,
    power: PowerState,
    offered: &[PowerAction],
) -> Result<Option<PowerAction>, Error> {
    let is_offered = |a: PowerAction| offered.is_empty() || offered.contains(&a);
    let action = match choice {
        Restart::Leave => return Ok(None),
        Restart::With(action) => {
            if !restart_is_allowed(action) {
                return Err(Error::new(
                    ErrorKind::Local,
                    format!("{action:?} does not start the host into the installer"),
                ));
            }
            action
        }
        Restart::Auto => match power {
            PowerState::Off => PowerAction::On,
            PowerState::On | PowerState::Unknown => {
                if is_offered(PowerAction::ForceRestart) {
                    PowerAction::ForceRestart
                } else {
                    PowerAction::PowerCycle
                }
            }
        },
    };
    if !is_offered(action) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!("the BMC does not offer {action:?} right now"),
        ));
    }
    Ok(Some(action))
}

/// Runs the install flow. Stops at the first failed step; the report says
/// what was applied. `progress` is told about every step as it starts and
/// ends.
pub async fn install_os(
    driver: &dyn Driver,
    target: &Target,
    creds: &Credentials,
    variant: Option<&str>,
    plan: InstallPlan,
    progress: &(dyn Fn(Step, StepState) + Send + Sync),
) -> InstallReport {
    let mut report = InstallReport {
        done: Vec::new(),
        failed: None,
        applied: Applied::default(),
        media: None,
    };
    macro_rules! step {
        ($step:expr, $work:expr) => {{
            progress($step, StepState::Started);
            match $work {
                Ok(value) => {
                    report.done.push($step);
                    progress($step, StepState::Done);
                    value
                }
                Err(e) => {
                    progress($step, StepState::Failed(e.clone()));
                    report.failed = Some(($step, e));
                    return report;
                }
            }
        }};
    }

    let restart = step!(Step::Check, {
        let caps = driver.descriptor().capabilities;
        let wants_power = plan.restart != Restart::Leave;
        if !caps.virtual_media || !caps.boot_override || (wants_power && !caps.power_control) {
            Err(Error::unsupported(
                "installing from an image (virtual media, boot override, power)",
            ))
        } else if matches!(plan.media, MediaRequest::Url(_)) && !driver.accepts_media_url(variant) {
            Err(Error::new(
                ErrorKind::Unsupported,
                "this BMC does not fetch media from a URL; mount a local image instead",
            ))
        } else if let Restart::With(action) = plan.restart
            && !restart_is_allowed(action)
        {
            // Refused before the first request.
            pick_restart(plan.restart, PowerState::Unknown, &[])
        } else if let Err(e) = driver.boot_media_ready(target, creds, variant).await {
            // Before anything is mounted or set: the host would restart
            // into whatever it boots without the image.
            Err(e)
        } else if !wants_power {
            Ok(None)
        } else {
            match driver.system_info(target, creds).await {
                Ok(info) => pick_restart(plan.restart, info.power, &info.power_actions),
                Err(e) => Err(e),
            }
        }
    });

    let media = step!(
        Step::Mount,
        driver.mount_iso(target, creds, variant, plan.media).await
    );
    report.applied.mounted = true;
    report.media = Some(media);

    step!(
        Step::BootOnce,
        driver.set_boot_once(target, creds, BootTarget::Cd).await
    );
    report.applied.boot_once = true;

    step!(
        Step::ReadBack,
        match driver.boot_state(target, creds).await {
            Ok(state) if state.pending == Some(BootTarget::Cd) && !state.continuous => Ok(()),
            Ok(state) if state.continuous => Err(Error::protocol(
                "the BMC shows the boot override as permanent, not one-time",
            )),
            Ok(_) => Err(Error::protocol(
                "the BMC accepted the boot override but does not show it",
            )),
            Err(e) => Err(e),
        }
    );
    report.applied.boot_once_confirmed = true;

    if let Some(action) = restart {
        step!(Step::Restart, driver.power(target, creds, action).await);
        report.applied.restarted = Some(action);
    }
    report
}

/// What [`undo`] did. `None` = that part was not needed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoReport {
    pub ejected: Option<Result<(), Error>>,
    pub boot_cleared: Option<Result<(), Error>>,
}

impl UndoReport {
    pub fn succeeded(&self) -> bool {
        !matches!(self.ejected, Some(Err(_))) && !matches!(self.boot_cleared, Some(Err(_)))
    }
}

/// Takes back what an install flow applied: ejects the image and clears the
/// boot override. Both are tried even when the first fails. A restart cannot
/// be taken back.
pub async fn undo(
    driver: &dyn Driver,
    target: &Target,
    creds: &Credentials,
    applied: Applied,
    media: Option<Media>,
) -> UndoReport {
    let mut report = UndoReport::default();
    if let Some(media) = media {
        report.ejected = Some(media.eject().await);
    }
    if applied.boot_once {
        report.boot_cleared = Some(driver.set_boot_once(target, creds, BootTarget::None).await);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_restart_fits_the_power_state_and_what_is_offered() {
        use PowerAction::*;
        let all = PowerAction::ALL;
        assert_eq!(
            pick_restart(Restart::Auto, PowerState::Off, &all),
            Ok(Some(On))
        );
        assert_eq!(
            pick_restart(Restart::Auto, PowerState::On, &all),
            Ok(Some(ForceRestart))
        );
        assert_eq!(
            pick_restart(Restart::Auto, PowerState::On, &[On, PowerCycle]),
            Ok(Some(PowerCycle))
        );
        assert_eq!(
            pick_restart(Restart::Auto, PowerState::Unknown, &[]),
            Ok(Some(ForceRestart))
        );
        assert_eq!(pick_restart(Restart::Leave, PowerState::On, &all), Ok(None));
        // Not offered right now.
        assert_eq!(
            pick_restart(Restart::Auto, PowerState::On, &[On])
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        assert_eq!(
            pick_restart(
                Restart::With(GracefulRestart),
                PowerState::On,
                &[ForceRestart]
            )
            .unwrap_err()
            .kind,
            ErrorKind::Unsupported
        );
        // Never a restart: these leave the host off, or are a diagnostic.
        for action in [Nmi, ForceOff, GracefulShutdown] {
            assert_eq!(
                pick_restart(Restart::With(action), PowerState::On, &all)
                    .unwrap_err()
                    .kind,
                ErrorKind::Local,
                "{action:?}"
            );
        }
    }
}
