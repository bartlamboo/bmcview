//! One Redfish session kept open for repeated cheap reads: the power state
//! for a watch on a single BMC, and the read-only look at the services for
//! "Diagnose". Nothing here writes to the BMC except the login and the
//! logout of its own session.

use bmcview_driver_api::{
    Check, Credentials, Diagnosis, Error, ErrorKind, Monitor, PowerState, Target, async_trait,
};
use serde_json::Value;

use crate::redfish::Redfish;

/// The power state a computer system document states.
pub fn power_state(system: &Value) -> PowerState {
    match system.get("PowerState").and_then(Value::as_str) {
        Some("On") | Some("PoweringOn") => PowerState::On,
        Some("Off") | Some("PoweringOff") => PowerState::Off,
        _ => PowerState::Unknown,
    }
}

struct RedfishMonitor {
    rf: Redfish,
}

#[async_trait]
impl Monitor for RedfishMonitor {
    /// One GET of the computer system on the session the monitor holds.
    async fn power(&mut self) -> Result<PowerState, Error> {
        let (_, system) = self.rf.system().await?;
        Ok(power_state(&system))
    }

    async fn close(self: Box<Self>) {
        self.rf.logout().await;
    }
}

/// Logs in once; every [`Monitor::power`] after that is a read on the same
/// session and [`Monitor::close`] ends it.
pub async fn open(target: &Target, creds: &Credentials) -> Result<Box<dyn Monitor>, Error> {
    let rf = Redfish::login(target, creds).await?;
    Ok(Box::new(RedfishMonitor { rf }))
}

/// What the virtual-media slots say without touching them: free when a slot
/// for a CD image holds nothing.
async fn media_check(rf: &Redfish) -> Check {
    let slots = match rf.media_slots().await {
        Ok(slots) => slots,
        Err(e) => return Check::Failed(e),
    };
    let cd: Vec<_> = slots.iter().filter(|s| s.takes_cd()).collect();
    if cd.is_empty() {
        // No slot is listed: this read cannot tell why.
        return Check::NotChecked;
    }
    if cd.iter().all(|s| s.inserted) {
        return Check::Failed(Error::new(
            ErrorKind::Busy,
            "every virtual-media slot already holds an image",
        ));
    }
    Check::Passed
}

/// "Diagnose" for a BMC whose sessions and virtual media are Redfish: one
/// login, GET requests only, one logout. The console is not looked at:
/// Redfish does not describe a console slot.
pub async fn diagnose(target: &Target, creds: &Credentials) -> Result<Diagnosis, Error> {
    let rf = Redfish::login(target, creds).await?;
    let mut found = Diagnosis::default();
    match rf.sessions().await {
        Ok(list) => {
            found.sessions = Check::Passed;
            found.session_count = Some(list.len());
        }
        Err(e) if e.kind == ErrorKind::Unsupported => {}
        Err(e) => found.sessions = Check::Failed(e),
    }
    found.media = media_check(&rf).await;
    rf.logout().await;
    Ok(found)
}
