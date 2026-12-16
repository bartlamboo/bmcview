//! Redfish management functions: boot override, identify light, health,
//! event log, sessions, BMC restart. Every write is read back: a BMC that
//! answers 2xx without changing anything is reported as a failure.

use crate::redfish::{Redfish, link, session_collection, text};
use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Error, ErrorKind, Health, Indicator,
    LogEntry, LogPage, Sensor, SensorKind, SessionInfo, Severity, TaskCheck,
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::sleep;

/// How long a switched identify light must keep its value to count.
const LIGHT_SETTLE: Duration = Duration::from_secs(3);

/// Redfish `BootSourceOverrideTarget` for a target.
pub fn boot_target_name(target: BootTarget) -> &'static str {
    match target {
        BootTarget::None => "None",
        BootTarget::Pxe => "Pxe",
        BootTarget::Cd => "Cd",
        BootTarget::Hdd => "Hdd",
        BootTarget::BiosSetup => "BiosSetup",
    }
}

fn boot_target(name: &str) -> Option<BootTarget> {
    BootTarget::ALL
        .into_iter()
        .find(|t| boot_target_name(*t) == name)
}

fn severity(v: Option<&Value>) -> Severity {
    match v.and_then(Value::as_str) {
        Some("OK") => Severity::Ok,
        Some("Warning") => Severity::Warning,
        Some("Critical") => Severity::Critical,
        _ => Severity::Unknown,
    }
}

/// `said` are the message ids of the accepted answer that were not plain
/// successes (a BMC can answer 200 and note there that it ignored a property).
fn unchanged(what: &str, wanted: &str, found: &str, said: &[String]) -> Error {
    let mut message = format!("the BMC accepted the request but {what} is {found}, not {wanted}");
    if !said.is_empty() {
        message.push_str(&format!(" (the BMC said: {})", said.join(", ")));
    }
    Error::protocol(message)
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The `ResetType` values an action advertises in an ActionInfo document.
fn action_info_values(info: &Value) -> Vec<String> {
    info.get("Parameters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|p| p.get("Name").and_then(Value::as_str) == Some("ResetType"))
        .map(|p| strings(p.get("AllowableValues")))
        .unwrap_or_default()
}

fn boot_state(system: &Value) -> BootState {
    let boot = system.get("Boot").cloned().unwrap_or(Value::Null);
    let offered = strings(boot.get("BootSourceOverrideTarget@Redfish.AllowableValues"));
    let allowed = BootTarget::ALL
        .into_iter()
        .filter(|t| offered.iter().any(|o| o == boot_target_name(*t)))
        .collect();
    let enabled = boot
        .get("BootSourceOverrideEnabled")
        .and_then(Value::as_str)
        .unwrap_or("Disabled");
    let target = boot
        .get("BootSourceOverrideTarget")
        .and_then(Value::as_str)
        .and_then(boot_target);
    let pending = match (enabled, target) {
        ("Disabled", _) | (_, None) | (_, Some(BootTarget::None)) => None,
        (_, Some(t)) => Some(t),
    };
    BootState {
        allowed,
        pending,
        continuous: pending.is_some() && enabled == "Continuous",
        mode: text(&boot, "BootSourceOverrideMode"),
    }
}

/// Where the identify light lives and how it is addressed.
struct Light {
    path: String,
    /// True for `LocationIndicatorActive`, false for the older
    /// `IndicatorLED`.
    modern: bool,
    state: Indicator,
    /// Value that switches the older property on.
    legacy_on: &'static str,
}

fn light_of(path: &str, v: &Value) -> Option<Light> {
    if let Some(active) = v.get("LocationIndicatorActive").and_then(Value::as_bool) {
        return Some(Light {
            path: path.to_owned(),
            modern: true,
            state: if active {
                Indicator::On
            } else {
                Indicator::Off
            },
            legacy_on: "Lit",
        });
    }
    let led = v.get("IndicatorLED").and_then(Value::as_str)?;
    let offered = v
        .get("IndicatorLED@Redfish.AllowableValues")
        .and_then(Value::as_array);
    let lit_offered = offered.is_none_or(|a| a.iter().any(|x| x.as_str() == Some("Lit")));
    Some(Light {
        path: path.to_owned(),
        modern: false,
        state: match led {
            "Lit" | "Blinking" => Indicator::On,
            "Off" => Indicator::Off,
            _ => Indicator::Unknown,
        },
        legacy_on: if lit_offered { "Lit" } else { "Blinking" },
    })
}

fn sensors_from(
    out: &mut Vec<Sensor>,
    parent: &Value,
    list: &str,
    kind: SensorKind,
    readings: &[(&str, &str)],
) {
    let Some(items) = parent.get(list).and_then(Value::as_array) else {
        return;
    };
    for item in items {
        let name = text(item, "Name")
            .or_else(|| text(item, "MemberId"))
            .unwrap_or_default();
        let state = severity(item.pointer("/Status/Health"));
        // A slot that is not populated has no reading and no health.
        if item.pointer("/Status/State").and_then(Value::as_str) == Some("Absent") {
            continue;
        }
        let mut found = None;
        for (key, unit) in readings {
            if let Some(n) = item.get(*key).and_then(Value::as_f64) {
                let unit = if unit.is_empty() {
                    // Fans state their unit themselves.
                    text(item, "ReadingUnits").unwrap_or_default()
                } else {
                    (*unit).to_owned()
                };
                found = Some((n, unit));
                break;
            }
        }
        let (reading, unit) = match found {
            Some((n, u)) => (Some(n), u),
            None => (None, String::new()),
        };
        out.push(Sensor {
            name,
            kind,
            reading,
            unit,
            state,
        });
    }
}

impl Redfish {
    pub async fn boot_state(&self) -> Result<BootState, Error> {
        let (_, system) = self.boot_resource().await?;
        Ok(boot_state(&system))
    }

    /// The resource that carries the boot override: the system, or its
    /// settings object when that one has the override properties. Seen live:
    /// a service that refuses a `Boot` PATCH on the system ("moved to the
    /// future state URI"), lists the targets only in the settings object and
    /// shows a pending override only there.
    async fn boot_resource(&self) -> Result<(String, Value), Error> {
        let (path, system) = self.system().await?;
        let settings = system
            .pointer("/@Redfish.Settings/SettingsObject/@odata.id")
            .and_then(Value::as_str);
        if let Some(settings) = settings
            && let Ok(doc) = self.get(settings).await
            && doc
                .get("Boot")
                .is_some_and(|b| b.get("BootSourceOverrideTarget").is_some())
        {
            return Ok((settings.to_owned(), doc));
        }
        Ok((path, system))
    }

    /// True when an override must name UEFI itself. Seen live: a settings
    /// object whose mode is unset turns into "Legacy" on its first write,
    /// which a host that boots UEFI cannot start from. The evidence for UEFI
    /// is the system's boot order of `Boot####` variables, which a legacy
    /// BIOS does not have; without it the mode is left to the BMC.
    async fn wants_uefi_mode(&self, boot: &Value) -> bool {
        let offered = strings(boot.get("BootSourceOverrideMode@Redfish.AllowableValues"));
        if !offered.iter().any(|m| m == "UEFI")
            || boot.get("BootSourceOverrideMode").and_then(Value::as_str) == Some("UEFI")
        {
            return false;
        }
        let Ok((_, system)) = self.system().await else {
            return false;
        };
        let order = strings(system.pointer("/Boot/BootOrder"));
        !order.is_empty()
            && order.iter().all(|o| {
                o.len() == 8
                    && o.starts_with("Boot")
                    && o[4..].bytes().all(|b| b.is_ascii_hexdigit())
            })
    }

    /// Sets a one-time override, or clears it with [`BootTarget::None`], and
    /// reads it back.
    pub async fn set_boot_once(&self, target: BootTarget) -> Result<(), Error> {
        let (path, system) = self.boot_resource().await?;
        let boot = system.get("Boot").cloned().unwrap_or(Value::Null);
        if boot.get("BootSourceOverrideTarget").is_none()
            && boot.get("BootSourceOverrideEnabled").is_none()
        {
            // A system without the override properties: a PATCH would be
            // answered 200 with the properties ignored, or 400.
            return Err(Error::unsupported("boot override"));
        }
        let state = boot_state(&system);
        if target != BootTarget::None
            && !state.allowed.is_empty()
            && !state.allowed.contains(&target)
        {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "the BMC does not offer boot target {}",
                    boot_target_name(target)
                ),
            ));
        }
        let offered = strings(boot.get("BootSourceOverrideTarget@Redfish.AllowableValues"));
        let uefi = self.wants_uefi_mode(&boot).await;
        let mut body = match target {
            // A BMC that lists its targets without "None" refuses the whole
            // request for it; switching the override off is enough there.
            BootTarget::None if !offered.is_empty() && !offered.iter().any(|o| o == "None") => {
                json!({"Boot": {"BootSourceOverrideEnabled": "Disabled"}})
            }
            BootTarget::None => json!({"Boot": {
                "BootSourceOverrideEnabled": "Disabled",
                "BootSourceOverrideTarget": "None",
            }}),
            t => json!({"Boot": {
                "BootSourceOverrideEnabled": "Once",
                "BootSourceOverrideTarget": boot_target_name(t),
            }}),
        };
        if target != BootTarget::None && uefi {
            body["Boot"]["BootSourceOverrideMode"] = json!("UEFI");
        }
        let said = self.patch_reporting(&path, &body).await?;
        let after = boot_state(&self.get(&path).await?);
        let wanted = (target != BootTarget::None).then_some(target);
        if target != BootTarget::None && uefi && after.mode.as_deref() != Some("UEFI") {
            return Err(unchanged(
                "the boot mode of the override",
                "UEFI",
                after.mode.as_deref().unwrap_or("none"),
                &said,
            ));
        }
        if after.pending != wanted {
            return Err(unchanged(
                "the boot override",
                boot_target_name(target),
                after.pending.map_or("None", boot_target_name),
                &said,
            ));
        }
        if after.continuous {
            return Err(Error::protocol(
                "the BMC made the boot override permanent instead of one-time",
            ));
        }
        Ok(())
    }

    /// Every place that carries an identify light: the newer property
    /// first, wherever it is; then the older one.
    async fn lights(&self) -> Result<Vec<Light>, Error> {
        let (system_path, system) = self.system().await?;
        let chassis = self.chassis().await.ok().flatten();
        let mut found: Vec<Light> = [Some((system_path, system)), chassis]
            .into_iter()
            .flatten()
            .filter_map(|(path, v)| light_of(&path, &v))
            .collect();
        found.sort_by_key(|l| !l.modern);
        if found.is_empty() {
            return Err(Error::unsupported("identify light"));
        }
        Ok(found)
    }

    pub async fn indicator(&self) -> Result<Indicator, Error> {
        Ok(self.lights().await?.remove(0).state)
    }

    async fn light_at(&self, path: &str) -> Result<Indicator, Error> {
        Ok(light_of(path, &self.get(path).await?).map_or(Indicator::Unknown, |l| l.state))
    }

    /// Switches the identify light and reads it back twice: at once, and
    /// again after [`LIGHT_SETTLE`]. Some BMCs accept the request, show
    /// the new value for one read and drop it within a second; that is
    /// not a light that was switched. When one place does not hold the
    /// value, the next place that carries a light is tried.
    pub async fn set_indicator(&self, on: bool) -> Result<(), Error> {
        let wanted = if on { Indicator::On } else { Indicator::Off };
        let name = if on { "on" } else { "off" };
        let mut failure = None;
        for light in self.lights().await? {
            let body = if light.modern {
                json!({"LocationIndicatorActive": on})
            } else {
                json!({"IndicatorLED": if on { light.legacy_on } else { "Off" }})
            };
            let said = self.patch_reporting(&light.path, &body).await?;
            let mut after = self.light_at(&light.path).await?;
            if after == wanted {
                sleep(LIGHT_SETTLE).await;
                after = self.light_at(&light.path).await?;
                if after == wanted {
                    return Ok(());
                }
                failure = Some(Error::protocol(format!(
                    "the BMC switched the identify light {name} and dropped it again within {} s",
                    LIGHT_SETTLE.as_secs()
                )));
            } else {
                failure = Some(unchanged(
                    "the identify light",
                    name,
                    &format!("{after:?}").to_lowercase(),
                    &said,
                ));
            }
        }
        Err(failure.unwrap_or_else(|| Error::unsupported("identify light")))
    }

    pub async fn health(&self) -> Result<Health, Error> {
        let (_, system) = self.system().await?;
        let rollup = match severity(system.pointer("/Status/HealthRollup")) {
            Severity::Unknown => severity(system.pointer("/Status/Health")),
            s => s,
        };
        let mut sensors = Vec::new();
        if let Some((_, chassis)) = self.chassis().await.ok().flatten() {
            if let Some(path) = link(&chassis, "Thermal")
                && let Ok(thermal) = self.get(&path).await
            {
                sensors_from(
                    &mut sensors,
                    &thermal,
                    "Temperatures",
                    SensorKind::Temperature,
                    &[("ReadingCelsius", "°C")],
                );
                sensors_from(
                    &mut sensors,
                    &thermal,
                    "Fans",
                    SensorKind::Fan,
                    &[("Reading", ""), ("ReadingRPM", "RPM")],
                );
            }
            if let Some(path) = link(&chassis, "Power")
                && let Ok(power) = self.get(&path).await
            {
                sensors_from(
                    &mut sensors,
                    &power,
                    "PowerControl",
                    SensorKind::Power,
                    &[("PowerConsumedWatts", "W")],
                );
                sensors_from(
                    &mut sensors,
                    &power,
                    "PowerSupplies",
                    SensorKind::Power,
                    &[("PowerInputWatts", "W"), ("LastPowerOutputWatts", "W")],
                );
                sensors_from(
                    &mut sensors,
                    &power,
                    "Voltages",
                    SensorKind::Voltage,
                    &[("ReadingVolts", "V")],
                );
            }
            // A tree without the Thermal and Power resources keeps its
            // readings in the chassis' sensor collection.
            if sensors.is_empty()
                && let Some(collection) = link(&chassis, "Sensors")
            {
                self.sensor_collection(&mut sensors, &collection).await;
            }
        }
        Ok(Health {
            rollup,
            sensors,
            boot_progress: system
                .pointer("/BootProgress/LastState")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    /// Readings out of a `Sensors` collection: one request per sensor, so at
    /// most [`MAX_SENSORS`] are read. Best effort, like the rest of health.
    async fn sensor_collection(&self, out: &mut Vec<Sensor>, collection: &str) {
        const MAX_SENSORS: usize = 64;
        let Ok(members) = self.members(collection).await else {
            return;
        };
        for path in members.into_iter().take(MAX_SENSORS) {
            let Ok(v) = self.get(&path).await else {
                continue;
            };
            if v.pointer("/Status/State").and_then(Value::as_str) == Some("Absent") {
                continue;
            }
            let kind = match v.get("ReadingType").and_then(Value::as_str) {
                Some("Temperature") => SensorKind::Temperature,
                Some("Rotational") => SensorKind::Fan,
                Some("Power") => SensorKind::Power,
                Some("Voltage") => SensorKind::Voltage,
                _ => SensorKind::Other,
            };
            let reading = v.get("Reading").and_then(Value::as_f64);
            let unit = match text(&v, "ReadingUnits").as_deref() {
                _ if reading.is_none() => String::new(),
                Some("Cel") => "°C".to_owned(),
                Some(u) => u.to_owned(),
                None => String::new(),
            };
            out.push(Sensor {
                name: text(&v, "Name")
                    .or_else(|| text(&v, "Id"))
                    .unwrap_or_default(),
                kind,
                reading,
                unit,
                state: severity(v.pointer("/Status/Health")),
            });
        }
    }

    /// Entry collections of every log service of the system, the manager and
    /// the chassis, in that order: (name, path).
    pub async fn log_services(&self) -> Result<Vec<(String, String)>, Error> {
        let mut out = Vec::new();
        let (_, system) = self.system().await?;
        let manager = self.manager().await.ok().flatten().map(|m| m.1);
        let chassis = self.chassis().await.ok().flatten().map(|c| c.1);
        for owner in [Some(system), manager, chassis].into_iter().flatten() {
            let Some(collection) = link(&owner, "LogServices") else {
                continue;
            };
            for path in self.members(&collection).await.unwrap_or_default() {
                let Ok(service) = self.get(&path).await else {
                    continue;
                };
                if let Some(entries) = link(&service, "Entries") {
                    let name = text(&service, "Name")
                        .or_else(|| text(&service, "Id"))
                        .unwrap_or_else(|| path.clone());
                    if !out.iter().any(|(_, p)| p == &entries) {
                        out.push((name, entries));
                    }
                }
            }
        }
        Ok(out)
    }

    /// One page of one log. `path` is an entries collection from
    /// [`Redfish::log_services`] or the `next` of an earlier page. Exactly
    /// one request for the entries, plus one for the BMC clock.
    pub async fn log_page(&self, log: &str, path: &str) -> Result<LogPage, Error> {
        let page = self.get(path).await?;
        let mut entries = Vec::new();
        for item in page
            .get("Members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            // A member that is only a link would cost a request per entry;
            // such logs are not walked.
            // An entry that only names a registry message is shown by that.
            let Some(message) = text(item, "Message")
                .filter(|m| !m.trim().is_empty())
                .or_else(|| text(item, "MessageId"))
            else {
                continue;
            };
            entries.push(LogEntry {
                id: text(item, "Id").unwrap_or_default(),
                time: text(item, "Created").or_else(|| text(item, "EventTimestamp")),
                severity: severity(item.get("Severity")),
                message,
                log: log.to_owned(),
            });
        }
        let bmc_time = match self.manager().await {
            Ok(Some((_, m))) => text(&m, "DateTime"),
            _ => None,
        };
        Ok(LogPage {
            entries,
            bmc_time,
            next: text(&page, "Members@odata.nextLink"),
        })
    }

    pub async fn sessions(&self) -> Result<Vec<SessionInfo>, Error> {
        // A service without a session service keeps no sessions to list.
        let (collection, _) =
            session_collection(self.root()).ok_or_else(|| Error::unsupported("session list"))?;
        let mine = self.session_path().map(|p| p.trim_end_matches('/'));
        let mut out = Vec::new();
        for path in self.members(&collection).await? {
            let v = self.get(&path).await.unwrap_or(Value::Null);
            out.push(SessionInfo {
                current: mine == Some(path.trim_end_matches('/')),
                user: text(&v, "UserName"),
                client: text(&v, "ClientOriginIPAddress"),
                kind: text(&v, "SessionType"),
                id: path,
            });
        }
        Ok(out)
    }

    /// Ends the session with this id (a path from [`Redfish::sessions`]) and
    /// checks that it is gone.
    pub async fn end_session(&self, id: &str) -> Result<(), Error> {
        let listed = self.sessions().await?;
        if !listed.iter().any(|s| s.id == id) {
            return Err(Error::new(
                ErrorKind::Local,
                "that session is not in the BMC's session list",
            ));
        }
        self.delete(id).await?;
        if self.sessions().await?.iter().any(|s| s.id == id) {
            return Err(Error::protocol(
                "the BMC accepted the request but the session is still listed",
            ));
        }
        Ok(())
    }

    async fn tasks(&self) -> TaskCheck {
        let Some(service) = link(self.root(), "Tasks") else {
            return TaskCheck::Unknown;
        };
        let Ok(service) = self.get(&service).await else {
            return TaskCheck::Unknown;
        };
        let Some(collection) = link(&service, "Tasks") else {
            return TaskCheck::Unknown;
        };
        let Ok(members) = self.members(&collection).await else {
            return TaskCheck::Unknown;
        };
        let mut running = 0;
        for path in members {
            let Ok(task) = self.get(&path).await else {
                return TaskCheck::Unknown;
            };
            match task.get("TaskState").and_then(Value::as_str) {
                Some(
                    "Completed" | "Exception" | "Killed" | "Cancelled" | "Interrupted"
                    | "Suspended",
                ) => {}
                Some(_) => running += 1,
                None => return TaskCheck::Unknown,
            }
        }
        if running == 0 {
            TaskCheck::Idle
        } else {
            TaskCheck::Running(running)
        }
    }

    async fn manager_reset(&self) -> Result<(String, Vec<String>), Error> {
        let (path, manager) = self
            .manager()
            .await?
            .ok_or_else(|| Error::unsupported("BMC restart"))?;
        let action = manager
            .pointer("/Actions/#Manager.Reset")
            .ok_or_else(|| Error::unsupported("BMC restart"))?;
        let target = action
            .get("target")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or(format!(
                "{}/Actions/Manager.Reset",
                path.trim_end_matches('/')
            ));
        let mut values = strings(action.get("ResetType@Redfish.AllowableValues"));
        if values.is_empty()
            && let Some(info) = action.get("@Redfish.ActionInfo").and_then(Value::as_str)
            && let Ok(info) = self.get(info).await
        {
            values = action_info_values(&info);
        }
        Ok((target, values))
    }

    pub async fn bmc_reset_options(&self) -> Result<BmcResetOptions, Error> {
        let (_, values) = self.manager_reset().await?;
        let mut kinds = Vec::new();
        if values.iter().any(|v| v == "GracefulRestart") {
            kinds.push(BmcReset::Graceful);
        }
        if values.iter().any(|v| v == "ForceRestart") {
            kinds.push(BmcReset::Force);
        }
        Ok(BmcResetOptions {
            kinds,
            tasks: self.tasks().await,
        })
    }

    /// Restarts the BMC. Nothing is sent while a task runs, nor, unless
    /// `despite_unknown_tasks`, when the BMC does not say whether one does.
    pub async fn reset_bmc(
        &self,
        kind: BmcReset,
        despite_unknown_tasks: bool,
    ) -> Result<(), Error> {
        let (target, values) = self.manager_reset().await?;
        let wanted = match kind {
            BmcReset::Graceful => "GracefulRestart",
            BmcReset::Force => "ForceRestart",
        };
        if !values.iter().any(|v| v == wanted) {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!("the BMC does not offer restart type {wanted}"),
            ));
        }
        match self.tasks().await {
            TaskCheck::Idle => {}
            TaskCheck::Running(n) => {
                return Err(Error::new(
                    ErrorKind::Busy,
                    format!("the BMC is running {n} task(s); a restart would break them"),
                ));
            }
            TaskCheck::Unknown if despite_unknown_tasks => {}
            TaskCheck::Unknown => {
                return Err(Error::new(
                    ErrorKind::Busy,
                    "the BMC does not say whether a task is running",
                ));
            }
        }
        self.post(&target, &json!({"ResetType": wanted})).await?;
        Ok(())
    }
}
