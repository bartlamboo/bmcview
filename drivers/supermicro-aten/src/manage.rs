//! System information and power, read from the web interface's XML
//! interface: this BMC's Redfish answers 403 without a licence.
//!
//! The queries are the ones the BMC's own pages make: a form POST naming a
//! document, answered with one XML element tree whose data sits in
//! attributes.

use std::time::Duration;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, PowerAction, PowerState, SystemInfo, Target,
};

use crate::session::WebSession;

const GENERIC: &str = "GENERIC_INFO.XML=(0,0)";
const PLATFORM: &str = "Get_PlatformInfo.XML=(0,0)";
const FRU: &str = "FRU_INFO.XML=(0,0)";
const SMBIOS: &str = "SMBIOS_INFO.XML=(0,0)";
const POWER: &str = "POWER_INFO.XML=(0,0)";
/// How long a power-on or power-off may take to show in the power state.
const POWER_SETTLE: Duration = Duration::from_secs(20);
const POWER_POLL: Duration = Duration::from_secs(2);

pub async fn system_info(target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
    let session = WebSession::login(target, creds).await?;
    let result = read(&session).await;
    session.logout().await;
    result
}

async fn read(session: &WebSession) -> Result<SystemInfo, Error> {
    let generic = session.ipmi("system information", GENERIC).await?;
    let Some(generic) = element(&generic, "GENERIC") else {
        return Err(Error::protocol(
            "system information: the BMC's answer has no general section",
        ));
    };
    // The rest adds detail; a BMC that lacks one of them still has the
    // above. A connection that fails is an error all the same.
    let platform = optional(session.ipmi("platform information", PLATFORM).await)?;
    let fru = optional(session.ipmi("inventory", FRU).await)?;
    let smbios = optional(session.ipmi("system identity", SMBIOS).await)?;
    let power = optional(session.ipmi("power state", POWER).await)?;

    let of =
        |doc: &str, name: &str, attr: &str| element(doc, name).and_then(|e| attribute(e, attr));
    let power = power_state(&power);
    let mut nic_macs = Vec::new();
    if let Some(platform) = element(&platform, "PLATFORM_INFO") {
        for n in 1..=16 {
            match attribute(platform, &format!("MB_MAC_ADDR{n}")) {
                Some(mac) => nic_macs.push(mac.to_ascii_lowercase()),
                None => break,
            }
        }
    }
    Ok(SystemInfo {
        manufacturer: of(&smbios, "SYSTEM", "MANUFACTURER")
            .or_else(|| of(&fru, "BOARD", "MFC_NAME")),
        model: of(&smbios, "SYSTEM", "PN").or_else(|| of(&fru, "BOARD", "PROD_NAME")),
        serial: of(&smbios, "SYSTEM", "SN").or_else(|| of(&fru, "PRODUCT", "SERIAL_NUM")),
        board_serial: of(&fru, "BOARD", "SERIAL_NUM"),
        chassis_serial: of(&fru, "CHASSIS", "SERIAL_NUM"),
        asset_tag: of(&fru, "PRODUCT", "ASSET_TAG"),
        hostname: of(&platform, "HOST_AND_USER", "HOSTNAME"),
        bmc_mac: attribute(generic, "BMC_MAC").map(|mac| mac.to_ascii_lowercase()),
        nic_macs,
        bios_version: of(&platform, "PLATFORM_INFO", "BIOS_VERSION")
            .or_else(|| of(&smbios, "BIOS", "VER")),
        bmc_firmware: attribute(generic, "IPMIFW_VERSION").map(|v| firmware_version(&v)),
        power,
        power_actions: actions_for(power),
        variant: Some("x10".to_owned()),
        source: "web",
    })
}

/// An answer the BMC gave but that is not data becomes "no data"; anything
/// else stays an error.
fn optional(result: Result<String, Error>) -> Result<String, Error> {
    match result {
        Ok(text) => Ok(text),
        Err(e) if e.kind == ErrorKind::Protocol => Ok(String::new()),
        Err(e) => Err(e),
    }
}

fn power_state(document: &str) -> PowerState {
    let status = element(document, "POWER").and_then(|e| attribute(e, "STATUS"));
    match status.as_deref().map(str::to_ascii_uppercase).as_deref() {
        Some("ON") => PowerState::On,
        Some("OFF") => PowerState::Off,
        _ => PowerState::Unknown,
    }
}

fn actions_for(power: PowerState) -> Vec<PowerAction> {
    match power {
        PowerState::On => vec![
            PowerAction::GracefulShutdown,
            PowerAction::ForceOff,
            PowerAction::ForceRestart,
            PowerAction::PowerCycle,
        ],
        PowerState::Off => vec![PowerAction::On],
        PowerState::Unknown => Vec::new(),
    }
}

/// The number the web interface's power page sends for an action.
fn action_code(action: PowerAction) -> Option<u8> {
    match action {
        PowerAction::ForceOff => Some(0),
        PowerAction::On => Some(1),
        PowerAction::PowerCycle => Some(2),
        PowerAction::ForceRestart => Some(3),
        PowerAction::GracefulShutdown => Some(5),
        PowerAction::GracefulRestart | PowerAction::Nmi => None,
    }
}

/// Sends a power action the way the BMC's own power page does.
///
pub async fn power(target: &Target, creds: &Credentials, action: PowerAction) -> Result<(), Error> {
    let Some(code) = action_code(action) else {
        return Err(Error::unsupported("this power action"));
    };
    let session = WebSession::login(target, creds).await?;
    let result = act(&session, action, code).await;
    session.logout().await;
    result
}

async fn act(session: &WebSession, action: PowerAction, code: u8) -> Result<(), Error> {
    let state = power_state(&session.ipmi("power state", POWER).await?);
    let wanted = match action {
        PowerAction::On => Some(PowerState::On),
        PowerAction::ForceOff => Some(PowerState::Off),
        _ => None,
    };
    match (state, wanted) {
        (PowerState::Unknown, _) => {
            return Err(Error::protocol("the BMC does not tell the power state"));
        }
        // Already there: nothing to send.
        (state, Some(wanted)) if state == wanted => return Ok(()),
        (PowerState::Off, None) => {
            return Err(Error::unsupported(
                "this power action while the host is off",
            ));
        }
        _ => {}
    }
    session
        .ipmi("power action", &format!("POWER_INFO.XML=(1,{code})"))
        .await?;
    // Power on and power off must show; the other actions leave no trace in
    // what this BMC reports (a restart keeps the power on, a shutdown is up
    // to the operating system).
    let Some(wanted) = wanted else {
        return Ok(());
    };
    let deadline = tokio::time::Instant::now() + POWER_SETTLE;
    loop {
        tokio::time::sleep(POWER_POLL).await;
        // The BMC drops its open connections while the host powers on (seen
        // on a real X10 board), so one failed read here says nothing about
        // the action: ask again until the time is up.
        let read = session.ipmi("power state", POWER).await;
        if read.as_ref().is_ok_and(|doc| power_state(doc) == wanted) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            read?;
            return Err(Error::protocol(
                "the BMC accepted the power action but the power state did not change",
            ));
        }
    }
}

/// `0366` → `3.66`: two digits major, two digits minor. Anything else is
/// passed on as it is.
fn firmware_version(raw: &str) -> String {
    if raw.len() == 4 && raw.bytes().all(|b| b.is_ascii_digit()) {
        let major = raw[..2].trim_start_matches('0');
        format!(
            "{}.{}",
            if major.is_empty() { "0" } else { major },
            &raw[2..]
        )
    } else {
        raw.to_owned()
    }
}

/// The start tag of the first element called `name`, without the brackets.
fn element<'a>(document: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = document;
    loop {
        let start = rest.find('<')?;
        rest = &rest[start + 1..];
        let end = rest.find('>')?;
        let tag = &rest[..end];
        if let Some(after) = tag.strip_prefix(name)
            && after
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == '/')
        {
            return Some(tag);
        }
    }
}

/// The value of an attribute in a start tag; `None` when absent or blank.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let mut rest = tag;
    loop {
        let at = rest.find(name)?;
        let before = rest[..at].chars().next_back();
        let after = &rest[at + name.len()..];
        rest = after;
        if !before.is_some_and(char::is_whitespace) {
            continue;
        }
        let Some(value) = after.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = value.trim_start();
        let quote = value.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let value = &value[1..];
        let value = &value[..value.find(quote)?];
        let value = value
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&");
        let value = value.trim();
        return (!value.is_empty()).then(|| value.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elements_are_found_by_whole_name() {
        let doc = r#"<IPMI> <POWER_INFO> <POWER STATUS="ON"/> </POWER_INFO> <B/> </IPMI>"#;
        assert_eq!(element(doc, "POWER"), Some(r#"POWER STATUS="ON"/"#));
        assert_eq!(element(doc, "POWER_INFO"), Some("POWER_INFO"));
        assert_eq!(element(doc, "B"), Some("B/"));
        assert_eq!(element(doc, "POW"), None);
    }

    #[test]
    fn attributes_are_found_by_whole_name_and_blank_is_absent() {
        let tag = r#"BOARD XSERIAL_NUM="no" SERIAL_NUM="NM1 " PART_NUM="" TAG="   " A='q&amp;a'"#;
        assert_eq!(attribute(tag, "SERIAL_NUM").as_deref(), Some("NM1"));
        assert_eq!(attribute(tag, "PART_NUM"), None);
        assert_eq!(attribute(tag, "TAG"), None);
        assert_eq!(attribute(tag, "A").as_deref(), Some("q&a"));
        assert_eq!(attribute(tag, "MISSING"), None);
        // A value that contains another attribute's name.
        assert_eq!(
            attribute(r#"X NOTE="SN=1" SN="real""#, "SN").as_deref(),
            Some("real")
        );
    }

    #[test]
    fn firmware_version_is_two_digit_pairs() {
        assert_eq!(firmware_version("0366"), "3.66");
        assert_eq!(firmware_version("1203"), "12.03");
        assert_eq!(firmware_version("0007"), "0.07");
        assert_eq!(firmware_version("3.66"), "3.66");
    }

    #[test]
    fn power_state_is_read_strictly() {
        assert_eq!(power_state(r#"<POWER STATUS="ON"/>"#), PowerState::On);
        assert_eq!(power_state(r#"<POWER STATUS="OFF"/>"#), PowerState::Off);
        assert_eq!(power_state(r#"<POWER STATUS=""/>"#), PowerState::Unknown);
        assert_eq!(power_state("<IPMI></IPMI>"), PowerState::Unknown);
    }
}
