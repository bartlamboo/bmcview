//! One-shot Redfish operations for drivers whose BMC speaks standard
//! Redfish: log in, do one thing, log out. A driver's trait methods delegate
//! here in one line each.
//!
//! Every function logs the session out again, also when the operation
//! failed; a BMC has few session slots.

use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Credentials, Error, ErrorKind, Health,
    Indicator, LogPage, PowerAction, SessionInfo, SystemInfo, Target,
};

use crate::redfish::Redfish;

macro_rules! one_shot {
    ($target:expr, $creds:expr, |$rf:ident| $op:expr) => {{
        let $rf = Redfish::login($target, $creds).await?;
        let result = $op.await;
        $rf.logout().await;
        result
    }};
}

pub async fn system_info(target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
    one_shot!(target, creds, |rf| rf.system_info())
}

pub async fn power(target: &Target, creds: &Credentials, action: PowerAction) -> Result<(), Error> {
    one_shot!(target, creds, |rf| rf.reset(action))
}

pub async fn boot_state(target: &Target, creds: &Credentials) -> Result<BootState, Error> {
    one_shot!(target, creds, |rf| rf.boot_state())
}

pub async fn set_boot_once(
    target: &Target,
    creds: &Credentials,
    boot: BootTarget,
) -> Result<(), Error> {
    one_shot!(target, creds, |rf| rf.set_boot_once(boot))
}

pub async fn indicator(target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
    one_shot!(target, creds, |rf| rf.indicator())
}

pub async fn set_indicator(target: &Target, creds: &Credentials, on: bool) -> Result<(), Error> {
    one_shot!(target, creds, |rf| rf.set_indicator(on))
}

pub async fn health(target: &Target, creds: &Credentials) -> Result<Health, Error> {
    one_shot!(target, creds, |rf| rf.health())
}

pub async fn sessions(target: &Target, creds: &Credentials) -> Result<Vec<SessionInfo>, Error> {
    one_shot!(target, creds, |rf| rf.sessions())
}

pub async fn end_session(target: &Target, creds: &Credentials, id: &str) -> Result<(), Error> {
    one_shot!(target, creds, |rf| rf.end_session(id))
}

pub async fn bmc_reset_options(
    target: &Target,
    creds: &Credentials,
) -> Result<BmcResetOptions, Error> {
    one_shot!(target, creds, |rf| rf.bmc_reset_options())
}

pub async fn reset_bmc(
    target: &Target,
    creds: &Credentials,
    kind: BmcReset,
    despite_unknown_tasks: bool,
) -> Result<(), Error> {
    one_shot!(target, creds, |rf| rf
        .reset_bmc(kind, despite_unknown_tasks))
}

/// One page of the event log, walking the BMC's logs one after another.
/// The cursor is `<log index>|<page path>`; an empty path is a log's first
/// page.
pub async fn event_log(
    target: &Target,
    creds: &Credentials,
    cursor: Option<&str>,
) -> Result<LogPage, Error> {
    one_shot!(target, creds, |rf| log_page(&rf, cursor))
}

async fn log_page(rf: &Redfish, cursor: Option<&str>) -> Result<LogPage, Error> {
    let logs = rf.log_services().await?;
    let mut page = one_log_page(rf, &logs, cursor).await?;
    // A log without entries is not a page worth showing: seen live, the
    // first log of a BMC was empty and the next three held 164 entries, so
    // the first page read "the log is empty". Go on to the first log that
    // has something (at most one request per log the BMC lists).
    for _ in 0..logs.len() {
        let Some(next) = page.next.clone().filter(|n| n.ends_with('|')) else {
            break;
        };
        if !page.entries.is_empty() {
            break;
        }
        page = one_log_page(rf, &logs, Some(&next)).await?;
    }
    Ok(page)
}

async fn one_log_page(
    rf: &Redfish,
    logs: &[(String, String)],
    cursor: Option<&str>,
) -> Result<LogPage, Error> {
    let (index, path) = match cursor {
        None => (0, ""),
        Some(c) => c
            .split_once('|')
            .and_then(|(i, p)| Some((i.parse::<usize>().ok()?, p)))
            .ok_or_else(|| Error::new(ErrorKind::Local, "unusable event log cursor"))?,
    };
    let Some((name, first)) = logs.get(index) else {
        if cursor.is_none() {
            return Ok(LogPage::default());
        }
        return Err(Error::new(
            ErrorKind::Local,
            "the event log cursor names a log the BMC no longer lists",
        ));
    };
    // A page path comes back from the BMC; only follow it inside the log it
    // belongs to, never to another host or another resource.
    let path = if path.is_empty() {
        first.as_str()
    } else if path.starts_with(first.trim_end_matches('/')) {
        path
    } else {
        return Err(Error::new(
            ErrorKind::Local,
            "the event log cursor points outside its log",
        ));
    };
    let mut page = rf.log_page(name, path).await?;
    page.next = match page.next.take() {
        Some(next) if next.starts_with(first.trim_end_matches('/')) => {
            Some(format!("{index}|{next}"))
        }
        // A next link that leaves the log is not followed.
        _ if index + 1 < logs.len() => Some(format!("{}|", index + 1)),
        _ => None,
    };
    Ok(page)
}
