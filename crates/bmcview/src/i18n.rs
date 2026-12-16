//! Every text the user sees comes from one catalogue (DECISIONS D-015).
//!
//! The English catalogue is `locales/en.toml`, embedded in the binary. Widgets
//! call [`tr`] / [`tr_args`] with a key; no widget carries a literal text.
//! A second, generated "pseudo" locale exists so that a test can prove that
//! switching the language changes the whole window.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use bmcview_driver_api::{
    Access, BmcReset, BootTarget, EndReason, ErrorKind, Indicator, MediaState, Phase, PowerAction,
    PowerState, Severity,
};

const ENGLISH: &str = include_str!("../locales/en.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    English,
    /// English with every letter accented and the text bracketed: readable,
    /// and unmistakably not the English catalogue.
    Pseudo,
}

thread_local! {
    // The window is drawn on one thread; a per-thread setting keeps parallel
    // tests apart.
    static LOCALE: Cell<Locale> = const { Cell::new(Locale::English) };
}

pub fn set_locale(locale: Locale) {
    LOCALE.with(|l| l.set(locale));
}

pub fn locale() -> Locale {
    LOCALE.with(Cell::get)
}

fn flatten(prefix: &str, table: &toml::Table, out: &mut BTreeMap<String, String>) {
    for (name, value) in table {
        let key = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        match value {
            toml::Value::String(text) => {
                out.insert(key, text.clone());
            }
            toml::Value::Table(inner) => flatten(&key, inner, out),
            other => panic!("locales/en.toml: {key} is not a text ({other:?})"),
        }
    }
}

fn english() -> &'static BTreeMap<String, String> {
    static CATALOGUE: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        let table: toml::Table = ENGLISH.parse().expect("locales/en.toml is valid TOML");
        let mut out = BTreeMap::new();
        flatten("", &table, &mut out);
        out
    })
}

/// Every key of the catalogue, sorted.
pub fn keys() -> impl Iterator<Item = &'static str> {
    english().keys().map(String::as_str)
}

/// The English text of a key.
pub fn english_text(key: &str) -> Option<&'static str> {
    english().get(key).map(String::as_str)
}

fn pseudo(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    out.push('«');
    let mut in_placeholder = false;
    for c in text.chars() {
        match c {
            '{' => in_placeholder = true,
            '}' => in_placeholder = false,
            _ => {}
        }
        if in_placeholder {
            out.push(c);
            continue;
        }
        out.push(match c {
            'a' => 'á',
            'e' => 'é',
            'i' => 'í',
            'o' => 'ó',
            'u' => 'ú',
            'A' => 'Á',
            'E' => 'É',
            'I' => 'Í',
            'O' => 'Ó',
            'U' => 'Ú',
            other => other,
        });
    }
    out.push('»');
    out
}

/// The text for `key` in the current locale. A key that is not in the
/// catalogue is a bug (a test compares the catalogue with the source); the
/// window then shows the key itself so the gap is visible.
pub fn tr(key: &str) -> String {
    match english_text(key) {
        Some(text) => match locale() {
            Locale::English => text.to_owned(),
            Locale::Pseudo => pseudo(text),
        },
        None => {
            tracing::error!(key, "text key missing from the catalogue");
            format!("!{key}!")
        }
    }
}

/// [`tr`] with `{name}` placeholders filled in.
pub fn tr_args(key: &str, args: &[(&str, &str)]) -> String {
    let mut text = tr(key);
    for (name, value) in args {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

// ---- texts chosen by a value -------------------------------------------
//
// One exhaustive `match` per enum: a new variant does not compile until it
// has a key, and the catalogue test finds a key without text.

/// Short name of an error kind ("Wrong user name or password").
pub fn error_title(kind: ErrorKind) -> String {
    tr(match kind {
        ErrorKind::Unreachable => "error.title.unreachable",
        ErrorKind::Certificate => "error.title.certificate",
        ErrorKind::AuthFailed => "error.title.auth-failed",
        ErrorKind::LockedOut => "error.title.locked-out",
        ErrorKind::Busy => "error.title.busy",
        ErrorKind::SessionLimit => "error.title.session-limit",
        ErrorKind::AccessDenied => "error.title.access-denied",
        ErrorKind::DisabledOnBmc => "error.title.disabled-on-bmc",
        ErrorKind::LicenceRequired => "error.title.licence-required",
        ErrorKind::Unsupported => "error.title.unsupported",
        ErrorKind::Protocol => "error.title.protocol",
        ErrorKind::Timeout => "error.title.timeout",
        ErrorKind::Disconnected => "error.title.disconnected",
        ErrorKind::Local => "error.title.local",
    })
}

/// What the user can do about an error of this kind.
pub fn what_now(kind: ErrorKind) -> String {
    tr(match kind {
        ErrorKind::Unreachable => "error.what-now.unreachable",
        ErrorKind::Certificate => "error.what-now.certificate",
        ErrorKind::AuthFailed => "error.what-now.auth-failed",
        ErrorKind::LockedOut => "error.what-now.locked-out",
        ErrorKind::Busy => "error.what-now.busy",
        ErrorKind::SessionLimit => "error.what-now.session-limit",
        ErrorKind::AccessDenied => "error.what-now.access-denied",
        ErrorKind::DisabledOnBmc => "error.what-now.disabled-on-bmc",
        ErrorKind::LicenceRequired => "error.what-now.licence-required",
        ErrorKind::Unsupported => "error.what-now.unsupported",
        ErrorKind::Protocol => "error.what-now.protocol",
        ErrorKind::Timeout => "error.what-now.timeout",
        ErrorKind::Disconnected => "error.what-now.disconnected",
        ErrorKind::Local => "error.what-now.local",
    })
}

pub fn phase(phase: Phase) -> String {
    tr(match phase {
        Phase::LoggingIn => "console.phase.logging-in",
        Phase::OpeningConsole => "console.phase.opening",
        Phase::WaitingForApproval => "console.phase.waiting-for-approval",
        Phase::WaitingForVideo => "console.phase.waiting-for-video",
        Phase::Live => "console.phase.live",
        Phase::NoSignal => "console.phase.no-signal",
        Phase::Reconnecting => "console.phase.reconnecting",
    })
}

pub fn access(access: Access) -> String {
    tr(match access {
        Access::Full => "console.access.full",
        Access::ReadOnly => "console.access.read-only",
    })
}

/// Why a console ended, for the reasons that are not an error.
pub fn end_reason(reason: &EndReason) -> String {
    tr(match reason {
        EndReason::Left => "console.ended.left",
        EndReason::ClosedByBmc => "console.ended.closed-by-bmc",
        EndReason::TakenOver => "console.ended.taken-over",
        EndReason::Denied => "console.ended.denied",
        EndReason::Failed(_) => "console.ended.failed",
    })
}

/// What to do after a console ended for a reason that is not an error.
pub fn end_what_now(reason: &EndReason) -> String {
    match reason {
        EndReason::Left => tr("console.ended.what-now.left"),
        EndReason::ClosedByBmc => tr("console.ended.what-now.closed-by-bmc"),
        EndReason::TakenOver => tr("console.ended.what-now.taken-over"),
        EndReason::Denied => tr("console.ended.what-now.denied"),
        EndReason::Failed(e) => what_now(e.kind),
    }
}

pub fn power_action(action: PowerAction) -> String {
    tr(match action {
        PowerAction::On => "power.action.on",
        PowerAction::GracefulShutdown => "power.action.graceful-shutdown",
        PowerAction::ForceOff => "power.action.force-off",
        PowerAction::GracefulRestart => "power.action.graceful-restart",
        PowerAction::ForceRestart => "power.action.force-restart",
        PowerAction::PowerCycle => "power.action.power-cycle",
        PowerAction::Nmi => "power.action.nmi",
    })
}

/// What a power action does to the machine, for its confirmation.
pub fn power_effect(action: PowerAction) -> String {
    tr(match action {
        PowerAction::On => "power.effect.on",
        PowerAction::GracefulShutdown => "power.effect.graceful-shutdown",
        PowerAction::ForceOff => "power.effect.force-off",
        PowerAction::GracefulRestart => "power.effect.graceful-restart",
        PowerAction::ForceRestart => "power.effect.force-restart",
        PowerAction::PowerCycle => "power.effect.power-cycle",
        PowerAction::Nmi => "power.effect.nmi",
    })
}

pub fn power_state(state: PowerState) -> String {
    tr(match state {
        PowerState::On => "power.state.on",
        PowerState::Off => "power.state.off",
        PowerState::Unknown => "power.state.unknown",
    })
}

pub fn boot_target(target: BootTarget) -> String {
    tr(match target {
        BootTarget::None => "boot.target.none",
        BootTarget::Pxe => "boot.target.pxe",
        BootTarget::Cd => "boot.target.cd",
        BootTarget::Hdd => "boot.target.hdd",
        BootTarget::BiosSetup => "boot.target.bios-setup",
    })
}

pub fn indicator(state: Indicator) -> String {
    tr(match state {
        Indicator::On => "indicator.state.on",
        Indicator::Off => "indicator.state.off",
        Indicator::Unknown => "indicator.state.unknown",
    })
}

pub fn severity(severity: Severity) -> String {
    tr(match severity {
        Severity::Unknown => "severity.unknown",
        Severity::Ok => "severity.ok",
        Severity::Warning => "severity.warning",
        Severity::Critical => "severity.critical",
    })
}

pub fn bmc_reset(kind: BmcReset) -> String {
    tr(match kind {
        BmcReset::Graceful => "bmc-reset.kind.graceful",
        BmcReset::Force => "bmc-reset.kind.force",
    })
}

pub fn media_state(state: MediaState) -> String {
    tr(match state {
        MediaState::Connecting => "media.state.connecting",
        MediaState::Mounted => "media.state.mounted",
        MediaState::Ended => "media.state.ended",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An error title is a whole sentence, so a text that puts the detail
    /// after it must not add a second full stop.
    #[test]
    fn an_error_title_ends_its_own_sentence() {
        for key in keys().filter(|k| k.starts_with("error.title.")) {
            let text = english_text(key).unwrap();
            assert!(text.ends_with('.'), "{key} does not end its sentence");
        }
        for key in keys() {
            let text = english_text(key).unwrap();
            assert!(
                !(text.contains("{title}.") && text.contains("{detail}")),
                "{key} puts a full stop after a title that has one"
            );
        }
    }
}
