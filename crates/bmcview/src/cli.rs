//! The command line: `bmcview <verb> ...`.
//!
//! One binary, one path. A verb builds the same request the window builds and
//! hands it to the same code (`ui::headless`, which calls the window's own
//! `execute`): certificate pin, credential, lockout guard, the single driver
//! call and the audit line are the window's, not copies of them.
//!
//! Rails (ruling R17):
//!
//! * `power`, `boot-once`, `mount` and `eject` take exactly ONE BMC, named
//!   on the command line, and `--confirm <name>` with that BMC's exact name.
//!   Without it, with another name, or with `--tag`, nothing is sent.
//! * `--tag` selects several BMCs only for `list`, `info`, `logs`, `export`
//!   and `led`. Those run one BMC at a time through the job runner.
//! * There is no verb for restarting a BMC, ending sessions, recording, or
//!   any bulk action, and no flag that trusts a certificate: an unknown or
//!   changed certificate ends the command with the `certificate` exit code.
//! * The exit code says what went wrong ([`exit_code`]).

use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::audit::{self, Open};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::guard::{AuthGuard, Clock, SystemClock};
use bmcview_core::import;
use bmcview_core::inventory::InfoCache;
use bmcview_core::jobs::{self, CancelToken, JobOptions, JobRunner, JobTarget};
use bmcview_core::paths::Paths;
use bmcview_driver_api::{
    BootState, BootTarget, EndReason, Error, ErrorKind, Health, Indicator, LogEntry, MediaState,
    PowerAction, PowerState, Severity, SystemInfo,
};
use serde_json::{Value, json};

use crate::deeplink::{self, LinkError};
use crate::i18n::{self, tr, tr_args};
use crate::ui::Deps;
use crate::ui::headless::{Engine, Outcome, Refusal, Reply, Request};

// ---- exit codes ----------------------------------------------------------

pub const EXIT_OK: i32 = 0;
/// Stopped from outside (Ctrl-C) before everything was done.
pub const EXIT_INTERRUPTED: i32 = 1;
/// The command line is wrong, or a rail refused it. Nothing was sent.
pub const EXIT_USAGE: i32 = 2;

/// One code per kind of failure. These numbers are an interface: scripts
/// test them. A new kind does not compile until it has one.
pub fn exit_code(kind: ErrorKind) -> i32 {
    match kind {
        ErrorKind::Unreachable => 10,
        ErrorKind::Certificate => 11,
        ErrorKind::AuthFailed => 12,
        ErrorKind::LockedOut => 13,
        ErrorKind::Busy => 14,
        ErrorKind::SessionLimit => 15,
        ErrorKind::AccessDenied => 16,
        ErrorKind::DisabledOnBmc => 17,
        ErrorKind::LicenceRequired => 18,
        ErrorKind::Unsupported => 19,
        ErrorKind::Protocol => 20,
        ErrorKind::Timeout => 21,
        ErrorKind::Disconnected => 22,
        ErrorKind::Local => 23,
    }
}

// ---- the command line ----------------------------------------------------

/// Switches that are not part of a verb.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Globals {
    /// `--config-dir`: everything bmcview writes goes below this directory.
    pub config_dir: Option<PathBuf>,
    /// `--data-dir`: the older spelling, with its older layout.
    pub data_dir: Option<PathBuf>,
    /// `--software`: draw without a graphics card.
    pub software: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// An id or a name.
    One(String),
    Tag(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
    Inventory,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    /// No verb: the window.
    Gui,
    Help,
    Version,
    List {
        tag: Option<String>,
        json: bool,
    },
    Info {
        target: Target,
        json: bool,
    },
    Logs {
        target: Target,
        pages: u32,
        json: bool,
    },
    Led {
        target: Target,
        on: bool,
    },
    Power {
        bmc: String,
        action: PowerAction,
        confirm: Option<String>,
    },
    BootOnce {
        bmc: String,
        target: BootTarget,
        confirm: Option<String>,
    },
    Mount {
        bmc: String,
        image: PathBuf,
        bind: SocketAddr,
        confirm: Option<String>,
    },
    Eject {
        bmc: String,
        confirm: Option<String>,
    },
    Screenshot {
        bmc: String,
        file: PathBuf,
        timeout: Duration,
    },
    Export {
        format: Format,
        file: Option<PathBuf>,
        tag: Option<String>,
    },
    /// The window, with the console of this BMC opening.
    Open {
        bmc: String,
    },
    /// A `bmcview://` link: the window, asking.
    Link(String),
    /// Prints what registers `bmcview://` links with an operating system.
    LinkRegistration {
        os: Option<String>,
    },
}

const POWER_ACTIONS: [(&str, PowerAction); 7] = [
    ("on", PowerAction::On),
    ("shutdown", PowerAction::GracefulShutdown),
    ("force-off", PowerAction::ForceOff),
    ("restart", PowerAction::GracefulRestart),
    ("force-restart", PowerAction::ForceRestart),
    ("cycle", PowerAction::PowerCycle),
    ("nmi", PowerAction::Nmi),
];

const BOOT_TARGETS: [(&str, BootTarget); 5] = [
    ("none", BootTarget::None),
    ("pxe", BootTarget::Pxe),
    ("cd", BootTarget::Cd),
    ("hdd", BootTarget::Hdd),
    ("bios-setup", BootTarget::BiosSetup),
];

fn power_word(action: PowerAction) -> &'static str {
    POWER_ACTIONS
        .iter()
        .find(|(_, a)| *a == action)
        .map_or("?", |(w, _)| w)
}

fn boot_word(target: BootTarget) -> &'static str {
    BOOT_TARGETS
        .iter()
        .find(|(_, t)| *t == target)
        .map_or("?", |(w, _)| w)
}

const VALUE_OPTIONS: [&str; 9] = [
    "--config-dir",
    "--data-dir",
    "--tag",
    "--confirm",
    "--pages",
    "--output",
    "--timeout",
    "--bind",
    "--format",
];
const FLAGS: [&str; 4] = ["--json", "--software", "--help", "--version"];

/// Every interface, any free port: what the window's mount dialog offers.
const DEFAULT_BIND: &str = "0.0.0.0:0";
const DEFAULT_SCREENSHOT_TIMEOUT: Duration = Duration::from_secs(60);

struct Words {
    positional: Vec<String>,
    options: Vec<(String, Option<String>)>,
}

impl Words {
    fn split(args: &[String]) -> Result<Self, String> {
        let mut words = Words {
            positional: Vec::new(),
            options: Vec::new(),
        };
        let mut it = args.iter();
        let mut only_positional = false;
        while let Some(arg) = it.next() {
            if only_positional || !arg.starts_with('-') || arg == "-" {
                words.positional.push(arg.clone());
                continue;
            }
            if arg == "--" {
                only_positional = true;
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
                _ => (arg.as_str(), None),
            };
            let name = match name {
                "-o" => "--output",
                "-h" => "--help",
                "-V" => "--version",
                n => n,
            };
            if VALUE_OPTIONS.contains(&name) {
                let value = match inline {
                    Some(v) => v,
                    None => it
                        .next()
                        .cloned()
                        .ok_or_else(|| tr_args("cli.usage.needs-value", &[("option", name)]))?,
                };
                words.options.push((name.to_owned(), Some(value)));
            } else if FLAGS.contains(&name) && inline.is_none() {
                words.options.push((name.to_owned(), None));
            } else {
                return Err(tr_args("cli.usage.unknown-option", &[("option", arg)]));
            }
        }
        Ok(words)
    }

    /// Takes an option out; given twice is an error rather than a guess.
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let mut found = None;
        let mut twice = false;
        self.options.retain(|(n, v)| {
            if n == name {
                twice |= found.is_some();
                found = v.clone();
                false
            } else {
                true
            }
        });
        if twice {
            return Err(tr_args("cli.usage.twice", &[("option", name)]));
        }
        Ok(found)
    }

    fn flag(&mut self, name: &str) -> bool {
        let before = self.options.len();
        self.options.retain(|(n, _)| n != name);
        self.options.len() != before
    }

    /// The positional arguments after the verb: exactly `names.len()`.
    fn exactly(&self, verb: &str, names: &[&str]) -> Result<Vec<String>, String> {
        let got = &self.positional[1..];
        if got.len() != names.len() {
            return Err(tr_args(
                "cli.usage.arguments",
                &[("verb", verb), ("arguments", &names.join(" "))],
            ));
        }
        Ok(got.to_vec())
    }

    /// Nothing may be left that the verb does not know.
    fn done(&self, verb: &str) -> Result<(), String> {
        match self.options.first() {
            None => Ok(()),
            Some((name, _)) => Err(tr_args(
                "cli.usage.not-for-verb",
                &[("option", name), ("verb", verb)],
            )),
        }
    }
}

/// A BMC or a tag, for the verbs that accept a tag.
fn target_of(
    words: &mut Words,
    verb: &str,
    rest: &[&str],
) -> Result<(Target, Vec<String>), String> {
    match words.value("--tag")? {
        Some(tag) => {
            let got = words.exactly(verb, rest)?;
            Ok((Target::Tag(tag), got))
        }
        None => {
            let mut names = vec!["<bmc>"];
            names.extend_from_slice(rest);
            let mut got = words.exactly(verb, &names)?;
            let bmc = got.remove(0);
            Ok((Target::One(bmc), got))
        }
    }
}

/// The one BMC of a verb that changes something. A tag is refused here,
/// before anything else is looked at.
fn one_bmc(words: &mut Words, verb: &str, rest: &[&str]) -> Result<Vec<String>, String> {
    if words.value("--tag")?.is_some() {
        return Err(tr_args("cli.refused.tag", &[("verb", verb)]));
    }
    let mut names = vec!["<bmc>"];
    names.extend_from_slice(rest);
    words.exactly(verb, &names)
}

/// Reads the command line (without the program name).
pub fn parse(args: &[String]) -> Result<(Globals, Command), String> {
    let mut words = Words::split(args)?;
    let globals = Globals {
        config_dir: words.value("--config-dir")?.map(PathBuf::from),
        data_dir: words.value("--data-dir")?.map(PathBuf::from),
        software: words.flag("--software"),
    };
    if globals.config_dir.is_some() && globals.data_dir.is_some() {
        return Err(tr("cli.usage.both-dirs"));
    }
    if words.flag("--help") {
        return Ok((globals, Command::Help));
    }
    if words.flag("--version") {
        return Ok((globals, Command::Version));
    }
    let Some(verb) = words.positional.first().cloned() else {
        words.done("bmcview")?;
        return Ok((globals, Command::Gui));
    };
    if deeplink::is_link(&verb) {
        // A link comes from outside: it gets no options and no company.
        // (The switches read above count as well, hence the raw count.)
        if args.len() != 1 || words.positional.len() != 1 || !words.options.is_empty() {
            return Err(tr("cli.usage.link-alone"));
        }
        return Ok((globals, Command::Link(verb)));
    }
    let verb = verb.as_str();
    let command = match verb {
        "help" => Command::Help,
        "version" => Command::Version,
        "list" => {
            let tag = words.value("--tag")?;
            words.exactly(verb, &[])?;
            Command::List {
                tag,
                json: words.flag("--json"),
            }
        }
        "info" => {
            let (target, _) = target_of(&mut words, verb, &[])?;
            Command::Info {
                target,
                json: words.flag("--json"),
            }
        }
        "logs" => {
            let (target, _) = target_of(&mut words, verb, &[])?;
            let pages = match words.value("--pages")? {
                None => 1,
                Some(text) => match text.parse::<u32>() {
                    Ok(n) if (1..=1000).contains(&n) => n,
                    _ => return Err(tr("cli.usage.pages")),
                },
            };
            Command::Logs {
                target,
                pages,
                json: words.flag("--json"),
            }
        }
        "led" => {
            let (target, rest) = target_of(&mut words, verb, &["on|off"])?;
            let on = match rest[0].as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(tr("cli.usage.led")),
            };
            Command::Led { target, on }
        }
        "power" => {
            let got = one_bmc(&mut words, verb, &["<action>"])?;
            let Some((_, action)) = POWER_ACTIONS.iter().find(|(w, _)| *w == got[1]) else {
                let known: Vec<&str> = POWER_ACTIONS.iter().map(|(w, _)| *w).collect();
                return Err(tr_args(
                    "cli.usage.power",
                    &[("actions", &known.join(", "))],
                ));
            };
            Command::Power {
                bmc: got[0].clone(),
                action: *action,
                confirm: words.value("--confirm")?,
            }
        }
        "boot-once" => {
            let got = one_bmc(&mut words, verb, &["<target>"])?;
            let Some((_, target)) = BOOT_TARGETS.iter().find(|(w, _)| *w == got[1]) else {
                let known: Vec<&str> = BOOT_TARGETS.iter().map(|(w, _)| *w).collect();
                return Err(tr_args("cli.usage.boot", &[("targets", &known.join(", "))]));
            };
            Command::BootOnce {
                bmc: got[0].clone(),
                target: *target,
                confirm: words.value("--confirm")?,
            }
        }
        "mount" => {
            let got = one_bmc(&mut words, verb, &["<iso-file>"])?;
            let bind = words.value("--bind")?;
            let Ok(bind) = bind
                .as_deref()
                .unwrap_or(DEFAULT_BIND)
                .parse::<SocketAddr>()
            else {
                return Err(tr("cli.usage.bind"));
            };
            Command::Mount {
                bmc: got[0].clone(),
                image: PathBuf::from(&got[1]),
                bind,
                confirm: words.value("--confirm")?,
            }
        }
        "eject" => {
            let got = one_bmc(&mut words, verb, &[])?;
            Command::Eject {
                bmc: got[0].clone(),
                confirm: words.value("--confirm")?,
            }
        }
        "screenshot" => {
            let got = one_bmc(&mut words, verb, &[])?;
            let Some(file) = words.value("--output")? else {
                return Err(tr("cli.usage.screenshot-output"));
            };
            let timeout = match words.value("--timeout")? {
                None => DEFAULT_SCREENSHOT_TIMEOUT,
                Some(text) => match text.parse::<u64>() {
                    Ok(s) if (1..=3600).contains(&s) => Duration::from_secs(s),
                    _ => return Err(tr("cli.usage.timeout")),
                },
            };
            Command::Screenshot {
                bmc: got[0].clone(),
                file: PathBuf::from(file),
                timeout,
            }
        }
        "export" => {
            words.exactly(verb, &[])?;
            let format = match words.value("--format")?.as_deref() {
                None | Some("csv") => Format::Csv,
                Some("json") => Format::Json,
                Some("inventory") => Format::Inventory,
                Some(_) => return Err(tr("cli.usage.format")),
            };
            Command::Export {
                format,
                file: words.value("--output")?.map(PathBuf::from),
                tag: words.value("--tag")?,
            }
        }
        "open" => {
            let got = one_bmc(&mut words, verb, &[])?;
            Command::Open {
                bmc: got[0].clone(),
            }
        }
        "link-registration" => {
            let got = &words.positional[1..];
            if got.len() > 1 {
                return Err(tr_args(
                    "cli.usage.arguments",
                    &[("verb", verb), ("arguments", "[linux|windows|macos]")],
                ));
            }
            Command::LinkRegistration {
                os: got.first().cloned(),
            }
        }
        other => return Err(tr_args("cli.usage.unknown-verb", &[("verb", other)])),
    };
    words.done(verb)?;
    Ok((globals, command))
}

/// Where bmcview keeps its files (F37). `--config-dir` wins over the
/// `BMCVIEW_CONFIG_DIR` variable; with either, EVERYTHING lives below that
/// one directory (the config file directly in it, caches in `cache/`), which
/// makes an installation portable. `--data-dir` is the older switch and
/// keeps its layout (`config/` and `cache/` below the directory). With
/// none of them, the platform's own places.
pub fn paths(globals: &Globals, env_config_dir: Option<&std::ffi::OsStr>) -> Option<Paths> {
    let portable = |dir: &Path| Paths {
        config_dir: dir.to_path_buf(),
        cache_dir: dir.join("cache"),
    };
    if let Some(dir) = &globals.config_dir {
        return Some(portable(dir));
    }
    if let Some(dir) = &globals.data_dir {
        return Some(Paths::under(dir));
    }
    match env_config_dir {
        Some(dir) if !dir.is_empty() => Some(portable(Path::new(dir))),
        _ => Paths::platform(),
    }
}

// ---- running a verb ------------------------------------------------------

/// What the window is to do when it starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Start {
    /// Id of the BMC whose console opens (`bmcview open`: typed by the user
    /// at this machine).
    pub connect: Option<String>,
    /// A link to ask about (it came from outside).
    pub link: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Gui(Start),
}

/// What a test may want to set.
#[derive(Clone)]
pub struct Options {
    pub clock: Arc<dyn Clock>,
    /// Least time between two BMCs of a `--tag` run.
    pub stagger: Duration,
    /// How often a held mount looks whether it is to end.
    pub poll: Duration,
    /// How long `eject` waits for the command that holds the mount.
    pub eject_wait: Duration,
    /// Ctrl-C.
    pub cancel: CancelToken,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            stagger: JobOptions::default().stagger,
            poll: Duration::from_millis(200),
            eject_wait: Duration::from_secs(40),
            cancel: CancelToken::new(),
        }
    }
}

struct Io<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Io<'_> {
    fn line(&mut self, text: &str) {
        let _ = writeln!(self.out, "{text}");
    }

    fn error(&mut self, text: &str) {
        let _ = writeln!(self.err, "{text}");
    }

    fn json(&mut self, value: &Value) {
        let text = serde_json::to_string_pretty(value).unwrap_or_default();
        self.line(&text);
    }

    /// A failure of one BMC: what it is, the detail, what to do.
    fn failure(&mut self, bmc: &Bmc, error: &Error) {
        self.error(&tr_args(
            "cli.failed",
            &[
                ("bmc", bmc.title()),
                ("title", &i18n::error_title(error.kind)),
                ("detail", &error.detail),
            ],
        ));
        self.error(&i18n::what_now(error.kind));
    }
}

fn refusal_error(refusal: Refusal) -> Error {
    let kind = refusal.kind();
    match refusal {
        Refusal::Trust { endpoint } => {
            Error::new(kind, tr_args("cli.error.trust", &[("endpoint", &endpoint)]))
        }
        Refusal::Blocked(why) => Error::new(
            kind,
            tr_args("cli.error.blocked", &[("why", &why.to_string())]),
        ),
        Refusal::Error(e) => e,
    }
}

/// The BMC a verb names: by id, else by its exact name.
fn select<'a>(config: &'a Config, selector: &str) -> Result<&'a Bmc, String> {
    deeplink::find(config, &HashMap::new(), selector).map_err(|e| match e {
        LinkError::Ambiguous(s) => tr_args("cli.select.ambiguous", &[("bmc", &s)]),
        _ => tr_args("cli.select.unknown", &[("bmc", selector)]),
    })
}

fn tagged<'a>(config: &'a Config, tag: &str) -> Vec<&'a Bmc> {
    config
        .bmcs
        .iter()
        .filter(|b| b.tags.iter().any(|t| t == tag))
        .collect()
}

fn targets(config: &Config, target: &Target) -> Result<Vec<Bmc>, String> {
    match target {
        Target::One(selector) => Ok(vec![select(config, selector)?.clone()]),
        Target::Tag(tag) => {
            let found = tagged(config, tag);
            if found.is_empty() {
                return Err(tr_args("cli.select.no-tag", &[("tag", tag)]));
            }
            Ok(found.into_iter().cloned().collect())
        }
    }
}

/// The gate of every verb that changes something: `--confirm` must be the
/// exact name of the one BMC. Returns the BMC only then.
fn confirmed(config: &Config, selector: &str, confirm: Option<&str>) -> Result<Bmc, String> {
    let bmc = select(config, selector)?;
    match confirm {
        Some(name) if name == bmc.title() => Ok(bmc.clone()),
        Some(_) => Err(tr_args(
            "cli.refused.confirm-wrong",
            &[("name", bmc.title())],
        )),
        None => Err(tr_args(
            "cli.refused.confirm-missing",
            &[("name", bmc.title())],
        )),
    }
}

/// The commands that read no file of bmcview and build nothing: the window
/// itself, a link (the window asks), help, version, the registration text.
/// `None` for every verb that needs the list.
pub fn without_files(command: &Command, out: &mut dyn Write, err: &mut dyn Write) -> Option<Exit> {
    let mut io = Io { out, err };
    Some(match command {
        Command::Gui => Exit::Gui(Start::default()),
        Command::Link(url) => Exit::Gui(Start {
            connect: None,
            link: Some(url.clone()),
        }),
        Command::Help => {
            io.line(&tr("cli.help"));
            Exit::Code(EXIT_OK)
        }
        Command::Version => {
            io.line(&tr_args(
                "cli.version",
                &[("version", env!("CARGO_PKG_VERSION"))],
            ));
            Exit::Code(EXIT_OK)
        }
        Command::LinkRegistration { os } => Exit::Code(link_registration(os.as_deref(), &mut io)),
        _ => return None,
    })
}

/// Runs a verb. `out` gets the result, `err` everything else.
pub fn run(
    command: Command,
    deps: &Deps,
    options: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Exit {
    if let Some(exit) = without_files(&command, out, err) {
        return exit;
    }
    let mut io = Io { out, err };
    let engine = match Engine::new(deps, options.clock.clone()) {
        Ok(engine) => Arc::new(engine),
        Err(text) => {
            io.error(&tr_args("cli.error.config", &[("error", &text)]));
            return Exit::Code(exit_code(ErrorKind::Local));
        }
    };
    let usage = |io: &mut Io, text: String| {
        io.error(&text);
        Exit::Code(EXIT_USAGE)
    };
    let config = &engine.config;
    let code = match command {
        Command::Gui
        | Command::Link(_)
        | Command::Help
        | Command::Version
        | Command::LinkRegistration { .. } => EXIT_OK,
        Command::Open { bmc } => {
            return match select(config, &bmc) {
                Ok(bmc) => Exit::Gui(Start {
                    connect: Some(bmc.id.clone()),
                    link: None,
                }),
                Err(text) => usage(&mut io, text),
            };
        }
        Command::List { tag, json } => {
            let bmcs: Vec<&Bmc> = match &tag {
                Some(tag) => tagged(config, tag),
                None => config.bmcs.iter().collect(),
            };
            list(&bmcs, json, &mut io);
            EXIT_OK
        }
        Command::Export { format, file, tag } => {
            let bmcs: Vec<&Bmc> = match &tag {
                Some(tag) => tagged(config, tag),
                None => config.bmcs.iter().collect(),
            };
            export(&engine, deps, &bmcs, format, file.as_deref(), &mut io)
        }
        Command::Info { target, json } => match targets(config, &target) {
            Err(text) => return usage(&mut io, text),
            Ok(bmcs) => {
                let reports =
                    deps.runtime
                        .block_on(each(&engine, bmcs, options, false, |engine, bmc| {
                            Box::pin(async move { read_info(&engine, &bmc).await })
                        }));
                print_info(&reports, json, &mut io)
            }
        },
        Command::Logs {
            target,
            pages,
            json,
        } => match targets(config, &target) {
            Err(text) => return usage(&mut io, text),
            Ok(bmcs) => {
                let reports = deps.runtime.block_on(each(
                    &engine,
                    bmcs,
                    options,
                    false,
                    move |engine, bmc| {
                        Box::pin(async move { read_log(&engine, &bmc, pages).await })
                    },
                ));
                print_logs(&reports, json, &mut io)
            }
        },
        Command::Led { target, on } => match targets(config, &target) {
            Err(text) => return usage(&mut io, text),
            Ok(bmcs) => {
                let reports = deps.runtime.block_on(each(
                    &engine,
                    bmcs,
                    options,
                    true,
                    move |engine, bmc| Box::pin(async move { set_led(&engine, &bmc, on).await }),
                ));
                print_led(&reports, &mut io)
            }
        },
        Command::Power {
            bmc,
            action,
            confirm,
        } => match confirmed(config, &bmc, confirm.as_deref()) {
            Err(text) => return usage(&mut io, text),
            Ok(bmc) => deps.runtime.block_on(power(&engine, &bmc, action, &mut io)),
        },
        Command::BootOnce {
            bmc,
            target,
            confirm,
        } => match confirmed(config, &bmc, confirm.as_deref()) {
            Err(text) => return usage(&mut io, text),
            Ok(bmc) => deps
                .runtime
                .block_on(boot_once(&engine, &bmc, target, &mut io)),
        },
        Command::Mount {
            bmc,
            image,
            bind,
            confirm,
        } => match confirmed(config, &bmc, confirm.as_deref()) {
            Err(text) => return usage(&mut io, text),
            Ok(bmc) => deps.runtime.block_on(mount(
                &engine,
                &deps.paths,
                &bmc,
                image,
                bind,
                options,
                &mut io,
            )),
        },
        Command::Eject { bmc, confirm } => match confirmed(config, &bmc, confirm.as_deref()) {
            Err(text) => return usage(&mut io, text),
            Ok(bmc) => deps
                .runtime
                .block_on(eject(&deps.paths, &bmc, options, &mut io)),
        },
        Command::Screenshot { bmc, file, timeout } => match select(config, &bmc) {
            Err(text) => return usage(&mut io, text),
            Ok(bmc) => deps
                .runtime
                .block_on(screenshot(&engine, bmc, &file, timeout, options, &mut io)),
        },
    };
    Exit::Code(code)
}

// ---- several BMCs, one at a time -----------------------------------------

/// What a verb found out about one BMC.
struct Report<T> {
    bmc: Bmc,
    /// `None` when the BMC was not asked at all.
    body: Option<T>,
    /// What failed; with a body, parts of it are missing.
    errors: Vec<Error>,
    /// Why the BMC was not asked.
    not_run: Option<String>,
}

impl<T> Report<T> {
    fn json_head(&self) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert(
            "bmc".into(),
            json!({ "id": self.bmc.id, "name": self.bmc.name, "host": self.bmc.host }),
        );
        map.insert(
            "ok".into(),
            Value::Bool(self.errors.is_empty() && self.not_run.is_none()),
        );
        if !self.errors.is_empty() {
            let errors: Vec<Value> = self
                .errors
                .iter()
                .map(|e| json!({ "kind": e.kind.name(), "detail": e.detail }))
                .collect();
            map.insert("errors".into(), Value::Array(errors));
        }
        if let Some(why) = &self.not_run {
            map.insert("not_run".into(), Value::String(why.clone()));
        }
        map
    }
}

/// Prints the failures of a run to `err` and returns the exit code: that of
/// the first failure, in the order the BMCs were given.
fn settle<T>(reports: &[Report<T>], io: &mut Io) -> i32 {
    let mut code = EXIT_OK;
    for report in reports {
        for error in &report.errors {
            io.failure(&report.bmc, error);
            if code == EXIT_OK {
                code = exit_code(error.kind);
            }
        }
        if let Some(why) = &report.not_run {
            io.error(&tr_args(
                "cli.not-run",
                &[("bmc", report.bmc.title()), ("why", why)],
            ));
            if code == EXIT_OK {
                code = EXIT_INTERRUPTED;
            }
        }
    }
    code
}

/// What one BMC gave: the result, and what went wrong on the way.
type Read<T> = (Option<T>, Vec<Error>);
type Step<T> = Pin<Box<dyn Future<Output = Read<T>> + Send>>;

/// Runs `step` for every BMC through the job runner: one at a time, a pause
/// between two, and (for a verb that changes something) no further BMC after
/// the first failure. The login guard that every request passes is the
/// engine's own; a credential it has stopped is not tried on the next BMC.
async fn each<T, F>(
    engine: &Arc<Engine>,
    bmcs: Vec<Bmc>,
    options: &Options,
    halt_on_failure: bool,
    step: F,
) -> Vec<Report<T>>
where
    T: Send + 'static,
    F: Fn(Arc<Engine>, Bmc) -> Step<T>,
{
    let job_targets: Vec<JobTarget> = bmcs
        .iter()
        .map(|b| JobTarget {
            bmc_id: b.id.clone(),
            label: b.title().to_owned(),
            // The runner's own guard is not the one in use here; see above.
            key: None,
        })
        .collect();
    let by_id: HashMap<String, Bmc> = bmcs.iter().map(|b| (b.id.clone(), b.clone())).collect();
    let found: Arc<Mutex<HashMap<String, Read<T>>>> = Arc::default();
    let job_options = JobOptions {
        concurrency: 1,
        stagger: options.stagger,
        canary: false,
        halt_on_failure,
        block: None,
    };
    let runner = JobRunner::new(Arc::new(AuthGuard::with_clock(options.clock.clone())));
    let results = runner
        .run(
            job_targets,
            job_options,
            options.cancel.clone(),
            None,
            |target| {
                let found = found.clone();
                let work = by_id
                    .get(&target.bmc_id)
                    .map(|bmc| step(engine.clone(), bmc.clone()));
                async move {
                    let Some(work) = work else {
                        return Err(Error::new(
                            ErrorKind::Local,
                            "the BMC is gone from the list",
                        ));
                    };
                    let (body, errors) = work.await;
                    let verdict = match errors.first() {
                        Some(e) => Err(e.clone()),
                        None => Ok(jobs::Done::Done),
                    };
                    found
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(target.bmc_id, (body, errors));
                    verdict
                }
            },
        )
        .await;
    let mut found = std::mem::take(&mut *found.lock().unwrap_or_else(|e| e.into_inner()));
    bmcs.into_iter()
        .zip(results)
        .map(|(bmc, result)| {
            let (body, mut errors) = found.remove(&bmc.id).unwrap_or((None, Vec::new()));
            let not_run = match result.outcome {
                jobs::Outcome::Cancelled => Some(tr("cli.interrupted")),
                jobs::Outcome::NotRun(why) => Some(why),
                jobs::Outcome::Failed { kind, detail } if errors.is_empty() => {
                    errors.push(Error::new(kind, detail));
                    None
                }
                _ => None,
            };
            Report {
                bmc,
                body,
                errors,
                not_run,
            }
        })
        .collect()
}

// ---- info ----------------------------------------------------------------

#[derive(Default)]
struct Facts {
    info: Option<SystemInfo>,
    health: Option<Health>,
    boot: Option<BootState>,
    indicator: Option<Indicator>,
}

/// What the management view reads when it opens.
async fn read_info(engine: &Engine, bmc: &Bmc) -> (Option<Facts>, Vec<Error>) {
    let Outcome { replies, refusal } = engine.run(bmc, Request::Info).await;
    let mut facts = Facts::default();
    let mut errors = Vec::new();
    for reply in replies {
        match reply {
            Reply::Info(info) => facts.info = Some(*info),
            Reply::Health(h) => facts.health = Some(h),
            Reply::Boot(b) => facts.boot = Some(b),
            Reply::Indicator(i) => facts.indicator = Some(i),
            Reply::PartFailed(e) => errors.push(e),
            _ => {}
        }
    }
    if let Some(refusal) = refusal {
        errors.push(refusal_error(refusal));
    }
    (Some(facts), errors)
}

fn power_state_word(state: PowerState) -> &'static str {
    match state {
        PowerState::On => "on",
        PowerState::Off => "off",
        PowerState::Unknown => "unknown",
    }
}

fn severity_word(severity: Severity) -> &'static str {
    match severity {
        Severity::Unknown => "unknown",
        Severity::Ok => "ok",
        Severity::Warning => "warning",
        Severity::Critical => "critical",
    }
}

fn indicator_word(state: Indicator) -> &'static str {
    match state {
        Indicator::On => "on",
        Indicator::Off => "off",
        Indicator::Unknown => "unknown",
    }
}

fn info_json(info: &SystemInfo) -> Value {
    json!({
        "manufacturer": info.manufacturer,
        "model": info.model,
        "serial": info.serial,
        "board_serial": info.board_serial,
        "chassis_serial": info.chassis_serial,
        "asset_tag": info.asset_tag,
        "hostname": info.hostname,
        "bmc_mac": info.bmc_mac,
        "nic_macs": info.nic_macs,
        "bios_version": info.bios_version,
        "bmc_firmware": info.bmc_firmware,
        "power": power_state_word(info.power),
        "power_actions": info.power_actions.iter().map(|a| power_word(*a)).collect::<Vec<_>>(),
        "variant": info.variant,
        "source": info.source,
    })
}

fn boot_json(boot: &BootState) -> Value {
    json!({
        "allowed": boot.allowed.iter().map(|t| boot_word(*t)).collect::<Vec<_>>(),
        "pending": boot.pending.map(boot_word),
        "continuous": boot.continuous,
        "mode": boot.mode,
    })
}

fn print_info(reports: &[Report<Facts>], as_json: bool, io: &mut Io) -> i32 {
    if as_json {
        let items: Vec<Value> = reports
            .iter()
            .map(|r| {
                let mut map = r.json_head();
                if let Some(facts) = &r.body {
                    if let Some(info) = &facts.info {
                        map.insert("info".into(), info_json(info));
                    }
                    if let Some(h) = &facts.health {
                        let sensors: Vec<Value> = h
                            .sensors
                            .iter()
                            .map(|s| {
                                json!({
                                    "name": s.name,
                                    "reading": s.reading,
                                    "unit": s.unit,
                                    "state": severity_word(s.state),
                                })
                            })
                            .collect();
                        map.insert(
                            "health".into(),
                            json!({
                                "rollup": severity_word(h.rollup),
                                "boot_progress": h.boot_progress,
                                "sensors": sensors,
                            }),
                        );
                    }
                    if let Some(b) = &facts.boot {
                        map.insert("boot".into(), boot_json(b));
                    }
                    if let Some(i) = facts.indicator {
                        map.insert("indicator".into(), indicator_word(i).into());
                    }
                }
                Value::Object(map)
            })
            .collect();
        io.json(&Value::Array(items));
        return settle(reports, io);
    }
    for report in reports {
        let Some(facts) = &report.body else { continue };
        io.line(&tr_args(
            "cli.heading",
            &[("name", report.bmc.title()), ("host", &report.bmc.host)],
        ));
        let mut row = |label: String, value: &str| {
            io.line(&tr_args("cli.row", &[("label", &label), ("value", value)]));
        };
        if let Some(info) = &facts.info {
            let fields = [
                ("manage.info.manufacturer", &info.manufacturer),
                ("manage.info.model", &info.model),
                ("manage.info.serial", &info.serial),
                ("manage.info.board-serial", &info.board_serial),
                ("manage.info.chassis-serial", &info.chassis_serial),
                ("manage.info.asset-tag", &info.asset_tag),
                ("manage.info.hostname", &info.hostname),
                ("manage.info.bios", &info.bios_version),
                ("manage.info.firmware", &info.bmc_firmware),
                ("manage.info.bmc-mac", &info.bmc_mac),
            ];
            for (key, value) in fields {
                if let Some(value) = value {
                    row(tr(key), value);
                }
            }
            row(tr("manage.info.power"), &i18n::power_state(info.power));
        }
        if let Some(health) = &facts.health {
            row(tr("manage.health"), &i18n::severity(health.rollup));
        }
        if let Some(boot) = &facts.boot {
            let pending = boot.pending.unwrap_or(BootTarget::None);
            row(tr("manage.boot"), &i18n::boot_target(pending));
        }
        if let Some(state) = facts.indicator {
            row(tr("manage.indicator"), &i18n::indicator(state));
        }
    }
    settle(reports, io)
}

// ---- logs ----------------------------------------------------------------

struct Log {
    entries: Vec<LogEntry>,
    bmc_time: Option<String>,
    /// More is there than was asked for.
    more: bool,
}

async fn read_log(engine: &Engine, bmc: &Bmc, pages: u32) -> (Option<Log>, Vec<Error>) {
    let mut log = Log {
        entries: Vec::new(),
        bmc_time: None,
        more: false,
    };
    let mut cursor = None;
    for _ in 0..pages {
        let Outcome { replies, refusal } = engine.run(bmc, Request::Log(cursor.take())).await;
        let mut errors: Vec<Error> = Vec::new();
        let mut page = None;
        for reply in replies {
            match reply {
                Reply::Log(p) => page = Some(p),
                Reply::PartFailed(e) => errors.push(e),
                _ => {}
            }
        }
        if let Some(refusal) = refusal {
            errors.push(refusal_error(refusal));
        }
        let Some(page) = page else {
            if errors.is_empty() {
                errors.push(Error::new(ErrorKind::Protocol, tr("cli.error.no-answer")));
            }
            return (Some(log), errors);
        };
        log.entries.extend(page.entries);
        log.bmc_time = page.bmc_time.or(log.bmc_time);
        log.more = page.next.is_some();
        if !errors.is_empty() {
            return (Some(log), errors);
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    (Some(log), Vec::new())
}

fn print_logs(reports: &[Report<Log>], as_json: bool, io: &mut Io) -> i32 {
    if as_json {
        let items: Vec<Value> = reports
            .iter()
            .map(|r| {
                let mut map = r.json_head();
                if let Some(log) = &r.body {
                    let entries: Vec<Value> = log
                        .entries
                        .iter()
                        .map(|e| {
                            json!({
                                "id": e.id,
                                "time": e.time,
                                "severity": severity_word(e.severity),
                                "message": e.message,
                                "log": e.log,
                            })
                        })
                        .collect();
                    map.insert("bmc_time".into(), json!(log.bmc_time));
                    map.insert("more".into(), Value::Bool(log.more));
                    map.insert("entries".into(), Value::Array(entries));
                }
                Value::Object(map)
            })
            .collect();
        io.json(&Value::Array(items));
        return settle(reports, io);
    }
    for report in reports {
        let Some(log) = &report.body else { continue };
        io.line(&tr_args(
            "cli.heading",
            &[("name", report.bmc.title()), ("host", &report.bmc.host)],
        ));
        if let Some(time) = &log.bmc_time {
            io.line(&tr_args("manage.log-time", &[("time", time)]));
        }
        if log.entries.is_empty() && report.errors.is_empty() {
            io.line(&tr("manage.log-empty"));
        }
        for entry in &log.entries {
            io.line(&tr_args(
                "cli.log-row",
                &[
                    ("time", entry.time.as_deref().unwrap_or("-")),
                    ("severity", &i18n::severity(entry.severity)),
                    ("message", &entry.message),
                ],
            ));
        }
        if log.more {
            io.line(&tr("cli.log-more"));
        }
    }
    settle(reports, io)
}

// ---- actions ---------------------------------------------------------------

/// Opens the management view, as the window does before it offers any
/// action: the action is checked against what the BMC says it accepts.
async fn opened(engine: &Engine, bmc: &Bmc) -> Result<Facts, Error> {
    let (facts, mut errors) = read_info(engine, bmc).await;
    let facts = facts.unwrap_or_default();
    // A part that could not be read only matters to the verb that needs it.
    match errors.iter().position(|e| stops(e.kind)) {
        Some(at) => Err(errors.swap_remove(at)),
        None => Ok(facts),
    }
}

/// Failures after which the BMC is not asked anything else.
fn stops(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Unreachable
            | ErrorKind::Certificate
            | ErrorKind::AuthFailed
            | ErrorKind::LockedOut
            | ErrorKind::SessionLimit
    )
}

fn outcome_error(replies: &[Reply], refusal: Option<Refusal>) -> Option<Error> {
    if let Some(refusal) = refusal {
        return Some(refusal_error(refusal));
    }
    replies.iter().find_map(|r| match r {
        Reply::PartFailed(e) => Some(e.clone()),
        _ => None,
    })
}

async fn set_led(engine: &Engine, bmc: &Bmc, on: bool) -> (Option<Indicator>, Vec<Error>) {
    if let Err(e) = opened(engine, bmc).await {
        return (None, vec![e]);
    }
    let Outcome { replies, refusal } = engine.run(bmc, Request::Led(on)).await;
    if let Some(e) = outcome_error(&replies, refusal) {
        return (None, vec![e]);
    }
    for reply in replies {
        if let Reply::LedDone(read) = reply {
            // The switch was accepted. What the BMC says afterwards is
            // shown, not judged.
            return (Some(read.unwrap_or(Indicator::Unknown)), Vec::new());
        }
    }
    let lost = Error::new(ErrorKind::Protocol, tr("cli.error.no-answer"));
    (None, vec![lost])
}

fn print_led(reports: &[Report<Indicator>], io: &mut Io) -> i32 {
    for report in reports {
        if let Some(state) = report.body {
            io.line(&tr_args(
                "cli.done",
                &[
                    ("bmc", report.bmc.title()),
                    ("what", &i18n::indicator(state)),
                ],
            ));
        }
    }
    settle(reports, io)
}

async fn power(engine: &Engine, bmc: &Bmc, action: PowerAction, io: &mut Io<'_>) -> i32 {
    let facts = match opened(engine, bmc).await {
        Ok(facts) => facts,
        Err(e) => {
            io.failure(bmc, &e);
            return exit_code(e.kind);
        }
    };
    // The window offers only what the BMC advertises. So does this.
    let offered = facts
        .info
        .as_ref()
        .is_some_and(|i| i.power_actions.contains(&action));
    if !offered {
        let e = Error::new(
            ErrorKind::Unsupported,
            tr_args(
                "cli.error.power-not-offered",
                &[("action", power_word(action))],
            ),
        );
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    let Outcome { replies, refusal } = engine.run(bmc, Request::Power(action)).await;
    if let Some(e) = outcome_error(&replies, refusal) {
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    for reply in replies {
        if let Reply::PowerDone(read) = reply {
            let state = match read.as_deref() {
                Some(Ok(info)) => i18n::power_state(info.power),
                _ => i18n::power_state(PowerState::Unknown),
            };
            io.line(&tr_args(
                "cli.power-done",
                &[
                    ("bmc", bmc.title()),
                    ("action", &i18n::power_action(action)),
                    ("state", &state),
                ],
            ));
            return EXIT_OK;
        }
    }
    let lost = Error::new(ErrorKind::Protocol, tr("cli.error.no-answer"));
    io.failure(bmc, &lost);
    exit_code(lost.kind)
}

async fn boot_once(engine: &Engine, bmc: &Bmc, target: BootTarget, io: &mut Io<'_>) -> i32 {
    let facts = match opened(engine, bmc).await {
        Ok(facts) => facts,
        Err(e) => {
            io.failure(bmc, &e);
            return exit_code(e.kind);
        }
    };
    let offered = facts
        .boot
        .as_ref()
        .is_some_and(|b| b.choices().contains(&target));
    if !offered {
        let e = Error::new(
            ErrorKind::Unsupported,
            tr_args(
                "cli.error.boot-not-offered",
                &[("target", boot_word(target))],
            ),
        );
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    let Outcome { replies, refusal } = engine.run(bmc, Request::BootOnce(target)).await;
    if let Some(e) = outcome_error(&replies, refusal) {
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    for reply in replies {
        if let Reply::BootDone(read) = reply {
            let pending = match read {
                Ok(state) => i18n::boot_target(state.pending.unwrap_or(BootTarget::None)),
                Err(_) => i18n::power_state(PowerState::Unknown),
            };
            io.line(&tr_args(
                "cli.boot-done",
                &[("bmc", bmc.title()), ("pending", &pending)],
            ));
            return EXIT_OK;
        }
    }
    let lost = Error::new(ErrorKind::Protocol, tr("cli.error.no-answer"));
    io.failure(bmc, &lost);
    exit_code(lost.kind)
}

// ---- mount / eject -------------------------------------------------------
//
// A mounted image is served by the process that mounted it. `mount`
// therefore stays in the foreground until the image is taken out: by Ctrl-C,
// by `bmcview eject` from another terminal, or by the BMC. The two commands
// meet through small files below the cache directory; `eject` itself sends
// nothing to any BMC.

struct MountFiles {
    mounted: PathBuf,
    eject: PathBuf,
    failed: PathBuf,
}

impl MountFiles {
    fn of(paths: &Paths, bmc: &Bmc) -> Self {
        let dir = paths.cache_dir.join("mounts");
        let file = |kind: &str| dir.join(format!("{}-{kind}", bmc.id));
        Self {
            mounted: file("mounted"),
            eject: file("eject"),
            failed: file("failed"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn mount(
    engine: &Engine,
    paths: &Paths,
    bmc: &Bmc,
    image: PathBuf,
    bind: SocketAddr,
    options: &Options,
    io: &mut Io<'_>,
) -> i32 {
    let files = MountFiles::of(paths, bmc);
    if files.mounted.exists() {
        io.error(&tr_args("cli.mount.already", &[("bmc", bmc.title())]));
        return EXIT_USAGE;
    }
    if let Some(dir) = files.mounted.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        let e = Error::new(ErrorKind::Local, e.to_string());
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    let _ = std::fs::remove_file(&files.eject);
    let _ = std::fs::remove_file(&files.failed);

    let request = Request::Mount {
        image: image.clone(),
        bind,
    };
    let Outcome { replies, refusal } = engine.run(bmc, request).await;
    if let Some(e) = outcome_error(&replies, refusal) {
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    let Some((media, addr, server)) = replies.into_iter().find_map(|r| match r {
        Reply::Mounted {
            media,
            addr,
            server,
        } => Some((media, addr, server)),
        _ => None,
    }) else {
        let lost = Error::new(ErrorKind::Protocol, tr("cli.error.no-answer"));
        io.failure(bmc, &lost);
        return exit_code(lost.kind);
    };
    let _ = std::fs::write(&files.mounted, addr.to_string());
    io.line(&tr_args(
        "cli.mount.holding",
        &[
            ("bmc", bmc.title()),
            ("image", &image.display().to_string()),
            ("address", &addr.to_string()),
        ],
    ));

    // Held until somebody ends it.
    let mut ended_by_bmc = None;
    loop {
        if options.cancel.is_cancelled() || files.eject.exists() {
            break;
        }
        let status = media.status.borrow().clone();
        if status.state == MediaState::Ended || media.is_finished() {
            ended_by_bmc = Some(
                status
                    .error
                    .unwrap_or_else(|| Error::new(ErrorKind::Disconnected, tr("cli.mount.ended"))),
            );
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(options.poll) => {}
            () = options.cancel.cancelled() => {}
        }
    }
    let result = engine.eject(bmc, media, server).await;
    let failure = ended_by_bmc.or(result.err());
    if let Some(e) = &failure {
        let _ = std::fs::write(&files.failed, e.kind.name());
    }
    let _ = std::fs::remove_file(&files.eject);
    let _ = std::fs::remove_file(&files.mounted);
    match failure {
        None => {
            io.line(&tr_args("cli.eject.done", &[("bmc", bmc.title())]));
            EXIT_OK
        }
        Some(e) => {
            io.failure(bmc, &e);
            exit_code(e.kind)
        }
    }
}

async fn eject(paths: &Paths, bmc: &Bmc, options: &Options, io: &mut Io<'_>) -> i32 {
    let files = MountFiles::of(paths, bmc);
    if !files.mounted.exists() {
        io.error(&tr_args("cli.eject.nothing", &[("bmc", bmc.title())]));
        return EXIT_USAGE;
    }
    if let Err(e) = std::fs::write(&files.eject, "") {
        let e = Error::new(ErrorKind::Local, e.to_string());
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    let until = tokio::time::Instant::now() + options.eject_wait;
    while files.mounted.exists() {
        if tokio::time::Instant::now() >= until || options.cancel.is_cancelled() {
            // Nobody is holding that mount any more (the command that made
            // it was killed). Clear the marks so that a new mount can start.
            let _ = std::fs::remove_file(&files.eject);
            let _ = std::fs::remove_file(&files.mounted);
            let e = Error::new(ErrorKind::Timeout, tr("cli.eject.no-holder"));
            io.failure(bmc, &e);
            return exit_code(e.kind);
        }
        tokio::time::sleep(options.poll).await;
    }
    match std::fs::read_to_string(&files.failed) {
        Ok(name) => {
            let _ = std::fs::remove_file(&files.failed);
            let kind = ErrorKind::ALL
                .into_iter()
                .find(|k| k.name() == name.trim())
                .unwrap_or(ErrorKind::Local);
            let e = Error::new(kind, tr("cli.eject.failed"));
            io.failure(bmc, &e);
            exit_code(kind)
        }
        Err(_) => {
            io.line(&tr_args("cli.eject.done", &[("bmc", bmc.title())]));
            EXIT_OK
        }
    }
}

// ---- screenshot ----------------------------------------------------------

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    writer.write_image_data(rgba).map_err(|e| e.to_string())?;
    writer.finish().map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// How long a picture must stand still to count as complete when the driver
/// never says the console is live.
const PICTURE_SETTLE: Duration = Duration::from_millis(500);

async fn screenshot(
    engine: &Engine,
    bmc: &Bmc,
    file: &Path,
    timeout: Duration,
    options: &Options,
    io: &mut Io<'_>,
) -> i32 {
    let Outcome { replies, refusal } = engine.run(bmc, Request::Console).await;
    if let Some(e) = outcome_error(&replies, refusal) {
        io.failure(bmc, &e);
        return exit_code(e.kind);
    }
    let Some(mut console) = replies.into_iter().find_map(|r| match r {
        Reply::Console(c) => Some(c),
        _ => None,
    }) else {
        let lost = Error::new(ErrorKind::Protocol, tr("cli.error.no-answer"));
        io.failure(bmc, &lost);
        return exit_code(lost.kind);
    };
    // The first picture, however long the BMC takes to send one. A size
    // alone is not a picture (a BMC that announces the size first gave an
    // all-black file), and a picture still being drawn is not one either:
    // it counts once the driver calls the console live, or once it has
    // stood still for a moment.
    let until = tokio::time::Instant::now() + timeout;
    let mut live = false;
    let mut seen = (0, tokio::time::Instant::now());
    let picture: Result<(u32, u32, Vec<u8>), Error> = loop {
        let generation = console.framebuffer.status().2;
        if generation != seen.0 {
            seen = (generation, tokio::time::Instant::now());
        }
        if console.framebuffer.has_picture() && (live || seen.1.elapsed() >= PICTURE_SETTLE) {
            break Ok(console.framebuffer.snapshot());
        }
        if options.cancel.is_cancelled() || tokio::time::Instant::now() >= until {
            break Err(Error::new(
                ErrorKind::Timeout,
                tr("cli.screenshot.no-picture"),
            ));
        }
        tokio::select! {
            event = console.events.recv() => match event {
                Some(bmcview_driver_api::Event::Ended(reason)) => break Err(match reason {
                    EndReason::Failed(e) => e,
                    other => Error::new(ErrorKind::Disconnected, i18n::end_reason(&other)),
                }),
                Some(bmcview_driver_api::Event::Phase(bmcview_driver_api::Phase::Live)) => {
                    live = true;
                }
                Some(_) => {}
                None => break Err(Error::new(
                    ErrorKind::Disconnected,
                    i18n::end_reason(&EndReason::ClosedByBmc),
                )),
            },
            () = tokio::time::sleep(options.poll) => {}
        }
    };
    engine.leave(bmc, console).await;
    let saved = picture.and_then(|(width, height, rgba)| {
        let bytes =
            encode_png(width, height, &rgba).map_err(|e| Error::new(ErrorKind::Local, e))?;
        std::fs::write(file, bytes)
            .map_err(|e| Error::new(ErrorKind::Local, format!("{}: {e}", file.display())))?;
        Ok((width, height))
    });
    match saved {
        Ok((width, height)) => {
            io.line(&tr_args(
                "cli.screenshot.done",
                &[
                    ("file", &file.display().to_string()),
                    ("width", &width.to_string()),
                    ("height", &height.to_string()),
                ],
            ));
            EXIT_OK
        }
        Err(e) => {
            io.failure(bmc, &e);
            exit_code(e.kind)
        }
    }
}

// ---- list / export -------------------------------------------------------

fn list(bmcs: &[&Bmc], as_json: bool, io: &mut Io) {
    if as_json {
        let items: Vec<Value> = bmcs
            .iter()
            .map(|b| {
                json!({
                    "id": b.id,
                    "name": b.name,
                    "host": b.host,
                    "port": b.port,
                    "type": b.driver,
                    "tags": b.tags,
                    "site": b.site,
                    "rack": b.rack,
                    "unit": b.unit,
                    "favourite": b.favourite,
                })
            })
            .collect();
        io.json(&Value::Array(items));
        return;
    }
    let mut rows = vec![[
        tr("cli.list.name"),
        tr("cli.list.host"),
        tr("cli.list.type"),
        tr("cli.list.tags"),
    ]];
    for b in bmcs {
        rows.push([
            b.title().to_owned(),
            b.host.clone(),
            b.driver.clone(),
            b.tags.join(","),
        ]);
    }
    let width = |col: usize| {
        rows.iter()
            .map(|r| r[col].chars().count())
            .max()
            .unwrap_or(0)
    };
    let widths = [width(0), width(1), width(2)];
    for row in &rows {
        let mut text = String::new();
        for (cell, width) in row.iter().zip(widths) {
            text.push_str(cell);
            let pad = width - cell.chars().count() + 2;
            text.extend(std::iter::repeat_n(' ', pad));
        }
        text.push_str(&row[3]);
        io.line(text.trim_end());
    }
}

fn export(
    engine: &Engine,
    deps: &Deps,
    bmcs: &[&Bmc],
    format: Format,
    file: Option<&Path>,
    io: &mut Io,
) -> i32 {
    let (name, text) = match format {
        Format::Csv => ("csv", import::export_csv(bmcs.iter().copied())),
        Format::Json => ("json", import::export_json(bmcs.iter().copied())),
        Format::Inventory => {
            let (known, _) = InfoCache::new(&deps.paths.inventory_dir()).load_all();
            (
                "inventory",
                import::export_inventory_csv(bmcs.iter().copied(), &known),
            )
        }
    };
    let event = audit::Event::of(Open::Export, None)
        .param("format", name)
        .param("count", bmcs.len());
    let written = match file {
        Some(path) => std::fs::write(path, &text)
            .map_err(|e| Error::new(ErrorKind::Local, format!("{}: {e}", path.display()))),
        None => {
            let _ = io.out.write_all(text.as_bytes());
            Ok(())
        }
    };
    engine.audit(event.result(&written));
    match written {
        Ok(()) => EXIT_OK,
        Err(e) => {
            io.error(&tr_args("cli.error.local", &[("detail", &e.detail)]));
            exit_code(e.kind)
        }
    }
}

fn link_registration(os: Option<&str>, io: &mut Io) -> i32 {
    let os = match os {
        Some(name) => deeplink::Os::named(name),
        None => deeplink::Os::current(),
    };
    let Some(os) = os else {
        io.error(&tr("cli.usage.registration-os"));
        return EXIT_USAGE;
    };
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bmcview"));
    io.error(&tr(match os {
        deeplink::Os::Linux => "cli.registration.linux",
        deeplink::Os::Windows => "cli.registration.windows",
        deeplink::Os::Macos => "cli.registration.macos",
    }));
    let _ = io
        .out
        .write_all(deeplink::registration(os, &exe).as_bytes());
    EXIT_OK
}
