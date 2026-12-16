//! The management view of one BMC: what it is, its power, its logs.
//!
//! A part is drawn only when the driver of the BMC can do it. Everything
//! that changes the machine asks first, and shows afterwards what the BMC
//! reports, not what was asked for.

use std::collections::HashMap;

use bmcview_core::config::Bmc;
use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Capabilities, Error, Health, Indicator,
    LogEntry, PowerAction, PowerState, SessionInfo, Severity, SystemInfo, TaskCheck,
};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::work::{Done, Op, Part, Update};
use crate::i18n::{self, tr, tr_args};

pub(super) struct Manage {
    pub bmc_id: String,
    /// Requests that have not finished.
    pub busy: usize,
    info: Option<SystemInfo>,
    health: Option<Health>,
    boot: Option<BootState>,
    indicator: Option<Indicator>,
    log: Option<Vec<LogEntry>>,
    log_time: Option<String>,
    log_next: Option<String>,
    sessions: Option<Vec<SessionInfo>>,
    reset: Option<BmcResetOptions>,
    errors: HashMap<Part, Error>,
    /// What the last action did: (is a warning, text).
    feedback: Option<(bool, String)>,
}

pub(super) enum What {
    Power(PowerAction),
    BootOnce(BootTarget),
    EndSession { id: String, who: String },
    ResetBmc(BmcReset, TaskCheck),
}

/// An action waiting for the user's yes.
pub(super) struct Confirm {
    bmc: Bmc,
    what: What,
    ticked: bool,
}

/// Is there anything to manage with these capabilities?
pub(super) fn any(caps: &Capabilities) -> bool {
    caps.system_info
        || caps.power_control
        || caps.boot_override
        || caps.indicator
        || caps.health
        || caps.event_log
        || caps.sessions
        || caps.bmc_reset
}

fn text_or_dash(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "—".to_owned())
}

impl MainUi {
    pub(super) fn open_manage(&mut self, bmc: &Bmc) {
        self.manage = Some(Manage {
            bmc_id: bmc.id.clone(),
            busy: 0,
            info: None,
            health: None,
            boot: None,
            indicator: None,
            log: None,
            log_time: None,
            log_next: None,
            sessions: None,
            reset: None,
            errors: HashMap::new(),
            feedback: None,
        });
        self.start(bmc, Op::Refresh);
    }

    pub(super) fn manage_update(&mut self, bmc_id: &str, update: Update) {
        let Some(m) = &mut self.manage else {
            return;
        };
        if m.bmc_id != bmc_id {
            return;
        }
        match update {
            Update::Info(info) => {
                m.errors.remove(&Part::Info);
                m.info = Some(*info);
            }
            Update::Health(health) => {
                m.errors.remove(&Part::Health);
                m.health = Some(health);
            }
            Update::Boot(boot) => {
                m.errors.remove(&Part::Boot);
                m.boot = Some(boot);
            }
            Update::Indicator(state) => {
                m.errors.remove(&Part::Indicator);
                m.indicator = Some(state);
            }
            Update::Log { page, append } => {
                m.errors.remove(&Part::Log);
                let list = m.log.get_or_insert_with(Vec::new);
                if !append {
                    list.clear();
                }
                list.extend(page.entries);
                m.log_time = page.bmc_time.or(m.log_time.take());
                m.log_next = page.next;
            }
            Update::Sessions(list) => {
                m.errors.remove(&Part::Sessions);
                m.sessions = Some(list);
            }
            Update::Reset(options) => {
                m.errors.remove(&Part::Reset);
                m.reset = Some(options);
            }
            Update::PartFailed(part, error) => {
                m.errors.insert(part, error);
            }
            Update::Done(done) => m.feedback = Some(m.done(done)),
        }
    }

    pub(super) fn manage_view(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.manage.as_ref().map(|m| m.bmc_id.clone()) else {
            return;
        };
        let Some(bmc) = self.entry(&id).cloned() else {
            self.manage = None;
            return;
        };
        let caps = self.caps_of(&bmc);
        let mut ops: Vec<Op> = Vec::new();
        let mut ask: Option<What> = None;
        let mut back = false;
        let Some(m) = &mut self.manage else {
            return;
        };

        ui.horizontal(|ui| {
            if ui.button(tr("manage.back")).clicked() {
                back = true;
            }
            ui.heading(tr_args("manage.title", &[("title", bmc.title())]));
            if ui.button(tr("manage.refresh")).clicked() {
                ops.push(Op::Refresh);
            }
            if m.busy > 0 {
                ui.label(RichText::new(tr("manage.working")).weak());
            }
        });
        ui.label(RichText::new(&bmc.host).weak());
        if let Some((warning, text)) = &m.feedback {
            let colour = if *warning {
                ui.visuals().warn_fg_color
            } else {
                ui.visuals().text_color()
            };
            ui.colored_label(colour, text);
        }
        ui.separator();

        egui::ScrollArea::vertical().show(ui, |ui| {
            if caps.system_info {
                ui.label(RichText::new(tr("manage.system")).strong());
                part_error(ui, m.errors.get(&Part::Info));
                if let Some(info) = &m.info {
                    egui::Grid::new("system-info")
                        .num_columns(2)
                        .show(ui, |ui| {
                            for (key, value) in [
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
                            ] {
                                if value.is_some() {
                                    ui.label(RichText::new(tr(key)).weak());
                                    ui.label(text_or_dash(value));
                                    ui.end_row();
                                }
                            }
                            ui.label(RichText::new(tr("manage.info.power")).weak());
                            ui.label(i18n::power_state(info.power));
                            ui.end_row();
                        });
                }
                ui.add_space(10.0);
            }

            if caps.power_control {
                ui.label(RichText::new(tr("manage.power")).strong());
                let offered: Vec<PowerAction> = match &m.info {
                    Some(info) => info.power_actions.clone(),
                    // Nothing says which ones this machine takes: offer all.
                    None if !caps.system_info => PowerAction::ALL.to_vec(),
                    None => Vec::new(),
                };
                if offered.is_empty() {
                    ui.label(RichText::new(tr("manage.power-none")).weak());
                } else {
                    ui.menu_button(tr("manage.power-menu"), |ui| {
                        for action in offered {
                            if ui.button(i18n::power_action(action)).clicked() {
                                ask = Some(What::Power(action));
                            }
                        }
                    });
                }
                ui.add_space(10.0);
            }

            if caps.health {
                ui.label(RichText::new(tr("manage.health")).strong());
                part_error(ui, m.errors.get(&Part::Health));
                if let Some(health) = &m.health {
                    severity_label(ui, health.rollup);
                    if let Some(progress) = &health.boot_progress {
                        ui.label(tr_args("manage.boot-progress", &[("state", progress)]));
                    }
                    egui::Grid::new("sensors").num_columns(3).show(ui, |ui| {
                        for sensor in &health.sensors {
                            ui.label(&sensor.name);
                            ui.label(match sensor.reading {
                                Some(value) => format!("{value:.1} {}", sensor.unit),
                                None => "—".to_owned(),
                            });
                            severity_label(ui, sensor.state);
                            ui.end_row();
                        }
                    });
                }
                ui.add_space(10.0);
            }

            if caps.boot_override {
                ui.label(RichText::new(tr("manage.boot")).strong());
                part_error(ui, m.errors.get(&Part::Boot));
                let allowed: Vec<BootTarget> = match &m.boot {
                    Some(boot) => {
                        let pending = boot.pending.unwrap_or(BootTarget::None);
                        ui.label(tr_args(
                            "manage.boot-pending",
                            &[("target", &i18n::boot_target(pending))],
                        ));
                        if boot.continuous {
                            ui.label(RichText::new(tr("manage.boot-continuous")).weak());
                        }
                        boot.choices()
                    }
                    None => Vec::new(),
                };
                if !allowed.is_empty() {
                    ui.menu_button(tr("manage.boot-menu"), |ui| {
                        for target in allowed {
                            if ui.button(i18n::boot_target(target)).clicked() {
                                ask = Some(What::BootOnce(target));
                            }
                        }
                    });
                }
                ui.add_space(10.0);
            }

            if caps.indicator {
                ui.label(RichText::new(tr("manage.indicator")).strong());
                part_error(ui, m.errors.get(&Part::Indicator));
                ui.horizontal(|ui| {
                    if let Some(state) = m.indicator {
                        ui.label(i18n::indicator(state));
                    }
                    if ui.button(tr("manage.indicator-on")).clicked() {
                        ops.push(Op::Indicator(true));
                    }
                    if ui.button(tr("manage.indicator-off")).clicked() {
                        ops.push(Op::Indicator(false));
                    }
                });
                ui.add_space(10.0);
            }

            if caps.event_log {
                ui.label(RichText::new(tr("manage.log")).strong());
                part_error(ui, m.errors.get(&Part::Log));
                if ui.button(tr("manage.log-load")).clicked() {
                    ops.push(Op::Log(None));
                }
                if let Some(time) = &m.log_time {
                    ui.label(RichText::new(tr_args("manage.log-time", &[("time", time)])).weak());
                }
                if let Some(entries) = &m.log {
                    if entries.is_empty() {
                        ui.label(RichText::new(tr("manage.log-empty")).weak());
                    }
                    egui::Grid::new("event-log")
                        .num_columns(3)
                        .striped(true)
                        .show(ui, |ui| {
                            for entry in entries {
                                ui.label(RichText::new(text_or_dash(&entry.time)).weak());
                                severity_label(ui, entry.severity);
                                ui.label(&entry.message);
                                ui.end_row();
                            }
                        });
                    if let Some(next) = &m.log_next
                        && ui.button(tr("manage.log-more")).clicked()
                    {
                        ops.push(Op::Log(Some(next.clone())));
                    }
                }
                ui.add_space(10.0);
            }

            if caps.sessions {
                ui.label(RichText::new(tr("manage.sessions")).strong());
                part_error(ui, m.errors.get(&Part::Sessions));
                if ui.button(tr("manage.sessions-load")).clicked() {
                    ops.push(Op::Sessions);
                }
                if let Some(sessions) = &m.sessions {
                    if sessions.is_empty() {
                        ui.label(RichText::new(tr("manage.sessions-empty")).weak());
                    }
                    let owners = self
                        .fx
                        .owners(&bmc.host, self.shared.port_of(&bmc), sessions);
                    for (i, session) in sessions.iter().enumerate() {
                        let who = format!(
                            "{} · {} · {}",
                            text_or_dash(&session.user),
                            text_or_dash(&session.client),
                            text_or_dash(&session.kind),
                        );
                        ui.horizontal(|ui| {
                            ui.label(&who);
                            super::leftovers::mark(ui, session, owners.get(i));
                            if session.current {
                                ui.label(RichText::new(tr("manage.sessions-current")).weak());
                            } else if ui
                                .button(tr_args(
                                    "manage.sessions-end",
                                    &[("user", &text_or_dash(&session.user))],
                                ))
                                .clicked()
                            {
                                ask = Some(What::EndSession {
                                    id: session.id.clone(),
                                    who: who.clone(),
                                });
                            }
                        });
                    }
                    self.fx.leftovers_button(ui, &bmc, sessions, &owners);
                }
                ui.add_space(10.0);
            }

            if caps.bmc_reset {
                ui.label(RichText::new(tr("manage.reset")).strong());
                part_error(ui, m.errors.get(&Part::Reset));
                match &m.reset {
                    None => {
                        if ui.button(tr("manage.reset-check")).clicked() {
                            ops.push(Op::ResetOptions);
                        }
                    }
                    Some(options) => {
                        if let TaskCheck::Running(count) = options.tasks {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                tr_args("manage.reset-busy", &[("count", &count.to_string())]),
                            );
                        } else {
                            if options.tasks == TaskCheck::Unknown {
                                ui.colored_label(
                                    ui.visuals().warn_fg_color,
                                    tr("manage.reset-unknown"),
                                );
                            }
                            for kind in &options.kinds {
                                if ui.button(i18n::bmc_reset(*kind)).clicked() {
                                    ask = Some(What::ResetBmc(*kind, options.tasks));
                                }
                            }
                        }
                    }
                }
            }
        });

        if back {
            self.manage = None;
        }
        if let Some(what) = ask {
            self.confirm = Some(Confirm {
                bmc: bmc.clone(),
                what,
                ticked: false,
            });
        }
        for op in ops {
            self.start(&bmc, op);
        }
    }

    pub(super) fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut confirm) = self.confirm.take() else {
            return;
        };
        let title = confirm.bmc.title().to_owned();
        let (action, effect, second_step) = match &confirm.what {
            What::Power(action) => (
                i18n::power_action(*action),
                i18n::power_effect(*action),
                action.is_disruptive(),
            ),
            What::BootOnce(target) => (
                tr_args(
                    "confirm.boot.action",
                    &[("target", &i18n::boot_target(*target))],
                ),
                tr("confirm.boot.effect"),
                false,
            ),
            What::EndSession { who, .. } => (
                tr("confirm.session.action"),
                tr_args("confirm.session.effect", &[("who", who)]),
                false,
            ),
            What::ResetBmc(kind, tasks) => (
                i18n::bmc_reset(*kind),
                if *tasks == TaskCheck::Unknown {
                    tr("confirm.reset.effect-unknown")
                } else {
                    tr("confirm.reset.effect")
                },
                true,
            ),
        };
        let mut go = false;
        let mut close = false;
        let response = egui::Modal::new(egui::Id::unique("confirm-action")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(tr_args(
                "confirm.title",
                &[("action", &action), ("title", &title)],
            ));
            ui.label(RichText::new(&confirm.bmc.host).weak());
            ui.add_space(6.0);
            ui.label(effect);
            if second_step {
                ui.add_space(6.0);
                ui.checkbox(
                    &mut confirm.ticked,
                    tr_args("confirm.tick", &[("title", &title)]),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let ready = !second_step || confirm.ticked;
                let label = tr_args("confirm.go", &[("action", &action)]);
                if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                    go = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    close = true;
                }
            });
        });
        if go {
            let op = match &confirm.what {
                What::Power(action) => Op::Power(*action),
                What::BootOnce(target) => Op::BootOnce(*target),
                What::EndSession { id, .. } => Op::EndSession(id.clone()),
                What::ResetBmc(kind, tasks) => Op::ResetBmc(*kind, *tasks == TaskCheck::Unknown),
            };
            self.start(&confirm.bmc, op);
            close = true;
        }
        if !(close || response.should_close()) {
            self.confirm = Some(confirm);
        }
    }
}

impl Manage {
    /// Turns what was read back after an action into a line for the user.
    fn done(&mut self, done: Done) -> (bool, String) {
        match done {
            Done::Power { action, read } => {
                let name = i18n::power_action(action);
                match read.map(|read| *read) {
                    None => (false, tr_args("feedback.power.blind", &[("action", &name)])),
                    Some(Err(e)) => (
                        true,
                        tr_args(
                            "feedback.read-failed",
                            &[("action", &name), ("error", &i18n::error_title(e.kind))],
                        ),
                    ),
                    Some(Ok(info)) => {
                        let state = info.power;
                        self.info = Some(info);
                        // What the action should lead to, where that is one
                        // state. A machine may need a moment to get there.
                        let expected = match action {
                            PowerAction::On => Some(PowerState::On),
                            PowerAction::ForceOff | PowerAction::GracefulShutdown => {
                                Some(PowerState::Off)
                            }
                            _ => None,
                        };
                        let args = [
                            ("action", name.as_str()),
                            ("state", &i18n::power_state(state)),
                        ];
                        match expected {
                            Some(e) if e != state => {
                                (true, tr_args("feedback.power.not-yet", &args))
                            }
                            _ => (false, tr_args("feedback.power.read", &args)),
                        }
                    }
                }
            }
            Done::Boot { wanted, read } => {
                let name = tr_args(
                    "confirm.boot.action",
                    &[("target", &i18n::boot_target(wanted))],
                );
                match read {
                    Err(e) => (
                        true,
                        tr_args(
                            "feedback.read-failed",
                            &[("action", &name), ("error", &i18n::error_title(e.kind))],
                        ),
                    ),
                    Ok(state) => {
                        let now = state.pending.unwrap_or(BootTarget::None);
                        self.boot = Some(state);
                        let args = [("target", i18n::boot_target(now))];
                        let args = [(args[0].0, args[0].1.as_str())];
                        if now == wanted {
                            (false, tr_args("feedback.boot.set", &args))
                        } else {
                            (true, tr_args("feedback.boot.not-set", &args))
                        }
                    }
                }
            }
            Done::Indicator { wanted, read } => {
                let name = tr(if wanted {
                    "manage.indicator-on"
                } else {
                    "manage.indicator-off"
                });
                match read {
                    Err(e) => (
                        true,
                        tr_args(
                            "feedback.read-failed",
                            &[("action", &name), ("error", &i18n::error_title(e.kind))],
                        ),
                    ),
                    Ok(state) => {
                        self.indicator = Some(state);
                        let want = if wanted {
                            Indicator::On
                        } else {
                            Indicator::Off
                        };
                        let text = i18n::indicator(state);
                        let args = [("state", text.as_str())];
                        if state == want {
                            (false, tr_args("feedback.indicator.set", &args))
                        } else {
                            (true, tr_args("feedback.indicator.not-set", &args))
                        }
                    }
                }
            }
            Done::SessionEnded { id, read } => match read {
                Err(e) => (
                    true,
                    tr_args(
                        "feedback.read-failed",
                        &[
                            ("action", &tr("confirm.session.action")),
                            ("error", &i18n::error_title(e.kind)),
                        ],
                    ),
                ),
                Ok(list) => {
                    let still = list.iter().any(|s| s.id == id);
                    self.sessions = Some(list);
                    if still {
                        (true, tr("feedback.session.still-there"))
                    } else {
                        (false, tr("feedback.session.ended"))
                    }
                }
            },
            Done::BmcReset(kind) => {
                self.reset = None;
                (
                    false,
                    tr_args("feedback.reset", &[("kind", &i18n::bmc_reset(kind))]),
                )
            }
        }
    }
}

fn part_error(ui: &mut egui::Ui, error: Option<&Error>) {
    if let Some(e) = error {
        ui.colored_label(
            ui.visuals().error_fg_color,
            format!("{} {}", i18n::error_title(e.kind), e.detail),
        );
        ui.label(RichText::new(i18n::what_now(e.kind)).weak());
    }
}

fn severity_label(ui: &mut egui::Ui, severity: Severity) {
    let colour = match severity {
        Severity::Critical => ui.visuals().error_fg_color,
        Severity::Warning => ui.visuals().warn_fg_color,
        _ => ui.visuals().text_color(),
    };
    ui.colored_label(colour, i18n::severity(severity));
}
