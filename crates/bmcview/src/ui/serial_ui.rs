//! The serial console of a host, reached through its BMC over SSH: the
//! window with the terminal, the question about a new SSH host key, and the
//! refusal of a changed one. The session itself is the driver's and the SSH
//! crate's; the screen model is `bmcview_ssh::Terminal`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use bmcview_core::audit::{self, Open};
use bmcview_core::config::Bmc;
use bmcview_driver_api::{
    Error, ErrorKind, Provenance, Serial, SerialEnd, SerialEvent, SerialInput, SerialPhase,
    SerialRequest,
};
use bmcview_ssh::terminal::{Color, Match};
use bmcview_ssh::{HostKeyVerdict, SshOptions, SshSerial, Terminal};
use eframe::egui::{self, Color32, FontId, Key, Modifiers, RichText, Sense};
use tokio::task::JoinHandle;

use super::MainUi;
use super::dialogs::Problem;
use super::fx::FxMsg;
use super::work::Failure;
use crate::i18n::{self, tr, tr_args};

/// Lines kept above the live screen.
const SCROLLBACK: usize = 5000;
const FONT_SIZE: f32 = 14.0;
/// The terminal is never smaller or larger than this, whatever the window.
const MIN_SIZE: (u16, u16) = (5, 20);
const MAX_SIZE: (u16, u16) = (120, 320);

/// The form before a console opens.
struct OpenForm {
    bmc: Bmc,
    documented: bool,
    log: String,
    error: Option<String>,
}

/// An SSH host key the user has to decide about.
struct KeyAsk {
    bmc: Bmc,
    log: Option<PathBuf>,
    endpoint: String,
    verdict: HostKeyVerdict,
    error: Option<String>,
}

struct Win {
    bmc: Bmc,
    serial: Option<Serial>,
    term: Terminal,
    phase: Option<SerialPhase>,
    /// How the session ended, once it has.
    end: Option<Option<SerialEnd>>,
    leaving: bool,
    /// Close the window as soon as the leave is done.
    close_after: bool,
    documented: bool,
    view_only: bool,
    log: Option<PathBuf>,
    log_failed: Option<String>,
    needle: String,
    found: Vec<Match>,
    at: usize,
    searched: bool,
    scroll: f32,
}

#[derive(Default)]
pub(super) struct State {
    form: Option<OpenForm>,
    ask: Option<KeyAsk>,
    wins: BTreeMap<String, Win>,
}

impl State {
    pub fn is_active(&self) -> bool {
        !self.wins.is_empty()
    }
}

pub(super) enum Msg {
    /// The key is new or has changed: nothing has logged in.
    HostKey {
        bmc: Bmc,
        log: Option<PathBuf>,
        endpoint: String,
        verdict: HostKeyVerdict,
    },
    Opened {
        bmc: Bmc,
        result: Result<Serial, Failure>,
    },
    Left {
        bmc: Bmc,
        end: Option<SerialEnd>,
    },
}

fn viewport_id(bmc_id: &str) -> egui::ViewportId {
    egui::ViewportId::from_hash_of(("serial", bmc_id))
}

fn end_text(end: &Option<SerialEnd>) -> String {
    match end {
        Some(SerialEnd::Left) => tr("serial.end.left"),
        Some(SerialEnd::LeftUnconfirmed) | None => tr("serial.end.unconfirmed"),
        Some(SerialEnd::ClosedByBmc) => tr("serial.end.closed-by-bmc"),
        Some(SerialEnd::Failed(e)) => tr_args(
            "serial.end.failed",
            &[("title", &i18n::error_title(e.kind)), ("detail", &e.detail)],
        ),
    }
}

/// The bytes a key sends, as xterm does. `None` = the key sends nothing by
/// itself (its text arrives as text).
pub(super) fn key_bytes(key: Key, modifiers: Modifiers) -> Option<Vec<u8>> {
    if modifiers.ctrl {
        let name = key.name().as_bytes();
        if let [letter] = name
            && letter.is_ascii_alphabetic()
        {
            return Some(vec![letter.to_ascii_uppercase() & 0x1f]);
        }
        match key {
            Key::Space => return Some(vec![0x00]),
            Key::OpenBracket => return Some(vec![0x1b]),
            Key::Backslash => return Some(vec![0x1c]),
            Key::CloseBracket => return Some(vec![0x1d]),
            _ => {}
        }
    }
    let seq: &[u8] = match key {
        Key::Enter => b"\r",
        Key::Tab => b"\t",
        Key::Backspace => b"\x7f",
        Key::Escape => b"\x1b",
        Key::ArrowUp => b"\x1b[A",
        Key::ArrowDown => b"\x1b[B",
        Key::ArrowRight => b"\x1b[C",
        Key::ArrowLeft => b"\x1b[D",
        Key::Home => b"\x1b[H",
        Key::End => b"\x1b[F",
        Key::Insert => b"\x1b[2~",
        Key::Delete => b"\x1b[3~",
        Key::PageUp => b"\x1b[5~",
        Key::PageDown => b"\x1b[6~",
        Key::F1 => b"\x1bOP",
        Key::F2 => b"\x1bOQ",
        Key::F3 => b"\x1bOR",
        Key::F4 => b"\x1bOS",
        Key::F5 => b"\x1b[15~",
        Key::F6 => b"\x1b[17~",
        Key::F7 => b"\x1b[18~",
        Key::F8 => b"\x1b[19~",
        Key::F9 => b"\x1b[20~",
        Key::F10 => b"\x1b[21~",
        Key::F11 => b"\x1b[23~",
        Key::F12 => b"\x1b[24~",
        _ => return None,
    };
    Some(seq.to_vec())
}

/// The 256 colours of xterm.
fn indexed(i: u8) -> Color32 {
    const BASE: [(u8, u8, u8); 16] = [
        (0, 0, 0),
        (205, 49, 49),
        (13, 188, 121),
        (229, 229, 16),
        (36, 114, 200),
        (188, 63, 188),
        (17, 168, 205),
        (229, 229, 229),
        (102, 102, 102),
        (241, 76, 76),
        (35, 209, 139),
        (245, 245, 67),
        (59, 142, 234),
        (214, 112, 214),
        (41, 184, 219),
        (255, 255, 255),
    ];
    match i {
        0..=15 => {
            let (r, g, b) = BASE[usize::from(i)];
            Color32::from_rgb(r, g, b)
        }
        16..=231 => {
            let i = i - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
            Color32::from_rgb(level(i / 36), level(i / 6 % 6), level(i % 6))
        }
        232..=255 => {
            let v = 8 + 10 * (i - 232);
            Color32::from_rgb(v, v, v)
        }
    }
}

const SCREEN_BG: Color32 = Color32::from_rgb(16, 16, 16);
const SCREEN_FG: Color32 = Color32::from_rgb(220, 220, 220);

fn colour(c: Color, bold: bool, default: Color32) -> Color32 {
    match c {
        Color::Default => default,
        Color::Idx(i) if bold && i < 8 => indexed(i + 8),
        Color::Idx(i) => indexed(i),
        Color::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    }
}

impl Win {
    fn new(bmc: &Bmc, documented: bool, log: Option<PathBuf>) -> Self {
        Self {
            bmc: bmc.clone(),
            serial: None,
            term: Terminal::new(24, 80, SCROLLBACK),
            phase: None,
            end: None,
            leaving: false,
            close_after: false,
            documented,
            view_only: bmc.view_only,
            log,
            log_failed: None,
            needle: String::new(),
            found: Vec::new(),
            at: 0,
            searched: false,
            scroll: 0.0,
        }
    }

    /// Takes in what the session sent since the last frame.
    fn poll(&mut self) {
        let Some(serial) = &mut self.serial else {
            return;
        };
        let mut ended = None;
        while let Ok(event) = serial.events.try_recv() {
            match event {
                SerialEvent::Phase(phase) => self.phase = Some(phase),
                SerialEvent::Data(bytes) => self.term.feed(&bytes),
                SerialEvent::LogFailed(why) => self.log_failed = Some(why),
                SerialEvent::Ended(end) => ended = Some(end),
            }
        }
        if let Some(end) = ended {
            self.serial = None;
            self.end = Some(Some(end));
        }
    }

    fn live(&self) -> bool {
        self.serial.is_some() && self.phase == Some(SerialPhase::Live) && !self.leaving
    }

    /// Bytes for the host. A view-only console sends none.
    fn send(&mut self, bytes: Vec<u8>) {
        if self.view_only || bytes.is_empty() || !self.live() {
            return;
        }
        // Typing goes to the live screen.
        self.term.set_scroll_offset(0);
        if let Some(serial) = &self.serial {
            let _ = serial.input.try_send(SerialInput::Data(bytes));
        }
    }

    fn status(&self) -> String {
        if let Some(end) = &self.end {
            return end_text(end);
        }
        if self.leaving {
            return tr("serial.phase.leaving");
        }
        match self.phase {
            None => tr("serial.phase.connecting"),
            Some(SerialPhase::WaitingForPrompt) => tr("serial.phase.waiting"),
            Some(SerialPhase::Live) => tr("serial.phase.live"),
            Some(SerialPhase::Leaving) => tr("serial.phase.leaving"),
        }
    }

    fn find(&mut self, forward: bool) {
        if !self.searched {
            self.found = self.term.search(&self.needle, false);
            // Start at the newest match.
            self.at = self.found.len().saturating_sub(1);
            self.searched = true;
        } else if !self.found.is_empty() {
            let n = self.found.len();
            self.at = if forward {
                (self.at + 1) % n
            } else {
                (self.at + n - 1) % n
            };
        }
        if let Some(m) = self.found.get(self.at) {
            self.term.scroll_to_line(m.line);
        }
    }

    /// Draws the window. Returns true when the user wants it closed.
    fn ui(&mut self, ui: &mut egui::Ui) -> bool {
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(self.status()).strong());
            if self.view_only {
                ui.label(tr("serial.view-only"));
            }
            if self.end.is_none() && self.serial.is_some() {
                let button = egui::Button::new(tr("serial.leave"));
                if ui.add_enabled(!self.leaving, button).clicked() {
                    self.leaving = true;
                }
            } else if self.end.is_some() && ui.button(tr("serial.close")).clicked() {
                close = true;
            }
            ui.separator();
            let l = ui.label(tr("serial.search"));
            let field = ui
                .add(egui::TextEdit::singleline(&mut self.needle).desired_width(160.0))
                .labelled_by(l.id);
            if field.changed() {
                self.searched = false;
                self.found.clear();
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let wanted = !self.needle.is_empty();
            if (ui
                .add_enabled(wanted, egui::Button::new(tr("serial.search-older")))
                .clicked()
                || enter)
                && wanted
            {
                self.find(false);
            }
            if ui
                .add_enabled(wanted, egui::Button::new(tr("serial.search-newer")))
                .clicked()
            {
                self.find(true);
            }
            if self.searched {
                if self.found.is_empty() {
                    ui.label(tr("serial.search-none"));
                } else {
                    ui.label(tr_args(
                        "serial.search-count",
                        &[
                            ("at", &(self.at + 1).to_string()),
                            ("count", &self.found.len().to_string()),
                        ],
                    ));
                }
            }
            if self.term.scroll_offset() > 0 && ui.button(tr("serial.to-live")).clicked() {
                self.term.set_scroll_offset(0);
            }
        });
        if self.documented {
            ui.label(RichText::new(tr("serial.documented")).color(ui.visuals().warn_fg_color));
        }
        if let Some(log) = &self.log {
            match &self.log_failed {
                Some(why) => {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        tr_args("serial.log-failed", &[("why", why)]),
                    );
                }
                None => {
                    ui.label(
                        RichText::new(tr_args(
                            "serial.log-to",
                            &[("path", &log.display().to_string())],
                        ))
                        .weak(),
                    );
                }
            }
        }
        self.screen(ui);
        close
    }

    fn screen(&mut self, ui: &mut egui::Ui) {
        let font = FontId::monospace(FONT_SIZE);
        let (cw, ch) = ui
            .ctx()
            .fonts_mut(|f| (f.glyph_width(&font, 'M'), f.row_height(&font)));
        let (cw, ch) = (cw.max(1.0), ch.max(1.0));
        let avail = ui.available_size();
        let rows = ((avail.y / ch) as u16).clamp(MIN_SIZE.0, MAX_SIZE.0);
        let cols = ((avail.x / cw) as u16).clamp(MIN_SIZE.1, MAX_SIZE.1);
        if (rows, cols) != self.term.size() {
            self.term.resize(rows, cols);
            if let Some(serial) = &self.serial {
                let _ = serial.input.try_send(SerialInput::Resize { cols, rows });
            }
        }
        let size = egui::vec2(f32::from(cols) * cw, f32::from(rows) * ch);
        let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
        let id = ui.scope_id().with("serial-screen");
        let response = ui.interact(rect, id, Sense::click_and_drag());
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::Role::Canvas, true, tr("serial.screen"))
        });
        if response.clicked() || response.drag_started() {
            response.request_focus();
        }
        let focused = response.has_focus();
        if focused {
            // Tab, the arrows and Escape belong to the host here.
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    response.id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
            self.keys(ui);
        }
        if response.hovered() {
            self.scroll += ui.input(|i| i.smooth_scroll_delta.y);
            let lines = (self.scroll / ch).trunc();
            if lines != 0.0 {
                self.scroll -= lines * ch;
                let now = self.term.scroll_offset() as i64 + lines as i64;
                self.term.set_scroll_offset(now.max(0) as usize);
            }
        }

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, SCREEN_BG);
        for row in 0..rows {
            for col in 0..cols {
                let Some(cell) = self.term.cell(row, col) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let mut fg = colour(cell.fgcolor(), cell.bold(), SCREEN_FG);
                let mut bg = colour(cell.bgcolor(), false, SCREEN_BG);
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut bg);
                }
                let at = rect.min + egui::vec2(f32::from(col) * cw, f32::from(row) * ch);
                let width = if cell.is_wide() { 2.0 * cw } else { cw };
                if bg != SCREEN_BG {
                    painter.rect_filled(
                        egui::Rect::from_min_size(at, egui::vec2(width, ch)),
                        0.0,
                        bg,
                    );
                }
                let text = cell.contents();
                if !text.trim().is_empty() {
                    painter.text(at, egui::Align2::LEFT_TOP, text, font.clone(), fg);
                }
            }
        }
        if self.term.scroll_offset() == 0 && !self.term.cursor_hidden() && self.end.is_none() {
            let (row, col) = self.term.cursor();
            let at = rect.min + egui::vec2(f32::from(col) * cw, f32::from(row) * ch);
            let cursor = egui::Rect::from_min_size(at, egui::vec2(cw, ch));
            if focused {
                painter.rect_filled(cursor, 0.0, SCREEN_FG.gamma_multiply(0.5));
            } else {
                painter.rect_stroke(
                    cursor,
                    0.0,
                    egui::Stroke::new(1.0, SCREEN_FG),
                    egui::StrokeKind::Inside,
                );
            }
        }
    }

    /// What was typed while the screen has the keyboard.
    fn keys(&mut self, ui: &mut egui::Ui) {
        let events = ui.input(|i| i.events.clone());
        let page = usize::from(self.term.size().0.saturating_sub(1)).max(1);
        for event in events {
            match event {
                // Shift+PageUp / Shift+PageDown turn the pages of the
                // history, as in xterm; they are not sent.
                egui::Event::Key {
                    key: key @ (Key::PageUp | Key::PageDown),
                    pressed: true,
                    modifiers,
                    ..
                } if modifiers.shift => {
                    let now = self.term.scroll_offset();
                    self.term.set_scroll_offset(if key == Key::PageUp {
                        now + page
                    } else {
                        now.saturating_sub(page)
                    });
                }
                egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if let Some(bytes) = key_bytes(key, modifiers) {
                        self.send(bytes);
                    }
                }
                egui::Event::Text(text) => self.send(text.into_bytes()),
                egui::Event::Paste(text) => {
                    // A terminal takes a line end as a carriage return.
                    self.send(text.replace("\r\n", "\r").replace('\n', "\r").into_bytes());
                }
                // Ctrl+C and Ctrl+X arrive as these, without a key.
                egui::Event::Copy if ui.input(|i| i.modifiers.ctrl) => self.send(vec![0x03]),
                egui::Event::Cut if ui.input(|i| i.modifiers.ctrl) => self.send(vec![0x18]),
                _ => {}
            }
        }
    }
}

impl MainUi {
    /// The rows the serial console of a BMC shows now, as text.
    #[doc(hidden)]
    pub fn serial_rows(&self, bmc_id: &str) -> Option<Vec<String>> {
        self.fx.serial.wins.get(bmc_id).map(|w| w.term.rows())
    }

    /// One cell of that screen: its text, and whether it is drawn bold or
    /// inverse.
    #[doc(hidden)]
    pub fn serial_cell(&self, bmc_id: &str, row: u16, col: u16) -> Option<(String, bool, bool)> {
        let cell = self.fx.serial.wins.get(bmc_id)?.term.cell(row, col)?;
        Some((cell.contents().to_owned(), cell.bold(), cell.inverse()))
    }

    /// (rows, columns) of that screen.
    #[doc(hidden)]
    pub fn serial_size(&self, bmc_id: &str) -> Option<(u16, u16)> {
        self.fx.serial.wins.get(bmc_id).map(|w| w.term.size())
    }

    pub(super) fn open_serial(&mut self, bmc: &Bmc) {
        if self.fx.serial.wins.contains_key(&bmc.id) {
            return;
        }
        let documented = self
            .deps
            .registry
            .get(&bmc.driver)
            .and_then(|d| d.serial_profile(self.shared.probed_variant(&bmc.id).as_deref()))
            .is_some_and(|p| p.provenance == Provenance::Documented);
        self.fx.serial.form = Some(OpenForm {
            bmc: bmc.clone(),
            documented,
            log: String::new(),
            error: None,
        });
    }

    /// Looks at the BMC's SSH host key first; logs in only when it is the
    /// pinned one.
    fn serial_connect(&mut self, bmc: &Bmc, documented: bool, log: Option<PathBuf>) {
        self.fx
            .serial
            .wins
            .entry(bmc.id.clone())
            .or_insert_with(|| Win::new(bmc, documented, log.clone()));
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let pins = self.deps.pins.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let fail = |failure: Failure| {
                shared
                    .audit(audit::Event::of(Open::Serial, Some(&bmc)).failed(&failure.to_error()));
                tell.send(FxMsg::Serial(Msg::Opened {
                    bmc: bmc.clone(),
                    result: Err(failure),
                }));
            };
            let ready = match shared.ready(&config, &bmc).await {
                Ok(ready) => ready,
                Err(failure) => return fail(failure),
            };
            let Some(profile) = ready.driver.serial_profile(ready.variant.as_deref()) else {
                return fail(Failure::Error(Error::unsupported("the serial console")));
            };
            let endpoint = bmcview_ssh::endpoint(&ready.target.host, profile.ssh_port);
            let options = SshOptions {
                legacy_algorithms: profile.legacy_algorithms,
                ..SshOptions::default()
            };
            let verdict = match bmcview_kit::net::dial(&ready.target, profile.ssh_port).await {
                Ok(stream) => {
                    bmcview_ssh::probe_host_key(stream, &endpoint, pins.clone(), &options, "BMC")
                        .await
                }
                Err(e) => Err(e),
            };
            match verdict {
                Err(e) => return fail(Failure::Error(e)),
                Ok(HostKeyVerdict::Trusted) => {}
                Ok(verdict) => {
                    // Nothing has logged in; the user decides.
                    return tell.send(FxMsg::Serial(Msg::HostKey {
                        bmc,
                        log,
                        endpoint,
                        verdict,
                    }));
                }
            }
            let request = SerialRequest {
                transport: Arc::new(SshSerial::new(pins)),
                cols: 80,
                rows: 24,
                log,
            };
            let result = shared
                .login(&config, &bmc, |r| async move {
                    r.driver
                        .open_serial(&r.target, &r.creds, r.variant.as_deref(), request)
                        .await
                })
                .await;
            let outcome = match &result {
                Ok(_) => Ok(()),
                Err(f) => Err(f.to_error()),
            };
            shared.audit(audit::Event::of(Open::Serial, Some(&bmc)).result(&outcome));
            tell.send(FxMsg::Serial(Msg::Opened { bmc, result }));
        });
    }

    fn serial_leave(&mut self, bmc: &Bmc, serial: Serial) -> JoinHandle<()> {
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let end = serial.leave().await;
            let event = audit::Event::of(Open::Leave, Some(&bmc)).param("console", "serial");
            shared.audit(match &end {
                Some(SerialEnd::Left) | Some(SerialEnd::ClosedByBmc) => event.ok(),
                Some(SerialEnd::Failed(e)) => event.failed(e),
                Some(SerialEnd::LeftUnconfirmed) | None => event.failed_with(
                    ErrorKind::Timeout,
                    "the BMC did not confirm that the console was left",
                ),
            });
            tell.send(FxMsg::Serial(Msg::Left { bmc, end }));
        })
    }

    /// For when the application ends.
    pub(super) fn leave_all_serials(&mut self) -> Vec<JoinHandle<()>> {
        let wins = std::mem::take(&mut self.fx.serial.wins);
        let mut tasks = Vec::new();
        for (_, mut win) in wins {
            if let Some(serial) = win.serial.take() {
                tasks.push(self.serial_leave(&win.bmc, serial));
            }
        }
        tasks
    }

    pub(super) fn serial_answer(&mut self, msg: Msg) {
        match msg {
            Msg::HostKey {
                bmc,
                log,
                endpoint,
                verdict,
            } => {
                // The window is waiting for nothing while the user decides.
                self.fx.serial.wins.remove(&bmc.id);
                self.fx.serial.ask = Some(KeyAsk {
                    bmc,
                    log,
                    endpoint,
                    verdict,
                    error: None,
                });
            }
            Msg::Opened { bmc, result } => match result {
                Ok(serial) => match self.fx.serial.wins.get_mut(&bmc.id) {
                    Some(win) => win.serial = Some(serial),
                    // The window was closed meanwhile.
                    None => {
                        self.serial_leave(&bmc, serial);
                    }
                },
                Err(failure) => {
                    self.fx.serial.wins.remove(&bmc.id);
                    self.problem = Some(Problem { bmc, failure });
                }
            },
            Msg::Left { bmc, end } => match self.fx.serial.wins.get_mut(&bmc.id) {
                Some(win) if win.close_after => {
                    self.fx.serial.wins.remove(&bmc.id);
                    self.serial_left_unseen(&bmc, &end);
                }
                Some(win) => {
                    win.leaving = false;
                    win.end = Some(end);
                }
                None => self.serial_left_unseen(&bmc, &end),
            },
        }
    }

    /// The window is gone: an end that is not a clean one is still said.
    fn serial_left_unseen(&mut self, bmc: &Bmc, end: &Option<SerialEnd>) {
        if !matches!(end, Some(SerialEnd::Left)) {
            self.notice = Some(tr_args(
                "serial.end.notice",
                &[("title", bmc.title()), ("end", &end_text(end))],
            ));
        }
    }

    pub(super) fn serial_dialogs(&mut self, ctx: &egui::Context) {
        if let Some(mut form) = self.fx.serial.form.take() {
            let mut keep = true;
            let mut go = false;
            let response = egui::Modal::new(egui::Id::unique("serial-open")).show(ctx, |ui| {
                ui.set_width(480.0);
                ui.heading(tr_args("serial.open-title", &[("title", form.bmc.title())]));
                ui.add_space(6.0);
                ui.label(tr("serial.open-about"));
                if form.documented {
                    ui.label(
                        RichText::new(tr("serial.documented")).color(ui.visuals().warn_fg_color),
                    );
                }
                if form.bmc.view_only {
                    ui.label(tr("serial.view-only"));
                }
                ui.add_space(6.0);
                let l = ui.label(tr("serial.log-path"));
                ui.add(
                    egui::TextEdit::singleline(&mut form.log)
                        .hint_text(tr("serial.log-hint"))
                        .desired_width(460.0),
                )
                .labelled_by(l.id);
                if let Some(e) = &form.error {
                    ui.colored_label(ui.visuals().error_fg_color, e);
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("serial.open-go")).clicked() {
                        go = true;
                    }
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                });
            });
            if response.should_close() {
                keep = false;
            }
            if go {
                let log = form.log.trim();
                let log = (!log.is_empty()).then(|| PathBuf::from(log));
                // A log never goes over a file that is there.
                if log.as_ref().is_some_and(|p| p.exists()) {
                    form.error = Some(tr("serial.log-exists"));
                } else {
                    let bmc = form.bmc.clone();
                    self.serial_connect(&bmc, form.documented, log);
                    keep = false;
                }
            }
            if keep {
                self.fx.serial.form = Some(form);
            }
        }

        let Some(mut ask) = self.fx.serial.ask.take() else {
            return;
        };
        let mut keep = true;
        let mut trust = false;
        let response = egui::Modal::new(egui::Id::unique("serial-key")).show(ctx, |ui| {
            ui.set_width(560.0);
            match &ask.verdict {
                HostKeyVerdict::Changed { pinned, presented } => {
                    let colour = ui.visuals().error_fg_color;
                    ui.heading(
                        RichText::new(tr_args(
                            "serial.key.changed-title",
                            &[("title", ask.bmc.title())],
                        ))
                        .color(colour),
                    );
                    ui.add_space(6.0);
                    ui.colored_label(colour, tr("serial.key.changed-about"));
                    ui.add_space(6.0);
                    ui.label(tr("serial.key.pinned"));
                    ui.label(RichText::new(pinned).monospace());
                    ui.label(tr("serial.key.presented"));
                    ui.label(RichText::new(presented).monospace());
                    ui.add_space(6.0);
                    ui.label(tr("serial.key.changed-refused"));
                    ui.add_space(10.0);
                    if ui.button(tr("button.close")).clicked() {
                        keep = false;
                    }
                }
                HostKeyVerdict::New { fingerprint } => {
                    ui.heading(tr_args(
                        "serial.key.new-title",
                        &[("title", ask.bmc.title())],
                    ));
                    ui.add_space(6.0);
                    ui.label(tr_args(
                        "serial.key.new-about",
                        &[("endpoint", &ask.endpoint)],
                    ));
                    ui.label(RichText::new(fingerprint).monospace());
                    ui.label(RichText::new(tr("serial.key.new-help")).weak());
                    if let Some(e) = &ask.error {
                        ui.colored_label(ui.visuals().error_fg_color, e);
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button(tr("serial.key.trust")).clicked() {
                            trust = true;
                        }
                        if ui.button(tr("button.cancel")).clicked() {
                            keep = false;
                        }
                    });
                }
                HostKeyVerdict::Trusted => keep = false,
            }
        });
        // A decision about a key is not made by clicking next to it.
        let _ = response;
        if trust && let HostKeyVerdict::New { fingerprint } = &ask.verdict {
            match self.deps.pins.trust(&ask.endpoint, fingerprint) {
                Ok(()) => {
                    self.shared.audit(
                        audit::Event::of(Open::Repin, Some(&ask.bmc))
                            .param("endpoint", ask.endpoint.as_str())
                            .param("first", true)
                            .ok(),
                    );
                    let documented = self
                        .deps
                        .registry
                        .get(&ask.bmc.driver)
                        .and_then(|d| {
                            d.serial_profile(self.shared.probed_variant(&ask.bmc.id).as_deref())
                        })
                        .is_some_and(|p| p.provenance == Provenance::Documented);
                    let bmc = ask.bmc.clone();
                    self.serial_connect(&bmc, documented, ask.log.clone());
                    keep = false;
                }
                Err(e) => ask.error = Some(e.to_string()),
            }
        }
        if keep {
            self.fx.serial.ask = Some(ask);
        }
    }

    pub(super) fn serial_windows(&mut self, ctx: &egui::Context) {
        let ids: Vec<String> = self.fx.serial.wins.keys().cloned().collect();
        for id in ids {
            let Some(mut win) = self.fx.serial.wins.remove(&id) else {
                continue;
            };
            win.poll();
            let builder = egui::ViewportBuilder::default()
                .with_title(tr_args(
                    "serial.window-title",
                    &[("title", win.bmc.title())],
                ))
                .with_inner_size([820.0, 560.0]);
            let was_leaving = win.leaving;
            let (close, gone) =
                ctx.show_viewport_immediate(viewport_id(&id), builder, |ui, class| {
                    let close = egui::CentralPanel::default()
                        .show(ui, |ui| win.ui(ui))
                        .inner;
                    let gone = class != egui::ViewportClass::EmbeddedWindow
                        && ui.input(|i| i.viewport().close_requested());
                    (close, gone)
                });
            // "Leave" was pressed in this frame.
            if win.leaving && !was_leaving {
                match win.serial.take() {
                    Some(serial) => {
                        self.serial_leave(&win.bmc, serial);
                    }
                    None => win.leaving = false,
                }
            }
            if gone || close {
                match win.serial.take() {
                    // Closed while live: leave properly, then say how.
                    Some(serial) => {
                        self.serial_leave(&win.bmc, serial);
                    }
                    None if win.leaving => {
                        // The leave is on its way; its answer is shown as
                        // a notice.
                    }
                    None => {}
                }
                continue;
            }
            self.fx.serial.wins.insert(id, win);
        }
    }
}
