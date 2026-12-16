//! The player for recordings: one picture at a time, and its export.

use std::path::{Path, PathBuf};

use bmcview_core::record::{Player, Recording};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::shot;
use crate::i18n::{tr, tr_args};

pub(super) struct PlayerWindow {
    path: PathBuf,
    player: Result<Player, String>,
    /// The picture shown, from 0.
    index: usize,
    /// The texture and the picture it holds.
    texture: Option<(usize, egui::TextureHandle)>,
    note: Option<String>,
}

impl PlayerWindow {
    pub fn open(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            player: Recording::open(path)
                .map(Player::new)
                .map_err(|e| e.to_string()),
            index: 0,
            texture: None,
            note: None,
        }
    }

    /// Writes the picture shown as a PNG file beside the recording.
    fn export(&mut self) {
        let Ok(player) = &mut self.player else {
            return;
        };
        let written = match player.picture(self.index) {
            Ok((width, height, rgba)) => shot::png_bytes(*width, *height, rgba).and_then(|bytes| {
                let dir = self.path.parent().unwrap_or(Path::new("."));
                let mut stem = self
                    .path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                stem.push_str("-frame-");
                stem.push_str(&(self.index + 1).to_string());
                let path = shot::unused_path(dir, &stem, "png");
                shot::write_new(&path, &bytes)
                    .map(|()| path)
                    .map_err(|e| e.to_string())
            }),
            Err(e) => Err(e.to_string()),
        };
        self.note = Some(match written {
            Ok(path) => tr_args(
                "tools.screenshot-saved",
                &[("path", &path.display().to_string())],
            ),
            Err(error) => tr_args("tools.screenshot-failed", &[("error", &error)]),
        });
    }

    fn ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(self.path.display().to_string()).weak());
        let player = match &mut self.player {
            Ok(player) => player,
            Err(error) => {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    tr_args("player.unreadable", &[("error", error)]),
                );
                return;
            }
        };
        let total = player.recording().len();
        if total == 0 {
            ui.label(tr("player.empty"));
            return;
        }
        if player.recording().cut_short {
            ui.colored_label(ui.visuals().warn_fg_color, tr("player.cut-short"));
        }
        self.index = self.index.min(total - 1);
        let at = player.recording().at(self.index).unwrap_or_default();
        let mut export = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(self.index > 0, egui::Button::new(tr("player.previous")))
                .clicked()
            {
                self.index -= 1;
            }
            if ui
                .add_enabled(self.index + 1 < total, egui::Button::new(tr("player.next")))
                .clicked()
            {
                self.index += 1;
            }
            ui.label(tr_args(
                "player.position",
                &[
                    ("n", &(self.index + 1).to_string()),
                    ("total", &total.to_string()),
                    ("seconds", &format!("{:.1}", at.as_secs_f64())),
                ],
            ));
            export = ui.button(tr("player.export")).clicked();
        });
        if self
            .texture
            .as_ref()
            .is_none_or(|(shown, _)| *shown != self.index)
        {
            match player.picture(self.index) {
                Ok((width, height, rgba)) => {
                    let image = egui::ColorImage::from_rgba_unmultiplied(
                        [*width as usize, *height as usize],
                        rgba,
                    );
                    let texture =
                        ui.ctx()
                            .load_texture("recording", image, egui::TextureOptions::LINEAR);
                    self.texture = Some((self.index, texture));
                }
                Err(e) => {
                    self.texture = None;
                    self.note = Some(tr_args("player.unreadable", &[("error", &e.to_string())]));
                }
            }
        }
        if export {
            self.export();
        }
        if let Some(note) = &self.note {
            ui.label(note);
        }
        if let Some((_, texture)) = &self.texture {
            let size = texture.size_vec2();
            let room = ui.available_size().max(egui::vec2(320.0, 200.0));
            let scale = (room.x / size.x).min(room.y / size.y).min(1.0);
            ui.add(
                egui::Image::new(egui::load::SizedTexture::new(texture.id(), size * scale))
                    .alt_text(tr("player.picture")),
            );
        }
    }
}

impl MainUi {
    pub(super) fn open_player(&mut self, path: &std::path::Path) {
        self.cx.player = Some(PlayerWindow::open(path));
        self.cx.player_front = true;
    }

    pub(super) fn player_window(&mut self, ctx: &egui::Context) {
        let Some(player) = &mut self.cx.player else {
            return;
        };
        let front = std::mem::take(&mut self.cx.player_front);
        let open = super::side::show(
            ctx,
            super::side::PLAYER,
            tr("player.title"),
            [760.0, 560.0],
            front,
            |ui| player.ui(ui),
        );
        if !open {
            self.cx.player = None;
        }
    }
}
