//! The wall: every open console as a live tile in the main window. Tiles
//! only show; a click brings the console's own window forward.

use bmcview_core::consoleprefs::Geometry;
use eframe::egui::{self, RichText, vec2};

use super::MainUi;
use crate::i18n::{tr, tr_args};

/// Where a console window is and how large, in whole points.
pub(super) fn measure(
    ui: &egui::Ui,
    class: egui::ViewportClass,
    viewport: egui::ViewportId,
) -> Option<Geometry> {
    let (min, size) = if class == egui::ViewportClass::EmbeddedWindow {
        // Drawn inside the main window: the place and size of that inner
        // window, frame and title bar included. That is the size its
        // builder is given back; the room of the content is smaller, and
        // storing that would shrink the window at every start.
        let outer = ui
            .ctx()
            .memory(|m| m.area_rect(egui::Id::unique(viewport)))?;
        (outer.min, outer.size())
    } else {
        ui.input(|i| {
            let v = i.viewport();
            Some((v.outer_rect?.min, v.inner_rect?.size()))
        })?
    };
    Some(Geometry {
        x: min.x.round(),
        y: min.y.round(),
        width: size.x.round(),
        height: size.y.round(),
    })
}

impl MainUi {
    pub(super) fn wall_view(&mut self, ui: &mut egui::Ui) {
        ui.heading(tr("wall.title"));
        ui.label(RichText::new(tr("wall.note")).weak());
        ui.add_space(6.0);
        let count = self.sessions.len().max(1);
        let columns = (1..=count).find(|c| c * c >= count).unwrap_or(1);
        let rows = count.div_ceil(columns);
        let gap = 8.0;
        let room = ui.available_size();
        let tile = vec2(
            ((room.x - gap * (columns as f32 - 1.0)) / columns as f32).max(120.0),
            ((room.y - gap * (rows as f32 - 1.0)) / rows as f32 - 4.0).max(90.0),
        );
        let ctx = ui.ctx().clone();
        let mut focus = None;
        egui::Grid::new("wall")
            .spacing(vec2(gap, gap))
            .show(ui, |ui| {
                for (n, session) in self.sessions.values_mut().enumerate() {
                    // The tile shows the picture as it is now, also when the
                    // console's own window is hidden.
                    session.upload(&ctx);
                    let (rect, response) = ui.allocate_exact_size(tile, egui::Sense::click());
                    let label = tr_args("wall.tile", &[("title", session.bmc.title())]);
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Button, true, &label)
                    });
                    let painter = ui.painter_at(rect);
                    painter.rect_filled(rect, 4.0, egui::Color32::from_gray(16));
                    let title_height = 20.0;
                    let screen = egui::Rect::from_min_max(
                        rect.min,
                        egui::pos2(rect.max.x, rect.max.y - title_height),
                    );
                    if let Some((texture, size)) = session.texture() {
                        let size = vec2(size[0] as f32, size[1] as f32);
                        let scale = (screen.width() / size.x).min(screen.height() / size.y);
                        let shown = egui::Rect::from_center_size(screen.center(), size * scale);
                        painter.image(
                            texture,
                            shown,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                    }
                    let mut title = session.bmc.title().to_owned();
                    if session.is_recording() {
                        title.push_str(" · ");
                        title.push_str(&tr("record.indicator"));
                    }
                    painter.text(
                        egui::pos2(rect.min.x + 6.0, rect.max.y - title_height / 2.0),
                        egui::Align2::LEFT_CENTER,
                        title,
                        egui::FontId::proportional(13.0),
                        if session.is_recording() {
                            egui::Color32::from_rgb(220, 40, 40)
                        } else {
                            egui::Color32::from_gray(220)
                        },
                    );
                    if response.hovered() {
                        painter.rect_stroke(
                            rect,
                            4.0,
                            ui.visuals().selection.stroke,
                            egui::StrokeKind::Inside,
                        );
                    }
                    if response.clicked() {
                        focus = Some(session.bmc.id.clone());
                    }
                    if (n + 1).is_multiple_of(columns) {
                        ui.end_row();
                    }
                }
            });
        if let Some(id) = focus {
            if let Some(session) = self.sessions.get_mut(&id) {
                session.docked = false;
            }
            self.bring_forward(&id, &ctx);
            self.cx.focus_requests.push(id);
        }
    }
}
