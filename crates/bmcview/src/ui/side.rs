//! Windows of their own for what both the main window and a console window
//! can ask for: the console settings and the player of a recording.
//!
//! Drawn inside the main window they would open behind the console window
//! that asked for them.

use eframe::egui;

use crate::i18n::tr;

pub(super) const SETTINGS: &str = "console-settings";
pub(super) const PLAYER: &str = "player";

pub(super) fn viewport_id(name: &str) -> egui::ViewportId {
    egui::ViewportId::from_hash_of(("side-window", name))
}

/// Paints the background of a window of its own: without it the window
/// is black behind its content, whatever the theme.
pub(super) fn backdrop(ui: &egui::Ui) {
    ui.painter()
        .rect_filled(ui.max_rect(), 0.0, ui.visuals().panel_fill);
}

/// Shows the window and returns whether it stays open. `front` brings it
/// before every other window of the program, once.
pub(super) fn show(
    ctx: &egui::Context,
    name: &str,
    title: String,
    size: [f32; 2],
    front: bool,
    mut add: impl FnMut(&mut egui::Ui),
) -> bool {
    let id = viewport_id(name);
    let builder = egui::ViewportBuilder::default()
        .with_title(title)
        .with_icon(super::app_icon())
        .with_inner_size(size);
    if front {
        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
    }
    let open = ctx.show_viewport_immediate(id, builder, |ui, class| {
        let mut open = true;
        if class == egui::ViewportClass::EmbeddedWindow {
            // An inner window has no close button of its own.
            if ui.button(tr("side.close")).clicked() {
                open = false;
            }
        } else if ui.input(|i| i.viewport().close_requested()) {
            open = false;
        }
        if class == egui::ViewportClass::EmbeddedWindow {
            add(ui);
        } else {
            // A window of its own starts as an empty, unpainted surface:
            // it has to bring its background and its margins itself.
            backdrop(ui);
            egui::Frame::central_panel(ui.style())
                .fill(egui::Color32::TRANSPARENT)
                .show(ui, |ui| add(ui));
        }
        open
    });
    if front {
        // Where the window is drawn inside the main window.
        ctx.move_to_top(egui::LayerId::new(
            egui::Order::Middle,
            egui::Id::unique(id),
        ));
    }
    open
}
