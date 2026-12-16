//! The type of a BMC as a small drawn icon: a coloured tile with a mark.
//!
//! Which icon a type has is for its driver to say (`Descriptor::icon`);
//! here it is only drawn, with the painter. These are not the makers'
//! logos. A type without an icon is shown by its text.

use bmcview_driver_api::{Icon, Mark};
use eframe::egui::{self, Color32, FontId, Pos2, Rect, Shape, Stroke, vec2};

/// The height of every icon; the width follows the mark.
pub(super) const HEIGHT: f32 = 20.0;

/// An icon as a driver describes it, ready to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TypeIcon {
    tile: Color32,
    mark: Mark,
}

impl From<Icon> for TypeIcon {
    fn from(icon: Icon) -> Self {
        let [r, g, b] = icon.tile;
        Self {
            tile: Color32::from_rgb(r, g, b),
            mark: icon.mark,
        }
    }
}

impl TypeIcon {
    fn font() -> FontId {
        FontId::proportional(10.0)
    }

    /// The room the icon takes.
    pub(super) fn size(&self, ui: &egui::Ui) -> egui::Vec2 {
        let width = match self.mark {
            Mark::Letters(text) => {
                let text =
                    ui.painter()
                        .layout_no_wrap(text.to_owned(), Self::font(), Color32::WHITE);
                (text.size().x + 8.0).max(HEIGHT)
            }
            Mark::Fish => 26.0,
        };
        vec2(width, HEIGHT)
    }

    /// Draws the icon in `rect`. A `hollow` icon is an outline in the
    /// tile's colour: the entry comes from the shared catalog.
    pub(super) fn paint(&self, ui: &egui::Ui, rect: Rect, hollow: bool) {
        let painter = ui.painter();
        let ink = if hollow {
            painter.rect_stroke(
                rect,
                5,
                Stroke::new(1.5, self.tile),
                egui::StrokeKind::Inside,
            );
            // On a dark window the tile's colour alone reads too dim.
            if ui.visuals().dark_mode {
                self.tile.lerp_to_gamma(Color32::WHITE, 0.45)
            } else {
                self.tile
            }
        } else {
            painter.rect_filled(rect, 5, self.tile);
            Color32::WHITE
        };
        match self.mark {
            Mark::Letters(text) => {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    text,
                    Self::font(),
                    ink,
                );
            }
            Mark::Fish => {
                let c = rect.center();
                // Body to the left, tail to the right, an eye in the body.
                let body = Pos2::new(c.x - 2.5, c.y);
                painter.add(Shape::ellipse_filled(body, vec2(6.5, 4.0), ink));
                painter.add(Shape::convex_polygon(
                    vec![
                        Pos2::new(c.x + 3.0, c.y),
                        Pos2::new(c.x + 9.0, c.y - 4.5),
                        Pos2::new(c.x + 9.0, c.y + 4.5),
                    ],
                    ink,
                    Stroke::NONE,
                ));
                let eye = if hollow {
                    ui.visuals().faint_bg_color
                } else {
                    self.tile
                };
                painter.circle_filled(Pos2::new(c.x - 5.5, c.y - 1.0), 1.1, eye);
            }
        }
    }
}
