//! The icon of the program, for its windows. Drawn in `assets/icon.svg`;
//! `assets/icon.png` is that drawing at 256 pixels.

use std::sync::{Arc, OnceLock};

use eframe::egui;

const PNG: &[u8] = include_bytes!("../../assets/icon.png");

/// The icon every window of the program carries.
pub fn app_icon() -> Arc<egui::IconData> {
    static ICON: OnceLock<Arc<egui::IconData>> = OnceLock::new();
    ICON.get_or_init(|| Arc::new(decode(PNG))).clone()
}

fn decode(bytes: &[u8]) -> egui::IconData {
    let mut reader = png::Decoder::new(std::io::Cursor::new(bytes))
        .read_info()
        .expect("the icon is a PNG");
    let mut rgba = vec![
        0;
        reader
            .output_buffer_size()
            .expect("the icon fits in memory")
    ];
    let info = reader.next_frame(&mut rgba).expect("the icon is a PNG");
    assert_eq!(
        (info.color_type, info.bit_depth),
        (png::ColorType::Rgba, png::BitDepth::Eight),
        "the icon is 8-bit RGBA"
    );
    rgba.truncate(info.buffer_size());
    egui::IconData {
        rgba,
        width: info.width,
        height: info.height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_icon_is_a_square_with_see_through_corners_and_a_filled_middle() {
        let icon = app_icon();
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
        let alpha = |x: usize, y: usize| icon.rgba[(y * 256 + x) * 4 + 3];
        assert_eq!(alpha(0, 0), 0);
        assert_eq!(alpha(255, 255), 0);
        assert_eq!(alpha(128, 128), 255);
    }
}
