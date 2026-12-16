//! Choosing a file in the file window of this computer's own system,
//! behind a trait (tests put an answer of their own in its place).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use eframe::egui;
use tokio::runtime::Handle;

use crate::i18n::tr;

/// Called once, with the file that was chosen or `None`.
pub type Chosen = Box<dyn FnOnce(Option<PathBuf>) + Send>;

pub trait FilePicker: Send + Sync {
    /// Shows the file window for an ISO image, opened in `folder` when
    /// there is one. Does not wait for the answer.
    fn pick_iso(&self, runtime: &Handle, title: &str, folder: Option<&Path>, chosen: Chosen);
}

/// The file window of the system. Where the system has none (no portal
/// and no helper program on a bare Linux desktop) nothing is chosen; the
/// path can always be typed.
pub(super) struct SystemPicker;

impl FilePicker for SystemPicker {
    fn pick_iso(&self, runtime: &Handle, title: &str, folder: Option<&Path>, chosen: Chosen) {
        let mut dialog = rfd::AsyncFileDialog::new()
            .set_title(title)
            // Some systems match the ending by letter case.
            .add_filter(tr("pick.iso-files"), &["iso", "ISO"])
            .add_filter(tr("pick.all-files"), &["*"]);
        if let Some(folder) = folder {
            dialog = dialog.set_directory(folder);
        }
        // Made here, on the thread of the window; only waited for elsewhere.
        let answer = dialog.pick_file();
        runtime.spawn(async move {
            chosen(answer.await.map(|file| file.path().to_path_buf()));
        });
    }
}

/// The folder the file window opens in: that of the path typed so far.
fn folder_of(path: &str) -> Option<PathBuf> {
    let path = Path::new(path.trim());
    let folder = if path.is_dir() { path } else { path.parent()? };
    folder.is_dir().then(|| folder.to_path_buf())
}

/// A path field with a button that opens the file window beside it.
#[derive(Default)]
pub(super) struct PathField {
    /// The answer of a file window that is open, once it is there.
    asked: Option<Arc<Mutex<Option<Option<PathBuf>>>>>,
}

impl PathField {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        picker: &Arc<dyn FilePicker>,
        runtime: &Handle,
        label: &egui::Response,
        path: &mut String,
        width: f32,
    ) {
        if let Some(slot) = &self.asked {
            let answer = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(answer) = answer {
                self.asked = None;
                // Nothing chosen: what was typed stays.
                if let Some(file) = answer {
                    *path = file.to_string_lossy().into_owned();
                }
            }
        }
        ui.horizontal(|ui| {
            let browse = tr("pick.browse");
            let button = egui::Button::new(&browse);
            let button_width = ui
                .painter()
                .layout_no_wrap(
                    browse.clone(),
                    egui::TextStyle::Button.resolve(ui.style()),
                    egui::Color32::WHITE,
                )
                .size()
                .x
                + 2.0 * ui.spacing().button_padding.x;
            let field = (width - button_width - ui.spacing().item_spacing.x).max(80.0);
            ui.add(
                egui::TextEdit::singleline(path)
                    .hint_text(tr("mount.path-hint"))
                    .desired_width(field),
            )
            .labelled_by(label.id);
            if ui.add_enabled(self.asked.is_none(), button).clicked() {
                let slot = Arc::new(Mutex::new(None));
                self.asked = Some(slot.clone());
                let ctx = ui.ctx().clone();
                picker.pick_iso(
                    runtime,
                    &tr("pick.iso-title"),
                    folder_of(path).as_deref(),
                    Box::new(move |file| {
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
                        ctx.request_repaint();
                    }),
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::folder_of;

    #[test]
    fn the_file_window_opens_where_the_typed_path_is() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.iso");
        std::fs::write(&file, b"x").unwrap();
        let here = Some(dir.path().to_path_buf());
        assert_eq!(folder_of(file.to_str().unwrap()), here);
        assert_eq!(folder_of(dir.path().to_str().unwrap()), here);
        // A file that is not there yet, in a folder that is.
        assert_eq!(folder_of(dir.path().join("b.iso").to_str().unwrap()), here);
        assert_eq!(folder_of(""), None);
        assert_eq!(folder_of("/no/such/folder/a.iso"), None);
    }
}
