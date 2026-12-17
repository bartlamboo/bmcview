//! The integration tests of this crate, as one program: its tests run side
//! by side, and there is one program to link instead of one per file.

mod carloui;
mod cli;
mod console;
mod drivers;
mod fleetui;
mod flowsui;
mod i18n;
mod inventory;
mod menu;
mod netui;
mod ui;
mod updateui;

/// The one program log of this test program. Logging starts once per process,
/// so every test that checks what was written reads this file; a test that
/// started "its own" log would be looking at a file nothing is written to.
pub fn program_log() -> &'static std::path::Path {
    use std::sync::OnceLock;
    static LOG: OnceLock<(tempfile::TempDir, std::path::PathBuf)> = OnceLock::new();
    let (_, file) = LOG.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bmcview.log");
        bmcview_core::logging::init(&file);
        tracing::info!("the program log of the tests of the application");
        (dir, file)
    });
    file
}

/// The program log as a file for an on-disk check, which must not be empty.
pub fn program_log_file() -> (std::path::PathBuf, Vec<u8>) {
    let log = std::fs::read(program_log()).unwrap();
    assert!(!log.is_empty(), "the program log is not written");
    (program_log().to_owned(), log)
}
