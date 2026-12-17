//! The bmcview window. All BMC-type knowledge comes from the driver registry
//! handed in through [`Deps`]; nothing here names a vendor (DECISIONS D-011).

pub mod cli;
pub mod deeplink;
pub mod i18n;
mod ui;

pub use ui::app_icon;
#[doc(hidden)]
pub use ui::{Chosen, FilePicker, Spawner};
pub use ui::{ConsoleFacts, Deps, MainUi, SignInWindow};
pub use ui::{Mark, Menu, MenuItem, QUIT, SystemMenu};
