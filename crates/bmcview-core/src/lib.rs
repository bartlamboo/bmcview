//! bmcview core: everything that needs no window.
//!
//! This crate names no BMC vendor and depends on no driver crate; drivers
//! reach it only through `bmcview-driver-api` (DECISIONS D-011). A test in
//! `tests/it/no_vendor_names.rs` enforces that.

pub mod audit;
pub mod bulk;
pub mod catalog;
pub mod clipboard;
pub mod config;
pub mod consoleprefs;
pub mod credentials;
mod csvio;
pub mod dhe;
pub mod diagnose;
pub mod fleet;
pub mod flows;
pub mod forward;
pub mod guard;
pub mod import;
pub mod inventory;
pub mod jobs;
pub mod jump;
pub mod launchers;
pub mod ledger;
pub mod logging;
pub mod macros;
pub mod paths;
pub mod proxies;
pub mod record;
pub mod relay;
pub mod remote;
pub mod repin;
pub mod scan;
pub mod secrets;
pub mod sessions;
mod socks;
pub mod timefmt;
pub mod tofu;
pub mod update;
pub mod watch;
