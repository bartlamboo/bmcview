//! The integration tests of this crate, as one program: its tests run side
//! by side, and there is one program to link instead of one per file.

mod common;
mod fleetkit;

mod audit;
mod bulk;
mod ca_bundle;
mod catalog;
mod config_v2;
mod credentials;
mod diagnose;
mod fleet;
mod flows;
mod forward;
mod guard;
mod import;
mod jobs;
mod jump;
mod launchers;
mod ledger;
mod no_phone_home;
mod no_vendor_names;
mod proxies;
mod remote;
mod repin;
mod scan;
mod search;
mod tofu_handshake;
mod update;
mod watch;
