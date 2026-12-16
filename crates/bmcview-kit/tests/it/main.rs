//! The integration tests of this crate, as one program: its tests run side
//! by side, and there is one program to link instead of one per file.

mod common;

mod browser_window;
mod http_proxy;
mod iso;
mod isoserver;
mod layouts_xkb;
mod proxy;
mod redfish;
mod redfish_manage;
mod redfish_media;
mod redfish_monitor;
mod redfish_variants;
#[cfg(target_os = "linux")]
mod rsa_kx;
mod scsi;
mod scsi_carlo_equivalence;
mod textscreen_frames;
