//! Building blocks shared by BMC drivers: things more than one driver needs
//! but that are not part of the application (DECISIONS D-011). Drivers depend
//! on this crate; the application does not need to.

pub mod browser_window;
pub mod http;
pub mod iso;
pub mod isoserver;
pub mod keys;
pub mod layouts;
pub mod net;
pub mod redfish;
mod redfish_manage;
pub mod redfish_media;
pub mod redfish_monitor;
pub mod redfish_ops;
pub mod rsa_kx;
pub mod scsi;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod textscreen;
pub mod ws;
