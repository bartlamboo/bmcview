//! SSH for bmcview: the connection to a jump host (channels to BMCs, remote
//! forwards for ISO publishing) and the transport of the serial console.
//!
//! Rules that hold for every connection made here: the host key must match
//! the pin for that host and port (trust on first use, decided by the user);
//! one authentication method is used, a password exactly once, and
//! keyboard-interactive never.

pub mod client;
pub mod hostkey;
pub mod serial;
pub mod terminal;
#[cfg(feature = "testserver")]
pub mod testserver;

pub use client::{RemoteForward, SshAuth, SshClient, SshOptions, probe_host_key};
pub use hostkey::{HostKeyVerdict, HostKeys, MemoryHostKeys, endpoint};
pub use serial::SshSerial;
pub use terminal::Terminal;
