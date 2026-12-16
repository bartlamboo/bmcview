//! SSH host keys are pinned on first use, like BMC certificates: a key is
//! only ever trusted because the user said so for that host and port.

use std::collections::HashMap;
use std::sync::Mutex;

/// Where the pins live. The application implements this on its pin store.
pub trait HostKeys: Send + Sync {
    /// The fingerprint trusted for `endpoint` (see [`endpoint`]), if any.
    fn pinned(&self, endpoint: &str) -> Option<String>;
}

/// The key under which an SSH server's pin is stored. The `ssh://` prefix
/// keeps it apart from the TLS pin of the same host and port.
pub fn endpoint(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if host.contains(':') {
        format!("ssh://[{host}]:{port}")
    } else {
        format!("ssh://{host}:{port}")
    }
}

/// What a server's host key is to us. Fingerprints are in the form OpenSSH
/// prints (`SHA256:` + base64), so they can be compared with what
/// `ssh-keygen -lf` shows on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerdict {
    Trusted,
    /// First contact: nothing pinned yet. Ask the user.
    New {
        fingerprint: String,
    },
    /// A different key than the pinned one. Never proceed without the user
    /// replacing the pin on purpose.
    Changed {
        pinned: String,
        presented: String,
    },
}

/// Pins held in memory (tests, and a session-only "trust once").
#[derive(Default)]
pub struct MemoryHostKeys(Mutex<HashMap<String, String>>);

impl MemoryHostKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trust(&self, endpoint: &str, fingerprint: &str) {
        self.0
            .lock()
            .unwrap()
            .insert(endpoint.to_owned(), fingerprint.to_owned());
    }
}

impl HostKeys for MemoryHostKeys {
    fn pinned(&self, endpoint: &str) -> Option<String> {
        self.0.lock().unwrap().get(endpoint).cloned()
    }
}
