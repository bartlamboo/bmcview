//! The serial (text) console contract.
//!
//! The host's serial port is reached through the BMC's own SSH service: log
//! in, wait for the BMC's command prompt, type the family's serial command,
//! and from then on bytes flow both ways until the family's exit sequence is
//! sent. A driver supplies only that knowledge as data ([`SerialProfile`]);
//! the connection itself is made by a [`SerialTransport`] the application
//! hands in, so host-key pinning, the single password attempt and the dialer
//! cannot be bypassed by a driver.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{Credentials, Error, Target};

/// How far a [`SerialProfile`] can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Taken from vendor documentation; never seen working on hardware.
    Documented,
    /// Seen working on a real BMC of this family.
    Verified,
}

/// What a driver knows about its family's serial console over SSH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialProfile {
    /// The BMC's SSH port.
    pub ssh_port: u16,
    /// The BMC's command prompt is recognised when its output, with trailing
    /// blanks removed, ends in one of these. Empty = the console starts
    /// right after the login, there is no prompt and no command.
    pub prompts: Vec<String>,
    /// Typed at the prompt, followed by a carriage return. Empty = nothing
    /// is typed.
    pub command: String,
    /// Bytes that make the BMC leave the serial console and return to its
    /// prompt. Empty = there is none; leaving closes the connection.
    pub exit_sequence: Vec<u8>,
    /// Read the BMC's standard management interface first and refuse with
    /// `DisabledOnBmc` when it reports the serial console service off.
    pub check_service_state: bool,
    /// Take port and entry command from what the BMC advertises through its
    /// standard management interface; fail with `Unsupported` when it
    /// advertises no SSH serial console.
    pub discover: bool,
    /// The BMC's SSH service may only speak algorithms that current clients
    /// have dropped (SHA-1 key exchange, CBC ciphers); allow them, last in
    /// the preference order.
    pub legacy_algorithms: bool,
    pub provenance: Provenance,
}

/// What the application wants from a serial session.
#[derive(Clone)]
pub struct SerialRequest {
    pub transport: Arc<dyn SerialTransport>,
    /// Terminal size announced to the BMC.
    pub cols: u16,
    pub rows: u16,
    /// When set, every byte received is appended to this file (opt-in).
    pub log: Option<PathBuf>,
}

/// Makes the connection for a serial console. Implemented by the
/// application's SSH layer.
#[crate::async_trait]
pub trait SerialTransport: Send + Sync {
    async fn open(
        &self,
        target: &Target,
        creds: &Credentials,
        profile: &SerialProfile,
        request: &SerialRequest,
    ) -> Result<Serial, Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialPhase {
    /// Logged in, waiting for the BMC's prompt.
    WaitingForPrompt,
    /// The serial command was sent; bytes from now on are the host's.
    Live,
    /// The exit sequence was sent.
    Leaving,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerialEnd {
    /// We left, and the BMC confirmed it (its prompt came back, or it closed
    /// the channel).
    Left,
    /// We left, but the BMC did not confirm the exit sequence in time. The
    /// serial session may still be held on the BMC.
    LeftUnconfirmed,
    ClosedByBmc,
    Failed(Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerialEvent {
    Phase(SerialPhase),
    /// Bytes from the BMC, in order. Before [`SerialPhase::Live`] these are
    /// the BMC's own banner and prompt.
    Data(Vec<u8>),
    /// Writing the log file failed; logging has stopped.
    LogFailed(String),
    /// Always the last event.
    Ended(SerialEnd),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerialInput {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Leave,
}

/// The application's handle on a serial session.
pub struct Serial {
    pub input: mpsc::Sender<SerialInput>,
    pub events: mpsc::UnboundedReceiver<SerialEvent>,
    task: JoinHandle<()>,
}

impl Serial {
    pub const LEAVE_TIMEOUT: Duration = Duration::from_secs(10);

    /// Sends the exit sequence and waits for the session task. Returns how
    /// the session ended; `None` when the task had to be aborted.
    pub async fn leave(self) -> Option<SerialEnd> {
        let Serial {
            input,
            mut events,
            mut task,
        } = self;
        let _ = input.send(SerialInput::Leave).await;
        if tokio::time::timeout(Self::LEAVE_TIMEOUT, &mut task)
            .await
            .is_err()
        {
            task.abort();
            return None;
        }
        let mut end = None;
        while let Ok(event) = events.try_recv() {
            if let SerialEvent::Ended(e) = event {
                end = Some(e);
            }
        }
        end
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// The transport's side of a serial session.
pub struct SerialBackend {
    pub input: mpsc::Receiver<SerialInput>,
    events: mpsc::UnboundedSender<SerialEvent>,
}

impl SerialBackend {
    /// `run` owns the connection until it ends; its result becomes the final
    /// [`SerialEvent::Ended`].
    pub fn spawn<F, Fut>(run: F) -> Serial
    where
        F: FnOnce(SerialBackend) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = SerialEnd> + Send + 'static,
    {
        let (input_tx, input_rx) = mpsc::channel(256);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let backend = SerialBackend {
            input: input_rx,
            events: event_tx.clone(),
        };
        let task = tokio::spawn(async move {
            let end = run(backend).await;
            let _ = event_tx.send(SerialEvent::Ended(end));
        });
        Serial {
            input: input_tx,
            events: event_rx,
            task,
        }
    }

    pub fn emit(&self, event: SerialEvent) {
        let _ = self.events.send(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn leave_reaches_the_session_and_reports_its_end() {
        let serial = SerialBackend::spawn(|mut b| async move {
            b.emit(SerialEvent::Phase(SerialPhase::Live));
            loop {
                match b.input.recv().await {
                    Some(SerialInput::Leave) | None => return SerialEnd::Left,
                    Some(_) => {}
                }
            }
        });
        assert_eq!(serial.leave().await, Some(SerialEnd::Left));
    }
}
