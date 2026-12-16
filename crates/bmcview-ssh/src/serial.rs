//! The serial console transport: SSH to the BMC, the family's command, then
//! bytes both ways until the family's exit sequence.

use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, Serial, SerialBackend, SerialEnd, SerialEvent, SerialInput,
    SerialPhase, SerialProfile, SerialRequest, SerialTransport, Target, async_trait,
};
use bmcview_kit::net;
use bmcview_kit::redfish::Redfish;
use russh::client::Msg;
use russh::{Channel, ChannelMsg};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use crate::client::{SshAuth, SshClient, SshOptions};
use crate::hostkey::{HostKeys, endpoint};

/// The [`SerialTransport`] the application hands to drivers.
#[derive(Clone)]
pub struct SshSerial {
    host_keys: Arc<dyn HostKeys>,
    /// How long the BMC may take to show its prompt after the login.
    pub prompt_timeout: Duration,
    /// How long the BMC may take to confirm the exit sequence.
    pub leave_timeout: Duration,
}

impl SshSerial {
    pub fn new(host_keys: Arc<dyn HostKeys>) -> Self {
        Self {
            host_keys,
            prompt_timeout: Duration::from_secs(20),
            leave_timeout: Duration::from_secs(5),
        }
    }
}

/// With no prompt to wait for, a command is typed once the BMC has been
/// quiet this long.
const SETTLE: Duration = Duration::from_millis(700);

/// What the BMC's standard management interface says about the console.
/// Changes `profile` when the BMC advertises port and entry command.
async fn check_service(
    target: &Target,
    creds: &Credentials,
    profile: &mut SerialProfile,
) -> Result<(), Error> {
    let rf = match Redfish::login(target, creds).await {
        Ok(rf) => rf,
        // The password was judged and refused: it is not sent again.
        Err(e) if e.kind.is_auth_failure() || e.kind == ErrorKind::LockedOut => return Err(e),
        Err(e) if profile.discover => return Err(e),
        // No such interface, or it cannot say: the SSH service decides.
        Err(_) => return Ok(()),
    };
    let verdict = read_service(&rf, profile).await;
    rf.logout().await;
    verdict
}

fn disabled() -> Error {
    Error::new(
        ErrorKind::DisabledOnBmc,
        "the serial console service is switched off on the BMC",
    )
}

async fn read_service(rf: &Redfish, profile: &mut SerialProfile) -> Result<(), Error> {
    if profile.check_service_state
        && let Ok(Some((_, manager))) = rf.manager().await
        && let Some(console) = manager.get("SerialConsole")
    {
        if console.get("ServiceEnabled") == Some(&serde_json::Value::Bool(false)) {
            return Err(disabled());
        }
        // A BMC that lists how its serial console can be reached, and SSH
        // is not among it.
        if let Some(types) = console
            .get("ConnectTypesSupported")
            .and_then(serde_json::Value::as_array)
            && !types.is_empty()
            && !types.iter().any(|t| t.as_str() == Some("SSH"))
        {
            return Err(Error::unsupported("serial console over SSH"));
        }
    }
    if !profile.discover {
        return Ok(());
    }
    let (_, system) = rf.system().await?;
    let Some(ssh) = system
        .pointer("/SerialConsole/SSH")
        .filter(|v| v.is_object())
    else {
        return Err(Error::unsupported("serial console over SSH"));
    };
    if ssh.get("ServiceEnabled") == Some(&serde_json::Value::Bool(false)) {
        return Err(disabled());
    }
    if let Some(port) = ssh
        .get("Port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
    {
        profile.ssh_port = port;
    }
    if let Some(command) = ssh
        .get("ConsoleEntryCommand")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|c| !c.is_empty() && !c.chars().any(char::is_control))
    {
        profile.command = command.to_owned();
    }
    Ok(())
}

#[async_trait]
impl SerialTransport for SshSerial {
    async fn open(
        &self,
        target: &Target,
        creds: &Credentials,
        profile: &SerialProfile,
        request: &SerialRequest,
    ) -> Result<Serial, Error> {
        let mut profile = profile.clone();
        // The log first: a log that was asked for and cannot be written
        // must not be found out after the session has started.
        let log = match &request.log {
            Some(path) => Some(
                tokio::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .await
                    .map_err(|e| {
                        Error::new(
                            ErrorKind::Local,
                            format!("cannot write the log file {}: {e}", path.display()),
                        )
                    })?,
            ),
            None => None,
        };
        if profile.check_service_state || profile.discover {
            check_service(target, creds, &mut profile).await?;
        }
        let stream = net::dial(target, profile.ssh_port).await?;
        let options = SshOptions {
            legacy_algorithms: profile.legacy_algorithms,
            ..SshOptions::default()
        };
        let client = SshClient::connect(
            stream,
            &endpoint(&target.host, profile.ssh_port),
            self.host_keys.clone(),
            &creds.username,
            &SshAuth::Password(creds.password().to_owned()),
            &options,
            "BMC",
        )
        .await?;
        let channel = match client.shell(request.cols, request.rows).await {
            Ok(c) => c,
            Err(e) => {
                client.disconnect().await;
                return Err(e);
            }
        };
        let session = Session {
            client,
            channel,
            profile,
            log,
            prompt_timeout: self.prompt_timeout,
            leave_timeout: self.leave_timeout,
        };
        Ok(SerialBackend::spawn(|backend| session.run(backend)))
    }
}

/// Recognises the BMC's prompt at the end of what it has sent so far.
struct PromptWatch {
    prompts: Vec<String>,
    tail: Vec<u8>,
}

impl PromptWatch {
    fn new(prompts: &[String]) -> Self {
        Self {
            prompts: prompts
                .iter()
                .map(|p| p.trim_end().to_owned())
                .filter(|p| !p.is_empty())
                .collect(),
            tail: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.tail.clear();
    }

    /// Feeds output; true when it now ends in a prompt.
    fn feed(&mut self, data: &[u8]) -> bool {
        self.tail.extend_from_slice(data);
        if self.tail.len() > 1024 {
            let cut = self.tail.len() - 512;
            self.tail.drain(..cut);
        }
        let text = strip_escapes(&self.tail);
        let text = text.trim_end();
        self.prompts.iter().any(|p| text.ends_with(p.as_str()))
    }
}

/// Text without terminal control sequences (enough to find a prompt).
fn strip_escapes(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            if bytes.get(i) == Some(&b'[') {
                i += 1;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
            }
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Session {
    client: SshClient,
    channel: Channel<Msg>,
    profile: SerialProfile,
    log: Option<tokio::fs::File>,
    prompt_timeout: Duration,
    leave_timeout: Duration,
}

enum Step {
    Data,
    Closed,
    Leave,
    Nothing,
}

impl Session {
    async fn run(mut self, mut backend: SerialBackend) -> SerialEnd {
        let end = self.drive(&mut backend).await;
        if let Some(log) = &mut self.log {
            let _ = log.flush().await;
        }
        let _ = self.channel.close().await;
        self.client.disconnect().await;
        end
    }

    async fn received(&mut self, backend: &SerialBackend, data: &[u8]) {
        if let Some(log) = &mut self.log
            && let Err(e) = log.write_all(data).await
        {
            self.log = None;
            backend.emit(SerialEvent::LogFailed(e.to_string()));
        }
        backend.emit(SerialEvent::Data(data.to_vec()));
    }

    /// One thing from either side. `watch` sees the BMC's output.
    async fn step(
        &mut self,
        backend: &mut SerialBackend,
        watch: &mut PromptWatch,
        saw_prompt: &mut bool,
        forward_input: bool,
    ) -> Result<Step, Error> {
        tokio::select! {
            msg = self.channel.wait() => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    self.received(backend, &data).await;
                    if watch.feed(&data) {
                        *saw_prompt = true;
                    }
                    Ok(Step::Data)
                }
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => Ok(Step::Closed),
                Some(_) => Ok(Step::Nothing),
            },
            input = backend.input.recv() => match input {
                Some(SerialInput::Data(bytes)) => {
                    if forward_input {
                        self.send(&bytes).await?;
                    }
                    Ok(Step::Nothing)
                }
                Some(SerialInput::Resize { cols, rows }) => {
                    let _ = self
                        .channel
                        .window_change(u32::from(cols), u32::from(rows), 0, 0)
                        .await;
                    Ok(Step::Nothing)
                }
                Some(SerialInput::Leave) | None => Ok(Step::Leave),
            },
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.channel.data(bytes).await.map_err(|_| {
            Error::new(
                ErrorKind::Disconnected,
                "BMC: the SSH connection was closed",
            )
        })
    }

    async fn drive(&mut self, backend: &mut SerialBackend) -> SerialEnd {
        let mut watch = PromptWatch::new(&self.profile.prompts);
        let has_prompt = !watch.prompts.is_empty();
        let command = self.profile.command.clone();

        // 1. The BMC's own prompt.
        if has_prompt || !command.is_empty() {
            backend.emit(SerialEvent::Phase(SerialPhase::WaitingForPrompt));
            let deadline = Instant::now() + self.prompt_timeout;
            let mut quiet_until = Instant::now() + self.prompt_timeout;
            let mut saw_prompt = false;
            loop {
                let wake = if has_prompt {
                    deadline
                } else {
                    quiet_until.min(deadline)
                };
                let step = tokio::time::timeout_at(
                    wake,
                    self.step(backend, &mut watch, &mut saw_prompt, false),
                )
                .await;
                match step {
                    Err(_) if has_prompt => {
                        return SerialEnd::Failed(Error::new(
                            ErrorKind::Timeout,
                            "the BMC did not show its command prompt",
                        ));
                    }
                    // No prompt known: quiet for a moment is the cue.
                    Err(_) => break,
                    Ok(Err(e)) => return SerialEnd::Failed(e),
                    Ok(Ok(Step::Closed)) => {
                        return SerialEnd::Failed(Error::new(
                            ErrorKind::Disconnected,
                            "the BMC closed the SSH session before its command prompt appeared",
                        ));
                    }
                    Ok(Ok(Step::Leave)) => return SerialEnd::Left,
                    Ok(Ok(Step::Data)) => {
                        if saw_prompt {
                            break;
                        }
                        quiet_until = Instant::now() + SETTLE;
                    }
                    Ok(Ok(Step::Nothing)) => {}
                }
            }
            // 2. The family's command.
            if !command.is_empty()
                && let Err(e) = self.send(format!("{command}\r").as_bytes()).await
            {
                return SerialEnd::Failed(e);
            }
        }
        backend.emit(SerialEvent::Phase(SerialPhase::Live));

        // 3. Bytes both ways.
        let mut unused = false;
        watch.reset();
        loop {
            match self.step(backend, &mut watch, &mut unused, true).await {
                Err(e) => return SerialEnd::Failed(e),
                Ok(Step::Closed) => return SerialEnd::ClosedByBmc,
                Ok(Step::Leave) => break,
                Ok(_) => {}
            }
        }

        // 4. Out: the exit sequence, and the BMC's word that it worked.
        backend.emit(SerialEvent::Phase(SerialPhase::Leaving));
        let exit = self.profile.exit_sequence.clone();
        if exit.is_empty() {
            return SerialEnd::Left;
        }
        if self.send(&exit).await.is_err() {
            return SerialEnd::LeftUnconfirmed;
        }
        watch.reset();
        let deadline = Instant::now() + self.leave_timeout;
        let mut saw_prompt = false;
        loop {
            let step = tokio::time::timeout_at(
                deadline,
                self.step(backend, &mut watch, &mut saw_prompt, false),
            )
            .await;
            match step {
                Err(_) | Ok(Err(_)) => return SerialEnd::LeftUnconfirmed,
                Ok(Ok(Step::Closed)) => return SerialEnd::Left,
                Ok(Ok(Step::Data)) if saw_prompt => return SerialEnd::Left,
                Ok(Ok(_)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_is_found_at_the_end_only() {
        let mut w = PromptWatch::new(&["admin> ".to_owned()]);
        assert!(!w.feed(b"Welcome\r\nadmin> is not here yet\r\n"));
        assert!(!w.feed(b"adm"));
        assert!(w.feed(b"in> "));
        assert!(!w.feed(b"help\r\n"));
        // A prompt followed by "erase to end of line" still counts.
        assert!(w.feed(b"\x1b[1madmin>\x1b[0m \x1b[K"));
        w.reset();
        assert!(!w.feed(b" "));
    }

    #[test]
    fn no_prompts_never_matches() {
        let mut w = PromptWatch::new(&[String::new(), "  ".to_owned()]);
        assert!(!w.feed(b"anything> "));
    }
}
