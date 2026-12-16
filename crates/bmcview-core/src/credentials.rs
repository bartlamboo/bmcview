//! From a saved BMC to the user name and secret to log in with.
//!
//! A BMC has its own keychain entry or names a credential profile. A
//! profile's secret comes from the keychain, from a prompt (kept in memory
//! until the app exits, written nowhere) or from a helper command (run
//! without a shell; its first output line is the secret, kept for the one
//! operation only). Nothing here writes a secret to disk or to the log.

use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use bmcview_driver_api::{Credentials, Error, ErrorKind};

use crate::config::{Bmc, Config, Source};
use crate::secrets::{Secret, SecretError, SecretStore};

/// Keychain entry of a BMC's own password: the bare id, as from the start.
pub fn bmc_entry(bmc_id: &str) -> String {
    bmc_id.to_owned()
}

/// Keychain entry of a profile's password. BMC ids cannot contain a colon,
/// so this never collides with a BMC's entry.
pub fn profile_entry(profile: &str) -> String {
    format!("profile:{profile}")
}

/// Keychain entry of a proxy's (or jump host's) password.
pub fn proxy_entry(proxy: &str) -> String {
    format!("proxy:{proxy}")
}

/// The identity of the credential a BMC logs in with, for the lockout guard:
/// all BMCs on one profile share a key, a private credential has its own.
pub fn guard_key(bmc: &Bmc) -> String {
    match &bmc.profile {
        Some(profile) => format!("profile:{profile}"),
        None => format!("bmc:{}", bmc.id),
    }
}

/// What a prompt is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptRequest {
    pub profile: String,
    pub username: String,
}

/// Asks the user for a secret (the application shows a dialog).
pub trait Prompter: Send + Sync {
    /// `None` = the user cancelled.
    fn ask(&self, request: &PromptRequest) -> Option<Secret>;
}

/// A prompter for places with nobody to ask: every prompt is cancelled.
pub struct NoPrompt;

impl Prompter for NoPrompt {
    fn ask(&self, _: &PromptRequest) -> Option<Secret> {
        None
    }
}

/// Why a helper command gave no secret. Never contains its output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandFailure {
    #[error("it could not be started: {0}")]
    Spawn(String),
    #[error("it did not finish within {0} s and was stopped")]
    Timeout(u64),
    #[error("it ended with {}", match .0 { Some(c) => format!("exit code {c}"), None => "a signal".into() })]
    Exit(Option<i32>),
    #[error("it printed nothing")]
    Empty,
    #[error("its output is not text")]
    NotText,
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("no password is stored for {0}")]
    NoSecret(String),
    #[error("the profile {0:?} does not exist")]
    UnknownProfile(String),
    #[error("no password was entered for profile {0:?}")]
    PromptCancelled(String),
    #[error("the credential command of profile {profile:?} failed: {failure}")]
    Command {
        profile: String,
        failure: CommandFailure,
    },
    #[error(transparent)]
    Store(#[from] SecretError),
}

impl CredentialError {
    /// As a driver-style error: always a local problem, never retried.
    pub fn to_error(&self) -> Error {
        Error::new(ErrorKind::Local, self.to_string())
    }
}

/// Which kind of source a credential came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Keychain,
    Prompt,
    Command,
    /// Handed out by a remote source for this run (see `Resolver::lend`).
    Lent,
}

/// A resolved credential. `Debug` shows no secret.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub username: String,
    pub secret: Secret,
    /// Key for `AuthGuard::permit` / `report` and for `JobTarget::key`.
    pub guard_key: String,
    pub source: SourceKind,
}

impl Resolved {
    pub fn credentials(&self) -> Credentials {
        Credentials::new(self.username.clone(), self.secret.expose())
    }
}

/// Resolves credentials. One instance for the whole application: it holds the
/// prompted secrets (in memory only).
pub struct Resolver {
    store: Arc<dyn SecretStore>,
    prompter: Arc<dyn Prompter>,
    prompted: Mutex<HashMap<String, Secret>>,
    /// Logins handed out for one BMC by a remote source (`remote`), by BMC
    /// id. In memory only.
    lent: Mutex<HashMap<String, Lent>>,
}

struct Lent {
    username: String,
    secret: Secret,
    used: bool,
}

impl Resolver {
    pub fn new(store: Arc<dyn SecretStore>, prompter: Arc<dyn Prompter>) -> Self {
        Self {
            store,
            prompter,
            prompted: Mutex::new(HashMap::new()),
            lent: Mutex::new(HashMap::new()),
        }
    }

    /// Keeps a login that something else handed out for this BMC (a remote
    /// source). It is what [`Resolver::resolve`] answers for the BMC until
    /// [`Resolver::take_back`]; it is never written anywhere.
    pub fn lend(&self, bmc_id: &str, username: &str, secret: Secret) {
        self.lent.lock().unwrap().insert(
            bmc_id.to_owned(),
            Lent {
                username: username.to_owned(),
                secret,
                used: false,
            },
        );
    }

    /// Forgets the lent login of one BMC.
    pub fn take_back(&self, bmc_id: &str) {
        self.lent.lock().unwrap().remove(bmc_id);
    }

    /// `Some(true)` when a login is lent for the BMC and nothing has asked
    /// for it yet, `Some(false)` when it was resolved at least once, `None`
    /// when there is none.
    pub fn lent_unused(&self, bmc_id: &str) -> Option<bool> {
        self.lent.lock().unwrap().get(bmc_id).map(|l| !l.used)
    }

    /// The credential for `bmc`. May block: a prompt waits for the user and a
    /// command for its helper (up to its timeout); call it off the UI thread.
    ///
    /// A profile's user name is used for all its BMCs; a profile without one
    /// takes each BMC's own user name.
    pub fn resolve(&self, config: &Config, bmc: &Bmc) -> Result<Resolved, CredentialError> {
        let guard_key = guard_key(bmc);
        if let Some(lent) = self.lent.lock().unwrap().get_mut(&bmc.id) {
            lent.used = true;
            return Ok(Resolved {
                username: lent.username.clone(),
                secret: lent.secret.clone(),
                guard_key,
                source: SourceKind::Lent,
            });
        }
        let Some(profile_name) = &bmc.profile else {
            let secret = self
                .store
                .get(&bmc_entry(&bmc.id))?
                .ok_or_else(|| CredentialError::NoSecret(format!("BMC {:?}", bmc.title())))?;
            return Ok(Resolved {
                username: bmc.username.clone(),
                secret,
                guard_key,
                source: SourceKind::Keychain,
            });
        };
        let profile = config
            .profile(profile_name)
            .ok_or_else(|| CredentialError::UnknownProfile(profile_name.clone()))?;
        let username = if profile.username.is_empty() {
            bmc.username.clone()
        } else {
            profile.username.clone()
        };
        let (secret, source) = match &profile.source {
            Source::Keychain => {
                let secret = self
                    .store
                    .get(&profile_entry(profile_name))?
                    .ok_or_else(|| {
                        CredentialError::NoSecret(format!("profile {profile_name:?}"))
                    })?;
                (secret, SourceKind::Keychain)
            }
            Source::Prompt => (self.prompt(profile_name, &username)?, SourceKind::Prompt),
            Source::Command { argv, timeout_secs } => {
                let vars = Vars {
                    profile: profile_name,
                    host: &bmc.host,
                    user: &username,
                };
                let secret = run_command(argv, Duration::from_secs(*timeout_secs), &vars).map_err(
                    |failure| {
                        // The failure type cannot hold the helper's output.
                        tracing::warn!(
                            "credential command of profile {profile_name:?} failed: {failure}"
                        );
                        CredentialError::Command {
                            profile: profile_name.clone(),
                            failure,
                        }
                    },
                )?;
                (secret, SourceKind::Command)
            }
        };
        Ok(Resolved {
            username,
            secret,
            guard_key,
            source,
        })
    }

    fn prompt(&self, profile: &str, username: &str) -> Result<Secret, CredentialError> {
        // Held across the question, so two BMCs on one profile ask once.
        let mut prompted = self.prompted.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(secret) = prompted.get(profile) {
            return Ok(secret.clone());
        }
        let request = PromptRequest {
            profile: profile.to_owned(),
            username: username.to_owned(),
        };
        let secret = self
            .prompter
            .ask(&request)
            .ok_or_else(|| CredentialError::PromptCancelled(profile.to_owned()))?;
        prompted.insert(profile.to_owned(), secret.clone());
        Ok(secret)
    }

    /// Drops a prompted secret, so the next use asks again. Call it when the
    /// guard is re-armed for the profile (the typed password was wrong).
    pub fn forget_prompted(&self, profile: &str) {
        self.prompted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile);
    }

    /// The stored password of a proxy or jump host, if any.
    pub fn proxy_password(&self, proxy: &str) -> Result<Option<Secret>, SecretError> {
        self.store.get(&proxy_entry(proxy))
    }
}

/// Values for the placeholders in a command's arguments.
#[derive(Debug, Clone, Copy)]
pub struct Vars<'a> {
    pub profile: &'a str,
    pub host: &'a str,
    pub user: &'a str,
}

/// Fills `{profile}`, `{host}` and `{user}` in one argument. One pass: a
/// value that itself contains a placeholder is not expanded again.
fn substitute(arg: &str, vars: &Vars) -> String {
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let known = [
            ("{profile}", vars.profile),
            ("{host}", vars.host),
            ("{user}", vars.user),
        ];
        match known.iter().find(|(name, _)| tail.starts_with(name)) {
            Some((name, value)) => {
                out.push_str(value);
                rest = &tail[name.len()..];
            }
            None => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// More output than this is not a password.
const MAX_OUTPUT: u64 = 64 * 1024;

/// Runs a credential helper: `argv[0]` is the program, the rest its
/// arguments, passed as they are (no shell, no word splitting). The secret is
/// the first line of its standard output. Its error output goes nowhere.
/// After `timeout` the helper is killed.
pub fn run_command(
    argv: &[String],
    timeout: Duration,
    vars: &Vars,
) -> Result<Secret, CommandFailure> {
    let Some((program, args)) = argv.split_first() else {
        return Err(CommandFailure::Spawn("the command is empty".into()));
    };
    let mut child = Command::new(program)
        .args(args.iter().map(|a| substitute(a, vars)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CommandFailure::Spawn(e.to_string()))?;
    let (tx, rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        // Read on a thread, so a helper that fills the pipe cannot stall and
        // one that never closes it cannot hold us past the timeout.
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.take(MAX_OUTPUT).read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
    }
    let deadline = Instant::now() + timeout;
    let timed_out = || CommandFailure::Timeout(timeout.as_secs());
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(timed_out());
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CommandFailure::Spawn(e.to_string()));
            }
        }
    };
    if !status.success() {
        return Err(CommandFailure::Exit(status.code()));
    }
    // The helper has exited; its output is complete unless something it
    // started still holds the pipe.
    let left = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(200));
    let output = rx.recv_timeout(left).map_err(|_| timed_out())?;
    let text = String::from_utf8(output).map_err(|_| CommandFailure::NotText)?;
    let line = text.lines().next().unwrap_or("");
    if line.is_empty() {
        return Err(CommandFailure::Empty);
    }
    Ok(Secret::new(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_fill_in_place_and_only_once() {
        let vars = Vars {
            profile: "lab {host}",
            host: "10.0.0.5",
            user: "admin",
        };
        assert_eq!(substitute("{host}", &vars), "10.0.0.5");
        assert_eq!(
            substitute("--user={user}@{host}", &vars),
            "--user=admin@10.0.0.5"
        );
        // The profile's value contains "{host}": it stays as it is.
        assert_eq!(substitute("{profile}", &vars), "lab {host}");
        assert_eq!(substitute("{other} {", &vars), "{other} {");
    }

    #[test]
    fn entry_names_are_distinct() {
        let mut bmc = Bmc::new("n", "h", "d", "u");
        assert_eq!(bmc_entry(&bmc.id), bmc.id);
        assert_eq!(guard_key(&bmc), format!("bmc:{}", bmc.id));
        bmc.profile = Some("lab".into());
        assert_eq!(guard_key(&bmc), "profile:lab");
        assert_eq!(profile_entry("lab"), "profile:lab");
        assert_eq!(proxy_entry("lab"), "proxy:lab");
    }
}
