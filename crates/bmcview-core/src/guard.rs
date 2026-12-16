//! The lockout guard: one failed login stops a credential until a person
//! acts.
//!
//! A BMC locks an account (or blocks our address) after a few wrong
//! passwords, and one profile is used for hundreds of BMCs. So every login in
//! the application asks [`AuthGuard::permit`] first and reports its result
//! afterwards. The first authentication failure trips the credential's key:
//! no further login with it is permitted until [`AuthGuard::rearm`]. The BMC
//! that refused us also gets a countdown during which nothing logs in to it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bmcview_driver_api::{Error, ErrorKind};

/// How long a BMC is left alone after it refused a login, unless the caller
/// (a driver that knows its BMC's block time) says otherwise.
pub const DEFAULT_BLOCK: Duration = Duration::from_secs(60);

/// Where the guard reads the time; tests supply their own.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A clock that only moves when told to.
pub struct ManualClock(Mutex<Instant>);

impl ManualClock {
    pub fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    pub fn advance(&self, by: Duration) {
        *lock(&self.0) += by;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *lock(&self.0)
    }
}

/// Why a login may not happen now.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Blocked {
    /// The credential was refused earlier and nobody re-armed it.
    #[error("credential {key:?} is stopped after a refused login ({})", kind.name())]
    CredentialStopped { key: String, kind: ErrorKind },
    /// This BMC refused a login a moment ago.
    #[error("BMC {bmc_id:?} refused a login; wait {} s", remaining.as_secs().max(1))]
    Countdown { bmc_id: String, remaining: Duration },
}

/// What tripped a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trip {
    pub kind: ErrorKind,
    /// The BMC whose answer tripped it, when known.
    pub bmc_id: Option<String>,
}

/// Proof that the guard allowed one login. Report the result with the same
/// key afterwards.
#[derive(Debug)]
#[must_use = "a permit is for exactly one login, whose result must be reported"]
pub struct Permit {
    key: String,
}

impl Permit {
    pub fn key(&self) -> &str {
        &self.key
    }
}

#[derive(Default)]
struct State {
    tripped: HashMap<String, Trip>,
    /// BMC id → the moment logins to it are allowed again.
    blocked_until: HashMap<String, Instant>,
}

/// See the module text. One instance for the whole application.
pub struct AuthGuard {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic elsewhere must not switch the guard off.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Default for AuthGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthGuard {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// Asks to log in with the credential `key`. Call before every login.
    pub fn permit(&self, key: &str) -> Result<Permit, Blocked> {
        match lock(&self.state).tripped.get(key) {
            Some(trip) => Err(Blocked::CredentialStopped {
                key: key.to_owned(),
                kind: trip.kind,
            }),
            None => Ok(Permit {
                key: key.to_owned(),
            }),
        }
    }

    /// Like [`AuthGuard::permit`], and also refuses while `bmc_id` is in its
    /// countdown.
    pub fn permit_bmc(&self, key: &str, bmc_id: &str) -> Result<Permit, Blocked> {
        let permit = self.permit(key)?;
        match self.blocked_for(bmc_id) {
            Some(remaining) => Err(Blocked::Countdown {
                bmc_id: bmc_id.to_owned(),
                remaining,
            }),
            None => Ok(permit),
        }
    }

    /// Reports the result of a login made with `key`. An authentication
    /// failure trips the key; anything else changes nothing.
    pub fn report<T>(&self, key: &str, result: &Result<T, Error>) {
        self.record(key, None, result, DEFAULT_BLOCK);
    }

    /// Like [`AuthGuard::report`], and starts the countdown of `bmc_id` on an
    /// authentication failure (`block`: `None` = [`DEFAULT_BLOCK`]).
    pub fn report_bmc<T>(
        &self,
        key: &str,
        bmc_id: &str,
        result: &Result<T, Error>,
        block: Option<Duration>,
    ) {
        self.record(key, Some(bmc_id), result, block.unwrap_or(DEFAULT_BLOCK));
    }

    fn record<T>(
        &self,
        key: &str,
        bmc_id: Option<&str>,
        result: &Result<T, Error>,
        block: Duration,
    ) {
        let Err(error) = result else { return };
        if !error.kind.is_auth_failure() {
            return;
        }
        let mut state = lock(&self.state);
        // The first failure is the one worth showing.
        state.tripped.entry(key.to_owned()).or_insert(Trip {
            kind: error.kind,
            bmc_id: bmc_id.map(str::to_owned),
        });
        if let Some(id) = bmc_id {
            let until = self.clock.now() + block;
            let slot = state.blocked_until.entry(id.to_owned()).or_insert(until);
            *slot = (*slot).max(until);
        }
    }

    /// Allows logins with `key` again. Only for a person's action: the secret
    /// was edited, or "re-arm" was pressed. A BMC's countdown keeps running.
    pub fn rearm(&self, key: &str) {
        lock(&self.state).tripped.remove(key);
    }

    pub fn tripped(&self, key: &str) -> Option<Trip> {
        lock(&self.state).tripped.get(key).cloned()
    }

    /// Every tripped key, sorted.
    pub fn tripped_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = lock(&self.state).tripped.keys().cloned().collect();
        keys.sort();
        keys
    }

    /// Time left in the countdown of a BMC; `None` when it has none.
    pub fn blocked_for(&self, bmc_id: &str) -> Option<Duration> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        match state.blocked_until.get(bmc_id) {
            Some(until) if *until > now => Some(*until - now),
            Some(_) => {
                state.blocked_until.remove(bmc_id);
                None
            }
            None => None,
        }
    }

    /// Forgets everything about a BMC that was removed.
    pub fn forget_bmc(&self, bmc_id: &str) {
        lock(&self.state).blocked_until.remove(bmc_id);
    }
}
