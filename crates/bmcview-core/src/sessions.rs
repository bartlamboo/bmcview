//! How a console session behaves over time: when a broken one is opened
//! again, and when an idle one is left.
//!
//! Pure rules; the window owns the clock and the calls.

use std::time::Duration;

use bmcview_driver_api::{EndReason, ErrorKind};

/// The waits before the attempts to reconnect. After the last one fails,
/// nothing more is tried.
pub const RECONNECT_WAITS: [Duration; 5] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(30),
];

/// An idle session shows its countdown for this long before it is left.
pub const IDLE_WARNING: Duration = Duration::from_secs(60);

/// Only a lost connection is worth another attempt. A refused login, a
/// lockout, a busy console, a denied access and a certificate that is not
/// trusted would be the same again, or worse.
pub fn worth_retrying(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Disconnected | ErrorKind::Timeout | ErrorKind::Unreachable
    )
}

/// Did an established session end in a way that reconnecting may mend?
pub fn broke(reason: &EndReason) -> bool {
    matches!(reason, EndReason::Failed(e) if worth_retrying(e.kind))
}

/// The attempts of one broken session.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reconnect {
    started: usize,
}

impl Reconnect {
    /// How long to wait before the next attempt; `None` when all were made.
    /// Each call stands for one attempt.
    pub fn next_wait(&mut self) -> Option<Duration> {
        let wait = RECONNECT_WAITS.get(self.started).copied()?;
        self.started += 1;
        Some(wait)
    }

    /// Attempts handed out so far.
    pub fn attempts(&self) -> usize {
        self.started
    }
}

/// Where a session stands that nobody has typed into for a while.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idle {
    Active,
    /// The countdown is visible: this many whole seconds are left.
    Closing(u64),
    /// Leave now.
    Expired,
}

/// `limit` = how long a session may go without input; `None` = no limit.
pub fn idle(limit: Option<Duration>, since_input: Duration) -> Idle {
    let Some(limit) = limit else {
        return Idle::Active;
    };
    if since_input >= limit {
        return Idle::Expired;
    }
    let left = limit - since_input;
    if left <= IDLE_WARNING {
        // 59.2 s left reads as 60, never as 0 while time is left.
        Idle::Closing(left.as_millis().div_ceil(1000) as u64)
    } else {
        Idle::Active
    }
}

#[cfg(test)]
mod tests {
    use bmcview_driver_api::Error;

    use super::*;

    #[test]
    fn five_waits_then_no_more() {
        let mut r = Reconnect::default();
        let waits: Vec<u64> = std::iter::from_fn(|| r.next_wait())
            .map(|d| d.as_secs())
            .collect();
        assert_eq!(waits, [2, 5, 15, 30, 30]);
        assert_eq!(r.next_wait(), None);
        assert_eq!(r.attempts(), 5);
    }

    #[test]
    fn only_a_lost_connection_is_retried() {
        let retried = [
            ErrorKind::Disconnected,
            ErrorKind::Timeout,
            ErrorKind::Unreachable,
        ];
        for kind in retried {
            assert!(worth_retrying(kind), "{kind:?}");
            assert!(broke(&EndReason::Failed(Error::new(kind, ""))));
        }
        for kind in [
            ErrorKind::AuthFailed,
            ErrorKind::LockedOut,
            ErrorKind::Busy,
            ErrorKind::AccessDenied,
            ErrorKind::Certificate,
            ErrorKind::Protocol,
            ErrorKind::Unsupported,
            ErrorKind::Local,
        ] {
            assert!(!worth_retrying(kind), "{kind:?}");
            assert!(!broke(&EndReason::Failed(Error::new(kind, ""))));
        }
        for reason in [
            EndReason::Left,
            EndReason::ClosedByBmc,
            EndReason::TakenOver,
            EndReason::Denied,
        ] {
            assert!(!broke(&reason), "{reason:?}");
        }
    }

    #[test]
    fn idle_counts_down_through_the_last_minute() {
        let limit = Some(Duration::from_secs(30 * 60));
        let at = |s: u64, ms: u64| idle(limit, Duration::from_millis(s * 1000 + ms));
        assert_eq!(at(0, 0), Idle::Active);
        assert_eq!(at(29 * 60 - 1, 999), Idle::Active);
        assert_eq!(at(29 * 60, 0), Idle::Closing(60));
        assert_eq!(at(29 * 60, 1), Idle::Closing(60));
        assert_eq!(at(29 * 60 + 59, 0), Idle::Closing(1));
        assert_eq!(at(29 * 60 + 59, 999), Idle::Closing(1));
        assert_eq!(at(30 * 60, 0), Idle::Expired);
        assert_eq!(at(90 * 60, 0), Idle::Expired);
        assert_eq!(idle(None, Duration::from_secs(1_000_000)), Idle::Active);
    }
}
