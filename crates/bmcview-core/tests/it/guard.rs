//! The lockout guard, checked against a fake BMC that counts every login it
//! receives. The counts on the fake side are the artefact: a refused permit
//! must mean the BMC was never contacted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::guard::{AuthGuard, Blocked, DEFAULT_BLOCK, ManualClock};
use bmcview_driver_api::{Error, ErrorKind};

/// A set of BMCs that count login attempts and answer as scripted.
#[derive(Default)]
struct FakeBmcs {
    logins: Mutex<HashMap<String, usize>>,
    answers: Mutex<HashMap<String, ErrorKind>>,
}

impl FakeBmcs {
    fn refuse(&self, bmc: &str, kind: ErrorKind) {
        self.answers.lock().unwrap().insert(bmc.to_owned(), kind);
    }

    fn accept(&self, bmc: &str) {
        self.answers.lock().unwrap().remove(bmc);
    }

    fn login(&self, bmc: &str) -> Result<(), Error> {
        *self
            .logins
            .lock()
            .unwrap()
            .entry(bmc.to_owned())
            .or_default() += 1;
        match self.answers.lock().unwrap().get(bmc) {
            Some(kind) => Err(Error::new(*kind, "scripted answer")),
            None => Ok(()),
        }
    }

    fn count(&self, bmc: &str) -> usize {
        self.logins.lock().unwrap().get(bmc).copied().unwrap_or(0)
    }

    fn counts(&self, bmcs: &[&str]) -> Vec<usize> {
        bmcs.iter().map(|b| self.count(b)).collect()
    }
}

/// How every login in the application goes: permit, login, report.
fn guarded_login(guard: &AuthGuard, fake: &FakeBmcs, key: &str, bmc: &str) -> Result<(), String> {
    let permit = guard.permit_bmc(key, bmc).map_err(|b| b.to_string())?;
    let result = fake.login(bmc);
    guard.report_bmc(permit.key(), bmc, &result, None);
    result.map_err(|e| e.to_string())
}

const FIVE: [&str; 5] = ["bmc-1", "bmc-2", "bmc-3", "bmc-4", "bmc-5"];

#[test]
fn one_refused_login_stops_the_profile_until_rearmed() {
    let guard = AuthGuard::with_clock(Arc::new(ManualClock::new()));
    let fake = FakeBmcs::default();
    fake.refuse("bmc-2", ErrorKind::AuthFailed);

    let results: Vec<bool> = FIVE
        .iter()
        .map(|bmc| guarded_login(&guard, &fake, "profile:lab", bmc).is_ok())
        .collect();

    assert_eq!(results, [true, false, false, false, false]);
    // The second BMC saw exactly one attempt; the three after it saw none.
    assert_eq!(fake.counts(&FIVE), [1, 1, 0, 0, 0]);
    let trip = guard.tripped("profile:lab").expect("the key is tripped");
    assert_eq!(trip.kind, ErrorKind::AuthFailed);
    assert_eq!(trip.bmc_id.as_deref(), Some("bmc-2"));
    assert_eq!(guard.tripped_keys(), ["profile:lab"]);

    // Asking again changes nothing: still not one more login.
    for bmc in &FIVE[2..] {
        assert!(guarded_login(&guard, &fake, "profile:lab", bmc).is_err());
    }
    assert_eq!(fake.counts(&FIVE), [1, 1, 0, 0, 0]);

    // Re-armed while the password is still wrong: exactly one more login
    // reaches a BMC, and the key is stopped again.
    fake.refuse("bmc-3", ErrorKind::AuthFailed);
    guard.rearm("profile:lab");
    assert_eq!(guard.tripped("profile:lab"), None);
    for bmc in &FIVE[2..] {
        assert!(guarded_login(&guard, &fake, "profile:lab", bmc).is_err());
    }
    assert_eq!(fake.counts(&FIVE), [1, 1, 1, 0, 0]);

    // Re-armed with the password fixed: the rest go through, once each.
    fake.accept("bmc-3");
    guard.rearm("profile:lab");
    for bmc in &FIVE[3..] {
        assert!(guarded_login(&guard, &fake, "profile:lab", bmc).is_ok());
    }
    assert_eq!(fake.counts(&FIVE), [1, 1, 1, 1, 1]);
}

#[test]
fn another_credential_is_not_stopped() {
    let guard = AuthGuard::new();
    let fake = FakeBmcs::default();
    fake.refuse("bmc-1", ErrorKind::AuthFailed);
    assert!(guarded_login(&guard, &fake, "profile:lab", "bmc-1").is_err());
    assert!(guarded_login(&guard, &fake, "profile:lab", "bmc-2").is_err());
    assert!(guarded_login(&guard, &fake, "profile:prod", "bmc-3").is_ok());
    assert!(guarded_login(&guard, &fake, "bmc:bmc-4", "bmc-4").is_ok());
    assert_eq!(fake.counts(&FIVE), [1, 0, 1, 1, 0]);
}

#[test]
fn only_authentication_failures_trip() {
    for kind in ErrorKind::ALL {
        let guard = AuthGuard::new();
        let fake = FakeBmcs::default();
        fake.refuse("bmc-1", kind);
        assert!(guarded_login(&guard, &fake, "k", "bmc-1").is_err());
        let second = guarded_login(&guard, &fake, "k", "bmc-2");
        let expect_stop = matches!(kind, ErrorKind::AuthFailed | ErrorKind::LockedOut);
        assert_eq!(second.is_err(), expect_stop, "{kind:?}");
        assert_eq!(fake.count("bmc-2"), usize::from(!expect_stop), "{kind:?}");
        assert_eq!(guard.tripped("k").is_some(), expect_stop, "{kind:?}");
        assert_eq!(
            guard.blocked_for("bmc-1").is_some(),
            expect_stop,
            "{kind:?}"
        );
    }
}

#[test]
fn a_refusing_bmc_gets_a_countdown_on_the_injected_clock() {
    let clock = Arc::new(ManualClock::new());
    let guard = AuthGuard::with_clock(clock.clone());
    let fake = FakeBmcs::default();
    fake.refuse("bmc-1", ErrorKind::AuthFailed);
    assert!(guarded_login(&guard, &fake, "k", "bmc-1").is_err());
    assert_eq!(guard.blocked_for("bmc-1"), Some(DEFAULT_BLOCK));
    assert_eq!(DEFAULT_BLOCK, Duration::from_secs(60));
    assert_eq!(guard.blocked_for("bmc-2"), None);

    // Re-arming the credential does not shorten the BMC's countdown: the BMC
    // is still counting failed logins. Another credential is refused too.
    guard.rearm("k");
    fake.accept("bmc-1");
    clock.advance(Duration::from_secs(59));
    for key in ["k", "other"] {
        assert_eq!(
            guard.permit_bmc(key, "bmc-1").unwrap_err(),
            Blocked::Countdown {
                bmc_id: "bmc-1".into(),
                remaining: Duration::from_secs(1),
            }
        );
        assert!(guarded_login(&guard, &fake, key, "bmc-1").is_err());
    }
    assert_eq!(fake.count("bmc-1"), 1, "no login during the countdown");
    // Other BMCs are free with the re-armed key.
    assert!(guarded_login(&guard, &fake, "k", "bmc-2").is_ok());

    clock.advance(Duration::from_secs(1));
    assert_eq!(guard.blocked_for("bmc-1"), None);
    assert!(guarded_login(&guard, &fake, "k", "bmc-1").is_ok());
    assert_eq!(fake.count("bmc-1"), 2);
}

#[test]
fn the_countdown_length_can_be_given_per_call() {
    let clock = Arc::new(ManualClock::new());
    let guard = AuthGuard::with_clock(clock.clone());
    let refused: Result<(), Error> = Err(Error::new(ErrorKind::LockedOut, "blocked"));
    guard.report_bmc("k", "bmc-1", &refused, Some(Duration::from_secs(300)));
    assert_eq!(guard.blocked_for("bmc-1"), Some(Duration::from_secs(300)));
    // A later, shorter report does not shorten it.
    clock.advance(Duration::from_secs(100));
    guard.report_bmc("k2", "bmc-1", &refused, Some(Duration::from_secs(10)));
    assert_eq!(guard.blocked_for("bmc-1"), Some(Duration::from_secs(200)));
    clock.advance(Duration::from_secs(200));
    assert_eq!(guard.blocked_for("bmc-1"), None);
    // The keys stay stopped: time does not re-arm a credential.
    assert_eq!(guard.tripped_keys(), ["k", "k2"]);
    clock.advance(Duration::from_secs(86_400));
    assert!(guard.permit("k").is_err());
    guard.forget_bmc("bmc-1");
}

#[test]
fn the_guard_is_shared_between_threads() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Arc::new(FakeBmcs::default());
    fake.refuse("bmc-0", ErrorKind::AuthFailed);
    // One thread trips the key ...
    {
        let (guard, fake) = (guard.clone(), fake.clone());
        std::thread::spawn(move || {
            let _ = guarded_login(&guard, &fake, "k", "bmc-0");
        })
        .join()
        .unwrap();
    }
    // ... and no login from any other thread gets through afterwards.
    let threads: Vec<_> = (1..=16)
        .map(|n| {
            let (guard, fake) = (guard.clone(), fake.clone());
            std::thread::spawn(move || {
                let bmc = format!("bmc-{n}");
                for _ in 0..100 {
                    assert!(guarded_login(&guard, &fake, "k", &bmc).is_err());
                    assert!(guarded_login(&guard, &fake, "free", &bmc).is_ok());
                }
                (fake.count(&bmc), bmc)
            })
        })
        .collect();
    for t in threads {
        let (count, bmc) = t.join().unwrap();
        // 100 logins with the free key, none with the stopped one.
        assert_eq!(count, 100, "{bmc}");
    }
}
