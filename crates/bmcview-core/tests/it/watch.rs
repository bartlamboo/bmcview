//! Watches, on tokio's paused clock against a fake BMC that records every
//! login, every look (with its instant) and every logout. Those records and
//! what the notifier received are the artefact.

use crate::fleetkit;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::guard::AuthGuard;
use bmcview_core::tofu::{self, PinStore};
use bmcview_core::watch::{
    INTERVAL, LIMIT, MAX_WATCHES, Notification, Notifier, PowerProbe, ReachProbe, VideoProbe,
    WatchError, WatchFor, WatchProbe, WatchSpec, WatchState, Watches,
};
use bmcview_driver_api::{
    Capabilities, ConsoleBackend, Credentials, Descriptor, Driver, EndReason, Error, ErrorKind,
    Input, Monitor, Phase, PowerState, Probe, Target, async_trait,
};
use fleetkit::{FakeHost, Identity, Net, PASSWORD, creds, eventually, target};
use tokio::time::Instant;

/// What the fake BMC answers to one look at the power state.
#[derive(Clone)]
enum Look {
    Is(PowerState),
    Fails(ErrorKind),
    /// Never answers.
    Hangs,
}

/// The BMC's side of the story.
#[derive(Default)]
struct Bmc {
    /// Answers to the looks, in order; the last one repeats.
    script: Mutex<Vec<Look>>,
    /// `Some`: the login fails with this.
    refuses: Mutex<Option<ErrorKind>>,
    logins: AtomicUsize,
    logouts: AtomicUsize,
    looks: Mutex<Vec<Instant>>,
}

impl Bmc {
    fn new(script: &[Look]) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script.to_vec()),
            ..Self::default()
        })
    }

    fn logins(&self) -> usize {
        self.logins.load(Ordering::SeqCst)
    }

    fn logouts(&self) -> usize {
        self.logouts.load(Ordering::SeqCst)
    }

    fn looks(&self) -> Vec<Instant> {
        self.looks.lock().unwrap().clone()
    }
}

struct Session(Arc<Bmc>);

#[async_trait]
impl Monitor for Session {
    async fn power(&mut self) -> Result<PowerState, Error> {
        let look = {
            let mut looks = self.0.looks.lock().unwrap();
            looks.push(Instant::now());
            let script = self.0.script.lock().unwrap();
            script[(looks.len() - 1).min(script.len() - 1)].clone()
        };
        match look {
            Look::Is(state) => Ok(state),
            Look::Fails(kind) => Err(Error::new(kind, "scripted")),
            Look::Hangs => std::future::pending().await,
        }
    }

    async fn close(self: Box<Self>) {
        self.0.logouts.fetch_add(1, Ordering::SeqCst);
    }
}

/// A driver whose `open_monitor` is the login on the fake BMC.
struct FakeDriver {
    descriptor: Descriptor,
    bmc: Arc<Bmc>,
}

impl FakeDriver {
    fn new(bmc: &Arc<Bmc>) -> Arc<Self> {
        Arc::new(Self {
            descriptor: Descriptor {
                id: "fake",
                name: "fake",
                badge: "fake",
                icon: None,
                default_port: 443,
                variants: &[],
                capabilities: Capabilities::NONE,
            },
            bmc: bmc.clone(),
        })
    }
}

#[async_trait]
impl Driver for FakeDriver {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, _: &Target) -> Result<Option<Probe>, Error> {
        Ok(None)
    }

    async fn open_monitor(
        &self,
        _: &Target,
        creds: &Credentials,
    ) -> Result<Box<dyn Monitor>, Error> {
        self.bmc.logins.fetch_add(1, Ordering::SeqCst);
        assert_eq!(creds.password(), PASSWORD);
        if let Some(kind) = *self.bmc.refuses.lock().unwrap() {
            return Err(Error::new(kind, "login refused"));
        }
        Ok(Box::new(Session(self.bmc.clone())))
    }
}

#[derive(Default)]
struct Bell(Mutex<Vec<Notification>>);

impl Notifier for Bell {
    fn notify(&self, notification: &Notification) {
        self.0.lock().unwrap().push(notification.clone());
    }
}

impl Bell {
    fn rung(&self) -> Vec<Notification> {
        self.0.lock().unwrap().clone()
    }
}

struct Bench {
    bell: Arc<Bell>,
    watches: Watches,
    changes: Arc<AtomicUsize>,
}

fn bench() -> Bench {
    let bell = Arc::new(Bell::default());
    let changes = Arc::new(AtomicUsize::new(0));
    let counter = changes.clone();
    let watches =
        Watches::new(Arc::new(AuthGuard::new()), bell.clone()).on_change(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
    Bench {
        bell,
        watches,
        changes,
    }
}

fn spec(id: &str) -> WatchSpec {
    WatchSpec {
        bmc_id: id.to_owned(),
        bmc_name: format!("rack {id}"),
        what: WatchFor::PowerOn,
        key: Some("profile-a".into()),
    }
}

impl Bench {
    /// Starts a power watch on `bmc` the way the application does: the open
    /// closure logs in through the driver.
    fn watch_power(&self, id: &str, bmc: &Arc<Bmc>) -> Result<(), WatchError> {
        let driver = FakeDriver::new(bmc);
        let pins = Arc::new(PinStore::in_memory());
        let target = target("192.0.2.30", &pins);
        self.watches.start(spec(id), move || async move {
            let monitor = driver.open_monitor(&target, &creds()).await?;
            Ok(Box::new(PowerProbe(monitor)) as Box<dyn WatchProbe>)
        })
    }

    fn state(&self, id: &str) -> WatchState {
        self.watches.get(id).expect("the watch is listed").state
    }
}

const HOUR: Duration = Duration::from_secs(3600);

fn off() -> Look {
    Look::Is(PowerState::Off)
}

/// The gaps between consecutive looks.
fn gaps(looks: &[Instant]) -> Vec<Duration> {
    looks.windows(2).map(|w| w[1] - w[0]).collect()
}

#[tokio::test(start_paused = true)]
async fn power_on_is_told_exactly_once_over_one_session() {
    let b = bench();
    let bmc = Bmc::new(&[off(), off(), off(), Look::Is(PowerState::On)]);
    let began = Instant::now();
    b.watch_power("b1", &bmc).unwrap();
    assert_eq!(b.state("b1"), WatchState::Opening);

    tokio::time::sleep(Duration::from_secs(45)).await;
    assert_eq!(
        b.state("b1"),
        WatchState::Waiting {
            checks: 2,
            last_error: None
        }
    );
    assert_eq!(b.watches.get("b1").unwrap().ends_at, Some(began + LIMIT));
    assert_eq!(b.bell.rung(), []);

    tokio::time::sleep(HOUR).await;
    assert_eq!(b.state("b1"), WatchState::Fired);
    assert_eq!(
        b.bell.rung(),
        [Notification {
            bmc_id: "b1".into(),
            bmc_name: "rack b1".into(),
            what: WatchFor::PowerOn,
        }]
    );
    // The BMC: one login, four looks 30 s apart, one logout, and then
    // nothing more, although the host stays on.
    assert_eq!(bmc.logins(), 1);
    let looks = bmc.looks();
    assert_eq!(looks.len(), 4);
    assert_eq!(looks[0], began);
    assert_eq!(gaps(&looks), [INTERVAL; 3]);
    assert_eq!(bmc.logouts(), 1);
    tokio::time::sleep(HOUR).await;
    assert_eq!((bmc.logins(), bmc.looks().len(), bmc.logouts()), (1, 4, 1));
    assert_eq!(b.bell.rung().len(), 1);
    assert!(b.changes.load(Ordering::SeqCst) >= 5);
}

#[tokio::test(start_paused = true)]
async fn a_watch_stops_itself_after_thirty_minutes() {
    assert_eq!(INTERVAL, Duration::from_secs(30));
    assert_eq!(LIMIT, Duration::from_secs(1800));
    let b = bench();
    let bmc = Bmc::new(&[off()]);
    b.watch_power("b1", &bmc).unwrap();

    tokio::time::sleep(LIMIT - Duration::from_secs(1)).await;
    assert_eq!(
        b.state("b1"),
        WatchState::Waiting {
            checks: 60,
            last_error: None
        }
    );
    assert_eq!(bmc.logouts(), 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(b.state("b1"), WatchState::Expired);

    let looks = bmc.looks();
    assert_eq!(looks.len(), 61);
    assert_eq!(*looks.last().unwrap() - looks[0], LIMIT);
    assert!(gaps(&looks).iter().all(|gap| *gap == INTERVAL));
    assert_eq!((bmc.logins(), bmc.logouts()), (1, 1));
    assert_eq!(b.bell.rung(), []);
    // And it stays stopped.
    tokio::time::sleep(HOUR * 3).await;
    assert_eq!((bmc.logins(), bmc.looks().len(), bmc.logouts()), (1, 61, 1));
}

#[tokio::test(start_paused = true)]
async fn a_bmc_that_stops_answering_cannot_keep_a_watch_alive() {
    let b = bench();
    let bmc = Bmc::new(&[Look::Hangs]);
    let began = Instant::now();
    b.watch_power("b1", &bmc).unwrap();
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert_eq!(
        b.state("b1"),
        WatchState::Waiting {
            checks: 1,
            last_error: Some(ErrorKind::Timeout)
        }
    );
    tokio::time::sleep(HOUR).await;
    assert_eq!(b.state("b1"), WatchState::Expired);
    let looks = bmc.looks();
    // The last look starts within the limit; it is given up one interval
    // later at the latest.
    assert!(*looks.last().unwrap() - began <= LIMIT);
    assert!(gaps(&looks).iter().all(|gap| *gap >= INTERVAL));
    assert_eq!((bmc.logins(), bmc.logouts()), (1, 1));
    assert_eq!(b.bell.rung(), []);
}

#[tokio::test(start_paused = true)]
async fn a_lost_session_ends_the_watch_without_a_second_login() {
    let b = bench();
    let bmc = Bmc::new(&[
        off(),
        // A restarting BMC: worth waiting for.
        Look::Fails(ErrorKind::Unreachable),
        Look::Fails(ErrorKind::Timeout),
        off(),
        // The session is gone.
        Look::Fails(ErrorKind::AuthFailed),
        Look::Is(PowerState::On),
    ]);
    b.watch_power("b1", &bmc).unwrap();
    tokio::time::sleep(Duration::from_secs(75)).await;
    assert_eq!(
        b.state("b1"),
        WatchState::Waiting {
            checks: 3,
            last_error: Some(ErrorKind::Timeout)
        }
    );
    tokio::time::sleep(HOUR).await;
    assert_eq!(
        b.state("b1"),
        WatchState::Failed {
            kind: ErrorKind::AuthFailed,
            detail: "scripted".into()
        }
    );
    assert_eq!(bmc.looks().len(), 5);
    assert_eq!(bmc.logins(), 1, "the watch logged in again");
    assert_eq!(bmc.logouts(), 1);
    assert_eq!(b.bell.rung(), []);
}

#[tokio::test(start_paused = true)]
async fn a_refused_login_is_tried_once_and_stops_the_credential() {
    let b = bench();
    let bmc = Bmc::new(&[Look::Is(PowerState::On)]);
    *bmc.refuses.lock().unwrap() = Some(ErrorKind::AuthFailed);
    b.watch_power("b1", &bmc).unwrap();
    tokio::time::sleep(HOUR).await;
    assert!(matches!(
        b.state("b1"),
        WatchState::Failed {
            kind: ErrorKind::AuthFailed,
            ..
        }
    ));
    assert_eq!((bmc.logins(), bmc.looks().len()), (1, 0));

    // The same credential on another BMC: the guard refuses, no login.
    let next = Bmc::new(&[Look::Is(PowerState::On)]);
    b.watch_power("b2", &next).unwrap();
    // And on the same BMC again.
    assert!(b.watches.dismiss("b1"));
    b.watch_power("b1", &bmc).unwrap();
    tokio::time::sleep(HOUR).await;
    assert!(
        matches!(b.state("b2"), WatchState::Refused(_)),
        "{:?}",
        b.state("b2")
    );
    assert!(matches!(b.state("b1"), WatchState::Refused(_)));
    assert_eq!((next.logins(), next.looks().len()), (0, 0));
    assert_eq!(bmc.logins(), 1);
    assert_eq!(b.bell.rung(), []);
    assert!(!format!("{:?}", b.watches.snapshot()).contains(PASSWORD));
}

#[tokio::test(start_paused = true)]
async fn cancel_logs_out_and_stops_looking() {
    let b = bench();
    let bmc = Bmc::new(&[off()]);
    b.watch_power("b1", &bmc).unwrap();
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert!(!b.watches.dismiss("b1"), "a running watch was dismissed");
    b.watches.cancel("b1");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(b.state("b1"), WatchState::Cancelled);
    assert_eq!((bmc.logins(), bmc.looks().len(), bmc.logouts()), (1, 2, 1));
    tokio::time::sleep(HOUR).await;
    assert_eq!((bmc.logins(), bmc.looks().len(), bmc.logouts()), (1, 2, 1));
    assert_eq!(b.bell.rung(), []);
    assert!(b.watches.dismiss("b1"));
    assert_eq!(b.watches.get("b1"), None);
}

#[tokio::test(start_paused = true)]
async fn one_watch_per_bmc_and_eight_in_all() {
    assert_eq!(MAX_WATCHES, 8);
    let b = bench();
    let bmcs: Vec<Arc<Bmc>> = (0..10).map(|_| Bmc::new(&[off()])).collect();
    for (i, bmc) in bmcs.iter().take(8).enumerate() {
        b.watch_power(&format!("b{i}"), bmc).unwrap();
    }
    assert_eq!(
        b.watch_power("b3", &bmcs[3]),
        Err(WatchError::AlreadyWatching)
    );
    assert_eq!(b.watch_power("b8", &bmcs[8]), Err(WatchError::TooMany));
    tokio::time::sleep(Duration::from_secs(10)).await;
    // The refused ones never reached their BMC.
    assert_eq!(bmcs[3].logins(), 1);
    assert_eq!(bmcs[8].logins(), 0);
    assert_eq!(b.watches.snapshot().len(), 8);

    b.watches.cancel("b0");
    tokio::time::sleep(Duration::from_secs(1)).await;
    // A finished watch frees its place, also before it is dismissed.
    b.watch_power("b8", &bmcs[8]).unwrap();
    b.watch_power("b0", &bmcs[0]).unwrap_err();
    tokio::time::sleep(HOUR).await;
    assert!(b.watches.snapshot().iter().all(|w| w.state.is_final()));
    for bmc in &bmcs[..9] {
        assert_eq!((bmc.logins(), bmc.logouts()), (1, 1));
    }
    assert_eq!(bmcs[9].logins(), 0);
}

#[tokio::test(start_paused = true)]
async fn video_watch_holds_one_console_and_leaves_it() {
    let b = bench();
    let opened = Arc::new(AtomicUsize::new(0));
    let left = Arc::new(AtomicUsize::new(0));
    let (opens, leaves) = (opened.clone(), left.clone());
    let mut spec = spec("b1");
    spec.what = WatchFor::Video;
    b.watches
        .start(spec, move || async move {
            opens.fetch_add(1, Ordering::SeqCst);
            let console = ConsoleBackend::spawn(move |mut backend| async move {
                backend.emit(bmcview_driver_api::Event::Phase(Phase::WaitingForVideo));
                tokio::time::sleep(Duration::from_secs(70)).await;
                backend.emit(bmcview_driver_api::Event::Phase(Phase::Live));
                while let Some(input) = backend.input.recv().await {
                    if matches!(input, Input::Leave) {
                        leaves.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
                EndReason::Left
            });
            Ok(Box::new(VideoProbe(console)) as Box<dyn WatchProbe>)
        })
        .unwrap();
    tokio::time::sleep(Duration::from_secs(80)).await;
    assert_eq!(
        b.state("b1"),
        WatchState::Waiting {
            checks: 3,
            last_error: None
        }
    );
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(b.state("b1"), WatchState::Fired);
    assert_eq!(b.bell.rung().len(), 1);
    assert_eq!(b.bell.rung()[0].what, WatchFor::Video);
    assert_eq!(
        (opened.load(Ordering::SeqCst), left.load(Ordering::SeqCst)),
        (1, 1)
    );
}

/// The watch that needs no login, against a real (loopback) TLS server: a
/// handshake per look and nothing else.
#[tokio::test]
async fn reachable_watch_is_a_handshake_without_a_request() {
    let b = bench();
    let net = Net::new();
    let pins = Arc::new(PinStore::in_memory());
    let host = FakeHost::start(&Identity::new()).await;
    net.map("192.0.2.31", host.port);
    pins.trust(&tofu::endpoint("192.0.2.31", 443), &host.fingerprint)
        .unwrap();
    let probe = ReachProbe {
        dialer: net.clone(),
        pins: pins.clone(),
        target: target("192.0.2.31", &pins),
    };
    let spec = WatchSpec {
        bmc_id: "b1".into(),
        bmc_name: "rack b1".into(),
        what: WatchFor::Reachable,
        key: None,
    };
    b.watches
        .start(spec, move || async move {
            Ok(Box::new(probe) as Box<dyn WatchProbe>)
        })
        .unwrap();
    eventually("the watch fires", || b.state("b1") == WatchState::Fired).await;
    assert_eq!(b.bell.rung().len(), 1);
    assert_eq!(b.bell.rung()[0].what, WatchFor::Reachable);
    assert_eq!(host.settled().await.len(), 0);
    assert_eq!((host.accepts(), host.handshakes()), (1, 1));
    assert_eq!(net.dials_to("192.0.2.31"), 1);
}
