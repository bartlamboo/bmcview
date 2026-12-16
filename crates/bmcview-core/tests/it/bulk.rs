//! Bulk actions against a driver that only counts: what the bulk layer
//! itself refuses, apart from any driver's own checks.

use std::sync::{Arc, Mutex};

use bmcview_core::bulk::{
    self, BulkAction, BulkPlan, BulkPower, BulkSettings, BulkTarget, MediaShelf,
};
use bmcview_core::guard::AuthGuard;
use bmcview_core::jobs::{CancelToken, JobRunner, Outcome};
use bmcview_core::tofu::{PinStore, PinTrust};
use bmcview_driver_api::{
    BootState, BootTarget, Capabilities, Credentials, Descriptor, Driver, Error, ErrorKind,
    Indicator, Media, MediaRequest, PowerAction, PowerState, RemoteUrl, SystemInfo, Target,
    async_trait,
};

static ALL: Descriptor = Descriptor {
    id: "counting",
    name: "Counting",
    badge: "CNT",
    icon: None,
    default_port: 443,
    variants: &[],
    capabilities: Capabilities {
        system_info: true,
        power_control: true,
        virtual_media: true,
        boot_override: true,
        indicator: true,
        ..Capabilities::NONE
    },
};

static NOTHING: Descriptor = Descriptor {
    id: "bare",
    name: "Bare",
    badge: "BARE",
    icon: None,
    default_port: 443,
    variants: &[],
    capabilities: Capabilities::NONE,
};

/// Says yes to everything it is asked and notes that it was asked.
struct Counting {
    descriptor: &'static Descriptor,
    offers: Vec<PowerAction>,
    calls: Mutex<Vec<String>>,
}

impl Counting {
    fn new(descriptor: &'static Descriptor, offers: &[PowerAction]) -> Arc<Self> {
        Arc::new(Self {
            descriptor,
            offers: offers.to_vec(),
            calls: Mutex::default(),
        })
    }

    fn note(&self, call: impl Into<String>) {
        self.calls.lock().unwrap().push(call.into());
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Driver for Counting {
    fn descriptor(&self) -> &Descriptor {
        self.descriptor
    }

    async fn system_info(&self, _: &Target, _: &Credentials) -> Result<SystemInfo, Error> {
        self.note("info");
        Ok(SystemInfo {
            power: PowerState::On,
            power_actions: self.offers.clone(),
            ..SystemInfo::default()
        })
    }

    async fn power(&self, _: &Target, _: &Credentials, action: PowerAction) -> Result<(), Error> {
        self.note(format!("power {action:?}"));
        Ok(())
    }

    async fn mount_iso(
        &self,
        _: &Target,
        _: &Credentials,
        _: Option<&str>,
        _: MediaRequest,
    ) -> Result<Media, Error> {
        self.note("mount");
        Err(Error::protocol("not expected"))
    }

    async fn boot_state(&self, _: &Target, _: &Credentials) -> Result<BootState, Error> {
        self.note("boot?");
        Ok(BootState {
            allowed: vec![BootTarget::Pxe],
            ..BootState::default()
        })
    }

    async fn set_boot_once(
        &self,
        _: &Target,
        _: &Credentials,
        boot: BootTarget,
    ) -> Result<(), Error> {
        self.note(format!("boot {boot:?}"));
        Ok(())
    }

    async fn indicator(&self, _: &Target, _: &Credentials) -> Result<Indicator, Error> {
        self.note("light?");
        Ok(Indicator::Off)
    }

    async fn set_indicator(&self, _: &Target, _: &Credentials, on: bool) -> Result<(), Error> {
        self.note(format!("light {on}"));
        Ok(())
    }
}

async fn run(driver: &Arc<Counting>, action: BulkAction) -> Outcome {
    let pins = Arc::new(PinStore::in_memory());
    let target = BulkTarget {
        bmc: serde_json::from_value(serde_json::json!({
            "id": "id-1", "name": "node", "host": "localhost", "driver": "counting",
        }))
        .unwrap(),
        driver: driver.clone(),
        // Never dialled: the driver only counts.
        target: Target::new("localhost", 1, Arc::new(PinTrust(pins))),
        creds: Credentials::new("user", "not-a-real-password"),
        variant: None,
    };
    let confirmed = BulkPlan::new(action, vec![target])
        .unwrap()
        .confirm(None)
        .unwrap();
    let runner = JobRunner::new(Arc::new(AuthGuard::new()));
    let report = bulk::run(
        &runner,
        confirmed,
        &BulkSettings::default(),
        Arc::new(MediaShelf::new()),
        CancelToken::new(),
        None,
    )
    .await;
    report.rows[0].outcome.clone()
}

fn kind(outcome: &Outcome) -> Option<ErrorKind> {
    match outcome {
        Outcome::Failed { kind, .. } => Some(*kind),
        _ => None,
    }
}

#[tokio::test]
async fn a_power_action_the_bmc_does_not_list_is_never_handed_to_the_driver() {
    let driver = Counting::new(&ALL, &[PowerAction::On, PowerAction::ForceOff]);
    let outcome = run(&driver, BulkAction::Power(BulkPower::GracefulRestart)).await;
    assert_eq!(kind(&outcome), Some(ErrorKind::Unsupported));
    assert_eq!(driver.calls(), ["info"]);

    // Listed: sent, once.
    let driver = Counting::new(&ALL, &[PowerAction::GracefulRestart]);
    let outcome = run(&driver, BulkAction::Power(BulkPower::GracefulRestart)).await;
    assert_eq!(outcome, Outcome::Ok);
    assert_eq!(driver.calls(), ["info", "power GracefulRestart"]);
}

#[tokio::test]
async fn a_boot_target_the_bmc_does_not_list_is_never_written() {
    let driver = Counting::new(&ALL, &[]);
    let outcome = run(&driver, BulkAction::BootOnce(BootTarget::Cd)).await;
    assert_eq!(kind(&outcome), Some(ErrorKind::Unsupported));
    assert_eq!(driver.calls(), ["boot?"]);
}

#[tokio::test]
async fn a_url_is_never_handed_to_a_driver_that_pushes_the_image() {
    let driver = Counting::new(&ALL, &[]);
    let url = RemoteUrl::parse("https://images.example.net/a.iso").unwrap();
    let outcome = run(&driver, BulkAction::MountUrl(url)).await;
    assert_eq!(kind(&outcome), Some(ErrorKind::Unsupported));
    assert_eq!(driver.calls(), Vec::<String>::new());
}

#[tokio::test]
async fn what_a_driver_cannot_do_is_not_asked_of_it() {
    for action in [
        BulkAction::Indicator(true),
        BulkAction::Power(BulkPower::On),
        BulkAction::BootOnce(BootTarget::Pxe),
        BulkAction::MountUrl(RemoteUrl::parse("https://images.example.net/a.iso").unwrap()),
    ] {
        let driver = Counting::new(&NOTHING, &[]);
        let outcome = run(&driver, action.clone()).await;
        assert_eq!(kind(&outcome), Some(ErrorKind::Unsupported), "{action:?}");
        assert_eq!(driver.calls(), Vec::<String>::new(), "{action:?}");
    }
}

#[test]
fn the_interrupt_cannot_be_written_as_a_bulk_action() {
    // `BulkAction::Power` takes a `BulkPower`; there is no value of it for
    // the interrupt, and no conversion makes one.
    assert_eq!(BulkPower::of(PowerAction::Nmi), None);
    assert!(
        BulkPower::ALL
            .iter()
            .all(|p| p.action() != PowerAction::Nmi)
    );
    assert_eq!(BulkPower::ALL.len(), PowerAction::ALL.len() - 1);
}
