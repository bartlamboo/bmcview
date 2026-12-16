//! The install flow against a driver that only counts: the steps the flow
//! itself decides on, apart from any one driver's own checks.

use std::sync::{Arc, Mutex};

use bmcview_core::flows::{self, InstallPlan, Restart, Step};
use bmcview_core::tofu::{PinStore, PinTrust};
use bmcview_driver_api::{
    BootState, BootTarget, Capabilities, Credentials, Descriptor, Driver, Error, ErrorKind, Media,
    MediaBackend, MediaRequest, PowerAction, PowerState, SystemInfo, Target, async_trait,
};

static DESCRIPTOR: Descriptor = Descriptor {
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
        ..Capabilities::NONE
    },
};

#[derive(Default)]
struct Counting {
    takes_urls: bool,
    /// What `boot_state` answers after the override was "set".
    reads_back: Option<BootState>,
    /// The drive is absent while the host powers on.
    drive_absent_at_power_on: bool,
    calls: Mutex<Vec<String>>,
}

impl Counting {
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
        &DESCRIPTOR
    }

    async fn system_info(&self, _: &Target, _: &Credentials) -> Result<SystemInfo, Error> {
        self.note("info");
        Ok(SystemInfo {
            power: PowerState::On,
            power_actions: PowerAction::ALL.to_vec(),
            ..SystemInfo::default()
        })
    }

    async fn power(&self, _: &Target, _: &Credentials, action: PowerAction) -> Result<(), Error> {
        self.note(format!("power {action:?}"));
        Ok(())
    }

    fn accepts_media_url(&self, _: Option<&str>) -> bool {
        self.takes_urls
    }

    async fn mount_iso(
        &self,
        _: &Target,
        _: &Credentials,
        _: Option<&str>,
        _: MediaRequest,
    ) -> Result<Media, Error> {
        self.note("mount");
        Ok(MediaBackend::spawn(|backend| async move {
            let _ = backend.stop.await;
            Ok(())
        }))
    }

    async fn boot_media_ready(
        &self,
        _: &Target,
        _: &Credentials,
        _: Option<&str>,
    ) -> Result<(), Error> {
        self.note("ready?");
        if self.drive_absent_at_power_on {
            Err(Error::new(ErrorKind::DisabledOnBmc, "auto attach"))
        } else {
            Ok(())
        }
    }

    async fn boot_state(&self, _: &Target, _: &Credentials) -> Result<BootState, Error> {
        self.note("boot?");
        self.reads_back
            .clone()
            .ok_or_else(|| Error::protocol("no answer"))
    }

    async fn set_boot_once(
        &self,
        _: &Target,
        _: &Credentials,
        boot: BootTarget,
    ) -> Result<(), Error> {
        // Says yes whatever happened: the flow must look for itself.
        self.note(format!("boot {boot:?}"));
        Ok(())
    }
}

fn target() -> Target {
    // Never dialled: the driver below only counts.
    let pins = Arc::new(PinStore::in_memory());
    Target::new("localhost", 1, Arc::new(PinTrust(pins)))
}

async fn install(driver: &Counting, restart: Restart) -> flows::InstallReport {
    flows::install_os(
        driver,
        &target(),
        &Credentials::new("user", "not-a-real-password"),
        None,
        InstallPlan {
            media: MediaRequest::url("https://images.example.net/a.iso").unwrap(),
            restart,
        },
        &|_, _| {},
    )
    .await
}

fn cd(continuous: bool) -> Option<BootState> {
    Some(BootState {
        allowed: vec![BootTarget::Cd],
        pending: Some(BootTarget::Cd),
        continuous,
        mode: None,
    })
}

#[tokio::test]
async fn the_whole_flow_in_order() {
    let driver = Counting {
        takes_urls: true,
        reads_back: cd(false),
        ..Counting::default()
    };
    let report = install(&driver, Restart::Auto).await;
    assert!(report.succeeded(), "{:?}", report.failed);
    assert_eq!(
        driver.calls(),
        [
            "ready?",
            "info",
            "mount",
            "boot Cd",
            "boot?",
            "power ForceRestart"
        ]
    );
}

#[tokio::test]
async fn an_override_that_does_not_read_back_restarts_nothing() {
    for (reads_back, what) in [
        (
            Some(BootState {
                pending: None,
                ..BootState::default()
            }),
            "nothing pending",
        ),
        (
            Some(BootState {
                pending: Some(BootTarget::Pxe),
                ..BootState::default()
            }),
            "another target",
        ),
        (cd(true), "permanent"),
        (None, "unreadable"),
    ] {
        let driver = Counting {
            takes_urls: true,
            reads_back,
            ..Counting::default()
        };
        let report = install(&driver, Restart::Auto).await;
        assert_eq!(
            report.failed.as_ref().map(|(s, _)| *s),
            Some(Step::ReadBack),
            "{what}"
        );
        assert_eq!(report.done, [Step::Check, Step::Mount, Step::BootOnce]);
        assert!(report.applied.mounted && report.applied.boot_once, "{what}");
        assert!(!report.applied.boot_once_confirmed, "{what}");
        assert_eq!(report.applied.restarted, None);
        assert!(report.media.is_some(), "the mount is the caller's to undo");
        let calls = driver.calls();
        assert_eq!(
            calls,
            ["ready?", "info", "mount", "boot Cd", "boot?"],
            "{what}"
        );
        assert!(!calls.iter().any(|c| c.starts_with("power")), "{what}");

        // Undo clears the override that may be half there, and ejects.
        let undone = flows::undo(
            &driver,
            &target(),
            &Credentials::new("user", "not-a-real-password"),
            report.applied,
            report.media,
        )
        .await;
        assert_eq!(undone.ejected, Some(Ok(())));
        assert_eq!(undone.boot_cleared, Some(Ok(())));
        assert_eq!(driver.calls().last().map(String::as_str), Some("boot None"));
        assert!(!driver.calls().iter().any(|c| c.starts_with("power")));
    }
}

/// Seen live: every step reported done and the host restarted into its
/// network boot, because the drive was not there while it powered on.
#[tokio::test]
async fn a_drive_that_is_absent_at_power_on_stops_the_flow_before_the_mount() {
    let driver = Counting {
        takes_urls: true,
        reads_back: cd(false),
        drive_absent_at_power_on: true,
        ..Counting::default()
    };
    let report = install(&driver, Restart::Auto).await;
    let (step, error) = report.failed.expect("refused");
    assert_eq!((step, error.kind), (Step::Check, ErrorKind::DisabledOnBmc));
    assert_eq!(
        driver.calls(),
        ["ready?"],
        "nothing mounted, set or restarted"
    );
    assert!(!report.applied.mounted && report.applied.restarted.is_none());
}

#[tokio::test]
async fn a_url_for_a_driver_that_pushes_the_image_is_refused_before_any_call() {
    let driver = Counting {
        takes_urls: false,
        reads_back: cd(false),
        ..Counting::default()
    };
    let report = install(&driver, Restart::Auto).await;
    let (step, error) = report.failed.expect("refused");
    assert_eq!((step, error.kind), (Step::Check, ErrorKind::Unsupported));
    assert_eq!(driver.calls(), Vec::<String>::new());
}

#[tokio::test]
async fn the_report_becomes_audit_lines_for_what_was_tried() {
    let driver = Counting {
        takes_urls: true,
        reads_back: None,
        ..Counting::default()
    };
    let report = install(&driver, Restart::Auto).await;
    let bmc: bmcview_core::config::Bmc = serde_json::from_value(serde_json::json!({
        "id": "id-1", "name": "node", "host": "localhost", "driver": "counting",
    }))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let log = bmcview_core::audit::AuditLog::with_user(&dir.path().join("a.jsonl"), "tester");
    let events = report.audit_events(&bmc, "https://images.example.net/a.iso");
    // The mount and the override; no power line for a restart never tried.
    assert_eq!(events.len(), 2);
    for e in events {
        log.append(e).unwrap();
    }
    let text = std::fs::read_to_string(log.path()).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(!text.contains("not-a-real-password"));
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["outcome"], "ok");
    assert_ne!(lines[1]["outcome"], "ok");
}
