//! The subnet scan against a fake subnet: made-up addresses that a test
//! dialer maps to TLS servers on loopback ports (or to nothing). What the
//! dialer and the servers recorded is the artefact. No test here can reach
//! an address other than 127.0.0.1.

use crate::fleetkit;

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::audit::{Action, AuditLog, Filter};
use bmcview_core::jobs::CancelToken;
use bmcview_core::scan::{
    Known, MAX_ADDRESSES, MAX_IN_FLIGHT, MAX_PER_SECOND, RangeError, ScanError, ScanEvent,
    ScanOptions, ScanRange, Scanner,
};
use bmcview_driver_api::Registry;
use fleetkit::{EVERYTHING, FakeHost, Gauge, HostOptions, Identity, Net, TestDriver};
use tokio::sync::mpsc;

fn count(typed: &str) -> usize {
    ScanRange::parse(typed).unwrap().count()
}

#[test]
fn a_range_is_only_what_was_typed() {
    assert_eq!(ScanRange::parse(""), Err(RangeError::Empty));
    assert_eq!(ScanRange::parse("  \t"), Err(RangeError::Empty));

    let block = ScanRange::parse(" 192.0.2.0/24 ").unwrap();
    assert_eq!(block.typed(), "192.0.2.0/24");
    assert_eq!(block.count(), 254);
    assert_eq!(block.first().to_string(), "192.0.2.1");
    assert_eq!(block.last().to_string(), "192.0.2.254");
    // The address in a block may be any address of it.
    assert_eq!(
        ScanRange::parse("192.0.2.77/24").unwrap().first(),
        block.first()
    );
    assert_eq!(count("192.0.2.4/30"), 2);
    assert_eq!(count("192.0.2.4/31"), 2);
    assert_eq!(count("192.0.2.4/32"), 1);
    assert_eq!(count("192.0.2.9"), 1);

    let span = ScanRange::parse("192.0.2.10-192.0.2.12").unwrap();
    let all: Vec<String> = span.addresses().map(|a| a.to_string()).collect();
    assert_eq!(all, ["192.0.2.10", "192.0.2.11", "192.0.2.12"]);
    assert_eq!(count("192.0.2.10 \u{2013} 192.0.2.12"), 3);
    assert_eq!(count("192.0.2.10-40"), 31);
    assert_eq!(count("2001:db8::10-2001:db8::1f"), 16);
    assert_eq!(count("2001:db8::/124"), 16);

    assert_eq!(
        ScanRange::parse("192.0.2.40-192.0.2.10"),
        Err(RangeError::Backwards)
    );
    for bad in [
        "bmc.example",
        "192.0.2.0/33",
        "192.0.2.0/x",
        "192.0.2.1-2001:db8::1",
        "192.0.2",
        "192.0.2.1-",
        "/24",
        "2001:db8::/129",
    ] {
        assert!(
            matches!(ScanRange::parse(bad), Err(RangeError::Invalid(_))),
            "{bad:?} must not be a range: {:?}",
            ScanRange::parse(bad)
        );
    }
}

#[test]
fn a_range_never_holds_more_than_the_cap() {
    assert_eq!(MAX_ADDRESSES, 4096);
    // Exactly the cap is the largest range there is.
    assert_eq!(count("198.18.0.0-198.18.15.255"), 4096);
    assert_eq!(count("198.18.0.0/20"), 4094);
    assert_eq!(count("2001:db8::/116"), 4096);
    // One more is refused, as are the ranges people type by mistake.
    for (too_large, expected) in [
        ("198.18.0.0-198.18.16.0", Some(4097)),
        ("198.18.0.0/19", Some(8190)),
        ("10.0.0.0/8", Some(16_777_214)),
        ("0.0.0.0/0", Some(4_294_967_294)),
        ("2001:db8::/115", Some(8192)),
        ("2001:db8::/64", Some(1 << 64)),
        ("::/0", None),
    ] {
        assert_eq!(
            ScanRange::parse(too_large),
            Err(RangeError::TooLarge { count: expected }),
            "{too_large}"
        );
    }
}

struct Bench {
    net: Arc<Net>,
    scanner: Scanner,
    audit: Arc<AuditLog>,
    alpha: Arc<TestDriver>,
    beta: Arc<TestDriver>,
    _dir: tempfile::TempDir,
}

fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(AuditLog::new(&dir.path().join("audit.jsonl")));
    let net = Net::new();
    let alpha = Arc::new(TestDriver::new("alpha", net.clone(), EVERYTHING));
    let beta = Arc::new(TestDriver::new("beta", net.clone(), EVERYTHING));
    let mut registry = Registry::new();
    registry.register(alpha.clone());
    registry.register(beta.clone());
    Bench {
        scanner: Scanner::new(net.clone(), registry, audit.clone()),
        net,
        audit,
        alpha,
        beta,
        _dir: dir,
    }
}

/// The addresses the dialer was asked for, in the order of the dials.
fn dialled(net: &Net) -> Vec<String> {
    net.dials().into_iter().map(|d| d.host).collect()
}

/// Nothing answers in this subnet, so on the paused clock the instants the
/// dialer recorded are exactly the instants the scan chose.
#[tokio::test(start_paused = true)]
async fn at_most_fifty_new_connections_per_second_whatever_is_asked() {
    let b = bench();
    let range = ScanRange::parse("198.18.0.0-198.18.15.255").unwrap();
    assert_eq!(range.count(), MAX_ADDRESSES);
    let greedy = ScanOptions {
        port: 443,
        in_flight: 100_000,
        per_second: 1_000_000,
    };
    let began = tokio::time::Instant::now();
    let report = b
        .scanner
        .scan(&range, greedy, &[], CancelToken::new(), None)
        .await
        .unwrap();
    let took = began.elapsed();

    let dials = b.net.dials();
    assert_eq!(dials.len(), 4096);
    assert_eq!(report.tried, 4096);
    assert!(report.hits.is_empty());
    // One connection per address: every address once, none outside the range.
    let mut hosts = dialled(&b.net);
    hosts.sort();
    let mut expected: Vec<String> = range.addresses().map(|a| a.to_string()).collect();
    expected.sort();
    assert_eq!(hosts, expected);
    assert!(dials.iter().all(|d| d.port == 443));

    // The rate: any 51 consecutive connections span at least a second.
    let mut at: Vec<_> = dials.iter().map(|d| d.at).collect();
    at.sort();
    let per_second = MAX_PER_SECOND as usize;
    assert_eq!(per_second, 50);
    for (i, pair) in at.windows(per_second + 1).enumerate() {
        let span = pair[per_second] - pair[0];
        assert!(
            span >= Duration::from_secs(1),
            "connections {i}..={} within {span:?}",
            i + per_second
        );
    }
    // So the largest scan there is takes about 82 seconds, not less.
    assert!(took >= Duration::from_millis(81_900), "took {took:?}");
    // No driver was asked anything: nothing accepted a connection.
    assert!(b.alpha.calls().is_empty() && b.beta.calls().is_empty());
    assert!(b.net.driver_dials().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_caller_can_only_slow_a_scan_down() {
    let b = bench();
    let range = ScanRange::parse("198.18.0.1-198.18.0.21").unwrap();
    let slow = ScanOptions {
        port: 8443,
        in_flight: 1,
        per_second: 2,
    };
    b.scanner
        .scan(&range, slow, &[], CancelToken::new(), None)
        .await
        .unwrap();
    let dials = b.net.dials();
    assert_eq!(dials.len(), 21);
    assert!(dials.iter().all(|d| d.port == 8443));
    let mut at: Vec<_> = dials.iter().map(|d| d.at).collect();
    at.sort();
    for pair in at.windows(2) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(500));
    }
}

/// Every host holds its connection for a while before it answers, far longer
/// than the scan needs to start all of them: only the in-flight cap can keep
/// connections from piling up.
#[tokio::test]
async fn at_most_sixteen_addresses_in_work_at_once() {
    assert_eq!(MAX_IN_FLIGHT, 16);
    let b = bench();
    let identity = Identity::new();
    let gauge = Arc::new(Gauge::default());
    let mut hosts = Vec::new();
    for i in 0..33 {
        let options = HostOptions {
            hold: Duration::from_millis(1000),
            gauge: Some(gauge.clone()),
            tls: true,
        };
        let host = FakeHost::start_with(&identity, options).await;
        host.handle(id_page("alpha 1"));
        b.net.map(&format!("198.18.0.{}", i + 1), host.port);
        hosts.push(host);
    }
    let range = ScanRange::parse("198.18.0.1-198.18.0.33").unwrap();
    let greedy = ScanOptions {
        port: 443,
        in_flight: 1000,
        per_second: 50,
    };
    let report = b
        .scanner
        .scan(&range, greedy, &[], CancelToken::new(), None)
        .await
        .unwrap();
    assert_eq!(report.hits.len(), 33);
    // Without the cap all 33 would be held together after 0.7 s.
    assert!(
        report
            .hits
            .iter()
            .all(|h| h.driver.as_deref() == Some("alpha"))
    );
    assert_eq!(gauge.max(), 16);
}

fn id_page(body: &'static str) -> impl Fn(&fleetkit::Seen) -> (u16, String) + Send + Sync {
    move |seen| match seen.path.as_str() {
        "/id" => (200, body.to_owned()),
        _ => (404, String::new()),
    }
}

#[tokio::test]
async fn a_scan_only_connects_and_probes_and_never_logs_in() {
    let b = bench();
    let identity = Identity::new();
    let first = FakeHost::start(&identity).await;
    first.handle(id_page("alpha 1.2.3"));
    let second_gauge = Arc::new(Gauge::default());
    let second = FakeHost::start_with(
        &Identity::new(),
        HostOptions {
            hold: Duration::from_millis(60),
            gauge: Some(second_gauge.clone()),
            tls: true,
        },
    )
    .await;
    second.handle(id_page("beta 9"));
    let stranger = FakeHost::start(&Identity::new()).await;
    let no_tls = FakeHost::start_with(
        &identity,
        HostOptions {
            tls: false,
            ..HostOptions::default()
        },
    )
    .await;
    b.net.map("192.0.2.3", first.port);
    b.net.map("192.0.2.5", second.port);
    b.net.map("192.0.2.8", stranger.port);
    b.net.map("192.0.2.9", no_tls.port);
    b.net.map("192.0.2.12", fleetkit::closed_port().await);

    let known = [
        Known {
            bmc_id: "saved-1".into(),
            host: "192.0.2.3".into(),
            port: 443,
        },
        // Same address, other port: a different BMC.
        Known {
            bmc_id: "saved-2".into(),
            host: "192.0.2.5".into(),
            port: 8443,
        },
    ];
    let range = ScanRange::parse("192.0.2.0/28").unwrap();
    assert_eq!(range.count(), 14);
    let (events, mut seen_events) = mpsc::unbounded_channel();
    let report = b
        .scanner
        .scan(
            &range,
            ScanOptions::default(),
            &known,
            CancelToken::new(),
            Some(events),
        )
        .await
        .unwrap();

    // The review list.
    assert_eq!(
        (report.total, report.tried, report.cancelled),
        (14, 14, false)
    );
    let hits = &report.hits;
    let addresses: Vec<String> = hits.iter().map(|h| h.address.to_string()).collect();
    assert_eq!(
        addresses,
        ["192.0.2.3", "192.0.2.5", "192.0.2.8", "192.0.2.9"]
    );
    assert_eq!(hits[0].driver.as_deref(), Some("alpha"));
    assert_eq!(hits[0].variant.as_deref(), Some("v1"));
    assert_eq!(hits[0].firmware.as_deref(), Some("1.2.3"));
    assert_eq!(
        hits[0].fingerprint.as_deref(),
        Some(first.fingerprint.as_str())
    );
    assert_eq!(hits[0].saved.as_deref(), Some("saved-1"));
    assert_eq!(hits[1].driver.as_deref(), Some("beta"));
    assert_eq!(hits[1].firmware.as_deref(), Some("9"));
    assert_eq!(hits[1].saved, None);
    assert_eq!(
        (hits[2].driver.clone(), hits[2].fingerprint.clone()),
        (None, Some(stranger.fingerprint.clone()))
    );
    assert_eq!(
        (hits[3].driver.clone(), hits[3].fingerprint.clone()),
        (None, None)
    );

    // What the scan itself did on the wire: one connection per address.
    assert_eq!(b.net.dials().len(), 14);
    for address in range.addresses() {
        assert_eq!(b.net.dials_to(&address.to_string()), 1, "{address}");
    }

    // What reached the servers. Only the unauthenticated identification
    // request, never a login path, never a credential of any kind.
    let mut total_requests = 0;
    for (name, host) in [
        ("first", &first),
        ("second", &second),
        ("stranger", &stranger),
        ("no_tls", &no_tls),
    ] {
        for request in host.settled().await {
            total_requests += 1;
            assert_eq!(
                (request.method.as_str(), request.path.as_str()),
                ("GET", "/id"),
                "{name}"
            );
            for forbidden in [
                "authorization",
                "cookie",
                "x-auth-token",
                "proxy-authorization",
            ] {
                assert_eq!(request.header(forbidden), None, "{name}: {forbidden}");
            }
        }
    }
    // First driver claims: the second is not asked. Otherwise each driver
    // asks once, one after the other. A port without TLS is asked nothing.
    assert_eq!(first.requests().len(), 1);
    assert_eq!(second.requests().len(), 2);
    assert_eq!(second_gauge.max(), 1, "probes of one address overlap");
    assert_eq!(stranger.requests().len(), 2);
    assert_eq!(no_tls.requests().len(), 0);
    assert_eq!(total_requests, 5);
    // TCP connections: the scan's own plus one per probe, nothing else.
    assert_eq!(
        (
            first.accepts(),
            second.accepts(),
            stranger.accepts(),
            no_tls.accepts()
        ),
        (2, 3, 3, 1)
    );
    // Of all a driver can do, only `probe` was called.
    assert_eq!(b.alpha.calls(), ["probe"; 3]);
    assert_eq!(b.beta.calls(), ["probe"; 2]);
    // The drivers connected only to addresses that had accepted the scan's
    // connection and completed TLS.
    let mut probed = b.net.driver_dials();
    probed.sort();
    assert_eq!(
        probed,
        [
            "192.0.2.3",
            "192.0.2.5",
            "192.0.2.5",
            "192.0.2.8",
            "192.0.2.8"
        ]
    );

    // Progress for the UI.
    let mut found = Vec::new();
    let mut last_checked = None;
    while let Ok(event) = seen_events.try_recv() {
        match event {
            ScanEvent::Found(hit) => found.push(hit),
            ScanEvent::Checked { done, total } => {
                assert_eq!(total, 14);
                last_checked = last_checked.max(Some(done));
            }
        }
    }
    found.sort_by_key(|h| h.address);
    assert_eq!(&found, hits);
    assert_eq!(last_checked, Some(14));

    // The audit log: range and count, at the start and at the end.
    let entries = b.audit.read(&Filter::default()).unwrap().entries;
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        assert_eq!(entry.action, Action::Scan);
        assert!(entry.is_ok() && entry.bmc.is_none());
        assert_eq!(entry.params["range"], "192.0.2.0/28");
        assert_eq!(entry.params["count"], 14);
        assert_eq!(entry.params["port"], 443);
    }
    assert_eq!(entries[0].params["phase"], "start");
    assert_eq!(entries[1].params["phase"], "end");
    assert_eq!(entries[1].params["tried"], 14);
    assert_eq!(entries[1].params["answered"], 4);
    assert_eq!(entries[1].params["identified"], 2);
}

/// The audit line comes first: when it cannot be written, not one
/// connection is made.
#[tokio::test]
async fn a_scan_that_cannot_be_logged_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the log file should be: cannot be appended to.
    let audit = Arc::new(AuditLog::new(dir.path()));
    let net = Net::new();
    let host = FakeHost::start(&Identity::new()).await;
    net.map("192.0.2.1", host.port);
    let driver = Arc::new(TestDriver::new("alpha", net.clone(), EVERYTHING));
    let mut registry = Registry::new();
    registry.register(driver.clone());
    let scanner = Scanner::new(net.clone(), registry, audit);
    let range = ScanRange::parse("192.0.2.1-192.0.2.4").unwrap();
    let result = scanner
        .scan(
            &range,
            ScanOptions::default(),
            &[],
            CancelToken::new(),
            None,
        )
        .await;
    assert!(matches!(result, Err(ScanError::Audit(_))), "{result:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(net.dials().len(), 0);
    assert_eq!(host.accepts(), 0);
    assert!(driver.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_scan_stops_connecting() {
    let b = bench();
    let range = ScanRange::parse("198.18.0.0-198.18.3.231").unwrap();
    assert_eq!(range.count(), 1000);
    let cancel = CancelToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(990)).await;
        stop.cancel();
    });
    let report = b
        .scanner
        .scan(&range, ScanOptions::default(), &[], cancel, None)
        .await
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.total, 1000);
    // 50 per second for just under a second.
    assert_eq!(report.tried, 50);
    assert_eq!(b.net.dials().len(), 50);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(b.net.dials().len(), 50, "connections after the cancel");
    let entries = b.audit.read(&Filter::default()).unwrap().entries;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].params["tried"], 50);
    assert_eq!(entries[1].params["cancelled"], true);
    assert_eq!(entries[1].params["count"], 1000);
}
