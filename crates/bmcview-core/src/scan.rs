//! Subnet discovery: which addresses of a range the user typed are BMCs.
//!
//! The rails are part of the design, not options:
//!
//! * A scan needs a [`ScanRange`], and the only way to get one is
//!   [`ScanRange::parse`] on text. There is no default range, no "local
//!   subnet", no way to build one from a network interface.
//! * A range holds at most [`MAX_ADDRESSES`] addresses.
//! * One TCP connection to the HTTPS port per address, at most
//!   [`MAX_IN_FLIGHT`] addresses in work at once and at most
//!   [`MAX_PER_SECOND`] new addresses per second. A caller can ask for less,
//!   never for more.
//! * Only an address that accepts the connection is asked anything more: the
//!   drivers' unauthenticated `probe`, in registry order, one at a time.
//!   This module has no access to any credential and calls nothing else of a
//!   driver.
//! * The handshake pins nothing: certificates are held in a throw-away store
//!   for the duration of one address and never reach the user's pins.
//! * One scan per call. Nothing here repeats or schedules a scan.
//! * The audit log gets the range and the address count before the first
//!   packet leaves; a scan that cannot be logged does not start.
//!
//! The result is a list for the user to review. Nothing is saved.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{Error, Registry, Target};
use tokio::sync::mpsc;

use crate::audit::{AuditLog, Event, Open};
use crate::fleet::{self, Dialer};
use crate::guard::AuthGuard;
use crate::jobs::{CancelToken, Done, JobOptions, JobRunner, JobTarget, Outcome};
use crate::tofu::{self, PinStore, PinTrust, Verdict};

/// Most addresses one scan may cover.
pub const MAX_ADDRESSES: usize = 4096;
/// Most addresses in work at once.
pub const MAX_IN_FLIGHT: usize = 16;
/// Most new connections per second.
pub const MAX_PER_SECOND: u32 = 50;
/// How long an address gets to accept the connection, and then to finish
/// the TLS handshake.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long one driver's probe may take.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    #[error("no range given")]
    Empty,
    #[error("not an address range: {0}")]
    Invalid(String),
    #[error("the range ends before it starts")]
    Backwards,
    #[error("the range is too large; a scan covers at most {MAX_ADDRESSES} addresses")]
    TooLarge {
        /// `None` = more than fits in a number.
        count: Option<u128>,
    },
}

/// A range of addresses as the user typed it. Never larger than
/// [`MAX_ADDRESSES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRange {
    typed: String,
    first: u128,
    count: usize,
    v6: bool,
}

fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

fn parse_address(text: &str) -> Result<IpAddr, RangeError> {
    text.trim()
        .parse()
        .map_err(|_| RangeError::Invalid(text.trim().to_owned()))
}

impl ScanRange {
    /// Reads `192.0.2.0/24`, `192.0.2.10-192.0.2.40` (hyphen or en dash),
    /// `192.0.2.10-40` or a single address; IPv6 likewise. An IPv4 block of
    /// `/30` or larger is scanned without its network and broadcast address.
    /// Host names are not ranges.
    pub fn parse(typed: &str) -> Result<Self, RangeError> {
        let text = typed.trim();
        if text.is_empty() {
            return Err(RangeError::Empty);
        }
        let (first, last) = if let Some((address, prefix)) = text.split_once('/') {
            Self::block(address, prefix)?
        } else if let Some((from, to)) = text.split_once(['-', '\u{2013}']) {
            let first = parse_address(from)?;
            let to = to.trim();
            let last = match (first, to.parse::<u8>()) {
                // "192.0.2.10-40": the last octet only.
                (IpAddr::V4(a), Ok(octet)) if !to.is_empty() => {
                    let [x, y, z, _] = a.octets();
                    IpAddr::V4(Ipv4Addr::new(x, y, z, octet))
                }
                _ => parse_address(to)?,
            };
            if first.is_ipv4() != last.is_ipv4() {
                return Err(RangeError::Invalid(text.to_owned()));
            }
            (first, last)
        } else {
            let one = parse_address(text)?;
            (one, one)
        };
        let (low, high) = (number(first), number(last));
        if high < low {
            return Err(RangeError::Backwards);
        }
        let count = (high - low).checked_add(1);
        match count {
            Some(n) if n <= MAX_ADDRESSES as u128 => Ok(Self {
                typed: text.to_owned(),
                first: low,
                count: n as usize,
                v6: first.is_ipv6(),
            }),
            _ => Err(RangeError::TooLarge { count }),
        }
    }

    fn block(address: &str, prefix: &str) -> Result<(IpAddr, IpAddr), RangeError> {
        let invalid = || RangeError::Invalid(format!("{}/{}", address.trim(), prefix.trim()));
        let address = parse_address(address)?;
        let prefix: u32 = prefix.trim().parse().map_err(|_| invalid())?;
        match address {
            IpAddr::V4(a) => {
                if prefix > 32 {
                    return Err(invalid());
                }
                let host_bits = 32 - prefix;
                let mask = if host_bits == 32 {
                    u32::MAX
                } else {
                    (1u32 << host_bits) - 1
                };
                let network = u32::from(a) & !mask;
                let (mut first, mut last) = (network, network | mask);
                if host_bits >= 2 {
                    first += 1;
                    last -= 1;
                }
                Ok((
                    IpAddr::V4(Ipv4Addr::from(first)),
                    IpAddr::V4(Ipv4Addr::from(last)),
                ))
            }
            IpAddr::V6(a) => {
                if prefix > 128 {
                    return Err(invalid());
                }
                let host_bits = 128 - prefix;
                let mask = if host_bits == 128 {
                    u128::MAX
                } else {
                    (1u128 << host_bits) - 1
                };
                let network = u128::from(a) & !mask;
                Ok((
                    IpAddr::V6(Ipv6Addr::from(network)),
                    IpAddr::V6(Ipv6Addr::from(network | mask)),
                ))
            }
        }
    }

    /// The text the range was read from (trimmed).
    pub fn typed(&self) -> &str {
        &self.typed
    }

    /// How many addresses the scan will try.
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn first(&self) -> IpAddr {
        self.address(0)
    }

    pub fn last(&self) -> IpAddr {
        self.address(self.count - 1)
    }

    fn address(&self, index: usize) -> IpAddr {
        let n = self.first + index as u128;
        if self.v6 {
            IpAddr::V6(Ipv6Addr::from(n))
        } else {
            IpAddr::V4(Ipv4Addr::from(n as u32))
        }
    }

    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        (0..self.count).map(|i| self.address(i))
    }
}

/// How a scan may be slowed down. The limits are ceilings: larger values are
/// cut back to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    /// The HTTPS port tried on every address.
    pub port: u16,
    pub in_flight: usize,
    pub per_second: u32,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            port: 443,
            in_flight: MAX_IN_FLIGHT,
            per_second: MAX_PER_SECOND,
        }
    }
}

impl ScanOptions {
    fn in_flight(&self) -> usize {
        self.in_flight.clamp(1, MAX_IN_FLIGHT)
    }

    /// Least time between two new connections.
    fn spacing(&self) -> Duration {
        Duration::from_secs(1) / self.per_second.clamp(1, MAX_PER_SECOND)
    }
}

/// A saved BMC, to mark an address as "already saved".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub bmc_id: String,
    pub host: String,
    pub port: u16,
}

/// An address that accepted the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanHit {
    pub address: IpAddr,
    pub port: u16,
    /// SHA-256 fingerprint of the certificate it presented. `None` = the
    /// port is open but did not complete a TLS handshake; such an address is
    /// not probed.
    pub fingerprint: Option<String>,
    /// `Descriptor::id` of the driver whose probe claimed it.
    pub driver: Option<String>,
    pub variant: Option<String>,
    /// What the BMC says about itself without a login.
    pub firmware: Option<String>,
    /// Id of the saved BMC with this address and port.
    pub saved: Option<String>,
}

/// What a scan reports while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEvent {
    /// `done` of `total` addresses are finished.
    Checked {
        done: usize,
        total: usize,
    },
    Found(ScanHit),
}

/// The review list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// The range as typed.
    pub range: String,
    pub port: u16,
    /// Addresses in the range.
    pub total: usize,
    /// Addresses tried (less than `total` after a cancel).
    pub tried: usize,
    /// Addresses that accepted the connection, in address order.
    pub hits: Vec<ScanHit>,
    pub cancelled: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The scan was not started: nothing was sent.
    #[error("the scan was not started because it could not be logged: {0}")]
    Audit(#[from] crate::audit::AuditError),
}

/// Runs scans. Holds no credentials and no access to the user's pins.
pub struct Scanner {
    dialer: Arc<dyn Dialer>,
    registry: Registry,
    audit: Arc<AuditLog>,
    runner: JobRunner,
}

impl Scanner {
    pub fn new(dialer: Arc<dyn Dialer>, registry: Registry, audit: Arc<AuditLog>) -> Self {
        Self {
            dialer,
            registry,
            audit,
            // No target of a scan carries a credential key, so this guard is
            // never consulted; the runner just needs one.
            runner: JobRunner::new(Arc::new(AuthGuard::new())),
        }
    }

    /// Scans `range` once.
    pub async fn scan(
        &self,
        range: &ScanRange,
        options: ScanOptions,
        known: &[Known],
        cancel: CancelToken,
        events: Option<mpsc::UnboundedSender<ScanEvent>>,
    ) -> Result<ScanReport, ScanError> {
        let total = range.count();
        let port = options.port;
        self.audit.append(
            Event::of(Open::Scan, None)
                .param("range", range.typed())
                .param("count", total)
                .param("port", port)
                .param("phase", "start")
                .ok(),
        )?;

        let targets: Vec<JobTarget> = range
            .addresses()
            .map(|address| JobTarget {
                bmc_id: address.to_string(),
                label: address.to_string(),
                key: None,
            })
            .collect();
        let job = JobOptions {
            concurrency: options.in_flight(),
            stagger: options.spacing(),
            canary: false,
            halt_on_failure: false,
            block: None,
        };
        let known: Arc<Vec<(IpAddr, u16, String)>> = Arc::new(
            known
                .iter()
                .filter_map(|k| Some((k.host.parse().ok()?, k.port, k.bmc_id.clone())))
                .collect(),
        );
        let hits: Arc<Mutex<Vec<ScanHit>>> = Arc::default();
        let done = Arc::new(AtomicUsize::new(0));
        let (dialer, registry) = (self.dialer.clone(), self.registry.clone());
        let collected = hits.clone();
        let results = self
            .runner
            .run(targets, job, cancel, None, move |target| {
                let (dialer, registry, known) = (dialer.clone(), registry.clone(), known.clone());
                let (collected, done, events) = (collected.clone(), done.clone(), events.clone());
                async move {
                    let hit = look(dialer.as_ref(), &registry, &target.bmc_id, port).await;
                    let hit = hit.map(|mut hit| {
                        hit.saved = known
                            .iter()
                            .find(|(address, p, _)| *address == hit.address && *p == port)
                            .map(|(_, _, id)| id.clone());
                        hit
                    });
                    if let Some(hit) = &hit {
                        collected
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(hit.clone());
                    }
                    if let Some(events) = &events {
                        if let Some(hit) = hit {
                            let _ = events.send(ScanEvent::Found(hit));
                        }
                        let _ = events.send(ScanEvent::Checked {
                            done: done.fetch_add(1, Ordering::SeqCst) + 1,
                            total,
                        });
                    }
                    Ok::<_, Error>(Done::Done)
                }
            })
            .await;

        let tried = results
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::Ok))
            .count();
        let cancelled = results
            .iter()
            .any(|r| matches!(r.outcome, Outcome::Cancelled));
        let mut hits = std::mem::take(&mut *hits.lock().unwrap_or_else(|e| e.into_inner()));
        hits.sort_by_key(|hit| hit.address);
        let identified = hits.iter().filter(|h| h.driver.is_some()).count();
        // The scan has happened; a failure to write the closing line must
        // not hide its result.
        if let Err(e) = self.audit.append(
            Event::of(Open::Scan, None)
                .param("range", range.typed())
                .param("count", total)
                .param("port", port)
                .param("phase", "end")
                .param("tried", tried)
                .param("answered", hits.len())
                .param("identified", identified)
                .param("cancelled", cancelled)
                .ok(),
        ) {
            tracing::warn!("scan result not written to the audit log: {e}");
        }
        Ok(ScanReport {
            range: range.typed().to_owned(),
            port,
            total,
            tried,
            hits,
            cancelled,
        })
    }
}

/// Everything a scan does with one address.
async fn look(
    dialer: &dyn Dialer,
    registry: &Registry,
    address: &str,
    port: u16,
) -> Option<ScanHit> {
    let ip: IpAddr = address.parse().ok()?;
    // A store of its own per address: what the address presents is accepted
    // for the probes that follow and forgotten with them.
    let pins = Arc::new(PinStore::in_memory());
    let target = Target::new(address, port, Arc::new(PinTrust(pins.clone())));
    let stream = fleet::connect(dialer, &target, CONNECT_TIMEOUT)
        .await
        .ok()?;
    let mut hit = ScanHit {
        address: ip,
        port,
        fingerprint: None,
        driver: None,
        variant: None,
        firmware: None,
        saved: None,
    };
    let fingerprint = match fleet::handshake(stream, pins.clone(), &target, CONNECT_TIMEOUT).await {
        Ok(found) => match found.verdict {
            Verdict::NewCertificate { fingerprint } | Verdict::Trusted { fingerprint } => {
                fingerprint
            }
            Verdict::CertificateChanged { presented, .. } => presented,
        },
        Err(_) => return Some(hit),
    };
    if pins
        .trust(&tofu::endpoint(address, port), &fingerprint)
        .is_err()
    {
        return Some(hit);
    }
    hit.fingerprint = Some(fingerprint);
    for driver in registry.iter() {
        let probe = tokio::time::timeout(PROBE_TIMEOUT, driver.probe(&target)).await;
        if let Ok(Ok(Some(probe))) = probe {
            hit.driver = Some(driver.descriptor().id.to_owned());
            hit.variant = Some(probe.variant);
            hit.firmware = probe.firmware;
            break;
        }
    }
    Some(hit)
}
