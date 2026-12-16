//! A port on loopback that refuses connections for as long as the test
//! program runs.
//!
//! Binding port 0, reading the number and letting it go is not that: with
//! many tests in one program, each starting servers of its own, the number
//! is handed to the next server that asks, and the test that wanted "nothing
//! listens here" then talks to another test's server.
//!
//! Keeping the port bound without listening is not that either: Linux
//! refuses a connection to such a port at once, a BSD kernel (macOS) drops
//! the attempt without an answer and the client waits for its own limit.
//!
//! So the numbers come from below the range any of the three systems hands
//! out for port 0 (32768 and up on Linux, 49152 and up on macOS and
//! Windows), each given out once per program. Nothing is bound there, so
//! every system refuses.

use std::net::TcpListener;
use std::sync::atomic::{AtomicU16, Ordering};

const FIRST: u16 = 11000;
const LAST: u16 = 30999;

static NEXT: AtomicU16 = AtomicU16::new(0);

/// A loopback port nothing listens on, and no test server will be given.
pub fn vacant_port() -> u16 {
    // Where a program starts depends on its process id, so two programs
    // running side by side seldom look at the same numbers. If they do, no
    // harm: neither listens there.
    let start = (std::process::id() % 2000) as u16 * 10;
    for _ in 0..=(LAST - FIRST) {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + (start.wrapping_add(n)) % (LAST - FIRST + 1);
        // Free on both loopback addresses right now, which a bind proves;
        // something else on this machine may live in this range.
        let v6 = match TcpListener::bind(("::1", port)) {
            Ok(_) => true,
            Err(e) => e.kind() != std::io::ErrorKind::AddrInUse,
        };
        if v6 && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no vacant port on loopback");
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test: the second half binds ports in this very range, which a
    // test running beside it would be handed as vacant a moment earlier.
    #[test]
    fn a_vacant_port_refuses_is_given_once_and_is_not_one_in_use() {
        let port = vacant_port();
        assert!((FIRST..=LAST).contains(&port));
        let e = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}");
        let more: Vec<u16> = (0..200).map(|_| vacant_port()).collect();
        assert!(!more.contains(&port));
        let mut unique = more.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), more.len());

        // Take the next numbers ourselves; none of them may come out.
        let last = *more.last().unwrap();
        let held: Vec<(u16, TcpListener)> = (last + 1..=last.saturating_add(20).min(LAST))
            .filter_map(|p| Some((p, TcpListener::bind(("127.0.0.1", p)).ok()?)))
            .collect();
        let got: Vec<u16> = (0..20).map(|_| vacant_port()).collect();
        for (port, _) in &held {
            assert!(!got.contains(port), "{port} is in use");
        }
    }
}
