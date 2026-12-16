//! A clock a test can make run faster.
//!
//! Some tests have to sit out a time limit of the product: a BMC that says
//! nothing, a session that is not given back. Run on the real clock such a
//! test takes as long as the limit, and the slowest of them sets how long the
//! whole test run takes. Shortening the limits for tests would test other
//! numbers than the ones that ship.
//!
//! [`fast_clock`] leaves the limits alone and makes the *clock of the test's
//! runtime* run a fixed number of times faster instead. Everything that
//! measures with `tokio::time` (sleeps, timeouts, `Instant`) sees the fast
//! clock, so a limit of 45 s still shows as 45 s to the product and to an
//! assertion on the time taken; network traffic to the fake keeps its real
//! speed.
//!
//! Tokio's own paused clock is no use here: it jumps to the next timer
//! whenever the runtime has nothing to do, also while an answer is on its
//! way over a real socket, so every request times out at once.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The speed for a test that sits out a time limit of the product: an answer
/// of a fake on the same machine keeps a tenth of every limit in real time,
/// which is hundreds of milliseconds for the shortest ones.
pub const FAST: u32 = 10;

/// While this lives, the clock of the runtime it was made on runs fast.
/// Dropping it puts the real clock back.
pub struct FastClock {
    stop: Arc<AtomicBool>,
}

/// Makes `tokio::time` on this runtime run `speed` times faster than the
/// real clock, until the returned value is dropped.
///
/// For a `current_thread` runtime (what `#[tokio::test]` makes). Every real
/// delay is stretched by the same factor as seen by the product, so keep
/// `speed` low enough that an answer from a fake on the same machine still
/// comes well inside the product's shortest limit.
///
/// # Panics
///
/// When the clock of this runtime is already paused.
#[must_use = "the clock is fast only while this value lives"]
pub fn fast_clock(speed: u32) -> FastClock {
    tokio::time::pause();
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Duration>();
    // A blocking task that is running keeps a paused clock from jumping to
    // the next timer by itself; this one also reports the real time passed.
    let stopped = stop.clone();
    tokio::task::spawn_blocking(move || {
        let mut last = Instant::now();
        while !stopped.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
            let now = Instant::now();
            if tx.send(now - last).is_err() {
                break;
            }
            last = now;
        }
    });
    let stopped = stop.clone();
    tokio::spawn(async move {
        while let Some(real) = rx.recv().await {
            if stopped.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::advance(real * speed).await;
        }
    });
    FastClock { stop }
}

impl Drop for FastClock {
    fn drop(&mut self) {
        if !self.stop.swap(true, Ordering::SeqCst) && !std::thread::panicking() {
            tokio::time::resume();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The proof that the clock is fast and still a clock: a long sleep ends
    /// early on the real clock, takes its full time on tokio's, and the real
    /// clock is back afterwards.
    #[tokio::test]
    async fn a_fast_clock_shortens_the_wait_and_keeps_the_measure() {
        let real = Instant::now();
        let seen = tokio::time::Instant::now();
        let clock = fast_clock(50);
        tokio::time::sleep(Duration::from_secs(20)).await;
        let (real_took, seen_took) = (real.elapsed(), seen.elapsed());
        assert!(real_took < Duration::from_secs(5), "{real_took:?}");
        assert!(real_took >= Duration::from_millis(300), "{real_took:?}");
        assert!(
            seen_took >= Duration::from_secs(20) && seen_took < Duration::from_secs(30),
            "{seen_took:?}"
        );
        drop(clock);
        let real = Instant::now();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(real.elapsed() >= Duration::from_millis(290));
    }

    /// What tokio's paused clock gets wrong and this one must not: a limit
    /// that is not reached does not fire while an answer is on its way. The
    /// peer is a thread of its own that takes real time to answer, as a BMC
    /// does.
    #[tokio::test]
    async fn an_answer_that_takes_real_time_beats_a_limit_that_is_not_reached() {
        use std::io::{Read, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut byte = [0u8; 1];
            for _ in 0..5 {
                peer.read_exact(&mut byte).unwrap();
                std::thread::sleep(Duration::from_millis(40));
                peer.write_all(&byte).unwrap();
            }
        });
        let _clock = fast_clock(10);
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut byte = [7u8; 1];
        for _ in 0..5 {
            let turn = async {
                tcp.write_all(&byte).await.unwrap();
                tcp.read_exact(&mut byte).await.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(4), turn)
                .await
                .expect("answered within the limit");
        }
        peer.join().unwrap();
    }
}
