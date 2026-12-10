//! The builders: the threads a CREATE's work runs on, off the lane's.
//!
//! A pool of `n` long-lived threads takes the jobs in order, each as it is
//! free, so the work of one never waits behind another's: a CREATE held up
//! by a slow filesystem or a slow id-mapped mount holds up only the builder
//! it is on. A finished job's answer goes to the receiver the pool was
//! started with, and the doorbell is rung. Every intermediate is forked
//! from a builder, and a parent-death signal fires when the thread that
//! forked its process ends, so a builder lives as long as the pool's job
//! sender does.

use std::os::fd::RawFd;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

/// Ring the eventfd `fd`.
pub fn ring(fd: RawFd) {
    let one = 1u64;
    // SAFETY: an eventfd, written its eight bytes.
    unsafe { libc::write(fd, (&raw const one).cast(), 8) };
}

/// Start `n` builders (at least one) running `work` on each job sent to
/// the answer: the job sender, and the receiver of their answers. After
/// each answer the eventfd `bell` is rung. The builders end when the
/// sender is dropped.
pub fn start<J, D>(
    n: usize,
    work: impl Fn(J) -> D + Send + Sync + 'static,
    bell: RawFd,
) -> (Sender<J>, Receiver<D>)
where
    J: Send + 'static,
    D: Send + 'static,
{
    let (jobs, rx) = channel::<J>();
    let (tx, done) = channel::<D>();
    let rx = Arc::new(Mutex::new(rx));
    let work = Arc::new(work);
    for i in 0..n.max(1) {
        let rx = Arc::clone(&rx);
        let tx = tx.clone();
        let work = Arc::clone(&work);
        std::thread::Builder::new()
            .name(format!("workload-builder-{i}"))
            .spawn(move || loop {
                // The lock is held only to take the next job, never while
                // one is built.
                let job = {
                    let rx = rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    rx.recv()
                };
                let Ok(job) = job else {
                    return;
                };
                if tx.send(work(job)).is_err() {
                    return;
                }
                ring(bell);
            })
            .expect("a builder thread starts");
    }
    (jobs, done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    fn bell() -> OwnedFd {
        // SAFETY: integer arguments.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        assert!(fd >= 0);
        // SAFETY: a descriptor just returned to us.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    /// A job's work: sleep its milliseconds, answer them.
    fn slow(ms: u64) -> u64 {
        std::thread::sleep(Duration::from_millis(ms));
        ms
    }

    /// A slow job delays no other: with builders to spare, the fast job
    /// sent after it is answered long before it.
    #[test]
    fn a_slow_job_does_not_delay_another() {
        let b = bell();
        let (jobs, done) = start(4, slow, b.as_raw_fd());
        let t = Instant::now();
        jobs.send(3000).unwrap();
        jobs.send(0).unwrap();
        jobs.send(10).unwrap();
        assert_eq!(done.recv().unwrap(), 0);
        assert_eq!(done.recv().unwrap(), 10);
        assert!(
            t.elapsed() < Duration::from_millis(1500),
            "the fast jobs waited on the slow one: {:?}",
            t.elapsed()
        );
        assert_eq!(done.recv().unwrap(), 3000);
        // The bell rings just after each answer is sent: gather the rings
        // until all three have come.
        let mut rung = 0u64;
        let deadline = Instant::now() + Duration::from_secs(2);
        while rung < 3 && Instant::now() < deadline {
            let mut n = 0u64;
            // SAFETY: the eventfd, read its eight bytes.
            if unsafe { libc::read(b.as_raw_fd(), (&raw mut n).cast(), 8) } == 8 {
                rung += n;
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(rung, 3, "rung once per answer");
    }

    /// Every builder busy, the next job waits for the first to be free:
    /// the pool is bounded.
    #[test]
    fn the_pool_is_bounded() {
        let b = bell();
        let (jobs, done) = start(2, slow, b.as_raw_fd());
        let t = Instant::now();
        // Both builders busy (400 and 1600 ms): the instant job waits for
        // the first to be free, and is done long before the second.
        for ms in [400, 1600, 0] {
            jobs.send(ms).unwrap();
        }
        assert_eq!(done.recv().unwrap(), 400);
        assert_eq!(done.recv().unwrap(), 0);
        let waited = t.elapsed();
        assert!(waited >= Duration::from_millis(400), "{waited:?}");
        assert_eq!(done.recv().unwrap(), 1600);
        // One builder is the floor.
        let (jobs, done) = start(0, slow, b.as_raw_fd());
        jobs.send(1).unwrap();
        assert_eq!(done.recv().unwrap(), 1);
    }
}
