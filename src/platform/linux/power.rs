// ── The Linux power table ───────────────────────────────────────────────────
//
// The target has one state, `wait`: the runtime thread blocks in the wait
// set's `ppoll` (`linux::wait`) until a source fires, the core is rung (the
// wake `eventfd`), or the wake time comes.
//
// The wake time is a window. The `ppoll` timeout is its earliest end, and
// the thread's timer slack (`PR_SET_TIMERSLACK`, set only when the width
// changes) lets Linux coalesce the wake anywhere up to its latest. One
// `timerfd` on `CLOCK_BOOTTIME`, armed absolute at the latest end, rides in
// the wait set: a host that suspends the node past the latest wakes it the
// moment it resumes, where a monotonic timeout would wait out the rest.
//
// The time the host took while the node waited is `ΔBOOTTIME − ΔMONOTONIC`
// across the wait: the kernel clock (monotonic) does not count it. A gap of
// a second or more, beyond ten slacks, is reported as an imposed wake.

use crate::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use crate::kernel::power::{Entry, Woke, Woken};

/// The `CLOCK_BOOTTIME` timer in the wait set; -1 until the first sleep
/// creates it, or when it could not be.
static TIMER_FD: AtomicI32 = AtomicI32::new(-1);
/// The thread's timer slack as last set, ns; 0 before the first set.
static SLACK_NS: AtomicU64 = AtomicU64::new(0);

/// The least gap reported as imposed, µs.
const IMPOSED_FLOOR_US: u64 = 1_000_000;

fn clock_us(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writes a live local.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ts.tv_nsec as u64 / 1000)
}

/// The boot-time timer, created on first use.
fn timer_fd() -> i32 {
    let fd = TIMER_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        return fd;
    }
    // SAFETY: plain syscall with constant flags; the descriptor lives for the
    // process.
    let fd = unsafe {
        libc::timerfd_create(libc::CLOCK_BOOTTIME, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC)
    };
    if fd >= 0 {
        TIMER_FD.store(fd, Ordering::Relaxed);
    }
    fd
}

/// Arm the timer at boot time `at_us` (absolute), or disarm it.
fn arm(fd: i32, at_us: Option<u64>) {
    let at = at_us.unwrap_or(0);
    let spec = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        // All zero disarms; an armed time is never zero (boot time is not).
        it_value: libc::timespec {
            tv_sec: (at / 1_000_000) as libc::time_t,
            tv_nsec: ((at % 1_000_000) * 1000) as libc::c_long,
        },
    };
    // SAFETY: `spec` is live for the call; the descriptor is ours.
    unsafe { libc::timerfd_settime(fd, libc::TFD_TIMER_ABSTIME, &spec, core::ptr::null_mut()) };
}

/// Let Linux coalesce the wake up to `slack_us` late; set only on change.
fn set_slack(slack_us: u32) {
    let ns = u64::from(slack_us).saturating_mul(1000).max(1);
    if SLACK_NS.swap(ns, Ordering::Relaxed) != ns {
        // SAFETY: plain prctl on the calling thread.
        unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, ns as libc::c_ulong, 0, 0, 0) };
    }
}

/// The kernel clock the wake times are on, µs.
pub fn now_us() -> u64 {
    super::hal::linux_now_micros()
}

/// `hal::Power::enter`: wait in `wait` until a source fires, the core is
/// rung, or the entry's wake time.
pub fn enter(_core: usize, entry: &Entry, rung: &AtomicU32) -> Woken {
    if rung.load(Ordering::SeqCst) != 0 {
        return Woke::Rung.not_entered();
    }
    waited(entry, rung).in_state(entry.state)
}

/// The wait of [`enter`], once it has looked at `rung`.
fn waited(entry: &Entry, _rung: &AtomicU32) -> Woke {
    let now = now_us();
    let boot0 = clock_us(libc::CLOCK_BOOTTIME);
    let mono0 = clock_us(libc::CLOCK_MONOTONIC);
    let fd = timer_fd();
    let timeout = entry.wake_at.map(|at| {
        let latest = at.saturating_sub(now);
        let earliest = latest.saturating_sub(u64::from(entry.slack_us));
        std::time::Duration::from_micros(earliest)
    });
    if fd >= 0 {
        arm(
            fd,
            entry
                .wake_at
                .map(|at| boot0.saturating_add(at.saturating_sub(now)).max(1)),
        );
    }
    set_slack(entry.slack_us);
    let woken = super::wait::wait(timeout, fd);
    let gap_us = clock_us(libc::CLOCK_BOOTTIME)
        .saturating_sub(boot0)
        .saturating_sub(clock_us(libc::CLOCK_MONOTONIC).saturating_sub(mono0));
    if gap_us >= IMPOSED_FLOOR_US.max(u64::from(entry.slack_us).saturating_mul(10)) {
        return Woke::Imposed { gap_us };
    }
    if woken.source.is_some() || woken.plan_changed {
        return Woke::Source {
            module: woken.source,
        };
    }
    if woken.rung {
        return Woke::Rung;
    }
    match entry.wake_at {
        Some(at) if woken.timer || now_us() >= at.saturating_sub(u64::from(entry.slack_us)) => {
            Woke::Deadline
        }
        _ => Woke::Early,
    }
}

/// `hal::Power::ring`: the wake `eventfd`. Async-signal-safe.
pub fn ring(_core: usize) {
    super::wait::wake();
}
