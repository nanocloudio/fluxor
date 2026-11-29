//! The clock a runtime and its providers share: `CLOCK_MONOTONIC`, in
//! microseconds. The runtime's own time is measured from an origin on it,
//! which it tells every provider (`clock_origin_us`), so a provider states
//! times the runtime's modules read as their own.

/// `CLOCK_MONOTONIC` now, in microseconds.
pub fn monotonic_us() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a writable timespec; CLOCK_MONOTONIC always exists on
    // Linux, so the call cannot fail with a valid pointer.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000 + (ts.tv_nsec as u64) / 1_000
}
