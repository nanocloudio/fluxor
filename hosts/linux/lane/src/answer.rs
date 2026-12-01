//! The Linux boundary of Fluxor's answers: a host `errno` becomes a
//! registered answer (the ABI registry's `[[answer]]` table) here, and
//! nowhere else.
//!
//! A Fluxor status is the registry's number for a meaning; a Linux `errno`
//! is the host's. Most share a value, some do not (the host's
//! `EINPROGRESS` is 115, the registry's 36; the host's 36 is
//! `ENAMETOOLONG`), and most host values have no row at all. So every
//! place in the runtime and the providers that answers with what the host
//! said goes through [`answer_of`] (or [`answer_of_io`], [`last_answer`]):
//!
//! - a host value with a registered row of the same meaning answers that
//!   row (host `EINVAL` is `INVALID`, host `EAGAIN` is `RETRY`, …);
//! - a few host values answer the row of their meaning: `EMFILE` is
//!   `TOO_MANY_OPEN` (the open table is full), `ENOTSOCK` is `BAD_HANDLE`
//!   (the wrong kind of handle for the op), `EAFNOSUPPORT` is `WRONG_MODE`
//!   (not available in this mode), `ENAMETOOLONG` is `TOO_BIG` (an
//!   argument larger than allowed), `EHOSTUNREACH` is `UNREACHABLE` (no
//!   route); `EWOULDBLOCK` and `EOPNOTSUPP` are `EAGAIN` and `ENOTSUP` by
//!   value on Linux, so `RETRY` and `WRONG_MODE`;
//! - anything else is `FAILED`, logged with the host's number. `EPERM`
//!   among them: the host refusing the provider's own process a privilege
//!   is the provider's failure, not a refusal of the caller's grant, which
//!   `DENIED` answers.
//!
//! Host-internal control flow (retry on `EINTR`, a missing entry that is
//! not a failure) reads the host's value with [`host_errno_of`] or
//! [`last_host_errno`] and never answers it: a host value is negated into
//! a status only by [`answer_of`].

use fluxor_abi::answer;

/// The registered answer for host `errno` `host` (positive, as the C
/// library and `raw_os_error` give it; `0` is `OK`). An unregistered value
/// is `FAILED`, logged with its number.
pub fn answer_of(host: i32) -> i32 {
    let a = registered(host);
    if a == answer::FAILED {
        crate::warn!("host errno {host} has no Fluxor answer; answering FAILED");
    }
    a
}

/// [`answer_of`] without the log line, for a caller that must not log
/// (between `fork` and `exec`) or that logs the value itself.
pub const fn registered(host: i32) -> i32 {
    match host {
        0 => answer::OK,
        libc::EACCES => answer::DENIED,
        libc::EFAULT => answer::BAD_ADDRESS,
        libc::ENXIO => answer::NO_UNIT,
        libc::EBADF | libc::ENOTSOCK => answer::BAD_HANDLE,
        libc::EIO => answer::IO_FAILED,
        libc::EAGAIN => answer::RETRY,
        libc::ENOMEM => answer::NO_MEMORY,
        libc::ENOSPC => answer::NO_SPACE,
        libc::EROFS => answer::READ_ONLY,
        libc::E2BIG | libc::ENAMETOOLONG => answer::TOO_BIG,
        libc::EEXIST => answer::EXISTS,
        libc::EISDIR => answer::IS_DIRECTORY,
        libc::ENOTDIR => answer::NOT_DIRECTORY,
        libc::ENFILE | libc::EMFILE => answer::TOO_MANY_OPEN,
        libc::EXDEV => answer::CROSS_DEVICE,
        libc::ENOTEMPTY => answer::NOT_EMPTY,
        libc::ESRCH => answer::NO_SUBJECT,
        libc::EBUSY => answer::BUSY,
        libc::ENODEV => answer::NO_DEVICE,
        libc::ENOEXEC => answer::NOT_EXECUTABLE,
        libc::EINVAL => answer::INVALID,
        libc::EINPROGRESS => answer::IN_PROGRESS,
        libc::ENOSYS => answer::UNKNOWN_OP,
        libc::ENOENT => answer::NOT_FOUND,
        libc::ERANGE => answer::SHORT_BUFFER,
        libc::EOVERFLOW => answer::OVERFLOW,
        libc::ENOTSUP | libc::EAFNOSUPPORT => answer::WRONG_MODE,
        libc::EMSGSIZE => answer::MESSAGE_TOO_LONG,
        libc::EADDRINUSE => answer::ADDRESS_IN_USE,
        libc::EADDRNOTAVAIL => answer::ADDRESS_UNAVAILABLE,
        libc::ENETUNREACH | libc::EHOSTUNREACH => answer::UNREACHABLE,
        libc::ENOBUFS => answer::NO_BUFFERS,
        libc::ENOTCONN => answer::NOT_CONNECTED,
        libc::ETIMEDOUT => answer::TIMED_OUT,
        libc::ECONNREFUSED => answer::REFUSED,
        _ => answer::FAILED,
    }
}

/// The answer for `e`: its host `errno`, or `IO_FAILED` for an error the host
/// did not number (one std made).
pub fn answer_of_io(e: &std::io::Error) -> i32 {
    e.raw_os_error().map_or(answer::IO_FAILED, answer_of)
}

/// The answer for this thread's last host error.
pub fn last_answer() -> i32 {
    answer_of(last_host_errno())
}

/// The host's own `errno` of `e`, for host-internal control flow; never
/// an answer.
pub fn host_errno_of(e: &std::io::Error) -> Option<i32> {
    e.raw_os_error()
}

/// This thread's last host `errno`, for host-internal control flow and for
/// a child between `fork` and `exec` to relay to its parent, which
/// answers it with [`answer_of`]. Async-signal-safe: it reads `errno`
/// alone.
pub fn last_host_errno() -> i32 {
    // SAFETY: `__errno_location` returns this thread's errno slot, live
    // for the thread's life.
    unsafe { *libc::__errno_location() }
}
