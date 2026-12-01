//! The Linux boundary of Fluxor's answers (`fluxor_host_lane::answer`):
//! every row of the registry's `[[answer]]` table is the answer of its host
//! counterpart, every host value answers a registered row, and a host value
//! with no row answers `FAILED`.
//!
//! The rows are read from `crates/fluxor-abi/registry/registry.toml` itself,
//! so a row registered later without a host counterpart stated here fails
//! this test until it is stated.

use fluxor_host_lane::answer::{answer_of, answer_of_io, registered};

/// The `(name, value)` of every `[[answer]]` row of the registry.
fn registry_rows() -> Vec<(String, i32)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../crates/fluxor-abi/registry/registry.toml"
    );
    let text = std::fs::read_to_string(path).expect("the registry reads");
    let mut rows = Vec::new();
    let mut in_answer = false;
    let mut name: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with("[[") || (line.starts_with('[') && !line.starts_with("[[")) {
            in_answer = line == "[[answer]]";
            name = None;
            continue;
        }
        if !in_answer {
            continue;
        }
        if let Some(v) = line.strip_prefix("name") {
            name = Some(
                v.trim()
                    .trim_start_matches('=')
                    .trim()
                    .trim_matches('"')
                    .to_string(),
            );
        } else if let Some(v) = line.strip_prefix("value") {
            let value: i32 = v
                .trim()
                .trim_start_matches('=')
                .trim()
                .parse()
                .expect("a value");
            rows.push((name.take().expect("a name before its value"), value));
        }
    }
    assert!(
        rows.len() > 30,
        "the registry's answer rows were not found: {rows:?}"
    );
    rows
}

/// A row's host counterpart.
enum Host {
    /// The host `errno` that answers it by meaning.
    Errno(i32),
    /// `FAILED`: the fallback of every unregistered host value.
    Fallback,
    /// `RETAINED`: Fluxor's own, with no host counterpart.
    None,
}

/// Each row's host counterpart; `None` for a row this test does not state.
fn host_of(name: &str) -> Option<Host> {
    Some(Host::Errno(match name {
        "OK" => 0,
        "FAILED" => return Some(Host::Fallback),
        "RETAINED" => return Some(Host::None),
        "DENIED" => libc::EACCES,
        "BAD_ADDRESS" => libc::EFAULT,
        "NO_UNIT" => libc::ENXIO,
        "BAD_HANDLE" => libc::EBADF,
        "IO_FAILED" => libc::EIO,
        "RETRY" => libc::EAGAIN,
        "NO_MEMORY" => libc::ENOMEM,
        "NO_SPACE" => libc::ENOSPC,
        "READ_ONLY" => libc::EROFS,
        "TOO_BIG" => libc::E2BIG,
        "EXISTS" => libc::EEXIST,
        "IS_DIRECTORY" => libc::EISDIR,
        "NOT_DIRECTORY" => libc::ENOTDIR,
        "TOO_MANY_OPEN" => libc::ENFILE,
        "CROSS_DEVICE" => libc::EXDEV,
        "NOT_EMPTY" => libc::ENOTEMPTY,
        "NO_SUBJECT" => libc::ESRCH,
        "BUSY" => libc::EBUSY,
        "NO_DEVICE" => libc::ENODEV,
        "NOT_EXECUTABLE" => libc::ENOEXEC,
        "INVALID" => libc::EINVAL,
        "IN_PROGRESS" => libc::EINPROGRESS,
        "UNKNOWN_OP" => libc::ENOSYS,
        "NOT_FOUND" => libc::ENOENT,
        "SHORT_BUFFER" => libc::ERANGE,
        "OVERFLOW" => libc::EOVERFLOW,
        "WRONG_MODE" => libc::ENOTSUP,
        "MESSAGE_TOO_LONG" => libc::EMSGSIZE,
        "ADDRESS_IN_USE" => libc::EADDRINUSE,
        "ADDRESS_UNAVAILABLE" => libc::EADDRNOTAVAIL,
        "UNREACHABLE" => libc::ENETUNREACH,
        "NO_BUFFERS" => libc::ENOBUFS,
        "NOT_CONNECTED" => libc::ENOTCONN,
        "TIMED_OUT" => libc::ETIMEDOUT,
        "REFUSED" => libc::ECONNREFUSED,
        _ => return None,
    }))
}

#[test]
fn every_registered_row_is_the_answer_of_its_host_counterpart() {
    for (name, value) in registry_rows() {
        let host = host_of(&name).unwrap_or_else(|| {
            panic!("registry row {name} ({value}) states no host counterpart here")
        });
        match host {
            Host::Fallback => {
                assert_eq!(value, fluxor_abi::answer::FAILED);
                assert_eq!(answer_of(libc::ELOOP), value, "the fallback");
            }
            Host::None => {
                for h in 0..=4095 {
                    assert_ne!(registered(h), value, "host errno {h} answers {name}");
                }
            }
            Host::Errno(h) => assert_eq!(answer_of(h), value, "{name}: host errno {h}"),
        }
    }
}

#[test]
fn every_host_value_answers_a_registered_row() {
    let values: Vec<i32> = registry_rows().into_iter().map(|(_, v)| v).collect();
    for h in 0..=4095 {
        let a = registered(h);
        assert!(values.contains(&a), "host errno {h} answers {a}, no row");
    }
}

#[test]
fn values_that_differ_from_the_host_are_translated() {
    // The host's EINPROGRESS is 115; Fluxor's IN_PROGRESS is -36, the
    // host's ENAMETOOLONG, which is a name too long: an argument larger
    // than allowed (TOO_BIG).
    assert_eq!(
        answer_of(libc::EINPROGRESS),
        fluxor_abi::answer::IN_PROGRESS
    );
    assert_eq!(answer_of(libc::ENAMETOOLONG), fluxor_abi::answer::TOO_BIG);
    // The host refusing the provider's own process is no refusal of the
    // caller's grant.
    assert_eq!(answer_of(libc::EPERM), fluxor_abi::answer::FAILED);
    // Meanings the registry has a row for.
    assert_eq!(answer_of(libc::EMFILE), fluxor_abi::answer::TOO_MANY_OPEN);
    assert_eq!(answer_of(libc::ENOTSOCK), fluxor_abi::answer::BAD_HANDLE);
    assert_eq!(
        answer_of(libc::EAFNOSUPPORT),
        fluxor_abi::answer::WRONG_MODE
    );
    assert_eq!(
        answer_of(libc::EHOSTUNREACH),
        fluxor_abi::answer::UNREACHABLE
    );
    assert_eq!(answer_of(libc::EWOULDBLOCK), fluxor_abi::answer::RETRY);
    assert_eq!(answer_of(libc::EOPNOTSUPP), fluxor_abi::answer::WRONG_MODE);
}

#[test]
fn an_unregistered_host_value_answers_failed() {
    for h in [
        libc::ELOOP,
        libc::ENOTBLK,
        libc::EINTR,
        libc::ECONNRESET,
        4095,
    ] {
        assert_eq!(answer_of(h), fluxor_abi::answer::FAILED, "host errno {h}");
    }
}

#[test]
fn an_io_error_answers_its_host_value_or_io_failed() {
    assert_eq!(
        answer_of_io(&std::io::Error::from_raw_os_error(libc::ENOENT)),
        fluxor_abi::answer::NOT_FOUND
    );
    assert_eq!(
        answer_of_io(&std::io::Error::other("made by std")),
        fluxor_abi::answer::IO_FAILED
    );
}
