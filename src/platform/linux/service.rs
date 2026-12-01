//! The runtime gives up its host privilege before it parses anything
//! untrusted: it becomes the node's service identity and holds nothing a
//! compromised module could use against the host.
//!
//! The runtime starts its spawner first (`spawner.rs`), which keeps the
//! node's privilege and reads the operator's policy and the node image
//! itself; everything privileged is a provider's, started by it. The
//! runtime then needs no privilege at all, and [`drop_privilege`], called
//! while it is still one thread, gives up all of it:
//!
//! - the sealing key is taken from the environment and held
//!   (`hal::take_seal_key`);
//! - the environment keeps only what the runtime itself reads ([`KEPT_ENV`],
//!   and the names `--proc-env` passes to node commands), never a secret
//!   ([`SECRET_ENV`]): the spawner, started before this, has its own copy
//!   for the providers it starts;
//! - a runtime started as uid 0 becomes the service identity
//!   (`--service-user`, or the user [`DEFAULT_SERVICE_USER`] packaging
//!   creates): never uid 0, and never a providers' identity, so the runtime
//!   can neither trace a provider nor reach what its groups own; started
//!   as uid 0 with none to become, it refuses to run. `HOME` and `USER`
//!   become the service identity's;
//! - then `fluxor_host_lane::privilege::drop_all`: securebits locked, the
//!   bounding and ambient sets emptied, the groups the service group alone,
//!   the ids changed, every capability set cleared, `no_new_privs`.
//!
//! A runtime started as another user keeps its identity, clears its
//! capability sets and sets `no_new_privs`; its bounding set and
//! securebits change only when it holds `CAP_SETPCAP`.

#![allow(
    clippy::print_stderr,
    reason = "the runtime's refusal to run is its process's own stderr output, before its log is up"
)]

use std::ffi::{CStr, OsString};

use fluxor_host_lane::privilege::{self, ChildIdentity, Dropped};
use fluxor_host_lane::spawner::{self as sp, Ident};

use super::flags::RuntimeFlags;

/// The user a runtime started as uid 0 becomes when `--service-user`
/// names none: packaging creates it.
pub const DEFAULT_SERVICE_USER: &str = "fluxor";

/// What the runtime keeps of its environment: what it reads itself (the
/// search path, its home and state directory for `--param-store`'s default
/// and the exec log, the log filter, locale, terminal type and time zone,
/// and the Rust runtime's own settings), and the names node commands
/// inherit by default.
pub const KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "XDG_STATE_HOME",
    "FLUXOR_LOG",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "TERM",
    "TZ",
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "RUST_MIN_STACK",
];

/// Names never kept, whatever `--proc-env` says: the runtime's secrets.
pub const SECRET_ENV: &[&str] = &[super::hal::SEAL_KEY_ENV];

/// Whether the environment variable `name` stays in the runtime's
/// environment, given the names `--proc-env` passes to node commands.
pub fn keeps(name: &str, proc_env: &[String]) -> bool {
    if SECRET_ENV.contains(&name) {
        return false;
    }
    KEPT_ENV.contains(&name) || name.starts_with("LC_") || proc_env.iter().any(|n| n == name)
}

/// Whether this process runs as the host's root: uid 0 in any of its ids,
/// in a user namespace that maps uid 0 to the host's. A uid 0 that maps to
/// another user (a namespace an ordinary user made) is that user, as the
/// spawner judges it.
fn started_as_root() -> bool {
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: three writable ids for the call.
    unsafe { libc::getresuid(&mut r, &mut e, &mut s) };
    (r == 0 || e == 0 || s == 0) && sp::uid0_is_host_root()
}

/// The identity the runtime becomes, or `None` to keep its own; `Err` for
/// a policy the runtime refuses to run under.
fn service_identity(f: &RuntimeFlags) -> Result<Option<Ident>, String> {
    let root = started_as_root();
    let id = match (&f.service_user, root) {
        (Some(spec), _) => sp::resolve_user(spec).map_err(|e| format!("--service-user {e}"))?,
        (None, true) => sp::resolve_user(DEFAULT_SERVICE_USER).map_err(|_| {
            format!(
                "the runtime was started as root and --service-user names no identity: \
                 packaging creates the user `{DEFAULT_SERVICE_USER}`, or --service-user names \
                 one; the runtime does not keep running as root"
            )
        })?,
        (None, false) => return Ok(None),
    };
    if id.uid == 0 || id.gid == 0 {
        return Err(format!(
            "--service-user names uid {} gid {}: the runtime never runs as root",
            id.uid, id.gid
        ));
    }
    if root {
        // The providers' identities, as the spawner resolves them.
        let policy = sp::Policy::new(
            std::path::PathBuf::new(),
            f.provider_user.as_deref(),
            f.secret_provider_user.as_deref(),
        );
        for (who, of) in [
            ("providers", &policy.provider),
            ("secret-holding providers", &policy.secret),
        ] {
            if let Ok(Some(p)) = of {
                if p.uid == id.uid {
                    return Err(format!(
                        "the service identity (uid {}) is the {who}' identity: the runtime runs \
                         under a user of its own, which can trace no provider",
                        id.uid
                    ));
                }
            }
        }
    }
    // SAFETY: integer returns only.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if !root && id.uid == uid && id.gid == gid {
        return Ok(None);
    }
    Ok(Some(id))
}

/// The home directory and name of uid `uid` in the host's user database.
fn home_of(uid: u32) -> Option<(OsString, OsString)> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: a zeroed passwd is a valid out-parameter.
    let mut pw: libc::passwd = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::passwd = core::ptr::null_mut();
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: the buffers live for the call.
    let rc =
        unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() || pw.pw_dir.is_null() || pw.pw_name.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r filled both with NUL-terminated strings in `buf`.
    let (dir, name) = unsafe { (CStr::from_ptr(pw.pw_dir), CStr::from_ptr(pw.pw_name)) };
    Some((
        std::ffi::OsStr::from_bytes(dir.to_bytes()).to_os_string(),
        std::ffi::OsStr::from_bytes(name.to_bytes()).to_os_string(),
    ))
}

/// Overwrite the value of `name` where it lies: a variable the process
/// started with lies in the block the kernel placed at its start, which
/// removing it from the environment leaves in memory (and in
/// `/proc/<pid>/environ`).
fn scrub(name: &std::ffi::OsStr) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(name.as_bytes()) else {
        return;
    };
    // SAFETY: a NUL-terminated name; the process is one thread, so nothing
    // changes the environment meanwhile. The value getenv returns is a
    // NUL-terminated string the process owns, writable for its length.
    unsafe {
        let v = libc::getenv(c.as_ptr());
        if !v.is_null() {
            core::ptr::write_bytes(v, 0, libc::strlen(v));
        }
    }
}

/// Keep only what [`keeps`] names of this process's environment; under a
/// new identity `to`, `HOME` and `USER` become its own (removed when the
/// host's user database has no entry for it).
fn clear_environment(f: &RuntimeFlags, to: Option<&Ident>) {
    let proc_env = f.proc_env.clone().unwrap_or_default();
    let names: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    for name in names {
        if !name.to_str().is_some_and(|n| keeps(n, &proc_env)) {
            scrub(&name);
            std::env::remove_var(&name);
        }
    }
    if let Some(id) = to {
        match home_of(id.uid) {
            Some((home, user)) => {
                std::env::set_var("HOME", home);
                std::env::set_var("USER", user);
            }
            None => {
                std::env::remove_var("HOME");
                std::env::remove_var("USER");
            }
        }
    }
}

/// Give up the runtime's privilege ([module docs](self)). Call while the
/// process is one thread: after the spawner is started and the command
/// line parsed, before anything else. A refusal, or a drop that did not
/// hold, ends the process with the reason. What was given up, for the log.
pub fn drop_privilege(f: &RuntimeFlags) -> String {
    let fail = |why: String| -> ! {
        eprintln!("error: the runtime refuses to run: {why}");
        std::process::exit(1);
    };
    let to = service_identity(f).unwrap_or_else(|why| fail(why));
    super::hal::take_seal_key();
    clear_environment(f, to.as_ref());
    let child = to.map(|id| ChildIdentity {
        uid: id.uid,
        gid: id.gid,
        groups: vec![id.gid],
    });
    let done = privilege::drop_all(child.as_ref())
        .unwrap_or_else(|why| fail(format!("its privilege could not be given up: {why}")));
    describe(to.as_ref(), done)
}

fn describe(to: Option<&Ident>, done: Dropped) -> String {
    // SAFETY: integer returns only.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut s = match to {
        Some(_) => format!("runs as uid {uid} gid {gid} (the service identity)"),
        None => format!("runs as uid {uid} gid {gid} (as started)"),
    };
    s.push_str(", every capability set empty, no_new_privs");
    if done.securebits {
        s.push_str(&format!(
            ", securebits {:#x} locked",
            privilege::DROPPED_SECUREBITS
        ));
    }
    if !done.bounding {
        s.push_str("; the bounding set unchanged (no CAP_SETPCAP to cut it)");
    }
    s
}
