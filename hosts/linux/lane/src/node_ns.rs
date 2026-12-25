//! The node namespace: the user namespace a node in the `user` privilege
//! mode ([`crate::spawner::PrivilegeMode::User`]) makes for itself, with a
//! mount and a network namespace it owns.
//!
//! A user namespace's owner holds every capability in it and in every
//! namespace below it, from outside it. So a node that never held root
//! administers what it made here, and nothing of the host's: its volume
//! and workload providers enter the user and mount namespaces (their
//! `mount`, `file_authority`, `isolate` and `identity` privileges are then
//! the node namespace's), and its net provider administers the network
//! namespace from the host's (`fluxor-provider-net`'s domain broker).
//!
//! | Node namespace id | Host id |
//! |---|---|
//! | `0..65536` ([`WORKLOAD_IDS`]) | the node user's `/etc/subuid` (`/etc/subgid`) range: every workload's ids |
//! | `65536` ([`NODE_ID`]) | the node's own uid (gid) |
//!
//! The maps are written by the host's `newuidmap` and `newgidmap`, which
//! check them against `/etc/subuid` and `/etc/subgid`. A holder process
//! keeps the namespaces alive: it takes them, waits for its maps, and then
//! sleeps until the process that made it ends (`PR_SET_PDEATHSIG`), so
//! they never outlive the node.
//!
//! A node makes none ([`plan`] is `Err`) when it is `rooted`, when it runs
//! inside a user namespace already (a rig under `unshare -Ur`), or when its
//! user has no subordinate range of [`WORKLOAD_IDS`] ids: it then runs as
//! such a node always has, and its providers' CAPS say what that costs.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::spawner::PrivilegeMode;

/// The workloads' ids: the node namespace's `0..WORKLOAD_IDS`.
pub const WORKLOAD_IDS: u32 = 65536;
/// The node's own uid and gid inside the node namespace: past the
/// workloads' ids, so no workload maps it.
pub const NODE_ID: u32 = WORKLOAD_IDS;

/// The id-mapping tools.
const NEWUIDMAP: &str = "/usr/bin/newuidmap";
const NEWGIDMAP: &str = "/usr/bin/newgidmap";

/// What a node namespace maps: the host's ranges and the node's own ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub uid: u32,
    pub gid: u32,
    /// The first host id of the workloads' uids and gids.
    pub subuid: u32,
    pub subgid: u32,
}

/// The node namespace this process would make, or why it makes none.
pub fn plan() -> Result<Plan, String> {
    if PrivilegeMode::of_this_process() != PrivilegeMode::User {
        return Err("a rooted node splits root's power instead".into());
    }
    if !in_initial_user_namespace() {
        return Err("the node runs inside a user namespace already".into());
    }
    // SAFETY: integer returns only.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let name = user_name(uid);
    let range = |file: &str, id: u32| -> Result<u32, String> {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
        subordinate(&text, name.as_deref(), id).ok_or_else(|| {
            format!(
                "{file} gives uid {uid} no range of {WORKLOAD_IDS} ids (packaging gives the \
                 node's user one)"
            )
        })
    };
    let subuid = range("/etc/subuid", uid)?;
    let subgid = range("/etc/subgid", uid)?;
    for tool in [NEWUIDMAP, NEWGIDMAP] {
        if !std::path::Path::new(tool).exists() {
            return Err(format!("no {tool} (the host's uidmap package)"));
        }
    }
    Ok(Plan {
        uid,
        gid,
        subuid,
        subgid,
    })
}

/// The first id of `who`'s (a name or a uid) first subordinate range of
/// at least [`WORKLOAD_IDS`] ids in the `/etc/subuid`-format `text`.
pub fn subordinate(text: &str, name: Option<&str>, uid: u32) -> Option<u32> {
    let uid = uid.to_string();
    text.lines().find_map(|l| {
        let mut f = l.trim().split(':');
        let (who, start, count) = (f.next()?, f.next()?, f.next()?);
        if Some(who) != name && who != uid {
            return None;
        }
        let start: u32 = start.trim().parse().ok()?;
        let count: u32 = count.trim().parse().ok()?;
        (count >= WORKLOAD_IDS && start.checked_add(WORKLOAD_IDS).is_some()).then_some(start)
    })
}

/// Whether this process's user namespace is the host's initial one.
fn in_initial_user_namespace() -> bool {
    std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|m| {
        let f: Vec<&str> = m.split_whitespace().collect();
        f == ["0", "0", "4294967295"]
    })
}

fn user_name(uid: u32) -> Option<String> {
    // SAFETY: a zeroed passwd is a valid out-parameter.
    let mut pw: libc::passwd = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::passwd = core::ptr::null_mut();
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: buffers live for the call.
    let rc =
        unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r filled `pw.pw_name` with a NUL-terminated string
    // inside `buf`, live here.
    let name = unsafe { std::ffi::CStr::from_ptr(pw.pw_name) };
    name.to_str().ok().map(str::to_string)
}

/// A node namespace, held: its holder's pid and the three namespaces by
/// descriptor.
pub struct NodeNamespace {
    pub plan: Plan,
    /// The holder: the namespaces' process, which lives while this one
    /// does.
    pub holder: libc::pid_t,
    pub user: OwnedFd,
    pub mnt: OwnedFd,
    pub net: OwnedFd,
}

/// The holder's steps, for a refusal's reason.
const HOLDER_USERNS: u8 = 1;
const HOLDER_NS: u8 = 2;
const HOLDER_OK: u8 = 0;

impl NodeNamespace {
    /// Make the node namespace of `plan`. The calling thread must live as
    /// long as the node: the holder ends when it does.
    pub fn create(plan: Plan) -> Result<NodeNamespace, String> {
        let (up_r, up_w) = pipe()?;
        let (go_r, go_w) = pipe()?;
        // SAFETY: the holder runs only system calls and `_exit`s or sleeps
        // until it is killed.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(format!(
                "the holder did not fork: {}",
                std::io::Error::last_os_error()
            ));
        }
        if pid == 0 {
            // SAFETY: the forked holder, single-threaded, async-signal-safe.
            unsafe { holder(up_w.as_raw_fd(), go_r.as_raw_fd()) }
        }
        drop(up_w);
        drop(go_r);
        let mut held = Held(pid);
        let step = read_byte(&up_r).ok_or("the holder ended before its user namespace")?;
        if step != HOLDER_OK {
            return Err(format!(
                "the holder could not take a user namespace: {}",
                held.status()
            ));
        }
        let map = |tool: &str, first: u32, own: u32| -> Result<(), String> {
            let out = std::process::Command::new(tool)
                .arg(pid.to_string())
                .args(["0", &first.to_string(), &WORKLOAD_IDS.to_string()])
                .args([&NODE_ID.to_string(), &own.to_string(), "1"])
                .output()
                .map_err(|e| format!("{tool}: {e}"))?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "{tool} refused the node namespace's map: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        };
        map(NEWUIDMAP, plan.subuid, plan.uid)?;
        map(NEWGIDMAP, plan.subgid, plan.gid)?;
        // SAFETY: one byte from a live buffer.
        if unsafe { libc::write(go_w.as_raw_fd(), [1u8].as_ptr().cast(), 1) } != 1 {
            return Err("the holder ended before its maps".into());
        }
        match read_byte(&up_r) {
            Some(HOLDER_OK) => {}
            Some(HOLDER_NS) => {
                return Err(format!(
                    "the holder could not take its mount and network namespaces: {}",
                    held.status()
                ))
            }
            _ => return Err("the holder ended before its namespaces".into()),
        }
        let ns = |kind: &str| -> Result<OwnedFd, String> {
            let path = CString::new(format!("/proc/{pid}/ns/{kind}")).map_err(|e| e.to_string())?;
            // SAFETY: a NUL-terminated path live for the call.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(format!(
                    "the node namespace's {kind}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // SAFETY: a descriptor just returned to us.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        };
        let (user, mnt, net) = (ns("user")?, ns("mnt")?, ns("net")?);
        held.0 = 0;
        Ok(NodeNamespace {
            plan,
            holder: pid,
            user,
            mnt,
            net,
        })
    }

    /// `<device>:<inode>` of its mount namespace, as `/proc/<pid>/ns/mnt`
    /// reads.
    pub fn mnt_id(&self) -> std::io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(format!("/proc/{}/ns/mnt", self.holder))?;
        Ok((m.dev(), m.ino()))
    }
}

impl Drop for NodeNamespace {
    fn drop(&mut self) {
        // SAFETY: our own child, killed and reaped once.
        unsafe {
            libc::kill(self.holder, libc::SIGKILL);
            libc::waitpid(self.holder, core::ptr::null_mut(), 0);
        }
    }
}

/// A holder not yet handed out: killed and reaped if creation fails.
struct Held(libc::pid_t);

impl Held {
    /// How the holder ended, once it has.
    fn status(&mut self) -> String {
        let mut st = 0;
        // SAFETY: our own child.
        if unsafe { libc::waitpid(self.0, &mut st, 0) } != self.0 {
            return "not known".into();
        }
        self.0 = 0;
        if libc::WIFEXITED(st) && libc::WEXITSTATUS(st) >= 64 {
            std::io::Error::from_raw_os_error(libc::WEXITSTATUS(st) - 64).to_string()
        } else {
            format!("status {st}")
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.0 > 0 {
            // SAFETY: our own child, killed and reaped once.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                libc::waitpid(self.0, core::ptr::null_mut(), 0);
            }
        }
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut p = [0 as RawFd; 2];
    // SAFETY: a writable two-element array.
    if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("a pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: two descriptors just returned to us.
    Ok(unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) })
}

fn read_byte(fd: &OwnedFd) -> Option<u8> {
    let mut b = [0u8; 1];
    loop {
        // SAFETY: one byte into a live buffer.
        let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
        if n == 1 {
            return Some(b[0]);
        }
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return None;
    }
}

/// The holder: a user namespace, its maps (written by the parent once it
/// says so), then a mount and a network namespace owned by it; then sleep
/// until the parent ends. Never returns. Async-signal-safe.
///
/// It first closes every descriptor it inherited but its two pipe ends
/// ([`close_all_but`]).
unsafe fn holder(up: RawFd, go: RawFd) -> ! {
    close_all_but(&[up, go]);
    let say = |b: u8| {
        libc::write(up, [b].as_ptr().cast(), 1);
    };
    let fail = |step: u8| -> ! {
        let e = fluxor_errno();
        say(step);
        libc::_exit(64 + e.clamp(0, 63));
    };
    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
        fail(HOLDER_USERNS);
    }
    if libc::unshare(libc::CLONE_NEWUSER) != 0 {
        fail(HOLDER_USERNS);
    }
    say(HOLDER_OK);
    let mut b = [0u8; 1];
    if libc::read(go, b.as_mut_ptr().cast(), 1) != 1 {
        libc::_exit(1);
    }
    // Mapped: the holder is the node namespace's `NODE_ID`, with every
    // capability in it. A mount namespace made from the host's here takes
    // the host's shared mounts as slaves: the host's mounts reach it, its
    // own never reach the host.
    if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET) != 0 {
        fail(HOLDER_NS);
    }
    say(HOLDER_OK);
    libc::close(up);
    libc::close(go);
    loop {
        libc::pause();
    }
}

/// Close every descriptor from 3 up but those in `keep`: the first step of a
/// process that is forked, not executed, and lives on. A copy it kept of a
/// lane's provider end would hold that lane open after its provider had
/// gone. Async-signal-safe.
///
/// # Safety
/// A forked child, which uses no descriptor closed here.
pub unsafe fn close_all_but(keep: &[RawFd]) {
    let close = |from: RawFd, to: RawFd| {
        if from > to {
            return;
        }
        if libc::syscall(
            libc::SYS_close_range,
            from as libc::c_uint,
            to as libc::c_uint,
            0 as libc::c_uint,
        ) == 0
        {
            return;
        }
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return;
        }
        let top = lim.rlim_cur.min(libc::c_int::MAX as libc::rlim_t) as RawFd;
        for fd in from..=to.min(top - 1) {
            libc::close(fd);
        }
    };
    let mut from = 3;
    while let Some(kept) = keep.iter().copied().filter(|&fd| fd >= from).min() {
        close(from, kept - 1);
        from = kept + 1;
    }
    close(from, libc::c_int::MAX);
}

fn fluxor_errno() -> i32 {
    crate::answer::last_host_errno()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subordinate_range_is_found_by_name_or_uid_and_must_hold_the_workloads_ids() {
        let text = "other:100000:65536\nnode:200000:65535\nnode:300000:131072\n1001:400000:65536\n";
        assert_eq!(subordinate(text, Some("node"), 1000), Some(300000));
        assert_eq!(subordinate(text, None, 1001), Some(400000));
        assert_eq!(subordinate(text, Some("nobody"), 7), None);
        assert_eq!(
            subordinate("node:4294967295:65536\n", Some("node"), 1),
            None
        );
    }

    /// The node namespace of the user running the test, where the host
    /// gives that user a range: its maps, its own id past the workloads',
    /// and namespaces of its own.
    #[test]
    fn a_user_node_makes_its_namespace_from_its_subordinate_ranges() {
        let Ok(plan) = plan() else {
            crate::warn!("skipped: {}", plan().unwrap_err());
            return;
        };
        let ns = NodeNamespace::create(plan).expect("the node namespace");
        let map = std::fs::read_to_string(format!("/proc/{}/uid_map", ns.holder)).unwrap();
        let rows: Vec<Vec<u32>> = map
            .lines()
            .map(|l| l.split_whitespace().map(|v| v.parse().unwrap()).collect())
            .collect();
        assert!(rows.contains(&vec![0, plan.subuid, WORKLOAD_IDS]), "{map}");
        assert!(rows.contains(&vec![NODE_ID, plan.uid, 1]), "{map}");
        for kind in ["mnt", "net", "user"] {
            let own = std::fs::metadata(format!("/proc/self/ns/{kind}")).unwrap();
            let node = std::fs::metadata(format!("/proc/{}/ns/{kind}", ns.holder)).unwrap();
            use std::os::unix::fs::MetadataExt;
            assert_ne!(own.ino(), node.ino(), "{kind}");
        }
        let holder = ns.holder;
        drop(ns);
        // SAFETY: integer arguments.
        assert_ne!(unsafe { libc::kill(holder, 0) }, 0, "the holder ended");
    }
    /// The holder keeps none of the descriptors it was forked with: a lane's
    /// provider end open when the node namespace was made is not held open
    /// by it, so the lane still sees the provider go.
    #[test]
    fn the_holder_keeps_no_descriptor_of_the_process() {
        let Ok(plan) = plan() else {
            crate::warn!("skipped: {}", plan().unwrap_err());
            return;
        };
        let (open, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let ns = NodeNamespace::create(plan).expect("the node namespace");
        let held = || -> Vec<i32> {
            std::fs::read_dir(format!("/proc/{}/fd", ns.holder))
                .expect("the holder's descriptors")
                .map(|e| e.unwrap().file_name().to_string_lossy().parse().unwrap())
                .filter(|&fd| fd > 2)
                .collect()
        };
        // Its own ends of the two pipes go once it has said it is ready.
        let by = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !held().is_empty() && std::time::Instant::now() < by {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(held(), [], "descriptors the holder keeps");
        // The peer sees the end of file once this process lets go.
        drop(open);
        let mut b = [0u8; 1];
        use std::io::Read;
        assert_eq!((&peer).read(&mut b).unwrap(), 0);
    }
}
