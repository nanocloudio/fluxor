//! The sandboxes: a workload's processes, its control group and its
//! namespaces, from the spawn to the reap.
//!
//! [`spawn`] realises a planned workload ([`Spec`]) in sandbox slot `idx`:
//! it runs on the provider's builder thread, so a slow spawn holds no call
//! of the lane. An isolated workload's user namespace is made first, its
//! maps the slot's slice of the policy's ids ([`crate::userns`]); then its
//! root and each volume are cloned and mounted mapped through it, detached,
//! in the provider's own mount namespace; then the intermediate is forked
//! (`child::hp_child`), which enters the user namespace and takes the rest
//! there. A null sandbox runs in the host's namespaces under its slice of
//! the host's ids. The slot's control group (`sandbox-<idx>` in the
//! policy's subtree) gets the envelope's limits and the init, before START
//! releases it. An own network namespace has `lo` up, and a `NETLINK_ROUTE`
//! socket opened inside it by a single-threaded helper that enters the
//! workload's user and network namespaces: the handle the network provider
//! is given over the link.
//!
//! [`Sandboxes`] holds the realised ones, by slot, on the serve thread:
//! START releases the barrier; SIGNAL and DESTROY go through the
//! intermediate, which alone reaps the init; WAIT latches the
//! intermediate's status; PAUSE and RESUME freeze the control group. The
//! workload's merged output is drained into its log ([`crate::session`]).
//!
//! Lifetime: every intermediate dies with the provider (its parent-death
//! signal, acted on once its parent is no longer the provider's pid), and
//! takes its workload with it. A provider that starts again finds its
//! subtree's groups left and sweeps them ([`sweep`]) before it serves.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use fluxor_abi::answer;

use crate::child;
use crate::plan::{
    build_plan, cgroup_writes, envelope_cgroup_values, plan_binds_in, plan_process, DevPlan, Ids,
    ProcCtx, ProcessParams, ResourceEnvelope, SpawnPlan, VolumeBind, PROC_EMPTY, SLICE,
};
use crate::policy::Policy;

// Terminal-state byte reported by `wait`.
pub const HP_STATE_RUNNING: u8 = 0;
pub const HP_STATE_EXITED: u8 = 1;
pub const HP_STATE_SIGNALLED: u8 = 2;
// Live, not terminal: frozen via PAUSE.
pub const HP_STATE_PAUSED: u8 = 3;

/// A workload to realise: the source parsed ([`crate::source`]) and the
/// header's envelope.
#[derive(Clone, Debug)]
pub struct Spec {
    pub argv: Vec<String>,
    pub rootfs: Option<String>,
    pub isolate: bool,
    pub own_network: bool,
    /// Its network declarations, realized in its own network namespace
    /// before it starts ([`crate::netdecl`]).
    pub net: crate::netdecl::NetDecls,
    pub binds: Vec<VolumeBind>,
    pub process: ProcessParams,
    pub envelope: ResourceEnvelope,
}

/// One realised sandbox.
pub struct HpSlot {
    /// The pid to waitpid for exit: the intermediate (`hp_child`), whose
    /// exit relays the container init's status.
    pub pid: i32,
    /// The container init's host pid: the intermediate's child (PID 1 in
    /// the new pid namespace when isolated).
    pub container_pid: i32,
    /// A pid descriptor of the init (isolated only, else -1): what a
    /// command or a terminal joins the namespaces of.
    pub pidfd: i32,
    /// Write end of the start-barrier pipe; -1 once started.
    start_w: i32,
    /// Read end of the merged stdout/stderr pipe (non-blocking).
    pub out_r: i32,
    pub started: bool,
    /// Cached exit once WAIT observed it.
    pub reaped: bool,
    pub isolated: bool,
    pub own_netns: bool,
    /// The slot's control group, when made.
    pub cgroup: Option<PathBuf>,
    /// The init was moved into it: the PAUSE gate.
    pub contained: bool,
    /// Frozen via PAUSE.
    pub paused: bool,
    pub exit_state: u8,
    pub exit_code: i32,
    /// What a process of this workload is, for a command or a terminal
    /// joined to it: the spawn's environment, cwd and identity.
    pub proc: ProcCtx,
}

impl Drop for HpSlot {
    fn drop(&mut self) {
        for fd in [self.start_w, self.out_r, self.pidfd] {
            if fd >= 0 {
                // SAFETY: descriptors this slot owns, closed once.
                unsafe { libc::close(fd) };
            }
        }
    }
}

/// A sandbox [`spawn`] realised, and the handle of its own network when it
/// has one.
pub struct Built {
    pub slot: HpSlot,
    pub netlink: Option<OwnedFd>,
}

// SAFETY: the plan's raw pointers live inside `proc`'s own `CString`s,
// which move with it; nothing else is shared.
unsafe impl Send for Built {}

/// The slot `idx`'s control group in `subtree`.
pub fn cgroup_of(subtree: &Path, idx: usize) -> PathBuf {
    subtree.join(format!("sandbox-{idx}"))
}

/// Whether slot `idx` may take a new sandbox: its control group is gone,
/// or empty and removed now — a slice is reused only once nothing of its
/// earlier workload is left.
pub fn slot_reusable(policy: &Policy, idx: usize) -> bool {
    let Some(subtree) = policy.cgroup.as_ref() else {
        return true;
    };
    let dir = cgroup_of(subtree, idx);
    !dir.exists() || std::fs::remove_dir(&dir).is_ok()
}

/// Sweep what an earlier start of this provider left in its subtree: every
/// `sandbox-*` group's processes are killed (`cgroup.kill`) and the group
/// removed once empty. Returns how many were swept.
pub fn sweep(policy: &Policy) -> usize {
    let Some(subtree) = policy.cgroup.as_ref() else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(subtree) else {
        return 0;
    };
    let mut swept = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        if !name.as_bytes().starts_with(b"sandbox-") {
            continue;
        }
        let dir = e.path();
        let _ = std::fs::write(dir.join("cgroup.freeze"), b"0");
        let _ = std::fs::write(dir.join("cgroup.kill"), b"1");
        for _ in 0..200 {
            if std::fs::remove_dir(&dir).is_ok() {
                swept += 1;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    swept
}

/// Best-effort: the sandbox's control group with the envelope's limits, and
/// the init moved into it. `(group, contained)`: the group when made, and
/// whether the init lives in it (the freezer gate).
fn apply_cgroup(
    policy: &Policy,
    idx: usize,
    container_pid: i32,
    plan: &SpawnPlan,
) -> (Option<PathBuf>, bool) {
    let Some(subtree) = policy.cgroup.as_ref() else {
        return (None, false);
    };
    let dir = cgroup_of(subtree, idx);
    if std::fs::create_dir(&dir).is_err() && !dir.is_dir() {
        return (None, false);
    }
    for (file, value) in cgroup_writes(plan) {
        let _ = std::fs::write(dir.join(file), value.as_bytes());
    }
    let contained = std::fs::write(dir.join("cgroup.procs"), container_pid.to_string()).is_ok();
    (Some(dir), contained)
}

/// The Fluxor answer for this thread's last host error.
fn last_errno() -> i32 {
    fluxor_host_lane::answer::last_answer()
}

/// Realise `spec` in slot `idx` under `policy`, which [`crate::policy`]
/// has checked it against. Runs on the builder thread: a slow spawn holds
/// no call. Returns the sandbox, or a negative errno: `EOPNOTSUPP` for a
/// root or volume whose filesystem cannot be mounted mapped (the log names
/// it), the kernel's errno for a namespace it refuses.
pub fn spawn(policy: &Policy, idx: usize, spec: &Spec) -> Result<Built, i32> {
    let base = policy.slice_base(idx).ok_or(answer::DENIED)?;
    let argv: Vec<&str> = spec.argv.iter().map(String::as_str).collect();
    let mut plan = build_plan(&argv, spec.rootfs.as_deref(), spec.isolate)?;
    let ids = if spec.isolate {
        Ids::Namespace
    } else {
        Ids::Slice { base }
    };
    plan_process(&mut plan, &spec.process, ids)?;
    if !spec.binds.is_empty() && !spec.isolate {
        return Err(answer::INVALID);
    }
    plan.binds = plan_binds_in(spec.rootfs.as_deref(), &spec.binds, &policy.source_roots)?;
    plan.own_netns = spec.own_network;
    let (mem, pids, cpu) = envelope_cgroup_values(&spec.envelope);
    plan.mem_max = mem;
    plan.pids_max = pids;
    plan.cpu_max = cpu;
    plan.dev = DevPlan::for_memory(spec.envelope.memory_bytes);
    plan.dev.tun = !spec.net.interfaces.is_empty();
    // SAFETY: getpid has no preconditions.
    plan.parent = unsafe { libc::getpid() };

    // An isolated workload's user namespace, and its root and volumes
    // mounted mapped through it, in this process's mount namespace: what
    // the intermediate enters and the init attaches.
    let mut held: Vec<OwnedFd> = Vec::new();
    if spec.isolate {
        let ns = crate::userns::create(base)?;
        // In the node namespace no mount is mapped (`crate::userns`).
        let idmap = policy.node_namespace.is_none().then_some(&ns);
        if let Some(rootfs) = spec.rootfs.as_deref() {
            let (root, rel) =
                crate::plan::beneath(rootfs, &policy.source_roots).ok_or(answer::DENIED)?;
            let tree = crate::userns::mapped_tree(root, &rel, idmap, libc::MOUNT_ATTR_NODEV)?;
            plan.root_tree = tree.as_raw_fd();
            held.push(tree);
        }
        for (b, v) in plan.binds.iter_mut().zip(spec.binds.iter()) {
            let (root, rel) =
                crate::plan::beneath(&v.src, &policy.source_roots).ok_or(answer::DENIED)?;
            let attrs = libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOSUID
                | if v.ro { libc::MOUNT_ATTR_RDONLY } else { 0 };
            let tree = crate::userns::mapped_tree(root, &rel, idmap, attrs)?;
            b.tree = tree.as_raw_fd();
            held.push(tree);
        }
        plan.userns = ns.as_raw_fd();
        held.push(ns);
        if plan.binds.len() + 8 > child::KEEP_MAX {
            return Err(answer::TOO_BIG);
        }
    }

    // SAFETY: the fork below runs only async-signal-safe code in the child
    // (`child::hp_child`), on what the plan prepared.
    let (pid, container_pid, pidfd, start_w, out_r) = unsafe { fork_sandbox(&plan)? };
    drop(held);

    let mut slot = HpSlot {
        pid,
        container_pid,
        pidfd,
        start_w,
        out_r,
        started: false,
        reaped: false,
        isolated: plan.isolate,
        own_netns: spec.own_network,
        cgroup: None,
        contained: false,
        paused: false,
        exit_state: HP_STATE_RUNNING,
        exit_code: 0,
        proc: core::mem::replace(&mut plan.proc, PROC_EMPTY),
    };
    let (cgroup, contained) = apply_cgroup(policy, idx, container_pid, &plan);
    slot.cgroup = cgroup;
    slot.contained = contained;
    // The network namespace, before START: not best-effort — the source
    // asked for it.
    let netlink = if spec.own_network {
        match owner_network(&slot, &spec.net) {
            Ok(fd) => Some(fd),
            Err(e) => {
                let mut slot = slot;
                // SAFETY: the slot's intermediate, an unreaped child.
                unsafe { end(&mut slot) };
                remove_cgroup(&slot);
                return Err(e);
            }
        }
    } else {
        None
    };
    Ok(Built { slot, netlink })
}

/// Fork the intermediate on `plan`: `(intermediate, init, init's pidfd,
/// barrier write end, output read end)`, or the errno the intermediate
/// relayed (a namespace the host refused).
///
/// # Safety
/// Forks: the child runs `child::hp_child` alone.
unsafe fn fork_sandbox(plan: &SpawnPlan) -> Result<(i32, i32, i32, i32, i32), i32> {
    let mut out_fds = [0i32; 2];
    let mut start_fds = [0i32; 2];
    let mut pid_fds = [0i32; 2];
    if libc::pipe2(out_fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        return Err(answer::FAILED);
    }
    if libc::pipe2(start_fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        libc::close(out_fds[0]);
        libc::close(out_fds[1]);
        return Err(answer::FAILED);
    }
    if libc::pipe2(pid_fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        for fd in [out_fds[0], out_fds[1], start_fds[0], start_fds[1]] {
            libc::close(fd);
        }
        return Err(answer::FAILED);
    }
    let (out_r, out_w) = (out_fds[0], out_fds[1]);
    let (start_r, start_w) = (start_fds[0], start_fds[1]);
    let (pid_r, pid_w) = (pid_fds[0], pid_fds[1]);
    let pid = libc::fork();
    if pid < 0 {
        for fd in [out_r, out_w, start_r, start_w, pid_r, pid_w] {
            libc::close(fd);
        }
        return Err(answer::FAILED);
    }
    if pid == 0 {
        libc::close(out_r);
        libc::close(start_w);
        libc::close(pid_r);
        child::hp_child(plan, start_r, out_w, pid_w);
    }
    libc::close(out_w);
    libc::close(start_r);
    libc::close(pid_w);
    let fl = libc::fcntl(out_r, libc::F_GETFL);
    libc::fcntl(out_r, libc::F_SETFL, fl | libc::O_NONBLOCK);
    let mut pb = [0u8; 4];
    let got = loop {
        let n = libc::read(pid_r, pb.as_mut_ptr().cast(), 4);
        if n < 0 && fluxor_host_lane::answer::last_host_errno() == libc::EINTR {
            continue;
        }
        break n;
    };
    libc::close(pid_r);
    let relayed = (got == 4).then(|| i32::from_ne_bytes(pb));
    let mut container_pid = pid;
    let refused = match relayed {
        // The intermediate relays its host error negated; it is answered
        // here, past the fork.
        Some(v) if v < 0 => Some(fluxor_host_lane::answer::answer_of(v.saturating_neg())),
        Some(0) => Some(answer::FAILED),
        Some(v) => {
            container_pid = v;
            None
        }
        None => Some(answer::FAILED),
    };
    let (refused, pidfd) = match refused {
        None if plan.isolate => match init_pidfd(container_pid, pid) {
            Ok(fd) => (None, fd),
            Err(e) => (Some(e), -1),
        },
        r => (r, -1),
    };
    if let Some(e) = refused {
        libc::close(out_r);
        libc::close(start_w);
        let mut status = 0;
        while libc::waitpid(pid, &mut status, 0) < 0
            && fluxor_host_lane::answer::last_host_errno() == libc::EINTR
        {}
        return Err(e);
    }
    Ok((pid, container_pid, pidfd, start_w, out_r))
}

/// A pid descriptor of the init `init`, the child of the intermediate
/// `intermediate` (a child of this process, not yet reaped, so its pid is
/// its own): taken, the pid's parent read, and the descriptor's process
/// checked still running. `NO_SUBJECT` when it is not the init.
unsafe fn init_pidfd(init: i32, intermediate: i32) -> Result<i32, i32> {
    let fd = libc::syscall(libc::SYS_pidfd_open, init, 0) as i32;
    if fd < 0 {
        return Err(fluxor_host_lane::answer::last_answer());
    }
    let parent = std::fs::read(format!("/proc/{init}/stat"))
        .ok()
        .and_then(|b| {
            let close = b.iter().rposition(|&c| c == b')')?;
            let mut f = b[close + 1..]
                .split(|&c| c == b' ')
                .filter(|f| !f.is_empty());
            f.next()?;
            Some(child::decimal(f.next()?))
        });
    if parent != Some(intermediate) || pidfd_exited(fd) {
        libc::close(fd);
        return Err(answer::NO_SUBJECT);
    }
    Ok(fd)
}

/// Whether the process of the pid descriptor `fd` has ended.
pub(crate) unsafe fn pidfd_exited(fd: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    libc::poll(&mut p, 1, 0) != 0
}

/// `lo` up in the workload's own network namespace, its network
/// declarations `net` realized there ([`crate::netdecl::realize`]), and a
/// `NETLINK_ROUTE` socket opened there: all by a single-threaded helper
/// that enters the workload's user and network namespaces through its
/// intermediate's pid descriptor, so it administers that network alone,
/// with every capability over it and none beyond. The socket comes back
/// over a socket pair.
fn owner_network(slot: &HpSlot, net: &crate::netdecl::NetDecls) -> Result<OwnedFd, i32> {
    if slot.pidfd < 0 {
        return Err(answer::INVALID);
    }
    // The intermediate's namespaces are the workload's (it took them), and
    // it is still the provider's own identity, so the provider may enter
    // them through its pid descriptor; the init, already its namespace's
    // uid 0, is another identity. The intermediate is an unreaped child of
    // this process, so its pid is its own.
    // SAFETY: integer arguments.
    let ipidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, slot.pid, 0) } as i32;
    if ipidfd < 0 {
        return Err(last_errno());
    }
    // SAFETY: a descriptor just returned to us.
    let ipidfd = unsafe { OwnedFd::from_raw_fd(ipidfd) };
    let mut sv = [0 as RawFd; 2];
    // SAFETY: `sv` is a writable two-element array for the call.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(last_errno());
    }
    // SAFETY: both descriptors were just returned to us.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    let pidfd = ipidfd.as_raw_fd();
    let mut lo = [0u8; 16];
    lo[..2].copy_from_slice(b"lo");
    let send_fd = theirs.as_raw_fd();
    // Built here: the helper only issues system calls.
    let batch = net.egress_batch();
    // SAFETY: the helper child runs only system calls on its stack and
    // `_exit`s; the parent waits for it.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(last_errno());
    }
    if child == 0 {
        // SAFETY: the forked helper, single-threaded, async-signal-safe.
        unsafe {
            // Entering the namespaces makes the intermediate non-dumpable
            // for an instant before it says otherwise: a refusal then is
            // retried.
            let mut entered = false;
            for _ in 0..100 {
                if libc::setns(pidfd, libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0 {
                    entered = true;
                    break;
                }
                libc::usleep(2000);
            }
            if !entered {
                // The refusal's errno, past the helper's own codes.
                libc::_exit(64 + fluxor_host_lane::answer::last_host_errno().clamp(0, 63));
            }
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if sock < 0 || !if_up(sock, &lo) {
                libc::_exit(13);
            }
            if let Err(step) = crate::netdecl::realize(net, &batch, sock) {
                libc::_exit(step);
            }
            let nl = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            );
            if nl < 0 || !send_one_fd(send_fd, nl) {
                libc::_exit(14);
            }
            libc::_exit(0);
        }
    }
    drop(theirs);
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: our own child.
        let r = unsafe { libc::waitpid(child, &mut status, 0) };
        if r == child {
            break;
        }
        if r < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(answer::FAILED);
        }
    }
    if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
        log::warn!(
            "[workload] the network of a workload could not be readied (helper exit {}: 13 lo, \
             14 netlink, 20..=31 a network declaration (netdecl::step), 64 + n entering its \
             namespaces refused with errno n)",
            libc::WEXITSTATUS(status)
        );
        return Err(answer::FAILED);
    }
    let ctl = fluxor_host_lane::control::Control::from_fd(ours);
    let mut buf = [0u8; 8];
    match ctl.try_recv(&mut buf) {
        Ok(fluxor_host_lane::control::Recv::Packet(_, mut fds)) if fds.len() == 1 => {
            fds.pop().ok_or(answer::FAILED)
        }
        _ => Err(answer::FAILED),
    }
}

/// Send descriptor `fd` on socket `sock` with one byte. Allocation-free,
/// for a forked helper. Async-signal-safe.
unsafe fn send_one_fd(sock: i32, fd: i32) -> bool {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0u64; 4];
    let mut msg: libc::msghdr = core::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = libc::CMSG_SPACE(4) as _;
    let c = libc::CMSG_FIRSTHDR(&msg);
    if c.is_null() {
        return false;
    }
    (*c).cmsg_level = libc::SOL_SOCKET;
    (*c).cmsg_type = libc::SCM_RIGHTS;
    (*c).cmsg_len = libc::CMSG_LEN(4) as _;
    core::ptr::copy_nonoverlapping((&fd as *const i32).cast::<u8>(), libc::CMSG_DATA(c), 4);
    libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) == 1
}

/// SIOCSIFFLAGS IFF_UP on `name` using `sock`. True once it is up.
/// Async-signal-safe.
unsafe fn if_up(sock: i32, name: &[u8; 16]) -> bool {
    let mut req: libc::ifreq = core::mem::zeroed();
    for (i, b) in name.iter().enumerate() {
        req.ifr_name[i] = *b as libc::c_char;
    }
    if libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut req) != 0 {
        return false;
    }
    req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
    if libc::ioctl(sock, libc::SIOCSIFFLAGS, &req) != 0 {
        return false;
    }
    true
}

/// Kill the slot's workload (TERM, a short grace, then KILL) through its
/// intermediate and reap it. Leaves its control group for
/// [`remove_cgroup`].
///
/// # Safety
/// `slot.pid` is an unreaped child of this process, or reaped (`reaped`).
pub unsafe fn end(slot: &mut HpSlot) {
    if slot.start_w >= 0 {
        libc::close(slot.start_w);
        slot.start_w = -1;
    }
    if slot.paused {
        freeze(slot, false);
        slot.paused = false;
    }
    poll_reap(slot);
    if slot.reaped || slot.pid <= 0 {
        return;
    }
    let mut status: libc::c_int = 0;
    let mut gone = false;
    if child::relay(slot.pid, libc::SIGTERM) {
        for _ in 0..50 {
            if libc::waitpid(slot.pid, &mut status, libc::WNOHANG) == slot.pid {
                gone = true;
                break;
            }
            libc::usleep(2000);
        }
    }
    if !gone {
        if !child::relay(slot.pid, libc::SIGKILL) {
            libc::kill(slot.pid, libc::SIGKILL);
        }
        while libc::waitpid(slot.pid, &mut status, 0) < 0
            && fluxor_host_lane::answer::last_host_errno() == libc::EINTR
        {}
    }
    slot.reaped = true;
}

/// Remove the slot's control group, once its processes are reaped.
pub fn remove_cgroup(slot: &HpSlot) {
    if let Some(dir) = slot.cgroup.as_ref() {
        let _ = std::fs::remove_dir(dir);
    }
}

fn freeze(slot: &HpSlot, on: bool) -> bool {
    slot.cgroup.as_ref().is_some_and(|dir| {
        std::fs::write(dir.join("cgroup.freeze"), if on { b"1" } else { b"0" }).is_ok()
    })
}

/// Latch the terminal state once the intermediate is gone. `true` when it
/// ended just now.
///
/// # Safety
/// `slot.pid` is an unreaped child of this process, or reaped (`reaped`).
pub unsafe fn poll_reap(slot: &mut HpSlot) -> bool {
    if slot.reaped {
        return false;
    }
    let mut status: libc::c_int = 0;
    let r = libc::waitpid(slot.pid, &mut status, libc::WNOHANG);
    if r != slot.pid {
        return false;
    }
    slot.reaped = true;
    if libc::WIFEXITED(status) {
        slot.exit_state = HP_STATE_EXITED;
        slot.exit_code = libc::WEXITSTATUS(status);
    } else if libc::WIFSIGNALED(status) {
        slot.exit_state = HP_STATE_SIGNALLED;
        slot.exit_code = libc::WTERMSIG(status);
    }
    true
}

impl HpSlot {
    /// START: release the init from the barrier.
    pub fn start(&mut self) -> i32 {
        if self.started {
            return answer::OK;
        }
        let one = [1u8; 1];
        // SAFETY: the barrier's write end, owned by this slot.
        unsafe {
            libc::write(self.start_w, one.as_ptr().cast(), 1);
            libc::close(self.start_w);
        }
        self.start_w = -1;
        self.started = true;
        answer::OK
    }

    /// WAIT: `[state:u8][code:i32]` into `buf`.
    pub fn wait(&mut self, buf: &mut [u8]) -> i32 {
        if buf.len() < 5 {
            return answer::INVALID;
        }
        // SAFETY: the slot's own intermediate.
        unsafe { poll_reap(self) };
        let (state, code) = if !self.reaped && self.paused {
            (HP_STATE_PAUSED, 0)
        } else {
            (self.exit_state, self.exit_code)
        };
        buf[0] = state;
        buf[1..5].copy_from_slice(&code.to_le_bytes());
        5
    }

    /// SIGNAL: the host signal `signo` to the init's process group through
    /// its intermediate (thawed first). A workload already ended answers 0.
    pub fn signal(&mut self, signo: i32) -> i32 {
        // SAFETY: the slot's own intermediate.
        unsafe { poll_reap(self) };
        if self.reaped {
            return answer::OK;
        }
        if self.paused {
            freeze(self, false);
            self.paused = false;
        }
        // SAFETY: an unreaped child of this process.
        if unsafe { child::relay(self.pid, signo) } {
            answer::OK
        } else {
            answer::FAILED
        }
    }

    /// PAUSE: freeze its control group; `UNKNOWN_OP` when it lives in none.
    pub fn pause(&mut self) -> i32 {
        // SAFETY: the slot's own intermediate.
        unsafe { poll_reap(self) };
        if self.reaped {
            return answer::INVALID;
        }
        if !(self.cgroup.is_some() && self.contained) {
            return answer::UNKNOWN_OP;
        }
        if self.paused {
            return answer::OK;
        }
        if !freeze(self, true) {
            return answer::FAILED;
        }
        self.paused = true;
        answer::OK
    }

    /// RESUME: thaw it.
    pub fn resume(&mut self) -> i32 {
        if !(self.cgroup.is_some() && self.contained) {
            return answer::UNKNOWN_OP;
        }
        if !self.paused {
            return answer::OK;
        }
        if !freeze(self, false) {
            return answer::FAILED;
        }
        self.paused = false;
        answer::OK
    }

    /// What a process joining this workload needs ([`Join`]): `INVALID`
    /// before START or while paused, `NO_SUBJECT` once an isolated workload's
    /// init has ended.
    pub fn join(&self) -> Result<Join, i32> {
        if !self.started || self.paused {
            return Err(answer::INVALID);
        }
        // SAFETY: the slot's own pid descriptor.
        if self.isolated && (self.pidfd < 0 || unsafe { pidfd_exited(self.pidfd) }) {
            return Err(answer::NO_SUBJECT);
        }
        let procs = match (&self.cgroup, self.contained) {
            (Some(dir), true) => Some(
                CString::new(dir.join("cgroup.procs").as_os_str().as_bytes())
                    .map_err(|_| answer::INVALID)?,
            ),
            _ => None,
        };
        let mut namespaces = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWPID;
        if self.own_netns {
            namespaces |= libc::CLONE_NEWNET;
        }
        Ok(Join {
            pidfd: self.pidfd,
            procs,
            isolated: self.isolated,
            namespaces,
        })
    }
}

/// What a process joining a live workload (a command, a terminal) needs,
/// prepared in the parent so the child only issues system calls: the
/// init's pid descriptor (isolated only), whose namespaces it joins — its
/// user namespace with the rest, and its network only when it has one of
/// its own (the host's is not the workload's to enter) — and the
/// `cgroup.procs` of its control group when it lives in one.
pub struct Join {
    /// The slot's own descriptor, borrowed: never closed by the join.
    pidfd: i32,
    procs: Option<CString>,
    pub isolated: bool,
    namespaces: libc::c_int,
}

impl Join {
    /// In the forked child: into the control group (while its path is the
    /// host's), then — isolated — every namespace of the init's at once,
    /// through its pid descriptor, so the join reaches the init or fails,
    /// never a process that took its pid since; then its root. False on any
    /// refusal; the child must then exit. Async-signal-safe.
    ///
    /// # Safety
    /// A forked child before exec.
    pub unsafe fn enter(&self) -> bool {
        if let Some(p) = self.procs.as_ref() {
            let fd = libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            let moved = fd >= 0 && libc::write(fd, b"0".as_ptr().cast(), 1) == 1;
            if fd >= 0 {
                libc::close(fd);
            }
            if !moved {
                return false;
            }
        }
        if !self.isolated {
            return true;
        }
        // The init is non-dumpable for an instant while it changes its
        // identity on its way to its exec, which refuses the join then: a
        // refusal is retried.
        for _ in 0..100 {
            if libc::setns(self.pidfd, self.namespaces) == 0 {
                return libc::chdir(c"/".as_ptr()) == 0;
            }
            if fluxor_host_lane::answer::last_host_errno() != libc::EPERM {
                return false;
            }
            libc::usleep(2000);
        }
        false
    }
}

/// The ids the policy allows at all: a uid or gid of [`SLICE`] or more is
/// none a workload has.
pub const fn id_ok(id: u32) -> bool {
    id < SLICE
}

/// Whether `path` names an existing directory (a root a spawn needs).
pub fn is_dir(path: &Path) -> bool {
    path.is_dir()
}
