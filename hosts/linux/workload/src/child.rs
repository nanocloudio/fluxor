//! What the forked children of a workload run: the intermediate between
//! the provider and the workload's init, the init's own setup and exec, and
//! the helpers a command or a terminal joined to a workload execs through.
//! Everything here runs between a fork and an exec, so it is
//! async-signal-safe: system calls on what the provider prepared before the
//! fork ([`crate::plan`]), no allocation.
//!
//! An isolated workload's intermediate enters the workload's own user
//! namespace (made by the provider, its maps written), then takes its
//! mount, pid, UTS, IPC (and network, when asked) namespaces there, so the
//! user namespace owns them. The init — PID 1 of the new pid namespace —
//! makes its mount namespace private, attaches the root tree the provider
//! mounted mapped through the user namespace over its rootfs path, becomes
//! the namespace's uid 0, makes its own `/dev`, moves each volume's tree
//! onto its mount point, mounts its own `/proc`, pivots, waits at the
//! create/start barrier, and confines itself and takes its identity before
//! it execs.

use crate::plan::openat2_raw;

/// No descriptor: what a function that makes one answers when it cannot.
pub(crate) const NO_FD: i32 = -1;
use crate::plan::{Cred, DevPlan, PlannedBind, ProcCtx, SpawnPlan};

/// Write the calling child's last host error, negated, up the pid relay, so
/// the parent answers CREATE with its Fluxor answer
/// (`fluxor_host_lane::answer::answer_of`), then exit with `code`.
/// Async-signal-safe.
unsafe fn relay_errno_and_exit(pid_w: i32, code: i32) -> ! {
    let e = -fluxor_host_lane::answer::last_host_errno();
    let b = e.to_ne_bytes();
    libc::write(pid_w, b.as_ptr() as *const libc::c_void, 4);
    libc::_exit(code);
}

/// The intermediate child — runs after the provider's fork. MUST be
/// async-signal-safe: only libc calls against pointers prepared in the parent,
/// no allocation. It takes the workload's namespaces (an isolated sandbox:
/// MOUNT, UTS, IPC and PID — NEWPID affects its children, so the init it
/// forks is PID 1 in the new pid ns; a null sandbox: the network domain
/// alone when the spec asks for one), forks the container init, relays the
/// init's host pid up `pid_w`, delivers the signals the runtime asks it to
/// ([`relay`]), and exits with the init's status exactly as its own
/// ([`relay_status`]). A namespace the host refuses is relayed up `pid_w` as
/// `-errno`, and CREATE answers it; any later failure `_exit`s a distinct
/// code so the parent's WAIT surfaces it.
///
/// Parent death: this child is bound to the runtime process (see
/// [`watch_runtime`]) and the init to this child, so a runtime that dies
/// takes every workload with it. Isolated, the init is PID 1 of its pid
/// namespace, and its death ends every process in it. In a null sandbox
/// this child is a child subreaper: every process the workload starts that
/// is orphaned is reparented to it, so when the init ends — by itself, by
/// SIGNAL or DESTROY, or because the runtime died — it kills and reaps every
/// one that is left ([`kill_descendants`]) before it exits.
pub(crate) unsafe fn hp_child(plan: &SpawnPlan, start_r: i32, out_w: i32, pid_w: i32) -> ! {
    watch_runtime(plan.parent);
    // Everything the provider holds goes, but what this child needs: stdio
    // (replaced below), the barrier, the out pipe, the pid relay and an
    // isolated workload's user namespace and trees.
    let mut keep = [-1i32; KEEP_MAX];
    let fixed = [
        libc::STDIN_FILENO,
        libc::STDOUT_FILENO,
        libc::STDERR_FILENO,
        start_r,
        out_w,
        pid_w,
        plan.userns,
        plan.root_tree,
    ];
    keep[..fixed.len()].copy_from_slice(&fixed);
    for (k, b) in keep[fixed.len()..].iter_mut().zip(plan.binds.iter()) {
        *k = b.tree;
    }
    close_all_but(&keep);
    // The intermediate lives exactly as long as the container init, whose
    // status it relays: a stop request meant for the runtime (a terminal's
    // Ctrl-C reaches its whole process group) is not one for it.
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        libc::signal(sig, libc::SIG_IGN);
    }
    if plan.isolate {
        // Isolated sandbox (privileged). Unshare PID + MOUNT|UTS|IPC (+ NET
        // when the spec asks for an own network domain). NEWPID takes effect
        // for our children, so the grandchild we fork becomes PID 1 in the
        // new pid namespace; MOUNT|UTS|IPC (and the netns) apply to us and
        // are inherited by it.
        // Into the workload's own user namespace first, so the namespaces
        // taken next are its: its uid 0 holds them, and nothing of the
        // host's.
        if libc::setns(plan.userns, libc::CLONE_NEWUSER) != 0 {
            relay_errno_and_exit(pid_w, 125);
        }
        // Entering it made this process non-dumpable, which would keep the
        // provider (the namespace's owner) from entering the init's
        // namespaces through its pid descriptor before its exec (the owner
        // network's helper); the init inherits this.
        if libc::prctl(
            libc::PR_SET_DUMPABLE,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            relay_errno_and_exit(pid_w, 125);
        }
        let mut ns_mask =
            libc::CLONE_NEWPID | libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
        if plan.own_netns {
            ns_mask |= libc::CLONE_NEWNET;
        }
        if libc::unshare(ns_mask) != 0 {
            relay_errno_and_exit(pid_w, 125);
        }
    } else {
        // Null sandbox. Own-netns is orthogonal to isolate: unshare just the
        // network domain when the spec asks. Orphans of the workload come
        // to this process, which ends them with the init.
        if plan.own_netns && libc::unshare(libc::CLONE_NEWNET) != 0 {
            relay_errno_and_exit(pid_w, 121);
        }
        if libc::prctl(
            libc::PR_SET_CHILD_SUBREAPER,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            relay_errno_and_exit(pid_w, 120);
        }
    }
    // The init's lifeline: this process holds the only write end, so its
    // end of file is this process gone (the init's `getppid` reads 0 from
    // inside its pid namespace, whatever its parent).
    let mut life = [0i32; 2];
    if libc::pipe2(life.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        relay_errno_and_exit(pid_w, 120);
    }
    let init = libc::fork();
    if init < 0 {
        relay_errno_and_exit(pid_w, 120);
    }
    if init == 0 {
        // Grandchild = container init (PID 1 when isolated). It does the
        // mount surgery (so /proc reflects the new pid namespace) and execs.
        libc::close(life[1]);
        fluxor_host_lane::confine::bind_to_parent_by(life[0]);
        libc::close(pid_w);
        hp_container_body(plan, start_r, out_w, life[0]);
    }
    libc::close(life[0]);
    // Intermediate: relay the container init's host pid up to the provider, then
    // relay its exit status as our own.
    let pb = init.to_ne_bytes();
    libc::write(pid_w, pb.as_ptr() as *const libc::c_void, 4);
    libc::close(pid_w);
    libc::close(start_r); // the grandchild holds its own copy for the barrier
    libc::close(out_w); // only the grandchild should hold the stdout write end
    let status = supervise(plan.parent, init);
    if !plan.isolate {
        kill_descendants();
    }
    relay_status(status);
}

/// The signals an intermediate takes synchronously ([`supervise`]): a child
/// ended, the runtime's parent-death signal, and the runtime's request to
/// signal the init ([`relay`]). Async-signal-safe.
unsafe fn intermediate_signals() -> libc::sigset_t {
    let mut set: libc::sigset_t = core::mem::zeroed();
    libc::sigemptyset(&mut set);
    libc::sigaddset(&mut set, libc::SIGCHLD);
    libc::sigaddset(&mut set, libc::SIGUSR1);
    libc::sigaddset(&mut set, relay_signal());
    set
}

/// The signal that carries the runtime's request to an intermediate: the
/// first real-time signal, queued, so no request is merged with another.
pub(crate) fn relay_signal() -> libc::c_int {
    libc::SIGRTMIN()
}

/// Bind the intermediate to the runtime process `parent`. The signals of
/// [`intermediate_signals`] are blocked first, so each one stays pending
/// until [`supervise`] takes it, whenever it comes; then the parent-death
/// signal is `SIGUSR1`, and the parent is checked once, since a runtime gone
/// before the binding was made would never send it (this child then exits at
/// once). The signal also comes when merely the thread that forked this
/// child exits and it is handed to another thread of the runtime, so
/// [`supervise`] acts on it only when the parent is no longer `parent`: a
/// thread's end alone ends no workload; the runtime's end does.
/// Async-signal-safe.
unsafe fn watch_runtime(parent: i32) {
    let set = intermediate_signals();
    libc::sigprocmask(libc::SIG_BLOCK, &set, core::ptr::null_mut());
    // A child that ends must stay waitable whatever the runtime's own
    // disposition: an ignored SIGCHLD reaps children unseen.
    libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    if libc::prctl(
        libc::PR_SET_PDEATHSIG,
        libc::SIGUSR1 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    ) != 0
        || libc::getppid() != parent
    {
        libc::_exit(110);
    }
}

/// Wait for the init to end, taking the intermediate's signals one at a
/// time: every child that has ended is reaped (in a null sandbox, orphans of
/// the workload); the runtime's end kills the init; a request from the
/// runtime is delivered to the init's process group ([`signal_init`]).
/// Returns the init's wait status. Every request is handled before the init
/// is reaped, so the pid it is delivered to is still the init's — alive, or
/// a zombie only this process can reap. Async-signal-safe.
unsafe fn supervise(parent: i32, init: i32) -> libc::c_int {
    let set = intermediate_signals();
    let relay = relay_signal();
    loop {
        let mut st: libc::c_int = 0;
        let r = libc::waitpid(-1, &mut st, libc::WNOHANG);
        if r == init {
            return st;
        }
        if r > 0 {
            continue; // an orphan of the workload, reaped
        }
        if r < 0 && fluxor_host_lane::answer::last_host_errno() != libc::EINTR {
            libc::_exit(119);
        }
        // Nothing has ended: wait for the next signal.
        let mut info: libc::siginfo_t = core::mem::zeroed();
        let sig = libc::sigwaitinfo(&set, &mut info);
        if sig == libc::SIGUSR1 && libc::getppid() != parent {
            libc::kill(init, libc::SIGKILL);
        } else if sig == relay && info.si_pid() == parent {
            signal_init(init, info.si_value().sival_ptr as usize as libc::c_int);
        }
    }
}

/// Deliver `signo` to the init's process group — the container body makes
/// the init a group leader (`setpgid(0, 0)`) before it execs, so its
/// children hear the signal too — or to the init alone while that group
/// does not exist yet. A number that is no signal is ignored.
/// Async-signal-safe.
unsafe fn signal_init(init: i32, signo: libc::c_int) {
    if !(1..=64).contains(&signo) {
        return;
    }
    if libc::kill(-init, signo) != 0 && fluxor_host_lane::answer::last_host_errno() == libc::ESRCH {
        libc::kill(init, signo);
    }
}

/// Ask the intermediate `pid` — a child of this process not yet reaped, so
/// the pid is still its — to deliver `signo` to its workload's init
/// ([`supervise`]). False when the request could not be queued.
///
/// # Safety
/// `pid` is an unreaped child of this process.
pub(crate) unsafe fn relay(pid: i32, signo: i32) -> bool {
    let value = libc::sigval {
        sival_ptr: signo as usize as *mut libc::c_void,
    };
    libc::sigqueue(pid, relay_signal(), value) == 0
}

/// Exit with `status` as the child it came from did: its exit code, or the
/// same terminating signal (raised on this process with its default action,
/// no core dumped), so a waiter reads one status whichever process it
/// waits for. Async-signal-safe.
pub(crate) unsafe fn relay_status(status: libc::c_int) -> ! {
    if libc::WIFEXITED(status) {
        libc::_exit(libc::WEXITSTATUS(status));
    }
    if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, core::ptr::null_mut());
        libc::kill(libc::getpid(), sig);
        libc::_exit(128 + sig);
    }
    libc::_exit(118);
}

/// Kill and reap every child of this process (a child subreaper) until it
/// has none: each round kills every child it has now ([`kill_children`]) and
/// reaps one, and a killed child's own children are reparented here for the
/// next round, so the whole tree goes whatever its process groups and
/// sessions. A pid killed is always one this process has not reaped, so it
/// is never a stranger's. Allocation-free. Async-signal-safe.
unsafe fn kill_descendants() {
    loop {
        kill_children();
        let mut st: libc::c_int = 0;
        let r = libc::waitpid(-1, &mut st, 0);
        if r < 0 && fluxor_host_lane::answer::last_host_errno() == libc::ECHILD {
            return;
        }
    }
}

/// `SIGKILL` every child of this process: those
/// `/proc/thread-self/children` names, or, on a kernel without that file
/// (`CONFIG_PROC_CHILDREN`), every process whose `/proc/<pid>/stat` names
/// this one its parent. Allocation-free. Async-signal-safe.
unsafe fn kill_children() {
    let fd = libc::open(
        c"/proc/thread-self/children".as_ptr(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if fd < 0 {
        kill_children_by_scan();
        return;
    }
    let mut buf = [0u8; 512];
    let mut pid: i32 = 0;
    loop {
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        if n <= 0 {
            break;
        }
        for &c in &buf[..n as usize] {
            if c.is_ascii_digit() {
                pid = pid.saturating_mul(10).saturating_add(i32::from(c - b'0'));
            } else {
                if pid > 0 {
                    libc::kill(pid, libc::SIGKILL);
                }
                pid = 0;
            }
        }
    }
    if pid > 0 {
        libc::kill(pid, libc::SIGKILL);
    }
    libc::close(fd);
}

/// [`kill_children`] by a walk of `/proc`: each numeric entry's `stat`
/// read, its parent (the field after the parenthesised command) compared
/// with this process. Allocation-free. Async-signal-safe.
unsafe fn kill_children_by_scan() {
    let me = libc::getpid();
    let dir = libc::open(
        c"/proc".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dir < 0 {
        return;
    }
    let mut ents = [0u8; 4096];
    loop {
        let n = libc::syscall(libc::SYS_getdents64, dir, ents.as_mut_ptr(), ents.len());
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + 19 < n as usize {
            // `linux_dirent64`: ino:u64, off:i64, reclen:u16, type:u8, name.
            let reclen = u16::from_ne_bytes([ents[off + 16], ents[off + 17]]) as usize;
            if reclen == 0 {
                break;
            }
            let name = &ents[off + 19..off + reclen];
            let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            let pid = decimal(&name[..len]);
            if pid > 0 && parent_in_stat(dir, &name[..len]) == me {
                libc::kill(pid, libc::SIGKILL);
            }
            off += reclen;
        }
    }
    libc::close(dir);
}

/// The parent pid in `/proc/<name>/stat`, read through the `/proc`
/// directory `proc`; 0 when it cannot be read. Async-signal-safe.
unsafe fn parent_in_stat(proc: i32, name: &[u8]) -> i32 {
    let mut path = [0u8; 32];
    if name.len() + 6 > path.len() {
        return 0;
    }
    path[..name.len()].copy_from_slice(name);
    path[name.len()..name.len() + 5].copy_from_slice(b"/stat");
    let fd = libc::openat(proc, path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return 0;
    }
    let mut buf = [0u8; 512];
    let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
    libc::close(fd);
    if n <= 0 {
        return 0;
    }
    let text = &buf[..n as usize];
    // `pid (comm) state ppid …`: the command may itself hold `)`.
    let Some(close) = text.iter().rposition(|&b| b == b')') else {
        return 0;
    };
    let mut fields = text[close + 1..]
        .split(|&b| b == b' ')
        .filter(|f| !f.is_empty());
    let _state = fields.next();
    decimal(fields.next().unwrap_or(&[]))
}

/// `b` as a decimal pid; 0 when it is empty or holds anything but digits.
/// Async-signal-safe.
pub(crate) fn decimal(b: &[u8]) -> i32 {
    let mut n: i32 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return 0;
        }
        n = n.saturating_mul(10).saturating_add(i32::from(c - b'0'));
    }
    n
}

/// In a child that joined an isolated workload's namespaces (an EXEC, a
/// TTY session): fork once more, so the process that execs is inside the
/// workload's pid namespace — joining one places only a process's children
/// there. This process keeps nothing open but the inner one's lifeline,
/// waits for it, and exits with its status exactly ([`relay_status`]); it
/// returns only in the inner one, with the lifeline's read end, which binds
/// it to this one ([`fluxor_host_lane::confine::bind_to_parent_by`]). Async-signal-safe.
pub(crate) unsafe fn enter_pid_namespace() -> i32 {
    let mut life = [0i32; 2];
    if libc::pipe2(life.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        libc::_exit(125);
    }
    let inner = libc::fork();
    if inner < 0 {
        libc::_exit(125);
    }
    if inner == 0 {
        libc::close(life[1]);
        fluxor_host_lane::confine::bind_to_parent_by(life[0]);
        return life[0];
    }
    libc::close(life[0]);
    close_all_but(&[life[1]]);
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        libc::signal(sig, libc::SIG_IGN);
    }
    let mut status: libc::c_int = 0;
    loop {
        let r = libc::waitpid(inner, &mut status, 0);
        if r == inner {
            break;
        }
        if r < 0 && fluxor_host_lane::answer::last_host_errno() == libc::EINTR {
            continue;
        }
        libc::_exit(119);
    }
    relay_status(status);
}

/// Every signal back to its default disposition and none blocked: a child
/// starts from what a fresh process has, not from the runtime's state (it
/// ignores SIGPIPE, and an ignored signal stays ignored across exec).
/// Async-signal-safe.
pub(crate) unsafe fn reset_signals() {
    let mut sa: libc::sigaction = core::mem::zeroed();
    sa.sa_sigaction = libc::SIG_DFL;
    libc::sigemptyset(&mut sa.sa_mask);
    // Linux numbers signals 1..=64 (SIGKILL and SIGSTOP refuse; harmless).
    for sig in 1..=64 {
        libc::sigaction(sig, &sa, core::ptr::null_mut());
    }
    let mut none: libc::sigset_t = core::mem::zeroed();
    libc::sigemptyset(&mut none);
    libc::sigprocmask(libc::SIG_SETMASK, &none, core::ptr::null_mut());
}

/// Point stdin at the host's `/dev/null` and stdout and stderr at `out_w`
/// (closed after). False when `/dev/null` cannot be opened: the child must
/// then not run, since its stdin would still be the runtime's.
/// Async-signal-safe.
unsafe fn wire_stdio(out_w: i32) -> bool {
    let nfd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
    if nfd < 0 || libc::dup2(nfd, libc::STDIN_FILENO) < 0 {
        return false;
    }
    if nfd > 2 {
        libc::close(nfd);
    }
    if libc::dup2(out_w, libc::STDOUT_FILENO) < 0 || libc::dup2(out_w, libc::STDERR_FILENO) < 0 {
        return false;
    }
    if out_w > 2 {
        libc::close(out_w);
    }
    true
}

/// The container-process body — stdio, mounts (isolated), the create/start
/// barrier, the working directory, the confinement and the identity, then
/// exec. Runs as the container init (grandchild) in an isolated sandbox, or
/// as the direct child in a null sandbox; its namespaces are already
/// unshared by the caller in the isolated case. `lifeline` is the init's
/// read end of its parent's lifeline (`hp_child`).
unsafe fn hp_container_body(plan: &SpawnPlan, start_r: i32, out_w: i32, lifeline: i32) -> ! {
    // Become a process-group leader so SIGNAL/DESTROY can deliver to the
    // whole group (`kill(-pgid)`) and children of the container init hear a
    // SIGTERM too. Fork inherits the parent's pgid, so the double-fork alone
    // does not make one. No controlling terminal to detach here (stdio is the
    // out pipe), so setpgid suffices; the TTY session path does its own
    // setsid.
    libc::setpgid(0, 0);
    reset_signals();
    // stdio first, while `/dev/null` is still the host's: a rootfs need not
    // have one, and one it has is the image's.
    if !wire_stdio(out_w) {
        libc::_exit(113);
    }
    if plan.isolate {
        // Make `/` a private recursive mount so our mount changes don't
        // propagate to the host — the first step, before any mount.
        let slash = c"/".as_ptr();
        let none = c"none".as_ptr();
        if libc::mount(
            none,
            slash,
            core::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            core::ptr::null(),
        ) != 0
        {
            libc::_exit(124);
        }
        if let Some(rootfs) = plan.rootfs.as_ref() {
            // The host's device nodes, before the pivot leaves its `/dev`
            // behind; then the root — the tree the provider mounted mapped
            // through this user namespace, `nodev` throughout, so no node
            // the workload makes in its root or a volume opens a device —
            // attached over the rootfs path, which is resolved while this
            // process still holds the provider's identity (the path's
            // directories are the provider's). The mount namespace is
            // already private, so none of this propagates to the host.
            let mut devs = [-1i32; DEV_NODES.len()];
            if !clone_host_devices(&mut devs) {
                libc::_exit(112);
            }
            let tun = if plan.dev.tun {
                clone_host_node(c"/dev/net/tun")
            } else {
                NO_FD
            };
            if plan.dev.tun && tun < 0 {
                libc::_exit(112);
            }
            if !attach_root(plan.root_tree, rootfs) {
                libc::_exit(123);
            }
            let rfd = libc::open(
                rootfs.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if rfd < 0 {
                libc::_exit(123);
            }
            // Its uid 0 from here: what is made in its root (the mount
            // points, `/dev`, `/proc`, the working directory) lands with
            // its own ids, which the root's mapping writes unshifted.
            if !become_namespace_root() {
                libc::_exit(115);
            }
            // Then its own `/dev`, and the volumes (which may land in it).
            if !make_dev(rfd, &devs, tun, &plan.dev) {
                libc::_exit(112);
            }
            for d in devs.into_iter().chain([tun]) {
                if d >= 0 {
                    libc::close(d);
                }
            }
            if !bind_volumes(rfd, &plan.binds) {
                libc::_exit(121);
            }
            // A fresh /proc — mounted by the init, so it shows the new pid
            // namespace with the init as PID 1 — with the host's controls in
            // it read-only or masked.
            if !mount_proc(rfd) {
                libc::_exit(117);
            }
            if !hp_pivot_into(rfd) {
                libc::_exit(123);
            }
            libc::close(rfd);
        } else if !become_namespace_root() {
            libc::_exit(115);
        }
    }
    // A null sandbox with a rootfs is not rooted in it (no mount namespace to
    // pivot in): it only STARTS there — `proc.cwd` is joined under it.

    // The create/start barrier: block until HP_START releases us.
    let mut b = [0u8; 1];
    loop {
        let n = libc::read(start_r, b.as_mut_ptr() as *mut libc::c_void, 1);
        if n == 1 {
            break;
        }
        if n < 0 && fluxor_host_lane::answer::last_host_errno() == libc::EINTR {
            continue;
        }
        // Parent closed the pipe without releasing (create aborted) → exit.
        libc::_exit(122);
    }
    libc::close(start_r);

    // Where it starts: missing inside an isolated rootfs, it is created
    // there (the workload's own filesystem) and entered again.
    let cwd = plan.proc.cwd.as_ref().map_or(c"/".as_ptr(), |c| c.as_ptr());
    if libc::chdir(cwd) != 0 {
        for d in &plan.proc.cwd_dirs {
            libc::mkdir(d.as_ptr(), 0o755);
        }
        if libc::chdir(cwd) != 0 {
            libc::_exit(116);
        }
    }
    // The root read-only, after everything that writes to it (the volume
    // mount points, /proc, the working directory) and before the identity
    // change takes the privilege.
    if plan.root_read_only && !set_mount_attr(c"/", libc::MOUNT_ATTR_RDONLY, false) {
        libc::_exit(114);
    }
    // Who it runs as and what it may do, last: the mounts and the cwd above
    // may need the runtime's privilege. The identity change clears the
    // parent-death binding, so it is made again after it.
    if !plan.proc.confine.enter() {
        libc::_exit(111);
    }
    if let Some(c) = plan.proc.cred.as_ref() {
        if !apply_cred(c) {
            libc::_exit(115);
        }
    }
    fluxor_host_lane::confine::bind_to_parent_by(lifeline);
    if !plan.proc.confine.settle() {
        libc::_exit(111);
    }
    exec_with(&plan.argv_ptrs, &plan.envp_ptrs, &plan.proc);
}

/// `RESOLVE_*` for a path inside a workload's rootfs: `..` and absolute
/// symlinks stop at the root, and no `/proc` magic link leads out of it.
const IN_ROOT: u64 = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS;

/// `move_mount(2)` flags (`<linux/mount.h>`): the source and the target are
/// the descriptors themselves.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x0000_0040;

/// Bind every planned volume into the rootfs `rfd` (see the module
/// header). False on the first one that cannot be bound. Async-signal-safe.
unsafe fn bind_volumes(rfd: i32, binds: &[PlannedBind]) -> bool {
    binds.iter().all(|b| bind_volume(rfd, b))
}

/// The device nodes of a workload's `/dev`, bound from the host's (the OCI
/// default devices).
const DEV_NODES: [&core::ffi::CStr; 6] = [c"null", c"zero", c"full", c"random", c"urandom", c"tty"];
/// The same nodes on the host.
const DEV_HOST: [&core::ffi::CStr; 6] = [
    c"/dev/null",
    c"/dev/zero",
    c"/dev/full",
    c"/dev/random",
    c"/dev/urandom",
    c"/dev/tty",
];
/// The links of a workload's `/dev`: name, target.
const DEV_LINKS: [(&core::ffi::CStr, &core::ffi::CStr); 5] = [
    (c"fd", c"/proc/self/fd"),
    (c"stdin", c"/proc/self/fd/0"),
    (c"stdout", c"/proc/self/fd/1"),
    (c"stderr", c"/proc/self/fd/2"),
    (c"ptmx", c"pts/ptmx"),
];

/// `fsconfig(2)` commands and the `fsopen`/`fsmount` close-on-exec flags
/// (`<linux/mount.h>`).
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;

/// Clone each host device node of [`DEV_HOST`] as a detached mount of that
/// one file, into `out` (-1 for a node the host lacks). False on any other
/// failure. Async-signal-safe.
unsafe fn clone_host_devices(out: &mut [i32; DEV_NODES.len()]) -> bool {
    for (i, path) in DEV_HOST.iter().enumerate() {
        let t = clone_host_node(path);
        if t < 0 {
            if fluxor_host_lane::answer::last_host_errno() == libc::ENOENT {
                continue;
            }
            return false;
        }
        out[i] = t;
    }
    true
}

/// The host node at `path` as a detached mount of that one file, or -1.
/// Async-signal-safe.
unsafe fn clone_host_node(path: &core::ffi::CStr) -> i32 {
    libc::syscall(
        libc::SYS_open_tree,
        libc::AT_FDCWD,
        path.as_ptr(),
        libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
    ) as i32
}

/// Bind the detached node mount `src` onto a new file `name` in the
/// directory `dir`. Async-signal-safe.
unsafe fn bind_node(dir: i32, name: &core::ffi::CStr, src: i32) -> bool {
    let f = libc::openat(
        dir,
        name.as_ptr(),
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o666 as libc::c_uint,
    );
    if f < 0 {
        return false;
    }
    libc::close(f);
    let t = libc::openat(
        dir,
        name.as_ptr(),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = t >= 0 && move_mount_to(src, t);
    if t >= 0 {
        libc::close(t);
    }
    ok
}

/// A new, detached mount of a fresh `fstype` filesystem configured with
/// `opts` and the `MOUNT_ATTR_*` `attrs`: the mount's descriptor, or -1.
/// Async-signal-safe.
unsafe fn new_fs(
    fstype: &core::ffi::CStr,
    opts: &[(&core::ffi::CStr, &core::ffi::CStr)],
    attrs: u64,
) -> i32 {
    let fs = libc::syscall(libc::SYS_fsopen, fstype.as_ptr(), FSOPEN_CLOEXEC) as i32;
    if fs < 0 {
        return NO_FD;
    }
    let mut ok = true;
    for (k, v) in opts {
        ok = ok
            && libc::syscall(
                libc::SYS_fsconfig,
                fs,
                FSCONFIG_SET_STRING,
                k.as_ptr(),
                v.as_ptr(),
                0,
            ) == 0;
    }
    ok = ok
        && libc::syscall(
            libc::SYS_fsconfig,
            fs,
            FSCONFIG_CMD_CREATE,
            core::ptr::null::<libc::c_char>(),
            core::ptr::null::<libc::c_void>(),
            0,
        ) == 0;
    let m = if ok {
        libc::syscall(
            libc::SYS_fsmount,
            fs,
            FSMOUNT_CLOEXEC,
            attrs as libc::c_uint,
        ) as i32
    } else {
        NO_FD
    };
    libc::close(fs);
    m
}

/// Attach the detached mount `m` onto the directory `name` in `dir` (made
/// when absent), resolved without following a symlink. Closes `m`.
/// Async-signal-safe.
unsafe fn attach_at(m: i32, dir: i32, name: &core::ffi::CStr) -> bool {
    if m < 0 {
        return false;
    }
    libc::mkdirat(dir, name.as_ptr(), 0o755);
    let at = libc::openat(
        dir,
        name.as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = at >= 0 && move_mount_to(m, at);
    if at >= 0 {
        libc::close(at);
    }
    libc::close(m);
    ok
}

/// Give the rootfs `rfd` a `/dev` of its own, the OCI default one: a memory
/// filesystem (`0755`, `nosuid`, `noexec`, `nodev`, sized by `dev`) at
/// `/dev`, resolved inside the root; the host's [`DEV_NODES`] bound onto
/// files in it (`devs`, a node the host lacks left out); `/dev/pts` a new
/// `devpts` instance (`ptmxmode=0666`, `mode=0620`, `gid=5`); the host's
/// `/dev/net/tun` at `/dev/net/tun` when `tun` holds it; `/dev/shm` a
/// memory filesystem (`1777`, `nosuid`, `nodev`, `noexec`) sized by `dev`;
/// and the [`DEV_LINKS`]. Every mount is made detached and attached by
/// descriptor, and everything inside is created through the new
/// filesystem's own descriptor, so no path is looked up twice.
/// Async-signal-safe.
unsafe fn make_dev(rfd: i32, devs: &[i32; DEV_NODES.len()], tun: i32, dev: &DevPlan) -> bool {
    libc::mkdirat(rfd, c"dev".as_ptr(), 0o755);
    let at = openat2_raw(
        rfd,
        c"dev".as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        IN_ROOT,
    );
    if at < 0 {
        return false;
    }
    let m = new_fs(
        c"tmpfs",
        &[
            (c"mode", c"755"),
            (c"size", &dev.size),
            (c"nr_inodes", &dev.inodes),
        ],
        libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | libc::MOUNT_ATTR_NODEV,
    );
    let attached = m >= 0 && move_mount_to(m, at);
    libc::close(at);
    if !attached {
        if m >= 0 {
            libc::close(m);
        }
        return false;
    }
    // `m` is the new filesystem's root, attached: everything below is made
    // through it.
    let mut ok = true;
    for (name, &src) in DEV_NODES.iter().zip(devs.iter()) {
        if src >= 0 {
            ok = ok && bind_node(m, name, src);
        }
    }
    if ok && tun >= 0 {
        ok = libc::mkdirat(m, c"net".as_ptr(), 0o755) == 0;
        let net = if ok {
            libc::openat(
                m,
                c"net".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        } else {
            NO_FD
        };
        ok = net >= 0 && bind_node(net, c"tun", tun);
        if net >= 0 {
            libc::close(net);
        }
    }
    ok = ok
        && attach_at(
            new_fs(
                c"devpts",
                &[(c"ptmxmode", c"0666"), (c"mode", c"0620"), (c"gid", c"5")],
                libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC,
            ),
            m,
            c"pts",
        );
    ok = ok
        && attach_at(
            new_fs(
                c"tmpfs",
                &[(c"mode", c"1777"), (c"size", &dev.shm_size)],
                libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | libc::MOUNT_ATTR_NODEV,
            ),
            m,
            c"shm",
        );
    for (name, to) in DEV_LINKS {
        ok = ok && libc::symlinkat(to.as_ptr(), m, name.as_ptr()) == 0;
    }
    libc::close(m);
    ok
}

/// Attach the root tree `tree` (detached, mounted mapped and `nodev`
/// throughout by the provider) over `rootfs`. Async-signal-safe.
unsafe fn attach_root(tree: i32, rootfs: &core::ffi::CStr) -> bool {
    tree >= 0
        && libc::syscall(
            libc::SYS_move_mount,
            tree,
            c"".as_ptr(),
            libc::AT_FDCWD,
            rootfs.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        ) == 0
}

/// Become uid 0 and gid 0 of the user namespace this process entered, with
/// no supplementary group: the namespace's owner keeps every capability in
/// it across the change. Raw system calls, this thread being the process.
/// Async-signal-safe.
pub(crate) unsafe fn become_namespace_root() -> bool {
    libc::syscall(
        libc::SYS_setgroups,
        0usize,
        core::ptr::null::<libc::gid_t>(),
    ) == 0
        && libc::syscall(libc::SYS_setresgid, 0u32, 0u32, 0u32) == 0
        && libc::syscall(libc::SYS_setresuid, 0u32, 0u32, 0u32) == 0
}

/// `mount_setattr(2)`: add the `MOUNT_ATTR_*` `attr` to the mount at `path`
/// — it alone, or with `recursive` every mount beneath it too — keeping
/// every other attribute it has. Async-signal-safe.
unsafe fn set_mount_attr(path: &core::ffi::CStr, attr: u64, recursive: bool) -> bool {
    mount_setattr(
        libc::AT_FDCWD,
        path.as_ptr(),
        if recursive { libc::AT_RECURSIVE } else { 0 },
        attr,
    )
}

/// `mount_setattr(2)` on `dirfd`/`path` with `flags`, adding `attr`.
/// Async-signal-safe.
unsafe fn mount_setattr(
    dirfd: i32,
    path: *const libc::c_char,
    flags: libc::c_int,
    attr: u64,
) -> bool {
    let a = libc::mount_attr {
        attr_set: attr,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    libc::syscall(
        libc::SYS_mount_setattr,
        dirfd,
        path,
        flags as libc::c_uint,
        &a as *const libc::mount_attr,
        core::mem::size_of::<libc::mount_attr>(),
    ) == 0
}

/// Move the detached mount `m` onto the mount point `dst`, both
/// descriptors. Async-signal-safe.
unsafe fn move_mount_to(m: i32, dst: i32) -> bool {
    libc::syscall(
        libc::SYS_move_mount,
        m,
        c"".as_ptr(),
        dst,
        c"".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
    ) == 0
}

/// Bind one volume: its tree (cloned from its source and mounted mapped by
/// the provider, `nodev` and read-only as asked throughout) moved onto its
/// mount point, made and resolved inside the rootfs `rfd`.
/// Async-signal-safe.
unsafe fn bind_volume(rfd: i32, b: &PlannedBind) -> bool {
    if b.tree < 0 {
        return false;
    }
    let dst = mount_point(rfd, b);
    let ok = dst >= 0 && move_mount_to(b.tree, dst);
    if dst >= 0 {
        libc::close(dst);
    }
    ok
}

/// Make `b`'s mount point inside the rootfs `rfd` — every missing directory
/// on the way (mode 0755) and, for a file, an empty file — each step's
/// directory resolved inside the root, so no symlink of the image's places
/// any of it on the host. Returns an `O_PATH` descriptor of the mount point
/// (of the source's kind), or -1. Async-signal-safe.
unsafe fn mount_point(rfd: i32, b: &PlannedBind) -> i32 {
    let last = b.steps.len().saturating_sub(1);
    for (i, (parent, name)) in b.steps.iter().enumerate() {
        let pfd = openat2_raw(
            rfd,
            parent.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            IN_ROOT,
        );
        if pfd < 0 {
            return NO_FD;
        }
        // Either call fails harmlessly on a name that exists (a symlink
        // included: neither follows one); the resolution below decides.
        if i < last || !b.file {
            libc::mkdirat(pfd, name.as_ptr(), 0o755);
        } else {
            let fd = libc::openat(
                pfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            );
            if fd >= 0 {
                libc::close(fd);
            }
        }
        libc::close(pfd);
    }
    let dir = if b.file { 0 } else { libc::O_DIRECTORY };
    let dfd = openat2_raw(
        rfd,
        b.target.as_ptr(),
        libc::O_PATH | libc::O_CLOEXEC | dir,
        IN_ROOT,
    );
    if dfd < 0 {
        return NO_FD;
    }
    let mut st: libc::stat = core::mem::zeroed();
    if b.file && (libc::fstat(dfd, &mut st) != 0 || st.st_mode & libc::S_IFMT == libc::S_IFDIR) {
        libc::close(dfd);
        return NO_FD;
    }
    dfd
}

/// The most descriptors [`close_all_but`] keeps: the intermediate's own and
/// an isolated workload's trees, one per volume and its root.
pub(crate) const KEEP_MAX: usize = 64;

/// Close every descriptor of this process except `keep` (at most [`KEEP_MAX`];
/// negatives ignored). For a forked child before exec: async-signal-safe —
/// the keep-set is sorted on the stack, the gaps between its members are
/// closed with `close_range`, and a kernel without it gets a raw `close`
/// loop up to the descriptor limit. Nothing is allocated and /proc is not
/// read.
pub(crate) unsafe fn close_all_but(keep: &[i32]) {
    let mut k = [0u32; KEEP_MAX];
    let mut n = 0;
    for &fd in keep {
        if fd >= 0 && n < k.len() {
            k[n] = fd as u32;
            n += 1;
        }
    }
    let mut i = 1;
    while i < n {
        let mut j = i;
        while j > 0 && k[j - 1] > k[j] {
            k.swap(j - 1, j);
            j -= 1;
        }
        i += 1;
    }
    let mut lo: u32 = 0;
    for &fd in k.iter().take(n) {
        if fd > lo {
            close_span(lo, fd - 1);
        }
        lo = lo.max(fd.saturating_add(1));
    }
    close_span(lo, u32::MAX);
}

/// Close descriptors `lo..=hi`: `close_range`, else a `close` loop bounded by
/// `RLIMIT_NOFILE` (a descriptor is always below the limit it was opened
/// under). Async-signal-safe.
unsafe fn close_span(lo: u32, hi: u32) {
    if libc::syscall(libc::SYS_close_range, lo, hi, 0u32) == 0 {
        return;
    }
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let limit = if libc::syscall(
        libc::SYS_prlimit64,
        0,
        libc::RLIMIT_NOFILE,
        core::ptr::null::<libc::rlimit>(),
        &mut rl as *mut libc::rlimit,
    ) == 0
    {
        // The kernel's own ceiling on any process's table (`fs.nr_open`'s
        // maximum) bounds an unlimited soft limit.
        rl.rlim_cur.min(1 << 30)
    } else {
        1 << 20
    };
    let end = (u64::from(hi) + 1).min(limit);
    let mut fd = u64::from(lo);
    while fd < end {
        libc::syscall(libc::SYS_close, fd as libc::c_long);
        fd += 1;
    }
}

/// Become `c`: supplementary groups, then gid, then uid (all three ids of
/// each, so nothing can be regained). Raw syscalls: they change this thread
/// only, which in a forked child is the process — glibc's wrappers would
/// try to broadcast to threads the child does not have. False on any
/// refusal.
unsafe fn apply_cred(c: &Cred) -> bool {
    libc::syscall(libc::SYS_setgroups, c.groups.len(), c.groups.as_ptr()) == 0
        && libc::syscall(libc::SYS_setresgid, c.gid, c.gid, c.gid) == 0
        && libc::syscall(libc::SYS_setresuid, c.uid, c.uid, c.uid) == 0
}

/// A process joining a live workload (EXEC, TTY): into its cwd (it stays at
/// the root it entered when that is gone), then its confinement and its
/// identity — a refused one exits (115 the identity, 111 the confinement)
/// rather than run as the runtime — bound to `parent`, the runtime, again
/// after the identity change.
pub(crate) unsafe fn enter_as_workload(proc: &ProcCtx, parent: i32, lifeline: i32) {
    if let Some(c) = proc.cwd.as_ref() {
        libc::chdir(c.as_ptr());
    }
    if !proc.confine.enter() {
        libc::_exit(111);
    }
    if let Some(c) = proc.cred.as_ref() {
        if !apply_cred(c) {
            libc::_exit(115);
        }
    }
    if lifeline >= 0 {
        fluxor_host_lane::confine::bind_to_parent_by(lifeline);
    } else {
        fluxor_host_lane::confine::bind_to_parent(parent);
    }
    if !proc.confine.settle() {
        libc::_exit(111);
    }
}

/// execve `argv` with exactly `envp` — never the runtime's environment. A
/// bare argv[0] is looked up on the workload's own search path, in its own
/// root, by execvp's rules (an empty entry is the cwd; a hit that is not
/// executable is remembered, the search goes on). Exits 127 when nothing
/// was found, 126 when something was but could not be run. Async-signal-
/// safe: the candidate path is built on the stack.
pub(crate) unsafe fn exec_with(
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
    proc: &ProcCtx,
) -> ! {
    // The system-call filter, last before the exec.
    if !proc.confine.seal() {
        libc::_exit(111);
    }
    let file = argv[0];
    let flen = libc::strlen(file);
    if flen == 0 {
        libc::_exit(127);
    }
    if !libc::strchr(file, b'/' as libc::c_int).is_null() {
        libc::execve(file, argv.as_ptr(), envp.as_ptr());
        let e = fluxor_host_lane::answer::last_host_errno();
        libc::_exit(if e == libc::ENOENT || e == libc::ENOTDIR {
            127
        } else {
            126
        });
    }
    // A plan given no environment still searches the default path, never
    // the runtime's.
    const DEFAULT: &core::ffi::CStr =
        c"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let search = proc
        .search
        .as_deref()
        .unwrap_or(DEFAULT)
        .as_ptr()
        .cast::<u8>();
    let mut buf = [0u8; 4096];
    let mut found = false;
    let mut p = search;
    loop {
        let mut q = p;
        while *q != 0 && *q != b':' {
            q = q.add(1);
        }
        let seg = q.offset_from(p) as usize;
        let (dir, dlen) = if seg == 0 {
            (b".".as_ptr(), 1)
        } else {
            (p, seg)
        };
        if dlen + 1 + flen < buf.len() {
            core::ptr::copy_nonoverlapping(dir, buf.as_mut_ptr(), dlen);
            buf[dlen] = b'/';
            core::ptr::copy_nonoverlapping(file.cast::<u8>(), buf.as_mut_ptr().add(dlen + 1), flen);
            buf[dlen + 1 + flen] = 0;
            libc::execve(
                buf.as_ptr() as *const libc::c_char,
                argv.as_ptr(),
                envp.as_ptr(),
            );
            let e = fluxor_host_lane::answer::last_host_errno();
            if e != libc::ENOENT
                && e != libc::ENOTDIR
                && e != libc::ESTALE
                && e != libc::ELOOP
                && e != libc::ENAMETOOLONG
            {
                found = true;
            }
        }
        if *q == 0 {
            break;
        }
        p = q.add(1);
    }
    libc::_exit(if found { 126 } else { 127 });
}

/// pivot_root into the root `rfd` names (the attached root tree), and
/// detach the old root, so nothing of the host's tree is left reachable.
/// The root is entered by its descriptor: its path's directories are the
/// provider's, which this process no longer is. A root `pivot_root(2)`
/// refuses (the initial ramfs) refuses the workload: moving the new root
/// over it and `chroot`ing would leave the old root reachable to a process
/// holding `CAP_SYS_CHROOT`, a default capability. True on success, false
/// on failure. Async-signal-safe.
unsafe fn hp_pivot_into(rfd: i32) -> bool {
    if libc::fchdir(rfd) != 0 {
        return false;
    }
    // put_old = "." (the new root's cwd); pivot_root(".", ".") stacks the
    // old root on "/", where it is detached.
    let dot = c".".as_ptr();
    if libc::syscall(libc::SYS_pivot_root, dot, dot) != 0 {
        return false;
    }
    if libc::umount2(c"/".as_ptr(), libc::MNT_DETACH) != 0 {
        return false;
    }
    true
}

/// The entries of a workload's `/proc` made read-only: the host's controls
/// a uid 0 could otherwise write — sysctls, the magic SysRq key, interrupt
/// affinity, bus and filesystem settings (the Docker defaults).
const PROC_READ_ONLY: [&core::ffi::CStr; 5] = [c"bus", c"fs", c"irq", c"sys", c"sysrq-trigger"];
/// The entries of a workload's `/proc` masked — the host's `/dev/null` over
/// a file, an empty read-only memory filesystem over a directory: the host's memory,
/// keyrings and kernel timing internals (the Docker defaults).
const PROC_MASKED: [&core::ffi::CStr; 9] = [
    c"acpi",
    c"asound",
    c"kcore",
    c"keys",
    c"latency_stats",
    c"sched_debug",
    c"scsi",
    c"timer_list",
    c"timer_stats",
];

/// Mount the workload's own `/proc` (a new instance, `nosuid,nodev,noexec`,
/// showing the calling process's pid namespace) at `/proc` of the rootfs
/// `rfd`, resolved inside it and made when absent, then make each of
/// [`PROC_READ_ONLY`] read-only and mask each of [`PROC_MASKED`]; an entry
/// this kernel lacks is skipped. Made before the pivot, while the host's own
/// `/proc` is in view: a kernel admits a new proc instance in a user
/// namespace only beside a fully visible one. Every mount is made detached
/// and attached by descriptor. False on any other failure.
/// Async-signal-safe.
unsafe fn mount_proc(rfd: i32) -> bool {
    libc::mkdirat(rfd, c"proc".as_ptr(), 0o555);
    let at = openat2_raw(
        rfd,
        c"proc".as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        IN_ROOT,
    );
    if at < 0 {
        return false;
    }
    let m = new_fs(
        c"proc",
        &[],
        libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | libc::MOUNT_ATTR_NODEV,
    );
    let attached = m >= 0 && move_mount_to(m, at);
    libc::close(at);
    if !attached {
        if m >= 0 {
            libc::close(m);
        }
        return false;
    }
    let ok = PROC_READ_ONLY.iter().all(|name| proc_read_only(m, name))
        && PROC_MASKED.iter().all(|name| proc_mask(m, name));
    libc::close(m);
    ok
}

/// Bind `name` of the attached `/proc` `m` onto itself read-only (and
/// `nosuid,nodev,noexec`), everything beneath it included. True as well
/// when the kernel has no such entry. Async-signal-safe.
unsafe fn proc_read_only(m: i32, name: &core::ffi::CStr) -> bool {
    let tree = libc::syscall(
        libc::SYS_open_tree,
        m,
        name.as_ptr(),
        libc::OPEN_TREE_CLONE
            | libc::OPEN_TREE_CLOEXEC
            | libc::AT_RECURSIVE as libc::c_uint
            | libc::AT_SYMLINK_NOFOLLOW as libc::c_uint,
    ) as i32;
    if tree < 0 {
        return fluxor_host_lane::answer::last_host_errno() == libc::ENOENT;
    }
    let dst = libc::openat(
        m,
        name.as_ptr(),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = dst >= 0
        && mount_setattr(
            tree,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
            libc::MOUNT_ATTR_RDONLY
                | libc::MOUNT_ATTR_NOSUID
                | libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOEXEC,
        )
        && move_mount_to(tree, dst);
    if dst >= 0 {
        libc::close(dst);
    }
    libc::close(tree);
    ok
}

/// Mask `name` of the attached `/proc` `m`: the host's `/dev/null` bound
/// over a file, an empty read-only memory filesystem over a directory. True
/// as well when the kernel has no such entry. Async-signal-safe.
unsafe fn proc_mask(m: i32, name: &core::ffi::CStr) -> bool {
    let mut st: libc::stat = core::mem::zeroed();
    if libc::fstatat(m, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
        return fluxor_host_lane::answer::last_host_errno() == libc::ENOENT;
    }
    let over = if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        new_fs(
            c"tmpfs",
            &[(c"mode", c"555"), (c"size", c"4096"), (c"nr_inodes", c"1")],
            libc::MOUNT_ATTR_RDONLY
                | libc::MOUNT_ATTR_NOSUID
                | libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOEXEC,
        )
    } else {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c"/dev/null".as_ptr(),
            libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
        ) as i32
    };
    if over < 0 {
        return false;
    }
    let dst = libc::openat(
        m,
        name.as_ptr(),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = dst >= 0 && move_mount_to(over, dst);
    if dst >= 0 {
        libc::close(dst);
    }
    libc::close(over);
    ok
}
