// ── The domain loop's wait ──────────────────────────────────────────────────
//
// Between passes the runtime thread blocks in one `ppoll` over the sources
// that can give it work:
//
//   * an `eventfd` that the power table's ring writes (`linux::power`): a
//     latched module wake, from this thread, a host-lane reader thread or a
//     provider callback;
//   * the same `eventfd`, written by the stop-signal handler (`write(2)` is
//     async-signal-safe, which `Thread::unpark` is not);
//   * in node-agent mode, an `inotify` watch on the plan's directory, so a
//     republished plan wakes the loop instead of a timer finding it;
//   * every descriptor a module bound ([`bind`]): a host lane's control
//     socket, which its provider's doorbell makes readable. Readiness
//     latches the module that bound it, which reads the descriptor in its
//     step (level-triggered: a descriptor left readable wakes it again);
//   * one-shot watches ([`watch_once`]): a command's output or process
//     descriptor that a caller told IN_PROGRESS waits on, spent when it
//     fires;
//   * the same `eventfd`, written by a flush thread (`linux::flush`) that
//     has left what its flush came to: the wait latches the modules that
//     waited on it. A flush takes no place in the wait set, whose size a
//     module may exceed in files.
//
// The sleep's wake time is the timeout and a timer descriptor the power
// table arms (`linux::power`); `None` waits for one of the sources alone.
// Nothing here polls: an idle runtime with no deadline sleeps until
// something happens.

use std::os::fd::RawFd;
use std::time::Duration;

/// The wake `eventfd`; -1 until [`install`].
static WAKE_FD: crate::arch::atomic::AtomicI32 = crate::arch::atomic::AtomicI32::new(-1);
/// The plan directory's `inotify` descriptor; -1 when there is none.
static PLAN_FD: crate::arch::atomic::AtomicI32 = crate::arch::atomic::AtomicI32::new(-1);
/// The plan's file name within its directory: only events naming it count
/// (the owner facts the runtime writes beside it must not wake the loop).
static PLAN_NAME: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// One watched descriptor and the module it wakes.
#[derive(Clone, Copy)]
struct Watch {
    fd: RawFd,
    module: usize,
    /// `None`: bound for as long as the module keeps it ([`bind`]);
    /// `Some(key)`: spent on its first readiness ([`watch_once`]).
    once: Option<u32>,
}

/// The watched descriptors. The scheduler thread alone changes them and
/// waits, so a descriptor is never closed while the wait holds it.
static WATCHES: std::sync::Mutex<Vec<Watch>> = std::sync::Mutex::new(Vec::new());

/// The most descriptors watched at once: the target's `wait_set_max`.
const WATCH_MAX: usize = match crate::kernel::config::facts::WAIT_SET_MAX {
    Some(n) => n as usize,
    None => panic!("the linux ladder names its wait_set_max"),
};

/// The plan's directory changed since the loop last took it.
static PLAN_CHANGED: crate::arch::atomic::AtomicBool = crate::arch::atomic::AtomicBool::new(false);

/// Whether the plan's directory changed since the last call.
pub(super) fn take_plan_changed() -> bool {
    PLAN_CHANGED.swap(false, crate::arch::atomic::Ordering::AcqRel)
}

fn watches() -> std::sync::MutexGuard<'static, Vec<Watch>> {
    WATCHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The descriptor [`bind`] takes to unbind a module: it watches nothing.
pub(crate) const UNBOUND: RawFd = -1;

/// Wake `module` whenever `fd` is readable (or hung up), replacing what the
/// module bound before; [`UNBOUND`] (any negative `fd`) unbinds it. Level-triggered: the
/// module reads the descriptor in its step. `false` when the wait set is
/// full.
pub(crate) fn bind(module: usize, fd: RawFd) -> bool {
    let mut w = watches();
    w.retain(|x| x.once.is_some() || x.module != module);
    if fd < 0 {
        return true;
    }
    if w.len() >= WATCH_MAX {
        return false;
    }
    w.push(Watch {
        fd,
        module,
        once: None,
    });
    true
}

/// Wake `module` once, when `fd` turns readable (or hangs up), under
/// `key`, replacing the watch `key` held. `false` when the wait set is
/// full.
pub(crate) fn watch_once(key: u32, fd: RawFd, module: usize) -> bool {
    let mut w = watches();
    w.retain(|x| x.once != Some(key));
    if w.len() >= WATCH_MAX {
        return false;
    }
    w.push(Watch {
        fd,
        module,
        once: Some(key),
    });
    true
}

/// Whether something in the wait wakes `module`: a descriptor it bound, a
/// one-shot watch still armed for it, or a flush it was told is under way. A
/// module waiting on one is waiting, not stranded.
pub fn wakes(module: crate::kernel::exec::scheduler::ModuleId) -> bool {
    let module = usize::from(module);
    watches().iter().any(|x| x.module == module) || super::providers::awaits_flush(module)
}

/// Drop the watch `key` holds, before its descriptor closes.
pub(crate) fn unwatch(key: u32) {
    watches().retain(|x| x.once != Some(key));
}

/// Create the wake descriptor. Call once, before the first pass and before
/// the stop handler is installed.
pub fn install() {
    // SAFETY: plain syscall with constant flags; the descriptor lives for the
    // process.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        crate::error!(
            "[wait] eventfd failed: {}; exiting",
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }
    WAKE_FD.store(fd, crate::arch::atomic::Ordering::Release);
}

/// Watch the directory holding `plan_path`: the node agent replaces the plan
/// by rename, so the directory, not the file, sees the change.
pub(super) fn watch_plan(plan_path: &str) {
    let dir = std::path::Path::new(plan_path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let Ok(cdir) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return;
    };
    let name = std::path::Path::new(plan_path)
        .file_name()
        .map(|n| n.as_encoded_bytes().to_vec())
        .unwrap_or_default();
    let _ = PLAN_NAME.set(name);
    // SAFETY: plain syscalls; `cdir` outlives the call.
    unsafe {
        let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
        if fd < 0 {
            crate::error!(
                "[wait] inotify_init1 failed: {}; exiting",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
        let mask = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_DELETE;
        if libc::inotify_add_watch(fd, cdir.as_ptr(), mask) < 0 {
            crate::error!(
                "[wait] cannot watch {}: {}; exiting",
                dir.display(),
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
        PLAN_FD.store(fd, crate::arch::atomic::Ordering::Release);
    }
}

/// Wake the loop. Async-signal-safe: one `write(2)` of a constant.
pub(super) fn wake() {
    let fd = WAKE_FD.load(crate::arch::atomic::Ordering::Acquire);
    if fd < 0 {
        // Before install the wake still latches in the kernel; the first
        // pass sees it.
        return;
    }
    let one: u64 = 1;
    // SAFETY: writes 8 bytes from a live local to a descriptor we own. A
    // full counter (EAGAIN) already means "awake".
    unsafe {
        libc::write(fd, (&one as *const u64).cast(), 8);
    }
}

/// What ended a wait.
pub(super) struct Woken {
    /// The plan's directory changed.
    pub plan_changed: bool,
    /// The wake `eventfd` was written: the core was rung.
    pub rung: bool,
    /// The timer descriptor fired.
    pub timer: bool,
    /// The first module a ready watch or an ended flush latched.
    pub source: Option<u16>,
}

/// Block until a source fires, `timer` (a timer descriptor; -1 for none)
/// fires, or `timeout` passes (`None`: no timeout). A watched descriptor
/// that is ready latches its module's wake, and so does a flush that ended
/// for the module waiting on it.
pub(super) fn wait(timeout: Option<Duration>, timer: RawFd) -> Woken {
    let wake_fd = WAKE_FD.load(crate::arch::atomic::Ordering::Acquire);
    let plan_fd = PLAN_FD.load(crate::arch::atomic::Ordering::Acquire);
    let watch = |fd: RawFd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // Slot 1 is the plan's, slot 2 the timer's; -1 there is skipped by
    // `ppoll`.
    const OWN: usize = 3;
    let mut fds = [watch(-1); OWN + WATCH_MAX];
    let mut held = [Watch {
        fd: -1,
        module: 0,
        once: None,
    }; WATCH_MAX];
    fds[0] = watch(wake_fd);
    fds[1] = watch(plan_fd);
    fds[2] = watch(timer);
    let n = {
        let w = watches();
        for (k, x) in w.iter().enumerate().take(WATCH_MAX) {
            fds[OWN + k] = watch(x.fd);
            held[k] = *x;
        }
        w.len().min(WATCH_MAX)
    };
    let fds = &mut fds[..OWN + n];
    let ts = timeout.map(|d| libc::timespec {
        tv_sec: d.as_secs().min(i64::MAX as u64) as libc::time_t,
        tv_nsec: d.subsec_nanos() as libc::c_long,
    });
    let ts_ptr = ts
        .as_ref()
        .map_or(core::ptr::null(), |t| t as *const libc::timespec);
    // SAFETY: `fds` and `ts` are live for the call. EINTR (a signal)
    // returns early, which is the point: the loop re-checks everything.
    unsafe {
        libc::ppoll(
            fds.as_mut_ptr(),
            fds.len() as libc::nfds_t,
            ts_ptr,
            core::ptr::null(),
        );
    }
    let rung = fds[0].revents & libc::POLLIN != 0;
    if rung {
        let mut count = [0u8; 8];
        // SAFETY: an eventfd read is exactly 8 bytes, into a live local; the
        // descriptor is non-blocking.
        unsafe { libc::read(wake_fd, count.as_mut_ptr().cast(), 8) };
    }
    let timer_fired = timer >= 0 && fds[2].revents & libc::POLLIN != 0;
    if timer_fired {
        let mut count = [0u8; 8];
        // SAFETY: a timerfd read is exactly 8 bytes, into a live local; the
        // descriptor is non-blocking.
        unsafe { libc::read(timer, count.as_mut_ptr().cast(), 8) };
    }
    let plan_changed = plan_fd >= 0 && fds[1].revents & libc::POLLIN != 0 && plan_named(plan_fd);
    if plan_changed {
        PLAN_CHANGED.store(true, crate::arch::atomic::Ordering::Release);
    }
    let mut spent = false;
    let mut source = None;
    for (p, x) in fds[OWN..].iter().zip(&held[..n]) {
        if p.revents != 0 {
            crate::kernel::ipc::event::latch_module_wake(x.module);
            source = source.or(u16::try_from(x.module).ok());
            spent |= x.once.is_some();
        }
    }
    if spent {
        let ready = |x: &Watch| {
            held[..n].iter().zip(fds[OWN..].iter()).any(|(h, p)| {
                p.revents != 0 && h.once.is_some() && h.once == x.once && h.fd == x.fd
            })
        };
        watches().retain(|x| !ready(x));
    }
    // After the ring was taken: a flush that ends later rings again.
    let flushed = super::providers::collect_flushes();
    Woken {
        plan_changed,
        rung,
        timer: timer_fired,
        source: source.or(flushed),
    }
}

/// Read every queued `inotify` event; whether any names the plan file.
fn plan_named(fd: RawFd) -> bool {
    const HEAD: usize = core::mem::size_of::<libc::inotify_event>();
    let want = PLAN_NAME.get().map_or(&[][..], Vec::as_slice);
    let mut named = false;
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: reads into a live local; the descriptor is non-blocking,
        // and the buffer holds any one event (a name is at most NAME_MAX).
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        let Ok(n) = usize::try_from(n) else {
            return named;
        };
        if n == 0 {
            return named;
        }
        let mut at = 0;
        while at + HEAD <= n {
            let len = u32::from_ne_bytes([buf[at + 12], buf[at + 13], buf[at + 14], buf[at + 15]])
                as usize;
            let name = buf.get(at + HEAD..(at + HEAD + len).min(n)).unwrap_or(&[]);
            let name = name.split(|&b| b == 0).next().unwrap_or(&[]);
            named |= name == want;
            at += HEAD + len;
        }
    }
}

/// Take what the wait set holds now without waiting: each ready watch and
/// each ended flush latches its module, as the domain loop's wait does. For
/// the domain loop after a pass that left a wake latched, so it did not
/// wait, and for a caller that drives passes itself (a test standing in for
/// the domain loop).
pub fn poll_ready() {
    let _ = wait(Some(Duration::ZERO), -1);
}
